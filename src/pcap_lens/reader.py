"""Binary PCAP and PCAPNG stream reader with gzip support."""

from __future__ import annotations

import gzip
import io
import ipaddress
import struct
from collections.abc import Iterator
from pathlib import Path
from typing import BinaryIO

from pcap_lens.models import CaptureMetadata, InterfaceInfo, RawPacket

# PCAP magic numbers when read as little-endian uint32
_PCAP_MAGIC_LE_US = 0xA1B2C3D4
_PCAP_MAGIC_BE_US = 0xD4C3B2A1
_PCAP_MAGIC_LE_NS = 0xA1B23C4D
_PCAP_MAGIC_BE_NS = 0x4D3CB2A1

# PCAPNG block type identifiers
_NG_BLOCK_SHB = 0x0A0D0D0A
_NG_BLOCK_IDB = 0x00000001
_NG_BLOCK_SPB = 0x00000003
_NG_BLOCK_NRB = 0x00000004
_NG_BLOCK_ISB = 0x00000005
_NG_BLOCK_EPB = 0x00000006

LINK_TYPE_NAMES: dict[int, str] = {
    0: "LINKTYPE_NULL",
    1: "LINKTYPE_ETHERNET",
    9: "LINKTYPE_PPP",
    12: "LINKTYPE_RAW",
    101: "LINKTYPE_RAW_IP",
    105: "LINKTYPE_IEEE802_11",
    108: "LINKTYPE_LOOP",
    113: "LINKTYPE_LINUX_SLL",
    127: "LINKTYPE_IEEE802_11_RADIOTAP",
    276: "LINKTYPE_LINUX_SLL2",
}


class CaptureFormatError(ValueError):
    """Raised when a capture file is empty, truncated, or has an unknown magic."""


def link_type_name(link_type: int) -> str:
    """Return human-readable DLT/LINKTYPE name."""
    return LINK_TYPE_NAMES.get(link_type, f"LINKTYPE_{link_type}")


def _pad4(length: int) -> int:
    return (length + 3) & ~3


def _open_capture_stream(path: str | Path) -> BinaryIO:
    file_path = Path(path)
    if not file_path.exists():
        raise FileNotFoundError(f"Capture file not found: {file_path}")
    raw = file_path.open("rb")
    head = raw.read(2)
    raw.seek(0)
    if head == b"\x1f\x8b":
        return gzip.GzipFile(fileobj=raw, mode="rb")  # type: ignore[return-value]
    return raw


def _parse_ng_options(data: bytes, endian: str) -> list[tuple[int, bytes]]:
    """Decode PCAPNG TLV options block."""
    options: list[tuple[int, bytes]] = []
    pos = 0
    total = len(data)
    while pos + 4 <= total:
        opt_code, opt_len = struct.unpack_from(f"{endian}HH", data, pos)
        pos += 4
        if opt_code == 0:  # opt_endofopt
            break
        if pos + opt_len > total:
            break
        options.append((opt_code, data[pos : pos + opt_len]))
        pos += _pad4(opt_len)
    return options


def _decode_tsresol(raw_byte: int) -> float:
    if raw_byte & 0x80:
        exp = raw_byte & 0x7F
        return float(2.0 ** (-exp))
    exp = raw_byte & 0x7F
    return float(10.0 ** (-exp))


def _parse_pcap_packets(
    stream: BinaryIO,
    path_str: str,
    header_bytes: bytes,
) -> tuple[CaptureMetadata, Iterator[RawPacket]]:
    magic_le = struct.unpack("<I", header_bytes[:4])[0]
    if magic_le == _PCAP_MAGIC_LE_US:
        endian, precision, scale = "<", "microsecond", 1e-6
    elif magic_le == _PCAP_MAGIC_BE_US:
        endian, precision, scale = ">", "microsecond", 1e-6
    elif magic_le == _PCAP_MAGIC_LE_NS:
        endian, precision, scale = "<", "nanosecond", 1e-9
    elif magic_le == _PCAP_MAGIC_BE_NS:
        endian, precision, scale = ">", "nanosecond", 1e-9
    else:
        raise CaptureFormatError(f"Unrecognized PCAP magic: 0x{magic_le:08x}")

    ver_major, ver_minor, _thiszone, _sigfigs, snaplen, link_type = struct.unpack(
        f"{endian}HHiIII", header_bytes[4:24]
    )
    warnings: list[str] = []
    iface = InterfaceInfo(
        interface_id=0,
        link_type=link_type,
        link_name=link_type_name(link_type),
        snaplen=snaplen,
        ts_resolution_sec=scale,
    )
    metadata = CaptureMetadata(
        path=path_str,
        format_name="pcap",
        endianness="little" if endian == "<" else "big",
        precision=precision,
        version=f"{ver_major}.{ver_minor}",
        snaplen=snaplen,
        interfaces=(iface,),
        warnings=tuple(warnings),
    )

    def _iter() -> Iterator[RawPacket]:
        idx = 0
        pkt_hdr_struct = struct.Struct(f"{endian}IIII")
        try:
            while True:
                pkt_hdr = stream.read(16)
                if not pkt_hdr:
                    break
                if len(pkt_hdr) < 16:
                    warnings.append(
                        f"Truncated PCAP packet header at packet {idx} ({len(pkt_hdr)}/16 bytes)."
                    )
                    break
                ts_sec, ts_sub, incl_len, orig_len = pkt_hdr_struct.unpack(pkt_hdr)
                if incl_len > 64 * 1024 * 1024:
                    warnings.append(
                        f"Implausible packet length {incl_len} at packet {idx}; stopping."
                    )
                    break
                payload = stream.read(incl_len)
                if len(payload) < incl_len:
                    warnings.append(
                        f"Truncated PCAP packet payload at packet {idx} "
                        f"({len(payload)}/{incl_len} bytes)."
                    )
                    break
                ts = float(ts_sec) + float(ts_sub) * scale
                yield RawPacket(
                    index=idx,
                    timestamp=ts,
                    incl_len=incl_len,
                    orig_len=orig_len,
                    link_type=link_type,
                    data=payload,
                    interface_id=0,
                )
                idx += 1
        finally:
            stream.close()

    return metadata, _iter()


def _parse_nrb(body: bytes, endian: str, name_res: dict[str, str]) -> None:
    pos = 0
    total = len(body)
    while pos + 4 <= total:
        rec_type, rec_len = struct.unpack_from(f"{endian}HH", body, pos)
        pos += 4
        if rec_type == 0:
            break
        if pos + rec_len > total:
            break
        rec_data = body[pos : pos + rec_len]
        pos += _pad4(rec_len)
        if rec_type == 1 and len(rec_data) > 4:
            ip = str(ipaddress.IPv4Address(rec_data[:4]))
            names = [
                n.decode("utf-8", errors="replace")
                for n in rec_data[4:].split(b"\x00")
                if n
            ]
            if names:
                name_res[ip] = names[0]
        elif rec_type == 2 and len(rec_data) > 16:
            ip = str(ipaddress.IPv6Address(rec_data[:16]))
            names = [
                n.decode("utf-8", errors="replace")
                for n in rec_data[16:].split(b"\x00")
                if n
            ]
            if names:
                name_res[ip] = names[0]


def _read_pcapng_all(
    stream: BinaryIO, path_str: str, first_bytes: bytes
) -> tuple[CaptureMetadata, list[RawPacket]]:
    """Read PCAPNG stream with full section, interface, ISB, and NRB support."""
    buf = first_bytes + stream.read()
    stream.close()

    pos = 0
    total = len(buf)
    endian = "<"
    version = "1.0"
    section_os: str | None = None
    section_hw: str | None = None
    section_userappl: str | None = None
    interfaces: list[InterfaceInfo] = []
    name_res: dict[str, str] = {}
    warnings: list[str] = []
    packets: list[RawPacket] = []

    while pos + 12 <= total:
        block_type = struct.unpack_from("<I", buf, pos)[0]
        if block_type == _NG_BLOCK_SHB:
            # Byte-order magic sits at offset +8 inside SHB
            if pos + 12 > total:
                break
            bom = buf[pos + 8 : pos + 12]
            if bom == b"\x4d\x3c\x2b\x1a":
                endian = "<"
            elif bom == b"\x1a\x2b\x3c\x4d":
                endian = ">"
            else:
                raise CaptureFormatError("Invalid PCAPNG Section Header byte-order magic.")
            block_len = struct.unpack_from(f"{endian}I", buf, pos + 4)[0]
            if block_len < 28 or pos + block_len > total:
                warnings.append("Truncated PCAPNG Section Header Block.")
                break
            trailing_len = struct.unpack_from(f"{endian}I", buf, pos + block_len - 4)[0]
            if trailing_len != block_len:
                warnings.append("PCAPNG SHB trailing length mismatch.")
            ver_maj, ver_min = struct.unpack_from(f"{endian}HH", buf, pos + 12)
            version = f"{ver_maj}.{ver_min}"
            opts = _parse_ng_options(buf[pos + 24 : pos + block_len - 4], endian)
            for code, val in opts:
                text = val.decode("utf-8", errors="replace").rstrip("\x00")
                if code == 2:
                    section_hw = text
                elif code == 3:
                    section_os = text
                elif code == 4:
                    section_userappl = text
            interfaces.clear()
            pos += block_len
            continue

        block_type, block_len = struct.unpack_from(f"{endian}II", buf, pos)
        if block_len < 12 or pos + block_len > total:
            warnings.append(
                f"Truncated PCAPNG block type 0x{block_type:08x} at offset {pos}."
            )
            break
        trailing_len = struct.unpack_from(f"{endian}I", buf, pos + block_len - 4)[0]
        if trailing_len != block_len:
            warnings.append(
                f"PCAPNG block trailing length mismatch at offset {pos} "
                f"({trailing_len} != {block_len})."
            )
        body = buf[pos + 8 : pos + block_len - 4]
        pos += block_len

        if block_type == _NG_BLOCK_IDB and len(body) >= 8:
            link_type, _res, snaplen = struct.unpack_from(f"{endian}HHI", body, 0)
            ts_res = 1e-6
            if_name: str | None = None
            if_desc: str | None = None
            if_os: str | None = None
            for code, val in _parse_ng_options(body[8:], endian):
                if code == 2:
                    if_name = val.decode("utf-8", errors="replace").rstrip("\x00")
                elif code == 3:
                    if_desc = val.decode("utf-8", errors="replace").rstrip("\x00")
                elif code == 9 and len(val) >= 1:
                    ts_res = _decode_tsresol(val[0])
                elif code == 12:
                    if_os = val.decode("utf-8", errors="replace").rstrip("\x00")
            interfaces.append(
                InterfaceInfo(
                    interface_id=len(interfaces),
                    link_type=link_type,
                    link_name=link_type_name(link_type),
                    snaplen=snaplen,
                    ts_resolution_sec=ts_res,
                    name=if_name,
                    description=if_desc,
                    os=if_os,
                )
            )
        elif block_type == _NG_BLOCK_EPB and len(body) >= 20:
            iface_id, ts_hi, ts_lo, caplen, origlen = struct.unpack_from(
                f"{endian}IIIII", body, 0
            )
            if 20 + caplen > len(body):
                warnings.append(f"Truncated EPB payload at packet {len(packets)}.")
                continue
            pkt_data = body[20 : 20 + caplen]
            if iface_id < len(interfaces):
                iface = interfaces[iface_id]
                ts = float((ts_hi << 32) | ts_lo) * iface.ts_resolution_sec
                lt = iface.link_type
                interfaces[iface_id] = InterfaceInfo(
                    interface_id=iface.interface_id,
                    link_type=iface.link_type,
                    link_name=iface.link_name,
                    snaplen=iface.snaplen,
                    ts_resolution_sec=iface.ts_resolution_sec,
                    name=iface.name,
                    description=iface.description,
                    os=iface.os,
                    packet_count=iface.packet_count + 1,
                    dropped_count=iface.dropped_count,
                )
            else:
                ts = float((ts_hi << 32) | ts_lo) * 1e-6
                lt = 1
            packets.append(
                RawPacket(
                    index=len(packets),
                    timestamp=ts,
                    incl_len=caplen,
                    orig_len=origlen,
                    link_type=lt,
                    data=pkt_data,
                    interface_id=iface_id,
                )
            )
        elif block_type == _NG_BLOCK_SPB and len(body) >= 4:
            (origlen,) = struct.unpack_from(f"{endian}I", body, 0)
            iface = interfaces[0] if interfaces else None
            snap = iface.snaplen if (iface and iface.snaplen > 0) else origlen
            caplen = min(origlen, snap, len(body) - 4)
            pkt_data = body[4 : 4 + caplen]
            lt = iface.link_type if iface else 1
            if iface:
                interfaces[0] = InterfaceInfo(
                    interface_id=iface.interface_id,
                    link_type=iface.link_type,
                    link_name=iface.link_name,
                    snaplen=iface.snaplen,
                    ts_resolution_sec=iface.ts_resolution_sec,
                    name=iface.name,
                    description=iface.description,
                    os=iface.os,
                    packet_count=iface.packet_count + 1,
                    dropped_count=iface.dropped_count,
                )
            packets.append(
                RawPacket(
                    index=len(packets),
                    timestamp=0.0,
                    incl_len=caplen,
                    orig_len=origlen,
                    link_type=lt,
                    data=pkt_data,
                    interface_id=0,
                )
            )
        elif block_type == _NG_BLOCK_ISB and len(body) >= 12:
            iface_id = struct.unpack_from(f"{endian}I", body, 0)[0]
            dropped: int | None = None
            for code, val in _parse_ng_options(body[12:], endian):
                if code == 5 and len(val) == 8:
                    dropped = struct.unpack_from(f"{endian}Q", val, 0)[0]
            if iface_id < len(interfaces) and dropped is not None:
                iface = interfaces[iface_id]
                interfaces[iface_id] = InterfaceInfo(
                    interface_id=iface.interface_id,
                    link_type=iface.link_type,
                    link_name=iface.link_name,
                    snaplen=iface.snaplen,
                    ts_resolution_sec=iface.ts_resolution_sec,
                    name=iface.name,
                    description=iface.description,
                    os=iface.os,
                    packet_count=iface.packet_count,
                    dropped_count=dropped,
                )
        elif block_type == _NG_BLOCK_NRB:
            _parse_nrb(body, endian, name_res)

    max_snap = max((i.snaplen for i in interfaces), default=65535)
    precision = "custom"
    if interfaces:
        res = interfaces[0].ts_resolution_sec
        if abs(res - 1e-6) < 1e-12:
            precision = "microsecond"
        elif abs(res - 1e-9) < 1e-15:
            precision = "nanosecond"

    metadata = CaptureMetadata(
        path=path_str,
        format_name="pcapng",
        endianness="little" if endian == "<" else "big",
        precision=precision,
        version=version,
        snaplen=max_snap,
        interfaces=tuple(interfaces),
        section_os=section_os,
        section_hardware=section_hw,
        section_userappl=section_userappl,
        name_resolutions=name_res,
        warnings=tuple(warnings),
    )
    return metadata, packets


def iter_packets(path: str | Path) -> tuple[CaptureMetadata, Iterator[RawPacket]]:
    """Open a PCAP or PCAPNG capture and return (metadata, raw packet iterator)."""
    path_str = str(path)
    stream = _open_capture_stream(path)
    first_4 = stream.read(4)
    if len(first_4) < 4:
        stream.close()
        raise CaptureFormatError(f"File too short to be a capture: {path_str}")

    magic_le = struct.unpack("<I", first_4)[0]
    if magic_le == _NG_BLOCK_SHB:
        metadata, pkts = _read_pcapng_all(stream, path_str, first_4)
        return metadata, iter(pkts)

    if magic_le in (
        _PCAP_MAGIC_LE_US,
        _PCAP_MAGIC_BE_US,
        _PCAP_MAGIC_LE_NS,
        _PCAP_MAGIC_BE_NS,
    ):
        rest_20 = stream.read(20)
        if len(rest_20) < 20:
            stream.close()
            raise CaptureFormatError(f"Truncated PCAP global header: {path_str}")
        return _parse_pcap_packets(stream, path_str, first_4 + rest_20)

    stream.close()
    raise CaptureFormatError(
        f"Unsupported capture format magic 0x{magic_le:08x} in {path_str}"
    )


def read_capture(path: str | Path) -> tuple[CaptureMetadata, list[RawPacket]]:
    """Read an entire PCAP or PCAPNG file into memory."""
    meta, it = iter_packets(path)
    packets = list(it)
    if meta.format_name == "pcap" and meta.interfaces:
        i0 = meta.interfaces[0]
        meta = CaptureMetadata(
            path=meta.path,
            format_name=meta.format_name,
            endianness=meta.endianness,
            precision=meta.precision,
            version=meta.version,
            snaplen=meta.snaplen,
            interfaces=(
                InterfaceInfo(
                    interface_id=i0.interface_id,
                    link_type=i0.link_type,
                    link_name=i0.link_name,
                    snaplen=i0.snaplen,
                    ts_resolution_sec=i0.ts_resolution_sec,
                    packet_count=len(packets),
                ),
            ),
            warnings=meta.warnings,
        )
    return meta, packets


def read_capture_bytes(data: bytes, virtual_name: str = "<memory>") -> tuple[CaptureMetadata, list[RawPacket]]:
    """Parse PCAP or PCAPNG directly from an in-memory bytes buffer."""
    if len(data) < 4:
        raise CaptureFormatError("Capture buffer too short.")
    if data[:2] == b"\x1f\x8b":
        data = gzip.decompress(data)
    stream = io.BytesIO(data)
    first_4 = stream.read(4)
    magic_le = struct.unpack("<I", first_4)[0]
    if magic_le == _NG_BLOCK_SHB:
        return _read_pcapng_all(stream, virtual_name, first_4)
    rest_20 = stream.read(20)
    if len(rest_20) < 20:
        raise CaptureFormatError("Truncated PCAP global header.")
    meta, it = _parse_pcap_packets(stream, virtual_name, first_4 + rest_20)
    return meta, list(it)
