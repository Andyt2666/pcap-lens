"""Layer 4 transport dissectors (TCP with options, UDP, ICMP, ICMPv6)."""

from __future__ import annotations

import ipaddress
import struct

from pcap_lens.models import NetworkLayerInfo, TransportLayerInfo
from pcap_lens.writer import internet_checksum

TCP_FIN = 0x01
TCP_SYN = 0x02
TCP_RST = 0x04
TCP_PSH = 0x08
TCP_ACK = 0x10
TCP_URG = 0x20
TCP_ECE = 0x40
TCP_CWR = 0x80

_TCP_FLAG_MAP = (
    (TCP_FIN, "FIN"),
    (TCP_SYN, "SYN"),
    (TCP_RST, "RST"),
    (TCP_PSH, "PSH"),
    (TCP_ACK, "ACK"),
    (TCP_URG, "URG"),
    (TCP_ECE, "ECE"),
    (TCP_CWR, "CWR"),
)

_ICMPV4_TYPES = {
    0: "Echo Reply",
    3: "Destination Unreachable",
    5: "Redirect",
    8: "Echo Request",
    11: "Time Exceeded",
}

_ICMPV6_TYPES = {
    1: "Destination Unreachable",
    2: "Packet Too Big",
    3: "Time Exceeded",
    128: "Echo Request",
    129: "Echo Reply",
    133: "Router Solicitation",
    134: "Router Advertisement",
    135: "Neighbor Solicitation",
    136: "Neighbor Advertisement",
}


def _verify_l4_checksum(
    net: NetworkLayerInfo, proto: int, l4_bytes: bytes
) -> bool | None:
    if not net.src_ip or not net.dst_ip or net.is_fragment:
        return None
    try:
        src_addr = ipaddress.ip_address(net.src_ip)
        dst_addr = ipaddress.ip_address(net.dst_ip)
    except ValueError:
        return None
    if src_addr.version == 4:
        pseudo = struct.pack("!4s4sBBH", src_addr.packed, dst_addr.packed, 0, proto, len(l4_bytes))
    else:
        pseudo = struct.pack("!16s16sIHBB", src_addr.packed, dst_addr.packed, len(l4_bytes), 0, 0, proto)
    return internet_checksum(pseudo + l4_bytes) == 0


def _parse_tcp_options(opt_bytes: bytes) -> tuple[int | None, int | None, bool, int | None, int | None]:
    mss: int | None = None
    wscale: int | None = None
    sack_perm = False
    ts_val: int | None = None
    ts_ecr: int | None = None

    pos = 0
    total = len(opt_bytes)
    while pos < total:
        kind = opt_bytes[pos]
        if kind == 0:  # End of option list
            break
        if kind == 1:  # NOP
            pos += 1
            continue
        if pos + 1 >= total:
            break
        length = opt_bytes[pos + 1]
        if length < 2 or pos + length > total:
            break
        val = opt_bytes[pos + 2 : pos + length]
        if kind == 2 and len(val) == 2:
            mss = struct.unpack("!H", val)[0]
        elif kind == 3 and len(val) == 1:
            wscale = val[0]
        elif kind == 4 and length == 2:
            sack_perm = True
        elif kind == 8 and len(val) == 8:
            ts_val, ts_ecr = struct.unpack("!II", val)
        pos += length
    return mss, wscale, sack_perm, ts_val, ts_ecr


def dissect_transport(data: bytes, net: NetworkLayerInfo) -> TransportLayerInfo | None:
    """Dissect TCP, UDP, ICMP, or ICMPv6 header."""
    if net.ip_proto is None or net.is_fragment and net.fragment_offset > 0:
        return None
    offset = net.payload_offset
    avail = min(net.payload_length, max(0, len(data) - offset))
    if avail <= 0:
        return None
    segment = bytes(memoryview(data)[offset : offset + avail])

    if net.ip_proto == 6:  # TCP
        if len(segment) < 20:
            return TransportLayerInfo(
                protocol="TCP_TRUNCATED",
                payload_offset=offset + len(segment),
                payload_length=0,
            )
        src_port, dst_port, seq, ack, data_off_res, flags, window, _csum, _urg = (
            struct.unpack_from("!HHIIBBHHH", segment, 0)
        )
        hdr_len = (data_off_res >> 4) * 4
        if hdr_len < 20 or hdr_len > len(segment):
            return TransportLayerInfo(
                protocol="TCP_MALFORMED",
                src_port=src_port,
                dst_port=dst_port,
                payload_offset=offset + len(segment),
                payload_length=0,
            )
        mss, wscale, sack_perm, ts_val, ts_ecr = _parse_tcp_options(segment[20:hdr_len])
        flag_names = tuple(name for bit, name in _TCP_FLAG_MAP if flags & bit)
        csum_valid = _verify_l4_checksum(net, 6, segment)
        return TransportLayerInfo(
            protocol="TCP",
            src_port=src_port,
            dst_port=dst_port,
            seq=seq,
            ack=ack,
            tcp_flags=flags,
            tcp_flag_names=flag_names,
            window_size=window,
            mss=mss,
            window_scale=wscale,
            sack_permitted=sack_perm,
            ts_val=ts_val,
            ts_ecr=ts_ecr,
            checksum_valid=csum_valid,
            payload_offset=offset + hdr_len,
            payload_length=max(0, len(segment) - hdr_len),
        )

    if net.ip_proto == 17:  # UDP
        if len(segment) < 8:
            return TransportLayerInfo(
                protocol="UDP_TRUNCATED",
                payload_offset=offset + len(segment),
                payload_length=0,
            )
        src_port, dst_port, udp_len, csum = struct.unpack_from("!HHHH", segment, 0)
        csum_valid = None if (net.version == 4 and csum == 0) else _verify_l4_checksum(net, 17, segment)
        effective_payload = max(0, min(udp_len, len(segment)) - 8)
        return TransportLayerInfo(
            protocol="UDP",
            src_port=src_port,
            dst_port=dst_port,
            checksum_valid=csum_valid,
            payload_offset=offset + 8,
            payload_length=effective_payload,
        )

    if net.ip_proto == 1:  # ICMPv4
        if len(segment) < 4:
            return TransportLayerInfo(protocol="ICMP_TRUNCATED", payload_offset=offset + len(segment))
        icmp_type, icmp_code = segment[0], segment[1]
        return TransportLayerInfo(
            protocol="ICMP",
            icmp_type=icmp_type,
            icmp_code=icmp_code,
            icmp_name=_ICMPV4_TYPES.get(icmp_type, f"Type {icmp_type}"),
            payload_offset=offset + 8 if len(segment) >= 8 else offset + 4,
            payload_length=max(0, len(segment) - 8),
        )

    if net.ip_proto == 58:  # ICMPv6
        if len(segment) < 4:
            return TransportLayerInfo(protocol="ICMPV6_TRUNCATED", payload_offset=offset + len(segment))
        icmp_type, icmp_code = segment[0], segment[1]
        return TransportLayerInfo(
            protocol="ICMPV6",
            icmp_type=icmp_type,
            icmp_code=icmp_code,
            icmp_name=_ICMPV6_TYPES.get(icmp_type, f"Type {icmp_type}"),
            payload_offset=offset + 8 if len(segment) >= 8 else offset + 4,
            payload_length=max(0, len(segment) - 8),
        )

    return TransportLayerInfo(
        protocol=f"IP_PROTO_{net.ip_proto}",
        payload_offset=offset,
        payload_length=len(segment),
    )
