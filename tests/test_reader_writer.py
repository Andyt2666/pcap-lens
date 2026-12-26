"""Tests for PCAP and PCAPNG binary readers, writers, and gzip support."""

from __future__ import annotations

import gzip
import ipaddress
import struct
from pathlib import Path

import pytest

from pcap_lens.reader import CaptureFormatError, iter_packets, read_capture, read_capture_bytes
from pcap_lens.writer import (
    build_ethernet,
    build_ipv4,
    build_udp,
    write_pcap,
    write_pcapng,
)


def _sample_frame(payload: bytes = b"hello") -> bytes:
    return build_ethernet(
        "aa:bb:cc:00:00:01",
        "aa:bb:cc:00:00:02",
        0x0800,
        build_ipv4("10.0.0.1", "10.0.0.2", 17, build_udp("10.0.0.1", "10.0.0.2", 1234, 5678, payload)),
    )


@pytest.mark.parametrize(
    ("endian", "nano", "expected_prec"),
    [
        ("<", False, "microsecond"),
        (">", False, "microsecond"),
        ("<", True, "nanosecond"),
        (">", True, "nanosecond"),
    ],
)
def test_pcap_round_trip_endian_and_precision(
    tmp_path: Path, endian: str, nano: bool, expected_prec: str
) -> None:
    f1 = _sample_frame(b"pkt1")
    f2 = _sample_frame(b"pkt2")
    p = tmp_path / "sample.pcap"
    write_pcap(p, [(1700000001.125, f1), (1700000002.25, f2)], endian=endian, nanosecond=nano)

    meta, pkts = read_capture(p)
    assert meta.format_name == "pcap"
    assert meta.precision == expected_prec
    assert meta.endianness == ("little" if endian == "<" else "big")
    assert len(pkts) == 2
    assert pkts[0].data == f1
    assert pkts[1].data == f2
    assert pkts[0].timestamp == pytest.approx(1700000001.125, abs=1e-6)
    assert pkts[1].timestamp == pytest.approx(1700000002.25, abs=1e-6)


@pytest.mark.parametrize("endian", ["<", ">"])
def test_pcapng_round_trip(tmp_path: Path, endian: str) -> None:
    f1 = _sample_frame(b"ng1")
    f2 = _sample_frame(b"ng2")
    p = tmp_path / "sample.pcapng"
    write_pcapng(p, [(1700000010.5, f1), (1700000011.75, f2)], endian=endian, interface_name="eth9")

    meta, pkts = read_capture(p)
    assert meta.format_name == "pcapng"
    assert meta.endianness == ("little" if endian == "<" else "big")
    assert meta.section_userappl == "pcap-lens-synthetic"
    assert len(meta.interfaces) == 1
    assert meta.interfaces[0].name == "eth9"
    assert meta.interfaces[0].packet_count == 2
    assert len(pkts) == 2
    assert pkts[0].data == f1
    assert pkts[1].timestamp == pytest.approx(1700000011.75, abs=1e-6)


def test_gzip_transparent_read(tmp_path: Path) -> None:
    raw_pcap = tmp_path / "raw.pcap"
    gz_pcap = tmp_path / "raw.pcap.gz"
    f1 = _sample_frame(b"compressed")
    write_pcap(raw_pcap, [(1700000000.0, f1)])
    gz_pcap.write_bytes(gzip.compress(raw_pcap.read_bytes()))

    meta, pkts = read_capture(gz_pcap)
    assert meta.format_name == "pcap"
    assert len(pkts) == 1
    assert pkts[0].data == f1


def test_pcapng_spb_isb_and_nrb_blocks() -> None:
    """Verify Simple Packet Block, Interface Statistics Block, and Name Resolution Block parsing."""
    def wrap(btype: int, body: bytes) -> bytes:
        tot = 12 + len(body)
        return struct.pack("<II", btype, tot) + body + struct.pack("<I", tot)

    shb = wrap(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    idb = wrap(0x00000001, struct.pack("<HHI", 1, 0, 1500))
    frame = _sample_frame(b"spb")
    pad = (-len(frame)) & 3
    spb = wrap(0x00000003, struct.pack("<I", len(frame)) + frame + (b"\x00" * pad))

    # ISB with isb_ifdrop (code 5) = 7 dropped packets
    isb_opts = struct.pack("<HHQ", 5, 8, 7) + struct.pack("<HH", 0, 0)
    isb = wrap(0x00000005, struct.pack("<III", 0, 0, 0) + isb_opts)

    # NRB with IPv4 entry for 10.0.0.2 -> "db.internal"
    nrb_rec_val = ipaddress.IPv4Address("10.0.0.2").packed + b"db.internal\x00"
    nrb_pad = (-len(nrb_rec_val)) & 3
    nrb_body = (
        struct.pack("<HH", 1, len(nrb_rec_val))
        + nrb_rec_val
        + (b"\x00" * nrb_pad)
        + struct.pack("<HH", 0, 0)
    )
    nrb = wrap(0x00000004, nrb_body)

    meta, pkts = read_capture_bytes(shb + idb + spb + isb + nrb, "custom.pcapng")
    assert len(pkts) == 1
    assert pkts[0].data == frame
    assert meta.interfaces[0].dropped_count == 7
    assert meta.name_resolutions["10.0.0.2"] == "db.internal"


def test_malformed_and_truncated_captures(tmp_path: Path) -> None:
    bad = tmp_path / "bad.pcap"
    bad.write_bytes(b"NOT_A_PCAP")
    with pytest.raises(CaptureFormatError):
        iter_packets(bad)

    # Valid PCAP with 1 full packet + 1 truncated packet header
    good = tmp_path / "trunc.pcap"
    write_pcap(good, [(1700000000.0, _sample_frame(b"ok"))])
    good.write_bytes(good.read_bytes() + b"\x01\x02\x03\x04")
    _meta, it = iter_packets(good)
    pkts = list(it)
    assert len(pkts) == 1
