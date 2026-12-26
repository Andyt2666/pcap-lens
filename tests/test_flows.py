"""Tests for TCP flow tracking, RTT, retransmissions, zero-window, and OOO reassembly."""

from __future__ import annotations

import pytest

from pcap_lens.dissectors import dissect_packet
from pcap_lens.flows import build_flows
from pcap_lens.models import RawPacket
from pcap_lens.writer import build_ethernet, build_ipv4, build_tcp


def _pkt(idx: int, ts: float, src_ip: str, dst_ip: str, sport: int, dport: int, seq: int, ack: int, flags: int, payload: bytes = b"", window: int = 65535) -> RawPacket:
    frame = build_ethernet(
        "aa:bb:cc:00:00:01",
        "aa:bb:cc:00:00:02",
        0x0800,
        build_ipv4(src_ip, dst_ip, 6, build_tcp(src_ip, dst_ip, sport, dport, seq, ack, flags, payload, window=window)),
    )
    return RawPacket(idx, ts, len(frame), len(frame), 1, frame)


def test_tcp_handshake_retrans_zero_win_and_ooo_reassembly() -> None:
    cli = "10.0.0.10"
    srv = "10.0.0.20"
    part1 = b"GET /health HTTP/1.1\r\n"
    part2 = b"Host: svc.local\r\n\r\n"

    raws = [
        _pkt(0, 1.000, cli, srv, 50000, 80, 1000, 0, 0x02),  # SYN
        _pkt(1, 1.025, srv, cli, 80, 50000, 2000, 1001, 0x12),  # SYN-ACK -> RTT = 25 ms
        _pkt(2, 1.026, cli, srv, 50000, 80, 1001, 2001, 0x10),  # ACK
        # Out-of-order: part2 arrives before part1
        _pkt(3, 1.030, cli, srv, 50000, 80, 1001 + len(part1), 2001, 0x18, part2),
        # Now part1 arrives
        _pkt(4, 1.031, cli, srv, 50000, 80, 1001, 2001, 0x18, part1),
        # Retransmission of part1
        _pkt(5, 1.050, cli, srv, 50000, 80, 1001, 2001, 0x18, part1),
        # Server zero-window advertisement
        _pkt(6, 1.060, srv, cli, 80, 50000, 2001, 1001 + len(part1) + len(part2), 0x10, window=0),
        # Duplicate ACK from client
        _pkt(7, 1.061, cli, srv, 50000, 80, 1001 + len(part1) + len(part2), 2001, 0x10, window=65535),
        _pkt(8, 1.062, cli, srv, 50000, 80, 1001 + len(part1) + len(part2), 2001, 0x10, window=65535),
        # FIN+ACK
        _pkt(9, 1.070, cli, srv, 50000, 80, 1001 + len(part1) + len(part2), 2001, 0x11),
    ]
    dissected = [dissect_packet(r) for r in raws]
    flows, http_txs = build_flows(dissected)

    assert len(flows) == 1
    f = flows[0]
    assert f.handshake_rtt_ms == pytest.approx(25.0, abs=1e-6)
    assert f.out_of_order == 1
    assert f.retransmissions == 1
    assert f.zero_window_events == 1
    assert f.duplicate_acks == 1
    assert f.tcp_state == "CLOSED"
    assert f.reassembled_c2s == part1 + part2
    assert f.app_protocol == "HTTP"
    assert len(http_txs) == 1
    assert http_txs[0].host == "svc.local"
    assert http_txs[0].target == "/health"
