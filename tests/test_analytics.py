"""Tests for forensic analytics, anomaly detection, and security rules."""

from __future__ import annotations

from pathlib import Path

from pcap_lens.analytics import analyze_capture
from pcap_lens.models import Severity
from pcap_lens.writer import (
    build_dns_query,
    build_dns_response,
    build_ethernet,
    build_ipv4,
    build_tcp,
    build_udp,
    generate_demo_capture,
    write_pcap,
)


def test_demo_capture_triggers_expected_forensic_rules(tmp_path: Path) -> None:
    cap = tmp_path / "demo.pcap"
    generate_demo_capture(cap, pcapng=False)
    report = analyze_capture(cap)

    rule_ids = {f.rule_id for f in report.findings}
    assert "PCAP-NET-001" in rule_ids  # ARP spoofing
    assert "PCAP-NET-002" in rule_ids  # SYN port scan
    assert "PCAP-HTTP-001" in rule_ids  # Cleartext HTTP credential leak
    assert "PCAP-TLS-001" in rule_ids  # Deprecated TLS 1.0
    assert "PCAP-TLS-002" in rule_ids  # Weak cipher RC4
    assert "PCAP-DNS-001" in rule_ids  # DNS tunneling
    assert "PCAP-DNS-002" in rule_ids  # NXDOMAIN elevated rate
    assert "PCAP-TCP-001" in rule_ids  # TCP retransmission

    # Findings must be sorted highest severity first
    ranks = [f.severity.rank for f in report.findings]
    assert ranks == sorted(ranks, reverse=True)
    assert report.findings[0].severity == Severity.CRITICAL


def test_dns_amplification_microburst_and_zero_window(tmp_path: Path) -> None:
    pkts: list[tuple[float, bytes]] = []
    t = 100.0
    # Background steady traffic across 10 seconds (1 pkt every 0.5s)
    for i in range(20):
        frame = build_ethernet(
            "aa:bb:cc:00:00:01",
            "aa:bb:cc:00:00:02",
            0x0800,
            build_ipv4("10.0.0.1", "10.0.0.2", 17, build_udp("10.0.0.1", "10.0.0.2", 4000, 4001, b"tick")),
        )
        pkts.append((t + i * 0.5, frame))

    # Sharp microburst spike at t=105.05 (25 large UDP packets)
    for i in range(25):
        frame = build_ethernet(
            "aa:bb:cc:00:00:01",
            "aa:bb:cc:00:00:02",
            0x0800,
            build_ipv4("10.0.0.1", "10.0.0.2", 17, build_udp("10.0.0.1", "10.0.0.2", 4000, 4001, b"B" * 400)),
        )
        pkts.append((105.05 + i * 0.001, frame))

    # DNS amplification (>= 6x response/query size)
    q = build_dns_query(0x7777, "amp.example", qtype=16)
    big_txt = bytes([200]) + (b"X" * 200) + bytes([200]) + (b"Y" * 200)
    r = build_dns_response(0x7777, "amp.example", qtype=16, answers=[(16, big_txt)])
    pkts.append((106.0, build_ethernet("aa:bb:cc:00:00:01", "aa:bb:cc:00:00:02", 0x0800, build_ipv4("10.0.0.1", "8.8.8.8", 17, build_udp("10.0.0.1", "8.8.8.8", 55000, 53, q)))))
    pkts.append((106.02, build_ethernet("aa:bb:cc:00:00:02", "aa:bb:cc:00:00:01", 0x0800, build_ipv4("8.8.8.8", "10.0.0.1", 17, build_udp("8.8.8.8", "10.0.0.1", 53, 55000, r)))))

    # TCP Zero Window
    pkts.append((107.0, build_ethernet("aa:bb:cc:00:00:02", "aa:bb:cc:00:00:01", 0x0800, build_ipv4("10.0.0.2", "10.0.0.1", 6, build_tcp("10.0.0.2", "10.0.0.1", 80, 51000, 100, 200, 0x10, window=0)))))

    pkts.sort(key=lambda x: x[0])
    cap = tmp_path / "anom.pcap"
    write_pcap(cap, pkts)
    report = analyze_capture(cap, burst_buckets=20)
    rule_ids = {f.rule_id for f in report.findings}
    assert "PCAP-DNS-003" in rule_ids
    assert "PCAP-TCP-002" in rule_ids
    assert "PCAP-PERF-001" in rule_ids
