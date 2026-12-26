"""Tests for cross-capture diff and JSON/SARIF/HTML/Terminal reporters."""

from __future__ import annotations

import json
from pathlib import Path

from pcap_lens.analytics import analyze_capture
from pcap_lens.diff import diff_reports
from pcap_lens.reporters import (
    render_diff_terminal,
    render_html,
    render_json,
    render_sarif,
    render_terminal,
)
from pcap_lens.writer import (
    build_ethernet,
    build_ipv4,
    build_tcp,
    build_tls_client_hello,
    generate_demo_capture,
    write_pcap,
)


def test_diff_and_reporters(tmp_path: Path) -> None:
    base_cap = tmp_path / "baseline.pcap"
    targ_cap = tmp_path / "incident.pcap"

    # Baseline: single clean TLS 1.3 flow
    ch = build_tls_client_hello(sni="clean.example.com")
    base_pkts = [
        (1.0, build_ethernet("aa:bb:cc:00:00:01", "aa:bb:cc:00:00:02", 0x0800, build_ipv4("10.0.0.1", "1.1.1.1", 6, build_tcp("10.0.0.1", "1.1.1.1", 50000, 443, 1, 0, 0x02)))),
        (1.01, build_ethernet("aa:bb:cc:00:00:02", "aa:bb:cc:00:00:01", 0x0800, build_ipv4("1.1.1.1", "10.0.0.1", 6, build_tcp("1.1.1.1", "10.0.0.1", 443, 50000, 10, 2, 0x12)))),
        (1.02, build_ethernet("aa:bb:cc:00:00:01", "aa:bb:cc:00:00:02", 0x0800, build_ipv4("10.0.0.1", "1.1.1.1", 6, build_tcp("10.0.0.1", "1.1.1.1", 50000, 443, 2, 11, 0x18, ch)))),
    ]
    write_pcap(base_cap, base_pkts)
    generate_demo_capture(targ_cap, pcapng=True)

    base_rep = analyze_capture(base_cap)
    targ_rep = analyze_capture(targ_cap)
    diff = diff_reports(base_rep, targ_rep)

    assert diff.packet_delta > 0
    assert "api.example.com" in diff.new_snis
    assert len(diff.new_findings) >= 5
    diff_txt = render_diff_terminal(diff, use_color=False)
    assert "New Findings" in diff_txt

    # JSON reporter
    parsed_json = json.loads(render_json(targ_rep))
    assert parsed_json["summary"]["packet_count"] == targ_rep.packet_count
    assert "findings" in parsed_json

    # SARIF 2.1.0 reporter
    sarif = json.loads(render_sarif(targ_rep))
    assert sarif["version"] == "2.1.0"
    assert sarif["runs"][0]["tool"]["driver"]["name"] == "pcap-lens"
    assert len(sarif["runs"][0]["results"]) == len(targ_rep.findings)

    # Terminal reporter
    term = render_terminal(targ_rep, use_color=False)
    assert "pcap-lens Capture Forensics" in term
    assert "PCAP-HTTP-001" in term

    # HTML reporter + XSS escaping verification
    xss_cap = tmp_path / "xss.pcap"
    xss_ch = build_tls_client_hello(sni="<script>alert(1)</script>.example")
    write_pcap(
        xss_cap,
        [(1.0, build_ethernet("aa:bb:cc:00:00:01", "aa:bb:cc:00:00:02", 0x0800, build_ipv4("10.0.0.1", "1.1.1.1", 6, build_tcp("10.0.0.1", "1.1.1.1", 50000, 443, 1, 1, 0x18, xss_ch))))],
    )
    xss_rep = analyze_capture(xss_cap)
    html_out = render_html(xss_rep)
    assert "<svg" in html_out
    assert "<script>alert(1)</script>" not in html_out
    assert "&lt;script&gt;alert(1)&lt;/script&gt;" in html_out
