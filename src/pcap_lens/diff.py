"""Cross-capture differential analyzer (baseline vs incident/target capture)."""

from __future__ import annotations

from pcap_lens.models import AnalysisReport, DiffReport, Finding


def _finding_key(f: Finding) -> tuple[str, str, str]:
    return (f.rule_id, f.category, f.title)


def _endpoints_of(report: AnalysisReport) -> set[str]:
    eps: set[str] = set()
    for f in report.flows:
        eps.add(f.src_ip)
        eps.add(f.dst_ip)
    return eps


def diff_reports(baseline: AnalysisReport, target: AnalysisReport) -> DiffReport:
    """Compare two capture reports and return endpoints, TLS, DNS, TCP, and finding deltas."""
    base_eps = _endpoints_of(baseline)
    targ_eps = _endpoints_of(target)

    base_ja3 = {t.ja3 for t in baseline.tls_handshakes if t.ja3}
    targ_ja3 = {t.ja3 for t in target.tls_handshakes if t.ja3}

    base_ja4 = {t.ja4 for t in baseline.tls_handshakes if t.ja4}
    targ_ja4 = {t.ja4 for t in target.tls_handshakes if t.ja4}

    base_snis = {t.sni for t in baseline.tls_handshakes if t.sni}
    targ_snis = {t.sni for t in target.tls_handshakes if t.sni}

    base_dns = {q.qname.lower() for m in baseline.dns_messages for q in m.questions}
    targ_dns = {q.qname.lower() for m in target.dns_messages for q in m.questions}

    all_protos = sorted(set(baseline.protocol_counts) | set(target.protocol_counts))
    proto_deltas = {
        p: target.protocol_counts.get(p, 0) - baseline.protocol_counts.get(p, 0)
        for p in all_protos
        if target.protocol_counts.get(p, 0) != baseline.protocol_counts.get(p, 0)
    }

    base_find_map = {_finding_key(f): f for f in baseline.findings}
    targ_find_map = {_finding_key(f): f for f in target.findings}

    new_findings = tuple(
        f for k, f in targ_find_map.items() if k not in base_find_map
    )
    resolved_findings = tuple(
        f for k, f in base_find_map.items() if k not in targ_find_map
    )

    return DiffReport(
        baseline_path=baseline.metadata.path,
        target_path=target.metadata.path,
        packet_delta=target.packet_count - baseline.packet_count,
        byte_delta=target.total_bytes - baseline.total_bytes,
        flow_delta=len(target.flows) - len(baseline.flows),
        duration_delta_sec=target.duration_sec - baseline.duration_sec,
        new_endpoints=tuple(sorted(targ_eps - base_eps)),
        removed_endpoints=tuple(sorted(base_eps - targ_eps)),
        new_ja3=tuple(sorted(targ_ja3 - base_ja3)),
        new_ja4=tuple(sorted(targ_ja4 - base_ja4)),
        new_snis=tuple(sorted(targ_snis - base_snis)),
        new_dns_domains=tuple(sorted(targ_dns - base_dns)),
        protocol_deltas=proto_deltas,
        rtt_p50_baseline_ms=baseline.tcp_summary.get("rtt_p50_ms"),
        rtt_p50_target_ms=target.tcp_summary.get("rtt_p50_ms"),
        rtt_p95_baseline_ms=baseline.tcp_summary.get("rtt_p95_ms"),
        rtt_p95_target_ms=target.tcp_summary.get("rtt_p95_ms"),
        retrans_rate_baseline=float(baseline.tcp_summary.get("retransmission_rate", 0.0)),
        retrans_rate_target=float(target.tcp_summary.get("retransmission_rate", 0.0)),
        new_findings=new_findings,
        resolved_findings=resolved_findings,
    )
