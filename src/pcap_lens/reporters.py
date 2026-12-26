"""Terminal, JSON, SARIF 2.1.0, and interactive HTML5/SVG forensic reporters."""

from __future__ import annotations

import html
import json
from typing import Any

from pcap_lens.models import AnalysisReport, DiffReport, Finding, FlowRecord, Severity

_ANSI = {
    "reset": "\033[0m",
    "bold": "\033[1m",
    "dim": "\033[2m",
    "red": "\033[31m",
    "yellow": "\033[33m",
    "green": "\033[32m",
    "cyan": "\033[36m",
    "magenta": "\033[35m",
}


def _c(text: str, color: str, enabled: bool) -> str:
    if not enabled:
        return text
    return f"{_ANSI.get(color, '')}{text}{_ANSI['reset']}"


def _sev_color(sev: Severity) -> str:
    return {
        Severity.CRITICAL: "red",
        Severity.HIGH: "red",
        Severity.MEDIUM: "yellow",
        Severity.LOW: "cyan",
        Severity.INFO: "dim",
    }[sev]


def _fmt_bytes(num: int | float) -> str:
    val = float(num)
    for unit in ("B", "KB", "MB", "GB"):
        if abs(val) < 1024.0:
            return f"{val:.1f} {unit}" if unit != "B" else f"{int(val)} B"
        val /= 1024.0
    return f"{val:.1f} TB"


def render_json(obj: AnalysisReport | DiffReport | dict[str, Any]) -> str:
    """Serialize report or dict to formatted JSON."""
    payload = obj if isinstance(obj, dict) else obj.to_dict()
    return json.dumps(payload, indent=2, ensure_ascii=False)


def render_sarif(report: AnalysisReport) -> str:
    """Render findings in SARIF 2.1.0 format."""
    rules_by_id: dict[str, dict[str, Any]] = {}
    results: list[dict[str, Any]] = []

    def _level(sev: Severity) -> str:
        if sev in (Severity.CRITICAL, Severity.HIGH):
            return "error"
        if sev == Severity.MEDIUM:
            return "warning"
        return "note"

    for f in report.findings:
        if f.rule_id not in rules_by_id:
            rules_by_id[f.rule_id] = {
                "id": f.rule_id,
                "name": f.title,
                "shortDescription": {"text": f.title},
                "fullDescription": {"text": f.description},
                "help": {"text": f.recommendation},
                "properties": {"category": f.category, "severity": f.severity.value},
            }
        loc: dict[str, Any] = {
            "physicalLocation": {
                "artifactLocation": {"uri": report.metadata.path},
            }
        }
        if f.packet_indices:
            loc["physicalLocation"]["region"] = {
                "startLine": f.packet_indices[0] + 1,
            }
        if f.flow_ids:
            loc["logicalLocations"] = [
                {"fullyQualifiedName": fid, "kind": "network-flow"}
                for fid in f.flow_ids[:5]
            ]

        results.append(
            {
                "ruleId": f.rule_id,
                "level": _level(f.severity),
                "message": {
                    "text": f"{f.title}: {f.description} Evidence: {'; '.join(f.evidence[:4])}"
                },
                "locations": [loc],
                "properties": {
                    "severity": f.severity.value,
                    "category": f.category,
                    "packet_indices": list(f.packet_indices),
                    "flow_ids": list(f.flow_ids),
                },
            }
        )

    sarif_doc = {
        "$schema": "https://raw.githubusercontent.com/oasis-tcs/sarif-spec/master/Schemata/sarif-schema-2.1.0.json",
        "version": "2.1.0",
        "runs": [
            {
                "tool": {
                    "driver": {
                        "name": "pcap-lens",
                        "version": "0.1.0",
                        "informationUri": "https://github.com/Andyt2666/pcap-lens",
                        "rules": list(rules_by_id.values()),
                    }
                },
                "results": results,
            }
        ],
    }
    return json.dumps(sarif_doc, indent=2, ensure_ascii=False)


def render_terminal(
    report: AnalysisReport,
    use_color: bool = True,
    findings_only: bool = False,
    min_severity: Severity = Severity.INFO,
) -> str:
    """Render concise forensic overview for terminal consumption."""
    lines: list[str] = []
    m = report.metadata
    lines.append(_c("═══ pcap-lens Capture Forensics ═══", "bold", use_color))
    lines.append(
        f"File: {m.path}  ({m.format_name.upper()} v{m.version}, {m.endianness}-endian, {m.precision})"
    )
    lines.append(
        f"Packets: {report.packet_count}  |  Captured: {_fmt_bytes(report.total_bytes)}  |  "
        f"Duration: {report.duration_sec:.3f}s  |  Flows: {len(report.flows)}"
    )

    if not findings_only:
        lines.append("")
        lines.append(_c("Protocol Breakdown:", "cyan", use_color))
        total_p = max(report.packet_count, 1)
        for proto, cnt in list(report.protocol_counts.items())[:10]:
            b = report.protocol_bytes.get(proto, 0)
            pct = (cnt / total_p) * 100.0
            lines.append(f"  {proto:<14} {cnt:>6} pkts ({pct:5.1f}%)  {_fmt_bytes(b)}")

        if report.tcp_summary.get("tcp_flows", 0) > 0:
            ts = report.tcp_summary
            lines.append("")
            lines.append(_c("TCP Health:", "cyan", use_color))
            lines.append(
                f"  Flows: {ts['tcp_flows']}  |  Retrans: {ts['retransmissions']} "
                f"({ts['retransmission_rate'] * 100:.2f}%)  |  OOO: {ts['out_of_order']}  |  "
                f"DupACK: {ts['duplicate_acks']}  |  ZeroWin: {ts['zero_window_events']}  |  "
                f"RTT p50/p95: {ts['rtt_p50_ms'] or '-'} / {ts['rtt_p95_ms'] or '-'} ms"
            )

        if report.top_talkers:
            lines.append("")
            lines.append(_c("Top Talkers:", "cyan", use_color))
            for t in report.top_talkers[:5]:
                tot = t.bytes_sent + t.bytes_recv
                lines.append(
                    f"  {t.ip:<20} TX {_fmt_bytes(t.bytes_sent):>10} / RX {_fmt_bytes(t.bytes_recv):>10} "
                    f"(Total {_fmt_bytes(tot)}, {t.unique_peers} peers)"
                )

    filtered = [f for f in report.findings if f.severity.rank >= min_severity.rank]
    lines.append("")
    lines.append(_c(f"Forensic Findings ({len(filtered)}):", "bold", use_color))
    if not filtered:
        lines.append("  " + _c("No findings matching severity threshold.", "green", use_color))
    else:
        for f in filtered:
            sev_badge = _c(f"[{f.severity.value}]", _sev_color(f.severity), use_color)
            lines.append(f"  {sev_badge} {f.rule_id} — {f.title}")
            lines.append(f"    {f.description}")
            if f.evidence:
                lines.append(f"    Evidence: {'; '.join(f.evidence[:4])}")
            lines.append(f"    Action:   {f.recommendation}")

    return "\n".join(lines)


def render_flows_terminal(flows: list[FlowRecord], use_color: bool = True, limit: int = 50) -> str:
    """Render bidirectional flow table."""
    lines = [_c(f"Flows ({len(flows)} total, showing {min(len(flows), limit)}):", "bold", use_color)]
    header = (
        f"{'Proto':<6} {'App':<7} {'Source':<22} {'Destination':<22} "
        f"{'Pkts':>6} {'Bytes':>10} {'RTT(ms)':>8} {'Retr':>5} {'State':<12} {'Info'}"
    )
    lines.append(_c(header, "cyan", use_color))
    for f in flows[:limit]:
        src = f"{f.src_ip}:{f.src_port}"
        dst = f"{f.dst_ip}:{f.dst_port}"
        rtt = f"{f.handshake_rtt_ms:.1f}" if f.handshake_rtt_ms is not None else "-"
        info = f.sni or (f.http_hosts[0] if f.http_hosts else (f.dns_queries[0] if f.dns_queries else ""))
        lines.append(
            f"{f.protocol:<6} {f.app_protocol:<7} {src:<22} {dst:<22} "
            f"{f.packets_total:>6} {_fmt_bytes(f.bytes_total):>10} {rtt:>8} {f.retransmissions:>5} "
            f"{f.tcp_state:<12} {info}"
        )
    return "\n".join(lines)


def render_dns_terminal(report: AnalysisReport, use_color: bool = True) -> str:
    """Render DNS telemetry and anomaly table."""
    ds = report.dns_summary
    lines = [
        _c("DNS Intelligence:", "bold", use_color),
        f"Messages: {ds.get('total_messages', 0)} (Queries={ds.get('queries', 0)}, "
        f"Responses={ds.get('responses', 0)}) | Unique QNAMEs: {ds.get('unique_qnames', 0)} | "
        f"Max Subdomain Entropy: {ds.get('max_entropy', 0.0):.2f}",
    ]
    if ds.get("rcodes"):
        lines.append("RCODEs: " + ", ".join(f"{k}={v}" for k, v in ds["rcodes"].items()))
    lines.append("")
    lines.append(_c(f"{'Pkt':>5} {'Dir':<4} {'QType':<6} {'RCODE':<9} {'Ent':>5} {'Len':>4} {'Query Name'}", "cyan", use_color))
    for m in report.dns_messages[:100]:
        qname = m.questions[0].qname if m.questions else "-"
        qtype = m.questions[0].qtype_name if m.questions else "-"
        d = "RESP" if m.is_response else "QRY"
        lines.append(
            f"{m.packet_index:>5} {d:<4} {qtype:<6} {m.rcode_name:<9} "
            f"{m.subdomain_entropy:>5.2f} {m.max_label_len:>4} {qname}"
        )
    return "\n".join(lines)


def render_tls_terminal(report: AnalysisReport, use_color: bool = True) -> str:
    """Render TLS handshake and JA3/JA4 table."""
    ts = report.tls_summary
    lines = [
        _c("TLS Fingerprints & Posture:", "bold", use_color),
        f"Handshakes: {ts.get('handshakes', 0)} | Unique JA3: {ts.get('unique_ja3', 0)} | "
        f"Unique JA4: {ts.get('unique_ja4', 0)} | SNIs: {ts.get('unique_snis', 0)}",
        "",
        _c(f"{'Pkt':>5} {'Type':<12} {'Ver':<8} {'Endpoint':<28} {'SNI':<24} {'JA4 / JA3S'}", "cyan", use_color),
    ]
    for h in report.tls_handshakes[:100]:
        fp = h.ja4 or h.ja3s or "-"
        ep = f"{h.src_ip}->{h.dst_ip}:{h.dst_port}"
        lines.append(
            f"{h.packet_index:>5} {h.handshake_type:<12} {h.negotiated_version:<8} "
            f"{ep:<28} {(h.sni or '-'):<24} {fp}"
        )
    return "\n".join(lines)


def render_diff_terminal(diff: DiffReport, use_color: bool = True) -> str:
    """Render cross-capture differential summary."""
    lines = [
        _c("═══ pcap-lens Capture Diff ═══", "bold", use_color),
        f"Baseline: {diff.baseline_path}",
        f"Target:   {diff.target_path}",
        f"Deltas:   Packets {diff.packet_delta:+d} | Bytes {diff.byte_delta:+d} | Flows {diff.flow_delta:+d}",
        f"TCP RTT p50: {diff.rtt_p50_baseline_ms} -> {diff.rtt_p50_target_ms} ms | "
        f"p95: {diff.rtt_p95_baseline_ms} -> {diff.rtt_p95_target_ms} ms",
        f"TCP Retransmission Rate: {diff.retrans_rate_baseline*100:.2f}% -> {diff.retrans_rate_target*100:.2f}%",
    ]
    if diff.new_endpoints:
        lines.append(_c(f"New Endpoints ({len(diff.new_endpoints)}): ", "yellow", use_color) + ", ".join(diff.new_endpoints[:12]))
    if diff.new_snis:
        lines.append(_c(f"New TLS SNIs ({len(diff.new_snis)}): ", "yellow", use_color) + ", ".join(diff.new_snis[:12]))
    if diff.new_ja4:
        lines.append(_c(f"New JA4 ({len(diff.new_ja4)}): ", "yellow", use_color) + ", ".join(diff.new_ja4[:8]))
    if diff.new_dns_domains:
        lines.append(_c(f"New DNS Domains ({len(diff.new_dns_domains)}): ", "cyan", use_color) + ", ".join(diff.new_dns_domains[:10]))
    if diff.new_findings:
        lines.append(_c(f"New Findings ({len(diff.new_findings)}):", "red", use_color))
        for f in diff.new_findings:
            lines.append(f"  + [{f.severity.value}] {f.rule_id}: {f.title}")
    if diff.resolved_findings:
        lines.append(_c(f"Resolved Findings ({len(diff.resolved_findings)}):", "green", use_color))
        for f in diff.resolved_findings:
            lines.append(f"  - [{f.severity.value}] {f.rule_id}: {f.title}")
    return "\n".join(lines)


def _svg_microburst_chart(report: AnalysisReport) -> str:
    buckets = report.microbursts
    if not buckets:
        return '<svg viewBox="0 0 800 160" class="chart"><text x="20" y="80" fill="#8b949e">No packet data</text></svg>'
    w, h = 800, 170
    pad_l, pad_r, pad_t, pad_b = 48, 16, 16, 26
    plot_w = w - pad_l - pad_r
    plot_h = h - pad_t - pad_b
    max_b = max((b.bytes for b in buckets), default=1) or 1
    bar_w = max(4.0, plot_w / len(buckets) - 2.0)

    bars: list[str] = []
    for i, b in enumerate(buckets):
        bh = max(2.0, (b.bytes / max_b) * plot_h)
        x = pad_l + i * (plot_w / len(buckets))
        y = pad_t + plot_h - bh
        color = "#f85149" if b.is_anomaly else "#58a6ff"
        tip = html.escape(f"Bucket #{b.bucket_index}: {b.packets} pkts, {b.bytes} B (z={b.z_score})")
        bars.append(
            f'<rect x="{x:.1f}" y="{y:.1f}" width="{bar_w:.1f}" height="{bh:.1f}" '
            f'rx="2" fill="{color}"><title>{tip}</title></rect>'
        )

    return (
        f'<svg viewBox="0 0 {w} {h}" class="chart" role="img" aria-label="Traffic Microburst Timeline">'
        f'<line x1="{pad_l}" y1="{pad_t + plot_h}" x2="{w - pad_r}" y2="{pad_t + plot_h}" stroke="#30363d"/>'
        f'<text x="4" y="{pad_t + 10}" fill="#8b949e" font-size="10">{html.escape(_fmt_bytes(max_b))}</text>'
        f'<text x="4" y="{pad_t + plot_h}" fill="#8b949e" font-size="10">0 B</text>'
        f'<text x="{pad_l}" y="{h - 6}" fill="#8b949e" font-size="10">t=0s</text>'
        f'<text x="{w - 64}" y="{h - 6}" fill="#8b949e" font-size="10">t={report.duration_sec:.2f}s</text>'
        + "".join(bars)
        + "</svg>"
    )


def render_html(report: AnalysisReport) -> str:
    """Render a self-contained interactive HTML5/SVG forensic dashboard."""
    esc = html.escape
    meta = report.metadata
    sev_counts = {s.value: sum(1 for f in report.findings if f.severity == s) for s in Severity}

    proto_colors = ["#58a6ff", "#3fb950", "#d29922", "#a371f7", "#f78166", "#79c0ff", "#8b949e"]
    total_p = max(report.packet_count, 1)
    proto_segs = []
    proto_legend = []
    for idx, (proto, cnt) in enumerate(list(report.protocol_counts.items())[:7]):
        col = proto_colors[idx % len(proto_colors)]
        pct = (cnt / total_p) * 100.0
        proto_segs.append(
            f'<div style="width:{pct:.2f}%;background:{col}" title="{esc(proto)}: {cnt} pkts ({pct:.1f}%)"></div>'
        )
        proto_legend.append(
            f'<span class="leg"><i style="background:{col}"></i>{esc(proto)} ({cnt})</span>'
        )

    finding_cards = []
    for f in report.findings:
        ev_html = "".join(f"<li><code>{esc(e)}</code></li>" for e in f.evidence[:8])
        finding_cards.append(
            f'<div class="finding sev-{f.severity.value}">'
            f'<div class="f-head"><span class="badge b-{f.severity.value}">{esc(f.severity.value)}</span>'
            f'<strong>{esc(f.rule_id)}</strong> · {esc(f.title)}</div>'
            f'<p>{esc(f.description)}</p>'
            f'{"<ul>" + ev_html + "</ul>" if ev_html else ""}'
            f'<div class="f-rec"><strong>Recommendation:</strong> {esc(f.recommendation)}</div>'
            f"</div>"
        )
    if not finding_cards:
        finding_cards.append('<div class="empty">No security or performance anomalies detected.</div>')

    flow_rows = []
    for f in report.flows[:200]:
        rtt = f"{f.handshake_rtt_ms:.2f}" if f.handshake_rtt_ms is not None else "-"
        info = f.sni or (f.http_hosts[0] if f.http_hosts else (f.dns_queries[0] if f.dns_queries else ""))
        flow_rows.append(
            f"<tr><td>{esc(f.protocol)}</td><td>{esc(f.app_protocol)}</td>"
            f"<td><code>{esc(f.src_ip)}:{f.src_port}</code></td>"
            f"<td><code>{esc(f.dst_ip)}:{f.dst_port}</code></td>"
            f"<td>{f.packets_total}</td><td>{esc(_fmt_bytes(f.bytes_total))}</td>"
            f"<td>{rtt}</td><td>{f.retransmissions}</td><td>{esc(f.tcp_state)}</td>"
            f"<td>{esc(info)}</td></tr>"
        )

    tls_rows = []
    for t in report.tls_handshakes[:100]:
        tls_rows.append(
            f"<tr><td>{t.packet_index}</td><td>{esc(t.handshake_type)}</td>"
            f"<td>{esc(t.negotiated_version)}</td><td>{esc(t.sni or '-')}</td>"
            f"<td><code>{esc(t.ja3 or t.ja3s or '-')}</code></td>"
            f"<td><code>{esc(t.ja4 or '-')}</code></td>"
            f"<td>{esc(', '.join(t.weak_ciphers) or 'OK')}</td></tr>"
        )

    dns_rows = []
    for m in report.dns_messages[:100]:
        qn = m.questions[0].qname if m.questions else "-"
        qt = m.questions[0].qtype_name if m.questions else "-"
        dns_rows.append(
            f"<tr><td>{m.packet_index}</td><td>{'RESP' if m.is_response else 'QRY'}</td>"
            f"<td>{esc(qt)}</td><td>{esc(m.rcode_name)}</td>"
            f"<td>{m.subdomain_entropy:.2f}</td><td>{m.max_label_len}</td>"
            f"<td><code>{esc(qn)}</code></td></tr>"
        )

    return f"""<!DOCTYPE html>
<html lang="en">
<head>
<meta charset="utf-8">
<meta name="viewport" content="width=device-width,initial-scale=1">
<title>pcap-lens Forensic Report — {esc(meta.path)}</title>
<style>
:root{{--bg:#0d1117;--panel:#161b22;--border:#30363d;--fg:#e6edf3;--muted:#8b949e;--accent:#58a6ff;--crit:#f85149;--high:#ff7b72;--med:#d29922;--low:#58a6ff}}
*{{box-sizing:border-box}}body{{margin:0;background:var(--bg);color:var(--fg);font:14px/1.5 -apple-system,BlinkMacSystemFont,"Segoe UI",Roboto,sans-serif;padding:24px}}
.wrap{{max-width:1280px;margin:0 auto}}
h1,h2{{margin:0 0 12px;font-weight:600}}h1{{font-size:22px}}h2{{font-size:16px;color:var(--accent);margin-top:24px}}
.sub{{color:var(--muted);margin-bottom:20px;font-size:13px}}
.grid{{display:grid;grid-template-columns:repeat(auto-fit,minmax(170px,1fr));gap:12px;margin-bottom:20px}}
.card{{background:var(--panel);border:1px solid var(--border);border-radius:8px;padding:14px}}
.card .k{{color:var(--muted);font-size:12px;text-transform:uppercase}}.card .v{{font-size:22px;font-weight:700;margin-top:4px}}
.bar{{display:flex;height:14px;border-radius:7px;overflow:hidden;background:#21262d;margin:8px 0}}
.legend{{display:flex;flex-wrap:wrap;gap:14px;font-size:12px;color:var(--muted)}}
.leg i{{display:inline-block;width:10px;height:10px;border-radius:2px;margin-right:5px}}
.chart{{width:100%;height:auto;background:var(--panel);border:1px solid var(--border);border-radius:8px;padding:8px}}
.finding{{background:var(--panel);border:1px solid var(--border);border-left:4px solid var(--accent);border-radius:6px;padding:12px 14px;margin-bottom:10px}}
.sev-CRITICAL{{border-left-color:var(--crit)}}.sev-HIGH{{border-left-color:var(--high)}}.sev-MEDIUM{{border-left-color:var(--med)}}
.f-head{{display:flex;align-items:center;gap:8px;flex-wrap:wrap}}.badge{{padding:2px 7px;border-radius:4px;font-size:11px;font-weight:700}}
.b-CRITICAL{{background:#f8514928;color:var(--crit)}}.b-HIGH{{background:#ff7b7228;color:var(--high)}}.b-MEDIUM{{background:#d2992228;color:var(--med)}}.b-LOW{{background:#58a6ff28;color:var(--low)}}.b-INFO{{background:#8b949e28;color:var(--muted)}}
.f-rec{{font-size:12px;color:var(--muted);margin-top:6px}}ul{{margin:6px 0;padding-left:20px}}
input.search{{width:100%;max-width:360px;padding:8px 10px;border-radius:6px;border:1px solid var(--border);background:var(--panel);color:var(--fg);margin-bottom:10px}}
table{{width:100%;border-collapse:collapse;background:var(--panel);border:1px solid var(--border);border-radius:8px;overflow:hidden;font-size:12px}}
th,td{{padding:8px 10px;border-bottom:1px solid var(--border);text-align:left}}th{{background:#1c2128;color:var(--muted);font-weight:600}}
code{{font-family:ui-monospace,SFMono-Regular,Consolas,monospace;font-size:12px}}
.empty{{color:#3fb950;padding:12px;background:var(--panel);border:1px solid var(--border);border-radius:6px}}
</style>
</head>
<body>
<div class="wrap">
  <h1>pcap-lens Forensic Dashboard</h1>
  <div class="sub">{esc(meta.path)} · {esc(meta.format_name.upper())} v{esc(meta.version)} · {esc(meta.endianness)}-endian · {esc(meta.precision)}</div>

  <div class="grid">
    <div class="card"><div class="k">Packets</div><div class="v">{report.packet_count}</div></div>
    <div class="card"><div class="k">Captured Bytes</div><div class="v">{esc(_fmt_bytes(report.total_bytes))}</div></div>
    <div class="card"><div class="k">Duration</div><div class="v">{report.duration_sec:.3f}s</div></div>
    <div class="card"><div class="k">Flows</div><div class="v">{len(report.flows)}</div></div>
    <div class="card"><div class="k">Critical / High</div><div class="v" style="color:var(--crit)">{sev_counts['CRITICAL']} / {sev_counts['HIGH']}</div></div>
    <div class="card"><div class="k">TCP Retrans</div><div class="v">{report.tcp_summary.get('retransmissions', 0)}</div></div>
  </div>

  <h2>Protocol Hierarchy</h2>
  <div class="card">
    <div class="bar">{"".join(proto_segs)}</div>
    <div class="legend">{"".join(proto_legend)}</div>
  </div>

  <h2>Traffic Microburst Timeline (Red = MAD Anomaly)</h2>
  {_svg_microburst_chart(report)}

  <h2>Forensic Findings ({len(report.findings)})</h2>
  {"".join(finding_cards)}

  <h2>Bidirectional Flows ({len(report.flows)})</h2>
  <input class="search" type="search" id="flowFilter" placeholder="Filter flows by IP, port, SNI, protocol...">
  <table id="flowTable">
    <thead><tr><th>Proto</th><th>App</th><th>Source</th><th>Destination</th><th>Pkts</th><th>Bytes</th><th>RTT(ms)</th><th>Retr</th><th>State</th><th>Info</th></tr></thead>
    <tbody>{"".join(flow_rows)}</tbody>
  </table>

  <h2>TLS Fingerprints ({len(report.tls_handshakes)})</h2>
  <table>
    <thead><tr><th>Pkt</th><th>Type</th><th>Version</th><th>SNI</th><th>JA3 / JA3S</th><th>JA4</th><th>Cipher Audit</th></tr></thead>
    <tbody>{"".join(tls_rows) or '<tr><td colspan="7">No TLS handshakes</td></tr>'}</tbody>
  </table>

  <h2>DNS Telemetry ({len(report.dns_messages)})</h2>
  <table>
    <thead><tr><th>Pkt</th><th>Dir</th><th>QType</th><th>RCODE</th><th>Entropy</th><th>MaxLabel</th><th>Query Name</th></tr></thead>
    <tbody>{"".join(dns_rows) or '<tr><td colspan="7">No DNS messages</td></tr>'}</tbody>
  </table>
</div>
<script>
const inp = document.getElementById('flowFilter');
inp.addEventListener('input', () => {{
  const q = inp.value.toLowerCase();
  for (const row of document.querySelectorAll('#flowTable tbody tr')) {{
    row.style.display = row.textContent.toLowerCase().includes(q) ? '' : 'none';
  }}
}});
</script>
</body>
</html>"""
