"""Command-line interface for pcap-lens."""

from __future__ import annotations

import argparse
import sys
from pathlib import Path

from pcap_lens.analytics import analyze_capture
from pcap_lens.diff import diff_reports
from pcap_lens.models import Severity
from pcap_lens.reporters import (
    render_diff_terminal,
    render_dns_terminal,
    render_flows_terminal,
    render_html,
    render_json,
    render_sarif,
    render_terminal,
    render_tls_terminal,
)
from pcap_lens.writer import generate_demo_capture


def _write_or_print(content: str, out_path: str | None) -> None:
    if out_path:
        dest = Path(out_path)
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_text(content, encoding="utf-8")
        print(f"Wrote output to {dest}")
    else:
        print(content)


def build_parser() -> argparse.ArgumentParser:
    parser = argparse.ArgumentParser(
        prog="pcap-lens",
        description="Zero-dependency PCAP/PCAPNG binary forensic dissector, TCP/TLS/DNS analyzer, and SARIF/HTML reporter.",
    )
    sub = parser.add_subparsers(dest="command", required=True)

    # inspect
    p_ins = sub.add_parser("inspect", help="Full forensic inspection of a capture file")
    p_ins.add_argument("file", help="Path to .pcap, .pcapng, .pcap.gz, or .pcapng.gz")
    p_ins.add_argument("--format", choices=("terminal", "json", "sarif", "html"), default="terminal")
    p_ins.add_argument("--out", help="Optional output file path")
    p_ins.add_argument("--max-packets", type=int, default=None, help="Limit number of packets analyzed")
    p_ins.add_argument("--no-color", action="store_true", help="Disable ANSI colors")

    # flows
    p_fl = sub.add_parser("flows", help="List and filter bidirectional network flows")
    p_fl.add_argument("file", help="Capture file path")
    p_fl.add_argument("--proto", help="Filter by transport or app protocol (e.g. TCP, UDP, TLS, DNS, HTTP)")
    p_fl.add_argument("--ip", help="Filter flows involving this IP address")
    p_fl.add_argument("--port", type=int, help="Filter flows involving this port")
    p_fl.add_argument("--limit", type=int, default=50, help="Max flows to display")
    p_fl.add_argument("--format", choices=("terminal", "json"), default="terminal")
    p_fl.add_argument("--no-color", action="store_true")

    # audit
    p_au = sub.add_parser("audit", help="Run security & performance audit checks")
    p_au.add_argument("file", help="Capture file path")
    p_au.add_argument("--min-severity", choices=[s.value for s in Severity], default="INFO")
    p_au.add_argument(
        "--fail-on",
        choices=[s.value for s in Severity],
        default=None,
        help="Exit non-zero (code 2) if any finding meets or exceeds this severity",
    )
    p_au.add_argument("--format", choices=("terminal", "json", "sarif", "html"), default="terminal")
    p_au.add_argument("--out", help="Optional output file path")
    p_au.add_argument("--no-color", action="store_true")

    # dns
    p_dns = sub.add_parser("dns", help="Inspect DNS queries, responses, entropy, and tunneling signals")
    p_dns.add_argument("file", help="Capture file path")
    p_dns.add_argument("--format", choices=("terminal", "json"), default="terminal")
    p_dns.add_argument("--no-color", action="store_true")

    # tls
    p_tls = sub.add_parser("tls", help="Inspect TLS handshakes, SNI, ALPN, and JA3/JA3S/JA4 fingerprints")
    p_tls.add_argument("file", help="Capture file path")
    p_tls.add_argument("--format", choices=("terminal", "json"), default="terminal")
    p_tls.add_argument("--no-color", action="store_true")

    # diff
    p_df = sub.add_parser("diff", help="Compare baseline and target capture files")
    p_df.add_argument("baseline", help="Baseline capture path")
    p_df.add_argument("target", help="Target/incident capture path")
    p_df.add_argument("--format", choices=("terminal", "json"), default="terminal")
    p_df.add_argument("--no-color", action="store_true")

    # demo
    p_dm = sub.add_parser("demo", help="Generate a realistic multi-scenario demo capture file")
    p_dm.add_argument("output", help="Destination path (.pcap or .pcapng)")
    p_dm.add_argument("--pcapng", action="store_true", help="Write PCAPNG format instead of classic PCAP")

    return parser


def main(argv: list[str] | None = None) -> int:
    parser = build_parser()
    args = parser.parse_args(argv)
    use_color = sys.stdout.isatty() and not getattr(args, "no_color", False)

    if args.command == "demo":
        is_ng = args.pcapng or args.output.lower().endswith(".pcapng")
        dest = generate_demo_capture(args.output, pcapng=is_ng)
        print(f"Generated demo capture: {dest}")
        return 0

    if args.command == "diff":
        base_rep = analyze_capture(args.baseline)
        targ_rep = analyze_capture(args.target)
        d = diff_reports(base_rep, targ_rep)
        if args.format == "json":
            print(render_json(d))
        else:
            print(render_diff_terminal(d, use_color=use_color))
        return 0

    max_pkts = getattr(args, "max_packets", None)
    report = analyze_capture(args.file, max_packets=max_pkts)

    if args.command == "inspect":
        if args.format == "json":
            content = render_json(report)
        elif args.format == "sarif":
            content = render_sarif(report)
        elif args.format == "html":
            content = render_html(report)
        else:
            content = render_terminal(report, use_color=use_color)
        _write_or_print(content, args.out)
        return 0

    if args.command == "flows":
        flows = report.flows
        if args.proto:
            p = args.proto.upper()
            flows = [f for f in flows if f.protocol.upper() == p or f.app_protocol.upper() == p]
        if args.ip:
            flows = [f for f in flows if f.src_ip == args.ip or f.dst_ip == args.ip]
        if args.port is not None:
            flows = [f for f in flows if f.src_port == args.port or f.dst_port == args.port]
        if args.format == "json":
            print(render_json({"flows": [f.to_summary_dict() for f in flows[: args.limit]]}))
        else:
            print(render_flows_terminal(flows, use_color=use_color, limit=args.limit))
        return 0

    if args.command == "audit":
        min_sev = Severity(args.min_severity)
        if args.format == "json":
            filtered = [f.to_dict() for f in report.findings if f.severity.rank >= min_sev.rank]
            content = render_json({"file": report.metadata.path, "findings": filtered})
        elif args.format == "sarif":
            content = render_sarif(report)
        elif args.format == "html":
            content = render_html(report)
        else:
            content = render_terminal(
                report, use_color=use_color, findings_only=True, min_severity=min_sev
            )
        _write_or_print(content, args.out)
        if args.fail_on:
            thresh = Severity(args.fail_on)
            if any(f.severity.rank >= thresh.rank for f in report.findings):
                return 2
        return 0

    if args.command == "dns":
        if args.format == "json":
            print(render_json({"dns_summary": report.dns_summary, "messages": [m.__dict__ for m in report.dns_messages]}))
        else:
            print(render_dns_terminal(report, use_color=use_color))
        return 0

    if args.command == "tls":
        if args.format == "json":
            print(render_json({"tls_summary": report.tls_summary, "handshakes": [h.__dict__ for h in report.tls_handshakes]}))
        else:
            print(render_tls_terminal(report, use_color=use_color))
        return 0

    return 0
