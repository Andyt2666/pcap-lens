"""End-to-end CLI tests for all pcap-lens subcommands."""

from __future__ import annotations

import json
from pathlib import Path

from pcap_lens.cli import main


def test_cli_end_to_end(tmp_path: Path, capsys: object) -> None:
    demo_ng = tmp_path / "demo.pcapng"
    rc = main(["demo", str(demo_ng)])
    assert rc == 0
    assert demo_ng.exists()

    # inspect -> html file
    html_out = tmp_path / "report.html"
    rc = main(["inspect", str(demo_ng), "--format", "html", "--out", str(html_out)])
    assert rc == 0
    assert html_out.exists()
    assert "pcap-lens Forensic Dashboard" in html_out.read_text(encoding="utf-8")

    # audit with --fail-on CRITICAL returns exit code 2
    sarif_out = tmp_path / "audit.sarif"
    rc = main([
        "audit",
        str(demo_ng),
        "--format",
        "sarif",
        "--out",
        str(sarif_out),
        "--fail-on",
        "CRITICAL",
    ])
    assert rc == 2
    sarif_data = json.loads(sarif_out.read_text(encoding="utf-8"))
    assert sarif_data["version"] == "2.1.0"

    # flows filter
    capsys.readouterr()  # type: ignore[attr-defined]
    rc = main(["flows", str(demo_ng), "--proto", "TLS", "--format", "json"])
    assert rc == 0
    captured = capsys.readouterr()  # type: ignore[attr-defined]
    flows_json = json.loads(captured.out)
    assert len(flows_json["flows"]) >= 1

    # dns & tls commands
    assert main(["dns", str(demo_ng), "--no-color"]) == 0
    assert main(["tls", str(demo_ng), "--no-color"]) == 0

    # diff command
    assert main(["diff", str(demo_ng), str(demo_ng), "--no-color"]) == 0
