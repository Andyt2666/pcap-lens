"""pcap-lens: Zero-dependency PCAP/PCAPNG binary forensic dissector and network analyzer."""

from pcap_lens.analytics import analyze_capture
from pcap_lens.diff import diff_reports
from pcap_lens.models import (
    AnalysisReport,
    CaptureMetadata,
    DiffReport,
    DnsMessage,
    Finding,
    FlowRecord,
    HttpTransaction,
    PacketRecord,
    Severity,
    TlsHandshakeInfo,
)
from pcap_lens.reader import iter_packets, read_capture

__version__ = "0.1.0"

__all__ = [
    "__version__",
    "AnalysisReport",
    "CaptureMetadata",
    "DiffReport",
    "DnsMessage",
    "Finding",
    "FlowRecord",
    "HttpTransaction",
    "PacketRecord",
    "Severity",
    "TlsHandshakeInfo",
    "analyze_capture",
    "diff_reports",
    "iter_packets",
    "read_capture",
]
