"""Core immutable and structured data models for pcap-lens."""

from __future__ import annotations

from dataclasses import asdict, dataclass, field
from enum import Enum
from typing import Any


class Severity(str, Enum):
    """Finding severity aligned with SARIF & security auditing."""

    CRITICAL = "CRITICAL"
    HIGH = "HIGH"
    MEDIUM = "MEDIUM"
    LOW = "LOW"
    INFO = "INFO"

    @property
    def rank(self) -> int:
        return {
            Severity.CRITICAL: 4,
            Severity.HIGH: 3,
            Severity.MEDIUM: 2,
            Severity.LOW: 1,
            Severity.INFO: 0,
        }[self]


@dataclass(frozen=True)
class LinkLayerInfo:
    """Decoded Layer 2 framing."""

    link_type: int
    protocol: str
    src_mac: str | None = None
    dst_mac: str | None = None
    ethertype: int | None = None
    vlan_ids: tuple[int, ...] = ()
    payload_offset: int = 0


@dataclass(frozen=True)
class ArpInfo:
    """Decoded ARP packet."""

    opcode: int
    opcode_name: str
    sender_mac: str
    sender_ip: str
    target_mac: str
    target_ip: str
    is_gratuitous: bool = False


@dataclass(frozen=True)
class NetworkLayerInfo:
    """Decoded Layer 3 IPv4/IPv6/ARP metadata."""

    version: int | None
    protocol: str
    src_ip: str | None = None
    dst_ip: str | None = None
    ip_proto: int | None = None
    ttl: int | None = None
    total_length: int | None = None
    identification: int | None = None
    flags: str = ""
    fragment_offset: int = 0
    is_fragment: bool = False
    dscp: int = 0
    ecn: int = 0
    checksum_valid: bool | None = None
    options_len: int = 0
    ext_headers: tuple[str, ...] = ()
    arp: ArpInfo | None = None
    payload_offset: int = 0
    payload_length: int = 0


@dataclass(frozen=True)
class TransportLayerInfo:
    """Decoded Layer 4 TCP/UDP/ICMP metadata."""

    protocol: str
    src_port: int | None = None
    dst_port: int | None = None
    seq: int | None = None
    ack: int | None = None
    tcp_flags: int = 0
    tcp_flag_names: tuple[str, ...] = ()
    window_size: int | None = None
    mss: int | None = None
    window_scale: int | None = None
    sack_permitted: bool = False
    ts_val: int | None = None
    ts_ecr: int | None = None
    checksum_valid: bool | None = None
    icmp_type: int | None = None
    icmp_code: int | None = None
    icmp_name: str | None = None
    payload_offset: int = 0
    payload_length: int = 0


@dataclass(frozen=True)
class DnsQuestion:
    """DNS question section entry."""

    qname: str
    qtype: int
    qtype_name: str
    qclass: int


@dataclass(frozen=True)
class DnsResourceRecord:
    """DNS answer/authority/additional record."""

    name: str
    rtype: int
    rtype_name: str
    rclass: int
    ttl: int
    rdata_summary: str


@dataclass(frozen=True)
class DnsMessage:
    """Decoded DNS message."""

    packet_index: int
    timestamp: float
    tx_id: int
    is_response: bool
    opcode: int
    rcode: int
    rcode_name: str
    flags: tuple[str, ...]
    questions: tuple[DnsQuestion, ...] = ()
    answers: tuple[DnsResourceRecord, ...] = ()
    authorities: tuple[DnsResourceRecord, ...] = ()
    additionals: tuple[DnsResourceRecord, ...] = ()
    wire_size: int = 0
    max_label_len: int = 0
    subdomain_entropy: float = 0.0
    parse_error: str | None = None


@dataclass(frozen=True)
class TlsHandshakeInfo:
    """Decoded TLS ClientHello / ServerHello handshake and fingerprints."""

    packet_index: int
    timestamp: float
    flow_id: str
    src_ip: str
    dst_ip: str
    src_port: int
    dst_port: int
    handshake_type: str  # "ClientHello" | "ServerHello"
    record_version: str
    handshake_version: str
    negotiated_version: str
    sni: str | None = None
    alpn: tuple[str, ...] = ()
    ciphers: tuple[int, ...] = ()
    cipher_names: tuple[str, ...] = ()
    extensions: tuple[int, ...] = ()
    supported_groups: tuple[int, ...] = ()
    ec_point_formats: tuple[int, ...] = ()
    signature_algorithms: tuple[int, ...] = ()
    ja3: str | None = None
    ja3_string: str | None = None
    ja3s: str | None = None
    ja3s_string: str | None = None
    ja4: str | None = None
    weak_ciphers: tuple[str, ...] = ()
    is_deprecated_version: bool = False


@dataclass(frozen=True)
class HttpTransaction:
    """Parsed HTTP/1.x request or response from reassembled TCP stream."""

    flow_id: str
    direction: str  # "c2s" | "s2c"
    kind: str  # "request" | "response"
    start_packet: int
    timestamp: float
    method: str | None = None
    target: str | None = None
    status_code: int | None = None
    reason: str | None = None
    version: str = "HTTP/1.1"
    host: str | None = None
    user_agent: str | None = None
    content_type: str | None = None
    content_length: int | None = None
    headers: dict[str, str] = field(default_factory=dict)
    credential_leaks: tuple[str, ...] = ()


@dataclass(frozen=True)
class RawPacket:
    """Raw frame read from a PCAP or PCAPNG stream."""

    index: int
    timestamp: float
    incl_len: int
    orig_len: int
    link_type: int
    data: bytes
    interface_id: int = 0


@dataclass(frozen=True)
class PacketRecord:
    """Fully dissected packet record."""

    index: int
    timestamp: float
    incl_len: int
    orig_len: int
    link_type: int
    link: LinkLayerInfo
    network: NetworkLayerInfo | None = None
    transport: TransportLayerInfo | None = None
    app_protocol: str = "UNKNOWN"
    flow_id: str | None = None
    payload: bytes = b""
    dns: DnsMessage | None = None
    tls: TlsHandshakeInfo | None = None
    dissect_warnings: tuple[str, ...] = ()


@dataclass(frozen=True)
class InterfaceInfo:
    """PCAP/PCAPNG capture interface metadata."""

    interface_id: int
    link_type: int
    link_name: str
    snaplen: int
    ts_resolution_sec: float
    name: str | None = None
    description: str | None = None
    os: str | None = None
    packet_count: int = 0
    dropped_count: int | None = None


@dataclass(frozen=True)
class CaptureMetadata:
    """Capture-level metadata for PCAP or PCAPNG."""

    path: str
    format_name: str  # "pcap" | "pcapng"
    endianness: str
    precision: str  # "microsecond" | "nanosecond" | "custom"
    version: str
    snaplen: int
    interfaces: tuple[InterfaceInfo, ...] = ()
    section_os: str | None = None
    section_hardware: str | None = None
    section_userappl: str | None = None
    name_resolutions: dict[str, str] = field(default_factory=dict)
    warnings: tuple[str, ...] = ()


@dataclass
class FlowRecord:
    """Aggregated bidirectional 5-tuple network flow."""

    flow_id: str
    protocol: str
    src_ip: str
    src_port: int
    dst_ip: str
    dst_port: int
    app_protocol: str = "UNKNOWN"
    start_time: float = 0.0
    end_time: float = 0.0
    packets_total: int = 0
    packets_c2s: int = 0
    packets_s2c: int = 0
    bytes_total: int = 0
    bytes_c2s: int = 0
    bytes_s2c: int = 0
    tcp_state: str = "N/A"
    syn_seen: bool = False
    syn_ack_seen: bool = False
    ack_seen: bool = False
    fin_seen: bool = False
    rst_seen: bool = False
    handshake_rtt_ms: float | None = None
    retransmissions: int = 0
    out_of_order: int = 0
    duplicate_acks: int = 0
    zero_window_events: int = 0
    min_window: int | None = None
    max_window: int | None = None
    sni: str | None = None
    ja3: str | None = None
    ja4: str | None = None
    http_hosts: list[str] = field(default_factory=list)
    dns_queries: list[str] = field(default_factory=list)
    packet_indices: list[int] = field(default_factory=list)
    reassembled_c2s: bytes = field(default=b"", repr=False)
    reassembled_s2c: bytes = field(default=b"", repr=False)

    @property
    def duration_ms(self) -> float:
        return max(0.0, (self.end_time - self.start_time) * 1000.0)

    def to_summary_dict(self) -> dict[str, Any]:
        return {
            "flow_id": self.flow_id,
            "protocol": self.protocol,
            "src_ip": self.src_ip,
            "src_port": self.src_port,
            "dst_ip": self.dst_ip,
            "dst_port": self.dst_port,
            "app_protocol": self.app_protocol,
            "duration_ms": round(self.duration_ms, 3),
            "packets_total": self.packets_total,
            "packets_c2s": self.packets_c2s,
            "packets_s2c": self.packets_s2c,
            "bytes_total": self.bytes_total,
            "bytes_c2s": self.bytes_c2s,
            "bytes_s2c": self.bytes_s2c,
            "tcp_state": self.tcp_state,
            "handshake_rtt_ms": (
                round(self.handshake_rtt_ms, 3)
                if self.handshake_rtt_ms is not None
                else None
            ),
            "retransmissions": self.retransmissions,
            "out_of_order": self.out_of_order,
            "duplicate_acks": self.duplicate_acks,
            "zero_window_events": self.zero_window_events,
            "sni": self.sni,
            "ja3": self.ja3,
            "ja4": self.ja4,
            "http_hosts": self.http_hosts,
            "dns_queries": self.dns_queries,
        }


@dataclass(frozen=True)
class Finding:
    """Forensic, performance, or security finding."""

    rule_id: str
    title: str
    severity: Severity
    category: str
    description: str
    recommendation: str
    evidence: tuple[str, ...] = ()
    packet_indices: tuple[int, ...] = ()
    flow_ids: tuple[str, ...] = ()
    reference: str | None = None

    def to_dict(self) -> dict[str, Any]:
        data = asdict(self)
        data["severity"] = self.severity.value
        return data


@dataclass(frozen=True)
class MicroburstBucket:
    """Time-bucketed traffic telemetry for burst/anomaly charts."""

    bucket_index: int
    start_time: float
    end_time: float
    packets: int
    bytes: int
    pps: float
    bps: float
    is_anomaly: bool = False
    z_score: float = 0.0


@dataclass(frozen=True)
class TalkerStat:
    """Per-IP traffic summary."""

    ip: str
    packets_sent: int
    packets_recv: int
    bytes_sent: int
    bytes_recv: int
    unique_peers: int


@dataclass
class AnalysisReport:
    """Complete forensic analysis output for a capture."""

    metadata: CaptureMetadata
    packet_count: int
    total_bytes: int
    wire_bytes: int
    start_time: float
    end_time: float
    duration_sec: float
    protocol_counts: dict[str, int]
    protocol_bytes: dict[str, int]
    top_talkers: list[TalkerStat]
    flows: list[FlowRecord]
    dns_messages: list[DnsMessage]
    tls_handshakes: list[TlsHandshakeInfo]
    http_transactions: list[HttpTransaction]
    microbursts: list[MicroburstBucket]
    findings: list[Finding]
    tcp_summary: dict[str, Any] = field(default_factory=dict)
    dns_summary: dict[str, Any] = field(default_factory=dict)
    tls_summary: dict[str, Any] = field(default_factory=dict)

    def to_dict(self) -> dict[str, Any]:
        return {
            "metadata": asdict(self.metadata),
            "summary": {
                "packet_count": self.packet_count,
                "total_bytes": self.total_bytes,
                "wire_bytes": self.wire_bytes,
                "start_time": self.start_time,
                "end_time": self.end_time,
                "duration_sec": round(self.duration_sec, 6),
                "flow_count": len(self.flows),
                "dns_count": len(self.dns_messages),
                "tls_handshake_count": len(self.tls_handshakes),
                "http_transaction_count": len(self.http_transactions),
                "finding_counts": {
                    sev.value: sum(1 for f in self.findings if f.severity == sev)
                    for sev in Severity
                },
            },
            "protocol_counts": self.protocol_counts,
            "protocol_bytes": self.protocol_bytes,
            "tcp_summary": self.tcp_summary,
            "dns_summary": self.dns_summary,
            "tls_summary": self.tls_summary,
            "top_talkers": [asdict(t) for t in self.top_talkers],
            "flows": [f.to_summary_dict() for f in self.flows],
            "tls_handshakes": [asdict(t) for t in self.tls_handshakes],
            "http_transactions": [asdict(h) for h in self.http_transactions],
            "microbursts": [asdict(m) for m in self.microbursts],
            "findings": [f.to_dict() for f in self.findings],
        }


@dataclass(frozen=True)
class DiffReport:
    """Differential comparison between a baseline and target capture."""

    baseline_path: str
    target_path: str
    packet_delta: int
    byte_delta: int
    flow_delta: int
    duration_delta_sec: float
    new_endpoints: tuple[str, ...]
    removed_endpoints: tuple[str, ...]
    new_ja3: tuple[str, ...]
    new_ja4: tuple[str, ...]
    new_snis: tuple[str, ...]
    new_dns_domains: tuple[str, ...]
    protocol_deltas: dict[str, int]
    rtt_p50_baseline_ms: float | None
    rtt_p50_target_ms: float | None
    rtt_p95_baseline_ms: float | None
    rtt_p95_target_ms: float | None
    retrans_rate_baseline: float
    retrans_rate_target: float
    new_findings: tuple[Finding, ...]
    resolved_findings: tuple[Finding, ...]

    def to_dict(self) -> dict[str, Any]:
        return {
            "baseline_path": self.baseline_path,
            "target_path": self.target_path,
            "packet_delta": self.packet_delta,
            "byte_delta": self.byte_delta,
            "flow_delta": self.flow_delta,
            "duration_delta_sec": round(self.duration_delta_sec, 6),
            "new_endpoints": list(self.new_endpoints),
            "removed_endpoints": list(self.removed_endpoints),
            "new_ja3": list(self.new_ja3),
            "new_ja4": list(self.new_ja4),
            "new_snis": list(self.new_snis),
            "new_dns_domains": list(self.new_dns_domains),
            "protocol_deltas": self.protocol_deltas,
            "rtt_p50_baseline_ms": self.rtt_p50_baseline_ms,
            "rtt_p50_target_ms": self.rtt_p50_target_ms,
            "rtt_p95_baseline_ms": self.rtt_p95_baseline_ms,
            "rtt_p95_target_ms": self.rtt_p95_target_ms,
            "retrans_rate_baseline": round(self.retrans_rate_baseline, 6),
            "retrans_rate_target": round(self.retrans_rate_target, 6),
            "new_findings": [f.to_dict() for f in self.new_findings],
            "resolved_findings": [f.to_dict() for f in self.resolved_findings],
        }
