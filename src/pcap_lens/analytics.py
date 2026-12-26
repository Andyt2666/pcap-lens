"""Forensic analytics engine: protocol breakdown, microburst MAD detector, and security audit rules."""

from __future__ import annotations

import statistics
from collections import Counter, defaultdict
from pathlib import Path

from pcap_lens.dissectors import dissect_packet
from pcap_lens.flows import build_flows
from pcap_lens.models import (
    AnalysisReport,
    DnsMessage,
    Finding,
    FlowRecord,
    HttpTransaction,
    MicroburstBucket,
    PacketRecord,
    Severity,
    TalkerStat,
    TlsHandshakeInfo,
)
from pcap_lens.reader import read_capture


def _percentile(sorted_vals: list[float], pct: float) -> float | None:
    if not sorted_vals:
        return None
    if len(sorted_vals) == 1:
        return round(sorted_vals[0], 3)
    k = (len(sorted_vals) - 1) * (pct / 100.0)
    f = int(k)
    c = min(f + 1, len(sorted_vals) - 1)
    if f == c:
        return round(sorted_vals[f], 3)
    return round(sorted_vals[f] + (sorted_vals[c] - sorted_vals[f]) * (k - f), 3)


def _compute_microbursts(
    packets: list[PacketRecord], num_buckets: int = 40
) -> list[MicroburstBucket]:
    if not packets:
        return []
    t_min = packets[0].timestamp
    t_max = packets[-1].timestamp
    span = t_max - t_min
    if span <= 1e-6:
        total_bytes = sum(p.incl_len for p in packets)
        return [
            MicroburstBucket(
                bucket_index=0,
                start_time=t_min,
                end_time=t_max,
                packets=len(packets),
                bytes=total_bytes,
                pps=float(len(packets)),
                bps=float(total_bytes * 8),
                is_anomaly=False,
                z_score=0.0,
            )
        ]

    eff_buckets = max(4, min(num_buckets, len(packets)))
    width = span / eff_buckets
    pkt_counts = [0] * eff_buckets
    byte_counts = [0] * eff_buckets

    for pkt in packets:
        idx = int((pkt.timestamp - t_min) / width)
        if idx >= eff_buckets:
            idx = eff_buckets - 1
        elif idx < 0:
            idx = 0
        pkt_counts[idx] += 1
        byte_counts[idx] += pkt.incl_len

    # Modified Z-score using Median Absolute Deviation (MAD)
    med = statistics.median(byte_counts)
    abs_devs = [abs(b - med) for b in byte_counts]
    mad = statistics.median(abs_devs)

    buckets: list[MicroburstBucket] = []
    for i in range(eff_buckets):
        b_start = t_min + i * width
        b_end = b_start + width
        if mad > 0:
            z = 0.6745 * (byte_counts[i] - med) / mad
        else:
            z = (byte_counts[i] - med) / max(med, 1.0) * 3.0 if byte_counts[i] > med else 0.0
        is_anom = z >= 3.5 and pkt_counts[i] >= 5 and byte_counts[i] > med * 2.5
        buckets.append(
            MicroburstBucket(
                bucket_index=i,
                start_time=b_start,
                end_time=b_end,
                packets=pkt_counts[i],
                bytes=byte_counts[i],
                pps=round(pkt_counts[i] / width, 2),
                bps=round((byte_counts[i] * 8) / width, 2),
                is_anomaly=is_anom,
                z_score=round(z, 2),
            )
        )
    return buckets


def _base_domain(qname: str) -> str:
    parts = [p for p in qname.lower().strip(".").split(".") if p]
    if len(parts) <= 2:
        return ".".join(parts)
    return ".".join(parts[-2:])


def _run_audit(
    packets: list[PacketRecord],
    flows: list[FlowRecord],
    dns_messages: list[DnsMessage],
    tls_handshakes: list[TlsHandshakeInfo],
    http_txs: list[HttpTransaction],
    microbursts: list[MicroburstBucket],
    dropped_interfaces: list[tuple[int, int]],
) -> list[Finding]:
    findings: list[Finding] = []

    # 1. ARP Spoofing / IP-MAC Conflicts
    ip_to_macs: dict[str, set[str]] = defaultdict(set)
    ip_to_pkts: dict[str, list[int]] = defaultdict(list)
    for pkt in packets:
        if pkt.network and pkt.network.arp:
            arp = pkt.network.arp
            if arp.sender_ip != "0.0.0.0":
                ip_to_macs[arp.sender_ip].add(arp.sender_mac)
                ip_to_pkts[arp.sender_ip].append(pkt.index)
    for ip, macs in sorted(ip_to_macs.items()):
        if len(macs) > 1:
            findings.append(
                Finding(
                    rule_id="PCAP-NET-001",
                    title=f"ARP spoofing / IP-MAC conflict for {ip}",
                    severity=Severity.CRITICAL,
                    category="network-security",
                    description=(
                        f"IP address {ip} was claimed by {len(macs)} distinct MAC addresses "
                        f"({', '.join(sorted(macs))}), indicating potential ARP poisoning or duplicate IP."
                    ),
                    recommendation="Verify switch port security (DAI / DHCP snooping) and isolate rogue MAC.",
                    evidence=tuple(f"{ip} -> {m}" for m in sorted(macs)),
                    packet_indices=tuple(ip_to_pkts[ip][:16]),
                    reference="MITRE ATT&CK T1557.002",
                )
            )

    # 2. Port Scan / Half-Open SYN Sweep
    half_open_targets: dict[str, set[tuple[str, int]]] = defaultdict(set)
    half_open_pkts: dict[str, list[int]] = defaultdict(list)
    for flow in flows:
        if flow.protocol == "TCP" and flow.syn_seen and not flow.syn_ack_seen:
            half_open_targets[flow.src_ip].add((flow.dst_ip, flow.dst_port))
            half_open_pkts[flow.src_ip].extend(flow.packet_indices[:3])
    for src_ip, targets in sorted(half_open_targets.items()):
        if len(targets) >= 10:
            sample = [f"{dip}:{dp}" for dip, dp in sorted(targets)[:8]]
            findings.append(
                Finding(
                    rule_id="PCAP-NET-002",
                    title=f"SYN port scan / sweep from {src_ip} ({len(targets)} targets/ports)",
                    severity=Severity.HIGH,
                    category="reconnaissance",
                    description=(
                        f"Host {src_ip} initiated {len(targets)} half-open TCP SYN probes "
                        "without completing handshakes, strongly matching a port scan or SYN flood."
                    ),
                    recommendation="Inspect host activity on source IP and enforce firewall rate-limiting.",
                    evidence=tuple(sample),
                    packet_indices=tuple(half_open_pkts[src_ip][:16]),
                    reference="MITRE ATT&CK T1046",
                )
            )

    # 3. Cleartext HTTP Credential / Token Leaks
    leak_txs = [tx for tx in http_txs if tx.credential_leaks]
    if leak_txs:
        evidence = []
        pkt_idxs = []
        fids = []
        for tx in leak_txs[:10]:
            target_desc = f"{tx.method} {tx.target}" if tx.method else f"HTTP {tx.status_code}"
            evidence.append(f"{tx.host or tx.flow_id} {target_desc}: {'; '.join(tx.credential_leaks)}")
            pkt_idxs.append(tx.start_packet)
            fids.append(tx.flow_id)
        findings.append(
            Finding(
                rule_id="PCAP-HTTP-001",
                title=f"Cleartext HTTP credential or token exposure ({len(leak_txs)} transactions)",
                severity=Severity.CRITICAL,
                category="cleartext-secrets",
                description=(
                    f"Detected {len(leak_txs)} unencrypted HTTP/1.x transactions containing Authorization "
                    "headers, API keys, sensitive query parameters, or cookies lacking the Secure flag."
                ),
                recommendation="Enforce HTTPS/TLS 1.2+ across all endpoints and rotate exposed tokens.",
                evidence=tuple(evidence),
                packet_indices=tuple(pkt_idxs),
                flow_ids=tuple(dict.fromkeys(fids)),
                reference="CWE-319",
            )
        )

    # 4. TLS Deprecated Versions & Weak Ciphers & Missing SNI
    dep_tls = [t for t in tls_handshakes if t.is_deprecated_version]
    if dep_tls:
        findings.append(
            Finding(
                rule_id="PCAP-TLS-001",
                title=f"Deprecated TLS/SSL protocol version ({len(dep_tls)} handshakes)",
                severity=Severity.HIGH,
                category="cryptography",
                description=(
                    "Observed TLS handshakes using deprecated SSLv3, TLS 1.0, or TLS 1.1, "
                    "which lack modern AEAD security and violate PCI-DSS / NIST guidelines."
                ),
                recommendation="Disable SSLv3/TLS 1.0/TLS 1.1 and mandate TLS 1.2 or TLS 1.3.",
                evidence=tuple(
                    f"{t.src_ip}->{t.dst_ip}:{t.dst_port} ({t.negotiated_version}, SNI={t.sni or 'none'})"
                    for t in dep_tls[:8]
                ),
                packet_indices=tuple(t.packet_index for t in dep_tls[:16]),
                flow_ids=tuple(dict.fromkeys(t.flow_id for t in dep_tls)),
                reference="RFC 8996",
            )
        )

    weak_tls = [t for t in tls_handshakes if t.weak_ciphers]
    if weak_tls:
        findings.append(
            Finding(
                rule_id="PCAP-TLS-002",
                title=f"Weak TLS cipher suites offered or negotiated ({len(weak_tls)} handshakes)",
                severity=Severity.HIGH,
                category="cryptography",
                description=(
                    "Observed weak or broken cipher suites (e.g. RC4, 3DES, NULL) in TLS ClientHello/ServerHello."
                ),
                recommendation="Restrict cipher suites to ECDHE-AEAD (AES-GCM / ChaCha20-Poly1305).",
                evidence=tuple(
                    f"{t.sni or t.dst_ip}: {', '.join(t.weak_ciphers[:3])}" for t in weak_tls[:8]
                ),
                packet_indices=tuple(t.packet_index for t in weak_tls[:16]),
                flow_ids=tuple(dict.fromkeys(t.flow_id for t in weak_tls)),
                reference="CWE-327",
            )
        )

    no_sni = [t for t in tls_handshakes if t.handshake_type == "ClientHello" and not t.sni]
    if no_sni:
        findings.append(
            Finding(
                rule_id="PCAP-TLS-003",
                title=f"TLS ClientHello without SNI extension ({len(no_sni)} handshakes)",
                severity=Severity.LOW,
                category="tls-telemetry",
                description=(
                    "ClientHello packets lacked a Server Name Indication (SNI) extension, which may "
                    "indicate direct-to-IP connections, legacy clients, or evasive C2 tooling."
                ),
                recommendation="Review destination IPs and JA3/JA4 fingerprints for unauthorized clients.",
                evidence=tuple(
                    f"{t.src_ip}->{t.dst_ip}:{t.dst_port} JA4={t.ja4}" for t in no_sni[:8]
                ),
                packet_indices=tuple(t.packet_index for t in no_sni[:16]),
                flow_ids=tuple(dict.fromkeys(t.flow_id for t in no_sni)),
            )
        )

    # 5. DNS Tunneling & NXDOMAIN Storm & Amplification
    suspicious_dns_by_domain: dict[str, list[DnsMessage]] = defaultdict(list)
    domain_subdomains: dict[str, set[str]] = defaultdict(set)
    for msg in dns_messages:
        if not msg.is_response and msg.questions:
            qname = msg.questions[0].qname
            base = _base_domain(qname)
            domain_subdomains[base].add(qname.lower())
            if msg.subdomain_entropy >= 3.4 or msg.max_label_len >= 35 or len(qname) >= 70:
                suspicious_dns_by_domain[base].append(msg)

    for base, msgs in sorted(suspicious_dns_by_domain.items()):
        uniq_subs = len(domain_subdomains[base])
        if len(msgs) >= 2 or uniq_subs >= 3:
            max_ent = max(m.subdomain_entropy for m in msgs)
            max_lbl = max(m.max_label_len for m in msgs)
            findings.append(
                Finding(
                    rule_id="PCAP-DNS-001",
                    title=f"Suspected DNS tunneling / exfiltration on {base}",
                    severity=Severity.HIGH,
                    category="exfiltration",
                    description=(
                        f"Observed {len(msgs)} high-entropy or oversized DNS queries under '{base}' "
                        f"({uniq_subs} unique FQDNs, max entropy={max_ent:.2f} bits/char, max label={max_lbl} chars)."
                    ),
                    recommendation="Block/sinkhole base domain and inspect originating endpoint for DNS C2/tunneling.",
                    evidence=tuple(m.questions[0].qname for m in msgs[:5] if m.questions),
                    packet_indices=tuple(m.packet_index for m in msgs[:16]),
                    reference="MITRE ATT&CK T1071.004",
                )
            )

    dns_responses = [m for m in dns_messages if m.is_response]
    nx_responses = [m for m in dns_responses if m.rcode == 3]
    if len(dns_responses) >= 4 and (len(nx_responses) / len(dns_responses)) >= 0.30:
        ratio = len(nx_responses) / len(dns_responses)
        findings.append(
            Finding(
                rule_id="PCAP-DNS-002",
                title=f"Elevated DNS NXDOMAIN rate ({len(nx_responses)}/{len(dns_responses)}, {ratio:.0%})",
                severity=Severity.MEDIUM,
                category="dns-anomaly",
                description=(
                    f"{ratio:.0%} of DNS responses returned NXDOMAIN, which can indicate DGA malware, "
                    "DNS tunneling state probing, or misconfigured service discovery."
                ),
                recommendation="Audit querying clients and verify failing domain names.",
                evidence=tuple(
                    m.questions[0].qname for m in nx_responses[:6] if m.questions
                ),
                packet_indices=tuple(m.packet_index for m in nx_responses[:16]),
            )
        )

    # DNS Amplification check (pair queries and responses by tx_id)
    query_sizes: dict[int, int] = {}
    amp_hits: list[tuple[int, float, int, int, str]] = []
    for m in dns_messages:
        if not m.is_response:
            query_sizes[m.tx_id] = m.wire_size
        elif m.tx_id in query_sizes and query_sizes[m.tx_id] > 0:
            qsize = query_sizes[m.tx_id]
            ratio = m.wire_size / qsize
            if ratio >= 6.0 and m.wire_size >= 300:
                qn = m.questions[0].qname if m.questions else "<unknown>"
                amp_hits.append((m.packet_index, ratio, qsize, m.wire_size, qn))
    if amp_hits:
        findings.append(
            Finding(
                rule_id="PCAP-DNS-003",
                title=f"High DNS amplification ratio detected ({len(amp_hits)} responses >= 6x)",
                severity=Severity.MEDIUM,
                category="dns-anomaly",
                description="DNS responses were significantly larger than their corresponding queries (>= 6x).",
                recommendation="Ensure open resolvers are restricted and RRL (Response Rate Limiting) is enabled.",
                evidence=tuple(
                    f"{qn}: {qs}B -> {rs}B ({r:.1f}x)" for _, r, qs, rs, qn in amp_hits[:6]
                ),
                packet_indices=tuple(p for p, *_ in amp_hits[:16]),
            )
        )

    # 6. TCP Pathology: Retransmissions, Zero Window, High RTT
    retrans_flows = [
        f for f in flows
        if f.protocol == "TCP"
        and (f.retransmissions >= 3 or (f.packets_total >= 4 and (f.retransmissions / f.packets_total) >= 0.05))
    ]
    if retrans_flows:
        findings.append(
            Finding(
                rule_id="PCAP-TCP-001",
                title=f"Elevated TCP retransmissions across {len(retrans_flows)} flow(s)",
                severity=Severity.MEDIUM,
                category="tcp-performance",
                description="One or more TCP flows exhibited >= 5% retransmissions or >= 3 duplicate segments.",
                recommendation="Check link packet loss, congestion, MTU/PMTUD blackholes, or bufferbloat.",
                evidence=tuple(
                    f"{f.flow_id}: {f.retransmissions} retrans / {f.packets_total} pkts"
                    for f in retrans_flows[:6]
                ),
                flow_ids=tuple(f.flow_id for f in retrans_flows[:16]),
            )
        )

    zw_flows = [f for f in flows if f.zero_window_events > 0]
    if zw_flows:
        findings.append(
            Finding(
                rule_id="PCAP-TCP-002",
                title=f"TCP Zero-Window receiver stalls in {len(zw_flows)} flow(s)",
                severity=Severity.MEDIUM,
                category="tcp-performance",
                description="Receiver advertised TCP window=0, halting sender transmission due to app read backpressure.",
                recommendation="Profile receiving application socket drain rate and receive buffer sizing.",
                evidence=tuple(
                    f"{f.flow_id}: {f.zero_window_events} zero-window event(s)" for f in zw_flows[:6]
                ),
                flow_ids=tuple(f.flow_id for f in zw_flows[:16]),
            )
        )

    high_rtt_flows = [f for f in flows if f.handshake_rtt_ms is not None and f.handshake_rtt_ms > 150.0]
    if high_rtt_flows:
        findings.append(
            Finding(
                rule_id="PCAP-TCP-003",
                title=f"High TCP handshake RTT (> 150 ms) in {len(high_rtt_flows)} flow(s)",
                severity=Severity.LOW,
                category="tcp-performance",
                description="Observed elevated SYN to SYN-ACK handshake latency exceeding 150 ms.",
                recommendation="Inspect WAN path latency, routing asymmetry, or SYN backlog queuing.",
                evidence=tuple(
                    f"{f.flow_id}: {f.handshake_rtt_ms:.1f} ms" for f in high_rtt_flows[:6]
                ),
                flow_ids=tuple(f.flow_id for f in high_rtt_flows[:16]),
            )
        )

    # 7. Microbursts
    anomalous_bursts = [b for b in microbursts if b.is_anomaly]
    if anomalous_bursts:
        findings.append(
            Finding(
                rule_id="PCAP-PERF-001",
                title=f"Traffic microburst anomalies detected ({len(anomalous_bursts)} window(s))",
                severity=Severity.LOW,
                category="traffic-burst",
                description="MAD-based bucket analysis detected sharp traffic volume spikes above baseline.",
                recommendation="Correlate burst windows with top talkers or application batch/retry storms.",
                evidence=tuple(
                    f"Bucket #{b.bucket_index}: {b.packets} pkts, {b.bytes} B (z={b.z_score:.1f})"
                    for b in anomalous_bursts[:5]
                ),
            )
        )

    # 8. Capture health: snaplen truncation or dropped packets
    truncated_pkts = [p.index for p in packets if p.incl_len < p.orig_len]
    if truncated_pkts or dropped_interfaces:
        ev: list[str] = []
        if truncated_pkts:
            ev.append(f"{len(truncated_pkts)} packet(s) truncated by snaplen (incl_len < orig_len)")
        for iid, dcnt in dropped_interfaces:
            ev.append(f"Interface {iid} reported {dcnt} dropped packet(s)")
        findings.append(
            Finding(
                rule_id="PCAP-CAP-001",
                title="Capture truncation or interface packet drops observed",
                severity=Severity.INFO,
                category="capture-integrity",
                description="Some packets were truncated at capture time or dropped by the capture interface.",
                recommendation="Re-capture with `-s 0` (full snaplen) and verify capture ring-buffer sizing.",
                evidence=tuple(ev),
                packet_indices=tuple(truncated_pkts[:16]),
            )
        )

    findings.sort(key=lambda f: (-f.severity.rank, f.rule_id, f.title))
    return findings


def analyze_capture(
    path: str | Path,
    max_packets: int | None = None,
    burst_buckets: int = 40,
) -> AnalysisReport:
    """Read, dissect, aggregate, and audit a PCAP or PCAPNG file."""
    metadata, raw_packets = read_capture(path)
    if max_packets is not None and max_packets > 0:
        raw_packets = raw_packets[:max_packets]

    packets = [dissect_packet(rp) for rp in raw_packets]
    flows, http_txs = build_flows(packets)

    proto_counts: Counter[str] = Counter()
    proto_bytes: Counter[str] = Counter()
    talker_pkts_s: Counter[str] = Counter()
    talker_pkts_r: Counter[str] = Counter()
    talker_bytes_s: Counter[str] = Counter()
    talker_bytes_r: Counter[str] = Counter()
    talker_peers: dict[str, set[str]] = defaultdict(set)

    dns_messages: list[DnsMessage] = []
    tls_handshakes: list[TlsHandshakeInfo] = []

    for pkt in packets:
        proto_counts[pkt.app_protocol] += 1
        proto_bytes[pkt.app_protocol] += pkt.incl_len
        if pkt.network and pkt.network.src_ip and pkt.network.dst_ip:
            s_ip = pkt.network.src_ip
            d_ip = pkt.network.dst_ip
            talker_pkts_s[s_ip] += 1
            talker_pkts_r[d_ip] += 1
            talker_bytes_s[s_ip] += pkt.incl_len
            talker_bytes_r[d_ip] += pkt.incl_len
            talker_peers[s_ip].add(d_ip)
            talker_peers[d_ip].add(s_ip)
        if pkt.dns is not None:
            dns_messages.append(pkt.dns)
        if pkt.tls is not None:
            tls_handshakes.append(pkt.tls)

    all_ips = set(talker_pkts_s) | set(talker_pkts_r)
    top_talkers = [
        TalkerStat(
            ip=ip,
            packets_sent=talker_pkts_s[ip],
            packets_recv=talker_pkts_r[ip],
            bytes_sent=talker_bytes_s[ip],
            bytes_recv=talker_bytes_r[ip],
            unique_peers=len(talker_peers[ip]),
        )
        for ip in all_ips
    ]
    top_talkers.sort(key=lambda t: t.bytes_sent + t.bytes_recv, reverse=True)
    top_talkers = top_talkers[:20]

    microbursts = _compute_microbursts(packets, num_buckets=burst_buckets)
    dropped_ifaces = [
        (i.interface_id, i.dropped_count)
        for i in metadata.interfaces
        if i.dropped_count is not None and i.dropped_count > 0
    ]
    findings = _run_audit(
        packets=packets,
        flows=flows,
        dns_messages=dns_messages,
        tls_handshakes=tls_handshakes,
        http_txs=http_txs,
        microbursts=microbursts,
        dropped_interfaces=dropped_ifaces,
    )

    total_bytes = sum(p.incl_len for p in packets)
    wire_bytes = sum(p.orig_len for p in packets)
    start_time = packets[0].timestamp if packets else 0.0
    end_time = packets[-1].timestamp if packets else 0.0
    duration_sec = max(0.0, end_time - start_time)

    # Summary rollups
    tcp_flows = [f for f in flows if f.protocol == "TCP"]
    rtts = sorted(f.handshake_rtt_ms for f in tcp_flows if f.handshake_rtt_ms is not None)
    tcp_pkts = sum(f.packets_total for f in tcp_flows)
    tcp_retrans = sum(f.retransmissions for f in tcp_flows)
    tcp_summary = {
        "tcp_flows": len(tcp_flows),
        "tcp_packets": tcp_pkts,
        "retransmissions": tcp_retrans,
        "retransmission_rate": round(tcp_retrans / tcp_pkts, 6) if tcp_pkts else 0.0,
        "out_of_order": sum(f.out_of_order for f in tcp_flows),
        "duplicate_acks": sum(f.duplicate_acks for f in tcp_flows),
        "zero_window_events": sum(f.zero_window_events for f in tcp_flows),
        "rst_flows": sum(1 for f in tcp_flows if f.rst_seen),
        "rtt_p50_ms": _percentile(rtts, 50.0),
        "rtt_p95_ms": _percentile(rtts, 95.0),
        "rtt_max_ms": round(max(rtts), 3) if rtts else None,
    }

    qtypes = Counter(q.qtype_name for m in dns_messages if not m.is_response for q in m.questions)
    rcodes = Counter(m.rcode_name for m in dns_messages if m.is_response)
    unique_qnames = {q.qname for m in dns_messages for q in m.questions}
    dns_summary = {
        "total_messages": len(dns_messages),
        "queries": sum(1 for m in dns_messages if not m.is_response),
        "responses": sum(1 for m in dns_messages if m.is_response),
        "unique_qnames": len(unique_qnames),
        "qtypes": dict(qtypes),
        "rcodes": dict(rcodes),
        "max_entropy": round(max((m.subdomain_entropy for m in dns_messages), default=0.0), 4),
    }

    versions = Counter(t.negotiated_version for t in tls_handshakes)
    ja3_set = sorted({t.ja3 for t in tls_handshakes if t.ja3})
    ja4_set = sorted({t.ja4 for t in tls_handshakes if t.ja4})
    sni_set = sorted({t.sni for t in tls_handshakes if t.sni})
    tls_summary = {
        "handshakes": len(tls_handshakes),
        "client_hellos": sum(1 for t in tls_handshakes if t.handshake_type == "ClientHello"),
        "server_hellos": sum(1 for t in tls_handshakes if t.handshake_type == "ServerHello"),
        "versions": dict(versions),
        "unique_ja3": len(ja3_set),
        "unique_ja4": len(ja4_set),
        "unique_snis": len(sni_set),
        "snis": sni_set,
    }

    return AnalysisReport(
        metadata=metadata,
        packet_count=len(packets),
        total_bytes=total_bytes,
        wire_bytes=wire_bytes,
        start_time=start_time,
        end_time=end_time,
        duration_sec=duration_sec,
        protocol_counts=dict(proto_counts.most_common()),
        protocol_bytes=dict(proto_bytes.most_common()),
        top_talkers=top_talkers,
        flows=flows,
        dns_messages=dns_messages,
        tls_handshakes=tls_handshakes,
        http_transactions=http_txs,
        microbursts=microbursts,
        findings=findings,
        tcp_summary=tcp_summary,
        dns_summary=dns_summary,
        tls_summary=tls_summary,
    )
