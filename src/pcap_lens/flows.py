"""Bidirectional 5-tuple flow aggregation, TCP state/congestion analysis, and stream reassembly."""

from __future__ import annotations

from dataclasses import dataclass, field

from pcap_lens.dissectors.http import parse_http_stream
from pcap_lens.dissectors.transport import TCP_ACK, TCP_FIN, TCP_RST, TCP_SYN
from pcap_lens.models import FlowRecord, HttpTransaction, PacketRecord

_MAX_REASSEMBLY_BYTES = 2 * 1024 * 1024


def _seq_diff(a: int, b: int) -> int:
    """Signed 32-bit modular difference (a - b)."""
    d = (a - b) & 0xFFFFFFFF
    return d - 0x100000000 if d >= 0x80000000 else d


@dataclass
class _DirectionTracker:
    syn_ts: float | None = None
    next_seq: int | None = None
    seen_segments: set[tuple[int, int]] = field(default_factory=set)
    last_ack: int | None = None
    last_win: int | None = None
    ooo_buffer: dict[int, bytes] = field(default_factory=dict)
    reassembled: bytearray = field(default_factory=bytearray)
    first_payload_pkt: int | None = None
    first_payload_ts: float = 0.0

    def push_segment(self, seq: int, payload: bytes, pkt_index: int, ts: float) -> tuple[bool, bool]:
        """Track TCP sequence progression; return (is_retrans, is_ooo)."""
        if not payload:
            return False, False
        if self.first_payload_pkt is None:
            self.first_payload_pkt = pkt_index
            self.first_payload_ts = ts

        seg_key = (seq & 0xFFFFFFFF, len(payload))
        if seg_key in self.seen_segments:
            return True, False

        is_retrans = False
        is_ooo = False
        if self.next_seq is None:
            self.next_seq = (seq + len(payload)) & 0xFFFFFFFF
            self._append_reassembled(payload)
        else:
            delta = _seq_diff(seq, self.next_seq)
            if delta == 0:
                self._append_reassembled(payload)
                self.next_seq = (seq + len(payload)) & 0xFFFFFFFF
                # Drain contiguous out-of-order segments
                while self.next_seq in self.ooo_buffer:
                    buffered = self.ooo_buffer.pop(self.next_seq)
                    self._append_reassembled(buffered)
                    self.next_seq = (self.next_seq + len(buffered)) & 0xFFFFFFFF
            elif delta < 0:
                # Overlaps or precedes already-acknowledged/received sequence space
                end_delta = _seq_diff((seq + len(payload)) & 0xFFFFFFFF, self.next_seq)
                if end_delta <= 0:
                    is_retrans = True
                else:
                    # Partial overlap; take only the new tail
                    overlap = -delta
                    tail = payload[overlap:]
                    self._append_reassembled(tail)
                    self.next_seq = (self.next_seq + len(tail)) & 0xFFFFFFFF
            else:
                is_ooo = True
                if len(self.ooo_buffer) < 256:
                    self.ooo_buffer[seq & 0xFFFFFFFF] = payload

        self.seen_segments.add(seg_key)
        return is_retrans, is_ooo

    def _append_reassembled(self, data: bytes) -> None:
        if len(self.reassembled) < _MAX_REASSEMBLY_BYTES:
            remain = _MAX_REASSEMBLY_BYTES - len(self.reassembled)
            self.reassembled.extend(data[:remain])


@dataclass
class _FlowAccumulator:
    flow: FlowRecord
    c2s: _DirectionTracker = field(default_factory=_DirectionTracker)
    s2c: _DirectionTracker = field(default_factory=_DirectionTracker)
    syn_ack_ts: float | None = None
    swapped: bool = False


def build_flows(packets: list[PacketRecord]) -> tuple[list[FlowRecord], list[HttpTransaction]]:
    """Aggregate packets into bidirectional flows, TCP telemetry, and HTTP transactions."""
    acc_map: dict[str, _FlowAccumulator] = {}

    for pkt in packets:
        if (
            pkt.flow_id is None
            or pkt.network is None
            or pkt.transport is None
            or pkt.network.src_ip is None
            or pkt.network.dst_ip is None
            or pkt.transport.src_port is None
            or pkt.transport.dst_port is None
        ):
            continue

        fid = pkt.flow_id
        net = pkt.network
        tr = pkt.transport
        src_ip = net.src_ip
        dst_ip = net.dst_ip
        sport = tr.src_port
        dport = tr.dst_port

        if fid not in acc_map:
            init_state = "OPEN" if tr.protocol == "UDP" else "MID_STREAM"
            flow = FlowRecord(
                flow_id=fid,
                protocol=tr.protocol,
                src_ip=src_ip,
                src_port=sport,
                dst_ip=dst_ip,
                dst_port=dport,
                app_protocol=pkt.app_protocol,
                start_time=pkt.timestamp,
                end_time=pkt.timestamp,
                tcp_state=init_state,
            )
            acc_map[fid] = _FlowAccumulator(flow=flow)

        acc = acc_map[fid]
        flow = acc.flow

        # If first packet happened to be SYN+ACK from server, orient c2s properly
        if (
            tr.protocol == "TCP"
            and not acc.swapped
            and (tr.tcp_flags & (TCP_SYN | TCP_ACK)) == (TCP_SYN | TCP_ACK)
            and flow.packets_total == 1
            and not flow.syn_seen
            and src_ip == flow.src_ip
            and sport == flow.src_port
        ):
            flow.src_ip, flow.dst_ip = flow.dst_ip, flow.src_ip
            flow.src_port, flow.dst_port = flow.dst_port, flow.src_port
            flow.packets_c2s, flow.packets_s2c = flow.packets_s2c, flow.packets_c2s
            flow.bytes_c2s, flow.bytes_s2c = flow.bytes_s2c, flow.bytes_c2s
            acc.c2s, acc.s2c = acc.s2c, acc.c2s
            acc.swapped = True

        is_c2s = (src_ip == flow.src_ip and sport == flow.src_port)
        flow.start_time = min(flow.start_time, pkt.timestamp)
        flow.end_time = max(flow.end_time, pkt.timestamp)
        flow.packets_total += 1
        flow.bytes_total += pkt.incl_len
        flow.packet_indices.append(pkt.index)

        if is_c2s:
            flow.packets_c2s += 1
            flow.bytes_c2s += pkt.incl_len
            dtrack = acc.c2s
        else:
            flow.packets_s2c += 1
            flow.bytes_s2c += pkt.incl_len
            dtrack = acc.s2c

        if pkt.app_protocol not in ("TCP", "UDP", "IPV4", "IPV6"):
            flow.app_protocol = pkt.app_protocol

        if pkt.tls is not None:
            flow.app_protocol = "TLS"
            if pkt.tls.sni and not flow.sni:
                flow.sni = pkt.tls.sni
            if pkt.tls.ja3 and not flow.ja3:
                flow.ja3 = pkt.tls.ja3
            if pkt.tls.ja4 and not flow.ja4:
                flow.ja4 = pkt.tls.ja4

        if pkt.dns is not None:
            flow.app_protocol = "DNS"
            for q in pkt.dns.questions:
                if q.qname not in flow.dns_queries:
                    flow.dns_queries.append(q.qname)

        if tr.protocol == "TCP" and tr.seq is not None:
            flags = tr.tcp_flags
            win = tr.window_size
            if win is not None:
                flow.min_window = win if flow.min_window is None else min(flow.min_window, win)
                flow.max_window = win if flow.max_window is None else max(flow.max_window, win)

            if (flags & TCP_SYN) and not (flags & TCP_ACK):
                flow.syn_seen = True
                if dtrack.syn_ts is None:
                    dtrack.syn_ts = pkt.timestamp
                if dtrack.next_seq is None:
                    dtrack.next_seq = (tr.seq + 1) & 0xFFFFFFFF
                if flow.tcp_state == "MID_STREAM":
                    flow.tcp_state = "SYN_SENT"
            elif (flags & (TCP_SYN | TCP_ACK)) == (TCP_SYN | TCP_ACK):
                flow.syn_ack_seen = True
                if acc.syn_ack_ts is None:
                    acc.syn_ack_ts = pkt.timestamp
                    if acc.c2s.syn_ts is not None:
                        flow.handshake_rtt_ms = max(0.0, (acc.syn_ack_ts - acc.c2s.syn_ts) * 1000.0)
                if dtrack.next_seq is None:
                    dtrack.next_seq = (tr.seq + 1) & 0xFFFFFFFF
                if flow.tcp_state in ("SYN_SENT", "MID_STREAM"):
                    flow.tcp_state = "SYN_RECEIVED"
            elif flags & TCP_RST:
                flow.rst_seen = True
                flow.tcp_state = "RESET"
            elif flags & TCP_FIN:
                flow.fin_seen = True
                flow.tcp_state = "CLOSED" if flow.fin_seen and (flags & TCP_ACK) else "FIN_WAIT"
            elif flags & TCP_ACK:
                flow.ack_seen = True
                if flow.syn_seen and flow.syn_ack_seen and flow.tcp_state in ("SYN_SENT", "SYN_RECEIVED"):
                    flow.tcp_state = "ESTABLISHED"
                elif flow.tcp_state == "MID_STREAM":
                    flow.tcp_state = "ESTABLISHED"

            if pkt.payload:
                is_retrans, is_ooo = dtrack.push_segment(tr.seq, pkt.payload, pkt.index, pkt.timestamp)
                if is_retrans:
                    flow.retransmissions += 1
                if is_ooo:
                    flow.out_of_order += 1
                dtrack.last_ack = None
                dtrack.last_win = None
            else:
                # Duplicate ACK check (pure ACK with identical ack number & window)
                if (
                    (flags & TCP_ACK)
                    and not (flags & (TCP_SYN | TCP_FIN | TCP_RST))
                    and tr.ack is not None
                ):
                    if dtrack.last_ack == tr.ack and dtrack.last_win == win and win != 0:
                        flow.duplicate_acks += 1
                    dtrack.last_ack = tr.ack
                    dtrack.last_win = win

            if win == 0 and (flags & TCP_ACK) and not (flags & TCP_RST):
                flow.zero_window_events += 1

    flows: list[FlowRecord] = []
    http_txs: list[HttpTransaction] = []

    for acc in acc_map.values():
        flow = acc.flow
        flow.reassembled_c2s = bytes(acc.c2s.reassembled)
        flow.reassembled_s2c = bytes(acc.s2c.reassembled)

        if flow.protocol == "TCP":
            if flow.reassembled_c2s:
                txs = parse_http_stream(
                    flow.reassembled_c2s,
                    flow_id=flow.flow_id,
                    direction="c2s",
                    start_packet=acc.c2s.first_payload_pkt or flow.packet_indices[0],
                    timestamp=acc.c2s.first_payload_ts or flow.start_time,
                )
                if txs:
                    flow.app_protocol = "HTTP"
                    for tx in txs:
                        if tx.host and tx.host not in flow.http_hosts:
                            flow.http_hosts.append(tx.host)
                    http_txs.extend(txs)

            if flow.reassembled_s2c:
                txs = parse_http_stream(
                    flow.reassembled_s2c,
                    flow_id=flow.flow_id,
                    direction="s2c",
                    start_packet=acc.s2c.first_payload_pkt or flow.packet_indices[0],
                    timestamp=acc.s2c.first_payload_ts or flow.start_time,
                )
                if txs:
                    flow.app_protocol = "HTTP"
                    http_txs.extend(txs)

        flows.append(flow)

    flows.sort(key=lambda f: f.bytes_total, reverse=True)
    return flows, http_txs
