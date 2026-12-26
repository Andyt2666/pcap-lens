"""Top-level packet dissection pipeline (L2 -> L3 -> L4 -> L7)."""

from __future__ import annotations

from pcap_lens.dissectors.dns import dissect_dns
from pcap_lens.dissectors.link import dissect_link
from pcap_lens.dissectors.network import dissect_network
from pcap_lens.dissectors.tls import dissect_tls
from pcap_lens.dissectors.transport import dissect_transport
from pcap_lens.models import PacketRecord, RawPacket


def canonical_flow_id(
    proto: str, src_ip: str, src_port: int, dst_ip: str, dst_port: int
) -> str:
    """Build deterministic bidirectional 5-tuple identifier."""
    a = (src_ip, src_port)
    b = (dst_ip, dst_port)
    lo, hi = (a, b) if a <= b else (b, a)
    return f"{proto}:{lo[0]}:{lo[1]}<->{hi[0]}:{hi[1]}"


def dissect_packet(raw: RawPacket) -> PacketRecord:
    """Dissect a raw captured frame across L2, L3, L4, and stateless L7 protocols."""
    warnings: list[str] = []
    link = dissect_link(raw.data, raw.link_type)
    net = dissect_network(raw.data, link.payload_offset, link.ethertype)
    trans = dissect_transport(raw.data, net) if net is not None else None

    if net is not None and net.checksum_valid is False:
        warnings.append("IPv4 header checksum invalid")

    payload = b""
    flow_id: str | None = None
    app_proto = link.protocol

    if net is not None:
        app_proto = net.protocol
    if trans is not None:
        app_proto = trans.protocol
        if trans.payload_length > 0 and trans.payload_offset < len(raw.data):
            payload = raw.data[trans.payload_offset : trans.payload_offset + trans.payload_length]

    if (
        net is not None
        and net.src_ip
        and net.dst_ip
        and trans is not None
        and trans.src_port is not None
        and trans.dst_port is not None
    ):
        flow_id = canonical_flow_id(
            trans.protocol, net.src_ip, trans.src_port, net.dst_ip, trans.dst_port
        )

    dns_msg = None
    tls_info = None

    if trans is not None and payload:
        sport = trans.src_port or 0
        dport = trans.dst_port or 0
        if 53 in (sport, dport) or 5353 in (sport, dport):
            dns_msg = dissect_dns(
                payload,
                packet_index=raw.index,
                timestamp=raw.timestamp,
                is_tcp=(trans.protocol == "TCP"),
            )
            if dns_msg is not None:
                app_proto = "MDNS" if 5353 in (sport, dport) else "DNS"

        if trans.protocol == "TCP" and dns_msg is None and net is not None and net.src_ip and net.dst_ip:
            tls_info = dissect_tls(
                payload,
                packet_index=raw.index,
                timestamp=raw.timestamp,
                flow_id=flow_id or "",
                src_ip=net.src_ip,
                dst_ip=net.dst_ip,
                src_port=sport,
                dst_port=dport,
            )
            if tls_info is not None:
                app_proto = "TLS"

        if app_proto in ("TCP", "UDP") and (
            payload.startswith((b"GET ", b"POST ", b"PUT ", b"DELETE ", b"HEAD ", b"HTTP/1."))
        ):
            app_proto = "HTTP"

    return PacketRecord(
        index=raw.index,
        timestamp=raw.timestamp,
        incl_len=raw.incl_len,
        orig_len=raw.orig_len,
        link_type=raw.link_type,
        link=link,
        network=net,
        transport=trans,
        app_protocol=app_proto,
        flow_id=flow_id,
        payload=payload,
        dns=dns_msg,
        tls=tls_info,
        dissect_warnings=tuple(warnings),
    )
