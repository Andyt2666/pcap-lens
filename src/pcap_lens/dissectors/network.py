"""Layer 3 network dissectors (IPv4, IPv6 with extension headers, ARP)."""

from __future__ import annotations

import ipaddress
import struct

from pcap_lens.dissectors.link import ETHERTYPE_ARP, ETHERTYPE_IPV4, ETHERTYPE_IPV6, format_mac
from pcap_lens.models import ArpInfo, NetworkLayerInfo
from pcap_lens.writer import internet_checksum

_IPV6_EXT_HEADERS = {
    0: "HOPOPT",
    43: "ROUTING",
    44: "FRAGMENT",
    51: "AH",
    60: "DSTOPTS",
}


def dissect_network(data: bytes, offset: int, ethertype: int | None) -> NetworkLayerInfo | None:
    """Dissect Layer 3 header starting at `offset`."""
    if ethertype is None or offset >= len(data):
        return None

    view = memoryview(data)[offset:]
    if ethertype == ETHERTYPE_ARP:
        return _dissect_arp(view, offset)
    if ethertype == ETHERTYPE_IPV4:
        return _dissect_ipv4(view, offset)
    if ethertype == ETHERTYPE_IPV6:
        return _dissect_ipv6(view, offset)
    return NetworkLayerInfo(
        version=None,
        protocol=f"ETHERTYPE_0x{ethertype:04X}",
        payload_offset=offset,
        payload_length=len(view),
    )


def _dissect_arp(view: memoryview, base_offset: int) -> NetworkLayerInfo:
    if len(view) < 28:
        return NetworkLayerInfo(
            version=None,
            protocol="ARP_TRUNCATED",
            payload_offset=base_offset + len(view),
            payload_length=0,
        )
    _htype, ptype, hlen, plen, opcode = struct.unpack_from("!HHBBH", view, 0)
    if hlen != 6 or plen != 4 or ptype != 0x0800:
        return NetworkLayerInfo(
            version=None,
            protocol="ARP",
            payload_offset=base_offset + len(view),
            payload_length=0,
        )
    sender_mac = format_mac(bytes(view[8:14]))
    sender_ip = str(ipaddress.IPv4Address(bytes(view[14:18])))
    target_mac = format_mac(bytes(view[18:24]))
    target_ip = str(ipaddress.IPv4Address(bytes(view[24:28])))
    opcode_name = {1: "REQUEST", 2: "REPLY"}.get(opcode, f"OP_{opcode}")
    is_gratuitous = sender_ip == target_ip
    arp = ArpInfo(
        opcode=opcode,
        opcode_name=opcode_name,
        sender_mac=sender_mac,
        sender_ip=sender_ip,
        target_mac=target_mac,
        target_ip=target_ip,
        is_gratuitous=is_gratuitous,
    )
    return NetworkLayerInfo(
        version=None,
        protocol="ARP",
        src_ip=sender_ip,
        dst_ip=target_ip,
        arp=arp,
        payload_offset=base_offset + 28,
        payload_length=0,
    )


def _dissect_ipv4(view: memoryview, base_offset: int) -> NetworkLayerInfo:
    if len(view) < 20:
        return NetworkLayerInfo(
            version=4,
            protocol="IPV4_TRUNCATED",
            payload_offset=base_offset + len(view),
            payload_length=0,
        )
    ver_ihl, dscp_ecn, total_len, ident, flags_frag, ttl, proto, _csum, src_b, dst_b = (
        struct.unpack_from("!BBHHHBBH4s4s", view, 0)
    )
    ihl = (ver_ihl & 0x0F) * 4
    if ihl < 20 or ihl > len(view):
        return NetworkLayerInfo(
            version=4,
            protocol="IPV4_MALFORMED",
            src_ip=str(ipaddress.IPv4Address(src_b)),
            dst_ip=str(ipaddress.IPv4Address(dst_b)),
            payload_offset=base_offset + len(view),
            payload_length=0,
        )

    hdr_bytes = bytes(view[:ihl])
    csum_valid = internet_checksum(hdr_bytes) == 0
    flag_bits = (flags_frag >> 13) & 0x7
    frag_offset = (flags_frag & 0x1FFF) * 8
    flag_names: list[str] = []
    if flag_bits & 0x2:
        flag_names.append("DF")
    if flag_bits & 0x1:
        flag_names.append("MF")

    effective_total = min(total_len, len(view)) if total_len >= ihl else len(view)
    payload_len = max(0, effective_total - ihl)

    return NetworkLayerInfo(
        version=4,
        protocol="IPV4",
        src_ip=str(ipaddress.IPv4Address(src_b)),
        dst_ip=str(ipaddress.IPv4Address(dst_b)),
        ip_proto=proto,
        ttl=ttl,
        total_length=total_len,
        identification=ident,
        flags=",".join(flag_names),
        fragment_offset=frag_offset,
        is_fragment=(frag_offset > 0) or bool(flag_bits & 0x1),
        dscp=dscp_ecn >> 2,
        ecn=dscp_ecn & 0x03,
        checksum_valid=csum_valid,
        options_len=ihl - 20,
        payload_offset=base_offset + ihl,
        payload_length=payload_len,
    )


def _dissect_ipv6(view: memoryview, base_offset: int) -> NetworkLayerInfo:
    if len(view) < 40:
        return NetworkLayerInfo(
            version=6,
            protocol="IPV6_TRUNCATED",
            payload_offset=base_offset + len(view),
            payload_length=0,
        )
    vtc_fl, payload_len, next_hdr, hop_limit, src_b, dst_b = struct.unpack_from(
        "!IHBB16s16s", view, 0
    )
    dscp_ecn = (vtc_fl >> 20) & 0xFF
    pos = 40
    ext_headers: list[str] = []
    is_fragment = False
    frag_offset = 0

    # Walk IPv6 extension header chain safely
    while next_hdr in _IPV6_EXT_HEADERS and pos < len(view):
        ext_headers.append(_IPV6_EXT_HEADERS[next_hdr])
        if next_hdr == 44:  # Fragment header (fixed 8 bytes)
            if pos + 8 > len(view):
                break
            nxt, _res, frag_off_m, _id = struct.unpack_from("!BBHI", view, pos)
            frag_offset = (frag_off_m >> 3) * 8
            is_fragment = True
            next_hdr = nxt
            pos += 8
        elif next_hdr == 51:  # Authentication header: length in 4-byte words minus 2
            if pos + 2 > len(view):
                break
            nxt = view[pos]
            hdr_len = (view[pos + 1] + 2) * 4
            if pos + hdr_len > len(view):
                break
            next_hdr = nxt
            pos += hdr_len
        else:
            if pos + 2 > len(view):
                break
            nxt = view[pos]
            hdr_len = (view[pos + 1] + 1) * 8
            if pos + hdr_len > len(view):
                break
            next_hdr = nxt
            pos += hdr_len

    effective_end = min(40 + payload_len, len(view)) if payload_len > 0 else len(view)
    actual_payload_len = max(0, effective_end - pos)

    return NetworkLayerInfo(
        version=6,
        protocol="IPV6",
        src_ip=str(ipaddress.IPv6Address(src_b)),
        dst_ip=str(ipaddress.IPv6Address(dst_b)),
        ip_proto=next_hdr,
        ttl=hop_limit,
        total_length=40 + payload_len,
        fragment_offset=frag_offset,
        is_fragment=is_fragment,
        dscp=dscp_ecn >> 2,
        ecn=dscp_ecn & 0x03,
        ext_headers=tuple(ext_headers),
        payload_offset=base_offset + pos,
        payload_length=actual_payload_len,
    )
