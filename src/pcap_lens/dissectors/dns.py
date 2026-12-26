"""RFC 1035 DNS wire-format parser with pointer-loop safety and tunneling metrics."""

from __future__ import annotations

import ipaddress
import math
import struct
from collections import Counter

from pcap_lens.models import DnsMessage, DnsQuestion, DnsResourceRecord

DNS_QTYPES: dict[int, str] = {
    1: "A",
    2: "NS",
    5: "CNAME",
    6: "SOA",
    10: "NULL",
    12: "PTR",
    15: "MX",
    16: "TXT",
    28: "AAAA",
    33: "SRV",
    41: "OPT",
    46: "RRSIG",
    48: "DNSKEY",
    65: "HTTPS",
    255: "ANY",
}

DNS_RCODES: dict[int, str] = {
    0: "NOERROR",
    1: "FORMERR",
    2: "SERVFAIL",
    3: "NXDOMAIN",
    4: "NOTIMP",
    5: "REFUSED",
}


def shannon_entropy(text: str) -> float:
    """Compute Shannon entropy in bits per character."""
    if not text:
        return 0.0
    counts = Counter(text)
    length = len(text)
    return -sum((c / length) * math.log2(c / length) for c in counts.values())


def _read_dns_name(buf: bytes, offset: int) -> tuple[str, int]:
    """Decode a DNS domain name with cycle-safe RFC 1035 pointer compression."""
    labels: list[str] = []
    pos = offset
    next_offset: int | None = None
    visited: set[int] = set()
    total = len(buf)

    while pos < total:
        if pos in visited:
            raise ValueError("DNS name compression pointer loop detected")
        visited.add(pos)
        length = buf[pos]
        if length == 0:
            if next_offset is None:
                next_offset = pos + 1
            break
        if (length & 0xC0) == 0xC0:
            if pos + 1 >= total:
                raise ValueError("Truncated DNS compression pointer")
            ptr = ((length & 0x3F) << 8) | buf[pos + 1]
            if ptr >= total:
                raise ValueError("Out-of-bounds DNS compression pointer")
            if next_offset is None:
                next_offset = pos + 2
            pos = ptr
            continue
        if (length & 0xC0) != 0:
            raise ValueError(f"Unsupported DNS label type 0x{length:02x}")
        pos += 1
        if pos + length > total:
            raise ValueError("Truncated DNS label")
        labels.append(buf[pos : pos + length].decode("utf-8", errors="replace"))
        pos += length
        if len(labels) > 128:
            raise ValueError("Excessive DNS label depth")

    if next_offset is None:
        next_offset = pos
    return (".".join(labels) if labels else "."), next_offset


def _format_rdata(buf: bytes, rdata_offset: int, rdlength: int, rtype: int) -> str:
    raw = buf[rdata_offset : rdata_offset + rdlength]
    try:
        if rtype == 1 and rdlength == 4:
            return str(ipaddress.IPv4Address(raw))
        if rtype == 28 and rdlength == 16:
            return str(ipaddress.IPv6Address(raw))
        if rtype in (2, 5, 12):  # NS, CNAME, PTR
            name, _ = _read_dns_name(buf, rdata_offset)
            return name
        if rtype == 15 and rdlength >= 3:  # MX
            pref = struct.unpack_from("!H", buf, rdata_offset)[0]
            exch, _ = _read_dns_name(buf, rdata_offset + 2)
            return f"{pref} {exch}"
        if rtype == 16:  # TXT
            parts: list[str] = []
            p = 0
            while p < len(raw):
                tlen = raw[p]
                p += 1
                parts.append(raw[p : p + tlen].decode("utf-8", errors="replace"))
                p += tlen
            return " ".join(parts)
        if rtype == 33 and rdlength >= 7:  # SRV
            prio, weight, port = struct.unpack_from("!HHH", buf, rdata_offset)
            target, _ = _read_dns_name(buf, rdata_offset + 6)
            return f"{prio} {weight} {port} {target}"
    except ValueError:
        pass
    if rdlength <= 32:
        return raw.hex()
    return f"<{rdlength} bytes>"


def dissect_dns(
    payload: bytes,
    packet_index: int,
    timestamp: float,
    is_tcp: bool = False,
) -> DnsMessage | None:
    """Dissect DNS payload (handling 2-byte TCP length prefix if `is_tcp=True`)."""
    buf = payload
    if is_tcp:
        if len(buf) < 2:
            return None
        tcp_len = struct.unpack_from("!H", buf, 0)[0]
        if tcp_len < 12 or 2 + tcp_len > len(buf):
            return None
        buf = buf[2 : 2 + tcp_len]

    if len(buf) < 12:
        return None

    tx_id, flags_word, qdcount, ancount, nscount, arcount = struct.unpack_from(
        "!HHHHHH", buf, 0
    )
    is_response = bool((flags_word >> 15) & 1)
    opcode = (flags_word >> 11) & 0x0F
    rcode = flags_word & 0x0F

    flag_list: list[str] = []
    if flags_word & 0x0400:
        flag_list.append("AA")
    if flags_word & 0x0200:
        flag_list.append("TC")
    if flags_word & 0x0100:
        flag_list.append("RD")
    if flags_word & 0x0080:
        flag_list.append("RA")
    if flags_word & 0x0020:
        flag_list.append("AD")
    if flags_word & 0x0010:
        flag_list.append("CD")

    pos = 12
    questions: list[DnsQuestion] = []
    answers: list[DnsResourceRecord] = []
    authorities: list[DnsResourceRecord] = []
    additionals: list[DnsResourceRecord] = []
    parse_error: str | None = None

    try:
        for _ in range(min(qdcount, 64)):
            qname, pos = _read_dns_name(buf, pos)
            if pos + 4 > len(buf):
                raise ValueError("Truncated DNS question")
            qtype, qclass = struct.unpack_from("!HH", buf, pos)
            pos += 4
            questions.append(
                DnsQuestion(
                    qname=qname,
                    qtype=qtype,
                    qtype_name=DNS_QTYPES.get(qtype, f"TYPE_{qtype}"),
                    qclass=qclass,
                )
            )

        def _parse_rrs(count: int, target: list[DnsResourceRecord]) -> None:
            nonlocal pos
            for _ in range(min(count, 128)):
                name, pos = _read_dns_name(buf, pos)
                if pos + 10 > len(buf):
                    raise ValueError("Truncated DNS resource record")
                rtype, rclass, ttl, rdlen = struct.unpack_from("!HHIH", buf, pos)
                pos += 10
                if pos + rdlen > len(buf):
                    raise ValueError("Truncated DNS rdata")
                summary = _format_rdata(buf, pos, rdlen, rtype)
                pos += rdlen
                target.append(
                    DnsResourceRecord(
                        name=name,
                        rtype=rtype,
                        rtype_name=DNS_QTYPES.get(rtype, f"TYPE_{rtype}"),
                        rclass=rclass,
                        ttl=ttl,
                        rdata_summary=summary,
                    )
                )

        _parse_rrs(ancount, answers)
        _parse_rrs(nscount, authorities)
        _parse_rrs(arcount, additionals)
    except ValueError as exc:
        parse_error = str(exc)

    max_label_len = 0
    max_entropy = 0.0
    for q in questions:
        labels = [lbl for lbl in q.qname.split(".") if lbl]
        for lbl in labels:
            max_label_len = max(max_label_len, len(lbl))
        # Compute entropy over subdomain portion (labels before base domain if >2 labels)
        subdomain = "".join(labels[:-2]) if len(labels) > 2 else "".join(labels)
        max_entropy = max(max_entropy, shannon_entropy(subdomain))

    return DnsMessage(
        packet_index=packet_index,
        timestamp=timestamp,
        tx_id=tx_id,
        is_response=is_response,
        opcode=opcode,
        rcode=rcode,
        rcode_name=DNS_RCODES.get(rcode, f"RCODE_{rcode}"),
        flags=tuple(flag_list),
        questions=tuple(questions),
        answers=tuple(answers),
        authorities=tuple(authorities),
        additionals=tuple(additionals),
        wire_size=len(buf),
        max_label_len=max_label_len,
        subdomain_entropy=round(max_entropy, 4),
        parse_error=parse_error,
    )
