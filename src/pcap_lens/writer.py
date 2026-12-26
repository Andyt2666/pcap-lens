"""Synthetic PCAP/PCAPNG binary writers and L2-L7 packet builders for demos and tests."""

from __future__ import annotations

import ipaddress
import struct
from pathlib import Path


def internet_checksum(data: bytes) -> int:
    """Compute RFC 1071 16-bit one's-complement Internet checksum."""
    if len(data) % 2 == 1:
        data += b"\x00"
    total = 0
    for i in range(0, len(data), 2):
        total += (data[i] << 8) | data[i + 1]
    while total >> 16:
        total = (total & 0xFFFF) + (total >> 16)
    return (~total) & 0xFFFF


def parse_mac(mac: str) -> bytes:
    return bytes(int(part, 16) for part in mac.split(":"))


def build_ethernet(
    src_mac: str,
    dst_mac: str,
    ethertype: int,
    payload: bytes,
    vlan_id: int | None = None,
) -> bytes:
    """Build Ethernet II frame (optionally 802.1Q VLAN tagged)."""
    hdr = parse_mac(dst_mac) + parse_mac(src_mac)
    if vlan_id is not None:
        hdr += struct.pack("!HH", 0x8100, vlan_id & 0x0FFF)
    hdr += struct.pack("!H", ethertype)
    return hdr + payload


def build_arp(
    opcode: int,
    sender_mac: str,
    sender_ip: str,
    target_mac: str,
    target_ip: str,
) -> bytes:
    """Build Ethernet/IPv4 ARP packet."""
    return (
        struct.pack("!HHBBH", 1, 0x0800, 6, 4, opcode)
        + parse_mac(sender_mac)
        + ipaddress.IPv4Address(sender_ip).packed
        + parse_mac(target_mac)
        + ipaddress.IPv4Address(target_ip).packed
    )


def build_ipv4(
    src_ip: str,
    dst_ip: str,
    proto: int,
    payload: bytes,
    ttl: int = 64,
    ident: int = 0x1234,
    flags_offset: int = 0x4000,
    dscp_ecn: int = 0,
    corrupt_checksum: bool = False,
) -> bytes:
    """Build IPv4 packet with valid RFC 1071 header checksum."""
    total_len = 20 + len(payload)
    src_b = ipaddress.IPv4Address(src_ip).packed
    dst_b = ipaddress.IPv4Address(dst_ip).packed
    hdr_wo_csum = struct.pack(
        "!BBHHHBBH4s4s",
        0x45,
        dscp_ecn,
        total_len,
        ident,
        flags_offset,
        ttl,
        proto,
        0,
        src_b,
        dst_b,
    )
    csum = internet_checksum(hdr_wo_csum)
    if corrupt_checksum:
        csum ^= 0xFFFF
    hdr = hdr_wo_csum[:10] + struct.pack("!H", csum) + hdr_wo_csum[12:]
    return hdr + payload


def build_ipv6(
    src_ip: str,
    dst_ip: str,
    next_header: int,
    payload: bytes,
    hop_limit: int = 64,
) -> bytes:
    """Build IPv6 packet."""
    src_b = ipaddress.IPv6Address(src_ip).packed
    dst_b = ipaddress.IPv6Address(dst_ip).packed
    hdr = struct.pack(
        "!IHBB16s16s",
        0x60000000,
        len(payload),
        next_header,
        hop_limit,
        src_b,
        dst_b,
    )
    return hdr + payload


def build_tcp(
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
    seq: int,
    ack: int,
    flags: int,
    payload: bytes = b"",
    window: int = 65535,
    options: bytes = b"",
) -> bytes:
    """Build TCP segment with pseudo-header checksum (IPv4 or IPv6)."""
    pad_len = (4 - (len(options) % 4)) % 4
    opts = options + (b"\x00" * pad_len)
    data_offset_words = 5 + (len(opts) // 4)
    hdr_wo_csum = (
        struct.pack(
            "!HHIIBBHHH",
            src_port,
            dst_port,
            seq & 0xFFFFFFFF,
            ack & 0xFFFFFFFF,
            (data_offset_words << 4),
            flags & 0xFF,
            window & 0xFFFF,
            0,
            0,
        )
        + opts
    )
    seg = hdr_wo_csum + payload
    src_addr = ipaddress.ip_address(src_ip)
    dst_addr = ipaddress.ip_address(dst_ip)
    if src_addr.version == 4:
        pseudo = struct.pack("!4s4sBBH", src_addr.packed, dst_addr.packed, 0, 6, len(seg))
    else:
        pseudo = struct.pack("!16s16sIHBB", src_addr.packed, dst_addr.packed, len(seg), 0, 0, 6)
    csum = internet_checksum(pseudo + seg)
    return hdr_wo_csum[:16] + struct.pack("!H", csum) + hdr_wo_csum[18:] + payload


def build_udp(
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
    payload: bytes,
) -> bytes:
    """Build UDP datagram with pseudo-header checksum."""
    length = 8 + len(payload)
    hdr_wo_csum = struct.pack("!HHHH", src_port, dst_port, length, 0)
    dgram = hdr_wo_csum + payload
    src_addr = ipaddress.ip_address(src_ip)
    dst_addr = ipaddress.ip_address(dst_ip)
    if src_addr.version == 4:
        pseudo = struct.pack("!4s4sBBH", src_addr.packed, dst_addr.packed, 0, 17, length)
    else:
        pseudo = struct.pack("!16s16sIHBB", src_addr.packed, dst_addr.packed, length, 0, 0, 17)
    csum = internet_checksum(pseudo + dgram) or 0xFFFF
    return struct.pack("!HHHH", src_port, dst_port, length, csum) + payload


def encode_dns_name(name: str) -> bytes:
    """Encode domain name in DNS wire format."""
    if not name or name == ".":
        return b"\x00"
    out = bytearray()
    for label in name.rstrip(".").split("."):
        b = label.encode("ascii")
        out.append(len(b))
        out.extend(b)
    out.append(0)
    return bytes(out)


def build_dns_query(tx_id: int, qname: str, qtype: int = 1) -> bytes:
    """Build a standard recursive DNS query packet."""
    hdr = struct.pack("!HHHHHH", tx_id, 0x0100, 1, 0, 0, 0)
    return hdr + encode_dns_name(qname) + struct.pack("!HH", qtype, 1)


def build_dns_response(
    tx_id: int,
    qname: str,
    qtype: int = 1,
    rcode: int = 0,
    answers: list[tuple[int, bytes]] | None = None,
    use_pointer: bool = True,
) -> bytes:
    """Build a DNS response packet (optionally using RFC 1035 name pointer compression)."""
    ans_list = answers or []
    flags = 0x8180 | (rcode & 0x0F)
    hdr = struct.pack("!HHHHHH", tx_id, flags, 1, len(ans_list), 0, 0)
    q_sec = encode_dns_name(qname) + struct.pack("!HH", qtype, 1)
    ans_sec = bytearray()
    for rtype, rdata in ans_list:
        if use_pointer:
            ans_sec.extend(b"\xc0\x0c")  # pointer to offset 12 (qname)
        else:
            ans_sec.extend(encode_dns_name(qname))
        ans_sec.extend(struct.pack("!HHIH", rtype, 1, 300, len(rdata)))
        ans_sec.extend(rdata)
    return hdr + q_sec + bytes(ans_sec)


def build_tls_client_hello(
    sni: str | None = None,
    ciphers: tuple[int, ...] = (0x1301, 0x1302, 0xC02F, 0xC030),
    alpn: tuple[str, ...] = ("h2", "http/1.1"),
    record_version: int = 0x0301,
    client_version: int = 0x0303,
    supported_versions: tuple[int, ...] = (0x0304, 0x0303),
    supported_groups: tuple[int, ...] = (0x001D, 0x0017),
    sig_algs: tuple[int, ...] = (0x0403, 0x0804, 0x0401),
    include_grease: bool = True,
) -> bytes:
    """Build a realistic TLS ClientHello record for testing JA3/JA4 and auditing."""
    exts = bytearray()
    if include_grease:
        exts.extend(struct.pack("!HH", 0x0A0A, 0))
    if sni:
        sni_b = sni.encode("ascii")
        sni_entry = struct.pack("!BH", 0, len(sni_b)) + sni_b
        sni_list = struct.pack("!H", len(sni_entry)) + sni_entry
        exts.extend(struct.pack("!HH", 0x0000, len(sni_list)) + sni_list)
    if supported_groups:
        grp_body = struct.pack("!H", len(supported_groups) * 2) + b"".join(
            struct.pack("!H", g) for g in supported_groups
        )
        exts.extend(struct.pack("!HH", 0x000A, len(grp_body)) + grp_body)
    # EC point formats (uncompressed = 0)
    exts.extend(struct.pack("!HHBB", 0x000B, 2, 1, 0))
    if alpn:
        alpn_entries = b"".join(
            bytes([len(p.encode("ascii"))]) + p.encode("ascii") for p in alpn
        )
        alpn_body = struct.pack("!H", len(alpn_entries)) + alpn_entries
        exts.extend(struct.pack("!HH", 0x0010, len(alpn_body)) + alpn_body)
    if sig_algs:
        sig_body = struct.pack("!H", len(sig_algs) * 2) + b"".join(
            struct.pack("!H", s) for s in sig_algs
        )
        exts.extend(struct.pack("!HH", 0x000D, len(sig_body)) + sig_body)
    if supported_versions:
        sv_b = b"".join(struct.pack("!H", v) for v in supported_versions)
        sv_body = bytes([len(sv_b)]) + sv_b
        exts.extend(struct.pack("!HH", 0x002B, len(sv_body)) + sv_body)

    cipher_list = ((0x0A0A,) if include_grease else ()) + ciphers
    cipher_bytes = b"".join(struct.pack("!H", c) for c in cipher_list)
    body = (
        struct.pack("!H", client_version)
        + (b"\x11" * 32)  # Random
        + b"\x00"  # Session ID length
        + struct.pack("!H", len(cipher_bytes))
        + cipher_bytes
        + b"\x01\x00"  # Compression methods: null
        + struct.pack("!H", len(exts))
        + bytes(exts)
    )
    handshake = struct.pack("!B", 1) + len(body).to_bytes(3, "big") + body
    return struct.pack("!BHH", 22, record_version, len(handshake)) + handshake


def build_tls_server_hello(
    cipher: int = 0x1301,
    record_version: int = 0x0303,
    server_version: int = 0x0303,
    negotiated_version: int | None = 0x0304,
) -> bytes:
    """Build a TLS ServerHello record."""
    exts = bytearray()
    if negotiated_version is not None:
        exts.extend(struct.pack("!HHH", 0x002B, 2, negotiated_version))
    body = (
        struct.pack("!H", server_version)
        + (b"\x22" * 32)
        + b"\x00"
        + struct.pack("!HB", cipher, 0)
        + struct.pack("!H", len(exts))
        + bytes(exts)
    )
    handshake = struct.pack("!B", 2) + len(body).to_bytes(3, "big") + body
    return struct.pack("!BHH", 22, record_version, len(handshake)) + handshake


def write_pcap(
    path: str | Path,
    packets: list[tuple[float, bytes]],
    link_type: int = 1,
    endian: str = "<",
    nanosecond: bool = False,
    snaplen: int = 65535,
) -> Path:
    """Write packets `(timestamp_sec, frame_bytes)` to a PCAP file."""
    out_path = Path(path)
    out_path.parent.mkdir(parents=True, exist_ok=True)
    magic = 0xA1B23C4D if nanosecond else 0xA1B2C3D4
    scale = 1_000_000_000 if nanosecond else 1_000_000
    buf = bytearray()
    buf.extend(struct.pack(f"{endian}IHHiIII", magic, 2, 4, 0, 0, snaplen, link_type))
    for ts, frame in packets:
        sec = int(ts)
        sub = int(round((ts - sec) * scale))
        buf.extend(struct.pack(f"{endian}IIII", sec, sub, len(frame), len(frame)))
        buf.extend(frame)
    out_path.write_bytes(bytes(buf))
    return out_path


def write_pcapng(
    path: str | Path,
    packets: list[tuple[float, bytes]],
    link_type: int = 1,
    endian: str = "<",
    snaplen: int = 65535,
    userappl: str = "pcap-lens-synthetic",
    interface_name: str = "eth0",
) -> Path:
    """Write packets `(timestamp_sec, frame_bytes)` to a PCAPNG file."""
    out_path = Path(path)
    out_path.parent.mkdir(parents=True, exist_ok=True)

    def _opt(code: int, value: bytes) -> bytes:
        pad = (-len(value)) & 3
        return struct.pack(f"{endian}HH", code, len(value)) + value + (b"\x00" * pad)

    def _wrap_block(block_type: int, body: bytes) -> bytes:
        total_len = 12 + len(body)
        return (
            struct.pack(f"{endian}II", block_type, total_len)
            + body
            + struct.pack(f"{endian}I", total_len)
        )

    buf = bytearray()
    shb_opts = _opt(4, userappl.encode("utf-8")) + struct.pack(f"{endian}HH", 0, 0)
    shb_body = struct.pack(f"{endian}IHHq", 0x1A2B3C4D, 1, 0, -1) + shb_opts
    buf.extend(_wrap_block(0x0A0D0D0A, shb_body))

    idb_opts = (
        _opt(2, interface_name.encode("utf-8"))
        + _opt(9, b"\x06")
        + struct.pack(f"{endian}HH", 0, 0)
    )
    idb_body = struct.pack(f"{endian}HHI", link_type, 0, snaplen) + idb_opts
    buf.extend(_wrap_block(0x00000001, idb_body))

    for ts, frame in packets:
        us = int(round(ts * 1_000_000))
        ts_hi = (us >> 32) & 0xFFFFFFFF
        ts_lo = us & 0xFFFFFFFF
        pad = (-len(frame)) & 3
        epb_body = (
            struct.pack(f"{endian}IIIII", 0, ts_hi, ts_lo, len(frame), len(frame))
            + frame
            + (b"\x00" * pad)
        )
        buf.extend(_wrap_block(0x00000006, epb_body))

    out_path.write_bytes(bytes(buf))
    return out_path


def generate_demo_capture(path: str | Path, pcapng: bool = False) -> Path:
    """Create a rich, realistic multi-scenario capture for testing and live demo."""
    cli_mac = "aa:bb:cc:11:22:33"
    gw_mac = "de:ad:be:ef:00:01"
    rogue_mac = "ba:ad:f0:0d:99:99"
    cli_ip = "10.0.10.25"
    gw_ip = "10.0.10.1"
    dns_ip = "8.8.8.8"
    web_ip = "93.184.216.34"
    legacy_ip = "198.51.100.77"
    api_ip = "203.0.113.50"

    pkts: list[tuple[float, bytes]] = []
    t = 1700000000.000

    # 1. Legitimate + Spoofed ARP for gateway IP
    pkts.append((t, build_ethernet(gw_mac, "ff:ff:ff:ff:ff:ff", 0x0806, build_arp(2, gw_mac, gw_ip, gw_mac, gw_ip))))
    t += 0.005
    pkts.append((t, build_ethernet(rogue_mac, "ff:ff:ff:ff:ff:ff", 0x0806, build_arp(2, rogue_mac, gw_ip, rogue_mac, gw_ip))))
    t += 0.010

    # 2. Normal DNS + High-entropy DNS tunneling burst
    pkts.append((t, build_ethernet(cli_mac, gw_mac, 0x0800, build_ipv4(cli_ip, dns_ip, 17, build_udp(cli_ip, dns_ip, 51000, 53, build_dns_query(0x1001, "api.example.com", 1))))))
    t += 0.018
    pkts.append((t, build_ethernet(gw_mac, cli_mac, 0x0800, build_ipv4(dns_ip, cli_ip, 17, build_udp(dns_ip, cli_ip, 53, 51000, build_dns_response(0x1001, "api.example.com", 1, 0, [(1, ipaddress.IPv4Address(web_ip).packed)]))))))
    t += 0.010

    tunnel_labels = [
        "7a9f4c2b8e1d6f0a3c5e7b9d1f2a4c6e8b0d2f4a.exfil.evil-c2.example",
        "9c1e3a5b7d9f0e2c4a6b8d0f1e3a5c7b9d2e4f6a.exfil.evil-c2.example",
        "4f8a2c6e0b4d8f2a6c0e4b8d2f6a0c4e8b2d6f0a.exfil.evil-c2.example",
        "d1b3f5a7c9e0b2d4f6a8c0e2a4c6e8f0b2d4f6a8.exfil.evil-c2.example",
    ]
    for idx, qn in enumerate(tunnel_labels):
        tx = 0x2000 + idx
        pkts.append((t, build_ethernet(cli_mac, gw_mac, 0x0800, build_ipv4(cli_ip, dns_ip, 17, build_udp(cli_ip, dns_ip, 52000 + idx, 53, build_dns_query(tx, qn, 16))))))
        t += 0.015
        pkts.append((t, build_ethernet(gw_mac, cli_mac, 0x0800, build_ipv4(dns_ip, cli_ip, 17, build_udp(dns_ip, cli_ip, 53, 52000 + idx, build_dns_response(tx, qn, 16, 3, []))))))
        t += 0.005

    # 3. Healthy TLS 1.3 flow with JA3/JA4
    ch13 = build_tls_client_hello(sni="api.example.com")
    sh13 = build_tls_server_hello(cipher=0x1301, negotiated_version=0x0304)
    pkts.append((t, build_ethernet(cli_mac, gw_mac, 0x0800, build_ipv4(cli_ip, web_ip, 6, build_tcp(cli_ip, web_ip, 54001, 443, 1000, 0, 0x02)))))
    t += 0.022
    pkts.append((t, build_ethernet(gw_mac, cli_mac, 0x0800, build_ipv4(web_ip, cli_ip, 6, build_tcp(web_ip, cli_ip, 443, 54001, 2000, 1001, 0x12)))))
    t += 0.002
    pkts.append((t, build_ethernet(cli_mac, gw_mac, 0x0800, build_ipv4(cli_ip, web_ip, 6, build_tcp(cli_ip, web_ip, 54001, 443, 1001, 2001, 0x10)))))
    t += 0.002
    pkts.append((t, build_ethernet(cli_mac, gw_mac, 0x0800, build_ipv4(cli_ip, web_ip, 6, build_tcp(cli_ip, web_ip, 54001, 443, 1001, 2001, 0x18, ch13)))))
    t += 0.025
    pkts.append((t, build_ethernet(gw_mac, cli_mac, 0x0800, build_ipv4(web_ip, cli_ip, 6, build_tcp(web_ip, cli_ip, 443, 54001, 2001, 1001 + len(ch13), 0x18, sh13)))))
    t += 0.020

    # 4. Deprecated TLS 1.0 + weak cipher flow + retransmission
    ch10 = build_tls_client_hello(
        sni="legacy-bank.example",
        ciphers=(0x0004, 0x002F),  # TLS_RSA_WITH_RC4_128_MD5, AES128-SHA
        alpn=("http/1.1",),
        record_version=0x0301,
        client_version=0x0301,
        supported_versions=(),
        include_grease=False,
    )
    pkts.append((t, build_ethernet(cli_mac, gw_mac, 0x0800, build_ipv4(cli_ip, legacy_ip, 6, build_tcp(cli_ip, legacy_ip, 54002, 443, 3000, 0, 0x02)))))
    t += 0.045
    pkts.append((t, build_ethernet(gw_mac, cli_mac, 0x0800, build_ipv4(legacy_ip, cli_ip, 6, build_tcp(legacy_ip, cli_ip, 443, 54002, 4000, 3001, 0x12)))))
    t += 0.002
    pkts.append((t, build_ethernet(cli_mac, gw_mac, 0x0800, build_ipv4(cli_ip, legacy_ip, 6, build_tcp(cli_ip, legacy_ip, 54002, 443, 3001, 4001, 0x18, ch10)))))
    t += 0.030
    # Simulated retransmission of ClientHello
    pkts.append((t, build_ethernet(cli_mac, gw_mac, 0x0800, build_ipv4(cli_ip, legacy_ip, 6, build_tcp(cli_ip, legacy_ip, 54002, 443, 3001, 4001, 0x18, ch10)))))
    t += 0.020

    # 5. Cleartext HTTP request with Authorization Bearer leak
    http_req = (
        b"GET /v1/account?api_key=sk_live_demo12345 HTTP/1.1\r\n"
        b"Host: internal-api.example\r\n"
        b"User-Agent: pcap-lens-demo/1.0\r\n"
        b"Authorization: Bearer eyJhbGciOiJIUzI1NiJ9.demo.sig\r\n"
        b"\r\n"
    )
    http_resp = (
        b"HTTP/1.1 200 OK\r\n"
        b"Content-Type: application/json\r\n"
        b"Content-Length: 15\r\n"
        b"\r\n"
        b'{"status":"ok"}'
    )
    pkts.append((t, build_ethernet(cli_mac, gw_mac, 0x0800, build_ipv4(cli_ip, api_ip, 6, build_tcp(cli_ip, api_ip, 54003, 80, 5000, 0, 0x02)))))
    t += 0.010
    pkts.append((t, build_ethernet(gw_mac, cli_mac, 0x0800, build_ipv4(api_ip, cli_ip, 6, build_tcp(api_ip, cli_ip, 80, 54003, 6000, 5001, 0x12)))))
    t += 0.002
    pkts.append((t, build_ethernet(cli_mac, gw_mac, 0x0800, build_ipv4(cli_ip, api_ip, 6, build_tcp(cli_ip, api_ip, 54003, 80, 5001, 6001, 0x18, http_req)))))
    t += 0.012
    pkts.append((t, build_ethernet(gw_mac, cli_mac, 0x0800, build_ipv4(api_ip, cli_ip, 6, build_tcp(api_ip, cli_ip, 80, 54003, 6001, 5001 + len(http_req), 0x18, http_resp)))))
    t += 0.100

    # 6. SYN scan against internal host across 18 ports
    scanner_ip = "10.0.10.99"
    target_ip = "10.0.10.10"
    for port in range(20, 38):
        pkts.append((t, build_ethernet(rogue_mac, gw_mac, 0x0800, build_ipv4(scanner_ip, target_ip, 6, build_tcp(scanner_ip, target_ip, 60000 + port, port, 9000 + port, 0, 0x02)))))
        t += 0.001

    if pcapng:
        return write_pcapng(path, pkts)
    return write_pcap(path, pkts)
