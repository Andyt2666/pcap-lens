"""Tests for L2-L7 protocol dissectors (Link, IPv4/6, ARP, TCP/UDP/ICMP, DNS, TLS, HTTP)."""

from __future__ import annotations

import ipaddress
import struct

from pcap_lens.dissectors import dissect_packet
from pcap_lens.dissectors.dns import dissect_dns, shannon_entropy
from pcap_lens.dissectors.http import parse_http_stream
from pcap_lens.dissectors.tls import dissect_tls
from pcap_lens.models import RawPacket
from pcap_lens.writer import (
    build_arp,
    build_dns_query,
    build_dns_response,
    build_ethernet,
    build_ipv4,
    build_ipv6,
    build_tcp,
    build_tls_client_hello,
    build_tls_server_hello,
    build_udp,
    internet_checksum,
)


def _raw(data: bytes, link_type: int = 1, idx: int = 0, ts: float = 1.0) -> RawPacket:
    return RawPacket(
        index=idx,
        timestamp=ts,
        incl_len=len(data),
        orig_len=len(data),
        link_type=link_type,
        data=data,
    )


def test_vlan_qinq_and_ipv4_checksum_and_tcp_options() -> None:
    tcp_opts = struct.pack("!BBHBB", 2, 4, 1460, 3, 3) + bytes([7]) + struct.pack("!BB", 4, 2) + struct.pack("!BBII", 8, 10, 12345, 67890)
    tcp = build_tcp("10.0.0.1", "10.0.0.2", 44444, 443, 100, 0, 0x02, options=tcp_opts)
    ip = build_ipv4("10.0.0.1", "10.0.0.2", 6, tcp, ttl=55)
    # QinQ: outer VLAN 100, inner VLAN 200
    frame = (
        bytes.fromhex("aabbcc000002aabbcc000001")
        + struct.pack("!HHHHHH", 0x88A8, 100, 0x8100, 200, 0x0800, 0)[:10]
        + ip
    )
    pkt = dissect_packet(_raw(frame))
    assert pkt.link.vlan_ids == (100, 200)
    assert pkt.network is not None
    assert pkt.network.checksum_valid is True
    assert pkt.network.ttl == 55
    assert pkt.transport is not None
    assert pkt.transport.checksum_valid is True
    assert pkt.transport.mss == 1460
    assert pkt.transport.window_scale == 7
    assert pkt.transport.sack_permitted is True
    assert pkt.transport.ts_val == 12345
    assert pkt.transport.ts_ecr == 67890


def test_ipv4_bad_checksum_flag_and_ipv4_options() -> None:
    udp = build_udp("10.1.1.1", "10.1.1.2", 5000, 5001, b"abc")
    # Build IPv4 with 4-byte NOP options (IHL=6 -> 24 bytes)
    total_len = 24 + len(udp)
    hdr_wo = struct.pack(
        "!BBHHHBBH4s4s",
        0x46, 0, total_len, 1, 0, 64, 17, 0,
        ipaddress.IPv4Address("10.1.1.1").packed,
        ipaddress.IPv4Address("10.1.1.2").packed,
    ) + b"\x01\x01\x01\x00"
    csum = internet_checksum(hdr_wo)
    ip_with_opts = hdr_wo[:10] + struct.pack("!H", csum) + hdr_wo[12:] + udp
    pkt = dissect_packet(_raw(ip_with_opts, link_type=101))
    assert pkt.network is not None
    assert pkt.network.options_len == 4
    assert pkt.network.checksum_valid is True

    # Now corrupt IPv4 checksum
    bad_ip = build_ipv4("10.1.1.1", "10.1.1.2", 17, udp, corrupt_checksum=True)
    pkt_bad = dissect_packet(_raw(bad_ip, link_type=101))
    assert pkt_bad.network is not None
    assert pkt_bad.network.checksum_valid is False
    assert any("checksum" in w.lower() for w in pkt_bad.dissect_warnings)


def test_ipv6_with_extension_headers_and_linux_sll() -> None:
    udp = build_udp("2001:db8::1", "2001:db8::2", 1111, 2222, b"v6payload")
    # Hop-by-Hop (0) -> next_hdr=17 (UDP), len=(0+1)*8 = 8 bytes
    hbh = struct.pack("!BB6x", 17, 0)
    ip6 = build_ipv6("2001:db8::1", "2001:db8::2", 0, hbh + udp)
    # Linux SLL v1 header (16 bytes)
    sll = struct.pack("!HHH6s2xH", 0, 1, 6, bytes.fromhex("112233445566"), 0x86DD) + ip6
    pkt = dissect_packet(_raw(sll, link_type=113))
    assert pkt.link.protocol == "LINUX_SLL"
    assert pkt.network is not None
    assert pkt.network.version == 6
    assert pkt.network.ext_headers == ("HOPOPT",)
    assert pkt.transport is not None
    assert pkt.transport.protocol == "UDP"
    assert pkt.transport.checksum_valid is True
    assert pkt.payload == b"v6payload"


def test_arp_and_gratuitous_arp() -> None:
    arp = build_arp(2, "aa:bb:cc:dd:ee:ff", "192.168.1.1", "aa:bb:cc:dd:ee:ff", "192.168.1.1")
    frame = build_ethernet("aa:bb:cc:dd:ee:ff", "ff:ff:ff:ff:ff:ff", 0x0806, arp)
    pkt = dissect_packet(_raw(frame))
    assert pkt.app_protocol == "ARP"
    assert pkt.network is not None and pkt.network.arp is not None
    assert pkt.network.arp.is_gratuitous is True
    assert pkt.network.arp.opcode_name == "REPLY"


def test_dns_compression_and_loop_safety() -> None:
    resp = build_dns_response(
        0xCAFE,
        "svc.prod.example",
        qtype=1,
        rcode=0,
        answers=[(1, ipaddress.IPv4Address("1.2.3.4").packed)],
        use_pointer=True,
    )
    msg = dissect_dns(resp, packet_index=0, timestamp=1.0)
    assert msg is not None
    assert msg.is_response is True
    assert msg.questions[0].qname == "svc.prod.example"
    assert msg.answers[0].name == "svc.prod.example"
    assert msg.answers[0].rdata_summary == "1.2.3.4"
    assert msg.parse_error is None

    # Crafted compression pointer loop at offset 12 pointing to itself
    loop_dns = struct.pack("!HHHHHH", 0x1234, 0x0100, 1, 0, 0, 0) + b"\xc0\x0c\x00\x01\x00\x01"
    loop_msg = dissect_dns(loop_dns, packet_index=1, timestamp=1.0)
    assert loop_msg is not None
    assert loop_msg.parse_error is not None
    assert "loop" in loop_msg.parse_error.lower()

    assert shannon_entropy("aaaa") == 0.0
    assert shannon_entropy("7a9f4c2b8e1d6f0a3c5e") > 3.5


def test_tls_ja3_ja3s_ja4_and_weak_audit() -> None:
    ch = build_tls_client_hello(
        sni="api.example.com",
        ciphers=(0x1301, 0x1302, 0xC02F),
        alpn=("h2", "http/1.1"),
        supported_versions=(0x0304, 0x0303),
        include_grease=True,
    )
    info = dissect_tls(ch, 0, 1.0, "flow1", "10.0.0.1", "93.184.216.34", 50000, 443)
    assert info is not None
    assert info.handshake_type == "ClientHello"
    assert info.sni == "api.example.com"
    assert info.alpn == ("h2", "http/1.1")
    assert info.negotiated_version == "TLSv1.3"
    # GREASE (0x0a0a) must be excluded from JA3 & JA4
    assert 0x0A0A not in info.ciphers
    assert 0x0A0A not in info.extensions
    assert info.ja3 is not None and len(info.ja3) == 32
    assert info.ja4 is not None
    assert info.ja4.startswith("t13d0306h2_")
    assert info.weak_ciphers == ()
    assert info.is_deprecated_version is False

    # Weak TLS 1.0 with RC4
    ch_weak = build_tls_client_hello(
        sni=None,
        ciphers=(0x0004,),
        alpn=(),
        record_version=0x0301,
        client_version=0x0301,
        supported_versions=(),
        include_grease=False,
    )
    weak_info = dissect_tls(ch_weak, 1, 1.0, "flow2", "10.0.0.1", "10.0.0.2", 50001, 443)
    assert weak_info is not None
    assert weak_info.is_deprecated_version is True
    assert weak_info.weak_ciphers
    assert weak_info.ja4 is not None and weak_info.ja4.startswith("t10i")

    # ServerHello JA3S
    sh = build_tls_server_hello(cipher=0x1301, negotiated_version=0x0304)
    sh_info = dissect_tls(sh, 2, 1.1, "flow1", "93.184.216.34", "10.0.0.1", 443, 50000)
    assert sh_info is not None
    assert sh_info.handshake_type == "ServerHello"
    assert sh_info.ja3s is not None and len(sh_info.ja3s) == 32


def test_http_parser_and_secret_leaks() -> None:
    stream = (
        b"POST /login?api_key=secret123 HTTP/1.1\r\n"
        b"Host: auth.example\r\n"
        b"Authorization: Basic dXNlcjpwYXNz\r\n"
        b"Content-Length: 4\r\n\r\n"
        b"test"
    )
    txs = parse_http_stream(stream, "flow1", "c2s", 5, 10.0)
    assert len(txs) == 1
    assert txs[0].method == "POST"
    assert txs[0].host == "auth.example"
    assert len(txs[0].credential_leaks) == 2
