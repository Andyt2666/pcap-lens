"""TLS ClientHello / ServerHello dissector with JA3, JA3S, JA4, and cipher auditing."""

from __future__ import annotations

import hashlib
import ipaddress
import struct

from pcap_lens.models import TlsHandshakeInfo

TLS_VERSIONS: dict[int, str] = {
    0x0300: "SSLv3",
    0x0301: "TLSv1.0",
    0x0302: "TLSv1.1",
    0x0303: "TLSv1.2",
    0x0304: "TLSv1.3",
}

_JA4_VERSION_MAP: dict[int, str] = {
    0x0304: "13",
    0x0303: "12",
    0x0302: "11",
    0x0301: "10",
    0x0300: "s3",
}

CIPHER_NAMES: dict[int, str] = {
    0x0000: "TLS_NULL_WITH_NULL_NULL",
    0x0004: "TLS_RSA_WITH_RC4_128_MD5",
    0x0005: "TLS_RSA_WITH_RC4_128_SHA",
    0x000A: "TLS_RSA_WITH_3DES_EDE_CBC_SHA",
    0x002F: "TLS_RSA_WITH_AES_128_CBC_SHA",
    0x0035: "TLS_RSA_WITH_AES_256_CBC_SHA",
    0x009C: "TLS_RSA_WITH_AES_128_GCM_SHA256",
    0x009D: "TLS_RSA_WITH_AES_256_GCM_SHA384",
    0x1301: "TLS_AES_128_GCM_SHA256",
    0x1302: "TLS_AES_256_GCM_SHA384",
    0x1303: "TLS_CHACHA20_POLY1305_SHA256",
    0xC011: "TLS_ECDHE_RSA_WITH_RC4_128_SHA",
    0xC013: "TLS_ECDHE_RSA_WITH_AES_128_CBC_SHA",
    0xC014: "TLS_ECDHE_RSA_WITH_AES_256_CBC_SHA",
    0xC02B: "TLS_ECDHE_ECDSA_WITH_AES_128_GCM_SHA256",
    0xC02C: "TLS_ECDHE_ECDSA_WITH_AES_256_GCM_SHA384",
    0xC02F: "TLS_ECDHE_RSA_WITH_AES_128_GCM_SHA256",
    0xC030: "TLS_ECDHE_RSA_WITH_AES_256_GCM_SHA384",
    0xCCA8: "TLS_ECDHE_RSA_WITH_CHACHA20_POLY1305_SHA256",
    0xCCA9: "TLS_ECDHE_ECDSA_WITH_CHACHA20_POLY1305_SHA256",
}

WEAK_CIPHERS: dict[int, str] = {
    0x0000: "NULL cipher",
    0x0001: "NULL-MD5",
    0x0002: "NULL-SHA",
    0x0004: "RC4-128-MD5",
    0x0005: "RC4-128-SHA",
    0x000A: "3DES-EDE-CBC-SHA",
    0xC011: "ECDHE-RSA-RC4-128-SHA",
}


def is_grease(value: int) -> bool:
    """Return True if value matches TLS GREASE pattern 0x?a?a."""
    return (value & 0x0F0F) == 0x0A0A and ((value >> 8) == (value & 0xFF))


def _is_ip_literal(host: str) -> bool:
    try:
        ipaddress.ip_address(host)
        return True
    except ValueError:
        return False


def _format_ja4_alpn(alpn_list: tuple[str, ...]) -> str:
    if not alpn_list:
        return "00"
    first = alpn_list[0].encode("ascii", errors="ignore")
    if not first:
        return "00"
    c0, c1 = chr(first[0]), chr(first[-1])
    if c0.isalnum() and c1.isalnum():
        return f"{c0}{c1}"
    return f"{first[0]:02x}"[:2]


def _parse_extensions(
    ext_bytes: bytes,
) -> tuple[
    tuple[int, ...],
    str | None,
    tuple[str, ...],
    tuple[int, ...],
    tuple[int, ...],
    tuple[int, ...],
    tuple[int, ...],
]:
    ext_ids: list[int] = []
    sni: str | None = None
    alpn: list[str] = []
    supported_groups: list[int] = []
    ec_point_formats: list[int] = []
    sig_algs: list[int] = []
    supported_versions: list[int] = []

    pos = 0
    total = len(ext_bytes)
    while pos + 4 <= total:
        ext_type, ext_len = struct.unpack_from("!HH", ext_bytes, pos)
        pos += 4
        if pos + ext_len > total:
            break
        val = ext_bytes[pos : pos + ext_len]
        pos += ext_len
        ext_ids.append(ext_type)

        if ext_type == 0x0000 and len(val) >= 5:  # SNI
            list_len = struct.unpack_from("!H", val, 0)[0]
            p = 2
            end = min(2 + list_len, len(val))
            while p + 3 <= end:
                name_type = val[p]
                name_len = struct.unpack_from("!H", val, p + 1)[0]
                p += 3
                if p + name_len <= end and name_type == 0:
                    sni = val[p : p + name_len].decode("utf-8", errors="replace")
                    break
                p += name_len

        elif ext_type == 0x000A and len(val) >= 2:  # supported_groups
            list_len = struct.unpack_from("!H", val, 0)[0]
            for off in range(2, min(2 + list_len, len(val) - 1), 2):
                supported_groups.append(struct.unpack_from("!H", val, off)[0])

        elif ext_type == 0x000B and len(val) >= 1:  # ec_point_formats
            fmt_len = val[0]
            for b in val[1 : 1 + fmt_len]:
                ec_point_formats.append(b)

        elif ext_type == 0x000D and len(val) >= 2:  # signature_algorithms
            list_len = struct.unpack_from("!H", val, 0)[0]
            for off in range(2, min(2 + list_len, len(val) - 1), 2):
                sig_algs.append(struct.unpack_from("!H", val, off)[0])

        elif ext_type == 0x0010 and len(val) >= 2:  # ALPN
            list_len = struct.unpack_from("!H", val, 0)[0]
            p = 2
            end = min(2 + list_len, len(val))
            while p < end:
                slen = val[p]
                p += 1
                if p + slen <= end:
                    alpn.append(val[p : p + slen].decode("ascii", errors="replace"))
                p += slen

        elif ext_type == 0x002B and len(val) >= 1:  # supported_versions
            if len(val) == 2:  # ServerHello format (single uint16)
                supported_versions.append(struct.unpack_from("!H", val, 0)[0])
            else:  # ClientHello format (length-prefixed list)
                vlen = val[0]
                for off in range(1, min(1 + vlen, len(val) - 1), 2):
                    supported_versions.append(struct.unpack_from("!H", val, off)[0])

    return (
        tuple(ext_ids),
        sni,
        tuple(alpn),
        tuple(supported_groups),
        tuple(ec_point_formats),
        tuple(sig_algs),
        tuple(supported_versions),
    )


def dissect_tls(
    payload: bytes,
    packet_index: int,
    timestamp: float,
    flow_id: str,
    src_ip: str,
    dst_ip: str,
    src_port: int,
    dst_port: int,
) -> TlsHandshakeInfo | None:
    """Dissect TLS ClientHello or ServerHello from a TCP payload."""
    if len(payload) < 9 or payload[0] != 22:  # ContentType Handshake (22)
        return None
    rec_ver = struct.unpack_from("!H", payload, 1)[0]
    if rec_ver not in (0x0300, 0x0301, 0x0302, 0x0303, 0x0304):
        return None
    rec_len = struct.unpack_from("!H", payload, 3)[0]
    if rec_len < 4 or 5 + rec_len > len(payload):
        # Allow partial-capture parsing if ClientHello body fits in available bytes
        if len(payload) < 43:
            return None

    hs_type = payload[5]
    if hs_type not in (1, 2):  # ClientHello (1) or ServerHello (2)
        return None
    hs_len = int.from_bytes(payload[6:9], "big")
    hs_end = min(9 + hs_len, len(payload))
    body = payload[9:hs_end]
    if len(body) < 35:
        return None

    hs_ver = struct.unpack_from("!H", body, 0)[0]
    pos = 34  # version(2) + random(32)
    sess_len = body[pos]
    pos += 1 + sess_len
    if pos > len(body):
        return None

    if hs_type == 1:  # ClientHello
        if pos + 2 > len(body):
            return None
        cipher_bytes_len = struct.unpack_from("!H", body, pos)[0]
        pos += 2
        if pos + cipher_bytes_len > len(body):
            return None
        ciphers = tuple(
            struct.unpack_from("!H", body, pos + i)[0]
            for i in range(0, cipher_bytes_len - 1, 2)
        )
        pos += cipher_bytes_len
        if pos >= len(body):
            return None
        comp_len = body[pos]
        pos += 1 + comp_len
        ext_bytes = b""
        if pos + 2 <= len(body):
            ext_len = struct.unpack_from("!H", body, pos)[0]
            pos += 2
            ext_bytes = body[pos : pos + ext_len]

        exts, sni, alpn, groups, ec_fmts, sig_algs, sup_vers = _parse_extensions(ext_bytes)

        ng_ciphers = [c for c in ciphers if not is_grease(c)]
        ng_exts = [e for e in exts if not is_grease(e)]
        ng_groups = [g for g in groups if not is_grease(g)]
        ng_sup_vers = [v for v in sup_vers if not is_grease(v)]

        ja3_str = ",".join(
            [
                str(hs_ver),
                "-".join(str(c) for c in ng_ciphers),
                "-".join(str(e) for e in ng_exts),
                "-".join(str(g) for g in ng_groups),
                "-".join(str(f) for f in ec_fmts),
            ]
        )
        ja3_hash = hashlib.md5(ja3_str.encode("ascii")).hexdigest()

        # JA4 fingerprint (FoxIO spec)
        highest_ver = max(ng_sup_vers) if ng_sup_vers else hs_ver
        ja4_ver = _JA4_VERSION_MAP.get(highest_ver, "00")
        sni_ind = "d" if (sni and not _is_ip_literal(sni)) else "i"
        c_count = f"{min(len(ng_ciphers), 99):02d}"
        e_count = f"{min(len(ng_exts), 99):02d}"
        alpn_tag = _format_ja4_alpn(alpn)
        sorted_ciphers = ",".join(f"{c:04x}" for c in sorted(ng_ciphers))
        c_hash = (
            hashlib.sha256(sorted_ciphers.encode("ascii")).hexdigest()[:12]
            if ng_ciphers
            else "000000000000"
        )
        ja4_exts = sorted(e for e in ng_exts if e not in (0x0000, 0x0010))
        ext_part = ",".join(f"{e:04x}" for e in ja4_exts)
        sig_part = ",".join(f"{s:04x}" for s in sig_algs)
        ext_sig_input = f"{ext_part}_{sig_part}" if sig_part else ext_part
        e_hash = (
            hashlib.sha256(ext_sig_input.encode("ascii")).hexdigest()[:12]
            if (ja4_exts or sig_algs)
            else "000000000000"
        )
        ja4 = f"t{ja4_ver}{sni_ind}{c_count}{e_count}{alpn_tag}_{c_hash}_{e_hash}"

        weak_found = tuple(
            CIPHER_NAMES.get(c, WEAK_CIPHERS[c]) for c in ng_ciphers if c in WEAK_CIPHERS
        )
        deprecated = highest_ver <= 0x0302  # SSLv3, TLS 1.0, TLS 1.1

        return TlsHandshakeInfo(
            packet_index=packet_index,
            timestamp=timestamp,
            flow_id=flow_id,
            src_ip=src_ip,
            dst_ip=dst_ip,
            src_port=src_port,
            dst_port=dst_port,
            handshake_type="ClientHello",
            record_version=TLS_VERSIONS.get(rec_ver, f"0x{rec_ver:04x}"),
            handshake_version=TLS_VERSIONS.get(hs_ver, f"0x{hs_ver:04x}"),
            negotiated_version=TLS_VERSIONS.get(highest_ver, f"0x{highest_ver:04x}"),
            sni=sni,
            alpn=alpn,
            ciphers=tuple(ng_ciphers),
            cipher_names=tuple(CIPHER_NAMES.get(c, f"0x{c:04x}") for c in ng_ciphers),
            extensions=tuple(ng_exts),
            supported_groups=tuple(ng_groups),
            ec_point_formats=ec_fmts,
            signature_algorithms=sig_algs,
            ja3=ja3_hash,
            ja3_string=ja3_str,
            ja4=ja4,
            weak_ciphers=weak_found,
            is_deprecated_version=deprecated,
        )

    # ServerHello
    if pos + 3 > len(body):
        return None
    cipher = struct.unpack_from("!H", body, pos)[0]
    pos += 3  # cipher(2) + compression_method(1)
    ext_bytes = b""
    if pos + 2 <= len(body):
        ext_len = struct.unpack_from("!H", body, pos)[0]
        pos += 2
        ext_bytes = body[pos : pos + ext_len]
    exts, _sni, alpn, _grps, _fmts, _sigs, sup_vers = _parse_extensions(ext_bytes)
    ng_exts = [e for e in exts if not is_grease(e)]
    ja3s_str = ",".join([str(hs_ver), str(cipher), "-".join(str(e) for e in ng_exts)])
    ja3s_hash = hashlib.md5(ja3s_str.encode("ascii")).hexdigest()
    neg_ver = sup_vers[0] if sup_vers else hs_ver
    weak_found = (
        (CIPHER_NAMES.get(cipher, WEAK_CIPHERS[cipher]),) if cipher in WEAK_CIPHERS else ()
    )
    return TlsHandshakeInfo(
        packet_index=packet_index,
        timestamp=timestamp,
        flow_id=flow_id,
        src_ip=src_ip,
        dst_ip=dst_ip,
        src_port=src_port,
        dst_port=dst_port,
        handshake_type="ServerHello",
        record_version=TLS_VERSIONS.get(rec_ver, f"0x{rec_ver:04x}"),
        handshake_version=TLS_VERSIONS.get(hs_ver, f"0x{hs_ver:04x}"),
        negotiated_version=TLS_VERSIONS.get(neg_ver, f"0x{neg_ver:04x}"),
        alpn=alpn,
        ciphers=(cipher,),
        cipher_names=(CIPHER_NAMES.get(cipher, f"0x{cipher:04x}"),),
        extensions=tuple(ng_exts),
        ja3s=ja3s_hash,
        ja3s_string=ja3s_str,
        weak_ciphers=weak_found,
        is_deprecated_version=(neg_ver <= 0x0302),
    )
