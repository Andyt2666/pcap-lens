"""HTTP/1.x stream parser and cleartext credential/secret exposure detector."""

from __future__ import annotations

import re

from pcap_lens.models import HttpTransaction

_HTTP_METHODS = (
    b"GET ",
    b"POST ",
    b"PUT ",
    b"DELETE ",
    b"PATCH ",
    b"HEAD ",
    b"OPTIONS ",
    b"CONNECT ",
)

_SENSITIVE_QUERY_RE = re.compile(
    r"(?:^|[?&])(api[_-]?key|token|secret|password|passwd|access_token|auth)=([^&\s]+)",
    re.IGNORECASE,
)


def parse_http_stream(
    data: bytes,
    flow_id: str,
    direction: str,
    start_packet: int,
    timestamp: float,
) -> list[HttpTransaction]:
    """Parse HTTP/1.x requests or responses from a reassembled TCP stream."""
    if not data:
        return []
    transactions: list[HttpTransaction] = []
    pos = 0
    total = len(data)

    while pos < total:
        # Skip leading CRLF
        while pos < total and data[pos : pos + 2] == b"\r\n":
            pos += 2
        if pos >= total:
            break

        is_req = any(data[pos:].startswith(m) for m in _HTTP_METHODS)
        is_resp = data[pos:].startswith(b"HTTP/1.")
        if not (is_req or is_resp):
            break

        hdr_end = data.find(b"\r\n\r\n", pos)
        if hdr_end == -1:
            hdr_block = data[pos:]
            body_start = total
        else:
            hdr_block = data[pos:hdr_end]
            body_start = hdr_end + 4

        lines = hdr_block.decode("iso-8859-1", errors="replace").split("\r\n")
        if not lines:
            break
        start_line = lines[0]
        headers: dict[str, str] = {}
        for line in lines[1:]:
            if ":" in line:
                k, v = line.split(":", 1)
                headers[k.strip().lower()] = v.strip()

        clen_str = headers.get("content-length")
        content_length: int | None = None
        if clen_str and clen_str.isdigit():
            content_length = int(clen_str)

        leaks: list[str] = []
        auth = headers.get("authorization", "")
        if auth:
            scheme = auth.split(" ", 1)[0]
            leaks.append(f"Cleartext Authorization header ({scheme})")
        if "x-api-key" in headers:
            leaks.append("Cleartext X-API-Key header")

        if is_req:
            parts = start_line.split(" ", 2)
            if len(parts) < 2:
                break
            method = parts[0]
            target = parts[1]
            version = parts[2] if len(parts) > 2 else "HTTP/1.1"
            if _SENSITIVE_QUERY_RE.search(target):
                leaks.append("Sensitive credential/token parameter in query string")
            transactions.append(
                HttpTransaction(
                    flow_id=flow_id,
                    direction=direction,
                    kind="request",
                    start_packet=start_packet,
                    timestamp=timestamp,
                    method=method,
                    target=target,
                    version=version,
                    host=headers.get("host"),
                    user_agent=headers.get("user-agent"),
                    content_type=headers.get("content-type"),
                    content_length=content_length,
                    headers=headers,
                    credential_leaks=tuple(leaks),
                )
            )
        else:
            parts = start_line.split(" ", 2)
            if len(parts) < 2 or not parts[1].isdigit():
                break
            version = parts[0]
            status_code = int(parts[1])
            reason = parts[2] if len(parts) > 2 else ""
            set_cookie = headers.get("set-cookie", "")
            if set_cookie and "secure" not in set_cookie.lower():
                leaks.append("Set-Cookie over cleartext HTTP without Secure flag")
            transactions.append(
                HttpTransaction(
                    flow_id=flow_id,
                    direction=direction,
                    kind="response",
                    start_packet=start_packet,
                    timestamp=timestamp,
                    status_code=status_code,
                    reason=reason,
                    version=version,
                    content_type=headers.get("content-type"),
                    content_length=content_length,
                    headers=headers,
                    credential_leaks=tuple(leaks),
                )
            )

        if content_length is not None and body_start + content_length <= total:
            pos = body_start + content_length
        else:
            break

    return transactions
