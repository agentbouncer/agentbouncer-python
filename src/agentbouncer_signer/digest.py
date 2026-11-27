from __future__ import annotations

import base64
import hashlib
import hmac
import re

DigestBody = str | bytes | bytearray | memoryview

_SHA256_HEADER_RE = re.compile(r"(?:^|,\s*)sha-256=:([^:]+):(?:\s*,|$)", re.IGNORECASE)


def body_to_bytes(body: DigestBody) -> bytes:
    if isinstance(body, str):
        return body.encode("utf-8")
    if isinstance(body, bytes):
        return body
    return bytes(body)


def create_content_digest(body: DigestBody) -> str:
    """Compute an RFC 9530 SHA-256 Content-Digest header value."""
    digest = base64.b64encode(hashlib.sha256(body_to_bytes(body)).digest()).decode("ascii")
    return f"sha-256=:{digest}:"


def verify_content_digest(body: DigestBody, header_value: str) -> bool:
    """Verify an RFC 9530 SHA-256 Content-Digest header value in constant time."""
    match = _SHA256_HEADER_RE.search(header_value)
    if not match:
        return False

    try:
        expected = base64.b64decode(match.group(1), validate=True)
    except Exception:
        return False

    if len(expected) != 32:
        return False

    actual = hashlib.sha256(body_to_bytes(body)).digest()
    return hmac.compare_digest(actual, expected)