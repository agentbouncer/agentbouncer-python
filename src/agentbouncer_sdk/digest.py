# src/agentbouncer_sdk/digest.py
from __future__ import annotations

import base64
import hashlib
import hmac
import re

DigestBody = str | bytes | bytearray | memoryview

_SHA256_SEARCH_RE = re.compile(r"(?:^|,\s*)sha-256=:([^:]+):(?:\s*,|$)", re.IGNORECASE)
_STRICT_SHA256_RE = re.compile(r"^sha-256=:([A-Za-z0-9+/]{43}=):$")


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
    match = _SHA256_SEARCH_RE.search(header_value)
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


def verify_raw_content_digest_header(
    body_bytes: bytes,
    raw_header: str | None,
) -> tuple[bool, bool | None, str | None]:
    """Return (present, valid, raw_header) matching TypeScript verifyRequestContentDigest."""
    if not raw_header:
        return (False, None, None)

    trimmed = raw_header.strip()
    match = _STRICT_SHA256_RE.match(trimmed)
    if not match:
        return (True, False, raw_header)

    encoded = match.group(1)
    try:
        expected = base64.b64decode(encoded, validate=True)
    except Exception:
        return (True, False, raw_header)

    if len(expected) != 32 or base64.b64encode(expected).decode("ascii") != encoded:
        return (True, False, raw_header)

    actual = hashlib.sha256(body_bytes).digest()
    return (True, hmac.compare_digest(actual, expected), trimmed)