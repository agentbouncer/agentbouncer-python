# src/agentbouncer_sdk/signer.py
from __future__ import annotations

import base64
import json
import os
import re
import time
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Mapping
from urllib.parse import urlsplit

from .digest import DigestBody, body_to_bytes, create_content_digest
from .errors import AgentBouncerError
from .jwk_crypto import b64url_encode, load_private_jwk_signer

if TYPE_CHECKING:
    from .integrations import AgentBouncerHttpxAuth, AgentBouncerRequestsAuth

_BEARER_RE = re.compile(r"^Bearer\s+(.+)$", re.IGNORECASE)
_SUPPORTED_SIGNER_TAGS = frozenset({"web-bot-auth", "ucp-rest-request"})


@dataclass(frozen=True)
class SignedRequest:
    url: str
    method: str
    headers: dict[str, str]
    body: bytes | None


def sf_string(value: str) -> str:
    if any(ord(ch) < 0x20 or ord(ch) > 0x7E for ch in value):
        raise AgentBouncerError(
            "Structured field string contains invalid ASCII characters.",
            code="invalid_header_parameter",
        )
    escaped = value.replace("\\", "\\\\").replace('"', '\\"')
    return f'"{escaped}"'


def _normalize_signature_agent(value: str) -> str:
    trimmed = value.strip()
    if trimmed.startswith('"') and trimmed.endswith('"') and len(trimmed) >= 2:
        try:
            decoded = json.loads(trimmed)
        except Exception as exc:
            raise AgentBouncerError("Invalid quoted Signature-Agent value.", code="invalid_signature_agent", cause=exc) from exc
        if not isinstance(decoded, str) or not decoded.strip():
            raise AgentBouncerError("Signature-Agent is required.", code="missing_signature_agent")
        return sf_string(decoded.strip().rstrip("/"))

    cleaned = trimmed.rstrip("/")
    if not cleaned:
        raise AgentBouncerError("Signature-Agent is required.", code="missing_signature_agent")
    return sf_string(cleaned)


def _normalize_ucp_profile_header(value: str) -> str:
    trimmed = value.strip().strip('"')
    if trimmed.lower().startswith("profile="):
        return trimmed
    return f"profile={sf_string(trimmed)}"


def _normalize_bearer_token(value: str) -> str:
    trimmed = value.strip()
    match = _BEARER_RE.match(trimmed)
    return match.group(1).strip() if match else trimmed


def _canonicalize_field_value(value: str) -> str:
    if "\r" in value or "\n" in value:
        raise AgentBouncerError("Header values must not contain CR/LF.", code="invalid_header_value")
    return value.strip(" \t")


def derive_rfc9421_components(url: str, method: str) -> dict[str, str]:
    parsed = urlsplit(url)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https") or not parsed.hostname:
        raise AgentBouncerError("Request URL must include http/https scheme and hostname.", code="invalid_request_url")

    host = parsed.hostname.lower()
    if ":" in host and not host.startswith("["):
        host = f"[{host}]"

    try:
        port = parsed.port
    except ValueError as exc:
        raise AgentBouncerError("Request URL contains an invalid port.", code="invalid_request_url", cause=exc) from exc

    if port is None or (scheme == "http" and port == 80) or (scheme == "https" and port == 443):
        authority = host
    else:
        authority = f"{host}:{port}"

    path = parsed.path or "/"
    query = f"?{parsed.query}"
    request_target = f"{path}?{parsed.query}" if parsed.query else path

    return {
        "@method": method.upper(),
        "@authority": authority,
        "@scheme": scheme,
        "@target-uri": f"{scheme}://{authority}{request_target}",
        "@request-target": request_target,
        "@path": path,
        "@query": query,
    }


class AgentBouncerSigner:
    """Signs outbound AI agent HTTP, MCP, and UCP requests using RFC 9421."""

    def __init__(
        self,
        *,
        private_jwk: Mapping[str, Any],
        signature_agent: str,
        key_id: str | None = None,
        tag: str = "web-bot-auth",
        label: str | None = None,
        expires_in_ms: int = 60_000,
    ) -> None:
        resolved_kid = (
            key_id
            if key_id is not None
            else (private_jwk.get("kid") if isinstance(private_jwk.get("kid"), str) else None)
        )
        if not resolved_kid or not resolved_kid.strip():
            raise AgentBouncerError("A signing key ID is required.", code="missing_signing_key_id")
        if not signature_agent or not signature_agent.strip():
            raise AgentBouncerError("Signature-Agent is required.", code="missing_signature_agent")

        resolved_tag = tag.strip() if tag else "web-bot-auth"
        if resolved_tag not in _SUPPORTED_SIGNER_TAGS:
            raise AgentBouncerError(
                "This SDK supports only the web-bot-auth tag (or ucp-rest-request for UCP).",
                code="unsupported_signature_tag",
            )

        if isinstance(expires_in_ms, bool) or not isinstance(expires_in_ms, int) or not (1_000 <= expires_in_ms <= 300_000):
            raise AgentBouncerError("expires_in_ms must be an integer between 1000 and 300000.", code="invalid_signature_window")

        try:
            self._http_sig_alg, self._sign_fn = load_private_jwk_signer(private_jwk)
        except AgentBouncerError:
            raise
        except Exception as exc:
            raise AgentBouncerError("Failed to import private JWK.", code="invalid_private_jwk", cause=exc) from exc

        self._key_id = resolved_kid.strip()
        sf_string(self._key_id)
        self._raw_agent_input = signature_agent.strip()
        self._signature_agent = _normalize_signature_agent(signature_agent)
        self._tag = resolved_tag
        self._label = (label or "").strip() or ("sig-ucp" if resolved_tag == "ucp-rest-request" else "sig1")
        self._expires_in_ms = expires_in_ms

    def sign(
        self,
        *,
        url: str,
        method: str = "GET",
        headers: Mapping[str, str] | None = None,
        body: DigestBody | None = None,
        access_token: str | None = None,
    ) -> SignedRequest:
        upper_method = method.upper()
        if body is not None and upper_method in ("GET", "HEAD"):
            raise AgentBouncerError(f"{upper_method} requests cannot contain a body.", code="body_not_allowed")

        body_bytes = body_to_bytes(body) if body is not None else None
        lower_headers: dict[str, str] = {}
        out_headers: dict[str, str] = {}
        orig_case_by_lower: dict[str, str] = {}

        if headers:
            for k, v in headers.items():
                lk = k.lower()
                if lk in ("signature", "signature-input"):
                    continue
                clean_v = _canonicalize_field_value(v)
                if lk in lower_headers:
                    combined = f"{lower_headers[lk]}, {clean_v}"
                    lower_headers[lk] = combined
                    out_headers[orig_case_by_lower[lk]] = combined
                else:
                    lower_headers[lk] = clean_v
                    orig_case_by_lower[lk] = k
                    out_headers[k] = clean_v

        def _set_header(display_name: str, value: str) -> None:
            lk = display_name.lower()
            clean_v = _canonicalize_field_value(value)
            if lk in orig_case_by_lower:
                del out_headers[orig_case_by_lower[lk]]
            orig_case_by_lower[lk] = display_name
            out_headers[display_name] = clean_v
            lower_headers[lk] = clean_v

        is_ucp = self._tag == "ucp-rest-request"
        if is_ucp:
            if "ucp-agent" not in lower_headers:
                _set_header("UCP-Agent", _normalize_ucp_profile_header(self._raw_agent_input))
        else:
            _set_header("Signature-Agent", self._signature_agent)

        if access_token:
            _set_header("Authorization", f"Bearer {_normalize_bearer_token(access_token)}")

        if body is not None and "content-type" not in lower_headers:
            default_ct = "text/plain;charset=UTF-8" if isinstance(body, str) else "application/octet-stream"
            _set_header("Content-Type", default_ct)

        covered = (
            ["@method", "@path", "@authority", *(["@query"] if urlsplit(url).query else [])]
            if is_ucp
            else ["@authority", "signature-agent", "@method", "@path", "@query"]
        )
        if "content-type" in lower_headers:
            covered.append("content-type")
        if is_ucp and "authorization" in lower_headers:
            covered.append("authorization")

        method_requires_digest = upper_method in ("POST", "PUT", "PATCH")
        if body_bytes is not None or method_requires_digest or "content-digest" in lower_headers:
            _set_header("Content-Digest", create_content_digest(body_bytes if body_bytes is not None else b""))
            covered.append("content-digest")

        if is_ucp and "idempotency-key" in lower_headers:
            covered.append("idempotency-key")

        derived = derive_rfc9421_components(url, upper_method)
        now_ms = int(time.time() * 1000)
        created = now_ms // 1000
        expires = max(created + 1, (now_ms + self._expires_in_ms) // 1000)
        nonce = b64url_encode(os.urandom(32))

        covered_serialized = " ".join(sf_string(c) for c in covered)
        sig_params = (
            f"({covered_serialized})"
            f";created={created}"
            f";keyid={sf_string(self._key_id)}"
            f";alg={sf_string(self._http_sig_alg)}"
            f";expires={expires}"
            f";nonce={sf_string(nonce)}"
            f";tag={sf_string(self._tag)}"
        )

        base_lines = [
            f"{sf_string(comp)}: {derived[comp] if comp.startswith('@') else lower_headers[comp]}"
            for comp in covered
        ]
        base_lines.append(f'"@signature-params": {sig_params}')

        raw_sig = self._sign_fn("\n".join(base_lines).encode("utf-8"))
        encoded_sig = base64.b64encode(raw_sig).decode("ascii")

        _set_header("Signature-Input", f"{self._label}={sig_params}")
        _set_header("Signature", f"{self._label}=:{encoded_sig}:")

        return SignedRequest(url=url, method=upper_method, headers=out_headers, body=body_bytes)

    def sign_json(
        self,
        *,
        url: str,
        json_data: Any,
        method: str = "POST",
        headers: Mapping[str, str] | None = None,
        access_token: str | None = None,
    ) -> SignedRequest:
        merged_headers = dict(headers) if headers else {}
        if not any(k.lower() == "content-type" for k in merged_headers):
            merged_headers["Content-Type"] = "application/json"
        serialized = json.dumps(json_data, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
        return self.sign(url=url, method=method, headers=merged_headers, body=serialized, access_token=access_token)

    def httpx_auth(self, *, access_token: str | None = None) -> AgentBouncerHttpxAuth:
        from .integrations import create_httpx_auth

        return create_httpx_auth(self, access_token=access_token)

    def requests_auth(self, *, access_token: str | None = None) -> AgentBouncerRequestsAuth:
        from .integrations import create_requests_auth

        return create_requests_auth(self, access_token=access_token)


def create_agent_bouncer_signer(
    *,
    private_jwk: Mapping[str, Any],
    signature_agent: str,
    key_id: str | None = None,
    tag: str = "web-bot-auth",
    label: str | None = None,
    expires_in_ms: int = 60_000,
) -> AgentBouncerSigner:
    return AgentBouncerSigner(
        private_jwk=private_jwk,
        signature_agent=signature_agent,
        key_id=key_id,
        tag=tag,
        label=label,
        expires_in_ms=expires_in_ms,
    )