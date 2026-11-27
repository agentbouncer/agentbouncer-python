from __future__ import annotations

import base64
import hashlib
import json
import os
import re
import time
from dataclasses import dataclass
from typing import TYPE_CHECKING, Any, Mapping
from urllib.parse import urlsplit

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

from .digest import DigestBody, body_to_bytes, create_content_digest
from .errors import AgentBouncerError

if TYPE_CHECKING:
    from .integrations import AgentBouncerHttpxAuth, AgentBouncerRequestsAuth

_BEARER_RE = re.compile(r"^Bearer\s+(.+)$", re.IGNORECASE)


@dataclass(frozen=True)
class SignedRequest:
    url: str
    method: str
    headers: dict[str, str]
    body: bytes | None


def _b64url_decode(value: str) -> bytes:
    padded = value + "=" * (-len(value) % 4)
    return base64.urlsafe_b64decode(padded.encode("ascii"))


def _b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def _b64url_to_int(value: str) -> int:
    return int.from_bytes(_b64url_decode(value), "big")


def _sf_string(value: str) -> str:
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
            raise AgentBouncerError(
                "Invalid quoted Signature-Agent value.",
                code="invalid_signature_agent",
                cause=exc,
            ) from exc
        if not isinstance(decoded, str) or not decoded.strip():
            raise AgentBouncerError("Signature-Agent is required.", code="missing_signature_agent")
        return _sf_string(decoded.strip().rstrip("/"))

    cleaned = trimmed.rstrip("/")
    if not cleaned:
        raise AgentBouncerError("Signature-Agent is required.", code="missing_signature_agent")
    return _sf_string(cleaned)


def _normalize_bearer_token(value: str) -> str:
    trimmed = value.strip()
    match = _BEARER_RE.match(trimmed)
    return match.group(1).strip() if match else trimmed


def _canonicalize_field_value(value: str) -> str:
    if "\r" in value or "\n" in value:
        raise AgentBouncerError("Header values must not contain CR/LF.", code="invalid_header_value")
    return value.strip(" \t")


def _derive_components(url: str, method: str) -> dict[str, str]:
    parsed = urlsplit(url)
    scheme = parsed.scheme.lower()
    if scheme not in ("http", "https") or not parsed.hostname:
        raise AgentBouncerError(
            "Request URL must include http/https scheme and hostname.",
            code="invalid_request_url",
        )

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

    return {
        "@method": method,
        "@authority": authority,
        "@path": path,
        "@query": query,
    }


class _LoadedKey:
    def __init__(self, jwk: Mapping[str, Any]) -> None:
        kty = jwk.get("kty")
        alg = jwk.get("alg")

        if kty == "OKP" and jwk.get("crv") == "Ed25519":
            if alg not in (None, "EdDSA", "Ed25519"):
                raise AgentBouncerError(f"Unsupported Ed25519 JWK alg: {alg}", code="unsupported_jwk_algorithm")
            raw_d = jwk.get("d")
            if not isinstance(raw_d, str) or not raw_d:
                raise AgentBouncerError("Private Ed25519 JWK must include 'd'.", code="invalid_private_jwk")
            priv = ed25519.Ed25519PrivateKey.from_private_bytes(_b64url_decode(raw_d))
            raw_x = jwk.get("x")
            if isinstance(raw_x, str) and raw_x:
                if priv.public_key().public_bytes_raw() != _b64url_decode(raw_x):
                    raise AgentBouncerError("Ed25519 JWK 'x' does not match private key 'd'.", code="invalid_private_jwk")
            self.http_sig_alg = "ed25519"
            self._sign_fn = lambda data: priv.sign(data)
            return

        if kty == "RSA":
            for field in ("n", "e", "d", "p", "q"):
                if not isinstance(jwk.get(field), str) or not jwk[field]:
                    raise AgentBouncerError(f"Private RSA JWK must include '{field}'.", code="invalid_private_jwk")
            n = _b64url_to_int(jwk["n"])
            e = _b64url_to_int(jwk["e"])
            d = _b64url_to_int(jwk["d"])
            p = _b64url_to_int(jwk["p"])
            q = _b64url_to_int(jwk["q"])
            dp = _b64url_to_int(jwk["dp"]) if isinstance(jwk.get("dp"), str) else rsa.rsa_crt_dmp1(d, p)
            dq = _b64url_to_int(jwk["dq"]) if isinstance(jwk.get("dq"), str) else rsa.rsa_crt_dmq1(d, q)
            qi = _b64url_to_int(jwk["qi"]) if isinstance(jwk.get("qi"), str) else rsa.rsa_crt_iqmp(p, q)

            rsa_priv = rsa.RSAPrivateNumbers(p, q, d, dp, dq, qi, rsa.RSAPublicNumbers(e, n)).private_key()
            if alg in (None, "PS512"):
                self.http_sig_alg = "rsa-pss-sha512"
                self._sign_fn = lambda data: rsa_priv.sign(
                    data,
                    padding.PSS(mgf=padding.MGF1(hashes.SHA512()), salt_length=64),
                    hashes.SHA512(),
                )
                return
            if alg == "RS256":
                self.http_sig_alg = "rsa-v1_5-sha256"
                self._sign_fn = lambda data: rsa_priv.sign(data, padding.PKCS1v15(), hashes.SHA256())
                return
            raise AgentBouncerError(f"Unsupported RSA JWK alg: {alg}", code="unsupported_jwk_algorithm")

        if kty == "EC":
            crv = jwk.get("crv")
            for field in ("d", "x", "y"):
                if not isinstance(jwk.get(field), str) or not jwk[field]:
                    raise AgentBouncerError(f"Private EC JWK must include '{field}'.", code="invalid_private_jwk")
            if crv == "P-256" and alg in (None, "ES256"):
                curve: ec.EllipticCurve = ec.SECP256R1()
                hash_alg: hashes.HashAlgorithm = hashes.SHA256()
                coord_size = 32
                self.http_sig_alg = "ecdsa-p256-sha256"
            elif crv == "P-384" and alg in (None, "ES384"):
                curve = ec.SECP384R1()
                hash_alg = hashes.SHA384()
                coord_size = 48
                self.http_sig_alg = "ecdsa-p384-sha384"
            else:
                raise AgentBouncerError(f"Unsupported EC JWK curve/alg: {crv}/{alg}", code="unsupported_jwk_algorithm")

            pub_nums = ec.EllipticCurvePublicNumbers(_b64url_to_int(jwk["x"]), _b64url_to_int(jwk["y"]), curve)
            ec_priv = ec.EllipticCurvePrivateNumbers(_b64url_to_int(jwk["d"]), pub_nums).private_key()

            def _sign_ec(data: bytes) -> bytes:
                der = ec_priv.sign(data, ec.ECDSA(hash_alg))
                r, s = decode_dss_signature(der)
                return r.to_bytes(coord_size, "big") + s.to_bytes(coord_size, "big")

            self._sign_fn = _sign_ec
            return

        raise AgentBouncerError(f"Unsupported JWK key type: {kty}", code="unsupported_jwk")

    def sign(self, data: bytes) -> bytes:
        return self._sign_fn(data)


class AgentBouncerSigner:
    """Signs outbound AI agent HTTP and MCP requests using RFC 9421 (web-bot-auth)."""

    def __init__(
        self,
        *,
        private_jwk: Mapping[str, Any],
        signature_agent: str,
        key_id: str | None = None,
        tag: str = "web-bot-auth",
        expires_in_ms: int = 60_000,
    ) -> None:
        resolved_kid = key_id if key_id is not None else (
            private_jwk.get("kid") if isinstance(private_jwk.get("kid"), str) else None
        )
        if not resolved_kid or not resolved_kid.strip():
            raise AgentBouncerError("A signing key ID is required.", code="missing_signing_key_id")

        if not signature_agent or not signature_agent.strip():
            raise AgentBouncerError("Signature-Agent is required.", code="missing_signature_agent")

        resolved_tag = tag.strip() if tag else "web-bot-auth"
        if resolved_tag != "web-bot-auth":
            raise AgentBouncerError(
                "This SDK supports only the web-bot-auth tag.",
                code="unsupported_signature_tag",
            )

        if isinstance(expires_in_ms, bool) or not isinstance(expires_in_ms, int) or not (1_000 <= expires_in_ms <= 300_000):
            raise AgentBouncerError(
                "expires_in_ms must be an integer between 1000 and 300000.",
                code="invalid_signature_window",
            )

        try:
            self._key = _LoadedKey(private_jwk)
        except AgentBouncerError:
            raise
        except Exception as exc:
            raise AgentBouncerError("Failed to import private JWK.", code="invalid_private_jwk", cause=exc) from exc

        self._key_id = resolved_kid.strip()
        _sf_string(self._key_id)
        self._signature_agent = _normalize_signature_agent(signature_agent)
        self._tag = resolved_tag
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

        # Case-insensitive header map preserving normalized lowercase keys for canonicalization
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

        _set_header("Signature-Agent", self._signature_agent)

        if access_token:
            _set_header("Authorization", f"Bearer {_normalize_bearer_token(access_token)}")

        if body is not None and "content-type" not in lower_headers:
            default_ct = "text/plain;charset=UTF-8" if isinstance(body, str) else "application/octet-stream"
            _set_header("Content-Type", default_ct)

        covered = ["@authority", "signature-agent", "@method", "@path", "@query"]

        if "content-type" in lower_headers:
            covered.append("content-type")

        method_requires_digest = upper_method in ("POST", "PUT", "PATCH")
        if body_bytes is not None or method_requires_digest or "content-digest" in lower_headers:
            _set_header("Content-Digest", create_content_digest(body_bytes if body_bytes is not None else b""))
            covered.append("content-digest")

        derived = _derive_components(url, upper_method)

        now_ms = int(time.time() * 1000)
        created = now_ms // 1000
        expires = (now_ms + self._expires_in_ms) // 1000
        if expires <= created:
            expires = created + 1

        nonce = _b64url_encode(os.urandom(32))

        covered_serialized = " ".join(_sf_string(c) for c in covered)
        sig_params = (
            f"({covered_serialized})"
            f";created={created}"
            f";keyid={_sf_string(self._key_id)}"
            f";alg={_sf_string(self._key.http_sig_alg)}"
            f";expires={expires}"
            f";nonce={_sf_string(nonce)}"
            f";tag={_sf_string(self._tag)}"
        )

        base_lines: list[str] = []
        for comp in covered:
            comp_val = derived[comp] if comp.startswith("@") else lower_headers[comp]
            base_lines.append(f"{_sf_string(comp)}: {comp_val}")
        base_lines.append(f'"@signature-params": {sig_params}')

        signature_base = "\n".join(base_lines).encode("utf-8")
        raw_sig = self._key.sign(signature_base)
        encoded_sig = base64.b64encode(raw_sig).decode("ascii")

        _set_header("Signature-Input", f"sig1={sig_params}")
        _set_header("Signature", f"sig1=:{encoded_sig}:")

        return SignedRequest(
            url=url,
            method=upper_method,
            headers=out_headers,
            body=body_bytes,
        )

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
        return self.sign(
            url=url,
            method=method,
            headers=merged_headers,
            body=serialized,
            access_token=access_token,
        )

    def httpx_auth(self, *, access_token: str | None = None) -> AgentBouncerHttpxAuth:
        """Return an httpx.Auth instance compatible with httpx.Client, httpx.AsyncClient, and MCP SDK."""
        from .integrations import create_httpx_auth

        return create_httpx_auth(self, access_token=access_token)

    def requests_auth(self, *, access_token: str | None = None) -> AgentBouncerRequestsAuth:
        """Return a requests.auth.AuthBase instance compatible with requests."""
        from .integrations import create_requests_auth

        return create_requests_auth(self, access_token=access_token)


def create_agent_bouncer_signer(
    *,
    private_jwk: Mapping[str, Any],
    signature_agent: str,
    key_id: str | None = None,
    tag: str = "web-bot-auth",
    expires_in_ms: int = 60_000,
) -> AgentBouncerSigner:
    return AgentBouncerSigner(
        private_jwk=private_jwk,
        signature_agent=signature_agent,
        key_id=key_id,
        tag=tag,
        expires_in_ms=expires_in_ms,
    )


def compute_jwk_thumbprint(jwk: Mapping[str, Any]) -> str:
    """Compute an RFC 7638 SHA-256 JWK thumbprint (useful as kid / key_id)."""
    kty = jwk.get("kty")
    if kty == "OKP":
        members = {"crv": jwk["crv"], "kty": "OKP", "x": jwk["x"]}
    elif kty == "EC":
        members = {"crv": jwk["crv"], "kty": "EC", "x": jwk["x"], "y": jwk["y"]}
    elif kty == "RSA":
        members = {"e": jwk["e"], "kty": "RSA", "n": jwk["n"]}
    else:
        raise AgentBouncerError(f"Unsupported JWK kty for thumbprint: {kty}", code="unsupported_jwk")

    canonical = json.dumps(members, separators=(",", ":"), sort_keys=True).encode("utf-8")
    return _b64url_encode(hashlib.sha256(canonical).digest())


def generate_ed25519_jwk_pair(kid: str | None = None) -> tuple[dict[str, str], dict[str, str]]:
    """Generate a fresh (private_jwk, public_jwk) Ed25519 keypair."""
    priv = ed25519.Ed25519PrivateKey.generate()
    d = _b64url_encode(priv.private_bytes_raw())
    x = _b64url_encode(priv.public_key().public_bytes_raw())

    public_jwk: dict[str, str] = {"kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "x": x}
    resolved_kid = kid or compute_jwk_thumbprint(public_jwk)
    public_jwk["kid"] = resolved_kid

    private_jwk = {**public_jwk, "d": d}
    return private_jwk, public_jwk