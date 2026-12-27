#src/agentbouncer_sdk/ucp_resolver.py
from __future__ import annotations

import asyncio
import ipaddress
import re
import time
from typing import Any, Mapping, Sequence
from urllib.parse import urlsplit

import httpx

from .contracts import validate_public_jwk
from .jwk_crypto import SUPPORTED_JWS_ALGS, compute_jwk_thumbprint

DEFAULT_TRUSTED_UCP_DOMAINS = ("ucp.goog", "www.google.com")
MIN_CACHE_TTL_MS = 60_000
DEFAULT_MAX_CACHE_TTL_MS = 86_400_000  # 24h cap per Google UCP spec
MAX_CACHED_PROFILES = 500
MAX_PROFILE_BYTES = 512 * 1024

_PROFILE_DICT_RE = re.compile(r'(?:^|,)\s*profile\s*=\s*"([^"\\]+)"', re.IGNORECASE)
_MAX_AGE_RE = re.compile(r"(?:^|,|\s)max-age\s*=\s*(\d+)", re.IGNORECASE)


def parse_ucp_agent_header(raw_value: str | None) -> str | None:
    """Extract https:// profile URL from RFC 8941 UCP-Agent dictionary header."""
    if not raw_value:
        return None
    trimmed = raw_value.strip()
    if not trimmed or len(trimmed) > 2048:
        return None

    extracted: str | None = None
    m = _PROFILE_DICT_RE.search(trimmed)
    if m:
        extracted = m.group(1).strip()
    elif trimmed.startswith('"') and trimmed.endswith('"') and len(trimmed) > 2:
        extracted = trimmed[1:-1].strip()
    elif trimmed.startswith("https://") and " " not in trimmed and ";" not in trimmed:
        extracted = trimmed

    if not extracted:
        return None

    parsed = urlsplit(extracted)
    if parsed.scheme.lower() != "https" or not parsed.hostname or parsed.username or parsed.password or parsed.fragment:
        return None
    q = f"?{parsed.query}" if parsed.query else ""
    port_suffix = f":{parsed.port}" if parsed.port and parsed.port != 443 else ""
    host = f"[{parsed.hostname.lower()}]" if ":" in parsed.hostname else parsed.hostname.lower()
    return f"https://{host}{port_suffix}{parsed.path or '/'}{q}"


def canonical_ucp_origin(profile_url: str) -> str | None:
    parsed = urlsplit(profile_url)
    if parsed.scheme.lower() != "https" or not parsed.hostname:
        return None
    port_suffix = f":{parsed.port}" if parsed.port and parsed.port != 443 else ""
    host = f"[{parsed.hostname.lower()}]" if ":" in parsed.hostname else parsed.hostname.lower()
    return f"https://{host}{port_suffix}"


def is_google_ucp_host(hostname: str) -> bool:
    h = hostname.lower()
    return h == "ucp.goog" or h.endswith(".ucp.goog") or h in ("www.google.com", "google.com")


def is_safe_public_hostname(hostname: str) -> bool:
    clean = hostname.strip().lower().strip("[]")
    if (
        not clean
        or clean == "localhost"
        or clean.endswith(".localhost")
        or clean.endswith(".local")
        or clean.endswith(".internal")
        or clean.endswith(".arpa")
    ):
        return False

    try:
        ip = ipaddress.ip_address(clean)
        if (
            ip.is_private
            or ip.is_loopback
            or ip.is_link_local
            or ip.is_multicast
            or ip.is_reserved
            or ip.is_unspecified
        ):
            return False
        # CGNAT 100.64.0.0/10
        if isinstance(ip, ipaddress.IPv4Address) and ip in ipaddress.ip_network("100.64.0.0/10"):
            return False
        return True
    except ValueError:
        return "." in clean


def _matches_domain_allowlist(hostname: str, allowed_domains: Sequence[str]) -> bool:
    h = hostname.lower()
    for dom in allowed_domains:
        d = dom.lower().strip().lstrip(".")
        if d and (h == d or h.endswith(f".{d}")):
            return True
    return False


def _parse_cache_control_max_age_ms(cache_control: str | None, max_ttl_ms: int) -> int:
    if not cache_control:
        return min(3_600_000, max_ttl_ms)
    lower = cache_control.lower()
    if "no-store" in lower:
        return MIN_CACHE_TTL_MS
    m = _MAX_AGE_RE.search(lower)
    if not m:
        return min(3_600_000, max_ttl_ms)
    seconds = int(m.group(1))
    if seconds <= 0:
        return MIN_CACHE_TTL_MS
    return max(MIN_CACHE_TTL_MS, min(seconds * 1000, max_ttl_ms))


def _extract_keys_from_ucp_doc(doc: Any) -> list[dict[str, Any]]:
    if not isinstance(doc, dict):
        return []

    candidate_arrays: list[list[Any]] = []
    if isinstance(doc.get("keys"), list):
        candidate_arrays.append(doc["keys"])
    if isinstance(doc.get("signing_keys"), list):
        candidate_arrays.append(doc["signing_keys"])
    ucp_obj = doc.get("ucp")
    if isinstance(ucp_obj, dict) and isinstance(ucp_obj.get("signing_keys"), list):
        candidate_arrays.append(ucp_obj["signing_keys"])
    jwks_obj = doc.get("jwks")
    if isinstance(jwks_obj, dict) and isinstance(jwks_obj.get("keys"), list):
        candidate_arrays.append(jwks_obj["keys"])

    parsed_keys: list[dict[str, Any]] = []
    seen_kids: set[str] = set()

    for arr in candidate_arrays:
        for raw_key in arr[:100]:
            if not isinstance(raw_key, dict) or "d" in raw_key:
                continue

            kty = raw_key.get("kty")
            base: dict[str, Any] = {"kty": kty}
            if kty == "EC":
                base["crv"] = raw_key.get("crv")
                base["x"] = raw_key.get("x")
                base["y"] = raw_key.get("y")
            elif kty == "OKP":
                base["crv"] = raw_key.get("crv")
                base["x"] = raw_key.get("x")
            elif kty == "RSA":
                base["n"] = raw_key.get("n")
                base["e"] = raw_key.get("e")
            else:
                continue

            raw_alg = raw_key.get("alg")
            if isinstance(raw_alg, str) and raw_alg in SUPPORTED_JWS_ALGS:
                base["alg"] = raw_alg
            if raw_key.get("use") == "sig":
                base["use"] = "sig"

            try:
                clean_jwk = validate_public_jwk(base)
                raw_kid = raw_key.get("kid")
                kid = (
                    raw_kid.strip()[:200]
                    if isinstance(raw_kid, str) and raw_kid.strip()
                    else compute_jwk_thumbprint(clean_jwk)
                )
            except Exception:
                continue

            if kid in seen_kids:
                continue
            seen_kids.add(kid)

            default_alg = (
                "EdDSA"
                if kty == "OKP"
                else (
                    "ES256"
                    if clean_jwk.get("crv") == "P-256"
                    else "ES384"
                    if clean_jwk.get("crv") == "P-384"
                    else "ES512"
                    if kty == "EC"
                    else "RS256"
                )
            )
            parsed_keys.append(
                {
                    "kid": kid,
                    "jwk": {**clean_jwk, "kid": kid},
                    "alg": clean_jwk.get("alg") or default_alg,
                    "notBefore": None,
                    "expiresAt": None,
                }
            )

    return parsed_keys


class UcpProfileResolver:
    def __init__(
        self,
        *,
        http_client: httpx.AsyncClient,
        ucp_options: Mapping[str, Any] | None = None,
    ) -> None:
        cfg = dict(ucp_options) if ucp_options else {}
        self._http = http_client
        self._enabled = bool(cfg.get("enabled", True))
        self._dynamic = bool(cfg.get("dynamic_key_discovery", cfg.get("dynamicKeyDiscovery", True)))
        self._allow_open = bool(cfg.get("allow_open_discovery", cfg.get("allowOpenDiscovery", False)))
        raw_trusted = cfg.get("trusted_domains") or cfg.get("trustedDomains")
        self._trusted_domains = list(raw_trusted) if isinstance(raw_trusted, Sequence) and not isinstance(raw_trusted, str) else list(DEFAULT_TRUSTED_UCP_DOMAINS)
        raw_max_age = cfg.get("max_cache_age_ms", cfg.get("maxCacheAgeMs", DEFAULT_MAX_CACHE_TTL_MS))
        self._max_cache_ms = max(MIN_CACHE_TTL_MS, min(int(raw_max_age), DEFAULT_MAX_CACHE_TTL_MS))
        # url -> (provider_dict, expires_at_ms)
        self._cache: dict[str, tuple[dict[str, Any], int]] = {}
        self._locks: dict[str, asyncio.Lock] = {}

    @property
    def enabled(self) -> bool:
        return self._enabled

    async def resolve_provider(
        self,
        profile_url: str,
        required_kid: str | None = None,
    ) -> dict[str, Any] | None:
        if not self._enabled or not self._dynamic:
            return None

        norm_url = parse_ucp_agent_header(profile_url)
        if not norm_url:
            return None

        parsed = urlsplit(norm_url)
        hostname = parsed.hostname
        if parsed.scheme != "https" or not hostname or not is_safe_public_hostname(hostname):
            return None

        is_trusted = _matches_domain_allowlist(hostname, self._trusted_domains)
        if not is_trusted and not self._allow_open:
            return None

        now_ms = int(time.time() * 1000)
        cached = self._cache.get(norm_url)
        if cached and cached[1] > now_ms:
            if not required_kid or any(k["kid"] == required_kid for k in cached[0]["keys"]):
                return cached[0]
            if cached[1] - now_ms > self._max_cache_ms - MIN_CACHE_TTL_MS:
                return cached[0]

        lock = self._locks.setdefault(norm_url, asyncio.Lock())
        async with lock:
            now_ms = int(time.time() * 1000)
            cached = self._cache.get(norm_url)
            if cached and cached[1] > now_ms:
                if not required_kid or any(k["kid"] == required_kid for k in cached[0]["keys"]):
                    return cached[0]
                if cached[1] - now_ms > self._max_cache_ms - MIN_CACHE_TTL_MS:
                    return cached[0]

            return await self._fetch_and_cache(norm_url, hostname, is_trusted)

    async def _fetch_and_cache(
        self,
        norm_url: str,
        hostname: str,
        is_trusted: bool,
    ) -> dict[str, Any] | None:
        try:
            res = await self._http.get(
                norm_url,
                headers={"accept": "application/json, application/jwk-set+json"},
                timeout=5.0,
                follow_redirects=False,
            )
            if res.is_redirect or res.status_code != 200 or len(res.content) > MAX_PROFILE_BYTES:
                return None

            doc = res.json()
            keys = _extract_keys_from_ucp_doc(doc)
            if not keys:
                return None

            origin = canonical_ucp_origin(norm_url) or f"https://{hostname.lower()}"
            is_google = is_google_ucp_host(hostname)
            host_slug = re.sub(r"[^a-z0-9-]+", "-", hostname.lower()).strip("-")

            provider: dict[str, Any] = {
                "id": "prov_google_ucp" if is_google else f"ucp:{hostname.lower()}",
                "slug": "google-ucp" if is_google else f"ucp-{host_slug}"[:120],
                "name": "Google UCP" if is_google else f"UCP Agent ({hostname.lower()})",
                "kind": "AGENT_PLATFORM" if is_google else "EXTERNAL_UCP_AGENT",
                "tier": "TIER_1" if is_trusted else "TIER_2",
                "status": "RECOGNIZED" if is_google else "VERIFIED",
                "isTrusted": True,
                "trustScore": 95 if is_trusted else 78,
                "abuseScore": 0,
                "identityConfidence": 95 if is_trusted else 80,
                "securityPosture": 95 if is_trusted else 80,
                "signatureAgent": origin,
                "keys": keys,
                "passports": [
                    {
                        "scheme": "google_ucp" if is_google else "ucp",
                        "assertionType": "UCP_AGENT_PROFILE",
                        "issuer": origin,
                        "status": "ACTIVE",
                        "subject": norm_url,
                        "score": 95 if is_trusted else 78,
                        "expiresAt": None,
                    }
                ],
            }

            ttl_ms = _parse_cache_control_max_age_ms(res.headers.get("cache-control"), self._max_cache_ms)
            now_ms = int(time.time() * 1000)
            if len(self._cache) >= MAX_CACHED_PROFILES:
                self._cache = {k: v for k, v in self._cache.items() if v[1] > now_ms}
                if len(self._cache) >= MAX_CACHED_PROFILES:
                    self._cache.pop(next(iter(self._cache)))

            self._cache[norm_url] = (provider, now_ms + ttl_ms)
            return provider
        except Exception:
            return None