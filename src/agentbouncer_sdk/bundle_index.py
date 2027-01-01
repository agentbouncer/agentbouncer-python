# src/agentbouncer_sdk/bundle_index.py
from __future__ import annotations

import re
import time
from collections import OrderedDict
from dataclasses import dataclass
from typing import Any, Callable, Mapping, Sequence
from urllib.parse import urlsplit

from .contracts import canonical_signature_agent
from .jwk_crypto import compute_jwk_thumbprint, load_public_jwk_verifier, parse_iso_ms
from .ucp_resolver import canonical_ucp_origin

WELL_KNOWN_DIR_SUFFIX = "/.well-known/http-message-signatures-directory"
WELL_KNOWN_UCP_SUFFIXES = ("/.well-known/ucp.json", "/.well-known/ucp")
_DICT_MEMBER_RE = re.compile(r'^([a-zA-Z0-9_.*-]+)=\s*("[^"]+")(?:\s*;.*)?$')

VerifierTuple = tuple[str, Callable[[bytes, bytes], bool]]


def normalize_canonical_agent_url(raw_val: str | None) -> str | None:
    if not raw_val:
        return None
    raw = raw_val.strip()
    m = _DICT_MEMBER_RE.match(raw)
    if m:
        raw = m.group(2)
    try:
        canonical = canonical_signature_agent(raw)
        lower = canonical.lower()
        if lower.endswith(WELL_KNOWN_DIR_SUFFIX):
            canonical = canonical[: -len(WELL_KNOWN_DIR_SUFFIX)] or canonical
        else:
            for sfx in WELL_KNOWN_UCP_SUFFIXES:
                if lower.endswith(sfx):
                    canonical = canonical[: -len(sfx)] or canonical
                    break
        parsed = urlsplit(canonical)
        if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment:
            return None
        return canonical
    except Exception:
        return None


def _make_cached_verifier_loader(jwk: Mapping[str, Any]) -> Callable[[str | None], VerifierTuple]:
    by_alg: dict[str, VerifierTuple] = {}

    def _loader(expected_alg: str | None = None) -> VerifierTuple:
        cache_key = expected_alg if expected_alg is not None else "__default__"
        cached = by_alg.get(cache_key)
        if cached is None:
            cached = load_public_jwk_verifier(jwk, expected_alg=expected_alg)
            by_alg[cache_key] = cached
        return cached

    return _loader


@dataclass(frozen=True)
class IndexedProviderEntry:
    provider: dict[str, Any]
    key: dict[str, Any]
    jwk_thumbprint: str
    get_verifier: Callable[[str | None], VerifierTuple]


@dataclass(frozen=True)
class IndexedProjectKeyEntry:
    project_key: dict[str, Any]
    normalized_agent: str
    jwk_thumbprint: str
    get_verifier: Callable[[str | None], VerifierTuple]


class CompiledBundleIndex:
    def __init__(self, bundle: Mapping[str, Any]) -> None:
        self._project_key_by_locator: dict[str, IndexedProjectKeyEntry] = {}
        self._project_key_by_kid: dict[str, IndexedProjectKeyEntry] = {}
        self._provider_key_by_exact: dict[str, IndexedProviderEntry] = {}
        self._provider_key_by_origin: dict[str, IndexedProviderEntry] = {}
        self._passport_issuers: dict[str, dict[str, Any]] = {}
        self._oauth_issuers: dict[str, dict[str, Any]] = {}

        self._revoked_locators: set[str] = set()
        self._sanctioned_principals: dict[str, dict[str, Any]] = {}
        self._revoked_mandates: set[str] = set()

        for pk in bundle.get("projectKeys", []):
            norm_agent = normalize_canonical_agent_url(pk.get("signatureAgent"))
            if not norm_agent:
                continue
            pub_jwk = pk["publicJwk"]
            entry = IndexedProjectKeyEntry(
                project_key=pk,
                normalized_agent=norm_agent,
                jwk_thumbprint=compute_jwk_thumbprint(pub_jwk),
                get_verifier=_make_cached_verifier_loader(pub_jwk),
            )
            self._project_key_by_locator[f"{norm_agent}\0{pk['kid']}"] = entry
            if pk["kid"] not in self._project_key_by_kid:
                self._project_key_by_kid[pk["kid"]] = entry

        for prov in bundle.get("providers", []):
            norm_agent = normalize_canonical_agent_url(prov.get("signatureAgent"))
            if not norm_agent:
                continue
            ucp_orig = canonical_ucp_origin(norm_agent)
            for key in prov.get("keys", []):
                jwk_obj = key["jwk"]
                p_entry = IndexedProviderEntry(
                    provider=prov,
                    key=key,
                    jwk_thumbprint=compute_jwk_thumbprint(jwk_obj),
                    get_verifier=_make_cached_verifier_loader(jwk_obj),
                )
                exact_loc = f"{norm_agent}\0{key['kid']}"
                if exact_loc not in self._provider_key_by_exact:
                    self._provider_key_by_exact[exact_loc] = p_entry
                if ucp_orig:
                    orig_loc = f"{ucp_orig}\0{key['kid']}"
                    if orig_loc not in self._provider_key_by_origin:
                        self._provider_key_by_origin[orig_loc] = p_entry

        for pi in bundle.get("passportIssuers", []):
            self._passport_issuers[pi["issuer"]] = pi

        for oi in bundle.get("oauthIssuers", []):
            self._oauth_issuers[oi["issuer"]] = oi

        threat_delta = bundle.get("threatDelta")
        if isinstance(threat_delta, Mapping):
            self.apply_threat_delta(threat_delta)

    def apply_threat_delta(self, delta: Mapping[str, Any]) -> None:
        self._revoked_locators = set(delta.get("revokedKeyLocators") or [])
        self._revoked_mandates = set(delta.get("revokedMandateIds") or [])
        next_principals: dict[str, dict[str, Any]] = {}
        for sp in delta.get("sanctionedPrincipals") or []:
            exp_raw = sp.get("expiresAt")
            next_principals[sp["anchorId"]] = {
                "action": sp["action"],
                "abuseScore": int(sp.get("abuseScore", 100)),
                "expiresAtMs": parse_iso_ms(exp_raw) if isinstance(exp_raw, str) and exp_raw else None,
            }
        self._sanctioned_principals = next_principals

    def find_project_key(self, normalized_agent: str | None, kid: str) -> IndexedProjectKeyEntry | None:
        if not normalized_agent:
            return None
        return self._project_key_by_locator.get(f"{normalized_agent}\0{kid}")

    def find_any_project_key_by_kid(self, kid: str) -> IndexedProjectKeyEntry | None:
        return self._project_key_by_kid.get(kid)

    def find_provider_key(
        self,
        candidates: Sequence[str],
        kid: str,
        allow_origin_match: bool,
    ) -> IndexedProviderEntry | None:
        for agent in candidates:
            exact = self._provider_key_by_exact.get(f"{agent}\0{kid}")
            if exact is not None:
                return exact
        if allow_origin_match:
            for agent in candidates:
                by_orig = self._provider_key_by_origin.get(f"{agent}\0{kid}")
                if by_orig is not None:
                    return by_orig
        return None

    def get_passport_issuer(self, issuer: str) -> dict[str, Any] | None:
        return self._passport_issuers.get(issuer)

    def get_oauth_issuer(self, issuer: str) -> dict[str, Any] | None:
        return self._oauth_issuers.get(issuer)

    def is_key_revoked(self, canonical_agent: str, kid: str) -> bool:
        return f"{canonical_agent}\0{kid}" in self._revoked_locators

    def get_principal_sanction(
        self,
        anchor_id: str | None,
        now_ms: int | None = None,
    ) -> dict[str, Any] | None:
        if not anchor_id:
            return None
        entry = self._sanctioned_principals.get(anchor_id)
        if entry is None:
            return None
        eff_now = now_ms if now_ms is not None else int(time.time() * 1000)
        exp_ms = entry.get("expiresAtMs")
        if isinstance(exp_ms, int) and exp_ms <= eff_now:
            return None
        return entry

    def is_mandate_revoked(self, mandate_id: str | None) -> bool:
        if not mandate_id:
            return False
        return mandate_id in self._revoked_mandates


_INDEX_CACHE: OrderedDict[int, tuple[Mapping[str, Any], CompiledBundleIndex]] = OrderedDict()
_MAX_CACHED_BUNDLES = 16


def get_compiled_bundle_index(bundle: Mapping[str, Any]) -> CompiledBundleIndex:
    key = id(bundle)
    cached = _INDEX_CACHE.get(key)
    if cached is not None and cached[0] is bundle:
        _INDEX_CACHE.move_to_end(key)
        return cached[1]

    compiled = CompiledBundleIndex(bundle)
    _INDEX_CACHE[key] = (bundle, compiled)
    while len(_INDEX_CACHE) > _MAX_CACHED_BUNDLES:
        _INDEX_CACHE.popitem(last=False)
    return compiled