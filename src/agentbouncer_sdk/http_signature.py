# src/agentbouncer_sdk/http_signature.py
from __future__ import annotations

import base64
import hashlib
import re
import time
from typing import Any, Mapping
from urllib.parse import urlsplit

from .contracts import canonical_signature_agent
from .jwk_crypto import load_public_jwk_verifier, parse_iso_ms
from .signer import derive_rfc9421_components, sf_string
from .stores import ReplayStore

MAX_WINDOW_SECONDS = 300
CLOCK_SKEW_SECONDS = 30
SUPPORTED_TAGS = frozenset({"web-bot-auth"})
WELL_KNOWN_DIR_SUFFIX = "/.well-known/http-message-signatures-directory"

_DICT_MEMBER_RE = re.compile(r'^([a-zA-Z0-9_.*-]+)=\s*("(?:[^"\\]|\\.)*")(?:\s*;.*)?$')
_LABEL_PREFIX_RE = re.compile(r"^([a-z_*][a-z0-9_.*-]*)\s*=\s*\((.*)\)\s*(.*)$")
_BYTE_SEQ_RE = re.compile(r"^([a-z_*][a-z0-9_.*-]*)\s*=\s*:([A-Za-z0-9+/=]+):\s*$")


def _normalize_signature_agent(raw_val: str | None) -> str | None:
    if not raw_val:
        return None
    raw = raw_val.strip()
    m = _DICT_MEMBER_RE.match(raw)
    if m:
        raw = m.group(2)
    try:
        canonical = canonical_signature_agent(raw)
        if canonical.lower().endswith(WELL_KNOWN_DIR_SUFFIX):
            canonical = canonical[: -len(WELL_KNOWN_DIR_SUFFIX)] or canonical
        parsed = urlsplit(canonical)
        if parsed.scheme != "https" or not parsed.hostname or parsed.username or parsed.password or parsed.query or parsed.fragment:
            return None
        return canonical
    except Exception:
        return None


def _extract_dict_string_member(raw_header: str, member_key: str) -> str | None:
    """Extract RFC 8941 dictionary string member (e.g. sig1="https://...") for ;key="sig1"."""
    for part in raw_header.split(","):
        m = _DICT_MEMBER_RE.match(part.strip())
        if m and m.group(1) == member_key:
            return m.group(2)
    return None


def _parse_sf_quoted(s: str, idx: int) -> tuple[str, int] | None:
    if idx >= len(s) or s[idx] != '"':
        return None
    idx += 1
    out: list[str] = []
    while idx < len(s):
        ch = s[idx]
        if ch == "\\":
            idx += 1
            if idx >= len(s) or s[idx] not in ('"', "\\"):
                return None
            out.append(s[idx])
            idx += 1
        elif ch == '"':
            return ("".join(out), idx + 1)
        elif ord(ch) < 0x20 or ord(ch) > 0x7E:
            return None
        else:
            out.append(ch)
            idx += 1
    return None


def _parse_signature_input(raw_input: str | None) -> dict[str, Any] | None:
    """Parse single-entry RFC 8941 Signature-Input inner list + parameters."""
    if not raw_input or "," in raw_input:
        # Reject empty or multi-signature dictionaries (must be single entry matching TS SDK)
        if not raw_input:
            return None

    trimmed = raw_input.strip()
    m = _LABEL_PREFIX_RE.match(trimmed)
    if not m:
        return None
    sig_label = m.group(1)

    # Re-scan balanced '(' ... ')' carefully in case quoted strings contain ')'
    eq_idx = trimmed.index("=")
    pos = eq_idx + 1
    while pos < len(trimmed) and trimmed[pos] in " \t":
        pos += 1
    if pos >= len(trimmed) or trimmed[pos] != "(":
        return None
    pos += 1

    components: list[tuple[str, str | None]] = []  # (name, optional_dict_key)
    seen_names: set[str] = set()

    while pos < len(trimmed):
        while pos < len(trimmed) and trimmed[pos] in " \t":
            pos += 1
        if pos < len(trimmed) and trimmed[pos] == ")":
            pos += 1
            break
        parsed_comp = _parse_sf_quoted(trimmed, pos)
        if not parsed_comp:
            return None
        comp_name, pos = parsed_comp
        if not comp_name or comp_name in seen_names:
            return None

        dict_key: str | None = None
        if pos < len(trimmed) and trimmed[pos] == ";":
            pos += 1
            if not trimmed.startswith("key=", pos):
                return None
            pos += 4
            parsed_key = _parse_sf_quoted(trimmed, pos)
            if not parsed_key or parsed_key[0] != sig_label:
                return None
            dict_key, pos = parsed_key[0], parsed_key[1]

        if pos < len(trimmed) and trimmed[pos] not in (" ", "\t", ")"):
            return None
        seen_names.add(comp_name)
        components.append((comp_name, dict_key))
    else:
        return None

    # Parse outer parameters: ;k=v
    params_ordered: list[tuple[str, str | int]] = []
    params_map: dict[str, str | int] = {}
    while pos < len(trimmed):
        while pos < len(trimmed) and trimmed[pos] in " \t":
            pos += 1
        if pos >= len(trimmed):
            break
        if trimmed[pos] != ";":
            return None
        pos += 1
        while pos < len(trimmed) and trimmed[pos] in " \t":
            pos += 1
        key_start = pos
        while pos < len(trimmed) and (trimmed[pos].islower() or trimmed[pos].isdigit() or trimmed[pos] in "_-.*"):
            pos += 1
        pkey = trimmed[key_start:pos]
        if not pkey or pkey in params_map or pos >= len(trimmed) or trimmed[pos] != "=":
            return None
        pos += 1
        if pos >= len(trimmed):
            return None
        if trimmed[pos] == '"':
            p_str = _parse_sf_quoted(trimmed, pos)
            if not p_str:
                return None
            pval: str | int = p_str[0]
            pos = p_str[1]
        else:
            int_start = pos
            if trimmed[pos] == "-":
                pos += 1
            while pos < len(trimmed) and trimmed[pos].isdigit():
                pos += 1
            num_txt = trimmed[int_start:pos]
            if not num_txt or num_txt == "-":
                return None
            pval = int(num_txt)
        params_map[pkey] = pval
        params_ordered.append((pkey, pval))

    keyid = params_map.get("keyid")
    tag = params_map.get("tag")
    created = params_map.get("created")
    expires = params_map.get("expires")

    if (
        not isinstance(keyid, str)
        or not keyid
        or not isinstance(tag, str)
        or not isinstance(created, int)
        or not isinstance(expires, int)
        or created < 0
        or expires <= created
    ):
        return None

    comp_tokens = [
        f"{sf_string(name)};key={sf_string(dkey)}" if dkey is not None else sf_string(name)
        for name, dkey in components
    ]
    param_tokens = [
        f";{k}={sf_string(v) if isinstance(v, str) else v}" for k, v in params_ordered
    ]
    canonical_sig_params = f"({' '.join(comp_tokens)}){''.join(param_tokens)}"

    return {
        "label": sig_label,
        "keyid": keyid,
        "tag": tag,
        "alg": params_map.get("alg") if isinstance(params_map.get("alg"), str) else None,
        "created": created,
        "expires": expires,
        "components": components,
        "covered": [name for name, _ in components],
        "canonical_sig_params": canonical_sig_params,
    }


def _extract_signature_bytes(raw_signature: str, expected_label: str) -> bytes | None:
    m = _BYTE_SEQ_RE.match(raw_signature.strip())
    if not m or m.group(1) != expected_label:
        return None
    try:
        return base64.b64decode(m.group(2), validate=True)
    except Exception:
        return None


async def verify_http_signature(
    *,
    bundle: dict[str, Any],
    url: str,
    method: str,
    headers: Mapping[str, str],
    body_present: bool,
    body_digest: str | None,
    expected_tag: str | None,
    replay_store: ReplayStore,
) -> dict[str, Any]:
    lower_headers = {k.lower(): v for k, v in headers.items()}
    raw_sig = lower_headers.get("signature")
    raw_sig_input = lower_headers.get("signature-input")
    raw_sig_agent = lower_headers.get("signature-agent")
    sig_agent = _normalize_signature_agent(raw_sig_agent)
    upper_method = (method or "GET").upper()

    if not raw_sig and not raw_sig_input:
        return {"status": "absent"}

    parsed_input = _parse_signature_input(raw_sig_input)
    keyid = parsed_input["keyid"] if parsed_input else None
    tag = parsed_input["tag"] if parsed_input else None

    def _fail(reason: str, detail: str, checks: dict[str, str]) -> dict[str, Any]:
        return {
            "status": "invalid",
            "reason": reason,
            "detail": detail,
            "checks": checks,
            "signatureAgent": sig_agent,
            "keyid": keyid,
            "tag": tag,
        }

    if not raw_sig or not raw_sig_input:
        return _fail("incomplete_signature", "Both Signature and Signature-Input are required.", {"signature": "invalid"})

    if not parsed_input:
        return _fail(
            "malformed_signature_input",
            "Signature-Input does not match the supported signature profile.",
            {"signature": "invalid", "timestamp": "invalid", "policy": "blocked"},
        )

    if not sig_agent:
        return _fail(
            "signature_agent_required",
            "Signature-Agent header is required.",
            {"signature": "invalid", "policy": "blocked"},
        )

    created: int = parsed_input["created"]
    expires: int = parsed_input["expires"]
    covered: list[str] = parsed_input["covered"]
    now_sec = int(time.time())

    if created > now_sec + CLOCK_SKEW_SECONDS:
        return _fail("not_yet_valid", "Signature is not yet valid.", {"signature": "unknown", "timestamp": "not_yet_valid", "policy": "blocked"})
    if expires < now_sec - CLOCK_SKEW_SECONDS:
        return _fail("expired", "Signature is expired.", {"signature": "unknown", "timestamp": "expired", "policy": "blocked"})
    if expires - created > MAX_WINDOW_SECONDS:
        return _fail("window_too_long", "Signature validity window exceeds 300 seconds.", {"signature": "unknown", "timestamp": "window_too_long", "policy": "blocked"})

    project_key = next(
        (
            pk
            for pk in bundle.get("projectKeys", [])
            if pk["kid"] == keyid and _normalize_signature_agent(pk["signatureAgent"]) == sig_agent
        ),
        None,
    )

    provider: dict[str, Any] | None = None
    provider_key: dict[str, Any] | None = None
    if not project_key:
        for cand in bundle.get("providers", []):
            if _normalize_signature_agent(cand["signatureAgent"]) == sig_agent:
                pk_match = next((k for k in cand.get("keys", []) if k["kid"] == keyid), None)
                if pk_match:
                    provider = cand
                    provider_key = pk_match
                    break

    if not project_key and not provider_key:
        if any(pk["kid"] == keyid for pk in bundle.get("projectKeys", [])):
            return _fail(
                "signature_agent_mismatch",
                f'Signature-Agent header does not match the configured Signature-Agent for project key "{keyid}".',
                {"signature": "unknown", "signatureAgent": "mismatch", "timestamp": "valid", "projectKey": "known", "policy": "blocked"},
            )
        return _fail(
            "unknown_keyid",
            "keyid is not present in the current policy bundle.",
            {"signature": "unknown", "timestamp": "valid", "provider": "unknown", "projectKey": "unknown", "policy": "blocked"},
        )

    now_ms = int(time.time() * 1000)
    exp_iso = (project_key or provider_key or {}).get("expiresAt")
    nbf_iso = provider_key.get("notBefore") if provider_key else None
    if isinstance(exp_iso, str) and parse_iso_ms(exp_iso) <= now_ms:
        return _fail("key_expired", "Signing key is expired.", {"signature": "unknown", "timestamp": "valid", "policy": "blocked"})
    if isinstance(nbf_iso, str) and parse_iso_ms(nbf_iso) > now_ms:
        return _fail("key_not_yet_valid", "Signing key is not yet valid.", {"signature": "unknown", "timestamp": "valid", "policy": "blocked"})

    resolved_jwk = project_key["publicJwk"] if project_key else provider_key["jwk"]  # type: ignore[index]
    sig_bytes = _extract_signature_bytes(raw_sig, parsed_input["label"])
    if not sig_bytes:
        return _fail("bad_signature", "Signature verification failed.", {"signature": "invalid", "timestamp": "valid", "policy": "blocked"})

    # Reconstruct RFC 9421 signature base
    try:
        verify_headers = dict(lower_headers)
        if body_digest:
            verify_headers["content-digest"] = body_digest
        derived = derive_rfc9421_components(url, upper_method)

        base_lines: list[str] = []
        for comp_name, dict_key in parsed_input["components"]:
            if comp_name.startswith("@"):
                if comp_name not in derived:
                    raise ValueError("unsupported_derived_component")
                base_lines.append(f"{sf_string(comp_name)}: {derived[comp_name]}")
            elif dict_key is not None:
                raw_hdr = verify_headers.get(comp_name)
                member_val = _extract_dict_string_member(raw_hdr, dict_key) if raw_hdr else None
                if not member_val:
                    raise ValueError("missing_dict_member")
                base_lines.append(f"{sf_string(comp_name)};key={sf_string(dict_key)}: {member_val}")
            else:
                if comp_name not in verify_headers:
                    raise ValueError("missing_covered_header")
                base_lines.append(f"{sf_string(comp_name)}: {verify_headers[comp_name].strip(' \\t')}")

        base_lines.append(f'"@signature-params": {parsed_input["canonical_sig_params"]}')
        sig_base = "\n".join(base_lines).encode("utf-8")

        param_alg = parsed_input["alg"]
        loaded_alg, verify_fn = load_public_jwk_verifier(resolved_jwk, expected_alg=param_alg)
        if param_alg and param_alg != loaded_alg:
            raise ValueError("alg_mismatch")
        if not verify_fn(sig_base, sig_bytes):
            raise ValueError("crypto_mismatch")
    except Exception:
        return _fail("bad_signature", "Signature verification failed.", {"signature": "invalid", "timestamp": "valid", "policy": "blocked"})

    method_has_body = upper_method in ("POST", "PUT", "PATCH")
    requires_digest = (
        (method_has_body or body_present or "content-digest" in lower_headers or "content-digest" in covered)
        if project_key
        else ("content-digest" in lower_headers or "content-digest" in covered)
    )
    if requires_digest and not body_digest:
        return _fail("body_digest_required", "A digest computed from the actual request body is required.", {"signature": "valid", "timestamp": "valid", "policy": "blocked"})

    req_comps = (
        [
            "@method",
            "@authority",
            "@path",
            "@query",
            "signature-agent",
            *(["content-type"] if "content-type" in lower_headers else []),
            *(["content-digest"] if requires_digest else []),
        ]
        if project_key
        else ["@authority", "signature-agent", *(["content-digest"] if requires_digest else [])]
    )
    missing = [c for c in req_comps if c not in covered]
    if missing:
        return _fail("weak_signature_profile", f"Signature does not cover: {', '.join(missing)}", {"signature": "valid", "timestamp": "valid", "policy": "blocked"})

    if not tag or tag not in SUPPORTED_TAGS:
        return _fail("unsupported_tag", "Signature tag is missing or unsupported.", {"signature": "valid", "timestamp": "valid", "policy": "blocked"})
    if expected_tag and tag != expected_tag:
        return _fail("tag_mismatch", "Signature tag does not match expectedTag.", {"signature": "valid", "timestamp": "valid", "policy": "blocked"})

    replay_digest = hashlib.sha256(f"jwk:{keyid}\0".encode("utf-8") + sig_bytes).hexdigest()
    if not await replay_store.consume(replay_digest, (expires + CLOCK_SKEW_SECONDS) * 1000):
        return _fail("replay_detected", "This signature has already been used.", {"signature": "valid", "timestamp": "valid", "replay": "detected", "policy": "blocked"})

    return {
        "status": "valid",
        "provider": provider,
        "projectKey": project_key,
        "signatureAgent": sig_agent,
        "keyid": keyid,
        "tag": tag,
        "contentDigest": body_digest,
        "contentDigestCovered": ("content-digest" in covered) and bool(body_digest),
        "created": created,
        "expires": expires,
    }