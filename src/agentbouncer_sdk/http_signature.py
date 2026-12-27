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
from .ucp_resolver import (
    UcpProfileResolver,
    canonical_ucp_origin,
    is_google_ucp_host,
    parse_ucp_agent_header,
)

MAX_WINDOW_SECONDS = 300
CLOCK_SKEW_SECONDS = 30
MAX_CANDIDATE_SIGNATURES = 5
SUPPORTED_WBA_TAGS = frozenset({"web-bot-auth"})
SUPPORTED_UCP_TAGS = frozenset({"ucp-rest-request", "ucp", "ucp-webhook", "ucp-order-webhook"})
WELL_KNOWN_DIR_SUFFIX = "/.well-known/http-message-signatures-directory"
WELL_KNOWN_UCP_SUFFIXES = ("/.well-known/ucp.json", "/.well-known/ucp")

_DICT_MEMBER_RE = re.compile(r'^([a-zA-Z0-9_.*-]+)=\s*("(?:[^"\\]|\\.)*")(?:\s*;.*)?$')
_LABEL_PREFIX_RE = re.compile(r"^([a-z_*][a-z0-9_.*-]*)\s*=\s*\(")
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


def _split_top_level_dict_members(raw_header: str) -> list[str]:
    members: list[str] = []
    in_quotes = False
    escaped = False
    paren_depth = 0
    start = 0

    for idx, ch in enumerate(raw_header):
        if in_quotes:
            if escaped:
                escaped = False
            elif ch == "\\":
                escaped = True
            elif ch == '"':
                in_quotes = False
            continue
        if ch == '"':
            in_quotes = True
        elif ch == "(":
            paren_depth += 1
        elif ch == ")" and paren_depth > 0:
            paren_depth -= 1
        elif ch == "," and paren_depth == 0:
            piece = raw_header[start:idx].strip()
            if piece:
                members.append(piece)
            start = idx + 1

    tail = raw_header[start:].strip()
    if tail:
        members.append(tail)
    return members


def _extract_dict_string_member(raw_header: str, member_key: str) -> str | None:
    for part in _split_top_level_dict_members(raw_header):
        m = _DICT_MEMBER_RE.match(part)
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


def _parse_single_signature_input_member(raw_member: str) -> dict[str, Any] | None:
    trimmed = raw_member.strip()
    m = _LABEL_PREFIX_RE.match(trimmed)
    if not m:
        return None
    sig_label = m.group(1)

    eq_idx = trimmed.index("=")
    pos = eq_idx + 1
    while pos < len(trimmed) and trimmed[pos] in " \t":
        pos += 1
    if pos >= len(trimmed) or trimmed[pos] != "(":
        return None
    pos += 1

    components: list[tuple[str, str | None]] = []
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
            if not trimmed.startswith("key=", pos) or comp_name not in ("signature-agent", "ucp-agent"):
                return None
            pos += 4
            parsed_key = _parse_sf_quoted(trimmed, pos)
            if not parsed_key or not parsed_key[0]:
                return None
            if comp_name == "signature-agent" and parsed_key[0] != sig_label:
                return None
            dict_key, pos = parsed_key[0], parsed_key[1]

        if pos < len(trimmed) and trimmed[pos] not in (" ", "\t", ")"):
            return None
        seen_names.add(comp_name)
        components.append((comp_name, dict_key))
    else:
        return None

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
    raw_tag = params_map.get("tag")
    created = params_map.get("created")
    raw_expires = params_map.get("expires")

    if (
        not isinstance(keyid, str)
        or not keyid
        or (raw_tag is not None and not isinstance(raw_tag, str))
        or not isinstance(created, int)
        or created < 0
        or (raw_expires is not None and (not isinstance(raw_expires, int) or raw_expires <= created))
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
        "tag": raw_tag if isinstance(raw_tag, str) else None,
        "alg": params_map.get("alg") if isinstance(params_map.get("alg"), str) else None,
        "created": created,
        "expires": raw_expires if isinstance(raw_expires, int) else None,
        "components": components,
        "covered": [name for name, _ in components],
        "canonical_sig_params": canonical_sig_params,
    }


def _parse_signature_bytes_dict(raw_signature: str) -> dict[str, bytes]:
    out: dict[str, bytes] = {}
    for member in _split_top_level_dict_members(raw_signature)[:MAX_CANDIDATE_SIGNATURES]:
        m = _BYTE_SEQ_RE.match(member)
        if not m:
            continue
        try:
            decoded = base64.b64decode(m.group(2), validate=True)
            if decoded:
                out[m.group(1)] = decoded
        except Exception:
            continue
    return out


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
    ucp_resolver: UcpProfileResolver | None = None,
) -> dict[str, Any]:
    lower_headers = {k.lower(): v for k, v in headers.items()}
    raw_sig = lower_headers.get("signature")
    raw_sig_input = lower_headers.get("signature-input")
    raw_sig_agent = lower_headers.get("signature-agent")
    raw_ucp_agent = lower_headers.get("ucp-agent")

    wba_agent = _normalize_signature_agent(raw_sig_agent)
    ucp_profile_url = parse_ucp_agent_header(raw_ucp_agent)
    ucp_origin = canonical_ucp_origin(ucp_profile_url) if ucp_profile_url else None
    ucp_norm_agent = _normalize_signature_agent(ucp_profile_url) if ucp_profile_url else None
    upper_method = (method or "GET").upper()

    if not raw_sig and not raw_sig_input:
        return {"status": "absent"}

    if not raw_sig or not raw_sig_input:
        return {
            "status": "invalid",
            "reason": "incomplete_signature",
            "detail": "Both Signature and Signature-Input are required.",
            "checks": {"signature": "invalid"},
            "signatureAgent": wba_agent or ucp_origin,
            "keyid": None,
            "tag": None,
        }

    input_members = _split_top_level_dict_members(raw_sig_input)[:MAX_CANDIDATE_SIGNATURES]
    parsed_entries = [p for p in (_parse_single_signature_input_member(m) for m in input_members) if p is not None]

    if not parsed_entries or len(parsed_entries) != len(input_members):
        return {
            "status": "invalid",
            "reason": "malformed_signature_input",
            "detail": "Signature-Input does not match the supported signature profile.",
            "checks": {"signature": "invalid", "timestamp": "invalid", "policy": "blocked"},
            "signatureAgent": wba_agent or ucp_origin,
            "keyid": None,
            "tag": None,
        }

    sig_bytes_map = _parse_signature_bytes_dict(raw_sig)

    def _entry_priority(e: dict[str, Any]) -> tuple[int, int]:
        exp_score = 1 if (expected_tag and e["tag"] == expected_tag) else 0
        ucp_score = (
            1
            if (ucp_profile_url and (e["label"] == "sig-ucp" or (e["tag"] in SUPPORTED_UCP_TAGS)))
            else 0
        )
        return (exp_score, ucp_score)

    ordered_entries = sorted(parsed_entries, key=_entry_priority, reverse=True)
    last_failure: dict[str, Any] | None = None

    for entry in ordered_entries:
        outcome = await _verify_single_entry(
            entry=entry,
            sig_bytes=sig_bytes_map.get(entry["label"]),
            bundle=bundle,
            url=url,
            upper_method=upper_method,
            lower_headers=lower_headers,
            body_present=body_present,
            body_digest=body_digest,
            expected_tag=expected_tag,
            wba_agent=wba_agent,
            ucp_profile_url=ucp_profile_url,
            ucp_origin=ucp_origin,
            ucp_norm_agent=ucp_norm_agent,
            replay_store=replay_store,
            ucp_resolver=ucp_resolver,
        )
        if outcome["status"] == "valid":
            return outcome
        non_spoofing = {"unknown_keyid", "unsupported_tag"}
        if last_failure is None or (last_failure.get("reason") in non_spoofing and outcome.get("reason") not in non_spoofing):
            last_failure = outcome

    return last_failure or {
        "status": "invalid",
        "reason": "bad_signature",
        "detail": "Signature verification failed.",
        "checks": {"signature": "invalid", "policy": "blocked"},
    }


async def _verify_single_entry(
    *,
    entry: dict[str, Any],
    sig_bytes: bytes | None,
    bundle: dict[str, Any],
    url: str,
    upper_method: str,
    lower_headers: dict[str, str],
    body_present: bool,
    body_digest: str | None,
    expected_tag: str | None,
    wba_agent: str | None,
    ucp_profile_url: str | None,
    ucp_origin: str | None,
    ucp_norm_agent: str | None,
    replay_store: ReplayStore,
    ucp_resolver: UcpProfileResolver | None,
) -> dict[str, Any]:
    keyid: str = entry["keyid"]
    created: int = entry["created"]
    covered: list[str] = entry["covered"]

    is_ucp_candidate = bool(ucp_profile_url) and (
        entry["label"] == "sig-ucp"
        or (entry["tag"] in SUPPORTED_UCP_TAGS)
        or (entry["tag"] is None and not wba_agent)
    )
    eff_agent = (ucp_origin or ucp_norm_agent) if is_ucp_candidate else (wba_agent or ucp_origin)
    eff_tag: str | None = entry["tag"] or ("ucp-rest-request" if is_ucp_candidate else None)

    def _fail(reason: str, detail: str, checks: dict[str, str]) -> dict[str, Any]:
        return {
            "status": "invalid",
            "reason": reason,
            "detail": detail,
            "checks": checks,
            "signatureAgent": eff_agent,
            "keyid": keyid,
            "tag": eff_tag,
        }

    if not eff_agent:
        return _fail("signature_agent_required", "Signature-Agent or UCP-Agent header is required.", {"signature": "invalid", "policy": "blocked"})

    if not is_ucp_candidate and entry["expires"] is None:
        return _fail(
            "malformed_signature_input",
            "Signature-Input does not match the supported signature profile.",
            {"signature": "invalid", "timestamp": "invalid", "policy": "blocked"},
        )

    expires: int = entry["expires"] if isinstance(entry["expires"], int) else (created + MAX_WINDOW_SECONDS)
    now_sec = int(time.time())

    if created > now_sec + CLOCK_SKEW_SECONDS:
        return _fail("not_yet_valid", "Signature is not yet valid.", {"signature": "unknown", "timestamp": "not_yet_valid", "policy": "blocked"})
    if expires < now_sec - CLOCK_SKEW_SECONDS:
        return _fail("expired", "Signature is expired.", {"signature": "unknown", "timestamp": "expired", "policy": "blocked"})
    if expires - created > MAX_WINDOW_SECONDS:
        return _fail("window_too_long", "Signature validity window exceeds 300 seconds.", {"signature": "unknown", "timestamp": "window_too_long", "policy": "blocked"})

    project_key = (
        next(
            (
                pk
                for pk in bundle.get("projectKeys", [])
                if pk["kid"] == keyid and _normalize_signature_agent(pk["signatureAgent"]) == wba_agent
            ),
            None,
        )
        if not is_ucp_candidate
        else None
    )

    provider: dict[str, Any] | None = None
    provider_key: dict[str, Any] | None = None

    if not project_key:
        cand_agents = {a for a in ((ucp_origin, ucp_norm_agent) if is_ucp_candidate else (wba_agent,)) if a}
        for cand in bundle.get("providers", []):
            norm_cand = _normalize_signature_agent(cand["signatureAgent"])
            cand_orig = canonical_ucp_origin(norm_cand) if norm_cand else None
            if (norm_cand and norm_cand in cand_agents) or (is_ucp_candidate and cand_orig and cand_orig in cand_agents):
                pk_match = next((k for k in cand.get("keys", []) if k["kid"] == keyid), None)
                if pk_match:
                    provider = cand
                    provider_key = pk_match
                    break

        if not provider_key and is_ucp_candidate and ucp_profile_url and ucp_resolver and ucp_resolver.enabled:
            resolved_prov = await ucp_resolver.resolve_provider(ucp_profile_url, keyid)
            if resolved_prov:
                matched_k = next((k for k in resolved_prov.get("keys", []) if k["kid"] == keyid), None)
                if matched_k:
                    provider = resolved_prov
                    provider_key = matched_k

    if not project_key and not provider_key:
        if not is_ucp_candidate and any(pk["kid"] == keyid for pk in bundle.get("projectKeys", [])):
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

    if not sig_bytes:
        return _fail("bad_signature", "Signature verification failed.", {"signature": "invalid", "timestamp": "valid", "policy": "blocked"})

    if project_key is not None:
        resolved_jwk = project_key["publicJwk"]
    else:
        assert provider_key is not None
        resolved_jwk = provider_key["jwk"]

    try:
        verify_headers = dict(lower_headers)
        if body_digest:
            verify_headers["content-digest"] = body_digest
        derived = derive_rfc9421_components(url, upper_method)

        base_lines: list[str] = []
        for comp_name, dict_key in entry["components"]:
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
                hdr_val = verify_headers[comp_name].strip(" \t")
                base_lines.append(f"{sf_string(comp_name)}: {hdr_val}")

        base_lines.append(f'"@signature-params": {entry["canonical_sig_params"]}')
        sig_base = "\n".join(base_lines).encode("utf-8")

        _, verify_fn = load_public_jwk_verifier(resolved_jwk, expected_alg=entry["alg"])
        if not verify_fn(sig_base, sig_bytes):
            raise ValueError("crypto_mismatch")
    except Exception:
        return _fail("bad_signature", "Signature verification failed.", {"signature": "invalid", "timestamp": "valid", "policy": "blocked"})

    method_has_body = upper_method in ("POST", "PUT", "PATCH")
    requires_digest = (
        (method_has_body or body_present or "content-digest" in lower_headers or "content-digest" in covered)
        if (project_key or is_ucp_candidate)
        else ("content-digest" in lower_headers or "content-digest" in covered)
    )
    if requires_digest and not body_digest:
        return _fail("body_digest_required", "A digest computed from the actual request body is required.", {"signature": "valid", "timestamp": "valid", "policy": "blocked"})

    if project_key:
        req_comps = [
            "@method",
            "@authority",
            "@path",
            "@query",
            "signature-agent",
            *(["content-type"] if "content-type" in lower_headers else []),
            *(["content-digest"] if requires_digest else []),
        ]
    elif is_ucp_candidate:
        req_comps = ["@method", "@authority", "@path", *(["content-digest"] if requires_digest else [])]
    else:
        req_comps = ["@authority", "signature-agent", *(["content-digest"] if requires_digest else [])]

    missing = [c for c in req_comps if c not in covered]
    if missing:
        return _fail("weak_signature_profile", f"Signature does not cover: {', '.join(missing)}", {"signature": "valid", "timestamp": "valid", "policy": "blocked"})

    tag_ok = (
        eff_tag is not None and (eff_tag in SUPPORTED_UCP_TAGS or eff_tag in SUPPORTED_WBA_TAGS)
        if is_ucp_candidate
        else eff_tag is not None and eff_tag in SUPPORTED_WBA_TAGS
    )
    if not tag_ok or not eff_tag:
        return _fail("unsupported_tag", "Signature tag is missing or unsupported.", {"signature": "valid", "timestamp": "valid", "policy": "blocked"})
    if expected_tag and eff_tag != expected_tag:
        return _fail("tag_mismatch", "Signature tag does not match expectedTag.", {"signature": "valid", "timestamp": "valid", "policy": "blocked"})

    replay_digest = hashlib.sha256(f"jwk:{eff_agent}:{keyid}\0".encode("utf-8") + sig_bytes).hexdigest()
    if not await replay_store.consume(replay_digest, (expires + CLOCK_SKEW_SECONDS) * 1000):
        return _fail("replay_detected", "This signature has already been used.", {"signature": "valid", "timestamp": "valid", "replay": "detected", "policy": "blocked"})

    protocol = "web-bot-auth"
    if is_ucp_candidate:
        ucp_host = urlsplit(ucp_profile_url).hostname if ucp_profile_url else ""
        protocol = "google_ucp" if (ucp_host and is_google_ucp_host(ucp_host)) else "ucp"

    return {
        "status": "valid",
        "protocol": protocol,
        "provider": provider,
        "projectKey": project_key,
        "signatureAgent": eff_agent,
        "ucpProfileUrl": ucp_profile_url,
        "keyid": keyid,
        "tag": eff_tag,
        "contentDigest": body_digest,
        "contentDigestCovered": ("content-digest" in covered) and bool(body_digest),
        "created": created,
        "expires": expires,
    }