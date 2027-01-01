# src/agentbouncer_sdk/http_signature.py
from __future__ import annotations

import base64
import hashlib
import json
import re
import time
from datetime import datetime, timezone
from typing import Any, Callable, Mapping
from urllib.parse import urlsplit

from .bundle_index import CompiledBundleIndex, get_compiled_bundle_index, normalize_canonical_agent_url
from .contracts import validate_public_jwk
from .jwk_crypto import (
    compute_jwk_thumbprint,
    decode_unverified_jwt,
    load_public_jwk_verifier,
    parse_iso_ms,
    verify_compact_jws_with_jwks,
)
from .signer import derive_rfc9421_components, sf_string
from .stores import ReplayStore
from .ucp_resolver import (
    UcpProfileResolver,
    canonical_ucp_origin,
    is_google_ucp_host,
    parse_ucp_agent_header,
)

DEFAULT_MAX_WINDOW_SECONDS = 300
VISA_TAP_MAX_WINDOW_SECONDS = 480
CLOCK_SKEW_SECONDS = 30
MAX_CANDIDATE_SIGNATURES = 5

SUPPORTED_WBA_TAGS = frozenset({"web-bot-auth", "wimse-http-sig", "aauth"})
SUPPORTED_PAYMENT_AGENT_TAGS = frozenset({"agent-browser-auth", "agent-payer-auth", "agent-pay-auth"})
SUPPORTED_UCP_TAGS = frozenset({"ucp-rest-request", "ucp", "ucp-webhook", "ucp-order-webhook"})

FORBIDDEN_STATELESS_PASSPORT_TYPS = frozenset(
    {
        "agent-intent-mandate+jwt",
        "verifiable-intent+jwt",
        "verifiable-intent+sd-jwt",
        "txn-token+jwt",
        "transaction-token+jwt",
        "secevent+jwt",
        "agentbouncer-policy-bundle+jws",
        "agentbouncer-threat-delta+jws",
        "agentbouncer-receipt+jws",
    }
)

_DICT_MEMBER_RE = re.compile(r'^([a-zA-Z0-9_.*-]+)=\s*("(?:[^"\\]|\\.)*")(?:\s*;.*)?$')
_LABEL_PREFIX_RE = re.compile(r"^([a-z_*][a-z0-9_.*-]*)\s*=\s*\(")
_BYTE_SEQ_RE = re.compile(r"^([a-z_*][a-z0-9_.*-]*)\s*=\s*:([A-Za-z0-9+/=]+):\s*$")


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
    raw_nonce = params_map.get("nonce")
    created = params_map.get("created")
    raw_expires = params_map.get("expires")

    if (
        not isinstance(keyid, str)
        or not keyid
        or (raw_tag is not None and not isinstance(raw_tag, str))
        or (raw_nonce is not None and (not isinstance(raw_nonce, str) or len(raw_nonce) > 256))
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
        "nonce": raw_nonce.strip() if isinstance(raw_nonce, str) and raw_nonce.strip() else None,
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


def _signature_digest(principal_id: str, sig_bytes: bytes, nonce: str | None) -> str:
    h = hashlib.sha256()
    h.update(principal_id.encode("utf-8"))
    h.update(b"\0")
    h.update(sig_bytes)
    if nonce:
        h.update(b"\0")
        h.update(nonce.encode("utf-8"))
    return h.hexdigest()


def _try_resolve_stateless_passport_key(
    *,
    lower_headers: Mapping[str, str],
    compiled_index: CompiledBundleIndex,
    expected_agent: str,
    required_kid: str,
    expected_host: str,
) -> tuple[dict[str, Any], dict[str, Any], str] | None:
    raw_passport = lower_headers.get("agent-passport") or lower_headers.get("sec-agent-passport")
    if not raw_passport:
        return None
    token = re.sub(r"^Bearer\s+", "", raw_passport.strip(), flags=re.IGNORECASE)
    if not token or len(token) > 16_384:
        return None

    try:
        hdr, unv_payload = decode_unverified_jwt(token)
        raw_typ = hdr.get("typ")
        norm_typ = raw_typ.strip().lower().removeprefix("application/") if isinstance(raw_typ, str) else None
        if norm_typ and norm_typ in FORBIDDEN_STATELESS_PASSPORT_TYPS:
            return None
        issuer_name = unv_payload.get("iss")
        if not isinstance(issuer_name, str) or not issuer_name:
            return None
        if isinstance(unv_payload.get("constraints"), dict) and unv_payload.get("passport_scheme") is None:
            return None
    except Exception:
        return None

    trusted = compiled_index.get_passport_issuer(issuer_name)
    now_ms = int(time.time() * 1000)
    if not trusted or parse_iso_ms(trusted["keysValidUntil"]) <= now_ms:
        return None

    try:
        _, payload_bytes = verify_compact_jws_with_jwks(token, trusted["jwks"]["keys"], trusted["algorithms"])
        payload = json.loads(payload_bytes.decode("utf-8"))
        now_sec = time.time()
        exp = payload.get("exp")
        nbf = payload.get("nbf")
        sub = payload.get("sub")
        if (
            payload.get("iss") != trusted["issuer"]
            or not isinstance(exp, (int, float))
            or exp < now_sec - 30
            or (isinstance(nbf, (int, float)) and nbf > now_sec + 30)
            or not isinstance(sub, str)
            or not sub
        ):
            return None

        aud = payload.get("aud")
        if aud is not None:
            auds = aud if isinstance(aud, list) else [aud]
            ok_aud = any(
                isinstance(a, str) and (a == "*" or a.lower() == expected_host or a.lower() == f"https://{expected_host}")
                for a in auds
            )
            if not ok_aud:
                return None

        raw_sig_agent = payload.get("sig_agent")
        if isinstance(raw_sig_agent, str):
            norm_p_agent = normalize_canonical_agent_url(raw_sig_agent)
            if not norm_p_agent or norm_p_agent != expected_agent:
                return None

        cnf = payload.get("cnf")
        if not isinstance(cnf, dict) or not isinstance(cnf.get("jwk"), Mapping):
            return None

        parsed_jwk = validate_public_jwk(cnf["jwk"])
        thumbprint = compute_jwk_thumbprint(parsed_jwk)
        raw_cnf_kid = parsed_jwk.get("kid")
        cnf_kid = raw_cnf_kid.strip() if isinstance(raw_cnf_kid, str) and raw_cnf_kid.strip() else thumbprint

        if cnf_kid != required_kid and thumbprint != required_kid:
            return None
        if isinstance(cnf.get("jkt"), str) and cnf["jkt"] != thumbprint:
            return None

        schemes = trusted.get("schemes") or []
        if not schemes:
            return None
        fallback_scheme = schemes[0]

        anchor_id = payload.get("anchor_id") if isinstance(payload.get("anchor_id"), str) else None
        sanction = compiled_index.get_principal_sanction(anchor_id)
        is_blocked_sanction = sanction is not None and sanction["action"] == "BLOCK"

        raw_score_val = payload.get("score")
        raw_score = (
            max(0, min(100, round(raw_score_val)))
            if isinstance(raw_score_val, (int, float)) and not isinstance(raw_score_val, bool)
            else 75
        )
        raw_abuse_val = payload.get("abuse_score")
        raw_abuse = (
            int(sanction["abuseScore"])
            if sanction is not None
            else (int(raw_abuse_val) if isinstance(raw_abuse_val, int) and not isinstance(raw_abuse_val, bool) else 0)
        )
        p_tier = payload.get("tier")
        raw_tier = (
            p_tier
            if p_tier in ("TIER_1", "TIER_2", "TIER_3")
            else ("TIER_2" if raw_score >= 70 else "TIER_3")
        )
        p_sybil = payload.get("sybil_resistance")
        sybil = (
            p_sybil
            if p_sybil in ("HIGH", "MEDIUM", "LOW")
            else ("MEDIUM" if raw_tier == "TIER_2" else "LOW")
        )
        p_scheme = payload.get("passport_scheme")
        scheme = p_scheme if isinstance(p_scheme, str) and p_scheme in schemes else fallback_scheme

        slug_clean = re.sub(r"[^a-z0-9-]+", "-", re.sub(r"^provider:", "", sub), flags=re.IGNORECASE).lower()[:120]
        slug = slug_clean.strip("-") or "stateless-agent"
        dt_exp = datetime.fromtimestamp(float(exp), tz=timezone.utc)
        exp_iso = dt_exp.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt_exp.microsecond // 1000:03d}Z"

        raw_dom_age = payload.get("domain_age_days")
        dom_age = max(0, int(raw_dom_age)) if isinstance(raw_dom_age, (int, float)) and not isinstance(raw_dom_age, bool) else None

        provider_obj: dict[str, Any] = {
            "id": f"stateless:{sub}"[:200],
            "slug": slug,
            "name": payload["agent_name"][:200] if isinstance(payload.get("agent_name"), str) else slug,
            "kind": "STATELESS_PASSPORT_AGENT",
            "tier": "UNKNOWN" if sanction is not None else raw_tier,
            "status": "BANNED" if is_blocked_sanction else ("SUSPENDED" if sanction is not None else "VERIFIED"),
            "isTrusted": sanction is None and raw_tier in ("TIER_1", "TIER_2"),
            "isMultiTenant": payload.get("is_multi_tenant") is True,
            "sybilResistance": sybil,
            "domainAgeDays": dom_age,
            "trustScore": 0 if sanction is not None else raw_score,
            "abuseScore": raw_abuse,
            "identityConfidence": raw_score,
            "securityPosture": 80,
            "signatureAgent": expected_agent,
            "keys": [
                {
                    "kid": required_kid,
                    "jwk": parsed_jwk,
                    "alg": parsed_jwk.get("alg") or ("EdDSA" if parsed_jwk.get("kty") == "OKP" else "ES256"),
                    "notBefore": None,
                    "expiresAt": exp_iso,
                }
            ],
            "passports": [
                {
                    "scheme": scheme,
                    "assertionType": "STATELESS_CNF_JWK_PASSPORT",
                    "issuer": trusted["issuer"],
                    "status": "SUSPENDED" if sanction is not None else "ACTIVE",
                    "subject": sub,
                    "humanId": payload["human_id"] if isinstance(payload.get("human_id"), str) else None,
                    "score": 0 if sanction is not None else raw_score,
                    "expiresAt": exp_iso,
                    "claims": {
                        "popBound": True,
                        **({"anchorId": anchor_id} if anchor_id else {}),
                    },
                }
            ],
        }
        return (provider_obj, parsed_jwk, thumbprint)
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
    ucp_resolver: UcpProfileResolver | None = None,
) -> dict[str, Any]:
    compiled_index = get_compiled_bundle_index(bundle)
    lower_headers = {k.lower(): v for k, v in headers.items()}
    raw_sig = lower_headers.get("signature")
    raw_sig_input = lower_headers.get("signature-input")
    raw_sig_agent = lower_headers.get("signature-agent")
    raw_ucp_agent = lower_headers.get("ucp-agent")

    wba_agent = normalize_canonical_agent_url(raw_sig_agent)
    ucp_profile_url = parse_ucp_agent_header(raw_ucp_agent)
    ucp_origin = canonical_ucp_origin(ucp_profile_url) if ucp_profile_url else None
    ucp_norm_agent = normalize_canonical_agent_url(ucp_profile_url) if ucp_profile_url else None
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
            compiled_index=compiled_index,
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
    compiled_index: CompiledBundleIndex,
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
    is_payment_agent_tag = entry["tag"] in SUPPORTED_PAYMENT_AGENT_TAGS
    is_visa_tap = entry["tag"] in ("agent-browser-auth", "agent-payer-auth")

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

    if compiled_index.is_key_revoked(eff_agent, keyid):
        return _fail("key_revoked", "Signing key has been revoked.", {"signature": "unknown", "provider": "blocked", "policy": "blocked"})

    if not is_ucp_candidate and entry["expires"] is None:
        return _fail(
            "malformed_signature_input",
            "Signature-Input does not match the supported signature profile.",
            {"signature": "invalid", "timestamp": "invalid", "policy": "blocked"},
        )

    max_window = VISA_TAP_MAX_WINDOW_SECONDS if is_visa_tap else DEFAULT_MAX_WINDOW_SECONDS
    expires: int = entry["expires"] if isinstance(entry["expires"], int) else (created + DEFAULT_MAX_WINDOW_SECONDS)
    now_sec = int(time.time())

    if created > now_sec + CLOCK_SKEW_SECONDS:
        return _fail("not_yet_valid", "Signature is not yet valid.", {"signature": "unknown", "timestamp": "not_yet_valid", "policy": "blocked"})
    if expires < now_sec - CLOCK_SKEW_SECONDS:
        return _fail("expired", "Signature is expired.", {"signature": "unknown", "timestamp": "expired", "policy": "blocked"})
    if expires - created > max_window:
        return _fail("window_too_long", f"Signature validity window exceeds {max_window} seconds.", {"signature": "unknown", "timestamp": "window_too_long", "policy": "blocked"})

    indexed_pk = compiled_index.find_project_key(wba_agent, keyid) if not is_ucp_candidate else None
    project_key = indexed_pk.project_key if indexed_pk else None

    provider: dict[str, Any] | None = None
    provider_key: dict[str, Any] | None = None
    verifier_getter: Callable[[str | None], tuple[str, Callable[[bytes, bytes], bool]]] | None = (
        indexed_pk.get_verifier if indexed_pk else None
    )
    resolved_thumbprint: str | None = indexed_pk.jwk_thumbprint if indexed_pk else None
    resolved_via_stateless = False

    if not project_key:
        cand_list: list[str] = []
        if is_ucp_candidate:
            if ucp_origin:
                cand_list.append(ucp_origin)
            if ucp_norm_agent and ucp_norm_agent != ucp_origin:
                cand_list.append(ucp_norm_agent)
        elif wba_agent:
            cand_list.append(wba_agent)

        indexed_prov = compiled_index.find_provider_key(cand_list, keyid, is_ucp_candidate)
        if indexed_prov is not None:
            provider = indexed_prov.provider
            provider_key = indexed_prov.key
            verifier_getter = indexed_prov.get_verifier
            resolved_thumbprint = indexed_prov.jwk_thumbprint

        if not provider_key and is_ucp_candidate and ucp_profile_url and ucp_resolver and ucp_resolver.enabled:
            resolved_prov = await ucp_resolver.resolve_provider(ucp_profile_url, keyid)
            if resolved_prov:
                matched_k = next((k for k in resolved_prov.get("keys", []) if k["kid"] == keyid), None)
                if matched_k:
                    provider = resolved_prov
                    provider_key = matched_k
                    jwk_rec = matched_k["jwk"]
                    resolved_thumbprint = compute_jwk_thumbprint(jwk_rec)
                    verifier_getter = lambda alg, _j=jwk_rec: load_public_jwk_verifier(_j, expected_alg=alg)

        if not provider_key and wba_agent:
            p_url = urlsplit(url)
            exp_hostname = (p_url.hostname or "").lower()
            exp_host = (
                f"{exp_hostname}:{p_url.port}"
                if p_url.port and p_url.port not in (80, 443)
                else exp_hostname
            )
            stateless = _try_resolve_stateless_passport_key(
                lower_headers=lower_headers,
                compiled_index=compiled_index,
                expected_agent=wba_agent,
                required_kid=keyid,
                expected_host=exp_host,
            )
            if stateless is not None:
                provider, st_jwk, resolved_thumbprint = stateless
                provider_key = provider["keys"][0]
                verifier_getter = lambda alg, _j=st_jwk: load_public_jwk_verifier(_j, expected_alg=alg)
                resolved_via_stateless = True

    if not project_key and not provider_key:
        if not is_ucp_candidate and compiled_index.find_any_project_key_by_kid(keyid) is not None:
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

    if not sig_bytes or verifier_getter is None or resolved_thumbprint is None:
        return _fail("bad_signature", "Signature verification failed.", {"signature": "invalid", "timestamp": "valid", "policy": "blocked"})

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

        _, verify_fn = verifier_getter(entry["alg"])
        if not verify_fn(sig_base, sig_bytes):
            raise ValueError("crypto_mismatch")
    except Exception:
        return _fail("bad_signature", "Signature verification failed.", {"signature": "invalid", "timestamp": "valid", "policy": "blocked"})

    method_has_body = upper_method in ("POST", "PUT", "PATCH")
    requires_digest = (
        (method_has_body or body_present or "content-digest" in lower_headers or "content-digest" in covered)
        if (project_key or is_ucp_candidate or entry["tag"] in ("agent-payer-auth", "agent-pay-auth"))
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
    elif is_payment_agent_tag:
        req_comps = [
            "@authority",
            *([] if ("@path" in covered or "@request-target" in covered) else ["@path"]),
            *(["content-digest"] if requires_digest else []),
        ]
    else:
        req_comps = ["@authority", "signature-agent", *(["content-digest"] if requires_digest else [])]

    missing = [c for c in req_comps if not (c == "@path" and "@request-target" in covered) and c not in covered]
    if missing:
        return _fail("weak_signature_profile", f"Signature does not cover: {', '.join(missing)}", {"signature": "valid", "timestamp": "valid", "policy": "blocked"})

    tag_ok = (
        eff_tag is not None and (eff_tag in SUPPORTED_UCP_TAGS or eff_tag in SUPPORTED_WBA_TAGS)
        if is_ucp_candidate
        else eff_tag is not None and (eff_tag in SUPPORTED_WBA_TAGS or eff_tag in SUPPORTED_PAYMENT_AGENT_TAGS)
    )
    if not tag_ok or not eff_tag:
        return _fail("unsupported_tag", "Signature tag is missing or unsupported.", {"signature": "valid", "timestamp": "valid", "policy": "blocked"})
    if expected_tag and eff_tag != expected_tag:
        return _fail("tag_mismatch", "Signature tag does not match expectedTag.", {"signature": "valid", "timestamp": "valid", "policy": "blocked"})

    replay_digest = _signature_digest(f"jwk:{eff_agent}:{keyid}", sig_bytes, entry["nonce"])
    if not await replay_store.consume(replay_digest, (expires + CLOCK_SKEW_SECONDS) * 1000):
        return _fail("replay_detected", "This signature or nonce has already been used.", {"signature": "valid", "timestamp": "valid", "replay": "detected", "policy": "blocked"})

    protocol = "web-bot-auth"
    sub_protocol = "web-bot-auth"
    if is_ucp_candidate:
        ucp_host = urlsplit(ucp_profile_url).hostname if ucp_profile_url else ""
        protocol = "google_ucp" if (ucp_host and is_google_ucp_host(ucp_host)) else "ucp"
        sub_protocol = protocol
    elif is_visa_tap:
        sub_protocol = "visa_tap"
    elif eff_tag == "agent-pay-auth":
        sub_protocol = "mastercard_agent_pay"
    elif eff_tag == "wimse-http-sig":
        sub_protocol = "wimse"
    elif eff_tag == "aauth":
        sub_protocol = "aauth"

    return {
        "status": "valid",
        "protocol": protocol,
        "subProtocol": sub_protocol,
        "provider": provider,
        "projectKey": project_key,
        "signatureAgent": eff_agent,
        "ucpProfileUrl": ucp_profile_url,
        "keyid": keyid,
        "jwkThumbprint": resolved_thumbprint,
        "tag": eff_tag,
        "nonce": entry["nonce"],
        "contentDigest": body_digest,
        "contentDigestCovered": ("content-digest" in covered) and bool(body_digest),
        "created": created,
        "expires": expires,
        "rawSignatureInput": f'{entry["label"]}={entry["canonical_sig_params"]}',
        "signatureSha256": hashlib.sha256(sig_bytes).hexdigest(),
        "resolvedViaStatelessPassport": resolved_via_stateless,
    }