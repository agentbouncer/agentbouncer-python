# src/agentbouncer_sdk/oauth_and_passports.py
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import re
import time
from typing import Any, Awaitable, Callable, Literal, Mapping, Sequence
from urllib.parse import urlsplit

from .contracts import canonical_signature_agent, validate_public_jwk
from .jwk_crypto import (
    SUPPORTED_JWS_ALGS,
    compute_jwk_thumbprint,
    decode_unverified_jwt,
    parse_iso_ms,
    verify_compact_jws_with_jwks,
)
from .types import (
    AgentPassportEvidence,
    CustomPassportVerifier,
    OAuthResult,
    PassportVerifierContext,
)

AgentKitVerifier = Callable[[str, str, str], Awaitable[dict[str, Any]]]

_SAFE_SKYFIRE_ALGS = ("EdDSA", "ES256", "ES384", "ES512", "RS256", "RS384", "RS512", "PS256")
_DEFAULT_ACP_VERSIONS = ("2026-04-17", "2026-01-30")
_BEARER_STRICT_RE = re.compile(r"^Bearer[ \t]+([^\s]+)$", re.IGNORECASE)
_DEFAULT_AGENTKIT_ISSUED_AT_TTL_MS = 5 * 60 * 1000
_CLOCK_SKEW_MS = 30_000

_FORBIDDEN_PASSPORT_TYPS = frozenset(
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


def _is_compatible_typ(configured: str, actual_typ: str | None) -> bool:
    exp = configured.strip().lower().removeprefix("application/") if configured else ""
    if not exp or exp in ("*", "any"):
        return True
    act = actual_typ.strip().lower().removeprefix("application/") if actual_typ else None
    if exp == "at+jwt":
        return act in (None, "at+jwt", "jwt")
    return act == exp


def _parse_scopes(payload: Mapping[str, Any]) -> list[str]:
    collected: list[str] = []
    for key in ("scope", "scp"):
        val = payload.get(key)
        if isinstance(val, str):
            for s in val.split():
                if s and s not in collected:
                    collected.append(s)
        elif isinstance(val, list):
            for s in val:
                if isinstance(s, str) and s and s not in collected:
                    collected.append(s)
    roles = payload.get("roles")
    if isinstance(roles, list):
        for r in roles:
            if isinstance(r, str) and r:
                tag = f"role:{r}"
                if tag not in collected:
                    collected.append(tag)
    return collected


def verify_local_oauth_token(bundle: Mapping[str, Any], raw_token: str | None) -> OAuthResult:
    if not raw_token:
        return OAuthResult()
    if len(raw_token) > 32_768:
        return OAuthResult(status="malformed", error="Token is too large")

    try:
        unverified_hdr, unverified_payload = decode_unverified_jwt(raw_token)
        issuer_name = unverified_payload.get("iss")
        if not isinstance(issuer_name, str) or not issuer_name:
            raise ValueError("missing_iss")
        header_typ = unverified_hdr.get("typ") if isinstance(unverified_hdr.get("typ"), str) else None
    except Exception:
        return OAuthResult(status="malformed", error="Malformed JWT")

    issuer = next((c for c in bundle.get("oauthIssuers", []) if c["issuer"] == issuer_name), None)
    if not issuer:
        return OAuthResult(status="unknown_issuer", issuer=issuer_name, error="Issuer is not configured")

    now_ms = int(time.time() * 1000)
    if parse_iso_ms(issuer["keysValidUntil"]) <= now_ms:
        return OAuthResult(status="unavailable", issuer=issuer_name, error="Issuer key snapshot is too old")

    if not _is_compatible_typ(issuer["tokenType"], header_typ):
        return OAuthResult(status="invalid", issuer=issuer_name, error="Unexpected JWT typ header")

    try:
        _, payload_bytes = verify_compact_jws_with_jwks(
            raw_token, issuer["jwks"]["keys"], issuer["algorithms"]
        )
        payload = json.loads(payload_bytes.decode("utf-8"))
        now_sec = time.time()
        exp = payload.get("exp")
        nbf = payload.get("nbf")
        sub = payload.get("sub")
        aud = payload.get("aud")
        aud_list = aud if isinstance(aud, list) else ([aud] if isinstance(aud, str) else [])

        if (
            payload.get("iss") != issuer["issuer"]
            or issuer["audience"] not in aud_list
            or not isinstance(exp, (int, float))
            or exp < now_sec - 30
            or (isinstance(nbf, (int, float)) and nbf > now_sec + 30)
            or not isinstance(sub, str)
            or not sub
        ):
            raise ValueError("claims_invalid")

        scopes = _parse_scopes(payload)
        if not all(req in scopes for req in issuer.get("requiredScopes", [])):
            raise ValueError("missing_required_scopes")

        client_id: str | None = None
        for ck in ("client_id", "azp", "appid"):
            raw_cid = payload.get(ck)
            if isinstance(raw_cid, str):
                client_id = raw_cid[:300]
                break

        raw_acr = payload.get("acr")
        acr = raw_acr.strip()[:300] if isinstance(raw_acr, str) and raw_acr.strip() else None
        raw_amr = payload.get("amr")
        amr = [x for x in raw_amr if isinstance(x, str) and x][:20] if isinstance(raw_amr, list) else []
        raw_at = payload.get("auth_time")
        auth_time = int(raw_at) if isinstance(raw_at, (int, float)) and not isinstance(raw_at, bool) else None

        actor = None
        act = payload.get("act")
        if isinstance(act, dict):
            raw_a_sub = act.get("sub")
            raw_a_cid = act.get("client_id")
            a_sub = raw_a_sub.strip()[:300] if isinstance(raw_a_sub, str) and raw_a_sub.strip() else None
            a_cid = raw_a_cid.strip()[:300] if isinstance(raw_a_cid, str) and raw_a_cid.strip() else None
            if a_sub or a_cid:
                actor = {"sub": a_sub or a_cid, "clientId": a_cid}

        workload_type: Any = (
            "spiffe"
            if sub.startswith("spiffe://")
            else ("autonomous_app" if payload.get("idtyp") == "app" or (client_id and sub == client_id) else None)
        )

        return OAuthResult(
            status="valid",
            authenticated=True,
            sub=sub,
            issuer=issuer["issuer"],
            scopes=scopes,
            client_id=client_id,
            acr=acr,
            amr=amr,
            auth_time=auth_time,
            actor=actor,
            workload_type=workload_type,
        )
    except Exception:
        return OAuthResult(status="invalid", issuer=issuer["issuer"], error="Access token validation failed")


def _decode_agentkit_payload(raw_header: str) -> dict[str, Any] | None:
    trimmed = raw_header.strip()
    if not trimmed or len(trimmed) > 16_384:
        return None
    try:
        if trimmed.startswith("{"):
            parsed = json.loads(trimmed)
            return parsed if isinstance(parsed, dict) else None
        norm_b64 = trimmed.replace("-", "+").replace("_", "/").rstrip("=")
        padded = norm_b64 + "=" * (-len(norm_b64) % 4)
        decoded = base64.b64decode(padded.encode("ascii"), validate=True).decode("utf-8")
        if decoded.strip().startswith("{"):
            parsed = json.loads(decoded)
            return parsed if isinstance(parsed, dict) else None
    except Exception:
        return None
    return None


async def _inspect_world_agentkit(
    *,
    raw_header: str | None,
    url: str,
    method: str,
    expected_host: str,
    expected_hostname: str,
    verifier: AgentKitVerifier | None,
) -> AgentPassportEvidence | None:
    if not raw_header:
        return None

    parsed_opt = _decode_agentkit_payload(raw_header)
    if parsed_opt is None and verifier is not None:
        return AgentPassportEvidence(
            "world_agentkit",
            "HUMAN_BACKED_WALLET",
            "header",
            "invalid",
            "world-agentbook",
            score=0,
            claims={"reason": "malformed_agentkit_header"},
        )

    parsed = parsed_opt or {}
    raw_addr = parsed.get("address")
    address = raw_addr.strip()[:128] if isinstance(raw_addr, str) else None
    raw_chain = parsed.get("chainId")
    chain_id = str(raw_chain)[:64] if isinstance(raw_chain, (str, int)) and not isinstance(raw_chain, bool) else None
    raw_sig_type = parsed.get("type")
    sig_type = raw_sig_type.strip()[:32] if isinstance(raw_sig_type, str) and raw_sig_type.strip() else None
    raw_nonce = parsed.get("nonce")
    nonce = raw_nonce.strip()[:128] if isinstance(raw_nonce, str) and raw_nonce.strip() else None
    raw_domain = parsed.get("domain")
    domain = raw_domain.strip()[:255] if isinstance(raw_domain, str) else None
    raw_uri = parsed.get("uri")
    uri = raw_uri.strip()[:1024] if isinstance(raw_uri, str) and raw_uri.strip() else None

    if domain and domain.lower() not in (expected_host, expected_hostname):
        return AgentPassportEvidence(
            "world_agentkit",
            "HUMAN_BACKED_WALLET",
            "header",
            "invalid",
            "world-agentbook",
            subject=address,
            score=0,
            claims={"reason": "domain_mismatch", "domain": domain, "expectedHost": expected_host},
        )

    if uri:
        parsed_uri = urlsplit(uri)
        uri_host = (
            f"{parsed_uri.hostname}:{parsed_uri.port}"
            if parsed_uri.port and parsed_uri.port not in (80, 443)
            else (parsed_uri.hostname or "")
        ).lower()
        if not uri_host or uri_host != expected_host:
            return AgentPassportEvidence(
                "world_agentkit",
                "HUMAN_BACKED_WALLET",
                "header",
                "invalid",
                "world-agentbook",
                subject=address,
                score=0,
                claims={"reason": "uri_mismatch", "uri": uri, "expectedHost": expected_host},
            )

    now_ms = int(time.time() * 1000)
    raw_exp = parsed.get("expirationTime")
    raw_iat = parsed.get("issuedAt")
    raw_nbf = parsed.get("notBefore")

    if isinstance(raw_iat, str):
        try:
            iat_ms = parse_iso_ms(raw_iat)
        except Exception:
            iat_ms = now_ms + _CLOCK_SKEW_MS + 10_000
        if iat_ms > now_ms + _CLOCK_SKEW_MS:
            return AgentPassportEvidence(
                "world_agentkit",
                "HUMAN_BACKED_WALLET",
                "header",
                "invalid",
                "world-agentbook",
                subject=address,
                score=0,
                claims={"reason": "invalid_issued_at"},
            )
        if not isinstance(raw_exp, str) and iat_ms <= now_ms - (_DEFAULT_AGENTKIT_ISSUED_AT_TTL_MS + _CLOCK_SKEW_MS):
            return AgentPassportEvidence(
                "world_agentkit",
                "HUMAN_BACKED_WALLET",
                "header",
                "invalid",
                "world-agentbook",
                subject=address,
                score=0,
                claims={"reason": "expired"},
            )

    if isinstance(raw_nbf, str):
        try:
            nbf_ms = parse_iso_ms(raw_nbf)
        except Exception:
            nbf_ms = now_ms + _CLOCK_SKEW_MS + 10_000
        if nbf_ms > now_ms + _CLOCK_SKEW_MS:
            return AgentPassportEvidence(
                "world_agentkit",
                "HUMAN_BACKED_WALLET",
                "header",
                "invalid",
                "world-agentbook",
                subject=address,
                score=0,
                claims={"reason": "not_yet_valid"},
            )

    if isinstance(raw_exp, str):
        try:
            exp_ms = parse_iso_ms(raw_exp)
        except Exception:
            exp_ms = 0
        if exp_ms <= now_ms - _CLOCK_SKEW_MS:
            return AgentPassportEvidence(
                "world_agentkit",
                "HUMAN_BACKED_WALLET",
                "header",
                "invalid",
                "world-agentbook",
                subject=address,
                score=0,
                claims={"reason": "expired"},
            )

    if verifier is not None:
        try:
            checked = await verifier(raw_header, url, method)
            if not checked.get("verified"):
                return AgentPassportEvidence(
                    "world_agentkit",
                    "HUMAN_BACKED_WALLET",
                    "header",
                    "invalid",
                    "world-agentbook",
                    subject=checked.get("walletAddress") or address,
                    score=0,
                    claims={
                        "reason": checked.get("reason") or "verification_failed",
                        "chainId": checked.get("chainId") or chain_id,
                        **({"signatureType": sig_type} if sig_type else {}),
                    },
                )
            human_id = checked.get("humanId")
            return AgentPassportEvidence(
                "world_agentkit",
                "HUMAN_BACKED_WALLET",
                "header",
                "verified",
                "world-agentbook",
                subject=checked.get("walletAddress") or address,
                human_id=human_id,
                score=90 if human_id else 70,
                claims={
                    "chainId": checked.get("chainId") or chain_id,
                    "humanBacked": bool(human_id),
                    **({"signatureType": sig_type} if sig_type else {}),
                    **({"nonce": nonce} if nonce else {}),
                },
            )
        except Exception:
            return AgentPassportEvidence(
                "world_agentkit",
                "HUMAN_BACKED_WALLET",
                "header",
                "invalid",
                "world-agentbook",
                subject=address,
                score=0,
                claims={"reason": "verifier_error"},
            )

    return AgentPassportEvidence(
        "world_agentkit",
        "HUMAN_BACKED_WALLET",
        "header",
        "presented",
        "world-agentbook",
        subject=address,
        claims={
            "chainId": chain_id,
            "domain": domain,
            **({"signatureType": sig_type} if sig_type else {}),
            **({"nonce": nonce} if nonce else {}),
        },
    )


def _inspect_portable_passport(
    *,
    raw_header: str | None,
    bundle: Mapping[str, Any],
    expected_host: str,
    signature_agent: str | None,
    signer_jwk_thumbprint: str | None,
) -> AgentPassportEvidence | None:
    if not raw_header:
        return None
    token = re.sub(r"^Bearer\s+", "", raw_header.strip(), flags=re.IGNORECASE)
    if not token or len(token) > 16_384:
        return AgentPassportEvidence("portable_jwt_passport", "PORTABLE_PASSPORT", "header", "invalid", "unknown", score=0, claims={"reason": "malformed_passport_header"})

    unverified_scheme = "portable_jwt_passport"
    try:
        unv_hdr, unv_payload = decode_unverified_jwt(token)
        raw_typ = unv_hdr.get("typ")
        norm_typ = raw_typ.strip().lower().removeprefix("application/") if isinstance(raw_typ, str) else None
        if norm_typ and norm_typ in _FORBIDDEN_PASSPORT_TYPS:
            return AgentPassportEvidence("portable_jwt_passport", "PORTABLE_PASSPORT", "header", "invalid", "unknown", score=0, claims={"reason": "token_type_confusion"})
        if isinstance(unv_payload.get("constraints"), dict) and unv_payload.get("passport_scheme") is None:
            return AgentPassportEvidence("portable_jwt_passport", "PORTABLE_PASSPORT", "header", "invalid", "unknown", score=0, claims={"reason": "token_type_confusion"})
        issuer_name = unv_payload.get("iss")
        if not isinstance(issuer_name, str) or not issuer_name:
            raise ValueError("missing_iss")
        raw_ps = unv_payload.get("passport_scheme")
        if isinstance(raw_ps, str) and raw_ps.strip():
            unverified_scheme = raw_ps.strip()[:80]
    except Exception:
        return AgentPassportEvidence("portable_jwt_passport", "PORTABLE_PASSPORT", "header", "invalid", "unknown", score=0, claims={"reason": "malformed_passport_jwt"})

    trusted = next((i for i in bundle.get("passportIssuers", []) if i["issuer"] == issuer_name), None)
    now_ms = int(time.time() * 1000)
    if not trusted or parse_iso_ms(trusted["keysValidUntil"]) <= now_ms:
        return AgentPassportEvidence(
            unverified_scheme,
            "PORTABLE_PASSPORT",
            "header",
            "presented",
            issuer_name[:300],
            claims={"reason": "issuer_keys_expired" if trusted else "untrusted_passport_issuer"},
        )

    try:
        _, payload_bytes = verify_compact_jws_with_jwks(token, trusted["jwks"]["keys"], trusted["algorithms"])
        payload = json.loads(payload_bytes.decode("utf-8"))
        now_sec = time.time()
        exp = payload.get("exp")
        sub = payload.get("sub")
        if payload.get("iss") != trusted["issuer"] or not isinstance(exp, (int, float)) or exp < now_sec - 30 or not isinstance(sub, str) or not sub:
            raise ValueError("invalid_claims")

        raw_cnf = payload.get("cnf")
        cnf = raw_cnf if isinstance(raw_cnf, dict) else None
        embedded_jwk_jkt: str | None = None
        if isinstance(cnf, dict) and isinstance(cnf.get("jwk"), Mapping):
            embedded_jwk_jkt = compute_jwk_thumbprint(validate_public_jwk(cnf["jwk"]))

        expected_jkt = cnf["jkt"] if (isinstance(cnf, dict) and isinstance(cnf.get("jkt"), str)) else embedded_jwk_jkt
        raw_sig_agent_claim = payload.get("sig_agent")
        has_pop = bool(expected_jkt) or isinstance(raw_sig_agent_claim, str)

        aud = payload.get("aud")
        if aud is not None:
            auds = aud if isinstance(aud, list) else [aud]
            matched = any(
                isinstance(a, str) and (a.lower() == expected_host or a.lower() == f"https://{expected_host}" or (has_pop and a == "*"))
                for a in auds
            )
            if not matched:
                raise ValueError("audience_mismatch")
        elif not has_pop:
            return AgentPassportEvidence(unverified_scheme, "PORTABLE_PASSPORT", "header", "invalid", trusted["issuer"], score=0, claims={"reason": "unbound_passport_missing_audience"})

        raw_scheme = payload.get("passport_scheme")
        scheme = raw_scheme if isinstance(raw_scheme, str) and raw_scheme in trusted["schemes"] else trusted["schemes"][0]

        if expected_jkt is not None:
            if not signer_jwk_thumbprint or expected_jkt != signer_jwk_thumbprint:
                return AgentPassportEvidence(scheme, "PORTABLE_PASSPORT", "header", "invalid", trusted["issuer"], subject=sub[:300], score=0, claims={"reason": "cnf_jkt_mismatch"})

        if isinstance(raw_sig_agent_claim, str):
            exp_sig = canonical_signature_agent(raw_sig_agent_claim)
            if not signature_agent or canonical_signature_agent(signature_agent) != exp_sig:
                return AgentPassportEvidence(scheme, "PORTABLE_PASSPORT", "header", "invalid", trusted["issuer"], subject=sub[:300], score=0, claims={"reason": "signature_agent_mismatch"})

        raw_score = payload.get("score")
        score = max(0, min(100, round(raw_score))) if isinstance(raw_score, (int, float)) else 85
        raw_hid = payload.get("human_id")
        human_id = raw_hid[:300] if isinstance(raw_hid, str) else None
        raw_atype = payload.get("assertion_type")
        a_type = raw_atype[:80] if isinstance(raw_atype, str) else "PORTABLE_PASSPORT"
        raw_anchor = payload.get("anchor_id")
        claims_out: dict[str, Any] = {"popBound": has_pop}
        if isinstance(raw_anchor, str) and raw_anchor.strip():
            claims_out["anchorId"] = raw_anchor.strip()[:160]

        return AgentPassportEvidence(
            scheme, a_type, "header", "verified", trusted["issuer"], subject=sub[:300], human_id=human_id, score=score, claims=claims_out
        )
    except Exception:
        return AgentPassportEvidence(unverified_scheme, "PORTABLE_PASSPORT", "header", "invalid", trusted["issuer"], score=0, claims={"reason": "passport_signature_invalid"})


async def resolve_request_passports(
    *,
    bundle: Mapping[str, Any],
    provider: Mapping[str, Any] | None,
    signature_agent: str | None,
    signature_protocol: str | None = None,
    ucp_profile_url: str | None = None,
    signer_jwk: Mapping[str, Any] | None,
    oauth: OAuthResult,
    headers: Mapping[str, str],
    url: str,
    method: str,
    agent_kit_verifier: AgentKitVerifier | None = None,
    passport_verifiers: Sequence[CustomPassportVerifier] | None = None,
) -> list[AgentPassportEvidence]:
    now_ms = int(time.time() * 1000)
    passports: list[AgentPassportEvidence] = []
    parsed_url = urlsplit(url)
    expected_hostname = (parsed_url.hostname or "").lower()
    expected_host = (
        f"{expected_hostname}:{parsed_url.port}"
        if parsed_url.port and parsed_url.port not in (80, 443)
        else expected_hostname
    )
    lower_headers = {k.lower(): v for k, v in headers.items()}

    thumbprint: str | None = None
    if signer_jwk:
        try:
            thumbprint = compute_jwk_thumbprint(signer_jwk)
        except Exception:
            thumbprint = None

    has_stateless_bundle_passport = False
    if provider and provider.get("passports"):
        for item in provider["passports"]:
            if item.get("status", "ACTIVE") != "ACTIVE":
                continue
            if item.get("expiresAt") and parse_iso_ms(item["expiresAt"]) <= now_ms:
                continue
            if item.get("assertionType") == "STATELESS_CNF_JWK_PASSPORT":
                has_stateless_bundle_passport = True
            passports.append(
                AgentPassportEvidence(
                    scheme=item["scheme"],
                    assertion_type=item["assertionType"],
                    source="bundle",
                    status="verified",
                    issuer=item["issuer"],
                    subject=item.get("subject") or provider["slug"],
                    human_id=item.get("humanId"),
                    score=item.get("score"),
                    claims=item.get("claims"),
                )
            )

    if signature_protocol in ("google_ucp", "ucp"):
        if not any(p.scheme == "ucp" and p.status == "verified" for p in passports):
            passports.append(
                AgentPassportEvidence(
                    scheme="ucp",
                    assertion_type="UCP_RFC9421_SIGNATURE",
                    source="header",
                    status="verified",
                    issuer=signature_agent or "ucp",
                    subject=ucp_profile_url or signature_agent,
                    human_id=oauth.sub if oauth.authenticated else None,
                    score=95 if signature_protocol == "google_ucp" else 80,
                    claims={"popBound": True},
                )
            )
        if signature_protocol == "google_ucp" and not any(p.scheme == "google_ucp" and p.status == "verified" for p in passports):
            passports.append(
                AgentPassportEvidence(
                    scheme="google_ucp",
                    assertion_type="GOOGLE_UCP_PLATFORM",
                    source="header",
                    status="verified",
                    issuer=signature_agent or "https://ucp.goog",
                    subject=ucp_profile_url or signature_agent,
                    human_id=oauth.sub if oauth.authenticated else None,
                    score=95,
                    claims={"popBound": True},
                )
            )

    is_world_iss = oauth.issuer in ("https://auth.world.org", "https://sandbox.auth.world.org")
    is_world_acr = isinstance(oauth.acr, str) and oauth.acr.startswith("https://world.org/oidc/acr/")
    if oauth.authenticated and (is_world_iss or is_world_acr):
        is_orb = isinstance(oauth.acr, str) and "/orb" in oauth.acr
        is_selfie = isinstance(oauth.acr, str) and ("/selfie" in oauth.acr or "face" in oauth.acr)
        w_score = 95 if is_orb else (90 if is_selfie else 85)
        w_claims: dict[str, Any] = {}
        if oauth.acr:
            w_claims["acr"] = oauth.acr
        if oauth.auth_time is not None:
            w_claims["authTime"] = oauth.auth_time

        passports.append(
            AgentPassportEvidence(
                scheme="world_agent_pass",
                assertion_type="WORLD_ID_ORB_VERIFIED" if is_orb else ("WORLD_ID_SELFIE_VERIFIED" if is_selfie else "WORLD_ID_AGENT_PASS"),
                source="oauth",
                status="verified",
                issuer=oauth.issuer or "https://auth.world.org",
                subject=oauth.sub,
                human_id=oauth.sub,
                score=w_score,
                claims=w_claims or None,
            )
        )
        if (is_orb or is_selfie) and not any(p.scheme == "human_verified" and p.status == "verified" for p in passports):
            passports.append(
                AgentPassportEvidence(
                    scheme="human_verified",
                    assertion_type="WORLD_ID_ORB" if is_orb else "WORLD_ID_SELFIE",
                    source="oauth",
                    status="verified",
                    issuer=oauth.issuer or "https://auth.world.org",
                    subject=oauth.sub,
                    human_id=oauth.sub,
                    score=w_score,
                )
            )

    if oauth.authenticated and oauth.actor and oauth.actor.get("sub"):
        passports.append(
            AgentPassportEvidence(
                "oauth_actor",
                "DELEGATED_AGENT_ACTOR",
                "oauth",
                "verified",
                oauth.issuer or "oauth",
                subject=oauth.actor["sub"],
                human_id=oauth.sub,
                score=80,
                claims={"userSub": oauth.sub, "clientId": oauth.actor.get("clientId") or oauth.client_id},
            )
        )
    elif oauth.authenticated and oauth.workload_type == "spiffe":
        passports.append(AgentPassportEvidence("spiffe", "WORKLOAD_SPIFFE_ID", "oauth", "verified", oauth.issuer or "spiffe", subject=oauth.sub, score=85))
    elif oauth.authenticated and oauth.workload_type == "autonomous_app":
        passports.append(AgentPassportEvidence("enterprise_oidc", "AUTONOMOUS_AGENT_WORKLOAD", "oauth", "verified", oauth.issuer or "oidc", subject=oauth.client_id or oauth.sub, score=80))

    if not has_stateless_bundle_passport:
        portable = _inspect_portable_passport(
            raw_header=lower_headers.get("agent-passport") or lower_headers.get("sec-agent-passport"),
            bundle=bundle,
            expected_host=expected_host,
            signature_agent=signature_agent,
            signer_jwk_thumbprint=thumbprint,
        )
        if portable:
            passports.append(portable)

    agentkit = await _inspect_world_agentkit(
        raw_header=lower_headers.get("agentkit") or lower_headers.get("x-agentkit"),
        url=url,
        method=method,
        expected_host=expected_host,
        expected_hostname=expected_hostname,
        verifier=agent_kit_verifier,
    )
    if agentkit:
        passports.append(agentkit)

    card_url = (lower_headers.get("a2a-agent-card") or lower_headers.get("x-a2a-agent-card") or "").strip()
    has_verified_a2a = any(p.scheme == "a2a_signed_card" and p.status == "verified" for p in passports)
    if card_url and not has_verified_a2a:
        parsed_card = urlsplit(card_url)
        if parsed_card.scheme == "https" and parsed_card.hostname:
            passports.append(
                AgentPassportEvidence(
                    "a2a_card_hint",
                    "UNVERIFIED_CARD_HINT",
                    "header",
                    "presented",
                    f"https://{parsed_card.netloc}",
                    subject=card_url[:500],
                )
            )

    if passport_verifiers:
        ctx = PassportVerifierContext(
            headers=lower_headers,
            url=url,
            method=method,
            signature_agent=signature_agent,
            signer_jwk_thumbprint=thumbprint,
            provider_slug=provider["slug"] if provider else None,
            oauth=oauth,
        )
        for plugin in passport_verifiers:
            try:
                out = await plugin(ctx)
                if isinstance(out, list):
                    passports.extend(out)
                elif out is not None:
                    passports.append(out)
            except Exception:
                pass

    return passports


def create_mtls_header_verifier(
    *,
    trusted_proxy_confirmed: Literal[True],
    verified_header: str = "x-client-cert-verified",
    subject_header: str = "x-forwarded-client-cert",
    scheme: str = "mtls_client_cert",
) -> CustomPassportVerifier:
    if trusted_proxy_confirmed is not True:
        raise ValueError("trusted_proxy_confirmed must be True")

    async def _verifier(ctx: PassportVerifierContext) -> AgentPassportEvidence | None:
        raw_v = (ctx.headers.get(verified_header.lower()) or "").strip().lower()
        xfcc = (ctx.headers.get(subject_header.lower()) or "").strip()
        if not raw_v and not xfcc:
            return None
        if raw_v and raw_v not in ("1", "true", "success", "verified"):
            return AgentPassportEvidence(scheme, "MTLS_CLIENT_CERT", "header", "invalid", "mtls-proxy", score=0, claims={"reason": "client_cert_not_verified"})
        uri_m = re.search(r'(?:^|[;,])\s*URI="?([^";,]+)"?', xfcc, re.IGNORECASE)
        sub_m = re.search(r'(?:^|[;,])\s*Subject="?([^";,]+)"?', xfcc, re.IGNORECASE)
        subj = (uri_m.group(1) if uri_m else (sub_m.group(1) if sub_m else (xfcc or "mtls-verified-client"))).strip()[:300]
        is_spiffe = subj.startswith("spiffe://")
        return AgentPassportEvidence(
            "spiffe" if is_spiffe else scheme,
            "WORKLOAD_SPIFFE_MTLS" if is_spiffe else "MTLS_CLIENT_CERT",
            "header",
            "verified" if raw_v else "presented",
            "mtls-proxy",
            subject=subj,
            score=90 if raw_v else None,
        )

    return _verifier


def create_payment_passport_verifier(
    *,
    skyfire_issuer: Mapping[str, Any] | None = None,
    x402_verifier: Callable[[str, str, str], Awaitable[dict[str, Any]]] | None = None,
) -> CustomPassportVerifier:
    async def _verifier(ctx: PassportVerifierContext) -> list[AgentPassportEvidence] | None:
        evidences: list[AgentPassportEvidence] = []

        skyfire_token = (ctx.headers.get("skyfire-pay-id") or "").strip()
        if skyfire_token and len(skyfire_token) <= 16_384:
            if skyfire_issuer is not None:
                iss_expected = str(skyfire_issuer["issuer"])
                aud_expected = skyfire_issuer.get("audience")
                algs = [a for a in (skyfire_issuer.get("algorithms") or _SAFE_SKYFIRE_ALGS) if a in SUPPORTED_JWS_ALGS]
                jwks_keys = skyfire_issuer.get("jwks", {}).get("keys", [])
                try:
                    _, payload_bytes = verify_compact_jws_with_jwks(skyfire_token, jwks_keys, algs)
                    payload = json.loads(payload_bytes.decode("utf-8"))
                    now_sec = time.time()
                    exp = payload.get("exp")
                    sub = payload.get("sub")
                    if payload.get("iss") != iss_expected or not isinstance(exp, (int, float)) or exp < now_sec - 30 or not isinstance(sub, str) or not sub:
                        raise ValueError("invalid_skyfire_claims")
                    if isinstance(aud_expected, str) and aud_expected:
                        aud = payload.get("aud")
                        auds = aud if isinstance(aud, list) else ([aud] if isinstance(aud, str) else [])
                        if aud_expected not in auds:
                            raise ValueError("skyfire_aud_mismatch")
                    raw_sky_hid = payload.get("hid")
                    hid = raw_sky_hid[:300] if isinstance(raw_sky_hid, str) else None
                    evidences.append(
                        AgentPassportEvidence("skyfire_kya", "PAYMENT_KYA_TOKEN", "header", "verified", iss_expected, subject=sub[:300], human_id=hid, score=90)
                    )
                except Exception:
                    evidences.append(
                        AgentPassportEvidence("skyfire_kya", "PAYMENT_KYA_TOKEN", "header", "invalid", iss_expected, score=0, claims={"reason": "skyfire_jwt_invalid"})
                    )
            else:
                try:
                    _, unv = decode_unverified_jwt(skyfire_token)
                    raw_iss = unv.get("iss")
                    raw_sub = unv.get("sub")
                    iss_name = raw_iss[:200] if isinstance(raw_iss, str) else "skyfire"
                    sub_name = raw_sub[:300] if isinstance(raw_sub, str) else None
                    evidences.append(AgentPassportEvidence("skyfire_kya", "PAYMENT_KYA_TOKEN", "header", "presented", iss_name, subject=sub_name))
                except Exception:
                    evidences.append(
                        AgentPassportEvidence("skyfire_kya", "PAYMENT_KYA_TOKEN", "header", "invalid", "skyfire", score=0, claims={"reason": "malformed_skyfire_token"})
                    )

        x402_hdr = (ctx.headers.get("payment-signature") or ctx.headers.get("x-payment") or "").strip()
        if x402_hdr and len(x402_hdr) <= 16_384:
            if x402_verifier:
                checked = await x402_verifier(x402_hdr, ctx.url, ctx.method)
                ok = bool(checked.get("verified"))
                evidences.append(
                    AgentPassportEvidence(
                        "x402",
                        "X402_PAYMENT_PROOF",
                        "header",
                        "verified" if ok else "invalid",
                        checked.get("network") or "x402",
                        subject=checked.get("payer"),
                        score=85 if ok else 0,
                        claims={"reason": checked["reason"]} if checked.get("reason") else None,
                    )
                )
            else:
                evidences.append(AgentPassportEvidence("x402", "X402_PAYMENT_PROOF", "header", "presented", "x402"))
        return evidences or None

    return _verifier


def create_constant_time_token_matcher(tokens: Sequence[str]) -> Callable[[str | None], bool]:
    digests = [hashlib.sha256(t.strip().encode("utf-8")).digest() for t in tokens if t and t.strip()]

    def _match(candidate: str | None) -> bool:
        if not candidate or not digests:
            return False
        cand_digest = hashlib.sha256(candidate.strip().encode("utf-8")).digest()
        matched = False
        for d in digests:
            if hmac.compare_digest(cand_digest, d):
                matched = True
        return matched

    return _match


def create_acp_passport_verifier(
    *,
    enabled: bool = True,
    bearer_tokens: Sequence[str] | None = None,
    supported_api_versions: Sequence[str] | None = None,
    require_api_version_header: bool = True,
) -> CustomPassportVerifier:
    allowed_versions = set(supported_api_versions or _DEFAULT_ACP_VERSIONS)
    token_list = list(bearer_tokens or [])
    match_bearer = create_constant_time_token_matcher(token_list)

    async def _verifier(ctx: PassportVerifierContext) -> AgentPassportEvidence | None:
        if not enabled:
            return None

        api_version = (ctx.headers.get("api-version") or "").strip() or None
        raw_auth = (ctx.headers.get("authorization") or "").strip()
        m = _BEARER_STRICT_RE.match(raw_auth) if raw_auth else None
        bearer = m.group(1) if m else None
        is_matched = match_bearer(bearer)

        if not api_version and not is_matched:
            return None

        if api_version and api_version not in allowed_versions:
            return AgentPassportEvidence(
                "acp", "ACP_API_REQUEST", "header", "invalid", "acp", score=0, claims={"reason": "unsupported_acp_api_version", "apiVersion": api_version}
            )

        if require_api_version_header and not api_version:
            return AgentPassportEvidence(
                "acp", "ACP_API_REQUEST", "header", "invalid", "acp", score=0, claims={"reason": "missing_acp_api_version"}
            )

        raw_ts = (ctx.headers.get("timestamp") or "").strip()
        if raw_ts:
            try:
                ts_ms = int(raw_ts) * 1000 if raw_ts.isdigit() else parse_iso_ms(raw_ts)
            except Exception:
                ts_ms = 0
            if abs(int(time.time() * 1000) - ts_ms) > 300_000:
                return AgentPassportEvidence(
                    "acp", "ACP_API_REQUEST", "header", "invalid", "acp", score=0, claims={"reason": "acp_timestamp_expired"}
                )

        if is_matched:
            return AgentPassportEvidence(
                "acp",
                "ACP_MERCHANT_TOKEN",
                "header",
                "verified",
                "acp",
                subject="acp-platform-client",
                score=92,
                claims={"apiVersion": api_version or "2026-04-17", "idempotencyKey": ctx.headers.get("idempotency-key")},
            )

        if ctx.oauth.authenticated:
            return AgentPassportEvidence(
                "acp",
                "ACP_OAUTH_DELEGATED",
                "oauth",
                "verified",
                ctx.oauth.issuer or "acp",
                subject=ctx.oauth.client_id or ctx.oauth.sub,
                human_id=ctx.oauth.sub,
                score=90,
                claims={"apiVersion": api_version or "2026-04-17"},
            )

        if bearer and token_list and bearer.count(".") != 2:
            return AgentPassportEvidence(
                "acp", "ACP_API_REQUEST", "header", "invalid", "acp", score=0, claims={"reason": "invalid_acp_bearer_token"}
            )

        return AgentPassportEvidence("acp", "ACP_API_REQUEST", "header", "presented", "acp", claims={"apiVersion": api_version})

    return _verifier