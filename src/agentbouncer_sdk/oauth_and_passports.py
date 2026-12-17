# src/agentbouncer_sdk/oauth_and_passports.py
from __future__ import annotations

import json
import re
import time
from typing import Any, Awaitable, Callable, Mapping, Sequence
from urllib.parse import urlsplit

from .contracts import canonical_signature_agent
from .jwk_crypto import (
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

        client_id = None
        for ck in ("client_id", "azp", "appid"):
            if isinstance(payload.get(ck), str):
                client_id = payload[ck][:300]
                break

        actor = None
        act = payload.get("act")
        if isinstance(act, dict):
            a_sub = act.get("sub").strip()[:300] if isinstance(act.get("sub"), str) and act.get("sub").strip() else None
            a_cid = (
                act.get("client_id").strip()[:300]
                if isinstance(act.get("client_id"), str) and act.get("client_id").strip()
                else None
            )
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
            actor=actor,
            workload_type=workload_type,
        )
    except Exception:
        return OAuthResult(status="invalid", issuer=issuer["issuer"], error="Access token validation failed")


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
        _, unv_payload = decode_unverified_jwt(token)
        issuer_name = unv_payload.get("iss")
        if not isinstance(issuer_name, str) or not issuer_name:
            raise ValueError("missing_iss")
        if isinstance(unv_payload.get("passport_scheme"), str) and unv_payload["passport_scheme"].strip():
            unverified_scheme = unv_payload["passport_scheme"].strip()[:80]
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

        cnf = payload.get("cnf") if isinstance(payload.get("cnf"), dict) else None
        has_pop = (isinstance(cnf, dict) and isinstance(cnf.get("jkt"), str)) or isinstance(payload.get("sig_agent"), str)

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

        if isinstance(cnf, dict) and isinstance(cnf.get("jkt"), str):
            if not signer_jwk_thumbprint or cnf["jkt"] != signer_jwk_thumbprint:
                return AgentPassportEvidence(scheme, "PORTABLE_PASSPORT", "header", "invalid", trusted["issuer"], subject=sub[:300], score=0, claims={"reason": "cnf_jkt_mismatch"})

        if isinstance(payload.get("sig_agent"), str):
            exp_sig = canonical_signature_agent(payload["sig_agent"])
            if not signature_agent or canonical_signature_agent(signature_agent) != exp_sig:
                return AgentPassportEvidence(scheme, "PORTABLE_PASSPORT", "header", "invalid", trusted["issuer"], subject=sub[:300], score=0, claims={"reason": "signature_agent_mismatch"})

        raw_score = payload.get("score")
        score = max(0, min(100, round(raw_score))) if isinstance(raw_score, (int, float)) else 85
        human_id = payload["human_id"][:300] if isinstance(payload.get("human_id"), str) else None
        a_type = payload["assertion_type"][:80] if isinstance(payload.get("assertion_type"), str) else "PORTABLE_PASSPORT"

        return AgentPassportEvidence(
            scheme, a_type, "header", "verified", trusted["issuer"], subject=sub[:300], human_id=human_id, score=score, claims={"popBound": has_pop}
        )
    except Exception:
        return AgentPassportEvidence(unverified_scheme, "PORTABLE_PASSPORT", "header", "invalid", trusted["issuer"], score=0, claims={"reason": "passport_signature_invalid"})


async def resolve_request_passports(
    *,
    bundle: Mapping[str, Any],
    provider: Mapping[str, Any] | None,
    signature_agent: str | None,
    signer_jwk: Mapping[str, Any] | None,
    oauth: OAuthResult,
    headers: Mapping[str, str],
    url: str,
    method: str,
    passport_verifiers: Sequence[CustomPassportVerifier] | None = None,
) -> list[AgentPassportEvidence]:
    now_ms = int(time.time() * 1000)
    passports: list[AgentPassportEvidence] = []
    parsed_url = urlsplit(url)
    expected_host = (f"{parsed_url.hostname}:{parsed_url.port}" if parsed_url.port else (parsed_url.hostname or "")).lower()
    lower_headers = {k.lower(): v for k, v in headers.items()}

    thumbprint: str | None = None
    if signer_jwk:
        try:
            thumbprint = compute_jwk_thumbprint(signer_jwk)
        except Exception:
            thumbprint = None

    if provider and provider.get("passports"):
        for item in provider["passports"]:
            if item.get("status", "ACTIVE") != "ACTIVE":
                continue
            if item.get("expiresAt") and parse_iso_ms(item["expiresAt"]) <= now_ms:
                continue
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

    portable = _inspect_portable_passport(
        raw_header=lower_headers.get("agent-passport") or lower_headers.get("sec-agent-passport"),
        bundle=bundle,
        expected_host=expected_host,
        signature_agent=signature_agent,
        signer_jwk_thumbprint=thumbprint,
    )
    if portable:
        passports.append(portable)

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
    x402_verifier: Callable[[str, str, str], Awaitable[dict[str, Any]]] | None = None,
) -> CustomPassportVerifier:
    async def _verifier(ctx: PassportVerifierContext) -> list[AgentPassportEvidence] | None:
        evidences: list[AgentPassportEvidence] = []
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