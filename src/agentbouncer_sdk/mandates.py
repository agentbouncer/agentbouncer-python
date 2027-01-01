# src/agentbouncer_sdk/mandates.py
from __future__ import annotations

import hashlib
import json
import re
import time
from dataclasses import dataclass
from datetime import datetime, timezone
from typing import Any, Mapping, Sequence
from urllib.parse import urlsplit

from .bundle_index import get_compiled_bundle_index
from .contracts import SybilResistanceLevel
from .jwk_crypto import decode_unverified_jwt, parse_iso_ms, verify_compact_jws_with_jwks
from .types import AgentPassportEvidence, OAuthResult

KNOWN_MULTITENANT_AGENT_HOSTS = frozenset(
    {
        "chatgpt.com",
        "openai.com",
        "api.openai.com",
        "claude.ai",
        "anthropic.com",
        "ucp.goog",
        "www.google.com",
        "google.com",
        "perplexity.ai",
        "browserbase.com",
        "skyfire.xyz",
    }
)

FORBIDDEN_MANDATE_TYPS = frozenset(
    {
        "agent-passport+jwt",
        "at+jwt",
        "id_token+jwt",
        "secevent+jwt",
        "agentbouncer-policy-bundle+jws",
        "agentbouncer-threat-delta+jws",
        "agentbouncer-receipt+jws",
    }
)

EXPLICIT_MANDATE_TYPS = frozenset(
    {
        "agent-intent-mandate+jwt",
        "verifiable-intent+jwt",
        "verifiable-intent+sd-jwt",
        "txn-token+jwt",
        "transaction-token+jwt",
    }
)

SYBIL_RESISTANCE_RANK: dict[str, int] = {
    "NONE": 0,
    "LOW": 1,
    "MEDIUM": 2,
    "HIGH": 3,
}


def _is_known_multitenant_url(signature_agent: str | None) -> bool:
    if not signature_agent:
        return False
    try:
        host = (urlsplit(signature_agent).hostname or "").lower()
        if not host:
            return False
        if host in KNOWN_MULTITENANT_AGENT_HOSTS:
            return True
        return any(host.endswith(f".{d}") for d in KNOWN_MULTITENANT_AGENT_HOSTS)
    except Exception:
        return False


def compute_principal_anchor_hash(kind: str, issuer: str, subject: str) -> str:
    raw = f"{kind.strip().lower()}|{issuer.strip().lower()}|{subject.strip()}".encode("utf-8")
    return f"anc_{hashlib.sha256(raw).hexdigest()[:40]}"


@dataclass
class RunnerIdentityLayer:
    kind: str
    runner_id: str | None
    slug: str | None
    signature_agent: str | None
    key_id: str | None
    jwk_thumbprint: str | None
    protocol: str | None
    is_multi_tenant_platform: bool
    runner_tier: str
    security_posture: int

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "runnerId": self.runner_id,
            "slug": self.slug,
            "signatureAgent": self.signature_agent,
            "keyId": self.key_id,
            "jwkThumbprint": self.jwk_thumbprint,
            "protocol": self.protocol,
            "isMultiTenantPlatform": self.is_multi_tenant_platform,
            "runnerTier": self.runner_tier,
            "securityPosture": self.security_posture,
        }


@dataclass
class PrincipalAnchorLayer:
    kind: str
    anchor_id: str | None
    issuer: str | None
    subject: str | None
    domain_age_days: int | None
    sybil_resistance: SybilResistanceLevel
    principal_trust_score: int
    principal_abuse_score: int
    sanctioned: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "kind": self.kind,
            "anchorId": self.anchor_id,
            "issuer": self.issuer,
            "subject": self.subject,
            "domainAgeDays": self.domain_age_days,
            "sybilResistance": self.sybil_resistance,
            "principalTrustScore": self.principal_trust_score,
            "principalAbuseScore": self.principal_abuse_score,
            "sanctioned": self.sanctioned,
        }


@dataclass
class IntentMandateConstraints:
    audience: str | None
    allowed_tools: list[str] | None
    max_amount_minor: str | None
    currency: str | None
    cart_digest_sha256: str | None
    jcs_arguments_sha256: str | None
    expires_at: str | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "audience": self.audience,
            "allowedTools": self.allowed_tools,
            "maxAmountMinor": self.max_amount_minor,
            "currency": self.currency,
            "cartDigestSha256": self.cart_digest_sha256,
            "jcsArgumentsSha256": self.jcs_arguments_sha256,
            "expiresAt": self.expires_at,
        }


@dataclass
class IntentMandateLayer:
    present: bool
    verified: bool
    kind: str | None
    mandate_id: str | None
    mandate_token_sha256: str | None
    pop_bound_to_runner: bool
    constraints: IntentMandateConstraints | None
    constraint_check: str
    violation_reason: str | None
    issuer: str | None = None
    principal_anchor_id: str | None = None
    approval_method: str | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "present": self.present,
            "verified": self.verified,
            "kind": self.kind,
            "mandateId": self.mandate_id,
            "mandateTokenSha256": self.mandate_token_sha256,
            "popBoundToRunner": self.pop_bound_to_runner,
            "constraints": self.constraints.to_dict() if self.constraints else None,
            "constraintCheck": self.constraint_check,
            "violationReason": self.violation_reason,
        }
        if self.issuer is not None:
            out["issuer"] = self.issuer
        if self.principal_anchor_id is not None:
            out["principalAnchorId"] = self.principal_anchor_id
        if self.approval_method is not None:
            out["approvalMethod"] = self.approval_method
        return out


@dataclass
class ThreeLayerIdentityContext:
    runner: RunnerIdentityLayer
    principal: PrincipalAnchorLayer
    intent_mandate: IntentMandateLayer

    def to_dict(self) -> dict[str, Any]:
        return {
            "runner": self.runner.to_dict(),
            "principal": self.principal.to_dict(),
            "intentMandate": self.intent_mandate.to_dict(),
        }


def inspect_intent_mandate(
    *,
    bundle: Mapping[str, Any],
    headers: Mapping[str, str],
    url: str,
    tool: str | None,
    runner_jwk_thumbprint: str | None,
    signature_tag: str | None,
    signature_nonce: str | None,
    verified_passports: Sequence[AgentPassportEvidence],
    requested_amount_minor: str | int | None = None,
    requested_currency: str | None = None,
    requested_cart_digest_sha256: str | None = None,
    requested_arguments_sha256: str | None = None,
) -> IntentMandateLayer:
    compiled = get_compiled_bundle_index(bundle)
    parsed_url = urlsplit(url)
    expected_hostname = (parsed_url.hostname or "").lower()
    expected_host = (
        f"{expected_hostname}:{parsed_url.port}"
        if parsed_url.port and parsed_url.port not in (80, 443)
        else expected_hostname
    )
    lower_headers = {k.lower(): v for k, v in headers.items()}

    raw_mandate = (
        lower_headers.get("agent-intent-mandate")
        or lower_headers.get("verifiable-intent")
        or lower_headers.get("transaction-token")
        or lower_headers.get("txn-token")
    )

    if raw_mandate:
        token = re.sub(r"^Bearer\s+", "", raw_mandate.strip(), flags=re.IGNORECASE)
        token_sha256 = hashlib.sha256(token.encode("utf-8")).hexdigest()

        kind_hint = (
            "verifiable_intent"
            if "verifiable-intent" in lower_headers
            else (
                "transaction_token"
                if ("transaction-token" in lower_headers or "txn-token" in lower_headers)
                else "agentbouncer_mandate"
            )
        )

        try:
            prot_hdr, unv_payload = decode_unverified_jwt(token)
            raw_typ = prot_hdr.get("typ")
            norm_typ = raw_typ.strip().lower().removeprefix("application/") if isinstance(raw_typ, str) else None
            if norm_typ and norm_typ in FORBIDDEN_MANDATE_TYPS:
                return IntentMandateLayer(
                    True, False, kind_hint, None, token_sha256, False, None, "violated", "token_type_confusion_rejected"
                )
            issuer_name = unv_payload.get("iss")
            if not isinstance(issuer_name, str) or not issuer_name:
                raise ValueError("missing_iss")
        except Exception:
            return IntentMandateLayer(
                True, False, kind_hint, None, token_sha256, False, None, "violated", "malformed_mandate_jwt"
            )

        p_iss = compiled.get_passport_issuer(issuer_name)
        o_iss = compiled.get_oauth_issuer(issuer_name) if p_iss is None else None
        iss_cfg = p_iss or o_iss
        now_ms = int(time.time() * 1000)

        if not iss_cfg or parse_iso_ms(iss_cfg["keysValidUntil"]) <= now_ms:
            return IntentMandateLayer(
                True, False, kind_hint, None, token_sha256, False, None, "violated", "untrusted_or_expired_mandate_issuer"
            )

        try:
            _, payload_bytes = verify_compact_jws_with_jwks(
                token,
                iss_cfg["jwks"]["keys"],
                iss_cfg.get("algorithms") or ["EdDSA", "ES256"],
            )
            payload = json.loads(payload_bytes.decode("utf-8"))
            now_sec = time.time()
            exp = payload.get("exp")
            nbf = payload.get("nbf")
            if (
                payload.get("iss") != issuer_name
                or not isinstance(exp, (int, float))
                or exp < now_sec - 30
                or (isinstance(nbf, (int, float)) and nbf > now_sec + 30)
            ):
                raise ValueError("exp_invalid")
        except Exception:
            return IntentMandateLayer(
                True, False, kind_hint, None, token_sha256, False, None, "violated", "mandate_signature_or_exp_invalid"
            )

        has_explicit_structure = (
            (norm_typ is not None and norm_typ in EXPLICIT_MANDATE_TYPS)
            or isinstance(payload.get("constraints"), dict)
            or isinstance(payload.get("txn_ctx"), dict)
            or isinstance(payload.get("mandate_type"), str)
        )
        if not has_explicit_structure or isinstance(payload.get("passport_scheme"), str):
            return IntentMandateLayer(
                True, False, kind_hint, None, token_sha256, False, None, "violated", "token_not_an_intent_mandate"
            )

        raw_jti = payload.get("jti")
        mandate_id = raw_jti.strip()[:200] if isinstance(raw_jti, str) and raw_jti.strip() else token_sha256[:32]

        if compiled.is_mandate_revoked(mandate_id):
            return IntentMandateLayer(
                True, False, kind_hint, mandate_id, token_sha256, False, None, "violated", "mandate_revoked"
            )

        raw_cnf = payload.get("cnf")
        cnf = raw_cnf if isinstance(raw_cnf, dict) else None
        exp_jkt = cnf.get("jkt") if isinstance(cnf, dict) and isinstance(cnf.get("jkt"), str) else None
        pop_bound = bool(exp_jkt and runner_jwk_thumbprint and exp_jkt == runner_jwk_thumbprint)

        if exp_jkt and not pop_bound:
            return IntentMandateLayer(
                True, False, kind_hint, mandate_id, token_sha256, False, None, "violated", "mandate_cnf_jkt_mismatch"
            )

        raw_aud = payload.get("aud")
        aud_list = (
            [a for a in raw_aud if isinstance(a, str)]
            if isinstance(raw_aud, list)
            else ([raw_aud] if isinstance(raw_aud, str) else [])
        )
        matched_aud: str | None = None
        for aud_item in aud_list:
            if aud_item == "*":
                continue
            clean_aud = re.sub(r"^https?://", "", aud_item.lower()).rstrip("/")
            if clean_aud == expected_host:
                matched_aud = aud_item
                break

        if not aud_list or matched_aud is None:
            return IntentMandateLayer(
                True, False, kind_hint, mandate_id, token_sha256, pop_bound, None, "violated", "mandate_audience_mismatch"
            )

        raw_c = payload["constraints"] if isinstance(payload.get("constraints"), dict) else payload

        raw_tools = raw_c.get("allowed_tools") if isinstance(raw_c.get("allowed_tools"), list) else raw_c.get("allowedTools")
        allowed_tools = [t for t in raw_tools if isinstance(t, str)] if isinstance(raw_tools, list) else None

        raw_max_amt = raw_c.get("max_amount_minor", raw_c.get("maxAmountMinor"))
        max_amount_minor = (
            str(raw_max_amt)
            if isinstance(raw_max_amt, (str, int)) and not isinstance(raw_max_amt, bool)
            else None
        )

        raw_cur = raw_c.get("currency")
        currency = raw_cur.upper()[:12] if isinstance(raw_cur, str) else None

        raw_cart = raw_c.get("cart_sha256", raw_c.get("cartDigestSha256"))
        cart_digest = raw_cart if isinstance(raw_cart, str) else None

        raw_jcs_hash = raw_c.get("jcs_args_sha256", raw_c.get("jcsArgumentsSha256"))
        jcs_args_hash = raw_jcs_hash if isinstance(raw_jcs_hash, str) else None

        dt_exp = datetime.fromtimestamp(float(exp), tz=timezone.utc)
        expires_at = dt_exp.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt_exp.microsecond // 1000:03d}Z"

        raw_anchor = payload.get("anchor_id")
        principal_anchor_id = raw_anchor.strip()[:160] if isinstance(raw_anchor, str) and raw_anchor.strip() else None
        raw_appr = payload.get("approval_method")
        approval_method = raw_appr[:64] if isinstance(raw_appr, str) else None

        constraints = IntentMandateConstraints(
            audience=matched_aud,
            allowed_tools=allowed_tools,
            max_amount_minor=max_amount_minor,
            currency=currency,
            cart_digest_sha256=cart_digest,
            jcs_arguments_sha256=jcs_args_hash,
            expires_at=expires_at,
        )

        def _violated(reason: str) -> IntentMandateLayer:
            return IntentMandateLayer(
                True,
                True,
                kind_hint,
                mandate_id,
                token_sha256,
                pop_bound,
                constraints,
                "violated",
                reason,
                issuer=issuer_name,
                principal_anchor_id=principal_anchor_id,
                approval_method=approval_method,
            )

        if allowed_tools and tool and "*" not in allowed_tools and tool not in allowed_tools:
            return _violated(f"tool_not_in_mandate:{tool}")

        if jcs_args_hash and requested_arguments_sha256 and jcs_args_hash.lower() != requested_arguments_sha256.lower():
            return _violated("arguments_digest_mismatch")

        if max_amount_minor is not None and requested_amount_minor is not None:
            try:
                if int(str(requested_amount_minor)) > int(max_amount_minor):
                    return _violated("amount_exceeds_mandate_max")
            except Exception:
                return _violated("invalid_amount_format")

        if currency and requested_currency and currency != requested_currency.upper():
            return _violated("currency_mismatch")

        if cart_digest and requested_cart_digest_sha256 and cart_digest != requested_cart_digest_sha256:
            return _violated("cart_digest_mismatch")

        return IntentMandateLayer(
            True,
            True,
            kind_hint,
            mandate_id,
            token_sha256,
            pop_bound,
            constraints,
            "satisfied",
            None,
            issuer=issuer_name,
            principal_anchor_id=principal_anchor_id,
            approval_method=approval_method,
        )

    if signature_tag == "agent-payer-auth":
        return IntentMandateLayer(
            True, True, "visa_tap_payer", signature_nonce, None, True, None, "satisfied", None
        )

    x402_p = next((p for p in verified_passports if p.scheme == "x402" and p.status == "verified"), None)
    if x402_p is not None:
        return IntentMandateLayer(
            True, True, "x402_authorization", x402_p.subject, None, False, None, "satisfied", None
        )

    idem = (lower_headers.get("idempotency-key") or "").strip()
    if idem:
        return IntentMandateLayer(
            False, False, "idempotency_only", idem[:255], None, False, None, "not_applicable", None
        )

    return IntentMandateLayer(False, False, None, None, None, False, None, "not_applicable", None)


def resolve_three_layer_identity(
    *,
    bundle: Mapping[str, Any],
    signature: Mapping[str, Any],
    oauth: OAuthResult,
    verified_passports: Sequence[AgentPassportEvidence],
    headers: Mapping[str, str],
    url: str,
    tool: str | None,
    requested_amount_minor: str | int | None = None,
    requested_currency: str | None = None,
    requested_cart_digest_sha256: str | None = None,
    requested_arguments_sha256: str | None = None,
) -> ThreeLayerIdentityContext:
    compiled = get_compiled_bundle_index(bundle)
    valid_sig = signature if signature.get("status") == "valid" else None
    provider = valid_sig.get("provider") if valid_sig else None
    project_key = valid_sig.get("projectKey") if valid_sig else None

    sig_agent_url = valid_sig.get("signatureAgent") if valid_sig else None
    is_multi_tenant = bool(provider and provider.get("isMultiTenant")) or _is_known_multitenant_url(sig_agent_url)

    if valid_sig and project_key:
        runner = RunnerIdentityLayer(
            kind="project_key",
            runner_id=project_key["id"],
            slug=project_key["name"],
            signature_agent=valid_sig["signatureAgent"],
            key_id=valid_sig["keyid"],
            jwk_thumbprint=valid_sig.get("jwkThumbprint"),
            protocol=valid_sig.get("subProtocol") or valid_sig.get("protocol"),
            is_multi_tenant_platform=False,
            runner_tier="INTERNAL_TEST",
            security_posture=75,
        )
    elif valid_sig and provider:
        raw_tier = provider.get("tier")
        r_tier = raw_tier if raw_tier in ("TIER_1", "TIER_2", "TIER_3") else "TIER_3"
        runner = RunnerIdentityLayer(
            kind="stateless_passport" if valid_sig.get("resolvedViaStatelessPassport") else "provider_directory",
            runner_id=provider["id"],
            slug=provider["slug"],
            signature_agent=valid_sig["signatureAgent"],
            key_id=valid_sig["keyid"],
            jwk_thumbprint=valid_sig.get("jwkThumbprint"),
            protocol=valid_sig.get("subProtocol") or valid_sig.get("protocol"),
            is_multi_tenant_platform=is_multi_tenant,
            runner_tier=r_tier,
            security_posture=int(provider.get("securityPosture", 0)),
        )
    else:
        spiffe = next((p for p in verified_passports if p.scheme == "spiffe"), None)
        mtls = next((p for p in verified_passports if p.scheme == "mtls_client_cert"), None)
        acp = next((p for p in verified_passports if p.scheme == "acp" and p.assertion_type == "ACP_MERCHANT_TOKEN"), None)
        if spiffe or mtls:
            chosen = spiffe or mtls
            assert chosen is not None
            runner = RunnerIdentityLayer(
                kind="workload_spiffe" if spiffe else "mtls",
                runner_id=chosen.subject,
                slug=chosen.scheme,
                signature_agent=None,
                key_id=None,
                jwk_thumbprint=None,
                protocol="mtls",
                is_multi_tenant_platform=False,
                runner_tier="TIER_2",
                security_posture=90,
            )
        elif acp:
            runner = RunnerIdentityLayer(
                kind="acp_platform",
                runner_id="acp:merchant_token",
                slug="acp-platform",
                signature_agent=None,
                key_id=None,
                jwk_thumbprint=None,
                protocol="acp",
                is_multi_tenant_platform=True,
                runner_tier="TIER_1",
                security_posture=92,
            )
        else:
            runner = RunnerIdentityLayer(
                kind="unverified",
                runner_id=None,
                slug=None,
                signature_agent=None,
                key_id=None,
                jwk_thumbprint=None,
                protocol="oauth" if oauth.authenticated else None,
                is_multi_tenant_platform=False,
                runner_tier="UNVERIFIED",
                security_posture=0,
            )

    principal = PrincipalAnchorLayer(
        kind="anonymous",
        anchor_id=None,
        issuer=None,
        subject=None,
        domain_age_days=provider.get("domainAgeDays") if provider else None,
        sybil_resistance="NONE",
        principal_trust_score=0,
        principal_abuse_score=0,
        sanctioned=False,
    )

    human_p = next(
        (
            p
            for p in verified_passports
            if p.scheme in ("human_verified", "world_agent_pass")
            or (p.scheme == "world_agentkit" and bool(p.human_id))
        ),
        None,
    )
    org_p = next((p for p in verified_passports if p.scheme in ("org_verified", "enterprise_oidc")), None)
    pay_p = next((p for p in verified_passports if p.scheme in ("skyfire_kya", "x402")), None)
    portable_h = next(
        (
            p
            for p in verified_passports
            if p.scheme == "agentbouncer_passport"
            and (bool(p.human_id) or bool((p.claims or {}).get("anchorId")))
        ),
        None,
    )

    if human_p:
        subj = human_p.human_id or human_p.subject or "human"
        principal = PrincipalAnchorLayer(
            kind="proof_of_human",
            anchor_id=compute_principal_anchor_hash("human", human_p.issuer, subj),
            issuer=human_p.issuer,
            subject=subj,
            domain_age_days=None,
            sybil_resistance="HIGH",
            principal_trust_score=human_p.score if human_p.score is not None else 90,
            principal_abuse_score=0,
            sanctioned=False,
        )
    elif org_p:
        subj = org_p.subject or (provider["slug"] if provider else "org")
        principal = PrincipalAnchorLayer(
            kind="verified_org",
            anchor_id=compute_principal_anchor_hash("org", org_p.issuer, subj),
            issuer=org_p.issuer,
            subject=subj,
            domain_age_days=provider.get("domainAgeDays") if provider else None,
            sybil_resistance="HIGH",
            principal_trust_score=org_p.score if org_p.score is not None else 85,
            principal_abuse_score=int(provider.get("abuseScore", 0)) if provider else 0,
            sanctioned=False,
        )
    elif portable_h:
        raw_pre_anc = (portable_h.claims or {}).get("anchorId")
        pre_anc = raw_pre_anc if isinstance(raw_pre_anc, str) else None
        subj = portable_h.human_id or portable_h.subject or "portable"
        principal = PrincipalAnchorLayer(
            kind="oauth_subject" if portable_h.human_id else "verified_org",
            anchor_id=pre_anc or compute_principal_anchor_hash("passport", portable_h.issuer, subj),
            issuer=portable_h.issuer,
            subject=subj,
            domain_age_days=provider.get("domainAgeDays") if provider else None,
            sybil_resistance="MEDIUM",
            principal_trust_score=portable_h.score if portable_h.score is not None else 80,
            principal_abuse_score=int(provider.get("abuseScore", 0)) if provider else 0,
            sanctioned=False,
        )
    elif oauth.authenticated and oauth.sub and oauth.issuer:
        principal = PrincipalAnchorLayer(
            kind="oauth_subject",
            anchor_id=compute_principal_anchor_hash("oauth", oauth.issuer, oauth.sub),
            issuer=oauth.issuer,
            subject=oauth.sub,
            domain_age_days=None,
            sybil_resistance="MEDIUM",
            principal_trust_score=80,
            principal_abuse_score=0,
            sanctioned=False,
        )
    elif pay_p and pay_p.subject:
        principal = PrincipalAnchorLayer(
            kind="payment_kyc_account",
            anchor_id=compute_principal_anchor_hash("payment", pay_p.issuer, pay_p.subject),
            issuer=pay_p.issuer,
            subject=pay_p.subject,
            domain_age_days=None,
            sybil_resistance="MEDIUM" if pay_p.scheme == "skyfire_kya" else "LOW",
            principal_trust_score=pay_p.score if pay_p.score is not None else 75,
            principal_abuse_score=0,
            sanctioned=False,
        )
    elif provider and not is_multi_tenant:
        strong = provider.get("tier") in ("TIER_1", "TIER_2")
        raw_sybil = provider.get("sybilResistance")
        sybil_lvl: SybilResistanceLevel = (
            raw_sybil
            if raw_sybil in ("NONE", "LOW", "MEDIUM", "HIGH")
            else ("MEDIUM" if strong else "LOW")
        )
        principal = PrincipalAnchorLayer(
            kind="verified_org" if strong else "domain_control_only",
            anchor_id=compute_principal_anchor_hash("provider_owner", "agentbouncer", provider["id"]),
            issuer="agentbouncer.io",
            subject=provider["slug"],
            domain_age_days=provider.get("domainAgeDays"),
            sybil_resistance=sybil_lvl,
            principal_trust_score=int(provider.get("trustScore", 0)),
            principal_abuse_score=int(provider.get("abuseScore", 0)),
            sanctioned=False,
        )

    intent_mandate = inspect_intent_mandate(
        bundle=bundle,
        headers=headers,
        url=url,
        tool=tool,
        runner_jwk_thumbprint=runner.jwk_thumbprint,
        signature_tag=valid_sig.get("tag") if valid_sig else None,
        signature_nonce=valid_sig.get("nonce") if valid_sig else None,
        verified_passports=verified_passports,
        requested_amount_minor=requested_amount_minor,
        requested_currency=requested_currency,
        requested_cart_digest_sha256=requested_cart_digest_sha256,
        requested_arguments_sha256=requested_arguments_sha256,
    )

    if principal.kind == "anonymous" and intent_mandate.verified and intent_mandate.principal_anchor_id:
        is_passkey = intent_mandate.approval_method == "passkey_webauthn"
        principal = PrincipalAnchorLayer(
            kind="proof_of_human" if is_passkey else "oauth_subject",
            anchor_id=intent_mandate.principal_anchor_id,
            issuer=intent_mandate.issuer or "agentbouncer.io",
            subject=intent_mandate.principal_anchor_id,
            domain_age_days=None,
            sybil_resistance="HIGH" if is_passkey else "MEDIUM",
            principal_trust_score=92 if is_passkey else 80,
            principal_abuse_score=0,
            sanctioned=False,
        )

    sanction = compiled.get_principal_sanction(principal.anchor_id)
    if sanction is not None:
        principal.sanctioned = True
        principal.principal_abuse_score = max(principal.principal_abuse_score, int(sanction["abuseScore"]))
        if sanction["action"] == "BLOCK":
            principal.principal_trust_score = 0

    return ThreeLayerIdentityContext(runner=runner, principal=principal, intent_mandate=intent_mandate)