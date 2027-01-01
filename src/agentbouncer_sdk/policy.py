# src/agentbouncer_sdk/policy.py
from __future__ import annotations

from typing import Any

from .mandates import SYBIL_RESISTANCE_RANK, ThreeLayerIdentityContext
from .types import AccessDecision, OAuthResult

NON_SPOOFING_REASONS = frozenset({"unknown_keyid", "unsupported_tag"})


def _matches(configured: list[str], actual: str | None) -> bool:
    return "*" in configured or (actual is not None and actual in configured)


def _deny(reason: str, matched_rule_id: str | None = None) -> AccessDecision:
    return AccessDecision(outcome="deny", reason=reason, matched_rule_id=matched_rule_id)


def evaluate_policy(
    *,
    policy: dict[str, Any],
    action: str | None,
    tool: str | None,
    snapshot_fresh: bool,
    signature: dict[str, Any],
    oauth: OAuthResult,
    verified_passport_schemes: list[str] | None = None,
    identity: ThreeLayerIdentityContext | None = None,
) -> AccessDecision:
    schemes = verified_passport_schemes or []
    sig_status = signature.get("status", "absent")
    sig_reason = signature.get("reason")

    allow_unverified_fallback = sig_status == "invalid" and sig_reason in NON_SPOOFING_REASONS
    if (sig_status == "invalid" and not allow_unverified_fallback) or sig_status == "unavailable":
        return _deny(sig_reason or "signature_verification_failed")

    if oauth.status != "none" and not oauth.authenticated:
        return _deny(f"oauth_token_{oauth.status}")

    sig_provider = signature.get("provider")
    if sig_provider and sig_provider.get("status") in ("SUSPENDED", "BANNED", "FRAUD", "REVOKED"):
        return _deny("provider_blocked")

    if identity is not None and identity.principal.sanctioned:
        return _deny("principal_blocked")

    if (
        identity is not None
        and identity.intent_mandate.present
        and identity.intent_mandate.constraint_check == "violated"
    ):
        return _deny(identity.intent_mandate.violation_reason or "intent_mandate_violated")

    matching = [
        r for r in policy.get("rules", []) if _matches(r.get("actions", []), action) and _matches(r.get("tools", []), tool)
    ]
    explicit_deny = next((r for r in matching if r.get("effect") == "DENY"), None)
    if explicit_deny:
        return _deny("explicit_policy_deny", matched_rule_id=explicit_deny["id"])

    challenge: AccessDecision | None = None
    challenge_is_wildcard = True
    blocked_by_freshness = False
    blocked_by_reputation = False
    blocked_by_passport = False
    blocked_by_principal = False
    blocked_by_mandate = False

    for rule in matching:
        if rule.get("effect") != "ALLOW":
            continue
        if rule.get("requireFreshSnapshot") and not snapshot_fresh:
            blocked_by_freshness = True
            continue
        req_passports = rule.get("requiredPassports", [])
        if req_passports and not all(s in schemes for s in req_passports):
            blocked_by_passport = True
            continue

        min_sybil = rule.get("minPrincipalSybilResistance", "NONE")
        if min_sybil != "NONE":
            actual_sybil = identity.principal.sybil_resistance if identity is not None else "NONE"
            if SYBIL_RESISTANCE_RANK.get(actual_sybil, 0) < SYBIL_RESISTANCE_RANK.get(min_sybil, 0):
                blocked_by_principal = True
                continue

        if rule.get("requireIntentMandate"):
            if (
                identity is None
                or not identity.intent_mandate.verified
                or identity.intent_mandate.constraint_check != "satisfied"
            ):
                blocked_by_mandate = True
                continue

        cred = rule.get("credential")
        needs_sig = cred in ("signature", "signature_and_oauth")
        needs_oauth = cred in ("oauth", "signature_and_oauth")

        if sig_status == "valid" and rule.get("providerTiers"):
            if not sig_provider or sig_provider.get("tier") not in rule["providerTiers"]:
                continue

        min_trust = rule.get("minTrustScore", 0)
        max_abuse = rule.get("maxAbuseScore", 100)
        if min_trust > 0 or max_abuse < 100:
            if sig_status == "valid":
                if not sig_provider:
                    if min_trust > 0:
                        blocked_by_reputation = True
                        continue
                else:
                    eff_abuse = max(
                        int(sig_provider.get("abuseScore", 0)),
                        identity.principal.principal_abuse_score if identity is not None else 0,
                    )
                    if sig_provider.get("trustScore", 0) < min_trust or eff_abuse > max_abuse:
                        blocked_by_reputation = True
                        continue
            elif not needs_sig:
                blocked_by_reputation = True
                continue

        pk_scopes = rule.get("projectKeyScopes", [])
        sig_pk = signature.get("projectKey")
        if sig_status == "valid" and pk_scopes:
            if not sig_pk or not all(s in sig_pk.get("scopes", []) for s in pk_scopes):
                continue

        if needs_sig and sig_status == "valid":
            signer_type = "PROJECT_KEY" if sig_pk else ("PROVIDER" if sig_provider else None)
            if signer_type is None or signer_type not in rule.get("signerTypes", ["PROVIDER", "PROJECT_KEY"]):
                continue

        requirements: list[Any] = []
        if needs_sig and sig_status != "valid":
            requirements.append("agent_identity")
        oauth_scopes = rule.get("oauthScopes", [])
        if needs_oauth and (not oauth.authenticated or not all(s in oauth.scopes for s in oauth_scopes)):
            requirements.append("resource_access_token")

        if requirements:
            cand_is_wildcard = "*" in rule.get("tools", [])
            reason = (
                ("oauth_insufficient_scope" if oauth.authenticated else "oauth_token_required")
                if "resource_access_token" in requirements
                else (sig_reason or "agent_identity_required")
            )
            cand = AccessDecision(
                outcome="step_up",
                reason=reason,
                matched_rule_id=rule["id"],
                required_scopes=list(oauth_scopes) if needs_oauth else [],
                requirements=requirements,
            )
            should_take = (
                challenge is None
                or (challenge_is_wildcard and not cand_is_wildcard)
                or (
                    challenge_is_wildcard == cand_is_wildcard
                    and "resource_access_token" not in challenge.requirements
                    and "resource_access_token" in cand.requirements
                )
            )
            if should_take:
                challenge = cand
                challenge_is_wildcard = cand_is_wildcard
            continue

        return AccessDecision(outcome="allow", reason="policy_allowed", matched_rule_id=rule["id"])

    if challenge is not None:
        return challenge

    return _deny(
        "fresh_snapshot_required"
        if blocked_by_freshness
        else "intent_mandate_required"
        if blocked_by_mandate
        else "principal_anchor_required"
        if blocked_by_principal
        else "passport_required"
        if blocked_by_passport
        else "reputation_threshold_not_met"
        if blocked_by_reputation
        else "no_satisfied_allow_rule"
    )