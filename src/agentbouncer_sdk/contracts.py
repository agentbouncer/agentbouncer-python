# src/agentbouncer_sdk/contracts.py
from __future__ import annotations

import json
import re
from typing import Any, Literal, Mapping

from .jwk_crypto import SUPPORTED_JWS_ALGS, parse_iso_ms

_COUNTER_RE = re.compile(r"^(0|[1-9][0-9]*)$")
_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]+$")
VALID_POLICY_MODES = frozenset({"MONITOR_ONLY", "BLOCK_UNKNOWN", "ALLOW_TIER_1_ONLY", "ALLOW_TIER_1_AND_2", "CUSTOM"})
VALID_CREDENTIALS = frozenset({"public", "signature", "oauth", "signature_and_oauth"})
VALID_TIERS = frozenset({"TIER_1", "TIER_2", "TIER_3", "INTERNAL_TEST", "UNKNOWN"})
VALID_SYBIL_LEVELS = frozenset({"NONE", "LOW", "MEDIUM", "HIGH"})
SybilResistanceLevel = Literal["NONE", "LOW", "MEDIUM", "HIGH"]

_JWK_COMMON_KEYS = {"kid", "alg", "use", "key_ops", "ext", "kty"}


def canonical_signature_agent(value: str) -> str:
    result = value.strip()
    if result.startswith('"') and result.endswith('"'):
        decoded = json.loads(result)
        if not isinstance(decoded, str):
            raise ValueError("invalid_signature_agent")
        result = decoded
    return result.rstrip("/")


def validate_public_jwk(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, Mapping):
        raise ValueError("invalid_public_jwk")
    kty = raw.get("kty")
    if "d" in raw:
        raise ValueError("private_jwk_not_allowed_in_public_jwk")
    alg = raw.get("alg")
    if alg is not None and (not isinstance(alg, str) or alg not in SUPPORTED_JWS_ALGS):
        raise ValueError("invalid_jwk_alg")
    use = raw.get("use")
    if use is not None and use != "sig":
        raise ValueError("invalid_jwk_use")
    key_ops = raw.get("key_ops")
    if key_ops is not None and (not isinstance(key_ops, list) or key_ops != ["verify"]):
        raise ValueError("invalid_jwk_key_ops")

    if kty == "OKP":
        allowed = _JWK_COMMON_KEYS | {"crv", "x"}
        if set(raw.keys()) - allowed or raw.get("crv") != "Ed25519":
            raise ValueError("invalid_okp_jwk")
        x = raw.get("x")
        if not isinstance(x, str) or len(x) != 43 or not _B64URL_RE.match(x):
            raise ValueError("invalid_ed25519_x")
        return dict(raw)

    if kty == "EC":
        allowed = _JWK_COMMON_KEYS | {"crv", "x", "y"}
        if set(raw.keys()) - allowed or raw.get("crv") not in ("P-256", "P-384", "P-521"):
            raise ValueError("invalid_ec_jwk")
        for fld in ("x", "y"):
            v = raw.get(fld)
            if not isinstance(v, str) or not v or not _B64URL_RE.match(v):
                raise ValueError("invalid_ec_coord")
        return dict(raw)

    if kty == "RSA":
        allowed = _JWK_COMMON_KEYS | {"n", "e"}
        if set(raw.keys()) - allowed:
            raise ValueError("invalid_rsa_jwk")
        for fld in ("n", "e"):
            v = raw.get(fld)
            if not isinstance(v, str) or not v or not _B64URL_RE.match(v):
                raise ValueError("invalid_rsa_param")
        return dict(raw)

    raise ValueError("unsupported_jwk_kty")


def parse_threat_delta_payload(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, Mapping):
        raise ValueError("invalid_threat_delta_payload")

    seq = raw.get("sequence", "0")
    if not isinstance(seq, str) or not _COUNTER_RE.match(seq):
        raise ValueError("invalid_threat_delta_sequence")

    gen_at = raw.get("generatedAt")
    if gen_at is not None:
        if not isinstance(gen_at, str) or not gen_at:
            raise ValueError("invalid_threat_delta_generated_at")
        parse_iso_ms(gen_at)

    revoked_keys = raw.get("revokedKeyLocators") or []
    if not isinstance(revoked_keys, list) or len(revoked_keys) > 200_000 or not all(isinstance(x, str) and x for x in revoked_keys):
        raise ValueError("invalid_revoked_key_locators")

    revoked_mandates = raw.get("revokedMandateIds") or []
    if not isinstance(revoked_mandates, list) or len(revoked_mandates) > 200_000 or not all(isinstance(x, str) and x for x in revoked_mandates):
        raise ValueError("invalid_revoked_mandate_ids")

    raw_principals = raw.get("sanctionedPrincipals") or []
    if not isinstance(raw_principals, list) or len(raw_principals) > 200_000:
        raise ValueError("invalid_sanctioned_principals")

    clean_principals: list[dict[str, Any]] = []
    for sp in raw_principals:
        if not isinstance(sp, Mapping):
            raise ValueError("invalid_sanctioned_principal")
        anchor_id = sp.get("anchorId")
        action = sp.get("action")
        if not isinstance(anchor_id, str) or not anchor_id or action not in ("BLOCK", "QUARANTINE"):
            raise ValueError("invalid_sanctioned_principal_fields")
        abuse_score = sp.get("abuseScore", 100)
        if not isinstance(abuse_score, int) or isinstance(abuse_score, bool) or not (0 <= abuse_score <= 100):
            raise ValueError("invalid_sanctioned_principal_abuse_score")
        expires_at = sp.get("expiresAt")
        if expires_at is not None:
            if not isinstance(expires_at, str) or not expires_at:
                raise ValueError("invalid_sanctioned_principal_expires_at")
            parse_iso_ms(expires_at)
        clean_principals.append(
            {
                "anchorId": anchor_id,
                "action": action,
                "abuseScore": abuse_score,
                "expiresAt": expires_at,
            }
        )

    out: dict[str, Any] = {
        "sequence": seq,
        "revokedKeyLocators": list(revoked_keys),
        "sanctionedPrincipals": clean_principals,
        "revokedMandateIds": list(revoked_mandates),
    }
    if gen_at is not None:
        out["generatedAt"] = gen_at
    return out


def parse_policy_bundle(raw: Any) -> dict[str, Any]:
    if not isinstance(raw, dict) or raw.get("schemaVersion") != 2:
        raise ValueError("invalid_bundle_schema_version")

    for str_field in ("issuer", "bundleId", "projectId", "generatedAt", "refreshAfter", "offlineUntil"):
        if not isinstance(raw.get(str_field), str) or not raw[str_field]:
            raise ValueError(f"missing_bundle_{str_field}")

    for cnt_field in ("bundleSequence", "registryRevision"):
        val = raw.get(cnt_field)
        if not isinstance(val, str) or not _COUNTER_RE.match(val):
            raise ValueError(f"invalid_{cnt_field}")

    gen_ms = parse_iso_ms(raw["generatedAt"])
    ref_ms = parse_iso_ms(raw["refreshAfter"])
    off_ms = parse_iso_ms(raw["offlineUntil"])
    if not (gen_ms < ref_ms < off_ms):
        raise ValueError("invalid_bundle_lifetime")

    project = raw.get("project")
    if not isinstance(project, dict) or project.get("id") != raw["projectId"]:
        raise ValueError("bundle_project_id_mismatch")

    policy_mode = project.get("policyMode", "CUSTOM")
    if policy_mode not in VALID_POLICY_MODES:
        raise ValueError("invalid_policy_mode")
    project["policyMode"] = policy_mode

    policy_cfg = project.get("policyConfig")
    if not isinstance(policy_cfg, dict) or policy_cfg.get("version") != 2 or policy_cfg.get("defaultEffect") != "DENY":
        raise ValueError("invalid_policy_config")

    rules = policy_cfg.get("rules")
    if not isinstance(rules, list) or len(rules) > 100:
        raise ValueError("invalid_policy_rules")

    seen_rule_ids: set[str] = set()
    for rule in rules:
        if not isinstance(rule, dict):
            raise ValueError("invalid_rule")
        rid = rule.get("id")
        if not isinstance(rid, str) or not rid or rid in seen_rule_ids:
            raise ValueError("duplicate_or_missing_rule_id")
        seen_rule_ids.add(rid)
        effect = rule.get("effect")
        if effect not in ("ALLOW", "DENY"):
            raise ValueError("invalid_rule_effect")
        if not isinstance(rule.get("actions"), list) or not rule["actions"]:
            raise ValueError("invalid_rule_actions")
        if not isinstance(rule.get("tools"), list) or not rule["tools"]:
            raise ValueError("invalid_rule_tools")
        if effect == "ALLOW":
            cred = rule.get("credential")
            if cred not in VALID_CREDENTIALS:
                raise ValueError("invalid_rule_credential")
            rule.setdefault("signerTypes", ["PROVIDER", "PROJECT_KEY"])
            rule.setdefault("providerTiers", [])
            rule.setdefault("minTrustScore", 0)
            rule.setdefault("maxAbuseScore", 100)
            rule.setdefault("oauthScopes", [])
            rule.setdefault("projectKeyScopes", [])
            rule.setdefault("requiredPassports", [])
            rule.setdefault("requireFreshSnapshot", False)
            rule.setdefault("minPrincipalSybilResistance", "NONE")
            rule.setdefault("requireIntentMandate", False)

            if rule["minPrincipalSybilResistance"] not in VALID_SYBIL_LEVELS:
                raise ValueError("invalid_min_principal_sybil_resistance")
            if not isinstance(rule["requireIntentMandate"], bool):
                raise ValueError("invalid_require_intent_mandate")

            needs_sig = cred in ("signature", "signature_and_oauth")
            needs_oauth = cred in ("oauth", "signature_and_oauth")
            if rule["providerTiers"] and not needs_sig:
                raise ValueError("provider_tiers_require_signature")
            if rule["projectKeyScopes"] and not needs_sig:
                raise ValueError("project_key_scopes_require_signature")
            if rule["oauthScopes"] and not needs_oauth:
                raise ValueError("oauth_scopes_require_oauth")
            if (rule["minTrustScore"] > 0 or rule["maxAbuseScore"] < 100) and not needs_sig:
                raise ValueError("reputation_bounds_require_signature")

    oauth_issuers = raw.get("oauthIssuers", [])
    if not isinstance(oauth_issuers, list) or len(oauth_issuers) > 100:
        raise ValueError("invalid_oauth_issuers")
    seen_issuers: set[str] = set()
    for iss in oauth_issuers:
        if not isinstance(iss, dict) or not isinstance(iss.get("issuer"), str):
            raise ValueError("invalid_oauth_issuer")
        if iss["issuer"] in seen_issuers:
            raise ValueError("duplicate_oauth_issuer")
        seen_issuers.add(iss["issuer"])
        parse_iso_ms(iss["keysValidUntil"])
        keys = iss.get("jwks", {}).get("keys", [])
        if not isinstance(keys, list) or not keys:
            raise ValueError("empty_oauth_jwks")
        for k in keys:
            validate_public_jwk(k)

    raw.setdefault("passportIssuers", [])
    for p_iss in raw["passportIssuers"]:
        parse_iso_ms(p_iss["keysValidUntil"])
        for k in p_iss.get("jwks", {}).get("keys", []):
            validate_public_jwk(k)

    project_keys = raw.get("projectKeys", [])
    providers = raw.get("providers", [])
    if not isinstance(project_keys, list) or len(project_keys) > 1000:
        raise ValueError("invalid_project_keys")
    if not isinstance(providers, list) or len(providers) > 100_000:
        raise ValueError("invalid_providers")

    locators: set[str] = set()
    for pk in project_keys:
        validate_public_jwk(pk["publicJwk"])
        loc = f"{canonical_signature_agent(pk['signatureAgent'])}\0{pk['kid']}"
        if loc in locators:
            raise ValueError("ambiguous_signature_key_locator")
        locators.add(loc)

    for prov in providers:
        prov.setdefault("passports", [])
        prov.setdefault("isMultiTenant", False)
        prov.setdefault("sybilResistance", "LOW")
        prov.setdefault("domainAgeDays", None)
        if prov["sybilResistance"] not in VALID_SYBIL_LEVELS:
            raise ValueError("invalid_provider_sybil_resistance")
        sig_agent = canonical_signature_agent(prov["signatureAgent"])
        for k in prov.get("keys", []):
            validate_public_jwk(k["jwk"])
            loc = f"{sig_agent}\0{k['kid']}"
            if loc in locators:
                raise ValueError("ambiguous_signature_key_locator")
            locators.add(loc)

    if raw.get("threatDelta") is not None:
        raw["threatDelta"] = parse_threat_delta_payload(raw["threatDelta"])

    return raw