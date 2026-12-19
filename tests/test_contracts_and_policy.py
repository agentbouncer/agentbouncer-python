#tests/test_contracts_and_policy.py
from __future__ import annotations

import copy
import pytest

from agentbouncer_sdk import OAuthResult, evaluate_policy, generate_ed25519_jwk_pair
from agentbouncer_sdk.contracts import (
    canonical_signature_agent,
    parse_policy_bundle,
    validate_public_jwk,
)
from tests.helpers import build_test_bundle, generate_ec_jwk_pair, generate_rsa_jwk_pair


def test_canonical_signature_agent_and_jwk_validation() -> None:
    assert canonical_signature_agent(' "https://bot.example.com///" ') == "https://bot.example.com"
    assert canonical_signature_agent("https://bot.example.com/") == "https://bot.example.com"

    ed_priv, ed_pub = generate_ed25519_jwk_pair(kid="k1")
    _, ec_pub = generate_ec_jwk_pair("k2")
    _, rsa_pub = generate_rsa_jwk_pair("k3")

    assert validate_public_jwk(ed_pub)["kty"] == "OKP"
    assert validate_public_jwk(ec_pub)["kty"] == "EC"
    assert validate_public_jwk(rsa_pub)["kty"] == "RSA"

    with pytest.raises(ValueError, match="private_jwk_not_allowed"):
        validate_public_jwk(ed_priv)

    with pytest.raises(ValueError, match="invalid_ed25519_x"):
        validate_public_jwk({**ed_pub, "x": "short"})

    with pytest.raises(ValueError, match="invalid_jwk_use"):
        validate_public_jwk({**ed_pub, "use": "enc"})

    with pytest.raises(ValueError, match="invalid_jwk_key_ops"):
        validate_public_jwk({**ed_pub, "key_ops": ["sign"]})


def test_parse_policy_bundle_invariants() -> None:
    valid = build_test_bundle()

    bad_lifetime = copy.deepcopy(valid)
    bad_lifetime["refreshAfter"] = bad_lifetime["generatedAt"]
    with pytest.raises(ValueError, match="invalid_bundle_lifetime"):
        parse_policy_bundle(bad_lifetime)

    bad_proj = copy.deepcopy(valid)
    bad_proj["project"]["id"] = "proj_other"
    with pytest.raises(ValueError, match="bundle_project_id_mismatch"):
        parse_policy_bundle(bad_proj)

    dup_rules = copy.deepcopy(valid)
    dup_rules["project"]["policyConfig"]["rules"] = [
        {"id": "r1", "name": "R1", "effect": "DENY", "actions": ["*"], "tools": ["*"]},
        {"id": "r1", "name": "R2", "effect": "ALLOW", "actions": ["*"], "tools": ["*"], "credential": "public"},
    ]
    with pytest.raises(ValueError, match="duplicate_or_missing_rule_id"):
        parse_policy_bundle(dup_rules)

    tiers_on_public = copy.deepcopy(valid)
    tiers_on_public["project"]["policyConfig"]["rules"] = [
        {
            "id": "r1",
            "name": "Bad",
            "effect": "ALLOW",
            "actions": ["*"],
            "tools": ["*"],
            "credential": "public",
            "providerTiers": ["TIER_1"],
        }
    ]
    with pytest.raises(ValueError, match="provider_tiers_require_signature"):
        parse_policy_bundle(tiers_on_public)

    scopes_on_sig = copy.deepcopy(valid)
    scopes_on_sig["project"]["policyConfig"]["rules"] = [
        {
            "id": "r1",
            "name": "Bad",
            "effect": "ALLOW",
            "actions": ["*"],
            "tools": ["*"],
            "credential": "signature",
            "oauthScopes": ["billing:write"],
        }
    ]
    with pytest.raises(ValueError, match="oauth_scopes_require_oauth"):
        parse_policy_bundle(scopes_on_sig)

    _, shared_pub = generate_ed25519_jwk_pair(kid="shared-kid")
    ambiguous = copy.deepcopy(valid)
    ambiguous["projectKeys"] = [
        {
            "id": "pk_1",
            "name": "PK1",
            "kid": "shared-kid",
            "signatureAgent": "https://agent.example.com/",
            "publicJwk": shared_pub,
            "scopes": [],
            "expiresAt": None,
        }
    ]
    ambiguous["providers"] = [
        {
            "id": "prov_1",
            "slug": "prov",
            "name": "Prov",
            "kind": "AI_AGENT",
            "tier": "TIER_1",
            "status": "VERIFIED",
            "isTrusted": True,
            "trustScore": 90,
            "abuseScore": 0,
            "identityConfidence": 90,
            "securityPosture": 90,
            "signatureAgent": '"https://agent.example.com"',
            "keys": [{"kid": "shared-kid", "jwk": shared_pub, "alg": "EdDSA", "notBefore": None, "expiresAt": None}],
        }
    ]
    with pytest.raises(ValueError, match="ambiguous_signature_key_locator"):
        parse_policy_bundle(ambiguous)


def test_evaluate_policy_matrix() -> None:
    no_oauth = OAuthResult()

    # 1. Explicit DENY wins over ALLOW
    policy_deny = {
        "version": 2,
        "defaultEffect": "DENY",
        "rules": [
            {"id": "allow-all", "name": "Allow", "effect": "ALLOW", "actions": ["*"], "tools": ["*"], "credential": "public"},
            {"id": "deny-drop", "name": "Deny", "effect": "DENY", "actions": ["tools/call"], "tools": ["drop_db"]},
        ],
    }
    res_deny = evaluate_policy(
        policy=policy_deny,
        action="tools/call",
        tool="drop_db",
        snapshot_fresh=True,
        signature={"status": "absent"},
        oauth=no_oauth,
    )
    assert res_deny.outcome == "deny"
    assert res_deny.reason == "explicit_policy_deny"
    assert res_deny.matched_rule_id == "deny-drop"

    # 2. Suspended provider blocked even on public rules
    res_suspended = evaluate_policy(
        policy=policy_deny,
        action="tools/list",
        tool=None,
        snapshot_fresh=True,
        signature={"status": "valid", "provider": {"id": "p1", "tier": "TIER_1", "status": "SUSPENDED"}},
        oauth=no_oauth,
    )
    assert res_suspended.reason == "provider_blocked"

    # 3. Specific tool step_up challenge preferred over wildcard tool challenge
    policy_stepup = {
        "version": 2,
        "defaultEffect": "DENY",
        "rules": [
            {"id": "wild", "name": "Wild", "effect": "ALLOW", "actions": ["tools/call"], "tools": ["*"], "credential": "signature"},
            {
                "id": "spec",
                "name": "Spec",
                "effect": "ALLOW",
                "actions": ["tools/call"],
                "tools": ["charge"],
                "credential": "oauth",
                "oauthScopes": ["pay:write"],
            },
        ],
    }
    step = evaluate_policy(
        policy=policy_stepup,
        action="tools/call",
        tool="charge",
        snapshot_fresh=True,
        signature={"status": "absent"},
        oauth=no_oauth,
    )
    assert step.outcome == "step_up"
    assert step.matched_rule_id == "spec"
    assert step.required_scopes == ["pay:write"]

    # 4. Freshness, passports, reputation gates
    strict_policy = {
        "version": 2,
        "defaultEffect": "DENY",
        "rules": [
            {
                "id": "high-sec",
                "name": "High Sec",
                "effect": "ALLOW",
                "actions": ["*"],
                "tools": ["transfer"],
                "credential": "signature",
                "requireFreshSnapshot": True,
                "requiredPassports": ["world_agentkit"],
                "minTrustScore": 80,
                "maxAbuseScore": 20,
            }
        ],
    }
    good_sig = {
        "status": "valid",
        "provider": {"id": "p1", "tier": "TIER_1", "status": "VERIFIED", "trustScore": 90, "abuseScore": 5},
    }
    assert (
        evaluate_policy(
            policy=strict_policy,
            action="POST",
            tool="transfer",
            snapshot_fresh=False,
            signature=good_sig,
            oauth=no_oauth,
            verified_passport_schemes=["world_agentkit"],
        ).reason
        == "fresh_snapshot_required"
    )
    assert (
        evaluate_policy(
            policy=strict_policy,
            action="POST",
            tool="transfer",
            snapshot_fresh=True,
            signature=good_sig,
            oauth=no_oauth,
            verified_passport_schemes=[],
        ).reason
        == "passport_required"
    )
    assert (
        evaluate_policy(
            policy=strict_policy,
            action="POST",
            tool="transfer",
            snapshot_fresh=True,
            signature={
                "status": "valid",
                "provider": {"id": "p1", "tier": "TIER_1", "status": "VERIFIED", "trustScore": 50, "abuseScore": 5},
            },
            oauth=no_oauth,
            verified_passport_schemes=["world_agentkit"],
        ).reason
        == "reputation_threshold_not_met"
    )
    assert (
        evaluate_policy(
            policy=strict_policy,
            action="POST",
            tool="transfer",
            snapshot_fresh=True,
            signature=good_sig,
            oauth=no_oauth,
            verified_passport_schemes=["world_agentkit"],
        ).outcome
        == "allow"
    )