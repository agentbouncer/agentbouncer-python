#tests/test_oauth_and_passports.py
from __future__ import annotations

import json

from agentbouncer_sdk import (
    AgentBouncer,
    AgentBouncerSigner,
    compute_jwk_thumbprint,
    create_mtls_header_verifier,
    create_payment_passport_verifier,
    generate_ed25519_jwk_pair,
)
from agentbouncer_sdk.jwk_crypto import b64url_encode
from agentbouncer_sdk.oauth_and_passports import verify_local_oauth_token
from tests.helpers import (
    build_test_bundle,
    generate_ec_jwk_pair,
    iso_offset,
    mint_jwt,
    sign_test_bundle,
)


def test_local_oauth_verification_and_workload_types() -> None:
    oauth_priv, oauth_pub = generate_ec_jwk_pair("oauth-ec", "P-256")
    stale_priv, stale_pub = generate_ec_jwk_pair("oauth-stale", "P-256")

    bundle = build_test_bundle(
        oauthIssuers=[
            {
                "issuer": "https://auth.customer.test",
                "audience": "https://mcp.customer.test",
                "algorithms": ["ES256"],
                "tokenType": "at+jwt",
                "requiredScopes": ["mcp:connect"],
                "jwks": {"keys": [oauth_pub]},
                "keysValidUntil": iso_offset(3600),
            },
            {
                "issuer": "https://auth.stale.test",
                "audience": "https://mcp.customer.test",
                "algorithms": ["ES256"],
                "tokenType": "*",
                "requiredScopes": [],
                "jwks": {"keys": [stale_pub]},
                "keysValidUntil": iso_offset(-10),
            },
        ]
    )

    delegated = mint_jwt(
        oauth_priv,
        {
            "iss": "https://auth.customer.test",
            "aud": "https://mcp.customer.test",
            "sub": "user_42",
            "client_id": "claude-desktop",
            "scope": "mcp:connect tools:read",
            "roles": ["admin"],
            "act": {"sub": "agent:claude", "client_id": "claude-desktop"},
        },
        typ="application/at+jwt",
    )
    res = verify_local_oauth_token(bundle, delegated)
    assert res.status == "valid"
    assert res.authenticated is True
    assert set(res.scopes) == {"mcp:connect", "tools:read", "role:admin"}
    assert res.actor == {"sub": "agent:claude", "clientId": "claude-desktop"}

    spiffe_tok = mint_jwt(
        oauth_priv,
        {
            "iss": "https://auth.customer.test",
            "aud": "https://mcp.customer.test",
            "sub": "spiffe://prod/ns/ai/sa/worker",
            "scope": "mcp:connect",
        },
    )
    assert verify_local_oauth_token(bundle, spiffe_tok).workload_type == "spiffe"

    auto_tok = mint_jwt(
        oauth_priv,
        {
            "iss": "https://auth.customer.test",
            "aud": "https://mcp.customer.test",
            "sub": "svc_app",
            "client_id": "svc_app",
            "scope": "mcp:connect",
        },
    )
    assert verify_local_oauth_token(bundle, auto_tok).workload_type == "autonomous_app"

    assert verify_local_oauth_token(bundle, "x" * 33_000).status == "malformed"
    assert verify_local_oauth_token(bundle, "bad.jwt").status == "malformed"
    assert (
        verify_local_oauth_token(
            bundle,
            mint_jwt(oauth_priv, {"iss": "https://unknown.test", "aud": "a", "sub": "u"}),
        ).status
        == "unknown_issuer"
    )
    assert (
        verify_local_oauth_token(
            bundle,
            mint_jwt(stale_priv, {"iss": "https://auth.stale.test", "aud": "https://mcp.customer.test", "sub": "u"}),
        ).status
        == "unavailable"
    )


async def test_pop_passport_tier_upgrade_stolen_rejection_and_custom_verifiers() -> None:
    bundle_priv, bundle_pub = generate_ed25519_jwk_pair("bnd-k1")
    t3_priv, t3_pub = generate_ed25519_jwk_pair("t3-kid")
    pp_priv, pp_pub = generate_ec_jwk_pair("pp-kid", "P-256")
    sky_priv, sky_pub = generate_ec_jwk_pair("sky-kid", "P-256")

    bundle = build_test_bundle(
        project={
            "id": "proj_test_1",
            "policyMode": "CUSTOM",
            "policyConfig": {
                "version": 2,
                "defaultEffect": "DENY",
                "rules": [
                    {
                        "id": "tier2-pop",
                        "name": "Require Tier 2 + Passport",
                        "effect": "ALLOW",
                        "actions": ["*"],
                        "tools": ["pop_only"],
                        "credential": "signature",
                        "providerTiers": ["TIER_1", "TIER_2"],
                        "requiredPassports": ["agentbouncer_passport"],
                    },
                    {
                        "id": "multi-attest",
                        "name": "Require SPIFFE + Skyfire + x402 + AgentKit",
                        "effect": "ALLOW",
                        "actions": ["*"],
                        "tools": ["paid_spiffe"],
                        "credential": "signature",
                        "requiredPassports": ["spiffe", "skyfire_kya", "x402", "world_agentkit"],
                    },
                ],
            },
        },
        passportIssuers=[
            {
                "issuer": "https://passport.agentbouncer.test",
                "schemes": ["agentbouncer_passport"],
                "algorithms": ["ES256"],
                "jwks": {"keys": [pp_pub]},
                "keysValidUntil": iso_offset(3600),
            }
        ],
        providers=[
            {
                "id": "prov_t3",
                "slug": "startup-bot",
                "name": "Startup Bot",
                "kind": "AI_AGENT",
                "tier": "TIER_3",
                "status": "ACTIVE",
                "isTrusted": False,
                "trustScore": 50,
                "abuseScore": 0,
                "identityConfidence": 50,
                "securityPosture": 50,
                "signatureAgent": "https://bot.startup.test",
                "keys": [{"kid": "t3-kid", "jwk": t3_pub, "alg": "EdDSA", "notBefore": None, "expiresAt": None}],
            }
        ],
    )
    signed_bundle = sign_test_bundle(bundle, bundle_priv)

    async def agentkit_verifier(raw_hdr: str, url: str, method: str) -> dict[str, object]:
        return {"verified": True, "walletAddress": "0xabc", "chainId": "480", "humanId": "world-h1"}

    bouncer = await AgentBouncer.create(
        api_key="ab_live_test",
        project_id="proj_test_1",
        control_plane_url="https://control.agentbouncer.test",
        trusted_bundle_public_keys=bundle_pub,
        bootstrap_signed_bundle=signed_bundle,
        sync_mode="request",
        agent_kit_verifier=agentkit_verifier,
        passport_verifiers=[
            create_mtls_header_verifier(trusted_proxy_confirmed=True),
            create_payment_passport_verifier(
                skyfire_issuer={"issuer": "https://api.skyfire.xyz", "jwks": {"keys": [sky_pub]}},
                x402_verifier=lambda raw, u, m: _async_dict({"verified": raw == "ok-x402", "payer": "0x1", "network": "base"}),
            ),
        ],
    )

    try:
        jkt = compute_jwk_thumbprint(t3_pub)
        pop_jwt = mint_jwt(
            pp_priv,
            {
                "iss": "https://passport.agentbouncer.test",
                "sub": "startup-bot",
                "aud": "api.merchant.test",
                "passport_scheme": "agentbouncer_passport",
                "human_id": "human_1",
                "score": 89,
                "cnf": {"jkt": jkt},
            },
        )
        signer = AgentBouncerSigner(private_jwk=t3_priv, signature_agent="https://bot.startup.test")
        signed_req = signer.sign(
            url="https://api.merchant.test/v1/query",
            method="GET",
            headers={"Agent-Passport": pop_jwt, "A2A-Agent-Card": "https://bot.startup.test/.well-known/agent.json"},
        )

        ver = await bouncer.verify(
            url=signed_req.url,
            method="GET",
            headers=signed_req.headers,
            tool="pop_only",
        )
        assert ver.allowed is True
        assert ver.provider is not None
        assert ver.provider["tier"] == "TIER_2"
        assert ver.provider["trustScore"] == 89
        assert any(p.scheme == "a2a_card_hint" and p.status == "presented" for p in ver.passports)

        # Stolen PoP passport sent without HTTP Message Signature -> denied immediately!
        stolen = await bouncer.verify(
            url="https://api.merchant.test/v1/query",
            method="GET",
            headers={"Agent-Passport": pop_jwt},
            tool="pop_only",
        )
        assert stolen.allowed is False
        assert stolen.reason == "invalid_passport_agentbouncer_passport"

        # Multi-attestation standalone verification (mTLS SPIFFE + Skyfire + x402 + World AgentKit)
        sky_jwt = mint_jwt(sky_priv, {"iss": "https://api.skyfire.xyz", "sub": "buyer-1", "hid": "h-9"})
        agentkit_b64 = b64url_encode(
            json.dumps(
                {"address": "0xabc", "chainId": 480, "domain": "api.merchant.test", "expirationTime": iso_offset(120)}
            ).encode("utf-8")
        )
        multi = await bouncer.verify(
            url="https://api.merchant.test/v1/paid",
            method="GET",
            tool="paid_spiffe",
            headers={
                "X-Client-Cert-Verified": "SUCCESS",
                "X-Forwarded-Client-Cert": 'By=spiffe://mesh/gw;URI="spiffe://prod/ns/ai/sa/buyer"',
                "Skyfire-Pay-Id": sky_jwt,
                "Payment-Signature": "ok-x402",
                "AgentKit": agentkit_b64,
            },
        )
        assert multi.allowed is True
        assert multi.verified is True
    finally:
        await bouncer.aclose()


async def _async_dict(d: dict[str, object]) -> dict[str, object]:
    return d