# tests/test_sdk.py
from __future__ import annotations

import hashlib
import json
import time
from typing import Any

import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric import ed25519

from agentbouncer_sdk import (
    AgentBouncer,
    AgentBouncerMiddleware,
    AgentBouncerSigner,
    generate_ed25519_jwk_pair,
    get_mcp_verification,
)
from agentbouncer_sdk.jwk_crypto import b64url_decode, b64url_encode


def _sign_jws(private_jwk: dict[str, str], header: dict[str, Any], payload: dict[str, Any]) -> str:
    priv = ed25519.Ed25519PrivateKey.from_private_bytes(b64url_decode(private_jwk["d"]))
    h_b64 = b64url_encode(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    p_b64 = b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    sig = b64url_encode(priv.sign(f"{h_b64}.{p_b64}".encode("ascii")))
    return f"{h_b64}.{p_b64}.{sig}"


def _make_test_bundle() -> tuple[str, dict[str, str], dict[str, str], dict[str, str]]:
    bundle_priv, bundle_pub = generate_ed25519_jwk_pair(kid="bundle-key-1")
    proj_priv, proj_pub = generate_ed25519_jwk_pair(kid="proj-key-1")
    oauth_priv, oauth_pub = generate_ed25519_jwk_pair(kid="oauth-key-1")

    bundle_doc = {
        "schemaVersion": 2,
        "issuer": "https://app.agentbouncer.io",
        "bundleId": "bnd_1",
        "projectId": "proj_test_1",
        "bundleSequence": "42",
        "registryRevision": "10",
        "generatedAt": "2026-12-16T12:00:00.000Z",
        "refreshAfter": "2026-12-16T18:00:00.000Z",
        "offlineUntil": "2099-12-31T23:59:59.000Z",
        "project": {
            "id": "proj_test_1",
            "policyMode": "CUSTOM",
            "policyConfig": {
                "version": 2,
                "defaultEffect": "DENY",
                "rules": [
                    {
                        "id": "r_pub",
                        "name": "public-discovery",
                        "effect": "ALLOW",
                        "actions": ["initialize", "tools/list"],
                        "tools": ["*"],
                        "credential": "public",
                    },
                    {
                        "id": "r_oauth",
                        "name": "oauth-projects",
                        "effect": "ALLOW",
                        "actions": ["tools/call"],
                        "tools": ["list_projects"],
                        "credential": "oauth",
                        "oauthScopes": ["projects:read"],
                    },
                    {
                        "id": "r_sig",
                        "name": "signed-only",
                        "effect": "ALLOW",
                        "actions": ["tools/call"],
                        "tools": ["verify_bot"],
                        "credential": "signature",
                    },
                ],
            },
        },
        "oauthIssuers": [
            {
                "issuer": "https://auth.example.com",
                "audience": "https://mcp.example.com",
                "algorithms": ["EdDSA"],
                "tokenType": "at+jwt",
                "requiredScopes": [],
                "jwks": {"keys": [oauth_pub]},
                "keysValidUntil": "2099-12-31T23:59:59.000Z",
            }
        ],
        "passportIssuers": [],
        "projectKeys": [
            {
                "id": "pk_1",
                "name": "Test Key",
                "kid": "proj-key-1",
                "signatureAgent": "https://agentbouncer.io/project-agents/proj_test_1/pk_1",
                "publicJwk": proj_pub,
                "scopes": ["internal"],
                "expiresAt": None,
            }
        ],
        "providers": [],
    }

    signed_bundle = _sign_jws(
        bundle_priv,
        {"alg": "EdDSA", "typ": "agentbouncer-policy-bundle+jws", "kid": "bundle-key-1"},
        bundle_doc,
    )
    return signed_bundle, bundle_pub, proj_priv, oauth_priv


async def test_full_sdk_parity_and_asgi_middleware() -> None:
    signed_bundle, bundle_pub, proj_priv, oauth_priv = _make_test_bundle()

    # Pass flat single JWK to verify auto-normalization!
    bouncer = await AgentBouncer.create(
        api_key="ab_live_test",
        project_id="proj_test_1",
        trusted_bundle_public_keys=bundle_pub,
        bootstrap_signed_bundle=signed_bundle,
        sync_mode="request",
        public_origin="https://mcp.example.com",
    )

    try:
        snap = bouncer.get_policy_bundle_snapshot()
        assert snap.bundle_sha256 == hashlib.sha256(signed_bundle.encode("utf-8")).hexdigest()
        assert snap.bundle_key_id == "bundle-key-1"

        async def downstream_mcp_app(scope: dict[str, Any], receive: Any, send: Any) -> None:
            msg = await receive()
            payload = json.loads(msg["body"].decode("utf-8"))
            ver = get_mcp_verification(scope)
            out = json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": 1,
                    "result": {
                        "echoMethod": payload[0]["method"] if isinstance(payload, list) else payload["method"],
                        "keyid": (ver.agent or {}).get("keyid") if ver else None,
                        "digestCovered": (ver.request or {}).get("contentDigestCovered") if ver else False,
                        "bundleSha256": (ver.snapshot or {}).get("bundleSha256") if ver else None,
                    },
                }
            ).encode("utf-8")
            await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"application/json")]})
            await send({"type": "http.response.body", "body": out, "more_body": False})

        asgi_app = AgentBouncerMiddleware(downstream_mcp_app, bouncer=bouncer, mcp_paths="/mcp")
        transport = httpx.ASGITransport(app=asgi_app)

        # 1. Valid signed POST -> 200 + audit receipt fields populated
        good_signer = AgentBouncerSigner(
            private_jwk=proj_priv,
            signature_agent="https://agentbouncer.io/project-agents/proj_test_1/pk_1",
        )
        async with httpx.AsyncClient(transport=transport, auth=good_signer.httpx_auth()) as client:
            r1 = await client.post(
                "https://mcp.example.com/mcp",
                json={"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "verify_bot"}},
            )
            assert r1.status_code == 200
            data = r1.json()["result"]
            assert data["keyid"] == "proj-key-1"
            assert data["digestCovered"] is True
            assert data["bundleSha256"] == snap.bundle_sha256

        # 2. Project key with wrong Signature-Agent -> 403 signature_agent_mismatch + Accept-Signature
        bad_agent_signer = AgentBouncerSigner(private_jwk=proj_priv, signature_agent="https://wrong.example.com")
        async with httpx.AsyncClient(transport=transport, auth=bad_agent_signer.httpx_auth()) as client:
            r2 = await client.post(
                "https://mcp.example.com/mcp",
                json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            )
            assert r2.status_code == 403
            assert r2.json()["error"]["data"]["reason"] == "signature_agent_mismatch"
            assert "web-bot-auth" in r2.headers.get("accept-signature", "")

        # 3. Unlisted external bot (unknown_keyid) -> 200 on public initialize, 401 WWW-Authenticate on OAuth tool
        unlisted_priv, _ = generate_ed25519_jwk_pair(kid="glama-unknown-1")
        unlisted_signer = AgentBouncerSigner(private_jwk=unlisted_priv, signature_agent="https://newbot.example.com")
        async with httpx.AsyncClient(transport=transport, auth=unlisted_signer.httpx_auth()) as client:
            r_pub = await client.post(
                "https://mcp.example.com/mcp",
                json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
            )
            assert r_pub.status_code == 200

            r_stepup = await client.post(
                "https://mcp.example.com/mcp",
                json={"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "list_projects"}},
            )
            assert r_stepup.status_code == 401
            assert 'scope="projects:read"' in r_stepup.headers.get("www-authenticate", "")

        # 4. Valid OAuth 2.1 JWT -> 200 OK
        now_sec = int(time.time())
        jwt_token = _sign_jws(
            oauth_priv,
            {"alg": "EdDSA", "typ": "at+jwt", "kid": "oauth-key-1"},
            {
                "iss": "https://auth.example.com",
                "aud": "https://mcp.example.com",
                "sub": "user_123",
                "scope": "projects:read",
                "iat": now_sec,
                "exp": now_sec + 600,
            },
        )
        async with httpx.AsyncClient(transport=transport) as client:
            r_oauth_ok = await client.post(
                "https://mcp.example.com/mcp",
                headers={"Authorization": f"Bearer {jwt_token}"},
                json={"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "list_projects"}},
            )
            assert r_oauth_ok.status_code == 200
    finally:
        await bouncer.aclose()