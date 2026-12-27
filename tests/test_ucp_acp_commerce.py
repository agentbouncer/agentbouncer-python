#tests/test_ucp_acp_commerce.py
from __future__ import annotations

import base64
import hashlib
import hmac
import json
import time
from typing import Any
from urllib.parse import urlsplit

import httpx
import pytest

from agentbouncer_sdk import (
    AgentBouncer,
    AgentBouncerCommerceMiddleware,
    AgentBouncerError,
    AgentBouncerSigner,
    CommerceAuditReceipt,
    MemoryIdempotencyStore,
    build_acp_discovery_document,
    build_ucp_discovery_profile,
    create_commerce_mcp_router,
    create_content_digest,
    generate_ed25519_jwk_pair,
    generate_es256_jwk_pair,
    sign_acp_order_webhook,
    sign_ucp_order_webhook,
    verify_acp_webhook_signature,
)
from agentbouncer_sdk.jwk_crypto import load_private_jwk_signer
from agentbouncer_sdk.signer import derive_rfc9421_components, sf_string
from tests.helpers import build_test_bundle, iso_offset, mint_jwt, sign_test_bundle


def _build_simulated_google_ucp_headers(
    *,
    url: str,
    google_priv_jwk: dict[str, str],
    kid: str,
    raw_body: bytes,
    profile_url: str = "https://ucp.goog/profiles/2026-04-08/ucp.json",
    access_token: str | None = None,
    idempotency_key: str = "idem-google-123",
    client_ip: str = "66.249.66.10",
) -> dict[str, str]:
    content_digest = create_content_digest(raw_body)
    now_sec = int(time.time())

    headers: dict[str, str] = {
        "content-type": "application/json",
        "content-digest": content_digest,
        "ucp-agent": f'profile="{profile_url}"',
        "idempotency-key": idempotency_key,
        "user-agent": "Google-UCP/1.0",
        "x-forwarded-for": client_ip,
    }
    if access_token:
        headers["authorization"] = f"Bearer {access_token}"

    derived = derive_rfc9421_components(url, "POST")
    covered = [
        "@method",
        "@path",
        "@authority",
        *(["@query"] if urlsplit(url).query else []),
        "content-type",
        *(["authorization"] if access_token else []),
        "content-digest",
        "idempotency-key",
    ]

    sig_params = (
        f"({' '.join(sf_string(c) for c in covered)})"
        f";created={now_sec};expires={now_sec + 60};keyid={sf_string(kid)}"
        ';alg="ecdsa-p256-sha256";tag="ucp-rest-request"'
    )
    base_lines = [f"{sf_string(c)}: {derived[c] if c.startswith('@') else headers[c]}" for c in covered]
    base_lines.append(f'"@signature-params": {sig_params}')

    _, sign_fn = load_private_jwk_signer(google_priv_jwk)
    sig_b64 = base64.b64encode(sign_fn("\n".join(base_lines).encode("utf-8"))).decode("ascii")

    headers["signature-input"] = f"sig-ucp={sig_params}"
    headers["signature"] = f"sig-ucp=:{sig_b64}:"
    return headers


async def test_google_ucp_es256_sig_ucp_dynamic_cache_tier1_green_corridor_and_acp_commerce() -> None:
    bnd_priv, bnd_pub = generate_ed25519_jwk_pair("bnd-ucp-1")
    goog_priv, goog_pub = generate_es256_jwk_pair("goog-ucp-2026-k1")
    oauth_priv, oauth_pub = generate_es256_jwk_pair("shop-oauth-k1")
    _, merchant_pub = generate_es256_jwk_pair("merchant-ucp-k1")

    bundle = build_test_bundle(
        projectId="proj_shop_1",
        project={
            "id": "proj_shop_1",
            "policyMode": "CUSTOM",
            "policyConfig": {
                "version": 2,
                "defaultEffect": "DENY",
                "rules": [
                    {
                        "id": "allow-public-discovery",
                        "name": "Public MCP discovery",
                        "effect": "ALLOW",
                        "actions": ["initialize", "tools/list", "ping"],
                        "tools": ["*"],
                        "credential": "public",
                    },
                    {
                        "id": "allow-public-catalog",
                        "name": "Public catalog search tools",
                        "effect": "ALLOW",
                        "actions": ["tools/call"],
                        "tools": ["search_catalog", "lookup_catalog", "get_product"],
                        "credential": "public",
                    },
                    {
                        "id": "allow-ucp-or-acp-checkout",
                        "name": "Allow Google UCP Tier-1 or ACP checkout",
                        "effect": "ALLOW",
                        "actions": ["tools/call"],
                        "tools": [
                            "create_checkout",
                            "complete_checkout",
                            "create_checkout_session",
                            "complete_checkout_session",
                        ],
                        "credential": "signature",
                        "providerTiers": ["TIER_1", "TIER_2"],
                    },
                ],
            },
            "ddos": {
                "enabled": True,
                "windowSeconds": 60,
                "maxRequestsPerIp": 2,
                "verifiedMaxRequestsPerIp": 3,
                "autoBlockMinutes": 15,
                "blockedIps": [],
            },
        },
        oauthIssuers=[
            {
                "issuer": "https://auth.shop.test",
                "audience": "https://shop.test",
                "algorithms": ["ES256"],
                "tokenType": "at+jwt",
                "requiredScopes": [],
                "jwks": {"keys": [oauth_pub]},
                "keysValidUntil": iso_offset(3600),
            }
        ],
    )
    signed_bundle = sign_test_bundle(bundle, bnd_priv)

    ucp_fetches = 0

    def cp_and_google_handler(req: httpx.Request) -> httpx.Response:
        nonlocal ucp_fetches
        if req.url.path.endswith("/policy-bundle"):
            return httpx.Response(304)
        if str(req.url) == "https://ucp.goog/profiles/2026-04-08/ucp.json":
            ucp_fetches += 1
            return httpx.Response(
                200,
                json={"ucp": {"version": "2026-04-08"}, "signing_keys": [goog_pub]},
                headers={"cache-control": "public, max-age=3600"},
            )
        return httpx.Response(404)

    captured_receipts: list[CommerceAuditReceipt] = []
    completed_orders = 0

    async def _search_catalog(args: dict[str, Any], ctx: Any) -> dict[str, Any]:
        return {"items": [{"id": "sku_air_1", "title": f"Shoes ({args.get('query', 'all')})", "price": 12900}]}

    async def _create_checkout(args: dict[str, Any], ctx: Any) -> dict[str, Any]:
        captured_receipts.append(ctx.receipt)
        return {"id": "chk_1001", "status": "ready_for_complete", "line_items": args.get("line_items", [])}

    async def _complete_checkout(args: dict[str, Any], ctx: Any) -> dict[str, Any]:
        nonlocal completed_orders
        completed_orders += 1
        captured_receipts.append(ctx.receipt)
        return {"id": "chk_1001", "status": "completed", "order": {"id": f"ord_{completed_orders}"}}

    router = create_commerce_mcp_router(
        search_catalog=_search_catalog,
        create_checkout=_create_checkout,
        complete_checkout=_complete_checkout,
    )

    async with httpx.AsyncClient(transport=httpx.MockTransport(cp_and_google_handler)) as http:
        async with await AgentBouncer.create(
            api_key="ab_live_shop",
            project_id="proj_shop_1",
            control_plane_url="https://control.agentbouncer.test",
            trusted_bundle_public_keys=bnd_pub,
            bootstrap_signed_bundle=signed_bundle,
            sync_mode="request",
            rate_limit_options={"trust_proxy_headers": True, "max_requests_per_ip": 2, "verified_max_requests_per_ip": 3},
            acp_options={"enabled": True, "bearer_tokens": ["acp_live_openai_stripe_secret"]},
            http_client=http,
        ) as bouncer:
            asgi_app = AgentBouncerCommerceMiddleware(
                router.asgi_app,
                bouncer=bouncer,
                mcp_paths="/mcp",
                ucp_discovery_profile=build_ucp_discovery_profile(
                    mcp_endpoint="https://shop.test/mcp",
                    public_keys=[merchant_pub],
                    include_legacy_signing_keys=True,
                ),
                acp_discovery_document=build_acp_discovery_document(
                    mcp_endpoint="https://shop.test/mcp",
                    supported_currencies=["USD", "EUR"],
                ),
                idempotency_store=MemoryIdempotencyStore(),
                require_idempotency_on_mutations=True,
            )
            transport = httpx.ASGITransport(app=asgi_app)

            async with httpx.AsyncClient(transport=transport) as client:
                r_ucp = await client.get("https://shop.test/.well-known/ucp")
                assert r_ucp.status_code == 200
                assert r_ucp.json()["ucp"]["version"] == "2026-08-25"
                assert r_ucp.json()["keys"][0]["kid"] == "merchant-ucp-k1"

                r_acp = await client.get("https://shop.test/.well-known/acp.json")
                assert r_acp.status_code == 200
                assert r_acp.json()["protocol"]["version"] == "2026-04-17"

                user_jwt = mint_jwt(
                    oauth_priv,
                    {"iss": "https://auth.shop.test", "aud": "https://shop.test", "sub": "buyer_42"},
                )
                for i in range(1, 6):
                    rpc_bytes = json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "id": i,
                            "method": "tools/call",
                            "params": {
                                "name": "create_checkout",
                                "arguments": {
                                    "meta": {"ucp-agent": {"profile": "https://www.google.com"}, "idempotency-key": f"idem-{i}"},
                                    "line_items": [{"id": "sku_air_1", "quantity": 1}],
                                },
                            },
                        }
                    ).encode("utf-8")
                    hdrs = _build_simulated_google_ucp_headers(
                        url="https://shop.test/mcp",
                        google_priv_jwk=goog_priv,
                        kid=goog_pub["kid"],
                        raw_body=rpc_bytes,
                        access_token=user_jwt,
                        idempotency_key=f"idem-{i}",
                        client_ip="66.249.66.10",
                    )
                    res = await client.post("https://shop.test/mcp", content=rpc_bytes, headers=hdrs)
                    assert res.status_code == 200
                    assert res.json()["result"]["structuredContent"]["status"] == "ready_for_complete"

                assert ucp_fetches == 1
                assert captured_receipts[0].protocol == "google_ucp"
                assert captured_receipts[0].provider_slug == "google-ucp"
                assert captured_receipts[0].content_digest_covered is True

                comp_bytes_1 = json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 10,
                        "method": "tools/call",
                        "params": {"name": "complete_checkout", "arguments": {"id": "chk_1001", "payment": {"token": "tok_1"}}},
                    }
                ).encode("utf-8")
                comp_res_1 = await client.post(
                    "https://shop.test/mcp",
                    content=comp_bytes_1,
                    headers=_build_simulated_google_ucp_headers(
                        url="https://shop.test/mcp",
                        google_priv_jwk=goog_priv,
                        kid=goog_pub["kid"],
                        raw_body=comp_bytes_1,
                        idempotency_key="idem-comp-999",
                    ),
                )
                assert comp_res_1.status_code == 200
                assert completed_orders == 1

                comp_bytes_retry = json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 11,
                        "method": "tools/call",
                        "params": {"name": "complete_checkout", "arguments": {"id": "chk_1001", "payment": {"token": "tok_1"}}},
                    }
                ).encode("utf-8")
                comp_res_retry = await client.post(
                    "https://shop.test/mcp",
                    content=comp_bytes_retry,
                    headers=_build_simulated_google_ucp_headers(
                        url="https://shop.test/mcp",
                        google_priv_jwk=goog_priv,
                        kid=goog_pub["kid"],
                        raw_body=comp_bytes_retry,
                        idempotency_key="idem-comp-999",
                    ),
                )
                assert comp_res_retry.status_code == 200
                assert comp_res_retry.headers.get("idempotent-replayed") == "true"
                assert completed_orders == 1

                comp_bytes_mutated = json.dumps(
                    {
                        "jsonrpc": "2.0",
                        "id": 12,
                        "method": "tools/call",
                        "params": {"name": "complete_checkout", "arguments": {"id": "chk_1001", "payment": {"token": "DIFFERENT"}}},
                    }
                ).encode("utf-8")
                comp_res_409 = await client.post(
                    "https://shop.test/mcp",
                    content=comp_bytes_mutated,
                    headers=_build_simulated_google_ucp_headers(
                        url="https://shop.test/mcp",
                        google_priv_jwk=goog_priv,
                        kid=goog_pub["kid"],
                        raw_body=comp_bytes_mutated,
                        idempotency_key="idem-comp-999",
                    ),
                )
                assert comp_res_409.status_code == 409

                acp_res = await client.post(
                    "https://shop.test/mcp",
                    headers={
                        "Authorization": "Bearer acp_live_openai_stripe_secret",
                        "API-Version": "2026-04-17",
                        "Idempotency-Key": "acp-idem-1",
                    },
                    json={
                        "jsonrpc": "2.0",
                        "id": "acp-1",
                        "method": "tools/call",
                        "params": {"name": "create_checkout_session", "arguments": {"line_items": []}},
                    },
                )
                assert acp_res.status_code == 200
                assert captured_receipts[-1].protocol == "acp"

                bad_acp_res = await client.post(
                    "https://shop.test/mcp",
                    headers={
                        "Authorization": "Bearer wrong_secret",
                        "API-Version": "2026-04-17",
                        "Idempotency-Key": "acp-idem-2",
                    },
                    json={
                        "jsonrpc": "2.0",
                        "id": "acp-2",
                        "method": "tools/call",
                        "params": {"name": "create_checkout_session", "arguments": {}},
                    },
                )
                assert bad_acp_res.status_code == 403

                ssrf_body = json.dumps(
                    {"jsonrpc": "2.0", "id": 99, "method": "tools/call", "params": {"name": "create_checkout", "arguments": {}}}
                ).encode("utf-8")
                ssrf_res = await client.post(
                    "https://shop.test/mcp",
                    content=ssrf_body,
                    headers=_build_simulated_google_ucp_headers(
                        url="https://shop.test/mcp",
                        google_priv_jwk=goog_priv,
                        kid=goog_pub["kid"],
                        raw_body=ssrf_body,
                        profile_url="https://127.0.0.1/.well-known/ucp",
                    ),
                )
                assert ssrf_res.status_code == 401
                assert ssrf_res.json()["errors"][0]["code"] == "key_not_found"


async def test_dual_signatures_and_outbound_ucp_and_acp_order_webhooks() -> None:
    bnd_priv, bnd_pub = generate_ed25519_jwk_pair("bnd-dual")
    merch_priv, merch_pub = generate_es256_jwk_pair("merchant-webhook-k1")

    bundle = build_test_bundle(
        providers=[
            {
                "id": "prov_merchant",
                "slug": "my-store",
                "name": "My Store",
                "kind": "MERCHANT",
                "tier": "TIER_1",
                "status": "VERIFIED",
                "isTrusted": True,
                "trustScore": 95,
                "abuseScore": 0,
                "identityConfidence": 95,
                "securityPosture": 95,
                "signatureAgent": "https://shop.test",
                "keys": [{"kid": merch_pub["kid"], "jwk": merch_pub, "alg": "ES256", "notBefore": None, "expiresAt": None}],
            }
        ]
    )
    signed_bundle = sign_test_bundle(bundle, bnd_priv)

    async with httpx.AsyncClient(transport=httpx.MockTransport(lambda r: httpx.Response(304))) as http:
        async with await AgentBouncer.create(
            api_key="ab_test",
            project_id="proj_test_1",
            control_plane_url="https://control.agentbouncer.test",
            trusted_bundle_public_keys=bnd_pub,
            bootstrap_signed_bundle=signed_bundle,
            sync_mode="request",
            http_client=http,
        ) as bouncer:
            wh = sign_ucp_order_webhook(
                url="https://shoppingdataintegration.googleapis.com/v1/orders/webhooks?partner=123",
                merchant_profile_url="https://shop.test/.well-known/ucp",
                private_jwk=merch_priv,
                payload={"event_type": "order.shipped", "order": {"id": "ord_1"}},
            )
            assert wh.headers["UCP-Agent"] == 'profile="https://shop.test/.well-known/ucp"'
            ver = await bouncer.verify(url=wh.url, method="POST", headers=wh.headers, body=wh.body)
            assert ver.allowed is True
            assert ver.provider is not None and ver.provider["slug"] == "my-store"

            wh_fresh = sign_ucp_order_webhook(
                url="https://shoppingdataintegration.googleapis.com/v1/orders/webhooks?partner=123",
                merchant_profile_url="https://shop.test/.well-known/ucp",
                private_jwk=merch_priv,
                payload={"event_type": "order.shipped", "order": {"id": "ord_1"}},
            )
            unk_priv, _ = generate_ed25519_jwk_pair("unk-wba")
            wba_signed = AgentBouncerSigner(private_jwk=unk_priv, signature_agent="https://unknown.agent.test").sign_json(
                url=wh_fresh.url,
                json_data={"event_type": "order.shipped", "order": {"id": "ord_1"}},
            )
            dual_headers = {
                **wh_fresh.headers,
                "Signature-Agent": wba_signed.headers["Signature-Agent"],
                "Signature-Input": f'{wba_signed.headers["Signature-Input"]}, {wh_fresh.headers["Signature-Input"]}',
                "Signature": f'{wba_signed.headers["Signature"]}, {wh_fresh.headers["Signature"]}',
            }
            dual_ver = await bouncer.verify(url=wh_fresh.url, method="POST", headers=dual_headers, body=wh_fresh.body)
            assert dual_ver.allowed is True
            assert dual_ver.tag == "ucp-rest-request"

            secret = "whsec_acp_2026"
            acp_wh = sign_acp_order_webhook(
                url="https://platform.openai.test/acp/webhooks",
                webhook_secret=secret,
                timestamp_seconds=1766750000,
                payload={"type": "order_update", "id": "ord_1"},
            )
            assert acp_wh.body is not None
            raw_txt = acp_wh.body.decode("utf-8")
            exp_mac = hmac.new(secret.encode("utf-8"), f"1766750000.{raw_txt}".encode("utf-8"), hashlib.sha256).hexdigest()
            assert acp_wh.headers["Merchant-Signature"] == f"t=1766750000,v1={exp_mac}"
            assert verify_acp_webhook_signature(
                raw_body=acp_wh.body,
                merchant_signature_header=acp_wh.headers["Merchant-Signature"],
                webhook_secret=secret,
                now_seconds=1766750050,
            ) is True
            assert verify_acp_webhook_signature(
                raw_body=acp_wh.body + b"x",
                merchant_signature_header=acp_wh.headers["Merchant-Signature"],
                webhook_secret=secret,
                now_seconds=1766750050,
            ) is False

    with pytest.raises(AgentBouncerError):
        build_ucp_discovery_profile(public_keys=[])
    with pytest.raises(AgentBouncerError):
        build_acp_discovery_document()