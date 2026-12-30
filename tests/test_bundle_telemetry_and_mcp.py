#tests/test_bundle_telemetry_and_mcp.py
from __future__ import annotations

import asyncio
import hashlib
import json
from typing import Any

import httpx
import pytest

from agentbouncer_sdk import (
    AgentBouncer,
    AgentBouncerDeniedError,
    AgentBouncerMiddleware,
    AgentBouncerSigner,
    MemoryPolicySnapshotStore,
    VerificationResult,
    generate_ed25519_jwk_pair,
    get_mcp_verification,
    verify_mcp_request,
)
from agentbouncer_sdk.bundle_manager import PolicyBundleManager
from agentbouncer_sdk.telemetry import TelemetryBuffer
from tests.helpers import build_test_bundle, iso_offset, mint_jwt, sign_test_bundle


async def test_bundle_manager_etag_rollback_and_bootstrap_resiliency() -> None:
    bnd_priv, bnd_pub = generate_ed25519_jwk_pair("bundle-key-1")
    s10 = sign_test_bundle(build_test_bundle(bundleSequence="10"), bnd_priv)
    s9 = sign_test_bundle(build_test_bundle(bundleSequence="9"), bnd_priv)

    calls = 0
    seen_etags: list[str | None] = []

    def handler(req: httpx.Request) -> httpx.Response:
        nonlocal calls
        calls += 1
        seen_etags.append(req.headers.get("if-none-match"))
        if calls == 1:
            return httpx.Response(200, json={"ok": True, "signedBundle": s10}, headers={"etag": '"e10"'})
        if calls == 2:
            return httpx.Response(304, headers={"etag": '"e10"'})
        return httpx.Response(200, json={"ok": True, "signedBundle": s9})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
        mgr = PolicyBundleManager(
            api_key="ab_test",
            project_id="proj_test_1",
            bundle_issuer="https://control.agentbouncer.test",
            bundle_url="https://control.agentbouncer.test/api/v1/policy-bundle",
            trusted_bundle_public_keys=bnd_pub,
            snapshot_store=MemoryPolicySnapshotStore(),
            sync_mode="request",
            http_client=http,
        )
        await mgr.start()
        # Idempotent second start() in request mode must not re-fetch
        await mgr.start()
        assert calls == 1
        assert mgr.get_snapshot()["bundle"]["bundleSequence"] == "10"

        await mgr.refresh()
        assert seen_etags[1] == '"e10"'

        with pytest.raises(ValueError, match="bundle_rollback_detected"):
            await mgr.refresh()
        assert mgr.get_snapshot()["bundle"]["bundleSequence"] == "10"
        await mgr.aclose()

    # Bootstrap regression 1: Newer cached seq=20 on disk + older bootstrap seq=5 must NOT fail with rollback
    store = MemoryPolicySnapshotStore()
    await store.save(sign_test_bundle(build_test_bundle(bundleSequence="20"), bnd_priv))
    bootstrap_5 = sign_test_bundle(build_test_bundle(bundleSequence="5"), bnd_priv)

    async with httpx.AsyncClient(transport=httpx.MockTransport(lambda r: httpx.Response(304))) as http:
        mgr_cache = PolicyBundleManager(
            api_key="ab_test",
            project_id="proj_test_1",
            bundle_issuer="https://control.agentbouncer.test",
            bundle_url="https://control.agentbouncer.test/api/v1/policy-bundle",
            trusted_bundle_public_keys=bnd_pub,
            snapshot_store=store,
            sync_mode="request",
            bootstrap_signed_bundle=bootstrap_5,
            http_client=http,
        )
        await mgr_cache.start()
        assert mgr_cache.get_snapshot()["bundle"]["bundleSequence"] == "20"
        await mgr_cache.aclose()

    # Bootstrap regression 2: Expired baked-in bootstrap recovers cleanly via live Control Plane refresh
    expired_boot = sign_test_bundle(
        build_test_bundle(
            bundleSequence="1",
            generatedAt=iso_offset(-72 * 3600),
            refreshAfter=iso_offset(-71 * 3600),
            offlineUntil=iso_offset(-48 * 3600),
        ),
        bnd_priv,
    )
    live_30 = sign_test_bundle(build_test_bundle(bundleSequence="30"), bnd_priv)

    async with httpx.AsyncClient(
        transport=httpx.MockTransport(lambda r: httpx.Response(200, json={"ok": True, "signedBundle": live_30}))
    ) as http:
        mgr_exp = PolicyBundleManager(
            api_key="ab_test",
            project_id="proj_test_1",
            bundle_issuer="https://control.agentbouncer.test",
            bundle_url="https://control.agentbouncer.test/api/v1/policy-bundle",
            trusted_bundle_public_keys=bnd_pub,
            snapshot_store=MemoryPolicySnapshotStore(),
            sync_mode="request",
            bootstrap_signed_bundle=expired_boot,
            http_client=http,
        )
        await mgr_exp.start()
        assert mgr_exp.get_snapshot()["bundle"]["bundleSequence"] == "30"
        await mgr_exp.aclose()


async def test_telemetry_buffer_aggregation_retry_and_drop() -> None:
    attempts = 0
    batches: list[dict[str, Any]] = []

    def handler(req: httpx.Request) -> httpx.Response:
        nonlocal attempts
        attempts += 1
        body = json.loads(req.content.decode("utf-8"))
        batches.append(body)
        if attempts == 1:
            return httpx.Response(503, json={"ok": False, "error": "billing_unavailable"})
        if attempts == 2:
            ev_cnt = sum(i["count"] for i in body["items"])
            return httpx.Response(200, json={"ok": True, "acceptedItems": len(body["items"]), "acceptedEvents": ev_cnt})
        return httpx.Response(400, json={"ok": False, "error": "invalid_batch"})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
        buf = TelemetryBuffer(
            api_key="ab_test",
            telemetry_url="https://control.agentbouncer.test/api/v1/telemetry/batch",
            sdk_version="1.1.1",
            flush_interval_ms=60_000,
            max_entries=2,
            http_client=http,
        )
        buf.record(
            VerificationResult(
                verified=False,
                allowed=False,
                reason="unknown_keyid",
                unverified_signature={"signatureAgent": "https://newbot.test", "keyid": "k1", "tag": "web-bot-auth", "reason": "unknown_keyid"},
            )
        )
        buf.record(VerificationResult(verified=False, allowed=False, reason="unknown_keyid"))

        # 503 retains pending batch
        with pytest.raises(RuntimeError, match="503"):
            await buf.flush()
        # Next flush delivers retained batch
        await buf.flush()
        assert batches[1]["items"][0]["count"] == 2

        # Permanent 400 drops batch and increments dropped_events
        buf.record(VerificationResult(verified=True, allowed=True, reason=None))
        with pytest.raises(RuntimeError, match="400"):
            await buf.flush()
        assert buf.dropped_events == 1
        await buf.aclose()


@pytest.mark.parametrize("status", [400, 408, 429, 503, 200])
async def test_telemetry_invalid_json_preserves_delivery_rules(status: int) -> None:
    bodies: list[bytes] = []

    def handler(req: httpx.Request) -> httpx.Response:
        bodies.append(req.content)
        if len(bodies) == 1:
            return httpx.Response(status, headers={"content-type": "application/json"}, content=b"{")
        return httpx.Response(200, json={"ok": True, "acceptedItems": 1, "acceptedEvents": 1})

    async with httpx.AsyncClient(transport=httpx.MockTransport(handler)) as http:
        buf = TelemetryBuffer(
            api_key="ab_test",
            telemetry_url="https://control.agentbouncer.test/api/v1/telemetry/batch",
            sdk_version="1.2.1",
            http_client=http,
        )
        buf.record(VerificationResult(verified=False, allowed=False, reason="unknown_keyid"))
        with pytest.raises(RuntimeError, match=f"telemetry_delivery_failed:{status}"):
            await buf.flush()

        buf.record(VerificationResult(verified=True, allowed=True, reason=None))
        await buf.flush()
        await buf.flush()
        assert buf.dropped_events == (1 if status == 400 else 0)
        if status == 400:
            assert len(bodies) == 2
        else:
            assert len(bodies) == 3
            assert bodies[1] == bodies[0]
        assert json.loads(bodies[-1])["items"][0]["allowed"] is True
        await buf.aclose()


async def test_monitor_only_ddos_local_autoblock_and_reverse_proxy_ip() -> None:
    bnd_priv, bnd_pub = generate_ed25519_jwk_pair("bundle-key-1")
    bundle = build_test_bundle(
        project={
            "id": "proj_test_1",
            "policyMode": "MONITOR_ONLY",
            "policyConfig": {"version": 2, "defaultEffect": "DENY", "rules": []},
            "ddos": {
                "enabled": True,
                "windowSeconds": 60,
                "maxRequestsPerIp": 2,
                "verifiedMaxRequestsPerIp": 10,
                "autoBlockMinutes": 15,
                "blockedIps": ["198.51.100.99"],
            },
        }
    )
    signed_bundle = sign_test_bundle(bundle, bnd_priv)
    ddos_reports: list[dict[str, Any]] = []

    def cp_handler(req: httpx.Request) -> httpx.Response:
        if req.url.path.endswith("/policy-bundle"):
            return httpx.Response(200, json={"ok": True, "signedBundle": signed_bundle})
        if req.url.path.endswith("/ddos/report-block"):
            ddos_reports.append(json.loads(req.content.decode("utf-8")))
            return httpx.Response(200, json={"ok": True})
        return httpx.Response(404)

    async with httpx.AsyncClient(transport=httpx.MockTransport(cp_handler)) as cp_http:
        bouncer = await AgentBouncer.create(
            api_key="ab_live_test",
            project_id="proj_test_1",
            control_plane_url="https://control.agentbouncer.test",
            trusted_bundle_public_keys=bnd_pub,
            rate_limit_options={"ip_header": "cf-connecting-ip"},
            http_client=cp_http,
        )

        try:
            async def ok_app(scope: dict[str, Any], receive: Any, send: Any) -> None:
                await receive()
                await send({"type": "http.response.start", "status": 200, "headers": [(b"content-type", b"application/json")]})
                await send({"type": "http.response.body", "body": b'{"jsonrpc":"2.0","id":1,"result":{}}', "more_body": False})

            asgi_app = AgentBouncerMiddleware(ok_app, bouncer=bouncer, mcp_paths="/mcp")
            # Simulate reverse proxy socket IP 127.0.0.1 with multiple real client IPs in CF-Connecting-IP!
            transport = httpx.ASGITransport(app=asgi_app, client=("127.0.0.1", 50000))

            async with httpx.AsyncClient(transport=transport) as client:
                rpc_payload = {"jsonrpc": "2.0", "id": 1, "method": "tools/list"}

                # Static blocked IP -> 429 even in MONITOR_ONLY
                r_static = await client.post(
                    "https://mcp.example.com/mcp",
                    headers={"CF-Connecting-IP": "198.51.100.99"},
                    json=rpc_payload,
                )
                assert r_static.status_code == 429

                # Attacker IP 203.0.113.5: first 2 pass (MONITOR_ONLY), 3rd hits 429 rate_limit_exceeded + auto-blocks
                assert (await client.post("https://mcp.example.com/mcp", headers={"CF-Connecting-IP": "203.0.113.5"}, json=rpc_payload)).status_code == 200
                assert (await client.post("https://mcp.example.com/mcp", headers={"CF-Connecting-IP": "203.0.113.5"}, json=rpc_payload)).status_code == 200
                r_exceed = await client.post("https://mcp.example.com/mcp", headers={"CF-Connecting-IP": "203.0.113.5"}, json=rpc_payload)
                assert r_exceed.status_code == 429
                assert r_exceed.json()["error"]["data"]["reason"] == "rate_limit_exceeded"

                await asyncio.sleep(0.02)
                assert len(ddos_reports) == 1
                assert ddos_reports[0]["ip"] == "203.0.113.5"

                # 4th request from attacker MUST hit persistent local auto-block (ip_blocked), NOT self-delete!
                r_autoblocked = await client.post("https://mcp.example.com/mcp", headers={"CF-Connecting-IP": "203.0.113.5"}, json=rpc_payload)
                assert r_autoblocked.status_code == 429
                assert r_autoblocked.json()["error"]["data"]["reason"] == "ip_blocked"

                # Legitimate user behind same 127.0.0.1 Nginx proxy with different CF-Connecting-IP MUST NOT be affected!
                r_legit = await client.post("https://mcp.example.com/mcp", headers={"CF-Connecting-IP": "198.51.100.10"}, json=rpc_payload)
                assert r_legit.status_code == 200
        finally:
            await bouncer.aclose()


async def test_full_sdk_parity_asgi_middleware_batches_and_feedback() -> None:
    bundle_priv, bundle_pub = generate_ed25519_jwk_pair(kid="bundle-key-1")
    proj_priv, proj_pub = generate_ed25519_jwk_pair(kid="proj-key-1")
    oauth_priv, oauth_pub = generate_ed25519_jwk_pair(kid="oauth-key-1")

    bundle_doc = build_test_bundle(
        issuer="https://control.agentbouncer.test",
        bundleSequence="42",
        project={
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
                        "actions": ["initialize", "tools/list", "mcp/sse", "mcp/session.delete"],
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
                        "actions": ["tools/call", "prompts/get"],
                        "tools": ["verify_bot", "prompt:audit"],
                        "credential": "signature",
                    },
                ],
            },
        },
        oauthIssuers=[
            {
                "issuer": "https://auth.example.com",
                "audience": "https://mcp.example.com",
                "algorithms": ["EdDSA"],
                "tokenType": "at+jwt",
                "requiredScopes": [],
                "jwks": {"keys": [oauth_pub]},
                "keysValidUntil": iso_offset(3600),
            }
        ],
        projectKeys=[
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
    )
    signed_bundle = sign_test_bundle(bundle_doc, bundle_priv)
    feedback_calls: list[dict[str, Any]] = []

    def cp_handler(req: httpx.Request) -> httpx.Response:
        if req.url.path.endswith("/policy-bundle"):
            return httpx.Response(304)
        if req.url.path.endswith("/feedback"):
            feedback_calls.append(json.loads(req.content.decode("utf-8")))
            return httpx.Response(200, json={"ok": True, "eventId": None, "duplicate": False, "appliedDeltaTrust": 0})
        return httpx.Response(404)

    async with httpx.AsyncClient(transport=httpx.MockTransport(cp_handler)) as cp_http:
        async with await AgentBouncer.create(
            api_key="ab_live_test",
            project_id="proj_test_1",
            control_plane_url="https://control.agentbouncer.test",
            trusted_bundle_public_keys=bundle_pub,
            bootstrap_signed_bundle=signed_bundle,
            sync_mode="request",
            public_origin="https://mcp.example.com",
            http_client=cp_http,
        ) as bouncer:
            snap = bouncer.get_policy_bundle_snapshot()
            assert snap.bundle_sha256 == hashlib.sha256(signed_bundle.encode("utf-8")).hexdigest()
            assert snap.to_dict()["bundleKeyId"] == "bundle-key-1"

            async def downstream_mcp_app(scope: dict[str, Any], receive: Any, send: Any) -> None:
                if scope.get("path") == "/health":
                    await send({"type": "http.response.start", "status": 200, "headers": []})
                    await send({"type": "http.response.body", "body": b"ok", "more_body": False})
                    return
                msg = await receive()
                payload = json.loads(msg["body"].decode("utf-8")) if msg.get("body") else {"method": scope["method"]}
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

            asgi_app = AgentBouncerMiddleware(downstream_mcp_app, bouncer=bouncer, mcp_paths="/mcp", max_body_bytes=4096)
            transport = httpx.ASGITransport(app=asgi_app)

            # 1. Non-MCP route passthrough, OPTIONS CORS preflight, GET SSE, DELETE session, PUT 405, oversized 413
            async with httpx.AsyncClient(transport=transport) as plain_client:
                assert (await plain_client.get("https://mcp.example.com/health")).status_code == 200
                opt_res = await plain_client.options("https://mcp.example.com/mcp")
                assert opt_res.status_code == 204
                assert "access-control-allow-origin" in opt_res.headers
                assert (await plain_client.get("https://mcp.example.com/mcp")).status_code == 200
                assert (await plain_client.delete("https://mcp.example.com/mcp")).status_code == 200
                assert (await plain_client.put("https://mcp.example.com/mcp")).status_code == 405
                assert (await plain_client.post("https://mcp.example.com/mcp", content=b"x" * 5000)).status_code == 413
                assert (await plain_client.post("https://mcp.example.com/mcp", content=b"{broken")).status_code == 400

                # Mixed batch: op-1 allowed (initialize), op-2 denied (prompts/get audit) -> 403 with id == "op-2"
                mixed = await plain_client.post(
                    "https://mcp.example.com/mcp",
                    json=[
                        {"jsonrpc": "2.0", "id": "op-1", "method": "initialize"},
                        {"jsonrpc": "2.0", "id": "op-2", "method": "prompts/get", "params": {"name": "audit"}},
                    ],
                )
                assert mixed.status_code == 403
                assert mixed.json()["id"] == "op-2"

            # 2. Valid signed POST batch -> 200 + audit receipt fields populated
            good_signer = AgentBouncerSigner(
                private_jwk=proj_priv,
                signature_agent="https://agentbouncer.io/project-agents/proj_test_1/pk_1",
            )
            async with httpx.AsyncClient(transport=transport, auth=good_signer.httpx_auth()) as client:
                r1 = await client.post(
                    "https://mcp.example.com/mcp",
                    json=[
                        {"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "verify_bot"}},
                        {"jsonrpc": "2.0", "id": 2, "method": "prompts/get", "params": {"name": "audit"}},
                    ],
                )
                assert r1.status_code == 200
                data = r1.json()["result"]
                assert data["keyid"] == "proj-key-1"
                assert data["digestCovered"] is True
                assert data["bundleSha256"] == snap.bundle_sha256

            # 3. Wrong Signature-Agent -> 403 signature_agent_mismatch + Accept-Signature
            bad_agent_signer = AgentBouncerSigner(private_jwk=proj_priv, signature_agent="https://wrong.example.com")
            async with httpx.AsyncClient(transport=transport, auth=bad_agent_signer.httpx_auth()) as client:
                r2 = await client.post(
                    "https://mcp.example.com/mcp",
                    json={"jsonrpc": "2.0", "id": 1, "method": "initialize", "params": {}},
                )
                assert r2.status_code == 403
                assert r2.json()["error"]["data"]["reason"] == "signature_agent_mismatch"
                assert "web-bot-auth" in r2.headers.get("accept-signature", "")

            # 4. Unlisted external bot -> 200 on public initialize, 401 WWW-Authenticate on OAuth tool
            unlisted_priv, _ = generate_ed25519_jwk_pair(kid="glama-unknown-1")
            unlisted_signer = AgentBouncerSigner(private_jwk=unlisted_priv, signature_agent="https://newbot.example.com")
            async with httpx.AsyncClient(transport=transport, auth=unlisted_signer.httpx_auth()) as client:
                assert (
                    await client.post("https://mcp.example.com/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "initialize"})
                ).status_code == 200

                r_stepup = await client.post(
                    "https://mcp.example.com/mcp",
                    json={"jsonrpc": "2.0", "id": 2, "method": "tools/call", "params": {"name": "list_projects"}},
                )
                assert r_stepup.status_code == 401
                assert 'scope="projects:read"' in r_stepup.headers.get("www-authenticate", "")

            # 5. Valid OAuth 2.1 JWT -> 200 OK, insufficient scope -> 403
            jwt_ok = mint_jwt(
                oauth_priv,
                {"iss": "https://auth.example.com", "aud": "https://mcp.example.com", "sub": "u1", "scope": "projects:read"},
                alg="EdDSA",
                typ="at+jwt",
            )
            jwt_insufficient = mint_jwt(
                oauth_priv,
                {"iss": "https://auth.example.com", "aud": "https://mcp.example.com", "sub": "u1", "scope": "other:read"},
                alg="EdDSA",
                typ="at+jwt",
            )
            async with httpx.AsyncClient(transport=transport) as client:
                assert (
                    await client.post(
                        "https://mcp.example.com/mcp",
                        headers={"Authorization": f"Bearer {jwt_ok}"},
                        json={"jsonrpc": "2.0", "id": 3, "method": "tools/call", "params": {"name": "list_projects"}},
                    )
                ).status_code == 200

                r_insuff = await client.post(
                    "https://mcp.example.com/mcp",
                    headers={"Authorization": f"Bearer {jwt_insufficient}"},
                    json={"jsonrpc": "2.0", "id": 4, "method": "tools/call", "params": {"name": "list_projects"}},
                )
                assert r_insuff.status_code == 403
                assert 'error="insufficient_scope"' in r_insuff.headers.get("www-authenticate", "")

            # 6. require() raises AgentBouncerDeniedError & report_feedback() sends payload
            with pytest.raises(AgentBouncerDeniedError):
                await bouncer.require(url="https://mcp.example.com/mcp", method="POST", action="tools/call", tool="verify_bot")

            fb = await bouncer.report_feedback(provider_slug="openai", signal="positive", rating=5)
            assert fb["ok"] is True
            assert feedback_calls[0]["providerSlug"] == "openai"

            # Direct verify_mcp_request batch disabled check
            batch_off = await verify_mcp_request(
                bouncer,
                url="https://mcp.example.com/mcp",
                method="POST",
                body=b'[{"jsonrpc":"2.0","id":1,"method":"initialize"}]',
                allow_batch=False,
            )
            assert batch_off.allowed is False
            assert batch_off.denial_response is not None and batch_off.denial_response.status == 400