# tests/test_v13_identity_passkey_receipts_threats.py
from __future__ import annotations

import base64
import json
import time
from typing import Any

import httpx

from agentbouncer_sdk import (
    AgentBouncer,
    AgentBouncerCommerceMiddleware,
    AgentBouncerSigner,
    CommerceAuditReceipt,
    ReleaseOnClose,
    canonicalize_jcs,
    compute_jcs_arguments_sha256,
    create_commerce_mcp_router,
    create_content_digest,
    generate_ed25519_jwk_pair,
    generate_es256_jwk_pair,
    release_closed_stream,
    verify_audit_receipt_offline,
)
from agentbouncer_sdk.jwk_crypto import load_private_jwk_signer
from agentbouncer_sdk.signer import sf_string
from tests.helpers import build_test_bundle, iso_offset, mint_jwt, sign_jws, sign_test_bundle


def test_jcs_canonicalization_and_release_closed_stream_export() -> None:
    payload_a = {"shippingCity": "Helsinki", "amount": 14900, "items": [{"sku": "kbd", "qty": 1}], "flag": True}
    payload_b = {"flag": True, "items": [{"qty": 1, "sku": "kbd"}], "amount": 14900, "shippingCity": "Helsinki"}
    assert canonicalize_jcs(payload_a) == canonicalize_jcs(payload_b)
    assert compute_jcs_arguments_sha256(payload_a) == compute_jcs_arguments_sha256(payload_b)
    assert callable(release_closed_stream)
    assert ReleaseOnClose is not None


async def test_stateless_cnf_jwk_passport_and_visa_tap_480s_nonce() -> None:
    bnd_priv, bnd_pub = generate_ed25519_jwk_pair("bnd-v13-1")
    issuer_priv, issuer_pub = generate_es256_jwk_pair("passport-iss-k1")
    stateless_priv, stateless_pub = generate_ed25519_jwk_pair("stateless-agent-k1")
    visa_priv, visa_pub = generate_es256_jwk_pair("visa-tap-k1")

    bundle = build_test_bundle(
        project={
            "id": "proj_test_1",
            "policyMode": "CUSTOM",
            "policyConfig": {
                "version": 2,
                "defaultEffect": "DENY",
                "rules": [
                    {
                        "id": "allow-tier2-and-mandate",
                        "name": "Allow Tier 2 or Visa TAP payer",
                        "effect": "ALLOW",
                        "actions": ["*"],
                        "tools": ["lookup", "pay"],
                        "credential": "signature",
                        "providerTiers": ["TIER_1", "TIER_2"],
                    }
                ],
            },
        },
        passportIssuers=[
            {
                "issuer": "https://passport.agentbouncer.test",
                "schemes": ["agentbouncer_passport"],
                "algorithms": ["ES256"],
                "jwks": {"keys": [issuer_pub]},
                "keysValidUntil": iso_offset(3600),
            }
        ],
        providers=[
            {
                "id": "prov_visa",
                "slug": "visa-tap-agent",
                "name": "Visa TAP",
                "kind": "PAYMENT_AGENT",
                "tier": "TIER_1",
                "status": "VERIFIED",
                "isTrusted": True,
                "trustScore": 95,
                "abuseScore": 0,
                "identityConfidence": 95,
                "securityPosture": 95,
                "signatureAgent": "https://tap.visa.test",
                "keys": [{"kid": "visa-tap-k1", "jwk": visa_pub, "alg": "ES256", "notBefore": None, "expiresAt": None}],
            }
        ],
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
            stateless_passport = mint_jwt(
                issuer_priv,
                {
                    "iss": "https://passport.agentbouncer.test",
                    "sub": "provider:ephemeral-bot-42",
                    "aud": "api.shop.test",
                    "passport_scheme": "agentbouncer_passport",
                    "sig_agent": "https://ephemeral.bot.test",
                    "score": 84,
                    "tier": "TIER_2",
                    "sybil_resistance": "MEDIUM",
                    "anchor_id": "anc_stateless_owner_1",
                    "cnf": {"jwk": stateless_pub},
                },
                alg="ES256",
                typ="agent-passport+jwt",
            )
            signer = AgentBouncerSigner(private_jwk=stateless_priv, signature_agent="https://ephemeral.bot.test")
            req = signer.sign(
                url="https://api.shop.test/v1/lookup",
                method="GET",
                headers={"Agent-Passport": stateless_passport},
            )
            ver = await bouncer.verify(url=req.url, method="GET", headers=req.headers, tool="lookup")
            assert ver.allowed is True
            assert ver.identity_layers is not None
            assert ver.identity_layers.runner.kind == "stateless_passport"
            assert ver.identity_layers.principal.anchor_id == "anc_stateless_owner_1"

            now_sec = int(time.time())
            body_bytes = b'{"order":"ord_1"}'
            digest = create_content_digest(body_bytes)
            sig_params = (
                f'("@authority" "@path" "content-digest")'
                f';created={now_sec};expires={now_sec + 420}'
                f';keyid={sf_string("visa-tap-k1")};alg="ecdsa-p256-sha256"'
                f';tag="agent-payer-auth";nonce="tap-nonce-99"'
            )
            sig_base = "\n".join(
                [
                    '"@authority": api.shop.test',
                    '"@path": /v1/pay',
                    f'"content-digest": {digest}',
                    f'"@signature-params": {sig_params}',
                ]
            ).encode("utf-8")
            _, sign_ec = load_private_jwk_signer(visa_priv)
            sig_b64 = base64.b64encode(sign_ec(sig_base)).decode("ascii")

            tap_ver = await bouncer.verify(
                url="https://api.shop.test/v1/pay",
                method="POST",
                body=body_bytes,
                tool="pay",
                headers={
                    "Signature-Agent": '"https://tap.visa.test"',
                    "Content-Digest": digest,
                    "Signature-Input": f"sig1={sig_params}",
                    "Signature": f"sig1=:{sig_b64}:",
                },
            )
            assert tap_ver.allowed is True
            assert (tap_ver.request or {}).get("protocol") == "visa_tap"
            assert tap_ver.identity_layers is not None
            assert tap_ver.identity_layers.intent_mandate.kind == "visa_tap_payer"
            assert tap_ver.identity_layers.intent_mandate.mandate_id == "tap-nonce-99"


async def test_threat_delta_revocation_report_threat_and_flush_telemetry() -> None:
    bnd_priv, bnd_pub = generate_ed25519_jwk_pair("bnd-v13-2")
    bot_priv, bot_pub = generate_ed25519_jwk_pair("bot-rev-k1")

    bundle = build_test_bundle(
        providers=[
            {
                "id": "prov_bot",
                "slug": "rogue-bot",
                "name": "Rogue Bot",
                "kind": "AI_AGENT",
                "tier": "TIER_2",
                "status": "VERIFIED",
                "isTrusted": True,
                "trustScore": 80,
                "abuseScore": 0,
                "identityConfidence": 80,
                "securityPosture": 80,
                "signatureAgent": "https://rogue.bot.test",
                "keys": [{"kid": "bot-rev-k1", "jwk": bot_pub, "alg": "EdDSA", "notBefore": None, "expiresAt": None}],
            }
        ]
    )
    signed_bundle = sign_test_bundle(bundle, bnd_priv)

    signed_delta = sign_jws(
        bnd_priv,
        {"alg": "EdDSA", "typ": "agentbouncer-threat-delta+jws", "kid": bnd_priv["kid"]},
        {
            "issuer": "https://control.agentbouncer.test",
            "sequence": "5",
            "generatedAt": iso_offset(0),
            "revokedKeyLocators": ["https://rogue.bot.test\0bot-rev-k1"],
            "sanctionedPrincipals": [],
            "revokedMandateIds": [],
        },
    )

    threat_reports: list[dict[str, Any]] = []
    telemetry_batches: list[dict[str, Any]] = []

    def cp_handler(req: httpx.Request) -> httpx.Response:
        if req.url.path.endswith("/policy-bundle"):
            return httpx.Response(304)
        if req.url.path.endswith("/threats/delta"):
            return httpx.Response(200, json={"ok": True, "signedDelta": signed_delta}, headers={"etag": '"td5"'})
        if req.url.path.endswith("/threats/report"):
            threat_reports.append(json.loads(req.content.decode("utf-8")))
            return httpx.Response(200, json={"ok": True, "signalId": "sig_1", "sanctionTriggered": True})
        if req.url.path.endswith("/telemetry/batch"):
            batch = json.loads(req.content.decode("utf-8"))
            telemetry_batches.append(batch)
            ev_cnt = sum(i["count"] for i in batch["items"])
            return httpx.Response(200, json={"ok": True, "acceptedItems": len(batch["items"]), "acceptedEvents": ev_cnt})
        return httpx.Response(404)

    async with httpx.AsyncClient(transport=httpx.MockTransport(cp_handler)) as http:
        async with await AgentBouncer.create(
            api_key="ab_test",
            project_id="proj_test_1",
            control_plane_url="https://control.agentbouncer.test",
            trusted_bundle_public_keys=bnd_pub,
            bootstrap_signed_bundle=signed_bundle,
            sync_mode="request",
            telemetry=True,
            telemetry_flush_interval_ms=60_000,
            http_client=http,
        ) as bouncer:
            signer = AgentBouncerSigner(private_jwk=bot_priv, signature_agent="https://rogue.bot.test")
            req1 = signer.sign(url="https://api.shop.test/v1/ping", method="GET")
            ver1 = await bouncer.verify(url=req1.url, method="GET", headers=req1.headers)
            assert ver1.allowed is True

            rep = await bouncer.report_threat_signal(
                category="prompt_injection",
                severity="critical",
                verification=ver1,
                reason="malicious_sql_payload",
            )
            assert rep["ok"] is True
            assert threat_reports[0]["targetSignatureAgent"] == "https://rogue.bot.test"
            assert threat_reports[0]["targetKeyId"] == "bot-rev-k1"

            await bouncer.refresh_threat_delta()
            req2 = signer.sign(url="https://api.shop.test/v1/ping", method="GET")
            ver2 = await bouncer.verify(url=req2.url, method="GET", headers=req2.headers)
            assert ver2.allowed is False
            assert ver2.reason == "key_revoked"

            await bouncer.flush_telemetry()
            assert len(telemetry_batches) == 1


async def test_passkey_step_up_commerce_flow_and_signed_audit_receipt_v2() -> None:
    bnd_priv, bnd_pub = generate_ed25519_jwk_pair("bnd-v13-3")
    mandate_priv, mandate_pub = generate_ed25519_jwk_pair("mandate-iss-k1")
    merch_priv, merch_pub = generate_es256_jwk_pair("merchant-rcpt-k1")

    bundle = build_test_bundle(
        projectId="proj_store_stepup",
        project={
            "id": "proj_store_stepup",
            "policyMode": "CUSTOM",
            "policyConfig": {
                "version": 2,
                "defaultEffect": "DENY",
                "rules": [
                    {
                        "id": "open-discovery",
                        "name": "Public discovery",
                        "effect": "ALLOW",
                        "actions": ["initialize", "tools/list", "mcp/sse", "mcp/session.delete"],
                        "tools": ["*"],
                        "credential": "public",
                    },
                    {
                        "id": "passkey-checkout",
                        "name": "Finalize checkout with Passkey",
                        "effect": "ALLOW",
                        "actions": ["tools/call"],
                        "tools": ["complete_checkout"],
                        "credential": "public",
                        "minPrincipalSybilResistance": "HIGH",
                        "requireIntentMandate": True,
                    },
                ],
            },
        },
        passportIssuers=[
            {
                "issuer": "https://control.agentbouncer.test",
                "schemes": ["agentbouncer_passport"],
                "algorithms": ["EdDSA"],
                "jwks": {"keys": [mandate_pub]},
                "keysValidUntil": iso_offset(3600),
            }
        ],
    )
    signed_bundle = sign_test_bundle(bundle, bnd_priv)

    step_up_state: dict[str, Any] = {"approved": False, "jcs_hash": None}

    def cp_handler(req: httpx.Request) -> httpx.Response:
        if req.url.path.endswith("/policy-bundle"):
            return httpx.Response(304)
        if req.url.path.endswith("/api/v1/step-up/create"):
            body = json.loads(req.content.decode("utf-8"))
            step_up_state["jcs_hash"] = body["jcsArgumentsSha256"]
            return httpx.Response(
                200,
                json={
                    "ok": True,
                    "stepUpCode": "stp_py_test_1",
                    "approvalUrl": "https://agentbouncer.io/approve/stp_py_test_1",
                    "expiresAt": iso_offset(600),
                    "expiresInSeconds": 600,
                },
            )
        if "/api/v1/step-up/stp_py_test_1/status" in req.url.path:
            if not step_up_state["approved"]:
                return httpx.Response(200, json={"ok": True, "status": "PENDING", "mandateJwt": None})
            mandate_jwt = mint_jwt(
                mandate_priv,
                {
                    "iss": "https://control.agentbouncer.test",
                    "jti": "mnd_py_001",
                    "aud": "shop.example.com",
                    "anchor_id": "anc_passkey_macbook_001",
                    "approval_method": "passkey_webauthn",
                    "constraints": {
                        "allowed_tools": ["complete_checkout"],
                        "jcs_args_sha256": step_up_state["jcs_hash"],
                        "max_amount_minor": "14900",
                        "currency": "USD",
                    },
                },
                alg="EdDSA",
                typ="agent-intent-mandate+jwt",
            )
            return httpx.Response(
                200,
                json={
                    "ok": True,
                    "status": "APPROVED",
                    "mandateJwt": mandate_jwt,
                    "mandateId": "mnd_py_001",
                    "principalAnchorId": "anc_passkey_macbook_001",
                },
            )
        return httpx.Response(404)

    captured_receipts: list[CommerceAuditReceipt] = []

    async def _create_checkout(args: dict[str, Any], ctx: Any) -> dict[str, Any]:
        return {"id": "chk_1", "status": "open"}

    async def _complete_checkout(args: dict[str, Any], ctx: Any) -> dict[str, Any]:
        captured_receipts.append(ctx.receipt)
        return {"id": args["id"], "status": "completed", "receiptId": ctx.receipt.receipt_id}

    router = create_commerce_mcp_router(
        create_checkout=_create_checkout,
        complete_checkout=_complete_checkout,
        merchant_origin="https://shop.example.com",
        receipt_signing_jwk=merch_priv,
    )

    async with httpx.AsyncClient(transport=httpx.MockTransport(cp_handler)) as cp_http:
        async with await AgentBouncer.create(
            api_key="ab_test",
            project_id="proj_store_stepup",
            control_plane_url="https://control.agentbouncer.test",
            trusted_bundle_public_keys=bnd_pub,
            bootstrap_signed_bundle=signed_bundle,
            sync_mode="request",
            public_origin="https://shop.example.com",
            receipt_signing_jwk=merch_priv,
            http_client=cp_http,
        ) as bouncer:
            app = AgentBouncerCommerceMiddleware(
                router.asgi_app,
                bouncer=bouncer,
                mcp_paths="/mcp",
                enable_passkey_step_up=True,
            )
            transport = httpx.ASGITransport(app=app)
            checkout_args = {"id": "chk_py_1", "sku": "sku_mech_kbd", "amount": 14900, "shippingCity": "Helsinki"}
            rpc_call = {
                "jsonrpc": "2.0",
                "id": 7,
                "method": "tools/call",
                "params": {"name": "complete_checkout", "arguments": checkout_args},
            }

            async with httpx.AsyncClient(transport=transport) as client:
                assert (await client.get("https://shop.example.com/mcp")).status_code == 405
                assert (await client.delete("https://shop.example.com/mcp")).status_code == 204

                r_pause = await client.post("https://shop.example.com/mcp", json=rpc_call)
                assert r_pause.status_code == 200
                assert r_pause.headers["x-agentbouncer-approval-url"] == "https://agentbouncer.io/approve/stp_py_test_1"
                sc = r_pause.json()["result"]["structuredContent"]
                assert sc["status"] == "step_up_approval_required"

                step_up_state["approved"] = True

                r_done = await client.post("https://shop.example.com/mcp", json=rpc_call)
                assert r_done.status_code == 200
                done_sc = r_done.json()["result"]["structuredContent"]
                assert done_sc["status"] == "completed"

                assert len(captured_receipts) == 1
                rcpt = captured_receipts[0]
                assert rcpt.v2 is not None
                assert rcpt.receipt_jws is not None
                assert rcpt.v2.principal["kind"] == "proof_of_human"
                assert rcpt.v2.principal["sybilResistance"] == "HIGH"
                assert rcpt.v2.principal["anchorId"] == "anc_passkey_macbook_001"

                offline_ok = verify_audit_receipt_offline(
                    receipt_jws=rcpt.receipt_jws,
                    public_jwk=merch_pub,
                    expected_arguments=checkout_args,
                )
                assert offline_ok["valid"] is True
                assert offline_ok["argumentsMatched"] is True

                offline_tampered = verify_audit_receipt_offline(
                    receipt_jws=rcpt.receipt_jws,
                    public_jwk=merch_pub,
                    expected_arguments={**checkout_args, "amount": 99900},
                )
                assert offline_tampered["valid"] is False
                assert offline_tampered["reason"] == "arguments_sha256_mismatch"