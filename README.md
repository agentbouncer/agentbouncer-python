# agentbouncer-sdk (Python)

Official Python server & client SDK for protecting **FastMCP**, **FastAPI**, and **Starlette** MCP servers, **Google UCP** & **OpenAI/Stripe ACP** AI commerce storefronts, enforcing **1-Click Passkey (FIDO2 / WebAuthn) Step-Up**, and signing outbound AI agent requests.

[![PyPI version](https://img.shields.io/pypi/v/agentbouncer-sdk.svg)](https://pypi.org/project/agentbouncer-sdk/)
[![Python](https://img.shields.io/badge/python-%3E%3D3.10-blue.svg)](https://www.python.org)
[![License: MIT](https://img.shields.io/badge/License-MIT-neutral.svg)](./LICENSE)

- **Website & Control Plane:** [agentbouncer.io](https://agentbouncer.io)
- **Developer Documentation:** [agentbouncer.io/en/docs](https://agentbouncer.io/en/docs)
- **Official Remote MCP Server (31 tools):** `https://mcp.agentbouncer.io/mcp`
- **Node.js / TypeScript SDK:** [`@agentbouncer/sdk` on npm](https://www.npmjs.com/package/@agentbouncer/sdk)

---

## What's New in v1.3.0

- **O(1) Compiled Bundle Index:** Constant-time lookup (`CompiledBundleIndex`) with cached `cryptography` public-key verifiers across requests.
- **3-Layer Identity Model (`verification.identity_layers`):** Resolves `runner` x `principal` (`anc_...` + `SybilResistanceLevel`) x `intent_mandate` (`agent-intent-mandate+jwt` locked to RFC 8785 JCS arguments).
- **1-Click Passkey Step-Up (`enable_passkey_step_up=True`):** Pure ASGI interceptor in `AgentBouncerMiddleware` and `AgentBouncerCommerceMiddleware` that pauses high-risk `tools/call` operations, returns a FIDO2 / WebAuthn approval link (Touch ID / Face ID / Windows Hello / PIN), and completes the retried call automatically once approved.
- **Signed Audit Receipts v2 (`agentbouncer-receipt+jws`):** RFC 8785 JCS canonicalization (`canonicalize_jcs`), `create_audit_receipt_v2()`, `sign_audit_receipt_jws()`, and `verify_audit_receipt_offline()` for dispute and chargeback evidence.
- **Threat Delta Polling & Reporting:** 15-second background `agentbouncer-threat-delta+jws` polling for revoked keys, sanctioned principal anchors, and revoked mandates, plus `await bouncer.report_threat_signal()`.
- **Expanded Protocols & Client Helpers:** Stateless `cnf.jwk` portable passports, Visa TAP (`480s` + `nonce`), Mastercard Agent Pay, `await bouncer.flush_telemetry()`, and built-in `release_closed_stream` export for long-lived async `httpx` MCP clients.

---

## Installation

Requires **Python >= 3.10** (depends only on `cryptography` and `httpx`).

```bash
pip install --upgrade agentbouncer-sdk

# Optional: sync `requests` auth adapter
pip install "agentbouncer-sdk[requests]"
```

---

## Quick Start 1: Protect a FastMCP Server (+ Optional Passkey Step-Up)

```python
import json
import os
from contextlib import asynccontextmanager
from fastmcp import FastMCP
from starlette.middleware import Middleware
from agentbouncer_sdk import (
    AgentBouncer,
    AgentBouncerMiddleware,
    FilePolicySnapshotStore,
)

mcp = FastMCP("my-protected-mcp")

@mcp.tool()
def transfer_funds(amount: int, destination: str) -> str:
    return f"Transferred {amount} to {destination}"

@asynccontextmanager
async def lifespan(app):
    bouncer = await AgentBouncer.create(
        project_id=os.environ["AGENTBOUNCER_PROJECT_ID"],
        api_key=os.environ["AGENTBOUNCER_API_KEY"],
        trusted_bundle_public_keys=json.loads(os.environ["AGENTBOUNCER_BUNDLE_KEYS"]),
        snapshot_store=FilePolicySnapshotStore("./.cache/policy-bundle.jws"),
        public_origin="https://mcp.example.com",
        telemetry=True,
    )
    app.user_middleware.insert(
        0,
        Middleware(
            AgentBouncerMiddleware,
            bouncer=bouncer,
            mcp_paths="/mcp",
            enable_passkey_step_up=True,
        ),
    )
    app.middleware_stack = app.build_middleware_stack()
    yield
    await bouncer.aclose()

app = mcp.http_app(path="/mcp", lifespan=lifespan)
```

---

## Quick Start 2: AI Commerce Storefront (Google UCP, OpenAI ACP & Signed Receipts)

```python
import json
import os
from contextlib import asynccontextmanager
from fastapi import FastAPI
from agentbouncer_sdk import (
    AgentBouncer,
    AgentBouncerCommerceMiddleware,
    FilePolicySnapshotStore,
    build_acp_discovery_document,
    build_ucp_discovery_profile,
    create_commerce_mcp_router,
)

MERCHANT_JWK = json.loads(os.environ["MERCHANT_UCP_PRIVATE_JWK"])

router = create_commerce_mcp_router(
    search_catalog=lambda args, ctx: {"items": [{"sku": "kbd_1", "price": 14900}]},
    create_checkout=lambda args, ctx: {"id": "chk_1", "status": "open", "receiptId": ctx.receipt.receipt_id},
    complete_checkout=lambda args, ctx: {
        "id": args["id"],
        "status": "completed",
        "receiptId": ctx.receipt.receipt_id,
        "receiptJws": ctx.receipt.receipt_jws,
    },
    merchant_origin="https://shop.example.com",
    receipt_signing_jwk=MERCHANT_JWK,
)

@asynccontextmanager
async def lifespan(app: FastAPI):
    bouncer = await AgentBouncer.create(
        project_id=os.environ["AGENTBOUNCER_PROJECT_ID"],
        api_key=os.environ["AGENTBOUNCER_API_KEY"],
        trusted_bundle_public_keys=json.loads(os.environ["AGENTBOUNCER_BUNDLE_KEYS"]),
        snapshot_store=FilePolicySnapshotStore("./.cache/policy-bundle.jws"),
        public_origin="https://shop.example.com",
        receipt_signing_jwk=MERCHANT_JWK,
        acp_options={"enabled": True, "bearer_tokens": [os.environ["ACP_BEARER_TOKEN"]]},
        telemetry=True,
    )
    app.add_middleware(
        AgentBouncerCommerceMiddleware,
        bouncer=bouncer,
        mcp_paths="/mcp",
        enable_passkey_step_up=True,
        ucp_discovery_profile=build_ucp_discovery_profile(
            mcp_endpoint="https://shop.example.com/mcp",
            public_keys=[MERCHANT_JWK],
        ),
        acp_discovery_document=build_acp_discovery_document(mcp_endpoint="https://shop.example.com/mcp"),
        require_idempotency_on_mutations=True,
    )
    yield
    await bouncer.aclose()

app = FastAPI(lifespan=lifespan)
app.mount("/mcp", router.asgi_app)
```

---

## Signing Outbound Requests & Long-Lived Async MCP Clients

```python
import json
import os
import httpx
from agentbouncer_sdk import AgentBouncerSigner, release_closed_stream
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client

signer = AgentBouncerSigner(
    private_jwk=json.loads(os.environ["AGENT_PRIVATE_JWK"]),
    signature_agent="https://agent.example.com",
)

async with httpx.AsyncClient(
    auth=signer.httpx_auth(),
    event_hooks={"response": [release_closed_stream]},
) as http:
    async with streamable_http_client("https://mcp.example.com/mcp", http_client=http) as (rx, tx, _):
        async with ClientSession(rx, tx) as session:
            await session.initialize()
            tools = await session.list_tools()
```

`release_closed_stream` is an opt-in `httpx` response hook (available directly from `agentbouncer_sdk` as well as [`examples/mcp_response.py`](examples/mcp_response.py)) that breaks the HTTPX `Response <-> BoundAsyncStream` reference cycle immediately when a streamed response closes.

---

## Development & Testing

```bash
python -m pip install -e ".[dev]"
python -m pytest -q
python -m mypy src tests examples
```

## License

MIT © [AgentBouncer](https://agentbouncer.io)