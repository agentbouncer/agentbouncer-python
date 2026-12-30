# agentbouncer-sdk

Official Python server & client SDK for protecting **FastMCP**, **FastAPI**, and **Starlette** MCP servers, powering **Google UCP** & **OpenAI/Stripe ACP** AI commerce storefronts, and signing outbound AI agent requests—with almost **zero per-request network latency**.

[![PyPI version](https://img.shields.io/pypi/v/agentbouncer-sdk.svg)](https://pypi.org/project/agentbouncer-sdk/)
[![CI](https://github.com/agentbouncer/agentbouncer-python/actions/workflows/ci.yml/badge.svg)](https://github.com/agentbouncer/agentbouncer-python/actions/workflows/ci.yml)
[![Python](https://img.shields.io/pypi/pyversions/agentbouncer-sdk.svg)](https://pypi.org/project/agentbouncer-sdk/)
[![License: MIT](https://img.shields.io/badge/License-MIT-neutral.svg)](./LICENSE)

- **Website & Control Plane:** [agentbouncer.io](https://agentbouncer.io)
- **Live MCP & UCP Readiness Scanner:** [agentbouncer.io/en/scan](https://agentbouncer.io/en/scan)
- **Documentation:** [agentbouncer.io/en/docs](https://agentbouncer.io/en/docs)
- **TypeScript / Node.js SDK:** [`@agentbouncer/sdk` on npm](https://www.npmjs.com/package/@agentbouncer/sdk)

---

## Highlights

- **In-Process Verification (`< 0.5 ms`):** Syncs Ed25519-signed policy & key bundles (`agentbouncer-policy-bundle+jws`, 2,200+ active bot & platform keys) in the background and evaluates every JSON-RPC call locally in memory—request payloads, customer carts, and OAuth tokens never leave your server.
- **Open Standards & Multi-Algorithm RFC 9421:** HTTP Message Signatures (`Ed25519`, `ES256` / ECDSA P-256, `P-384`, `RSA-PSS` / `RS256`), multi-signature dictionaries (`sig1` + `sig-ucp`), **RFC 9530** `Content-Digest`, **OAuth 2.1 / RFC 9728** `WWW-Authenticate` step-up challenges, Portable Agent Passports, **World AgentKit v0.2+** & **World Agent Pass** (`auth.world.org`), Skyfire KYA, `x402`, and mTLS/SPIFFE.
- **AI Commerce Gateway (`Google UCP` & `OpenAI/Stripe ACP`):** Plug-and-play support for **Google Universal Commerce Protocol (`2026-08-25` & MCP Transport Beta)** (`sig-ucp`, `UCP-Agent`, `/.well-known/ucp`, `result.structuredContent` auto-hydration) and **Agentic Commerce Protocol (`ACP 2026-04-17`)** (`/.well-known/acp.json`), shared 24-hour `Idempotency-Key` deduplication (`409 Conflict`), outbound order webhook signers, and chargeback-proof `ab_rcpt_...` audit receipts.
- **SSE-Safe Pure ASGI Middleware & CIS Hardening:** Never buffers outgoing MCP SSE streams and automatically sets `Cache-Control: private, no-store` when omitted (CIS MCP Server Benchmark 10.1).

## Installation

```bash
pip install agentbouncer-sdk
```

*(Optional `requests` auth adapter: `pip install "agentbouncer-sdk[requests]"`)*

---

## Quick Start 1: Protect a FastMCP or FastAPI Server

### With FastMCP

```python
import json, os
from contextlib import asynccontextmanager
from fastmcp import FastMCP
from starlette.middleware import Middleware
from agentbouncer_sdk import AgentBouncer, AgentBouncerMiddleware, FilePolicySnapshotStore

mcp = FastMCP("my-protected-mcp")

@mcp.tool()
def search_docs(query: str) -> str:
    return f"Results for {query}"

bouncer: AgentBouncer | None = None

@asynccontextmanager
async def lifespan(app):
    global bouncer
    bouncer = await AgentBouncer.create(
        project_id=os.environ["AGENTBOUNCER_PROJECT_ID"],
        api_key=os.environ["AGENTBOUNCER_API_KEY"],
        trusted_bundle_public_keys=json.loads(os.environ["AGENTBOUNCER_BUNDLE_KEYS"]),
        snapshot_store=FilePolicySnapshotStore("./.cache/policy-bundle.jws"),
        public_origin="https://mcp.example.com",
        telemetry=True,
    )
    app.user_middleware.insert(0, Middleware(AgentBouncerMiddleware, bouncer=bouncer, mcp_paths="/mcp"))
    app.middleware_stack = app.build_middleware_stack()
    yield
    await bouncer.aclose()

app = mcp.http_app(path="/mcp", lifespan=lifespan)
```

### With FastAPI / Starlette

If your FastAPI or Starlette app already serves MCP at `/mcp`, register
`AgentBouncerMiddleware` before the server starts. Creating the client alone
doesn't apply the policy to incoming requests.

This example uses Uvicorn. Save it as `serve.py`, adjust the import and public
origin for your app, and run `python serve.py` so the middleware is installed.

```python
import asyncio
import json
import os

import uvicorn
from agentbouncer_sdk import AgentBouncer, AgentBouncerMiddleware, FilePolicySnapshotStore
from my_server import app

async def main():
    async with await AgentBouncer.create(
        project_id=os.environ["AGENTBOUNCER_PROJECT_ID"],
        api_key=os.environ["AGENTBOUNCER_API_KEY"],
        trusted_bundle_public_keys=json.loads(os.environ["AGENTBOUNCER_BUNDLE_KEYS"]),
        snapshot_store=FilePolicySnapshotStore("./.cache/policy-bundle.jws"),
        public_origin="https://mcp.example.com",
        telemetry=True,
    ) as bouncer:
        app.add_middleware(AgentBouncerMiddleware, bouncer=bouncer, mcp_paths="/mcp")
        await uvicorn.Server(uvicorn.Config(app)).serve()

if __name__ == "__main__":
    asyncio.run(main())
```

If your MCP route uses a different path, update `mcp_paths` to match it.

---

## Quick Start 2: AI Commerce Storefront (Google UCP & OpenAI/Stripe ACP)

Accept direct orders from **Google Search AI Mode / Gemini (`UCP`)** and **ChatGPT / Stripe (`ACP`)** with automatic `/.well-known/ucp` & `/.well-known/acp.json` discovery, 24-hour `Idempotency-Key` protection, automatic `result.structuredContent` hydration, and `ab_rcpt_...` chargeback audit receipts:

```python
import json, os
from contextlib import asynccontextmanager
from fastapi import FastAPI
from agentbouncer_sdk import (
    AgentBouncer,
    AgentBouncerCommerceMiddleware,
    FilePolicySnapshotStore,
    build_acp_discovery_document,
    build_ucp_discovery_profile,
    create_commerce_mcp_router,
    sign_acp_order_webhook,
    sign_ucp_order_webhook,
)

# Generate once via `generate_es256_jwk_pair()` or in the AgentBouncer Console (`AI Commerce` tab)
MERCHANT_UCP_JWK = json.loads(os.environ["MERCHANT_UCP_PRIVATE_JWK"])

async def search_catalog(args: dict, ctx) -> dict:
    return {"items": [{"id": "sku_1", "title": "Trail Shoes", "price": 12900, "currency": "USD"}]}

async def create_checkout(args: dict, ctx) -> dict:
    return {"id": "chk_1001", "status": "ready_for_complete", "line_items": args.get("line_items", [])}

async def complete_checkout(args: dict, ctx) -> dict:
    # Store `ctx.receipt.to_dict()` (ab_rcpt_...) alongside the order to dispute AI chargebacks
    receipt = ctx.receipt.to_dict()
    return {"id": args["id"], "status": "completed", "order": {"id": "ord_501", "receiptId": receipt["receiptId"]}}

commerce_router = create_commerce_mcp_router(
    search_catalog=search_catalog,
    create_checkout=create_checkout,
    complete_checkout=complete_checkout,
)

@asynccontextmanager
async def lifespan(app: FastAPI):
    bouncer = await AgentBouncer.create(
        project_id=os.environ["AGENTBOUNCER_PROJECT_ID"],
        api_key=os.environ["AGENTBOUNCER_API_KEY"],
        trusted_bundle_public_keys=json.loads(os.environ["AGENTBOUNCER_BUNDLE_KEYS"]),
        snapshot_store=FilePolicySnapshotStore("./.cache/policy-bundle.jws"),
        public_origin="https://shop.example.com",
        acp_options={"enabled": True, "bearer_tokens": [os.environ["ACP_BEARER_TOKEN"]]},
        telemetry=True,
    )
    app.add_middleware(
        AgentBouncerCommerceMiddleware,
        bouncer=bouncer,
        mcp_paths="/mcp",
        ucp_discovery_profile=build_ucp_discovery_profile(
            mcp_endpoint="https://shop.example.com/mcp",
            public_keys=[MERCHANT_UCP_JWK],
        ),
        acp_discovery_document=build_acp_discovery_document(
            mcp_endpoint="https://shop.example.com/mcp",
            supported_currencies=["USD", "EUR"],
        ),
        require_idempotency_on_mutations=True,
    )
    yield
    await bouncer.aclose()

app = FastAPI(lifespan=lifespan)
app.mount("/mcp", commerce_router.asgi_app)
```

### Signing Outbound Order Lifecycle Webhooks (UCP & ACP)

```python
import httpx
from agentbouncer_sdk import sign_acp_order_webhook, sign_ucp_order_webhook

# 1. Google UCP Order Webhook (RFC 9421 ES256 + Content-Digest + UCP-Agent)
ucp_signed = sign_ucp_order_webhook(
    url="https://shoppingdataintegration.googleapis.com/v1/orders/webhooks",
    merchant_profile_url="https://shop.example.com/.well-known/ucp",
    private_jwk=MERCHANT_UCP_JWK,
    payload={"event_type": "order.shipped", "order": {"id": "ord_501", "status": "shipped"}},
)

# 2. OpenAI / Stripe ACP Order Webhook (HMAC-SHA256 `Merchant-Signature: t=...,v1=...`)
acp_signed = sign_acp_order_webhook(
    url="https://platform.example.com/acp/webhooks/orders",
    webhook_secret=os.environ["ACP_WEBHOOK_SECRET"],
    payload={"type": "order_update", "data": {"id": "ord_501", "status": "fulfilled"}},
)

async with httpx.AsyncClient() as client:
    await client.post(ucp_signed.url, content=ucp_signed.body, headers=ucp_signed.headers)
```

---

## Signing Outbound Requests (`httpx` / `requests` / Python MCP Client)

```python
import httpx
from agentbouncer_sdk import AgentBouncerSigner

signer = AgentBouncerSigner(
    private_jwk=PRIVATE_JWK,
    signature_agent="https://agent.example.com",
)

async with httpx.AsyncClient(auth=signer.httpx_auth()) as client:
    res = await client.post("https://mcp.example.com/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "ping"})
```

### Long-lived async MCP clients

On Windows with CPython 3.14 and HTTPX 0.29.0, a closed tool response
can remain reachable through its bound stream until cyclic collection.
For clients that create many short-lived SSE connections, each cycle can
also retain a transport receive buffer. If you observe this pattern, the
[optional response hook](examples/mcp_response.py) releases the bound
stream when the response closes. It preserves HTTPX's normal stream
close and elapsed-time handling.

Use the hook with the signer above and pass the same client to the MCP
transport. The hook lives in this checkout's examples directory.
Run from the repository root with the Python MCP client installed.

```python
from examples.mcp_response import release_closed_stream
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client

async with httpx.AsyncClient(
    auth=signer.httpx_auth(),
    event_hooks={"response": [release_closed_stream]},
) as http:
    async with streamable_http_client(url, http_client=http) as (rx, tx, _):
        async with ClientSession(rx, tx) as session:
            await session.initialize()
            tools = await session.list_tools()
```

To check response lifetime locally, install the SDK with its development
extras plus FastMCP, MCP and Uvicorn. Run
`python -m pytest -q tests/test_mcp_response.py` on CPython. The test
uses a local FastMCP server and checks weak references after shutdown
with automatic cyclic collection temporarily paused.

## Development & Testing

The repository includes an offline `pytest` suite covering V2 policy evaluation, Ed25519 JWS policy bundle verification & rollback protection, multi-algorithm RFC 9421 signing & verification (`Ed25519`, `ECDSA P-256/P-384`, `RSA-PSS` / `RS256`), Google UCP (`sig-ucp`), OpenAI/Stripe ACP (`2026-04-17`), 24h idempotency, World AgentKit / World Agent Pass, RFC 9530 `Content-Digest`, OAuth 2.1 / PoP passports, pre-crypto DDoS rate limiting, and pure ASGI MCP single/batch guards.

```bash
pip install -e ".[dev]"
mypy src tests
pytest --cov=agentbouncer_sdk --cov-report=term-missing
```

## License

MIT © [AgentBouncer](https://agentbouncer.io)