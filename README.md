# agentbouncer-sdk

Official Python server & client SDK for protecting **FastMCP**, **FastAPI**, and **Starlette** MCP servers—and signing outbound AI agent requests—with almost **zero per-request network latency**.

[![PyPI version](https://img.shields.io/pypi/v/agentbouncer-sdk.svg)](https://pypi.org/project/agentbouncer-sdk/)
[![CI](https://github.com/agentbouncer/agentbouncer-python/actions/workflows/ci.yml/badge.svg)](https://github.com/agentbouncer/agentbouncer-python/actions/workflows/ci.yml)
[![Python](https://img.shields.io/pypi/pyversions/agentbouncer-sdk.svg)](https://pypi.org/project/agentbouncer-sdk/)
[![License: MIT](https://img.shields.io/badge/License-MIT-neutral.svg)](./LICENSE)

- **Website & Control Plane:** [agentbouncer.io](https://agentbouncer.io)
- **Documentation:** [agentbouncer.io/en/docs](https://agentbouncer.io/en/docs)
- **TypeScript / Node.js SDK:** [`@agentbouncer/sdk` on npm](https://www.npmjs.com/package/@agentbouncer/sdk)

- **In-Process Verification (`< 0.5 ms`):** Syncs Ed25519-signed policy & key bundles (`agentbouncer-policy-bundle+jws`) in the background and evaluates every JSON-RPC call locally in memory.
- **Open Standards:** **RFC 9421** HTTP Message Signatures (`web-bot-auth`), **RFC 9530** `Content-Digest`, **OAuth 2.1 / RFC 9728** `WWW-Authenticate` step-up challenges, Portable Agent Passports, World AgentKit, Skyfire KYA, `x402`, and mTLS/SPIFFE.
- **SSE-Safe Pure ASGI Middleware:** Never buffers outgoing MCP SSE streams.

## Installation

```bash
pip install agentbouncer-sdk
```

## Quick Start: Protect a FastMCP or FastAPI Server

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

```python
import json, os
from contextlib import asynccontextmanager
from fastapi import FastAPI, Request
from agentbouncer_sdk import AgentBouncer, AgentBouncerMiddleware, FilePolicySnapshotStore, get_mcp_verification

STATE: dict[str, AgentBouncer] = {}

@asynccontextmanager
async def lifespan(app: FastAPI):
    STATE["bouncer"] = await AgentBouncer.create(
        project_id=os.environ["AGENTBOUNCER_PROJECT_ID"],
        api_key=os.environ["AGENTBOUNCER_API_KEY"],
        trusted_bundle_public_keys=json.loads(os.environ["AGENTBOUNCER_BUNDLE_KEYS"]),
        snapshot_store=FilePolicySnapshotStore("./.cache/policy-bundle.jws"),
        public_origin="https://mcp.example.com",
        telemetry=True,
    )
    yield
    await STATE["bouncer"].aclose()

app = FastAPI(lifespan=lifespan)

# Or pass a lazy proxy / initialize at startup before uvicorn.run()
```

## Signing Outbound Requests (`httpx` / Python MCP Client)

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

## Development & Testing

The repository includes an offline `pytest` suite covering V2 policy evaluation, Ed25519 JWS policy bundle verification & rollback protection, multi-algorithm RFC 9421 signing & verification (`Ed25519`, `ECDSA P-256/P-384`, `RSA-PSS` / `RS256`), RFC 9530 `Content-Digest`, OAuth 2.1 / Proof-of-Possession passports, pre-crypto DDoS rate limiting, and pure ASGI MCP single/batch guards.

```bash
pip install -e ".[dev]"
mypy src tests
pytest --cov=agentbouncer_sdk --cov-report=term-missing
```

## License

MIT © [AgentBouncer](https://agentbouncer.io)