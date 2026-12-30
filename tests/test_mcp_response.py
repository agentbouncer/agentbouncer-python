"""Optional integration regression using real FastMCP over loopback HTTP."""
import asyncio
import gc
import json
import secrets
import sys
import socket
import weakref
from contextlib import asynccontextmanager

import httpx
import pytest

from agentbouncer_sdk import AgentBouncerSigner, generate_ed25519_jwk_pair
from examples.mcp_response import release_closed_stream

pytest.importorskip("fastmcp")
pytest.importorskip("uvicorn")
import uvicorn
from fastmcp import FastMCP
from mcp import ClientSession
from mcp.client.streamable_http import streamable_http_client


@asynccontextmanager
async def endpoint(use_json: bool):
    app = FastMCP("retention")

    @app.tool
    async def total(amounts: list[int]) -> str:
        return str(sum(amounts))

    server = uvicorn.Server(uvicorn.Config(
        app.http_app(path="/mcp", json_response=use_json), log_level="error"
    ))
    with socket.socket() as sock:
        sock.bind(("127.0.0.1", 0))
        task = asyncio.create_task(server.serve(sockets=[sock]))
        try:
            while not server.started:
                if task.done():
                    await task
                    raise RuntimeError("Server exited before startup")
                await asyncio.sleep(0.01)
            yield f"http://127.0.0.1:{sock.getsockname()[1]}/mcp"
        finally:
            server.should_exit = True
            await task


async def invoke(url: str, mime: str, refs: list[weakref.ReferenceType[httpx.Response]]) -> None:
    key, _ = generate_ed25519_jwk_pair()
    signer = AgentBouncerSigner(private_jwk=key, signature_agent="https://agent.example.com")

    async def observe(response: httpx.Response) -> None:
        req = response.request
        if req.method == "POST" and json.loads(req.content).get("method") == "tools/call":
            assert req.headers["signature"]
            assert response.headers["content-type"].split(";")[0] == mime
            refs.append(weakref.ref(response))

    hooks = {"response": [release_closed_stream, observe]}
    async with httpx.AsyncClient(auth=signer.httpx_auth(), event_hooks=hooks, trust_env=False) as http:
        async with streamable_http_client(url, http_client=http) as (rx, tx, _):
            async with ClientSession(rx, tx) as session:
                await session.initialize()
                for _ in range(8):
                    amounts = [secrets.randbelow(10000) for _ in range(10)]
                    result = await session.call_tool("total", {"amounts": amounts})
                    assert not result.isError
                    assert getattr(result.content[0], "text") == str(sum(amounts))


@pytest.mark.skipif(sys.implementation.name != "cpython", reason="Checks reference counting")
@pytest.mark.parametrize("mime", ["application/json", "text/event-stream"])
async def test_closed_tool_responses_released(mime: str) -> None:
    refs: list[weakref.ReferenceType[httpx.Response]] = []
    async with endpoint(mime == "application/json") as url:
        # Inspect weak references before cyclic collection can mask a retained response.
        enabled = gc.isenabled()
        gc.disable()
        try:
            await asyncio.wait_for(invoke(url, mime, refs), timeout=30)
            await asyncio.sleep(0)
            assert len(refs) == 8
            assert all(ref() is None for ref in refs)
        finally:
            if enabled:
                gc.enable()
