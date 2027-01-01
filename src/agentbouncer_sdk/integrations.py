# src/agentbouncer_sdk/integrations.py
from __future__ import annotations

from collections.abc import AsyncIterator
from typing import TYPE_CHECKING, Any, Generator

import httpx

from .signer import AgentBouncerSigner

if TYPE_CHECKING:
    import requests

AgentBouncerHttpxAuth = Any
AgentBouncerRequestsAuth = Any


class ReleaseOnClose(httpx.AsyncByteStream):
    def __init__(self, stream: httpx.AsyncByteStream) -> None:
        self._stream: httpx.AsyncByteStream | None = stream

    def __aiter__(self) -> AsyncIterator[bytes]:
        if self._stream is None:
            raise httpx.StreamClosed()
        return self._stream.__aiter__()

    async def aclose(self) -> None:
        stream, self._stream = self._stream, None
        if stream is not None:
            await stream.aclose()


async def release_closed_stream(response: httpx.Response) -> None:
    stream = response.stream
    if (
        not response.is_closed
        and isinstance(stream, httpx.AsyncByteStream)
        and not isinstance(stream, ReleaseOnClose)
    ):
        response.stream = ReleaseOnClose(stream)


def create_httpx_auth(signer: AgentBouncerSigner, *, access_token: str | None = None) -> AgentBouncerHttpxAuth:
    class _HttpxAuth(httpx.Auth):
        requires_request_body = True

        def auth_flow(self, request: httpx.Request) -> Generator[httpx.Request, httpx.Response, None]:
            raw_body = request.content if request.content else None
            existing_headers = {k: v for k, v in request.headers.items()}

            signed = signer.sign(
                url=str(request.url),
                method=request.method,
                headers=existing_headers,
                body=raw_body,
                access_token=access_token,
            )

            for name in ("Signature-Agent", "Content-Digest", "Content-Type", "Authorization", "Signature-Input", "Signature"):
                for k, v in signed.headers.items():
                    if k.lower() == name.lower():
                        request.headers[k] = v

            yield request

    return _HttpxAuth()


def create_requests_auth(signer: AgentBouncerSigner, *, access_token: str | None = None) -> AgentBouncerRequestsAuth:
    try:
        from requests.auth import AuthBase
    except ImportError as exc:
        raise ImportError(
            'requests is required for requests_auth(). Install it with: pip install "agentbouncer-sdk[requests]"'
        ) from exc

    class _RequestsAuth(AuthBase):
        def __call__(self, r: requests.PreparedRequest) -> requests.PreparedRequest:
            if not r.url or not r.method:
                return r

            raw_body: str | bytes | None = None
            if r.body is not None:
                if isinstance(r.body, (str, bytes, bytearray, memoryview)):
                    raw_body = bytes(r.body) if not isinstance(r.body, str) else r.body
                else:
                    raise TypeError("Streaming generator bodies are not supported for Content-Digest signing.")

            signed = signer.sign(
                url=r.url,
                method=r.method,
                headers=dict(r.headers),
                body=raw_body,
                access_token=access_token,
            )

            for name in ("Signature-Agent", "Content-Digest", "Content-Type", "Authorization", "Signature-Input", "Signature"):
                for k, v in signed.headers.items():
                    if k.lower() == name.lower():
                        r.headers[k] = v

            return r

    return _RequestsAuth()