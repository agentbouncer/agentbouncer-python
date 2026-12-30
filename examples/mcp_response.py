"""Opt-in HTTPX response cleanup for long-lived async MCP clients."""

from collections.abc import AsyncIterator

import httpx


class ReleaseOnClose(httpx.AsyncByteStream):
    """Keep the original HTTPX stream only while the response is open."""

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
    """Break the HTTPX response/stream cycle when the caller closes the response."""
    stream = response.stream
    if not response.is_closed and isinstance(stream, httpx.AsyncByteStream) and not isinstance(stream, ReleaseOnClose):
        response.stream = ReleaseOnClose(stream)
