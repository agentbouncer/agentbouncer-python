from __future__ import annotations


class AgentBouncerError(Exception):
    """Base error raised by the AgentBouncer Python SDK."""

    def __init__(
        self,
        message: str,
        *,
        code: str,
        status: int | None = None,
        cause: BaseException | None = None,
    ) -> None:
        super().__init__(message)
        self.code = code
        self.status = status
        if cause is not None:
            self.__cause__ = cause