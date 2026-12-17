# src/agentbouncer_sdk/errors.py
from __future__ import annotations

from typing import TYPE_CHECKING

if TYPE_CHECKING:
    from .types import VerificationResult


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


class AgentBouncerDeniedError(AgentBouncerError):
    """Raised by bouncer.require() when verification.allowed is False."""

    def __init__(self, verification: VerificationResult) -> None:
        msg = verification.detail or verification.reason or "AgentBouncer rejected the request."
        super().__init__(msg, code=verification.reason or "access_denied")
        self.verification = verification