# src/agentbouncer_sdk/stores.py
from __future__ import annotations

import ipaddress
import math
import os
import time
import uuid
from dataclasses import dataclass
from pathlib import Path
from typing import Mapping, Protocol

MAX_SNAPSHOT_BYTES = 32 * 1024 * 1024


class PolicySnapshotStore(Protocol):
    async def load(self) -> str | None: ...
    async def save(self, signed_bundle: str) -> None: ...


class MemoryPolicySnapshotStore:
    def __init__(self) -> None:
        self._signed_bundle: str | None = None

    async def load(self) -> str | None:
        return self._signed_bundle

    async def save(self, signed_bundle: str) -> None:
        self._signed_bundle = signed_bundle


class FilePolicySnapshotStore:
    def __init__(self, file_path: str | Path) -> None:
        self._path = Path(file_path)

    async def load(self) -> str | None:
        if not self._path.exists():
            return None
        if not self._path.is_file():
            raise RuntimeError("invalid_snapshot_file")
        data = self._path.read_bytes()
        if len(data) > MAX_SNAPSHOT_BYTES:
            raise RuntimeError("snapshot_too_large")
        return data.decode("utf-8")

    async def save(self, signed_bundle: str) -> None:
        encoded = signed_bundle.encode("utf-8")
        if len(encoded) > MAX_SNAPSHOT_BYTES:
            raise RuntimeError("snapshot_too_large")
        self._path.parent.mkdir(parents=True, exist_ok=True, mode=0o700)
        tmp_path = self._path.with_name(f"{self._path.name}.{uuid.uuid4()}.tmp")
        fd = os.open(tmp_path, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600)
        try:
            with os.fdopen(fd, "wb") as f:
                f.write(encoded)
                f.flush()
                os.fsync(f.fileno())
            os.replace(tmp_path, self._path)
        finally:
            if tmp_path.exists():
                try:
                    tmp_path.unlink()
                except OSError:
                    pass


class ReplayStore(Protocol):
    async def consume(self, digest: str, expires_at_ms: int) -> bool: ...


class MemoryReplayStore:
    def __init__(self, max_entries: int = 100_000) -> None:
        self._max_entries = max_entries
        self._values: dict[str, int] = {}
        self._ops = 0

    async def consume(self, digest: str, expires_at_ms: int) -> bool:
        now_ms = int(time.time() * 1000)
        if expires_at_ms <= now_ms:
            return False

        existing = self._values.get(digest)
        if existing is not None and existing > now_ms:
            return False

        self._ops += 1
        if self._ops >= 500 or len(self._values) >= self._max_entries:
            self._ops = 0
            self._values = {k: v for k, v in self._values.items() if v > now_ms}

        if len(self._values) >= self._max_entries and digest not in self._values:
            return False

        self._values[digest] = expires_at_ms
        return True


@dataclass(frozen=True)
class RateLimitDecision:
    allowed: bool
    limit: int
    remaining: int
    retry_after_seconds: int


class RateLimitStore(Protocol):
    async def consume(self, key: str, limit: int, window_ms: int) -> RateLimitDecision: ...


class MemoryRateLimitStore:
    def __init__(self, max_keys: int = 50_000) -> None:
        self._max_keys = max_keys
        self._buckets: dict[str, list[int]] = {}  # [count, reset_at_ms]

    async def consume(self, key: str, limit: int, window_ms: int) -> RateLimitDecision:
        now_ms = int(time.time() * 1000)
        bucket = self._buckets.get(key)
        if bucket is None or bucket[1] <= now_ms:
            if len(self._buckets) >= self._max_keys:
                self._buckets = {k: v for k, v in self._buckets.items() if v[1] > now_ms}
                while len(self._buckets) >= self._max_keys:
                    self._buckets.pop(next(iter(self._buckets)))
            self._buckets[key] = [1, now_ms + window_ms]
            return RateLimitDecision(True, limit, max(0, limit - 1), max(1, math.ceil(window_ms / 1000)))

        if bucket[0] >= limit:
            return RateLimitDecision(False, limit, 0, max(1, math.ceil((bucket[1] - now_ms) / 1000)))

        bucket[0] += 1
        return RateLimitDecision(
            True, limit, max(0, limit - bucket[0]), max(1, math.ceil((bucket[1] - now_ms) / 1000))
        )


def _normalize_valid_ip(raw: str | None) -> str | None:
    if not raw:
        return None
    cand = raw.strip()
    if not cand or len(cand) > 128:
        return None
    if cand.startswith("[") and "]" in cand:
        cand = cand[1 : cand.index("]")]
    elif "." in cand and cand.count(":") == 1:
        cand = cand.split(":", 1)[0]
    if cand.lower().startswith("::ffff:"):
        v4_cand = cand[7:]
        try:
            ip = ipaddress.ip_address(v4_cand)
            if ip.version == 4:
                return str(ip)
        except ValueError:
            pass
    try:
        return str(ipaddress.ip_address(cand)).lower()
    except ValueError:
        return None


def extract_client_ip(
    headers: Mapping[str, str],
    custom_ip_header: str | None = None,
    trust_standard_proxy_headers: bool = False,
) -> str | None:
    lower = {k.lower(): v for k, v in headers.items()}
    if custom_ip_header:
        val = lower.get(custom_ip_header.lower())
        return _normalize_valid_ip(val.split(",")[0] if val else None)
    if not trust_standard_proxy_headers:
        return None
    xff = lower.get("x-forwarded-for")
    if xff:
        parts = xff.split(",")
        from_right = _normalize_valid_ip(parts[-1])
        if from_right:
            return from_right
    return _normalize_valid_ip(lower.get("x-real-ip"))
