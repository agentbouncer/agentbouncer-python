# src/agentbouncer_sdk/telemetry.py
from __future__ import annotations

import asyncio
import hashlib
import json
import uuid
from datetime import datetime, timezone
from typing import Any

import httpx

from .types import VerificationResult


def _trunc(val: Any, max_len: int) -> str | None:
    return val[:max_len] if isinstance(val, str) else None


class TelemetryBuffer:
    def __init__(
        self,
        *,
        api_key: str,
        telemetry_url: str,
        sdk_version: str,
        flush_interval_ms: int = 5000,
        max_entries: int = 500,
        http_client: httpx.AsyncClient | None = None,
    ) -> None:
        self._api_key = api_key
        self._url = telemetry_url
        self._sdk_version = sdk_version
        self._flush_sec = max(0.5, flush_interval_ms / 1000.0)
        self._max_entries = min(500, max(1, max_entries))
        self._external_client = http_client is not None
        self._http = http_client or httpx.AsyncClient(follow_redirects=False, timeout=10.0)
        self._instance_id = str(uuid.uuid4())
        self._aggregates: dict[str, dict[str, Any]] = {}
        self._pending: dict[str, Any] | None = None
        self._task: asyncio.Task[None] | None = None
        self._flush_lock = asyncio.Lock()
        self._closed = False
        self.dropped_events = 0

    def start(self) -> None:
        if self._task is None:
            self._closed = False
            self._task = asyncio.create_task(self._loop())

    async def _loop(self) -> None:
        while not self._closed:
            await asyncio.sleep(self._flush_sec)
            if self._closed:
                break
            try:
                await self.flush()
            except Exception:
                pass

    def record(self, result: VerificationResult) -> None:
        if self._closed:
            return
        policy = result.policy or {}
        agent = result.agent or {}
        prov = result.provider or {}
        req = result.request or {}
        pk = agent.get("projectKey") or {}

        dims = {
            "verified": result.verified,
            "allowed": result.allowed,
            "reason": _trunc(result.reason or policy.get("wouldBlockReason"), 80),
            "signerType": _trunc(agent.get("type"), 40),
            "providerId": _trunc(prov.get("id"), 191),
            "providerSlug": _trunc(prov.get("slug"), 120),
            "projectKeyId": _trunc(pk.get("id"), 191),
            "action": _trunc(req.get("action"), 120),
            "tool": _trunc(req.get("tool"), 120),
            "policyMode": _trunc(policy.get("mode"), 40),
            "riskLevel": None,
        }

        now = datetime.now(timezone.utc)
        ts = now.strftime("%Y-%m-%dT%H:%M:%S.") + f"{now.microsecond // 1000:03d}Z"
        bucket_iso = now.strftime("%Y-%m-%dT%H:00:00.000Z")
        fp_src = json.dumps({"bucketStart": bucket_iso, **dims}, separators=(",", ":")).encode("utf-8")
        fp = hashlib.sha256(fp_src).hexdigest()

        existing = self._aggregates.get(fp)
        if existing:
            if existing["count"] >= 1_000_000:
                self.dropped_events += 1
                return
            existing["count"] += 1
            if ts > existing["endedAt"]:
                existing["endedAt"] = ts
            return

        if len(self._aggregates) >= self._max_entries:
            self.dropped_events += 1
            return

        has_passports = len(result.passports) > 0
        il = result.identity_layers
        include_sample = (not result.allowed) or (not result.verified) or has_passports or (il is not None)
        item: dict[str, Any] = {
            "fingerprint": fp,
            "startedAt": ts,
            "endedAt": ts,
            "count": 1,
            **dims,
        }
        if include_sample:
            sample: dict[str, Any] = {
                "checks": result.checks,
                "detail": _trunc(result.detail, 500),
                "expectedTag": result.expected_tag,
                "tag": result.tag,
            }
            if result.unverified_signature:
                us = result.unverified_signature
                sample["unverifiedSignature"] = {
                    "signatureAgent": _trunc(us.get("signatureAgent"), 300),
                    "keyid": _trunc(us.get("keyid"), 191),
                    "tag": _trunc(us.get("tag"), 80),
                    "reason": _trunc(us.get("reason"), 80),
                }
            if has_passports:
                sample["passports"] = [
                    {
                        "scheme": p.scheme,
                        "status": p.status,
                        "source": p.source,
                        "issuer": _trunc(p.issuer, 160),
                        "subject": _trunc(p.subject, 160),
                    }
                    for p in result.passports[:10]
                ]
            if il is not None:
                sample["identityLayers"] = il.to_dict()
            item["sample"] = sample

        self._aggregates[fp] = item

    async def flush(self) -> None:
        async with self._flush_lock:
            if self._pending is None:
                if not self._aggregates:
                    return
                items = list(self._aggregates.values())
                self._aggregates = {}
                self._pending = {
                    "body": json.dumps(
                        {
                            "batchId": str(uuid.uuid4()),
                            "sdkInstanceId": self._instance_id,
                            "sdkVersion": self._sdk_version,
                            "items": items,
                        }
                    ),
                    "itemCount": len(items),
                    "eventCount": sum(i["count"] for i in items),
                }

            pending = self._pending
            res = await self._http.post(
                self._url,
                content=pending["body"].encode("utf-8"),
                headers={
                    "content-type": "application/json",
                    "accept": "application/json",
                    "authorization": f"Bearer {self._api_key}",
                    "user-agent": f"agentbouncer-sdk-python/{self._sdk_version}",
                },
            )
            ack = None
            if res.status_code == 200 and res.headers.get("content-type", "").startswith("application/json"):
                try:
                    ack = res.json()
                except ValueError:
                    pass
            ok = (
                res.status_code == 200
                and isinstance(ack, dict)
                and ack.get("ok") is True
                and (
                    ack.get("duplicate") is True
                    or (ack.get("acceptedItems") == pending["itemCount"] and ack.get("acceptedEvents") == pending["eventCount"])
                )
            )
            if not ok:
                if 400 <= res.status_code < 500 and res.status_code not in (408, 429):
                    self.dropped_events += pending["eventCount"]
                    self._pending = None
                raise RuntimeError(f"telemetry_delivery_failed:{res.status_code}")
            self._pending = None

    async def flush_buffered(self) -> None:
        for _ in range(2):
            if self._pending is None and not self._aggregates:
                return
            await self.flush()

    async def aclose(self) -> None:
        self._closed = True
        if self._task is not None:
            self._task.cancel()
            try:
                await self._task
            except (asyncio.CancelledError, Exception):
                pass
            self._task = None
        for _ in range(2):
            if not self._pending and not self._aggregates:
                break
            try:
                await self.flush()
            except Exception:
                break
        if not self._external_client:
            await self._http.aclose()