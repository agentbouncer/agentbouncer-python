# src/agentbouncer_sdk/bundle_manager.py
from __future__ import annotations

import asyncio
import hashlib
import json
import random
import time
from typing import Any, Callable, Mapping

import httpx

from .contracts import parse_policy_bundle, validate_public_jwk
from .jwk_crypto import parse_iso_ms, verify_compact_jws_with_jwks
from .stores import MAX_SNAPSHOT_BYTES, PolicySnapshotStore


def normalize_trusted_bundle_keys(raw: Any) -> dict[str, dict[str, Any]]:
    if not isinstance(raw, Mapping):
        raise ValueError("invalid_trusted_bundle_public_keys_format: expected a { [kid]: publicJwk } map")
    if "kty" in raw and isinstance(raw.get("kty"), str):
        raw_kid = raw.get("kid")
        if isinstance(raw_kid, str) and raw_kid.strip():
            return {raw_kid.strip(): dict(raw)}
        raise ValueError("invalid_trusted_bundle_public_keys_format: single JWK passed without 'kid'")
    if len(raw) == 0:
        raise ValueError("invalid_trusted_bundle_public_keys_format: trustedBundlePublicKeys map is empty")
    return {str(k): dict(v) for k, v in raw.items() if isinstance(v, Mapping)}


class PolicyBundleManager:
    def __init__(
        self,
        *,
        api_key: str,
        project_id: str,
        bundle_issuer: str,
        bundle_url: str,
        trusted_bundle_public_keys: Any,
        snapshot_store: PolicySnapshotStore,
        sync_mode: str = "background",
        bootstrap_signed_bundle: str | None = None,
        sync_interval_ms: int = 30_000,
        max_offline_ms: int = 86_400_000,
        http_client: httpx.AsyncClient | None = None,
        on_sync_error: Callable[[BaseException], None] | None = None,
    ) -> None:
        if sync_interval_ms < 1000 or max_offline_ms <= 0:
            raise ValueError("invalid_bundle_manager_options")
        self._api_key = api_key
        self._project_id = project_id
        self._bundle_issuer = bundle_issuer
        self._bundle_url = bundle_url
        self._trusted_keys = normalize_trusted_bundle_keys(trusted_bundle_public_keys)
        self._store = snapshot_store
        self._sync_mode = sync_mode
        self._bootstrap = bootstrap_signed_bundle
        self._sync_interval_ms = sync_interval_ms
        self._max_offline_ms = max_offline_ms
        self._external_client = http_client is not None
        self._http = http_client or httpx.AsyncClient(follow_redirects=False, timeout=5.0)
        self._on_sync_error = on_sync_error

        self._bundle: dict[str, Any] | None = None
        self._signed_bundle: str | None = None
        self._bundle_sha256: str | None = None
        self._bundle_key_id: str | None = None
        self._etag: str | None = None
        self._task: asyncio.Task[None] | None = None
        self._refresh_lock = asyncio.Lock()
        self._next_refresh_at_ms = 0
        self._started = False
        self._closed = False

    def _report(self, err: BaseException) -> None:
        if self._on_sync_error:
            try:
                self._on_sync_error(err)
            except Exception:
                pass

    def _validate(self, signed: str, *, check_rollback: bool = True) -> tuple[dict[str, Any], str]:
        if len(signed.encode("utf-8")) > MAX_SNAPSHOT_BYTES:
            raise ValueError("snapshot_too_large")

        parts = signed.split(".")
        if len(parts) != 3:
            raise ValueError("malformed_bundle_jws")

        header, payload_bytes = verify_compact_jws_with_jwks(
            signed,
            [
                {**validate_public_jwk(jwk), "kid": kid}
                for kid, jwk in self._trusted_keys.items()
                if jwk.get("kty") == "OKP" and jwk.get("crv") == "Ed25519"
            ],
            ["EdDSA"],
        )
        kid = header.get("kid")
        if header.get("typ") != "agentbouncer-policy-bundle+jws" or not isinstance(kid, str) or kid not in self._trusted_keys:
            raise ValueError("untrusted_bundle_signing_key")

        bundle = parse_policy_bundle(json.loads(payload_bytes.decode("utf-8")))
        if bundle["issuer"] != self._bundle_issuer or bundle["projectId"] != self._project_id:
            raise ValueError("bundle_context_mismatch")

        now_ms = int(time.time() * 1000)
        if parse_iso_ms(bundle["generatedAt"]) > now_ms + 30_000:
            raise ValueError("bundle_generated_in_future")

        if check_rollback and self._bundle is not None:
            prev_seq = int(self._bundle["bundleSequence"])
            inc_seq = int(bundle["bundleSequence"])
            if inc_seq < prev_seq:
                raise ValueError("bundle_rollback_detected")
            if inc_seq == prev_seq and signed != self._signed_bundle:
                raise ValueError("bundle_sequence_conflict")

        return bundle, kid

    def _assert_usable(self, bundle: Mapping[str, Any]) -> None:
        limit_ms = min(parse_iso_ms(bundle["offlineUntil"]), parse_iso_ms(bundle["generatedAt"]) + self._max_offline_ms)
        if int(time.time() * 1000) >= limit_ms:
            raise RuntimeError("bundle_offline_limit_exceeded")

    def _install(self, bundle: dict[str, Any], signed: str, kid: str, etag: str | None) -> None:
        self._bundle = bundle
        self._signed_bundle = signed
        self._bundle_key_id = kid
        self._bundle_sha256 = hashlib.sha256(signed.encode("utf-8")).hexdigest()
        self._etag = etag

    async def start(self) -> None:
        if self._closed:
            raise RuntimeError("bundle_manager_closed")
        if self._started:
            return

        cached = await self._store.load()
        if cached is not None:
            try:
                bundle, kid = self._validate(cached)
                self._install(bundle, cached, kid, None)
            except Exception as err:
                self._report(err)

        if self._bootstrap:
            bundle, kid = self._validate(self._bootstrap, check_rollback=False)
            should_install_bootstrap = (
                self._bundle is None or int(bundle["bundleSequence"]) > int(self._bundle["bundleSequence"])
            )
            if should_install_bootstrap:
                try:
                    self._assert_usable(bundle)
                    await self._store.save(self._bootstrap)
                    self._install(bundle, self._bootstrap, kid, None)
                except Exception as err:
                    self._report(err)

        usable = False
        if self._bundle is not None:
            try:
                self._assert_usable(self._bundle)
                usable = True
            except Exception:
                usable = False

        if not usable:
            await self.refresh()
        elif self._sync_mode == "background":
            asyncio.create_task(self._safe_bg_refresh())

        self.get_snapshot()
        self._started = True
        if self._sync_mode == "background":
            self._task = asyncio.create_task(self._poll_loop())

    async def _safe_bg_refresh(self) -> None:
        try:
            await self.refresh()
        except Exception as err:
            self._report(err)

    async def _poll_loop(self) -> None:
        while not self._closed:
            jitter = 0.9 + random.random() * 0.2
            await asyncio.sleep((self._sync_interval_ms / 1000.0) * jitter)
            if self._closed:
                break
            await self._safe_bg_refresh()

    async def refresh(self) -> None:
        if self._closed:
            raise RuntimeError("bundle_manager_closed")
        async with self._refresh_lock:
            try:
                await self._perform_refresh()
                jitter = 0.9 + random.random() * 0.2
                self._next_refresh_at_ms = int(time.time() * 1000 + self._sync_interval_ms * jitter)
            except Exception:
                self._next_refresh_at_ms = int(time.time() * 1000 + min(self._sync_interval_ms, 5000))
                raise

    async def refresh_for_request(self) -> None:
        if self._sync_mode != "request" or int(time.time() * 1000) < self._next_refresh_at_ms:
            return
        if self._refresh_lock.locked():
            return
        try:
            await self.refresh()
        except Exception as err:
            self._report(err)

    async def _perform_refresh(self) -> None:
        headers = {"accept": "application/json", "authorization": f"Bearer {self._api_key}"}
        if self._etag:
            headers["if-none-match"] = self._etag

        res = await self._http.get(self._bundle_url, headers=headers)
        if res.status_code == 304:
            self.get_snapshot()
            return
        if res.is_redirect or res.status_code != 200:
            raise RuntimeError(f"bundle_download_failed:{res.status_code}")
        if len(res.content) > MAX_SNAPSHOT_BYTES:
            raise RuntimeError("snapshot_too_large")

        body = res.json()
        if not isinstance(body, dict) or not isinstance(body.get("signedBundle"), str):
            raise RuntimeError("invalid_bundle_response")

        signed = body["signedBundle"]
        bundle, kid = self._validate(signed)
        self._assert_usable(bundle)
        if self._closed:
            return
        await self._store.save(signed)
        if not self._closed:
            self._install(bundle, signed, kid, res.headers.get("etag"))

    def get_snapshot(self) -> dict[str, Any]:
        if self._closed or not self._bundle or not self._signed_bundle or not self._bundle_sha256 or not self._bundle_key_id:
            raise RuntimeError("policy_bundle_not_loaded")
        self._assert_usable(self._bundle)
        now_ms = int(time.time() * 1000)
        return {
            "bundle": self._bundle,
            "signedBundle": self._signed_bundle,
            "bundleSha256": self._bundle_sha256,
            "bundleKeyId": self._bundle_key_id,
            "fresh": now_ms < parse_iso_ms(self._bundle["refreshAfter"]),
        }

    async def aclose(self) -> None:
        self._closed = True
        if self._task is not None:
            self._task.cancel()
            try:
                await self._task
            except (asyncio.CancelledError, Exception):
                pass
            self._task = None
        if not self._external_client:
            await self._http.aclose()