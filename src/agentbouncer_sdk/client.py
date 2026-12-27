# src/agentbouncer_sdk/client.py
from __future__ import annotations

import asyncio
import math
import re
import time
import uuid
from typing import Any, Callable, Literal, Mapping, Sequence
from urllib.parse import urlsplit

import httpx

from .bundle_manager import PolicyBundleManager
from .digest import DigestBody, body_to_bytes, verify_raw_content_digest_header
from .errors import AgentBouncerDeniedError
from .http_signature import verify_http_signature
from .jwk_crypto import now_iso_utc, parse_iso_ms
from .oauth_and_passports import (
    AgentKitVerifier,
    create_acp_passport_verifier,
    create_constant_time_token_matcher,
    resolve_request_passports,
    verify_local_oauth_token,
)
from .policy import evaluate_policy
from .stores import (
    MemoryPolicySnapshotStore,
    MemoryRateLimitStore,
    MemoryReplayStore,
    PolicySnapshotStore,
    RateLimitStore,
    ReplayStore,
    extract_client_ip,
)
from .telemetry import TelemetryBuffer
from .types import AccessDecision, CustomPassportVerifier, PolicyBundleSnapshot, VerificationResult
from .ucp_resolver import UcpProfileResolver

SDK_VERSION = "1.2.1"
_COOKIE_ONLY_HEADERS = frozenset({"cookie", "set-cookie"})
_BEARER_STRICT_RE = re.compile(r"^Bearer[ \t]+([^\s]+)$", re.IGNORECASE)
_TIER2_SCHEMES = frozenset(
    {
        "org_verified",
        "human_verified",
        "world_agentkit",
        "world_agent_pass",
        "a2a_signed_card",
        "agentbouncer_passport",
        "enterprise_oidc",
        "spiffe",
        "mtls_client_cert",
        "skyfire_kya",
        "ucp",
        "google_ucp",
        "acp",
    }
)
_STANDALONE_SCHEMES = frozenset(
    {
        "agentbouncer_passport",
        "world_agentkit",
        "spiffe",
        "mtls_client_cert",
        "enterprise_oidc",
        "skyfire_kya",
        "acp",
    }
)


def is_oauth_required(verification: VerificationResult) -> bool:
    return (not verification.allowed) and (
        (verification.hint or {}).get("type") == "oauth_required"
        or (verification.decision is not None and "resource_access_token" in verification.decision.requirements)
        or verification.reason == "oauth_token_required"
    )


def is_oauth_scope_denied(verification: VerificationResult) -> bool:
    return (not verification.allowed) and verification.reason == "oauth_insufficient_scope"


def get_required_oauth_scopes(verification: VerificationResult) -> list[str]:
    if verification.decision and verification.decision.required_scopes:
        return list(verification.decision.required_scopes)
    return list((verification.hint or {}).get("requiredScopes") or [])


def _extract_bearer(raw_auth: str | None) -> str | None:
    if not raw_auth:
        return None
    m = _BEARER_STRICT_RE.match(raw_auth)
    if not m:
        raise ValueError("malformed_authorization")
    return m.group(1)


def _collect_in_memory_sig_headers(headers: Mapping[str, str]) -> dict[str, str]:
    """Preserve Authorization/X-API-Key for in-memory RFC 9421 verification (required by Google UCP sig-ucp)."""
    return {k: v for k, v in headers.items() if k.lower() not in _COOKIE_ONLY_HEADERS}


class _NoOpReplayStore:
    async def consume(self, digest: str, expires_at_ms: int) -> bool:
        return True


async def _verify_locally(
    *,
    bundle: dict[str, Any],
    snapshot_fresh: bool,
    snapshot_meta: dict[str, str] | None,
    replay_store: ReplayStore,
    agent_kit_verifier: AgentKitVerifier | None,
    passport_verifiers: Sequence[CustomPassportVerifier] | None,
    ucp_resolver: UcpProfileResolver | None,
    url: str,
    method: str,
    headers: Mapping[str, str],
    body_present: bool,
    body_digest: str | None,
    action: str | None,
    tool: str | None,
    expected_tag: str | None,
    user_token: str | None,
) -> VerificationResult:
    try:
        signature = await verify_http_signature(
            bundle=bundle,
            url=url,
            method=method,
            headers=headers,
            body_present=body_present,
            body_digest=body_digest,
            expected_tag=expected_tag,
            replay_store=replay_store,
            ucp_resolver=ucp_resolver,
        )
    except Exception:
        signature = {"status": "unavailable", "reason": "signature_verification_unavailable"}

    oauth = verify_local_oauth_token(bundle, user_token)
    sig_valid = signature["status"] == "valid"
    provider = signature.get("provider") if sig_valid else None
    project_key = signature.get("projectKey") if sig_valid else None

    signer_jwk = (
        project_key["publicJwk"]
        if (sig_valid and project_key)
        else (
            next((k["jwk"] for k in provider.get("keys", []) if k["kid"] == signature["keyid"]), None)
            if (sig_valid and provider)
            else None
        )
    )

    passports = await resolve_request_passports(
        bundle=bundle,
        provider=provider,
        signature_agent=signature.get("signatureAgent") if sig_valid else None,
        signature_protocol=signature.get("protocol") if sig_valid else None,
        ucp_profile_url=signature.get("ucpProfileUrl") if sig_valid else None,
        signer_jwk=signer_jwk,
        oauth=oauth,
        headers=headers,
        url=url,
        method=method,
        agent_kit_verifier=agent_kit_verifier,
        passport_verifiers=passport_verifiers,
    )

    invalid_passport = next((p for p in passports if p.status == "invalid"), None)
    verified_passports = [p for p in passports if p.status == "verified"]
    verified_schemes = [p.scheme for p in verified_passports]

    has_tier2 = (
        any(
            p.scheme in _TIER2_SCHEMES
            and (
                p.source in ("bundle", "oauth")
                or p.scheme in ("mtls_client_cert", "spiffe", "acp")
                or (p.claims or {}).get("popBound") is True
            )
            for p in verified_passports
        )
        if provider
        else any(p.scheme in _TIER2_SCHEMES for p in verified_passports)
    )

    standalone = next(
        (
            p
            for p in verified_passports
            if p.scheme in _STANDALONE_SCHEMES
            and (p.scheme != "agentbouncer_passport" or (p.claims or {}).get("popBound") is False)
            and (p.scheme != "acp" or p.assertion_type == "ACP_MERCHANT_TOKEN")
        ),
        None,
    )
    has_verified_acp_token = any(p.scheme == "acp" and p.assertion_type == "ACP_MERCHANT_TOKEN" for p in verified_passports)
    max_p_score = max((p.score if p.score is not None else 75 for p in verified_passports), default=0)

    eff_tier = (
        ("TIER_2" if provider["tier"] == "TIER_3" and has_tier2 else provider["tier"])
        if provider
        else ("TIER_1" if has_verified_acp_token else ("TIER_2" if has_tier2 else "TIER_3"))
    )
    eff_trust = max(provider["trustScore"], max(75, max_p_score) if has_tier2 else 0) if provider else max_p_score
    eff_sig_status = "valid" if (signature["status"] == "absent" and standalone is not None) else signature["status"]

    eff_sig_provider = (
        {"id": provider["id"], "tier": eff_tier, "status": provider["status"], "trustScore": eff_trust, "abuseScore": provider["abuseScore"]}
        if provider
        else (
            {"id": f"passport:{standalone.scheme}:{standalone.subject or 'verified'}", "tier": eff_tier, "status": "VERIFIED", "trustScore": eff_trust, "abuseScore": 0}
            if (eff_sig_status == "valid" and not project_key and standalone)
            else None
        )
    )

    decision = (
        AccessDecision(outcome="deny", reason=f"invalid_passport_{invalid_passport.scheme}")
        if invalid_passport
        else evaluate_policy(
            policy=bundle["project"]["policyConfig"],
            action=action,
            tool=tool,
            snapshot_fresh=snapshot_fresh,
            verified_passport_schemes=verified_schemes,
            signature={
                "status": eff_sig_status,
                "reason": signature.get("reason") if signature["status"] in ("invalid", "unavailable") else None,
                "provider": eff_sig_provider,
                "projectKey": {"id": project_key["id"], "scopes": project_key["scopes"]} if project_key else None,
            },
            oauth=oauth,
        )
    )

    allowed = decision.outcome == "allow"
    matched_rule = (
        next((r for r in bundle["project"]["policyConfig"]["rules"] if r["id"] == decision.matched_rule_id), None)
        if decision.matched_rule_id
        else None
    )

    checks: dict[str, str] = {}
    if signature["status"] == "invalid":
        checks.update(signature.get("checks", {}))
    if passports:
        checks["passport"] = "invalid" if invalid_passport else ("verified" if verified_schemes else "presented")
    checks["signature"] = (
        "valid"
        if sig_valid
        else ("missing" if signature["status"] == "absent" else ("unknown" if signature["status"] == "unavailable" else "invalid"))
    )
    checks["oauth"] = oauth.status
    checks["policy"] = "matched" if allowed else "blocked"

    snap_dict: dict[str, Any] = {
        "bundleId": bundle["bundleId"],
        "bundleSequence": bundle["bundleSequence"],
        "fresh": snapshot_fresh,
        "offlineUntil": bundle["offlineUntil"],
    }
    if snapshot_meta:
        snap_dict["bundleSha256"] = snapshot_meta["bundleSha256"]
        snap_dict["bundleKeyId"] = snapshot_meta["bundleKeyId"]

    unverified_sig = (
        {
            "signatureAgent": signature.get("signatureAgent"),
            "keyid": signature.get("keyid"),
            "tag": signature.get("tag"),
            "reason": signature.get("reason"),
        }
        if signature["status"] == "invalid" and (signature.get("signatureAgent") or signature.get("keyid"))
        else None
    )

    hint = (
        {
            "type": "oauth_required",
            "requiredScopes": list(decision.required_scopes),
            "registeredIssuers": [i["issuer"] for i in bundle.get("oauthIssuers", [])],
        }
        if decision.outcome == "step_up" and "resource_access_token" in decision.requirements
        else None
    )

    detected_protocol = (
        signature.get("protocol")
        if sig_valid
        else ("acp" if "acp" in verified_schemes else ("oauth" if oauth.authenticated else None))
    )

    return VerificationResult(
        decision_id=str(uuid.uuid4()),
        verified_at=now_iso_utc(),
        passports=passports,
        verified=(eff_sig_status == "valid") or oauth.authenticated,
        allowed=allowed,
        reason=None if allowed else decision.reason,
        detail=signature.get("detail") if signature["status"] == "invalid" else None,
        decision=decision,
        snapshot=snap_dict,
        unverified_signature=unverified_sig,
        checks=checks,
        oauth=oauth,
        hint=hint,
        agent=(
            {
                "type": "PROJECT_KEY" if project_key else "PROVIDER",
                "provider": provider["name"] if provider else None,
                "providerSlug": provider["slug"] if provider else None,
                "projectKey": {"id": project_key["id"], "name": project_key["name"], "scopes": list(project_key["scopes"])}
                if project_key
                else None,
                "signatureAgent": signature["signatureAgent"],
                "keyid": signature["keyid"],
            }
            if sig_valid
            else None
        ),
        provider=(
            {
                "id": provider["id"],
                "slug": provider["slug"],
                "name": provider["name"],
                "kind": provider["kind"],
                "tier": eff_tier,
                "status": provider["status"],
                "trusted": bool(provider["isTrusted"] or eff_tier == "TIER_2"),
                "trustScore": eff_trust,
                "abuseScore": provider["abuseScore"],
                "identityConfidence": provider["identityConfidence"],
                "securityPosture": provider["securityPosture"],
            }
            if provider
            else (
                {
                    "id": f"passport:{standalone.scheme}",
                    "slug": f"passport-{standalone.scheme}",
                    "name": standalone.subject or standalone.issuer,
                    "kind": "EXTERNAL_PASSPORT",
                    "tier": eff_tier,
                    "status": "VERIFIED",
                    "trusted": eff_tier in ("TIER_1", "TIER_2"),
                    "trustScore": eff_trust,
                    "abuseScore": 0,
                    "identityConfidence": eff_trust,
                    "securityPosture": 75,
                }
                if standalone
                else None
            )
        ),
        request={
            "method": method.upper(),
            "path": urlsplit(url).path or "/",
            "protocol": detected_protocol,
            "action": action,
            "tool": tool,
            "expectedTag": expected_tag,
            "tag": signature["tag"] if sig_valid else None,
            "contentDigest": signature["contentDigest"] if sig_valid else None,
            "contentDigestCovered": bool(signature["contentDigestCovered"]) if sig_valid else False,
            "signatureCreated": signature["created"] if sig_valid else None,
            "signatureExpires": signature["expires"] if sig_valid else None,
        },
        policy={
            "mode": bundle["project"]["policyMode"],
            "wouldBlockReason": None if allowed else decision.reason,
            "matchedRule": {"id": matched_rule["id"], "name": matched_rule["name"], "effect": matched_rule["effect"]}
            if matched_rule
            else None,
            "defaultEffectApplied": matched_rule is None,
        },
        tag=signature["tag"] if sig_valid else None,
        expected_tag=expected_tag,
    )


class AgentBouncer:
    """In-process AgentBouncer policy, RFC 9421, Google UCP, OpenAI/Stripe ACP, OAuth 2.1, and DDoS verifier."""

    def __init__(
        self,
        *,
        api_key: str,
        project_id: str,
        trusted_bundle_public_keys: Any,
        control_plane_url: str = "https://app.agentbouncer.io",
        bundle_issuer: str | None = None,
        public_origin: str | None = None,
        snapshot_store: PolicySnapshotStore | None = None,
        sync_mode: Literal["background", "request"] = "background",
        bootstrap_signed_bundle: str | None = None,
        sync_interval_ms: int = 30_000,
        max_offline_ms: int = 86_400_000,
        max_body_bytes: int = 1024 * 1024,
        telemetry: bool = False,
        telemetry_flush_interval_ms: int = 5000,
        agent_kit_verifier: AgentKitVerifier | None = None,
        passport_verifiers: Sequence[CustomPassportVerifier] | None = None,
        ucp_options: Mapping[str, Any] | None = None,
        acp_options: Mapping[str, Any] | None = None,
        rate_limit_options: Mapping[str, Any] | None = None,
        replay_store: ReplayStore | None = None,
        http_client: httpx.AsyncClient | None = None,
        on_sync_error: Callable[[BaseException], None] | None = None,
    ) -> None:
        if not api_key or not api_key.strip() or not project_id or not project_id.strip():
            raise ValueError("api_key_and_project_id_required")

        cp = control_plane_url.rstrip("/")
        parsed_cp = urlsplit(cp)
        if parsed_cp.scheme != "https" or not parsed_cp.hostname or parsed_cp.username or parsed_cp.password:
            raise ValueError("invalid_control_plane_url")

        self._api_key = api_key.strip()
        self._project_id = project_id.strip()
        self._control_plane = cp
        self._public_origin = public_origin.rstrip("/") if public_origin else None
        self._max_body_bytes = max_body_bytes
        self._sync_mode = sync_mode
        self._agent_kit_verifier = agent_kit_verifier
        self._rl_opts = dict(rate_limit_options) if rate_limit_options is not None else None
        self._replay_store = replay_store or MemoryReplayStore()
        self._rate_limit_store: RateLimitStore = (
            self._rl_opts["store"] if (self._rl_opts and "store" in self._rl_opts) else MemoryRateLimitStore()
        )
        self._local_blocked_ips: dict[str, tuple[int, int, int]] = {}
        self._external_http = http_client is not None
        self._http = http_client or httpx.AsyncClient(follow_redirects=False, timeout=8.0)
        self._closed = False

        self._ucp_resolver = UcpProfileResolver(http_client=self._http, ucp_options=ucp_options)

        acp_cfg = dict(acp_options) if acp_options else {}
        raw_acp_tokens = acp_cfg.get("bearer_tokens") or acp_cfg.get("bearerTokens") or []
        self._acp_tokens = list(raw_acp_tokens) if isinstance(raw_acp_tokens, Sequence) and not isinstance(raw_acp_tokens, str) else []
        self._acp_enabled = bool(acp_cfg.get("enabled") is True or len(self._acp_tokens) > 0)
        self._acp_token_matcher = create_constant_time_token_matcher(self._acp_tokens)

        built_in_verifiers: list[CustomPassportVerifier] = []
        if self._acp_enabled:
            built_in_verifiers.append(
                create_acp_passport_verifier(
                    enabled=True,
                    bearer_tokens=self._acp_tokens,
                    supported_api_versions=acp_cfg.get("supported_api_versions") or acp_cfg.get("supportedApiVersions"),
                    require_api_version_header=bool(acp_cfg.get("require_api_version_header", acp_cfg.get("requireApiVersionHeader", True))),
                )
            )
        self._passport_verifiers: list[CustomPassportVerifier] = [
            *built_in_verifiers,
            *(list(passport_verifiers) if passport_verifiers else []),
        ]

        self._bundle_manager = PolicyBundleManager(
            api_key=self._api_key,
            project_id=self._project_id,
            bundle_issuer=bundle_issuer or cp,
            bundle_url=f"{cp}/api/v1/policy-bundle",
            trusted_bundle_public_keys=trusted_bundle_public_keys,
            snapshot_store=snapshot_store or MemoryPolicySnapshotStore(),
            sync_mode=sync_mode,
            bootstrap_signed_bundle=bootstrap_signed_bundle,
            sync_interval_ms=sync_interval_ms,
            max_offline_ms=max_offline_ms,
            http_client=self._http,
            on_sync_error=on_sync_error,
        )

        self._telemetry = (
            TelemetryBuffer(
                api_key=self._api_key,
                telemetry_url=f"{cp}/api/v1/telemetry/batch",
                sdk_version=SDK_VERSION,
                flush_interval_ms=telemetry_flush_interval_ms,
                http_client=self._http,
            )
            if telemetry
            else None
        )

    @classmethod
    async def create(cls, **kwargs: Any) -> AgentBouncer:
        client = cls(**kwargs)
        try:
            await client._bundle_manager.start()
            if client._telemetry:
                client._telemetry.start()
            return client
        except Exception:
            await client.aclose()
            raise

    async def __aenter__(self) -> AgentBouncer:
        return self

    async def __aexit__(self, *_: Any) -> None:
        await self.aclose()

    async def refresh_policies(self) -> None:
        await self._bundle_manager.refresh()

    def _resolve_oauth_user_token(self, raw_bearer: str | None, lower_hdrs: Mapping[str, str]) -> str | None:
        if not raw_bearer:
            return None
        if self._acp_enabled:
            if self._acp_token_matcher(raw_bearer):
                return None
            if "api-version" in lower_hdrs and self._acp_tokens and raw_bearer.count(".") != 2:
                return None
        return raw_bearer

    def resolve_client_ip(
        self,
        headers: Mapping[str, str],
        *,
        socket_ip: str | None = None,
    ) -> str | None:
        custom_hdr = (self._rl_opts or {}).get("ip_header")
        trust_proxy = bool((self._rl_opts or {}).get("trust_proxy_headers", False))
        if custom_hdr or trust_proxy:
            extracted = extract_client_ip(
                headers,
                custom_ip_header=custom_hdr,
                trust_standard_proxy_headers=trust_proxy,
            )
            if extracted:
                return extracted
            if custom_hdr:
                return None
        if socket_ip and socket_ip.strip():
            return extract_client_ip({"x-socket-ip": socket_ip}, custom_ip_header="x-socket-ip")
        return None

    def get_policy_bundle_snapshot(self) -> PolicyBundleSnapshot:
        if self._closed:
            raise RuntimeError("agentbouncer_closed")
        snap = self._bundle_manager.get_snapshot()
        b = snap["bundle"]
        return PolicyBundleSnapshot(
            signed_bundle=snap["signedBundle"],
            bundle_id=b["bundleId"],
            bundle_sequence=b["bundleSequence"],
            bundle_sha256=snap["bundleSha256"],
            bundle_key_id=snap["bundleKeyId"],
            offline_until=b["offlineUntil"],
            fresh=snap["fresh"],
        )

    def _resolve_target_url(self, request_url: str, explicit_target_url: str | None) -> str:
        if explicit_target_url:
            return explicit_target_url
        if not self._public_origin:
            return request_url
        inc = urlsplit(request_url)
        pub = urlsplit(self._public_origin)
        q = f"?{inc.query}" if inc.query else ""
        return f"{pub.scheme}://{pub.netloc}{inc.path or '/'}{q}"

    def _report_blocked_ip(
        self,
        ip: str,
        reason: str,
        auto_block_minutes: int,
        current_bundle_sequence: str,
    ) -> None:
        if auto_block_minutes <= 0:
            return
        now_ms = int(time.time() * 1000)
        exp_ms = now_ms + auto_block_minutes * 60_000
        existing = self._local_blocked_ips.get(ip)
        if existing and existing[0] > now_ms + 10_000:
            return
        self._local_blocked_ips[ip] = (exp_ms, now_ms, int(current_bundle_sequence))
        if len(self._local_blocked_ips) > 5000:
            self._local_blocked_ips = {k: v for k, v in self._local_blocked_ips.items() if v[0] > now_ms}
        if self._sync_mode == "request":
            return
        asyncio.create_task(
            self._send_ddos_report(ip=ip, reason=reason, duration_minutes=auto_block_minutes)
        )

    async def _send_ddos_report(self, *, ip: str, reason: str, duration_minutes: int) -> None:
        try:
            await self._http.post(
                f"{self._control_plane}/api/v1/ddos/report-block",
                json={"ip": ip, "reason": reason, "durationMinutes": duration_minutes},
                headers={"authorization": f"Bearer {self._api_key}"},
            )
        except Exception:
            pass

    def _finalize(
        self,
        result: VerificationResult,
        *,
        policy_mode: str,
        method: str,
        url: str,
        action: str | None,
        tool: str | None,
        expected_tag: str | None,
    ) -> VerificationResult:
        would_block = not result.allowed
        is_ddos = result.reason in ("ip_blocked", "rate_limit_exceeded")
        monitor_only = (policy_mode == "MONITOR_ONLY") and (not is_ddos)

        if result.verified_at is None:
            result.verified_at = now_iso_utc()
        if result.request is None:
            result.request = {
                "method": method.upper(),
                "path": urlsplit(url).path or "/",
                "action": action,
                "tool": tool,
                "expectedTag": expected_tag,
                "tag": None,
            }
        result.policy = {
            **(result.policy or {}),
            "mode": policy_mode,
            "wouldBlockReason": (result.reason or (result.policy or {}).get("wouldBlockReason") or "access_denied")
            if would_block
            else None,
        }
        result.checks = {
            **result.checks,
            "policy": "monitor_only"
            if (monitor_only and would_block)
            else (result.checks.get("policy") or ("matched" if result.allowed else "blocked")),
        }
        if monitor_only:
            result.allowed = True
            result.reason = None
            result.hint = None

        if self._telemetry:
            self._telemetry.record(result)
        return result

    async def verify(
        self,
        *,
        url: str,
        method: str = "POST",
        headers: Mapping[str, str] | None = None,
        body: DigestBody | None = None,
        target_url: str | None = None,
        action: str | None = None,
        tool: str | None = None,
        expected_tag: str | None = None,
        client_ip: str | None = None,
        user_token: str | None = None,
        forward_authorization: bool = True,
    ) -> VerificationResult:
        if self._closed:
            raise RuntimeError("agentbouncer_closed")

        hdrs = dict(headers) if headers else {}
        lower_hdrs = {k.lower(): v for k, v in hdrs.items()}
        eff_url = self._resolve_target_url(url, target_url)
        await self._bundle_manager.refresh_for_request()

        try:
            snapshot = self._bundle_manager.get_snapshot()
        except Exception:
            res = VerificationResult(verified=False, allowed=False, reason="policy_snapshot_unavailable", verified_at=now_iso_utc(), checks={"policy": "blocked"})
            if self._telemetry:
                self._telemetry.record(res)
            return res

        bundle = snapshot["bundle"]
        policy_mode = bundle["project"]["policyMode"]

        def fin(r: VerificationResult) -> VerificationResult:
            return self._finalize(
                r,
                policy_mode=policy_mode,
                method=method,
                url=eff_url,
                action=action,
                tool=tool,
                expected_tag=expected_tag,
            )

        ddos_cfg = bundle["project"].get("ddos") or {}
        ddos_enabled = True if self._rl_opts is not None else bool(ddos_cfg.get("enabled", False))
        window_ms = (self._rl_opts or {}).get("window_ms") or (ddos_cfg.get("windowSeconds", 60) * 1000)
        anon_limit = (self._rl_opts or {}).get("max_requests_per_ip") or ddos_cfg.get("maxRequestsPerIp", 60)
        ceil_limit = max(anon_limit, (self._rl_opts or {}).get("verified_max_requests_per_ip") or ddos_cfg.get("verifiedMaxRequestsPerIp", 300))
        auto_block_min = ddos_cfg.get("autoBlockMinutes", 0)
        blocked_ips: list[str] = ddos_cfg.get("blockedIps", [])

        eff_ip = (
            (
                client_ip.strip()
                if client_ip and client_ip.strip()
                else extract_client_ip(
                    hdrs,
                    custom_ip_header=(self._rl_opts or {}).get("ip_header"),
                    trust_standard_proxy_headers=bool((self._rl_opts or {}).get("trust_proxy_headers", False)),
                )
            )
            if (ddos_enabled or len(blocked_ips) > 0)
            else None
        )

        if eff_ip:
            now_ms = int(time.time() * 1000)
            local_entry = self._local_blocked_ips.get(eff_ip)
            if local_entry is not None and local_entry[0] <= now_ms:
                self._local_blocked_ips.pop(eff_ip, None)
                local_entry = None
            in_bundle = eff_ip in blocked_ips
            cleared_by_newer_bundle = (
                local_entry is not None
                and not in_bundle
                and self._sync_mode != "request"
                and snapshot["fresh"]
                and int(bundle["bundleSequence"]) > local_entry[2]
                and parse_iso_ms(bundle["generatedAt"]) > local_entry[1] + 5000
            )
            if cleared_by_newer_bundle:
                self._local_blocked_ips.pop(eff_ip, None)
            elif in_bundle or local_entry is not None:
                retry_sec = max(1, math.ceil((local_entry[0] - now_ms) / 1000)) if local_entry is not None else 60
                return fin(VerificationResult(verified=False, allowed=False, reason="ip_blocked", retry_after_seconds=retry_sec, checks={"rateLimit": "blocked", "policy": "blocked"}))

        has_candidate_sig = "signature" in lower_hdrs and "signature-input" in lower_hdrs

        if ddos_enabled and eff_ip and not has_candidate_sig:
            pre_rl = await self._rate_limit_store.consume(f"ceil:{eff_ip}", ceil_limit, window_ms)
            if not pre_rl.allowed:
                self._report_blocked_ip(eff_ip, "rate_limit_ceiling_exceeded", auto_block_min, bundle["bundleSequence"])
                return fin(VerificationResult(verified=False, allowed=False, reason="rate_limit_exceeded", retry_after_seconds=pre_rl.retry_after_seconds, checks={"rateLimit": "exceeded", "policy": "blocked"}))

        async def _charge_failed_candidate() -> VerificationResult | None:
            if not (ddos_enabled and eff_ip and has_candidate_sig):
                return None
            c_rl = await self._rate_limit_store.consume(f"ceil:{eff_ip}", ceil_limit, window_ms)
            if not c_rl.allowed:
                self._report_blocked_ip(eff_ip, "rate_limit_ceiling_exceeded", auto_block_min, bundle["bundleSequence"])
                return fin(VerificationResult(verified=False, allowed=False, reason="rate_limit_exceeded", retry_after_seconds=c_rl.retry_after_seconds, checks={"rateLimit": "exceeded", "policy": "blocked"}))
            a_rl = await self._rate_limit_store.consume(f"anon:{eff_ip}", anon_limit, window_ms)
            if not a_rl.allowed:
                self._report_blocked_ip(eff_ip, "unverified_rate_limit_exceeded", auto_block_min, bundle["bundleSequence"])
                return fin(VerificationResult(verified=False, allowed=False, reason="rate_limit_exceeded", retry_after_seconds=a_rl.retry_after_seconds, checks={"rateLimit": "exceeded", "policy": "blocked"}))
            return None

        body_bytes = body_to_bytes(body) if body is not None else b""
        if len(body_bytes) > self._max_body_bytes:
            rl_hit = await _charge_failed_candidate()
            if rl_hit is not None:
                return rl_hit
            return fin(VerificationResult(verified=False, allowed=False, reason="request_body_verification_failed", checks={"contentDigest": "invalid", "policy": "blocked"}))

        dig_present, dig_valid, dig_norm = verify_raw_content_digest_header(body_bytes, lower_hdrs.get("content-digest"))
        if dig_present and dig_valid is not True:
            rl_hit = await _charge_failed_candidate()
            if rl_hit is not None:
                return rl_hit
            return fin(VerificationResult(verified=False, allowed=False, reason="content_digest_mismatch", checks={"contentDigest": "invalid", "policy": "blocked"}))

        try:
            extracted_tok = (
                user_token
                if user_token is not None
                else (None if not forward_authorization else _extract_bearer(lower_hdrs.get("authorization")))
            )
            resolved_token = self._resolve_oauth_user_token(extracted_tok, lower_hdrs)
        except ValueError:
            rl_hit = await _charge_failed_candidate()
            if rl_hit is not None:
                return rl_hit
            return fin(VerificationResult(verified=False, allowed=False, reason="malformed_authorization", checks={"oauth": "invalid", "policy": "blocked"}))

        result = await _verify_locally(
            bundle=bundle,
            snapshot_fresh=snapshot["fresh"],
            snapshot_meta={"bundleSha256": snapshot["bundleSha256"], "bundleKeyId": snapshot["bundleKeyId"]},
            replay_store=self._replay_store,
            agent_kit_verifier=self._agent_kit_verifier,
            passport_verifiers=self._passport_verifiers,
            ucp_resolver=self._ucp_resolver,
            url=eff_url,
            method=method,
            headers=_collect_in_memory_sig_headers(hdrs),
            body_present=(body is not None and len(body_bytes) > 0),
            body_digest=dig_norm if dig_valid is True else None,
            action=action,
            tool=tool,
            expected_tag=expected_tag,
            user_token=resolved_token,
        )

        is_tier1_green_corridor = result.verified and (result.provider or {}).get("tier") == "TIER_1"

        if ddos_enabled and eff_ip and has_candidate_sig and not is_tier1_green_corridor:
            def_rl = await self._rate_limit_store.consume(f"ceil:{eff_ip}", ceil_limit, window_ms)
            if not def_rl.allowed:
                self._report_blocked_ip(eff_ip, "rate_limit_ceiling_exceeded", auto_block_min, bundle["bundleSequence"])
                result.allowed = False
                result.reason = "rate_limit_exceeded"
                result.retry_after_seconds = def_rl.retry_after_seconds
                result.checks = {**result.checks, "rateLimit": "exceeded", "policy": "blocked"}
                return fin(result)

        if ddos_enabled and eff_ip and not result.verified:
            anon_rl = await self._rate_limit_store.consume(f"anon:{eff_ip}", anon_limit, window_ms)
            if not anon_rl.allowed:
                self._report_blocked_ip(eff_ip, "unverified_rate_limit_exceeded", auto_block_min, bundle["bundleSequence"])
                result.allowed = False
                result.reason = "rate_limit_exceeded"
                result.retry_after_seconds = anon_rl.retry_after_seconds
                result.checks = {**result.checks, "rateLimit": "exceeded", "policy": "blocked"}
                return fin(result)

        return fin(result)

    async def _verify_batch_op_internal(
        self,
        *,
        url: str,
        method: str,
        headers: Mapping[str, str],
        body_present: bool,
        target_url: str | None,
        action: str | None,
        tool: str | None,
        expected_tag: str | None,
        user_token: str | None,
        forward_authorization: bool,
        first_result: VerificationResult,
    ) -> VerificationResult:
        if self._closed:
            raise RuntimeError("agentbouncer_closed")

        eff_url = self._resolve_target_url(url, target_url)
        try:
            snapshot = self._bundle_manager.get_snapshot()
        except Exception:
            res = VerificationResult(verified=False, allowed=False, reason="policy_snapshot_unavailable", verified_at=now_iso_utc(), checks={"policy": "blocked"})
            if self._telemetry:
                self._telemetry.record(res)
            return res

        bundle = snapshot["bundle"]
        lower_hdrs = {k.lower(): v for k, v in headers.items()}
        try:
            extracted_tok = (
                user_token
                if user_token is not None
                else (None if not forward_authorization else _extract_bearer(lower_hdrs.get("authorization")))
            )
            resolved_token = self._resolve_oauth_user_token(extracted_tok, lower_hdrs)
        except ValueError:
            return self._finalize(
                VerificationResult(verified=False, allowed=False, reason="malformed_authorization", checks={"oauth": "invalid", "policy": "blocked"}),
                policy_mode=bundle["project"]["policyMode"],
                method=method,
                url=eff_url,
                action=action,
                tool=tool,
                expected_tag=expected_tag,
            )

        verified_digest = (first_result.request or {}).get("contentDigest")

        result = await _verify_locally(
            bundle=bundle,
            snapshot_fresh=snapshot["fresh"],
            snapshot_meta={"bundleSha256": snapshot["bundleSha256"], "bundleKeyId": snapshot["bundleKeyId"]},
            replay_store=_NoOpReplayStore(),
            agent_kit_verifier=self._agent_kit_verifier,
            passport_verifiers=self._passport_verifiers,
            ucp_resolver=self._ucp_resolver,
            url=eff_url,
            method=method,
            headers=_collect_in_memory_sig_headers(headers),
            body_present=body_present,
            body_digest=verified_digest,
            action=action,
            tool=tool,
            expected_tag=expected_tag,
            user_token=resolved_token,
        )
        return self._finalize(
            result,
            policy_mode=bundle["project"]["policyMode"],
            method=method,
            url=eff_url,
            action=action,
            tool=tool,
            expected_tag=expected_tag,
        )

    async def require(self, **kwargs: Any) -> VerificationResult:
        res = await self.verify(**kwargs)
        if not res.allowed:
            raise AgentBouncerDeniedError(res)
        return res

    async def report_feedback(
        self,
        *,
        verification: VerificationResult | None = None,
        decision_id: str | None = None,
        provider_id: str | None = None,
        provider_slug: str | None = None,
        user_id: str | None = None,
        signal: Literal["positive", "negative", "abuse"] | None = None,
        rating: int | None = None,
        action: str | None = None,
        tool: str | None = None,
        reason: str | None = None,
        metadata: dict[str, Any] | None = None,
    ) -> dict[str, Any]:
        if self._closed:
            raise RuntimeError("agentbouncer_closed")
        v = verification
        passports = v.passports if v else []
        primary_p = next((p for p in passports if p.status == "verified"), passports[0] if passports else None)
        payload = {
            "decisionId": decision_id or (v.decision_id if v else None),
            "providerId": provider_id or ((v.provider or {}).get("id") if v else None),
            "providerSlug": provider_slug or (((v.provider or {}).get("slug") or (v.agent or {}).get("providerSlug")) if v else None),
            "userId": user_id or ((v.oauth.sub if v and v.oauth else None) or (primary_p.human_id if primary_p else None)),
            "signal": signal,
            "rating": rating,
            "action": action or ((v.request or {}).get("action") if v else None),
            "tool": tool or ((v.request or {}).get("tool") if v else None),
            "reason": reason,
            "passport": (
                {
                    "scheme": primary_p.scheme,
                    "status": primary_p.status,
                    "issuer": primary_p.issuer,
                    "subject": primary_p.subject,
                    "humanId": primary_p.human_id,
                }
                if primary_p
                else None
            ),
            "metadata": metadata,
        }
        res = await self._http.post(
            f"{self._control_plane}/api/v1/feedback",
            json=payload,
            headers={"authorization": f"Bearer {self._api_key}", "user-agent": f"agentbouncer-sdk-python/{SDK_VERSION}"},
        )
        body = res.json()
        if res.status_code != 200 or not body.get("ok"):
            raise RuntimeError(body.get("error") or f"feedback_failed:{res.status_code}")
        return body

    async def aclose(self) -> None:
        if self._closed:
            return
        self._closed = True
        await self._bundle_manager.aclose()
        if self._telemetry:
            await self._telemetry.aclose()
        if not self._external_http:
            await self._http.aclose()


async def create_agent_bouncer(**kwargs: Any) -> AgentBouncer:
    return await AgentBouncer.create(**kwargs)