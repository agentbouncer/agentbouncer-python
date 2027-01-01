# src/agentbouncer_sdk/mcp.py
from __future__ import annotations

import asyncio
import hashlib
import json
import re
from typing import Any, Callable, Literal, Mapping, MutableMapping, Sequence
from urllib.parse import urlsplit

from .client import AgentBouncer, get_required_oauth_scopes, is_oauth_required, is_oauth_scope_denied
from .jwk_crypto import parse_iso_ms
from .receipts import compute_jcs_arguments_sha256
from .types import ExtractedMcpOperation, McpGuardResult, McpResponsePayload, VerificationResult

_CORS_HEADERS = {
    "access-control-allow-origin": "*",
    "access-control-allow-methods": "GET, POST, DELETE, OPTIONS",
    "access-control-allow-headers": (
        "Content-Type, Accept, Authorization, Mcp-Session-Id, MCP-Protocol-Version, "
        "Signature, Signature-Input, Signature-Agent, UCP-Agent, Idempotency-Key, "
        "Request-Id, API-Version, Timestamp, Content-Digest, Agent-Passport, "
        "Agent-Intent-Mandate, Verifiable-Intent, Transaction-Token, Txn-Token, "
        "AgentKit, X-AgentKit, X-Payment, Payment-Signature"
    ),
    "access-control-expose-headers": (
        "WWW-Authenticate, Accept-Signature, Mcp-Session-Id, Retry-After, "
        "Idempotent-Replayed, X-Protected-By, X-AgentBouncer-Decision-Id, "
        "X-AgentBouncer-Approval-Url, X-AgentBouncer-Step-Up-Code, "
        "X-Payment-Response, Payment-Required"
    ),
}


def _escape_hdr_param(val: str) -> str:
    return re.sub(r'[\r\n"\\]', "", val)


def _extract_single_rpc_op(entry: Any) -> ExtractedMcpOperation | None:
    if not isinstance(entry, dict) or entry.get("jsonrpc") != "2.0":
        return None
    raw_method = entry.get("method")
    if not isinstance(raw_method, str) or not raw_method.strip():
        return None

    method = raw_method.strip()[:120]
    raw_id = entry.get("id")
    rpc_id = raw_id if isinstance(raw_id, (str, int)) and not isinstance(raw_id, bool) else None
    raw_params = entry.get("params")
    params: dict[str, Any] = raw_params if isinstance(raw_params, dict) else {}

    tool: str | None = None
    clean_args: dict[str, Any] | None = None
    jcs_hash: str | None = None
    embedded_mandate: str | None = None

    raw_name = params.get("name")
    raw_uri = params.get("uri")
    if method == "tools/call" and isinstance(raw_name, str) and raw_name.strip():
        tool = raw_name.strip()[:120]
        raw_args = params.get("arguments")
        copy_args: dict[str, Any] = dict(raw_args) if isinstance(raw_args, dict) else {}
        emb = copy_args.get("_agentbouncer_mandate")
        if isinstance(emb, str) and emb.strip():
            embedded_mandate = emb.strip()
            copy_args.pop("_agentbouncer_mandate", None)
        clean_args = copy_args
        jcs_hash = compute_jcs_arguments_sha256(copy_args)
    elif method == "prompts/get" and isinstance(raw_name, str) and raw_name.strip():
        tool = f"prompt:{raw_name.strip()[:110]}"
    elif method == "resources/read" and isinstance(raw_uri, str) and raw_uri.strip():
        tool = f"resource:{raw_uri.strip()[:110]}"

    return ExtractedMcpOperation(
        json_rpc_id=rpc_id,
        method=method,
        action=method,
        tool=tool,
        clean_arguments=clean_args,
        jcs_arguments_sha256=jcs_hash,
        embedded_mandate_jwt=embedded_mandate,
    )


def _build_step_up_challenge_mcp_response(
    *,
    json_rpc_id: str | int | None,
    tool: str,
    step_up_code: str,
    approval_url: str,
    expires_at: str,
    delivery: Literal["mcp_tool_result", "jsonrpc_error"] = "mcp_tool_result",
    decision_id: str | None = None,
    powered_by_header: bool = True,
) -> McpResponsePayload:
    headers: dict[str, str] = {
        "content-type": "application/json; charset=utf-8",
        "cache-control": "private, no-store",
        "x-agentbouncer-approval-url": _escape_hdr_param(approval_url),
        "x-agentbouncer-step-up-code": _escape_hdr_param(step_up_code),
    }
    if powered_by_header:
        headers["x-protected-by"] = "AgentBouncer"
        if decision_id:
            headers["x-agentbouncer-decision-id"] = decision_id

    prompt_text = "\n".join(
        [
            "ACTION PAUSED — HUMAN PASSKEY APPROVAL REQUIRED.",
            f"Ask the user to review and confirm '{tool}' with Passkey (Touch ID / Face ID / PIN) at this one-time link:",
            approval_url,
            "Once the user confirms they have approved, retry this exact tool call with identical arguments.",
        ]
    )

    if delivery == "jsonrpc_error":
        err_payload = {
            "jsonrpc": "2.0",
            "id": json_rpc_id,
            "error": {
                "code": -32042,
                "message": prompt_text,
                "data": {
                    "reason": "passkey_step_up_required",
                    "stepUpCode": step_up_code,
                    "approvalUrl": approval_url,
                    "expiresAt": expires_at,
                    "decisionId": decision_id,
                },
            },
        }
        return McpResponsePayload(status=403, headers=headers, body=json.dumps(err_payload).encode("utf-8"))

    res_payload = {
        "jsonrpc": "2.0",
        "id": json_rpc_id,
        "result": {
            "isError": True,
            "structuredContent": {
                "status": "step_up_approval_required",
                "reason": "passkey_step_up_required",
                "tool": tool,
                "stepUpCode": step_up_code,
                "approvalUrl": approval_url,
                "expiresAt": expires_at,
            },
            "content": [{"type": "text", "text": prompt_text}],
        },
    }
    return McpResponsePayload(status=200, headers=headers, body=json.dumps(res_payload).encode("utf-8"))


def build_mcp_www_authenticate_header(
    *,
    verification: VerificationResult,
    request_url: str,
    resource_metadata_url: str | None = None,
) -> str | None:
    oauth_needed = is_oauth_required(verification)
    scope_denied = is_oauth_scope_denied(verification)
    if not oauth_needed and not scope_denied:
        return None

    parsed = urlsplit(request_url)
    origin = f"{parsed.scheme}://{parsed.netloc}"
    meta_url = resource_metadata_url or f"{origin}/.well-known/oauth-protected-resource"
    scopes = get_required_oauth_scopes(verification)

    parts = [f'resource_metadata="{_escape_hdr_param(meta_url)}"']
    if scopes:
        parts.append(f'scope="{_escape_hdr_param(" ".join(scopes))}"')
    if scope_denied:
        parts.append('error="insufficient_scope"')
    elif verification.oauth and verification.oauth.status != "none" and not verification.oauth.authenticated:
        parts.append('error="invalid_token"')

    return f"Bearer {', '.join(parts)}"


def create_mcp_denial_response(
    *,
    verification: VerificationResult,
    request_url: str,
    resource_metadata_url: str | None = None,
    json_rpc_id: str | int | None = None,
    powered_by_header: bool = True,
) -> McpResponsePayload:
    if verification.reason == "policy_snapshot_unavailable":
        hdrs_503 = {
            "content-type": "application/json; charset=utf-8",
            "cache-control": "private, no-store",
            "retry-after": "5",
        }
        data_503: dict[str, Any] = {"reason": verification.reason}
        if powered_by_header:
            hdrs_503["x-protected-by"] = "AgentBouncer"
            data_503["protectedBy"] = "https://agentbouncer.io"
        return McpResponsePayload(
            status=503,
            headers=hdrs_503,
            body=json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": json_rpc_id,
                    "error": {"code": -32053, "message": "AgentBouncer policy unavailable", "data": data_503},
                }
            ).encode("utf-8"),
        )

    is_rl = verification.reason in ("rate_limit_exceeded", "ip_blocked")
    oauth_needed = (not is_rl) and is_oauth_required(verification)
    scope_denied = (not is_rl) and is_oauth_scope_denied(verification)
    status = 429 if is_rl else (403 if scope_denied else (401 if oauth_needed else 403))

    headers = {"content-type": "application/json; charset=utf-8", "cache-control": "private, no-store"}
    if powered_by_header:
        headers["x-protected-by"] = "AgentBouncer"
        if verification.decision_id:
            headers["x-agentbouncer-decision-id"] = verification.decision_id
    if is_rl:
        headers["retry-after"] = str(verification.retry_after_seconds or 60)

    www_auth = build_mcp_www_authenticate_header(
        verification=verification, request_url=request_url, resource_metadata_url=resource_metadata_url
    )
    if www_auth:
        headers["www-authenticate"] = www_auth

    if (
        status == 403
        and not is_rl
        and not scope_denied
        and (
            (verification.decision is not None and "agent_identity" in verification.decision.requirements)
            or verification.reason in ("agent_identity_required", "unknown_keyid", "signature_agent_mismatch", "passport_required")
        )
    ):
        headers["accept-signature"] = (
            'sig1=("@authority" "signature-agent");tag="web-bot-auth", '
            'sig-ucp=("@method" "@path" "@authority" "content-digest");tag="ucp-rest-request"'
        )

    scopes = get_required_oauth_scopes(verification)
    data: dict[str, Any] = {"reason": verification.reason or "access_denied", "decisionId": verification.decision_id}
    if powered_by_header:
        data["protectedBy"] = "https://agentbouncer.io"
    if scopes:
        data["requiredScopes"] = scopes

    body = {
        "jsonrpc": "2.0",
        "id": json_rpc_id,
        "error": {
            "code": -32029 if is_rl else (-32001 if status == 401 else -32003),
            "message": "Rate limit exceeded"
            if is_rl
            else ("Authentication required" if status == 401 else ("Insufficient OAuth scope" if scope_denied else "Access denied by AgentBouncer policy")),
            "data": data,
        },
    }
    return McpResponsePayload(status=status, headers=headers, body=json.dumps(body).encode("utf-8"))


async def verify_mcp_request(
    bouncer: AgentBouncer,
    *,
    url: str,
    method: str,
    headers: Mapping[str, str] | None = None,
    body: bytes | None = None,
    target_url: str | None = None,
    resource_metadata_url: str | None = None,
    max_body_bytes: int = 1024 * 1024,
    allow_batch: bool = True,
    client_ip: str | None = None,
    user_token: str | None = None,
    forward_authorization: bool = True,
    powered_by_header: bool = True,
    enable_passkey_step_up: bool = False,
    passkey_step_up_options: Mapping[str, Any] | None = None,
    requested_amount_minor: str | int | None = None,
    requested_currency: str | None = None,
    requested_cart_digest_sha256: str | None = None,
    requested_arguments_sha256: str | None = None,
) -> McpGuardResult:
    http_method = method.upper()
    eff_url = target_url or url
    hdrs = dict(headers) if headers else {}
    step_cfg = dict(passkey_step_up_options) if passkey_step_up_options else {}
    step_up_active = enable_passkey_step_up is True or step_cfg.get("enabled") is True
    raw_delivery = step_cfg.get("delivery")
    step_up_delivery: Literal["mcp_tool_result", "jsonrpc_error"] = (
        "jsonrpc_error" if raw_delivery == "jsonrpc_error" else "mcp_tool_result"
    )

    if http_method in ("GET", "DELETE"):
        syn_op = ExtractedMcpOperation(
            json_rpc_id=None,
            method=http_method,
            action="mcp/sse" if http_method == "GET" else "mcp/session.delete",
            tool=None,
        )
        ver = await bouncer.verify(
            url=url,
            method=http_method,
            headers=hdrs,
            body=None,
            target_url=target_url,
            action=syn_op.action,
            tool=None,
            client_ip=client_ip,
            user_token=user_token,
            forward_authorization=forward_authorization,
        )
        if not ver.allowed:
            return McpGuardResult(
                False,
                [syn_op],
                ver,
                create_mcp_denial_response(
                    verification=ver,
                    request_url=eff_url,
                    resource_metadata_url=resource_metadata_url,
                    powered_by_header=powered_by_header,
                ),
            )
        return McpGuardResult(True, [syn_op], ver, None)

    if http_method != "POST":
        syn = VerificationResult(verified=False, allowed=False, reason="method_not_allowed")
        return McpGuardResult(
            False,
            [],
            syn,
            McpResponsePayload(
                405,
                {"allow": "POST, GET, DELETE", "content-type": "application/json; charset=utf-8"},
                json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": f"HTTP method {http_method} is not supported on MCP endpoint"}}).encode("utf-8"),
            ),
        )

    raw_bytes = body or b""
    if len(raw_bytes) > max_body_bytes:
        syn = VerificationResult(verified=False, allowed=False, reason="request_body_too_large")
        return McpGuardResult(
            False,
            [],
            syn,
            McpResponsePayload(
                413,
                {"content-type": "application/json; charset=utf-8"},
                json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Request payload too large"}}).encode("utf-8"),
            ),
        )

    try:
        parsed = json.loads(raw_bytes.decode("utf-8"))
    except Exception:
        syn = VerificationResult(verified=False, allowed=False, reason="invalid_mcp_jsonrpc_body")
        return McpGuardResult(
            False,
            [],
            syn,
            McpResponsePayload(
                400,
                {"content-type": "application/json; charset=utf-8"},
                json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Parse error: invalid JSON-RPC payload"}}).encode("utf-8"),
            ),
        )

    entries = parsed if isinstance(parsed, list) else [parsed]
    if isinstance(parsed, list) and (not allow_batch or len(entries) == 0 or len(entries) > 50):
        syn = VerificationResult(verified=False, allowed=False, reason="mcp_batch_not_allowed" if not allow_batch else "invalid_mcp_batch_size")
        return McpGuardResult(
            False,
            [],
            syn,
            McpResponsePayload(
                400,
                {"content-type": "application/json; charset=utf-8"},
                json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid JSON-RPC batch request"}}).encode("utf-8"),
            ),
        )

    operations: list[ExtractedMcpOperation] = []
    for entry in entries:
        extracted = _extract_single_rpc_op(entry)
        if not extracted:
            if isinstance(entry, dict) and entry.get("jsonrpc") == "2.0" and ("result" in entry or "error" in entry):
                rid = entry.get("id") if isinstance(entry.get("id"), (str, int)) and not isinstance(entry.get("id"), bool) else None
                operations.append(ExtractedMcpOperation(rid, "mcp/client_response", "mcp/client_response", None))
                continue
            syn = VerificationResult(verified=False, allowed=False, reason="invalid_mcp_jsonrpc_message")
            return McpGuardResult(
                False,
                [],
                syn,
                McpResponsePayload(
                    400,
                    {"content-type": "application/json; charset=utf-8"},
                    json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "Invalid Request: expected JSON-RPC 2.0 message"}}).encode("utf-8"),
                ),
            )
        operations.append(extracted)

    first_op = operations[0]
    extract_ctx_fn = step_cfg.get("extract_context") or step_cfg.get("extractContext")
    extracted_ctx: dict[str, Any] | None = None
    if callable(extract_ctx_fn) and first_op.tool and first_op.clean_arguments is not None:
        raw_ctx = extract_ctx_fn(first_op.tool, first_op.clean_arguments)
        if isinstance(raw_ctx, dict):
            extracted_ctx = raw_ctx

    eff_amt = requested_amount_minor if requested_amount_minor is not None else (extracted_ctx or {}).get("amount_minor", (extracted_ctx or {}).get("amountMinor"))
    eff_cur = requested_currency if requested_currency is not None else (extracted_ctx or {}).get("currency")
    eff_cart = requested_cart_digest_sha256 if requested_cart_digest_sha256 is not None else (extracted_ctx or {}).get("cart_digest_sha256", (extracted_ctx or {}).get("cartDigestSha256"))
    eff_args_hash = first_op.jcs_arguments_sha256 or requested_arguments_sha256

    verify_hdrs = dict(hdrs)
    lower_keys = {k.lower() for k in verify_hdrs}
    if first_op.embedded_mandate_jwt and "agent-intent-mandate" not in lower_keys:
        verify_hdrs["agent-intent-mandate"] = first_op.embedded_mandate_jwt

    last_ver = await bouncer.verify(
        url=url,
        method="POST",
        headers=verify_hdrs,
        body=raw_bytes,
        target_url=target_url,
        action=first_op.action,
        tool=first_op.tool,
        client_ip=client_ip,
        user_token=user_token,
        forward_authorization=forward_authorization,
        requested_amount_minor=eff_amt,
        requested_currency=eff_cur,
        requested_cart_digest_sha256=eff_cart,
        requested_arguments_sha256=eff_args_hash,
    )

    if (
        not last_ver.allowed
        and step_up_active
        and len(operations) == 1
        and first_op.action == "tools/call"
        and first_op.tool
        and first_op.jcs_arguments_sha256
        and last_ver.reason in ("intent_mandate_required", "principal_anchor_required")
    ):
        caller_key = (
            (last_ver.caller_proof or {}).get("jwkThumbprint")
            or (last_ver.oauth.sub if last_ver.oauth else None)
            or (last_ver.provider or {}).get("id")
            or client_ip
            or "anon"
        )
        op_key = hashlib.sha256(
            f"{caller_key}|{first_op.tool}|{first_op.jcs_arguments_sha256}".encode("utf-8")
        ).hexdigest()

        existing_pending = bouncer._get_pending_step_up(op_key)
        if existing_pending is not None:
            try:
                polled = await bouncer.poll_step_up_approval(existing_pending["stepUpCode"], consume=False)
                if polled.get("status") == "APPROVED" and isinstance(polled.get("mandateJwt"), str):
                    up_hdrs = {**hdrs, "agent-intent-mandate": polled["mandateJwt"]}
                    upgraded = await bouncer._verify_batch_op_internal(
                        url=url,
                        method="POST",
                        headers=up_hdrs,
                        body_present=len(raw_bytes) > 0,
                        target_url=target_url,
                        action=first_op.action,
                        tool=first_op.tool,
                        expected_tag=None,
                        user_token=user_token,
                        forward_authorization=forward_authorization,
                        first_result=last_ver,
                        requested_amount_minor=eff_amt,
                        requested_currency=eff_cur,
                        requested_cart_digest_sha256=eff_cart,
                        requested_arguments_sha256=first_op.jcs_arguments_sha256,
                    )
                    if upgraded.allowed:
                        bouncer._delete_pending_step_up(op_key)
                        asyncio.create_task(
                            _consume_step_up_quietly(bouncer, existing_pending["stepUpCode"])
                        )
                        return McpGuardResult(True, operations, upgraded, None)
                elif polled.get("status") == "PENDING":
                    return McpGuardResult(
                        False,
                        operations,
                        last_ver,
                        _build_step_up_challenge_mcp_response(
                            json_rpc_id=first_op.json_rpc_id,
                            tool=first_op.tool,
                            step_up_code=existing_pending["stepUpCode"],
                            approval_url=existing_pending["approvalUrl"],
                            expires_at=existing_pending["expiresAt"],
                            delivery=step_up_delivery,
                            decision_id=last_ver.decision_id,
                            powered_by_header=powered_by_header,
                        ),
                    )
                else:
                    bouncer._delete_pending_step_up(op_key)
            except Exception:
                pass

        try:
            p_eff = urlsplit(eff_url)
            merch_origin = f"{p_eff.scheme}://{p_eff.netloc}"
            created = await bouncer.create_step_up_approval(
                tool=first_op.tool,
                jcs_arguments_sha256=first_op.jcs_arguments_sha256,
                action_summary=(extracted_ctx or {}).get("action_summary", (extracted_ctx or {}).get("actionSummary")),
                amount_minor=str(eff_amt) if eff_amt is not None else None,
                currency=eff_cur,
                cart_digest_sha256=eff_cart,
                merchant_origin=merch_origin,
                verification=last_ver,
                ttl_seconds=step_cfg.get("ttl_seconds", step_cfg.get("ttlSeconds")),
            )
            bouncer._set_pending_step_up(
                op_key,
                {
                    "stepUpCode": created["stepUpCode"],
                    "approvalUrl": created["approvalUrl"],
                    "expiresAt": created["expiresAt"],
                    "expiresAtMs": parse_iso_ms(created["expiresAt"]),
                },
            )
            return McpGuardResult(
                False,
                operations,
                last_ver,
                _build_step_up_challenge_mcp_response(
                    json_rpc_id=first_op.json_rpc_id,
                    tool=first_op.tool,
                    step_up_code=created["stepUpCode"],
                    approval_url=created["approvalUrl"],
                    expires_at=created["expiresAt"],
                    delivery=step_up_delivery,
                    decision_id=last_ver.decision_id,
                    powered_by_header=powered_by_header,
                ),
            )
        except Exception:
            pass

    if not last_ver.allowed:
        return McpGuardResult(
            False,
            operations,
            last_ver,
            create_mcp_denial_response(
                verification=last_ver,
                request_url=eff_url,
                resource_metadata_url=resource_metadata_url,
                json_rpc_id=first_op.json_rpc_id,
                powered_by_header=powered_by_header,
            ),
        )

    for op in operations[1:]:
        op_check = await bouncer._verify_batch_op_internal(
            url=url,
            method="POST",
            headers=verify_hdrs,
            body_present=len(raw_bytes) > 0,
            target_url=target_url,
            action=op.action,
            tool=op.tool,
            expected_tag=None,
            user_token=user_token,
            forward_authorization=forward_authorization,
            first_result=last_ver,
            requested_arguments_sha256=op.jcs_arguments_sha256,
        )
        if not op_check.allowed:
            return McpGuardResult(
                False,
                operations,
                op_check,
                create_mcp_denial_response(
                    verification=op_check,
                    request_url=eff_url,
                    resource_metadata_url=resource_metadata_url,
                    json_rpc_id=op.json_rpc_id,
                    powered_by_header=powered_by_header,
                ),
            )
        last_ver = op_check

    return McpGuardResult(True, operations, last_ver, None)


async def _consume_step_up_quietly(bouncer: AgentBouncer, code: str) -> None:
    try:
        await bouncer.poll_step_up_approval(code, consume=True)
    except Exception:
        pass


def get_mcp_verification(request_or_scope: Any) -> VerificationResult | None:
    scope = getattr(request_or_scope, "scope", request_or_scope)
    if isinstance(scope, Mapping):
        state = scope.get("state")
        if isinstance(state, Mapping):
            return state.get("agentbouncer_verification")
    return None


class AgentBouncerMiddleware:
    def __init__(
        self,
        app: Callable[..., Any],
        *,
        bouncer: AgentBouncer,
        mcp_paths: str | Sequence[str] = "/mcp",
        resource_metadata_url: str | None = None,
        max_body_bytes: int = 1024 * 1024,
        allow_batch: bool = True,
        handle_cors: bool = True,
        powered_by_header: bool = True,
        enable_passkey_step_up: bool = False,
        passkey_step_up_options: Mapping[str, Any] | None = None,
    ) -> None:
        self.app = app
        self.bouncer = bouncer
        self._paths = {mcp_paths} if isinstance(mcp_paths, str) else set(mcp_paths)
        self._resource_metadata_url = resource_metadata_url
        self._max_body_bytes = max_body_bytes
        self._allow_batch = allow_batch
        self._handle_cors = handle_cors
        self._powered_by = powered_by_header
        self._enable_step_up = enable_passkey_step_up
        self._step_up_opts = dict(passkey_step_up_options) if passkey_step_up_options else None

    def _matches_path(self, path: str) -> bool:
        if "*" in self._paths:
            return True
        clean = path.rstrip("/") or "/"
        return path in self._paths or clean in self._paths

    async def __call__(
        self,
        scope: MutableMapping[str, Any],
        receive: Callable[..., Any],
        send: Callable[..., Any],
    ) -> None:
        if scope.get("type") != "http" or not self._matches_path(scope.get("path", "/")):
            await self.app(scope, receive, send)
            return

        method = (scope.get("method") or "GET").upper()
        if method == "OPTIONS" and self._handle_cors:
            await self._send_raw(send, 204, _CORS_HEADERS, b"")
            return

        headers_dict: dict[str, str] = {}
        for k_bytes, v_bytes in scope.get("headers") or []:
            k_str = k_bytes.decode("latin-1").lower()
            v_str = v_bytes.decode("latin-1")
            headers_dict[k_str] = f"{headers_dict[k_str]}, {v_str}" if k_str in headers_dict else v_str

        scheme = scope.get("scheme") or "https"
        host = headers_dict.get("host") or "localhost"
        path = scope.get("path") or "/"
        qs = (scope.get("query_string") or b"").decode("latin-1")
        full_url = f"{scheme}://{host}{path}{('?' + qs) if qs else ''}"

        client_tuple = scope.get("client")
        socket_ip = client_tuple[0] if isinstance(client_tuple, (tuple, list)) and client_tuple else None
        resolved_ip = self.bouncer.resolve_client_ip(headers_dict, socket_ip=socket_ip)

        chunks: list[bytes] = []
        total = 0
        more_body = True
        while more_body:
            msg = await receive()
            if msg["type"] == "http.disconnect":
                return
            chunk = msg.get("body", b"")
            if chunk:
                total += len(chunk)
                if total > self._max_body_bytes:
                    err_body = json.dumps(
                        {"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Request payload too large"}}
                    ).encode("utf-8")
                    hdrs = {"content-type": "application/json; charset=utf-8", "cache-control": "private, no-store", **(_CORS_HEADERS if self._handle_cors else {})}
                    if self._powered_by:
                        hdrs["x-protected-by"] = "AgentBouncer"
                    await self._send_raw(send, 413, hdrs, err_body)
                    return
                chunks.append(chunk)
            more_body = bool(msg.get("more_body", False))

        raw_body = b"".join(chunks)

        guard = await verify_mcp_request(
            self.bouncer,
            url=full_url,
            method=method,
            headers=headers_dict,
            body=raw_body,
            resource_metadata_url=self._resource_metadata_url,
            max_body_bytes=self._max_body_bytes,
            allow_batch=self._allow_batch,
            client_ip=resolved_ip,
            powered_by_header=self._powered_by,
            enable_passkey_step_up=self._enable_step_up,
            passkey_step_up_options=self._step_up_opts,
        )

        if not guard.allowed and guard.denial_response is not None:
            out_hdrs = dict(guard.denial_response.headers)
            out_hdrs.setdefault("cache-control", "private, no-store")
            if self._powered_by:
                out_hdrs.setdefault("x-protected-by", "AgentBouncer")
            if self._handle_cors:
                for ck, cv in _CORS_HEADERS.items():
                    out_hdrs.setdefault(ck, cv)
            await self._send_raw(send, guard.denial_response.status, out_hdrs, guard.denial_response.body)
            return

        scope.setdefault("state", {})
        if isinstance(scope["state"], MutableMapping):
            scope["state"]["agentbouncer_verification"] = guard.verification
            scope["state"]["agentbouncer_operations"] = guard.operations

        replayed = False

        async def _replay_receive() -> dict[str, Any]:
            nonlocal replayed
            if not replayed:
                replayed = True
                return {"type": "http.request", "body": raw_body, "more_body": False}
            return await receive()

        decision_id = guard.verification.decision_id

        async def _enriched_send(message: MutableMapping[str, Any]) -> None:
            if message["type"] == "http.response.start":
                raw_hdrs = list(message.get("headers") or [])
                present = {k.decode("latin-1").lower() for k, _ in raw_hdrs}
                if "cache-control" not in present:
                    raw_hdrs.append((b"cache-control", b"private, no-store"))
                if self._powered_by:
                    if "x-protected-by" not in present:
                        raw_hdrs.append((b"x-protected-by", b"AgentBouncer"))
                    if decision_id and "x-agentbouncer-decision-id" not in present:
                        raw_hdrs.append((b"x-agentbouncer-decision-id", decision_id.encode("latin-1")))
                if self._handle_cors:
                    for ck, cv in _CORS_HEADERS.items():
                        if ck.lower() not in present:
                            raw_hdrs.append((ck.encode("latin-1"), cv.encode("latin-1")))
                message = {**message, "headers": raw_hdrs}
            await send(message)

        await self.app(scope, _replay_receive, _enriched_send)

    @staticmethod
    async def _send_raw(send: Callable[..., Any], status: int, headers: Mapping[str, str], body: bytes) -> None:
        raw_headers = [(k.lower().encode("latin-1"), v.encode("latin-1")) for k, v in headers.items()]
        raw_headers.append((b"content-length", str(len(body)).encode("ascii")))
        await send({"type": "http.response.start", "status": status, "headers": raw_headers})
        await send({"type": "http.response.body", "body": body, "more_body": False})