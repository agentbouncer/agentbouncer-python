# src/agentbouncer_sdk/commerce.py
from __future__ import annotations

import base64
import hashlib
import hmac
import inspect
import json
import time
import uuid
from dataclasses import dataclass
from typing import Any, Awaitable, Callable, Literal, Mapping, MutableMapping, Protocol, Sequence, cast
from urllib.parse import urlsplit

from .client import AgentBouncer
from .digest import create_content_digest
from .errors import AgentBouncerError
from .jwk_crypto import load_private_jwk_signer, now_iso_utc
from .mandates import ThreeLayerIdentityContext
from .mcp import _CORS_HEADERS, verify_mcp_request
from .receipts import (
    AgentActionAuditReceiptV2,
    compute_jcs_arguments_sha256,
    create_audit_receipt_v2,
)
from .signer import SignedRequest, derive_rfc9421_components, sf_string
from .types import VerificationResult

MUTATING_COMMERCE_TOOLS = frozenset(
    {
        "create_checkout",
        "update_checkout",
        "complete_checkout",
        "cancel_checkout",
        "create_cart",
        "update_cart",
        "cancel_cart",
        "create_checkout_session",
        "update_checkout_session",
        "complete_checkout_session",
        "cancel_checkout_session",
    }
)

UCP_COMMERCE_TOOLS = frozenset(
    {
        "search_catalog",
        "lookup_catalog",
        "get_product",
        "create_cart",
        "get_cart",
        "update_cart",
        "cancel_cart",
        "create_checkout",
        "get_checkout",
        "update_checkout",
        "complete_checkout",
        "cancel_checkout",
    }
)

CommerceProtocolName = Literal[
    "google_ucp",
    "ucp",
    "acp",
    "visa_tap",
    "mastercard_agent_pay",
    "web-bot-auth",
    "oauth",
    "unverified",
]


def build_ucp_discovery_profile(
    *,
    public_keys: Sequence[Mapping[str, Any]],
    mcp_endpoint: str | None = None,
    rest_endpoint: str | None = None,
    version: str = "2026-08-25",
    enable_catalog: bool = True,
    enable_cart: bool = False,
    enable_checkout: bool = True,
    enable_order_webhooks: bool = True,
    enable_fulfillment: bool = False,
    enable_discount: bool = False,
    payment_handlers: Mapping[str, Any] | None = None,
    extra_capabilities: Mapping[str, Any] | None = None,
    include_legacy_signing_keys: bool = False,
) -> dict[str, Any]:
    if not mcp_endpoint and not rest_endpoint:
        raise AgentBouncerError(
            "At least one of mcp_endpoint or rest_endpoint is required for UCP discovery.",
            code="invalid_ucp_discovery_config",
        )

    spec_base = f"https://ucp.dev/{version}"
    services: list[dict[str, Any]] = []
    if mcp_endpoint:
        services.append(
            {
                "version": version,
                "transport": "mcp",
                "endpoint": mcp_endpoint,
                "spec": f"{spec_base}/specification/overview",
                "schema": f"{spec_base}/services/shopping/openrpc.json",
            }
        )
    if rest_endpoint:
        services.append(
            {
                "version": version,
                "transport": "rest",
                "endpoint": rest_endpoint,
                "spec": f"{spec_base}/specification/overview",
                "schema": f"{spec_base}/services/shopping/rest.openapi.json",
            }
        )

    def _cap(name: str, extra: Mapping[str, Any] | None = None) -> list[dict[str, Any]]:
        entry: dict[str, Any] = {
            "version": version,
            "spec": f"{spec_base}/specification/{name}",
            "schema": f"{spec_base}/schemas/shopping/{name}.json",
        }
        if extra:
            entry.update(extra)
        return [entry]

    capabilities: dict[str, Any] = {}
    if enable_checkout:
        capabilities["dev.ucp.shopping.checkout"] = _cap("checkout")
    if enable_catalog:
        capabilities["dev.ucp.shopping.catalog.search"] = _cap("catalog")
        capabilities["dev.ucp.shopping.catalog.lookup"] = _cap("catalog")
    if enable_cart:
        capabilities["dev.ucp.shopping.cart"] = _cap("cart")
    if enable_order_webhooks:
        capabilities["dev.ucp.shopping.order"] = _cap("order")
    if enable_fulfillment:
        capabilities["dev.ucp.shopping.fulfillment"] = _cap("fulfillment", {"extends": "dev.ucp.shopping.checkout"})
    if enable_discount:
        capabilities["dev.ucp.shopping.discount"] = _cap("discount", {"extends": "dev.ucp.shopping.checkout"})
    if extra_capabilities:
        capabilities.update(extra_capabilities)

    private_fields = {"d", "p", "q", "dp", "dq", "qi"}
    clean_keys = [{k: v for k, v in key.items() if k not in private_fields} for key in public_keys]

    doc: dict[str, Any] = {
        "ucp": {
            "version": version,
            "services": {"dev.ucp.shopping": services},
            "capabilities": capabilities,
            "payment_handlers": dict(payment_handlers) if payment_handlers else {},
        },
        "keys": clean_keys,
    }
    if include_legacy_signing_keys:
        doc["signing_keys"] = clean_keys
    return doc


def build_acp_discovery_document(
    *,
    mcp_endpoint: str | None = None,
    api_base_url: str | None = None,
    version: str = "2026-04-17",
    supported_versions: Sequence[str] | None = None,
    transports: Sequence[Literal["mcp", "rest"]] | None = None,
    services: Sequence[str] | None = None,
    supported_currencies: Sequence[str] | None = None,
    payment_methods: Sequence[str] | None = None,
    documentation_url: str | None = None,
) -> dict[str, Any]:
    resolved_transports = list(transports) if transports else [
        *(["mcp"] if mcp_endpoint else []),
        *(["rest"] if api_base_url else []),
    ]
    if not resolved_transports:
        raise AgentBouncerError(
            "At least one transport (mcp_endpoint or api_base_url) is required for ACP discovery.",
            code="invalid_acp_discovery_config",
        )

    proto: dict[str, Any] = {
        "name": "acp",
        "version": version,
        "supported_versions": list(supported_versions) if supported_versions else [version],
    }
    if documentation_url:
        proto["documentation_url"] = documentation_url

    caps: dict[str, Any] = {
        "services": list(services) if services else ["catalog", "checkout", "orders"],
        "supported_currencies": list(supported_currencies) if supported_currencies else ["USD"],
    }
    if payment_methods:
        caps["payment_methods"] = list(payment_methods)

    doc: dict[str, Any] = {
        "protocol": proto,
        "transports": resolved_transports,
        "capabilities": caps,
    }
    if api_base_url:
        doc["api_base_url"] = api_base_url
    if mcp_endpoint:
        doc["mcp_endpoint"] = mcp_endpoint
    return doc


@dataclass(frozen=True)
class StoredIdempotentResponse:
    payload_hash: str
    status: int
    headers: dict[str, str]
    body: bytes
    expires_at_ms: int


class IdempotencyStore(Protocol):
    async def get(self, key: str) -> StoredIdempotentResponse | None: ...
    async def set(self, key: str, entry: StoredIdempotentResponse) -> None: ...


class MemoryIdempotencyStore:
    def __init__(self, max_entries: int = 50_000) -> None:
        self._max_entries = max_entries
        self._entries: dict[str, StoredIdempotentResponse] = {}

    async def get(self, key: str) -> StoredIdempotentResponse | None:
        now_ms = int(time.time() * 1000)
        entry = self._entries.get(key)
        if entry is None:
            return None
        if entry.expires_at_ms <= now_ms:
            self._entries.pop(key, None)
            return None
        return entry

    async def set(self, key: str, entry: StoredIdempotentResponse) -> None:
        now_ms = int(time.time() * 1000)
        if len(self._entries) >= self._max_entries:
            self._entries = {k: v for k, v in self._entries.items() if v.expires_at_ms > now_ms}
            if len(self._entries) >= self._max_entries:
                self._entries.pop(next(iter(self._entries)))
        self._entries[key] = entry


def extract_idempotency_key(headers: Mapping[str, str], mcp_rpc_payload: Any = None) -> str | None:
    for k, v in headers.items():
        if k.lower() == "idempotency-key" and v.strip():
            trimmed = v.strip()
            if len(trimmed) <= 255:
                return trimmed

    if isinstance(mcp_rpc_payload, dict):
        params = mcp_rpc_payload.get("params")
        if isinstance(params, dict):
            args = params.get("arguments")
            if isinstance(args, dict):
                meta = args.get("meta")
                if isinstance(meta, dict):
                    raw_meta_key = meta.get("idempotency-key")
                    if isinstance(raw_meta_key, str) and raw_meta_key.strip():
                        return raw_meta_key.strip()[:255]
                raw_arg_key = args.get("idempotency_key")
                if isinstance(raw_arg_key, str) and raw_arg_key.strip():
                    return raw_arg_key.strip()[:255]
    return None


def compute_idempotency_payload_hash(scope: str, raw_payload: str | bytes) -> str:
    payload_bytes = raw_payload.encode("utf-8") if isinstance(raw_payload, str) else raw_payload
    return hashlib.sha256(f"{scope}\0".encode("utf-8") + payload_bytes).hexdigest()


def sign_ucp_order_webhook(
    *,
    url: str,
    payload: Any,
    private_jwk: Mapping[str, Any],
    merchant_profile_url: str,
    key_id: str | None = None,
    webhook_id: str | None = None,
    idempotency_key: str | None = None,
    tag: str = "ucp-rest-request",
    expires_in_seconds: int = 300,
    headers: Mapping[str, str] | None = None,
) -> SignedRequest:
    resolved_kid = (key_id or (private_jwk.get("kid") if isinstance(private_jwk.get("kid"), str) else "") or "").strip()
    if not resolved_kid:
        raise AgentBouncerError("A signing key ID (kid) is required for UCP webhooks.", code="missing_signing_key_id")

    profile_url = merchant_profile_url.strip()
    if not profile_url.startswith("https://"):
        raise AgentBouncerError(
            "merchant_profile_url must be an https:// URL pointing to /.well-known/ucp.",
            code="invalid_merchant_profile_url",
        )

    sig_alg, sign_fn = load_private_jwk_signer(private_jwk)
    body_bytes = json.dumps(payload, separators=(",", ":"), ensure_ascii=False).encode("utf-8")
    content_digest = create_content_digest(body_bytes)

    now_sec = int(time.time())
    expires_sec = now_sec + max(10, min(expires_in_seconds, 300))
    wh_id = (webhook_id or "").strip() or str(uuid.uuid4())
    idem_key = (idempotency_key or "").strip() or wh_id
    ucp_agent_val = f"profile={sf_string(profile_url)}"
    clean_tag = tag.strip() or "ucp-rest-request"

    out_headers: dict[str, str] = dict(headers) if headers else {}
    out_headers["Content-Type"] = "application/json; charset=utf-8"
    out_headers["Content-Digest"] = content_digest
    out_headers["UCP-Agent"] = ucp_agent_val
    out_headers["Idempotency-Key"] = idem_key
    out_headers["Webhook-Id"] = wh_id
    out_headers["Webhook-Timestamp"] = str(now_sec)

    lower_map = {k.lower(): v.strip() for k, v in out_headers.items()}
    derived = derive_rfc9421_components(url, "POST")
    has_query = bool(urlsplit(url).query)

    covered = [
        "@method",
        "@authority",
        "@path",
        *(["@query"] if has_query else []),
        "content-type",
        "content-digest",
        "idempotency-key",
        "ucp-agent",
        "webhook-id",
        "webhook-timestamp",
    ]

    covered_ser = " ".join(sf_string(c) for c in covered)
    sig_params = (
        f"({covered_ser})"
        f";created={now_sec}"
        f";expires={expires_sec}"
        f";keyid={sf_string(resolved_kid)}"
        f";alg={sf_string(sig_alg)}"
        f";tag={sf_string(clean_tag)}"
    )

    base_lines = [
        f"{sf_string(c)}: {derived[c] if c.startswith('@') else lower_map[c]}"
        for c in covered
    ]
    base_lines.append(f'"@signature-params": {sig_params}')

    raw_sig = sign_fn("\n".join(base_lines).encode("utf-8"))
    sig_b64 = base64.b64encode(raw_sig).decode("ascii")

    out_headers["Signature-Input"] = f"sig-ucp={sig_params}"
    out_headers["Signature"] = f"sig-ucp=:{sig_b64}:"

    return SignedRequest(url=url, method="POST", headers=out_headers, body=body_bytes)


def sign_acp_order_webhook(
    *,
    url: str,
    payload: Any,
    webhook_secret: str,
    api_version: str = "2026-04-17",
    timestamp_seconds: int | None = None,
    idempotency_key: str | None = None,
    request_id: str | None = None,
    headers: Mapping[str, str] | None = None,
) -> SignedRequest:
    if not webhook_secret:
        raise AgentBouncerError("webhook_secret is required for ACP order webhooks.", code="missing_webhook_secret")

    raw_text = json.dumps(payload, separators=(",", ":"), ensure_ascii=False)
    body_bytes = raw_text.encode("utf-8")
    t = timestamp_seconds if timestamp_seconds is not None else int(time.time())
    mac = hmac.new(webhook_secret.encode("utf-8"), f"{t}.{raw_text}".encode("utf-8"), hashlib.sha256).hexdigest()

    out_headers: dict[str, str] = dict(headers) if headers else {}
    out_headers["Content-Type"] = "application/json; charset=utf-8"
    out_headers["API-Version"] = api_version
    out_headers["Merchant-Signature"] = f"t={t},v1={mac}"
    out_headers["Idempotency-Key"] = idempotency_key or str(uuid.uuid4())
    out_headers["Request-Id"] = request_id or str(uuid.uuid4())

    return SignedRequest(url=url, method="POST", headers=out_headers, body=body_bytes)


def verify_acp_webhook_signature(
    *,
    raw_body: str | bytes,
    merchant_signature_header: str | None,
    webhook_secret: str,
    tolerance_seconds: int = 300,
    now_seconds: int | None = None,
) -> bool:
    if not merchant_signature_header or not webhook_secret:
        return False

    ts: int | None = None
    sigs: list[str] = []
    for part in merchant_signature_header.split(","):
        kv = part.strip().split("=", 1)
        if len(kv) != 2:
            continue
        k, v = kv[0].strip(), kv[1].strip()
        if k == "t" and v.isdigit():
            ts = int(v)
        elif k == "v1" and len(v) == 64:
            sigs.append(v.lower())

    if ts is None or not sigs:
        return False

    now_sec = now_seconds if now_seconds is not None else int(time.time())
    if abs(now_sec - ts) > tolerance_seconds:
        return False

    body_text = raw_body if isinstance(raw_body, str) else raw_body.decode("utf-8")
    expected = hmac.new(webhook_secret.encode("utf-8"), f"{ts}.{body_text}".encode("utf-8"), hashlib.sha256).hexdigest()
    return any(hmac.compare_digest(cand, expected) for cand in sigs)


@dataclass(frozen=True)
class CommerceAuditReceipt:
    receipt_id: str
    decision_id: str | None
    verified_at: str
    protocol: CommerceProtocolName
    tool: str
    idempotency_key: str | None
    arguments_sha256: str
    content_digest: str | None
    content_digest_covered: bool
    provider_id: str | None
    provider_slug: str | None
    signature_agent: str | None
    keyid: str | None
    tag: str | None
    bundle_id: str | None
    bundle_sha256: str | None
    v2: AgentActionAuditReceiptV2 | None = None
    receipt_jws: str | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "receiptId": self.receipt_id,
            "decisionId": self.decision_id,
            "verifiedAt": self.verified_at,
            "protocol": self.protocol,
            "tool": self.tool,
            "idempotencyKey": self.idempotency_key,
            "argumentsSha256": self.arguments_sha256,
            "contentDigest": self.content_digest,
            "contentDigestCovered": self.content_digest_covered,
            "providerId": self.provider_id,
            "providerSlug": self.provider_slug,
            "signatureAgent": self.signature_agent,
            "keyid": self.keyid,
            "tag": self.tag,
            "bundleId": self.bundle_id,
            "bundleSha256": self.bundle_sha256,
            "v2": self.v2.to_dict() if self.v2 else None,
            "receiptJws": self.receipt_jws,
        }


def build_commerce_audit_receipt(
    *,
    verification: VerificationResult,
    tool: str,
    arguments_payload: Any,
    idempotency_key: str | None = None,
    merchant_origin: str | None = None,
    signing_private_jwk: Mapping[str, Any] | None = None,
) -> CommerceAuditReceipt:
    schemes = {p.scheme for p in verification.passports if p.status == "verified"}
    req = verification.request or {}

    protocol: CommerceProtocolName
    if "google_ucp" in schemes:
        protocol = "google_ucp"
    elif "ucp" in schemes or req.get("protocol") == "ucp":
        protocol = "ucp"
    elif "acp" in schemes:
        protocol = "acp"
    elif req.get("protocol") == "visa_tap":
        protocol = "visa_tap"
    elif req.get("protocol") == "mastercard_agent_pay":
        protocol = "mastercard_agent_pay"
    elif verification.tag == "web-bot-auth":
        protocol = "web-bot-auth"
    elif verification.oauth and verification.oauth.authenticated:
        protocol = "oauth"
    else:
        protocol = "unverified"

    args_hash = compute_jcs_arguments_sha256(arguments_payload)

    prov = verification.provider or {}
    agent = verification.agent or {}
    snap = verification.snapshot or {}
    cp_proof = verification.caller_proof or {}

    v2_rcpt: AgentActionAuditReceiptV2 | None = None
    rcpt_jws: str | None = None

    if isinstance(verification.identity_layers, ThreeLayerIdentityContext):
        built = create_audit_receipt_v2(
            decision_id=verification.decision_id,
            issued_at=verification.verified_at,
            merchant_origin=merchant_origin,
            protocol=protocol,
            mcp_method="tools/call",
            tool=tool,
            idempotency_key=idempotency_key,
            arguments_payload=arguments_payload,
            content_digest=req.get("contentDigest"),
            content_digest_covered=bool(req.get("contentDigestCovered", False)),
            identity_layers=verification.identity_layers,
            caller_signature_input=cp_proof.get("signatureInput"),
            caller_signature_sha256=cp_proof.get("signatureSha256"),
            bundle_id=snap.get("bundleId"),
            bundle_sha256=snap.get("bundleSha256"),
            signing_private_jwk=signing_private_jwk,
        )
        v2_rcpt = built.receipt
        rcpt_jws = built.receipt_jws

    return CommerceAuditReceipt(
        receipt_id=v2_rcpt.receipt_id if v2_rcpt else f"ab_rcpt_{uuid.uuid4().hex}",
        decision_id=verification.decision_id,
        verified_at=v2_rcpt.issued_at if v2_rcpt else (verification.verified_at or now_iso_utc()),
        protocol=protocol,
        tool=tool,
        idempotency_key=idempotency_key,
        arguments_sha256=args_hash,
        content_digest=req.get("contentDigest"),
        content_digest_covered=bool(req.get("contentDigestCovered", False)),
        provider_id=prov.get("id"),
        provider_slug=prov.get("slug"),
        signature_agent=agent.get("signatureAgent"),
        keyid=agent.get("keyid"),
        tag=verification.tag,
        bundle_id=snap.get("bundleId"),
        bundle_sha256=snap.get("bundleSha256"),
        v2=v2_rcpt,
        receipt_jws=rcpt_jws,
    )


def format_ucp_mcp_tool_result(structured_payload: Mapping[str, Any]) -> dict[str, Any]:
    data = dict(structured_payload)
    return {
        "structuredContent": data,
        "content": [{"type": "text", "text": json.dumps(data, ensure_ascii=False)}],
    }


def ensure_ucp_structured_content(
    rpc_response_obj: Any,
    on_auto_hydrated: Callable[[str], None] | None = None,
) -> tuple[bool, Any]:
    if not isinstance(rpc_response_obj, dict):
        return (False, rpc_response_obj)
    res = rpc_response_obj.get("result")
    if not isinstance(res, dict) or isinstance(res.get("structuredContent"), dict):
        return (False, rpc_response_obj)

    content = res.get("content")
    if isinstance(content, list) and content and isinstance(content[0], dict):
        first = content[0]
        txt = first.get("text")
        if first.get("type") == "text" and isinstance(txt, str) and txt.strip().startswith("{"):
            try:
                parsed = json.loads(txt)
                if isinstance(parsed, dict):
                    if on_auto_hydrated:
                        on_auto_hydrated(
                            "AgentBouncer UCP Guard: result.structuredContent was missing on UCP MCP tool response; auto-hydrated from result.content[0].text."
                        )
                    return (
                        True,
                        {**rpc_response_obj, "result": {**res, "structuredContent": parsed}},
                    )
            except Exception:
                pass

    return (False, rpc_response_obj)


@dataclass(frozen=True)
class CommerceToolContext:
    headers: Mapping[str, str]
    verification: VerificationResult
    tool: str
    idempotency_key: str | None
    receipt: CommerceAuditReceipt


CommerceHandlerFn = Callable[
    [dict[str, Any], CommerceToolContext],
    dict[str, Any] | Awaitable[dict[str, Any]],
]


class CommerceMcpRouter:
    def __init__(
        self,
        *,
        create_checkout: CommerceHandlerFn,
        complete_checkout: CommerceHandlerFn,
        search_catalog: CommerceHandlerFn | None = None,
        lookup_catalog: CommerceHandlerFn | None = None,
        get_product: CommerceHandlerFn | None = None,
        create_cart: CommerceHandlerFn | None = None,
        get_cart: CommerceHandlerFn | None = None,
        update_cart: CommerceHandlerFn | None = None,
        cancel_cart: CommerceHandlerFn | None = None,
        get_checkout: CommerceHandlerFn | None = None,
        update_checkout: CommerceHandlerFn | None = None,
        cancel_checkout: CommerceHandlerFn | None = None,
        server_name: str = "agentbouncer-commerce-mcp",
        server_version: str = "1.3.0",
        merchant_origin: str | None = None,
        receipt_signing_jwk: Mapping[str, Any] | None = None,
    ) -> None:
        self._server_name = server_name
        self._server_version = server_version
        self._merchant_origin = merchant_origin
        self._receipt_signing_jwk = dict(receipt_signing_jwk) if receipt_signing_jwk else None
        self._tools: dict[str, tuple[str, dict[str, Any], CommerceHandlerFn]] = {}

        def _reg(name: str, desc: str, req_props: list[str], fn: CommerceHandlerFn | None) -> None:
            if fn is None:
                return
            schema: dict[str, Any] = {"type": "object", "additionalProperties": True}
            if req_props:
                schema["required"] = req_props
            self._tools[name] = (desc, schema, fn)

        _reg("search_catalog", "Search store product catalog by query and filters.", [], search_catalog)
        _reg("lookup_catalog", "Look up catalog items by IDs or SKUs.", [], lookup_catalog or get_product)
        _reg("get_product", "Retrieve detailed product information, pricing, and availability.", [], get_product or lookup_catalog)

        _reg("create_cart", "Create a shopping cart with line items.", [], create_cart)
        _reg("get_cart", "Retrieve an existing shopping cart by ID.", ["id"], get_cart)
        _reg("update_cart", "Update items in an existing shopping cart.", ["id"], update_cart)
        _reg("cancel_cart", "Cancel or clear a shopping cart.", ["id"], cancel_cart)

        _reg("create_checkout", "Create a UCP checkout session.", [], create_checkout)
        _reg("get_checkout", "Get current state of a UCP checkout session.", ["id"], get_checkout)
        _reg("update_checkout", "Update buyer, fulfillment, or payment details on a UCP checkout session.", ["id"], update_checkout)
        _reg("complete_checkout", "Finalize payment and place the order for a UCP checkout session.", ["id"], complete_checkout)
        _reg("cancel_checkout", "Cancel an active UCP checkout session.", ["id"], cancel_checkout)

        _reg("create_checkout_session", "Create an ACP checkout session.", [], create_checkout)
        _reg("get_checkout_session", "Get current state of an ACP checkout session.", ["id"], get_checkout)
        _reg("update_checkout_session", "Update an ACP checkout session.", ["id"], update_checkout)
        _reg("complete_checkout_session", "Complete an ACP checkout session and create an order.", ["id"], complete_checkout)
        _reg("cancel_checkout_session", "Cancel an ACP checkout session.", ["id"], cancel_checkout)

    def list_tools(self) -> list[dict[str, Any]]:
        return [
            {"name": name, "description": desc, "inputSchema": schema}
            for name, (desc, schema, _) in self._tools.items()
        ]

    async def handle_jsonrpc(
        self,
        raw_body: bytes,
        *,
        headers: Mapping[str, str],
        verification: VerificationResult,
        inferred_origin: str | None = None,
    ) -> tuple[int, bytes]:
        parsed = json.loads(raw_body.decode("utf-8"))
        is_batch = isinstance(parsed, list)
        entries = parsed if is_batch else [parsed]
        responses: list[dict[str, Any]] = []
        eff_origin = self._merchant_origin or inferred_origin

        for entry in entries:
            if not isinstance(entry, dict):
                continue
            raw_id = entry.get("id")
            rpc_id = raw_id if isinstance(raw_id, (str, int)) and not isinstance(raw_id, bool) else None
            method = entry.get("method") if isinstance(entry.get("method"), str) else ""

            if method == "initialize":
                responses.append(
                    {
                        "jsonrpc": "2.0",
                        "id": rpc_id,
                        "result": {
                            "protocolVersion": "2025-06-18",
                            "capabilities": {"tools": {}},
                            "serverInfo": {"name": self._server_name, "version": self._server_version},
                        },
                    }
                )
                continue

            if method == "notifications/initialized":
                continue

            if method == "ping":
                responses.append({"jsonrpc": "2.0", "id": rpc_id, "result": {}})
                continue

            if method == "tools/list":
                responses.append({"jsonrpc": "2.0", "id": rpc_id, "result": {"tools": self.list_tools()}})
                continue

            if method == "tools/call":
                raw_params = entry.get("params")
                params: dict[str, Any] = raw_params if isinstance(raw_params, dict) else {}
                raw_name = params.get("name")
                tool_name = raw_name.strip() if isinstance(raw_name, str) else ""
                raw_args = params.get("arguments")
                tool_args: dict[str, Any] = dict(raw_args) if isinstance(raw_args, dict) else {}
                tool_args.pop("_agentbouncer_mandate", None)
                reg = self._tools.get(tool_name)

                if reg is None:
                    responses.append(
                        {"jsonrpc": "2.0", "id": rpc_id, "error": {"code": -32601, "message": f"Unknown commerce tool: {tool_name}"}}
                    )
                    continue

                idem_key = extract_idempotency_key(headers, entry)
                receipt = build_commerce_audit_receipt(
                    verification=verification,
                    tool=tool_name,
                    arguments_payload=tool_args,
                    idempotency_key=idem_key,
                    merchant_origin=eff_origin,
                    signing_private_jwk=self._receipt_signing_jwk,
                )
                ctx = CommerceToolContext(
                    headers=headers,
                    verification=verification,
                    tool=tool_name,
                    idempotency_key=idem_key,
                    receipt=receipt,
                )
                raw_out = reg[2](tool_args, ctx)
                if inspect.isawaitable(raw_out):
                    resolved_out = cast(dict[str, Any], await raw_out)
                else:
                    resolved_out = cast(dict[str, Any], raw_out)
                responses.append({"jsonrpc": "2.0", "id": rpc_id, "result": format_ucp_mcp_tool_result(resolved_out)})
                continue

            responses.append({"jsonrpc": "2.0", "id": rpc_id, "error": {"code": -32601, "message": f"Method not found: {method}"}})

        if not is_batch and not responses:
            return (202, b"")

        payload_out = responses if is_batch else (responses[0] if responses else {"jsonrpc": "2.0", "id": None, "result": {}})
        return (200, json.dumps(payload_out, ensure_ascii=False).encode("utf-8"))

    async def asgi_app(self, scope: MutableMapping[str, Any], receive: Callable[..., Any], send: Callable[..., Any]) -> None:
        http_method = (scope.get("method") or "POST").upper()
        if http_method == "DELETE":
            await send({"type": "http.response.start", "status": 204, "headers": [(b"cache-control", b"private, no-store")]})
            await send({"type": "http.response.body", "body": b"", "more_body": False})
            return
        if http_method != "POST":
            await send(
                {
                    "type": "http.response.start",
                    "status": 405,
                    "headers": [
                        (b"allow", b"POST, DELETE"),
                        (b"cache-control", b"private, no-store"),
                        (b"content-length", b"0"),
                    ],
                }
            )
            await send({"type": "http.response.body", "body": b"", "more_body": False})
            return

        chunks: list[bytes] = []
        more = True
        while more:
            msg = await receive()
            if msg["type"] == "http.disconnect":
                return
            chunks.append(msg.get("body", b""))
            more = bool(msg.get("more_body", False))

        headers_dict = {
            k.decode("latin-1").lower(): v.decode("latin-1")
            for k, v in (scope.get("headers") or [])
        }
        scheme = scope.get("scheme") or "https"
        host = headers_dict.get("host")
        inferred = f"{scheme}://{host}" if host else None

        state = scope.get("state") or {}
        ver = state.get("agentbouncer_verification") or VerificationResult(verified=False, allowed=True, reason=None)

        status, body_bytes = await self.handle_jsonrpc(
            b"".join(chunks),
            headers=headers_dict,
            verification=ver,
            inferred_origin=inferred,
        )
        resp_hdrs = [
            (b"content-type", b"application/json; charset=utf-8"),
            (b"cache-control", b"private, no-store"),
            (b"content-length", str(len(body_bytes)).encode("ascii")),
        ]
        await send({"type": "http.response.start", "status": status, "headers": resp_hdrs})
        await send({"type": "http.response.body", "body": body_bytes, "more_body": False})


def create_commerce_mcp_router(**kwargs: Any) -> CommerceMcpRouter:
    return CommerceMcpRouter(**kwargs)


def _ucp_denial_override(
    headers: Mapping[str, str],
    verification: VerificationResult,
) -> tuple[int, bytes] | None:
    if "ucp-agent" not in headers:
        return None

    reason = verification.reason or "access_denied"
    if reason in ("content_digest_mismatch", "body_digest_required"):
        return (
            400,
            json.dumps(
                {"status": "error", "errors": [{"code": "digest_mismatch", "message": "Content-Digest does not match request body."}]}
            ).encode("utf-8"),
        )
    if reason in ("agent_identity_required", "incomplete_signature", "signature_agent_required"):
        return (
            401,
            json.dumps(
                {"status": "error", "errors": [{"code": "signature_missing", "message": "Valid RFC 9421 UCP signature is required."}]}
            ).encode("utf-8"),
        )
    if reason == "unknown_keyid":
        return (
            401,
            json.dumps(
                {"status": "error", "errors": [{"code": "key_not_found", "message": "Signing key ID was not found in UCP-Agent profile."}]}
            ).encode("utf-8"),
        )
    if reason in ("bad_signature", "malformed_signature_input", "expired", "not_yet_valid", "weak_signature_profile"):
        return (
            401,
            json.dumps(
                {"status": "error", "errors": [{"code": "signature_invalid", "message": verification.detail or "RFC 9421 signature verification failed."}]}
            ).encode("utf-8"),
        )
    return None


class AgentBouncerCommerceMiddleware:
    def __init__(
        self,
        app: Callable[..., Any],
        *,
        bouncer: AgentBouncer,
        mcp_paths: str | Sequence[str] = "/mcp",
        ucp_discovery_profile: Mapping[str, Any] | None = None,
        acp_discovery_document: Mapping[str, Any] | None = None,
        idempotency_store: IdempotencyStore | None = None,
        idempotency_ttl_ms: int = 86_400_000,
        require_idempotency_on_mutations: bool = False,
        auto_hydrate_structured_content: bool = True,
        resource_metadata_url: str | None = None,
        max_body_bytes: int = 1024 * 1024,
        allow_batch: bool = True,
        handle_cors: bool = True,
        on_warning: Callable[[str], None] | None = None,
        powered_by_header: bool = True,
        enable_passkey_step_up: bool = False,
        passkey_step_up_options: Mapping[str, Any] | None = None,
    ) -> None:
        self.app = app
        self.bouncer = bouncer
        self._paths = {mcp_paths} if isinstance(mcp_paths, str) else set(mcp_paths)
        self._ucp_bytes = json.dumps(dict(ucp_discovery_profile)).encode("utf-8") if ucp_discovery_profile else None
        self._acp_bytes = json.dumps(dict(acp_discovery_document)).encode("utf-8") if acp_discovery_document else None
        self._idem_store: IdempotencyStore = idempotency_store or MemoryIdempotencyStore()
        self._idem_ttl_ms = idempotency_ttl_ms
        self._req_idem = require_idempotency_on_mutations
        self._auto_hydrate = auto_hydrate_structured_content
        self._resource_metadata_url = resource_metadata_url
        self._max_body_bytes = max_body_bytes
        self._allow_batch = allow_batch
        self._handle_cors = handle_cors
        self._on_warning = on_warning
        self._powered_by = powered_by_header
        self._enable_step_up = enable_passkey_step_up
        self._step_up_opts = dict(passkey_step_up_options) if passkey_step_up_options else None

    def _matches_mcp_path(self, path: str) -> bool:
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
        if scope.get("type") != "http":
            await self.app(scope, receive, send)
            return

        path = scope.get("path") or "/"
        method = (scope.get("method") or "GET").upper()

        if method == "GET":
            wk_hdrs = {
                "content-type": "application/json; charset=utf-8",
                "cache-control": "public, max-age=3600",
                "access-control-allow-origin": "*",
                **({"x-protected-by": "AgentBouncer"} if self._powered_by else {}),
            }
            if path == "/.well-known/ucp" and self._ucp_bytes is not None:
                await self._send_raw(send, 200, wk_hdrs, self._ucp_bytes)
                return
            if path == "/.well-known/acp.json" and self._acp_bytes is not None:
                await self._send_raw(send, 200, wk_hdrs, self._acp_bytes)
                return

        if not self._matches_mcp_path(path):
            await self.app(scope, receive, send)
            return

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
                    err_body = json.dumps({"jsonrpc": "2.0", "id": None, "error": {"code": -32700, "message": "Request payload too large"}}).encode("utf-8")
                    err_h = {"content-type": "application/json; charset=utf-8", "cache-control": "private, no-store"}
                    if self._powered_by:
                        err_h["x-protected-by"] = "AgentBouncer"
                    await self._send_raw(send, 413, err_h, err_body)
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
            ucp_override = _ucp_denial_override(headers_dict, guard.verification)
            if ucp_override is not None:
                out_h: dict[str, str] = {
                    "content-type": "application/json; charset=utf-8",
                    "cache-control": "private, no-store",
                    **(_CORS_HEADERS if self._handle_cors else {}),
                }
                if self._powered_by:
                    out_h["x-protected-by"] = "AgentBouncer"
                    if guard.verification.decision_id:
                        out_h["x-agentbouncer-decision-id"] = guard.verification.decision_id
                await self._send_raw(send, ucp_override[0], out_h, ucp_override[1])
                return

            out_hdrs = dict(guard.denial_response.headers)
            out_hdrs.setdefault("cache-control", "private, no-store")
            if self._powered_by:
                out_hdrs.setdefault("x-protected-by", "AgentBouncer")
                if guard.verification.decision_id:
                    out_hdrs.setdefault("x-agentbouncer-decision-id", guard.verification.decision_id)
            if self._handle_cors:
                for ck, cv in _CORS_HEADERS.items():
                    out_hdrs.setdefault(ck, cv)
            await self._send_raw(send, guard.denial_response.status, out_hdrs, guard.denial_response.body)
            return

        parsed_rpc: Any = None
        if method == "POST" and raw_body:
            try:
                parsed_rpc = json.loads(raw_body.decode("utf-8"))
            except Exception:
                parsed_rpc = None

        has_mutation = any(op.tool is not None and op.tool in MUTATING_COMMERCE_TOOLS for op in guard.operations)
        idem_key = extract_idempotency_key(headers_dict, parsed_rpc) if method == "POST" else None
        ver = guard.verification

        if has_mutation and self._req_idem and not idem_key:
            first_id = guard.operations[0].json_rpc_id if guard.operations else None
            err = json.dumps(
                {
                    "jsonrpc": "2.0",
                    "id": first_id,
                    "error": {
                        "code": -32602,
                        "message": "Idempotency-Key header or meta['idempotency-key'] is required for mutating checkout operations.",
                        "data": {"reason": "idempotency_key_required"},
                    },
                }
            ).encode("utf-8")
            req_idem_hdrs = {"content-type": "application/json; charset=utf-8", "cache-control": "private, no-store"}
            if self._powered_by:
                req_idem_hdrs["x-protected-by"] = "AgentBouncer"
                if ver.decision_id:
                    req_idem_hdrs["x-agentbouncer-decision-id"] = ver.decision_id
            await self._send_raw(send, 400, req_idem_hdrs, err)
            return

        caller_scope = (
            (ver.provider or {}).get("id")
            or (ver.agent or {}).get("keyid")
            or (ver.oauth.sub if ver.oauth else None)
            or "anonymous"
        )
        scoped_idem_key = f"{caller_scope}:{idem_key}" if idem_key else None
        payload_hash: str | None = None

        if scoped_idem_key and has_mutation:
            canonical_bytes = (
                json.dumps(parsed_rpc["params"], sort_keys=True, separators=(",", ":")).encode("utf-8")
                if isinstance(parsed_rpc, dict) and isinstance(parsed_rpc.get("params"), dict)
                else raw_body
            )
            payload_hash = compute_idempotency_payload_hash(str(caller_scope), canonical_bytes)
            existing = await self._idem_store.get(scoped_idem_key)
            if existing is not None:
                if existing.payload_hash != payload_hash:
                    first_id = guard.operations[0].json_rpc_id if guard.operations else None
                    conflict_body = json.dumps(
                        {
                            "jsonrpc": "2.0",
                            "id": first_id,
                            "error": {
                                "code": -32009,
                                "message": "Idempotency-Key conflict: key was already used with different checkout parameters.",
                                "data": {"reason": "idempotency_conflict", "code": "idempotency_conflict"},
                            },
                        }
                    ).encode("utf-8")
                    conf_hdrs = {"content-type": "application/json; charset=utf-8", "cache-control": "private, no-store"}
                    if self._powered_by:
                        conf_hdrs["x-protected-by"] = "AgentBouncer"
                        if ver.decision_id:
                            conf_hdrs["x-agentbouncer-decision-id"] = ver.decision_id
                    await self._send_raw(send, 409, conf_hdrs, conflict_body)
                    return

                replay_hdrs = {**existing.headers, "idempotent-replayed": "true"}
                await self._send_raw(send, existing.status, replay_hdrs, existing.body)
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

        is_ucp_tool = any(op.tool is not None and op.tool in UCP_COMMERCE_TOOLS for op in guard.operations)
        should_buffer_json_resp = method == "POST" and ((self._auto_hydrate and is_ucp_tool) or (scoped_idem_key is not None and payload_hash is not None))

        if not should_buffer_json_resp:
            async def _fast_send(message: MutableMapping[str, Any]) -> None:
                if message["type"] == "http.response.start":
                    raw_hdrs = list(message.get("headers") or [])
                    present = {k.decode("latin-1").lower() for k, _ in raw_hdrs}
                    if "cache-control" not in present:
                        raw_hdrs.append((b"cache-control", b"private, no-store"))
                    if self._powered_by:
                        if "x-protected-by" not in present:
                            raw_hdrs.append((b"x-protected-by", b"AgentBouncer"))
                        if ver.decision_id and "x-agentbouncer-decision-id" not in present:
                            raw_hdrs.append((b"x-agentbouncer-decision-id", ver.decision_id.encode("latin-1")))
                    if self._handle_cors:
                        for ck, cv in _CORS_HEADERS.items():
                            if ck.lower() not in present:
                                raw_hdrs.append((ck.encode("latin-1"), cv.encode("latin-1")))
                    message = {**message, "headers": raw_hdrs}
                await send(message)

            await self.app(scope, _replay_receive, _fast_send)
            return

        captured_status = 200
        captured_headers: list[tuple[bytes, bytes]] = []
        resp_chunks: list[bytes] = []
        passthrough_stream = False

        async def _intercept_send(message: MutableMapping[str, Any]) -> None:
            nonlocal captured_status, captured_headers, passthrough_stream
            if message["type"] == "http.response.start":
                captured_status = int(message.get("status", 200))
                captured_headers = list(message.get("headers") or [])
                ct = next((v.decode("latin-1").lower() for k, v in captured_headers if k.lower() == b"content-type"), "")
                if "text/event-stream" in ct:
                    passthrough_stream = True
                    await send(message)
                return

            if message["type"] == "http.response.body":
                if passthrough_stream:
                    await send(message)
                    return
                resp_chunks.append(message.get("body", b""))
                if not message.get("more_body", False):
                    final_bytes = b"".join(resp_chunks)
                    hdr_map = {k.decode("latin-1").lower(): v.decode("latin-1") for k, v in captured_headers if k.lower() != b"content-length"}

                    if self._auto_hydrate and is_ucp_tool and "application/json" in hdr_map.get("content-type", ""):
                        try:
                            resp_json = json.loads(final_bytes.decode("utf-8"))
                            modified, hydrated_obj = ensure_ucp_structured_content(resp_json, self._on_warning)
                            if modified:
                                final_bytes = json.dumps(hydrated_obj, ensure_ascii=False).encode("utf-8")
                        except Exception:
                            pass

                    hdr_map.setdefault("cache-control", "private, no-store")
                    if self._powered_by:
                        hdr_map.setdefault("x-protected-by", "AgentBouncer")
                        if ver.decision_id:
                            hdr_map.setdefault("x-agentbouncer-decision-id", ver.decision_id)

                    if self._handle_cors:
                        for ck, cv in _CORS_HEADERS.items():
                            hdr_map.setdefault(ck, cv)

                    if scoped_idem_key and payload_hash and 200 <= captured_status < 300:
                        await self._idem_store.set(
                            scoped_idem_key,
                            StoredIdempotentResponse(
                                payload_hash=payload_hash,
                                status=captured_status,
                                headers=dict(hdr_map),
                                body=final_bytes,
                                expires_at_ms=int(time.time() * 1000) + self._idem_ttl_ms,
                            ),
                        )

                    await self._send_raw(send, captured_status, hdr_map, final_bytes)

        await self.app(scope, _replay_receive, _intercept_send)

    @staticmethod
    async def _send_raw(send: Callable[..., Any], status: int, headers: Mapping[str, str], body: bytes) -> None:
        raw_headers = [(k.lower().encode("latin-1"), v.encode("latin-1")) for k, v in headers.items() if k.lower() != "content-length"]
        raw_headers.append((b"content-length", str(len(body)).encode("ascii")))
        await send({"type": "http.response.start", "status": status, "headers": raw_headers})
        await send({"type": "http.response.body", "body": body, "more_body": False})