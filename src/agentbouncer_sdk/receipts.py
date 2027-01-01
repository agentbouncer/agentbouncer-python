# src/agentbouncer_sdk/receipts.py
from __future__ import annotations

import hashlib
import json
import re
import uuid
from dataclasses import dataclass
from typing import Any, Mapping

from .errors import AgentBouncerError
from .jwk_crypto import (
    b64url_decode,
    b64url_encode,
    canonicalize_jcs,
    load_private_jwk_signer,
    load_public_jwk_verifier,
    now_iso_utc,
)
from .mandates import ThreeLayerIdentityContext

_B64URL_RE = re.compile(r"^[A-Za-z0-9_-]+$")
_UNSET = object()


@dataclass(frozen=True)
class AgentActionAuditReceiptV2:
    schema_version: int
    receipt_id: str
    decision_id: str | None
    issued_at: str
    merchant_origin: str | None
    action: dict[str, Any]
    runner: dict[str, Any]
    principal: dict[str, Any]
    intent_mandate: dict[str, Any]
    caller_proof: dict[str, Any]
    policy_snapshot: dict[str, Any]

    def to_dict(self) -> dict[str, Any]:
        return {
            "schemaVersion": self.schema_version,
            "receiptId": self.receipt_id,
            "decisionId": self.decision_id,
            "issuedAt": self.issued_at,
            "merchantOrigin": self.merchant_origin,
            "action": dict(self.action),
            "runner": dict(self.runner),
            "principal": dict(self.principal),
            "intentMandate": dict(self.intent_mandate),
            "callerProof": dict(self.caller_proof),
            "policySnapshot": dict(self.policy_snapshot),
        }

    @classmethod
    def from_dict(cls, raw: Mapping[str, Any]) -> AgentActionAuditReceiptV2:
        return cls(
            schema_version=int(raw["schemaVersion"]),
            receipt_id=str(raw["receiptId"]),
            decision_id=raw.get("decisionId"),
            issued_at=str(raw["issuedAt"]),
            merchant_origin=raw.get("merchantOrigin"),
            action=dict(raw["action"]),
            runner=dict(raw["runner"]),
            principal=dict(raw["principal"]),
            intent_mandate=dict(raw["intentMandate"]),
            caller_proof=dict(raw.get("callerProof") or {}),
            policy_snapshot=dict(raw.get("policySnapshot") or {}),
        )


@dataclass(frozen=True)
class SignedAuditReceiptV2:
    receipt: AgentActionAuditReceiptV2
    receipt_jws: str | None

    def to_dict(self) -> dict[str, Any]:
        return {
            "receipt": self.receipt.to_dict(),
            "receiptJws": self.receipt_jws,
        }


def compute_jcs_arguments_sha256(arguments_payload: Any) -> str:
    canonical = canonicalize_jcs(arguments_payload if arguments_payload is not None else {})
    return hashlib.sha256(canonical.encode("utf-8")).hexdigest()


def _map_jwk_to_jws_alg(private_jwk: Mapping[str, Any]) -> str:
    if private_jwk.get("kty") == "OKP" and private_jwk.get("crv") == "Ed25519":
        return "EdDSA"
    if private_jwk.get("kty") == "EC" and private_jwk.get("crv") == "P-256":
        return "ES256"
    if private_jwk.get("kty") == "EC" and private_jwk.get("crv") == "P-384":
        return "ES384"
    raw_alg = private_jwk.get("alg")
    if isinstance(raw_alg, str) and raw_alg.strip():
        return raw_alg.strip()
    return "PS256"


def sign_audit_receipt_jws(
    receipt: AgentActionAuditReceiptV2 | Mapping[str, Any],
    private_jwk: Mapping[str, Any],
) -> str:
    receipt_dict = receipt.to_dict() if isinstance(receipt, AgentActionAuditReceiptV2) else dict(receipt)
    raw_kid = private_jwk.get("kid")
    kid = raw_kid.strip() if isinstance(raw_kid, str) and raw_kid.strip() else None
    jws_alg = _map_jwk_to_jws_alg(private_jwk)
    _, sign_fn = load_private_jwk_signer({**dict(private_jwk), "alg": jws_alg})

    protected_header: dict[str, Any] = {
        "alg": jws_alg,
        "typ": "agentbouncer-receipt+jws",
    }
    if kid:
        protected_header["kid"] = kid

    b64_header = b64url_encode(json.dumps(protected_header, separators=(",", ":")).encode("utf-8"))
    b64_payload = b64url_encode(canonicalize_jcs(receipt_dict).encode("utf-8"))
    signing_input = f"{b64_header}.{b64_payload}".encode("ascii")
    b64_sig = b64url_encode(sign_fn(signing_input))
    return f"{b64_header}.{b64_payload}.{b64_sig}"


def create_audit_receipt_v2(
    *,
    protocol: str,
    tool: str,
    arguments_payload: Any,
    identity_layers: ThreeLayerIdentityContext,
    decision_id: str | None = None,
    issued_at: str | None = None,
    merchant_origin: str | None = None,
    mcp_method: str = "tools/call",
    idempotency_key: str | None = None,
    content_digest: str | None = None,
    content_digest_covered: bool = False,
    caller_signature_input: str | None = None,
    caller_signature_sha256: str | None = None,
    bundle_id: str | None = None,
    bundle_sha256: str | None = None,
    signing_private_jwk: Mapping[str, Any] | None = None,
) -> SignedAuditReceiptV2:
    jcs_hash = compute_jcs_arguments_sha256(arguments_payload)
    r = identity_layers.runner
    p = identity_layers.principal
    m = identity_layers.intent_mandate

    receipt = AgentActionAuditReceiptV2(
        schema_version=2,
        receipt_id=f"ab_rcpt_{uuid.uuid4().hex}",
        decision_id=decision_id,
        issued_at=issued_at or now_iso_utc(),
        merchant_origin=merchant_origin,
        action={
            "protocol": protocol,
            "mcpMethod": mcp_method,
            "tool": tool,
            "idempotencyKey": idempotency_key,
            "jcsArgumentsSha256": jcs_hash,
            "contentDigest": content_digest,
            "contentDigestCovered": content_digest_covered,
        },
        runner={
            "kind": r.kind,
            "runnerId": r.runner_id,
            "slug": r.slug,
            "signatureAgent": r.signature_agent,
            "keyId": r.key_id,
            "jwkThumbprint": r.jwk_thumbprint,
            "tier": r.runner_tier,
            "isMultiTenant": r.is_multi_tenant_platform,
        },
        principal={
            "kind": p.kind,
            "anchorId": p.anchor_id,
            "issuer": p.issuer,
            "sybilResistance": p.sybil_resistance,
        },
        intent_mandate={
            "kind": m.kind,
            "mandateId": m.mandate_id,
            "popBoundToRunner": m.pop_bound_to_runner,
            "constraints": m.constraints.to_dict() if m.constraints else None,
            "constraintCheck": m.constraint_check,
        },
        caller_proof={
            "signatureInput": caller_signature_input,
            "signatureSha256": caller_signature_sha256,
            "mandateTokenSha256": m.mandate_token_sha256,
        },
        policy_snapshot={
            "bundleId": bundle_id,
            "bundleSha256": bundle_sha256,
        },
    )

    receipt_jws = sign_audit_receipt_jws(receipt, signing_private_jwk) if signing_private_jwk else None
    return SignedAuditReceiptV2(receipt=receipt, receipt_jws=receipt_jws)


def verify_audit_receipt_offline(
    *,
    receipt_jws: str,
    public_jwk: Mapping[str, Any],
    expected_arguments: Any = _UNSET,
) -> dict[str, Any]:
    parts = receipt_jws.strip().split(".")
    if len(parts) != 3:
        return {"valid": False, "argumentsMatched": None, "kid": None, "receipt": None, "reason": "malformed_jws"}

    b64_header, b64_payload, b64_sig = parts[0], parts[1], parts[2]
    if not (_B64URL_RE.match(b64_header) and _B64URL_RE.match(b64_payload) and _B64URL_RE.match(b64_sig)):
        return {
            "valid": False,
            "argumentsMatched": None,
            "kid": None,
            "receipt": None,
            "reason": "malformed_jws_encoding",
        }

    try:
        header = json.loads(b64url_decode(b64_header).decode("utf-8"))
        if not isinstance(header, dict) or header.get("typ") != "agentbouncer-receipt+jws" or not isinstance(header.get("alg"), str):
            return {
                "valid": False,
                "argumentsMatched": None,
                "kid": None,
                "receipt": None,
                "reason": "invalid_receipt_header",
            }
        raw_rcpt = json.loads(b64url_decode(b64_payload).decode("utf-8"))
        if (
            not isinstance(raw_rcpt, dict)
            or raw_rcpt.get("schemaVersion") != 2
            or not raw_rcpt.get("receiptId")
            or not isinstance(raw_rcpt.get("action"), dict)
            or not raw_rcpt["action"].get("jcsArgumentsSha256")
        ):
            return {
                "valid": False,
                "argumentsMatched": None,
                "kid": None,
                "receipt": None,
                "reason": "invalid_receipt_schema",
            }
        receipt_obj = AgentActionAuditReceiptV2.from_dict(raw_rcpt)
    except Exception:
        return {"valid": False, "argumentsMatched": None, "kid": None, "receipt": None, "reason": "invalid_receipt_json"}

    kid = header.get("kid") if isinstance(header.get("kid"), str) else None

    try:
        _, verify_fn = load_public_jwk_verifier(public_jwk, expected_alg=header["alg"])
        signing_bytes = f"{b64_header}.{b64_payload}".encode("ascii")
        sig_bytes = b64url_decode(b64_sig)
        if not verify_fn(signing_bytes, sig_bytes):
            return {"valid": False, "argumentsMatched": None, "kid": kid, "receipt": None, "reason": "signature_mismatch"}
    except AgentBouncerError as exc:
        return {"valid": False, "argumentsMatched": None, "kid": kid, "receipt": None, "reason": exc.code}
    except Exception:
        return {"valid": False, "argumentsMatched": None, "kid": kid, "receipt": None, "reason": "verifier_error"}

    arguments_matched: bool | None = None
    if expected_arguments is not _UNSET:
        exp_hash = compute_jcs_arguments_sha256(expected_arguments)
        arguments_matched = exp_hash == receipt_obj.action["jcsArgumentsSha256"]
        if not arguments_matched:
            return {
                "valid": False,
                "argumentsMatched": False,
                "kid": kid,
                "receipt": receipt_obj,
                "reason": "arguments_sha256_mismatch",
            }

    return {
        "valid": True,
        "argumentsMatched": arguments_matched,
        "kid": kid,
        "receipt": receipt_obj,
    }