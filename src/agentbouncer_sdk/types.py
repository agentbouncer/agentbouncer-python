# src/agentbouncer_sdk/types.py
from __future__ import annotations

from dataclasses import dataclass, field
from typing import TYPE_CHECKING, Any, Awaitable, Callable, Literal, Mapping

if TYPE_CHECKING:
    from .mandates import ThreeLayerIdentityContext


@dataclass
class AccessDecision:
    outcome: Literal["allow", "deny", "step_up"]
    reason: str
    matched_rule_id: str | None = None
    required_scopes: list[str] = field(default_factory=list)
    requirements: list[Literal["agent_identity", "resource_access_token"]] = field(default_factory=list)

    def to_dict(self) -> dict[str, Any]:
        return {
            "outcome": self.outcome,
            "reason": self.reason,
            "matchedRuleId": self.matched_rule_id,
            "requiredScopes": list(self.required_scopes),
            "requirements": list(self.requirements),
        }


@dataclass
class OAuthResult:
    status: Literal["none", "valid", "invalid", "unknown_issuer", "malformed", "unavailable"] = "none"
    authenticated: bool = False
    sub: str | None = None
    issuer: str | None = None
    scopes: list[str] = field(default_factory=list)
    error: str | None = None
    client_id: str | None = None
    acr: str | None = None
    amr: list[str] = field(default_factory=list)
    auth_time: int | None = None
    actor: dict[str, str | None] | None = None
    workload_type: Literal["spiffe", "autonomous_app"] | None = None

    def to_dict(self) -> dict[str, Any]:
        return {
            "status": self.status,
            "authenticated": self.authenticated,
            "sub": self.sub,
            "issuer": self.issuer,
            "scopes": list(self.scopes),
            "error": self.error,
            "clientId": self.client_id,
            "acr": self.acr,
            "amr": list(self.amr),
            "authTime": self.auth_time,
            "actor": self.actor,
            "workloadType": self.workload_type,
        }


@dataclass
class AgentPassportEvidence:
    scheme: str
    assertion_type: str
    source: Literal["bundle", "oauth", "header"]
    status: Literal["verified", "presented", "invalid"]
    issuer: str
    subject: str | None = None
    human_id: str | None = None
    score: int | None = None
    claims: dict[str, Any] | None = None

    def to_dict(self) -> dict[str, Any]:
        out: dict[str, Any] = {
            "scheme": self.scheme,
            "assertionType": self.assertion_type,
            "source": self.source,
            "status": self.status,
            "issuer": self.issuer,
            "subject": self.subject,
            "humanId": self.human_id,
            "score": self.score,
        }
        if self.claims is not None:
            out["claims"] = self.claims
        return out


@dataclass
class VerificationResult:
    verified: bool
    allowed: bool
    reason: str | None
    decision_id: str | None = None
    verified_at: str | None = None
    retry_after_seconds: int | None = None
    detail: str | None = None
    decision: AccessDecision | None = None
    snapshot: dict[str, Any] | None = None
    checks: dict[str, str] = field(default_factory=dict)
    agent: dict[str, Any] | None = None
    provider: dict[str, Any] | None = None
    request: dict[str, Any] | None = None
    oauth: OAuthResult | None = None
    hint: dict[str, Any] | None = None
    policy: dict[str, Any] | None = None
    passports: list[AgentPassportEvidence] = field(default_factory=list)
    identity_layers: ThreeLayerIdentityContext | None = None
    caller_proof: dict[str, Any] | None = None
    unverified_signature: dict[str, Any] | None = None
    tag: str | None = None
    expected_tag: str | None = None

    def to_dict(self) -> dict[str, Any]:
        il = self.identity_layers
        layers_dict = il.to_dict() if il is not None else None
        return {
            "decisionId": self.decision_id,
            "verifiedAt": self.verified_at,
            "verified": self.verified,
            "allowed": self.allowed,
            "reason": self.reason,
            "retryAfterSeconds": self.retry_after_seconds,
            "detail": self.detail,
            "decision": self.decision.to_dict() if self.decision else None,
            "snapshot": self.snapshot,
            "checks": dict(self.checks),
            "agent": self.agent,
            "provider": self.provider,
            "request": self.request,
            "oauth": self.oauth.to_dict() if self.oauth else None,
            "hint": self.hint,
            "policy": self.policy,
            "passports": [p.to_dict() for p in self.passports],
            "identityLayers": layers_dict,
            "callerProof": self.caller_proof,
            "unverifiedSignature": self.unverified_signature,
            "tag": self.tag,
            "expectedTag": self.expected_tag,
        }


@dataclass(frozen=True)
class PolicyBundleSnapshot:
    signed_bundle: str
    bundle_id: str
    bundle_sequence: str
    bundle_sha256: str
    bundle_key_id: str
    offline_until: str
    fresh: bool

    def to_dict(self) -> dict[str, Any]:
        return {
            "signedBundle": self.signed_bundle,
            "bundleId": self.bundle_id,
            "bundleSequence": self.bundle_sequence,
            "bundleSha256": self.bundle_sha256,
            "bundleKeyId": self.bundle_key_id,
            "offlineUntil": self.offline_until,
            "fresh": self.fresh,
        }


@dataclass(frozen=True)
class ExtractedMcpOperation:
    json_rpc_id: str | int | None
    method: str
    action: str
    tool: str | None
    clean_arguments: dict[str, Any] | None = None
    jcs_arguments_sha256: str | None = None
    embedded_mandate_jwt: str | None = None


@dataclass(frozen=True)
class McpResponsePayload:
    status: int
    headers: dict[str, str]
    body: bytes


@dataclass(frozen=True)
class McpGuardResult:
    allowed: bool
    operations: list[ExtractedMcpOperation]
    verification: VerificationResult
    denial_response: McpResponsePayload | None = None


@dataclass
class PassportVerifierContext:
    headers: Mapping[str, str]
    url: str
    method: str
    signature_agent: str | None
    signer_jwk_thumbprint: str | None
    provider_slug: str | None
    oauth: OAuthResult


CustomPassportVerifier = Callable[
    [PassportVerifierContext],
    Awaitable[AgentPassportEvidence | list[AgentPassportEvidence] | None],
]