# src/agentbouncer_sdk/__init__.py
from .client import (
    AgentBouncer,
    create_agent_bouncer,
    get_required_oauth_scopes,
    is_oauth_required,
    is_oauth_scope_denied,
)
from .commerce import (
    AgentBouncerCommerceMiddleware,
    CommerceAuditReceipt,
    CommerceMcpRouter,
    CommerceToolContext,
    IdempotencyStore,
    MemoryIdempotencyStore,
    StoredIdempotentResponse,
    build_acp_discovery_document,
    build_commerce_audit_receipt,
    build_ucp_discovery_profile,
    create_commerce_mcp_router,
    ensure_ucp_structured_content,
    format_ucp_mcp_tool_result,
    sign_acp_order_webhook,
    sign_ucp_order_webhook,
    verify_acp_webhook_signature,
)
from .digest import create_content_digest, verify_content_digest
from .errors import AgentBouncerDeniedError, AgentBouncerError
from .jwk_crypto import compute_jwk_thumbprint, generate_ed25519_jwk_pair, generate_es256_jwk_pair
from .mcp import (
    AgentBouncerMiddleware,
    build_mcp_www_authenticate_header,
    create_mcp_denial_response,
    get_mcp_verification,
    verify_mcp_request,
)
from .oauth_and_passports import (
    create_acp_passport_verifier,
    create_mtls_header_verifier,
    create_payment_passport_verifier,
)
from .policy import evaluate_policy
from .signer import AgentBouncerSigner, SignedRequest, create_agent_bouncer_signer
from .stores import (
    FilePolicySnapshotStore,
    MemoryPolicySnapshotStore,
    MemoryRateLimitStore,
    MemoryReplayStore,
    extract_client_ip,
)
from .types import (
    AccessDecision,
    AgentPassportEvidence,
    ExtractedMcpOperation,
    McpGuardResult,
    OAuthResult,
    PolicyBundleSnapshot,
    VerificationResult,
)

__version__ = "1.2.1"

__all__ = [
    "AccessDecision",
    "AgentBouncer",
    "AgentBouncerCommerceMiddleware",
    "AgentBouncerDeniedError",
    "AgentBouncerError",
    "AgentBouncerMiddleware",
    "AgentBouncerSigner",
    "AgentPassportEvidence",
    "CommerceAuditReceipt",
    "CommerceMcpRouter",
    "CommerceToolContext",
    "ExtractedMcpOperation",
    "FilePolicySnapshotStore",
    "IdempotencyStore",
    "McpGuardResult",
    "MemoryIdempotencyStore",
    "MemoryPolicySnapshotStore",
    "MemoryRateLimitStore",
    "MemoryReplayStore",
    "OAuthResult",
    "PolicyBundleSnapshot",
    "SignedRequest",
    "StoredIdempotentResponse",
    "VerificationResult",
    "__version__",
    "build_acp_discovery_document",
    "build_commerce_audit_receipt",
    "build_mcp_www_authenticate_header",
    "build_ucp_discovery_profile",
    "compute_jwk_thumbprint",
    "create_acp_passport_verifier",
    "create_agent_bouncer",
    "create_agent_bouncer_signer",
    "create_commerce_mcp_router",
    "create_content_digest",
    "create_mcp_denial_response",
    "create_mtls_header_verifier",
    "create_payment_passport_verifier",
    "ensure_ucp_structured_content",
    "evaluate_policy",
    "extract_client_ip",
    "format_ucp_mcp_tool_result",
    "generate_ed25519_jwk_pair",
    "generate_es256_jwk_pair",
    "get_mcp_verification",
    "get_required_oauth_scopes",
    "is_oauth_required",
    "is_oauth_scope_denied",
    "sign_acp_order_webhook",
    "sign_ucp_order_webhook",
    "verify_acp_webhook_signature",
    "verify_content_digest",
    "verify_mcp_request",
]