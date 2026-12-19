# src/agentbouncer_sdk/__init__.py
from .client import (
    AgentBouncer,
    create_agent_bouncer,
    get_required_oauth_scopes,
    is_oauth_required,
    is_oauth_scope_denied,
)
from .digest import create_content_digest, verify_content_digest
from .errors import AgentBouncerDeniedError, AgentBouncerError
from .jwk_crypto import compute_jwk_thumbprint, generate_ed25519_jwk_pair
from .mcp import (
    AgentBouncerMiddleware,
    build_mcp_www_authenticate_header,
    create_mcp_denial_response,
    get_mcp_verification,
    verify_mcp_request,
)
from .oauth_and_passports import create_mtls_header_verifier, create_payment_passport_verifier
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

__version__ = "1.1.1"

__all__ = [
    "AccessDecision",
    "AgentBouncer",
    "AgentBouncerDeniedError",
    "AgentBouncerError",
    "AgentBouncerMiddleware",
    "AgentBouncerSigner",
    "AgentPassportEvidence",
    "ExtractedMcpOperation",
    "FilePolicySnapshotStore",
    "McpGuardResult",
    "MemoryPolicySnapshotStore",
    "MemoryRateLimitStore",
    "MemoryReplayStore",
    "OAuthResult",
    "PolicyBundleSnapshot",
    "SignedRequest",
    "VerificationResult",
    "__version__",
    "build_mcp_www_authenticate_header",
    "compute_jwk_thumbprint",
    "create_agent_bouncer",
    "create_agent_bouncer_signer",
    "create_content_digest",
    "create_mcp_denial_response",
    "create_mtls_header_verifier",
    "create_payment_passport_verifier",
    "evaluate_policy",
    "extract_client_ip",
    "generate_ed25519_jwk_pair",
    "get_mcp_verification",
    "get_required_oauth_scopes",
    "is_oauth_required",
    "is_oauth_scope_denied",
    "verify_content_digest",
    "verify_mcp_request",
]