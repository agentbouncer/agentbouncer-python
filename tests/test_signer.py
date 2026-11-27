import base64
import httpx
import pytest
from cryptography.hazmat.primitives.asymmetric import ed25519

from agentbouncer_signer import (
    AgentBouncerError,
    AgentBouncerSigner,
    create_content_digest,
    generate_ed25519_jwk_pair,
    verify_content_digest,
)


def _b64url_decode(val: str) -> bytes:
    return base64.urlsafe_b64decode(val + "=" * (-len(val) % 4))


def test_sign_json_produces_valid_rfc9421_ed25519_signature() -> None:
    priv_jwk, pub_jwk = generate_ed25519_jwk_pair(kid="proj-key-1")
    signer = AgentBouncerSigner(
        private_jwk=priv_jwk,
        signature_agent="https://my-agent.example.com/",
        expires_in_ms=60_000,
    )

    signed = signer.sign_json(
        url="https://mcp.example.com:443/v1/mcp?mode=fast",
        method="POST",
        json_data={"jsonrpc": "2.0", "id": 1, "method": "tools/call", "params": {"name": "search"}},
        access_token="Bearer user-jwt-123",
    )

    assert signed.headers["Signature-Agent"] == '"https://my-agent.example.com"'
    assert signed.headers["Authorization"] == "Bearer user-jwt-123"
    assert signed.headers["Content-Type"] == "application/json"
    assert signed.body is not None
    assert verify_content_digest(signed.body, signed.headers["Content-Digest"])

    sig_input = signed.headers["Signature-Input"]
    assert sig_input.startswith(
        'sig1=("@authority" "signature-agent" "@method" "@path" "@query" "content-type" "content-digest");'
    )
    assert 'keyid="proj-key-1"' in sig_input
    assert 'alg="ed25519"' in sig_input
    assert 'tag="web-bot-auth"' in sig_input

    sig_params = sig_input[len("sig1=") :]
    expected_base = "\n".join(
        [
            '"@authority": mcp.example.com',
            '"signature-agent": "https://my-agent.example.com"',
            '"@method": POST',
            '"@path": /v1/mcp',
            '"@query": ?mode=fast',
            '"content-type": application/json',
            f'"content-digest": {signed.headers["Content-Digest"]}',
            f'"@signature-params": {sig_params}',
        ]
    ).encode("utf-8")

    raw_sig_b64 = signed.headers["Signature"].removeprefix("sig1=:").removesuffix(":")
    raw_sig = base64.b64decode(raw_sig_b64)

    pub_key = ed25519.Ed25519PublicKey.from_public_bytes(_b64url_decode(pub_jwk["x"]))
    pub_key.verify(raw_sig, expected_base)  # Raises if invalid


def test_get_without_query_uses_rfc9421_question_mark_and_no_body_error() -> None:
    priv_jwk, _ = generate_ed25519_jwk_pair(kid="k1")
    signer = AgentBouncerSigner(private_jwk=priv_jwk, signature_agent="https://agent.io")

    signed = signer.sign(url="https://example.com")
    assert '"@path"' in signed.headers["Signature-Input"]
    assert '"@query"' in signed.headers["Signature-Input"]
    assert "Content-Digest" not in signed.headers

    with pytest.raises(AgentBouncerError) as exc:
        signer.sign(url="https://example.com", method="GET", body="not-allowed")
    assert exc.value.code == "body_not_allowed"


def test_httpx_auth_attaches_headers() -> None:
    priv_jwk, _ = generate_ed25519_jwk_pair(kid="httpx-key")
    signer = AgentBouncerSigner(private_jwk=priv_jwk, signature_agent="https://agent.io")

    captured: dict[str, str] = {}

    def handler(request: httpx.Request) -> httpx.Response:
        captured.update(dict(request.headers))
        assert verify_content_digest(request.content, request.headers["content-digest"])
        return httpx.Response(200, json={"ok": True})

    transport = httpx.MockTransport(handler)
    with httpx.Client(transport=transport, auth=signer.httpx_auth(access_token="tok1")) as client:
        res = client.post("https://mcp.example.com/mcp", json={"jsonrpc": "2.0", "id": 1, "method": "ping"})
        assert res.status_code == 200

    assert "signature" in captured
    assert "signature-input" in captured
    assert captured["authorization"] == "Bearer tok1"