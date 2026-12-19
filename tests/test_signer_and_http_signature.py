#tests/test_signer_and_http_signature.py
from __future__ import annotations

import base64
import time

import pytest
import requests

from agentbouncer_sdk import (
    AgentBouncerError,
    MemoryReplayStore,
    create_agent_bouncer_signer,
    create_content_digest,
    generate_ed25519_jwk_pair,
)
from agentbouncer_sdk.http_signature import verify_http_signature
from agentbouncer_sdk.jwk_crypto import load_private_jwk_signer
from agentbouncer_sdk.signer import derive_rfc9421_components
from tests.helpers import build_test_bundle, generate_ec_jwk_pair, generate_rsa_jwk_pair


def test_signer_validation_and_derived_components() -> None:
    priv, _ = generate_ed25519_jwk_pair("kid-1")

    with pytest.raises(AgentBouncerError, match="signing key ID"):
        create_agent_bouncer_signer(private_jwk={"kty": "OKP"}, signature_agent="https://a.test")

    with pytest.raises(AgentBouncerError, match="web-bot-auth tag"):
        create_agent_bouncer_signer(private_jwk=priv, signature_agent="https://a.test", tag="other")

    with pytest.raises(AgentBouncerError, match="expires_in_ms"):
        create_agent_bouncer_signer(private_jwk=priv, signature_agent="https://a.test", expires_in_ms=True)

    signer = create_agent_bouncer_signer(private_jwk=priv, signature_agent="https://a.test/")
    with pytest.raises(AgentBouncerError, match="cannot contain a body"):
        signer.sign(url="https://api.test/x", method="GET", body="bad")

    with pytest.raises(AgentBouncerError, match="CR/LF"):
        signer.sign(url="https://api.test/x", headers={"X-Test": "bad\r\nheader"})

    comps = derive_rfc9421_components("https://API.Test:443/v1/items?a=1", "post")
    assert comps["@authority"] == "api.test"
    assert comps["@method"] == "POST"
    assert comps["@query"] == "?a=1"

    comps_custom = derive_rfc9421_components("http://[::1]:8080", "get")
    assert comps_custom["@authority"] == "[::1]:8080"
    assert comps_custom["@path"] == "/"


async def test_plain_text_header_strip_regression_and_multi_alg_project_keys() -> None:
    """
    Regression test: Content-Type 'text/plain;charset=UTF-8' starts with 't'.
    Ensure verify_http_signature only strips spaces/tabs (' \\t') and never strips letter 't'.
    Also verify Ed25519, ECDSA P-256, and RSA-PSS-SHA512 project keys + requests_auth().
    """
    ed_priv, ed_pub = generate_ed25519_jwk_pair("pk-ed")
    ec_priv, ec_pub = generate_ec_jwk_pair("pk-ec", "P-256")
    rsa_priv, rsa_pub = generate_rsa_jwk_pair("pk-rsa", "PS512")

    bundle = build_test_bundle(
        projectKeys=[
            {
                "id": "pk_ed",
                "name": "Ed Key",
                "kid": "pk-ed",
                "signatureAgent": "https://ed.worker.test",
                "publicJwk": ed_pub,
                "scopes": ["write"],
                "expiresAt": None,
            },
            {
                "id": "pk_ec",
                "name": "EC Key",
                "kid": "pk-ec",
                "signatureAgent": "https://ec.worker.test",
                "publicJwk": ec_pub,
                "scopes": [],
                "expiresAt": None,
            },
            {
                "id": "pk_rsa",
                "name": "RSA Key",
                "kid": "pk-rsa",
                "signatureAgent": "https://rsa.worker.test",
                "publicJwk": rsa_pub,
                "scopes": [],
                "expiresAt": None,
            },
        ]
    )

    # 1. Plain string body -> default Content-Type: text/plain;charset=UTF-8
    ed_signer = create_agent_bouncer_signer(private_jwk=ed_priv, signature_agent="https://ed.worker.test")
    signed_txt = ed_signer.sign(
        url="https://api.merchant.test/v1/notes?draft=true",
        method="POST",
        body="hello plain text",
    )
    assert signed_txt.headers["Content-Type"] == "text/plain;charset=UTF-8"

    replay_store = MemoryReplayStore()
    ver_txt = await verify_http_signature(
        bundle=bundle,
        url=signed_txt.url,
        method=signed_txt.method,
        headers=signed_txt.headers,
        body_present=True,
        body_digest=create_content_digest("hello plain text"),
        expected_tag=None,
        replay_store=replay_store,
    )
    assert ver_txt["status"] == "valid"
    assert ver_txt["projectKey"]["id"] == "pk_ed"

    # Replay detection on identical signature
    ver_replay = await verify_http_signature(
        bundle=bundle,
        url=signed_txt.url,
        method=signed_txt.method,
        headers=signed_txt.headers,
        body_present=True,
        body_digest=create_content_digest("hello plain text"),
        expected_tag=None,
        replay_store=replay_store,
    )
    assert ver_replay["status"] == "invalid"
    assert ver_replay["reason"] == "replay_detected"

    # 2. ECDSA P-256 via requests_auth() PreparedRequest
    ec_signer = create_agent_bouncer_signer(private_jwk=ec_priv, signature_agent="https://ec.worker.test")
    req = requests.Request("POST", "https://api.merchant.test/v1/orders", json={"item": "gpu"}).prepare()
    signed_prepared = ec_signer.requests_auth(access_token="tok-123")(req)
    assert signed_prepared.headers["Authorization"] == "Bearer tok-123"

    ver_ec = await verify_http_signature(
        bundle=bundle,
        url=str(signed_prepared.url),
        method=str(signed_prepared.method),
        headers=dict(signed_prepared.headers),
        body_present=True,
        body_digest=create_content_digest(signed_prepared.body or b""),
        expected_tag=None,
        replay_store=MemoryReplayStore(),
    )
    assert ver_ec["status"] == "valid"
    assert ver_ec["projectKey"]["id"] == "pk_ec"

    # 3. RSA-PSS-SHA512 via sign_json()
    rsa_signer = create_agent_bouncer_signer(private_jwk=rsa_priv, signature_agent="https://rsa.worker.test")
    signed_rsa = rsa_signer.sign_json(url="https://api.merchant.test/v1/orders", json_data={"ok": 1})
    ver_rsa = await verify_http_signature(
        bundle=bundle,
        url=signed_rsa.url,
        method=signed_rsa.method,
        headers=signed_rsa.headers,
        body_present=True,
        body_digest=create_content_digest(signed_rsa.body or b""),
        expected_tag=None,
        replay_store=MemoryReplayStore(),
    )
    assert ver_rsa["status"] == "valid"
    assert ver_rsa["projectKey"]["id"] == "pk_rsa"


async def test_dictionary_signature_agent_without_alg_and_negative_signature_cases() -> None:
    prov_priv, prov_pub = generate_ed25519_jwk_pair("prov-kid-1")
    pk_priv, pk_pub = generate_ed25519_jwk_pair("pk-weak")

    bundle = build_test_bundle(
        projectKeys=[
            {
                "id": "pk_weak",
                "name": "PK Weak",
                "kid": "pk-weak",
                "signatureAgent": "https://pk.merchant.test",
                "publicJwk": pk_pub,
                "scopes": [],
                "expiresAt": None,
            }
        ],
        providers=[
            {
                "id": "prov_1",
                "slug": "openai",
                "name": "OpenAI",
                "kind": "AI_AGENT",
                "tier": "TIER_1",
                "status": "VERIFIED",
                "isTrusted": True,
                "trustScore": 95,
                "abuseScore": 0,
                "identityConfidence": 95,
                "securityPosture": 95,
                "signatureAgent": "https://chatgpt.com",
                "keys": [{"kid": "prov-kid-1", "jwk": prov_pub, "alg": "EdDSA", "notBefore": None, "expiresAt": None}],
            }
        ],
    )

    now = int(time.time())
    dict_hdr = 'sig1="https://chatgpt.com/.well-known/http-message-signatures-directory"'
    sig_params = f'("@authority" "signature-agent";key="sig1");created={now};expires={now + 60};keyid="prov-kid-1";tag="web-bot-auth"'
    sig_base = "\n".join(
        [
            '"@authority": shop.example.com',
            '"signature-agent";key="sig1": "https://chatgpt.com/.well-known/http-message-signatures-directory"',
            f'"@signature-params": {sig_params}',
        ]
    ).encode("utf-8")

    _, sign_fn = load_private_jwk_signer(prov_priv)
    sig_b64 = base64.b64encode(sign_fn(sig_base)).decode("ascii")

    res = await verify_http_signature(
        bundle=bundle,
        url="https://shop.example.com/catalog",
        method="GET",
        headers={
            "signature-agent": dict_hdr,
            "signature-input": f"sig1={sig_params}",
            "signature": f"sig1=:{sig_b64}:",
        },
        body_present=False,
        body_digest=None,
        expected_tag=None,
        replay_store=MemoryReplayStore(),
    )
    assert res["status"] == "valid"
    assert res["provider"]["slug"] == "openai"
    assert res["signatureAgent"] == "https://chatgpt.com"

    # Weak profile on Project Key (missing @method, @path, @query)
    pk_params = f'("@authority" "signature-agent");created={now};expires={now + 60};keyid="pk-weak";tag="web-bot-auth"'
    pk_base = "\n".join(
        [
            '"@authority": shop.example.com',
            '"signature-agent": "https://pk.merchant.test"',
            f'"@signature-params": {pk_params}',
        ]
    ).encode("utf-8")
    _, pk_sign = load_private_jwk_signer(pk_priv)
    pk_sig = base64.b64encode(pk_sign(pk_base)).decode("ascii")

    weak = await verify_http_signature(
        bundle=bundle,
        url="https://shop.example.com/catalog",
        method="GET",
        headers={
            "signature-agent": '"https://pk.merchant.test"',
            "signature-input": f"sig1={pk_params}",
            "signature": f"sig1=:{pk_sig}:",
        },
        body_present=False,
        body_digest=None,
        expected_tag=None,
        replay_store=MemoryReplayStore(),
    )
    assert weak["status"] == "invalid"
    assert weak["reason"] == "weak_signature_profile"

    inc = await verify_http_signature(
        bundle=bundle,
        url="https://shop.example.com",
        method="GET",
        headers={"signature": "sig1=:AAAA:"},
        body_present=False,
        body_digest=None,
        expected_tag=None,
        replay_store=MemoryReplayStore(),
    )
    assert inc["reason"] == "incomplete_signature"

    long_win = await verify_http_signature(
        bundle=bundle,
        url="https://shop.example.com",
        method="GET",
        headers={
            "signature-agent": '"https://pk.merchant.test"',
            "signature": "sig1=:AAAA:",
            "signature-input": f'sig1=("@authority" "signature-agent");created={now};expires={now + 310};keyid="pk-weak";tag="web-bot-auth"',
        },
        body_present=False,
        body_digest=None,
        expected_tag=None,
        replay_store=MemoryReplayStore(),
    )
    assert long_win["reason"] == "window_too_long"