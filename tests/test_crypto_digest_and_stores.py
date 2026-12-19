#tests/test_crypto_digest_and_stores.py
from __future__ import annotations

import time
from pathlib import Path

import pytest

from agentbouncer_sdk import (
    FilePolicySnapshotStore,
    MemoryPolicySnapshotStore,
    MemoryRateLimitStore,
    MemoryReplayStore,
    compute_jwk_thumbprint,
    create_content_digest,
    extract_client_ip,
    generate_ed25519_jwk_pair,
    verify_content_digest,
)
from agentbouncer_sdk.digest import verify_raw_content_digest_header
from agentbouncer_sdk.jwk_crypto import (
    load_private_jwk_signer,
    load_public_jwk_verifier,
    parse_iso_ms,
    verify_compact_jws_with_jwks,
)
from tests.helpers import generate_ec_jwk_pair, generate_rsa_jwk_pair, sign_jws


def test_multi_alg_jwk_sign_verify_and_rsa_downgrade_protection() -> None:
    msg = b"agentbouncer-crypto-check"

    for priv, pub in (
        generate_ed25519_jwk_pair("ed-1"),
        generate_ec_jwk_pair("ec-256", "P-256"),
        generate_ec_jwk_pair("ec-384", "P-384"),
        generate_rsa_jwk_pair("rsa-pss", "PS512"),
        generate_rsa_jwk_pair("rsa-pkcs1", "RS256"),
    ):
        assert len(compute_jwk_thumbprint(pub)) == 43
        sig_alg, sign_fn = load_private_jwk_signer(priv)
        sig = sign_fn(msg)
        ver_alg, verify_fn = load_public_jwk_verifier(pub, expected_alg=sig_alg)
        assert ver_alg == sig_alg
        assert verify_fn(msg, sig) is True
        assert verify_fn(b"tampered", sig) is False

    # RSA key pinned to PS512 must reject downgrade attempt to rsa-v1_5-sha256 / RS256
    _, rsa_pss_pub = generate_rsa_jwk_pair("rsa-pinned", "PS512")
    with pytest.raises(ValueError, match="RSA alg mismatch"):
        load_public_jwk_verifier(rsa_pss_pub, expected_alg="rsa-v1_5-sha256")

    # JWS compact verification with ES256 and RS256
    ec_priv, ec_pub = generate_ec_jwk_pair("jws-ec", "P-256")
    token = sign_jws(ec_priv, {"alg": "ES256", "kid": "jws-ec"}, {"ok": True})
    hdr, payload_bytes = verify_compact_jws_with_jwks(token, [ec_pub], ["ES256"])
    assert hdr["alg"] == "ES256"
    assert b'"ok":true' in payload_bytes

    with pytest.raises(ValueError, match="disallowed_jws_alg"):
        verify_compact_jws_with_jwks(token, [ec_pub], ["EdDSA"])

    assert parse_iso_ms("2026-12-19T00:00:00Z") > 0


def test_content_digest_and_smuggling_rejection() -> None:
    payload = b'{"hello":"world"}'
    header = create_content_digest(payload)

    assert verify_content_digest(payload, header) is True
    assert verify_content_digest(bytearray(payload), header) is True
    assert verify_content_digest(memoryview(payload), header) is True
    assert verify_content_digest("tampered", header) is False

    assert verify_raw_content_digest_header(payload, None) == (False, None, None)
    assert verify_raw_content_digest_header(payload, header) == (True, True, header)
    # Multi-member dictionary smuggling must be rejected by strict verifier
    smuggled = f"{header}, sha-512=:AAAA:"
    assert verify_raw_content_digest_header(payload, smuggled) == (True, False, smuggled)


async def test_replay_ratelimit_ip_and_snapshot_stores(tmp_path: Path) -> None:
    now_ms = int(time.time() * 1000)
    replay = MemoryReplayStore(max_entries=2)
    assert await replay.consume("expired", now_ms - 100) is False
    assert await replay.consume("d1", now_ms + 30_000) is True
    assert await replay.consume("d1", now_ms + 30_000) is False
    assert await replay.consume("d2", now_ms + 30_000) is True
    assert await replay.consume("d3", now_ms + 30_000) is False

    rl = MemoryRateLimitStore(max_keys=2)
    r1 = await rl.consume("ip:1", 2, 10_000)
    assert r1.allowed is True and r1.remaining == 1
    r2 = await rl.consume("ip:1", 2, 10_000)
    assert r2.allowed is True and r2.remaining == 0
    r3 = await rl.consume("ip:1", 2, 10_000)
    assert r3.allowed is False and r3.retry_after_seconds >= 1
    await rl.consume("ip:2", 2, 10_000)
    assert (await rl.consume("ip:3", 2, 10_000)).allowed is True

    hdrs = {
        "X-Forwarded-For": "1.2.3.4, [::ffff:203.0.113.19]:443",
        "CF-Connecting-IP": "[2001:db8::1]:8443",
    }
    assert extract_client_ip(hdrs) is None
    assert extract_client_ip(hdrs, trust_standard_proxy_headers=True) == "203.0.113.19"
    assert extract_client_ip({"X-Real-IP": "198.51.100.7:8080"}, trust_standard_proxy_headers=True) == "198.51.100.7"
    assert extract_client_ip(hdrs, custom_ip_header="cf-connecting-ip") == "2001:db8::1"

    mem = MemoryPolicySnapshotStore()
    assert await mem.load() is None
    await mem.save("jws-1")
    assert await mem.load() == "jws-1"

    file_path = tmp_path / "nested" / "bundle.jws"
    fstore = FilePolicySnapshotStore(file_path)
    assert await fstore.load() is None
    await fstore.save("signed.jws.bundle")
    assert await fstore.load() == "signed.jws.bundle"