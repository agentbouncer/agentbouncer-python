#tests/__init__.py
from __future__ import annotations

import functools
import json
import time
from datetime import datetime, timedelta, timezone
from typing import Any

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

from agentbouncer_sdk import generate_ed25519_jwk_pair
from agentbouncer_sdk.contracts import parse_policy_bundle
from agentbouncer_sdk.jwk_crypto import b64url_decode, b64url_encode


def int_to_b64url(val: int, length: int | None = None) -> str:
    byte_len = length or max(1, (val.bit_length() + 7) // 8)
    return b64url_encode(val.to_bytes(byte_len, "big"))


def generate_ec_jwk_pair(kid: str, crv: str = "P-256") -> tuple[dict[str, str], dict[str, str]]:
    if crv == "P-256":
        curve: ec.EllipticCurve = ec.SECP256R1()
        size, alg = 32, "ES256"
    else:
        curve, size, alg = ec.SECP384R1(), 48, "ES384"

    priv = ec.generate_private_key(curve)
    nums = priv.private_numbers()
    pub_nums = nums.public_numbers
    pub_jwk = {
        "kty": "EC",
        "crv": crv,
        "x": int_to_b64url(pub_nums.x, size),
        "y": int_to_b64url(pub_nums.y, size),
        "kid": kid,
        "alg": alg,
    }
    priv_jwk = {**pub_jwk, "d": int_to_b64url(nums.private_value, size)}
    return priv_jwk, pub_jwk


@functools.lru_cache(maxsize=4)
def _cached_rsa_key() -> rsa.RSAPrivateKey:
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


def generate_rsa_jwk_pair(kid: str, alg: str = "PS512") -> tuple[dict[str, str], dict[str, str]]:
    priv = _cached_rsa_key()
    nums = priv.private_numbers()
    pub = nums.public_numbers
    pub_jwk = {
        "kty": "RSA",
        "n": int_to_b64url(pub.n),
        "e": int_to_b64url(pub.e),
        "kid": kid,
        "alg": alg,
    }
    priv_jwk = {
        **pub_jwk,
        "d": int_to_b64url(nums.d),
        "p": int_to_b64url(nums.p),
        "q": int_to_b64url(nums.q),
        "dp": int_to_b64url(nums.dmp1),
        "dq": int_to_b64url(nums.dmq1),
        "qi": int_to_b64url(nums.iqmp),
    }
    return priv_jwk, pub_jwk


def sign_jws(private_jwk: dict[str, Any], header: dict[str, Any], payload: dict[str, Any]) -> str:
    h_b64 = b64url_encode(json.dumps(header, separators=(",", ":")).encode("utf-8"))
    p_b64 = b64url_encode(json.dumps(payload, separators=(",", ":")).encode("utf-8"))
    signing_input = f"{h_b64}.{p_b64}".encode("ascii")

    alg = header["alg"]
    if alg == "EdDSA":
        ed_priv = ed25519.Ed25519PrivateKey.from_private_bytes(b64url_decode(private_jwk["d"]))
        sig = ed_priv.sign(signing_input)
    elif alg in ("ES256", "ES384"):
        size = 32 if alg == "ES256" else 48
        curve: ec.EllipticCurve = ec.SECP256R1() if alg == "ES256" else ec.SECP384R1()
        h_alg: hashes.HashAlgorithm = hashes.SHA256() if alg == "ES256" else hashes.SHA384()
        pub_n = ec.EllipticCurvePublicNumbers(
            int.from_bytes(b64url_decode(private_jwk["x"]), "big"),
            int.from_bytes(b64url_decode(private_jwk["y"]), "big"),
            curve,
        )
        ec_priv = ec.EllipticCurvePrivateNumbers(
            int.from_bytes(b64url_decode(private_jwk["d"]), "big"), pub_n
        ).private_key()
        der = ec_priv.sign(signing_input, ec.ECDSA(h_alg))
        r, s = decode_dss_signature(der)
        sig = r.to_bytes(size, "big") + s.to_bytes(size, "big")
    elif alg == "RS256":
        rsa_priv = _cached_rsa_key()
        sig = rsa_priv.sign(signing_input, padding.PKCS1v15(), hashes.SHA256())
    else:
        raise ValueError(f"Unsupported test JWS alg: {alg}")

    return f"{h_b64}.{p_b64}.{b64url_encode(sig)}"


def iso_offset(seconds: float) -> str:
    dt = datetime.now(timezone.utc) + timedelta(seconds=seconds)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"


def build_test_bundle(**overrides: Any) -> dict[str, Any]:
    project_id = overrides.get("projectId", "proj_test_1")
    base_project = {
        "id": project_id,
        "policyMode": "CUSTOM",
        "policyConfig": {
            "version": 2,
            "defaultEffect": "DENY",
            "rules": [
                {
                    "id": "allow-signed",
                    "name": "Allow signed agents",
                    "effect": "ALLOW",
                    "actions": ["*"],
                    "tools": ["*"],
                    "credential": "signature",
                }
            ],
        },
    }
    if "project" in overrides:
        merged_project = {**base_project, **overrides["project"]}
    else:
        merged_project = base_project

    doc: dict[str, Any] = {
        "schemaVersion": 2,
        "issuer": "https://control.agentbouncer.test",
        "bundleId": "bnd_001",
        "projectId": project_id,
        "bundleSequence": "1",
        "registryRevision": "1",
        "generatedAt": iso_offset(-5),
        "refreshAfter": iso_offset(60),
        "offlineUntil": iso_offset(3600),
        "oauthIssuers": [],
        "passportIssuers": [],
        "projectKeys": [],
        "providers": [],
        **overrides,
        "project": merged_project,
    }
    return parse_policy_bundle(doc)


def sign_test_bundle(
    bundle_doc: dict[str, Any],
    bundle_priv_jwk: dict[str, str],
    header_overrides: dict[str, Any] | None = None,
) -> str:
    hdr = {
        "alg": "EdDSA",
        "typ": "agentbouncer-policy-bundle+jws",
        "kid": bundle_priv_jwk["kid"],
        **(header_overrides or {}),
    }
    return sign_jws(bundle_priv_jwk, hdr, bundle_doc)


def mint_jwt(
    priv_jwk: dict[str, Any],
    claims: dict[str, Any],
    *,
    alg: str = "ES256",
    typ: str | None = None,
    expires_in_sec: int = 300,
) -> str:
    now_sec = int(time.time())
    header: dict[str, Any] = {"alg": alg, "kid": priv_jwk["kid"]}
    if typ:
        header["typ"] = typ
    payload = {"iat": now_sec, "exp": now_sec + expires_in_sec, **claims}
    return sign_jws(priv_jwk, header, payload)


__all__ = [
    "build_test_bundle",
    "generate_ec_jwk_pair",
    "generate_ed25519_jwk_pair",
    "generate_rsa_jwk_pair",
    "iso_offset",
    "mint_jwt",
    "sign_jws",
    "sign_test_bundle",
]