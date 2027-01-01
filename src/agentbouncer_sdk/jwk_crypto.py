# src/agentbouncer_sdk/jwk_crypto.py
from __future__ import annotations

import base64
import hashlib
import json
import math
from datetime import datetime, timezone
from typing import Any, Callable, Mapping, Sequence

from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, ed25519, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import (
    decode_dss_signature,
    encode_dss_signature,
)

from .errors import AgentBouncerError

SUPPORTED_JWS_ALGS = frozenset(
    {"EdDSA", "ES256", "ES384", "ES512", "RS256", "RS384", "RS512", "PS256", "PS384", "PS512"}
)


def b64url_decode(value: str) -> bytes:
    padded = value + "=" * (-len(value) % 4)
    return base64.urlsafe_b64decode(padded.encode("ascii"))


def b64url_encode(data: bytes) -> str:
    return base64.urlsafe_b64encode(data).rstrip(b"=").decode("ascii")


def b64url_to_int(value: str) -> int:
    return int.from_bytes(b64url_decode(value), "big")


def parse_iso_ms(ts: str) -> int:
    clean = ts.strip()
    if clean.endswith(("Z", "z")):
        clean = clean[:-1] + "+00:00"
    dt = datetime.fromisoformat(clean)
    if dt.tzinfo is None:
        dt = dt.replace(tzinfo=timezone.utc)
    return int(dt.timestamp() * 1000)


def now_iso_utc() -> str:
    dt = datetime.now(timezone.utc)
    return dt.strftime("%Y-%m-%dT%H:%M:%S.") + f"{dt.microsecond // 1000:03d}Z"


def canonicalize_jcs(value: Any) -> str:
    if value is None:
        return "null"
    if isinstance(value, bool):
        return "true" if value else "false"
    if isinstance(value, int):
        return "0" if value == 0 else str(value)
    if isinstance(value, float):
        if not math.isfinite(value):
            raise ValueError("non_finite_jcs_number")
        if value == 0.0:
            return "0"
        if value.is_integer() and abs(value) < 1e21:
            return str(int(value))
        return json.dumps(value)
    if isinstance(value, str):
        return json.dumps(value, ensure_ascii=False)
    if isinstance(value, (list, tuple)):
        return "[" + ",".join(canonicalize_jcs(item) for item in value) + "]"
    if isinstance(value, Mapping):
        sorted_items = sorted(value.items(), key=lambda kv: str(kv[0]).encode("utf-16-be"))
        inner = ",".join(
            f"{json.dumps(str(k), ensure_ascii=False)}:{canonicalize_jcs(v)}"
            for k, v in sorted_items
        )
        return "{" + inner + "}"
    raise TypeError(f"Unsupported type for RFC 8785 JCS canonicalization: {type(value)!r}")


def compute_jwk_thumbprint(jwk: Mapping[str, Any]) -> str:
    kty = jwk.get("kty")
    if kty == "OKP":
        members = {"crv": jwk["crv"], "kty": "OKP", "x": jwk["x"]}
    elif kty == "EC":
        members = {"crv": jwk["crv"], "kty": "EC", "x": jwk["x"], "y": jwk["y"]}
    elif kty == "RSA":
        members = {"e": jwk["e"], "kty": "RSA", "n": jwk["n"]}
    else:
        raise AgentBouncerError(f"Unsupported JWK kty for thumbprint: {kty}", code="unsupported_jwk")

    canonical = json.dumps(members, separators=(",", ":"), sort_keys=True).encode("utf-8")
    return b64url_encode(hashlib.sha256(canonical).digest())


def generate_ed25519_jwk_pair(kid: str | None = None) -> tuple[dict[str, str], dict[str, str]]:
    priv = ed25519.Ed25519PrivateKey.generate()
    d = b64url_encode(priv.private_bytes_raw())
    x = b64url_encode(priv.public_key().public_bytes_raw())

    public_jwk: dict[str, str] = {"kty": "OKP", "crv": "Ed25519", "alg": "EdDSA", "use": "sig", "x": x}
    public_jwk["kid"] = kid or compute_jwk_thumbprint(public_jwk)
    private_jwk = {**public_jwk, "d": d}
    return private_jwk, public_jwk


def generate_es256_jwk_pair(kid: str | None = None) -> tuple[dict[str, str], dict[str, str]]:
    priv = ec.generate_private_key(ec.SECP256R1())
    nums = priv.private_numbers()
    pub_nums = nums.public_numbers
    x = b64url_encode(pub_nums.x.to_bytes(32, "big"))
    y = b64url_encode(pub_nums.y.to_bytes(32, "big"))
    d = b64url_encode(nums.private_value.to_bytes(32, "big"))

    public_jwk: dict[str, str] = {
        "kty": "EC",
        "crv": "P-256",
        "alg": "ES256",
        "use": "sig",
        "x": x,
        "y": y,
    }
    public_jwk["kid"] = kid or f"agentbouncer-ucp-{compute_jwk_thumbprint(public_jwk)[:16]}"
    private_jwk = {**public_jwk, "d": d}
    return private_jwk, public_jwk


def load_private_jwk_signer(jwk: Mapping[str, Any]) -> tuple[str, Callable[[bytes], bytes]]:
    kty = jwk.get("kty")
    alg = jwk.get("alg")

    if kty == "OKP" and jwk.get("crv") == "Ed25519":
        if alg not in (None, "EdDSA", "Ed25519", "ed25519"):
            raise AgentBouncerError(f"Unsupported Ed25519 JWK alg: {alg}", code="unsupported_jwk_algorithm")
        raw_d = jwk.get("d")
        if not isinstance(raw_d, str) or not raw_d:
            raise AgentBouncerError("Private Ed25519 JWK must include 'd'.", code="invalid_private_jwk")
        priv = ed25519.Ed25519PrivateKey.from_private_bytes(b64url_decode(raw_d))
        raw_x = jwk.get("x")
        if isinstance(raw_x, str) and raw_x:
            if priv.public_key().public_bytes_raw() != b64url_decode(raw_x):
                raise AgentBouncerError("Ed25519 JWK 'x' does not match private key 'd'.", code="invalid_private_jwk")
        return ("ed25519", priv.sign)

    if kty == "RSA":
        for field in ("n", "e", "d", "p", "q"):
            if not isinstance(jwk.get(field), str) or not jwk[field]:
                raise AgentBouncerError(f"Private RSA JWK must include '{field}'.", code="invalid_private_jwk")
        n, e, d = b64url_to_int(jwk["n"]), b64url_to_int(jwk["e"]), b64url_to_int(jwk["d"])
        p, q = b64url_to_int(jwk["p"]), b64url_to_int(jwk["q"])
        dp = b64url_to_int(jwk["dp"]) if isinstance(jwk.get("dp"), str) else rsa.rsa_crt_dmp1(d, p)
        dq = b64url_to_int(jwk["dq"]) if isinstance(jwk.get("dq"), str) else rsa.rsa_crt_dmq1(d, q)
        qi = b64url_to_int(jwk["qi"]) if isinstance(jwk.get("qi"), str) else rsa.rsa_crt_iqmp(p, q)
        rsa_priv = rsa.RSAPrivateNumbers(p, q, d, dp, dq, qi, rsa.RSAPublicNumbers(e, n)).private_key()
        if alg in (None, "PS512", "rsa-pss-sha512"):
            return (
                "rsa-pss-sha512",
                lambda data: rsa_priv.sign(
                    data, padding.PSS(mgf=padding.MGF1(hashes.SHA512()), salt_length=64), hashes.SHA512()
                ),
            )
        if alg in ("PS256", "rsa-pss-sha256"):
            return (
                "rsa-pss-sha256",
                lambda data: rsa_priv.sign(
                    data, padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32), hashes.SHA256()
                ),
            )
        if alg in ("RS256", "rsa-v1_5-sha256"):
            return ("rsa-v1_5-sha256", lambda data: rsa_priv.sign(data, padding.PKCS1v15(), hashes.SHA256()))
        raise AgentBouncerError(f"Unsupported RSA JWK alg: {alg}", code="unsupported_jwk_algorithm")

    if kty == "EC":
        crv = jwk.get("crv")
        for field in ("d", "x", "y"):
            if not isinstance(jwk.get(field), str) or not jwk[field]:
                raise AgentBouncerError(f"Private EC JWK must include '{field}'.", code="invalid_private_jwk")
        if crv == "P-256" and alg in (None, "ES256", "ecdsa-p256-sha256"):
            curve: ec.EllipticCurve = ec.SECP256R1()
            hash_alg: hashes.HashAlgorithm = hashes.SHA256()
            coord_size, sig_alg = 32, "ecdsa-p256-sha256"
        elif crv == "P-384" and alg in (None, "ES384", "ecdsa-p384-sha384"):
            curve, hash_alg, coord_size, sig_alg = ec.SECP384R1(), hashes.SHA384(), 48, "ecdsa-p384-sha384"
        else:
            raise AgentBouncerError(f"Unsupported EC JWK curve/alg: {crv}/{alg}", code="unsupported_jwk_algorithm")

        pub_nums = ec.EllipticCurvePublicNumbers(b64url_to_int(jwk["x"]), b64url_to_int(jwk["y"]), curve)
        ec_priv = ec.EllipticCurvePrivateNumbers(b64url_to_int(jwk["d"]), pub_nums).private_key()

        def _sign_ec(data: bytes) -> bytes:
            der = ec_priv.sign(data, ec.ECDSA(hash_alg))
            r, s = decode_dss_signature(der)
            return r.to_bytes(coord_size, "big") + s.to_bytes(coord_size, "big")

        return (sig_alg, _sign_ec)

    raise AgentBouncerError(f"Unsupported JWK key type: {kty}", code="unsupported_jwk")


def load_public_jwk_verifier(
    jwk: Mapping[str, Any],
    expected_alg: str | None = None,
) -> tuple[str, Callable[[bytes, bytes], bool]]:
    kty = jwk.get("kty")
    jwk_alg = jwk.get("alg") if isinstance(jwk.get("alg"), str) else None

    if kty == "OKP" and jwk.get("crv") == "Ed25519":
        valid_ed = (None, "EdDSA", "Ed25519", "ed25519")
        if jwk_alg not in valid_ed or expected_alg not in valid_ed:
            raise ValueError(f"Incompatible Ed25519 alg: {expected_alg or jwk_alg}")
        pub = ed25519.Ed25519PublicKey.from_public_bytes(b64url_decode(jwk["x"]))

        def _verify_ed(data: bytes, sig: bytes) -> bool:
            try:
                pub.verify(sig, data)
                return True
            except Exception:
                return False

        return ("ed25519", _verify_ed)

    if kty == "EC":
        crv = jwk.get("crv")
        if crv == "P-256":
            valid_p256 = (None, "ES256", "ecdsa-p256-sha256")
            if jwk_alg not in valid_p256 or expected_alg not in valid_p256:
                raise ValueError("Incompatible P-256 alg")
            curve: ec.EllipticCurve = ec.SECP256R1()
            hash_alg: hashes.HashAlgorithm = hashes.SHA256()
            coord_size, norm_alg = 32, "ecdsa-p256-sha256"
        elif crv == "P-384":
            valid_p384 = (None, "ES384", "ecdsa-p384-sha384")
            if jwk_alg not in valid_p384 or expected_alg not in valid_p384:
                raise ValueError("Incompatible P-384 alg")
            curve, hash_alg, coord_size, norm_alg = ec.SECP384R1(), hashes.SHA384(), 48, "ecdsa-p384-sha384"
        elif crv == "P-521":
            valid_p521 = (None, "ES512", "ecdsa-p521-sha512")
            if jwk_alg not in valid_p521 or expected_alg not in valid_p521:
                raise ValueError("Incompatible P-521 alg")
            curve, hash_alg, coord_size, norm_alg = ec.SECP521R1(), hashes.SHA512(), 66, "ES512"
        else:
            raise ValueError(f"Unsupported EC curve: {crv}")

        ec_pub = ec.EllipticCurvePublicNumbers(b64url_to_int(jwk["x"]), b64url_to_int(jwk["y"]), curve).public_key()

        def _verify_ec(data: bytes, sig: bytes) -> bool:
            if len(sig) != coord_size * 2:
                return False
            r = int.from_bytes(sig[:coord_size], "big")
            s = int.from_bytes(sig[coord_size:], "big")
            try:
                ec_pub.verify(encode_dss_signature(r, s), data, ec.ECDSA(hash_alg))
                return True
            except Exception:
                return False

        return (norm_alg, _verify_ec)

    if kty == "RSA":
        rsa_pub = rsa.RSAPublicNumbers(b64url_to_int(jwk["e"]), b64url_to_int(jwk["n"])).public_key()
        rsa_map: dict[str, tuple[str, Any, hashes.HashAlgorithm]] = {
            "RS256": ("rsa-v1_5-sha256", padding.PKCS1v15(), hashes.SHA256()),
            "rsa-v1_5-sha256": ("rsa-v1_5-sha256", padding.PKCS1v15(), hashes.SHA256()),
            "RS384": ("RS384", padding.PKCS1v15(), hashes.SHA384()),
            "rsa-v1_5-sha384": ("RS384", padding.PKCS1v15(), hashes.SHA384()),
            "RS512": ("RS512", padding.PKCS1v15(), hashes.SHA512()),
            "rsa-v1_5-sha512": ("RS512", padding.PKCS1v15(), hashes.SHA512()),
            "PS256": ("PS256", padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32), hashes.SHA256()),
            "rsa-pss-sha256": ("PS256", padding.PSS(mgf=padding.MGF1(hashes.SHA256()), salt_length=32), hashes.SHA256()),
            "PS384": ("PS384", padding.PSS(mgf=padding.MGF1(hashes.SHA384()), salt_length=48), hashes.SHA384()),
            "rsa-pss-sha384": ("PS384", padding.PSS(mgf=padding.MGF1(hashes.SHA384()), salt_length=48), hashes.SHA384()),
            "PS512": (
                "rsa-pss-sha512",
                padding.PSS(mgf=padding.MGF1(hashes.SHA512()), salt_length=64),
                hashes.SHA512(),
            ),
            "rsa-pss-sha512": (
                "rsa-pss-sha512",
                padding.PSS(mgf=padding.MGF1(hashes.SHA512()), salt_length=64),
                hashes.SHA512(),
            ),
        }
        if jwk_alg is not None and jwk_alg not in rsa_map:
            raise ValueError(f"Unsupported RSA JWK alg: {jwk_alg}")
        if expected_alg is not None and expected_alg not in rsa_map:
            raise ValueError(f"Unsupported RSA expected alg: {expected_alg}")
        if jwk_alg is not None and expected_alg is not None and rsa_map[jwk_alg][0] != rsa_map[expected_alg][0]:
            raise ValueError(f"RSA alg mismatch between JWK ({jwk_alg}) and signature ({expected_alg})")

        effective = expected_alg or jwk_alg or "PS512"
        norm_alg, pad, h_alg = rsa_map[effective]

        def _verify_rsa(data: bytes, sig: bytes) -> bool:
            try:
                rsa_pub.verify(sig, data, pad, h_alg)
                return True
            except Exception:
                return False

        return (norm_alg, _verify_rsa)

    raise ValueError(f"Unsupported JWK kty: {kty}")


def decode_unverified_jwt(token: str) -> tuple[dict[str, Any], dict[str, Any]]:
    parts = token.split(".")
    if len(parts) != 3 or not parts[0] or not parts[1] or not parts[2]:
        raise ValueError("malformed_jwt")
    header = json.loads(b64url_decode(parts[0]).decode("utf-8"))
    payload = json.loads(b64url_decode(parts[1]).decode("utf-8"))
    if not isinstance(header, dict) or not isinstance(payload, dict):
        raise ValueError("malformed_jwt")
    return header, payload


def verify_compact_jws_with_jwks(
    token: str,
    jwks_keys: Sequence[Mapping[str, Any]],
    allowed_algorithms: Sequence[str],
) -> tuple[dict[str, Any], bytes]:
    parts = token.split(".")
    if len(parts) != 3 or not parts[0] or not parts[1] or not parts[2]:
        raise ValueError("malformed_jws")

    header = json.loads(b64url_decode(parts[0]).decode("utf-8"))
    if not isinstance(header, dict):
        raise ValueError("invalid_jws_header")

    alg = header.get("alg")
    if not isinstance(alg, str) or alg not in SUPPORTED_JWS_ALGS or alg not in allowed_algorithms:
        raise ValueError("disallowed_jws_alg")

    kid = header.get("kid")
    signing_input = f"{parts[0]}.{parts[1]}".encode("ascii")
    sig_bytes = b64url_decode(parts[2])
    payload_bytes = b64url_decode(parts[1])

    candidates = [
        k for k in jwks_keys if (not isinstance(kid, str) or not kid or k.get("kid") == kid)
    ]
    if not candidates and isinstance(kid, str):
        raise ValueError("unknown_jws_kid")

    for candidate in candidates:
        jwk_alg = candidate.get("alg")
        if isinstance(jwk_alg, str) and jwk_alg != alg:
            continue
        try:
            _, verify_fn = load_public_jwk_verifier(candidate, expected_alg=alg)
        except Exception:
            continue
        if verify_fn(signing_input, sig_bytes):
            return header, payload_bytes

    raise ValueError("jws_signature_invalid")