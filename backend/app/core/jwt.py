"""JWT verification for OpenID Connect ID tokens, with the checks a reviewer asks about made explicit.

This module verifies; it does not decode-and-trust. The rules it enforces, each of which has a test:

* **The signature is checked against a key from the JWKS**, selected by ``kid``. An unknown ``kid`` is a rejection, not a
  fallback to "the first key", because that turns a key rotation into an outage and a key confusion into a bypass.
* **Only algorithms this module names are accepted.** ``none`` is rejected, and so is every HMAC algorithm: an HS256
  token "signed" with the provider's public key is the classic confusion attack, and it only works when a verifier lets
  the token choose its own algorithm.
* **The claims that decide identity are checked**: ``iss`` exactly, ``aud`` contains the client id we asked for, ``exp``
  is required and in the future, ``nbf`` is respected when present, and ``iat`` may not be in the future.
* ``nonce`` is not verified here: it belongs to the flow, which knows which nonce it sent. :func:`verify` returns the
  claims so the caller can compare it, and the flow does that.

Nothing here invents a policy: every failure raises :class:`JwtError` with a short reason code, so a caller can log why
a token was refused without logging the token.
"""
from __future__ import annotations

import base64
import json
import time
from typing import Any

from cryptography.exceptions import InvalidSignature
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import encode_dss_signature

# Asymmetric algorithms only. The token's header chooses among these; it cannot choose anything else.
ALLOWED_ALGS = ("RS256", "ES256")
MIN_RSA_BITS = 2048
MAX_TOKEN_BYTES = 16 * 1024


class JwtError(ValueError):
    def __init__(self, reason: str, message: str = ""):
        super().__init__(message or reason)
        self.reason = reason
        self.message = message or reason


def b64url_decode(value: str) -> bytes:
    pad = "=" * (-len(value) % 4)
    try:
        return base64.urlsafe_b64decode(value + pad)
    except Exception as exc:  # noqa: BLE001 - any decode failure is a malformed token
        raise JwtError("malformed_token", f"could not decode a base64url segment: {exc}") from None


def b64url_encode(raw: bytes) -> str:
    return base64.urlsafe_b64encode(raw).rstrip(b"=").decode()


def _int_from_b64(value: str) -> int:
    return int.from_bytes(b64url_decode(value), "big")


def _split(token: str) -> tuple[dict[str, Any], dict[str, Any], bytes, str]:
    if not token or len(token.encode()) > MAX_TOKEN_BYTES:
        raise JwtError("malformed_token", "the token is empty or larger than the accepted size")
    parts = token.split(".")
    if len(parts) != 3:
        raise JwtError("malformed_token", "a JWS compact token has exactly three parts")
    header_raw = b64url_decode(parts[0])
    payload_raw = b64url_decode(parts[1])
    signature = b64url_decode(parts[2])
    try:
        header = json.loads(header_raw)
        payload = json.loads(payload_raw)
    except ValueError:
        raise JwtError("malformed_token", "the header or payload is not JSON") from None
    if not isinstance(header, dict) or not isinstance(payload, dict):
        raise JwtError("malformed_token", "the header and payload must be JSON objects")
    return header, payload, signature, parts[0] + "." + parts[1]


def _public_key(jwk: dict[str, Any]) -> Any:
    kty = jwk.get("kty")
    if kty == "RSA":
        if jwk.get("n") is None or jwk.get("e") is None:
            raise JwtError("bad_jwks", "an RSA key in the JWKS is missing n or e")
        key = rsa.RSAPublicNumbers(_int_from_b64(jwk["e"]), _int_from_b64(jwk["n"])).public_key()
        if key.key_size < MIN_RSA_BITS:
            raise JwtError("weak_key", f"the provider's RSA key is {key.key_size} bits; at least {MIN_RSA_BITS} is required")
        return key
    if kty == "EC":
        if jwk.get("crv") != "P-256":
            raise JwtError("unsupported_key", f"EC curve {jwk.get('crv')!r} is not supported (only P-256)")
        if jwk.get("x") is None or jwk.get("y") is None:
            raise JwtError("bad_jwks", "an EC key in the JWKS is missing x or y")
        return ec.EllipticCurvePublicNumbers(_int_from_b64(jwk["x"]), _int_from_b64(jwk["y"]), ec.SECP256R1()).public_key()
    raise JwtError("unsupported_key", f"key type {kty!r} is not supported")


def _select_key(jwks: dict[str, Any], kid: str | None, alg: str) -> dict[str, Any]:
    keys = [k for k in (jwks or {}).get("keys", []) if isinstance(k, dict)]
    if not keys:
        raise JwtError("bad_jwks", "the JWKS contains no keys")
    usable = [k for k in keys if k.get("use", "sig") == "sig" and k.get("kty") in ("RSA", "EC")]
    if kid is not None:
        for k in usable:
            if k.get("kid") == kid:
                return k
        raise JwtError("unknown_kid", f"the token names key id {kid!r}, which is not in the JWKS")
    if len(usable) == 1:
        return usable[0]
    raise JwtError("ambiguous_key", "the token has no kid and the JWKS holds more than one signing key")


def _verify_signature(alg: str, key: Any, signing_input: str, signature: bytes) -> None:
    data = signing_input.encode()
    try:
        if alg == "RS256":
            if not isinstance(key, rsa.RSAPublicKey):
                raise JwtError("alg_key_mismatch", "an RS256 token needs an RSA key")
            key.verify(signature, data, padding.PKCS1v15(), hashes.SHA256())
        elif alg == "ES256":
            if not isinstance(key, ec.EllipticCurvePublicKey):
                raise JwtError("alg_key_mismatch", "an ES256 token needs an EC key")
            if len(signature) != 64:
                raise JwtError("bad_signature", "an ES256 signature is 64 raw bytes (r||s)")
            r = int.from_bytes(signature[:32], "big")
            s = int.from_bytes(signature[32:], "big")
            key.verify(encode_dss_signature(r, s), data, ec.ECDSA(hashes.SHA256()))
        else:  # pragma: no cover - guarded by the caller
            raise JwtError("unsupported_alg", f"algorithm {alg!r} is not supported")
    except InvalidSignature:
        raise JwtError("bad_signature", "the signature does not verify against the provider's key") from None


def verify(token: str, jwks: dict[str, Any], *, issuer: str, audience: str, now: float | None = None,
           leeway: float = 60.0, allowed_algs: tuple[str, ...] = ALLOWED_ALGS) -> dict[str, Any]:
    """Verify an ID token and return its claims. Raises :class:`JwtError` with a reason code on any failure."""
    header, claims, signature, signing_input = _split(token)
    alg = header.get("alg")
    if not isinstance(alg, str) or not alg:
        raise JwtError("missing_alg", "the token header does not name an algorithm")
    if alg.lower() == "none":
        raise JwtError("alg_none", "an unsigned token is never acceptable")
    if alg not in allowed_algs:
        # this is where an HS256 token signed with the public key dies, and it is the point of the check
        raise JwtError("alg_not_allowed", f"algorithm {alg!r} is not one this verifier accepts ({', '.join(allowed_algs)})")
    kid = header.get("kid")
    key = _public_key(_select_key(jwks, kid if isinstance(kid, str) else None, alg))
    _verify_signature(alg, key, signing_input, signature)

    current = time.time() if now is None else now
    token_issuer = claims.get("iss")
    if not isinstance(token_issuer, str) or token_issuer != issuer:
        raise JwtError("wrong_issuer", f"the token was issued by {token_issuer!r}, not {issuer!r}")
    audiences = claims.get("aud")
    aud_list = [audiences] if isinstance(audiences, str) else list(audiences or [])
    if audience not in aud_list:
        raise JwtError("wrong_audience", f"the token's audience is {aud_list!r}, which does not include this client")
    exp = claims.get("exp")
    if not isinstance(exp, (int, float)):
        raise JwtError("missing_exp", "the token has no expiry")
    if current > float(exp) + leeway:
        raise JwtError("expired", "the token has expired")
    nbf = claims.get("nbf")
    if isinstance(nbf, (int, float)) and current + leeway < float(nbf):
        raise JwtError("not_yet_valid", "the token is not valid yet")
    iat = claims.get("iat")
    if isinstance(iat, (int, float)) and float(iat) > current + leeway:
        raise JwtError("issued_in_future", "the token claims to have been issued in the future")
    if claims.get("azp") is not None and claims.get("azp") != audience:
        raise JwtError("wrong_authorized_party", "the token's azp does not match this client")
    return claims
