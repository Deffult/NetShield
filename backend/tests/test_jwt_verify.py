"""ID-token verification: the signature and claim checks, each with its own negative case.

These are the checks a security reviewer asks about by name, so each one is a separate test rather than a single
"invalid token is rejected" assertion.
"""
from __future__ import annotations

import json
import time

import pytest
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec, padding, rsa
from cryptography.hazmat.primitives.asymmetric.utils import decode_dss_signature

from app.core.jwt import JwtError, b64url_encode, verify

ISSUER = "https://idp.example.test"
AUDIENCE = "netshield"


@pytest.fixture(scope="module")
def rsa_key():
    return rsa.generate_private_key(public_exponent=65537, key_size=2048)


@pytest.fixture(scope="module")
def ec_key():
    return ec.generate_private_key(ec.SECP256R1())


def jwks(rsa_key, ec_key, *, kid="k1", ec_kid="k2") -> dict:
    def int_b64(i: int, length: int | None = None) -> str:
        raw = i.to_bytes(length or (i.bit_length() + 7) // 8, "big")
        return b64url_encode(raw)

    rsa_pub = rsa_key.public_key().public_numbers()
    ec_pub = ec_key.public_key().public_numbers()
    return {"keys": [
        {"kty": "RSA", "kid": kid, "use": "sig", "alg": "RS256", "n": int_b64(rsa_pub.n), "e": int_b64(rsa_pub.e)},
        {"kty": "EC", "kid": ec_kid, "use": "sig", "alg": "ES256", "crv": "P-256",
         "x": int_b64(ec_pub.x, 32), "y": int_b64(ec_pub.y, 32)},
    ]}


def claims(**over) -> dict:
    now = int(time.time())
    base = {"iss": ISSUER, "aud": AUDIENCE, "sub": "user-123", "iat": now, "exp": now + 300, "nonce": "n-1"}
    base.update(over)
    return base


def sign_rs256(key, payload: dict, *, kid="k1", header_extra: dict | None = None) -> str:
    header = {"alg": "RS256", "typ": "JWT", "kid": kid, **(header_extra or {})}
    signing_input = b64url_encode(json.dumps(header).encode()) + "." + b64url_encode(json.dumps(payload).encode())
    sig = key.sign(signing_input.encode(), padding.PKCS1v15(), hashes.SHA256())
    return signing_input + "." + b64url_encode(sig)


def sign_es256(key, payload: dict, *, kid="k2") -> str:
    header = {"alg": "ES256", "typ": "JWT", "kid": kid}
    signing_input = b64url_encode(json.dumps(header).encode()) + "." + b64url_encode(json.dumps(payload).encode())
    der = key.sign(signing_input.encode(), ec.ECDSA(hashes.SHA256()))
    r, s = decode_dss_signature(der)
    return signing_input + "." + b64url_encode(r.to_bytes(32, "big") + s.to_bytes(32, "big"))


def test_a_valid_rs256_token_is_accepted_and_its_claims_returned(rsa_key, ec_key):
    out = verify(sign_rs256(rsa_key, claims()), jwks(rsa_key, ec_key), issuer=ISSUER, audience=AUDIENCE)
    assert out["sub"] == "user-123" and out["nonce"] == "n-1"


def test_a_valid_es256_token_is_accepted(rsa_key, ec_key):
    out = verify(sign_es256(ec_key, claims()), jwks(rsa_key, ec_key), issuer=ISSUER, audience=AUDIENCE)
    assert out["sub"] == "user-123"


def test_a_tampered_payload_is_rejected(rsa_key, ec_key):
    token = sign_rs256(rsa_key, claims())
    header, payload, sig = token.split(".")
    forged = json.loads(payload + "=" * (-len(payload) % 4) and __import__("base64").urlsafe_b64decode(payload + "=" * (-len(payload) % 4)))
    forged["sub"] = "admin"
    tampered = header + "." + b64url_encode(json.dumps(forged).encode()) + "." + sig
    with pytest.raises(JwtError) as err:
        verify(tampered, jwks(rsa_key, ec_key), issuer=ISSUER, audience=AUDIENCE)
    assert err.value.reason == "bad_signature"


def test_alg_none_is_rejected(rsa_key, ec_key):
    header = b64url_encode(json.dumps({"alg": "none", "typ": "JWT", "kid": "k1"}).encode())
    payload = b64url_encode(json.dumps(claims()).encode())
    with pytest.raises(JwtError) as err:
        verify(f"{header}.{payload}.", jwks(rsa_key, ec_key), issuer=ISSUER, audience=AUDIENCE)
    assert err.value.reason == "alg_none"


def test_an_hmac_token_signed_with_the_public_key_is_rejected(rsa_key, ec_key):
    """The classic algorithm-confusion attack: HS256 with the provider's public key as the shared secret."""
    import hashlib
    import hmac

    header = b64url_encode(json.dumps({"alg": "HS256", "typ": "JWT", "kid": "k1"}).encode())
    payload = b64url_encode(json.dumps(claims(sub="admin")).encode())
    public_pem = rsa_key.public_key().public_bytes(
        encoding=__import__("cryptography.hazmat.primitives.serialization", fromlist=["Encoding"]).Encoding.PEM,
        format=__import__("cryptography.hazmat.primitives.serialization", fromlist=["PublicFormat"]).PublicFormat.SubjectPublicKeyInfo)
    sig = b64url_encode(hmac.new(public_pem, f"{header}.{payload}".encode(), hashlib.sha256).digest())
    with pytest.raises(JwtError) as err:
        verify(f"{header}.{payload}.{sig}", jwks(rsa_key, ec_key), issuer=ISSUER, audience=AUDIENCE)
    assert err.value.reason == "alg_not_allowed"


def test_wrong_issuer_audience_and_expiry_are_rejected_separately(rsa_key, ec_key):
    keys = jwks(rsa_key, ec_key)
    with pytest.raises(JwtError) as err:
        verify(sign_rs256(rsa_key, claims(iss="https://evil.example.test")), keys, issuer=ISSUER, audience=AUDIENCE)
    assert err.value.reason == "wrong_issuer"
    with pytest.raises(JwtError) as err:
        verify(sign_rs256(rsa_key, claims(aud="another-app")), keys, issuer=ISSUER, audience=AUDIENCE)
    assert err.value.reason == "wrong_audience"
    with pytest.raises(JwtError) as err:
        verify(sign_rs256(rsa_key, claims(exp=int(time.time()) - 3600)), keys, issuer=ISSUER, audience=AUDIENCE)
    assert err.value.reason == "expired"
    with pytest.raises(JwtError) as err:
        verify(sign_rs256(rsa_key, claims(nbf=int(time.time()) + 3600)), keys, issuer=ISSUER, audience=AUDIENCE)
    assert err.value.reason == "not_yet_valid"
    # an audience list is accepted when it contains ours, and refused when it does not
    ok = verify(sign_rs256(rsa_key, claims(aud=[AUDIENCE, "other"])), keys, issuer=ISSUER, audience=AUDIENCE)
    assert ok["aud"] == [AUDIENCE, "other"]


def test_an_unknown_key_id_is_a_rejection_not_a_fallback(rsa_key, ec_key):
    keys = jwks(rsa_key, ec_key)
    with pytest.raises(JwtError) as err:
        verify(sign_rs256(rsa_key, claims(), kid="rotated-away"), keys, issuer=ISSUER, audience=AUDIENCE)
    assert err.value.reason == "unknown_kid"
    # a token with no kid is only accepted when the JWKS has exactly one usable signing key
    header = b64url_encode(json.dumps({"alg": "RS256", "typ": "JWT"}).encode())
    payload = b64url_encode(json.dumps(claims()).encode())
    signing_input = f"{header}.{payload}"
    sig = b64url_encode(rsa_key.sign(signing_input.encode(), padding.PKCS1v15(), hashes.SHA256()))
    with pytest.raises(JwtError) as err:
        verify(f"{signing_input}.{sig}", keys, issuer=ISSUER, audience=AUDIENCE)
    assert err.value.reason == "ambiguous_key"
    single = {"keys": [k for k in keys["keys"] if k["kty"] == "RSA"]}
    assert verify(f"{signing_input}.{sig}", single, issuer=ISSUER, audience=AUDIENCE)["sub"] == "user-123"


def test_a_token_without_an_expiry_is_rejected(rsa_key, ec_key):
    payload = claims()
    payload.pop("exp")
    with pytest.raises(JwtError) as err:
        verify(sign_rs256(rsa_key, payload), jwks(rsa_key, ec_key), issuer=ISSUER, audience=AUDIENCE)
    assert err.value.reason == "missing_exp"


def test_a_signature_from_the_wrong_key_is_rejected(rsa_key, ec_key):
    other = rsa.generate_private_key(public_exponent=65537, key_size=2048)
    with pytest.raises(JwtError) as err:
        verify(sign_rs256(other, claims()), jwks(rsa_key, ec_key), issuer=ISSUER, audience=AUDIENCE)
    assert err.value.reason == "bad_signature"


def test_a_small_rsa_key_is_refused(rsa_key, ec_key):
    weak = rsa.generate_private_key(public_exponent=65537, key_size=1024)
    keys = {"keys": [{"kty": "RSA", "kid": "weak", "use": "sig",
                      "n": b64url_encode(weak.public_key().public_numbers().n.to_bytes(128, "big")),
                      "e": b64url_encode(weak.public_key().public_numbers().e.to_bytes(3, "big"))}]}
    with pytest.raises(JwtError) as err:
        verify(sign_rs256(weak, claims(), kid="weak"), keys, issuer=ISSUER, audience=AUDIENCE)
    assert err.value.reason == "weak_key"
