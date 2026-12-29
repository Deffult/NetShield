"""OpenID Connect sign-in: the state claim is atomic, the binding fails closed, and roles never escalate.

A local fake provider serves the JWKS and the token endpoint over real HTTP with real signatures, so everything except
interop with a specific vendor's IdP is exercised here.
"""
from __future__ import annotations

import hashlib
import json
import re
import threading
import time
import urllib.parse
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

import pytest
from cryptography.hazmat.primitives import hashes, serialization
from cryptography.hazmat.primitives.asymmetric import padding, rsa

from app.core.jwt import b64url_encode

from conftest import ADMIN_PASSWORD  # noqa: F401 - used by the shared idp/signing_key fixtures

pytestmark = pytest.mark.auth
A = "/api/v1"
CLIENT_ID = "netshield-test"


def id_token(signing_key, idp, *, nonce: str, groups: list[str] | None = None, email: str = "ada@example.test",
             aud: str = CLIENT_ID, iss: str | None = None, exp_delta: int = 300, kid: str = "test-kid",
             email_verified: bool | None = None, preferred_username: str | None = None) -> str:
    now = int(time.time())
    claims = {"iss": iss or idp["issuer"], "aud": aud, "sub": f"subject-{email}", "email": email,
              "iat": now, "exp": now + exp_delta, "nonce": nonce}
    if email_verified is not None:
        claims["email_verified"] = email_verified
    if preferred_username is not None:
        claims["preferred_username"] = preferred_username
    if groups is not None:
        claims["groups"] = groups
    header = {"alg": "RS256", "typ": "JWT", "kid": kid}
    signing_input = b64url_encode(json.dumps(header).encode()) + "." + b64url_encode(json.dumps(claims).encode())
    sig = signing_key.sign(signing_input.encode(), padding.PKCS1v15(), hashes.SHA256())
    return signing_input + "." + b64url_encode(sig)


def configure(server, idp, **over) -> None:
    body = {"issuer": idp["issuer"], "client_id": CLIENT_ID,
            "authorization_endpoint": idp["base"] + "/authorize",
            "token_endpoint": idp["base"] + "/token",
            "jwks_uri": idp["base"] + "/jwks.json",
            "name": "Test IdP", "role_claim": "groups", "role_map": {"netshield-admins": "admin"}}
    body.update(over)
    st, out, _ = server.request("PUT", f"{A}/auth/oidc/provider", body)
    assert st == 200, out


def start_flow(server) -> tuple[dict, str]:
    """Start a sign-in and return the parsed start response plus the binding cookie value."""
    redirect = "http://127.0.0.1:8000/api/v1/auth/oidc/callback"
    st, out, headers = server.request("POST", f"{A}/auth/oidc/start", {"redirect_uri": redirect})
    assert st == 200, out
    raw = headers.get("set-cookie", "")
    m = re.search(r"ns_oidc_state=([^;]+)", raw)
    assert m, f"the start response must set the binding cookie, got {raw!r}"
    return out, m.group(1)


def flow_nonce(server, state: str) -> tuple[str, str]:
    row = server.app.state.svc.db.one("SELECT nonce, code_verifier FROM oidc_flows WHERE state=?", (state,))
    assert row is not None
    return row["nonce"], row["code_verifier"]


def callback(server, state: str, cookie: str | None, code: str = "auth-code") -> tuple[int, dict]:
    headers = {"Cookie": f"ns_oidc_state={cookie}"} if cookie is not None else {}
    st, out, _ = server.request("GET", f"{A}/auth/oidc/callback?code={code}&state={state}", headers=headers)
    return st, out


def test_a_full_sign_in_works_and_pkce_is_real(server, idp, signing_key):
    server.login("admin", ADMIN_PASSWORD)
    configure(server, idp, client_secret="s3cret")
    server.headers.clear()  # the flow is public: no admin token on these requests

    out, cookie = start_flow(server)
    params = urllib.parse.parse_qs(urllib.parse.urlparse(out["authorize_url"]).query)
    assert params["response_type"] == ["code"] and params["client_id"] == [CLIENT_ID]
    assert params["code_challenge_method"] == ["S256"] and params["nonce"] and params["state"]
    nonce, verifier = flow_nonce(server, out["state"])
    assert params["nonce"] == [nonce]
    # the challenge really is S256(verifier): PKCE is not a decoration here
    assert params["code_challenge"] == [b64url_encode(hashlib.sha256(verifier.encode()).digest())]

    idp["id_token"] = id_token(signing_key, idp, nonce=nonce, groups=["netshield-admins"])
    st, body = callback(server, out["state"], cookie)
    assert st == 200, body
    assert body["role"] == "admin" and body["username"] == "ada@example.test" and body["mapped_by"] == "netshield-admins"
    assert idp["last_form"]["code_verifier"] == verifier and idp["last_form"]["grant_type"] == "authorization_code"
    assert idp["last_auth"].startswith("Basic "), "a configured client secret must be sent as client_secret_basic"

    # the session the callback started is usable
    st, me, _ = server.request("GET", f"{A}/auth/me", headers={"Authorization": f"Bearer {body['token']}"})
    assert st == 200 and me["username"] == "ada@example.test"


def test_the_state_claim_is_atomic_under_concurrency(server, idp, signing_key):
    server.login("admin", ADMIN_PASSWORD)
    configure(server, idp)
    server.headers.clear()
    out, cookie = start_flow(server)
    nonce, _ = flow_nonce(server, out["state"])
    idp["id_token"] = id_token(signing_key, idp, nonce=nonce)

    results: list[int] = []
    lock = threading.Lock()

    def fire():
        st, _ = callback(server, out["state"], cookie)
        with lock:
            results.append(st)

    threads = [threading.Thread(target=fire) for _ in range(2)]
    for t in threads:
        t.start()
    for t in threads:
        t.join(timeout=30)
    assert sorted(results) == [200, 401], f"exactly one callback may win the state, got {results}"


def test_a_callback_without_the_binding_cookie_fails_closed(server, idp, signing_key):
    server.login("admin", ADMIN_PASSWORD)
    configure(server, idp)
    server.headers.clear()
    out, cookie = start_flow(server)
    nonce, _ = flow_nonce(server, out["state"])
    idp["id_token"] = id_token(signing_key, idp, nonce=nonce)
    st, body = callback(server, out["state"], None)
    assert st == 401 and body["error"]["code"] == "missing_binding", body
    # and a wrong cookie is refused too, with the state alone never being enough
    out2, _ = start_flow(server)
    st, body = callback(server, out2["state"], "not-the-cookie")
    assert st == 401 and body["error"]["code"] == "invalid_binding", body


def test_a_replayed_callback_is_refused(server, idp, signing_key):
    server.login("admin", ADMIN_PASSWORD)
    configure(server, idp)
    server.headers.clear()
    out, cookie = start_flow(server)
    nonce, _ = flow_nonce(server, out["state"])
    idp["id_token"] = id_token(signing_key, idp, nonce=nonce)
    st, first = callback(server, out["state"], cookie)
    assert st == 200, first
    st, second = callback(server, out["state"], cookie)
    assert st == 401 and second["error"]["code"] == "invalid_state", second


def test_a_wrong_nonce_or_audience_is_refused(server, idp, signing_key):
    server.login("admin", ADMIN_PASSWORD)
    configure(server, idp)
    server.headers.clear()
    out, cookie = start_flow(server)
    nonce, _ = flow_nonce(server, out["state"])
    idp["id_token"] = id_token(signing_key, idp, nonce="a-different-nonce")
    st, body = callback(server, out["state"], cookie)
    assert st == 401 and "nonce_mismatch" in body["error"]["message"], body

    out2, cookie2 = start_flow(server)
    nonce2, _ = flow_nonce(server, out2["state"])
    idp["id_token"] = id_token(signing_key, idp, nonce=nonce2, aud="another-client")
    st, body = callback(server, out2["state"], cookie2)
    assert st == 401 and "wrong_audience" in body["error"]["message"], body


def test_roles_come_from_the_map_and_an_unmapped_claim_is_a_viewer(server, idp, signing_key):
    server.login("admin", ADMIN_PASSWORD)
    configure(server, idp)
    server.headers.clear()

    cases = [(["netshield-admins"], "admin"), (["admin"], "viewer"), (["Administrators"], "viewer"), ([], "viewer")]
    for groups, expected in cases:
        out, cookie = start_flow(server)
        nonce, _ = flow_nonce(server, out["state"])
        idp["id_token"] = id_token(signing_key, idp, nonce=nonce, email=f"{'-'.join(groups) or 'none'}@example.test", groups=groups)
        st, body = callback(server, out["state"], cookie)
        assert st == 200, body
        assert body["role"] == expected, f"groups={groups} produced {body['role']}, expected {expected}"


def test_default_role_admin_is_refused_at_configuration(server, idp):
    server.login("admin", ADMIN_PASSWORD)
    st, out, _ = server.request("PUT", f"{A}/auth/oidc/provider",
                               {"issuer": idp["issuer"], "client_id": CLIENT_ID,
                                "authorization_endpoint": idp["base"] + "/authorize",
                                "token_endpoint": idp["base"] + "/token",
                                "jwks_uri": idp["base"] + "/jwks.json", "default_role": "admin"})
    assert st == 422 and "admin" in json.dumps(out), out


def test_an_expired_flow_is_refused(server, idp, signing_key):
    server.login("admin", ADMIN_PASSWORD)
    configure(server, idp)
    server.headers.clear()
    out, cookie = start_flow(server)
    nonce, _ = flow_nonce(server, out["state"])
    idp["id_token"] = id_token(signing_key, idp, nonce=nonce)
    server.app.state.svc.db.execute("UPDATE oidc_flows SET expires_at=? WHERE state=?", (time.time() - 1, out["state"]))
    st, body = callback(server, out["state"], cookie)
    assert st == 401 and body["error"]["code"] == "expired_state", body


def test_the_provider_endpoint_never_returns_the_secret(server, idp):
    server.login("admin", ADMIN_PASSWORD)
    configure(server, idp, client_secret="s3cret")
    server.headers.clear()
    st, out, _ = server.request("GET", f"{A}/auth/oidc/provider")
    assert st == 200 and out["enabled"] is True and out["issuer"] == idp["issuer"]
    assert "s3cret" not in json.dumps(out) and "jwks" not in out and "role_map" not in out
