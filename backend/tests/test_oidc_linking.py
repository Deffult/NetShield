"""Account linking: a matching name at the IdP must never hand over an existing local account.

The attack this closes: anyone can register a username or an email at an identity provider. If a matching name were
enough to link, registering "admin" there would inherit the local administrator. So linking is off unless an admin turns
it on for the provider, and even then it needs a *verified* email that matches the email recorded on the local account.
"""
from __future__ import annotations

import pytest

from app.core.jwt import b64url_encode

from conftest import ADMIN_PASSWORD
from test_oidc import CLIENT_ID, A, callback, configure, flow_nonce, id_token, start_flow  # noqa: F401 - fixtures live there

pytestmark = pytest.mark.auth


def _token(signing_key, idp, nonce: str, **over) -> str:
    return id_token(signing_key, idp, nonce=nonce, **over)


def _sign_in(server, idp, signing_key, *, token_kwargs: dict) -> tuple[int, dict]:
    out, cookie = start_flow(server)
    nonce, _ = flow_nonce(server, out["state"])
    idp["id_token"] = _token(signing_key, idp, nonce, **token_kwargs)
    return callback(server, out["state"], cookie)


def test_linking_is_off_by_default_so_a_matching_name_cannot_take_over_an_account(server, idp, signing_key):
    server.login("admin", ADMIN_PASSWORD)
    configure(server, idp)  # no link_existing_accounts: the default
    st, users, _ = server.request("GET", f"{A}/users")
    assert st == 200
    admin_id = next(u["id"] for u in users["items"] if u["username"] == "admin")
    server.headers.clear()

    # the provider asserts the identity "admin" with a verified email: still no link, because linking is off
    st, body = _sign_in(server, idp, signing_key, token_kwargs={"email": "admin", "email_verified": True, "groups": []})
    assert st == 409 and body["error"]["code"] == "account_conflict", body
    assert "linking is disabled" in body["error"]["message"]
    db = server.app.state.svc.db
    row = db.one("SELECT oidc_subject, role FROM users WHERE id=?", (admin_id,))
    assert row["oidc_subject"] == "", "the local administrator must not be linked by a matching name"
    refusals = db.query("SELECT detail FROM audit_logs WHERE action='oidc.link_refused'")
    assert refusals and "linking_disabled" in refusals[-1]["detail"]


def test_an_unverified_email_does_not_link_even_when_linking_is_enabled(server, idp, signing_key):
    server.login("admin", ADMIN_PASSWORD)
    configure(server, idp, link_existing_accounts=True)
    st, users, _ = server.request("GET", f"{A}/users")
    admin_id = next(u["id"] for u in users["items"] if u["username"] == "admin")
    # the administrator has a recorded email, so this is a real match candidate
    st, _, _ = server.request("PATCH", f"{A}/users/{admin_id}", {"email": "admin@example.test"})
    assert st == 200
    server.headers.clear()

    # matching email, but the provider has not verified it: refused
    st, body = _sign_in(server, idp, signing_key,
                        token_kwargs={"email": "admin", "email_verified": False, "groups": []})
    assert st == 409, body
    assert "not verified" in body["error"]["message"]
    # and a token with no email_verified claim at all is treated the same way
    st, body = _sign_in(server, idp, signing_key, token_kwargs={"email": "admin", "groups": []})
    assert st == 409 and "not verified" in body["error"]["message"], body
    db = server.app.state.svc.db
    assert db.one("SELECT oidc_subject FROM users WHERE id=?", (admin_id,))["oidc_subject"] == ""


def test_a_verified_email_that_does_not_match_the_local_account_does_not_link(server, idp, signing_key):
    server.login("admin", ADMIN_PASSWORD)
    configure(server, idp, link_existing_accounts=True)
    st, users, _ = server.request("GET", f"{A}/users")
    admin_id = next(u["id"] for u in users["items"] if u["username"] == "admin")
    st, _, _ = server.request("PATCH", f"{A}/users/{admin_id}", {"email": "admin@example.test"})
    assert st == 200
    server.headers.clear()

    st, body = _sign_in(server, idp, signing_key,
                        token_kwargs={"email": "admin", "email_verified": True, "groups": []})
    # the token's email is "admin", not the recorded "admin@example.test": no link
    assert st == 409 and "matches the email" in body["error"]["message"], body
    db = server.app.state.svc.db
    assert db.one("SELECT oidc_subject FROM users WHERE id=?", (admin_id,))["oidc_subject"] == ""
    assert db.one("SELECT email FROM users WHERE id=?", (admin_id,))["email"] == "admin@example.test", "a refused link changes nothing"


def test_a_verified_matching_email_links_when_an_admin_enabled_it(server, idp, signing_key):
    server.login("admin", ADMIN_PASSWORD)
    configure(server, idp, link_existing_accounts=True)
    st, users, _ = server.request("GET", f"{A}/users")
    admin_id = next(u["id"] for u in users["items"] if u["username"] == "admin")
    st, _, _ = server.request("PATCH", f"{A}/users/{admin_id}", {"email": "admin@example.test"})
    assert st == 200
    server.headers.clear()

    st, body = _sign_in(server, idp, signing_key,
                        token_kwargs={"email": "admin@example.test", "email_verified": True,
                                      "preferred_username": "admin", "groups": []})
    assert st == 200, body
    # it linked the existing account rather than creating a second one, and the local role is kept
    db = server.app.state.svc.db
    row = db.one("SELECT id, oidc_subject, role, email FROM users WHERE id=?", (admin_id,))
    assert row["oidc_subject"], "the account should now be linked to the provider subject"
    assert row["role"] == "admin"
    assert db.scalar("SELECT COUNT(*) FROM users WHERE username='admin'") == 1
    links = db.query("SELECT detail FROM audit_logs WHERE action='user.sso_linked'")
    assert links and "verified_email" in links[-1]["detail"]


def test_a_new_identity_creates_its_own_account_and_records_only_a_verified_email(server, idp, signing_key):
    server.login("admin", ADMIN_PASSWORD)
    configure(server, idp)
    server.headers.clear()
    st, body = _sign_in(server, idp, signing_key,
                        token_kwargs={"email": "grace@example.test", "email_verified": False, "groups": []})
    assert st == 200, body
    db = server.app.state.svc.db
    row = db.one("SELECT username, role, email, password_hash FROM users WHERE username='grace@example.test'")
    assert row is not None and row["role"] == "viewer"
    assert row["email"] == "", "an unverified email is not recorded as if it were verified"
    assert row["password_hash"], "an SSO account still carries an unusable password hash, never an empty one"
