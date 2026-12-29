"""What the person signing in sees when a sign-in is refused, and who may change the email an SSO link compares against."""
from __future__ import annotations

import json

import pytest

from conftest import ADMIN_PASSWORD
from test_oidc import A, callback, configure, flow_nonce, id_token, start_flow  # noqa: F401 - fixtures live in conftest

pytestmark = pytest.mark.auth


def test_a_refused_sign_in_is_a_readable_page_in_a_browser_and_json_for_anything_else(server, idp, signing_key):
    server.login("admin", ADMIN_PASSWORD)
    configure(server, idp)  # linking off: a name collision is refused
    server.headers.clear()
    out, cookie = start_flow(server)
    nonce, _ = flow_nonce(server, out["state"])
    idp["id_token"] = id_token(signing_key, idp, nonce=nonce, email="admin", email_verified=True)

    # a browser asks for HTML and gets a page a person can act on
    st, body, headers = server.request("GET", f"{A}/auth/oidc/callback?code=c&state={out['state']}",
                                      headers={"Cookie": f"ns_oidc_state={cookie}", "Accept": "text/html"})
    assert st == 409, body
    page = body.decode() if isinstance(body, bytes) else str(body)
    assert "Sign-in refused" in page and "contact your NetShield administrator" in page
    assert "account_conflict" in page, "the reference the person quotes must be on the page"
    assert "<script" not in page.lower(), "the refusal page must not need script (the app's CSP allows none)"

    # anything else (an API client, a test) still gets JSON, and the same reason
    out2, cookie2 = start_flow(server)
    nonce2, _ = flow_nonce(server, out2["state"])
    idp["id_token"] = id_token(signing_key, idp, nonce=nonce2, email="admin", email_verified=True)
    st, body = callback(server, out2["state"], cookie2)
    assert st == 409 and body["error"]["code"] == "account_conflict"


def test_only_an_admin_can_set_the_email_and_a_change_is_audited_with_both_values(server):
    server.login("admin", ADMIN_PASSWORD)
    st, user, _ = server.request("POST", f"{A}/users", {"username": "robin", "password": "correct-horse-battery-9", "role": "analyst"})
    assert st == 201, user
    st, _, _ = server.request("PATCH", f"{A}/users/{user['id']}", {"email": "robin@example.test"})
    assert st == 200

    db = server.app.state.svc.db
    row = db.query("SELECT detail, before FROM audit_logs WHERE action='user.update' AND target='robin' ORDER BY id DESC LIMIT 1")
    assert row, "an email change must be audited"
    detail = json.loads(row[0]["detail"])
    before = json.loads(row[0]["before"])
    assert detail["email"] == "robin@example.test" and before["email"] == "", "the audit must carry the old and new value"

    # an analyst cannot set it: the route is admin-only, and the value does not change
    st, robin, _ = server.request("POST", f"{A}/auth/login", {"username": "robin", "password": "correct-horse-battery-9"})
    assert st == 200, robin
    tok = robin["token"]
    st, _, _ = server.request("POST", f"{A}/auth/change-password",
                              {"current_password": "correct-horse-battery-9", "new_password": "correct-horse-battery-10"},
                              headers={"Authorization": f"Bearer {tok}"})
    assert st == 200
    st, out, _ = server.request("PATCH", f"{A}/users/{user['id']}", {"email": "attacker@example.test"},
                                headers={"Authorization": f"Bearer {tok}"})
    assert st == 403, out
    assert db.one("SELECT email FROM users WHERE id=?", (user["id"],))["email"] == "robin@example.test"
