"""Session cookies and fixation: the flags on the cookie, and the rule that a session id is never adopted from a request.

Every assertion here is on the Set-Cookie header the server actually renders, or on what the server accepts afterwards -
not on the data model - because the cookie is the thing a browser acts on.
"""
from __future__ import annotations

import hashlib
import threading
import time

import pytest
import uvicorn

from app.core.config import Settings
from app.main import create_app

from conftest import ADMIN_PASSWORD, Client, free_port

pytestmark = pytest.mark.auth
A = "/api/v1"


def _boot(tmp_path, monkeypatch, **overrides):
    """A server with this test's settings: the shared fixture fixes them, and the Secure flag is one of them."""
    monkeypatch.setenv("NETSHIELD_ADMIN_PASSWORD", ADMIN_PASSWORD)
    port = free_port()
    settings = Settings(data_dir=tmp_path / "data", port=port, max_upload_bytes=16 * 1024 * 1024, workers=1,
                        auth_enabled=True, **overrides)
    app = create_app(settings)
    srv = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=port, log_level="warning", proxy_headers=False))
    thread = threading.Thread(target=srv.run, daemon=True)
    thread.start()
    for _ in range(100):
        if srv.started:
            break
        time.sleep(0.05)
    else:
        raise RuntimeError("server did not start")
    client = Client(f"http://127.0.0.1:{port}")
    client.settings, client.app = settings, app  # type: ignore[attr-defined]
    return client, srv, thread


def _cookie_attrs(set_cookie: str) -> dict[str, str]:
    """The Set-Cookie header as a dict: the first part is the value, the rest are attributes."""
    parts = [p.strip() for p in set_cookie.split(";") if p.strip()]
    out = {"value": (parts[0].split("=", 1)[1] if "=" in parts[0] else "").strip('"')}
    for part in parts[1:]:
        name, _, value = part.partition("=")
        out[name.strip().lower()] = value or "true"
    return out


def _login(server, **headers):
    st, body, h = server.request("POST", f"{A}/auth/login", {"username": "admin", "password": ADMIN_PASSWORD},
                                 headers=headers)
    assert st == 200, body
    return body, h["set-cookie"]


def test_the_session_cookie_carries_the_flags_that_stop_script_and_cross_site_use(server):
    _body, set_cookie = _login(server)
    attrs = _cookie_attrs(set_cookie)
    assert attrs["value"], "the cookie must carry a session value"
    assert "httponly" in attrs, "a session cookie a script can read is a session cookie a script can steal"
    assert attrs.get("samesite", "").lower() == "strict"
    assert attrs.get("path") == "/"
    assert attrs.get("max-age", "").isdigit() and int(attrs["max-age"]) > 0
    # plain HTTP on loopback: Secure would make the cookie unusable, and the server says so rather than lying
    assert "secure" not in attrs


def test_the_cookie_is_secure_when_the_operator_says_a_proxy_terminates_tls(tmp_path, monkeypatch):
    server, srv, thread = _boot(tmp_path, monkeypatch, cookie_secure=True)
    try:
        _body, set_cookie = _login(server)
        attrs = _cookie_attrs(set_cookie)
        assert "secure" in attrs, "NETSHIELD_COOKIE_SECURE=on must put Secure on the cookie"
        assert "httponly" in attrs
    finally:
        srv.should_exit = True
        thread.join(timeout=15)


def test_a_session_id_the_caller_chose_is_never_adopted(server):
    """Fixation: signing in must mint a new session, never promote the value the request arrived with."""
    attacker = "attacker-chosen-session-value"
    body, set_cookie = _login(server, Cookie=f"ns_session={attacker}")
    issued = _cookie_attrs(set_cookie)["value"]
    assert issued != attacker and len(issued) > 20
    # the chosen value was never a session, before or after the sign-in
    assert server.request("GET", f"{A}/auth/me", headers={"Cookie": f"ns_session={attacker}"})[0] == 401
    assert server.app.state.svc.db.one(
        "SELECT COUNT(*) AS n FROM sessions WHERE token_hash=?", (hashlib.sha256(attacker.encode()).hexdigest(),))["n"] == 0


def test_each_sign_in_mints_a_new_session_and_both_are_visible_and_revocable(server):
    first, first_cookie = _login(server)
    second, second_cookie = _login(server)
    assert first["token"] != second["token"]
    a, b = _cookie_attrs(first_cookie)["value"], _cookie_attrs(second_cookie)["value"]
    assert a != b
    for cookie in (a, b):
        assert server.request("GET", f"{A}/auth/me", headers={"Cookie": f"ns_session={cookie}"})[0] == 200
    st, sessions, _ = server.request("GET", f"{A}/auth/sessions", headers={"Cookie": f"ns_session={a}"})
    assert st == 200, sessions
    tokens = sessions.get("sessions") or sessions.get("items") or []
    assert len(tokens) >= 2, sessions


def test_logout_clears_the_cookie_and_kills_only_that_session(server):
    _body, keep_cookie = _login(server)
    keep = _cookie_attrs(keep_cookie)["value"]
    _body, drop_cookie = _login(server)
    drop = _cookie_attrs(drop_cookie)["value"]
    st, body, headers = server.request("POST", f"{A}/auth/logout", headers={"Cookie": f"ns_session={drop}", "X-NetShield-CSRF": "1"})
    assert st == 200, body
    cleared = _cookie_attrs(headers["set-cookie"])
    assert cleared["value"] == "", "logout must clear the cookie value"
    assert cleared.get("max-age") == "0" or "expires" in cleared
    # the replayed cookie is dead server-side, not merely cleared in a browser
    assert server.request("GET", f"{A}/auth/me", headers={"Cookie": f"ns_session={drop}"})[0] == 401
    # and the other session was not signed out with it: signing out one device is not signing out everywhere
    assert server.request("GET", f"{A}/auth/me", headers={"Cookie": f"ns_session={keep}"})[0] == 200


def test_a_session_id_in_the_query_string_is_not_accepted(server):
    """A token in a URL ends up in logs, proxies and Referer headers, so it is not a credential here."""
    body, set_cookie = _login(server)
    token = _cookie_attrs(set_cookie)["value"]
    assert server.request("GET", f"{A}/auth/me?token={token}")[0] == 401
    assert server.request("GET", f"{A}/auth/me?ns_session={token}")[0] == 401


def test_no_page_or_redirect_embeds_a_session_id(server):
    st, page, headers = server.request("GET", "/")
    assert st == 200
    assert "ns_session=" not in (page if isinstance(page, str) else page.decode("utf-8", "replace"))
    assert "location" not in {k.lower() for k in headers}, "a redirect that carries a session id leaks it to every hop"
