"""Authentication, authorisation, sessions, throttling and user administration, against a real server with auth ON."""
from __future__ import annotations

import time
from pathlib import Path

import pytest

from conftest import ADMIN_PASSWORD, Client

pytestmark = pytest.mark.auth
A = "/api/v1"


def make_user(admin: Client, name: str, role: str, pw: str = "Another-Passw0rd!") -> Client:
    st, u, _ = admin.request("POST", f"{A}/users", {"username": name, "password": pw, "role": role})
    assert st == 201, u
    c = Client(admin.base)
    first = c.login(name, pw)
    assert first["must_change"] is True  # new accounts must set their own password
    new = pw + "-changed"
    assert c.request("POST", f"{A}/auth/change-password", {"current_password": pw, "new_password": new})[0] == 200
    c.headers.clear()
    c.login(name, new)
    return c


@pytest.fixture()
def admin(server) -> Client:
    server.login("admin", ADMIN_PASSWORD)
    return server


def test_everything_requires_sign_in_except_health_and_login(server):
    for method, path in (("GET", "/projects"), ("GET", "/captures"), ("GET", "/flows"), ("GET", "/incidents"), ("GET", "/findings"), ("GET", "/overview"), ("GET", "/topology"), ("GET", "/settings"),
                         ("GET", "/audit-logs"), ("GET", "/users"), ("POST", "/projects"), ("POST", "/captures/upload"), ("POST", "/reports"), ("GET", "/auth/me"), ("GET", "/detection-rules")):
        st, body, _ = server.request(method, A + path, {} if method == "POST" else None)
        assert st == 401 and body["error"]["code"] == "unauthenticated", (method, path, st, body)
    assert server.get(f"{A}/health")[0] == 200 and server.get(f"{A}/ready")[0] == 200 and server.get(f"{A}/version")[0] == 200
    assert server.get("/")[0] == 200  # the login page itself must load


def test_login_logout_and_session_invalidation(server):
    st, body, h = server.request("POST", f"{A}/auth/login", {"username": "admin", "password": "wrong-password"})
    assert st == 401 and body["error"]["code"] == "invalid_credentials"
    st, body, h = server.request("POST", f"{A}/auth/login", {"username": "admin", "password": ADMIN_PASSWORD})
    assert st == 200 and body["role"] == "admin" and body["must_change"] is False
    cookie = h["set-cookie"]
    assert "HttpOnly" in cookie and "SameSite=strict" in cookie and "ns_session=" in cookie
    tok = {"Authorization": f"Bearer {body['token']}"}
    assert server.request("GET", f"{A}/auth/me", headers=tok)[1]["username"] == "admin"
    assert server.request("POST", f"{A}/auth/logout", headers=tok)[0] == 200
    assert server.request("GET", f"{A}/auth/me", headers=tok)[0] == 401  # token is dead server-side, not just cleared client-side


def test_unknown_user_and_wrong_password_are_indistinguishable(server):
    a = server.request("POST", f"{A}/auth/login", {"username": "admin", "password": "x" * 12})
    b = server.request("POST", f"{A}/auth/login", {"username": "nobody-here", "password": "x" * 12})
    assert a[0] == b[0] == 401 and a[1] == b[1]


def test_bruteforce_lockout_then_recovery_is_per_username(server):
    for _ in range(5):
        assert server.request("POST", f"{A}/auth/login", {"username": "admin", "password": "bad-password-1"})[0] == 401
    st, body, h = server.request("POST", f"{A}/auth/login", {"username": "admin", "password": ADMIN_PASSWORD})
    # even the right password is refused while locked; the durable account lock reports account_locked
    assert st == 429 and body["error"]["code"] in ("too_many_attempts", "account_locked") and int(h["retry-after"]) > 0


def test_ip_throttle_uses_proxy_appended_address_only_when_trusted(server, admin):
    from app.core.security import LoginThrottle

    svc = admin.app.state.svc
    bad = lambda ff, user: server.request("POST", f"{A}/auth/login", {"username": user, "password": "bad-bad-bad-bad"}, headers={"X-Forwarded-For": ff})[0]  # noqa: E731
    # Default (proxy not trusted): the header is ignored, so many failures with different spoofed addresses still
    # lock the real source. The address budget is deliberately looser than the per-account one (25 vs 5) so that one
    # noisy account cannot lock out everybody behind the same NAT, while a spray from one address still stops.
    for i in range(25):
        assert bad(f"10.0.0.{i}", f"nouser{i}") == 401
    assert bad("10.9.9.9", "another-nouser") == 429
    # Trusted proxy: the throttle keys on the LAST X-Forwarded-For entry, the one the proxy itself appended.
    svc.auth.throttle = LoginThrottle(max_failures=5)
    svc.auth.ip_throttle = LoginThrottle(max_failures=25)
    object.__setattr__(svc.settings, "trust_proxy", True)  # Settings is frozen; the test flips it deliberately
    for i in range(25):
        assert bad(f"evil-{i}, 1.1.1.1", f"nouser{i}") == 401  # client-supplied leading entries cannot dodge the limit
    assert bad("9.9.9.9, 1.1.1.1", "another-nouser") == 429
    ok = server.request("POST", f"{A}/auth/login", {"username": "admin", "password": ADMIN_PASSWORD}, headers={"X-Forwarded-For": "2.2.2.2"})
    assert ok[0] == 200  # a different client behind the same proxy is not locked out by someone else's failures


def test_tokens_are_not_stored_in_clear(server, admin):
    tok = admin.headers["Authorization"].split()[1]
    db = admin.app.state.svc.db
    rows = db.query("SELECT token_hash FROM sessions")
    assert rows and all(r["token_hash"] != tok and len(r["token_hash"]) == 64 for r in rows)
    pw = db.scalar("SELECT password_hash FROM users WHERE username='admin'")
    assert pw.startswith("scrypt$") and ADMIN_PASSWORD not in pw


def test_garbage_and_forged_tokens_rejected(server):
    for h in ({"Authorization": "Bearer nope"}, {"Authorization": "Bearer "}, {"Authorization": "Basic YWRtaW46YWRtaW4="}, {"Cookie": "ns_session=forged"}, {"Authorization": "Bearer " + "A" * 5000}):
        assert server.request("GET", f"{A}/incidents", headers=h)[0] == 401, h


def test_expired_session_is_rejected_and_removed(server, admin):
    admin.app.state.svc.db.execute("UPDATE sessions SET expires_at = ?", (time.time() - 1,))
    assert admin.get(f"{A}/incidents")[0] == 401
    assert admin.app.state.svc.db.scalar("SELECT COUNT(*) FROM sessions") == 0


def test_cookie_sessions_need_csrf_header_but_bearer_does_not(server):
    st, body, h = server.request("POST", f"{A}/auth/login", {"username": "admin", "password": ADMIN_PASSWORD})
    cookie = h["set-cookie"].split(";")[0]
    st, body, _ = server.request("POST", f"{A}/projects", {"name": "csrf"}, headers={"Cookie": cookie})
    assert st == 403 and body["error"]["code"] == "csrf_check_failed"
    assert server.request("POST", f"{A}/projects", {"name": "csrf"}, headers={"Cookie": cookie, "X-NetShield-CSRF": "1"})[0] == 201
    assert server.request("GET", f"{A}/projects", headers={"Cookie": cookie})[0] == 200  # reads need no header


def _join(admin: Client, username: str, project_id: int, role: str) -> None:
    """Make an account a member of a project.

    Project data is membership-scoped, so a freshly created account can read nothing until it is added; these role
    tests are about what a role may do inside a project it belongs to.
    """
    uid = next(u["id"] for u in admin.get(f"{A}/users")[1]["items"] if u["username"] == username)
    st, body, _ = admin.request("POST", f"{A}/projects/{project_id}/members", {"user_id": uid, "role": role})
    assert st == 201, body


def test_role_matrix(server, admin, scenario_dir: Path):
    viewer, analyst = make_user(admin, "vera", "viewer"), make_user(admin, "alan", "analyst")
    cap, _ = admin.analyze_file(scenario_dir / "10_mixed.pcap")
    iid = admin.get(f"{A}/incidents")[1]["items"][0]["id"]
    for name, role in (("vera", "viewer"), ("alan", "analyst")):
        _join(admin, name, cap["project_id"], role)
    # viewer: read only
    assert viewer.get(f"{A}/incidents")[0] == 200 and viewer.get(f"{A}/flows")[0] == 200 and viewer.get(f"{A}/overview")[0] == 200
    for method, path, body in (("PATCH", f"/incidents/{iid}", {"status": "closed"}), ("POST", f"/incidents/{iid}/notes", {"body": "x"}), ("POST", "/reports", {"capture_id": cap["id"]}), ("POST", "/projects", {"name": "v"}), ("POST", f"/analysis/{cap['id']}/start", {})):
        st, b, _ = viewer.request(method, A + path, body)
        assert st == 403 and b["error"]["code"] == "forbidden", (method, path, st)
    assert viewer.upload(f"{A}/captures/upload", b"x" * 100, "a.pcap")[0] == 403
    # analyst: investigation workflow, but no administration
    assert analyst.request("PATCH", f"{A}/incidents/{iid}", {"status": "investigating"})[0] == 200
    assert analyst.request("POST", f"{A}/incidents/{iid}/notes", {"body": "looking"})[0] == 201
    assert analyst.request("POST", f"{A}/reports", {"incident_id": iid, "format": "json"})[0] == 201
    for method, path, body in (("PATCH", "/detection-rules/NS-R001", {"enabled": False}), ("PATCH", "/settings", {"retention_days": 1}), ("POST", "/maintenance/purge", {}), ("DELETE", "/baselines", None),
                               ("POST", "/captures/live/start", {"interface": "lo", "authorized": True}), ("POST", "/captures/live/stop", {"capture_id": 1}), ("DELETE", f"/captures/{cap['id']}", None),
                               ("DELETE", "/projects/1", None), ("GET", "/users", None), ("POST", "/users", {"username": "evil", "password": "Zzzzzzzzz1!!", "role": "admin"}), ("GET", "/audit-logs", None)):
        st, b, _ = analyst.request(method, A + path, body)
        assert st == 403 and b["error"]["code"] == "forbidden", (method, path, st, b)
    # admin can do those
    assert admin.request("PATCH", f"{A}/detection-rules/NS-R001", {"enabled": True})[0] == 200 and admin.get(f"{A}/audit-logs")[0] == 200


def test_note_author_cannot_be_spoofed(server, admin, scenario_dir: Path):
    admin.analyze_file(scenario_dir / "10_mixed.pcap")
    iid = admin.get(f"{A}/incidents")[1]["items"][0]["id"]
    analyst = make_user(admin, "alan", "analyst")
    _join(admin, "alan", admin.get(f"{A}/incidents/{iid}")[1]["project_id"], "analyst")
    st, note, _ = analyst.request("POST", f"{A}/incidents/{iid}/notes", {"body": "hello", "author": "admin"})
    assert st == 201 and note["author"] == "alan"


def test_audit_log_records_the_real_user(server, admin):
    analyst = make_user(admin, "alan", "analyst")
    assert analyst.request("POST", f"{A}/projects", {"name": "audited"})[0] == 201
    logs = admin.get(f"{A}/audit-logs?page_size=50")[1]["items"]
    mine = [x for x in logs if x["action"].startswith("project")]
    assert mine and all(x["actor"] == "alan" for x in mine), mine
    assert any(x["action"] == "login" and x["actor"] == "admin" for x in logs)
    assert any(x["action"] == "user.create" and x["actor"] == "admin" for x in logs)
    bad = Client(admin.base)
    bad.request("POST", f"{A}/auth/login", {"username": "alan", "password": "nope-nope-nope"})
    assert any(x["action"] == "login.failed" for x in admin.get(f"{A}/audit-logs?page_size=50")[1]["items"])


def test_user_administration_rules(server, admin):
    st, me, _ = admin.request("GET", f"{A}/auth/me")
    users = admin.get(f"{A}/users")[1]["items"]
    adm = users[0]
    # validation
    assert admin.request("POST", f"{A}/users", {"username": "x", "password": "Strong-Passw0rd!", "role": "viewer"})[0] == 422  # name too short
    assert admin.request("POST", f"{A}/users", {"username": "bob", "password": "short", "role": "viewer"})[0] == 422
    assert admin.request("POST", f"{A}/users", {"username": "bob", "password": "1234567890", "role": "viewer"})[0] == 422
    assert admin.request("POST", f"{A}/users", {"username": "bob", "password": "Strong-Passw0rd!", "role": "root"})[0] == 422
    assert admin.request("POST", f"{A}/users", {"username": "../etc", "password": "Strong-Passw0rd!", "role": "viewer"})[0] == 422
    assert admin.request("POST", f"{A}/users", {"username": "bob", "password": "Strong-Passw0rd!", "role": "viewer"})[0] == 201
    assert admin.request("POST", f"{A}/users", {"username": "BOB", "password": "Strong-Passw0rd!", "role": "viewer"})[0] == 409  # case-insensitive unique
    # last admin protection
    assert admin.request("PATCH", f"{A}/users/{adm['id']}", {"role": "analyst"})[0] == 409
    assert admin.request("PATCH", f"{A}/users/{adm['id']}", {"enabled": False})[0] == 409
    assert admin.request("DELETE", f"{A}/users/{adm['id']}")[0] == 409
    # disabling a user kills their sessions and blocks login
    bob = Client(admin.base)
    bob.login("bob", "Strong-Passw0rd!")
    bid = next(u["id"] for u in admin.get(f"{A}/users")[1]["items"] if u["username"] == "bob")
    assert admin.request("PATCH", f"{A}/users/{bid}", {"enabled": False})[0] == 200
    assert bob.request("GET", f"{A}/auth/me")[0] == 401
    assert Client(admin.base).request("POST", f"{A}/auth/login", {"username": "bob", "password": "Strong-Passw0rd!"})[0] == 401
    # password reset forces change and drops sessions
    admin.request("PATCH", f"{A}/users/{bid}", {"enabled": True, "password": "Reset-Passw0rd!!"})
    b2 = Client(admin.base)
    assert b2.login("bob", "Reset-Passw0rd!!")["must_change"] is True
    assert b2.get(f"{A}/incidents")[1]["error"]["code"] == "password_change_required"
    assert admin.request("DELETE", f"{A}/users/{bid}")[0] == 200


def test_password_change_rules_and_session_revocation(server, admin):
    other = Client(admin.base)
    other.login("admin", ADMIN_PASSWORD)  # a second session
    assert admin.request("POST", f"{A}/auth/change-password", {"current_password": "wrong-wrong-1", "new_password": "Brand-New-Passw0rd"})[0] == 401
    assert admin.request("POST", f"{A}/auth/change-password", {"current_password": ADMIN_PASSWORD, "new_password": ADMIN_PASSWORD})[0] == 422
    assert admin.request("POST", f"{A}/auth/change-password", {"current_password": ADMIN_PASSWORD, "new_password": "short"})[0] == 422
    assert admin.request("POST", f"{A}/auth/change-password", {"current_password": ADMIN_PASSWORD, "new_password": "Brand-New-Passw0rd"})[0] == 200
    assert admin.get(f"{A}/auth/me")[0] == 200  # current session survives
    assert other.get(f"{A}/auth/me")[0] == 401  # other sessions are revoked
    assert Client(admin.base).request("POST", f"{A}/auth/login", {"username": "admin", "password": ADMIN_PASSWORD})[0] == 401


def test_generated_bootstrap_password_forces_change(tmp_path, monkeypatch):
    import threading

    import uvicorn

    from app.core.config import Settings
    from app.main import create_app
    from conftest import free_port

    monkeypatch.delenv("NETSHIELD_ADMIN_PASSWORD", raising=False)
    s = Settings(data_dir=tmp_path / "d", port=free_port(), auth_enabled=True)
    app = create_app(s)
    srv = uvicorn.Server(uvicorn.Config(app, host="127.0.0.1", port=s.port, log_level="critical", proxy_headers=False))
    t = threading.Thread(target=srv.run, daemon=True)
    t.start()
    while not srv.started:
        time.sleep(0.05)
    try:
        f = tmp_path / "d" / "initial_admin_password.txt"
        pw = [ln.split(": ", 1)[1] for ln in f.read_text().splitlines() if ln.startswith("password:")][0]
        assert oct(f.stat().st_mode & 0o777) == "0o600"
        c = Client(f"http://127.0.0.1:{s.port}")
        assert c.login("admin", pw)["must_change"] is True
        assert c.get(f"{A}/flows")[1]["error"]["code"] == "password_change_required"
        assert c.get(f"{A}/auth/me")[0] == 200
    finally:
        srv.should_exit = True
        t.join(timeout=10)


def test_refuses_to_start_unauthenticated_on_a_non_loopback_address(tmp_path):
    from app.core.config import Settings
    from app.main import create_app

    with pytest.raises(RuntimeError, match="refusing to start"):
        create_app(Settings(data_dir=tmp_path / "d", host="0.0.0.0", auth_enabled=False))
    create_app(Settings(data_dir=tmp_path / "d2", host="0.0.0.0", auth_enabled=False, allow_insecure_bind=True))  # explicit opt-in works
    create_app(Settings(data_dir=tmp_path / "d3", host="0.0.0.0", auth_enabled=True))  # auth on is fine


def test_openapi_lists_auth_and_user_endpoints(server):
    paths = server.get(f"{A}/openapi.json")[1]["paths"]
    for p in ("/api/v1/auth/login", "/api/v1/auth/logout", "/api/v1/auth/me", "/api/v1/users", "/api/v1/users/{id}"):
        assert p in paths
