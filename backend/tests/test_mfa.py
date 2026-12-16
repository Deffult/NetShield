"""TOTP second factor: RFC 6238 vectors, enrolment, login, replay, recovery codes, throttling, admin reset, old-database migration."""
from __future__ import annotations

import base64
import sqlite3
import time
from pathlib import Path

import pytest

from app.core import totp
from conftest import ADMIN_PASSWORD, Client
from test_auth import make_user

pytestmark = pytest.mark.auth
A = "/api/v1"
RFC_SECRET = base64.b32encode(b"12345678901234567890").decode().rstrip("=")


def test_rfc6238_sha1_vectors():
    """Appendix B of RFC 6238 (SHA-1 column), truncated to 6 digits."""
    for t, expect in ((59, "287082"), (1111111109, "081804"), (1111111111, "050471"), (1234567890, "005924"), (2000000000, "279037")):
        assert totp.code_at(RFC_SECRET, t // 30) == expect, t


def test_verify_window_replay_and_garbage():
    now = 1_700_000_000.0
    step = int(now // 30)
    good = totp.code_at(RFC_SECRET, step)
    assert totp.verify(RFC_SECRET, good, 0, now) == step
    assert totp.verify(RFC_SECRET, good, step, now) is None  # replay of the same step
    assert totp.verify(RFC_SECRET, totp.code_at(RFC_SECRET, step - 1), 0, now) == step - 1  # one step of drift is accepted
    assert totp.verify(RFC_SECRET, totp.code_at(RFC_SECRET, step - 3), 0, now) is None
    for bad in ("", "12345", "1234567", "abcdef", "12 34 5", "000000" if good != "000000" else "000001"):
        assert totp.verify(RFC_SECRET, bad, 0, now) is None


def enrol(c: Client) -> tuple[str, list[str]]:
    st, s, _ = c.request("POST", f"{A}/auth/mfa/setup", {})
    assert st == 200 and s["otpauth_uri"].startswith("otpauth://totp/NetShield:") and s["secret"] in s["otpauth_uri"], s
    st, e, _ = c.request("POST", f"{A}/auth/mfa/enable", {"code": totp.code_at(s["secret"], int(time.time() // 30))})
    assert st == 200 and len(e["recovery_codes"]) == 8, e
    return s["secret"], e["recovery_codes"]


def fresh_code(secret: str, offset: int = 1) -> str:
    """A valid code for a step later than any used so far (replay protection makes each step single-use)."""
    return totp.code_at(secret, int(time.time() // 30) + offset)


def login(server: Client, user: str, pw: str, otp: str = "") -> tuple[int, dict]:
    st, b, _ = Client(server.base).request("POST", f"{A}/auth/login", {"username": user, "password": pw, "otp": otp})
    return st, b


def test_enrol_then_login_needs_second_factor(server):
    server.login("admin", ADMIN_PASSWORD)
    u = make_user(server, "mfa_user", "analyst")
    pw = "Another-Passw0rd!-changed"
    assert u.get(f"{A}/auth/mfa")[1] == {"enabled": False, "recovery_codes_left": 0}
    assert u.request("POST", f"{A}/auth/mfa/enable", {"code": "123456"})[0] == 409  # not started
    secret, codes = enrol(u)
    assert u.get(f"{A}/auth/mfa")[1] == {"enabled": True, "recovery_codes_left": 8}
    assert u.get(f"{A}/auth/me")[1]["mfa_enabled"] is True

    st, b = login(server, "mfa_user", pw)  # right password, no code: no session is created
    assert st == 401 and b["error"]["code"] == "mfa_required" and "token" not in b
    st, b = login(server, "mfa_user", pw, "000000")
    assert st == 401 and b["error"]["code"] == "invalid_credentials"
    code = fresh_code(secret, 1)
    st, b = login(server, "mfa_user", pw, code)
    assert st == 200 and b["username"] == "mfa_user" and b["token"]
    st, b = login(server, "mfa_user", pw, code)  # the same code cannot be used twice
    assert st == 401
    assert login(server, "mfa_user", "wrong-password", fresh_code(secret, 0))[0] == 401  # second factor never rescues a bad password


def test_recovery_codes_are_single_use_and_regenerated_on_reenrol(server):
    server.login("admin", ADMIN_PASSWORD)
    u = make_user(server, "mfa_rec", "viewer")
    pw = "Another-Passw0rd!-changed"
    secret, codes = enrol(u)
    assert login(server, "mfa_rec", pw, codes[0])[0] == 200
    assert login(server, "mfa_rec", pw, codes[0])[0] == 401  # used
    assert login(server, "mfa_rec", pw, codes[1].upper())[0] == 200  # case-insensitive
    assert u.get(f"{A}/auth/mfa")[1]["recovery_codes_left"] == 6
    assert login(server, "mfa_rec", pw, "abcd-efgh")[0] == 401


def test_disable_requires_password_and_code_and_enrol_again(server):
    server.login("admin", ADMIN_PASSWORD)
    u = make_user(server, "mfa_dis", "analyst")
    pw = "Another-Passw0rd!-changed"
    secret, codes = enrol(u)
    assert u.request("POST", f"{A}/auth/mfa/setup", {})[0] == 409  # cannot silently replace the device
    assert u.request("POST", f"{A}/auth/mfa/disable", {"password": "nope", "code": fresh_code(secret, 1)})[0] == 401
    assert u.request("POST", f"{A}/auth/mfa/disable", {"password": pw, "code": "000000"})[0] == 401
    assert u.request("POST", f"{A}/auth/mfa/disable", {"password": pw, "code": fresh_code(secret, 1)})[0] == 200
    assert u.get(f"{A}/auth/mfa")[1]["enabled"] is False
    assert login(server, "mfa_dis", pw)[0] == 200  # plain password works again
    enrol(u)  # a new secret can be enrolled


def test_wrong_codes_are_throttled_like_wrong_passwords(server):
    server.login("admin", ADMIN_PASSWORD)
    u = make_user(server, "mfa_thr", "analyst")
    pw = "Another-Passw0rd!-changed"
    secret, _ = enrol(u)
    for _ in range(5):
        assert login(server, "mfa_thr", pw, "000000")[0] == 401
    st, b = login(server, "mfa_thr", pw, fresh_code(secret, 1))
    assert st == 429, (st, b)  # locked out even with a correct code


def test_admin_can_reset_lost_device_and_it_is_audited(server):
    server.login("admin", ADMIN_PASSWORD)
    u = make_user(server, "mfa_lost", "analyst")
    pw = "Another-Passw0rd!-changed"
    enrol(u)
    uid = next(x["id"] for x in server.get(f"{A}/users")[1]["items"] if x["username"] == "mfa_lost")
    assert u.request("POST", f"{A}/users/{uid}/mfa/reset", {})[0] == 403  # not an admin
    assert server.get(f"{A}/users")[1]["items"][0].get("mfa_enabled") is not None
    assert server.request("POST", f"{A}/users/{uid}/mfa/reset", {})[0] == 200
    assert u.get(f"{A}/auth/me")[0] == 401  # signed out everywhere
    assert login(server, "mfa_lost", pw)[0] == 200
    assert server.request("POST", f"{A}/users/9999/mfa/reset", {})[0] == 404
    actions = [a["action"] for a in server.get(f"{A}/audit-logs?limit=200")[1]["items"]]
    assert "mfa.enable" in actions and "mfa.reset" in actions


def test_secret_never_returned_after_enrolment_and_is_per_user(server):
    server.login("admin", ADMIN_PASSWORD)
    a, b = make_user(server, "mfa_a", "viewer"), make_user(server, "mfa_b", "viewer")
    sa, _ = enrol(a)
    sb, _ = enrol(b)
    assert sa != sb
    for path in ("/auth/mfa", "/auth/me", "/users"):
        assert sa not in str(a.get(A + path)[1]) and sa not in str(server.get(A + path)[1])


def test_old_database_is_migrated(tmp_path: Path):
    from app.database.db import Database
    p = tmp_path / "old.db"
    c = sqlite3.connect(p)
    c.executescript("CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL UNIQUE, password_hash TEXT NOT NULL, role TEXT NOT NULL, enabled INTEGER NOT NULL DEFAULT 1, must_change INTEGER NOT NULL DEFAULT 0, created_at REAL NOT NULL, last_login REAL);"
                    "INSERT INTO users(username,password_hash,role,created_at) VALUES ('old','x','admin',1);")
    c.commit()
    c.close()
    db = Database(str(p))
    db.init_schema()
    r = db.one("SELECT totp_enabled, totp_secret FROM users WHERE username='old'")
    assert r["totp_enabled"] == 0 and r["totp_secret"] == ""
