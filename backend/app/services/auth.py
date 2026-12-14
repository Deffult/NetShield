"""Users, sessions and authentication."""
from __future__ import annotations

import logging
import re
import secrets
import time
from dataclasses import dataclass
from pathlib import Path
from typing import Any

from ..core.config import Settings
from ..core.security import DUMMY_HASH, LoginThrottle, hash_password, new_token, password_problem, token_digest, verify_password
from ..database.db import Database

log = logging.getLogger("netshield.auth")
USERNAME_RE = re.compile(r"^[A-Za-z0-9_.-]{3,40}$")


@dataclass
class User:
    id: int
    username: str
    role: str
    must_change: bool = False
    via_cookie: bool = False


class AuthError(Exception):
    def __init__(self, status: int, code: str, message: str, retry_after: int = 0):
        super().__init__(message)
        self.status, self.code, self.message, self.retry_after = status, code, message, retry_after


class AuthService:
    def __init__(self, db: Database, settings: Settings):
        self.db, self.settings = db, settings
        self.throttle = LoginThrottle()
        if settings.auth_enabled:
            self._bootstrap()

    # ---------------------------------------------------------------- bootstrap
    def _bootstrap(self) -> None:
        if self.db.scalar("SELECT COUNT(*) FROM users"):
            return
        import os

        pw = os.environ.get("NETSHIELD_ADMIN_PASSWORD", "")
        generated = not pw
        if generated:
            pw = secrets.token_urlsafe(12)
        else:
            problem = password_problem(pw, "admin")
            if problem:
                raise ValueError(f"NETSHIELD_ADMIN_PASSWORD rejected: {problem}")
        self.db.execute("INSERT INTO users(username,password_hash,role,enabled,must_change,created_at) VALUES ('admin',?,'admin',1,?,?)", (hash_password(pw), 1 if generated else 0, time.time()))
        self.db.audit("system", "user.bootstrap", "admin")
        if generated:
            f = Path(self.settings.data_dir) / "initial_admin_password.txt"
            try:
                f.write_text(f"username: admin\npassword: {pw}\n(you must change it at first login; delete this file afterwards)\n")
                f.chmod(0o600)
            except OSError:
                log.warning("could not write %s", f)
            log.warning("FIRST START: created user 'admin' with generated password: %s  (also in %s, mode 0600). Change it at first login.", pw, f)
        else:
            log.warning("FIRST START: created user 'admin' with the password from NETSHIELD_ADMIN_PASSWORD")

    # ---------------------------------------------------------------- sessions
    def login(self, username: str, password: str, client: str) -> tuple[User, str]:
        keys = (f"u:{username.lower()}", f"ip:{client}")
        wait = self.throttle.retry_after(*keys)
        if wait:
            raise AuthError(429, "too_many_attempts", f"too many failed sign-in attempts; try again in {wait} s", wait)
        row = self.db.one("SELECT * FROM users WHERE username = ?", (username,))
        ok = verify_password(password, row["password_hash"] if row else DUMMY_HASH)  # same work either way
        if not row or not ok or not row["enabled"]:
            self.throttle.failure(*keys)
            self.db.audit("system", "login.failed", username[:40], {"client": client})
            raise AuthError(401, "invalid_credentials", "invalid username or password")
        self.throttle.success(*keys)
        token = new_token()
        now = time.time()
        self.db.execute("INSERT INTO sessions(token_hash,user_id,created_at,expires_at,last_used) VALUES (?,?,?,?,?)", (token_digest(token), row["id"], now, now + self.settings.session_hours * 3600, now))
        self.db.execute("UPDATE users SET last_login=? WHERE id=?", (now, row["id"]))
        self.db.audit(row["username"], "login", row["username"], {"client": client})
        return User(row["id"], row["username"], row["role"], bool(row["must_change"])), token

    def authenticate(self, token: str | None, via_cookie: bool) -> User:
        if not token:
            raise AuthError(401, "unauthenticated", "authentication required")
        now = time.time()
        r = self.db.one("SELECT u.id, u.username, u.role, u.must_change, u.enabled, s.expires_at FROM sessions s JOIN users u ON u.id = s.user_id WHERE s.token_hash = ?", (token_digest(token),))
        if not r or not r["enabled"] or r["expires_at"] < now:
            if r:
                self.db.execute("DELETE FROM sessions WHERE token_hash=?", (token_digest(token),))
            raise AuthError(401, "unauthenticated", "session expired or invalid; sign in again")
        return User(r["id"], r["username"], r["role"], bool(r["must_change"]), via_cookie)

    def logout(self, token: str | None) -> None:
        if token:
            self.db.execute("DELETE FROM sessions WHERE token_hash=?", (token_digest(token),))

    def purge_expired(self) -> None:
        self.db.execute("DELETE FROM sessions WHERE expires_at < ?", (time.time(),))

    # ---------------------------------------------------------------- user management
    def _admins(self, excluding: int | None = None) -> int:
        return int(self.db.scalar("SELECT COUNT(*) FROM users WHERE role='admin' AND enabled=1 AND id != ?", (excluding or -1,)) or 0)

    @staticmethod
    def public(r: Any) -> dict[str, Any]:
        return {"id": r["id"], "username": r["username"], "role": r["role"], "enabled": bool(r["enabled"]), "must_change": bool(r["must_change"]), "created_at": r["created_at"], "last_login": r["last_login"]}

    def list_users(self) -> list[dict[str, Any]]:
        return [self.public(r) for r in self.db.query("SELECT * FROM users ORDER BY username")]

    def create_user(self, username: str, password: str, role: str) -> dict[str, Any]:
        if not USERNAME_RE.match(username):
            raise AuthError(422, "validation_error", "username must be 3-40 characters: letters, digits, . _ -")
        problem = password_problem(password, username)
        if problem:
            raise AuthError(422, "validation_error", problem)
        if self.db.one("SELECT 1 FROM users WHERE username=?", (username,)):
            raise AuthError(409, "conflict", "a user with that name already exists")
        uid = self.db.execute("INSERT INTO users(username,password_hash,role,enabled,must_change,created_at) VALUES (?,?,?,1,1,?)", (username, hash_password(password), role, time.time()))
        self.db.audit("user", "user.create", username, {"role": role})
        return self.public(self.db.one("SELECT * FROM users WHERE id=?", (uid,)))

    def update_user(self, uid: int, role: str | None, enabled: bool | None, password: str | None) -> dict[str, Any]:
        r = self.db.one("SELECT * FROM users WHERE id=?", (uid,))
        if not r:
            raise AuthError(404, "not_found", "user not found")
        losing_admin = r["role"] == "admin" and r["enabled"] and ((role is not None and role != "admin") or enabled is False)
        if losing_admin and self._admins(excluding=uid) == 0:
            raise AuthError(409, "conflict", "cannot demote or disable the last enabled administrator")
        if password is not None:
            problem = password_problem(password, r["username"])
            if problem:
                raise AuthError(422, "validation_error", problem)
            self.db.execute("UPDATE users SET password_hash=?, must_change=1 WHERE id=?", (hash_password(password), uid))
            self.db.execute("DELETE FROM sessions WHERE user_id=?", (uid,))
        if role is not None:
            self.db.execute("UPDATE users SET role=? WHERE id=?", (role, uid))
        if enabled is not None:
            self.db.execute("UPDATE users SET enabled=? WHERE id=?", (1 if enabled else 0, uid))
            if not enabled:
                self.db.execute("DELETE FROM sessions WHERE user_id=?", (uid,))
        self.db.audit("user", "user.update", r["username"], {"role": role, "enabled": enabled, "password_reset": password is not None})
        return self.public(self.db.one("SELECT * FROM users WHERE id=?", (uid,)))

    def delete_user(self, uid: int) -> None:
        r = self.db.one("SELECT * FROM users WHERE id=?", (uid,))
        if not r:
            raise AuthError(404, "not_found", "user not found")
        if r["role"] == "admin" and r["enabled"] and self._admins(excluding=uid) == 0:
            raise AuthError(409, "conflict", "cannot delete the last enabled administrator")
        self.db.execute("DELETE FROM users WHERE id=?", (uid,))
        self.db.audit("user", "user.delete", r["username"])

    def change_password(self, user: User, current: str, new: str, keep_token: str | None) -> None:
        r = self.db.one("SELECT * FROM users WHERE id=?", (user.id,))
        if not r or not verify_password(current, r["password_hash"]):
            raise AuthError(401, "invalid_credentials", "current password is incorrect")
        problem = password_problem(new, user.username)
        if problem:
            raise AuthError(422, "validation_error", problem)
        if verify_password(new, r["password_hash"]):
            raise AuthError(422, "validation_error", "the new password must differ from the current one")
        self.db.execute("UPDATE users SET password_hash=?, must_change=0 WHERE id=?", (hash_password(new), user.id))
        if keep_token:
            self.db.execute("DELETE FROM sessions WHERE user_id=? AND token_hash != ?", (user.id, token_digest(keep_token)))
        self.db.audit(user.username, "password.change", user.username)
