"""Password hashing, session tokens, role model and login throttling (stdlib only)."""
from __future__ import annotations

import base64
import hashlib
import hmac
import secrets
import threading
import time
from contextvars import ContextVar

ROLES = ("viewer", "analyst", "admin")
ROLE_RANK = {r: i + 1 for i, r in enumerate(ROLES)}
# Audit identity of the request being served; the HTTP layer sets it, Database.audit() reads it.
CURRENT_ACTOR: ContextVar[str] = ContextVar("netshield_actor", default="user")

_N, _R, _P = 2**14, 8, 1  # scrypt cost (about 16 MiB, tens of ms)


def hash_password(password: str) -> str:
    salt = secrets.token_bytes(16)
    dk = hashlib.scrypt(password.encode(), salt=salt, n=_N, r=_R, p=_P, dklen=32)
    return "scrypt${}${}${}${}${}".format(_N, _R, _P, base64.b64encode(salt).decode(), base64.b64encode(dk).decode())


def verify_password(password: str, stored: str) -> bool:
    try:
        scheme, n, r, p, salt, dk = stored.split("$")
        if scheme != "scrypt":
            return False
        calc = hashlib.scrypt(password.encode(), salt=base64.b64decode(salt), n=int(n), r=int(r), p=int(p), dklen=32)
        return hmac.compare_digest(calc, base64.b64decode(dk))
    except (ValueError, TypeError):
        return False


# a real hash verified when the username is unknown, so response time does not reveal which usernames exist
DUMMY_HASH = hash_password(secrets.token_urlsafe(16))


def new_token() -> str:
    return secrets.token_urlsafe(32)


def token_digest(token: str) -> str:
    return hashlib.sha256(token.encode()).hexdigest()  # only the digest is stored


def password_problem(password: str, username: str = "") -> str | None:
    if len(password) < 10:
        return "password must be at least 10 characters"
    if len(password) > 128:
        return "password must be at most 128 characters"
    if username and password.lower() == username.lower():
        return "password must differ from the username"
    if password.isdigit() or len(set(password)) < 4:
        return "password is too simple"
    return None


class LoginThrottle:
    """Blocks further attempts after repeated failures for the same username or client address."""

    def __init__(self, max_failures: int = 5, window: float = 300.0):
        self.max, self.window = max_failures, window
        self._fails: dict[str, list[float]] = {}
        self._lock = threading.Lock()

    def _recent(self, key: str, now: float) -> list[float]:
        lst = [t for t in self._fails.get(key, []) if now - t < self.window]
        if lst:
            self._fails[key] = lst
        else:
            self._fails.pop(key, None)
        return lst

    def retry_after(self, *keys: str) -> int:
        now = time.time()
        with self._lock:
            worst = 0.0
            for k in keys:
                lst = self._recent(k, now)
                if len(lst) >= self.max:
                    worst = max(worst, lst[0] + self.window - now)
            return int(worst) + 1 if worst > 0 else 0

    def failure(self, *keys: str) -> None:
        now = time.time()
        with self._lock:
            for k in keys:
                self._recent(k, now)
                self._fails.setdefault(k, []).append(now)

    def success(self, *keys: str) -> None:
        with self._lock:
            for k in keys:
                self._fails.pop(k, None)
