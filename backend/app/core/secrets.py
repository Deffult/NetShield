"""Encryption at rest for the secrets NetShield stores: integration tokens, feed passwords and TOTP seeds.

The key comes from ``NETSHIELD_SECRET_KEY`` (32 bytes, hex or base64) or, if that is unset, from a 0600 file
``secret.key`` in the data directory that is generated on first use. Values are sealed with AES-256-GCM and stored
as ``enc:v1:<base64(nonce||ciphertext)>``, so a value that was written before encryption existed (plain text) is
still readable and is re-sealed the next time it is written.

What this does and does not protect against, stated plainly:
* It protects a **stolen database file or backup**: the secrets inside are useless without the key.
* It does **not** protect a host an attacker already controls: the key is on that host (environment or data
  directory). Real separation needs the key in an external KMS, which this build does not integrate.
* Rotating the key means re-sealing every secret; ``reseal_all`` does that and is exposed as an admin action.
"""
from __future__ import annotations

import base64
import binascii
import os
from pathlib import Path
from typing import Any

from cryptography.hazmat.primitives.ciphers.aead import AESGCM

PREFIX = "enc:v1:"
AAD = b"netshield-secret-v1"


class SecretError(RuntimeError):
    pass


def _key_from_text(text: str) -> bytes:
    text = text.strip()
    try:
        raw = bytes.fromhex(text) if len(text) == 64 else base64.b64decode(text, validate=True)
    except (ValueError, binascii.Error):
        raise SecretError("NETSHIELD_SECRET_KEY must be 32 bytes as 64 hex characters or base64") from None
    if len(raw) != 32:
        raise SecretError("NETSHIELD_SECRET_KEY must decode to exactly 32 bytes")
    return raw


class SecretBox:
    def __init__(self, settings: Any):
        self.settings = settings
        self._key: bytes | None = None

    # -- key handling ---------------------------------------------------
    @property
    def key_path(self) -> Path:
        return Path(self.settings.data_dir) / "secret.key"

    def key(self) -> bytes:
        if self._key is not None:
            return self._key
        env = os.environ.get("NETSHIELD_SECRET_KEY", "").strip()
        if env:
            self._key = _key_from_text(env)
            return self._key
        p = self.key_path
        if p.exists():
            self._key = _key_from_text(p.read_text())
            return self._key
        p.parent.mkdir(parents=True, exist_ok=True)
        raw = os.urandom(32)
        p.write_text(raw.hex())
        try:
            p.chmod(0o600)
        except OSError:
            pass
        self._key = raw
        return raw

    def source(self) -> str:
        return "environment" if os.environ.get("NETSHIELD_SECRET_KEY", "").strip() else f"file:{self.key_path}"

    # -- sealing --------------------------------------------------------
    @staticmethod
    def is_sealed(value: Any) -> bool:
        return isinstance(value, str) and value.startswith(PREFIX)

    def seal(self, value: str) -> str:
        if not value:
            return value
        if self.is_sealed(value):
            return value
        nonce = os.urandom(12)
        blob = AESGCM(self.key()).encrypt(nonce, value.encode(), AAD)
        return PREFIX + base64.b64encode(nonce + blob).decode()

    def open(self, value: str) -> str:
        """Decrypt a sealed value; a legacy plain-text value is returned unchanged."""
        if not self.is_sealed(value):
            return value
        raw = base64.b64decode(value[len(PREFIX):])
        try:
            return AESGCM(self.key()).decrypt(raw[:12], raw[12:], AAD).decode()
        except Exception:
            raise SecretError("a stored secret cannot be decrypted with the current key; check NETSHIELD_SECRET_KEY") from None

    # -- migration ------------------------------------------------------
    def reseal_all(self, db: Any, actor: str = "system") -> dict[str, int]:
        """Seal every stored secret in place. Idempotent: an already sealed value is left alone."""
        counts = {"notification_channels": 0, "taxii_sources": 0, "ticket_targets": 0, "users": 0}
        from ..services.notify import SECRET_FIELDS
        import json

        with db.transaction() as c:
            for r in c.execute("SELECT id, config FROM notification_channels").fetchall():
                cfg = json.loads(r["config"] or "{}")
                changed = False
                for k in SECRET_FIELDS.values():  # the map is kind -> field name
                    if cfg.get(k) and not self.is_sealed(cfg[k]):
                        cfg[k] = self.seal(cfg[k])
                        changed = True
                if changed:
                    c.execute("UPDATE notification_channels SET config=? WHERE id=?", (json.dumps(cfg), r["id"]))
                    counts["notification_channels"] += 1
            for table in ("taxii_sources", "ticket_targets"):
                try:
                    rows = c.execute(f"SELECT name, secret FROM {table}").fetchall()
                except Exception:
                    continue
                for r in rows:
                    if r["secret"] and not self.is_sealed(r["secret"]):
                        c.execute(f"UPDATE {table} SET secret=? WHERE name=?", (self.seal(r["secret"]), r["name"]))
                        counts[table] += 1
            for r in c.execute("SELECT id, totp_secret FROM users").fetchall():
                if r["totp_secret"] and not self.is_sealed(r["totp_secret"]):
                    c.execute("UPDATE users SET totp_secret=? WHERE id=?", (self.seal(r["totp_secret"]), r["id"]))
                    counts["users"] += 1
        db.audit(actor, "secrets.reseal", "", counts)
        return counts


def box(settings: Any) -> SecretBox:
    """One SecretBox per settings object, so the key is read once per process."""
    existing = getattr(settings, "_secret_box", None)
    if existing is not None:
        return existing
    b = SecretBox(settings)
    try:
        object.__setattr__(settings, "_secret_box", b)
    except Exception:
        pass
    return b
