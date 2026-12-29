"""Scoped, revocable API tokens for integrations.

A session cookie is for a browser. An integration needs a credential that can be scoped, rotated and revoked without
touching a person's password. These tokens are:

* **hashed at rest** - only the SHA-256 digest is stored, so a database read does not hand out working credentials;
* **scoped** - `read` or `write`, and never `admin`: anything that needs an administrator stays a human session, because
  a token that can create users or change retention is a token that can lock the owner out;
* **optionally project-bound** - a token for one project cannot read or write another;
* **revocable and expiring** - revoke sets `revoked_at` and takes effect on the next request, and an expiry is optional
  but supported.

The secret is shown once, at creation. There is no endpoint that returns it again, because there is nothing to return.
"""
from __future__ import annotations

import json
import time
from typing import Any

from ..core.security import ROLE_RANK, new_token, token_digest
from ..database.db import dumps

SCOPES = ("read", "write")
MAX_SCOPES = {"read": "viewer", "write": "analyst"}  # the highest role a token with this scope may act as


class TokenError(ValueError):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status, self.message = status, message


def _row(db: Any, token_id: int) -> Any:
    return db.one("SELECT * FROM api_tokens WHERE id=?", (token_id,))


def create(db: Any, user_id: int, name: str, scopes: list[str], project_id: int | None = None,
           expires_at: float | None = None, created_by: str = "") -> dict[str, Any]:
    name = (name or "").strip()
    if not name or len(name) > 80:
        raise TokenError(422, "give the token a name of 1-80 characters so it can be told apart later")
    wanted = sorted({s for s in (scopes or ["read"]) if s})
    bad = [s for s in wanted if s not in SCOPES]
    if bad:
        raise TokenError(422, f"unknown scope(s): {', '.join(bad)}; valid scopes are {', '.join(SCOPES)}")
    if not wanted:
        raise TokenError(422, "a token needs at least one scope")
    if project_id is not None and db.one("SELECT id FROM projects WHERE id=?", (project_id,)) is None:
        raise TokenError(404, f"project {project_id} does not exist")
    if expires_at is not None and expires_at <= time.time():
        raise TokenError(422, "expires_at is in the past")
    secret = "ns_" + new_token()
    tid = db.execute(
        "INSERT INTO api_tokens(user_id,name,token_hash,scopes,project_id,created_at,created_by,expires_at) VALUES (?,?,?,?,?,?,?,?)",
        (user_id, name, token_digest(secret), dumps(wanted), project_id, time.time(), created_by, expires_at))
    db.audit(created_by or "user", "api_token.create", f"token:{tid}",
             {"user_id": user_id, "name": name, "scopes": wanted, "project_id": project_id})
    return {"id": tid, "name": name, "scopes": wanted, "project_id": project_id, "expires_at": expires_at, "token": secret}


def list_for(db: Any, user_id: int | None = None) -> list[dict[str, Any]]:
    sql = "SELECT id, user_id, name, scopes, project_id, created_at, created_by, last_used, expires_at, revoked_at FROM api_tokens"
    params: tuple = ()
    if user_id is not None:
        sql += " WHERE user_id=?"
        params = (user_id,)
    out = []
    for r in db.query(sql + " ORDER BY id DESC", params):
        d = dict(r)
        d["scopes"] = json.loads(d["scopes"] or "[]")
        d["revoked"] = d["revoked_at"] is not None
        out.append(d)
    return out


def revoke(db: Any, token_id: int, actor: str, user_id: int | None = None) -> dict[str, Any]:
    row = _row(db, token_id)
    if row is None or (user_id is not None and row["user_id"] != user_id):
        raise TokenError(404, f"token {token_id} does not exist")
    if row["revoked_at"] is None:
        db.execute("UPDATE api_tokens SET revoked_at=? WHERE id=?", (time.time(), token_id))
        db.audit(actor, "api_token.revoke", f"token:{token_id}", {"name": row["name"], "user_id": row["user_id"]})
    return {"id": token_id, "revoked": True}


def resolve(db: Any, secret: str) -> dict[str, Any] | None:
    """Find a live token by its secret. Returns the row with parsed scopes, or None."""
    if not secret or not secret.startswith("ns_"):
        return None
    row = db.one("SELECT * FROM api_tokens WHERE token_hash=?", (token_digest(secret),))
    if row is None or row["revoked_at"] is not None:
        return None
    if row["expires_at"] is not None and row["expires_at"] <= time.time():
        return None
    db.execute("UPDATE api_tokens SET last_used=? WHERE id=?", (time.time(), row["id"]))
    out = dict(row)
    out["scopes"] = json.loads(out["scopes"] or "[]")
    return out


def effective_role(user_role: str, scopes: list[str]) -> str:
    """The role a token may act as: its scopes' ceiling, capped by the owner's own role. Never admin."""
    if not scopes:
        return "none"
    # the widest scope wins: read+write may act as an analyst, not as a viewer
    ceiling = max((MAX_SCOPES[s] for s in scopes if s in MAX_SCOPES), key=lambda r: ROLE_RANK[r])
    return user_role if ROLE_RANK[user_role] <= ROLE_RANK[ceiling] else ceiling
