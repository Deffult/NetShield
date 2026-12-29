"""API token endpoints: create, list, revoke. The secret is returned once and never again."""
from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field
from starlette.requests import Request

from ....services import tokens as token_svc
from ..common import ApiError, path_id, route, services


class TokenIn(BaseModel):
    name: str = Field(min_length=1, max_length=80)
    scopes: list[str] = Field(default_factory=lambda: ["read"])
    project_id: int | None = None
    expires_at: float | None = None
    user_id: int | None = None  # admins may issue a token for someone else


@route("GET", "/auth/tokens", "List your API tokens (never the secret; an admin sees every token)", "Auth", status=200)
def list_tokens(request: Request) -> dict[str, Any]:
    svc = services(request)
    user = request.state.user
    admin = user.role == "admin"
    return {"items": token_svc.list_for(svc.db, None if admin else user.id)}


@route("POST", "/auth/tokens", "Create a scoped API token; the secret is returned once and cannot be shown again", "Auth", TokenIn, 201)
def create_token(request: Request, body: TokenIn) -> dict[str, Any]:
    svc = services(request)
    user = request.state.user
    target = body.user_id if body.user_id is not None else user.id
    if target != user.id and user.role != "admin":
        raise ApiError(403, "forbidden", "only an admin can issue a token for another user")
    if svc.db.one("SELECT id FROM users WHERE id=?", (target,)) is None:
        raise ApiError(404, "not_found", f"user {target} does not exist")
    try:
        return token_svc.create(svc.db, target, body.name, body.scopes, body.project_id, body.expires_at, user.username)
    except token_svc.TokenError as exc:
        raise ApiError(exc.status, "validation_error" if exc.status == 422 else "not_found", exc.message) from None


@route("DELETE", "/auth/tokens/{id:int}", "Revoke an API token; it stops working on the next request", "Auth", status=200)
def revoke_token(request: Request) -> dict[str, Any]:
    svc = services(request)
    user = request.state.user
    tid = path_id(request, "id")
    try:
        return token_svc.revoke(svc.db, tid, user.username, None if user.role == "admin" else user.id)
    except token_svc.TokenError as exc:
        raise ApiError(404, "not_found", exc.message) from None
