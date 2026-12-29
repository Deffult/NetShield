"""Suppressions: list, create and revoke. A suppression always carries a reason, an author and optionally an expiry."""
from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field
from starlette.requests import Request

from ....services import suppressions as sup_svc
from ..common import ApiError, path_id, route, services


class SuppressionIn(BaseModel):
    scope: str = Field(pattern="^(rule|finding)$")
    rule_id: str | None = None
    entity: str | None = None
    finding_id: int | None = None
    reason: str = Field(min_length=8, max_length=500)
    expires_at: float | None = None


@route("GET", "/suppressions", "List suppressions with their reason, author, expiry and whether they are active", "Detection", status=200)
def list_suppressions(request: Request) -> dict[str, Any]:
    active_only = request.query_params.get("active", "1") not in ("0", "false", "no")
    return {"items": sup_svc.list_all(services(request).db, active_only=active_only)}


@route("POST", "/suppressions", "Suppress a rule's findings for an entity, or one finding, with a reason and optional expiry", "Detection", SuppressionIn, 201, role="analyst")
def create_suppression(request: Request, body: SuppressionIn) -> dict[str, Any]:
    svc = services(request)
    try:
        return sup_svc.create(svc.db, body.scope, body.rule_id, body.entity, body.finding_id, body.reason,
                              request.state.user.username, body.expires_at)
    except sup_svc.SuppressionError as exc:
        raise ApiError(exc.status, "validation_error" if exc.status == 422 else "not_found", exc.message) from None


@route("DELETE", "/suppressions/{id:int}", "Revoke a suppression before its expiry", "Detection", status=200, role="analyst")
def revoke_suppression(request: Request) -> dict[str, Any]:
    svc = services(request)
    try:
        return sup_svc.revoke(svc.db, path_id(request, "id"), request.state.user.username)
    except sup_svc.SuppressionError as exc:
        raise ApiError(404, "not_found", exc.message) from None
