"""Project membership: who may see and change each project."""
from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field
from starlette.requests import Request

from ....services import membership
from ..common import ApiError, qint, route, services


class MemberBody(BaseModel):
    user_id: int = Field(ge=1)
    role: str = Field(pattern="^(admin|analyst|viewer)$")


def _guard(request: Request, project_id: int, need: str = "viewer") -> str:
    svc = services(request)
    try:
        return membership.require(svc.db, request.state.user, project_id, need)
    except membership.MembershipError as e:
        raise ApiError(e.status, e.code, e.message) from None


@route("GET", "/projects/{id:int}/members", "Who is a member of this project and with which role", "Projects")
def list_members(request: Request) -> dict[str, Any]:
    pid = int(request.path_params["id"])
    _guard(request, pid)
    db = services(request).db
    items = membership.list_members(db, pid)
    return {"project_id": pid, "items": items, "total": len(items),
            "note": "A global administrator is an implicit admin of every project and is not listed unless added explicitly."}


@route("POST", "/projects/{id:int}/members", "Add or re-role a project member (project admin or global admin)", "Projects", MemberBody, 201)
def set_member(request: Request, body: MemberBody) -> dict[str, Any]:
    pid = int(request.path_params["id"])
    _guard(request, pid, "admin")
    svc = services(request)
    try:
        return membership.add_member(svc.db, pid, body.user_id, body.role, request.state.user.username)
    except membership.MembershipError as e:
        raise ApiError(e.status, e.code, e.message) from None


@route("DELETE", "/projects/{id:int}/members", "Remove a project member (project admin or global admin)", "Projects")
def remove_member(request: Request) -> dict[str, Any]:
    pid = int(request.path_params["id"])
    _guard(request, pid, "admin")
    uid = qint(request, "user_id")
    if not uid:
        raise ApiError(422, "validation_error", "user_id is required")
    svc = services(request)
    try:
        membership.remove_member(svc.db, pid, uid, request.state.user.username)
    except membership.MembershipError as e:
        raise ApiError(e.status, e.code, e.message) from None
    return {"removed": uid, "project_id": pid}
