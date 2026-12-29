"""Retro-hunts: a new indicator across every stored capture, in the background, with the hits and the coverage reported."""
from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field
from starlette.requests import Request

from ....services import hunts as hunt_svc
from ..common import ApiError, not_found, path_id, qint, route, services


class HuntIn(BaseModel):
    value: str = Field(min_length=3, max_length=64)
    project_id: int | None = None
    note: str = Field(default="", max_length=300)


@route("POST", "/hunts", "Hunt a new indicator (an address or a /8, /16, /24 network) across every stored capture, in the background", "Search", HuntIn, 201, role="analyst")
def create_hunt(request: Request, body: HuntIn) -> dict[str, Any]:
    svc = services(request)
    try:
        hunt = hunt_svc.create(svc.db, request.state.user, value=body.value, project_id=body.project_id, note=body.note)
    except hunt_svc.HuntError as exc:
        raise ApiError(exc.status, "hunt_refused" if exc.status == 422 else "forbidden", exc.message) from None
    return hunt


@route("GET", "/hunts", "The hunts this account may see, newest first, with their progress and hit counts", "Search")
def list_hunts(request: Request) -> dict[str, Any]:
    svc = services(request)
    items = hunt_svc.list_hunts(svc.db, request.state.user, qint(request, "limit", 50, 1) or 50)
    return {"items": items, "total": len(items),
            "note": ("A hunt reports hits and the coverage it achieved (captures_total vs captures_done). It does not create "
                     "findings: a hit points at the flow that matched.")}


@route("GET", "/hunts/{id:int}", "One hunt: its progress, its hits, and whether it has finished", "Search")
def get_hunt(request: Request) -> dict[str, Any]:
    svc = services(request)
    hid = path_id(request)
    try:
        hunt = hunt_svc.get(svc.db, hid)
    except hunt_svc.HuntError:
        raise not_found("hunt") from None
    if hunt["created_by"] != request.state.user.username and getattr(request.state.user, "role", "") != "admin":
        raise ApiError(403, "forbidden", "this hunt belongs to someone else")
    return {"hunt": hunt, "hits": hunt_svc.hits(svc.db, hid),
            "complete": hunt["status"] == "completed",
            "note": ("Progress is stored, so a restart resumes a hunt where it stopped instead of starting over or "
                     "stopping silently. Hits point at the flow that matched; open the capture to see the context.")}
