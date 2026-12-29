"""Saved investigations: save a query and its scope, open it again, and see what drifted.

The routes are thin: the rules about what is saved and what re-running means live in ``services.investigations``. The two
things worth knowing at this level:

* The scope is resolved and stored **when the investigation is saved**, not when it is opened. A saved search that quietly
  picks up a wider or narrower set of projects is worse than one that errors.
* Opening one is a read, so it is not audited; creating and deleting are, with the previous values, and only the owner or
  an admin may delete.
"""
from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field
from starlette.requests import Request

from ....services import investigations as inv_svc
from ....services import membership
from ..common import ApiError, not_found, path_id, route, services


class PinIn(BaseModel):
    kind: str = Field(pattern="^(finding|incident|note)$")
    id: int = Field(gt=0)


class InvestigationIn(BaseModel):
    name: str = Field(min_length=1, max_length=120)
    q: str = Field(min_length=2, max_length=200)
    kinds: list[str] | None = None
    limit: int | None = Field(default=None, ge=1, le=inv_svc.MAX_PER_KIND)
    project_id: int | None = None
    pinned: list[PinIn] = Field(default_factory=list)


@route("GET", "/investigations", "Saved investigations you can open: your own, and those saved against a project you may read", "Search")
def list_investigations(request: Request) -> dict[str, Any]:
    db = services(request).db
    rows = db.query("SELECT * FROM saved_investigations ORDER BY updated_at DESC LIMIT 500")
    mine = [inv_svc._out(r) for r in rows if inv_svc.visible_to(db, request.state.user, r)]
    return {"items": mine, "total": len(mine),
            "note": "An investigation is visible to its owner, to an admin, and to members of the project it was saved against."}


@route("POST", "/investigations", "Save a search as a named investigation, with the scope it was saved in", "Search", InvestigationIn, 201, role="analyst")
def create_investigation(request: Request, body: InvestigationIn) -> dict[str, Any]:
    svc = services(request)
    kinds = body.kinds or list(inv_svc.KINDS)
    unknown = [k for k in kinds if k not in inv_svc.KINDS]
    if unknown:
        raise ApiError(422, "unknown_kind", f"unknown kind(s) {', '.join(unknown)}; use any of {', '.join(inv_svc.KINDS)}")
    try:
        out = inv_svc.create(svc.db, request.state.user, name=body.name, q=body.q, kinds=kinds,
                             limit=body.limit or 20, project_id=body.project_id,
                             pinned=[p.model_dump() for p in body.pinned])
    except PermissionError as exc:
        raise ApiError(403, "forbidden", str(exc)) from None
    except ValueError as exc:
        raise ApiError(422, "invalid_investigation", str(exc)) from None
    return out


@route("GET", "/investigations/{id:int}", "Open a saved investigation: re-run its query against the scope it was saved with, and report drift", "Search")
def open_investigation(request: Request) -> dict[str, Any]:
    svc = services(request)
    try:
        return inv_svc.run(svc.db, request.state.user, path_id(request))
    except KeyError:
        raise not_found("investigation") from None
    except PermissionError as exc:
        raise ApiError(403, "forbidden", str(exc)) from None


@route("DELETE", "/investigations/{id:int}", "Delete a saved investigation (its owner, or an admin)", "Search", role="analyst")
def delete_investigation(request: Request) -> dict[str, Any]:
    svc = services(request)
    try:
        inv_svc.delete(svc.db, request.state.user, path_id(request))
    except KeyError:
        raise not_found("investigation") from None
    except PermissionError as exc:
        raise ApiError(403, "forbidden", str(exc)) from None
    return {"deleted": True}


_ = membership  # the service does the scoping; imported here so the dependency is visible at this level
