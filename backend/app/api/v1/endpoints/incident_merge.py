"""Merge and split incidents: a merge links, a split moves and can be undone."""
from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field
from starlette.requests import Request

from ....services import incident_merge as merge_svc
from ....services import membership
from ..common import ApiError, not_found, path_id, require_object_project, route, services


class MergeIn(BaseModel):
    members: list[int] = Field(min_length=1, max_length=200)


class SplitIn(BaseModel):
    findings: list[int] = Field(min_length=1, max_length=2000)


def _require(request: Request, incident_id: int) -> Any:
    """The caller has to be able to write the incident's project before anything is changed.

    The membership error is translated here: an uncaught MembershipError reaches the server as a 500, which told a
    caller who simply is not a member of the project that the server had broken.
    """
    svc = services(request)
    inc = svc.db.one("SELECT project_id FROM incidents WHERE id=?", (incident_id,))
    if inc is None:
        raise not_found("incident")
    try:
        membership.require(svc.db, request.state.user, int(inc["project_id"]), "analyst")
    except membership.MembershipError as exc:
        raise ApiError(exc.status, exc.code, exc.message) from None
    return inc


@route("POST", "/incidents/{id:int}/merge", "Merge other incidents into this one: they keep their findings, notes and history, and the link can be undone", "Triage", MergeIn, 200, role="analyst")
def merge_incidents(request: Request, body: MergeIn) -> dict[str, Any]:
    svc, iid = services(request), path_id(request)
    _require(request, iid)
    for m in body.members:
        _require(request, int(m))
    try:
        return merge_svc.merge(svc.db, request.state.user.username, iid, [int(m) for m in body.members])
    except merge_svc.MergeError as exc:
        raise ApiError(exc.status, "merge_refused" if exc.status == 422 else "not_found", exc.message) from None


@route("DELETE", "/incidents/{id:int}/merge/{member:int}", "Undo a merge: the member incident becomes standalone again, with everything it had", "Triage", role="analyst")
def unmerge_incident(request: Request) -> dict[str, Any]:
    svc = services(request)
    iid = path_id(request)
    member = int(request.path_params["member"])
    _require(request, iid)
    try:
        return merge_svc.unmerge(svc.db, request.state.user.username, iid, member)
    except merge_svc.MergeError as exc:
        raise ApiError(exc.status, "merge_refused" if exc.status == 422 else "not_found", exc.message) from None


@route("POST", "/incidents/{id:int}/split", "Split findings out of this incident into a new one; each move is recorded and can be undone", "Triage", SplitIn, 201, role="analyst")
def split_incident(request: Request, body: SplitIn) -> dict[str, Any]:
    svc, iid = services(request), path_id(request)
    _require(request, iid)
    try:
        return merge_svc.split(svc.db, request.state.user.username, iid, [int(f) for f in body.findings])
    except merge_svc.MergeError as exc:
        raise ApiError(exc.status, "split_refused" if exc.status == 422 else "not_found", exc.message) from None


@route("POST", "/incidents/{id:int}/undo-split", "Undo a split: move its findings back and remove the incident it created", "Triage", status=200, role="analyst")
def undo_split(request: Request) -> dict[str, Any]:
    svc, iid = services(request), path_id(request)
    _require(request, iid)
    try:
        return merge_svc.undo_split(svc.db, request.state.user.username, iid)
    except merge_svc.MergeError as exc:
        raise ApiError(exc.status, "split_refused" if exc.status == 422 else "not_found", exc.message) from None


@route("GET", "/incidents/{id:int}/merged", "The incidents merged into this one, and whether this one is itself merged elsewhere", "Triage")
def merged(request: Request) -> dict[str, Any]:
    svc, iid = services(request), path_id(request)
    inc = svc.db.one("SELECT project_id FROM incidents WHERE id=?", (iid,))
    if inc is None:
        raise not_found("incident")
    require_object_project(request, inc["project_id"])
    return {"incident_id": iid, "members": merge_svc.merged_members(svc.db, iid),
            "merged_into": merge_svc.merged_into(svc.db, iid),
            "note": ("A merge is a link: members keep their own findings, notes and SLA clock. This incident's case view is "
                     "unaffected; read a member's case to see its findings.")}
