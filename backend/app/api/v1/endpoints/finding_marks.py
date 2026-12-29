"""Finding marks (benign / confirmed with a reason) and the detection-quality report that keeps them separate from the raw counts."""
from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field
from starlette.requests import Request

from ....services import marks as marksvc
from ....services import membership
from ..common import ApiError, path_id, qint, qstr, route, services


class MarkIn(BaseModel):
    finding_id: int
    verdict: str = "benign"
    reason: str = Field(max_length=500)
    rule_id: str | None = None


def _project(request: Request) -> int:
    db = services(request).db
    pid = qint(request, "project_id")
    if pid is not None:
        return pid
    v = db.scalar("SELECT id FROM projects ORDER BY id LIMIT 1")
    if v is None:
        raise ApiError(404, "not_found", "no project exists")
    return int(v)


def _require(request: Request, project_id: int, need: str = "viewer") -> None:
    try:
        membership.require(services(request).db, request.state.user, project_id, need)
    except membership.MembershipError as e:
        raise ApiError(e.status, e.code, e.message) from None


def _readable_project(request: Request) -> int | None:
    """The project a read applies to, or None when the caller may not read it.

    Reads scope rather than refuse, the same way every other listing route does: a non-member gets an empty answer,
    not an error that confirms what exists. Writes still call membership.require.
    """
    db = services(request).db
    pid = qint(request, "project_id")
    allowed = membership.allowed_project_ids(db, request.state.user)
    if pid is not None:
        return pid if allowed is None or pid in allowed else None
    if allowed is None:
        v = db.scalar("SELECT id FROM projects ORDER BY id LIMIT 1")
        if v is None:
            raise ApiError(404, "not_found", "no project exists")
        return int(v)
    return allowed[0] if allowed else None


@route("GET", "/finding-marks", "Analyst marks on findings: benign or confirmed, with reason and author", "Detection")
def list_marks(request: Request) -> dict[str, Any]:
    svc = services(request)
    pid = _readable_project(request)
    if pid is None:
        return {"items": [], "count": 0, "note": "you are not a member of the project asked for"}
    include_revoked = (qstr(request, "include_revoked", maxlen=5) or "") in ("1", "true", "yes")
    try:
        items = marksvc.list_marks(svc.db, pid, verdict=qstr(request, "verdict", set(marksvc.VERDICTS)),
                                   rule_id=qstr(request, "rule_id", maxlen=40), include_revoked=include_revoked)
    except marksvc.MarkError as exc:
        raise ApiError(exc.status, "invalid_mark", exc.message) from None
    return {"items": items, "count": len(items)}


@route("POST", "/finding-marks", "Mark a finding benign or confirmed, with a reason; the rule comes from the finding", "Detection", MarkIn, 201, role="analyst")
def create_mark(request: Request, body: MarkIn) -> dict[str, Any]:
    svc = services(request)
    pid = _project(request)
    _require(request, pid, "analyst")
    try:
        return marksvc.create(svc.db, pid, finding_id=body.finding_id, reason=body.reason, verdict=body.verdict,
                              rule_id=body.rule_id, created_by=request.state.user.username if request.state.user else "local")
    except marksvc.MarkError as exc:
        raise ApiError(exc.status, "invalid_mark", exc.message) from None


@route("DELETE", "/finding-marks/{id:int}", "Revoke a mark; the row stays as history and stops applying", "Detection", status=200, role="analyst")
def revoke_mark(request: Request) -> dict[str, Any]:
    svc = services(request)
    pid = _project(request)
    _require(request, pid, "analyst")
    try:
        return marksvc.revoke(svc.db, path_id(request), project_id=pid,
                              actor=request.state.user.username if request.state.user else "local")
    except marksvc.MarkError as exc:
        raise ApiError(exc.status, "invalid_mark", exc.message) from None


@route("GET", "/detection-quality", "Detection quality: raw counts per rule, and the analyst-marked view reported separately with the marks used", "Detection")
def detection_quality(request: Request) -> dict[str, Any]:
    svc = services(request)
    pid = _readable_project(request)
    if pid is None:
        return {"project_id": None, "raw": {"findings": 0, "rules_with_findings": 0, "by_rule": [],
                                            "note": "you are not a member of the project asked for"},
                "marked": {"marks_used": 0, "orphaned_marks": 0, "benign": 0, "confirmed": 0, "coverage": 0.0,
                           "adjusted_findings": 0, "by_rule": [], "note": "no marks are visible to you here"},
                "marks": []}
    return marksvc.quality_report(svc.db, pid)
