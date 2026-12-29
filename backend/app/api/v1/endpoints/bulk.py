"""Bulk actions on the triage queue: one action over an explicit selection, recorded per item."""
from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field
from starlette.requests import Request

from ....services import bulk as bulksvc
from ....services import membership
from ..common import ApiError, qint, route, services


class BulkIn(BaseModel):
    action: str = Field(description="assign, status, suppress, tag or untag")
    kind: str = "finding"
    ids: list[int] | None = None
    filter: dict[str, Any] | None = None
    assignee: str | None = Field(default=None, max_length=80)
    status: str | None = Field(default=None, max_length=20)
    suppression_minutes: int | None = Field(default=None, ge=5, le=525600)
    reason: str | None = Field(default=None, max_length=500)
    tags: list[str] | None = None
    dry_run: bool = False


def _project(request: Request) -> int:
    db = services(request).db
    pid = qint(request, "project_id")
    if pid is not None:
        return pid
    v = db.scalar("SELECT id FROM projects ORDER BY id LIMIT 1")
    if v is None:
        raise ApiError(404, "not_found", "no project exists")
    return int(v)


@route("POST", "/triage/bulk", "Apply one action (assign, status, suppress, tag, untag) to a selection of findings or incidents, with an audit entry per item", "Triage", BulkIn, 200, role="analyst")
def bulk_action(request: Request, body: BulkIn) -> dict[str, Any]:
    svc = services(request)
    pid = _project(request)
    try:
        membership.require(svc.db, request.state.user, pid, "analyst")
    except membership.MembershipError as e:
        raise ApiError(e.status, e.code, e.message) from None
    actor = request.state.user.username if request.state.user else "local"
    try:
        return bulksvc.run(svc.db, pid, action=body.action, kind=body.kind, user=request.state.user, ids=body.ids,
                           filters=body.filter, assignee=body.assignee, status=body.status,
                           suppression_minutes=body.suppression_minutes, reason=body.reason, tags=body.tags,
                           actor=actor, dry_run=body.dry_run)
    except bulksvc.BulkError as exc:
        raise ApiError(exc.status, "invalid_bulk_action", exc.message) from None
