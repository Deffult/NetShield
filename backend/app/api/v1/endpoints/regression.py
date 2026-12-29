"""Rule regression harness: save a baseline for a capture, replay it later, see exactly what changed."""
from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field
from starlette.requests import Request

from ....services import regression
from ..common import ApiError, not_found, qint, qstr, route, services


class SnapshotBody(BaseModel):
    capture_id: int = Field(ge=1)
    label: str = Field(default="baseline", min_length=1, max_length=80)


class CompareBody(BaseModel):
    baseline_id: int = Field(ge=1)


@route("GET", "/regression/baselines", "Saved rule baselines, newest first", "Detection")
def list_baselines(request: Request) -> dict[str, Any]:
    db = services(request).db
    rows = regression.list_baselines(db, qint(request, "capture_id"), qint(request, "limit", 50, 1, 200) or 50)
    return {"baselines": rows, "count": len(rows),
            "note": "A baseline records the findings one capture produces with the rules as they are at that moment."}


@route("POST", "/regression/baselines", "Replay a capture and save the finding set as a baseline", "Detection", body=SnapshotBody, status=201)
def save_baseline(request: Request, body: SnapshotBody) -> dict[str, Any]:
    svc = services(request)
    try:
        return regression.snapshot(svc.db, svc.settings, body.capture_id, body.label, getattr(request.state, "actor", "user"))
    except regression.RegressionError as exc:
        raise ApiError(422, "unprocessable", str(exc)) from None


@route("POST", "/regression/compare", "Replay the baseline's capture now and diff it against the baseline", "Detection", body=CompareBody)
def compare(request: Request, body: CompareBody) -> dict[str, Any]:
    svc = services(request)
    try:
        out = regression.compare(svc.db, svc.settings, body.baseline_id)
    except regression.RegressionError as exc:
        raise ApiError(422, "unprocessable", str(exc)) from None
    svc.db.audit("user", "regression.compare", f"baseline:{body.baseline_id}", {"added": len(out["added"]), "removed": len(out["removed"])})
    return out


@route("DELETE", "/regression/baselines", "Delete a saved baseline", "Detection")
def delete_baseline(request: Request) -> dict[str, Any]:
    db = services(request).db
    regression.ensure_schema(db)
    bid = qint(request, "baseline_id")
    if not bid or db.one("SELECT 1 FROM rule_baselines WHERE id=?", (bid,)) is None:
        raise not_found("baseline")
    db.execute("DELETE FROM rule_baselines WHERE id=?", (bid,))
    return {"deleted": bid}
