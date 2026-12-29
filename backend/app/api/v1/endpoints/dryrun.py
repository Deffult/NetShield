"""Dry-run a rule against stored captures: answers the question without writing anything."""
from __future__ import annotations

from typing import Any

from pydantic import BaseModel, Field
from starlette.requests import Request

from ....services import dryrun as dryrun_svc
from ..common import ApiError, route, services


class DryRunIn(BaseModel):
    capture_ids: list[int] = Field(min_length=1, max_length=10)
    params: dict[str, Any] | None = None


@route("POST", "/detection-rules/{id}/dry-run", "Evaluate a rule against stored captures and report hits without writing anything", "Detection", DryRunIn, 200, role="analyst")
def dry_run(request: Request, body: DryRunIn) -> dict[str, Any]:
    svc = services(request)
    rule_id = request.path_params["id"]
    try:
        return dryrun_svc.run(svc.db, rule_id, body.capture_ids, body.params)
    except LookupError as exc:
        raise ApiError(404, "not_found", str(exc)) from None
    except ValueError as exc:
        raise ApiError(422, "validation_error", str(exc)) from None
