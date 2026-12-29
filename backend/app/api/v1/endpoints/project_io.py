"""Project export and import: move one project's results between instances or into an archive."""
from __future__ import annotations

from typing import Any

from pydantic import BaseModel
from starlette.requests import Request
from starlette.responses import JSONResponse

from ....services import membership, project_io
from ..common import ApiError, qstr, route, services


class ImportBody(BaseModel):
    bundle: dict[str, Any]


@route("GET", "/projects/{id:int}/export", "Export one project's results as a single JSON bundle (no capture bytes, no secrets)", "Projects")
def export_project(request: Request) -> JSONResponse:
    pid = int(request.path_params["id"])
    svc = services(request)
    try:
        membership.require(svc.db, request.state.user, pid, "viewer")
    except membership.MembershipError as e:
        raise ApiError(e.status, e.code, e.message) from None
    # redaction is on unless the caller explicitly opts out, and an opt-out is recorded
    redact = request.query_params.get("redact", "1") not in ("0", "false", "no")
    try:
        bundle = project_io.export_project(svc.db, pid, redact=redact)
    except project_io.ProjectIOError as e:
        raise ApiError(e.status, "not_found", e.message) from None
    svc.db.audit("user", "project.export", f"project:{pid}",
                 {"captures": len(bundle["captures"]), "findings": len(bundle["findings"]), "redacted": redact})
    if not redact:
        svc.db.audit("user", "project.export.redaction_disabled", f"project:{pid}",
                     {"reason": "explicit ?redact=0 on the export request"})
    return JSONResponse(bundle, headers={"Content-Disposition": f'attachment; filename="netshield-project-{pid}.json"'})


@route("POST", "/projects/import", "Import a project bundle as a new project (name it with ?name= to avoid a clash)", "Projects", ImportBody, 201)
def import_project(request: Request, body: ImportBody) -> dict[str, Any]:
    svc = services(request)
    name = qstr(request, "name", maxlen=80)
    try:
        out = project_io.import_project(svc.db, body.bundle, name, request.state.user.username)
    except project_io.ProjectIOError as e:
        raise ApiError(e.status, "conflict" if e.status == 409 else "validation_error", e.message) from None
    # the importer becomes the project's administrator, exactly as if they had created it
    if request.state.user.id:
        membership.add_member(svc.db, out["project_id"], request.state.user.id, "admin", request.state.user.username)
    return out
