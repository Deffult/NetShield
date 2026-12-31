"""Interoperability exports: Sigma, STIX 2.1 and syslog/CEF."""
from __future__ import annotations

from typing import Any

from starlette.requests import Request
from starlette.responses import PlainTextResponse, JSONResponse

from ....services.interop import sigma_bundle, sigma_rules, stix_bundle
from ....services.syslog_export import build_syslog, send_syslog
from ....services import membership
from ..common import ApiError, qint, qstr, route, services


@route("GET", "/export/sigma", "Sigma rules generated from the shipped detections (format=json lists them with notes)", "Export")
def export_sigma(request: Request) -> Any:
    db = services(request).db
    exported, skipped = sigma_rules(db)
    if (qstr(request, "format", {"yaml", "json"}) or "yaml") == "json":
        return {"exported": [{"rule_id": e["rule_id"], "name": e["name"], "sigma": e["sigma"]} for e in exported],
                "not_exportable": skipped, "count": len(exported),
                "note": "Rules that need state across windows or captures are listed in not_exportable with the reason, rather than approximated."}
    body = sigma_bundle(db)
    db.audit("user", "export.sigma", "", {"rules": len(exported)})
    return PlainTextResponse(body, media_type="text/yaml; charset=utf-8", headers={"Content-Disposition": 'attachment; filename="netshield-sigma.yml"', "X-NetShield-Rules": str(len(exported))})


@route("GET", "/export/stix", "STIX 2.1 bundle of findings, incidents and indicators (deterministic ids)", "Export")
def export_stix(request: Request) -> JSONResponse:
    db = services(request).db
    cap = qint(request, "capture_id")
    proj = qint(request, "project_id")
    # No project named: the bundle covers the caller's own projects, never every project on the install.
    ids = None if (cap is not None or proj is not None) else membership.allowed_project_ids(db, request.state.user)
    bundle = stix_bundle(db, capture_id=cap, project_id=proj, project_ids=ids, limit=qint(request, "limit", 500, 1, 5000) or 500)
    db.audit("user", "export.stix", "", {"capture_id": cap, "project_id": proj, "objects": len(bundle["objects"])})
    return JSONResponse(bundle, headers={"Content-Disposition": 'attachment; filename="netshield-stix.json"', "X-NetShield-Objects": str(len(bundle["objects"]))})


@route("GET", "/export/syslog", "Findings and incidents as RFC 5424 syslog with CEF payloads (download, or send=1 to forward)", "Export")
def export_syslog(request: Request) -> PlainTextResponse:
    svc = services(request)
    cap, proj = qint(request, "capture_id"), qint(request, "project_id")
    ids = None if (cap is not None or proj is not None) else membership.allowed_project_ids(svc.db, request.state.user)
    lines, count = build_syslog(svc.db, capture_id=cap, project_id=proj, host=qstr(request, "host", maxlen=100) or "netshield",
                                project_ids=ids)
    if (qstr(request, "send", maxlen=5) or "") in ("1", "true", "yes"):
        target = qstr(request, "target", maxlen=200)
        if not target:
            raise ApiError(422, "validation_error", "send=1 needs a target of the form host:port")
        try:
            sent = send_syslog(target, lines)
        except ValueError as exc:
            raise ApiError(422, "validation_error", str(exc)) from None
        svc.db.audit("user", "export.syslog.send", target, {"messages": sent})
        return PlainTextResponse(f"sent {sent} message(s) to {target}\n", media_type="text/plain; charset=utf-8")
    svc.db.audit("user", "export.syslog", "", {"messages": count})
    return PlainTextResponse("".join(lines), media_type="text/plain; charset=utf-8",
                             headers={"Content-Disposition": 'attachment; filename="netshield-syslog.log"', "X-NetShield-Messages": str(count)})
