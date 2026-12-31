"""Import alerts from Suricata (eve.json) and Zeek (notice.log / intel.log) for a capture, so they are scored and correlated with NetShield's own findings."""
from __future__ import annotations

import json
import time
from typing import Any

from pydantic import BaseModel, Field
from starlette.requests import Request

from ....collectors.external_alerts import parse
from ....core.security import CURRENT_ACTOR
from ..common import ApiError, not_found, require_object_project, route, services

TIME_SLACK = 300.0  # seconds either side of the capture window an alert may fall in (clock skew between tools)


class ExternalBody(BaseModel):
    text: str = Field(min_length=1, max_length=12_000_000)
    source: str = Field(default="auto", pattern="^(auto|suricata|zeek)$")


def _capture(db: Any, cid: int) -> Any:
    row = db.one("SELECT id, first_ts, last_ts, status, source FROM capture_sessions WHERE id=?", (cid,))
    if row is None:
        raise not_found("capture")
    return row


@route("POST", "/captures/{id:int}/external-alerts", "Import Suricata eve.json or Zeek notice/intel log alerts for a capture, then re-analyze it (analyst)", "Detection", body=ExternalBody, status=201)
def import_external(request: Request, body: ExternalBody) -> dict[str, Any]:
    svc = services(request)
    db = svc.db
    cid = int(request.path_params["id"])
    cap = _capture(db, cid)
    own = db.one("SELECT project_id FROM capture_sessions WHERE id=?", (cid,))
    require_object_project(request, own["project_id"] if own else None)
    if cap["first_ts"] is None or cap["last_ts"] is None:
        raise ApiError(409, "capture_not_analyzed", "analyze the capture first: its time range is needed to check that the alerts belong to it")
    res = parse(body.text, body.source)
    if not res.source:
        raise ApiError(422, "unrecognized_format", res.examples[0] if res.examples else "unrecognized alert file")
    lo, hi = cap["first_ts"] - TIME_SLACK, cap["last_ts"] + TIME_SLACK
    inside = [a for a in res.alerts if lo <= a["ts"] <= hi]
    outside = len(res.alerts) - len(inside)
    if not inside:
        raise ApiError(422, "no_alerts_in_capture_window", f"{len(res.alerts)} alert(s) parsed but none fall within the capture's time range (+/- {int(TIME_SLACK)} s); "
                       "check that the files come from the same traffic and that the clocks agree")
    actor = CURRENT_ACTOR.get() or ""
    now = time.time()
    with db.transaction() as c:
        c.execute("DELETE FROM external_alerts WHERE capture_id=? AND source=?", (cid, res.source))  # an import replaces the previous one from the same tool
        c.executemany(
            "INSERT INTO external_alerts(capture_id,source,ts,src_ip,dst_ip,dst_port,proto,signature,sid,severity,category,mitre,imported_by,imported_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
            [(cid, a["source"], a["ts"], a["src_ip"], a["dst_ip"], a["dst_port"], a["proto"], a["signature"], a["sid"], a["severity"], a["category"],
              json.dumps(a["mitre"]), actor, now) for a in inside])
    db.audit("user", "external_alerts.import", f"capture:{cid}", {"source": res.source, "accepted": len(inside), "outside_window": outside, "invalid_lines": res.invalid_lines})
    job_id = svc.analysis.submit(cid)
    return {"capture_id": cid, "source": res.source, "accepted": len(inside), "rejected_outside_capture_window": outside, "invalid_lines": res.invalid_lines,
            "ignored_non_alert_events": res.ignored_events, "truncated": res.truncated, "problems": res.examples, "job_id": job_id}


@route("GET", "/captures/{id:int}/external-alerts", "Summary of imported external alerts for a capture", "Detection")
def list_external(request: Request) -> dict[str, Any]:
    db = services(request).db
    cid = int(request.path_params["id"])
    _capture(db, cid)
    cap = db.one("SELECT project_id FROM capture_sessions WHERE id=?", (cid,))
    require_object_project(request, cap["project_id"] if cap else None)
    rows = db.query("SELECT source, COUNT(*) n, MIN(ts) first_ts, MAX(ts) last_ts, MAX(imported_at) imported_at, MAX(imported_by) imported_by FROM external_alerts WHERE capture_id=? GROUP BY source", (cid,))
    top = db.query("SELECT source, signature, sid, COUNT(*) n FROM external_alerts WHERE capture_id=? GROUP BY source, signature, sid ORDER BY n DESC LIMIT 20", (cid,))
    return {"capture_id": cid, "sources": [dict(r) for r in rows], "top_signatures": [dict(r) for r in top]}


@route("DELETE", "/captures/{id:int}/external-alerts", "Remove imported external alerts for a capture (admin); optional ?source=suricata|zeek. Re-analyzes the capture.", "Detection", role="admin")
def delete_external(request: Request) -> dict[str, Any]:
    svc = services(request)
    cid = int(request.path_params["id"])
    _capture(svc.db, cid)
    src = request.query_params.get("source")
    if src not in (None, "suricata", "zeek"):
        raise ApiError(422, "validation_error", "source must be suricata or zeek")
    if src:
        svc.db.execute("DELETE FROM external_alerts WHERE capture_id=? AND source=?", (cid, src))
    else:
        svc.db.execute("DELETE FROM external_alerts WHERE capture_id=?", (cid,))
    svc.db.audit("user", "external_alerts.delete", f"capture:{cid}", {"source": src or "all"})
    return {"capture_id": cid, "job_id": svc.analysis.submit(cid)}
