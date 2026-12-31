"""Syslog ingest: the listener's status, who may turn it on, and reading back what it stored."""
from __future__ import annotations

import time
from typing import Any

from pydantic import BaseModel, Field
from starlette.requests import Request

from ..common import ApiError, not_found, qint, require_object_project, route, services

TIME_SLACK = 300.0  # seconds either side of the capture window an event may claim, for clock skew between hosts
MAX_IMPORTED = 5000  # one import is bounded: a busy listener must not turn one request into a million rows
SYSLOG_SEVERITY = {0: 1, 1: 1, 2: 1, 3: 1, 4: 2, 5: 3, 6: 3, 7: 3}  # syslog severity -> alert severity (1 is highest)


class IngestIn(BaseModel):
    enabled: bool | None = None
    bind_host: str | None = Field(default=None, max_length=120)
    port: int | None = Field(default=None, ge=0, le=65535)
    max_message_bytes: int | None = Field(default=None, ge=64, le=65535)
    queue_max: int | None = Field(default=None, ge=1, le=1_000_000)
    keep_days: int | None = Field(default=None, ge=0, le=3650)
    store_refused: bool | None = None


@route("GET", "/syslog/ingest", "The syslog listener: whether it is on, where it is bound, and what it has refused", "Captures")
def ingest_status(request: Request) -> dict[str, Any]:
    return services(request).syslog.status()


@route("PATCH", "/syslog/ingest", "Turn the syslog listener on or off, and set where it binds (admin)", "Captures", IngestIn, role="admin")
def configure_ingest(request: Request, body: IngestIn) -> dict[str, Any]:
    """Off by default; enabling it opens an unauthenticated UDP port, so the change is recorded with both states."""
    svc = services(request)
    before = svc.syslog.status()
    cfg = dict(svc.syslog.config)
    for k, v in body.model_dump(exclude_none=True).items():
        cfg[k] = v
    if cfg.get("bind_host") in (None, ""):
        raise ApiError(422, "invalid_bind", "bind_host must be set explicitly; loopback is the default, 0.0.0.0 is not")
    out = svc.syslog.configure(cfg)
    saved = svc.get_settings()
    saved["syslog_ingest"] = {k: svc.syslog.config[k] for k in ("enabled", "bind_host", "port", "max_message_bytes",
                                                               "queue_max", "keep_days", "store_refused")}
    svc.save_settings(saved)
    svc.db.audit(request.state.user.username, "syslog.configure", "syslog",
                 {"state": out["state"], "enabled": out["enabled"], "bind": out["bind"], "error": out["error"],
                  "store_refused": svc.syslog.config["store_refused"]},
                 before={"enabled": before["enabled"], "bind": before["bind"], "state": before["state"]})
    if out["state"] == "error":
        raise ApiError(409, "listener_error", f"the listener could not start: {out['error']}")
    return out


@route("GET", "/syslog/events", "Read stored syslog events, newest first, with filters (viewer)", "Captures")
def list_events(request: Request) -> dict[str, Any]:
    """Paged by id: no unbounded list, and a reader can walk back without an offset drifting under them."""
    svc = services(request)
    db = svc.db
    limit = qint(request, "limit", 100, lo=1, hi=500) or 100
    before_id = qint(request, "before_id", None, lo=1)
    host = (request.query_params.get("host") or "").strip()[:255]
    severity = qint(request, "severity", None, lo=0, hi=7)
    include_refused = request.query_params.get("include_refused") in ("1", "true", "yes")

    where: list[str] = ["1=1"]
    args: list[Any] = []
    if not include_refused:
        where.append("rfc != 'refused'")
    if before_id is not None:
        where.append("id < ?")
        args.append(before_id)
    if host:
        where.append("host = ?")
        args.append(host)
    if severity is not None:
        where.append("severity = ?")
        args.append(severity)
    for name, op in (("since", ">="), ("until", "<=")):
        raw = request.query_params.get(name)
        if raw:
            try:
                args.append(float(raw))
            except ValueError:
                raise ApiError(422, "validation_error", f"{name} must be a unix timestamp") from None
            where.append(f"received_at {op} ?")
    clause = " AND ".join(where)
    rows = db.query(f"SELECT * FROM syslog_events WHERE {clause} ORDER BY id DESC LIMIT ?", (*args, limit + 1))
    items = [dict(r) for r in rows]
    more = len(items) > limit
    items = items[:limit]
    total = int(db.scalar(f"SELECT COUNT(*) FROM syslog_events WHERE {clause}", tuple(args)) or 0)
    return {"events": items, "count": len(items), "total": total, "more": more,
            "next_before_id": items[-1]["id"] if more and items else None,
            "filters": {"host": host or None, "severity": severity, "include_refused": include_refused}}


@route("DELETE", "/syslog/events", "Delete stored syslog events older than a number of days, or all of them (admin)", "Captures", status=200, role="admin")
def delete_events(request: Request) -> dict[str, Any]:
    svc = services(request)
    raw = request.query_params.get("older_than_days")
    if raw is None or raw == "":
        raise ApiError(422, "validation_error",
                       "older_than_days is required: a delete with no bound would empty the table by accident")
    try:
        days = int(raw)
    except ValueError:
        raise ApiError(422, "validation_error", "older_than_days must be an integer") from None
    if days < 0:
        raise ApiError(422, "validation_error", "older_than_days must be zero or more (zero deletes everything)")
    if days == 0:
        removed = int(svc.db.scalar("SELECT COUNT(*) FROM syslog_events") or 0)
        svc.db.execute("DELETE FROM syslog_events")
    else:
        cutoff = time.time() - days * 86400
        cur = svc.db.query("DELETE FROM syslog_events WHERE received_at < ? RETURNING id", (cutoff,))
        removed = len(list(cur)) if cur is not None else 0
    svc.db.audit(request.state.user.username, "syslog.delete", "syslog", {"older_than_days": days, "removed": removed})
    return {"removed": removed, "older_than_days": days}


def _capture(db: Any, cid: int) -> Any:
    row = db.one("SELECT id, first_ts, last_ts, status FROM capture_sessions WHERE id=?", (cid,))
    if row is None:
        raise not_found("capture")
    return row


@route("POST", "/captures/{id:int}/syslog-alerts", "Import the stored syslog events that fall in this capture's window as alerts, then re-analyze it (analyst)", "Detection", status=201)
def import_syslog(request: Request) -> dict[str, Any]:
    """The bridge between the listener and scoring: without it the listener stores events nothing looks at.

    The event's own timestamp is what is matched against the capture, not its arrival time: a capture analysed offline
    carries the clock of the traffic, and a message sent today can legitimately describe an event from last week.
    """
    svc = services(request)
    db = svc.db
    cid = int(request.path_params["id"])
    cap = _capture(db, cid)
    own = db.one("SELECT project_id FROM capture_sessions WHERE id=?", (cid,))
    require_object_project(request, own["project_id"] if own else None)
    if cap["first_ts"] is None or cap["last_ts"] is None:
        raise ApiError(409, "capture_not_analyzed",
                       "analyze the capture first: its time range is needed to check that the events belong to it")
    lo, hi = float(cap["first_ts"]) - TIME_SLACK, float(cap["last_ts"]) + TIME_SLACK
    stored = int(db.scalar("SELECT COUNT(*) FROM syslog_events WHERE rfc != 'refused'") or 0)
    refused = int(db.scalar("SELECT COUNT(*) FROM syslog_events WHERE rfc = 'refused'") or 0)
    if not stored:
        raise ApiError(422, "no_syslog_events",
                       "the listener has stored no syslog events; enable it at PATCH /api/v1/syslog/ingest and let it run"
                       + (f" ({refused} refused message(s) are stored, and a refused message is not an event)" if refused else ""))
    rows = list(db.query("SELECT id, ts, peer, app, msgid, severity, message FROM syslog_events "
                         "WHERE rfc != 'refused' AND ts BETWEEN ? AND ? ORDER BY ts LIMIT ?", (lo, hi, MAX_IMPORTED + 1)))
    truncated = len(rows) > MAX_IMPORTED
    rows = rows[:MAX_IMPORTED]
    if not rows:
        raise ApiError(422, "no_syslog_events_in_capture_window",
                       f"{stored} syslog event(s) are stored but none claims a time inside this capture's window "
                       f"(+/- {int(TIME_SLACK)} s); check that the sending hosts' clocks agree with the capture")
    alerts, skipped = [], 0
    for r in rows:
        peer = str(r["peer"] or "")
        if not peer:
            skipped += 1  # an event with no source address cannot be attributed to a host, so it is not turned into one
            continue
        message = str(r["message"] or "")
        signature = f"{r['app'] or 'syslog'}: {message[:120]}" if message else f"{r['app'] or 'syslog'}: {r['msgid'] or '(no message)'}"
        alerts.append((cid, "syslog", float(r["ts"]), peer, "", None, "", signature, "", 
                       SYSLOG_SEVERITY.get(int(r["severity"]), 3), "Syslog", "[]", request.state.user.username, time.time()))
    if not alerts:
        raise ApiError(422, "no_usable_syslog_events",
                       f"{len(rows)} event(s) fall in the window but none carries a source address, so none can be attributed")
    with db.transaction() as c:
        # an import replaces the previous one from the same source, the same rule the Suricata and Zeek imports follow
        c.execute("DELETE FROM external_alerts WHERE capture_id=? AND source='syslog'", (cid,))
        c.executemany("INSERT INTO external_alerts(capture_id,source,ts,src_ip,dst_ip,dst_port,proto,signature,sid,severity,"
                      "category,mitre,imported_by,imported_at) VALUES (?,?,?,?,?,?,?,?,?,?,?,?,?,?)", alerts)
    db.audit(request.state.user.username, "syslog.alerts_import", f"capture:{cid}",
             {"accepted": len(alerts), "skipped_no_source": skipped, "truncated": truncated, "window": [lo, hi]})
    job_id = svc.analysis.submit(cid)
    return {"capture_id": cid, "source": "syslog", "accepted": len(alerts), "skipped_no_source": skipped,
            "truncated": truncated, "stored_events": stored, "window": {"from": lo, "to": hi}, "job_id": job_id}
