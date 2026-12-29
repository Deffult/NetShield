"""Metrics and the diagnostics bundle: what an operator scrapes, and what they attach to a bug report."""
from __future__ import annotations

import json
import os
import platform
import shutil
import sqlite3
import sys
import time
from pathlib import Path
from typing import Any

from starlette.requests import Request
from starlette.responses import PlainTextResponse

from ....core.observability import METRICS
from ..common import ApiError, qint, route, services

REDACT = ("password", "secret", "token", "key", "admin_password")


@route("GET", "/metrics", "Prometheus metrics (counters, request durations, job outcomes, queue depth)", "System", public=True)
def metrics(request: Request) -> PlainTextResponse:
    svc = services(request)
    if not svc.settings.metrics_public:
        # Not public by default: a scraper must send a token like any other client.
        from ..common import authorize  # local import to avoid a cycle at module load

        authorize(request, type("R", (), {"public": False, "role": "viewer", "method": "GET", "path": "/api/v1/metrics"})())
    db = svc.db
    try:
        from ....services import queue as job_queue

        depth = job_queue.depth(db)
        for state, n in depth.items():
            METRICS.gauge("netshield_analysis_queue_depth", float(n), {"state": state})
        METRICS.gauge("netshield_analysis_queue_oldest_waiting_seconds", job_queue.oldest_queued_seconds(db))
        METRICS.gauge("netshield_analysis_queue_failed", float(db.scalar("SELECT COUNT(*) FROM analysis_jobs WHERE status='failed'") or 0))
        for row in db.query("SELECT severity, COUNT(*) AS n FROM findings GROUP BY severity"):
            METRICS.gauge("netshield_findings", float(row["n"]), {"severity": row["severity"]})
        for row in db.query("SELECT status, COUNT(*) AS n FROM analysis_jobs GROUP BY status"):
            METRICS.gauge("netshield_analysis_jobs", float(row["n"]), {"status": row["status"]})
    except sqlite3.Error:
        pass
    return PlainTextResponse(METRICS.render(), media_type="text/plain; version=0.0.4; charset=utf-8")


@route("GET", "/system/diagnostics", "Diagnostics bundle for a bug report: versions, redacted settings, database health, queue state, disk usage (admin)", "System", role="admin")
def diagnostics(request: Request) -> dict[str, Any]:
    svc = services(request)
    db = svc.db
    s = svc.settings
    data_dir = Path(s.data_dir)

    def _redact(name: str, value: Any) -> Any:
        return "***redacted***" if any(word in name.lower() for word in REDACT) else value

    settings_dump = {k: _redact(k, (str(v) if isinstance(v, (Path, tuple)) else v)) for k, v in vars(s).items() if not k.startswith("_")}
    integrity = "unknown"
    try:
        integrity = str(db.scalar("PRAGMA integrity_check") or "unknown")
    except sqlite3.Error as exc:
        integrity = f"error: {exc}"
    counts = {}
    for table in ("projects", "capture_sessions", "findings", "incidents", "assets", "users", "audit_logs", "custom_rules", "tickets" if False else "ticket_links"):
        try:
            counts[table] = int(db.scalar(f"SELECT COUNT(*) FROM {table}") or 0)
        except sqlite3.Error:
            counts[table] = -1  # table absent in this schema version
    jobs = {}
    try:
        for row in db.query("SELECT status, COUNT(*) AS n FROM analysis_jobs GROUP BY status"):
            jobs[row["status"]] = int(row["n"])
        recent_failures = [dict(r) for r in db.query("SELECT id, capture_id, error, finished_at FROM analysis_jobs WHERE status='failed' ORDER BY id DESC LIMIT 5")]
    except sqlite3.Error:
        recent_failures = []
    db_path = None
    for candidate in ("netshield.db", "netshield.sqlite3"):
        if (data_dir / candidate).exists():
            db_path = data_dir / candidate
            break
    usage = {}
    try:
        total, used, free = shutil.disk_usage(str(data_dir))
        usage = {"total_bytes": total, "used_bytes": used, "free_bytes": free, "data_dir_bytes": sum(p.stat().st_size for p in data_dir.rglob("*") if p.is_file())}
    except OSError:
        pass
    uploads = data_dir / "uploads"
    return {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "request_id": getattr(request.state, "request_id", ""),
        "versions": {"netshield": svc.version() if hasattr(svc, "version") else "unknown", "python": sys.version.split()[0], "platform": platform.platform()},
        "settings": settings_dump,
        "database": {"path": str(db_path) if db_path else None, "integrity_check": integrity, "counts": counts,
                     "size_bytes": db_path.stat().st_size if db_path and db_path.exists() else None},
        "jobs": {"by_status": jobs, "recent_failures": recent_failures},
        "storage": {"capture_files": len(list(uploads.glob("*"))) if uploads.exists() else 0, **usage},
        "audit_tail": [dict(r) for r in db.query("SELECT ts, actor, action, target FROM audit_logs ORDER BY id DESC LIMIT 20")],
        "notes": [
            "Secrets are redacted by name (password, secret, token, key) and no environment values are included.",
            "The database path is reported so the operator knows which file to back up; its contents are not.",
            "Attach this to a bug report together with the request id of the failing call.",
        ],
    }
