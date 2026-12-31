"""First-run setup: what is still unconfigured, and the one action that has no other endpoint.

This is deliberately thin. Every step of the wizard already has a home - the password change is
POST /auth/change-password, retention is PATCH /settings, a capture is POST /captures/upload - so the wizard reports their
state and points at them rather than growing a second settings API. The only thing it adds is the last step: analysing
a capture that ships with the product, so a fresh install can prove end to end that analysis works without the operator
first having to find a PCAP.
"""
from __future__ import annotations

import shutil
import tempfile
import time
from pathlib import Path
from typing import Any

from starlette.requests import Request

from ..common import ApiError, not_found, route, services
from ....collectors.pcap import sanitize_filename, store_upload
from ....processing.pcapio import CaptureFormatError

# the samples ship with the repository, one level above the backend package
SAMPLES = Path(__file__).resolve().parents[5] / "data" / "samples"
DEFAULT_SAMPLE = "01_normal_browsing.pcap"


def _steps(svc: Any) -> list[dict[str, Any]]:
    db = svc.db
    must_change = int(db.scalar("SELECT COUNT(*) FROM users WHERE role='admin' AND must_change=1") or 0)
    saved = db.scalar("SELECT 1 FROM settings WHERE key='app'") is not None
    analysed = int(db.scalar("SELECT COUNT(*) FROM capture_sessions WHERE status='analyzed'") or 0)
    s = svc.get_settings()
    return [
        {
            "key": "admin_password",
            "title": "Change the generated administrator password",
            "done": must_change == 0,
            "detail": (f"{must_change} administrator account(s) still use the generated password"
                       if must_change else "the administrator password has been changed"),
            "endpoint": "POST /api/v1/auth/change-password",
        },
        {
            "key": "retention",
            "title": "Choose how long data is kept",
            "done": saved,
            "detail": (f"retention_days={s['retention_days']} saved" if saved
                       else f"retention_days={s['retention_days']} is the default; nothing has been saved yet"),
            "endpoint": "PATCH /api/v1/settings",
        },
        {
            "key": "sample",
            "title": "Analyse a sample capture",
            "done": analysed > 0,
            "detail": (f"{analysed} analysed capture(s)" if analysed else "no analysed capture yet"),
            "endpoint": "POST /api/v1/setup/sample",
        },
    ]


@route("GET", "/setup", "First-run setup: which steps remain, and what a wizard cannot change", "System", role="admin")
def setup_state(request: Request) -> dict[str, Any]:
    svc = services(request)
    steps = _steps(svc)
    return {
        "complete": all(s["done"] for s in steps),
        "steps": steps,
        "data_dir": {
            "path": str(svc.settings.data_dir),
            # the honest part: this is an environment value, so a page cannot change it
            "changeable_here": False,
            "note": "the data directory is read from NETSHIELD_DATA_DIR at startup; to move it, stop NetShield, set the "
                    "variable in the environment file and start it again. This page will not pretend to change it.",
        },
        "samples": sorted(p.name for p in SAMPLES.glob("*.pcap"))[:50] if SAMPLES.is_dir() else [],
    }


@route("POST", "/setup/sample", "Analyse a bundled sample capture (the last step of first-run setup)", "System", status=202, role="admin")
def setup_sample(request: Request) -> dict[str, Any]:
    """Queue an analysis of a capture that ships with the product.

    Answers 202 with the job id, never 200-with-analysed: the work is queued, and the caller polls the job or the
    capture. That is the same honesty rule the cancel endpoint follows - report the state the work is in.
    """
    svc = services(request)
    name = sanitize_filename(request.query_params.get("name") or DEFAULT_SAMPLE)
    path = SAMPLES / name
    if not path.is_file():
        raise ApiError(404, "not_found",
                       f"no bundled sample named {name!r}; available: {sorted(p.name for p in SAMPLES.glob('*.pcap'))[:10]}"
                       if SAMPLES.is_dir() else f"no sample captures are installed at {SAMPLES}")
    db = svc.db
    pid = db.scalar("SELECT id FROM projects ORDER BY id LIMIT 1")
    if pid is None:
        raise not_found("project")
    tmp = Path(tempfile.mkdtemp(prefix="netshield-setup-")) / name
    try:
        shutil.copyfile(path, tmp)
        try:
            stored = store_upload(str(tmp), svc.settings.upload_dir, svc.settings.max_upload_bytes)
        except CaptureFormatError as exc:
            raise ApiError(422, "invalid_capture", f"the bundled sample is not a readable capture: {exc}") from None
        cid = db.execute(
            "INSERT INTO capture_sessions(project_id,source,name,file_path,file_size,sha256,status,created_at) VALUES (?,?,?,?,?,?,?,?)",
            (pid, "pcap", name, stored.path, stored.size, stored.sha256, "uploaded", time.time()),
        )
        db.audit("user", "setup.sample", f"capture:{cid}", {"name": name, "size": stored.size, "sha256": stored.sha256})
        job_id = svc.analysis.submit(cid)
    finally:
        shutil.rmtree(tmp.parent, ignore_errors=True)
    return {"capture_id": cid, "job_id": job_id, "status": "queued", "name": name,
            "note": "the analysis is queued, not finished: poll GET /api/v1/captures/{id} until its status is analyzed"}
