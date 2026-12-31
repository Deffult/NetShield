"""Regression harness: prove that a rule change did not silently change what an old capture produces.

An analyst saves a baseline for a capture (the finding set the rules produce today). After changing a rule, a
threshold or a custom NSL rule, they compare: the harness re-runs the same capture through the same pipeline and
reports exactly what appeared, what disappeared, and what changed risk band.

Deliberate limits:
* **Same capture, same rules, same database state.** The replay uses the capture file on disk plus today's rule
  configuration, indicators and baselines. Changing an indicator list will legitimately change the result, and the
  diff says which rule moved rather than why.
* **One capture at a time.** A baseline is per capture; there is no project-wide gate.
* **Replay is not free.** Each comparison re-parses the capture (a few seconds for the sample captures); the row
  records how long it took so nobody assumes it is instant.
"""
from __future__ import annotations

import json
import time
from typing import Any

from ..detection.engine import run_detection
from .analysis import load_enabled_rules, load_inventory, load_persisted, load_profiles, load_rule_config
from .pipeline import process_capture

WINDOW_SECONDS = 10


class RegressionError(RuntimeError):
    pass


def ensure_schema(db: Any) -> None:
    db.execute("""CREATE TABLE IF NOT EXISTS rule_baselines (
        id INTEGER PRIMARY KEY AUTOINCREMENT, capture_id INTEGER NOT NULL, label TEXT NOT NULL,
        findings INTEGER NOT NULL, fingerprint TEXT NOT NULL, data TEXT NOT NULL,
        created_by TEXT NOT NULL DEFAULT '', created_at REAL NOT NULL)""")


def fingerprint(findings: list[Any]) -> list[str]:
    """Stable per-finding identity: rule, entity and title. Risk band is kept separately so a score change is visible."""
    return sorted(f"{f.rule_id}|{f.entity}|{f.title}" for f in findings)


def _replay(db: Any, settings: Any, capture_id: int) -> tuple[list[Any], dict[str, Any], float]:
    cap = db.one("SELECT * FROM capture_sessions WHERE id=?", (capture_id,))
    if cap is None:
        raise RegressionError(f"capture {capture_id} does not exist")
    if not cap["file_path"]:
        raise RegressionError(f"capture {capture_id} has no stored file to replay")
    t0 = time.perf_counter()
    res = process_capture(cap["file_path"], settings, source=cap["source"], iface=cap["interface"] or "", window_seconds=WINDOW_SECONDS)
    ctx = res.ctx
    ctx.persisted = load_persisted(db, cap["project_id"], exclude_capture=capture_id)
    ctx.profiles = load_profiles(db, cap["project_id"])
    ctx.tls_history = load_inventory(db, cap["project_id"], exclude_capture=capture_id)
    ctx.set_iocs([dict(r) for r in db.query("SELECT kind, value, CASE WHEN feed != '' THEN '[' || feed || '] ' || note ELSE note END AS note FROM iocs WHERE expires_at IS NULL OR expires_at > ?", (time.time(),))])
    det = run_detection(ctx, load_rule_config(db), load_enabled_rules(db))
    return det.findings, {"packets": ctx.packets, "flows": len(ctx.flows), "rule_errors": det.rule_errors}, time.perf_counter() - t0


def _shape(findings: list[Any]) -> dict[str, Any]:
    return {"findings": len(findings), "fingerprint": fingerprint(findings),
            "bands": {f"{f.rule_id}|{f.entity}|{f.title}": f.severity for f in findings},
            "rules": sorted({f.rule_id for f in findings})}


def snapshot(db: Any, settings: Any, capture_id: int, label: str, actor: str = "") -> dict[str, Any]:
    ensure_schema(db)
    findings, stats, took = _replay(db, settings, capture_id)
    shape = _shape(findings)
    bid = db.execute("INSERT INTO rule_baselines(capture_id,label,findings,fingerprint,data,created_by,created_at) VALUES (?,?,?,?,?,?,?)",
                     (capture_id, label[:80], shape["findings"], json.dumps(shape["fingerprint"]), json.dumps(shape), actor, time.time()))
    db.audit(actor or "user", "regression.snapshot", f"capture:{capture_id}", {"baseline": bid, "findings": shape["findings"], "seconds": round(took, 2)})
    return {"id": bid, "capture_id": capture_id, "label": label, "findings": shape["findings"], "rules": shape["rules"],
            "seconds": round(took, 2), "stats": stats}


def compare(db: Any, settings: Any, baseline_id: int) -> dict[str, Any]:
    ensure_schema(db)
    row = db.one("SELECT * FROM rule_baselines WHERE id=?", (baseline_id,))
    if row is None:
        raise RegressionError(f"baseline {baseline_id} does not exist")
    before = json.loads(row["data"])
    findings, stats, took = _replay(db, settings, row["capture_id"])
    after = _shape(findings)
    b, a = set(before["fingerprint"]), set(after["fingerprint"])
    added = sorted(a - b)
    removed = sorted(b - a)
    band_changed = sorted(k for k in (set(before["bands"]) & set(after["bands"])) if before["bands"][k] != after["bands"][k])
    unchanged = not (added or removed or band_changed)
    return {
        "baseline_id": baseline_id, "capture_id": row["capture_id"], "label": row["label"],
        "created_at": row["created_at"], "compared_at": time.time(), "seconds": round(took, 2),
        "before": {"findings": before["findings"], "rules": before["rules"]},
        "after": {"findings": after["findings"], "rules": after["rules"], "stats": stats},
        "added": added, "removed": removed, "severity_changed": band_changed, "unchanged": unchanged,
        "verdict": "no change: every finding the baseline recorded is produced again, and nothing new appeared"
                   if unchanged else f"{len(added)} new, {len(removed)} gone, {len(band_changed)} changed severity",
    }


def list_baselines(db: Any, capture_id: int | None = None, limit: int = 50,
                   project_ids: list[int] | None = None) -> list[dict[str, Any]]:
    """Baselines for one capture, for a set of projects (the caller's memberships), or all of them (``None``)."""
    ensure_schema(db)
    if capture_id:
        where, params = "WHERE capture_id=?", [capture_id]
    elif project_ids is not None:
        conds = f"capture_id IN (SELECT id FROM capture_sessions WHERE project_id IN ({','.join('?' * len(project_ids))}))" \
            if project_ids else "1=0"
        where, params = f"WHERE {conds}", list(project_ids)
    else:
        where, params = "", []
    rows = db.query(f"SELECT id,capture_id,label,findings,created_by,created_at FROM rule_baselines {where} ORDER BY id DESC LIMIT ?", [*params, limit])
    return [dict(r) for r in rows]
