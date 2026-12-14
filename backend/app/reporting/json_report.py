"""JSON investigation report assembled only from stored analysis data."""
from __future__ import annotations

import time
from typing import Any

from ..core.config import VERSION
from ..database.db import Database, loads
from ..investigation.evidence import finding_row, flow_row, incident_evidence


def build_report(db: Database, capture_id: int | None = None, incident_id: int | None = None) -> dict[str, Any]:
    if incident_id is not None:
        inc = db.one("SELECT * FROM incidents WHERE id=?", (incident_id,))
        if inc is None:
            raise LookupError("incident not found")
        capture_id = inc["capture_id"]
        incidents = [inc]
    else:
        incidents = db.query("SELECT * FROM incidents WHERE capture_id=? ORDER BY risk_score DESC", (capture_id,))
    cap = db.one("SELECT * FROM capture_sessions WHERE id=?", (capture_id,))
    if cap is None:
        raise LookupError("capture not found")
    out_incidents = []
    for i in incidents:
        d = dict(i)
        for k in ("score_breakdown", "src_ips", "dst_ips", "recommendations", "timeline"):
            d[k] = loads(d[k], [] if k != "score_breakdown" else {})
        d["evidence"] = incident_evidence(db, i["id"])
        d["notes"] = [dict(n) for n in db.query("SELECT author, body, created_at FROM investigation_notes WHERE incident_id=? ORDER BY id", (i["id"],))]
        d["status_history"] = [{"ts": r["ts"], "detail": loads(r["detail"], {})} for r in db.query("SELECT ts, detail FROM audit_logs WHERE action='incident.update' AND target=? ORDER BY id", (f"incident:{i['id']}",))]
        out_incidents.append(d)
    c = dict(cap)
    c["stats"], c["parse_warnings"] = loads(c["stats"], {}), loads(c["parse_warnings"], {})
    findings = [] if incident_id is not None else [finding_row(r) for r in db.query("SELECT * FROM findings WHERE capture_id=? ORDER BY first_seen", (capture_id,))]
    top = [flow_row(r) for r in db.query("SELECT * FROM flows WHERE capture_id=? ORDER BY bytes_fwd+bytes_rev DESC LIMIT 20", (capture_id,))]
    return {
        "report_version": 1, "generated_at": time.time(), "generator": f"NetShield {VERSION}",
        "disclaimer": "Findings are heuristic indicators, not confirmed attacks. Risk and confidence are heuristic 0-100 scores, not calibrated probabilities.",
        "capture": c, "incidents": out_incidents, "findings": findings, "top_flows_by_bytes": top,
        "devices": [dict(r) for r in db.query("SELECT ip, mac, scope, first_seen, last_seen, packets_out, packets_in, bytes_out, bytes_in FROM devices WHERE capture_id=? ORDER BY bytes_out+bytes_in DESC LIMIT 200", (capture_id,))],
    }
