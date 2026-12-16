"""Evidence expansion helpers for the investigation views."""
from __future__ import annotations

from typing import Any

from ..database.db import Database, loads
from ..detection.mitre import techniques_for


def flow_row(r: Any) -> dict[str, Any]:
    d = dict(r)
    d["duration"] = round(d["last_seen"] - d["first_seen"], 6)
    d["packets"] = d["packets_fwd"] + d["packets_rev"]
    d["bytes"] = d["bytes_fwd"] + d["bytes_rev"]
    return d


def finding_row(r: Any) -> dict[str, Any]:
    d = dict(r)
    d["dst_ips"] = loads(d["dst_ips"], [])
    d["evidence"] = loads(d["evidence"], {})
    d["score_breakdown"] = loads(d["score_breakdown"], {})
    d["mitre"] = techniques_for(d["rule_id"], d["evidence"])
    return d


def incident_evidence(db: Database, incident_id: int) -> dict[str, Any]:
    rows = db.query("SELECT kind, ref_id, note FROM incident_evidence WHERE incident_id=? ORDER BY id", (incident_id,))
    fids = [r["ref_id"] for r in rows if r["kind"] == "finding"]
    flids = [r["ref_id"] for r in rows if r["kind"] == "flow"]
    findings = []
    if fids:
        q = ",".join("?" * len(fids))
        findings = [finding_row(r) for r in db.query(f"SELECT * FROM findings WHERE id IN ({q}) ORDER BY first_seen", fids)]
    flows = []
    if flids:
        q = ",".join("?" * len(flids))
        flows = [flow_row(r) for r in db.query(f"SELECT * FROM flows WHERE id IN ({q}) ORDER BY first_seen", flids)]
    return {"findings": findings, "flows": flows}
