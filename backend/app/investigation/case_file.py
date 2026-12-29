"""Case view: one incident told as a single narrative in time order.

An incident already has a timeline of its findings. A case is the analyst's version: it merges, in one
ordered stream, the detections, the supporting flows, the analyst's own notes, the status changes, and the
context that explains *who* is involved - the owner of the asset, its criticality, its first/last seen, any
behaviour drift or TLS fingerprint change recorded for it in the same window, and any related external
detector alert. It also exports as Markdown so it can be pasted into a ticket or a report.

Nothing here is generated text: every line is a stored fact with its source named.
"""
from __future__ import annotations

import time
from typing import Any

from ..database.db import Database, loads

EVENT_ORDER = {"detection_start": 0, "alert": 1, "flow": 2, "note": 3, "status": 4, "detection_end": 5, "context": 6}


class CaseError(ValueError):
    pass


def _finding_events(db: Database, incident_id: int) -> list[dict[str, Any]]:
    rows = db.query("SELECT * FROM findings WHERE incident_id=? ORDER BY first_seen, id", (incident_id,))
    events: list[dict[str, Any]] = []
    for f in rows:
        ev = loads(f["evidence"], {})
        inds = ev.get("indicators", [])
        met = [i["name"] for i in inds if i.get("met")]
        events.append({
            "ts": f["first_seen"], "kind": "detection_start", "title": f"{f['rule_id']} · {f['title']}",
            "detail": f["summary"], "source": f"finding #{f['id']}", "ref": {"finding_id": f["id"], "rule_id": f["rule_id"]},
            "severity": f["severity"], "risk": f["risk_score"], "confidence": f["confidence_score"], "indicators_met": met[:8],
            "flow_ids": (ev.get("flow_ids") or [])[:12],
        })
        if f["last_seen"] and f["last_seen"] > f["first_seen"]:
            events.append({"ts": f["last_seen"], "kind": "detection_end", "title": f"{f['rule_id']} last observed",
                           "detail": "", "source": f"finding #{f['id']}", "ref": {"finding_id": f["id"], "rule_id": f["rule_id"]}})
    return events


def _flow_events(db: Database, flow_ids: list[int]) -> list[dict[str, Any]]:
    if not flow_ids:
        return []
    marks = ",".join("?" * len(flow_ids))
    rows = db.query(f"SELECT * FROM flows WHERE id IN ({marks})", flow_ids)
    out = []
    for f in rows:
        out.append({
            "ts": f["first_seen"], "kind": "flow", "source": f"flow #{f['id']}",
            "title": f"{f['proto']} {f['src_ip']}:{f['src_port'] or ''} -> {f['dst_ip']}:{f['dst_port'] or ''}",
            "detail": f"{f['app_proto'] or f['proto']} session, state {f['state']}, {f['packets_fwd'] + f['packets_rev']} packets, "
                      f"{(f['bytes_fwd'] + f['bytes_rev']) / 1024:.1f} kB",
            "ref": {"flow_id": f["id"]},
        })
    return out


def _note_events(db: Database, incident_id: int) -> list[dict[str, Any]]:
    return [{"ts": n["created_at"], "kind": "note", "title": f"Analyst note by {n['author']}", "detail": n["body"], "source": f"note #{n['id']}",
             "ref": {"note_id": n["id"]}} for n in db.query("SELECT * FROM investigation_notes WHERE incident_id=? ORDER BY created_at", (incident_id,))]


def _status_events(db: Database, incident_id: int) -> list[dict[str, Any]]:
    rows = db.query("SELECT ts, actor, detail FROM audit_logs WHERE action='incident.update' AND target=? ORDER BY ts", (f"incident:{incident_id}",))
    out = []
    for r in rows:
        d = loads(r["detail"], {})
        if "status" not in d:
            continue
        out.append({"ts": r["ts"], "kind": "status", "title": f"Status changed to {d['status']}",
                    "detail": f"from {d.get('from', '?')} by {r['actor']}", "source": "audit log", "ref": {}})
    return out


def _context_events(db: Database, incident: Any, src_ips: list[str], first: float, last: float) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for ip in src_ips[:5]:
        a = db.one("SELECT owner, criticality, first_seen, last_seen FROM assets WHERE project_id=? AND ip=?", (incident["project_id"], ip))
        if a is not None:
            out.append({"ts": first, "kind": "context", "title": f"Asset {ip}",
                        "detail": f"owner: {a['owner'] or 'unowned'}; criticality: {a['criticality'] or 'unset'}; "
                                  f"seen from {time.strftime('%Y-%m-%d %H:%M:%SZ', time.gmtime(a['first_seen'] or 0))} "
                                  f"to {time.strftime('%Y-%m-%d %H:%M:%SZ', time.gmtime(a['last_seen'] or 0))}",
                        "source": "asset inventory", "ref": {"asset": ip}})
    for d in db.query("SELECT device_ip, feature, observed_value, first_seen FROM device_drift WHERE capture_id=? AND first_seen BETWEEN ? AND ? ORDER BY first_seen",
                      (incident["capture_id"], first - 300, last + 300)):
        out.append({"ts": d["first_seen"], "kind": "context", "title": f"Behaviour drift on {d['device_ip']}: {d['feature']}",
                    "detail": f"new values: {d['observed_value']}", "source": "behaviour profile", "ref": {"device": d["device_ip"]}})
    for c in db.query("SELECT device_ip, server, old_ja3, new_ja3, observed_at FROM tls_changes WHERE capture_id=? AND observed_at BETWEEN ? AND ? ORDER BY observed_at",
                      (incident["capture_id"], first - 300, last + 300)):
        out.append({"ts": c["observed_at"], "kind": "context", "title": f"TLS fingerprint change on {c['device_ip']} -> {c['server']}",
                    "detail": f"{c['old_ja3'][:16]}… -> {c['new_ja3'][:16]}…", "source": "TLS inventory", "ref": {}})
    for a in db.query("SELECT id, source, signature, ts, src_ip, dst_ip FROM external_alerts WHERE capture_id=? AND ts BETWEEN ? AND ? ORDER BY ts",
                      (incident["capture_id"], first - 300, last + 300)):
        out.append({"ts": a["ts"], "kind": "alert", "title": f"{a['source']}: {a['signature']}",
                    "detail": f"{a['src_ip']} -> {a['dst_ip']}", "source": f"external alert #{a['id']}", "ref": {"external_alert_id": a["id"]}})
    return out


def _merged_events(db: Database, member_id: int) -> list[dict[str, Any]]:
    """A merged member's findings and notes, marked with the incident they belong to.

    A merge is a link, so a member's findings are still the member's. The case view shows them anyway - a merged incident
    must not look emptier than it is - and says which incident each one came from.
    """
    out: list[dict[str, Any]] = []
    for f in db.query("SELECT * FROM findings WHERE incident_id=? ORDER BY first_seen, id", (member_id,)):
        ev = loads(f["evidence"], {})
        met = [i["name"] for i in ev.get("indicators", []) if i.get("met")]
        out.append({"ts": f["first_seen"], "kind": "detection_start", "title": f"{f['rule_id']} · {f['title']}",
                    "detail": f["summary"], "source": f"finding #{f['id']} (incident #{member_id}, merged)",
                    "ref": {"finding_id": f["id"], "rule_id": f["rule_id"], "merged_from": member_id},
                    "severity": f["severity"], "risk": f["risk_score"], "confidence": f["confidence_score"],
                    "indicators_met": met[:8], "merged_from": member_id})
    for n in db.query("SELECT * FROM investigation_notes WHERE incident_id=? ORDER BY created_at", (member_id,)):
        out.append({"ts": n["created_at"], "kind": "note", "title": f"Analyst note by {n['author']}",
                    "detail": n["body"], "source": f"note #{n['id']} (incident #{member_id}, merged)",
                    "ref": {"note_id": n["id"], "merged_from": member_id}, "merged_from": member_id})
    return out


def build_case(db: Database, incident_id: int) -> dict[str, Any]:
    inc = db.one("SELECT * FROM incidents WHERE id=?", (incident_id,))
    if inc is None:
        raise CaseError(f"incident #{incident_id} does not exist")
    src_ips = loads(inc["src_ips"], [])
    first, last = inc["first_seen"], inc["last_seen"]
    events = _finding_events(db, incident_id)
    flow_ids: list[int] = []
    for e in events:
        for fid in e.get("flow_ids", [])[:3]:
            if fid not in flow_ids:
                flow_ids.append(fid)
    events += _flow_events(db, flow_ids[:24])
    events += _note_events(db, incident_id)
    events += _status_events(db, incident_id)
    events += _context_events(db, inc, src_ips, first, last)
    # merged members are part of this case, attributed: a merge is a link, and the link has to be visible here
    members = [dict(r) for r in db.query(
        "SELECT m.member_id AS id, i.title, i.severity, i.status, i.first_seen, i.last_seen, m.merged_at FROM incident_merges m "
        "JOIN incidents i ON i.id = m.member_id WHERE m.primary_id=? AND m.undone_at IS NULL ORDER BY m.merged_at LIMIT 50",
        (incident_id,))]
    merged_findings: list[dict[str, Any]] = []
    for m in members:
        events += _merged_events(db, int(m["id"]))
        m["findings"] = [{"id": f["id"], "rule_id": f["rule_id"], "title": f["title"], "severity": f["severity"],
                          "risk_score": f["risk_score"], "confidence_score": f["confidence_score"], "first_seen": f["first_seen"]}
                         for f in db.query("SELECT id, rule_id, title, severity, risk_score, confidence_score, first_seen "
                                           "FROM findings WHERE incident_id=? ORDER BY first_seen", (m["id"],))]
        merged_findings += [dict(f, incident_id=m["id"]) for f in m["findings"]]
    events.sort(key=lambda e: (e["ts"], EVENT_ORDER.get(e["kind"], 9)))
    findings = [{"id": f["id"], "rule_id": f["rule_id"], "title": f["title"], "severity": f["severity"], "risk_score": f["risk_score"],
                 "confidence_score": f["confidence_score"], "first_seen": f["first_seen"]}
                for f in db.query("SELECT id, rule_id, title, severity, risk_score, confidence_score, first_seen FROM findings WHERE incident_id=? ORDER BY first_seen", (incident_id,))]
    return {
        "incident": {"id": inc["id"], "title": inc["title"], "category": inc["category"], "severity": inc["severity"], "status": inc["status"],
                     "risk_score": inc["risk_score"], "confidence_score": inc["confidence_score"], "first_seen": first, "last_seen": last,
                     "capture_id": inc["capture_id"], "src_ips": src_ips, "dst_ips": loads(inc["dst_ips"], []), "summary": inc["summary"],
                     "recommendations": loads(inc["recommendations"], [])},
        "findings": findings, "events": events,
        "merged_incidents": members,
        "merged_findings": merged_findings,
        "counts": {"events": len(events), "findings": len(findings), "merged_incidents": len(members),
                   "merged_findings": len(merged_findings), "findings_including_merged": len(findings) + len(merged_findings),
                   "by_kind": {k: sum(1 for e in events if e["kind"] == k) for k in sorted({e["kind"] for e in events})}},
        "note": ("Every line is a stored fact with its source. NetShield does not generate narrative text; the analyst's "
                 "notes are theirs. Findings from merged incidents are included and say which incident they belong to: a "
                 "merge links incidents and moves nothing."),
    }


def case_markdown(case: dict[str, Any]) -> str:
    i = case["incident"]
    lines = [f"# Case: {i['title']}", "", f"Incident #{i['id']} · {i['category']} · severity {i['severity']} · status {i['status']}",
             f"Risk {i['risk_score']} / confidence {i['confidence_score']} (heuristic scores, not probabilities)",
             f"Window: {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(i['first_seen']))} to {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime(i['last_seen']))}",
             f"Sources: {', '.join(i['src_ips']) or 'none'}  ·  Capture #{i['capture_id']}", "", "## Summary", "", i["summary"], "", "## Timeline (UTC)", ""]
    for e in case["events"]:
        stamp = time.strftime("%Y-%m-%d %H:%M:%S", time.gmtime(e["ts"]))
        lines.append(f"- **{stamp}** [{e['kind']}] {e['title']} — {e['detail']}  _({e['source']})_")
    if case.get("merged_incidents"):
        lines += ["", "## Merged incidents", "",
                  "A merge links incidents; it does not move findings. These incidents are part of this case and keep their own findings, notes and clocks.", ""]
        for m in case["merged_incidents"]:
            lines.append(f"- **Incident #{m['id']}** · {m['title']} · severity {m['severity']} · status {m['status']} "
                         f"({len(m.get('findings') or [])} finding(s), merged {time.strftime('%Y-%m-%d %H:%M:%SZ', time.gmtime(m['merged_at']))})")
            for f in m.get("findings") or []:
                lines.append(f"    - {f['rule_id']} · {f['title']} (risk {f['risk_score']})")
    lines += ["", "## Suggested next steps", ""] + [f"- {r}" for r in i["recommendations"]]
    lines += ["", "## Limits", "", case["note"], "Findings are indicators, not verdicts. This case was assembled from stored data only; no automatic action was taken.", ""]
    return "\n".join(lines)
