"""SIEM export: findings and incidents as ArcSight CEF or JSON lines.

Captured data can contain attacker-chosen text (DNS names, hostnames) that ends up in titles and summaries, so every value is
escaped for the target format and control characters are removed: an event can never split into two log lines or inject
extra CEF fields. Only metadata is exported (never payloads, which are not stored).
"""
from __future__ import annotations

import datetime as dt
import json
from typing import Any, Iterable

from ..core.config import VERSION

CEF_SEVERITY = {"info": 1, "low": 3, "medium": 5, "high": 8, "critical": 10}
MAX_EVENTS = 50_000


def _clean(value: Any, limit: int = 1000) -> str:
    """Printable text only: control characters (incl. CR/LF/NUL) become spaces."""
    s = "" if value is None else str(value)
    return "".join(ch if ch.isprintable() else " " for ch in s)[:limit]


def cef_header(v: Any) -> str:
    return _clean(v, 200).replace("\\", "\\\\").replace("|", "\\|")


def cef_value(v: Any) -> str:
    return _clean(v).replace("\\", "\\\\").replace("=", "\\=")


def iso(ts: float) -> str:
    return dt.datetime.fromtimestamp(ts, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f")[:-3] + "Z"


def _events(findings: Iterable[dict[str, Any]], incidents: Iterable[dict[str, Any]]) -> list[dict[str, Any]]:
    out: list[dict[str, Any]] = []
    for f in findings:
        out.append({
            "type": "finding", "id": f["id"], "sig": f["rule_id"], "name": f["title"], "severity": f["severity"], "start": f["first_seen"], "end": f["last_seen"],
            "src": f["src_ip"], "dst": f["dst_ips"], "msg": f["summary"], "risk": f["risk_score"], "confidence": f["confidence_score"], "capture_id": f["capture_id"],
            "incident_id": f["incident_id"], "category": f.get("category") or "", "status": "", "mitre": f.get("mitre") or [],
        })
    for i in incidents:
        out.append({
            "type": "incident", "id": i["id"], "sig": "NS-INCIDENT", "name": i["title"], "severity": i["severity"], "start": i["first_seen"], "end": i["last_seen"],
            "src": i["src_ips"][0] if i["src_ips"] else None, "dst": i["dst_ips"], "msg": i["summary"], "risk": i["risk_score"], "confidence": i["confidence_score"],
            "capture_id": i["capture_id"], "incident_id": i["id"], "category": i["category"], "status": i["status"], "mitre": i.get("mitre") or [],
        })
    out.sort(key=lambda e: (e["start"], e["type"], e["id"]))
    return out


def cef_line(e: dict[str, Any]) -> str:
    """One CEF line for one event dict (as produced by ``_events``). Used by both the file export and syslog."""
    if True:
        ext = [
            f"rt={int(e['start'] * 1000)}", f"start={int(e['start'] * 1000)}", f"end={int(e['end'] * 1000)}", f"externalId={cef_value(e['type'] + '-' + str(e['id']))}",
            f"cat={cef_value(e['category'])}", f"msg={cef_value(e['msg'])}",
            "cn1Label=riskScore", f"cn1={e['risk']}", "cn2Label=confidenceScore", f"cn2={e['confidence']}",
            "cn3Label=captureId", f"cn3={e['capture_id']}", "cs1Label=eventType", f"cs1={cef_value(e['type'])}",
        ]
        if e["src"]:
            ext.insert(0, f"src={cef_value(e['src'])}")
        if e["dst"]:
            ext.insert(1 if e["src"] else 0, f"dst={cef_value(e['dst'][0])}")
            if len(e["dst"]) > 1:
                ext += ["cs2Label=otherTargets", "cs2=" + cef_value(",".join(e["dst"][1:11]))]
        if e["mitre"]:
            ext += ["cs4Label=mitreTechniques", "cs4=" + cef_value(",".join(t["id"] for t in e["mitre"]))]
        if e["status"]:
            ext += ["cs3Label=incidentStatus", f"cs3={cef_value(e['status'])}"]
        if e["type"] == "finding" and e["incident_id"]:
            ext += ["cn4Label=incidentId", f"cn4={e['incident_id']}"]
        return "CEF:0|NetShield|NetShield|" + cef_header(VERSION) + "|" + "|".join([cef_header(e["sig"]), cef_header(e["name"]), str(CEF_SEVERITY.get(e["severity"], 5))]) + "|" + " ".join(ext)


def to_cef(findings: Iterable[dict[str, Any]], incidents: Iterable[dict[str, Any]]) -> str:
    lines = [cef_line(e) for e in _events(findings, incidents)]
    return "\n".join(lines) + ("\n" if lines else "")


def to_jsonl(findings: Iterable[dict[str, Any]], incidents: Iterable[dict[str, Any]]) -> str:
    lines = []
    for e in _events(findings, incidents):
        doc = {
            "@timestamp": iso(e["start"]), "event": {"kind": "alert", "category": ["network"], "type": [e["type"]], "severity": CEF_SEVERITY.get(e["severity"], 5), "start": iso(e["start"]), "end": iso(e["end"]), "id": f"{e['type']}-{e['id']}"},
            "message": _clean(e["msg"]), "rule": {"id": e["sig"], "name": _clean(e["name"], 200), "category": _clean(e["category"], 100)},
            **({"threat": {"framework": "MITRE ATT&CK", "technique": {"id": [t["id"] for t in e["mitre"]], "name": [t["name"] for t in e["mitre"]]}}} if e["mitre"] else {}),
            "source": {"ip": e["src"]} if e["src"] else {}, "destination": {"ip": e["dst"][:20]} if e["dst"] else {},
            "netshield": {"type": e["type"], "severity": e["severity"], "risk_score": e["risk"], "confidence_score": e["confidence"], "capture_id": e["capture_id"],
                          "incident_id": e["incident_id"], "incident_status": e["status"] or None, "version": VERSION, "scores_are_heuristic": True},
        }
        lines.append(json.dumps(doc, ensure_ascii=False, separators=(",", ":")))  # json.dumps escapes control characters: one event, one line
    return "\n".join(lines) + ("\n" if lines else "")
