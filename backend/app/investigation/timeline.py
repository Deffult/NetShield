"""Incident timeline assembly. Entries are plain dicts sorted by timestamp."""
from __future__ import annotations

from typing import Any


def build_timeline(findings: list[dict[str, Any]], flows_by_id: dict[int, dict[str, Any]]) -> list[dict[str, Any]]:
    """``findings``: dicts with id, rule_id, title, first_seen, last_seen, summary, flow_ids."""
    out: list[dict[str, Any]] = []
    flow_events: dict[int, dict[str, Any]] = {}  # one event per flow, even when several findings cite it
    for f in findings:
        out.append({"ts": f["first_seen"], "type": "finding_start", "rule_id": f["rule_id"], "finding_id": f["id"], "text": f"{f['rule_id']} started: {f['title']}"})
        fids = f.get("flow_ids", [])
        for fid in (fids[:1] + fids[-1:] if len(fids) > 1 else fids):
            fl = flows_by_id.get(fid)
            if not fl:
                continue
            ev = flow_events.get(fid)
            if ev is None:
                ev = {"ts": fl["first_seen"], "type": "flow", "flow_id": fid, "finding_id": f["id"], "rules": [], "base": f"Supporting flow: {fl['proto']} {fl['src_ip']}:{fl['src_port']} -> {fl['dst_ip']}:{fl['dst_port']} [{fl['state']}]"}
                flow_events[fid] = ev
            if f["rule_id"] not in ev["rules"]:
                ev["rules"].append(f["rule_id"])
        if f["last_seen"] > f["first_seen"]:
            out.append({"ts": f["last_seen"], "type": "finding_end", "rule_id": f["rule_id"], "finding_id": f["id"], "text": f"{f['rule_id']} last observed"})
    for ev in flow_events.values():
        ev["text"] = f"{ev.pop('base')} (cited by {', '.join(ev.pop('rules'))})"
        out.append(ev)
    out.sort(key=lambda e: (e["ts"], 0 if e["type"] == "finding_start" else 1 if e["type"] == "flow" else 2))
    return out
