"""Dry-run a detection rule against stored captures, writing nothing.

An analyst needs to see what a rule or a threshold change would have found before it is switched on. The obvious way to
answer that is to re-analyse captures - which writes findings, jobs and audit rows and changes state. This answers the
same question from the stored flows and **writes nothing at all**: no findings, no jobs, no audit row, no rule change.

What it can and cannot see is bounded by what the analysis stored: the flow table (addresses, ports, protocols, byte and
packet counts, timing, application label, TCP flags). Rules that depend on DNS answers, ARP, TLS hellos, imported alerts
or persisted baselines have that evidence in memory during a real analysis and not in the database, so a dry run reports
them as "no hits from stored data" rather than pretending. Each result says which of the two it is.
"""
from __future__ import annotations

import time
from typing import Any

from ..detection.context import AnalysisContext
from ..detection.engine import RULES_BY_ID
from ..processing.flow_extractor import ACK, FIN, PSH, RST, SYN, Flow

_FLAG_BITS = {"F": FIN, "S": SYN, "R": RST, "P": PSH, "A": ACK}


def _flags(value: Any, state: str) -> tuple[int, int]:
    """The flow table stores flags as a string of letters and keeps only the direction in ``state``.

    So the dry run reconstructs what the stored row actually says: forward bits from the letters, and a reverse RST when
    the stored state is one that means "no useful answer". Anything finer was never stored, and this function does not
    pretend to recover it.
    """
    if isinstance(value, int):
        fwd = value
    else:
        fwd = 0
        for ch in str(value or ""):
            fwd |= _FLAG_BITS.get(ch, 0)
    rev = RST if state in ("rejected", "reset") else 0
    return fwd, rev

# rules whose evidence lives outside the flow table; a dry run cannot evaluate them and says so
NEEDS_LIVE_CONTEXT = {
    "NS-R003": "DNS answers", "NS-R005": "ARP events", "NS-R006": "packet timing windows",
    "NS-R009": "imported Suricata alerts", "NS-R011": "TLS ClientHellos", "NS-R013": "DNS queries",
    "NS-R017": "persisted baselines", "NS-R018": "imported Zeek notices", "NS-R019": "authentication protocol payloads",
    "NS-R021": "TLS server names", "NS-R022": "flow addresses only", "NS-B001": "persisted baselines",
    "NS-R015": "persisted device profiles", "NS-R016": "persisted device profiles",
}


def _flows_for(db: Any, capture_id: int) -> list[Flow]:
    out = []
    for r in db.query("""SELECT src_ip, dst_ip, src_port, dst_port, proto, app_proto, first_seen, last_seen,
                                packets_fwd, packets_rev, bytes_fwd, bytes_rev, tcp_flags, state
                         FROM flows WHERE capture_id=? ORDER BY first_seen""", (capture_id,)):
        fwd, rev = _flags(r["tcp_flags"], r["state"] or "")
        out.append(Flow(proto=r["proto"], src_ip=r["src_ip"], dst_ip=r["dst_ip"], src_port=r["src_port"],
                        dst_port=r["dst_port"], first_seen=r["first_seen"], last_seen=r["last_seen"],
                        packets_fwd=int(r["packets_fwd"] or 0), packets_rev=int(r["packets_rev"] or 0),
                        bytes_fwd=int(r["bytes_fwd"] or 0), bytes_rev=int(r["bytes_rev"] or 0),
                        flags_fwd=fwd, flags_rev=rev, app=r["app_proto"] or ""))
    return out


def run(db: Any, rule_id: str, capture_ids: list[int], params: dict[str, Any] | None = None,
        max_captures: int = 10) -> dict[str, Any]:
    """Evaluate one rule against stored flows. Read-only: nothing in this function writes."""
    rule = RULES_BY_ID.get(rule_id)
    if rule is None:
        raise LookupError(f"no rule {rule_id}")
    if not capture_ids:
        raise ValueError("give at least one capture_id")
    merged = rule.merged_params(params or {})
    results = []
    for cid in capture_ids[:max_captures]:
        cap = db.one("SELECT id, name, project_id, status FROM capture_sessions WHERE id=?", (cid,))
        if cap is None:
            results.append({"capture_id": cid, "found": False, "reason": "capture does not exist"})
            continue
        if cap["status"] in ("capturing", "queued", "analyzing"):
            results.append({"capture_id": cid, "found": True, "reason": f"capture is {cap['status']}; no stored flows yet",
                            "hits": 0, "samples": []})
            continue
        ctx = AnalysisContext()
        ctx.flows = _flows_for(db, cid)
        if not ctx.flows:
            results.append({"capture_id": cid, "found": True, "reason": "no stored flows for this capture", "hits": 0, "samples": []})
            continue
        try:
            found = rule.evaluate(ctx, merged)
        except Exception as exc:  # a rule that needs live context can fail here; report it rather than crash the request
            results.append({"capture_id": cid, "found": True, "reason": f"this rule cannot be evaluated from stored flows: {type(exc).__name__}",
                            "hits": 0, "samples": []})
            continue
        results.append({
            "capture_id": cid, "name": cap["name"], "found": True, "hits": len(found),
            "samples": [{"title": f.title, "src_ip": f.src_ip, "dst_ips": f.dst_ips[:5],
                         "first_seen": f.first_seen, "last_seen": f.last_seen} for f in found[:5]],
        })
    return {
        "rule_id": rule_id, "rule_name": rule.name, "params": merged,
        "context_limit": NEEDS_LIVE_CONTEXT.get(rule_id),
        "captures": results,
        "total_hits": sum(r.get("hits", 0) for r in results),
        "wrote": False,
        "note": ("Nothing was written: no findings, no analysis job, no audit row, and the rule's configuration is unchanged. "
                 "This evaluates the rule against the flows already stored for each capture. Rules that need evidence the flow "
                 "table does not keep (DNS answers, ARP, TLS hellos, imported alerts, baselines) cannot be dry-run this way and "
                 "report no hits rather than a guess."),
        "ran_at": time.time(),
    }
