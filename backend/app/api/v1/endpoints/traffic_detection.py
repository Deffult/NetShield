"""Flows, devices, findings, detection rules."""
from __future__ import annotations

import time
from typing import Any

from pydantic import BaseModel, Field
from starlette.requests import Request

from ....database.db import dumps, loads
from ....detection.engine import ALL_RULES, RULES_BY_ID
from ....detection.mitre import coverage, techniques_for
from ....investigation.evidence import finding_row, flow_row
from ....services.analysis import load_rule_config
from ....services import membership
from ..common import ApiError, Query, not_found, paged, path_id, qfloat, qint, qstr, require_object_project, route, services

# What a flow row can be pivoted on, in one place: the query parameter each field filters with, and the label a person
# reads. GET /flows/pivotable serves this list so a client never invents a parameter name, and the test walks the list
# and proves each field actually filters. Fields this build does not have (ASN, JA3/JA4, country) are absent on purpose:
# the pipeline stores no enrichment and no fingerprint, and a pivot on a field that does not exist would return rows
# that quietly mean something else.
TLS_ROW_CAP = 20000  # rows read for the fingerprint inventory; the response says when it was hit
PIVOTABLE: dict[str, tuple[str, str]] = {
    "src_ip": ("Source address", "src_ip"),
    "dst_ip": ("Destination address", "dst_ip"),
    "src_port": ("Source port", "src_port"),
    "dst_port": ("Destination port", "dst_port"),
    "proto": ("Protocol", "proto"),
    "app_proto": ("Application protocol", "app_proto"),
    "state": ("Connection state", "state"),
    "capture_id": ("Capture", "capture_id"),
}

FLOW_SORT = {"time": "first_seen", "bytes": "bytes_fwd+bytes_rev", "packets": "packets_fwd+packets_rev", "src": "src_ip", "dst": "dst_ip", "dport": "dst_port", "proto": "proto", "duration": "last_seen-first_seen"}


@route("GET", "/flows/pivotable", "The flow fields a pivot can filter on, with the query parameter each one uses", "Traffic")
def pivotable_fields(request: Request) -> dict[str, Any]:
    """One list, served to the client so a pivot link cannot invent a parameter name that filters nothing."""
    return {"fields": [{"field": f, "label": label, "param": param} for f, (label, param) in PIVOTABLE.items()],
            "note": ("A pivot is a filter on a field this product stores. There is no ASN, JA3/JA4 or country here: the "
                     "pipeline keeps no enrichment and no fingerprint, and a pivot on a field that does not exist would "
                     "return rows that mean something else.")}


@route("GET", "/flows", "List flows (filter, search, sort, paginate)", "Traffic")
def list_flows(request: Request) -> dict[str, Any]:
    db = services(request).db
    q = Query(request, FLOW_SORT, "time", "asc")
    q.eq("capture_id", "capture_id", cast=int)
    q.eq("project_id", "project_id", cast=int)
    q.eq("proto", "proto", {"TCP", "UDP", "ICMP", "ICMPv6"})
    q.eq("src_ip", "src_ip")
    q.eq("dst_ip", "dst_ip")
    q.eq("dst_port", "dst_port", cast=int)
    q.eq("src_port", "src_port", cast=int)
    q.eq("state", "state")
    q.eq("app_proto", "app_proto")
    scope, scope_params = membership.scope_clause(db, request.state.user)
    if scope:
        q.add(scope, *scope_params)
    ip = qstr(request, "ip")
    if ip:
        q.add("(src_ip = ? OR dst_ip = ?)", ip, ip)
    port = qstr(request, "port")
    if port and port.isdigit():
        q.add("(src_port = ? OR dst_port = ?)", int(port), int(port))
    text = qstr(request, "q", maxlen=100)
    if text:
        like = f"%{text.replace('%', '').replace('_', '')}%"
        q.add("(src_ip LIKE ? OR dst_ip LIKE ? OR app_proto LIKE ? OR proto LIKE ? OR CAST(dst_port AS TEXT) LIKE ?)", like, like, like, like, like)
    t0, t1 = qfloat(request, "time_from"), qfloat(request, "time_to")
    if t0 is not None:
        q.add("last_seen >= ?", t0)
    if t1 is not None:
        q.add("first_seen <= ?", t1)
    total = db.scalar(f"SELECT COUNT(*) FROM flows {q.where}", q.params)
    tail, p = q.page_sql()
    rows = db.query(f"SELECT * FROM flows {q.where} {tail}", q.params + p)
    return paged([flow_row(r) for r in rows], total, q)


@route("GET", "/flows/{id:int}", "Get flow details (with related findings)", "Traffic")
def get_flow(request: Request) -> dict[str, Any]:
    db, fid = services(request).db, path_id(request)
    r = db.one("SELECT * FROM flows WHERE id=?", (fid,))
    if r is None:
        raise not_found("flow")
    require_object_project(request, r["project_id"])
    d = flow_row(r)
    d["related_findings"] = [{"id": f["id"], "rule_id": f["rule_id"], "title": f["title"], "severity": f["severity"], "incident_id": f["incident_id"]}
                             for f in db.query("SELECT id, rule_id, title, severity, incident_id FROM findings WHERE capture_id=? AND evidence LIKE ?", (r["capture_id"], f'%"flow_ids":%{fid}%'))
                             if fid in loads(db.scalar("SELECT evidence FROM findings WHERE id=?", (f["id"],)), {}).get("flow_ids", [])]
    return d


@route("GET", "/devices", "List observed devices", "Traffic")
def list_devices(request: Request) -> dict[str, Any]:
    db = services(request).db
    q = Query(request, {"ip": "ip", "bytes_out": "bytes_out", "bytes_in": "bytes_in", "packets": "packets_out+packets_in", "last_seen": "last_seen"}, "bytes_out")
    q.eq("capture_id", "capture_id", cast=int)
    q.eq("project_id", "project_id", cast=int)
    q.eq("scope", "scope", {"internal", "external", "unknown", "multicast", "broadcast"})
    scope, scope_params = membership.scope_clause(db, request.state.user)
    if scope:
        q.add(scope, *scope_params)
    text = qstr(request, "q", maxlen=60)
    if text:
        q.add("(ip LIKE ? OR mac LIKE ?)", f"%{text}%", f"%{text}%")
    total = db.scalar(f"SELECT COUNT(*) FROM devices {q.where}", q.params)
    tail, p = q.page_sql()
    rows = db.query(f"SELECT * FROM devices {q.where} {tail}", q.params + p)
    return paged([dict(r) for r in rows], total, q)


@route("GET", "/devices/{id:int}", "Device detail with related flows, findings and incidents", "Traffic")
def get_device(request: Request) -> dict[str, Any]:
    db = services(request).db
    r = db.one("SELECT * FROM devices WHERE id=?", (path_id(request),))
    if r is None:
        raise not_found("device")
    require_object_project(request, r["project_id"])
    cid, ip = r["capture_id"], r["ip"]
    d = dict(r)
    d["flows_out"] = db.scalar("SELECT COUNT(*) FROM flows WHERE capture_id=? AND src_ip=?", (cid, ip))
    d["flows_in"] = db.scalar("SELECT COUNT(*) FROM flows WHERE capture_id=? AND dst_ip=?", (cid, ip))
    d["top_peers"] = [dict(x) for x in db.query(
        "SELECT CASE WHEN src_ip=? THEN dst_ip ELSE src_ip END AS peer, COUNT(*) AS flows, SUM(bytes_fwd+bytes_rev) AS bytes FROM flows WHERE capture_id=? AND (src_ip=? OR dst_ip=?) GROUP BY peer ORDER BY bytes DESC LIMIT 10", (ip, cid, ip, ip))]
    d["findings"] = [{"id": f["id"], "rule_id": f["rule_id"], "title": f["title"], "severity": f["severity"], "incident_id": f["incident_id"]} for f in db.query("SELECT id, rule_id, title, severity, incident_id FROM findings WHERE capture_id=? AND (src_ip=? OR dst_ips LIKE ?)", (cid, ip, f'%"{ip}"%'))]
    d["incidents"] = [dict(i) for i in db.query("SELECT id, title, severity, status FROM incidents WHERE capture_id=? AND (src_ips LIKE ? OR dst_ips LIKE ?)", (cid, f'%"{ip}"%', f'%"{ip}"%'))]
    base = db.query("SELECT metric, median, mad, n, updated_at FROM behavioral_baselines WHERE project_id=? AND device_ip=?", (r["project_id"], ip))
    d["baseline"] = {"status": "established" if base and min(b["n"] for b in base) >= 12 else "cold-start" if base else "none", "metrics": [dict(b) for b in base]}
    return d


# ---------------------------------------------------------------- findings
@route("GET", "/findings", "List findings", "Detection")
def list_findings(request: Request) -> dict[str, Any]:
    db = services(request).db
    q = Query(request, {"time": "first_seen", "risk": "risk_score", "confidence": "confidence_score", "severity": "risk_score", "rule": "rule_id"}, "time")
    q.eq("capture_id", "capture_id", cast=int)
    q.eq("project_id", "project_id", cast=int)
    scope, scope_params = membership.scope_clause(db, request.state.user)
    if scope:
        q.add(scope, *scope_params)
    q.eq("rule_id", "rule_id")
    q.eq("severity", "severity", {"info", "low", "medium", "high", "critical"})
    q.eq("src_ip", "src_ip")
    q.eq("incident_id", "incident_id", cast=int)
    ip = qstr(request, "ip")
    if ip:
        q.add("(src_ip = ? OR dst_ips LIKE ?)", ip, f'%"{ip}"%')
    mr = qfloat(request, "min_risk")
    if mr is not None:
        q.add("risk_score >= ?", mr)
    total = db.scalar(f"SELECT COUNT(*) FROM findings {q.where}", q.params)
    tail, p = q.page_sql()
    rows = db.query(f"SELECT * FROM findings {q.where} {tail}", q.params + p)
    from ....services import marks as marksvc
    from ....services import suppressions as sup_svc

    include = qstr(request, "include_suppressed") not in (None, "", "0", "false", "no")
    active = sup_svc.active_for(db)
    marks = marksvc.active_all(db)
    out = []
    hidden = 0
    for r in rows:
        d = finding_row(r)
        s = sup_svc.match(d, active)
        if s is not None:
            if not include:
                hidden += 1
                continue
            d["suppressed"] = {"id": s["id"], "reason": s["reason"], "by": s["created_by"], "expires_at": s["expires_at"]}
        m = marks.get(int(r["id"]))
        if m is not None:
            d["mark"] = {"id": m["id"], "verdict": m["verdict"], "reason": m["reason"], "by": m["created_by"]}
        out.append(d)
    page = paged(out, total - hidden if not include else total, q)
    page["suppressed"] = hidden
    return page


@route("GET", "/findings/{id:int}", "Get finding with evidence and score breakdown", "Detection")
def get_finding(request: Request) -> dict[str, Any]:
    db = services(request).db
    r = db.one("SELECT * FROM findings WHERE id=?", (path_id(request),))
    if r is None:
        raise not_found("finding")
    require_object_project(request, r["project_id"])
    d = finding_row(r)
    from ....services import suppressions as sup_svc

    from ....services import marks as marksvc

    s = sup_svc.match(d, sup_svc.active_for(db))
    if s is not None:
        d["suppressed"] = {"id": s["id"], "reason": s["reason"], "by": s["created_by"], "expires_at": s["expires_at"]}
    m = marksvc.for_finding(db, int(r["id"]))
    if m is not None:
        d["mark"] = {"id": m["id"], "verdict": m["verdict"], "reason": m["reason"], "by": m["created_by"]}
    ids = d["evidence"].get("flow_ids", [])
    d["flows"] = [flow_row(x) for x in db.query(f"SELECT * FROM flows WHERE id IN ({','.join('?' * len(ids))}) ORDER BY first_seen", ids)] if ids else []
    rule = RULES_BY_ID.get(d["rule_id"])
    d["rule"] = {"name": rule.name, "description": rule.description, "limitations": rule.limitations} if rule else None
    return d


# ---------------------------------------------------------------- rules
@route("GET", "/detection-dependencies", "Declared rule dependencies: which rule's findings require or are explained by another's, and why", "Detection")
def detection_dependencies(request: Request) -> dict[str, Any]:
    from ....detection.engine import ORDERED_RULES, dependency_graph

    return {"edges": dependency_graph(), "order": [r.id for r in ORDERED_RULES],
            "note": ("Dependencies are scoped to the finding's entity (the same host). A requires edge drops a finding when "
                     "none of the required rules reported that host; an excludes edge drops it when another rule's finding "
                     "explains it. Every drop is recorded in the analysis summary and the audit entry, never silently.")}


@route("GET", "/mitre/coverage", "MITRE ATT&CK techniques the shipped rules are consistent with (not a claim of matrix coverage)", "Detection")
def mitre_coverage(request: Request) -> dict[str, Any]:
    return coverage({r.id: r.name for r in ALL_RULES})


def _rule(r: Any) -> dict[str, Any]:
    d = dict(r)
    d["enabled"] = bool(d["enabled"])
    d["params"] = loads(d["params"], {})
    impl = RULES_BY_ID.get(d["id"])
    d["default_params"] = impl.default_params if impl else {}
    d["limitations"] = impl.limitations if impl else ""
    d["mitre"] = techniques_for(d["id"])
    return d


@route("GET", "/detection-rules", "List detection rules with their parameters", "Detection")
def list_rules(request: Request) -> dict[str, Any]:
    """Paged for the same reason as every other list: a table that is small today is not a table that is bounded."""
    db = services(request).db
    q = Query(request, {"id": "id", "rule_id": "rule_id", "severity": "severity"}, "id", "asc")
    total = int(db.scalar("SELECT COUNT(*) FROM detection_rules") or 0)
    tail, params = q.page_sql()
    return paged([_rule(r) for r in db.query(f"SELECT * FROM detection_rules {tail}", params)], total, q)


class RulePatch(BaseModel):
    enabled: bool | None = None
    severity: str | None = Field(default=None, pattern="^(info|low|medium|high|critical)$")
    params: dict[str, Any] | None = None
    reset_params: bool = False


@route("PATCH", "/detection-rules/{id}", "Enable/disable a rule or change its severity/thresholds", "Detection", RulePatch, role="admin")
def patch_rule(request: Request, body: RulePatch) -> dict[str, Any]:
    db, rid = services(request).db, request.path_params["id"]
    row = db.one("SELECT * FROM detection_rules WHERE id=?", (rid,))
    impl = RULES_BY_ID.get(rid)
    if row is None or impl is None:
        raise not_found("rule")
    params = loads(row["params"], {})
    if body.reset_params:
        params = dict(impl.default_params)
    if body.params:
        for k, v in body.params.items():
            if k not in impl.default_params:
                raise ApiError(422, "validation_error", f"unknown parameter '{k}' for {rid}", {"allowed": sorted(impl.default_params)})
            d = impl.default_params[k]
            zero_ok = k == "slow_window_seconds"  # 0 switches the slow pass off
            if isinstance(d, bool):
                ok = isinstance(v, bool)
            elif isinstance(d, (int, float)):
                ok = isinstance(v, (int, float)) and not isinstance(v, bool) and (v >= 0 if zero_ok else v > 0) and v < 1e12
            elif isinstance(d, list):
                # lists hold either whole numbers (ports) or short strings (IPs/CIDRs); bounded so a rule cannot be fed an unbounded or nested structure
                elem = int if (d and isinstance(d[0], int)) else str
                ok = isinstance(v, list) and len(v) <= 500 and all(isinstance(x, elem) and not isinstance(x, bool) and (isinstance(x, int) or len(x) <= 64) for x in v)
            else:
                ok = isinstance(v, type(d))
            if not ok:
                raise ApiError(422, "validation_error", f"parameter '{k}' has an invalid value (expected {type(d).__name__}{', >= 0' if zero_ok else ', > 0' if isinstance(d, (int, float)) and not isinstance(d, bool) else ''}{'; list of at most 500 short strings' if isinstance(d, list) and not (d and isinstance(d[0], int)) else '; list of whole numbers' if isinstance(d, list) else ''})")
            params[k] = v
    enabled = int(body.enabled) if body.enabled is not None else row["enabled"]
    sev = body.severity or row["severity"]
    db.execute("UPDATE detection_rules SET enabled=?, severity=?, params=?, updated_at=?, edited_at=?, edited_by=? WHERE id=?",
               (enabled, sev, dumps(params), time.time(), time.time(), request.state.user.username, rid))
    db.audit("user", "rule.update", f"rule:{rid}", body.model_dump(exclude_none=True))
    return _rule(db.one("SELECT * FROM detection_rules WHERE id=?", (rid,)))


@route("GET", "/tls/fingerprints", "TLS client fingerprint (JA3) inventory: which hosts use which fingerprint and which server names they contact", "Traffic")
def tls_fingerprints(request: Request) -> dict[str, Any]:
    svc = services(request)
    db = svc.db
    cap, proj = qint(request, "capture_id", None, 1), qint(request, "project_id", None, 1)
    conds, params = [], []
    if cap:
        conds.append("t.capture_id = ?")
        params.append(cap)
    if proj:
        conds.append("c.project_id = ?")
        params.append(proj)
    where = ("WHERE " + " AND ".join(conds)) if conds else ""
    # bounded read: this aggregates in Python, so the number of rows is the memory cost. When the cap is hit the answer
    # says it is partial rather than presenting a truncated inventory as the whole one.
    rows = db.query(f"SELECT t.* FROM tls_clients t JOIN capture_sessions c ON c.id = t.capture_id {where} LIMIT ?",
                    (*params, TLS_ROW_CAP + 1))
    truncated = len(rows) > TLS_ROW_CAP
    rows = rows[:TLS_ROW_CAP]
    cfg = load_rule_config(db).get("NS-R011", {})
    bad = {str(x).lower() for x in (cfg.get("params") or {}).get("known_bad_ja3", [])}
    agg: dict[str, dict[str, Any]] = {}
    for r in rows:
        a = agg.setdefault(r["ja3"], {"ja3": r["ja3"], "hosts": set(), "handshakes": 0, "first_seen": r["first_seen"], "last_seen": r["last_seen"], "server_names": set()})
        a["hosts"].add(r["src_ip"])
        a["handshakes"] += r["handshakes"]
        a["first_seen"], a["last_seen"] = min(a["first_seen"], r["first_seen"]), max(a["last_seen"], r["last_seen"])
        a["server_names"].update(loads(r["server_names"], []))
    items = sorted(({**a, "hosts": sorted(a["hosts"])[:20], "host_count": len(a["hosts"]), "server_names": sorted(a["server_names"])[:8], "known_bad": a["ja3"] in bad} for a in agg.values()),
                   key=lambda x: (-x["known_bad"], x["host_count"], -x["handshakes"]))
    return {"items": items, "total": len(items), "truncated": truncated, "rows_read_cap": TLS_ROW_CAP,
            "note": ("A JA3 identifies client software behaviour, not intent. Many programs share one value and one program "
                     "changes it between versions.") + (" This inventory is partial: it hit the row cap, so narrow it with "
                                                         "capture_id or project_id for a complete answer." if truncated else "")}
