"""One host's activity across every capture it appears in, on one time axis.

The captures list answers "what is in this capture"; an investigation asks "what has 10.0.0.5 been doing all week,
across everything we hold". This joins the three places a host shows up - flows, findings and incidents - into one
ordered series, with the asset record alongside as context, scoped to the projects the caller may read.

What it is not: this build has no identity mapping, so the entity is an address, not a user. A host behind NAT, a
reassigned DHCP lease, and one person with three devices are three different problems this does not solve, and
LIMITATIONS says so rather than pretending the timeline is per-person.
"""
from __future__ import annotations

import ipaddress
from typing import Any

from . import membership

KINDS = ("flow", "finding", "incident")
MAX_ROWS = 200


class TimelineError(ValueError):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status = status
        self.message = message


def parse_entity(value: str) -> str:
    """An address and nothing else: a hostname would need a resolver, and a wrong answer here is worse than a refusal."""
    try:
        return str(ipaddress.ip_address(str(value).strip()))
    except ValueError:
        raise TimelineError(422, "the entity has to be an address (IPv4 or IPv6); this build does not resolve names") from None


def _branches(ip: str, kinds: list[str], project_ids: list[int] | None) -> tuple[list[str], list[Any]]:
    """One SELECT per kind, in the same shape, so they can be UNION ALLed and ordered as one series."""
    scope, params = ("", []) if project_ids is None else (
        (f" AND project_id IN ({','.join('?' * len(project_ids))})", list(project_ids)) if project_ids
        else (" AND project_id IN (NULL)", []))
    out: list[str] = []
    common: list[Any] = []
    if "flow" in kinds:
        out.append(
            "SELECT 'flow' AS kind, f.id AS id, f.capture_id AS capture_id, f.project_id AS project_id, f.first_seen AS ts, "
            "c.name AS capture_name, f.src_ip || ':' || COALESCE(f.src_port, '') || ' -> ' || f.dst_ip || ':' || COALESCE(f.dst_port, '') || ' ' || f.proto AS title, "
            "f.packets_fwd + f.packets_rev AS packets, f.bytes_fwd + f.bytes_rev AS bytes, f.state AS state, NULL AS severity, NULL AS status "
            f"FROM flows f JOIN capture_sessions c ON c.id = f.capture_id WHERE (f.src_ip = ? OR f.dst_ip = ?){scope.replace('project_id', 'f.project_id')}")
        common += [ip, ip, *params]
    if "finding" in kinds:
        out.append(
            "SELECT 'finding' AS kind, f.id AS id, f.capture_id AS capture_id, f.project_id AS project_id, f.first_seen AS ts, "
            "c.name AS capture_name, f.rule_id || ' ' || f.title AS title, NULL AS packets, NULL AS bytes, NULL AS state, "
            "f.severity AS severity, NULL AS status "
            "FROM findings f JOIN capture_sessions c ON c.id = f.capture_id "
            f"WHERE (f.src_ip = ? OR f.dst_ips LIKE ?){scope.replace('project_id', 'f.project_id')}")
        common += [ip, f'%"{ip}"%', *params]
    if "incident" in kinds:
        out.append(
            "SELECT 'incident' AS kind, i.id AS id, i.capture_id AS capture_id, i.project_id AS project_id, i.first_seen AS ts, "
            "c.name AS capture_name, i.title AS title, NULL AS packets, NULL AS bytes, NULL AS state, "
            "i.severity AS severity, i.status AS status "
            "FROM incidents i JOIN capture_sessions c ON c.id = i.capture_id "
            f"WHERE (i.src_ips LIKE ? OR i.dst_ips LIKE ?){scope.replace('project_id', 'i.project_id')}")
        common += [f'%"{ip}"%', f'%"{ip}"%', *params]
    return out, common


def timeline(db: Any, user: Any, ip: str, *, kinds: list[str] | None = None, project_id: int | None = None,
             page: int = 1, page_size: int = 50) -> dict[str, Any]:
    """The merged series, newest first, paged like every other list in this product."""
    ip = parse_entity(ip)
    wanted = [k for k in (kinds or list(KINDS)) if k in KINDS] or list(KINDS)
    project_ids = membership.allowed_project_ids(db, user)
    if project_id is not None:
        membership.require(db, user, project_id, "viewer")
        project_ids = [project_id] if project_ids is None else [p for p in project_ids if p == project_id]
    branches, params = _branches(ip, wanted, project_ids)
    size = max(1, min(int(page_size), MAX_ROWS))
    page = max(1, int(page))
    if not branches:
        return {"entity": _entity(db, user, ip, project_id), "items": [], "total": 0, "page": page, "page_size": size, "pages": 1,
                "counts": {k: 0 for k in KINDS}, "note": _note()}
    union = " UNION ALL ".join(branches)
    total = int(db.scalar(f"SELECT COUNT(*) FROM ({union})", params) or 0)
    rows = db.query(f"SELECT * FROM ({union}) ORDER BY ts DESC, kind, id DESC LIMIT ? OFFSET ?",
                    [*params, size, (page - 1) * size])
    items = [dict(r) for r in rows]
    counts = {k: int(db.scalar(f"SELECT COUNT(*) FROM ({union}) WHERE kind = ?", [*params, k]) or 0) for k in wanted}
    return {"entity": _entity(db, user, ip, project_id), "items": items, "total": total, "page": page, "page_size": size,
            "pages": max(1, -(-total // size)), "counts": counts, "note": _note()}


def _entity(db: Any, user: Any, ip: str, project_id: int | None) -> dict[str, Any]:
    """Who this address is, as far as this product knows: the asset record, and the span it was seen over."""
    scope, params = membership.scope_clause(db, user)
    extra = "" if project_id is None else " AND project_id = ?"
    if project_id is not None:
        params = [*params, project_id]
    asset = db.one(f"SELECT ip, mac, owner, tags, criticality, first_seen, last_seen, captures FROM assets WHERE ip = ?{' AND ' + scope if scope else ''}{extra} ORDER BY last_seen DESC LIMIT 1",
                   [ip, *params])
    span = db.one(f"SELECT MIN(first_seen) AS first, MAX(last_seen) AS last, COUNT(DISTINCT capture_id) AS captures "
                  f"FROM flows WHERE (src_ip = ? OR dst_ip = ?){' AND ' + scope if scope else ''}{extra}",
                  [ip, ip, *params])
    return {"ip": ip,
            "first_seen": span["first"] if span else None,
            "last_seen": span["last"] if span else None,
            "captures": int(span["captures"] or 0) if span else 0,
            "asset": dict(asset) if asset else None}


def _note() -> str:
    return ("One address across every capture this account may read, newest first. The entity is an address, not a "
            "person: this build has no identity mapping, so a host behind NAT or a reassigned lease is not untangled here. "
            "Flows are summarised, not listed packet by packet; open the capture for the detail.")
