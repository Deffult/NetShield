"""Asset inventory: every internal device the project has seen, with first/last seen and ownership tags.

NetShield already stores devices per capture. An asset is the durable version of that: one row per address
per project, with the first and last time it was seen anywhere in the project, every capture that saw it, the
MAC addresses observed, and the fields only a human can supply - owner, tags, criticality and notes. No hostname is
inferred: NetShield sees addresses, MACs and TLS server names, never a host's own name.

The inventory is refreshed after every analysis (``sync_assets``) but analyst annotations are never
overwritten by a refresh: an owner assigned to 10.0.0.14 stays assigned.
"""
from __future__ import annotations

import json
import time
from typing import Any, Iterable

from ..database.db import Database, dumps, loads
from ..processing.normalizer import ip_scope

CRITICALITIES = ("low", "medium", "high", "critical")
MAX_TAGS = 12
MAX_TAG_LEN = 32


class AssetError(ValueError):
    pass


def _normalise_tags(tags: Iterable[str]) -> list[str]:
    out: list[str] = []
    for t in tags:
        clean = "".join(ch for ch in str(t).strip().lower() if ch.isalnum() or ch in "-_.")[:MAX_TAG_LEN]
        if clean and clean not in out:
            out.append(clean)
        if len(out) >= MAX_TAGS:
            break
    return out


def sync_assets(db: Database, project_id: int) -> int:
    """Upsert one row per internal address seen in any capture of the project. Returns rows touched."""
    now = time.time()
    seen: dict[str, dict[str, Any]] = {}
    for r in db.query("SELECT ip, mac, capture_id, first_seen, last_seen FROM devices WHERE project_id=? AND scope='internal'", (project_id,)):
        a = seen.setdefault(r["ip"], {"macs": set(), "captures": set(), "first": None, "last": None})
        if r["mac"]:
            a["macs"].add(r["mac"])
        a["captures"].add(r["capture_id"])
        if r["first_seen"] is not None:
            a["first"] = r["first_seen"] if a["first"] is None else min(a["first"], r["first_seen"])
        if r["last_seen"] is not None:
            a["last"] = r["last_seen"] if a["last"] is None else max(a["last"], r["last_seen"])
    # No hostname is inferred: NetShield sees addresses, MACs and TLS server names, never a host's own name.
    touched = 0
    with db.transaction() as c:
        for ip, a in seen.items():
            row = c.execute("SELECT id, macs, captures FROM assets WHERE project_id=? AND ip=?", (project_id, ip)).fetchone()
            macs = sorted(a["macs"])[:8]
            caps = sorted(a["captures"])[-20:]
            if row is None:
                c.execute("""INSERT INTO assets(project_id,ip,mac,macs,first_seen,last_seen,captures,owner,tags,criticality,notes,updated_at)
                             VALUES (?,?,?,?,?,?,?,'','[]','','',?)""",
                          (project_id, ip, macs[0] if macs else None, dumps(macs), a["first"], a["last"], dumps(caps), now))
            else:
                c.execute("UPDATE assets SET mac=?, macs=?, first_seen=?, last_seen=?, captures=?, updated_at=? WHERE id=?",
                          (macs[0] if macs else None, dumps(macs), a["first"], a["last"], dumps(caps), now, row["id"]))
            touched += 1
    return touched


def _row(r: Any) -> dict[str, Any]:
    d = dict(r)
    d["macs"] = loads(d.get("macs"), [])
    d["captures"] = loads(d.get("captures"), [])
    d["tags"] = loads(d.get("tags"), [])
    return d


def list_assets(db: Database, project_id: int, *, q: str | None = None, owner: str | None = None, tag: str | None = None,
                criticality: str | None = None, unowned: bool = False) -> list[dict[str, Any]]:
    conds, params = ["project_id=?"], [project_id]
    if q:
        conds.append("(ip LIKE ? OR mac LIKE ? OR owner LIKE ? OR notes LIKE ?)")
        params += [f"%{q}%"] * 4
    if owner:
        conds.append("owner = ?")
        params.append(owner)
    if criticality:
        conds.append("criticality = ?")
        params.append(criticality)
    if unowned:
        conds.append("(owner IS NULL OR owner = '')")
    rows = [_row(r) for r in db.query(f"SELECT * FROM assets WHERE {' AND '.join(conds)} ORDER BY ip", params)]
    if tag:
        rows = [r for r in rows if tag in r["tags"]]
    return rows


def get_asset(db: Database, project_id: int, ip: str) -> dict[str, Any]:
    r = db.one("SELECT * FROM assets WHERE project_id=? AND ip=?", (project_id, ip))
    if r is None:
        raise AssetError(f"no asset {ip} in this project")
    d = _row(r)
    d["findings"] = [{"id": x["id"], "rule_id": x["rule_id"], "title": x["title"], "severity": x["severity"], "capture_id": x["capture_id"]}
                     for x in db.query("SELECT id, rule_id, title, severity, capture_id FROM findings WHERE project_id=? AND src_ip=? ORDER BY first_seen DESC LIMIT 30", (project_id, ip))]
    d["incidents"] = [{"id": x["id"], "title": x["title"], "severity": x["severity"], "status": x["status"]} for x in
                      db.query("SELECT id, title, severity, status FROM incidents WHERE project_id=? AND src_ips LIKE ? ORDER BY id DESC LIMIT 20", (project_id, f'%"{ip}"%'))]
    return d


def update_asset(db: Database, project_id: int, ip: str, *, owner: str | None = None, tags: list[str] | None = None,
                 criticality: str | None = None, notes: str | None = None, actor: str = "") -> dict[str, Any]:
    if db.one("SELECT id FROM assets WHERE project_id=? AND ip=?", (project_id, ip)) is None:
        raise AssetError(f"no asset {ip} in this project")
    sets, params = [], []
    if owner is not None:
        sets.append("owner=?")
        params.append("".join(ch for ch in owner.strip() if ch.isprintable())[:80])
    if tags is not None:
        sets.append("tags=?")
        params.append(dumps(_normalise_tags(tags)))
    if criticality is not None:
        if criticality not in ("",) + CRITICALITIES:
            raise AssetError(f"criticality must be one of {', '.join(CRITICALITIES)} or empty")
        sets.append("criticality=?")
        params.append(criticality)
    if notes is not None:
        sets.append("notes=?")
        params.append("".join(ch for ch in notes if ch.isprintable())[:2000])
    if not sets:
        return get_asset(db, project_id, ip)
    sets.append("updated_at=?")
    params.append(time.time())
    db.execute(f"UPDATE assets SET {', '.join(sets)} WHERE project_id=? AND ip=?", params + [project_id, ip])
    db.audit(actor or "user", "asset.update", f"asset:{ip}", {"fields": [s.split("=")[0] for s in sets if not s.startswith("updated_at")]})
    return get_asset(db, project_id, ip)


def owners(db: Database, project_id: int) -> list[str]:
    return [r["owner"] for r in db.query("SELECT DISTINCT owner FROM assets WHERE project_id=? AND owner != '' ORDER BY owner", (project_id,))]


def tags(db: Database, project_id: int) -> list[str]:
    seen: set[str] = set()
    for r in db.query("SELECT tags FROM assets WHERE project_id=?", (project_id,)):
        seen.update(loads(r["tags"], []))
    return sorted(seen)


def summary(db: Database, project_id: int) -> dict[str, Any]:
    total = db.scalar("SELECT COUNT(*) FROM assets WHERE project_id=?", (project_id,)) or 0
    owned = db.scalar("SELECT COUNT(*) FROM assets WHERE project_id=? AND owner != ''", (project_id,)) or 0
    by_crit = {r["criticality"] or "unset": r["n"] for r in db.query(
        "SELECT criticality, COUNT(*) AS n FROM assets WHERE project_id=? GROUP BY criticality", (project_id,))}
    return {"total": total, "owned": owned, "unowned": total - owned, "by_criticality": by_crit, "owners": owners(db, project_id), "tags": tags(db, project_id)}
