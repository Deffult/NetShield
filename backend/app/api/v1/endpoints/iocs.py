"""Indicator-of-compromise list (known-bad IPs, networks and domains) used by rule NS-R010."""
from __future__ import annotations

import time
from typing import Any

from pydantic import BaseModel, Field
from starlette.requests import Request

from ....detection.ioc_norm import guess_kind, normalize
from ....collectors.threat_feeds import FORMATS, MAX_ENTRIES, parse as parse_feed
from ..common import ApiError, Query, paged, qint, qstr, route, services

MAX_IOCS = 50_000
MAX_IMPORT_LINES = 5_000


class IocBody(BaseModel):
    kind: str = Field(pattern="^(ip|domain)$")
    value: str = Field(min_length=1, max_length=260)
    note: str = Field(default="", max_length=200)


class FeedBody(BaseModel):
    name: str = Field(min_length=1, max_length=60, pattern=r"^[\w .-]+$")
    text: str = Field(min_length=1, max_length=8_000_000)
    format: str = Field(default="auto", pattern="^(auto|text|csv|misp|stix)$")
    ttl_days: int = Field(default=30, ge=0, le=3650)


class IocImport(BaseModel):
    text: str = Field(min_length=1, max_length=1_000_000)


def _insert(request: Request, kind: str, value: str, note: str) -> bool:
    """Insert; returns False for a duplicate."""
    db = services(request).db
    if db.scalar("SELECT COUNT(*) FROM iocs") >= MAX_IOCS:
        raise ApiError(409, "conflict", f"the indicator list is limited to {MAX_IOCS} entries")
    if db.one("SELECT id FROM iocs WHERE kind=? AND value=?", (kind, value)):
        return False
    db.execute("INSERT INTO iocs(kind,value,note,added_by,created_at) VALUES (?,?,?,?,?)", (kind, value, note.strip(), request.state.user.username, time.time()))
    return True


@route("GET", "/iocs", "List indicators of compromise (IPs, networks, domains)", "Detection")
def list_iocs(request: Request) -> dict[str, Any]:
    q = Query(request, {"created": "created_at", "value": "value", "kind": "kind"}, "created")
    q.eq("kind", "kind", {"ip", "domain"})
    feed = qstr(request, "feed", maxlen=60)
    if feed is not None:
        q.add("feed = ?", "" if feed == "manual" else feed)
    q.add("(expires_at IS NULL OR expires_at > ?)", time.time())
    text = qstr(request, "q", maxlen=100)
    if text:
        q.add("(value LIKE ? OR note LIKE ?)", f"%{text.lower()}%", f"%{text}%")
    db = services(request).db
    total = db.scalar(f"SELECT COUNT(*) FROM iocs {q.where}", q.params)
    tail, tp = q.page_sql()
    rows = db.query(f"SELECT id, kind, value, note, added_by, created_at, feed, expires_at FROM iocs {q.where} {tail}", [*q.params, *tp])
    return paged([dict(r) for r in rows], total, q)


@route("POST", "/iocs", "Add one indicator (admin). Applies to the next analysis", "Detection", IocBody, 201, role="admin")
def add_ioc(request: Request, body: IocBody) -> dict[str, Any]:
    try:
        value = normalize(body.kind, body.value)
    except ValueError as e:
        raise ApiError(422, "validation_error", str(e)) from None
    if not _insert(request, body.kind, value, body.note):
        raise ApiError(409, "conflict", f"{value} is already on the list")
    services(request).db.audit("user", "ioc.add", f"{body.kind}:{value}")
    return {"kind": body.kind, "value": value, "note": body.note.strip()}


@route("POST", "/iocs/import", "Import indicators from text, one per line: 'value[,note]'; kind is detected (admin)", "Detection", IocImport, role="admin")
def import_iocs(request: Request, body: IocImport) -> dict[str, Any]:
    lines = [ln for ln in body.text.splitlines() if ln.strip() and not ln.lstrip().startswith("#")]
    if len(lines) > MAX_IMPORT_LINES:
        raise ApiError(413, "payload_too_large", f"at most {MAX_IMPORT_LINES} lines per import")
    added = dup = 0
    invalid: list[dict[str, Any]] = []
    for n, ln in enumerate(lines, 1):
        raw, _, note = ln.partition(",")
        raw = raw.strip()
        try:
            kind = guess_kind(raw)
            value = normalize(kind, raw)
        except ValueError as e:
            invalid.append({"line": n, "text": raw[:80], "reason": str(e)})
            continue
        if _insert(request, kind, value, note[:200]):
            added += 1
        else:
            dup += 1
    services(request).db.audit("user", "ioc.import", "", {"added": added, "duplicates": dup, "invalid": len(invalid)})
    return {"added": added, "duplicates": dup, "invalid": invalid[:50], "invalid_total": len(invalid)}


@route("DELETE", "/iocs/{id:int}", "Remove an indicator (admin)", "Detection", role="admin")
def delete_ioc(request: Request) -> dict[str, Any]:
    iid = int(request.path_params["id"])
    db = services(request).db
    row = db.one("SELECT kind, value FROM iocs WHERE id=?", (iid,))
    if row is None:
        raise ApiError(404, "not_found", "indicator not found")
    db.execute("DELETE FROM iocs WHERE id=?", (iid,))
    db.audit("user", "ioc.delete", f"{row['kind']}:{row['value']}")
    return {"deleted": iid}


@route("POST", "/iocs/feeds", "Import a threat-intelligence feed file (text, CSV, MISP JSON or STIX 2 bundle). Replaces the previous import of the same feed name (admin)", "Detection", FeedBody, role="admin")
def import_feed(request: Request, body: FeedBody) -> dict[str, Any]:
    db = services(request).db
    try:
        res = parse_feed(body.text, body.format)
    except ValueError as e:
        raise ApiError(422, "validation_error", str(e)) from None
    if not res.entries and res.invalid == 0:
        raise ApiError(422, "no_indicators", f"no usable indicators found ({res.ignored} record(s) were of types NetShield does not match, such as hashes or URLs)")
    now = time.time()
    exp = now + body.ttl_days * 86400 if body.ttl_days else None
    with db.transaction() as c:
        c.execute("DELETE FROM iocs WHERE feed=?", (body.name,))
        c.execute("DELETE FROM iocs WHERE expires_at IS NOT NULL AND expires_at <= ?", (now,))
        current = c.execute("SELECT COUNT(*) FROM iocs").fetchone()[0]
        if current + len(res.entries) > MAX_IOCS:
            raise ApiError(409, "conflict", f"importing {len(res.entries)} entries would exceed the list limit of {MAX_IOCS}; remove other feeds first")
        before = c.total_changes
        c.executemany("INSERT OR IGNORE INTO iocs(kind,value,note,added_by,created_at,feed,expires_at) VALUES (?,?,?,?,?,?,?)",
                      [(k, v, n, request.state.user.username, now, body.name, exp) for k, v, n in res.entries])
        added = c.total_changes - before
        c.execute("INSERT OR REPLACE INTO ioc_feeds(name,format,ttl_days,imported_at,imported_by,parsed,added,skipped_existing,invalid) VALUES (?,?,?,?,?,?,?,?,?)",
                  (body.name, res.format, body.ttl_days, now, request.state.user.username, len(res.entries), added, len(res.entries) - added, res.invalid))
    db.audit("user", "ioc.feed_import", f"feed:{body.name}", {"format": res.format, "parsed": len(res.entries), "added": added, "invalid": res.invalid, "ttl_days": body.ttl_days})
    return {"name": body.name, "format": res.format, "parsed": len(res.entries), "added": added, "skipped_existing": len(res.entries) - added, "invalid": res.invalid,
            "ignored_other_types": res.ignored, "truncated": res.truncated, "examples": res.examples, "expires_at": exp,
            "note": "Applies to the next analysis. Re-analyze captures to match them against the new indicators."}


@route("GET", "/iocs/feeds", "List imported feeds with their live indicator counts", "Detection")
def list_feeds(request: Request) -> dict[str, Any]:
    """Paged like every other list: the number of feeds is small today, and a response that grows with the table is
    the same bug whether the table has three rows or three thousand."""
    db = services(request).db
    now = time.time()
    # ioc_feeds is keyed by name, so the shared Query helper's "id DESC" tie-break does not apply here
    size = qint(request, "page_size", 50, 1, 200) or 50
    page = qint(request, "page", 1, 1, 10 ** 6) or 1
    total = int(db.scalar("SELECT COUNT(*) FROM ioc_feeds") or 0)
    rows = db.query("SELECT f.*, (SELECT COUNT(*) FROM iocs i WHERE i.feed=f.name AND (i.expires_at IS NULL OR i.expires_at>?)) AS live, "
                    "(SELECT MIN(expires_at) FROM iocs i WHERE i.feed=f.name) AS expires_at FROM ioc_feeds f "
                    "ORDER BY f.imported_at DESC LIMIT ? OFFSET ?", (now, size, (page - 1) * size))
    manual = db.scalar("SELECT COUNT(*) FROM iocs WHERE feed=''")
    return {"items": [{**dict(r), "expired": r["expires_at"] is not None and r["expires_at"] <= now} for r in rows],
            "total": total, "page": page, "page_size": size, "pages": max(1, -(-total // size)),
            "manual_entries": manual}


@route("DELETE", "/iocs/feeds/{name}", "Remove a feed and all of its indicators (admin)", "Detection", role="admin")
def delete_feed(request: Request) -> dict[str, Any]:
    name = request.path_params["name"]
    db = services(request).db
    if db.one("SELECT 1 FROM ioc_feeds WHERE name=?", (name,)) is None:
        raise ApiError(404, "not_found", "feed not found")
    with db.transaction() as c:
        n = c.execute("DELETE FROM iocs WHERE feed=?", (name,)).rowcount
        c.execute("DELETE FROM ioc_feeds WHERE name=?", (name,))
    db.audit("user", "ioc.feed_delete", f"feed:{name}", {"indicators": n})
    return {"deleted": name, "indicators_removed": n}
