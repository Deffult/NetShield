"""TAXII 2.1 client: pull intel from a collection the operator already subscribes to.

TAXII 2.1 is the transport under STIX: a server advertises an API root, lists collections, and serves objects with
pagination (``added_after`` plus a ``more`` link). This client implements that flow - discovery, collection list,
paged object download - and turns STIX indicators into NetShield's own indicator list, so a subscribed feed becomes
IOC matching without copy-paste.

Deliberate limits, enforced in code:
* **Indicators only.** Understood patterns are ``[ipv4-addr:value = '...']``, ``[ipv6-addr:value = '...']``,
  ``[domain-name:value = '...']`` and ``[ipv4-addr:value IN ('a','b')]``. Complex boolean patterns and other SCO
  types are counted as unsupported, never guessed at.
* **Bounded.** Page size, page count and total objects are capped, so a broken or hostile server cannot make the
  client loop for ever.
* **Credentials are stored as given.** The source row keeps the password/token in the local SQLite file in clear
  text, like the other channel secrets in this build; the API never returns it.
"""
from __future__ import annotations

import base64
import json
import re
import time
import urllib.error
import urllib.request
from typing import Any
from urllib.parse import urlencode

MAX_PAGES = 40
MAX_OBJECTS = 20_000
PAGE_LIMIT = 500
TIMEOUT = 20.0

SINGLE = re.compile(r"^\[(ipv4-addr|ipv6-addr|domain-name):value\s*=\s*'([^']+)'\]$")
IN_LIST = re.compile(r"^\[ipv4-addr:value\s+IN\s+\(([^)]*)\)\]$")


class TaxiiError(RuntimeError):
    pass


def ensure_schema(db: Any) -> None:
    db.execute("""CREATE TABLE IF NOT EXISTS taxii_sources (
        name TEXT PRIMARY KEY, api_root TEXT NOT NULL, collection_id TEXT NOT NULL,
        username TEXT NOT NULL DEFAULT '', secret TEXT NOT NULL DEFAULT '', enabled INTEGER NOT NULL DEFAULT 1,
        ttl_days INTEGER NOT NULL DEFAULT 30, last_poll REAL, last_status TEXT NOT NULL DEFAULT '', last_error TEXT NOT NULL DEFAULT '',
        created_at REAL NOT NULL)""")


def _get(url: str, headers: dict[str, str]) -> dict[str, Any]:
    req = urllib.request.Request(url, headers={"Accept": "application/taxii+json;version=2.1", **headers})
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as r:  # noqa: S310 - operator-configured URL
            body = r.read(8 * 1024 * 1024)
    except urllib.error.HTTPError as exc:
        raise TaxiiError(f"server answered HTTP {exc.code} for {url}") from None
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        raise TaxiiError(f"cannot reach {url}: {exc}") from None
    try:
        data = json.loads(body)
    except ValueError:
        raise TaxiiError(f"server returned something that is not JSON at {url}") from None
    if not isinstance(data, dict):
        raise TaxiiError(f"server returned an unexpected document at {url}")
    return data


def _auth(source: dict[str, Any]) -> dict[str, str]:
    if source.get("username"):
        token = base64.b64encode(f"{source['username']}:{source.get('secret') or ''}".encode()).decode()
        return {"Authorization": f"Basic {token}"}
    if source.get("secret"):
        return {"Authorization": f"Bearer {source['secret']}"}
    return {}


def discover(api_root: str, headers: dict[str, str] | None = None) -> dict[str, Any]:
    """TAXII discovery document: title and the collections this server offers."""
    root = api_root.rstrip("/")
    doc = _get(root + "/", headers or {})
    cols = doc.get("collections") or []
    return {"title": doc.get("title") or root,
            "description": doc.get("description") or "",
            "api_roots": doc.get("api_roots") or [],
            "collections": [{"id": c.get("id"), "title": c.get("title"), "can_read": c.get("can_read", True)}
                            for c in cols if isinstance(c, dict) and c.get("id")]}


def _next_page(api_root: str, base: str, params: dict[str, str], doc: dict[str, Any]) -> str | None:
    """TAXII 2.1 pagination: `more: true` plus a `next` token, which is sent back as a query parameter.
    A server that instead hands a full or relative URL in `more` is followed too; anything else ends the loop."""
    more = doc.get("more")
    if more is True:
        token = doc.get("next")
        if token in (None, ""):
            return None
        return base + "?" + urlencode({**params, "next": str(token)})
    if isinstance(more, str) and more:
        if more.startswith("http"):
            return more
        return f"{api_root.rstrip('/')}/{more.lstrip('/')}"
    return None


def fetch_objects(api_root: str, collection_id: str, headers: dict[str, str] | None = None,
                  added_after: str | None = None, max_objects: int = MAX_OBJECTS) -> tuple[list[dict[str, Any]], dict[str, Any]]:
    """Page through one collection. Returns (objects, stats)."""
    base = f"{api_root.rstrip('/')}/collections/{collection_id}/objects/"
    params: dict[str, str] = {"limit": str(PAGE_LIMIT)}
    if added_after:
        params["added_after"] = added_after
    url: str | None = base + "?" + urlencode(params)
    objects: list[dict[str, Any]] = []
    pages = 0
    truncated = False
    while url:
        if pages >= MAX_PAGES or len(objects) >= max_objects:
            truncated = True
            break
        doc = _get(url, headers or {})
        batch = doc.get("objects") or []
        if not isinstance(batch, list):
            raise TaxiiError("server returned a non-list 'objects' field")
        objects.extend(o for o in batch if isinstance(o, dict))
        pages += 1
        url = _next_page(api_root, base, params, doc)
    kept = objects[:max_objects]
    return kept, {"pages": pages, "objects": len(kept), "truncated": truncated or len(objects) > len(kept)}


def indicators_from_objects(objects: list[dict[str, Any]]) -> tuple[list[dict[str, str]], dict[str, int]]:
    """Turn STIX indicator objects into {kind, value, note}. Anything else is counted, not guessed."""
    out: list[dict[str, str]] = []
    seen: set[tuple[str, str]] = set()
    stats = {"objects": len(objects), "indicators": 0, "parsed": 0, "unsupported_pattern": 0, "not_indicator": 0}
    for o in objects:
        if o.get("type") != "indicator":
            stats["not_indicator"] += 1
            continue
        stats["indicators"] += 1
        pattern = str(o.get("pattern") or "").strip()
        note = str(o.get("name") or o.get("id") or "")[:200]
        pairs: list[tuple[str, str]] = []
        m = SINGLE.match(pattern)
        if m:
            sco, raw = m.group(1), m.group(2).strip()
            pairs.append(("domain", raw.lower()) if sco == "domain-name" else ("ip", raw))
        else:
            m = IN_LIST.match(pattern)
            if m:
                for part in m.group(1).split(","):
                    v = part.strip().strip("'").strip()
                    if v:
                        pairs.append(("ip", v))
        if not pairs:
            stats["unsupported_pattern"] += 1
            continue
        for kind, value in pairs:
            if (kind, value) in seen:
                continue
            seen.add((kind, value))
            out.append({"kind": kind, "value": value, "note": note})
            stats["parsed"] += 1
    return out, stats


def save_source(db: Any, name: str, api_root: str, collection_id: str, username: str, secret: str,
                enabled: bool, ttl_days: int, box: Any = None) -> None:
    ensure_schema(db)
    if box is not None:
        secret = box.seal(secret)
    now = time.time()
    db.execute("""INSERT INTO taxii_sources(name,api_root,collection_id,username,secret,enabled,ttl_days,created_at)
                  VALUES (?,?,?,?,?,?,?,?)
                  ON CONFLICT(name) DO UPDATE SET api_root=excluded.api_root, collection_id=excluded.collection_id,
                  username=excluded.username, secret=excluded.secret, enabled=excluded.enabled, ttl_days=excluded.ttl_days""",
               (name, api_root.rstrip("/"), collection_id, username, secret, 1 if enabled else 0, ttl_days, now))


def poll(db: Any, source: dict[str, Any], box: Any = None) -> dict[str, Any]:
    """Pull one configured source into the indicator list. Raises TaxiiError on transport failure."""
    ensure_schema(db)
    if box is not None and source.get("secret"):
        source = {**source, "secret": box.open(source["secret"])}
    headers = _auth(source)
    objects, fetch_stats = fetch_objects(source["api_root"], source["collection_id"], headers)
    indicators, stats = indicators_from_objects(objects)
    now = time.time()
    ttl = int(source.get("ttl_days") or 30)
    added = existing = 0
    for ind in indicators:
        if db.one("SELECT 1 FROM iocs WHERE kind=? AND value=?", (ind["kind"], ind["value"])):
            existing += 1
            continue
        db.execute("INSERT INTO iocs(kind,value,note,added_by,created_at,feed,expires_at) VALUES (?,?,?,?,?,?,?)",
                   (ind["kind"], ind["value"], ind["note"], "taxii", now, source["name"], now + ttl * 86400))
        added += 1
    db.execute("INSERT OR REPLACE INTO ioc_feeds(name,format,ttl_days,imported_at,imported_by,parsed,added,skipped_existing,invalid) VALUES (?,?,?,?,?,?,?,?,?)",
               (source["name"], "stix", ttl, now, "taxii", stats["indicators"], added, existing, stats["unsupported_pattern"]))
    db.execute("UPDATE taxii_sources SET last_poll=?, last_status='ok', last_error='' WHERE name=?", (now, source["name"]))
    return {"source": source["name"], "fetched": fetch_stats, "parsed": stats, "added": added, "skipped_existing": existing}


def record_failure(db: Any, name: str, message: str) -> None:
    ensure_schema(db)
    db.execute("UPDATE taxii_sources SET last_poll=?, last_status='error', last_error=? WHERE name=?", (time.time(), message[:400], name))
