"""Indicator-of-compromise list (known-bad IPs, networks and domains) used by rule NS-R010."""
from __future__ import annotations

import ipaddress
import re
import time
from typing import Any

from pydantic import BaseModel, Field
from starlette.requests import Request

from ..common import ApiError, Query, paged, qstr, route, services

MAX_IOCS = 50_000
MAX_IMPORT_LINES = 5_000
LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")


class IocBody(BaseModel):
    kind: str = Field(pattern="^(ip|domain)$")
    value: str = Field(min_length=1, max_length=260)
    note: str = Field(default="", max_length=200)


class IocImport(BaseModel):
    text: str = Field(min_length=1, max_length=1_000_000)


def normalize(kind: str, value: str) -> str:
    """Return the canonical form or raise ValueError with a message that says what is wrong."""
    v = value.strip().lower()
    if kind == "ip":
        try:
            if "/" in v:
                net = ipaddress.ip_network(v, strict=False)
                if net.prefixlen < (8 if net.version == 4 else 32):
                    raise ValueError(f"network {net} is too broad to be a useful indicator (minimum /8 for IPv4, /32 for IPv6)")
                return str(net)
            return str(ipaddress.ip_address(v))
        except ValueError as e:
            if "too broad" in str(e):
                raise
            raise ValueError("not a valid IP address or CIDR network") from None
    v = v.removeprefix("*.").rstrip(".")
    if len(v) > 253 or "." not in v or not all(LABEL.match(x) for x in v.split(".")):
        raise ValueError("not a valid domain name (need at least two labels, letters/digits/hyphens)")
    if not any(c.isalpha() for c in v.rsplit(".", 1)[1]):
        raise ValueError("not a valid domain name (the last label must contain a letter; a mistyped IP address looks like this)")
    return v


def guess_kind(value: str) -> str:
    v = value.strip()
    try:
        ipaddress.ip_network(v, strict=False)
        return "ip"
    except ValueError:
        return "domain"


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
    text = qstr(request, "q", maxlen=100)
    if text:
        q.add("(value LIKE ? OR note LIKE ?)", f"%{text.lower()}%", f"%{text}%")
    db = services(request).db
    total = db.scalar(f"SELECT COUNT(*) FROM iocs {q.where}", q.params)
    tail, tp = q.page_sql()
    rows = db.query(f"SELECT id, kind, value, note, added_by, created_at FROM iocs {q.where} {tail}", [*q.params, *tp])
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
