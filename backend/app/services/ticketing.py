"""Push a finding or incident into a ticketing or chat system: Jira, Slack, or a generic JSON webhook.

The point is that an analyst never re-types a finding. One click sends the same facts the case file shows: rule id,
severity, entity, capture, evidence reference, and a link back into NetShield.

Deliberate limits:
* **Push only.** Tickets are created and their external key recorded; status is not synced back (that would need a
  per-vendor poller and per-vendor auth scopes). ``status`` stays ``created`` until a human closes the loop.
* **No retries.** A failed push is recorded as failed with the server's answer. Re-pushing is the retry, and it is
  deliberate, so a flaky network cannot create a duplicate ticket behind your back.
* **Secrets are stored locally** in the SQLite file and never returned by the API (masked on read).
"""
from __future__ import annotations

import json
import time
import urllib.error
import urllib.request
from typing import Any

TIMEOUT = 15.0
KINDS = ("jira", "slack", "webhook")


class TicketError(RuntimeError):
    pass


def ensure_schema(db: Any) -> None:
    db.execute("""CREATE TABLE IF NOT EXISTS ticket_targets (
        name TEXT PRIMARY KEY, kind TEXT NOT NULL, url TEXT NOT NULL, project_key TEXT NOT NULL DEFAULT '',
        username TEXT NOT NULL DEFAULT '', secret TEXT NOT NULL DEFAULT '', enabled INTEGER NOT NULL DEFAULT 1,
        created_at REAL NOT NULL)""")
    db.execute("""CREATE TABLE IF NOT EXISTS ticket_links (
        id INTEGER PRIMARY KEY AUTOINCREMENT, target TEXT NOT NULL, finding_id INTEGER, incident_id INTEGER,
        external_key TEXT NOT NULL DEFAULT '', url TEXT NOT NULL DEFAULT '', status TEXT NOT NULL,
        detail TEXT NOT NULL DEFAULT '', created_by TEXT NOT NULL DEFAULT '', created_at REAL NOT NULL)""")


def _finding(db: Any, finding_id: int) -> dict[str, Any]:
    row = db.one("""SELECT f.*, c.name AS filename FROM findings f LEFT JOIN capture_sessions c ON c.id=f.capture_id WHERE f.id=?""", (finding_id,))
    if row is None:
        raise TicketError(f"finding {finding_id} does not exist")
    return dict(row)


def _incident(db: Any, incident_id: int) -> dict[str, Any]:
    row = db.one("SELECT * FROM incidents WHERE id=?", (incident_id,))
    if row is None:
        raise TicketError(f"incident {incident_id} does not exist")
    return dict(row)


def _summary(f: dict[str, Any]) -> str:
    return f"[{str(f.get('severity','')).upper()}] {f.get('rule_id')} {f.get('title')} on {f.get('src_ip') or '?'}"


def _destinations(f: dict[str, Any]) -> str:
    raw = f.get("dst_ips") or "[]"
    try:
        dst = json.loads(raw) if isinstance(raw, str) else raw
    except ValueError:
        dst = []
    return ", ".join(str(d) for d in dst[:4]) or "-"


def _description(f: dict[str, Any], base_url: str) -> str:
    lines = [
        f"Rule: {f['rule_id']} - {f['title']}",
        f"Severity: {f['severity']}  Risk: {f.get('risk_score')}",
        f"Entity: {f.get('src_ip') or '-'} -> {_destinations(f)}",
        f"Capture: {f.get('filename') or '-'} (id {f.get('capture_id')})",
        f"Detected: {time.strftime('%Y-%m-%d %H:%M:%SZ', time.gmtime(f.get('created_at') or time.time()))}",
        "",
        str(f.get("summary") or ""),
        "",
        f"Evidence: {f.get('evidence') or 'see finding'}",
        f"Open in NetShield: {base_url}/#/findings/{f['id']}",
    ]
    return "\n".join(lines)


def build_request(target: dict[str, Any], payload_row: dict[str, Any], base_url: str = "") -> tuple[str, dict[str, str], bytes]:
    """Return (url, headers, body) for one push. Pure: no network, so it can be asserted in tests."""
    kind = target["kind"]
    if kind == "jira":
        prio = {"critical": "Highest", "high": "High", "medium": "Medium", "low": "Low"}.get(payload_row["severity"], "Medium")
        doc: dict[str, Any] = {"fields": {"project": {"key": target.get("project_key") or ""},
                          "issuetype": {"name": "Bug"},
                          "summary": _summary(payload_row)[:250],
                          "description": _description(payload_row, base_url),
                          "labels": ["netshield", payload_row["rule_id"].lower()],
                          "priority": {"name": prio}}}
        headers = {"Content-Type": "application/json"}
        if target.get("username"):
            import base64

            headers["Authorization"] = "Basic " + base64.b64encode(f"{target['username']}:{target.get('secret') or ''}".encode()).decode()
        elif target.get("secret"):
            headers["Authorization"] = "Bearer " + target["secret"]
        return target["url"].rstrip("/") + "/rest/api/3/issue", headers, json.dumps(doc).encode()
    if kind == "slack":
        text = f"*{_summary(payload_row)}*\n{payload_row.get('summary') or ''}\nCapture {payload_row.get('filename') or '-'} | risk {payload_row.get('risk_score')}"
        doc = {"text": text[:3000], "blocks": [{"type": "section", "text": {"type": "mrkdwn", "text": text[:2900]}}]}
        if base_url:
            doc["blocks"].append({"type": "context", "elements": [{"type": "mrkdwn", "text": f"<{base_url}/#/findings/{payload_row['id']}|Open in NetShield>"}]})
        return target["url"], {"Content-Type": "application/json"}, json.dumps(doc).encode()
    doc = {"source": "netshield", "finding": {k: payload_row.get(k) for k in
           ("id", "rule_id", "title", "severity", "risk_score", "src_ip", "dst_ips", "capture_id", "summary", "evidence")},
           "link": f"{base_url}/#/findings/{payload_row['id']}" if base_url else ""}
    headers = {"Content-Type": "application/json"}
    if target.get("secret"):
        headers["Authorization"] = "Bearer " + target["secret"]
    return target["url"], headers, json.dumps(doc).encode()


def _post(url: str, headers: dict[str, str], body: bytes) -> tuple[int, str]:
    req = urllib.request.Request(url, data=body, headers=headers, method="POST")
    try:
        with urllib.request.urlopen(req, timeout=TIMEOUT) as r:  # noqa: S310 - operator-configured URL
            return r.status, r.read(65536).decode("utf-8", "replace")
    except urllib.error.HTTPError as exc:
        return exc.code, exc.read(4096).decode("utf-8", "replace")
    except (urllib.error.URLError, TimeoutError, OSError) as exc:
        return 0, f"cannot reach {url}: {exc}"


def push(db: Any, target_name: str, finding_id: int | None = None, incident_id: int | None = None,
         base_url: str = "", user: str = "", box: Any = None) -> dict[str, Any]:
    ensure_schema(db)
    t = db.one("SELECT * FROM ticket_targets WHERE name=?", (target_name,))
    if t is None:
        raise TicketError(f"no ticket target named {target_name!r}")
    target = dict(t)
    if box is not None and target.get("secret"):
        target["secret"] = box.open(target["secret"])
    if not target["enabled"]:
        raise TicketError(f"ticket target {target_name!r} is disabled")
    if finding_id is not None:
        row = _finding(db, finding_id)
    elif incident_id is not None:
        _incident(db, incident_id)
        frow = db.one("SELECT * FROM findings WHERE incident_id=? ORDER BY risk_score DESC LIMIT 1", (incident_id,))
        if frow is None:
            raise TicketError(f"incident {incident_id} has no finding to describe")
        row = dict(frow)
    else:
        raise TicketError("a finding_id or incident_id is required")
    url, headers, body = build_request(target, row, base_url)
    status, answer = _post(url, headers, body)
    ok = 200 <= status < 300
    key = ""
    if ok:
        try:
            doc = json.loads(answer)
            key = str(doc.get("key") or doc.get("id") or doc.get("ts") or "")
        except ValueError:
            key = ""
    detail = "" if ok else f"HTTP {status}: {answer.strip()[:300]}"
    db.execute("""INSERT INTO ticket_links(target,finding_id,incident_id,external_key,url,status,detail,created_by,created_at)
                  VALUES (?,?,?,?,?,?,?,?,?)""",
               (target_name, finding_id, incident_id, key, target["url"], "created" if ok else "failed", detail, user, time.time()))
    return {"target": target_name, "kind": target["kind"], "status": "created" if ok else "failed",
            "external_key": key, "http_status": status, "detail": detail}
