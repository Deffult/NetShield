"""OpenSearch / Elasticsearch export: findings and incidents as bulk documents with stable ids.

Two properties matter more than the document format:

* **Resumable without duplicating.** Every document has a deterministic id derived from what it is - ``finding:<id>`` or
  ``incident:<id>`` - and is written with the bulk ``index`` action, which overwrites that id. Re-running an export over
  the same range therefore rewrites the same documents instead of appending copies, so a run that died halfway is fixed by
  running it again. There is no cursor to lose and no server-side state to reconcile.
* **A partial export is a visible failure.** OpenSearch answers a bulk request with HTTP 200 even when individual items
  failed, which is exactly how an operator ends up believing a quarter of the batch landed. Every item's own status is
  read here, ``written`` and ``failed`` are counted separately, the failures are returned with their ids and reasons, and
  the caller must treat ``ok: false`` as a failed export rather than a warning.

The index mapping is served alongside the documents so the field types are the ones this code writes, not a guess made in
the cluster.
"""
from __future__ import annotations

import base64
import json
import urllib.error
import urllib.parse
import urllib.request
from typing import Any

INDEX = "netshield-events"
MAX_DOCS = 10_000
TIMEOUT = 20
USER_AGENT = "NetShield"


def mapping() -> dict[str, Any]:
    """The index mapping for the documents below. Every field this code writes is typed here."""
    text = {"type": "text", "fields": {"keyword": {"type": "keyword", "ignore_above": 256}}}
    return {"mappings": {"dynamic": "strict", "properties": {
        "kind": {"type": "keyword"}, "doc_id": {"type": "keyword"}, "project_id": {"type": "long"},
        "capture_id": {"type": "long"}, "rule_id": {"type": "keyword"}, "title": text, "summary": text,
        "severity": {"type": "keyword"}, "risk_score": {"type": "float"}, "confidence_score": {"type": "float"},
        "status": {"type": "keyword"}, "category": {"type": "keyword"}, "first_seen": {"type": "date", "format": "epoch_second"},
        "last_seen": {"type": "date", "format": "epoch_second"}, "src_ip": {"type": "ip"}, "src_ips": {"type": "ip"},
        "dst_ips": {"type": "ip"}, "flow_count": {"type": "long"}, "finding_count": {"type": "long"},
        "mitre_ids": {"type": "keyword"}, "origin": {"type": "keyword"}, "netshield_version": {"type": "keyword"},
    }}}


def _finding_doc(f: dict[str, Any], version: str) -> dict[str, Any]:
    return {"kind": "finding", "doc_id": f"finding:{f['id']}", "netshield_version": version,
            "project_id": f.get("project_id"), "capture_id": f.get("capture_id"), "rule_id": f.get("rule_id"),
            "title": f.get("title"), "summary": f.get("summary"), "severity": f.get("severity"),
            "risk_score": f.get("risk_score"), "confidence_score": f.get("confidence_score"),
            "category": f.get("category") or "", "first_seen": f.get("first_seen"), "last_seen": f.get("last_seen"),
            "src_ip": f.get("src_ip") or None, "dst_ips": f.get("dst_ips") or [],
            "mitre_ids": [t.get("id") for t in (f.get("mitre") or []) if t.get("id")]}


def _incident_doc(i: dict[str, Any], version: str) -> dict[str, Any]:
    return {"kind": "incident", "doc_id": f"incident:{i['id']}", "netshield_version": version,
            "project_id": i.get("project_id"), "capture_id": i.get("capture_id"), "title": i.get("title"),
            "summary": i.get("summary"), "severity": i.get("severity"), "status": i.get("status"),
            "risk_score": i.get("risk_score"), "first_seen": i.get("first_seen"), "last_seen": i.get("last_seen"),
            "src_ips": i.get("src_ips") or [], "dst_ips": i.get("dst_ips") or [],
            "flow_count": i.get("flow_count"), "finding_count": i.get("finding_count"),
            "mitre_ids": [t.get("id") for t in (i.get("mitre") or []) if t.get("id")]}


def documents(findings: list[dict[str, Any]], incidents: list[dict[str, Any]], version: str = "") -> list[dict[str, Any]]:
    docs = [_finding_doc(f, version) for f in findings] + [_incident_doc(i, version) for i in incidents]
    docs.sort(key=lambda d: (d["kind"], d["doc_id"]))
    return docs[:MAX_DOCS]


def bulk_body(docs: list[dict[str, Any]], index: str = INDEX) -> str:
    """OpenSearch bulk NDJSON: an action line with the stable id, then the document. Newline-terminated."""
    out = []
    for d in docs:
        out.append(json.dumps({"index": {"_index": index, "_id": d["doc_id"]}}, separators=(",", ":")))
        out.append(json.dumps(d, separators=(",", ":"), default=str))
    return "\n".join(out) + ("\n" if out else "")


class ExportError(ValueError):
    def __init__(self, message: str):
        super().__init__(message)
        self.message = message


def check_url(url: str) -> str:
    """http(s), no embedded credentials, and no link-local / unspecified / multicast destination (cloud metadata)."""
    u = urllib.parse.urlsplit(str(url or ""))
    if u.scheme not in ("http", "https") or not u.hostname or u.username or u.password:
        raise ExportError("url must be http(s)://host[:port]/path without embedded credentials")
    host = u.hostname
    import ipaddress

    try:
        a = ipaddress.ip_address(host)
    except ValueError:
        return u.geturl()[:500]
    if a.is_link_local or a.is_unspecified or a.is_multicast:
        raise ExportError(f"destination {a} is not allowed (link-local, unspecified or multicast)")
    return u.geturl()[:500]


def push(url: str, body: str, *, auth: dict[str, str] | None = None, index: str = INDEX,
         timeout: float = TIMEOUT) -> dict[str, Any]:
    """POST the bulk payload and report per-item outcomes. Never raises for a failed export: it returns the failure."""
    target = check_url(url).rstrip("/")
    if not target.endswith("/_bulk"):
        target = f"{target}/{index}/_bulk"
    headers = {"Content-Type": "application/x-ndjson", "User-Agent": USER_AGENT}
    if auth:
        user, token = str(auth.get("username") or ""), str(auth.get("password") or "")
        bearer = str(auth.get("bearer") or "")
        if bearer:
            headers["Authorization"] = f"Bearer {bearer}"
        elif user:
            headers["Authorization"] = "Basic " + base64.b64encode(f"{user}:{token}".encode()).decode()
    req = urllib.request.Request(target, data=body.encode(), headers=headers, method="POST")
    sent = body.count("\n") // 2 if body else 0
    try:
        with urllib.request.urlopen(req, timeout=timeout) as resp:
            status, raw = resp.status, resp.read()
    except urllib.error.HTTPError as exc:
        detail = exc.read()[:500].decode("utf-8", "replace")
        return {"ok": False, "status": exc.code, "sent": sent, "written": 0, "failed": sent,
                "error": f"HTTP {exc.code}: {detail}", "failures": []}
    except Exception as exc:  # noqa: BLE001 - a refused connection is a failed export, not a crash
        return {"ok": False, "status": 0, "sent": sent, "written": 0, "failed": sent,
                "error": f"{type(exc).__name__}: {exc}", "failures": []}
    try:
        parsed = json.loads(raw or b"{}")
    except ValueError:
        return {"ok": False, "status": status, "sent": sent, "written": 0, "failed": sent,
                "error": "the response was not JSON, so what landed is unknown", "failures": []}
    items = parsed.get("items") or []
    failures: list[dict[str, Any]] = []
    written = 0
    for it in items:
        action = next(iter(it.values())) if isinstance(it, dict) and it else {}
        code = int(action.get("status") or 0)
        if 200 <= code < 300:
            written += 1
        else:
            failures.append({"id": action.get("_id"), "status": code,
                             "reason": ((action.get("error") or {}).get("reason") if isinstance(action.get("error"), dict) else action.get("error"))})
    failed = len(failures) + max(0, sent - len(items))
    return {"ok": bool(items) and not failures and not parsed.get("errors"), "status": status, "sent": sent,
            "written": written, "failed": failed, "failures": failures[:50],
            "error": "" if not failures else f"{len(failures)} document(s) were rejected by the index"}
