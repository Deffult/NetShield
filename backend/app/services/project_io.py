"""Whole-project export and import.

An export is one JSON document with the project's analysis results: capture metadata, findings, incidents, assets,
investigation notes and triage state. It moves a project between NetShield instances or into an archive without
carrying the capture files themselves.

What it deliberately does not do, and says in the bundle:
* **No capture bytes.** Capture files are large; the bundle names them and their SHA-256 so the operator can copy them
  (or restore a backup) and verify they match.
* **No secrets.** Users, roles, integrations, indicators and audit history are instance-level and are not exported.
* **No live state.** A capture that was mid-analysis when exported is imported as ``imported`` and can be re-analysed.
"""
from __future__ import annotations

import json
import re

import time
from typing import Any

BUNDLE_VERSION = 1


class ProjectIOError(RuntimeError):
    def __init__(self, status: int, message: str):
        super().__init__(message)
        self.status, self.message = status, message


# Redaction defaults chosen by the operator's instruction: an export leaves the building, so identifying values are
# replaced with stable pseudonyms unless the exporter explicitly opts out. The mapping is per export, so the same value
# gets the same pseudonym inside one bundle, and different bundles cannot be trivially joined.
REDACTED_FIELDS = {
    "ip": ("src_ip", "dst_ip", "device_ip", "ip", "src_ips", "dst_ips", "peer_ip", "victim_ip", "host_ip",
           "client_ip", "server_ip", "source_ip", "target_ip", "resolver_ip", "attacker_ip", "ip_address",
           # list fields that hold addresses: found by dumping a real report, not by guessing
           "targets", "peers", "addresses", "ips", "host_ips", "local_ips", "remote_ips"),
    "mac": ("mac", "src_mac", "dst_mac"),
    "hostname": ("hostname", "host", "device_name", "dns_name"),
    "username": ("username", "user", "author", "actor", "owner", "created_by"),
}
REDACTION_DEFAULTS = {"ip": True, "mac": True, "hostname": True, "username": True}


class Redactor:
    """Replaces identifying values with stable pseudonyms: ip-1, mac-2, host-3, user-4."""

    def __init__(self, enabled: dict[str, bool] | None = None):
        self.enabled = {**REDACTION_DEFAULTS, **(enabled or {})}
        self._maps: dict[str, dict[str, str]] = {k: {} for k in REDACTED_FIELDS}
        self.counts: dict[str, int] = {k: 0 for k in REDACTED_FIELDS}

    def _value(self, kind: str, value: Any) -> Any:
        if not self.enabled.get(kind) or not isinstance(value, str) or not value:
            return value
        m = self._maps[kind]
        if value not in m:
            self.counts[kind] += 1
            m[value] = f"{kind}-{self.counts[kind]}"
        return m[value]

    def _kind_for(self, field: str) -> str | None:
        for kind, names in REDACTED_FIELDS.items():
            if field in names:
                return kind
        return None

    IP_RE = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
    MAC_RE = re.compile(r"\b(?:[0-9a-fA-F]{2}:){5}[0-9a-fA-F]{2}\b")

    def _text(self, value: str) -> str:
        """Addresses also appear inside prose and JSON blobs (titles, summaries, evidence), so they are replaced there
        too, using the same pseudonyms, or the export would leak exactly what it claims to protect."""
        if self.enabled.get("ip"):
            value = self.IP_RE.sub(lambda m: str(self._value("ip", m.group(0))), value)
        if self.enabled.get("mac"):
            value = self.MAC_RE.sub(lambda m: str(self._value("mac", m.group(0))), value)
        return value

    def walk(self, obj: Any, field: str = "") -> Any:
        """Redact recursively. JSON-encoded list fields (src_ips, dst_ips) are decoded, redacted and re-encoded."""
        if isinstance(obj, dict):
            return {k: self.walk(v, k) for k, v in obj.items()}
        if isinstance(obj, list):
            return [self.walk(v, field) for v in obj]
        kind = self._kind_for(field)
        if kind is None:
            return self._text(obj) if isinstance(obj, str) else obj
        if isinstance(obj, str) and obj[:1] in ("[", "{"):
            try:
                decoded = json.loads(obj)
            except ValueError:
                return self._value(kind, obj)
            return json.dumps(self.walk(decoded, field), separators=(",", ":"))
        return self._value(kind, obj)


def redact_obj(obj: Any, fields: dict[str, bool] | None = None) -> tuple[Any, dict[str, int]]:
    """Redact any structure with the export rules. Returns the redacted copy and how many values each class replaced."""
    r = Redactor(fields)
    return r.walk(obj), r.counts


def export_project(db: Any, project_id: int, redact: bool = True,
                   redact_fields: dict[str, bool] | None = None) -> dict[str, Any]:
    p = db.one("SELECT * FROM projects WHERE id=?", (project_id,))
    if p is None:
        raise ProjectIOError(404, "project not found")
    captures = db.query("SELECT id, source, name, file_size, sha256, status, packets_total, packets_parsed, packets_malformed, stats, created_at FROM capture_sessions WHERE project_id=? ORDER BY id", (project_id,))
    findings = db.query("SELECT * FROM findings WHERE project_id=? ORDER BY id", (project_id,))
    incidents = db.query("SELECT * FROM incidents WHERE project_id=? ORDER BY id", (project_id,))
    assets = db.query("SELECT * FROM assets WHERE project_id=? ORDER BY id", (project_id,))
    notes = db.query("""SELECT n.* FROM investigation_notes n JOIN incidents i ON i.id = n.incident_id WHERE i.project_id=? ORDER BY n.id""", (project_id,))
    bundle = {
        "bundle_version": BUNDLE_VERSION,
        "exported_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "bundle_notes": [
            "Capture files are not in this bundle: copy them from the source data directory and check them against the sha256 recorded here.",
            "Users, roles, integrations, indicators and the audit log are instance-level and are not exported.",
        ],
        "project": {k: p[k] for k in ("name", "description", "created_at", "updated_at")},
        "captures": [dict(r) for r in captures],
        "findings": [dict(r) for r in findings],
        "incidents": [dict(r) for r in incidents],
        "assets": [dict(r) for r in assets],
        "investigation_notes": [dict(r) for r in notes],
    }
    redactor = Redactor(redact_fields) if redact else None
    if redactor is not None:
        bundle = redactor.walk(bundle)
        bundle["redaction"] = {
            "applied": True,
            "fields": redactor.enabled,
            "pseudonyms": redactor.counts,
            "note": ("Identifying values are replaced with pseudonyms (ip-1, mac-1, host-1, user-1) so the bundle can be "
                     "shared without exposing the network's addressing or people. The same value gets the same pseudonym "
                     "within this bundle only. The database is unchanged: this is an export-time view. A redacted bundle "
                     "imports cleanly, but it imports pseudonyms, not the original values."),
        }
    else:
        bundle["redaction"] = {"applied": False, "note": "Export redaction was explicitly turned off for this bundle."}
    return bundle


def _table_columns(c: Any, table: str) -> set[str]:
    """The columns the database actually has. A bundle's keys are data and never reach the SQL text."""
    return {str(r[1]) for r in c.execute(f"PRAGMA table_info({table})")}


def _insert_row(c: Any, table: str, data: dict[str, Any], *, drop: tuple[str, ...] = ("id",)) -> int:
    """Insert one bundle row, keeping only the columns this build's table has.

    A bundle written by another version carries keys this one does not know; a hand-edited one carries keys that were
    never column names. Both used to be interpolated into the INSERT's column list, so an unknown key was either a 500
    or a chance to rewrite the statement. The table decides which keys are columns now, and an unusable row is a 422.
    """
    known = _table_columns(c, table)
    row = {k: v for k, v in data.items() if k not in drop and k in known}
    if not row:
        raise ProjectIOError(422, f"the bundle carries no usable column for {table}")
    cols = ",".join(row)
    marks = ",".join("?" * len(row))
    return int(c.execute(f"INSERT INTO {table}({cols}) VALUES ({marks})", tuple(row.values())).lastrowid)


def import_project(db: Any, bundle: dict[str, Any], name: str | None, actor: str) -> dict[str, Any]:
    if bundle.get("bundle_version") != BUNDLE_VERSION:
        raise ProjectIOError(422, f"this bundle is version {bundle.get('bundle_version')}; this build reads version {BUNDLE_VERSION}")
    proj = bundle.get("project") or {}
    target = (name or proj.get("name") or "").strip()
    if not target:
        raise ProjectIOError(422, "the bundle has no project name and none was given")
    if db.one("SELECT 1 FROM projects WHERE name=?", (target,)):
        raise ProjectIOError(409, f"a project named {target!r} already exists; give a different name with ?name=")
    now = time.time()
    pid = db.execute("INSERT INTO projects(name,description,created_at,updated_at) VALUES (?,?,?,?)", (target, proj.get("description") or "", now, now))
    cap_map: dict[int, int] = {}
    inc_map: dict[int, int] = {}
    with db.transaction() as c:
        for cap in bundle.get("captures", []):
            cur = c.execute("""INSERT INTO capture_sessions(project_id,source,name,file_size,sha256,status,packets_total,packets_parsed,packets_malformed,stats,created_at)
                               VALUES (?,?,?,?,?,?,?,?,?,?,?)""",
                            (pid, cap.get("source") or "pcap", cap.get("name") or "imported.pcap", cap.get("file_size") or 0, cap.get("sha256"),
                             "imported", cap.get("packets_total") or 0, cap.get("packets_parsed") or 0, cap.get("packets_malformed") or 0,
                             cap.get("stats") or "{}", cap.get("created_at") or now))
            cap_map[int(cap["id"])] = int(cur.lastrowid)
        for inc in bundle.get("incidents", []):
            capture_id = cap_map.get(int(inc["capture_id"]))
            if capture_id is None:
                raise ProjectIOError(422, f"incident {inc.get('id')} refers to capture {inc.get('capture_id')}, which the bundle does not contain")
            row = {k: v for k, v in dict(inc).items() if k != "id"}
            row["project_id"] = pid
            row["capture_id"] = capture_id
            inc_map[int(inc["id"])] = _insert_row(c, "incidents", row)
        for f in bundle.get("findings", []):
            capture_id = cap_map.get(int(f["capture_id"]))
            if capture_id is None:
                raise ProjectIOError(422, f"finding {f.get('id')} refers to capture {f.get('capture_id')}, which the bundle does not contain")
            row = {k: v for k, v in dict(f).items() if k != "id"}
            row["project_id"] = pid
            row["capture_id"] = capture_id
            row["incident_id"] = inc_map.get(int(f["incident_id"])) if f.get("incident_id") else None
            _insert_row(c, "findings", row)
        for a in bundle.get("assets", []):
            row = {k: v for k, v in dict(a).items() if k != "id"}
            row["project_id"] = pid
            _insert_row(c, "assets", row)
        for n in bundle.get("investigation_notes", []):
            new_incident = inc_map.get(int(n["incident_id"]))
            if new_incident is None:
                continue
            row = {k: v for k, v in dict(n).items() if k != "id"}
            row["incident_id"] = new_incident
            _insert_row(c, "investigation_notes", row)
    counts = {k: len(bundle.get(k, [])) for k in ("captures", "findings", "incidents", "assets", "investigation_notes")}
    db.audit(actor, "project.import", f"project:{pid}", {"name": target, **counts})
    return {"project_id": pid, "name": target, "imported": counts,
            "note": "Capture files are not in the bundle; copy them into the data directory and verify their sha256 before re-analysing."}
