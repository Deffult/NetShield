"""SQLite persistence layer (stdlib sqlite3).

SQLAlchemy is not installable in the build environment, so a thin, explicit
data-access layer is used instead. Schema is created idempotently on startup and
versioned through ``schema_version`` (PRAGMA user_version).
All timestamps are stored as REAL epoch seconds in UTC.
"""
from __future__ import annotations

import json
import sqlite3
import threading
import time
from contextlib import contextmanager
from pathlib import Path
from typing import Any, Iterable, Iterator

from ..core.security import CURRENT_ACTOR

SCHEMA_VERSION = 3

SCHEMA = """
CREATE TABLE IF NOT EXISTS projects (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL UNIQUE,
  description TEXT NOT NULL DEFAULT '',
  created_at REAL NOT NULL,
  updated_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS capture_sessions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  source TEXT NOT NULL CHECK (source IN ('pcap','live')),
  name TEXT NOT NULL,
  file_path TEXT,
  file_size INTEGER NOT NULL DEFAULT 0,
  sha256 TEXT,
  interface TEXT,
  capture_filter TEXT,
  status TEXT NOT NULL DEFAULT 'uploaded',
  packets_total INTEGER NOT NULL DEFAULT 0,
  packets_parsed INTEGER NOT NULL DEFAULT 0,
  packets_malformed INTEGER NOT NULL DEFAULT 0,
  bytes_total INTEGER NOT NULL DEFAULT 0,
  first_ts REAL, last_ts REAL,
  parse_warnings TEXT NOT NULL DEFAULT '{}',
  stats TEXT NOT NULL DEFAULT '{}',
  error TEXT,
  created_at REAL NOT NULL,
  finished_at REAL
);
CREATE INDEX IF NOT EXISTS ix_capture_project ON capture_sessions(project_id);
CREATE TABLE IF NOT EXISTS analysis_jobs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  capture_id INTEGER NOT NULL REFERENCES capture_sessions(id) ON DELETE CASCADE,
  status TEXT NOT NULL DEFAULT 'queued',
  progress REAL NOT NULL DEFAULT 0,
  stage TEXT NOT NULL DEFAULT 'queued',
  packets_processed INTEGER NOT NULL DEFAULT 0,
  error TEXT,
  cancel_requested INTEGER NOT NULL DEFAULT 0,
  created_at REAL NOT NULL, started_at REAL, finished_at REAL
);
CREATE INDEX IF NOT EXISTS ix_job_capture ON analysis_jobs(capture_id);
CREATE TABLE IF NOT EXISTS devices (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  capture_id INTEGER NOT NULL REFERENCES capture_sessions(id) ON DELETE CASCADE,
  ip TEXT NOT NULL,
  mac TEXT,
  scope TEXT NOT NULL,
  first_seen REAL, last_seen REAL,
  packets_out INTEGER NOT NULL DEFAULT 0, packets_in INTEGER NOT NULL DEFAULT 0,
  bytes_out INTEGER NOT NULL DEFAULT 0, bytes_in INTEGER NOT NULL DEFAULT 0,
  UNIQUE(capture_id, ip)
);
CREATE INDEX IF NOT EXISTS ix_device_project ON devices(project_id);
CREATE TABLE IF NOT EXISTS flows (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  capture_id INTEGER NOT NULL REFERENCES capture_sessions(id) ON DELETE CASCADE,
  src_ip TEXT NOT NULL, dst_ip TEXT NOT NULL,
  src_port INTEGER, dst_port INTEGER,
  proto TEXT NOT NULL, app_proto TEXT,
  first_seen REAL NOT NULL, last_seen REAL NOT NULL,
  packets_fwd INTEGER NOT NULL, packets_rev INTEGER NOT NULL,
  bytes_fwd INTEGER NOT NULL, bytes_rev INTEGER NOT NULL,
  tcp_flags TEXT NOT NULL DEFAULT '',
  state TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS ix_flow_capture ON flows(capture_id);
CREATE INDEX IF NOT EXISTS ix_flow_src ON flows(src_ip);
CREATE INDEX IF NOT EXISTS ix_flow_dst ON flows(dst_ip);
CREATE INDEX IF NOT EXISTS ix_flow_time ON flows(first_seen);
CREATE TABLE IF NOT EXISTS traffic_buckets (
  capture_id INTEGER NOT NULL REFERENCES capture_sessions(id) ON DELETE CASCADE,
  bucket_ts REAL NOT NULL,
  packets INTEGER NOT NULL, bytes INTEGER NOT NULL,
  PRIMARY KEY (capture_id, bucket_ts)
);
CREATE TABLE IF NOT EXISTS protocol_stats (
  capture_id INTEGER NOT NULL REFERENCES capture_sessions(id) ON DELETE CASCADE,
  proto TEXT NOT NULL, packets INTEGER NOT NULL, bytes INTEGER NOT NULL,
  PRIMARY KEY (capture_id, proto)
);
CREATE TABLE IF NOT EXISTS detection_rules (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL, description TEXT NOT NULL, category TEXT NOT NULL,
  severity TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1,
  params TEXT NOT NULL DEFAULT '{}',
  updated_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS findings (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  capture_id INTEGER NOT NULL REFERENCES capture_sessions(id) ON DELETE CASCADE,
  rule_id TEXT NOT NULL,
  title TEXT NOT NULL,
  severity TEXT NOT NULL,
  src_ip TEXT, dst_ips TEXT NOT NULL DEFAULT '[]',
  first_seen REAL NOT NULL, last_seen REAL NOT NULL,
  summary TEXT NOT NULL,
  evidence TEXT NOT NULL,
  rule_score REAL NOT NULL, confidence_score REAL NOT NULL, risk_score REAL NOT NULL,
  score_breakdown TEXT NOT NULL,
  incident_id INTEGER REFERENCES incidents(id) ON DELETE SET NULL,
  created_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_finding_capture ON findings(capture_id);
CREATE INDEX IF NOT EXISTS ix_finding_rule ON findings(rule_id);
CREATE INDEX IF NOT EXISTS ix_finding_incident ON findings(incident_id);
CREATE INDEX IF NOT EXISTS ix_finding_src ON findings(src_ip);
CREATE TABLE IF NOT EXISTS incidents (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  capture_id INTEGER NOT NULL REFERENCES capture_sessions(id) ON DELETE CASCADE,
  title TEXT NOT NULL, category TEXT NOT NULL, severity TEXT NOT NULL,
  status TEXT NOT NULL DEFAULT 'new' CHECK (status IN ('new','investigating','resolved','closed')),
  risk_score REAL NOT NULL, confidence_score REAL NOT NULL,
  score_breakdown TEXT NOT NULL,
  first_seen REAL NOT NULL, last_seen REAL NOT NULL,
  src_ips TEXT NOT NULL, dst_ips TEXT NOT NULL,
  summary TEXT NOT NULL,
  recommendations TEXT NOT NULL,
  timeline TEXT NOT NULL,
  created_at REAL NOT NULL, updated_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_incident_capture ON incidents(capture_id);
CREATE INDEX IF NOT EXISTS ix_incident_status ON incidents(status);
CREATE TABLE IF NOT EXISTS incident_evidence (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  incident_id INTEGER NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
  kind TEXT NOT NULL CHECK (kind IN ('finding','flow')),
  ref_id INTEGER NOT NULL,
  note TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS ix_evidence_incident ON incident_evidence(incident_id);
CREATE TABLE IF NOT EXISTS investigation_notes (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  incident_id INTEGER NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
  author TEXT NOT NULL, body TEXT NOT NULL, created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS behavioral_baselines (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  device_ip TEXT NOT NULL,
  metric TEXT NOT NULL,
  samples TEXT NOT NULL,
  median REAL NOT NULL, mad REAL NOT NULL, n INTEGER NOT NULL,
  window_seconds INTEGER NOT NULL,
  config TEXT NOT NULL,
  created_at REAL NOT NULL, updated_at REAL NOT NULL,
  UNIQUE(project_id, device_ip, metric)
);
CREATE TABLE IF NOT EXISTS reports (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  capture_id INTEGER REFERENCES capture_sessions(id) ON DELETE CASCADE,
  incident_id INTEGER REFERENCES incidents(id) ON DELETE CASCADE,
  format TEXT NOT NULL CHECK (format IN ('json','html')),
  file_path TEXT NOT NULL, size INTEGER NOT NULL, created_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS audit_logs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  ts REAL NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL,
  target TEXT NOT NULL DEFAULT '', detail TEXT NOT NULL DEFAULT '{}'
);
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT NOT NULL UNIQUE COLLATE NOCASE,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL CHECK (role IN ('viewer','analyst','admin')),
  enabled INTEGER NOT NULL DEFAULT 1,
  must_change INTEGER NOT NULL DEFAULT 0,
  created_at REAL NOT NULL, last_login REAL,
  totp_secret TEXT NOT NULL DEFAULT '', totp_enabled INTEGER NOT NULL DEFAULT 0, totp_last_step INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS mfa_recovery_codes (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  code_hash TEXT NOT NULL, used_at REAL
);
CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at REAL NOT NULL, expires_at REAL NOT NULL, last_used REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_sessions_user ON sessions(user_id);
CREATE TABLE IF NOT EXISTS iocs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  kind TEXT NOT NULL CHECK (kind IN ('ip','domain')),
  value TEXT NOT NULL, note TEXT NOT NULL DEFAULT '',
  added_by TEXT NOT NULL DEFAULT '', created_at REAL NOT NULL,
  feed TEXT NOT NULL DEFAULT '', expires_at REAL,
  UNIQUE(kind, value)
);
CREATE INDEX IF NOT EXISTS idx_iocs_feed ON iocs(feed);
CREATE TABLE IF NOT EXISTS ioc_feeds (
  name TEXT PRIMARY KEY, format TEXT NOT NULL, ttl_days INTEGER NOT NULL, imported_at REAL NOT NULL, imported_by TEXT NOT NULL DEFAULT '',
  parsed INTEGER NOT NULL DEFAULT 0, added INTEGER NOT NULL DEFAULT 0, skipped_existing INTEGER NOT NULL DEFAULT 0, invalid INTEGER NOT NULL DEFAULT 0
);
CREATE TABLE IF NOT EXISTS tls_clients (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  capture_id INTEGER NOT NULL REFERENCES capture_sessions(id) ON DELETE CASCADE,
  src_ip TEXT NOT NULL, ja3 TEXT NOT NULL, handshakes INTEGER NOT NULL, servers INTEGER NOT NULL,
  first_seen REAL NOT NULL, last_seen REAL NOT NULL, server_names TEXT NOT NULL DEFAULT '[]'
);
CREATE INDEX IF NOT EXISTS idx_tls_capture ON tls_clients(capture_id, ja3);
CREATE TABLE IF NOT EXISTS notification_channels (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL UNIQUE, kind TEXT NOT NULL CHECK (kind IN ('webhook','syslog','email')),
  config TEXT NOT NULL, min_risk REAL NOT NULL DEFAULT 70, enabled INTEGER NOT NULL DEFAULT 1,
  created_by TEXT NOT NULL DEFAULT '', created_at REAL NOT NULL, updated_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS notification_log (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  channel_id INTEGER NOT NULL REFERENCES notification_channels(id) ON DELETE CASCADE,
  incident_id INTEGER, kind TEXT NOT NULL, ts REAL NOT NULL, ok INTEGER NOT NULL DEFAULT 0, detail TEXT NOT NULL DEFAULT '',
  UNIQUE(channel_id, incident_id)
);
CREATE TABLE IF NOT EXISTS external_alerts (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  capture_id INTEGER NOT NULL REFERENCES capture_sessions(id) ON DELETE CASCADE,
  source TEXT NOT NULL CHECK (source IN ('suricata','zeek')),
  ts REAL NOT NULL, src_ip TEXT NOT NULL, dst_ip TEXT NOT NULL, dst_port INTEGER, proto TEXT NOT NULL DEFAULT '',
  signature TEXT NOT NULL, sid TEXT NOT NULL DEFAULT '', severity INTEGER NOT NULL DEFAULT 2, category TEXT NOT NULL DEFAULT '',
  mitre TEXT NOT NULL DEFAULT '[]', imported_by TEXT NOT NULL DEFAULT '', imported_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_extalerts_capture ON external_alerts(capture_id, source);
CREATE TABLE IF NOT EXISTS settings (
  key TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at REAL NOT NULL
);
"""


class Database:
    """Thread-safe SQLite wrapper: one connection per thread, WAL mode, FK enforced."""

    def __init__(self, path: Path | str):
        self.path = str(path)
        self._local = threading.local()
        self._write_lock = threading.RLock()

    def conn(self) -> sqlite3.Connection:
        c = getattr(self._local, "conn", None)
        if c is None:
            c = sqlite3.connect(self.path, timeout=30, isolation_level=None, check_same_thread=True)
            c.row_factory = sqlite3.Row
            c.execute("PRAGMA foreign_keys=ON")
            c.execute("PRAGMA journal_mode=WAL")
            c.execute("PRAGMA synchronous=NORMAL")
            self._local.conn = c
        return c

    @staticmethod
    def _migrate(c: sqlite3.Connection) -> None:
        """Upgrade databases created by an older version (runs before the schema script, which is idempotent for new tables)."""
        cols = {r[1] for r in c.execute("PRAGMA table_info(iocs)")}
        if cols and "feed" not in cols:  # v1 -> v2: indicators can belong to an imported feed and expire
            c.execute("ALTER TABLE iocs ADD COLUMN feed TEXT NOT NULL DEFAULT ''")
            c.execute("ALTER TABLE iocs ADD COLUMN expires_at REAL")
        ucols = {r[1] for r in c.execute("PRAGMA table_info(users)")}
        if ucols and "totp_secret" not in ucols:  # v2 -> v3: optional TOTP second factor
            c.execute("ALTER TABLE users ADD COLUMN totp_secret TEXT NOT NULL DEFAULT ''")
            c.execute("ALTER TABLE users ADD COLUMN totp_enabled INTEGER NOT NULL DEFAULT 0")
            c.execute("ALTER TABLE users ADD COLUMN totp_last_step INTEGER NOT NULL DEFAULT 0")

    def init_schema(self) -> None:
        c = self.conn()
        with self._write_lock:
            self._migrate(c)
            c.executescript(SCHEMA)
            c.execute(f"PRAGMA user_version={SCHEMA_VERSION}")

    @contextmanager
    def transaction(self) -> Iterator[sqlite3.Connection]:
        """Serialized write transaction; rolls back on any exception."""
        c = self.conn()
        with self._write_lock:
            c.execute("BEGIN IMMEDIATE")
            try:
                yield c
            except BaseException:
                c.execute("ROLLBACK")
                raise
            else:
                c.execute("COMMIT")

    def query(self, sql: str, params: Iterable[Any] = ()) -> list[sqlite3.Row]:
        return self.conn().execute(sql, tuple(params)).fetchall()

    def one(self, sql: str, params: Iterable[Any] = ()) -> sqlite3.Row | None:
        return self.conn().execute(sql, tuple(params)).fetchone()

    def scalar(self, sql: str, params: Iterable[Any] = ()) -> Any:
        r = self.one(sql, params)
        return None if r is None else r[0]

    def execute(self, sql: str, params: Iterable[Any] = ()) -> int:
        with self.transaction() as c:
            return c.execute(sql, tuple(params)).lastrowid or 0

    def ping(self) -> bool:
        return self.scalar("SELECT 1") == 1

    def audit(self, actor: str, action: str, target: str = "", detail: dict | None = None) -> None:
        if actor == "user":  # request-scoped identity set by the HTTP layer (falls back to "user" outside a request)
            actor = CURRENT_ACTOR.get()
        self.execute(
            "INSERT INTO audit_logs(ts,actor,action,target,detail) VALUES (?,?,?,?,?)",
            (time.time(), actor, action, target, json.dumps(detail or {})),
        )


def dumps(obj: Any) -> str:
    return json.dumps(obj, separators=(",", ":"), default=str)


def loads(s: str | None, default: Any = None) -> Any:
    if not s:
        return default
    return json.loads(s)
