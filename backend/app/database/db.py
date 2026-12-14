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

SCHEMA_VERSION = 1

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
  created_at REAL NOT NULL, last_login REAL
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
  UNIQUE(kind, value)
);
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

    def init_schema(self) -> None:
        c = self.conn()
        with self._write_lock:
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
