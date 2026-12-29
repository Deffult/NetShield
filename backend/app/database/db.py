"""SQLite persistence layer (stdlib sqlite3).

SQLAlchemy is not installable in the build environment, so a thin, explicit
data-access layer is used instead. Schema is created and upgraded on startup by the
numbered migrations in ``app/database/migrations.py``, each recorded in ``schema_migrations``.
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

SCHEMA_VERSION = 7

SCHEMA = """
CREATE TABLE IF NOT EXISTS projects (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL UNIQUE,
  description TEXT NOT NULL DEFAULT '',
  threshold_profile_id INTEGER REFERENCES threshold_profiles(id) ON DELETE SET NULL,
  created_at REAL NOT NULL,
  updated_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS project_members (
  project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  role TEXT NOT NULL CHECK (role IN ('admin','analyst','viewer')),
  added_by TEXT NOT NULL DEFAULT '', created_at REAL NOT NULL,
  source TEXT NOT NULL DEFAULT 'manual',  -- manual: a person added it; directory: the group sync did, and may remove it
  group_dn TEXT NOT NULL DEFAULT '',
  PRIMARY KEY (project_id, user_id)
);
CREATE INDEX IF NOT EXISTS idx_members_user ON project_members(user_id);
CREATE TABLE IF NOT EXISTS capture_sessions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  source TEXT NOT NULL CHECK (source IN ('pcap','live','suricata','zeek','netflow','sflow')),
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
  finished_at REAL,
  analysed_offset INTEGER NOT NULL DEFAULT 0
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
  state TEXT NOT NULL DEFAULT '',
  origin TEXT NOT NULL DEFAULT 'pcap'  -- pcap/live: we observed it; suricata/zeek: a sensor recorded it
);
CREATE INDEX IF NOT EXISTS ix_flow_capture ON flows(capture_id);
CREATE INDEX IF NOT EXISTS ix_flow_src ON flows(src_ip);
CREATE INDEX IF NOT EXISTS ix_flow_dst ON flows(dst_ip);
CREATE INDEX IF NOT EXISTS ix_flow_time ON flows(first_seen);
-- A capture that came from log records rather than packets: the normalised flow records are staged here, and the
-- analysis builds its context from them (there is no file to read). Records that could not be mapped are kept next to
-- them, with the reason, so an ingest's own quality is visible instead of swallowed.
CREATE TABLE IF NOT EXISTS ingest_flows (
  capture_id INTEGER NOT NULL REFERENCES capture_sessions(id) ON DELETE CASCADE,
  position INTEGER NOT NULL,
  record TEXT NOT NULL,
  PRIMARY KEY (capture_id, position)
);
CREATE TABLE IF NOT EXISTS ingest_unmapped (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  capture_id INTEGER NOT NULL REFERENCES capture_sessions(id) ON DELETE CASCADE,
  line_no INTEGER NOT NULL,
  event_type TEXT NOT NULL DEFAULT '',
  reason TEXT NOT NULL,
  raw TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS ix_ingest_unmapped_capture ON ingest_unmapped(capture_id, reason);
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
  edited_at REAL, edited_by TEXT NOT NULL DEFAULT '',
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
CREATE TABLE IF NOT EXISTS escalation_policies (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  severity TEXT NOT NULL, after_minutes INTEGER NOT NULL,
  channel_id INTEGER NOT NULL REFERENCES notification_channels(id) ON DELETE CASCADE,
  enabled INTEGER NOT NULL DEFAULT 1, created_at REAL NOT NULL,
  UNIQUE(severity, after_minutes)
);
CREATE TABLE IF NOT EXISTS escalation_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  incident_id INTEGER NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
  policy_id INTEGER NOT NULL,
  severity TEXT NOT NULL, after_minutes INTEGER NOT NULL, channel_id INTEGER,
  fired_at REAL NOT NULL, outcome TEXT NOT NULL DEFAULT 'claimed', detail TEXT NOT NULL DEFAULT '',
  UNIQUE(incident_id, policy_id)
);
CREATE INDEX IF NOT EXISTS ix_escalation_events_incident ON escalation_events(incident_id, fired_at);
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
  sla_started_at REAL, sla_due_at REAL, sla_response_minutes INTEGER, sla_acknowledged_at REAL,
  created_at REAL NOT NULL, updated_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_incident_capture ON incidents(capture_id);
CREATE INDEX IF NOT EXISTS ix_incident_status ON incidents(status);
-- the cases list orders by risk: without this it scans every incident and sorts in a temp B-tree
CREATE INDEX IF NOT EXISTS ix_incident_risk ON incidents(risk_score DESC, id DESC);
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
-- A saved investigation: the query and the scope it was saved with, plus the items the analyst pinned to it. The scope
-- is stored as JSON at save time on purpose: re-running must not silently pick up a wider or narrower set of projects.
-- Merging is a link, not a move: a member keeps its id, findings, notes, SLA clock and history, so undoing a merge
-- changes nothing but the link. Splitting does move findings, so every move is recorded under a split_id and can be undone.
CREATE TABLE IF NOT EXISTS incident_merges (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  primary_id INTEGER NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
  member_id INTEGER NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
  merged_by TEXT NOT NULL, merged_at REAL NOT NULL, undone_at REAL, undone_by TEXT
);
CREATE UNIQUE INDEX IF NOT EXISTS ux_merge_live ON incident_merges(member_id) WHERE undone_at IS NULL;
CREATE TABLE IF NOT EXISTS incident_finding_moves (
  id INTEGER PRIMARY KEY AUTOINCREMENT, split_id INTEGER NOT NULL,
  finding_id INTEGER NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
  from_incident INTEGER NOT NULL, to_incident INTEGER NOT NULL,
  moved_at REAL NOT NULL, moved_by TEXT NOT NULL, undone_at REAL
);
CREATE INDEX IF NOT EXISTS ix_moves_to_incident ON incident_finding_moves(to_incident, undone_at);
-- Retro-hunts: a new indicator walked across every stored capture. Progress is stored (captures_done, last_capture_id)
-- so a restart resumes instead of starting over, and a hit is a row pointing at the flow that matched - not a finding.
CREATE TABLE IF NOT EXISTS hunts (
  id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT NOT NULL, value TEXT NOT NULL, note TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL, project_id INTEGER REFERENCES projects(id) ON DELETE CASCADE,
  scope_projects TEXT NOT NULL DEFAULT '[]', status TEXT NOT NULL DEFAULT 'pending',
  captures_total INTEGER NOT NULL DEFAULT 0, captures_done INTEGER NOT NULL DEFAULT 0,
  last_capture_id INTEGER NOT NULL DEFAULT 0, hits INTEGER NOT NULL DEFAULT 0,
  created_at REAL NOT NULL, started_at REAL, finished_at REAL, error TEXT
);
CREATE TABLE IF NOT EXISTS hunt_hits (
  id INTEGER PRIMARY KEY AUTOINCREMENT, hunt_id INTEGER NOT NULL REFERENCES hunts(id) ON DELETE CASCADE,
  capture_id INTEGER NOT NULL, flow_id INTEGER NOT NULL, src_ip TEXT NOT NULL, dst_ip TEXT NOT NULL,
  proto TEXT NOT NULL, first_seen REAL NOT NULL, matched TEXT NOT NULL, detail TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS ix_hunt_hits ON hunt_hits(hunt_id, first_seen);
-- Sensor health: the last time a feed received data, and the one alert raised when it went quiet. Stored rather than held
-- in memory so a restart does not forget a feed that has been silent since before it, and so a transition alerts once.
CREATE TABLE IF NOT EXISTS sensor_state (
  name TEXT PRIMARY KEY, kind TEXT NOT NULL DEFAULT '', state TEXT NOT NULL, since REAL NOT NULL,
  last_received_at REAL, alerted_at REAL, resolved_at REAL, detail TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS saved_investigations (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL, owner TEXT NOT NULL, query TEXT NOT NULL, kinds TEXT NOT NULL DEFAULT '[]',
  limit_per_kind INTEGER NOT NULL DEFAULT 20, project_id INTEGER REFERENCES projects(id) ON DELETE CASCADE,
  scope_projects TEXT NOT NULL DEFAULT '[]', pinned TEXT NOT NULL DEFAULT '[]',
  created_at REAL NOT NULL, updated_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_investigations_owner ON saved_investigations(owner);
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
  target TEXT NOT NULL DEFAULT '', detail TEXT NOT NULL DEFAULT '{}',
  before TEXT
);
-- The audit list is ordered by ts and the incident timeline asks by (action, target); without these, both read the whole
-- append-only table and sort it in a temp B-tree. Measured in docs/PERFORMANCE.md.
CREATE INDEX IF NOT EXISTS ix_audit_ts ON audit_logs(ts, id);
CREATE INDEX IF NOT EXISTS ix_audit_action_target ON audit_logs(action, target);
CREATE TRIGGER IF NOT EXISTS audit_logs_no_update BEFORE UPDATE ON audit_logs
BEGIN SELECT RAISE(ABORT, 'audit_logs is append-only'); END;
CREATE TRIGGER IF NOT EXISTS audit_logs_no_delete BEFORE DELETE ON audit_logs
BEGIN SELECT RAISE(ABORT, 'audit_logs is append-only'); END;
CREATE TABLE IF NOT EXISTS oidc_providers (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  name TEXT NOT NULL DEFAULT '',
  issuer TEXT NOT NULL,
  client_id TEXT NOT NULL,
  client_secret TEXT NOT NULL DEFAULT '',
  authorization_endpoint TEXT NOT NULL,
  token_endpoint TEXT NOT NULL,
  jwks_uri TEXT NOT NULL,
  jwks TEXT NOT NULL DEFAULT '{}',
  scopes TEXT NOT NULL DEFAULT 'openid email profile',
  role_claim TEXT NOT NULL DEFAULT '',
  role_map TEXT NOT NULL DEFAULT '{}',
  default_role TEXT NOT NULL DEFAULT 'viewer',
  link_existing_accounts INTEGER NOT NULL DEFAULT 0,
  enabled INTEGER NOT NULL DEFAULT 1,
  created_by TEXT NOT NULL DEFAULT '',
  updated_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS oidc_flows (
  state TEXT PRIMARY KEY,
  nonce TEXT NOT NULL,
  code_verifier TEXT NOT NULL,
  cookie_hash TEXT NOT NULL,
  redirect_uri TEXT NOT NULL,
  created_at REAL NOT NULL,
  expires_at REAL NOT NULL,
  used_at REAL
);
CREATE TABLE IF NOT EXISTS saml_providers (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  name TEXT NOT NULL DEFAULT '',
  idp_entity_id TEXT NOT NULL,
  sso_url TEXT NOT NULL,
  sp_entity_id TEXT NOT NULL,
  acs_url TEXT NOT NULL,
  certificate TEXT NOT NULL DEFAULT '',
  attribute TEXT NOT NULL DEFAULT 'memberOf',
  role_map TEXT NOT NULL DEFAULT '{}',
  default_role TEXT NOT NULL DEFAULT 'viewer',
  enabled INTEGER NOT NULL DEFAULT 1,
  created_by TEXT NOT NULL DEFAULT '',
  updated_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS saml_requests (
  request_id TEXT PRIMARY KEY,
  cookie_hash TEXT NOT NULL,
  created_at REAL NOT NULL,
  expires_at REAL NOT NULL,
  used_at REAL
);
CREATE TABLE IF NOT EXISTS users (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  username TEXT NOT NULL UNIQUE COLLATE NOCASE,
  password_hash TEXT NOT NULL,
  role TEXT NOT NULL CHECK (role IN ('viewer','analyst','admin')),
  enabled INTEGER NOT NULL DEFAULT 1,
  must_change INTEGER NOT NULL DEFAULT 0,
  created_at REAL NOT NULL, last_login REAL,
  totp_secret TEXT NOT NULL DEFAULT '', totp_enabled INTEGER NOT NULL DEFAULT 0, totp_last_step INTEGER NOT NULL DEFAULT 0,
  failed_logins INTEGER NOT NULL DEFAULT 0, locked_until REAL, last_failure REAL,
  oidc_issuer TEXT NOT NULL DEFAULT '', oidc_subject TEXT NOT NULL DEFAULT '',
  email TEXT NOT NULL DEFAULT ''
);
CREATE TABLE IF NOT EXISTS mfa_recovery_codes (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  code_hash TEXT NOT NULL, used_at REAL
);
CREATE TABLE IF NOT EXISTS api_tokens (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  name TEXT NOT NULL,
  token_hash TEXT NOT NULL UNIQUE,
  scopes TEXT NOT NULL DEFAULT '["read"]',
  project_id INTEGER REFERENCES projects(id) ON DELETE CASCADE,
  created_at REAL NOT NULL,
  created_by TEXT NOT NULL DEFAULT '',
  last_used REAL,
  expires_at REAL,
  revoked_at REAL
);
CREATE INDEX IF NOT EXISTS ix_api_token_user ON api_tokens(user_id);
CREATE TABLE IF NOT EXISTS sessions (
  token_hash TEXT PRIMARY KEY,
  user_id INTEGER NOT NULL REFERENCES users(id) ON DELETE CASCADE,
  created_at REAL NOT NULL, expires_at REAL NOT NULL, last_used REAL NOT NULL,
  client TEXT NOT NULL DEFAULT '', user_agent TEXT NOT NULL DEFAULT ''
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
  source TEXT NOT NULL CHECK (source IN ('suricata','zeek','syslog')),
  ts REAL NOT NULL, src_ip TEXT NOT NULL, dst_ip TEXT NOT NULL, dst_port INTEGER, proto TEXT NOT NULL DEFAULT '',
  signature TEXT NOT NULL, sid TEXT NOT NULL DEFAULT '', severity INTEGER NOT NULL DEFAULT 2, category TEXT NOT NULL DEFAULT '',
  mitre TEXT NOT NULL DEFAULT '[]', imported_by TEXT NOT NULL DEFAULT '', imported_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS idx_extalerts_capture ON external_alerts(capture_id, source);
CREATE TABLE IF NOT EXISTS syslog_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  received_at REAL NOT NULL,
  ts REAL NOT NULL DEFAULT 0,
  peer TEXT NOT NULL DEFAULT '',
  rfc TEXT NOT NULL CHECK (rfc IN ('5424','3164','refused')),
  facility INTEGER NOT NULL DEFAULT -1,
  severity INTEGER NOT NULL DEFAULT -1,
  host TEXT NOT NULL DEFAULT '',
  app TEXT NOT NULL DEFAULT '',
  procid TEXT NOT NULL DEFAULT '',
  msgid TEXT NOT NULL DEFAULT '',
  message TEXT NOT NULL DEFAULT '',
  structured TEXT NOT NULL DEFAULT '',
  raw_length INTEGER NOT NULL DEFAULT 0,
  refused_reason TEXT NOT NULL DEFAULT ''
);
CREATE INDEX IF NOT EXISTS idx_syslog_events_received ON syslog_events(received_at);
CREATE INDEX IF NOT EXISTS idx_syslog_events_host ON syslog_events(host, received_at);
CREATE TABLE IF NOT EXISTS webhook_endpoints (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL UNIQUE,
  secret TEXT NOT NULL,
  created_by TEXT NOT NULL DEFAULT '',
  created_at REAL NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1
);
CREATE TABLE IF NOT EXISTS webhook_deliveries (
  endpoint_id INTEGER NOT NULL REFERENCES webhook_endpoints(id) ON DELETE CASCADE,
  signature TEXT NOT NULL,
  received_at REAL NOT NULL,
  PRIMARY KEY (endpoint_id, signature)
);
CREATE TABLE IF NOT EXISTS webhook_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  endpoint_id INTEGER NOT NULL REFERENCES webhook_endpoints(id) ON DELETE CASCADE,
  received_at REAL NOT NULL,
  signature TEXT NOT NULL,
  payload TEXT NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_webhook_events_endpoint ON webhook_events(endpoint_id, received_at);
CREATE TABLE IF NOT EXISTS suppressions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  scope TEXT NOT NULL CHECK (scope IN ('rule','finding')),
  rule_id TEXT NOT NULL DEFAULT '',
  entity TEXT NOT NULL DEFAULT '',
  finding_id INTEGER,
  reason TEXT NOT NULL,
  created_by TEXT NOT NULL DEFAULT '',
  created_at REAL NOT NULL,
  expires_at REAL,
  revoked_at REAL
);
CREATE INDEX IF NOT EXISTS ix_suppressions_active ON suppressions(revoked_at, expires_at);
CREATE TABLE IF NOT EXISTS finding_marks (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  -- no foreign key on purpose: a mark is an analyst's decision and outlives the finding it was made on, so
  -- retention deleting findings must not erase the record of what was decided (it is reported as orphaned)
  finding_id INTEGER NOT NULL,
  rule_id TEXT NOT NULL,
  verdict TEXT NOT NULL CHECK (verdict IN ('benign','confirmed')),
  reason TEXT NOT NULL,
  created_by TEXT NOT NULL DEFAULT '',
  created_at REAL NOT NULL,
  revoked_at REAL
);
CREATE INDEX IF NOT EXISTS ix_finding_marks_active ON finding_marks(finding_id, revoked_at);
CREATE TABLE IF NOT EXISTS threshold_profiles (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL UNIQUE,
  description TEXT NOT NULL DEFAULT '',
  params TEXT NOT NULL DEFAULT '{}',
  is_default INTEGER NOT NULL DEFAULT 0,
  created_by TEXT NOT NULL DEFAULT '',
  created_at REAL NOT NULL,
  updated_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS settings (
  key TEXT PRIMARY KEY, value TEXT NOT NULL, updated_at REAL NOT NULL
);
-- ---------------------------------------------------------------- v4: detection engineering, device profiles
CREATE TABLE IF NOT EXISTS custom_rules (
  id TEXT PRIMARY KEY,
  name TEXT NOT NULL, severity TEXT NOT NULL, category TEXT NOT NULL, match_kind TEXT NOT NULL,
  source TEXT NOT NULL, version INTEGER NOT NULL DEFAULT 1, content_hash TEXT NOT NULL,
  enabled INTEGER NOT NULL DEFAULT 1,
  description TEXT NOT NULL DEFAULT '', limitations TEXT NOT NULL DEFAULT '', mitre TEXT NOT NULL DEFAULT '[]',
  created_by TEXT NOT NULL DEFAULT '', created_at REAL NOT NULL, updated_at REAL NOT NULL
);
CREATE TABLE IF NOT EXISTS custom_rule_revisions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  rule_id TEXT NOT NULL REFERENCES custom_rules(id) ON DELETE CASCADE,
  version INTEGER NOT NULL, source TEXT NOT NULL, content_hash TEXT NOT NULL,
  created_at REAL NOT NULL, created_by TEXT NOT NULL DEFAULT '',
  UNIQUE(rule_id, version)
);
CREATE TABLE IF NOT EXISTS custom_rule_tests (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  rule_id TEXT NOT NULL REFERENCES custom_rules(id) ON DELETE CASCADE,
  name TEXT NOT NULL, capture_ref TEXT NOT NULL,
  min_findings INTEGER NOT NULL DEFAULT 1, max_findings INTEGER, expect_entity TEXT NOT NULL DEFAULT '',
  created_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_custom_tests_rule ON custom_rule_tests(rule_id);
CREATE TABLE IF NOT EXISTS custom_rule_runs (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  rule_id TEXT NOT NULL, rule_version INTEGER NOT NULL, test_id INTEGER, capture_ref TEXT NOT NULL,
  ok INTEGER NOT NULL, findings INTEGER NOT NULL, entities TEXT NOT NULL DEFAULT '[]',
  problems TEXT NOT NULL DEFAULT '[]', duration_ms REAL NOT NULL, created_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_custom_runs_rule ON custom_rule_runs(rule_id, created_at);
CREATE TABLE IF NOT EXISTS device_profiles (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  device_ip TEXT NOT NULL,
  features TEXT NOT NULL DEFAULT '{}',
  captures TEXT NOT NULL DEFAULT '[]',
  first_seen REAL, last_seen REAL,
  created_at REAL NOT NULL, updated_at REAL NOT NULL,
  UNIQUE(project_id, device_ip)
);
CREATE TABLE IF NOT EXISTS device_drift (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  capture_id INTEGER NOT NULL REFERENCES capture_sessions(id) ON DELETE CASCADE,
  device_ip TEXT NOT NULL, feature TEXT NOT NULL,
  baseline_value TEXT NOT NULL, observed_value TEXT NOT NULL,
  first_seen REAL NOT NULL, detail TEXT NOT NULL DEFAULT '{}', created_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_drift_capture ON device_drift(capture_id);
CREATE TABLE IF NOT EXISTS tls_fingerprints (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  device_ip TEXT NOT NULL, server TEXT NOT NULL, ja3 TEXT NOT NULL,
  first_seen REAL, last_seen REAL, handshakes INTEGER NOT NULL DEFAULT 0,
  captures TEXT NOT NULL DEFAULT '[]', updated_at REAL NOT NULL,
  UNIQUE(project_id, device_ip, server)
);
CREATE INDEX IF NOT EXISTS ix_tlsfp_project ON tls_fingerprints(project_id, device_ip);
CREATE TABLE IF NOT EXISTS tls_changes (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  capture_id INTEGER NOT NULL REFERENCES capture_sessions(id) ON DELETE CASCADE,
  device_ip TEXT NOT NULL, server TEXT NOT NULL, old_ja3 TEXT NOT NULL, new_ja3 TEXT NOT NULL,
  observed_at REAL NOT NULL
);
CREATE INDEX IF NOT EXISTS ix_tlschg_capture ON tls_changes(capture_id);
CREATE TABLE IF NOT EXISTS assets (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  ip TEXT NOT NULL, mac TEXT, macs TEXT NOT NULL DEFAULT '[]',
  first_seen REAL, last_seen REAL, captures TEXT NOT NULL DEFAULT '[]',
  owner TEXT NOT NULL DEFAULT '', tags TEXT NOT NULL DEFAULT '[]', criticality TEXT NOT NULL DEFAULT '', notes TEXT NOT NULL DEFAULT '',
  updated_at REAL NOT NULL,
  UNIQUE(project_id, ip)
);
CREATE INDEX IF NOT EXISTS ix_assets_project ON assets(project_id, owner);
CREATE TABLE IF NOT EXISTS triage (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  object_kind TEXT NOT NULL CHECK (object_kind IN ('finding','incident')),
  object_id INTEGER NOT NULL,
  status TEXT NOT NULL DEFAULT 'new' CHECK (status IN ('new','assigned','in_progress','suppressed','closed')),
  assignee TEXT NOT NULL DEFAULT '', suppression_until REAL, reason TEXT NOT NULL DEFAULT '',
  tags TEXT NOT NULL DEFAULT '[]',
  updated_at REAL NOT NULL, updated_by TEXT NOT NULL DEFAULT '',
  UNIQUE(object_kind, object_id)
);
CREATE INDEX IF NOT EXISTS ix_triage_project ON triage(project_id, status);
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
        """Bring the database to the current schema through the numbered migrations in app/database/migrations.py."""
        from . import migrations  # local: migrations imports SCHEMA from this module

        with self._write_lock:
            self.migration_result = migrations.run(self)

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

    def one_required(self, sql: str, params: Iterable[Any] = ()) -> sqlite3.Row:
        """Like ``one``, for a row the caller has already established exists (one it has just written, say).

        A missing row is a storage fault rather than a caller error, so it raises instead of returning None and making
        every caller repeat the same check.
        """
        r = self.one(sql, params)
        if r is None:
            raise LookupError(f"expected one row, found none: {sql}")
        return r

    def scalar(self, sql: str, params: Iterable[Any] = ()) -> Any:
        r = self.one(sql, params)
        return None if r is None else r[0]

    def execute(self, sql: str, params: Iterable[Any] = ()) -> int:
        with self.transaction() as c:
            return c.execute(sql, tuple(params)).lastrowid or 0

    def ping(self) -> bool:
        return self.scalar("SELECT 1") == 1

    def audit(self, actor: str, action: str, target: str = "", detail: dict | None = None, before: dict | None = None) -> None:
        if actor == "user":  # request-scoped identity set by the HTTP layer (falls back to "user" outside a request)
            actor = CURRENT_ACTOR.get()
        self.execute(
            "INSERT INTO audit_logs(ts,actor,action,target,detail,before) VALUES (?,?,?,?,?,?)",
            (time.time(), actor, action, target, json.dumps(detail or {}), json.dumps(before) if before is not None else None),
        )


def dumps(obj: Any) -> str:
    return json.dumps(obj, separators=(",", ":"), default=str)


def loads(s: str | None, default: Any = None) -> Any:
    if not s:
        return default
    return json.loads(s)
