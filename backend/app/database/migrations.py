"""Numbered, forward-only schema migrations with a record of every one that was applied.

Why this exists: the schema used to be upgraded by a function that inspected columns and added the missing ones,
with no record of what had run. That works until two things are true at once - the schema is older than the code
and someone needs to know *which* steps ran, or a step is edited after a database has already been migrated and the
two drift apart silently.

How it works:
* Every migration has a number, a name and a function. The number is its identity and never changes.
* ``schema_migrations`` records version, name, a checksum of the migration's own source, when it ran and how long it
  took. A database can be asked what it has had done to it, and when.
* ``run`` applies pending migrations in order and records each one. Migrations are written to be idempotent (they
  check the column or table before changing it), so a database created before this runner existed is *adopted*: each
  legacy step finds its change already present, does nothing, and gets recorded.
* A migration whose checksum no longer matches the code raises ``MigrationDrift`` instead of being re-run or ignored.
  Editing a shipped migration is how databases end up subtly different from each other.
* There is no down migration. Forward-only is a decision, not an omission: an undo path that is never tested against
  real data is worse than a backup.
"""
from __future__ import annotations

import hashlib
import inspect
import time
from dataclasses import dataclass
from typing import Any, Callable

from .db import SCHEMA, SCHEMA_VERSION


class MigrationDowngrade(RuntimeError):
    """The database was made by a newer build (or one this code cannot follow): refusing beats running blind."""


class MigrationDrift(RuntimeError):
    """A migration that already ran has been edited since; the database and the code no longer agree."""


@dataclass(frozen=True)
class Migration:
    version: int
    name: str
    apply: Callable[[Any], None]
    # a script migration runs several statements through executescript, which commits by itself, so it cannot sit
    # inside the per-migration transaction; its own statements are all idempotent, so a partial run is safe to repeat
    script: bool = False

    @property
    def checksum(self) -> str:
        return hashlib.sha256(inspect.getsource(self.apply).encode()).hexdigest()[:16]


def _columns(c: Any, table: str) -> set[str]:
    return {r[1] for r in c.execute(f"PRAGMA table_info({table})")}


def _add_missing(c: Any, table: str, columns: dict[str, str]) -> None:
    """Add only the columns that are not there yet, so the same step can run on an old database or a new one."""
    have = _columns(c, table)
    if not have:
        return
    for name, ddl in columns.items():
        if name not in have:
            c.execute(f"ALTER TABLE {table} ADD COLUMN {name} {ddl}")


def m0001_baseline_schema(c: Any) -> None:
    """The full table set. Every statement is CREATE ... IF NOT EXISTS, so this is safe on any existing database.

    An older database can be missing a column that a later migration adds while the baseline script already indexes
    it (iocs.feed is the case here), so those columns are added first. The later migrations then find nothing to do
    and are recorded as applied.
    """
    _add_missing(c, "iocs", {"feed": "TEXT NOT NULL DEFAULT ''", "expires_at": "REAL"})
    _add_missing(c, "users", {"totp_secret": "TEXT NOT NULL DEFAULT ''", "totp_enabled": "INTEGER NOT NULL DEFAULT 0",
                              "totp_last_step": "INTEGER NOT NULL DEFAULT 0", "failed_logins": "INTEGER NOT NULL DEFAULT 0",
                              "locked_until": "REAL", "last_failure": "REAL"})
    _add_missing(c, "audit_logs", {"before": "TEXT"})
    _add_missing(c, "sessions", {"client": "TEXT NOT NULL DEFAULT ''", "user_agent": "TEXT NOT NULL DEFAULT ''"})
    _add_missing(c, "analysis_jobs", {"worker": "TEXT", "lease_until": "REAL",
                                      "attempts": "INTEGER NOT NULL DEFAULT 0", "requeued": "INTEGER NOT NULL DEFAULT 0"})
    c.executescript(SCHEMA)


def m0002_iocs_feed_and_expiry(c: Any) -> None:
    _add_missing(c, "iocs", {"feed": "TEXT NOT NULL DEFAULT ''", "expires_at": "REAL"})


def m0003_users_totp(c: Any) -> None:
    _add_missing(c, "users", {"totp_secret": "TEXT NOT NULL DEFAULT ''", "totp_enabled": "INTEGER NOT NULL DEFAULT 0",
                              "totp_last_step": "INTEGER NOT NULL DEFAULT 0"})


def m0004_users_lockout(c: Any) -> None:
    _add_missing(c, "users", {"failed_logins": "INTEGER NOT NULL DEFAULT 0", "locked_until": "REAL", "last_failure": "REAL"})


def m0005_audit_before(c: Any) -> None:
    _add_missing(c, "audit_logs", {"before": "TEXT"})


def m0006_sessions_client(c: Any) -> None:
    _add_missing(c, "sessions", {"client": "TEXT NOT NULL DEFAULT ''", "user_agent": "TEXT NOT NULL DEFAULT ''"})


def m0007_analysis_queue_leases(c: Any) -> None:
    _add_missing(c, "analysis_jobs", {"worker": "TEXT", "lease_until": "REAL",
                                      "attempts": "INTEGER NOT NULL DEFAULT 0", "requeued": "INTEGER NOT NULL DEFAULT 0"})


def m0008_api_tokens(c: Any) -> None:
    """Scoped, revocable API tokens for integrations."""
    c.execute("""CREATE TABLE IF NOT EXISTS api_tokens (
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
  revoked_at REAL)""")
    c.execute("CREATE INDEX IF NOT EXISTS ix_api_token_user ON api_tokens(user_id)")


def m0009_webhooks(c: Any) -> None:
    """Inbound webhook endpoints, their replay record, and the events they delivered."""
    c.execute("""CREATE TABLE IF NOT EXISTS webhook_endpoints (
  id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE, secret TEXT NOT NULL,
  created_by TEXT NOT NULL DEFAULT '', created_at REAL NOT NULL, enabled INTEGER NOT NULL DEFAULT 1)""")
    c.execute("""CREATE TABLE IF NOT EXISTS webhook_deliveries (
  endpoint_id INTEGER NOT NULL REFERENCES webhook_endpoints(id) ON DELETE CASCADE,
  signature TEXT NOT NULL, received_at REAL NOT NULL, PRIMARY KEY (endpoint_id, signature))""")
    c.execute("""CREATE TABLE IF NOT EXISTS webhook_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  endpoint_id INTEGER NOT NULL REFERENCES webhook_endpoints(id) ON DELETE CASCADE,
  received_at REAL NOT NULL, signature TEXT NOT NULL, payload TEXT NOT NULL)""")
    c.execute("CREATE INDEX IF NOT EXISTS ix_webhook_events_endpoint ON webhook_events(endpoint_id, received_at)")


def m0010_suppressions(c: Any) -> None:
    """Suppressions with a reason, an author and an expiry."""
    c.execute("""CREATE TABLE IF NOT EXISTS suppressions (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  scope TEXT NOT NULL CHECK (scope IN ('rule','finding')),
  rule_id TEXT NOT NULL DEFAULT '', entity TEXT NOT NULL DEFAULT '', finding_id INTEGER,
  reason TEXT NOT NULL, created_by TEXT NOT NULL DEFAULT '', created_at REAL NOT NULL,
  expires_at REAL, revoked_at REAL)""")
    c.execute("CREATE INDEX IF NOT EXISTS ix_suppressions_active ON suppressions(revoked_at, expires_at)")


def m0011_threshold_profiles(c: Any) -> None:
    """Named threshold profiles, and the project that selects one."""
    c.execute("""CREATE TABLE IF NOT EXISTS threshold_profiles (
  id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL UNIQUE, description TEXT NOT NULL DEFAULT '',
  params TEXT NOT NULL DEFAULT '{}', is_default INTEGER NOT NULL DEFAULT 0,
  created_by TEXT NOT NULL DEFAULT '', created_at REAL NOT NULL, updated_at REAL NOT NULL)""")
    _add_missing(c, "projects", {"threshold_profile_id": "INTEGER REFERENCES threshold_profiles(id) ON DELETE SET NULL"})


def m0012_rule_edits(c: Any) -> None:
    """Record who last edited a rule's parameters, so a threshold profile can sit under an untouched rule and over a
    seeded default without guessing."""
    _add_missing(c, "detection_rules", {"edited_at": "REAL", "edited_by": "TEXT NOT NULL DEFAULT ''"})


def m0013_triage_tags(c: Any) -> None:
    """Free-form tags on a triage row, so a selection can be labelled and later selected by that label."""
    _add_missing(c, "triage", {"tags": "TEXT NOT NULL DEFAULT '[]'"})


def m0014_finding_marks(c: Any) -> None:
    """Analyst marks (benign / confirmed) on findings, kept separate from the detector's own counts."""
    c.execute("""CREATE TABLE IF NOT EXISTS finding_marks (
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
  revoked_at REAL)""")
    c.execute("CREATE INDEX IF NOT EXISTS ix_finding_marks_active ON finding_marks(finding_id, revoked_at)")


def m0015_oidc(c: Any) -> None:
    """One OpenID Connect provider, its sign-in flows, and the subject link on users."""
    c.execute("""CREATE TABLE IF NOT EXISTS oidc_providers (
  id INTEGER PRIMARY KEY CHECK (id = 1),
  name TEXT NOT NULL DEFAULT '', issuer TEXT NOT NULL, client_id TEXT NOT NULL, client_secret TEXT NOT NULL DEFAULT '',
  authorization_endpoint TEXT NOT NULL, token_endpoint TEXT NOT NULL, jwks_uri TEXT NOT NULL,
  jwks TEXT NOT NULL DEFAULT '{}', scopes TEXT NOT NULL DEFAULT 'openid email profile',
  role_claim TEXT NOT NULL DEFAULT '', role_map TEXT NOT NULL DEFAULT '{}', default_role TEXT NOT NULL DEFAULT 'viewer',
  enabled INTEGER NOT NULL DEFAULT 1, created_by TEXT NOT NULL DEFAULT '', updated_at REAL NOT NULL)""")
    c.execute("""CREATE TABLE IF NOT EXISTS oidc_flows (
  state TEXT PRIMARY KEY, nonce TEXT NOT NULL, code_verifier TEXT NOT NULL, cookie_hash TEXT NOT NULL,
  redirect_uri TEXT NOT NULL, created_at REAL NOT NULL, expires_at REAL NOT NULL, used_at REAL)""")
    _add_missing(c, "users", {"oidc_issuer": "TEXT NOT NULL DEFAULT ''", "oidc_subject": "TEXT NOT NULL DEFAULT ''"})


def m0016_sso_account_linking(c: Any) -> None:
    """Account linking is an explicit, off-by-default decision, and it needs an email on the local account to compare."""
    _add_missing(c, "users", {"email": "TEXT NOT NULL DEFAULT ''"})
    _add_missing(c, "oidc_providers", {"link_existing_accounts": "INTEGER NOT NULL DEFAULT 0"})


def m0017_incident_sla(c: Any) -> None:
    """Response targets per severity, stored on the incident when it is created and never moved afterwards."""
    _add_missing(c, "incidents", {"sla_started_at": "REAL", "sla_due_at": "REAL", "sla_response_minutes": "INTEGER",
                                  "sla_acknowledged_at": "REAL"})


def m0018_escalation(c: Any) -> None:
    """Escalation steps per severity, and the record of every step that fired for an incident."""
    c.execute("""CREATE TABLE IF NOT EXISTS escalation_policies (
  id INTEGER PRIMARY KEY AUTOINCREMENT, severity TEXT NOT NULL, after_minutes INTEGER NOT NULL,
  channel_id INTEGER NOT NULL REFERENCES notification_channels(id) ON DELETE CASCADE,
  enabled INTEGER NOT NULL DEFAULT 1, created_at REAL NOT NULL, UNIQUE(severity, after_minutes))""")
    c.execute("""CREATE TABLE IF NOT EXISTS escalation_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT, incident_id INTEGER NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
  policy_id INTEGER NOT NULL, severity TEXT NOT NULL, after_minutes INTEGER NOT NULL, channel_id INTEGER,
  fired_at REAL NOT NULL, outcome TEXT NOT NULL DEFAULT 'claimed', detail TEXT NOT NULL DEFAULT '',
  UNIQUE(incident_id, policy_id))""")
    c.execute("CREATE INDEX IF NOT EXISTS ix_escalation_events_incident ON escalation_events(incident_id, fired_at)")


def m0019_flow_ingest(c: Any) -> None:
    """Log-only capture sources: Suricata EVE (and Zeek) flows as a capture, with where each flow came from.

    ``capture_sessions.source`` carried a CHECK for ('pcap','live'), so a log-only capture could not even be inserted.
    Widening a CHECK means rebuilding the table, and foreign keys are ON, so this runs as a script migration (outside the
    per-migration transaction, which is what lets the pragma take effect): build the replacement, copy, swap, recreate the
    index, then ``foreign_key_check`` - if that reports anything, the rebuild is wrong and the migration fails rather than
    leaving a database with orphaned rows. Editing SCHEMA for fresh databases does not change m0001's checksum (it hashes
    the function source, not the constant it reads).
    """
    row = c.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='capture_sessions'").fetchone()
    if row and "'suricata'" not in (row[0] or ""):
        c.execute("PRAGMA foreign_keys=OFF")
        try:
            c.execute("""CREATE TABLE capture_sessions_new (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  source TEXT NOT NULL CHECK (source IN ('pcap','live','suricata','zeek')),
  name TEXT NOT NULL, file_path TEXT, file_size INTEGER NOT NULL DEFAULT 0, sha256 TEXT, interface TEXT,
  capture_filter TEXT, status TEXT NOT NULL DEFAULT 'uploaded',
  packets_total INTEGER NOT NULL DEFAULT 0, packets_parsed INTEGER NOT NULL DEFAULT 0,
  packets_malformed INTEGER NOT NULL DEFAULT 0, bytes_total INTEGER NOT NULL DEFAULT 0,
  first_ts REAL, last_ts REAL, parse_warnings TEXT NOT NULL DEFAULT '{}', stats TEXT NOT NULL DEFAULT '{}',
  error TEXT, created_at REAL NOT NULL, finished_at REAL)""")
            c.execute("""INSERT INTO capture_sessions_new(id,project_id,source,name,file_path,file_size,sha256,interface,
  capture_filter,status,packets_total,packets_parsed,packets_malformed,bytes_total,first_ts,last_ts,parse_warnings,stats,
  error,created_at,finished_at)
  SELECT id,project_id,source,name,file_path,file_size,sha256,interface,capture_filter,status,packets_total,
  packets_parsed,packets_malformed,bytes_total,first_ts,last_ts,parse_warnings,stats,error,created_at,finished_at
  FROM capture_sessions""")
            c.execute("DROP TABLE capture_sessions")
            c.execute("ALTER TABLE capture_sessions_new RENAME TO capture_sessions")
            c.execute("CREATE INDEX IF NOT EXISTS ix_capture_project ON capture_sessions(project_id)")
            bad = c.execute("PRAGMA foreign_key_check").fetchall()
            if bad:
                raise RuntimeError(f"capture_sessions rebuild left {len(bad)} orphaned row(s); migration aborted")
        finally:
            c.execute("PRAGMA foreign_keys=ON")
    cols = {r[1] for r in c.execute("PRAGMA table_info(flows)").fetchall()}
    if "origin" not in cols:
        c.execute("ALTER TABLE flows ADD COLUMN origin TEXT NOT NULL DEFAULT 'pcap'")
    c.execute("""CREATE TABLE IF NOT EXISTS ingest_flows (
  capture_id INTEGER NOT NULL REFERENCES capture_sessions(id) ON DELETE CASCADE,
  position INTEGER NOT NULL, record TEXT NOT NULL, PRIMARY KEY (capture_id, position))""")
    c.execute("""CREATE TABLE IF NOT EXISTS ingest_unmapped (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  capture_id INTEGER NOT NULL REFERENCES capture_sessions(id) ON DELETE CASCADE,
  line_no INTEGER NOT NULL, event_type TEXT NOT NULL DEFAULT '', reason TEXT NOT NULL, raw TEXT NOT NULL DEFAULT '')""")
    c.execute("CREATE INDEX IF NOT EXISTS ix_ingest_unmapped_capture ON ingest_unmapped(capture_id, reason)")


def m0020_saved_investigations(c: Any) -> None:
    """Saved investigations: a query, the scope resolved when it was saved, and the items pinned to it."""
    c.execute("""CREATE TABLE IF NOT EXISTS saved_investigations (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  name TEXT NOT NULL, owner TEXT NOT NULL, query TEXT NOT NULL, kinds TEXT NOT NULL DEFAULT '[]',
  limit_per_kind INTEGER NOT NULL DEFAULT 20, project_id INTEGER REFERENCES projects(id) ON DELETE CASCADE,
  scope_projects TEXT NOT NULL DEFAULT '[]', pinned TEXT NOT NULL DEFAULT '[]',
  created_at REAL NOT NULL, updated_at REAL NOT NULL)""")
    c.execute("CREATE INDEX IF NOT EXISTS ix_investigations_owner ON saved_investigations(owner)")


def m0021_incident_merge_split(c: Any) -> None:
    """Merge links and recorded split moves, so a merge loses nothing and a split can be undone."""
    c.execute("""CREATE TABLE IF NOT EXISTS incident_merges (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  primary_id INTEGER NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
  member_id INTEGER NOT NULL REFERENCES incidents(id) ON DELETE CASCADE,
  merged_by TEXT NOT NULL, merged_at REAL NOT NULL, undone_at REAL, undone_by TEXT)""")
    c.execute("CREATE UNIQUE INDEX IF NOT EXISTS ux_merge_live ON incident_merges(member_id) WHERE undone_at IS NULL")
    c.execute("""CREATE TABLE IF NOT EXISTS incident_finding_moves (
  id INTEGER PRIMARY KEY AUTOINCREMENT, split_id INTEGER NOT NULL,
  finding_id INTEGER NOT NULL REFERENCES findings(id) ON DELETE CASCADE,
  from_incident INTEGER NOT NULL, to_incident INTEGER NOT NULL,
  moved_at REAL NOT NULL, moved_by TEXT NOT NULL, undone_at REAL)""")
    c.execute("CREATE INDEX IF NOT EXISTS ix_moves_to_incident ON incident_finding_moves(to_incident, undone_at)")


def m0022_collector_sources(c: Any) -> None:
    """Widen capture_sessions.source for flow collectors (netflow, sflow), in one rebuild rather than one per collector.

    Same procedure as m0019: foreign keys are ON, so this runs as a script migration and rebuilds the table with the wider
    CHECK, then verifies with foreign_key_check instead of trusting the swap.
    """
    row = c.execute("SELECT sql FROM sqlite_master WHERE type='table' AND name='capture_sessions'").fetchone()
    if row and "'netflow'" not in (row[0] or ""):
        c.execute("PRAGMA foreign_keys=OFF")
        try:
            c.execute("""CREATE TABLE capture_sessions_new (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  source TEXT NOT NULL CHECK (source IN ('pcap','live','suricata','zeek','netflow','sflow')),
  name TEXT NOT NULL, file_path TEXT, file_size INTEGER NOT NULL DEFAULT 0, sha256 TEXT, interface TEXT,
  capture_filter TEXT, status TEXT NOT NULL DEFAULT 'uploaded',
  packets_total INTEGER NOT NULL DEFAULT 0, packets_parsed INTEGER NOT NULL DEFAULT 0,
  packets_malformed INTEGER NOT NULL DEFAULT 0, bytes_total INTEGER NOT NULL DEFAULT 0,
  first_ts REAL, last_ts REAL, parse_warnings TEXT NOT NULL DEFAULT '{}', stats TEXT NOT NULL DEFAULT '{}',
  error TEXT, created_at REAL NOT NULL, finished_at REAL)""")
            c.execute("""INSERT INTO capture_sessions_new(id,project_id,source,name,file_path,file_size,sha256,interface,
  capture_filter,status,packets_total,packets_parsed,packets_malformed,bytes_total,first_ts,last_ts,parse_warnings,stats,
  error,created_at,finished_at)
  SELECT id,project_id,source,name,file_path,file_size,sha256,interface,capture_filter,status,packets_total,
  packets_parsed,packets_malformed,bytes_total,first_ts,last_ts,parse_warnings,stats,error,created_at,finished_at
  FROM capture_sessions""")
            c.execute("DROP TABLE capture_sessions")
            c.execute("ALTER TABLE capture_sessions_new RENAME TO capture_sessions")
            c.execute("CREATE INDEX IF NOT EXISTS ix_capture_project ON capture_sessions(project_id)")
            bad = c.execute("PRAGMA foreign_key_check").fetchall()
            if bad:
                raise RuntimeError(f"capture_sessions rebuild left {len(bad)} orphaned row(s); migration aborted")
        finally:
            c.execute("PRAGMA foreign_keys=ON")


def m0023_hunts(c: Any) -> None:
    """Retro-hunts and their hits: progress is stored so a restart resumes, and a hit points at the flow that matched."""
    c.execute("""CREATE TABLE IF NOT EXISTS hunts (
  id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT NOT NULL, value TEXT NOT NULL, note TEXT NOT NULL DEFAULT '',
  created_by TEXT NOT NULL, project_id INTEGER REFERENCES projects(id) ON DELETE CASCADE,
  scope_projects TEXT NOT NULL DEFAULT '[]', status TEXT NOT NULL DEFAULT 'pending',
  captures_total INTEGER NOT NULL DEFAULT 0, captures_done INTEGER NOT NULL DEFAULT 0,
  last_capture_id INTEGER NOT NULL DEFAULT 0, hits INTEGER NOT NULL DEFAULT 0,
  created_at REAL NOT NULL, started_at REAL, finished_at REAL, error TEXT)""")
    c.execute("""CREATE TABLE IF NOT EXISTS hunt_hits (
  id INTEGER PRIMARY KEY AUTOINCREMENT, hunt_id INTEGER NOT NULL REFERENCES hunts(id) ON DELETE CASCADE,
  capture_id INTEGER NOT NULL, flow_id INTEGER NOT NULL, src_ip TEXT NOT NULL, dst_ip TEXT NOT NULL,
  proto TEXT NOT NULL, first_seen REAL NOT NULL, matched TEXT NOT NULL, detail TEXT NOT NULL DEFAULT '')""")
    c.execute("CREATE INDEX IF NOT EXISTS ix_hunt_hits ON hunt_hits(hunt_id, first_seen)")


def m0024_sensor_state(c: Any) -> None:
    """Sensor health: when a feed last received data, and the one alert raised when it went quiet."""
    c.execute("""CREATE TABLE IF NOT EXISTS sensor_state (
  name TEXT PRIMARY KEY, kind TEXT NOT NULL DEFAULT '', state TEXT NOT NULL, since REAL NOT NULL,
  last_received_at REAL, alerted_at REAL, resolved_at REAL, detail TEXT NOT NULL DEFAULT '')""")


def m0025_membership_source(c: Any) -> None:
    """A project membership records who granted it: a person, or the directory sync (which may then take it back)."""
    cols = {r[1] for r in c.execute("PRAGMA table_info(project_members)").fetchall()}
    if "source" not in cols:
        c.execute("ALTER TABLE project_members ADD COLUMN source TEXT NOT NULL DEFAULT 'manual'")
    if "group_dn" not in cols:
        c.execute("ALTER TABLE project_members ADD COLUMN group_dn TEXT NOT NULL DEFAULT ''")


def m0026_saml_service_provider(c: Any) -> None:
    """SAML: the identity provider, the single-use request store, and the columns that bind a subject to a local user."""
    c.execute("""CREATE TABLE IF NOT EXISTS saml_providers (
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
)""")
    c.execute("""CREATE TABLE IF NOT EXISTS saml_requests (
  request_id TEXT PRIMARY KEY,
  cookie_hash TEXT NOT NULL,
  created_at REAL NOT NULL,
  expires_at REAL NOT NULL,
  used_at REAL
)""")
    _add_missing(c, "users", {"saml_issuer": "TEXT NOT NULL DEFAULT ''", "saml_subject": "TEXT NOT NULL DEFAULT ''"})


def m0027_syslog_ingest(c: Any) -> None:
    """Syslog ingest: the parsed events a listener stores, with the refused ones kept only when asked for."""
    c.execute("""CREATE TABLE IF NOT EXISTS syslog_events (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  received_at REAL NOT NULL,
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
)""")
    c.execute("CREATE INDEX IF NOT EXISTS idx_syslog_events_received ON syslog_events(received_at)")
    c.execute("CREATE INDEX IF NOT EXISTS idx_syslog_events_host ON syslog_events(host, received_at)")


def m0028_syslog_correlation(c: Any) -> None:
    """Correlate stored syslog with a capture: the event's own timestamp, and a source the alerts table accepts.

    SQLite cannot alter a CHECK constraint, so widening ``external_alerts.source`` means rebuilding the table and
    copying every row: the ids are preserved so a finding that points at an alert id still points at the same one.
    """
    _add_missing(c, "syslog_events", {"ts": "REAL NOT NULL DEFAULT 0"})
    c.execute("UPDATE syslog_events SET ts = received_at WHERE ts = 0")
    c.execute("""CREATE TABLE IF NOT EXISTS external_alerts_new (
  id INTEGER PRIMARY KEY AUTOINCREMENT,
  capture_id INTEGER NOT NULL REFERENCES capture_sessions(id) ON DELETE CASCADE,
  source TEXT NOT NULL CHECK (source IN ('suricata','zeek','syslog')),
  ts REAL NOT NULL, src_ip TEXT NOT NULL, dst_ip TEXT NOT NULL, dst_port INTEGER, proto TEXT NOT NULL DEFAULT '',
  signature TEXT NOT NULL, sid TEXT NOT NULL DEFAULT '', severity INTEGER NOT NULL DEFAULT 2, category TEXT NOT NULL DEFAULT '',
  mitre TEXT NOT NULL DEFAULT '[]', imported_by TEXT NOT NULL DEFAULT '', imported_at REAL NOT NULL
)""")
    c.execute("""INSERT INTO external_alerts_new(id,capture_id,source,ts,src_ip,dst_ip,dst_port,proto,signature,sid,
                  severity,category,mitre,imported_by,imported_at)
                 SELECT id,capture_id,source,ts,src_ip,dst_ip,dst_port,proto,signature,sid,severity,category,mitre,
                        imported_by,imported_at FROM external_alerts""")
    c.execute("DROP TABLE external_alerts")
    c.execute("ALTER TABLE external_alerts_new RENAME TO external_alerts")
    c.execute("CREATE INDEX IF NOT EXISTS idx_extalerts_capture ON external_alerts(capture_id, source)")


def m0029_capture_analysed_offset(c: Any) -> None:
    """Where incremental analysis stopped: the byte offset of the last record whose results were committed.

    Written inside the same transaction as the rows it produced, so the offset can never claim more than the database
    holds. Zero means the capture has never been analysed incrementally."""
    _add_missing(c, "capture_sessions", {"analysed_offset": "INTEGER NOT NULL DEFAULT 0"})


def m0030_index_review(c: Any) -> None:
    """Three indexes an EXPLAIN QUERY PLAN review asked for (docs/PERFORMANCE.md has the before/after plans).

    audit_logs is append-only and grows forever: the audit list (ordered by ts) and the incident timeline (by action and
    target) both read the whole table and sorted it in a temp B-tree. The cases list ordered every incident by risk for
    the same reason. Each index below turns a SCAN into a SEARCH or removes a temp B-tree, measured at 60000 audit rows.
    """
    c.execute("CREATE INDEX IF NOT EXISTS ix_audit_ts ON audit_logs(ts, id)")
    c.execute("CREATE INDEX IF NOT EXISTS ix_audit_action_target ON audit_logs(action, target)")
    c.execute("CREATE INDEX IF NOT EXISTS ix_incident_risk ON incidents(risk_score DESC, id DESC)")


MIGRATIONS: tuple[Migration, ...] = (
    Migration(1, "baseline_schema", m0001_baseline_schema, script=True),
    Migration(2, "iocs_feed_and_expiry", m0002_iocs_feed_and_expiry),
    Migration(3, "users_totp", m0003_users_totp),
    Migration(4, "users_lockout", m0004_users_lockout),
    Migration(5, "audit_before", m0005_audit_before),
    Migration(6, "sessions_client", m0006_sessions_client),
    Migration(7, "analysis_queue_leases", m0007_analysis_queue_leases),
    Migration(8, "api_tokens", m0008_api_tokens),
    Migration(9, "webhooks", m0009_webhooks),
    Migration(10, "suppressions", m0010_suppressions),
    Migration(11, "threshold_profiles", m0011_threshold_profiles),
    Migration(12, "rule_edits", m0012_rule_edits),
    Migration(13, "triage_tags", m0013_triage_tags),
    Migration(14, "finding_marks", m0014_finding_marks),
    Migration(15, "oidc", m0015_oidc),
    Migration(16, "sso_account_linking", m0016_sso_account_linking),
    Migration(17, "incident_sla", m0017_incident_sla),
    Migration(18, "escalation", m0018_escalation),
    Migration(19, "flow_ingest", m0019_flow_ingest, script=True),
    Migration(20, "saved_investigations", m0020_saved_investigations),
    Migration(21, "incident_merge_split", m0021_incident_merge_split),
    Migration(22, "collector_sources", m0022_collector_sources, script=True),
    Migration(23, "hunts", m0023_hunts),
    Migration(24, "sensor_state", m0024_sensor_state),
    Migration(25, "membership_source", m0025_membership_source),
    Migration(26, "saml_service_provider", m0026_saml_service_provider),
    Migration(27, "syslog_ingest", m0027_syslog_ingest),
    Migration(28, "syslog_correlation", m0028_syslog_correlation),
    Migration(29, "capture_analysed_offset", m0029_capture_analysed_offset),
    Migration(30, "index_review", m0030_index_review),
)

DDL = """
CREATE TABLE IF NOT EXISTS schema_migrations (
  version INTEGER PRIMARY KEY,
  name TEXT NOT NULL,
  checksum TEXT NOT NULL,
  applied_at REAL NOT NULL,
  duration_ms REAL NOT NULL
);
"""


def ensure_table(db: Any) -> None:
    db.conn().executescript(DDL)


def applied(db: Any) -> dict[int, dict[str, Any]]:
    ensure_table(db)
    return {int(r["version"]): dict(r) for r in db.query("SELECT version, name, checksum, applied_at, duration_ms FROM schema_migrations ORDER BY version")}


def pending(db: Any) -> list[Migration]:
    have = applied(db)
    return [m for m in MIGRATIONS if m.version not in have]


def check_compatible(have: dict[int, dict[str, Any]]) -> None:
    """Refuse a database this code cannot follow, before anything is written.

    Two ways a database can be ahead of the code, and both are refused rather than half-handled:

    * **A version the code does not have.** The database was migrated by a newer build. Running this one against it would
      read columns it does not know about and write rows the other build will not expect.
    * **A gap.** The applied versions are not the first N of the code's list in order, which means a migration was
      removed or the record was edited. Applying the missing one now would apply it out of order, on top of its
      successors.
    """
    ordered = [m.version for m in MIGRATIONS]
    newest = max(ordered)
    unknown = sorted(v for v in have if v not in set(ordered))
    if unknown:
        raise MigrationDowngrade(
            f"this database has migrations this build does not know: {', '.join(str(v) for v in unknown)} "
            f"(the database is at {max(unknown)}, this code stops at {newest}). Running an older build against a newer "
            "schema is how data gets written in a shape the newer build cannot read. Run the newer build, or restore the "
            "backup taken before that upgrade. Nothing was changed.")
    recorded = sorted(have)
    if recorded and recorded != ordered[:len(recorded)]:
        missing = [v for v in ordered[:max(recorded)] if v not in have]
        raise MigrationDowngrade(
            f"the applied migrations are not the first {len(recorded)} in order: {', '.join(str(v) for v in missing)} "
            f"is missing while {max(recorded)} is recorded. A migration was removed or the record was edited; applying "
            "the missing one now would run it out of order. Restore the database from before the edit. Nothing was changed.")


def run(db: Any) -> dict[str, Any]:
    """Apply every pending migration in order and record it. Returns what happened, including any drift."""
    have = applied(db)
    check_compatible(have)
    done: list[dict[str, Any]] = []
    drift = [m.version for m in MIGRATIONS if m.version in have and have[m.version]["checksum"] != m.checksum]
    if drift:
        raise MigrationDrift(
            "these migrations were edited after they had been applied, so this database and this code disagree: "
            + ", ".join(f"{v} ({next(m.name for m in MIGRATIONS if m.version == v)})" for v in drift)
            + ". Add a new numbered migration instead of editing a shipped one.")
    for m in MIGRATIONS:
        if m.version in have:
            continue
        started = time.time()
        if m.script:
            m.apply(db.conn())
        else:
            with db.transaction() as c:
                m.apply(c)
        took = (time.time() - started) * 1000
        db.execute("INSERT INTO schema_migrations(version, name, checksum, applied_at, duration_ms) VALUES (?,?,?,?,?)",
                   (m.version, m.name, m.checksum, time.time(), took))
        done.append({"version": m.version, "name": m.name, "duration_ms": round(took, 1)})
    db.conn().execute(f"PRAGMA user_version={SCHEMA_VERSION}")
    return {"applied": done, "already_applied": sorted(have), "schema_version": SCHEMA_VERSION}


def status(db: Any) -> list[dict[str, Any]]:
    """Every migration in the code, with what this database has done about it."""
    have = applied(db)
    out = []
    for m in MIGRATIONS:
        row = have.get(m.version)
        out.append({"version": m.version, "name": m.name, "applied": row is not None,
                    "applied_at": row["applied_at"] if row else None,
                    "duration_ms": row["duration_ms"] if row else None,
                    "drift": bool(row and row["checksum"] != m.checksum)})
    return out
