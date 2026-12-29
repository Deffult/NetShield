"""The numbered migration runner: a record of what ran, safe adoption of an older database, and drift detection."""
from __future__ import annotations

import sqlite3
import time
from pathlib import Path

import pytest

from app.database import migrations
from app.database.db import SCHEMA_VERSION, Database


def _fresh(tmp_path: Path) -> Database:
    db = Database(tmp_path / "netshield.db")
    db.init_schema()
    return db


def test_a_new_database_records_every_migration_in_order(tmp_path):
    db = _fresh(tmp_path)
    rows = db.query("SELECT version, name, checksum, applied_at, duration_ms FROM schema_migrations ORDER BY version")
    assert [r["version"] for r in rows] == [m.version for m in migrations.MIGRATIONS]
    assert all(r["checksum"] and r["applied_at"] and r["duration_ms"] >= 0 for r in rows)
    assert db.scalar("PRAGMA user_version") == SCHEMA_VERSION
    assert [m["version"] for m in db.migration_result["applied"]] == [m.version for m in migrations.MIGRATIONS]


def test_running_again_applies_nothing_and_duplicates_nothing(tmp_path):
    db = _fresh(tmp_path)
    db.init_schema()
    db.init_schema()
    assert db.migration_result["applied"] == []
    assert db.scalar("SELECT COUNT(*) FROM schema_migrations") == len(migrations.MIGRATIONS)


def test_an_older_database_is_adopted_without_losing_data(tmp_path):
    """A database created before this runner existed has the columns already but no record. It must be recorded, not re-run, and keep its rows."""
    path = tmp_path / "old.db"
    c = sqlite3.connect(path)
    # the shape of an older database: these tables without the columns later migrations add, and with data in them
    c.executescript("""
      CREATE TABLE iocs (id INTEGER PRIMARY KEY AUTOINCREMENT, value TEXT NOT NULL, kind TEXT NOT NULL DEFAULT '', note TEXT NOT NULL DEFAULT '', created_at REAL NOT NULL);
      CREATE TABLE users (id INTEGER PRIMARY KEY AUTOINCREMENT, username TEXT NOT NULL UNIQUE, password_hash TEXT NOT NULL, role TEXT NOT NULL, must_change INTEGER NOT NULL DEFAULT 0, created_at REAL NOT NULL);
      CREATE TABLE audit_logs (id INTEGER PRIMARY KEY AUTOINCREMENT, ts REAL NOT NULL, actor TEXT NOT NULL, action TEXT NOT NULL, target TEXT NOT NULL DEFAULT '', detail TEXT NOT NULL DEFAULT '{}');
      CREATE TABLE sessions (id TEXT PRIMARY KEY, user_id INTEGER NOT NULL, created_at REAL NOT NULL, expires_at REAL NOT NULL);
      CREATE TABLE analysis_jobs (id INTEGER PRIMARY KEY AUTOINCREMENT, capture_id INTEGER NOT NULL, status TEXT NOT NULL DEFAULT 'queued', progress REAL NOT NULL DEFAULT 0, stage TEXT NOT NULL DEFAULT 'queued', packets_processed INTEGER NOT NULL DEFAULT 0, error TEXT, cancel_requested INTEGER NOT NULL DEFAULT 0, created_at REAL NOT NULL, started_at REAL, finished_at REAL);
    """)
    now = time.time()
    c.execute("INSERT INTO iocs(value, kind, note, created_at) VALUES ('198.51.100.9','ip','from an older install',?)", (now,))
    c.execute("INSERT INTO users(username, password_hash, role, must_change, created_at) VALUES ('admin','x','admin',0,?)", (now,))
    c.execute("INSERT INTO audit_logs(ts, actor, action) VALUES (?,?,?)", (now, "admin", "login"))
    c.execute("INSERT INTO sessions(id, user_id, created_at, expires_at) VALUES ('s1',1,?,?)", (now, now + 60))
    c.execute("INSERT INTO analysis_jobs(capture_id, status, created_at) VALUES (1,'completed',?)", (now,))
    c.commit()
    c.close()

    db = Database(path)
    db.init_schema()

    assert db.scalar("SELECT COUNT(*) FROM iocs") == 1
    assert db.scalar("SELECT value FROM iocs") == "198.51.100.9"
    assert db.scalar("SELECT username FROM users") == "admin"
    assert db.scalar("SELECT COUNT(*) FROM audit_logs") == 1
    assert db.scalar("SELECT id FROM sessions") == "s1"
    assert db.scalar("SELECT status FROM analysis_jobs") == "completed"
    # the columns the migrations add are there, with sane defaults on the existing rows
    assert {"feed", "expires_at"} <= {r[1] for r in db.query("PRAGMA table_info(iocs)")}
    assert db.scalar("SELECT feed FROM iocs") == ""
    assert {"totp_secret", "failed_logins", "locked_until"} <= {r[1] for r in db.query("PRAGMA table_info(users)")}
    assert db.scalar("SELECT failed_logins FROM users") == 0
    assert "before" in {r[1] for r in db.query("PRAGMA table_info(audit_logs)")}
    assert {"client", "user_agent"} <= {r[1] for r in db.query("PRAGMA table_info(sessions)")}
    assert {"worker", "lease_until", "attempts", "requeued"} <= {r[1] for r in db.query("PRAGMA table_info(analysis_jobs)")}
    # and every migration is now on record
    assert db.scalar("SELECT COUNT(*) FROM schema_migrations") == len(migrations.MIGRATIONS)


def test_an_edited_migration_is_refused_instead_of_re_run(tmp_path):
    db = _fresh(tmp_path)
    db.execute("UPDATE schema_migrations SET checksum='tampered' WHERE version=5")
    with pytest.raises(migrations.MigrationDrift) as exc:
        migrations.run(db)
    assert "edited" in str(exc.value) and "audit_before" in str(exc.value)


def test_status_reports_what_ran_and_what_is_pending(tmp_path):
    db = _fresh(tmp_path)
    rows = migrations.status(db)
    assert len(rows) == len(migrations.MIGRATIONS)
    assert all(r["applied"] and not r["drift"] for r in rows)
    # a database missing a record shows that migration as pending
    db.execute("DELETE FROM schema_migrations WHERE version=7")
    rows = migrations.status(db)
    assert [r["version"] for r in rows if not r["applied"]] == [7]
    assert migrations.pending(db)[0].name == "analysis_queue_leases"


def test_the_syslog_migration_keeps_the_alerts_it_rebuilds_the_table_around(tmp_path):
    """Widening a CHECK constraint means rebuilding the table, so the rows have to be proved to survive it.

    This is the one migration in the set that drops a table other code reads, so it gets its own test rather than
    riding on "the suite still passes".
    """
    import sqlite3 as sq

    path = tmp_path / "at27.db"
    db = Database(path)
    db.init_schema()
    # rewind to the state before the syslog work: no ts column, the narrower source check, and the record trimmed
    with db.transaction() as c:
        c.execute("DELETE FROM schema_migrations WHERE version >= 27")
        c.execute("DROP TABLE syslog_events")
        c.execute("CREATE TABLE external_alerts_old AS SELECT * FROM external_alerts")
        c.execute("DROP TABLE external_alerts")
        c.execute("""CREATE TABLE external_alerts (
          id INTEGER PRIMARY KEY AUTOINCREMENT,
          capture_id INTEGER NOT NULL REFERENCES capture_sessions(id) ON DELETE CASCADE,
          source TEXT NOT NULL CHECK (source IN ('suricata','zeek')),
          ts REAL NOT NULL, src_ip TEXT NOT NULL, dst_ip TEXT NOT NULL, dst_port INTEGER, proto TEXT NOT NULL DEFAULT '',
          signature TEXT NOT NULL, sid TEXT NOT NULL DEFAULT '', severity INTEGER NOT NULL DEFAULT 2,
          category TEXT NOT NULL DEFAULT '', mitre TEXT NOT NULL DEFAULT '[]', imported_by TEXT NOT NULL DEFAULT '',
          imported_at REAL NOT NULL
        )""")
        c.execute("DROP TABLE external_alerts_old")
        c.execute("INSERT INTO projects(id,name,created_at,updated_at) VALUES (1,'p',?,?)", (time.time(), time.time()))
        c.execute("INSERT INTO capture_sessions(id,project_id,source,name,file_path,file_size,status,created_at) "
                  "VALUES (1,1,'pcap','c',NULL,0,'completed',?)", (time.time(),))
        c.execute("INSERT INTO external_alerts(id,capture_id,source,ts,src_ip,dst_ip,signature,severity,imported_at) "
                  "VALUES (7,1,'suricata',100.0,'10.0.0.5','8.8.8.8','ET SCAN',1,?)", (time.time(),))
    db.init_schema()  # apply what is missing, which is 27 and 28

    assert db.scalar("SELECT id FROM external_alerts WHERE signature='ET SCAN'") == 7, "the row keeps its id"
    assert db.scalar("SELECT source FROM external_alerts WHERE id=7") == "suricata"
    assert db.scalar("SELECT COUNT(*) FROM schema_migrations") == len(migrations.MIGRATIONS)
    assert "ts" in {r[1] for r in db.query("PRAGMA table_info(syslog_events)")}
    # the widened check accepts syslog and still refuses a source nobody imports
    db.execute("INSERT INTO external_alerts(capture_id,source,ts,src_ip,dst_ip,signature,severity,imported_at) "
               "VALUES (1,'syslog',100.0,'10.0.0.5','','sshd: x',2,?)", (time.time(),))
    with pytest.raises(sq.IntegrityError):
        db.execute("INSERT INTO external_alerts(capture_id,source,ts,src_ip,dst_ip,signature,severity,imported_at) "
                   "VALUES (1,'snort',100.0,'10.0.0.5','','x',2,?)", (time.time(),))

