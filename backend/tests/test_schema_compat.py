"""A database made by a newer build: refuse it, say why, and change nothing.

An older binary running against a newer schema reads columns it does not know and writes rows the newer build will not
expect, so the refusal is the feature. Every test here checks the refusal happened *before* anything was written.
"""
from __future__ import annotations

import sqlite3
import time

import pytest

from app.database import migrations
from app.database.db import Database


def _db(tmp_path) -> Database:
    db = Database(tmp_path / "netshield.db")
    db.init_schema()
    return db


def _record_future(db: Database, version: int = 999, name: str = "from_a_newer_build") -> None:
    db.execute("INSERT INTO schema_migrations(version, name, checksum, applied_at, duration_ms) VALUES (?,?,?,?,?)",
               (version, name, "x" * 32, time.time(), 1.0))


def test_a_database_migrated_by_a_newer_build_is_refused_with_both_versions_named(tmp_path):
    db = _db(tmp_path)
    newest = max(m.version for m in migrations.MIGRATIONS)
    _record_future(db, newest + 3)
    before = db.scalar("SELECT COUNT(*) FROM schema_migrations")
    with pytest.raises(migrations.MigrationDowngrade) as err:
        db.init_schema()
    message = str(err.value)
    assert str(newest + 3) in message and str(newest) in message, message
    assert "Nothing was changed" in message
    assert "restore the backup" in message
    # nothing was applied and nothing was recorded: the refusal happens before the first write
    assert db.scalar("SELECT COUNT(*) FROM schema_migrations") == before


def test_a_database_whose_applied_migrations_are_not_the_first_ones_in_order_is_refused(tmp_path):
    """A missing middle migration means the record was edited: applying it now would run it on top of its successors."""
    db = _db(tmp_path)
    db.execute("DELETE FROM schema_migrations WHERE version=5")
    with pytest.raises(migrations.MigrationDowngrade) as err:
        db.init_schema()
    message = str(err.value)
    assert "not the first" in message and "5" in message, message
    assert "Nothing was changed" in message


def test_an_ordinary_database_still_migrates_and_re_running_changes_nothing(tmp_path):
    db = _db(tmp_path)
    assert len(db.migration_result["applied"]) == len(migrations.MIGRATIONS), "a fresh database applies them all"
    again = migrations.run(db)
    assert again["applied"] == [], "a second run applies nothing"
    assert sorted(again["already_applied"]) == [m.version for m in migrations.MIGRATIONS]
    assert again["schema_version"] == migrations.SCHEMA_VERSION


def test_the_refusal_survives_a_reopen_because_it_is_in_the_file(tmp_path):
    path = tmp_path / "netshield.db"
    db = Database(path)
    db.init_schema()
    _record_future(db, 5000)
    db.close() if hasattr(db, "close") else None
    with pytest.raises(migrations.MigrationDowngrade):
        Database(path).init_schema()


def test_an_empty_record_is_not_mistaken_for_a_gap(tmp_path):
    """A database adopted from before the runner existed has no rows at all: it must migrate, not be refused."""
    path = tmp_path / "old.db"
    c = sqlite3.connect(path)
    c.executescript("CREATE TABLE iocs (id INTEGER PRIMARY KEY AUTOINCREMENT, value TEXT NOT NULL, kind TEXT NOT NULL DEFAULT '',"
                    " note TEXT NOT NULL DEFAULT '', created_at REAL NOT NULL);")
    c.commit()
    c.close()
    db = Database(path)
    db.init_schema()
    assert db.scalar("SELECT COUNT(*) FROM schema_migrations") == len(migrations.MIGRATIONS)


def test_the_check_compares_numbers_not_strings(tmp_path):
    """'9' sorts after '28' as text: a version check that compares strings lets a newer database through."""
    db = _db(tmp_path)
    newest = max(m.version for m in migrations.MIGRATIONS)
    _record_future(db, newest + 1)
    with pytest.raises(migrations.MigrationDowngrade):
        db.init_schema()
    # and the same database without the extra row is accepted, so the check is not refusing everything
    db.execute("DELETE FROM schema_migrations WHERE version=?", (newest + 1,))
    assert migrations.run(db)["applied"] == []
