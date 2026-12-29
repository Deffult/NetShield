"""The indexes the list endpoints depend on, checked by the query planner rather than by a stopwatch.

Wall-clock timings on this sandbox are noise: one machine, one core, a page cache that has just been warmed by the seed.
What is deterministic is the plan SQLite chooses for a given schema and query, so that is the evidence here - a query
that scanned an append-only table and sorted it in a temp B-tree must instead use an index, and the test fails if the
index is dropped. The measurements behind each index are in docs/PERFORMANCE.md, with the seed size they were taken at.
"""
from __future__ import annotations

from pathlib import Path

import pytest

from app.database.db import Database

# (name, sql, params, what the plan must say, what it must not say)
REVIEWED = [
    (
        "audit list, newest first",
        "SELECT id, ts, actor, action, target, detail, before FROM audit_logs WHERE ts >= ? ORDER BY ts DESC, id DESC LIMIT ? OFFSET ?",
        (1700000000, 50, 0),
        "ix_audit_ts",
        "USE TEMP B-TREE FOR ORDER BY",
    ),
    (
        "audit count for the same filter",
        "SELECT COUNT(*) FROM audit_logs WHERE ts >= ?",
        (1700000000,),
        "ix_audit_ts",
        None,
    ),
    (
        "incident timeline from the audit log",
        "SELECT ts, detail FROM audit_logs WHERE action='incident.update' AND target=? ORDER BY id",
        ("incident:1",),
        "ix_audit_action_target",
        None,
    ),
    (
        "audit grouped by action",
        "SELECT action, COUNT(*) AS n, MAX(ts) AS last FROM audit_logs GROUP BY action ORDER BY n DESC",
        (),
        "ix_audit_action_target",
        "USE TEMP B-TREE FOR GROUP BY",
    ),
    (
        "cases list, risk ordered",
        "SELECT id, title, category, severity, status, risk_score FROM incidents ORDER BY risk_score DESC, id DESC LIMIT 200",
        (),
        "ix_incident_risk",
        "USE TEMP B-TREE FOR ORDER BY",
    ),
]

SEED = 6000  # enough rows for the planner to prefer an index; the review itself used 60000


@pytest.fixture(scope="module")
def seeded(tmp_path_factory) -> Database:
    db = Database(Path(tmp_path_factory.mktemp("plans")) / "plans.db")
    db.init_schema()
    c = db.conn()
    c.execute("BEGIN")
    c.executemany(
        "INSERT INTO audit_logs(ts,actor,action,target,detail) VALUES(?,?,?,?,?)",
        [
            (1700000000 + i, "system", ["analysis.completed", "incident.update", "auth.login", "settings.update"][i % 4], f"incident:{i % 200}", "{}")
            for i in range(SEED)
        ],
    )
    pid = c.execute("INSERT INTO projects(name,created_at,updated_at) VALUES('p',0,0)").lastrowid
    c.execute("INSERT INTO capture_sessions(project_id,source,name,status,created_at) VALUES(?,?,?,?,?)", (pid, "pcap", "c", "analyzed", 0))
    cid = c.execute("SELECT id FROM capture_sessions LIMIT 1").fetchone()[0]
    c.executemany(
        "INSERT INTO incidents(project_id,capture_id,title,category,severity,risk_score,confidence_score,score_breakdown,first_seen,last_seen,src_ips,dst_ips,summary,recommendations,timeline,created_at,updated_at)"
        " VALUES(?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?,?)",
        [(pid, cid, f"i{i}", "scan", "high", i % 100, 50, "{}", 0, 0, "[]", "[]", "", "[]", "[]", 0, 0) for i in range(2000)],
    )
    c.execute("COMMIT")
    return db


@pytest.mark.parametrize("name,sql,params,needs_index,forbidden", REVIEWED, ids=[r[0] for r in REVIEWED])
def test_a_reviewed_query_uses_its_index(seeded, name, sql, params, needs_index, forbidden):
    plan = [row[-1] for row in seeded.conn().execute("EXPLAIN QUERY PLAN " + sql, params)]
    text = " | ".join(plan)
    assert needs_index in text, f"{name}: the plan does not use {needs_index}: {plan}"
    assert "SCAN audit_logs\n" not in text and not any(p == "SCAN audit_logs" for p in plan), (
        f"{name}: the query still scans the whole table: {plan}"
    )
    if forbidden:
        assert forbidden not in text, f"{name}: the plan still sorts or groups in a temp B-tree: {plan}"


def test_the_reviewed_indexes_exist_in_the_schema(seeded):
    """A dropped index is the failure this guards: the query still returns the right rows, just slowly and quietly."""
    names = {r["name"] for r in seeded.query("SELECT name FROM sqlite_master WHERE type='index'")}
    for index in ("ix_audit_ts", "ix_audit_action_target", "ix_incident_risk"):
        assert index in names, f"{index} is missing from the schema, so the query it serves is a scan again"


def test_the_seed_is_large_enough_for_the_plans_to_mean_anything(seeded):
    rows = seeded.scalar("SELECT COUNT(*) FROM audit_logs")
    assert rows >= 5000, f"only {rows} audit rows seeded: a plan chosen on a tiny table proves nothing"
    assert seeded.scalar("SELECT COUNT(*) FROM incidents") >= 1000
