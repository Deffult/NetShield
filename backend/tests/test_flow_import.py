"""Suricata EVE flows as a capture source: the import, what it keeps, and what the analysis can then say.

A log-only capture has no PCAP, so it goes through a different analysis path (the flow records the import staged) and its
context carries flows only. These tests cover the whole way through: import -> capture -> analysis -> findings, with the
rules this source cannot feed named rather than silently absent.
"""
from __future__ import annotations

import json
import sqlite3
import time

import pytest

A = "/api/v1"


def _flow(src: str, dst: str, dport: int, ts: float, *, proto: str = "TCP", app: str = "http", pkts=(2, 2), byt=(300, 200),
          state: str = "established") -> dict:
    return {"timestamp": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(ts)) + ".000000+0000", "event_type": "flow",
            "src_ip": src, "src_port": 40000 + (dport % 1000), "dest_ip": dst, "dest_port": dport, "proto": proto,
            "app_proto": app,
            "flow": {"pkts_toserver": pkts[0], "pkts_toclient": pkts[1], "bytes_toserver": byt[0], "bytes_toclient": byt[1],
                     "start": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(ts)) + ".000000+0000",
                     "end": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(ts + 1)) + ".000000+0000", "state": state}}


def _scan_feed(now: float | None = None) -> str:
    """One host probing many ports on another: the shape NS-R001 (port scan) is built to see, recorded by a sensor."""
    now = time.time() - 60 if now is None else now
    # one probe per port, no answer: what a scan looks like to the sensor (state 'new', nothing back)
    lines = [json.dumps(_flow("10.0.0.5", "10.0.0.9", 1000 + i, now + i * 0.4, pkts=(1, 0), byt=(60, 0), state="new"))
             for i in range(40)]
    lines.append(json.dumps({"timestamp": time.strftime("%Y-%m-%dT%H:%M:%S", time.gmtime(now)) + "+0000",
                             "event_type": "dns", "src_ip": "10.0.0.5", "dest_ip": "10.0.0.1"}))
    lines.append("{not json")
    return "\n".join(lines)


def _db(server):
    return server.app.state.svc.db


def _import(server, text: str, *, project_id: int | None = None, auto: bool = True) -> tuple[int, dict]:
    body: dict = {"source": "suricata", "text": text, "auto_analyze": auto}
    if project_id is not None:
        body["project_id"] = project_id
    st, out, _ = server.request("POST", f"{A}/captures/import-flows", body)
    return st, out


def test_an_eve_import_becomes_an_analysed_capture_whose_flows_say_where_they_came_from(server):
    st, out = _import(server, _scan_feed())
    assert st == 201, out
    cid = int(out["id"])
    assert out["source"] == "suricata" and out["counts"]["flows"] == 40
    assert out["counts"]["flows"] + out["counts"]["unmapped"] == out["counts"]["lines"], "every line is accounted for"
    job = server.wait_job(int(out["job_id"]))
    assert job["status"] == "completed", job

    db = _db(server)
    flows = db.query("SELECT src_ip, dst_ip, dst_port, proto, packets_fwd, bytes_fwd, origin FROM flows WHERE capture_id=?", (cid,))
    assert len(flows) == 40
    assert {f["origin"] for f in flows} == {"suricata"}, "a flow a sensor recorded is not one we observed"
    assert flows[0]["packets_fwd"] == 1 and flows[0]["bytes_fwd"] == 60, "the counters are the sensor's, kept as recorded"
    # traffic buckets and protocol stats come from the flow counters, because there are no packets to count
    assert db.scalar("SELECT SUM(packets) FROM traffic_buckets WHERE capture_id=?", (cid,)) == 40, "one probe each"
    assert db.scalar("SELECT SUM(packets) FROM protocol_stats WHERE capture_id=?", (cid,)) == 40
    assert db.one("SELECT proto FROM protocol_stats WHERE capture_id=?", (cid,))["proto"] == "TCP"
    assert db.scalar("SELECT COUNT(*) FROM findings WHERE capture_id=?", (cid,)) >= 1, "a port scan in the feed has to be found"
    assert db.one("SELECT status FROM capture_sessions WHERE id=?", (cid,))["status"] == "analyzed"


def test_the_analysis_names_the_rules_this_source_cannot_feed(server):
    st, out = _import(server, _scan_feed())
    assert st == 201, out
    cid, job = int(out["id"]), server.wait_job(int(out["job_id"]))
    assert job["status"] == "completed", job
    stats = json.loads(_db(server).one("SELECT stats FROM capture_sessions WHERE id=?", (cid,))["stats"])
    coverage = stats["rule_coverage"]
    # NS-R023 reads ICMP payload sizes and NS-R025/NS-R026 read parsed DHCP messages: a flow-only import carries neither
    assert set(coverage["skipped"]) == {"NS-R003", "NS-R005", "NS-R011", "NS-R013", "NS-R023", "NS-R025", "NS-R026"}, coverage["skipped"]
    assert "needs dns" in coverage["skipped"]["NS-R003"] and "flows" in coverage["skipped"]["NS-R003"]
    assert any("domain indicators were not checked" in why for why in coverage["partial"].get("NS-R010", [])), coverage


def test_events_that_do_not_fit_the_flow_model_are_kept_with_their_reason(server):
    st, out = _import(server, _scan_feed(), auto=False)
    assert st == 201, out
    cid = int(out["id"])
    counts = out["counts"]
    assert counts["unmapped"] == 2, counts
    assert counts["unmapped_by_reason"] == {"event_type:dns": 1, "not_json": 1}, counts
    rows = _db(server).query("SELECT line_no, event_type, reason, raw FROM ingest_unmapped WHERE capture_id=? ORDER BY line_no", (cid,))
    assert [r["reason"] for r in rows] == ["event_type:dns", "not_json"]
    assert rows[0]["event_type"] == "dns" and rows[1]["raw"] == "{not json"
    assert rows[0]["line_no"] == 41, "the line number points at the line in the feed the operator sent"


def test_an_import_with_no_flow_records_is_refused_with_a_reason(server):
    only_dns = json.dumps({"timestamp": "2026-12-01T10:00:00+0000", "event_type": "dns", "src_ip": "10.0.0.5", "dest_ip": "10.0.0.1"})
    st, out = _import(server, only_dns)
    assert st == 422 and out["error"]["code"] == "no_flows", out
    st, out, _ = server.request("POST", f"{A}/captures/import-flows", {"source": "suricata", "text": "   "})
    assert st == 422, "an empty import is not a capture"
    st, out, _ = server.request("POST", f"{A}/captures/import-flows", {"source": "zeek", "text": "x"})
    assert st == 422 and out["error"]["code"] == "missing_header", "a Zeek file with no header is refused, not guessed at"


def test_the_import_is_audited_with_its_counts(server):
    st, out = _import(server, _scan_feed(), auto=False)
    assert st == 201, out
    row = _db(server).one("SELECT actor, detail FROM audit_logs WHERE action='capture.import_flows' ORDER BY id DESC LIMIT 1")
    assert row is not None
    detail = json.loads(row["detail"])
    assert detail["source"] == "suricata" and detail["flows"] == 40 and detail["unmapped"] == 2, detail


def test_migrating_an_old_database_widens_the_source_check_without_losing_rows(tmp_path):
    """The CHECK on capture_sessions.source had to be rebuilt. A rebuild that lost a capture would be worse than no feature."""
    path = tmp_path / "old.db"
    c = sqlite3.connect(path)
    c.executescript("""
CREATE TABLE projects (id INTEGER PRIMARY KEY AUTOINCREMENT, name TEXT NOT NULL, description TEXT NOT NULL DEFAULT '', created_at REAL NOT NULL, updated_at REAL NOT NULL);
CREATE TABLE capture_sessions (
  id INTEGER PRIMARY KEY AUTOINCREMENT, project_id INTEGER NOT NULL REFERENCES projects(id) ON DELETE CASCADE,
  source TEXT NOT NULL CHECK (source IN ('pcap','live')), name TEXT NOT NULL, file_path TEXT,
  file_size INTEGER NOT NULL DEFAULT 0, sha256 TEXT, interface TEXT, capture_filter TEXT,
  status TEXT NOT NULL DEFAULT 'uploaded', packets_total INTEGER NOT NULL DEFAULT 0, packets_parsed INTEGER NOT NULL DEFAULT 0,
  packets_malformed INTEGER NOT NULL DEFAULT 0, bytes_total INTEGER NOT NULL DEFAULT 0, first_ts REAL, last_ts REAL,
  parse_warnings TEXT NOT NULL DEFAULT '{}', stats TEXT NOT NULL DEFAULT '{}', error TEXT, created_at REAL NOT NULL,
  finished_at REAL);
CREATE INDEX ix_capture_project ON capture_sessions(project_id);
INSERT INTO projects(name, created_at, updated_at) VALUES ('kept', 0, 0);
INSERT INTO capture_sessions(project_id, source, name, status, created_at) VALUES (1, 'pcap', 'old capture', 'analyzed', 0);
""")
    c.commit()
    c.close()

    from app.database.db import Database

    db = Database(path)
    db.init_schema()
    assert db.one("SELECT name FROM capture_sessions WHERE id=1")["name"] == "old capture", "the rebuild kept the row"
    assert db.scalar("SELECT COUNT(*) FROM projects") == 1
    cols = {r[1] for r in db.query("PRAGMA table_info(flows)")}
    assert "origin" in cols
    # the widened CHECK now accepts a log source, and still refuses nonsense
    db.execute("INSERT INTO capture_sessions(project_id,source,name,status,created_at) VALUES (1,'suricata','imported','uploaded',0)")
    with pytest.raises(sqlite3.IntegrityError):
        db.execute("INSERT INTO capture_sessions(project_id,source,name,status,created_at) VALUES (1,'nonsense','x','uploaded',0)")
