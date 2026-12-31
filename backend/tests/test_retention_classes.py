"""Per-class retention: a policy for each data class, a dry run that reports per class, and a purge that only touches
what the policy says."""
from __future__ import annotations

import time
from pathlib import Path

import pytest

from app.services import retention

A = "/api/v1"
DAY = 86400.0


def _age(db, table: str, column: str, days: float, where: str = "") -> None:
    db.execute(f"UPDATE {table} SET {column}=? {where}", (time.time() - days * DAY,))


def _upload(server, scenario_dir: Path, name: str = "02_port_scan.pcap") -> int:
    st, cap, _ = server.upload(f"{A}/captures/upload", (scenario_dir / name).read_bytes(), name, {"auto_analyze": "false"})
    assert st == 201, cap
    return int(cap["id"])


def test_each_class_has_its_own_policy_and_an_unset_class_is_off():
    pol = retention.policy({"captures": {"days": 30, "keep": 5}, "audit": {"days": 365}})
    assert pol["captures"] == {"days": 30, "keep": 5}
    assert pol["audit"] == {"days": 365}
    assert pol["findings"] == {"days": 0} and pol["reports"] == {"days": 0}
    # junk is ignored rather than crashing the purge
    assert retention.policy({"captures": {"days": -4, "nonsense": 2}, "unknown": {"days": 1}})["captures"]["days"] == 0


def test_the_dry_run_reports_per_class_and_deletes_nothing(server, scenario_dir):
    db = server.app.state.svc.db
    old = _upload(server, scenario_dir)
    _age(db, "capture_sessions", "created_at", 40, f"WHERE id={old}")
    server.app.state.svc.save_settings({"retention": {"captures": {"days": 30}, "reports": {"days": 30}}})
    plan = server.app.state.svc.retention_plan()
    assert set(plan["classes"]) == {"captures", "findings", "audit", "reports"}
    assert plan["classes"]["captures"]["count"] == 1
    assert plan["classes"]["captures"]["items"][0]["id"] == old
    assert plan["classes"]["findings"]["count"] == 0
    assert db.scalar("SELECT COUNT(*) FROM capture_sessions WHERE id=?", (old,)) == 1, "a dry run deletes nothing"


def test_the_purge_removes_only_what_the_policy_covers(server, scenario_dir):
    db = server.app.state.svc.db
    old = _upload(server, scenario_dir)
    keep = _upload(server, scenario_dir, "01_normal_browsing.pcap")
    _age(db, "capture_sessions", "created_at", 40, f"WHERE id={old}")
    server.app.state.svc.save_settings({"retention": {"captures": {"days": 30}}})
    out = server.app.state.svc.retention_apply()
    assert out["removed"]["captures"] == 1
    assert db.scalar("SELECT COUNT(*) FROM capture_sessions WHERE id=?", (old,)) == 0
    assert db.scalar("SELECT COUNT(*) FROM capture_sessions WHERE id=?", (keep,)) == 1, "a capture inside the window stays"
    assert db.scalar("SELECT COUNT(*) FROM audit_logs WHERE action='retention.apply'") >= 1


def test_keep_newest_wins_over_age(server, scenario_dir):
    db = server.app.state.svc.db
    ids = [_upload(server, scenario_dir, n) for n in ("01_normal_browsing.pcap", "02_port_scan.pcap")]
    for cid in ids:
        _age(db, "capture_sessions", "created_at", 400, f"WHERE id={cid}")
    server.app.state.svc.save_settings({"retention": {"captures": {"keep": 1}}})
    out = server.app.state.svc.retention_apply()
    assert out["removed"]["captures"] == 1
    assert db.scalar("SELECT COUNT(*) FROM capture_sessions") == 1, "the newest capture is kept whatever its age"


def test_audit_retention_is_the_one_deliberate_exception_and_the_trigger_comes_back(server):
    db = server.app.state.svc.db
    # an audit row cannot be backdated (that is the point of append-only), so it is inserted with an old timestamp
    db.execute("INSERT INTO audit_logs(ts,actor,action,target,detail) VALUES (?,?,?,?,?)",
               (time.time() - 500 * DAY, "system", "test.old", "", "{}"))
    with pytest.raises(Exception):
        db.execute("DELETE FROM audit_logs WHERE action='test.old'")  # append-only still refuses an ad-hoc delete
    server.app.state.svc.save_settings({"retention": {"audit": {"days": 365}}})
    out = server.app.state.svc.retention_apply()
    assert out["removed"]["audit"] == 1
    assert db.scalar("SELECT COUNT(*) FROM audit_logs WHERE action='test.old'") == 0
    # the trigger is back: the next ad-hoc delete is refused again
    with pytest.raises(Exception):
        db.execute("DELETE FROM audit_logs WHERE action='retention.apply'")
    assert db.scalar("SELECT COUNT(*) FROM sqlite_master WHERE type='trigger' AND name='audit_logs_no_delete'") == 1


def test_reports_are_removed_with_their_file(server, scenario_dir, tmp_path):
    db = server.app.state.svc.db
    cap = _upload(server, scenario_dir)
    path = tmp_path / "report.json"
    path.write_text("{}")
    rid = db.execute("INSERT INTO reports(project_id,capture_id,format,file_path,size,created_at) VALUES (1,?,?,?,?,?)",
                     (cap, "json", str(path), 2, time.time() - 400 * DAY))
    server.app.state.svc.save_settings({"retention": {"reports": {"days": 30}}})
    out = server.app.state.svc.retention_apply()
    assert out["removed"]["reports"] == 1
    assert db.scalar("SELECT COUNT(*) FROM reports WHERE id=?", (rid,)) == 0
    assert not path.exists(), "the file goes with the row"


def test_keep_newest_protects_them_from_the_age_rule_too(server, scenario_dir):
    """`keep` is a floor: with an age policy set as well, the newest N must still survive."""
    db = server.app.state.svc.db
    ids = [_upload(server, scenario_dir, n) for n in ("01_normal_browsing.pcap", "02_port_scan.pcap")]
    for cid in ids:
        _age(db, "capture_sessions", "created_at", 400, f"WHERE id={cid}")
    server.app.state.svc.save_settings({"retention": {"captures": {"days": 30, "keep": 1}}})
    plan = server.app.state.svc.retention_plan()
    assert plan["classes"]["captures"]["count"] == 1, "the newest capture is inside the keep floor, so only the other one is planned for removal"
    out = server.app.state.svc.retention_apply()
    assert out["removed"]["captures"] == 1
    assert db.scalar("SELECT COUNT(*) FROM capture_sessions") == 1, "the newest capture survives the age rule"
