"""Bulk actions on the triage queue: explicit selection, an audit entry per item, partial failure reported, dry run writes nothing."""
from __future__ import annotations

import json
import time
from pathlib import Path

A = "/api/v1"


def _capture(server, scenario_dir: Path) -> int:
    cap, job = server.analyze_file(scenario_dir / "02_port_scan.pcap")
    assert job["status"] == "completed"
    return int(cap["id"])


def _findings(server, cid: int, **params) -> list[dict]:
    q = "&".join(f"{k}={v}" for k, v in params.items())
    st, out, _ = server.request("GET", f"{A}/findings?capture_id={cid}&page_size=200" + (f"&{q}" if q else ""))
    assert st == 200, out
    return out["items"]


def _queue(server, **params) -> dict:
    q = "&".join(f"{k}={v}" for k, v in params.items())
    st, out, _ = server.request("GET", f"{A}/triage" + (f"?{q}" if q else ""))
    assert st == 200, out
    return out


def _audit_max(db) -> int:
    return int(db.scalar("SELECT COALESCE(MAX(id), 0) FROM audit_logs") or 0)


def _audit_rows(db, action: str, after: int = 0) -> list[dict]:
    return [dict(r) for r in db.query("SELECT * FROM audit_logs WHERE action=? AND id > ? ORDER BY id", (action, after))]


def test_bulk_assign_touches_only_the_selection_and_records_each_item(server, scenario_dir):
    cid = _capture(server, scenario_dir)
    db = server.app.state.svc.db
    items = _findings(server, cid)
    assert len(items) >= 3, "the scenario must produce a selection to work with"
    chosen = [items[0]["id"], items[1]["id"]]
    untouched = [f for f in items if f["id"] not in chosen]
    before = _audit_max(db)

    st, out, _ = server.request("POST", f"{A}/triage/bulk",
                               {"action": "assign", "ids": chosen, "assignee": "dana"})
    assert st == 200, out
    assert out["applied"] == 2 and out["failed"] == 0 and out["wrote"] is True
    assert all(i["ok"] for i in out["items"])

    # the queue shows the assignment on exactly those two, and the status moved with it
    queue = {i["id"]: i for i in _queue(server)["items"] if i["kind"] == "finding"}
    for fid in chosen:
        assert queue[fid]["assignee"] == "dana" and queue[fid]["status"] == "assigned", queue[fid]
    for f in untouched:
        if f["id"] in queue:
            assert queue[f["id"]]["assignee"] == "", "a bulk action must not touch anything outside its selection"

    # one audit entry per item, plus one summary row naming the action and the counts
    per_item = _audit_rows(db, "triage.update", before)
    assert sorted(r["target"] for r in per_item) == sorted(f"finding:{i}" for i in chosen), per_item
    summary = _audit_rows(db, "triage.bulk", before)
    assert len(summary) == 1 and json.loads(summary[0]["detail"])["applied"] == 2


def test_a_filter_selection_and_the_item_cap(server, scenario_dir):
    cid = _capture(server, scenario_dir)
    st, out, _ = server.request("POST", f"{A}/triage/bulk",
                               {"action": "status", "status": "closed", "filter": {"rule_id": "NS-R001", "capture_id": cid}})
    assert st == 200, out
    matched = [f for f in _findings(server, cid) if f["rule_id"] == "NS-R001"]
    assert out["selected"] == len(matched) and out["applied"] == len(matched) > 0
    queue = {i["id"]: i for i in _queue(server)["items"] if i["kind"] == "finding"}
    assert all(queue[f["id"]]["status"] == "closed" for f in matched)

    # a selection larger than the cap is refused with the count, not silently truncated
    from app.services import bulk as bulksvc

    original = bulksvc.MAX_ITEMS
    bulksvc.MAX_ITEMS = 1
    try:
        st, out, _ = server.request("POST", f"{A}/triage/bulk", {"action": "status", "status": "new", "filter": {"capture_id": cid}})
    finally:
        bulksvc.MAX_ITEMS = original
    assert st == 422 and "cap" in json.dumps(out), out


def test_suppress_needs_a_reason_and_an_expiry_and_then_hides_the_items(server, scenario_dir):
    cid = _capture(server, scenario_dir)
    ids = [f["id"] for f in _findings(server, cid)][:2]
    for bad in ({"action": "suppress", "ids": ids},
                {"action": "suppress", "ids": ids, "suppression_minutes": 60},
                {"action": "suppress", "ids": ids, "suppression_minutes": 60, "reason": "short"}):
        st, out, _ = server.request("POST", f"{A}/triage/bulk", bad)
        assert st == 422, (bad, out)
    st, out, _ = server.request("POST", f"{A}/triage/bulk",
                               {"action": "suppress", "ids": ids, "suppression_minutes": 60, "reason": "known scanner, ticket SOC-42"})
    assert st == 200 and out["applied"] == 2, out
    visible = {i["id"] for i in _queue(server)["items"] if i["kind"] == "finding"}
    assert not (set(ids) & visible), "suppressed items drop out of the default queue"
    shown = {i["id"] for i in _queue(server, include_suppressed=1)["items"] if i["kind"] == "finding"}
    assert set(ids) <= shown, "they are hidden, not deleted"


def test_tags_merge_are_searchable_and_can_be_removed(server, scenario_dir):
    cid = _capture(server, scenario_dir)
    ids = [f["id"] for f in _findings(server, cid)][:2]
    st, out, _ = server.request("POST", f"{A}/triage/bulk", {"action": "tag", "ids": ids, "tags": ["Scanner", "scanner", "soc-42"]})
    assert st == 200 and out["applied"] == 2, out
    queue = {i["id"]: i for i in _queue(server)["items"] if i["kind"] == "finding"}
    assert queue[ids[0]]["tags"] == ["scanner", "soc-42"], queue[ids[0]]["tags"]

    st, out, _ = server.request("POST", f"{A}/triage/bulk", {"action": "status", "status": "in_progress", "filter": {"tag": "scanner", "capture_id": cid}})
    assert st == 200 and out["selected"] == 2, out

    st, out, _ = server.request("POST", f"{A}/triage/bulk", {"action": "untag", "ids": ids, "tags": ["scanner"]})
    assert st == 200 and out["applied"] == 2, out
    queue = {i["id"]: i for i in _queue(server)["items"] if i["kind"] == "finding"}
    assert queue[ids[0]]["tags"] == ["soc-42"], queue[ids[0]]["tags"]


def test_dry_run_resolves_the_selection_and_writes_nothing(server, scenario_dir):
    cid = _capture(server, scenario_dir)
    db = server.app.state.svc.db
    audit_before = _audit_max(db)
    triage_before = int(db.scalar("SELECT COUNT(*) FROM triage") or 0)

    st, out, _ = server.request("POST", f"{A}/triage/bulk",
                               {"action": "assign", "assignee": "dana", "dry_run": True, "filter": {"capture_id": cid}})
    assert st == 200, out
    assert out["dry_run"] is True and out["wrote"] is False and out["selected"] > 0 and out["applied"] == 0
    assert all(i.get("would_apply") for i in out["items"])

    assert _audit_max(db) == audit_before, "a dry run must not write an audit row"
    assert int(db.scalar("SELECT COUNT(*) FROM triage") or 0) == triage_before, "a dry run must not write a triage row"
    assert not [i for i in _queue(server)["items"] if i["kind"] == "finding" and i["assignee"]], "nothing was assigned"


def test_partial_failure_is_reported_per_item(server, scenario_dir):
    cid = _capture(server, scenario_dir)
    good = _findings(server, cid)[0]["id"]
    st, out, _ = server.request("POST", f"{A}/triage/bulk", {"action": "assign", "assignee": "dana", "ids": [good, 999999]})
    assert st == 200, out
    assert out["applied"] == 1 and out["failed"] == 1
    failed = [i for i in out["items"] if not i["ok"]]
    assert failed and failed[0]["id"] == 999999 and "does not exist" in failed[0]["error"]
    queue = {i["id"]: i for i in _queue(server)["items"] if i["kind"] == "finding"}
    assert queue[good]["assignee"] == "dana", "the item that could be changed was still changed"

    # an action with no selection is refused rather than applied to everything
    st, out, _ = server.request("POST", f"{A}/triage/bulk", {"action": "status", "status": "closed"})
    assert st == 422 and "ids or a filter" in json.dumps(out), out
    # an unknown filter is refused rather than ignored
    st, out, _ = server.request("POST", f"{A}/triage/bulk", {"action": "status", "status": "closed", "filter": {"severty": "high"}})
    assert st == 422 and "unknown filter" in json.dumps(out), out
