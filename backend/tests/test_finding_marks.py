"""False-positive feedback: a mark needs an author, a reason and the rule; the raw counts never move."""
from __future__ import annotations

import json
from pathlib import Path

A = "/api/v1"


def _capture(server, scenario_dir: Path) -> int:
    cap, job = server.analyze_file(scenario_dir / "02_port_scan.pcap")
    assert job["status"] == "completed"
    return int(cap["id"])


def _findings(server, cid: int) -> list[dict]:
    st, out, _ = server.request("GET", f"{A}/findings?capture_id={cid}&page_size=200")
    assert st == 200, out
    return out["items"]


def _report(server) -> dict:
    st, out, _ = server.request("GET", f"{A}/detection-quality")
    assert st == 200, out
    return out


def test_a_mark_needs_a_reason_and_names_the_rule_it_applies_to(server, scenario_dir):
    cid = _capture(server, scenario_dir)
    target = _findings(server, cid)[0]
    # no reason, a short reason, and a rule that is not the one the finding fired
    st, out, _ = server.request("POST", f"{A}/finding-marks", {"finding_id": target["id"]})
    assert st == 422 and "reason" in json.dumps(out), out
    st, out, _ = server.request("POST", f"{A}/finding-marks", {"finding_id": target["id"], "reason": "no"})
    assert st == 422 and "reason" in json.dumps(out), out
    st, out, _ = server.request("POST", f"{A}/finding-marks",
                               {"finding_id": target["id"], "reason": "our own scanner", "rule_id": "NS-R999"})
    assert st == 422 and "fired rule" in out["error"]["message"], out
    st, out, _ = server.request("POST", f"{A}/finding-marks", {"finding_id": 999999, "reason": "no such finding"})
    assert st == 404, out

    st, mark, _ = server.request("POST", f"{A}/finding-marks",
                                {"finding_id": target["id"], "reason": "our own scanner"})
    assert st == 201, mark
    assert mark["rule_id"] == target["rule_id"] and mark["verdict"] == "benign" and mark["created_by"]
    assert mark["active"] is True
    # the mark shows where analysts work, not only in the report
    marked = [f for f in _findings(server, cid) if f["id"] == target["id"]][0]
    assert marked["mark"]["verdict"] == "benign" and marked["mark"]["reason"] == "our own scanner"
    st, detail, _ = server.request("GET", f"{A}/findings/{target['id']}")
    assert st == 200 and detail["mark"]["id"] == mark["id"]
    # one live verdict per finding
    st, out, _ = server.request("POST", f"{A}/finding-marks", {"finding_id": target["id"], "reason": "changed my mind"})
    assert st == 409 and "revoke" in json.dumps(out), out


def test_the_report_keeps_raw_counts_and_the_marked_view_apart(server, scenario_dir):
    cid = _capture(server, scenario_dir)
    items = _findings(server, cid)
    before = _report(server)
    raw_before = {r["rule_id"]: r["findings"] for r in before["raw"]["by_rule"]}
    assert before["raw"]["findings"] == len(items) and sum(raw_before.values()) == len(items)
    assert before["marked"]["marks_used"] == 0

    targets = items[:2]
    assert len(targets) == 2, "the scenario must produce at least two findings for this test"
    for f in targets:
        st, mark, _ = server.request("POST", f"{A}/finding-marks", {"finding_id": f["id"], "reason": "authorised scanner"})
        assert st == 201, mark
    st, confirmed, _ = server.request("POST", f"{A}/finding-marks",
                                     {"finding_id": targets[0]["id"], "verdict": "confirmed", "reason": "actually a true positive"})
    assert st == 409, "one verdict per finding; use another finding for a confirmed mark"

    after = _report(server)
    # raw is untouched by any mark
    assert {r["rule_id"]: r["findings"] for r in after["raw"]["by_rule"]} == raw_before
    assert after["raw"]["findings"] == before["raw"]["findings"]
    # the marked view names how many marks it used and how much of the data they cover
    marked = after["marked"]
    assert marked["marks_used"] == 2 and marked["benign"] == 2 and marked["confirmed"] == 0
    assert marked["coverage"] == round(2 / len(items), 4)
    assert marked["adjusted_findings"] == len(items) - 2
    per_rule = {r["rule_id"]: r for r in marked["by_rule"]}
    for f in targets:
        row = per_rule[f["rule_id"]]
        assert row["findings"] == raw_before[f["rule_id"]], "the marked row still shows the raw count"
        assert row["unmarked"] == row["findings"] - row["benign"] - row["confirmed"]
        assert row["precision_denominator"] == row["benign"] + row["confirmed"]
    same_rule = len({f["rule_id"] for f in targets}) == 1
    if same_rule:
        row = per_rule[targets[0]["rule_id"]]
        assert row["benign"] == 2 and row["precision_over_marked"] == 0.0
    assert sum(r["benign"] for r in marked["by_rule"]) == 2
    # the caveat travels with the numbers, so the marked figure cannot be read as the detector's precision
    assert "must not be quoted" in marked["note"] and "no mark changes anything" in after["raw"]["note"]


def test_revoking_a_mark_leaves_history_and_the_raw_counts_alone(server, scenario_dir):
    cid = _capture(server, scenario_dir)
    target = _findings(server, cid)[0]
    st, mark, _ = server.request("POST", f"{A}/finding-marks", {"finding_id": target["id"], "reason": "false positive"})
    assert st == 201
    raw = {r["rule_id"]: r["findings"] for r in _report(server)["raw"]["by_rule"]}

    st, out, _ = server.request("DELETE", f"{A}/finding-marks/{mark['id']}")
    assert st == 200 and out["active"] is False and out["revoked_at"], out
    report = _report(server)
    assert report["marked"]["marks_used"] == 0
    assert {r["rule_id"]: r["findings"] for r in report["raw"]["by_rule"]} == raw
    # the row is history: still listed when asked for, gone from the active list
    st, active, _ = server.request("GET", f"{A}/finding-marks")
    assert all(m["id"] != mark["id"] for m in active["items"])
    st, allmarks, _ = server.request("GET", f"{A}/finding-marks?include_revoked=1")
    assert any(m["id"] == mark["id"] and not m["active"] for m in allmarks["items"])
    st, detail, _ = server.request("GET", f"{A}/findings/{target['id']}")
    assert "mark" not in detail, "a revoked mark no longer applies to the finding"


def test_a_mark_is_project_scoped_and_a_deleted_finding_stops_counting(server, scenario_dir):
    cid = _capture(server, scenario_dir)
    target = _findings(server, cid)[0]
    st, other, _ = server.request("POST", f"{A}/projects", {"name": "Other project"})
    assert st == 201, other
    st, mark, _ = server.request("POST", f"{A}/finding-marks?project_id={target['project_id']}",
                                {"finding_id": target["id"], "reason": "scanner, other team"})
    assert st == 201, mark
    st, listing, _ = server.request("GET", f"{A}/finding-marks?project_id={other['id']}")
    assert st == 200 and listing["items"] == [], "a mark must not leak into another project's report"
    st, report, _ = server.request("GET", f"{A}/detection-quality?project_id={other['id']}")
    assert st == 200 and report["raw"]["findings"] == 0 and report["marked"]["marks_used"] == 0

    # retention deletes findings; the mark row stays, but it can no longer be counted as applied
    db = server.app.state.svc.db
    db.execute("DELETE FROM findings WHERE id=?", (target["id"],))
    st, report, _ = server.request("GET", f"{A}/detection-quality?project_id={target['project_id']}")
    assert st == 200
    assert report["marked"]["marks_used"] == 0 and report["marked"]["orphaned_marks"] == 1, report["marked"]
