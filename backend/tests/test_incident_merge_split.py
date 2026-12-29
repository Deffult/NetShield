"""Merge and split: a merge loses nothing, a split moves and can be undone, and both refuse rather than half-apply."""
from __future__ import annotations

import json

A = "/api/v1"


def _capture_with_incident(server, scenario_dir, name: str = "02_port_scan.pcap") -> int:
    cap, job = server.analyze_file(scenario_dir / name)
    assert job["status"] == "completed"
    st, out, _ = server.request("GET", f"{A}/incidents")
    assert st == 200 and out["items"], out
    return int(out["items"][0]["id"])


def _two_incidents(server, scenario_dir) -> tuple[int, int]:
    first = _capture_with_incident(server, scenario_dir)
    second = _capture_with_incident(server, scenario_dir)
    assert first != second
    return first, second


def _findings(server, iid: int) -> list[int]:
    db = server.app.state.svc.db
    return [int(r["id"]) for r in db.query("SELECT id FROM findings WHERE incident_id=? ORDER BY id", (iid,))]


def _merge(server, primary: int, members: list[int]):
    return server.request("POST", f"{A}/incidents/{primary}/merge", {"members": members})


def test_a_merge_is_a_link_so_nothing_is_lost(server, scenario_dir):
    a, b = _two_incidents(server, scenario_dir)
    before_b = _findings(server, b)
    assert before_b, "the member has to have findings for this test to mean anything"
    st, out, _ = _merge(server, a, [b])
    assert st == 200, out
    assert out["findings_moved"] == 0, "a merge moves nothing"
    # the member still exists, still owns its findings, and still has its own SLA clock
    db = server.app.state.svc.db
    assert db.one("SELECT id, sla_due_at, title FROM incidents WHERE id=?", (b,)) is not None
    assert _findings(server, b) == before_b
    st, merged, _ = server.request("GET", f"{A}/incidents/{a}/merged")
    assert st == 200 and [m["id"] for m in merged["members"]] == [b]
    st, theirs, _ = server.request("GET", f"{A}/incidents/{b}/merged")
    assert theirs["merged_into"] == a
    row = db.one("SELECT detail FROM audit_logs WHERE action='incident.merge' ORDER BY id DESC LIMIT 1")
    assert json.loads(row["detail"])["members"] == [b]


def test_undoing_a_merge_restores_exactly_what_was_there(server, scenario_dir):
    a, b = _two_incidents(server, scenario_dir)
    findings_before = _findings(server, b)
    assert _merge(server, a, [b])[0] == 200
    st, out, _ = server.request("DELETE", f"{A}/incidents/{a}/merge/{b}")
    assert st == 200 and out["unmerged"] is True
    st, merged, _ = server.request("GET", f"{A}/incidents/{a}/merged")
    assert merged["members"] == [] and merged["merged_into"] is None
    assert _findings(server, b) == findings_before, "the member's findings were never touched"
    row = server.app.state.svc.db.one("SELECT before, detail FROM audit_logs WHERE action='incident.unmerge' ORDER BY id DESC LIMIT 1")
    assert json.loads(row["before"])["merged_by"] and json.loads(row["detail"])["member"] == b


def test_a_merge_that_cannot_be_done_completely_is_refused(server, scenario_dir):
    a, b = _two_incidents(server, scenario_dir)
    db = server.app.state.svc.db
    # an incident already merged elsewhere
    assert _merge(server, a, [b])[0] == 200
    st, out, _ = _merge(server, a, [b])
    assert st == 422 and "already merged" in out["error"]["message"], out
    # a member that does not exist: nothing is linked
    st, out, _ = _merge(server, a, [999999])
    assert st == 404
    assert db.scalar("SELECT COUNT(*) FROM incident_merges WHERE undone_at IS NULL") == 1, "the refused merge changed nothing"
    # merging into itself
    st, out, _ = _merge(server, b, [b])
    assert st == 422


def test_a_split_moves_findings_so_no_finding_is_in_two_incidents(server, scenario_dir):
    iid = _capture_with_incident(server, scenario_dir)
    ids = _findings(server, iid)
    assert len(ids) >= 2, "the split needs at least two findings to split one out"
    moved = ids[:1]
    st, out, _ = server.request("POST", f"{A}/incidents/{iid}/split", {"findings": moved})
    assert st == 201, out
    new_id = int(out["to"])
    assert out["findings_moved"] == moved
    db = server.app.state.svc.db
    # exactly one incident owns the finding, and it is the new one
    assert [int(r["incident_id"]) for r in db.query("SELECT incident_id FROM findings WHERE id=?", (moved[0],))] == [new_id]
    assert db.scalar("SELECT COUNT(*) FROM findings WHERE id=? AND incident_id=?", (moved[0], iid)) == 0
    assert db.scalar("SELECT COUNT(*) FROM findings WHERE incident_id=?", (iid,)) == len(ids) - 1
    row = db.one("SELECT detail FROM audit_logs WHERE action='incident.split' ORDER BY id DESC LIMIT 1")
    detail = json.loads(row["detail"])
    assert detail["from"] == iid and detail["to"] == new_id and detail["findings"] == moved


def test_a_split_can_be_undone_and_puts_the_findings_back(server, scenario_dir):
    iid = _capture_with_incident(server, scenario_dir)
    ids = _findings(server, iid)
    st, out, _ = server.request("POST", f"{A}/incidents/{iid}/split", {"findings": ids[:1]})
    assert st == 201, out
    new_id = int(out["to"])
    st, undone, _ = server.request("POST", f"{A}/incidents/{new_id}/undo-split")
    assert st == 200, undone
    assert undone["findings_restored"] == ids[:1] and undone["restored_to"] == iid
    db = server.app.state.svc.db
    assert _findings(server, iid) == ids, "the findings are back in the incident they came from"
    assert db.one("SELECT 1 FROM incidents WHERE id=?", (new_id,)) is None, "the incident the split created is gone"
    st, again, _ = server.request("POST", f"{A}/incidents/{new_id}/undo-split")
    assert st == 404, "undoing twice cannot move anything twice"


def test_a_split_that_would_lose_or_duplicate_something_is_refused(server, scenario_dir):
    iid = _capture_with_incident(server, scenario_dir)
    ids = _findings(server, iid)
    db = server.app.state.svc.db
    # every finding: the original would be left empty
    st, out, _ = server.request("POST", f"{A}/incidents/{iid}/split", {"findings": ids})
    assert st == 422 and "left empty" in out["error"]["message"], out
    # nothing at all
    st, out, _ = server.request("POST", f"{A}/incidents/{iid}/split", {"findings": []})
    assert st == 422
    # a finding that belongs to another incident
    other = _capture_with_incident(server, scenario_dir)
    theirs = _findings(server, other)
    assert theirs
    st, out, _ = server.request("POST", f"{A}/incidents/{iid}/split", {"findings": [theirs[0]]})
    assert st == 422 and "not in incident" in out["error"]["message"], out
    assert db.scalar("SELECT COUNT(*) FROM incident_finding_moves") == 0, "a refused split records no move"
    assert _findings(server, other) == theirs, "and changes no incident"


def test_splitting_the_same_finding_twice_is_impossible(server, scenario_dir):
    iid = _capture_with_incident(server, scenario_dir)
    ids = _findings(server, iid)
    st, out, _ = server.request("POST", f"{A}/incidents/{iid}/split", {"findings": ids[:1]})
    assert st == 201, out
    st, out, _ = server.request("POST", f"{A}/incidents/{iid}/split", {"findings": ids[:1]})
    assert st == 422 and "not in incident" in out["error"]["message"], out
    db = server.app.state.svc.db
    assert db.scalar("SELECT COUNT(*) FROM incident_finding_moves WHERE finding_id=?", (ids[0],)) == 1


def test_a_split_cannot_be_undone_once_something_else_has_moved(server, scenario_dir):
    """Undo restores exactly what the split did; if a finding has moved since, undoing would move the wrong thing."""
    iid = _capture_with_incident(server, scenario_dir)
    ids = _findings(server, iid)
    st, out, _ = server.request("POST", f"{A}/incidents/{iid}/split", {"findings": ids[:1]})
    assert st == 201, out
    new_id = int(out["to"])
    db = server.app.state.svc.db
    other = _capture_with_incident(server, scenario_dir)
    db.execute("UPDATE findings SET incident_id=? WHERE id=?", (other, ids[0]))
    st, out, _ = server.request("POST", f"{A}/incidents/{new_id}/undo-split")
    assert st == 422 and "has moved" in out["error"]["message"], out
    assert db.one("SELECT 1 FROM incidents WHERE id=?", (new_id,)) is not None, "the refused undo left everything alone"


def test_a_merged_members_findings_are_in_the_case_view_and_say_where_they_came_from(server, scenario_dir):
    """A merged incident must not look emptier than it is, and the reader must be able to tell whose finding is whose."""
    a, b = _two_incidents(server, scenario_dir)
    own = _findings(server, a)
    theirs = _findings(server, b)
    assert own and theirs
    assert _merge(server, a, [b])[0] == 200
    st, case, _ = server.request("GET", f"{A}/cases/{a}")
    assert st == 200, case
    assert case["counts"]["findings"] == len(own), "the incident's own findings are still its own"
    assert case["counts"]["merged_findings"] == len(theirs)
    assert case["counts"]["findings_including_merged"] == len(own) + len(theirs)
    assert [m["id"] for m in case["merged_incidents"]] == [b]
    attributed = [e for e in case["events"] if e.get("merged_from") == b]
    assert attributed, "the member's findings are in the timeline"
    assert all(f"incident #{b}, merged" in e["source"] for e in attributed)
    assert all(e["ref"]["merged_from"] == b for e in attributed)
    assert {f["id"] for f in case["merged_findings"]} == set(theirs)


def test_the_case_export_carries_the_merged_incidents(server, scenario_dir):
    a, b = _two_incidents(server, scenario_dir)
    assert _merge(server, a, [b])[0] == 200
    st, body, _ = server.request("GET", f"{A}/cases/{a}/export")
    assert st == 200
    text = body if isinstance(body, str) else body.decode()
    assert "## Merged incidents" in text
    assert f"Incident #{b}" in text
    assert "merged" in text


def test_undoing_the_merge_takes_them_back_out_of_the_case_view(server, scenario_dir):
    """The view follows the link; it is not a copy made when the merge happened."""
    a, b = _two_incidents(server, scenario_dir)
    assert _merge(server, a, [b])[0] == 200
    assert server.request("GET", f"{A}/cases/{a}")[1]["counts"]["merged_findings"] >= 1
    assert server.request("DELETE", f"{A}/incidents/{a}/merge/{b}")[0] == 200
    case = server.request("GET", f"{A}/cases/{a}")[1]
    assert case["merged_incidents"] == [] and case["counts"]["merged_findings"] == 0
    assert case["counts"]["findings_including_merged"] == case["counts"]["findings"]


def test_the_case_list_says_which_incidents_are_merged(server, scenario_dir):
    a, b = _two_incidents(server, scenario_dir)
    assert _merge(server, a, [b])[0] == 200
    st, out, _ = server.request("GET", f"{A}/cases")
    assert st == 200
    row = next(i for i in out["items"] if i["id"] == b)
    assert row["merged_into"] == a, "a merged member does not look like a separate event in the list"
    assert next(i for i in out["items"] if i["id"] == a)["merged_into"] is None
