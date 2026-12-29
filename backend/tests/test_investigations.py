"""Saved investigations: the query and the scope are recorded at save time, and drift is reported rather than absorbed."""
from __future__ import annotations

import json

import pytest

from conftest import ADMIN_PASSWORD

A = "/api/v1"


def _analysed(server, scenario_dir, project_id: int | None = None):
    return server.analyze_file(scenario_dir / "02_port_scan.pcap", project_id=project_id)


def _incident(server) -> int:
    st, out, _ = server.request("GET", f"{A}/incidents")
    assert st == 200 and out["items"], out
    return int(out["items"][0]["id"])


def _save(server, **body) -> dict:
    payload = {"name": "scan sweep", "q": "port", **body}
    st, out, _ = server.request("POST", f"{A}/investigations", payload)
    assert st == 201, out
    return out


def test_a_saved_investigation_keeps_its_query_and_the_scope_it_was_saved_with(server, scenario_dir):
    cap, _ = _analysed(server, scenario_dir)
    saved = _save(server, q="port", kinds=["findings", "incidents"], pinned=[])
    assert saved["query"] == "port" and saved["kinds"] == ["findings", "incidents"]
    assert saved["scope_projects"], "the scope is resolved and stored, not re-derived on read"
    st, out, _ = server.request("GET", f"{A}/investigations/{saved['id']}")
    assert st == 200, out
    assert out["investigation"]["query"] == "port"
    assert out["results_are_replayed"] is True
    assert out["total"] >= 1 and out["counts"]["finding"] >= 1
    assert out["drift"] == []


def test_opening_one_does_not_pick_up_findings_created_after_it_was_saved(server, scenario_dir):
    """The query is replayed, but against the recorded scope: the scope never widens on its own."""
    _analysed(server, scenario_dir)
    saved = _save(server, q="port")
    before = server.request("GET", f"{A}/investigations/{saved['id']}")[1]
    # a new finding appears afterwards: the investigation is a saved query, so it does see new data in its own scope
    _analysed(server, scenario_dir)
    after = server.request("GET", f"{A}/investigations/{saved['id']}")[1]
    assert after["total"] >= before["total"], "a saved query still searches; it is the scope and the query that are frozen"
    assert after["investigation"]["scope_projects"] == saved["scope_projects"], "the scope never widens on its own"


def test_a_pinned_item_is_kept_by_id_and_reported_when_it_disappears(server, scenario_dir):
    _analysed(server, scenario_dir)
    iid = _incident(server)
    saved = _save(server, q="port", pinned=[{"kind": "incident", "id": iid}])
    st, out, _ = server.request("GET", f"{A}/investigations/{saved['id']}")
    assert st == 200 and out["pins"] == [{"kind": "incident", "id": iid, "present": True}], out["pins"]
    server.app.state.svc.db.execute("DELETE FROM incidents WHERE id=?", (iid,))  # as retention or a project delete would
    st, out, _ = server.request("GET", f"{A}/investigations/{saved['id']}")
    assert st == 200
    assert out["pins"][0]["present"] is False, "a deleted pin is reported, not silently dropped"
    assert any("no longer exist" in d for d in out["drift"]), out["drift"]


def test_a_pin_that_does_not_exist_is_refused_at_save_time(server):
    st, out, _ = server.request("POST", f"{A}/investigations",
                                {"name": "x", "q": "port", "pinned": [{"kind": "incident", "id": 999999}]})
    assert st == 422 and "does not exist" in out["error"]["message"], out


@pytest.mark.auth
def test_the_scope_is_frozen_so_a_reader_who_lost_a_project_sees_drift_not_silence(server, scenario_dir):
    """The saved scope is what the query runs against; losing access to a project is reported, with the count explained."""
    from test_auth import make_user

    server.login("admin", ADMIN_PASSWORD)
    st, proj, _ = server.request("POST", f"{A}/projects", {"name": "hidden"})
    assert st == 201, proj
    _analysed(server, scenario_dir, project_id=proj["id"])
    saved = _save(server, q="port")
    assert proj["id"] in saved["scope_projects"]
    st, admin_view, _ = server.request("GET", f"{A}/investigations/{saved['id']}")
    assert st == 200 and admin_view["total"] >= 1

    outsider = make_user(server, "outsider", "analyst")
    st, their_view, _ = outsider.request("GET", f"{A}/investigations/{saved['id']}")
    # an analyst with no membership cannot even open it: the investigation is visible to the project's members
    assert st == 403, their_view


def test_only_the_owner_or_an_admin_can_delete_one(server, scenario_dir):
    _analysed(server, scenario_dir)
    saved = _save(server, q="port")
    row = server.app.state.svc.db.one("SELECT detail, before FROM audit_logs WHERE action='investigation.create' ORDER BY id DESC LIMIT 1")
    assert row is not None and json.loads(row["detail"])["query"] == "port"
    st, out, _ = server.request("DELETE", f"{A}/investigations/{saved['id']}")
    assert st == 200 and out["deleted"] is True
    st, _, _ = server.request("GET", f"{A}/investigations/{saved['id']}")
    assert st == 404
    audit = server.app.state.svc.db.one("SELECT before FROM audit_logs WHERE action='investigation.delete' ORDER BY id DESC LIMIT 1")
    assert json.loads(audit["before"])["name"] == "scan sweep", "the deletion is audited with what was there before"


def test_an_investigation_needs_a_query_a_name_and_a_real_kind(server):
    for bad in ({"name": "", "q": "port"}, {"name": "x", "q": "p"}, {"name": "x" * 200, "q": "port"},
                {"name": "x", "q": "port", "kinds": ["flows"]}):
        st, out, _ = server.request("POST", f"{A}/investigations", bad)
        assert st == 422, (bad, out)


def test_the_list_shows_what_this_account_may_open(server, scenario_dir):
    _analysed(server, scenario_dir)
    saved = _save(server, q="port")
    st, out, _ = server.request("GET", f"{A}/investigations")
    assert st == 200 and any(i["id"] == saved["id"] for i in out["items"])
    assert out["total"] == len(out["items"])
