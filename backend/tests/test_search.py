"""One search across findings, incidents, notes and indicators: what it finds, what it refuses, and what it hides."""
from __future__ import annotations

import json

import pytest

from conftest import ADMIN_PASSWORD

A = "/api/v1"


def _analysed(server, scenario_dir) -> int:
    cap, job = server.analyze_file(scenario_dir / "02_port_scan.pcap")
    assert job["status"] == "completed"
    return int(cap["id"])


def _incident(server) -> int:
    st, out, _ = server.request("GET", f"{A}/incidents")
    assert st == 200 and out["items"], out
    return int(out["items"][0]["id"])


def _note(server, iid: int, body: str) -> None:
    st, out, _ = server.request("POST", f"{A}/incidents/{iid}/notes", {"body": body})
    assert st in (200, 201), out


def _search(server, q: str, **params) -> dict:
    qs = "&".join(f"{k}={v}" for k, v in {"q": q, **params}.items())
    st, out, _ = server.request("GET", f"{A}/search?{qs}")
    assert st == 200, out
    return out


def test_a_finding_an_incident_and_a_note_are_found_by_one_query(server, scenario_dir):
    _analysed(server, scenario_dir)
    iid = _incident(server)
    _note(server, iid, "Checked the host with the zebra keyword; nothing else on the segment matches.")
    out = _search(server, "zebra")
    assert out["counts"]["note"] == 1, out["counts"]
    assert out["items"][0]["kind"] == "note" and out["items"][0]["incident_id"] == iid
    assert "zebra" in out["items"][0]["snippet"].lower()

    # a word from the incident's own title finds the incident, and the finding that goes with it
    st, inc, _ = server.request("GET", f"{A}/incidents/{iid}")
    word = str(inc["title"]).split()[0]
    out2 = _search(server, word)
    assert out2["counts"]["incident"] >= 1
    assert any(i["kind"] == "finding" for i in out2["items"]) or out2["counts"]["finding"] == 0


def test_an_indicator_is_found_and_is_labelled_as_global(server):
    st, _, _ = server.request("POST", f"{A}/iocs", {"kind": "ip", "value": "203.0.113.77", "note": "known scanner"})
    assert st in (200, 201)
    out = _search(server, "203.0.113.77")
    assert out["counts"]["indicator"] == 1
    hit = out["items"][0]
    assert hit["kind"] == "indicator" and hit["title"] == "203.0.113.77" and hit["score"] == 3
    assert "global" in out["note"]


def test_wildcards_in_the_query_are_literal_not_a_way_to_list_everything(server, scenario_dir):
    """A search box where '%' returns the whole table hides the thing the analyst was looking for."""
    _analysed(server, scenario_dir)
    everything = _search(server, "port")
    assert everything["total"] >= 1, "the term has to match something for this test to mean anything"
    assert _search(server, "%%")["total"] == 0, "'%%' must not match everything"
    assert _search(server, "po_t")["total"] == 0, "'_' must not match any single character"
    assert _search(server, "po%t")["total"] == 0, "'%' inside a term must not act as a wildcard"
    # and a literal percent sign is still findable
    st, _, _ = server.request("POST", f"{A}/iocs", {"kind": "domain", "value": "50off.example.com", "note": "50% discount lure"})
    assert st in (200, 201)
    hit = _search(server, "50%")
    assert hit["total"] == 1 and hit["items"][0]["title"] == "50off.example.com", hit


def test_a_one_character_query_is_refused(server):
    st, out, _ = server.request("GET", f"{A}/search?q=a")
    assert st == 422 and out["error"]["code"] == "query_too_short"
    st, out, _ = server.request("GET", f"{A}/search?q=")
    assert st == 422


def test_a_title_match_outranks_a_match_in_the_prose(server, scenario_dir):
    _analysed(server, scenario_dir)
    iid = _incident(server)
    _note(server, iid, "the quokka appears only in this note body")
    st, inc, _ = server.request("GET", f"{A}/incidents/{iid}")
    out = _search(server, "quokka")
    assert out["total"] == 1
    # now something whose title carries the word: the incident's own title term ranks at least as high as the note
    word = str(inc["title"]).split()[0]
    ranked = _search(server, word)["items"]
    assert ranked, "the incident title term has to match"
    assert ranked[0]["score"] == 3, ranked[0]
    assert ranked[0]["matched_in"] == "title"


def test_kinds_narrow_the_search_and_unknown_kinds_are_refused(server, scenario_dir):
    _analysed(server, scenario_dir)
    iid = _incident(server)
    _note(server, iid, "walrus in a note")
    out = _search(server, "walrus", kinds="notes")
    assert out["counts"] == {"finding": 0, "incident": 0, "note": 1, "indicator": 0}, out["counts"]
    out = _search(server, "walrus", kinds="findings,indicators")
    assert out["counts"]["note"] == 0
    st, bad, _ = server.request("GET", f"{A}/search?q=walrus&kinds=flows")
    assert st == 422 and bad["error"]["code"] == "unknown_kind"


def test_the_limit_is_per_kind_and_capped(server, scenario_dir):
    _analysed(server, scenario_dir)
    out = _search(server, "port", limit=1)
    assert out["limit_per_kind"] == 1
    for kind in ("finding", "incident", "note", "indicator"):
        assert out["counts"][kind] <= 1, out["counts"]
    st, capped, _ = server.request("GET", f"{A}/search?q=port&limit=100000")
    assert st == 200 and capped["limit_per_kind"] <= 100


def test_the_counts_always_add_up_to_the_items(server, scenario_dir):
    _analysed(server, scenario_dir)
    out = _search(server, "port")
    assert sum(out["counts"].values()) == out["total"] == len(out["items"])


@pytest.mark.auth
def test_results_are_restricted_to_the_projects_the_caller_may_read(server, scenario_dir):
    """A search box that crosses projects would be a way around the project scoping every list endpoint enforces."""
    from test_auth import make_user

    server.login("admin", ADMIN_PASSWORD)
    st, proj, _ = server.request("POST", f"{A}/projects", {"name": "secret-project"})
    assert st == 201, proj
    # the capture is analysed straight into the project nobody else is a member of
    cap, job = server.analyze_file(scenario_dir / "02_port_scan.pcap", project_id=proj["id"])
    assert job["status"] == "completed"
    outsider = make_user(server, "outsider", "analyst")
    st, admin_hits, _ = server.request("GET", f"{A}/search?q=port")
    assert st == 200 and admin_hits["total"] >= 1
    st, their_hits, _ = outsider.request("GET", f"{A}/search?q=port")
    assert st == 200
    assert their_hits["total"] == 0, f"an account with no project membership saw {their_hits['total']} result(s)"
