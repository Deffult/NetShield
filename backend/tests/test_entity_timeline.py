"""One host across every capture: the merged series, its paging, its refusals and its scoping."""
from __future__ import annotations

from pathlib import Path

import pytest

A = "/api/v1"


def _two_captures(server, scenario_dir: Path) -> str:
    """Analyse the same capture twice and return an address that appears in both, so "across captures" means something."""
    for _ in range(2):
        cap, job = server.analyze_file(scenario_dir / "02_port_scan.pcap")
        assert job["status"] == "completed"
    st, incs, _ = server.request("GET", f"{A}/incidents")
    assert st == 200 and incs["items"], incs
    ip = incs["items"][0]["src_ips"][0]
    assert ip, incs["items"][0]
    return ip


def test_a_host_is_one_series_across_every_capture(server, scenario_dir: Path):
    ip = _two_captures(server, scenario_dir)
    st, out, _ = server.request("GET", f"{A}/timeline/{ip}?page_size=200")
    assert st == 200, out
    assert out["entity"]["ip"] == ip and out["entity"]["captures"] >= 2, out["entity"]
    assert out["counts"]["flow"] >= 2 and out["counts"]["incident"] >= 1, out["counts"]
    assert {"flow", "incident"} <= {i["kind"] for i in out["items"] + server.request("GET", f"{A}/timeline/{ip}?kinds=incident&page_size=200")[1]["items"]}
    # newest first, on one axis: every capture is represented and the order is by time, not by capture
    stamps = [i["ts"] for i in out["items"]]
    assert stamps == sorted(stamps, reverse=True), "the series is not ordered by time"
    assert len({i["capture_id"] for i in out["items"]}) >= 2, "the timeline is from one capture, so it is not cross-capture"
    assert all(i["capture_name"] for i in out["items"]), "every event says which capture it came from"
    assert "not a person" in out["note"], "the note has to say the entity is an address"


def test_the_series_pages_without_losing_or_repeating_an_event(server, scenario_dir: Path):
    ip = _two_captures(server, scenario_dir)
    # incidents only: a port-scan capture holds a thousand flows, and walking those two at a time would trip the read
    # rate limit - which is the rate limit doing its job, not a bug in the paging
    whole = server.request("GET", f"{A}/timeline/{ip}?kinds=incident&page_size=200")[1]
    assert whole["total"] >= 2, whole["total"]
    first = server.request("GET", f"{A}/timeline/{ip}?kinds=incident&page_size=2&page=1")[1]
    assert first["total"] == whole["total"] and first["pages"] == max(1, -(-whole["total"] // 2))
    seen, page = [], 1
    while True:
        status, out, _ = server.request("GET", f"{A}/timeline/{ip}?kinds=incident&page_size=2&page={page}")
        assert status == 200, (page, status, out)
        if not out["items"]:
            break
        seen += [(i["kind"], i["id"]) for i in out["items"]]
        if page >= out["pages"]:
            break
        page += 1
    assert len(seen) == len(set(seen)), "an event appeared on two pages"
    assert len(seen) == whole["total"], (len(seen), whole["total"])


def test_a_name_is_refused_and_a_kind_that_does_not_exist_is_refused(server, scenario_dir: Path):
    _two_captures(server, scenario_dir)
    st, out, _ = server.request("GET", f"{A}/timeline/example.com")
    assert st == 422 and "address" in out["error"]["message"], out
    st, out, _ = server.request("GET", f"{A}/timeline/10.0.0.5?kinds=flow,nonsense")
    assert st == 422 and "nonsense" in out["error"]["message"], out


def test_the_kinds_filter_narrows_the_series_without_changing_the_entity(server, scenario_dir: Path):
    ip = _two_captures(server, scenario_dir)
    out = server.request("GET", f"{A}/timeline/{ip}?kinds=incident&page_size=200")[1]
    assert out["items"] and {i["kind"] for i in out["items"]} == {"incident"}, out["items"]
    assert out["counts"] == {"incident": out["total"]}, out["counts"]
    assert out["entity"]["captures"] >= 2, "the entity block still describes the whole host"


def test_an_address_with_no_activity_is_an_empty_series_not_an_error(server, scenario_dir: Path):
    _two_captures(server, scenario_dir)
    out = server.request("GET", f"{A}/timeline/203.0.113.77")[1]
    assert out["items"] == [] and out["total"] == 0 and out["entity"]["captures"] == 0
    assert out["counts"] == {"flow": 0, "finding": 0, "incident": 0}


@pytest.mark.auth
def test_another_project_is_not_reachable_through_the_timeline(server, scenario_dir: Path):
    """The scope is membership, and a project the caller cannot read does not appear even for the same address."""
    from conftest import ADMIN_PASSWORD
    from test_auth import make_user

    server.login("admin", ADMIN_PASSWORD)
    ip = _two_captures(server, scenario_dir)
    st, mine, _ = server.request("GET", f"{A}/timeline/{ip}?page_size=200")
    assert st == 200 and mine["total"] > 0
    outsider = make_user(server, "outsider", "analyst")
    st, theirs, _ = outsider.request("GET", f"{A}/timeline/{ip}")
    assert st == 200 and theirs["total"] == 0 and theirs["items"] == [], "an analyst with no membership sees the default project's activity"
    st, body, _ = outsider.request("GET", f"{A}/timeline/{ip}?project_id=1")
    assert st == 403, body
