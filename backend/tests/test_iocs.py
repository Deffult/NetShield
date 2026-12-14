"""Indicator-of-compromise list: validation, import, role enforcement and the full path from list to incident."""
from __future__ import annotations

from pathlib import Path

import pytest

from conftest import ADMIN_PASSWORD, Client

A = "/api/v1"
BAD_IP, BAD_DOM = "203.0.113.66", "update-check.badcdn.test"  # the indicators scenario 16 contacts


def test_add_list_filter_delete_and_duplicates(server):
    st, row, _ = server.request("POST", f"{A}/iocs", {"kind": "ip", "value": " 203.0.113.66 ", "note": "c2 test"})
    assert st == 201 and row["value"] == "203.0.113.66"
    assert server.request("POST", f"{A}/iocs", {"kind": "ip", "value": "203.0.113.66"})[0] == 409
    assert server.request("POST", f"{A}/iocs", {"kind": "domain", "value": "*.Evil.Example.TEST."})[1]["value"] == "evil.example.test"  # canonical form
    assert server.request("POST", f"{A}/iocs", {"kind": "ip", "value": "198.51.100.7/24"})[1]["value"] == "198.51.100.0/24"
    items = server.get(f"{A}/iocs")[1]
    assert items["total"] == 3
    assert server.get(f"{A}/iocs?kind=domain")[1]["total"] == 1 and server.get(f"{A}/iocs?q=c2")[1]["total"] == 1
    assert server.get(f"{A}/iocs?kind=bogus")[0] == 422 and server.get(f"{A}/iocs?sort=note")[0] == 422
    iid = items["items"][0]["id"]
    assert server.request("DELETE", f"{A}/iocs/{iid}")[0] == 200 and server.request("DELETE", f"{A}/iocs/{iid}")[0] == 404
    assert server.get(f"{A}/iocs")[1]["total"] == 2


@pytest.mark.parametrize("kind,value", [
    ("ip", "999.1.1.1"), ("ip", "not-an-ip"), ("ip", "0.0.0.0/0"), ("ip", "10.0.0.0/4"), ("ip", "::/0"), ("domain", "localhost"), ("domain", "-bad.example.test"),
    ("domain", "a b.example.test"), ("domain", "x" * 64 + ".example.test"), ("domain", ("a." * 130) + "com"), ("domain", "evil.test/path"), ("domain", "evil..test"), ("domain", "1.2.3.4"), ("domain", "999.9.9.9"),
])
def test_invalid_or_too_broad_indicators_are_rejected(server, kind, value):
    st, body, _ = server.request("POST", f"{A}/iocs", {"kind": kind, "value": value})
    assert st == 422 and body["error"]["code"] == "validation_error", (kind, value, st)
    assert server.get(f"{A}/iocs")[1]["total"] == 0


def test_import_detects_kinds_skips_comments_and_reports_bad_lines(server):
    text = "# my list\n203.0.113.66, c2 server\n198.51.100.0/24\nbad.example.test,phishing\n\nnot a valid thing\n203.0.113.66\n999.9.9.9\n"
    st, body, _ = server.request("POST", f"{A}/iocs/import", {"text": text})
    assert st == 200 and body["added"] == 3 and body["duplicates"] == 1 and body["invalid_total"] == 2
    assert {x["reason"] for x in body["invalid"]} and all("line" in x for x in body["invalid"])
    kinds = {r["value"]: r["kind"] for r in server.get(f"{A}/iocs")[1]["items"]}
    assert kinds == {"203.0.113.66": "ip", "198.51.100.0/24": "ip", "bad.example.test": "domain"}
    assert server.request("POST", f"{A}/iocs/import", {"text": "\n".join(f"10.{i // 250}.{i % 250}.1" for i in range(5001))})[0] == 413


def test_hostile_note_is_stored_as_inert_text(server):
    note = "<img src=x onerror=alert(1)>"
    server.request("POST", f"{A}/iocs", {"kind": "domain", "value": "x.example.test", "note": note})
    assert server.get(f"{A}/iocs")[1]["items"][0]["note"] == note  # stored verbatim; the UI renders text only (covered in the browser tests)


def ioc_findings(c: Client) -> list[dict]:
    return [f for f in c.get(f"{A}/findings?page_size=200")[1]["items"] if f["rule_id"] == "NS-R010"]


def reanalyze(c: Client, cap_id: int) -> None:
    st, body, _ = c.request("POST", f"{A}/analysis/{cap_id}/start", {})
    assert st == 202, body
    assert c.wait_job(body["id"])["status"] == "completed"


def test_list_to_incident_and_back_without_the_list(server, scenario_dir: Path):
    cap, _ = server.analyze_file(scenario_dir / "16_ioc_contact.pcap")
    assert ioc_findings(server) == []  # no list, no match: the rule never invents a hit
    ids = [server.request("POST", f"{A}/iocs", {"kind": k, "value": v, "note": n})[1] for k, v, n in (("ip", BAD_IP, "known c2"), ("domain", "badcdn.test", "known bad zone"))]
    assert len(ids) == 2
    reanalyze(server, cap["id"])  # the list applies to the next analysis
    fs = ioc_findings(server)
    assert len(fs) == 1 and fs[0]["src_ip"] == "192.168.1.10" and fs[0]["severity"] in ("high", "critical", "medium")
    metrics = server.get(f"{A}/findings/{fs[0]['id']}")[1]["evidence"]["metrics"]
    assert metrics["connections"] == 3 and metrics["dns_lookups"] == 1
    assert {m["note"] for m in metrics["matches"]} == {"known c2", "known bad zone"}
    inc = [i for i in server.get(f"{A}/incidents")[1]["items"] if i["category"] == "Threat-intelligence match"]
    assert len(inc) == 1 and "192.168.1.10" in inc[0]["src_ips"] and inc[0]["recommendations"]
    for row in server.get(f"{A}/iocs")[1]["items"]:
        server.request("DELETE", f"{A}/iocs/{row['id']}")
    reanalyze(server, cap["id"])
    assert ioc_findings(server) == []  # removing the list removes the findings on re-analysis


def test_a_rule_can_be_turned_off_and_the_rest_of_the_analysis_still_runs(server, scenario_dir: Path):
    server.request("POST", f"{A}/iocs", {"kind": "ip", "value": BAD_IP})
    server.request("PATCH", f"{A}/detection-rules/NS-R010", {"enabled": False})
    server.analyze_file(scenario_dir / "16_ioc_contact.pcap")
    assert ioc_findings(server) == []


@pytest.mark.auth
def test_iocs_need_sign_in_and_only_admins_change_them(server):
    from test_auth import make_user

    assert server.get(f"{A}/iocs")[0] == 401
    server.login("admin", ADMIN_PASSWORD)
    assert server.request("POST", f"{A}/iocs", {"kind": "ip", "value": BAD_IP})[0] == 201
    viewer, analyst = make_user(server, "vera", "viewer"), make_user(server, "alan", "analyst")
    for c in (viewer, analyst):
        assert c.get(f"{A}/iocs")[0] == 200  # everyone signed in can see the list
        assert c.request("POST", f"{A}/iocs", {"kind": "ip", "value": "203.0.113.99"})[0] == 403
        assert c.request("POST", f"{A}/iocs/import", {"text": "203.0.113.98"})[0] == 403
        assert c.request("DELETE", f"{A}/iocs/1")[0] == 403
    assert server.get(f"{A}/iocs")[1]["total"] == 1
    actions = [x for x in server.get(f"{A}/audit-logs?page_size=50")[1]["items"] if x["action"] == "ioc.add"]
    assert actions and actions[0]["actor"] == "admin"
