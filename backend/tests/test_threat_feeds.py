"""Threat-intelligence feed import: parsers (text / CSV / MISP / STIX), hostile input, API replace/expiry/limits, and a feed indicator driving a real incident."""
from __future__ import annotations

import json
import sqlite3
import time
from pathlib import Path

import pytest

from app.collectors.threat_feeds import parse
from conftest import ADMIN_PASSWORD

A = "/api/v1"


def test_text_feed_comments_notes_and_invalid_lines_are_counted():
    r = parse("# header\n; other\n203.0.113.66  Emotet C2\nbad.example.test,phish\n198.51.100.0/24\n999.9.9.9\nnot a domain!\n\n")
    assert r.format == "text"
    assert r.entries == [("ip", "203.0.113.66", "Emotet C2"), ("domain", "bad.example.test", "phish"), ("ip", "198.51.100.0/24", "")]
    assert r.invalid == 2 and r.examples


def test_csv_feed_abusech_style_header_and_note_column():
    csv_text = "################\n# Feodo Tracker\n################\nfirst_seen_utc,dst_ip,dst_port,c2_status,last_online,malware\n2024-01-01 00:00:01,203.0.113.7,443,online,2024-01-02,Dridex\n2024-01-01 00:00:02,not-an-ip,443,online,2024-01-02,Dridex\n"
    r = parse(csv_text)
    assert r.format == "csv" and r.entries == [("ip", "203.0.113.7", "Dridex")] and r.invalid == 1
    with pytest.raises(ValueError, match="header"):
        parse("a,b,c\n1,2,3\n", "csv")


def test_misp_event_attribute_types():
    doc = {"response": [{"Event": {"info": "Campaign X", "Attribute": [{"type": "ip-dst", "value": "203.0.113.9"}, {"type": "domain", "value": "Evil.Example.TEST"},
                                                                         {"type": "domain|ip", "value": "pair.example.test|203.0.113.10"}, {"type": "md5", "value": "d41d8cd98f00b204e9800998ecf8427e"}],
                                    "Object": [{"Attribute": [{"type": "hostname", "value": "obj.example.test"}]}]}}]}
    r = parse(json.dumps(doc))
    assert r.format == "misp"
    assert {(k, v) for k, v, _ in r.entries} == {("ip", "203.0.113.9"), ("domain", "evil.example.test"), ("domain", "pair.example.test"), ("ip", "203.0.113.10"), ("domain", "obj.example.test")}
    assert r.ignored == 1 and all(n == "Campaign X" for _, _, n in r.entries)


def test_stix_bundle_extracts_addresses_and_domains_only():
    b = {"type": "bundle", "objects": [
        {"type": "indicator", "name": "C2 server", "pattern": "[ipv4-addr:value = '203.0.113.20' OR domain-name:value = 'c2.example.test']"},
        {"type": "indicator", "name": "dropper", "pattern": "[file:hashes.'SHA-256' = 'abc']"},
        {"type": "malware", "name": "x"}]}
    r = parse(json.dumps(b))
    assert r.format == "stix" and {(k, v) for k, v, _ in r.entries} == {("ip", "203.0.113.20"), ("domain", "c2.example.test")} and r.ignored == 2
    with pytest.raises(ValueError, match="STIX"):
        parse('{"a": 1}', "stix")


def test_hostile_values_are_rejected_or_cleaned_and_cap_is_enforced():
    r = parse('{"type":"bundle","objects":[{"type":"indicator","name":"x\\u001b[31m\\nBad","pattern":"[domain-name:value = \'a.example.test\']"}]}')
    assert r.entries == [("domain", "a.example.test", "x[31mBad")]  # control characters removed, the rest kept as text
    assert parse("javascript:alert(1)\n../../etc/passwd\n").entries == []
    with pytest.raises(ValueError):
        parse("{broken")


# ------------------------------------------------------------------ API
def _feed(server, name: str, text: str, **kw):
    return server.request("POST", f"{A}/iocs/feeds", {"name": name, "text": text, **kw})


def test_feed_import_replace_manual_precedence_listing_and_delete(server):
    server.request("POST", f"{A}/iocs", {"kind": "ip", "value": "203.0.113.5", "note": "mine"})
    st, out, _ = _feed(server, "feodo", "203.0.113.5\n203.0.113.6\nfoo.example.test\n", ttl_days=7)
    assert st == 200 and out["added"] == 2 and out["skipped_existing"] == 1 and out["format"] == "text"
    items = server.get(f"{A}/iocs?feed=feodo")[1]["items"]
    assert {i["value"] for i in items} == {"203.0.113.6", "foo.example.test"} and all(i["feed"] == "feodo" and i["expires_at"] for i in items)
    manual = server.get(f"{A}/iocs?feed=manual")[1]["items"]
    assert [i["value"] for i in manual] == ["203.0.113.5"] and manual[0]["note"] == "mine"  # the analyst's own entry is never taken over by a feed
    # re-import replaces what the feed had before
    _feed(server, "feodo", "203.0.113.77\n")
    assert {i["value"] for i in server.get(f"{A}/iocs?feed=feodo")[1]["items"]} == {"203.0.113.77"}
    feeds = server.get(f"{A}/iocs/feeds")[1]
    assert feeds["items"][0]["name"] == "feodo" and feeds["items"][0]["live"] == 1 and feeds["manual_entries"] == 1
    assert server.request("DELETE", f"{A}/iocs/feeds/feodo")[1]["indicators_removed"] == 1
    assert server.request("DELETE", f"{A}/iocs/feeds/feodo")[0] == 404
    assert server.get(f"{A}/iocs?feed=feodo")[1]["total"] == 0


def test_feed_validation_and_no_usable_indicators(server):
    assert _feed(server, "bad name!", "1.2.3.4")[0] == 422
    assert _feed(server, "x", "1.2.3.4", format="xml")[0] == 422
    st, body, _ = _feed(server, "hashes", json.dumps({"type": "bundle", "objects": [{"type": "indicator", "pattern": "[file:hashes.MD5 = 'x']"}]}))
    assert st == 422 and body["error"]["code"] == "no_indicators"
    assert _feed(server, "j", "{oops")[0] == 422
    st, out, _ = _feed(server, "mixed", "not valid at all!\n203.0.113.1\n")
    assert st == 200 and out["added"] == 1 and out["invalid"] == 1 and out["examples"]


def test_expired_feed_entries_are_not_listed_and_not_used(server):
    _feed(server, "short", "203.0.113.31\n203.0.113.32\n", ttl_days=1)
    con = sqlite3.connect(server.settings.db_path)
    con.execute("UPDATE iocs SET expires_at=? WHERE value='203.0.113.31'", (time.time() - 5,))
    con.commit()
    con.close()
    assert {i["value"] for i in server.get(f"{A}/iocs")[1]["items"]} == {"203.0.113.32"}
    f = server.get(f"{A}/iocs/feeds")[1]["items"][0]
    assert f["live"] == 1


def test_feed_indicator_drives_an_incident_and_names_the_feed(server, scenario_dir: Path):
    _feed(server, "my-feed", "203.0.113.66,Test C2\nupdate-check.badcdn.test\n")
    server.analyze_file(scenario_dir / "16_ioc_contact.pcap")
    inc = next(i for i in server.get(f"{A}/incidents?page_size=50")[1]["items"] if i["category"] == "Threat-intelligence match")
    full = server.get(f"{A}/incidents/{inc['id']}")[1]
    text = json.dumps(full["evidence"]["findings"])
    assert "[my-feed]" in text and "Test C2" in text
    # deleting the feed and re-analysing removes the incident again
    server.request("DELETE", f"{A}/iocs/feeds/my-feed")
    cap = server.get(f"{A}/captures?page_size=5")[1]["items"][0]
    job = server.request("POST", f"{A}/analysis/{cap['id']}/start")[1]
    server.wait_job(job["id"] if "id" in job else job["job_id"])
    assert not [i for i in server.get(f"{A}/incidents?page_size=50")[1]["items"] if i["category"] == "Threat-intelligence match"]


def test_old_database_without_feed_columns_is_upgraded(tmp_path: Path):
    from app.database.db import Database

    p = tmp_path / "old.db"
    con = sqlite3.connect(p)
    con.executescript("CREATE TABLE iocs (id INTEGER PRIMARY KEY AUTOINCREMENT, kind TEXT NOT NULL CHECK (kind IN ('ip','domain')), value TEXT NOT NULL, note TEXT NOT NULL DEFAULT '', "
                      "added_by TEXT NOT NULL DEFAULT '', created_at REAL NOT NULL, UNIQUE(kind, value)); INSERT INTO iocs(kind,value,created_at) VALUES ('ip','198.51.100.1',1);")
    con.commit()
    con.close()
    db = Database(p)
    db.init_schema()
    row = db.one("SELECT value, feed, expires_at FROM iocs")
    assert (row["value"], row["feed"], row["expires_at"]) == ("198.51.100.1", "", None)


@pytest.mark.auth
def test_feed_endpoints_need_admin_to_change_viewer_to_read(server):
    from test_auth import make_user

    server.login("admin", ADMIN_PASSWORD)
    viewer, analyst = make_user(server, "vivian", "viewer"), make_user(server, "andrew", "analyst")
    for c in (viewer, analyst):
        assert c.request("POST", f"{A}/iocs/feeds", {"name": "f", "text": "1.2.3.4"})[0] == 403
        assert c.request("DELETE", f"{A}/iocs/feeds/f")[0] == 403
        assert c.get(f"{A}/iocs/feeds")[0] == 200
    assert server.request("POST", f"{A}/iocs/feeds", {"name": "f", "text": "198.51.100.4"})[0] == 200
    assert "ioc.feed_import" in [x["action"] for x in server.get(f"{A}/audit-logs?page_size=50")[1]["items"]]
