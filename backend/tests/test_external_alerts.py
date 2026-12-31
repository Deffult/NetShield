"""Suricata / Zeek alert import: parsing (including hostile input), API behaviour, correlation with NetShield's own findings, roles."""
from __future__ import annotations

import datetime as dt
import json
from pathlib import Path

import pytest

from app.collectors.external_alerts import parse
from conftest import ADMIN_PASSWORD

A = "/api/v1"
SCANNER = "192.168.1.14"  # port scanner in 10_mixed


def eve(ts: float, src: str, dst: str, sig: str = "ET SCAN Nmap Scripting Engine", sid: int = 2009358, sev: int = 2, mitre: list[str] | None = None, port: int = 22) -> str:
    stamp = dt.datetime.fromtimestamp(ts, dt.timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.%f+0000")
    a: dict = {"action": "allowed", "signature_id": sid, "signature": sig, "category": "Attempted Information Leak", "severity": sev}
    if mitre:
        a["metadata"] = {"mitre_technique_id": mitre}
    return json.dumps({"timestamp": stamp, "event_type": "alert", "src_ip": src, "dest_ip": dst, "dest_port": port, "proto": "TCP", "alert": a})


# ----------------------------------------------------------------- parsing
def test_parse_suricata_keeps_alerts_ignores_other_events_counts_bad_lines():
    text = "\n".join([eve(1_700_000_000, "10.0.0.5", "8.8.8.8", mitre=["T1046", "bogus"]),
                      json.dumps({"timestamp": "2023-11-14T22:13:20.000000+0000", "event_type": "flow", "src_ip": "10.0.0.5", "dest_ip": "8.8.8.8"}),
                      "not json", eve(1_700_000_001, "999.1.1.1", "8.8.8.8"), '["a list"]'])
    r = parse(text)
    assert r.source == "suricata" and len(r.alerts) == 1 and r.ignored_events == 1 and r.invalid_lines == 3
    a = r.alerts[0]
    assert a["ts"] == 1_700_000_000.0 and a["mitre"] == ["T1046"] and a["dst_port"] == 22 and a["proto"] == "tcp" and a["severity"] == 2


def test_parse_zeek_json_and_tsv_notice_and_intel():
    js = json.dumps({"ts": 1700000000.5, "note": "Scan::Port_Scan", "msg": "10.0.0.5 scanned 20 unique ports", "src": "10.0.0.5", "dst": "10.0.0.9", "p": 445, "proto": "tcp"})
    r = parse(js)
    assert r.source == "zeek" and r.alerts[0]["signature"].startswith("Scan::Port_Scan: 10.0.0.5 scanned") and r.alerts[0]["dst_port"] == 445
    tsv = "#separator \\x09\n#fields\tts\tuid\tid.orig_h\tid.orig_p\tid.resp_h\tid.resp_p\tseen.indicator\tseen.indicator_type\tseen.where\n#types\ttime\tstring\taddr\tport\taddr\tport\tstring\tenum\tenum\n" \
          "1700000000.1\tCx\t10.0.0.5\t1234\t203.0.113.66\t443\tevil.test\tIntel::DOMAIN\tDNS::IN_REQUEST\n1700000001.0\tCy\t10.0.0.5\t1\t-\t-\t-\t-\t-\nshort\tline\n"
    r2 = parse(tsv)
    assert r2.source == "zeek" and len(r2.alerts) == 1 and r2.alerts[0]["signature"] == "Intel::Match Intel::DOMAIN: evil.test"
    assert r2.invalid_lines == 1 and r2.ignored_events == 1  # the malformed row is counted; a record with no indicator is not an alert
    notice_tsv = "#fields\tts\tnote\tmsg\tsrc\tdst\tp\tproto\n1700000000.0\tSSL::Invalid_Server_Cert\t(empty)\t10.0.0.5\t10.0.0.7\t443\ttcp\n"
    assert parse(notice_tsv).alerts[0]["signature"] == "SSL::Invalid_Server_Cert"


def test_parse_rejects_unknown_formats_and_cleans_hostile_text():
    r = parse("hello world\nsecond line")
    assert r.source == "" and r.alerts == [] and r.invalid_lines == 2 and r.examples
    evil = "ET\x1b[31m\nCEF:0|x|y " + "A" * 500
    r = parse(eve(1_700_000_000, "10.0.0.5", "8.8.8.8", sig=evil))
    sig = r.alerts[0]["signature"]
    assert "\n" not in sig and "\x1b" not in sig and len(sig) <= 200
    assert parse(eve(1_700_000_000, "10.0.0.5", "8.8.8.8"), "zeek").alerts == []  # forcing the wrong parser does not invent alerts


# ----------------------------------------------------------------- API
def _analyze(server, scenario_dir: Path, name: str = "10_mixed.pcap") -> dict:
    cap, _ = server.analyze_file(scenario_dir / name)
    return server.get(f"{A}/captures/{cap['id']}")[1]


def _import(server, cap: dict, lines: list[str], source: str = "auto"):
    return server.request("POST", f"{A}/captures/{cap['id']}/external-alerts", {"text": "\n".join(lines), "source": source})


def test_import_creates_findings_correlates_with_own_findings_and_maps_techniques(server, scenario_dir: Path):
    cap = _analyze(server, scenario_dir)
    before = next(i for i in server.get(f"{A}/incidents?page_size=50")[1]["items"] if SCANNER in i["src_ips"])
    scan_start = next(f for f in server.get(f"{A}/findings?page_size=200")[1]["items"] if f["rule_id"] == "NS-R001" and f["src_ip"] == SCANNER)["first_seen"]
    assert not any("192.168.1.10" in i["src_ips"] for i in server.get(f"{A}/incidents?page_size=50")[1]["items"])  # NetShield alone sees nothing on this host
    t = scan_start + 5  # inside the correlation window of the scanner's own finding
    st, out, _ = _import(server, cap, [eve(t, SCANNER, "192.168.1.20", mitre=["T1046"]), eve(t + 5, SCANNER, "192.168.1.21", mitre=["T1046"]),
                                         eve(t + 9, SCANNER, "192.168.1.22", sev=1, sid=2009358), eve(cap["last_ts"] + 99_999, SCANNER, "192.168.1.20"),
                                         eve(t + 2, "192.168.1.10", "198.51.100.7", sig="ET MALWARE Possible C2", sid=2024897, sev=1, mitre=["T1071"])])
    assert st == 201 and out["accepted"] == 4 and out["rejected_outside_capture_window"] == 1 and out["source"] == "suricata"
    assert server.wait_job(out["job_id"])["status"] == "completed"
    fs = server.get(f"{A}/findings?page_size=200")[1]["items"]
    x = [f for f in fs if f["rule_id"] == "NS-X001"]
    assert {f["src_ip"] for f in x} == {SCANNER, "192.168.1.10"}
    scan = next(f for f in x if f["src_ip"] == SCANNER)
    detail = server.get(f"{A}/findings/{scan['id']}")[1]
    assert detail["evidence"]["metrics"]["alerts"] == 3 and detail["evidence"]["metrics"]["detector_severity"] == 1 and {t["id"] for t in detail["mitre"]} == {"T1046"}
    assert "re-verify" in detail["summary"] and detail["risk_score"] > 0
    # the scanner's own incident now has two independent detectors behind it, so its risk is not lower than before
    after = next(i for i in server.get(f"{A}/incidents?page_size=50")[1]["items"] if SCANNER in i["src_ips"])
    full = server.get(f"{A}/incidents/{after['id']}")[1]
    assert {f["rule_id"] for f in full["evidence"]["findings"]} >= {"NS-R001", "NS-X001"} and after["risk_score"] >= before["risk_score"]
    # the host that only the external tool flagged becomes its own incident
    c2 = next(i for i in server.get(f"{A}/incidents?page_size=50")[1]["items"] if "192.168.1.10" in i["src_ips"])
    c2d = server.get(f"{A}/incidents/{c2['id']}")[1]
    assert c2["category"] == "External detector alert" and "T1071" in {t["id"] for t in c2d["mitre"]} and c2d["recommendations"]
    summary = server.get(f"{A}/captures/{cap['id']}/external-alerts")[1]
    assert summary["sources"][0]["source"] == "suricata" and summary["sources"][0]["n"] == 4


def test_reimport_replaces_and_delete_removes_and_ignore_list_suppresses(server, scenario_dir: Path):
    cap = _analyze(server, scenario_dir)
    t = cap["first_ts"] + 30
    st, out, _ = _import(server, cap, [eve(t, "192.168.1.11", "198.51.100.7", sid=111), eve(t + 1, "192.168.1.11", "198.51.100.7", sid=111)])
    server.wait_job(out["job_id"])
    assert sum(1 for f in server.get(f"{A}/findings?page_size=200")[1]["items"] if f["rule_id"] == "NS-X001") == 1
    st, out, _ = _import(server, cap, [eve(t, "192.168.1.12", "198.51.100.8", sid=222)])  # replaces the first import
    server.wait_job(out["job_id"])
    xs = [f for f in server.get(f"{A}/findings?page_size=200")[1]["items"] if f["rule_id"] == "NS-X001"]
    assert [f["src_ip"] for f in xs] == ["192.168.1.12"]
    # allow-list by sid through the rule's parameters
    st, body, _ = server.request("PATCH", f"{A}/detection-rules/NS-X001", {"params": {"ignore_signatures": ["222"]}})
    assert st == 200, body
    job = server.request("POST", f"{A}/analysis/{cap['id']}/start")[1]
    server.wait_job(job["id"] if "id" in job else job["job_id"])
    assert not [f for f in server.get(f"{A}/findings?page_size=200")[1]["items"] if f["rule_id"] == "NS-X001"]
    st, out, _ = server.request("DELETE", f"{A}/captures/{cap['id']}/external-alerts")
    assert st == 200 and server.wait_job(out["job_id"])["status"] == "completed"
    assert server.get(f"{A}/captures/{cap['id']}/external-alerts")[1]["sources"] == []


def test_validation_errors(server, scenario_dir: Path):
    st, c, _ = server.upload(f"{A}/captures/upload", (scenario_dir / "10_mixed.pcap").read_bytes(), "x.pcap", {"auto_analyze": "false"})
    assert st == 201
    r = server.request("POST", f"{A}/captures/{c['id']}/external-alerts", {"text": eve(1_700_000_000, "10.0.0.5", "8.8.8.8")})
    assert r[0] == 409 and r[1]["error"]["code"] == "capture_not_analyzed"
    cap = _analyze(server, scenario_dir)
    assert server.request("POST", f"{A}/captures/{cap['id']}/external-alerts", {"text": "just words"})[1]["error"]["code"] == "unrecognized_format"
    far = server.request("POST", f"{A}/captures/{cap['id']}/external-alerts", {"text": eve(cap["last_ts"] + 10**6, "10.0.0.5", "8.8.8.8")})
    assert far[0] == 422 and far[1]["error"]["code"] == "no_alerts_in_capture_window"
    assert server.request("POST", f"{A}/captures/{cap['id']}/external-alerts", {"text": "x", "source": "snort"})[0] == 422
    assert server.request("POST", f"{A}/captures/99999/external-alerts", {"text": "x"})[0] == 404
    assert server.request("DELETE", f"{A}/captures/{cap['id']}/external-alerts?source=snort")[0] == 422
    big = server.request("POST", f"{A}/captures/{cap['id']}/external-alerts", {"text": "x" * 13_000_000})
    assert big[0] in (413, 422)


def test_zeek_notice_import_end_to_end(server, scenario_dir: Path):
    cap = _analyze(server, scenario_dir)
    line = json.dumps({"ts": cap["first_ts"] + 40, "note": "Scan::Port_Scan", "msg": "scanned", "src": SCANNER, "dst": "192.168.1.20", "p": 22, "proto": "tcp"})
    st, out, _ = _import(server, cap, [line])
    assert st == 201 and out["source"] == "zeek"
    server.wait_job(out["job_id"])
    f = next(f for f in server.get(f"{A}/findings?page_size=200")[1]["items"] if f["rule_id"] == "NS-X002")
    assert f["src_ip"] == SCANNER and f["title"].startswith("Zeek alert: Scan::Port_Scan")


@pytest.mark.auth
def test_roles_for_import_and_delete(server, scenario_dir: Path):
    from test_auth import make_user

    server.login("admin", ADMIN_PASSWORD)
    cap = _analyze(server, scenario_dir)
    body = {"text": eve(cap["first_ts"] + 5, SCANNER, "192.168.1.20")}
    viewer, analyst = make_user(server, "vera", "viewer"), make_user(server, "ana", "analyst")
    # the capture belongs to a project, and reading or importing into it needs membership: a viewer who is not a
    # member is refused with 404, which is what makes the role assertion below mean something
    project_id = cap["project_id"]
    for name, role in (("vera", "viewer"), ("ana", "analyst")):
        uid = next(u["id"] for u in server.get(f"{A}/users")[1]["items"] if u["username"] == name)
        assert server.request("POST", f"{A}/projects/{project_id}/members", {"user_id": uid, "role": role})[0] == 201
    assert viewer.request("POST", f"{A}/captures/{cap['id']}/external-alerts", body)[0] == 403
    assert viewer.get(f"{A}/captures/{cap['id']}/external-alerts")[0] == 200
    st, out, _ = analyst.request("POST", f"{A}/captures/{cap['id']}/external-alerts", body)
    assert st == 201
    server.wait_job(out["job_id"])
    assert analyst.request("DELETE", f"{A}/captures/{cap['id']}/external-alerts")[0] == 403
    assert server.request("DELETE", f"{A}/captures/{cap['id']}/external-alerts")[0] == 200
    acts = [x["action"] for x in server.get(f"{A}/audit-logs?page_size=50")[1]["items"]]
    assert "external_alerts.import" in acts and "external_alerts.delete" in acts
