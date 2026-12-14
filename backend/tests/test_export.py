"""SIEM export: format correctness, escaping against log injection, filters, roles and audit."""
from __future__ import annotations

import json
import re
from pathlib import Path

import pytest

from app.services import siem_export as se
from conftest import ADMIN_PASSWORD

A = "/api/v1"


def finding(**kw):
    base = {"id": 1, "rule_id": "NS-R003", "title": "DNS anomaly", "severity": "high", "src_ip": "192.168.1.12", "dst_ips": ["192.168.1.53"], "first_seen": 1_700_000_000.5, "last_seen": 1_700_000_060.0,
            "summary": "ok", "risk_score": 71.2, "confidence_score": 88.0, "capture_id": 3, "incident_id": 7, "category": "DNS anomaly"}
    base.update(kw)
    return base


def incident(**kw):
    base = {"id": 7, "title": "DNS anomaly: 192.168.1.12", "severity": "medium", "first_seen": 1_700_000_000.5, "last_seen": 1_700_000_060.0, "src_ips": ["192.168.1.12"], "dst_ips": ["192.168.1.53", "203.0.113.5"],
            "summary": "s", "risk_score": 55.5, "confidence_score": 70.0, "capture_id": 3, "category": "DNS anomaly", "status": "new"}
    base.update(kw)
    return base


def test_cef_event_shape_and_severity_mapping():
    out = se.to_cef([finding()], [incident()])
    lines = out.splitlines()
    assert len(lines) == 2 and all(ln.startswith("CEF:0|NetShield|NetShield|") for ln in lines)
    f = next(ln for ln in lines if "|NS-R003|" in ln)
    head = re.split(r"(?<!\\)\|", f, maxsplit=7)
    assert head[4] == "NS-R003" and head[5] == "DNS anomaly" and head[6] == "8"  # high -> 8
    assert "src=192.168.1.12" in head[7] and "dst=192.168.1.53" in head[7] and "cn1=71.2" in head[7] and "start=1700000000500" in head[7]
    inc = next(ln for ln in lines if "|NS-INCIDENT|" in ln)
    assert "|5|" in inc and "cs3=new" in inc and "cs2=203.0.113.5" in inc  # medium -> 5, status and the extra targets are present


@pytest.mark.parametrize("evil", ["a\nCEF:0|Fake|Fake|1|X|owned|10|src=6.6.6.6", "x\r\ny", "pipe|inside", "eq=ual", "back\\slash", "nul\x00byte", "tab\tsep", " line sep"])
def test_cef_cannot_be_split_or_extended_by_hostile_text(evil):
    out = se.to_cef([finding(title=evil, summary=evil)], [])
    assert out.count("\n") == 1 and "\r" not in out and "\x00" not in out and " " not in out  # exactly one event, one line
    assert len(re.split(r"(?<!\\)\|", out.strip(), maxsplit=7)) == 8  # the '|' in the name did not add header fields
    msg = out.split(" msg=", 1)[1].split(" cn1Label", 1)[0]
    assert "=" not in msg.replace("\\=", "")  # every '=' in a value is escaped, so no fake key=value pairs appear


@pytest.mark.parametrize("evil", ["a\nb", "q\"uote", " ", "x\x00y", "<script>alert(1)</script>"])
def test_jsonl_is_one_valid_json_object_per_line_whatever_the_text(evil):
    out = se.to_jsonl([finding(title=evil, summary=evil)], [incident(title=evil)])
    lines = out.splitlines()
    assert len(lines) == 2
    docs = [json.loads(ln) for ln in lines]
    assert all(d["netshield"]["scores_are_heuristic"] is True and d["event"]["kind"] == "alert" for d in docs)
    assert docs[0]["@timestamp"] == "2023-11-14T22:13:20.500Z" and docs[0]["source"] == {"ip": "192.168.1.12"}


def test_empty_export_is_empty_not_a_blank_line():
    assert se.to_cef([], []) == "" and se.to_jsonl([], []) == ""


def test_api_export_end_to_end_with_filters_and_audit(server, scenario_dir: Path):
    cap, _ = server.analyze_file(scenario_dir / "10_mixed.pcap")
    findings_total = server.get(f"{A}/findings?page_size=200")[1]["total"]
    incidents_total = server.get(f"{A}/incidents?page_size=200")[1]["total"]
    st, body, h = server.request("GET", f"{A}/export/events?format=cef")
    assert st == 200 and h["content-type"].startswith("text/plain") and "attachment" in h["content-disposition"] and h["content-disposition"].endswith('.cef"')
    text = body if isinstance(body, str) else body.decode()
    lines = text.splitlines()
    assert len(lines) == findings_total + incidents_total == int(h["x-netshield-events"]) and all(ln.startswith("CEF:0|") for ln in lines)
    assert any("|NS-R001|" in ln for ln in lines) and any("|NS-INCIDENT|" in ln for ln in lines)
    # kinds
    only_inc = server.request("GET", f"{A}/export/events?format=jsonl&kind=incidents")[1]
    docs = [json.loads(ln) for ln in (only_inc if isinstance(only_inc, str) else only_inc.decode()).splitlines()]
    assert len(docs) == incidents_total and all(d["netshield"]["type"] == "incident" for d in docs)
    # filters: min_risk, capture, unknown capture
    hi = server.request("GET", f"{A}/export/events?format=jsonl&kind=findings&min_risk=70")[1]
    hi_docs = [json.loads(ln) for ln in (hi if isinstance(hi, str) else hi.decode()).splitlines()]
    assert hi_docs and all(d["netshield"]["risk_score"] >= 70 for d in hi_docs) and len(hi_docs) < findings_total
    none = server.request("GET", f"{A}/export/events?capture_id=9999")
    assert none[0] == 200 and (none[1] in ("", b"") or not none[1].strip()) and none[2]["x-netshield-events"] == "0"
    # validation
    for bad in ("format=xml", "kind=all", "capture_id=abc", "min_risk=high", "capture_id=-1"):
        assert server.request("GET", f"{A}/export/events?{bad}")[0] == 422, bad
    acts = [x for x in server.get(f"{A}/audit-logs?page_size=50")[1]["items"] if x["action"] == "export.events"]
    assert acts, "every export is recorded"
    detail = acts[0]["detail"] if isinstance(acts[0]["detail"], dict) else json.loads(acts[0]["detail"])
    assert detail["events"] >= 0 and detail["format"] in ("cef", "jsonl") and "kind" in detail


@pytest.mark.auth
def test_export_needs_sign_in_and_is_audited_under_the_real_user(server):
    from test_auth import make_user

    assert server.request("GET", f"{A}/export/events")[0] == 401
    server.login("admin", ADMIN_PASSWORD)
    viewer = make_user(server, "vera", "viewer")
    assert viewer.request("GET", f"{A}/export/events?format=cef")[0] == 200  # reading is a viewer right
    acts = [x for x in server.get(f"{A}/audit-logs?page_size=50")[1]["items"] if x["action"] == "export.events"]
    assert acts and acts[0]["actor"] == "vera"
