"""End-to-end API tests against a real server: upload -> analysis -> incidents -> reports, plus input-security tests."""
from __future__ import annotations

import json
import os
import struct
import time
import urllib.error
from urllib.parse import quote
from pathlib import Path

import pytest

from app.processing.pcapio import PcapWriter

A = "/api/v1"


# ---------------------------------------------------------------- system
def test_system_endpoints_and_headers(server):
    st, body, h = server.get(f"{A}/health")
    assert st == 200 and body == {"status": "ok"}
    assert h["X-Content-Type-Options"] == "nosniff" and h["X-Frame-Options"] == "DENY" and "default-src 'self'" in h["Content-Security-Policy"]
    st, body, _ = server.get(f"{A}/ready")
    assert st == 200 and body["checks"] == {"database": True, "data_dir_writable": True}
    assert server.get(f"{A}/version")[1]["api"] == "v1"
    st, spec, _ = server.get(f"{A}/openapi.json")
    assert st == 200 and "/api/v1/captures/upload" in spec["paths"] and "/api/v1/incidents/{id}" in spec["paths"]
    assert server.get(f"{A}/docs")[0] == 200


def test_error_schema_is_consistent(server):
    for path in (f"{A}/incidents/9999", f"{A}/nope", f"{A}/flows?page_size=0", f"{A}/flows?sort=;drop"):
        st, body, headers = server.get(path)
        assert st in (404, 422) and set(body["error"]) == {"code", "message", "details", "request_id"}
        # the body carries the same id as the header, so an error page can quote something an admin can grep
        assert body["error"]["request_id"] == headers.get("x-request-id")
    st, body, _ = server.request("DELETE", f"{A}/health")
    assert st == 405 and "error" in body


def test_cors_restricted_to_configured_origins(server):
    st, _, h = server.request("GET", f"{A}/health", headers={"Origin": "http://evil.example"})
    assert "Access-Control-Allow-Origin" not in h
    st, _, h = server.request("GET", f"{A}/health", headers={"Origin": "http://127.0.0.1:8000"})
    assert h.get("Access-Control-Allow-Origin") == "http://127.0.0.1:8000"


# ---------------------------------------------------------------- projects
def test_project_crud_and_validation(server):
    st, p, _ = server.request("POST", f"{A}/projects", {"name": "Lab", "description": "x"})
    assert st == 201 and p["name"] == "Lab"
    assert server.request("POST", f"{A}/projects", {"name": "Lab"})[0] == 409
    assert server.request("POST", f"{A}/projects", {"name": ""})[0] == 422
    assert server.request("POST", f"{A}/projects", raw=b"{not json", headers={"Content-Type": "application/json"})[0] == 400
    assert server.request("PATCH", f"{A}/projects/{p['id']}", {"description": "y"})[1]["description"] == "y"
    assert server.get(f"{A}/projects")[1]["total"] == 2  # seeded Default + Lab
    assert server.request("DELETE", f"{A}/projects/{p['id']}")[0] == 200
    assert server.get(f"{A}/projects/{p['id']}")[0] == 404


# ---------------------------------------------------------------- full pipeline
@pytest.fixture()
def analyzed(server, scenario_dir: Path):
    cap, job = server.analyze_file(scenario_dir / "10_mixed.pcap")
    return server, cap["id"], job


def test_upload_analysis_populates_everything(analyzed):
    server, cid, job = analyzed
    assert job["progress"] == 1 and job["stage"] == "done"
    _, cap, _ = server.get(f"{A}/captures/{cid}")
    assert cap["status"] == "analyzed" and cap["packets_parsed"] == cap["packets_total"] > 10_000 and cap["packets_malformed"] == 0
    assert len(cap["sha256"]) == 64 and "file_path" not in cap  # server paths are never exposed
    assert cap["stats"]["flows"] > 1000 and cap["stats"]["findings"] >= 4 and cap["stats"]["rule_errors"] == {}
    _, flows, _ = server.get(f"{A}/flows?capture_id={cid}&page_size=5")
    assert flows["total"] == cap["stats"]["flows"] and len(flows["items"]) == 5 and flows["pages"] > 1
    _, devs, _ = server.get(f"{A}/devices?capture_id={cid}&scope=internal")
    assert devs["total"] >= 6
    _, stats, _ = server.get(f"{A}/captures/{cid}/statistics")
    assert stats["protocols"] and stats["traffic"] and sum(p["packets"] for p in stats["protocols"]) == stats["packets_parsed"]


def test_incidents_are_correlated_and_explained(analyzed):
    server, cid, _ = analyzed
    _, inc, _ = server.get(f"{A}/incidents?capture_id={cid}")
    actors = sorted(i["src_ips"][0] for i in inc["items"])
    assert actors == ["192.168.1.11", "192.168.1.12", "192.168.1.14", "192.168.1.15"]  # one incident per actor, no duplicates
    scan = next(i for i in inc["items"] if i["src_ips"] == ["192.168.1.14"])
    _, d, _ = server.get(f"{A}/incidents/{scan['id']}")
    assert d["status"] == "new" and d["recommendations"] and d["timeline"]
    assert {f["rule_id"] for f in d["evidence"]["findings"]} >= {"NS-R001"} and d["evidence"]["flows"]
    assert {c["component"] for c in d["score_breakdown"]["confidence"]} == {"max_finding_confidence", "mean_finding_confidence", "correlation_strength"}
    assert 0 <= d["confidence_score"] <= 95 and d["risk_score"] != d["confidence_score"]
    assert all(e["ts"] >= d["timeline"][0]["ts"] for e in d["timeline"])
    assert any(dev["ip"] == "192.168.1.14" for dev in d["devices"])
    fid = d["evidence"]["findings"][0]["id"]
    _, f, _ = server.get(f"{A}/findings/{fid}")
    assert f["rule"]["limitations"] and f["evidence"]["indicators"] and f["score_breakdown"]["risk"]
    # evidence flow ids point at real flows
    fl = d["evidence"]["flows"][0]
    assert server.get(f"{A}/flows/{fl['id']}")[1]["src_ip"] == fl["src_ip"]


def test_incident_workflow_status_notes_timeline_audit(analyzed):
    server, cid, _ = analyzed
    iid = server.get(f"{A}/incidents?capture_id={cid}")[1]["items"][0]["id"]
    for status in ("investigating", "resolved", "closed", "new"):
        assert server.request("PATCH", f"{A}/incidents/{iid}", {"status": status})[1]["status"] == status
    assert server.request("PATCH", f"{A}/incidents/{iid}", {"status": "pwned"})[0] == 422
    assert server.request("PATCH", f"{A}/incidents/{iid}", {})[0] == 422
    st, note, _ = server.request("POST", f"{A}/incidents/{iid}/notes", {"body": "<script>alert(1)</script>", "author": "sam"})
    assert st == 201 and note["author"] == "sam"
    assert server.request("POST", f"{A}/incidents/{iid}/notes", {"body": ""})[0] == 422
    assert server.request("POST", f"{A}/incidents/9999/notes", {"body": "x"})[0] == 404
    _, d, _ = server.get(f"{A}/incidents/{iid}")
    assert len(d["notes"]) == 1 and [h["to"] for h in d["status_history"]] == ["investigating", "resolved", "closed", "new"]
    kinds = {e["type"] for e in d["timeline"]}
    assert {"status", "note", "finding_start"} <= kinds
    assert server.get(f"{A}/incidents?status=closed")[1]["total"] == 0
    assert any(a["action"] == "incident.update" for a in server.get(f"{A}/audit-logs")[1]["items"])


def test_reanalysis_preserves_incident_status_and_notes_without_duplicates(analyzed):
    server, cid, _ = analyzed
    before = server.get(f"{A}/incidents?capture_id={cid}")[1]["items"]
    iid = before[0]["id"]
    server.request("PATCH", f"{A}/incidents/{iid}", {"status": "investigating"})
    server.request("POST", f"{A}/incidents/{iid}/notes", {"body": "keep me"})
    st, job, _ = server.request("POST", f"{A}/analysis/{cid}/start")
    assert st == 202
    assert server.wait_job(job["id"])["status"] == "completed"
    after = server.get(f"{A}/incidents?capture_id={cid}")[1]["items"]
    assert sorted(i["id"] for i in after) == sorted(i["id"] for i in before)  # same incidents updated in place
    d = server.get(f"{A}/incidents/{iid}")[1]
    assert d["status"] == "investigating" and len(d["notes"]) == 1
    assert server.get(f"{A}/findings?capture_id={cid}")[1]["total"] == sum(i["finding_count"] for i in after)


def test_findings_filters_sorting_pagination(analyzed):
    server, cid, _ = analyzed
    _, r1, _ = server.get(f"{A}/findings?capture_id={cid}&rule_id=NS-R001")
    assert r1["total"] == 1 and r1["items"][0]["src_ip"] == "192.168.1.14"
    _, byrisk, _ = server.get(f"{A}/findings?capture_id={cid}&sort=risk&order=desc")
    risks = [f["risk_score"] for f in byrisk["items"]]
    assert risks == sorted(risks, reverse=True)
    total = byrisk["total"]
    _, p1, _ = server.get(f"{A}/findings?capture_id={cid}&sort=risk&order=desc&page=1&page_size=3")
    _, p2, _ = server.get(f"{A}/findings?capture_id={cid}&sort=risk&order=desc&page=2&page_size=3")
    assert p1["page"] == 1 and p2["page"] == 2 and len(p1["items"]) == min(3, total) and len(p2["items"]) == max(0, min(3, total - 3))
    assert [f["id"] for f in p1["items"] + p2["items"]] == [f["id"] for f in byrisk["items"]][: len(p1["items"]) + len(p2["items"])]  # pages are consecutive slices of one ordering
    assert server.get(f"{A}/findings?severity=bogus")[0] == 422
    assert server.get(f"{A}/findings?min_risk=abc")[0] == 422


def test_flow_filters_and_injection_like_input_is_inert(analyzed):
    server, cid, _ = analyzed
    assert server.get(f"{A}/flows?capture_id={cid}&state=rejected")[1]["total"] == 800
    assert server.get(f"{A}/flows?capture_id={cid}&ip=192.168.1.14&proto=TCP&dst_port=22")[1]["total"] >= 1
    _, r, _ = server.get(f"{A}/flows?capture_id={cid}&q=" + quote("x' OR '1'='1"))
    assert r["total"] == 0
    st, r, _ = server.get(f"{A}/flows?capture_id={cid}&src_ip=" + quote("1.1.1.1'; DROP TABLE flows;--"))
    assert st == 200 and r["total"] == 0
    assert server.get(f"{A}/flows?capture_id={cid}")[1]["total"] > 2000  # table intact
    t0 = server.get(f"{A}/flows?capture_id={cid}&sort=time&order=asc&page_size=1")[1]["items"][0]["first_seen"]
    assert server.get(f"{A}/flows?capture_id={cid}&time_from={t0 + 1e9}")[1]["total"] == 0


def test_overview_and_topology_reflect_stored_data(analyzed):
    server, cid, _ = analyzed
    _, o, _ = server.get(f"{A}/overview")
    cap = server.get(f"{A}/captures/{cid}")[1]
    assert o["packets_analyzed"] == cap["packets_parsed"] and o["flows"] == cap["stats"]["flows"] and o["open_incidents"] == 4
    assert o["traffic_trend"] and o["protocol_distribution"][0]["proto"] == "TCP" and {r["rule_id"] for r in o["detection_by_rule"]} >= {"NS-R001", "NS-R003"}
    _, t, _ = server.get(f"{A}/topology?capture_id={cid}")
    ips = {n["id"] for n in t["nodes"]}
    assert all(e["source"] in ips and e["target"] in ips for e in t["edges"])
    assert {n["id"] for n in t["nodes"] if n["suspicious"]} == {"192.168.1.11", "192.168.1.12", "192.168.1.14", "192.168.1.15"}
    assert {n["kind"] for n in t["nodes"]} >= {"internal", "external"}
    assert any(n["targeted"] for n in t["nodes"])  # scan victim marked
    flows = server.get(f"{A}/flows?capture_id={cid}&page_size=200")[1]["items"]
    assert all(f["src_ip"] in ips and f["dst_ip"] in ips for f in flows)  # no fabricated or missing nodes


def test_empty_database_overview_is_empty_not_fake(server):
    _, o, _ = server.get(f"{A}/overview")
    assert o["packets_analyzed"] == 0 and o["flows"] == 0 and o["recent_incidents"] == [] and o["traffic_trend"] == []


def test_reports_json_and_html(analyzed):
    server, cid, _ = analyzed
    iid = server.get(f"{A}/incidents?capture_id={cid}")[1]["items"][0]["id"]
    server.request("POST", f"{A}/incidents/{iid}/notes", {"body": "<img src=x onerror=alert(1)>"})
    st, rj, _ = server.request("POST", f"{A}/reports", {"capture_id": cid, "format": "json"})
    assert st == 201
    st, body, h = server.get(rj["download_url"])
    assert st == 200 and h["Content-Type"] == "application/json" and "attachment" in h["Content-Disposition"]
    assert len(body["incidents"]) == 4 and body["capture"]["id"] == cid and "heuristic" in body["disclaimer"].lower()
    st, rh, _ = server.request("POST", f"{A}/reports", {"incident_id": iid, "format": "html"})
    st, html, h = server.get(rh["download_url"] + "?inline=1")
    text = html.decode()
    assert st == 200 and h["Content-Type"].startswith("text/html") and "inline" in h["Content-Disposition"]
    assert "<script" not in text.lower()
    assert "<img src=x" not in text  # the analyst note is not rendered as markup
    assert "&lt;img src=x onerror=alert(1)&gt;" in text  # ...it is shown escaped
    assert "Risk" in text and "Confidence" in text
    assert "default-src 'none'" in h["Content-Security-Policy"]
    assert server.request("POST", f"{A}/reports", {"format": "html"})[0] == 422
    assert server.request("POST", f"{A}/reports", {"capture_id": 1, "incident_id": 1})[0] == 422
    assert server.request("POST", f"{A}/reports", {"capture_id": 999})[0] == 404
    assert server.get(f"{A}/reports/{rj['id']}")[1]["format"] == "json"


# ---------------------------------------------------------------- detection rules / settings / baselines
def test_rules_listing_and_patch_validation(server):
    _, r, _ = server.get(f"{A}/detection-rules")
    assert {x["id"] for x in r["items"]} >= {f"NS-R00{i}" for i in range(1, 7)} | {"NS-B001"} and all(x["limitations"] for x in r["items"])
    st, p, _ = server.request("PATCH", f"{A}/detection-rules/NS-R001", {"params": {"min_unique_ports": 50}, "severity": "high"})
    assert st == 200 and p["params"]["min_unique_ports"] == 50 and p["severity"] == "high"
    assert server.request("PATCH", f"{A}/detection-rules/NS-R001", {"params": {"bogus": 1}})[0] == 422
    assert server.request("PATCH", f"{A}/detection-rules/NS-R001", {"params": {"min_unique_ports": -5}})[0] == 422
    assert server.request("PATCH", f"{A}/detection-rules/NS-R001", {"params": {"min_unique_ports": "lots"}})[0] == 422
    assert server.request("PATCH", f"{A}/detection-rules/NS-R001", {"severity": "apocalyptic"})[0] == 422
    assert server.request("PATCH", f"{A}/detection-rules/NS-X999", {"enabled": False})[0] == 404
    assert server.request("PATCH", f"{A}/detection-rules/NS-R001", {"reset_params": True})[1]["params"]["min_unique_ports"] == 25


def test_disabling_rule_changes_analysis(server, scenario_dir: Path):
    server.request("PATCH", f"{A}/detection-rules/NS-R001", {"enabled": False})
    cap, _ = server.analyze_file(scenario_dir / "02_port_scan.pcap")
    rules = {f["rule_id"] for f in server.get(f"{A}/findings?capture_id={cap['id']}")[1]["items"]}
    assert "NS-R001" not in rules


def test_settings_and_retention(server, scenario_dir: Path):
    assert server.request("PATCH", f"{A}/settings", {"live_max_seconds": 0})[0] == 422
    st, s, _ = server.request("PATCH", f"{A}/settings", {"live_max_seconds": 30, "retention_days": 1})
    assert st == 200 and s["live_defaults"]["max_seconds"] == 30 and s["retention_days"] == 1
    assert s["privacy"]["payload_storage"] is False and s["privacy"]["external_telemetry"] is False
    cap, _ = server.analyze_file(scenario_dir / "01_normal_browsing.pcap")
    server.app.state.svc.db.execute("UPDATE capture_sessions SET created_at = created_at - 3*86400 WHERE id=?", (cap["id"],))
    st, r, _ = server.request("POST", f"{A}/maintenance/purge")
    assert st == 200 and r["captures_removed"] == 1 and server.get(f"{A}/captures/{cap['id']}")[0] == 404
    server.request("PATCH", f"{A}/settings", {"retention_days": 0})
    assert server.request("POST", f"{A}/maintenance/purge")[0] == 409


def test_baselines_persist_across_captures_and_reset(server, scenario_dir: Path):
    cap, _ = server.analyze_file(scenario_dir / "01_normal_browsing.pcap")
    _, b, _ = server.get(f"{A}/baselines")
    assert b["items"] and all(d["status"] == "established" for d in b["items"] if d["samples"] >= 12)
    n_devices = len(b["items"])
    server.request("POST", f"{A}/analysis/{cap['id']}/start")
    time.sleep(0.5)
    assert len(server.get(f"{A}/baselines")[1]["items"]) == n_devices  # idempotent
    st, r, _ = server.request("DELETE", f"{A}/baselines?device_ip=192.168.1.10")
    assert st == 200 and r["reset_rows"] > 0
    assert all(d["device_ip"] != "192.168.1.10" for d in server.get(f"{A}/baselines")[1]["items"])
    assert server.request("DELETE", f"{A}/baselines")[1]["reset_rows"] > 0 and server.get(f"{A}/baselines")[1]["items"] == []


# ---------------------------------------------------------------- upload validation & security
def pcap_bytes(n: int = 3) -> bytes:
    import io
    import tempfile

    with tempfile.NamedTemporaryFile(suffix=".pcap", delete=False) as t:
        pass
    with PcapWriter(t.name) as w:
        for i in range(n):
            w.write(1000 + i, b"\x00" * 60)
    data = Path(t.name).read_bytes()
    os.unlink(t.name)
    return data


@pytest.mark.parametrize("content,why", [(b"", "empty"), (b"GIF89a" + b"\0" * 100, "wrong magic"), (b"MZ" + b"\0" * 500, "executable"), (b"%PDF-1.4" + b"\0" * 100, "pdf"), (b"\xd4\xc3", "too short")])
def test_upload_rejects_non_captures(server, content, why):
    st, body, _ = server.upload(f"{A}/captures/upload", content, "evil.pcap")
    assert st == 422 and body["error"]["code"] == "invalid_capture", why
    assert server.get(f"{A}/captures")[1]["total"] == 0
    assert not any((server.settings.upload_dir).glob("*.pcap")) and not list((server.settings.upload_dir / ".tmp").glob("*"))  # nothing left behind


@pytest.mark.upload_limit(1024 * 1024)
def test_upload_size_limit_enforced(server):
    big = pcap_bytes(1) + b"\0" * (2 * 1024 * 1024)
    try:
        st, body, _ = server.upload(f"{A}/captures/upload", big, "big.pcap")
        assert st == 413 and body["error"]["code"] == "payload_too_large"
    except (urllib.error.URLError, ConnectionError):
        pass  # server rejected early and closed the socket while the client was still sending: also a valid refusal
    assert server.get(f"{A}/health")[0] == 200  # server still healthy
    assert server.get(f"{A}/captures")[1]["total"] == 0
    assert not list(server.settings.upload_dir.glob("*.pcap")) and not list((server.settings.upload_dir / ".tmp").glob("*"))


def test_upload_requires_file_field_and_valid_project(server):
    st, _, _ = server.request("POST", f"{A}/captures/upload", raw=b"--x\r\nContent-Disposition: form-data; name=\"other\"\r\n\r\nv\r\n--x--\r\n", headers={"Content-Type": "multipart/form-data; boundary=x"})
    assert st == 422
    assert server.request("POST", f"{A}/captures/upload", raw=b"garbage", headers={"Content-Type": "multipart/form-data; boundary=x"})[0] in (400, 422)
    st, body, _ = server.upload(f"{A}/captures/upload", pcap_bytes(), "a.pcap", {"project_id": "999"})
    assert st == 404


@pytest.mark.parametrize("name", ["../../../etc/passwd", "..\\..\\windows\\system32\\x.pcap", "/etc/shadow", "a\x00b.pcap", "<script>alert(1)</script>.pcap", "x" * 500 + ".pcap"])
def test_hostile_filenames_cannot_escape_or_inject(server, name):
    st, cap, _ = server.upload(f"{A}/captures/upload", pcap_bytes(), name, {"auto_analyze": "false"})
    assert st == 201, cap
    assert "/" not in cap["name"] and "\\" not in cap["name"] and "<" not in cap["name"] and len(cap["name"]) <= 100 and ".." not in cap["name"].replace("...", "")
    files = [p for p in server.settings.upload_dir.rglob("*") if p.is_file()]
    assert files and all(p.resolve().parent == server.settings.upload_dir.resolve() and len(p.stem) == 32 for p in files)  # server-generated names only
    assert not (server.settings.data_dir.parent / "etc").exists()


def test_corrupt_but_valid_magic_reports_error_not_crash(server):
    st, cap, _ = server.upload(f"{A}/captures/upload", struct.pack("<IHHiIII", 0xA1B2C3D4, 2, 4, 0, 0, 65535, 1) + b"\xff" * 5, "c.pcap")
    assert st == 201
    job = server.wait_job(cap["job_id"])
    # a header-only/garbled capture parses to zero packets: completed with 0 packets, or failed with a clear message - never a crash
    assert job["status"] in ("completed", "failed")
    assert server.get(f"{A}/health")[0] == 200
    _, c, _ = server.get(f"{A}/captures/{cap['id']}")
    assert c["packets_total"] == 0 and c["stats"].get("incidents", 0) == 0


def test_malformed_packets_inside_valid_capture_are_counted(server, tmp_path: Path):
    p = tmp_path / "m.pcap"
    import random

    rng = random.Random(1)
    with PcapWriter(str(p)) as w:
        for i in range(300):
            w.write(1000 + i * 0.01, bytes(rng.getrandbits(8) for _ in range(rng.randint(0, 100))))
    cap, job = server.analyze_file(p)
    c = server.get(f"{A}/captures/{cap['id']}")[1]
    assert job["status"] == "completed" and c["packets_total"] == 300 and c["packets_malformed"] > 0
    assert c["parse_warnings"]["warnings"]  # reasons surfaced to the user


def test_unsupported_linktype_reported(server, tmp_path: Path):
    p = tmp_path / "lt.pcap"
    with PcapWriter(str(p), linktype=147) as w:
        for i in range(10):
            w.write(1000 + i, b"abc")
    cap, _ = server.analyze_file(p)
    c = server.get(f"{A}/captures/{cap['id']}")[1]
    assert c["packets_malformed"] == 10 and c["parse_warnings"]["unsupported_linktype"] == 10


def test_pcapng_upload_end_to_end(server, tmp_path: Path):
    def blk(t, body):
        pad = (-len(body)) % 4
        n = 12 + len(body) + pad
        return struct.pack("<II", t, n) + body + b"\0" * pad + struct.pack("<I", n)

    from app.testdata import generator as g

    shb = blk(0x0A0D0D0A, struct.pack("<IHHq", 0x1A2B3C4D, 1, 0, -1))
    idb = blk(1, struct.pack("<HHI", 1, 0, 65535))
    epbs = b""
    for i in range(20):
        fr = g.eth("02:00:00:00:00:01", "02:00:00:00:00:02", 0x0800, g.ipv4("10.0.0.1", "10.0.0.2", 6, g.tcp(1000 + i, 80, g.SYN)))
        ts = int((1_700_000_000 + i) * 1_000_000)
        epbs += blk(6, struct.pack("<IIIII", 0, ts >> 32, ts & 0xFFFFFFFF, len(fr), len(fr)) + fr)
    p = tmp_path / "x.pcapng"
    p.write_bytes(shb + idb + epbs)
    cap, _ = server.analyze_file(p)
    c = server.get(f"{A}/captures/{cap['id']}")[1]
    assert cap["format"] == "pcapng" and c["packets_parsed"] == 20 and c["stats"]["flows"] == 20


def test_cancellation_and_conflict(server, tmp_path: Path):
    # large-ish capture so the job is still running when we cancel
    p = tmp_path / "big.pcap"
    from app.testdata import generator as g

    fr = g.eth("02:00:00:00:00:01", "02:00:00:00:00:02", 0x0800, g.ipv4("10.0.0.1", "10.0.0.2", 6, g.tcp(1000, 80, g.PSH | g.ACK, payload=bytes(100))))
    with PcapWriter(str(p)) as w:
        for i in range(250_000):
            w.write(1000 + i * 0.001, fr)
    st, cap, _ = server.upload(f"{A}/captures/upload", p.read_bytes() if p.stat().st_size < 3_000_000 else b"", "big.pcap", {"auto_analyze": "false"}) if p.stat().st_size < 3_000_000 else (0, None, None)
    if st != 201:  # fixture upload limit (3 MB) is smaller than this file: register it directly, as the API would have
        db = server.app.state.svc.db
        cid = db.execute("INSERT INTO capture_sessions(project_id,source,name,file_path,file_size,status,created_at) VALUES (1,'pcap','big.pcap',?,?,'uploaded',?)", (str(p), p.stat().st_size, time.time()))
    else:
        cid = cap["id"]
    st, job, _ = server.request("POST", f"{A}/analysis/{cid}/start")
    assert st == 202
    assert server.request("POST", f"{A}/analysis/{cid}/start")[0] == 409  # one active job per capture
    assert server.request("POST", f"{A}/analysis/{job['id']}/cancel")[0] == 200
    final = server.wait_job(job["id"], 60)
    assert final["status"] in ("cancelled", "completed")  # may legitimately finish before the flag is seen
    if final["status"] == "cancelled":
        assert server.get(f"{A}/captures/{cid}")[1]["status"] == "cancelled"
    assert server.request("POST", f"{A}/analysis/{job['id']}/cancel")[0] == 409
    assert server.request("POST", f"{A}/analysis/99999/cancel")[0] == 404
    assert server.request("POST", f"{A}/analysis/99999/start")[0] == 404


def test_delete_capture_removes_file_and_data(server, scenario_dir: Path):
    cap, _ = server.analyze_file(scenario_dir / "02_port_scan.pcap")
    n_files = len([p for p in server.settings.upload_dir.glob("*.pcap")])
    assert n_files == 1
    assert server.request("DELETE", f"{A}/captures/{cap['id']}")[0] == 200
    assert not list(server.settings.upload_dir.glob("*.pcap"))
    assert server.get(f"{A}/flows?capture_id={cap['id']}")[1]["total"] == 0 and server.get(f"{A}/findings?capture_id={cap['id']}")[1]["total"] == 0


def test_database_foreign_keys_enforced(server):
    db = server.app.state.svc.db
    with pytest.raises(Exception, match="FOREIGN KEY"):
        db.execute("INSERT INTO flows(project_id,capture_id,src_ip,dst_ip,proto,first_seen,last_seen,packets_fwd,packets_rev,bytes_fwd,bytes_rev) VALUES (999,999,'a','b','TCP',0,0,1,0,1,0)")
    with pytest.raises(Exception, match="CHECK"):
        db.execute("INSERT INTO incidents(project_id,capture_id,title,category,severity,status,risk_score,confidence_score,score_breakdown,first_seen,last_seen,src_ips,dst_ips,summary,recommendations,timeline,created_at,updated_at) VALUES (1,1,'t','c','low','hacked',1,1,'{}',0,0,'[]','[]','','[]','[]',0,0)")
    assert db.scalar("PRAGMA foreign_keys") == 1


def test_transaction_rolls_back_on_error(server):
    db = server.app.state.svc.db
    with pytest.raises(RuntimeError):
        with db.transaction() as c:
            c.execute("INSERT INTO projects(name,description,created_at,updated_at) VALUES ('tmp','',0,0)")
            raise RuntimeError("boom")
    assert db.one("SELECT 1 FROM projects WHERE name='tmp'") is None


def test_all_spec_endpoints_exist(server):
    paths = server.get(f"{A}/openapi.json")[1]["paths"]
    required = {
        ("post", "/projects"), ("get", "/projects"), ("get", "/projects/{id}"), ("patch", "/projects/{id}"), ("delete", "/projects/{id}"),
        ("post", "/captures/upload"), ("get", "/captures"), ("get", "/captures/{id}"), ("post", "/captures/live/start"), ("post", "/captures/live/stop"),
        ("get", "/captures/interfaces"), ("get", "/captures/{id}/statistics"), ("post", "/analysis/{capture_id}/start"), ("get", "/analysis/{job_id}"),
        ("post", "/analysis/{job_id}/cancel"), ("get", "/flows"), ("get", "/flows/{id}"), ("get", "/devices"), ("get", "/devices/{id}"), ("get", "/findings"),
        ("get", "/findings/{id}"), ("get", "/detection-rules"), ("patch", "/detection-rules/{id}"), ("get", "/incidents"), ("get", "/incidents/{id}"),
        ("patch", "/incidents/{id}"), ("post", "/incidents/{id}/notes"), ("post", "/reports"), ("get", "/reports/{id}"), ("get", "/reports/{id}/download"),
        ("get", "/health"), ("get", "/ready"), ("get", "/version"),
    }
    have = {(m, p[len("/api/v1"):]) for p, ops in paths.items() for m in ops}
    assert required <= have, required - have


@pytest.mark.parametrize("bad", ["abc", "1.5", " ", "99999999999999999999", "-1", "1; DROP TABLE projects", "１２"])
def test_upload_rejects_malformed_project_id_with_422_not_500(server, bad):
    st, body, _ = server.upload(f"{A}/captures/upload", pcap_bytes(), "a.pcap", {"project_id": bad, "auto_analyze": "false"})
    assert st == 422 and body["error"]["code"] == "validation_error", (bad, st, body)
    assert server.get(f"{A}/captures")[1]["total"] == 0 and not list(server.settings.upload_dir.glob("*.pcap"))


def test_rule_param_validation_for_list_and_zero_values(server):
    A = "/api/v1"
    patch = lambda rid, params: server.request("PATCH", f"{A}/detection-rules/{rid}", {"params": params})  # noqa: E731
    assert patch("NS-R001", {"slow_window_seconds": 0})[0] == 200  # 0 turns the slow pass off
    assert patch("NS-R001", {"window_seconds": 0})[0] == 422  # but a zero window is nonsense
    assert patch("NS-R001", {"window_seconds": -5})[0] == 422 and patch("NS-R001", {"window_seconds": True})[0] == 422 and patch("NS-R001", {"window_seconds": 1e15})[0] == 422
    assert patch("NS-R007", {"allow_destinations": ["203.0.113.0/24", "198.51.100.7"]})[0] == 200
    assert patch("NS-R007", {"allow_destinations": [{"a": 1}]})[0] == 422 and patch("NS-R007", {"allow_destinations": [5]})[0] == 422
    assert patch("NS-R007", {"allow_destinations": ["x" * 65]})[0] == 422 and patch("NS-R007", {"allow_destinations": ["1.1.1.1"] * 501})[0] == 422
    assert patch("NS-R008", {"ports": [22, 3389]})[0] == 200 and patch("NS-R008", {"ports": ["22"]})[0] == 422 and patch("NS-R008", {"ports": [True]})[0] == 422
    assert patch("NS-R008", {"nonexistent": 1})[0] == 422
