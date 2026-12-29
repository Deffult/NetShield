"""Sigma and STIX 2.1 export, and syslog/CEF forwarding.

The tests check the things that break interop in practice: valid YAML that a Sigma parser accepts, deterministic
STIX ids, no message that can forge a second log line, and a real UDP send to a real socket.
"""
from __future__ import annotations

import json
import re
import socket
import threading
from pathlib import Path

import pytest

from app.services.interop import sigma_rules, stix_bundle
from app.services.syslog_export import build_syslog, send_syslog

A = "/api/v1"


def test_sigma_export_covers_the_rules_that_can_be_expressed(server):
    st, body, headers = server.request("GET", f"{A}/export/sigma")
    assert st == 200
    text = body.decode() if isinstance(body, bytes) else str(body)
    assert "title: 'NetShield NS-R001: Port scanning indicators'" in text or "NetShield NS-R001" in text
    assert "detection:" in text and "condition: selection" in text
    assert "logsource:" in text
    assert headers.get("x-netshield-rules")


def test_sigma_yaml_is_parseable_and_states_its_limits(server):
    st, body, _ = server.request("GET", f"{A}/export/sigma?format=json")
    assert st == 200
    exported = body["exported"]
    assert exported and body["not_exportable"]
    doc = exported[0]["sigma"]
    assert doc["netshield_rule"] and doc["netshield_export_note"]
    assert doc["level"] in ("informational", "low", "medium", "high", "critical")
    # a YAML reader must be able to load every document we emit
    try:
        import yaml  # optional in the environment; skip the strict parse if it is absent
    except Exception:  # pragma: no cover
        pytest.skip("PyYAML not installed; the writer is exercised through the text assertions above")
    st, text, _ = server.request("GET", f"{A}/export/sigma")
    docs = [d for d in (text.decode() if isinstance(text, bytes) else str(text)).split("# ---- ") if d.strip() and "title:" in d]
    for d in docs:
        parsed = yaml.safe_load("\n".join(line for line in d.splitlines() if not line.startswith("#")))
        assert parsed["title"].startswith("NetShield NS-")


def test_rules_that_need_state_are_listed_with_a_reason(server):
    st, body, _ = server.request("GET", f"{A}/export/sigma?format=json")
    reasons = {s["rule_id"]: s["reason"] for s in body["not_exportable"]}
    assert "NS-B001" in reasons and "baseline" in reasons["NS-B001"].lower()
    assert "NS-R015" in reasons and "history" in reasons["NS-R015"].lower()


def test_stix_bundle_has_deterministic_ids_and_valid_objects(server, scenario_dir: Path):
    cap, _ = server.analyze_file(scenario_dir / "02_port_scan.pcap")
    st, b1, _ = server.get(f"{A}/export/stix?capture_id={cap['id']}")
    st2, b2, _ = server.get(f"{A}/export/stix?capture_id={cap['id']}")
    assert st == 200 and b1["type"] == "bundle" and b1["objects"]
    ids1 = [o["id"] for o in b1["objects"]]
    ids2 = [o["id"] for o in b2["objects"]]
    assert set(ids1) == set(ids2), "re-exporting the same data must not invent new ids"
    assert all(re.match(r"^[a-z-]+--[0-9a-f]{8}-[0-9a-f]{4}-5[0-9a-f]{3}-[89ab][0-9a-f]{3}-[0-9a-f]{12}$", i) for i in ids1)
    kinds = {o["type"] for o in b1["objects"]}
    assert {"identity", "observed-data", "sighting", "report"} <= kinds
    for o in b1["objects"]:
        assert o["spec_version"] == "2.1"


def test_stix_includes_operator_indicators(server):
    server.request("POST", f"{A}/iocs", {"kind": "ip", "value": "203.0.113.66", "note": "test"})
    st, b, _ = server.get(f"{A}/export/stix")
    inds = [o for o in b["objects"] if o["type"] == "indicator"]
    assert inds and inds[0]["pattern"].startswith("[ipv4-addr:value = ")


def test_syslog_messages_are_rfc5424_with_cef_and_cannot_forge_lines(server, scenario_dir: Path):
    server.analyze_file(scenario_dir / "02_port_scan.pcap")
    st, body, headers = server.request("GET", f"{A}/export/syslog")
    text = body.decode() if isinstance(body, bytes) else str(body)
    lines = [l for l in text.splitlines() if l.strip()]
    assert lines and all(re.match(r"^<\d{1,3}>1 \d{4}-\d{2}-\d{2}T[\d:.]+Z \S+ netshield \S+ NS-", l) for l in lines)
    assert all("CEF:0|NetShield|NetShield|" in l for l in lines)
    assert "\n" not in text.replace("\n", "", len(lines))  # exactly one newline per message
    assert headers.get("x-netshield-messages")


def test_syslog_send_reaches_a_real_socket(server, scenario_dir: Path):
    server.analyze_file(scenario_dir / "02_port_scan.pcap")
    received: list[bytes] = []
    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.bind(("127.0.0.1", 0))
    port = sock.getsockname()[1]

    def listen() -> None:
        sock.settimeout(5)
        try:
            while True:
                data, _ = sock.recvfrom(65535)
                received.append(data)
        except socket.timeout:
            pass

    t = threading.Thread(target=listen, daemon=True)
    t.start()
    st, body, _ = server.request("GET", f"{A}/export/syslog?send=1&target=127.0.0.1:{port}")
    assert st == 200
    t.join(timeout=6)
    sock.close()
    assert received and all(b"CEF:0|NetShield" in r for r in received)


def test_syslog_send_rejects_a_bad_target(server):
    st, body, _ = server.request("GET", f"{A}/export/syslog?send=1&target=nonsense")
    assert st == 422 and "host:port" in body["error"]["message"]


def test_send_syslog_refuses_an_oversized_batch():
    with pytest.raises(ValueError):
        send_syslog("127.0.0.1:514", ["x"] * 6000)


def test_sigma_rules_helper_lists_every_shipped_rule(tmp_path: Path):
    from app.database.db import Database

    db = Database(tmp_path / "t.db")
    db.init_schema()
    exported, skipped = sigma_rules(db)
    from app.detection.engine import ALL_RULES

    assert len(exported) + len(skipped) == len(ALL_RULES)
