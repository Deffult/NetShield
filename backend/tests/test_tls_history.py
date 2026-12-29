"""TLS fingerprint inventory over time and change alerts (NS-R015)."""
from __future__ import annotations

from pathlib import Path

from app.core.config import Settings
from app.detection.engine import run_detection
from app.detection.tls_history import current_fingerprints, server_key
from app.processing.pcapio import PcapWriter
from app.services.pipeline import process_capture
from app.testdata import generator as g
from app.testdata.generator import SCENARIOS, write_scenario

A = "/api/v1"
T0 = g.T0


def _tls_capture(tmp_path: Path, name: str, host: int, profile: str, sni: str, sessions: int = 4) -> Path:
    """One host, one server name, one client fingerprint, plus ordinary background traffic."""
    b = g.Builder(505)
    b.arp_baseline(g.LAN + [53], T0)
    b.normal(g.LAN, T0 + 1, T0 + 120)
    for k in range(sessions):
        b.tcp_session(T0 + 20 + 10 * k, host, g.ext_ip(sni), 443, exchanges=2, req=400, resp=900, first_payload=g.client_hello(profile, sni, b.rng))
    path = tmp_path / f"{name}.pcap"
    with PcapWriter(path) as w:
        for rec in b.sorted():
            w.write(rec[0], rec[1], rec[2] if len(rec) > 2 else None)
    return path


def test_server_key_prefers_the_visible_name():
    assert server_key("203.0.113.9", "WWW.Example.Test") == "www.example.test"
    assert server_key("203.0.113.9", "") == "203.0.113.9"


def test_current_fingerprints_are_per_device_and_server(tmp_path: Path):
    path = _tls_capture(tmp_path, "a", 11, "browser_a", "www.example.test")
    ctx = process_capture(str(path), Settings(data_dir=tmp_path / "d")).ctx
    fps = current_fingerprints(ctx)
    assert ("192.168.1.11", "www.example.test") in fps
    assert fps[("192.168.1.11", "www.example.test")]["handshakes"] == 4


def test_a_changed_fingerprint_is_reported_with_old_and_new(server, tmp_path: Path):
    first = _tls_capture(tmp_path, "first", 11, "browser_a", "www.example.test")
    cap1, _ = server.analyze_file(first)
    _, none, _ = server.get(f"{A}/findings?capture_id={cap1['id']}&rule_id=NS-R015")
    assert none["total"] == 0  # nothing to compare against yet
    second = _tls_capture(tmp_path, "second", 11, "browser_b", "www.example.test")
    cap2, _ = server.analyze_file(second)
    _, changed, _ = server.get(f"{A}/findings?capture_id={cap2['id']}&rule_id=NS-R015")
    assert changed["total"] == 1, changed
    _, detail, _ = server.get(f"{A}/findings/{changed['items'][0]['id']}")
    m = detail["evidence"]["metrics"]
    assert m["server"] == "www.example.test" and m["old_ja3"] != m["new_ja3"]
    assert m["captures_old"] == [cap1["id"]]
    assert "interception proxy" in detail["summary"]


def test_the_same_fingerprint_again_reports_nothing(server, tmp_path: Path):
    for name in ("a", "b"):
        cap, _ = server.analyze_file(_tls_capture(tmp_path, name, 12, "browser_a", "mail.example.test"))
    _, none, _ = server.get(f"{A}/findings?capture_id={cap['id']}&rule_id=NS-R015")
    assert none["total"] == 0


def test_inventory_and_changes_endpoints(server, tmp_path: Path):
    server.analyze_file(_tls_capture(tmp_path, "first", 13, "browser_a", "docs.example.test"))
    server.analyze_file(_tls_capture(tmp_path, "second", 13, "odd_tool", "docs.example.test"))
    st, inv, _ = server.get(f"{A}/tls/inventory")
    assert st == 200 and inv["count"] >= 1
    row = next(r for r in inv["items"] if r["device_ip"] == "192.168.1.13" and r["server"] == "docs.example.test")
    assert row["changes"] == 1 and len(row["captures"]) == 2
    st, ch, _ = server.get(f"{A}/tls/changes?device_ip=192.168.1.13")
    assert st == 200 and ch["count"] == 1 and ch["items"][0]["old_ja3"] != ch["items"][0]["new_ja3"]
    st, r, _ = server.request("DELETE", f"{A}/tls/inventory?device_ip=192.168.1.13", {})
    assert st == 200 and r["reset_rows"] >= 1
    _, after, _ = server.get(f"{A}/tls/inventory")
    assert not [i for i in after["items"] if i["device_ip"] == "192.168.1.13"]


def test_ignored_fingerprints_do_not_alert(server, tmp_path: Path):
    server.analyze_file(_tls_capture(tmp_path, "first", 14, "browser_a", "api.example.test"))
    second = _tls_capture(tmp_path, "second", 14, "browser_b", "api.example.test")
    ctx = process_capture(str(second), Settings(data_dir=tmp_path / "d")).ctx
    new_ja3 = current_fingerprints(ctx)[("192.168.1.14", "api.example.test")]["ja3"]
    st, _, _ = server.request("PATCH", f"{A}/detection-rules/NS-R015", {"params": {"ignore_ja3": [new_ja3]}})
    assert st == 200
    cap, _ = server.analyze_file(second)
    _, none, _ = server.get(f"{A}/findings?capture_id={cap['id']}&rule_id=NS-R015")
    assert none["total"] == 0
