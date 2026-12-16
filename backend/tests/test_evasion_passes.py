"""Slow / split / jittered passes added to NS-R003, R004, R007, R008, R009: they must catch the probes AND stay quiet on benign look-alikes."""
from __future__ import annotations

import random
from pathlib import Path
from typing import Any

import pytest

from app.core.config import Settings
from app.evaluation import evaluate as ev
from app.processing.pcapio import PcapWriter
from app.testdata import generator as g

T0 = g.T0


def detect(tmp_path: Path, build: Any, name: str, params: dict[str, dict[str, Any]] | None = None) -> set[str]:
    b = g.Builder(901)
    b.arp_baseline(g.LAN + [53], T0)
    b.normal(g.LAN, T0 + 1, T0 + 1800)
    build(b)
    path = str(tmp_path / f"{name}.pcap")
    with PcapWriter(path) as w:
        for rec in b.sorted():
            w.write(rec[0], rec[1], rec[2] if len(rec) > 2 else None)
    ctx = ev.process_capture(path, Settings(data_dir=tmp_path)).ctx
    det = ev.run_detection(ctx, {k: {"params": v} for k, v in (params or {}).items()})
    assert not det.rule_errors, det.rule_errors
    return {f"{f.src_ip}:{f.rule_id}" for f in det.findings}


@pytest.fixture(scope="module")
def probes(tmp_path_factory: pytest.TempPathFactory) -> dict[str, Any]:
    return ev.evasion_probes(str(tmp_path_factory.mktemp("probes")))


@pytest.mark.parametrize("name", ["jittered_beacon", "slow_dns_exfil", "split_exfil_many_destinations", "slow_brute_force", "slow_lateral_movement", "slow_port_scan", "slow_host_scan"])
def test_closed_gaps_are_now_detected(probes, name):
    assert probes[name]["detected_expected_rule_for_actor"], probes[name]


@pytest.mark.parametrize("name", ["single_flow_upload_exfil", "arp_attacker_first"])
def test_remaining_gaps_are_still_reported_honestly_as_missed(probes, name):
    """These are documented limitations; the evaluation must keep saying so rather than being tuned until it looks perfect."""
    assert not probes[name]["detected_expected_rule_for_actor"]


def test_human_like_irregular_traffic_is_not_a_jittered_beacon(tmp_path):
    def build(b):
        rng = random.Random(5)
        t = T0 + 60
        for _ in range(60):  # heavy-tailed gaps and varied sizes, like browsing
            b.tcp_session(t, 11, "203.0.113.77", 8443, exchanges=rng.randint(1, 6), req=rng.randint(100, 4000), resp=rng.randint(200, 60000))
            t += rng.expovariate(1 / 20)
    assert "192.168.1.11:NS-R004" not in detect(tmp_path, build, "human")


def test_wide_jitter_beacon_outside_band_is_not_flagged(tmp_path):
    def build(b):
        t = T0 + 60
        while t < T0 + 1500:
            b.tcp_session(t, 11, "203.0.113.249", 8443, exchanges=1, req=120, resp=80)
            t += 30 * b.rng.uniform(0.1, 2.5)
    assert "192.168.1.11:NS-R004" not in detect(tmp_path, build, "widejit")


def test_jitter_gate_can_be_disabled(tmp_path):
    def build(b):
        t = T0 + 60
        while t < T0 + 1000:
            b.tcp_session(t, 11, "203.0.113.249", 8443, exchanges=1, req=120, resp=80)
            t += 30 * b.rng.uniform(0.6, 1.4)
    assert "192.168.1.11:NS-R004" in detect(tmp_path, build, "jit_on")
    assert "192.168.1.11:NS-R004" not in detect(tmp_path, build, "jit_off", {"NS-R004": {"jitter_enabled": False}})


def test_aggregate_exfil_needs_several_destinations_and_respects_allow_lists(tmp_path):
    def two(b):
        for i in range(2):
            b.bulk_transfer(T0 + 150 + i * 60, 10, f"203.0.113.{200 + i}", 443, out_bytes=15_000_000, in_bytes=20_000, duration=40)

    def six(b):
        for i in range(6):
            b.bulk_transfer(T0 + 150 + i * 60, 10, f"203.0.113.{200 + i}", 443, out_bytes=5_000_000, in_bytes=20_000, duration=40)
    def one_big_plus_browsing(b):
        b.bulk_transfer(T0 + 150, 10, "203.0.113.200", 443, out_bytes=15_000_000, in_bytes=20_000, duration=60)
    assert "192.168.1.10:NS-R007" not in detect(tmp_path, two, "two")  # 30 MB but only 2 destinations
    assert "192.168.1.10:NS-R007" not in detect(tmp_path, one_big_plus_browsing, "one_big")  # many hosts contacted, only one carries volume
    assert "192.168.1.10:NS-R007" in detect(tmp_path, six, "six")
    assert "192.168.1.10:NS-R007" not in detect(tmp_path, six, "six_allow_src", {"NS-R007": {"allow_sources": ["192.168.1.10"]}})
    assert "192.168.1.10:NS-R007" not in detect(tmp_path, six, "six_allow_dst", {"NS-R007": {"allow_destinations": ["203.0.113.0/24"]}})
    assert "192.168.1.10:NS-R007" not in detect(tmp_path, six, "six_off", {"NS-R007": {"agg_enabled": False}})


def test_aggregate_exfil_ignores_two_way_traffic(tmp_path):
    def build(b):
        for i in range(6):
            b.bulk_transfer(T0 + 150 + i * 60, 10, f"203.0.113.{200 + i}", 443, out_bytes=5_000_000, in_bytes=5_000_000, duration=40)
    assert "192.168.1.10:NS-R007" not in detect(tmp_path, build, "twoway")


def test_slow_brute_force_requires_short_sessions(tmp_path):
    def long_sessions(b):
        t = T0 + 100
        for _ in range(40):
            b.tcp_session(t, 14, g.host_ip(20), 22, exchanges=30, req=90, resp=120, rtt=1.0, server_mac=g.host_mac(20))
            t += 15
    assert "192.168.1.14:NS-R008" not in detect(tmp_path, long_sessions, "longssh")


def test_slow_lateral_movement_respects_allow_sources(tmp_path):
    def build(b):
        t = T0 + 100
        for h in range(30, 38):
            b.tcp_session(t, 15, g.host_ip(h), 445, exchanges=3, req=400, resp=600, server_mac=g.host_mac(h))
            t += 180
    assert "192.168.1.15:NS-R009" in detect(tmp_path, build, "lat")
    assert "192.168.1.15:NS-R009" not in detect(tmp_path, build, "lat_allow", {"NS-R009": {"allow_sources": ["192.168.1.15"]}})
    assert "192.168.1.15:NS-R009" not in detect(tmp_path, build, "lat_off", {"NS-R009": {"slow_enabled": False}})


def test_slow_dns_needs_random_looking_names(tmp_path):
    def readable(b):  # 120 unique but human-readable subdomains of one domain over 20 min (e.g. a CDN / mail host fleet)
        t = T0 + 100
        for i in range(120):
            b.dns_lookup(t, 12, f"host{i}.fleet.example-corp.test")
            t += 10
    assert "192.168.1.12:NS-R003" not in detect(tmp_path, readable, "readable_dns")


def test_slow_dns_pass_can_be_disabled(tmp_path):
    def build(b):
        t = T0 + 100
        for _ in range(80):
            lab = "".join(b.rng.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(40))
            b.dns_lookup(t, 12, f"{lab}.slow.example-c2.test", rcode=3)
            t += 10
    assert "192.168.1.12:NS-R003" in detect(tmp_path, build, "dns_on")
    assert "192.168.1.12:NS-R003" not in detect(tmp_path, build, "dns_off", {"NS-R003": {"slow_enabled": False}})
