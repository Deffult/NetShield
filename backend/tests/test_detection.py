"""Detection rules, behavioural baselines, scoring, correlation, filters.

Rule tests use hand-built FlowTable/Context inputs (precise control of edge cases) plus the synthetic
scenarios generated with a *held-out seed* (101) that was never used while tuning thresholds (seed 1).
"""
from __future__ import annotations

import random
from pathlib import Path
from typing import Any

import pytest

from app.collectors.filters import FilterError, compile_filter
from app.core.config import Settings
from app.database.db import Database
from app.detection import baseline as bl
from app.detection.context import AnalysisContext, ArpEvent, DeviceInfo, DnsEvent
from app.detection.correlation import correlate
from app.detection.engine import ALL_RULES, RULES_BY_ID, run_detection
from app.detection.rules.base import Finding, unique_episodes
from app.detection.rules.beaconing import robust_cv
from app.detection.rules.dns_anomaly import base_domain, shannon_entropy
from app.detection.scoring import MAX_CONFIDENCE, band, magnitude, score_finding, score_incident, temporal_consistency
from app.processing.flow_extractor import Flow
from app.processing.normalizer import Packet
from app.services.pipeline import process_capture
from app.testdata.generator import SCENARIOS
from conftest import HELD_OUT_SEED

SETTINGS = Settings(data_dir=Path("/tmp/ns-unused"))


def mkflow(src, dst, ts, dport=80, proto="TCP", state="attempt", sport=40000, pf=1, pr=0, bf=60, br=0) -> Flow:
    f = Flow(proto, src, dst, sport, dport, ts, ts + 0.01, packets_fwd=pf, packets_rev=pr, bytes_fwd=bf, bytes_rev=br)
    if proto == "TCP":
        f.flags_fwd = 0x02
        if state == "rejected":
            f.packets_rev, f.flags_rev = 1, 0x14
        elif state in ("established", "closed"):
            f.packets_rev, f.flags_rev, f.packets_fwd = 3, 0x12, 6
            f.bytes_fwd, f.bytes_rev = 800, 2000
    return f


def ctx_with(flows=(), dns=(), arp=(), window=10) -> AnalysisContext:
    c = AnalysisContext(window_seconds=window)
    for f in flows:
        c.add_flow(f)
    c.dns.extend(dns)
    c.arp.extend(arp)
    c.finalize()
    return c


def rule(rid: str):
    return RULES_BY_ID[rid]


# ---------------------------------------------------------------- helpers
def test_unique_episodes_threshold_and_gap():
    ev = [(t * 0.1, t) for t in range(30)] + [(500 + t * 0.1, t) for t in range(30)]
    eps = unique_episodes(ev, 60, 25)
    assert len(eps) == 2 and eps[0][2] == 30
    assert unique_episodes([(t * 10.0, t) for t in range(30)], 60, 25) == []  # slow: only 7 unique per 60 s


def test_robust_cv_and_entropy_and_base_domain():
    assert robust_cv([30, 30, 30, 30]) == 0
    assert robust_cv([10, 50, 5, 90, 20]) > 0.5
    assert shannon_entropy("aaaa") == 0 < shannon_entropy("a1b2c3d4e5f6")
    assert base_domain("a.b.example.co.uk") == "example.co.uk" and base_domain("x.y.example.com") == "example.com"


# ---------------------------------------------------------------- NS-R001
def test_r001_detects_port_scan_with_evidence():
    fl = [mkflow("10.0.0.5", "10.0.0.9", i * 0.02, dport=1 + i, state="rejected") for i in range(200)]
    out = rule("NS-R001").evaluate(ctx_with(fl), {})
    assert len(out) == 1
    f = out[0]
    assert f.src_ip == "10.0.0.5" and f.dst_ips == ["10.0.0.9"] and f.evidence["metrics"]["unique_ports_top_target"] == 200
    ind = {i["name"]: i for i in f.evidence["indicators"]}
    assert ind["unique_destination_ports"]["met"] and ind["failed_or_unanswered_ratio"]["met"] and ind["sequential_port_pattern"]["met"]
    assert "not proof" in f.summary


def test_r001_does_not_flag_many_ports_when_connections_succeed():
    """Many ports with completed, data-carrying connections is not scan-like (spec: never label by count alone)."""
    fl = [mkflow("10.0.0.5", "10.0.0.9", i * 0.5, dport=1000 + i, state="established", pf=6, pr=3, bf=5000, br=20000) for i in range(60)]
    assert rule("NS-R001").evaluate(ctx_with(fl), {}) == []


def test_r001_below_threshold_not_flagged():
    assert rule("NS-R001").evaluate(ctx_with([mkflow("a", "b", i * 0.1, dport=i + 1) for i in range(10)]), {}) == []


def test_r001_slow_scan_is_flagged_by_the_slow_pass_and_only_that_pass():
    slow = [mkflow("a", "b", i * 30.0, dport=i + 1) for i in range(100)]  # 2 ports/min: invisible to the 60 s window
    off = rule("NS-R001").evaluate(ctx_with(slow), {"slow_window_seconds": 0})
    assert off == []  # the fast window alone cannot see it (the documented old limitation, still true when the slow pass is off)
    on = rule("NS-R001").evaluate(ctx_with(slow), {})
    assert len(on) == 1 and on[0].title.startswith("Slow port scan") and on[0].src_ip == "a"
    assert on[0].evidence["metrics"]["unique_ports_top_target"] >= 40


def test_r001_slow_pass_does_not_flag_slow_successful_connections():
    ok = [mkflow("a", "b", i * 30.0, dport=1000 + i, state="established", pf=6, pr=3, bf=5000, br=20000) for i in range(100)]
    assert rule("NS-R001").evaluate(ctx_with(ok), {}) == []


def test_r001_slow_pass_does_not_duplicate_a_fast_finding():
    fl = [mkflow("10.0.0.5", "10.0.0.9", i * 0.02, dport=1 + i, state="rejected") for i in range(200)]
    assert len(rule("NS-R001").evaluate(ctx_with(fl), {})) == 1


def test_r001_threshold_is_configurable():
    fl = [mkflow("a", "b", i * 0.1, dport=i + 1) for i in range(10)]
    assert len(rule("NS-R001").evaluate(ctx_with(fl), {"min_unique_ports": 5})) == 1


# ---------------------------------------------------------------- NS-R002
def test_r002_host_scan_requires_unanswered():
    scan = [mkflow("10.0.0.5", f"10.0.1.{i}", i * 0.1, dport=445) for i in range(60)]
    assert len(rule("NS-R002").evaluate(ctx_with(scan), {})) == 1
    fanout = [mkflow("10.0.0.5", f"203.0.113.{i}", i * 0.5, dport=443, state="established") for i in range(60)]
    assert rule("NS-R002").evaluate(ctx_with(fanout), {}) == []  # answered fan-out (CDN-like) is not a scan


def test_r002_ignores_multicast_destinations():
    fl = [mkflow("10.0.0.5", f"239.0.0.{i}", i * 0.1, dport=5353, proto="UDP", pr=0) for i in range(60)]
    assert rule("NS-R002").evaluate(ctx_with(fl), {}) == []


# ---------------------------------------------------------------- NS-R003
def dns_events(src, n, nx_ratio, name_fn, t0=0.0, step=0.2):
    ev = []
    for i in range(n):
        name = name_fn(i)
        ev.append(DnsEvent(t0 + i * step, src, "10.0.0.53", name, 1, False, 0))
        ev.append(DnsEvent(t0 + i * step + 0.01, "10.0.0.53", src, name, 1, True, 3 if i < n * nx_ratio else 0))
    return ev


def test_r003_flags_multiple_indicators():
    rng = random.Random(1)
    ev = dns_events("10.0.0.7", 150, 0.9, lambda i: "".join(rng.choice("abcdefghij0123456789") for _ in range(32)) + ".c2.test")
    out = rule("NS-R003").evaluate(ctx_with(dns=ev), {})
    assert len(out) == 1 and out[0].src_ip == "10.0.0.7"
    met = {i["name"] for i in out[0].evidence["indicators"] if i["met"]}
    assert {"query_rate_per_sec", "nxdomain_ratio", "unique_subdomains_one_domain"} <= met
    assert "not proof of DNS tunnelling" in out[0].summary


def test_r003_long_names_alone_never_trigger():
    """Spec: do not claim tunnelling from query length alone."""
    long_name = lambda i: ("a" * 60) + ".example.test"  # noqa: E731  (same long name, normal rate)
    ev = dns_events("10.0.0.7", 25, 0.0, long_name, step=5.0)
    assert rule("NS-R003").evaluate(ctx_with(dns=ev), {}) == []
    ev2 = dns_events("10.0.0.7", 40, 0.0, lambda i: f"{'b' * 55}{i % 3}.example.test", step=1.5)  # long + moderate rate, but 1 indicator
    out = rule("NS-R003").evaluate(ctx_with(dns=ev2), {})
    assert out == [] or sum(1 for i in out[0].evidence["indicators"] if i["met"]) >= 2


def test_r003_normal_dns_not_flagged():
    ev = dns_events("10.0.0.7", 40, 0.0, lambda i: f"host{i % 10}.example.test", step=3.0)
    assert rule("NS-R003").evaluate(ctx_with(dns=ev), {}) == []


# ---------------------------------------------------------------- NS-R004
def beacon_flows(interval, n, jitter=0.0, dport=8443, src="10.0.0.5", dst="203.0.113.9", seed=2):
    rng = random.Random(seed)
    return [mkflow(src, dst, 100 + i * interval + rng.uniform(-jitter, jitter), dport=dport, state="established", sport=40000 + i) for i in range(n)]


def test_r004_detects_regular_beacon():
    out = rule("NS-R004").evaluate(ctx_with(beacon_flows(30, 15, jitter=0.5)), {})
    assert len(out) == 1 and out[0].evidence["metrics"]["median_interval_s"] == pytest.approx(30, abs=1)
    assert out[0].evidence["metrics"]["robust_cv"] < 0.05


def test_r004_chance_cluster_regression():
    """Real false positive found by evaluation: intervals clustered by chance gave robust CV 0.13 although plain CV was 0.77."""
    iv = [72.36, 136.65, 125.38, 2.53, 122.2, 135.66, 377.15]
    t, flows = 100.0, [mkflow("10.0.0.5", "198.51.100.41", 100.0, dport=443, state="established")]
    for x in iv:
        t += x
        flows.append(mkflow("10.0.0.5", "198.51.100.41", t, dport=443, state="established", sport=40001 + len(flows)))
    assert robust_cv(iv) < 0.15  # the old gate alone would have fired
    assert rule("NS-R004").evaluate(ctx_with(flows), {}) == []


def test_r004_tolerates_an_occasional_missed_beat():
    fl = beacon_flows(30, 20, jitter=0.5)
    del fl[7]  # one beat missed: one interval doubles
    assert len(rule("NS-R004").evaluate(ctx_with(fl), {})) == 1


def test_r004_ignores_jittery_few_and_benign_port_traffic():
    assert rule("NS-R004").evaluate(ctx_with(beacon_flows(30, 15, jitter=14.0)), {}) == []  # +-47% jitter
    assert rule("NS-R004").evaluate(ctx_with(beacon_flows(30, 5)), {}) == []  # too few observations
    assert rule("NS-R004").evaluate(ctx_with(beacon_flows(64, 20, dport=123)), {}) == []  # NTP: benign periodic
    assert rule("NS-R004").evaluate(ctx_with(beacon_flows(1, 50)), {}) == []  # sub-5 s: ordinary chatter


# ---------------------------------------------------------------- NS-R005
def arp(ts, op, smac, sip, tip, tmac="00:00:00:00:00:00", eth_src=None):
    return ArpEvent(ts, op, smac, sip, tmac, tip, eth_src or smac, "ff:ff:ff:ff:ff:ff")


def test_r005_conflicting_mapping_with_unsolicited_replies():
    ev = [arp(0, 2, "aa:aa:aa:aa:aa:01", "10.0.0.1", "10.0.0.10")]
    ev += [arp(10 + i, 2, "bb:bb:bb:bb:bb:66", "10.0.0.1", f"10.0.0.{10 + i % 3}") for i in range(6)]
    out = rule("NS-R005").evaluate(ctx_with(arp=ev), {})
    assert len(out) == 1
    m = out[0].evidence["metrics"]
    assert m["established_mac"] == "aa:aa:aa:aa:aa:01" and m["conflicting_mac"] == "bb:bb:bb:bb:bb:66" and m["unsolicited"] == 6
    assert out[0].entity.startswith("mac:") and "not confirmation" in out[0].summary  # attacker IP unknown -> keyed by MAC


def test_r005_single_change_is_low_confidence_and_consistent_mapping_is_silent():
    consistent = [arp(i, 2, "aa:aa:aa:aa:aa:01", "10.0.0.1", "10.0.0.10") for i in range(10)]
    assert rule("NS-R005").evaluate(ctx_with(arp=consistent), {}) == []
    single = [arp(0, 2, "aa:aa:aa:aa:aa:01", "10.0.0.1", "10.0.0.10"), arp(50, 1, "cc:cc:cc:cc:cc:02", "10.0.0.1", "10.0.0.10")]
    out = rule("NS-R005").evaluate(ctx_with(arp=single), {})
    assert len(out) == 1
    f = out[0]
    f.risk_score, f.confidence_score, _ = score_finding("high", f)
    assert f.confidence_score < 50  # one conflicting announcement: weak evidence


def test_r005_solicited_reply_is_not_counted_unsolicited_and_vrrp_ignored():
    ev = [arp(-1, 1, "dd:dd:dd:dd:dd:03", "10.0.0.10", "10.0.0.1"), arp(0, 2, "aa:aa:aa:aa:aa:01", "10.0.0.1", "10.0.0.10"),  # genuine request + answer from aa:01
          arp(20, 1, "dd:dd:dd:dd:dd:03", "10.0.0.10", "10.0.0.1"), arp(20.1, 2, "bb:bb:bb:bb:bb:66", "10.0.0.1", "10.0.0.10")]  # bb:66 also answers a real request
    out = rule("NS-R005").evaluate(ctx_with(arp=ev), {})
    assert out[0].evidence["metrics"]["unsolicited"] == 0
    vr = [arp(0, 2, "00:00:5e:00:01:01", "10.0.0.1", "10.0.0.10"), arp(9, 2, "aa:aa:aa:aa:aa:01", "10.0.0.1", "10.0.0.10")]
    assert rule("NS-R005").evaluate(ctx_with(arp=vr), {}) == []


def test_r005_attacker_first_is_attributed_to_the_attacker_not_the_real_owner():
    """The poisoner's replies come first (unsolicited); the real gateway only answers a genuine request later."""
    ev = [arp(i, 2, "bb:bb:bb:bb:bb:66", "10.0.0.1", f"10.0.0.{10 + i % 3}") for i in range(6)]
    ev += [arp(30, 1, "dd:dd:dd:dd:dd:03", "10.0.0.10", "10.0.0.1"), arp(30.01, 2, "aa:aa:aa:aa:aa:01", "10.0.0.1", "10.0.0.10")]
    out = rule("NS-R005").evaluate(ctx_with(arp=ev), {})
    assert len(out) == 1
    m = out[0].evidence["metrics"]
    assert m["conflicting_mac"] == "bb:bb:bb:bb:bb:66" and m["established_mac"] == "aa:aa:aa:aa:aa:01" and "genuine" in m["ownership_basis"]
    assert {i["name"]: i["met"] for i in out[0].evidence["indicators"]}["claim_not_corroborated"] is True
    assert "inverted" not in out[0].summary  # strong ownership evidence: no caveat needed


def test_r005_falls_back_to_ip_traffic_then_first_seen_and_says_so():
    ev = [arp(i, 2, "bb:bb:bb:bb:bb:66", "10.0.0.1", f"10.0.0.{10 + i % 3}") for i in range(6)] + [arp(40, 2, "aa:aa:aa:aa:aa:01", "10.0.0.1", "10.0.0.10")]
    c = ctx_with(arp=ev)
    c.devices["10.0.0.1"] = DeviceInfo("10.0.0.1", 0, 100)
    c.devices["10.0.0.1"].macs["aa:aa:aa:aa:aa:01"] = 500  # the real gateway really sources IP traffic with this MAC
    out = rule("NS-R005").evaluate(c, {})
    assert len(out) == 1 and out[0].evidence["metrics"]["established_mac"] == "aa:aa:aa:aa:aa:01" and "traffic" in out[0].evidence["metrics"]["ownership_basis"]
    weak = rule("NS-R005").evaluate(ctx_with(arp=ev), {})  # no traffic, no genuine request: only 'first seen' remains
    assert weak[0].evidence["metrics"]["established_mac"] == "bb:bb:bb:bb:bb:66" and "inverted" in weak[0].summary  # honest caveat when the evidence is weak


# ---------------------------------------------------------------- baselines / NS-R006 / NS-B001
def dev_ctx(ip="10.0.0.5", windows=40, burst=range(30, 33), burst_conns=40, burst_dsts=True, burst_bytes=1_000_000, window=10) -> AnalysisContext:
    c = AnalysisContext(window_seconds=window)
    rng = random.Random(3)
    t0 = 1_000_000.0
    for w in range(windows):
        n = rng.randint(1, 3)
        if w in burst:
            n = burst_conns
        for k in range(n):
            ts = t0 + w * window + k * 0.1
            dst = f"203.0.113.{(k % 200) + 1}" if (w in burst and burst_dsts) else f"198.51.100.{rng.randint(1, 4)}"
            c.add_flow(mkflow(ip, dst, ts, dport=443, state="established"))
        c.dev_windows[(ip, int((t0 + w * window) // window))] = [rng.randint(8, 20), rng.randint(2000, 5000), 5, 3000]
        if w in burst:
            c.dev_windows[(ip, int((t0 + w * window) // window))] = [900, burst_bytes, 900, burst_bytes]
    c.first_ts, c.last_ts = t0, t0 + windows * window
    c.finalize()
    return c


def test_r006_requires_two_independent_families():
    multi = dev_ctx()
    out = rule("NS-R006").evaluate(multi, {})
    assert len(out) == 1
    assert len({i["name"] for i in out[0].evidence["indicators"] if i["met"]}) >= 2
    volume_only = dev_ctx(burst_conns=2, burst_dsts=False)  # only bytes/packets explode (large download)
    assert rule("NS-R006").evaluate(volume_only, {}) == []


def test_r006_cold_start_never_flags():
    c = dev_ctx(windows=40, burst=range(2, 5))  # burst inside the first windows: no reference yet
    out = rule("NS-R006").evaluate(c, {})
    assert all(f.first_seen >= c.first_ts + 5 * c.window for f in out) or out == []


def test_b001_flags_established_device_and_explains_deviation():
    c = dev_ctx()
    out = rule("NS-B001").evaluate(c, {})
    assert len(out) == 1
    d = out[0].evidence["metrics"]["deviating_metrics"]
    assert "conn_count" in d and d["conn_count"]["robust_z"] >= 6 and d["conn_count"]["baseline_median"] <= 3
    assert "not proof of an attack" in out[0].summary


def test_b001_cold_start_device_not_flagged_and_volume_only_is_context():
    c = dev_ctx(windows=8, burst=range(5, 6))
    assert rule("NS-B001").evaluate(c, {}) == [] and "10.0.0.5" in c.cold_start_devices  # type: ignore[attr-defined]
    assert rule("NS-B001").evaluate(dev_ctx(burst_conns=2, burst_dsts=False), {}) == []


def test_b001_uses_persisted_baseline_for_short_capture():
    c = dev_ctx(windows=8, burst=range(5, 6))
    c.persisted[("10.0.0.5", "conn_count")] = [2.0] * 40
    c.persisted[("10.0.0.5", "unique_dsts")] = [1.0] * 40
    out = rule("NS-B001").evaluate(c, {})
    assert len(out) == 1 and out[0].evidence["metrics"]["baseline_kind"].startswith("persisted")


def test_robust_stats_resist_outliers():
    xs = [2.0, 3.0, 2.0, 3.0, 2.0, 500.0]
    m, s = bl.robust_scale(xs, 1.0)
    assert m == 2.5 and s < 5
    z, _, _ = bl.robust_z(500.0, xs[:-1], 1.0)
    assert z > 100
    assert bl.median([]) == 0 and bl.mad([]) == 0


def test_baseline_persistence_is_idempotent_resettable_and_excludes_contaminated(tmp_path: Path):
    db = Database(tmp_path / "t.db")
    db.init_schema()
    db.execute("INSERT INTO projects(name,description,created_at,updated_at) VALUES ('p','',0,0)")
    c = dev_ctx()
    bad = {"10.0.0.5": [(1_000_000.0 + 30 * 10 - 10, 1_000_000.0 + 33 * 10 + 10)]}
    n1 = bl.update_baselines(db, 1, 7, c, bad, 10, {})
    row1 = db.one("SELECT n, samples FROM behavioral_baselines WHERE device_ip='10.0.0.5' AND metric='conn_count'")
    n2 = bl.update_baselines(db, 1, 7, c, bad, 10, {})  # re-analysis of same capture replaces, never double counts
    row2 = db.one("SELECT n FROM behavioral_baselines WHERE device_ip='10.0.0.5' AND metric='conn_count'")
    assert n1 == n2 > 0 and row1["n"] == row2["n"] and row1["n"] < 40  # contaminated windows excluded
    assert max(__import__("json").loads(row1["samples"])) < 20  # burst values (40) kept out of the baseline
    assert bl.load_persisted(db, 1, exclude_capture=7) == {k: [] for k in bl.load_persisted(db, 1, exclude_capture=7)}
    assert len(bl.load_persisted(db, 1)[("10.0.0.5", "conn_count")]) == row1["n"]
    assert bl.reset_baselines(db, 1) > 0 and bl.load_persisted(db, 1) == {}


# ---------------------------------------------------------------- scoring / correlation
def mkfinding(rule_id="NS-R001", entity="10.0.0.5", t0=0.0, t1=10.0, mag=0.5, ratio_met=3, total=5, quality=0.8, temporal=0.6) -> Finding:
    inds = [{"name": f"i{k}", "met": k < ratio_met, "value": 1, "threshold": 1, "description": ""} for k in range(total)]
    f = Finding(rule_id, "t", entity, entity if not entity.startswith("mac:") else None, ["10.0.0.9"], t0, t1, "s", {"indicators": inds}, [], mag, 0.4, 1.0, quality, temporal)
    f.risk_score, f.confidence_score, f.score_breakdown = score_finding("medium", f)
    f.severity = band(f.risk_score)
    return f


def test_scoring_is_separate_bounded_and_explained():
    f = mkfinding()
    assert 0 <= f.risk_score <= 100 and 0 <= f.confidence_score <= MAX_CONFIDENCE
    assert sum(p["contribution"] for p in f.score_breakdown["risk"]) == pytest.approx(f.risk_score, abs=0.2)
    assert sum(p["contribution"] for p in f.score_breakdown["confidence"]) == pytest.approx(f.confidence_score, abs=0.2)
    weak, strong = mkfinding(ratio_met=1, quality=0.3, temporal=0.1), mkfinding(ratio_met=5, quality=1, temporal=1)
    assert weak.confidence_score < strong.confidence_score
    assert mkfinding(mag=0.0).risk_score < mkfinding(mag=1.0).risk_score
    assert "not calibrated" in f.score_breakdown["note"]


def test_confidence_never_reports_certainty():
    f = mkfinding(ratio_met=5, quality=1, temporal=1)
    assert f.confidence_score <= MAX_CONFIDENCE < 100
    risk, conf, _ = score_incident([{"rule_id": r, "risk_score": 90, "confidence_score": 99} for r in ("NS-R001", "NS-R003", "NS-R005")])
    assert conf <= MAX_CONFIDENCE and risk <= 100


def test_incident_correlation_bonus_counts_independent_sources_only():
    one = score_incident([{"rule_id": "NS-R001", "risk_score": 60, "confidence_score": 60}])
    same_family = score_incident([{"rule_id": "NS-R006", "risk_score": 60, "confidence_score": 60}, {"rule_id": "NS-B001", "risk_score": 60, "confidence_score": 60}])
    two = score_incident([{"rule_id": "NS-R001", "risk_score": 60, "confidence_score": 60}, {"rule_id": "NS-B001", "risk_score": 60, "confidence_score": 60}])
    assert same_family[0] == one[0] and same_family[1] == one[1]  # R006+B001 analyse the same metrics: no bonus
    assert two[0] > one[0] and two[1] > one[1]


def test_magnitude_temporal_band_helpers():
    assert magnitude(100, 25) == pytest.approx(2 / 3, abs=0.01) and magnitude(10, 25) == 0 and magnitude(1000, 25) == 1
    assert temporal_consistency([1, 2]) == 0 and temporal_consistency(list(range(100))) == 1.0
    assert temporal_consistency([i * 0.01 for i in range(20)] + [100]) < 0.5  # 20 events in the first 1% of the span, one at the end
    assert [band(x) for x in (0, 25, 45, 70, 90)] == ["info", "low", "medium", "high", "critical"]


def test_correlation_merges_same_entity_overlap_and_keeps_entities_apart():
    a, b = mkfinding("NS-R001", "10.0.0.5", 0, 30), mkfinding("NS-B001", "10.0.0.5", 20, 50)
    later_adjacent = mkfinding("NS-R006", "10.0.0.5", 100, 120)  # within the 120 s correlation window
    far = mkfinding("NS-R004", "10.0.0.5", 1000, 1100)
    other = mkfinding("NS-R001", "10.0.0.6", 0, 30)
    groups = correlate([a, b, later_adjacent, far, other], 120)
    by_entity = {(g.entity, len(g.findings)) for g in groups}
    assert by_entity == {("10.0.0.5", 3), ("10.0.0.5", 1), ("10.0.0.6", 1)}
    assert len(groups) == 3


def test_duplicate_findings_suppressed_by_engine():
    fl = [mkflow("a", "b", i * 0.02, dport=i + 1, state="rejected") for i in range(200)]
    c = ctx_with(fl)
    res = run_detection(c)
    n = len([f for f in res.findings if f.rule_id == "NS-R001"])
    assert n == 1 and res.rule_errors == {}


def test_disabled_rule_does_not_run_and_rule_errors_are_reported(monkeypatch):
    fl = [mkflow("a", "b", i * 0.02, dport=i + 1, state="rejected") for i in range(200)]
    res = run_detection(ctx_with(fl), {"NS-R001": {"enabled": False}})
    assert all(f.rule_id != "NS-R001" for f in res.findings)

    def boom(self, ctx, params):
        raise RuntimeError("kaboom")

    monkeypatch.setattr(type(rule("NS-R002")), "evaluate", boom)
    res = run_detection(ctx_with(fl))
    assert "NS-R002" in res.rule_errors and "kaboom" in res.rule_errors["NS-R002"]  # never silently swallowed
    assert any(f.rule_id == "NS-R001" for f in res.findings)  # other rules still ran


def test_every_rule_has_id_name_description_params_and_limitations():
    ids = [r.id for r in ALL_RULES]
    assert len(ids) == len(set(ids)) and {"NS-R001", "NS-R002", "NS-R003", "NS-R004", "NS-R005", "NS-R006", "NS-B001"} <= set(ids)
    for r in ALL_RULES:
        assert r.name and r.description and r.default_params and r.limitations and r.severity in ("low", "medium", "high")


# ---------------------------------------------------------------- scenario ground truth (held-out seed)
EXPECT: dict[str, set[tuple[str, str]]] = {
    "01_normal_browsing": set(), "08_benign_periodic": set(), "09_benign_high_volume": set(),
    "02_port_scan": {("192.168.1.14", "NS-R001")}, "03_host_scan": {("192.168.1.13", "NS-R002")}, "04_dns_anomaly": {("192.168.1.12", "NS-R003")},
    "05_beacon": {("192.168.1.11", "NS-R004")}, "06_arp_spoof": {("192.168.1.15", "NS-R005")}, "07_traffic_volume": {("192.168.1.10", "NS-R006")},
    "10_mixed": {("192.168.1.14", "NS-R001"), ("192.168.1.12", "NS-R003"), ("192.168.1.11", "NS-R004"), ("192.168.1.15", "NS-R005")},
    "11_exfiltration": {("192.168.1.12", "NS-R007")}, "12_brute_force": {("192.168.1.14", "NS-R008")}, "13_lateral_movement": {("192.168.1.15", "NS-R009")},
    "14_slow_scan": {("192.168.1.13", "NS-R001")}, "15_arp_attacker_first": {("192.168.1.15", "NS-R005")}, "16_ioc_contact": {("192.168.1.10", "NS-R010")},
    "17_benign_symmetric_transfer": set(), "18_benign_admin_work": set(),
}


@pytest.mark.parametrize("name", sorted(EXPECT))
def test_scenario_detection_matches_ground_truth(scenario_dir: Path, name: str):
    res = process_capture(str(scenario_dir / f"{name}.pcap"), SETTINGS)
    iocs = SCENARIOS[name](HELD_OUT_SEED).iocs
    if iocs:
        res.ctx.set_iocs([{"kind": k, "value": v, "note": n} for k, m in iocs.items() for v, n in m.items()])
    det = run_detection(res.ctx)
    assert det.rule_errors == {}
    got = {(f.entity, f.rule_id) for f in det.findings}
    expected = EXPECT[name]
    assert expected <= got, f"missed {expected - got}"
    # Corroborating detectors of the same entity and behaviour: they may add a second view of a true positive,
    # never a finding about a different entity (the check below still fails for that).
    allowed_extra = {"NS-B001", "NS-R006", "NS-R012", "NS-R013", "NS-R014", "NS-R015", "NS-R016", "NS-R017", "NS-R018", "NS-R019"}
    unexpected = {(e, r) for e, r in got - expected if r not in allowed_extra or e not in {x[0] for x in expected}}
    assert not unexpected, f"false positives: {unexpected}"
    if not expected:
        assert det.findings == []  # benign scenarios: no findings at all


def test_mixed_scenario_yields_one_incident_per_actor(scenario_dir: Path):
    det = run_detection(process_capture(str(scenario_dir / "10_mixed.pcap"), SETTINGS).ctx)
    groups = correlate(det.findings, 120)
    assert sorted(g.entity for g in groups) == ["192.168.1.11", "192.168.1.12", "192.168.1.14", "192.168.1.15"]
    port_scan_group = next(g for g in groups if g.entity == "192.168.1.14")
    assert {f.rule_id for f in port_scan_group.findings} >= {"NS-R001"}  # rule + behavioural evidence merged, not duplicated


# ---------------------------------------------------------------- capture filters
@pytest.mark.parametrize("expr,expected", [
    ("", True), ("tcp", True), ("udp", False), ("host 10.0.0.1", True), ("dst host 10.0.0.1", False), ("src port 1234", True), ("tcp and port 80", True),
    ("not tcp", False), ("(udp or tcp) and net 10.0.0.0/8", True), ("net 192.168.0.0/16", False), ("tcp port 80", True), ("udp port 80", False), ("ip", True), ("ip6", False),
])
def test_filter_semantics(expr: str, expected: bool):
    p = Packet(ts=0, length=1, proto="TCP", ip_version=4, src_ip="10.0.0.1", dst_ip="10.0.0.2", src_port=1234, dst_port=80)
    assert compile_filter(expr)(p) is expected


@pytest.mark.parametrize("bad", ["tcp; rm -rf /", "tcp && udp", "$(reboot)", "host", "host 1.2.3", "port 70000", "port abc", "(tcp", "tcp)", "foo", "tcp or", "`id`", "a" * 300, "net 10.0.0.0/99", "src net 10.0.0.0/8"])
def test_invalid_or_hostile_filters_rejected(bad: str):
    with pytest.raises(FilterError):
        compile_filter(bad)


def test_timeline_lists_each_flow_once_even_if_cited_by_several_findings():
    from app.investigation.timeline import build_timeline

    flows = {1: {"first_seen": 10.0, "proto": "TCP", "src_ip": "a", "src_port": 1, "dst_ip": "b", "dst_port": 2, "state": "rejected"}}
    fs = [{"id": i, "rule_id": r, "title": "t", "first_seen": 10.0, "last_seen": 20.0, "summary": "", "flow_ids": [1]} for i, r in ((1, "NS-R001"), (2, "NS-B001"))]
    tl = build_timeline(fs, flows)
    flow_events = [e for e in tl if e["type"] == "flow"]
    assert len(flow_events) == 1 and "NS-R001" in flow_events[0]["text"] and "NS-B001" in flow_events[0]["text"]
    assert [e["ts"] for e in tl] == sorted(e["ts"] for e in tl)


# ---------------------------------------------------------------- NS-R002 evidence window
def test_r002_evidence_starts_at_the_first_unanswered_attempt_not_at_earlier_benign_flows():
    benign = [mkflow("a", f"10.0.1.{i}", 100.0 + i, dport=443, state="established") for i in range(1, 15)]  # answered traffic just before the sweep
    sweep = [mkflow("a", f"10.0.2.{i}", 120.0 + i * 0.5, dport=445) for i in range(1, 60)]
    out = rule("NS-R002").evaluate(ctx_with(benign + sweep), {})
    assert len(out) == 1
    f = out[0]
    assert f.first_seen >= 120.0  # onset is the first unanswered flow
    assert not any(d.startswith("10.0.1.") for d in f.dst_ips)  # earlier ordinary destinations are not attributed to the scan
    assert f.evidence["metrics"]["unanswered_ratio"] == 1.0


def test_r002_slow_host_sweep_is_found_by_the_slow_pass_only():
    slow = [mkflow("a", f"10.0.2.{i}", i * 30.0, dport=445) for i in range(1, 60)]  # one host per 30 s
    assert rule("NS-R002").evaluate(ctx_with(slow), {"slow_window_seconds": 0}) == []
    out = rule("NS-R002").evaluate(ctx_with(slow), {})
    assert len(out) == 1 and out[0].title.startswith("Slow host scan")


# ---------------------------------------------------------------- NS-R007 exfiltration
def big(src, dst, ts, out_bytes, in_bytes, dur=60.0, dport=443):
    f = mkflow(src, dst, ts, dport=dport, state="established")
    f.bytes_fwd, f.bytes_rev, f.last_seen = out_bytes, in_bytes, ts + dur
    return f


def test_r007_flags_large_one_sided_upload_with_evidence():
    out = rule("NS-R007").evaluate(ctx_with([big("10.0.0.5", "203.0.113.9", 0, 40_000_000, 50_000)]), {})
    assert len(out) == 1
    f = out[0]
    ind = {i["name"]: i for i in f.evidence["indicators"]}
    assert f.entity == "10.0.0.5" and f.dst_ips == ["203.0.113.9"] and ind["out_in_ratio"]["met"] and ind["outbound_bytes"]["met"]
    assert "backups" in f.summary  # the caveat about legitimate uploads is part of the finding
    assert f.evidence["metrics"]["bytes_out"] == 40_000_000


def test_r007_ignores_two_way_downloads_small_uploads_internal_and_allowlisted_destinations():
    r7 = rule("NS-R007")
    assert r7.evaluate(ctx_with([big("10.0.0.5", "203.0.113.9", 0, 30_000_000, 28_000_000)]), {}) == []  # video call / two-way sync
    assert r7.evaluate(ctx_with([big("10.0.0.5", "203.0.113.9", 0, 5_000_000, 1_000)]), {}) == []  # below the byte threshold
    assert r7.evaluate(ctx_with([big("10.0.0.5", "10.0.0.9", 0, 40_000_000, 1_000)]), {}) == []  # internal destination (file server): not exfiltration
    assert r7.evaluate(ctx_with([big("203.0.113.9", "10.0.0.5", 0, 40_000_000, 1_000)]), {}) == []  # a download: the external host is the sender
    up = [big("10.0.0.5", "203.0.113.9", 0, 40_000_000, 50_000)]
    assert r7.evaluate(ctx_with(up), {"allow_destinations": ["203.0.113.0/24"]}) == []  # approved backup target


def test_r007_aggregates_many_flows_to_one_destination_so_splitting_into_flows_does_not_hide_it():
    parts = [big("10.0.0.5", "203.0.113.9", i * 20.0, 4_000_000, 3_000, dur=15.0) for i in range(10)]  # 10 x 4 MB < threshold each
    out = rule("NS-R007").evaluate(ctx_with(parts), {})
    assert len(out) == 1 and out[0].evidence["metrics"]["bytes_out"] == 40_000_000 and out[0].evidence["metrics"]["flows"] == 10


# ---------------------------------------------------------------- NS-R008 brute force / NS-R009 lateral movement
def ssh_attempts(src, dst, n, gap=3.0, port=22, dur=1.0, state="established"):
    out = []
    for i in range(n):
        f = mkflow(src, dst, i * gap, dport=port, state=state, sport=40000 + i)
        f.last_seen = f.first_seen + dur
        out.append(f)
    return out


def test_r008_flags_repeated_short_completed_sessions():
    out = rule("NS-R008").evaluate(ctx_with(ssh_attempts("10.0.0.5", "10.0.0.20", 30)), {})
    assert len(out) == 1
    f = out[0]
    assert f.entity == "10.0.0.5" and f.dst_ips == ["10.0.0.20"] and f.evidence["metrics"]["service"] == "SSH" and f.evidence["metrics"]["attempts"] == 30


def test_r008_ignores_few_long_refused_slow_and_allowlisted():
    r8 = rule("NS-R008")
    assert r8.evaluate(ctx_with(ssh_attempts("10.0.0.5", "10.0.0.20", 6)), {}) == []  # a handful of logins
    assert r8.evaluate(ctx_with(ssh_attempts("10.0.0.5", "10.0.0.20", 30, dur=300.0)), {}) == []  # long interactive sessions
    assert r8.evaluate(ctx_with(ssh_attempts("10.0.0.5", "10.0.0.20", 30, state="rejected")), {}) == []  # refused: that is a scan, not a login attempt
    assert r8.evaluate(ctx_with(ssh_attempts("10.0.0.5", "10.0.0.20", 30, gap=30.0)), {"slow_enabled": False}) == []  # one attempt per 30 s: below the fast rate
    # v4 behaviour change, deliberate: 30 short sessions inside the 30-minute slow window ARE reported by the slow pass; 29 are not
    assert len(r8.evaluate(ctx_with(ssh_attempts("10.0.0.5", "10.0.0.20", 30, gap=30.0)), {})) == 1
    assert r8.evaluate(ctx_with(ssh_attempts("10.0.0.5", "10.0.0.20", 29, gap=30.0)), {}) == []
    assert r8.evaluate(ctx_with(ssh_attempts("10.0.0.5", "10.0.0.20", 30)), {"allow_sources": ["10.0.0.5"]}) == []  # known automation
    assert r8.evaluate(ctx_with(ssh_attempts("10.0.0.5", "10.0.0.20", 30, port=8080)), {}) == []  # not a login service


def lateral(src, hosts, port=445, state="established", gap=20.0):
    return [mkflow(src, h, i * gap, dport=port, state=state, sport=41000 + i) for i, h in enumerate(hosts)]


def test_r009_flags_completed_admin_sessions_to_many_internal_hosts():
    hosts = [f"10.0.0.{30 + i}" for i in range(8)]
    out = rule("NS-R009").evaluate(ctx_with(lateral("10.0.0.5", hosts)), {})
    assert len(out) == 1 and out[0].entity == "10.0.0.5" and out[0].evidence["metrics"]["hosts"] == 8


def test_r009_ignores_blind_scans_few_hosts_external_targets_and_allowlisted_admins():
    r9 = rule("NS-R009")
    hosts = [f"10.0.0.{30 + i}" for i in range(8)]
    assert r9.evaluate(ctx_with(lateral("10.0.0.5", hosts, state="attempt")), {}) == []  # unanswered: NS-R002's job
    assert r9.evaluate(ctx_with(lateral("10.0.0.5", hosts[:3])), {}) == []  # a few file servers
    assert r9.evaluate(ctx_with(lateral("10.0.0.5", [f"203.0.113.{i}" for i in range(1, 9)])), {}) == []  # external: not lateral
    assert r9.evaluate(ctx_with(lateral("10.0.0.5", hosts)), {"allow_sources": ["10.0.0.5"]}) == []  # patching / management host
    assert r9.evaluate(ctx_with(lateral("10.0.0.5", hosts, port=8080)), {}) == []  # not an admin protocol


# ---------------------------------------------------------------- NS-R010 indicators of compromise
def ioc_ctx(flows=(), dns=(), iocs=()):
    c = ctx_with(flows, dns)
    c.set_iocs(list(iocs))
    return c


def test_r010_matches_ip_cidr_and_subdomains_of_listed_domains():
    flows = [mkflow("10.0.0.5", "203.0.113.66", 1.0, dport=443, state="established"), mkflow("10.0.0.6", "198.51.100.77", 2.0, dport=443, state="established")]
    dns = [DnsEvent(3.0, "10.0.0.7", "10.0.0.53", "cdn.update.badcdn.test", 1, False, 0), DnsEvent(4.0, "10.0.0.8", "10.0.0.53", "goodbadcdn.test", 1, False, 0)]
    iocs = [{"kind": "ip", "value": "203.0.113.66", "note": "c2"}, {"kind": "ip", "value": "198.51.100.0/24", "note": "bad net"}, {"kind": "domain", "value": "badcdn.test", "note": "bad dom"}]
    out = rule("NS-R010").evaluate(ioc_ctx(flows, dns, iocs), {})
    assert {f.entity for f in out} == {"10.0.0.5", "10.0.0.6", "10.0.0.7"}  # .8 queried a *different* domain that merely ends in the same letters
    assert all(f.evidence["metrics"]["matches"][0]["note"] for f in out)


def test_r010_is_silent_without_a_list_and_can_ignore_unanswered_contacts():
    fl = [mkflow("10.0.0.5", "203.0.113.66", 1.0, dport=443)]
    assert rule("NS-R010").evaluate(ioc_ctx(fl, iocs=[]), {}) == []
    lst = [{"kind": "ip", "value": "203.0.113.66", "note": ""}]
    assert len(rule("NS-R010").evaluate(ioc_ctx(fl, iocs=lst), {})) == 1
    assert rule("NS-R010").evaluate(ioc_ctx(fl, iocs=lst), {"ignore_unanswered_connections": True}) == []
    inbound = [mkflow("203.0.113.66", "10.0.0.5", 1.0, dport=22, state="established")]  # the listed IP contacts us: reported against our host
    assert [f.entity for f in rule("NS-R010").evaluate(ioc_ctx(inbound, iocs=lst), {})] == ["10.0.0.5"]


def test_new_rules_are_registered_with_category_recommendations_and_limitations():
    from app.investigation.incidents import RECOMMENDATIONS

    for rid in ("NS-R007", "NS-R008", "NS-R009", "NS-R010"):
        rl = RULES_BY_ID[rid]
        assert rl.limitations and rl.description and rl.category in RECOMMENDATIONS and rl.default_params is not None
