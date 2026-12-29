"""Periodicity-scored beaconing (NS-R012) and DNS tunnelling with entropy/volume evidence (NS-R013)."""
from __future__ import annotations

import random
from pathlib import Path
from typing import Any

from app.core.config import Settings
from app.detection.engine import run_detection
from app.detection.rules.dns_tunnel import DnsTunnel, encoded_bytes
from app.detection.rules.periodicity import BeaconPeriodicity, periodicity_score
from app.processing.pcapio import PcapWriter
from app.services.pipeline import process_capture
from app.testdata import generator as g
from app.testdata.generator import SCENARIOS, write_scenario

T0 = g.T0


def _detect(tmp_path: Path, name: str, params: dict[str, dict[str, Any]] | None = None) -> dict[str, list[Any]]:
    path = str(tmp_path / f"{name}.pcap")
    write_scenario(SCENARIOS[name](101), path)
    ctx = process_capture(path, Settings(data_dir=tmp_path / "d")).ctx
    det = run_detection(ctx, params or {})
    assert not det.rule_errors, det.rule_errors
    out: dict[str, list[Any]] = {}
    for f in det.findings:
        out.setdefault(f.rule_id, []).append(f)
    return out


# ---------------------------------------------------------------- periodicity scoring
def test_a_perfect_timer_scores_near_the_top():
    times = [T0 + 60 + 30 * k for k in range(20)]
    s = periodicity_score(times)
    assert s["score"] >= 95 and s["period_s"] == 30 and s["phase_coherence"] == 1.0 and s["jitter_robust_cv"] == 0


def test_random_gaps_score_low_even_with_a_stable_mean():
    rng = random.Random(7)
    t, times = T0, []
    for _ in range(40):
        t += rng.expovariate(1 / 30)
        times.append(t)
    s = periodicity_score(times)
    assert s["score"] < 30, s


def test_jittered_beacon_still_scores_high_because_the_clock_shows():
    rng = random.Random(11)
    times, t = [], T0
    for _ in range(30):
        t += 30 * rng.uniform(0.8, 1.2)
        times.append(t)
    s = periodicity_score(times)
    assert s["score"] >= 45, s  # a jittered timer lands in the 45-70 band, above the default threshold
    assert s["jitter_robust_cv"] > 0.05  # jitter is visible in the components


def test_missed_beats_are_tolerated_by_the_on_clock_component():
    times, t = [], T0
    for k in range(20):
        t += 30 if k % 4 else 60  # every fourth beat is skipped
        times.append(t)
    s = periodicity_score(times)
    assert s["on_clock_fraction"] >= 0.9, s


# ---------------------------------------------------------------- NS-R012 on captures
def test_ns_r012_finds_the_beacon_and_ignores_benign_periodic_traffic(tmp_path):
    hit = _detect(tmp_path, "05_beacon")
    assert "NS-R012" in hit, hit.keys()
    f = hit["NS-R012"][0]
    assert f.entity == "192.168.1.11"
    assert f.evidence["metrics"]["period_s"] >= 25
    assert f.evidence["indicators"][0]["name"] == "periodicity_score"
    quiet = _detect(tmp_path, "08_benign_periodic")
    assert "NS-R012" not in quiet  # NTP is on a benign port and the app poll is too jittery to be coherent


def test_ns_r012_threshold_is_configurable(tmp_path):
    strict = _detect(tmp_path, "05_beacon", {"NS-R012": {"params": {"score_threshold": 101}}})
    assert "NS-R012" not in strict
    loose = _detect(tmp_path, "08_benign_periodic", {"NS-R012": {"params": {"score_threshold": 20, "benign_ports": [], "min_connections": 5}}})
    assert "NS-R012" in loose  # the rule is honest about being tunable, and the components are visible either way


def test_ns_r012_evidence_carries_the_components(tmp_path):
    f = _detect(tmp_path, "05_beacon")["NS-R012"][0]
    m = f.evidence["metrics"]
    for key in ("score", "period_s", "jitter_robust_cv", "phase_coherence", "on_clock_fraction", "coverage", "offsets_s"):
        assert key in m, key
    assert len(m["offsets_s"]) > 0


# ---------------------------------------------------------------- NS-R013
def test_encoded_bytes_counts_only_labels_outside_the_registrable_domain():
    assert encoded_bytes("abcdefghij.www.example.com", "example.com") == len("abcdefghij") + len("www")
    assert encoded_bytes("www.example.com", "example.com") == 3  # a single label outside the base: small, not zero


def test_ns_r013_finds_the_tunnelling_shaped_traffic_with_volume_and_entropy_evidence(tmp_path):
    hit = _detect(tmp_path, "04_dns_anomaly")
    assert "NS-R013" in hit, hit.keys()
    f = hit["NS-R013"][0]
    m = f.evidence["metrics"]
    assert m["encoded_bytes"] >= 6000 and m["mean_entropy"] >= 3.4
    assert m["unique_names"] >= 40
    assert sum(1 for i in f.evidence["indicators"] if i["met"]) >= 3
    assert m["sample_names"] and m["per_minute"]


def test_ns_r013_is_quiet_on_ordinary_browsing(tmp_path):
    assert "NS-R013" not in _detect(tmp_path, "01_normal_browsing")
    assert "NS-R013" not in _detect(tmp_path, "08_benign_periodic")


def test_ns_r013_recognises_a_txt_record_tunnel(tmp_path):
    """A hand-built tunnel: 120 TXT queries with 40-byte encoded labels, never resolving."""
    b = g.Builder(4242)
    b.arp_baseline(g.LAN + [53], T0)
    b.normal(g.LAN, T0 + 1, T0 + 200)
    rng = random.Random(9)
    t = T0 + 210
    for _ in range(160):
        payload = "".join(rng.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(50))
        b.dns_lookup(t, 13, f"{payload}.t.example-tunnel.test", qtype=16, rcode=3)
        t += 0.4
    path = str(tmp_path / "tunnel.pcap")
    with PcapWriter(path) as w:
        for rec in b.sorted():
            w.write(rec[0], rec[1], rec[2] if len(rec) > 2 else None)
    ctx = process_capture(path, Settings(data_dir=tmp_path / "d")).ctx
    det = run_detection(ctx)
    assert not det.rule_errors, det.rule_errors
    hits = [f for f in det.findings if f.rule_id == "NS-R013"]
    assert hits, [f.rule_id for f in det.findings]
    assert hits[0].entity == "192.168.1.13"
    assert "TXT" in hits[0].evidence["metrics"]["qtypes"]
    assert hits[0].evidence["metrics"]["encoded_bytes"] > 6000


def test_dns_lookup_supports_qtype():
    """The generator helper must be able to build TXT queries for the tunnel test above."""
    import inspect

    assert "qtype" in inspect.signature(g.Builder.dns_lookup).parameters
