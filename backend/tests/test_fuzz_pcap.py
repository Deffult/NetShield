"""The fuzz harness has to be able to fail, and the readers have to survive a short campaign."""
from __future__ import annotations

import importlib.util
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def _harness():
    spec = importlib.util.spec_from_file_location("fuzz_pcap", ROOT / "scripts/fuzz_pcap.py")
    mod = importlib.util.module_from_spec(spec)
    sys.modules["fuzz_pcap"] = mod
    spec.loader.exec_module(mod)
    return mod


def test_a_short_campaign_finds_no_crashes_or_hangs():
    result = _harness().run(iterations=120, seed=99)
    assert result["crashes"] == [], result["crashes"]
    assert result["hangs"] == [], result["hangs"]
    assert result["accepted"] + result["rejected"] == 120
    assert result["rejected"] > 0, "the harness must actually produce invalid files, or it proves nothing"
    assert result["slowest_case_seconds"] < 5.0


def test_the_harness_is_deterministic_and_reports_a_failure_it_would_catch():
    mod = _harness()
    a = mod.run(iterations=40, seed=5)
    b = mod.run(iterations=40, seed=5)
    assert (a["accepted"], a["rejected"]) == (b["accepted"], b["rejected"]), "same seed must give the same corpus"
    from app.processing import pcapio

    original = pcapio.read_packets

    def boom(path: str):
        raise MemoryError("simulated parser failure")

    pcapio.read_packets = boom
    try:
        caught = mod.run(iterations=5, seed=1)
    finally:
        pcapio.read_packets = original
    assert len(caught["crashes"]) == 5 and caught["crashes"][0]["type"] == "MemoryError"
