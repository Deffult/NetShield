"""The detection regression corpus: it matches today, and it fails loudly when a rule change moves a result."""
from __future__ import annotations

import json
from pathlib import Path

import pytest

from app.regression import corpus

MANIFEST = Path(__file__).resolve().parents[2] / "corpus" / "manifest.json"


def _manifest_copy(tmp_path: Path) -> Path:
    data = json.loads(MANIFEST.read_text())
    p = tmp_path / "manifest.json"
    p.write_text(json.dumps(data, indent=2))
    return p


def test_the_committed_corpus_matches_and_covers_both_directions(tmp_path):
    out = corpus.run(MANIFEST, workdir=tmp_path)
    assert out["ok"], out["summary"]
    assert out["total"] >= 5
    data = json.loads(MANIFEST.read_text())
    for capture in data["captures"]:
        assert capture["why"], f"{capture['name']} does not say why its findings are expected"
        assert capture.get("sha256"), f"{capture['name']} does not pin the bytes it was recorded against"
    # a corpus that only ever expects silence, or only ever expects findings, proves nothing
    assert any(c["expect"] for c in data["captures"]), "no capture expects a finding"
    assert any(not c["expect"] for c in data["captures"]), "no capture is required to stay silent"


def test_a_threshold_change_that_blinds_a_rule_fails_loudly(tmp_path):
    """The property the corpus exists for: raise a rule's threshold past its traffic and the gate must say so."""
    out = corpus.run(MANIFEST, workdir=tmp_path, only=["port_scan"],
                     rule_edit={"NS-R001": {"min_unique_ports": 5000, "slow_min_unique_ports": 5000}})
    assert out["ok"] is False and out["failed"] == 1
    result = out["captures"][0]
    assert "NS-R001" in result["missing"], result
    assert "went blind" in result["message"] and "NS-R001" in out["summary"]
    assert result["found"] == {} or "NS-R001" not in result["found"]


def test_a_rule_that_fires_without_an_expectation_is_a_failure(tmp_path):
    path = _manifest_copy(tmp_path)
    data = json.loads(path.read_text())
    scan = next(c for c in data["captures"] if c["name"] == "port_scan")
    scan["expect"] = [e for e in scan["expect"] if e["rule_id"] != "NS-R001"]
    path.write_text(json.dumps(data, indent=2))
    out = corpus.run(path, workdir=tmp_path, only=["port_scan"])
    assert out["ok"] is False
    result = out["captures"][0]
    assert "NS-R001" in result["extra"] and "new noise" in result["message"], result


def test_an_expectation_that_stops_firing_is_reported_as_missing(tmp_path):
    path = _manifest_copy(tmp_path)
    data = json.loads(path.read_text())
    benign = next(c for c in data["captures"] if c["name"] == "benign_browsing")
    benign["expect"] = [{"rule_id": "NS-R001", "count": 1}]
    path.write_text(json.dumps(data, indent=2))
    out = corpus.run(path, workdir=tmp_path, only=["benign_browsing"])
    assert out["ok"] is False
    result = out["captures"][0]
    assert result["missing"] == ["NS-R001"] and "went blind" in result["message"]


def test_a_capture_whose_bytes_changed_is_refused_not_compared(tmp_path):
    path = _manifest_copy(tmp_path)
    data = json.loads(path.read_text())
    data["captures"][0]["sha256"] = "0" * 64
    path.write_text(json.dumps(data, indent=2))
    out = corpus.run(path, workdir=tmp_path, only=[data["captures"][0]["name"]])
    assert out["ok"] is False
    result = out["captures"][0]
    assert result.get("hash_mismatch") and "bytes changed" in result["message"], result
    assert "found" not in result, "a changed capture must not be compared against the old expectations at all"


def test_recording_a_new_expectation_needs_a_reason_and_is_logged(tmp_path):
    path = _manifest_copy(tmp_path)
    data = json.loads(path.read_text())
    scan = next(c for c in data["captures"] if c["name"] == "port_scan")
    scan["expect"] = []
    path.write_text(json.dumps(data, indent=2))
    with pytest.raises(corpus.CorpusError):
        corpus.update(path, "short", workdir=tmp_path)
    out = corpus.update(path, "NS-R001 was split into two findings in this change", workdir=tmp_path)
    assert out["changes"], "the change list must say what moved"
    updated = json.loads(path.read_text())
    scan = next(c for c in updated["captures"] if c["name"] == "port_scan")
    assert {e["rule_id"] for e in scan["expect"]} >= {"NS-R001"}
    log = Path(out["changelog"]).read_text()
    assert "NS-R001 was split into two findings in this change" in log and "Reason:" in log
    # the re-recorded manifest now passes
    again = corpus.run(path, workdir=tmp_path, only=["port_scan"])
    assert again["ok"], again["summary"]
