"""The dependency gate: it can fail, it refuses an unpinned set, and its record cannot go stale quietly."""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))

import check_dependencies as gate  # noqa: E402


def test_the_committed_record_matches_the_pins_and_carries_no_advisory():
    out = gate.check(ROOT / "docs" / "dependency-audit.json")
    assert out["ok"], out["summary"]
    assert out["packages_checked"] >= 5, "the gate must actually be checking the pinned set"
    assert out["drift"] == [] and out["advisories"] == {}


def test_the_record_says_what_it_does_not_cover():
    """An audit that only states what it checked invites the reader to assume it covered everything."""
    doc = json.loads((ROOT / "docs" / "dependency-audit.json").read_text())
    assert doc["recorded_at"] and doc["source"] and doc["tool"]
    assert "transitive" in doc["does_not_cover"].lower()
    assert "pinned" in doc["covers"].lower()


def test_an_unpinned_requirement_is_refused(tmp_path):
    f = tmp_path / "requirements.txt"
    f.write_text("requests>=2.31\nflask==3.0.0\n")
    with pytest.raises(gate.GateError) as err:
        gate.parse_pins((f,))
    assert "not pinned" in str(err.value)
    # a range cannot be audited: the version installed tomorrow is not the version checked today
    f.write_text("requests~=2.31\n")
    with pytest.raises(gate.GateError):
        gate.parse_pins((f,))


def test_a_bumped_added_or_removed_dependency_is_drift(tmp_path):
    snapshot = tmp_path / "audit.json"
    doc = {"recorded_at": "2026-01-01T00:00:00Z", "packages": {
        "alpha": {"version": "1.0", "checked": True, "vulnerabilities": []},
        "beta": {"version": "2.0", "checked": True, "vulnerabilities": []}}}
    snapshot.write_text(json.dumps(doc))
    req = tmp_path / "requirements.txt"
    req.write_text("alpha==1.1\n")

    original = gate.PIN_FILES
    gate.PIN_FILES = (req,)
    try:
        out = gate.check(snapshot)
    finally:
        gate.PIN_FILES = original
    assert out["ok"] is False
    joined = " ".join(out["drift"])
    assert "alpha" in joined and "1.0" in joined and "1.1" in joined, out["drift"]
    assert "beta" in joined, "a dependency that vanished from the pins is drift too"


def test_an_advisory_in_the_record_fails_the_gate(tmp_path):
    snapshot = tmp_path / "audit.json"
    snapshot.write_text(json.dumps({"recorded_at": "2026-01-01T00:00:00Z", "packages": {
        "alpha": {"version": "1.0", "checked": True,
                  "vulnerabilities": [{"id": "GHSA-test-0001", "aliases": ["CVE-0000-0001"], "summary": "test advisory"}]}}}))
    req = tmp_path / "requirements.txt"
    req.write_text("alpha==1.0\n")
    original = gate.PIN_FILES
    gate.PIN_FILES = (req,)
    try:
        out = gate.check(snapshot)
    finally:
        gate.PIN_FILES = original
    assert out["ok"] is False and "alpha" in out["advisories"]
    assert "GHSA-test-0001" in json.dumps(out["advisories"])


def test_an_empty_record_is_refused_rather_than_passing(tmp_path):
    snapshot = tmp_path / "audit.json"
    snapshot.write_text(json.dumps({"recorded_at": "2026-01-01T00:00:00Z", "packages": {}}))
    with pytest.raises(gate.GateError) as err:
        gate.check(snapshot)
    assert "no packages" in str(err.value)


def test_recording_writes_a_verdict_per_package_without_needing_the_network(tmp_path):
    """The record path is exercised with an injected fetcher, so the suite never depends on OSV being reachable."""
    snapshot = tmp_path / "audit.json"

    def fake(name: str, version: str):
        return [] if name == "alpha" else [{"id": "GHSA-fake-1", "aliases": [], "summary": "pretend", "severity": "HIGH"}]

    req = tmp_path / "requirements.txt"
    req.write_text("alpha==1.0\nbeta==2.0\n")
    original = gate.PIN_FILES
    gate.PIN_FILES = (req,)
    try:
        doc = gate.record(snapshot, fetcher=fake)
    finally:
        gate.PIN_FILES = original
    assert set(doc["packages"]) == {"alpha", "beta"}
    assert doc["packages"]["alpha"]["vulnerabilities"] == []
    assert doc["packages"]["beta"]["vulnerabilities"][0]["id"] == "GHSA-fake-1"
    assert all(v["checked"] for v in doc["packages"].values())
    assert json.loads(snapshot.read_text())["recorded_at"] == doc["recorded_at"]
