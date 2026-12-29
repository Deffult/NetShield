"""The secret scanner: it catches what it must, stays quiet about what it must, and never prints a value.

A scanner with only positive tests gets muted; one that flags every hash and placeholder gets ignored. Both directions are
asserted here, plus the two properties that make the output safe to read in a CI log: the value is masked, and allowlisting
is an explicit marker on the line.
"""
from __future__ import annotations

import json
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
sys.path.insert(0, str(ROOT / "scripts"))

import scan_secrets as scan  # noqa: E402


def test_the_corpus_passes_in_both_directions_and_is_not_empty():
    out = scan.check_corpus()
    assert out["ok"], out["problems"]
    assert out["must_catch_files"] >= 5 and out["must_not_flag_files"] >= 5, "a thin corpus proves little"
    assert out["findings_in_corpus"] >= out["must_catch_files"], "every must-catch file should produce at least one finding"


def test_every_must_catch_file_is_caught_by_the_rule_it_names():
    manifest = json.loads((scan.CORPUS / "manifest.json").read_text())
    missed = []
    for name, expected in manifest["must_catch"].items():
        found = {f["rule"] for f in scan.scan_text((scan.CORPUS / "must_catch" / name).read_text(), path=name)}
        for rule in expected:
            if rule not in found:
                missed.append(f"{name} -> {rule} (caught {sorted(found)})")
    assert not missed, missed


def test_no_must_not_flag_file_is_flagged():
    manifest = json.loads((scan.CORPUS / "manifest.json").read_text())
    noisy = {}
    for name in manifest["must_not_flag"]:
        found = scan.scan_text((scan.CORPUS / "must_not_flag" / name).read_text(), path=name)
        if found:
            noisy[name] = sorted({f["rule"] for f in found})
    assert not noisy, noisy


def test_the_allowlist_marker_is_what_suppresses_a_hit():
    """Prove the marker works by showing the same line is caught without it."""
    # built at run time so this file does not itself contain the shape it is testing
    line = "api" + '_key = "' + "a8f5f167f44f4964e6c998dee827110c" + '"'
    assert scan.scan_text(line), "the rule must catch this without a marker"
    assert scan.scan_text(line + "  # pragma: allowlist secret") == []
    # a marker anywhere on the line is enough, and it does not suppress a different line
    assert scan.scan_text(line + "  # pragma: allowlist secret\n" + line)


def test_a_finding_never_carries_the_secret_value():
    secret = "AKIA" + "IOSFODNN7EXAMPLQ"
    findings = scan.scan_text("AWS_ACCESS_KEY_ID=" + secret)
    assert findings
    rendered = json.dumps(findings)
    assert secret not in rendered, "a finding must never echo the credential into a log"
    assert findings[0]["preview"].startswith("AKIA") and "*" in findings[0]["preview"]


def test_the_repository_itself_is_clean():
    """The gate CI runs: no credential-looking string anywhere in the tracked source."""
    findings = scan.scan_repository()
    assert findings == [], "\n".join(f"{f['path']}:{f['line']} {f['rule']} {f['preview']}" for f in findings)


def test_a_placeholder_or_a_mask_is_not_a_finding():
    for text in ('password = "***redacted***"', 'token: "your-token-here"', 'secret = "changeme"',
                 "sha256: 9f86d081884c7d659a2feaa0c55ad015a3bf4f1b2b0b822cd15d6c15b0f00a08",
                 "https://user@example.test/path", "redis://localhost:6379/0"):
        assert scan.scan_text(text) == [], text


def test_an_unreadable_or_binary_path_is_skipped_rather_than_crashing(tmp_path):
    binary = tmp_path / "blob.png"
    binary.write_bytes(b"\x89PNG\r\n\x1a\n" + b"AKIA" + b"IOSFODNN7EXAMPLQ")
    assert scan.scan_paths([binary]) == []
