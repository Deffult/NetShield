"""The load script must produce a real report, or the published numbers are unattributable."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def test_the_load_script_runs_and_reports_what_it_measured(tmp_path):
    out = tmp_path / "load.json"
    run = subprocess.run([sys.executable, str(ROOT / "scripts/load_test.py"), "--read-requests", "20", "--concurrency", "4",
                          "--analysis-jobs", "2", "--json-out", str(out)],
                         capture_output=True, text=True, cwd=str(ROOT / "backend"), timeout=300)
    assert run.returncode == 0, run.stdout[-2000:] + run.stderr[-2000:]
    data = json.loads(out.read_text())
    assert data["reads"]["findings"]["requests"] == 20
    assert data["reads"]["findings"]["p95_ms"] >= data["reads"]["findings"]["p50_ms"] > 0
    assert data["analysis"]["jobs"] == 2 and data["analysis"]["job_mean_seconds"] > 0
    assert data["machine"]["python"] and data["machine"]["cpu_count"]
    assert "not a saturation test" in data["method"]["caveat"]
    assert data["large_capture"] is None, "no large capture unless asked for"


def test_the_published_numbers_have_their_method_beside_them():
    doc = (ROOT / "docs/PERFORMANCE.md").read_text()
    results = json.loads((ROOT / "docs/load-results.json").read_text())
    assert "## Machine" in doc and "## The command" in doc and "What this does not measure" in doc
    assert results["machine"]["platform"] in doc
    assert f"{results['reads']['findings']['p95_ms']} ms" in doc
    assert f"{results['analysis']['jobs_per_minute']}" in doc
