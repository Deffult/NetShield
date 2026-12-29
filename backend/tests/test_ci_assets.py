"""The CI assets have to point at things that exist, or the first pull request is where you find out."""
from __future__ import annotations

import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def test_the_workflow_runs_the_real_commands_on_real_paths():
    wf = (ROOT / ".github/workflows/ci.yml").read_text()
    assert "actions/checkout" in wf and "python-version" in wf
    assert "backend/requirements.txt" in wf and (ROOT / "backend/requirements.txt").exists()
    assert "backend/requirements-dev.txt" in wf and (ROOT / "backend/requirements-dev.txt").exists()
    assert "ruff check backend/app backend/tests scripts" in wf
    assert "python -m pytest -q -rs" in wf, "CI must print why a test skipped: green is not the same as everything ran"
    assert "setcap cap_net_raw" in wf and "|| echo" in wf, "the capability grant has to be best effort, not a build failure"
    assert "scripts/coverage_gate.py" in wf and (ROOT / "scripts/coverage_gate.py").exists()
    for line in (ROOT / "backend/requirements-dev.txt").read_text().splitlines():
        line = line.strip()
        if line and not line.startswith("#"):
            assert "==" in line, f"{line} is not pinned"


def test_the_coverage_gate_measures_a_tree_and_enforces_its_threshold(tmp_path):
    (tmp_path / "sample.py").write_text("def add(a, b):\n    return a + b\n\n\ndef unused():\n    return 0\n")
    (tmp_path / "test_sample.py").write_text("from sample import add\n\n\ndef test_add():\n    assert add(1, 2) == 3\n")
    gate = ROOT / "scripts/coverage_gate.py"
    run = subprocess.run([sys.executable, str(gate), "--source", str(tmp_path), "--min", "0", "--", "-q", str(tmp_path)],
                         capture_output=True, text=True, cwd=str(tmp_path))
    assert run.returncode == 0, run.stdout + run.stderr
    assert "coverage:" in run.stdout and "sample.py" in run.stdout
    strict = subprocess.run([sys.executable, str(gate), "--source", str(tmp_path), "--min", "99", "--", "-q", str(tmp_path)],
                            capture_output=True, text=True, cwd=str(tmp_path))
    assert strict.returncode == 1 and "FAIL" in strict.stdout


def test_chunked_measurements_merge_into_one_number(tmp_path):
    """The full suite is measured in chunks; merging must take the best executed count per file, not the last chunk's."""
    gate = ROOT / "scripts/coverage_gate.py"
    a, b = tmp_path / "a.json", tmp_path / "b.json"
    a.write_text('{"percentage": 0, "files": {"x.py": {"executed": 5, "total": 10}}, "threshold": 0}')
    b.write_text('{"percentage": 0, "files": {"x.py": {"executed": 8, "total": 10}, "y.py": {"executed": 1, "total": 10}}, "threshold": 0}')
    out = tmp_path / "merged.json"
    run = subprocess.run([sys.executable, str(gate), "--source", "app", "--min", "0", "--json-out", str(out),
                          "--merge", str(a), str(b)], capture_output=True, text=True)
    assert run.returncode == 0, run.stdout + run.stderr
    assert "45.0%" in run.stdout, run.stdout  # (8 + 1) / (10 + 10)
    import json
    merged = json.loads(out.read_text())
    assert merged["files"]["x.py"] == {"executed": 8, "total": 10}


def test_the_coverage_threshold_is_set_and_documented():
    """The gate must enforce something, and the number must match the measured figure in the docs."""
    import re

    wf = (ROOT / ".github/workflows/ci.yml").read_text()
    run_lines = [line for line in wf.splitlines() if "coverage_gate.py --source backend/app" in line and not line.strip().startswith("#")]
    assert len(run_lines) == 1, run_lines
    assert "--min 0" not in run_lines[0], "the coverage gate still only reports; it must enforce a threshold"
    threshold = int(re.search(r"--min (\d+)", run_lines[0]).group(1))
    docs = (ROOT / "docs/COVERAGE.md").read_text()
    measured = float(re.search(r"Measured line coverage of `backend/app` \| \*\*([\d.]+)%\*\*", docs).group(1))
    assert threshold == int(measured - 2), (threshold, measured)
    assert str(threshold) in docs, "the threshold in CI is not the one documented"
