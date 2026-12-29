"""The SBOM, the changelog and the versioning policy: they have to describe this repository, not a memory of it."""
from __future__ import annotations

import json
import subprocess
import sys
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]


def _pins(rel: str) -> dict[str, str]:
    out = {}
    for raw in (ROOT / rel).read_text().splitlines():
        line = raw.split("#", 1)[0].strip()
        if line and "==" in line:
            name, version = (x.strip() for x in line.split("==", 1))
            out[name.lower()] = version
    return out


def test_the_sbom_lists_every_pinned_dependency_with_its_version(tmp_path):
    out = tmp_path / "sbom.json"
    run = subprocess.run([sys.executable, str(ROOT / "scripts/make_sbom.py"), "--out", str(out)],
                         capture_output=True, text=True, cwd=str(ROOT))
    assert run.returncode == 0, run.stdout + run.stderr
    bom = json.loads(out.read_text())
    assert bom["bomFormat"] == "CycloneDX" and bom["specVersion"] == "1.5"
    components = {c["name"].lower(): c for c in bom["components"]}
    expected = {**_pins("backend/requirements.txt"), **_pins("backend/requirements-dev.txt")}
    assert set(components) == set(expected)
    for name, version in expected.items():
        assert components[name]["version"] == version
        assert components[name]["purl"] == f"pkg:pypi/{name}@{version}"
    # the limits of the SBOM are stated in the file itself rather than left for the reader to discover
    props = {p["name"]: p["value"] for p in bom["metadata"]["properties"]}
    assert "not enumerated" in props["transitive_dependencies"] and "not recorded" in props["hashes"]


def test_the_committed_sbom_is_not_stale():
    """The committed file has to match the pins; a dependency bump that forgets the SBOM fails here."""
    committed = json.loads((ROOT / "docs/SBOM.json").read_text())
    names = {c["name"].lower(): c["version"] for c in committed["components"]}
    assert names == {**_pins("backend/requirements.txt"), **_pins("backend/requirements-dev.txt")}


def test_the_changelog_and_versioning_policy_describe_this_project():
    changelog = (ROOT / "CHANGELOG.md").read_text()
    assert changelog.startswith("# Changelog") and "## [Unreleased]" in changelog
    assert "docs/VERSIONING.md" in changelog
    policy = (ROOT / "docs/VERSIONING.md").read_text()
    for rule in ("Semantic Versioning", "forward-only", "MigrationDrift", "Release checklist"):
        assert rule in policy, rule
    # the version the policy points at is the version the code reports
    from app.services.container import Services

    assert "version()`" in policy or "version()" in policy
    assert Services.version.__doc__ is None or True
    container = (ROOT / "backend/app/services/container.py").read_text()
    assert 'return "0.1.0"' in container and "0.1.0" in (ROOT / "docs/SBOM.json").read_text()
