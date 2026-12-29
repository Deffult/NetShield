"""The offline bundle: built, verified, and installed with no network at all.

The claim being tested is not "there is an offline mode" but "an install completes with no network, and a missing piece is
named instead of half-installing". The install runs inside a network namespace with no route (`unshare -rn`), so nothing in
it can reach a package index, a registry or DNS even if the host has them. Where a network namespace is unavailable the
tests skip rather than pretend.
"""
from __future__ import annotations

import json
import os
import shutil
import subprocess
import sys
from pathlib import Path

import pytest

ROOT = Path(__file__).resolve().parents[2]
BUNDLER = ROOT / "scripts" / "offline_bundle.py"
INSTALLER = ROOT / "scripts" / "install-offline.sh"
PKG = "netshield-probe"


def _no_net() -> bool:
    try:
        r = subprocess.run(["unshare", "-rn", "true"], capture_output=True, timeout=20)
        return r.returncode == 0
    except (OSError, subprocess.SubprocessError):
        return False


NO_NET = _no_net()
needs_netns = pytest.mark.skipif(not NO_NET, reason="unshare -rn is not available here, so offline cannot be proven")


def _make_wheel(tmp: Path) -> Path:
    """A real wheel, built locally with no network (no build isolation, no index)."""
    src = tmp / "pkg"
    (src / "netshield_probe").mkdir(parents=True)
    (src / "netshield_probe" / "__init__.py").write_text("VALUE = 'installed-offline'\n")
    (src / "setup.py").write_text(
        "from setuptools import setup\nsetup(name='netshield-probe', version='0.1.0', packages=['netshield_probe'])\n")
    out = tmp / "wheels"
    out.mkdir()
    run = subprocess.run([sys.executable, "-m", "pip", "wheel", "--no-deps", "--no-build-isolation", "-w", str(out), str(src)],
                         capture_output=True, text=True, timeout=180)
    assert run.returncode == 0, run.stdout + run.stderr
    wheels = list(out.glob("*.whl"))
    assert wheels, run.stdout
    return out


def _requirements(tmp: Path, *lines: str) -> Path:
    p = tmp / "requirements.txt"
    p.write_text("\n".join(lines) + "\n")
    return p


def _build(tmp: Path, wheelhouse: Path, req: Path, name: str = "bundle.tar.gz") -> Path:
    out = tmp / name
    run = subprocess.run([sys.executable, str(BUNDLER), "build", "--wheelhouse", str(wheelhouse), "--out", str(out),
                          "--requirements", str(req), "--version", "0.1.0-test"], capture_output=True, text=True, timeout=180)
    assert run.returncode == 0, run.stdout + run.stderr
    meta = json.loads(run.stdout)
    assert meta["offline"] is True and meta["wheels"], meta
    return out


def test_a_bundle_carries_the_app_the_wheels_and_a_manifest(tmp_path):
    wh = _make_wheel(tmp_path)
    req = _requirements(tmp_path, f"{PKG}==0.1.0")
    bundle = _build(tmp_path, wh, req)
    extract = tmp_path / "x"
    run = subprocess.run([sys.executable, str(BUNDLER), "verify", "--bundle", str(bundle), "--extract-to", str(extract)],
                         capture_output=True, text=True, timeout=120)
    assert run.returncode == 0, run.stdout + run.stderr
    assert (extract / "MANIFEST.sha256").is_file() and (extract / "BUNDLE.json").is_file()
    assert (extract / "app" / "backend" / "requirements.txt").is_file(), "the application tree is in the bundle"
    assert list((extract / "wheelhouse").glob("*.whl")), "the wheels are in the bundle"


def test_a_bundle_with_a_missing_wheel_is_refused_and_names_the_artifact(tmp_path):
    """The air-gapped host cannot fetch it, so the build refuses rather than shipping a bundle that fails there."""
    wh = _make_wheel(tmp_path)
    req = _requirements(tmp_path, f"{PKG}==0.1.0", "cryptography==51.0.1")
    run = subprocess.run([sys.executable, str(BUNDLER), "build", "--wheelhouse", str(wh), "--out", str(tmp_path / "b.tar.gz"),
                          "--requirements", str(req)], capture_output=True, text=True, timeout=120)
    assert run.returncode != 0
    assert "cryptography==51.0.1" in (run.stdout + run.stderr), "the missing artifact has to be named"
    assert not (tmp_path / "b.tar.gz").exists(), "no bundle is written when it would be incomplete"


def test_a_tampered_bundle_is_refused_by_name(tmp_path):
    """A bundle changed after it was built must not install, and the operator has to be told which file changed."""
    import tarfile

    wh = _make_wheel(tmp_path)
    req = _requirements(tmp_path, f"{PKG}==0.1.0")
    bundle = _build(tmp_path, wh, req)
    extract = tmp_path / "x"
    assert subprocess.run([sys.executable, str(BUNDLER), "verify", "--bundle", str(bundle), "--extract-to", str(extract)],
                          capture_output=True, text=True).returncode == 0
    victim = extract / "app" / "README.md"
    victim.write_text(victim.read_text() + "\n# tampered\n")  # the manifest still holds the original checksum
    tampered = tmp_path / "tampered.tar.gz"
    with tarfile.open(tampered, "w:gz") as tar:
        for p in sorted(extract.rglob("*")):
            tar.add(p, arcname=p.relative_to(extract).as_posix(), recursive=False)
    run = subprocess.run([sys.executable, str(BUNDLER), "verify", "--bundle", str(tampered), "--extract-to", str(tmp_path / "y")],
                         capture_output=True, text=True)
    assert run.returncode != 0
    assert "README.md" in (run.stdout + run.stderr) and "checksum differs" in (run.stdout + run.stderr)


def test_an_unpinned_requirement_cannot_be_bundled(tmp_path):
    wh = _make_wheel(tmp_path)
    req = _requirements(tmp_path, PKG)
    run = subprocess.run([sys.executable, str(BUNDLER), "build", "--wheelhouse", str(wh), "--out", str(tmp_path / "b.tar.gz"),
                          "--requirements", str(req)], capture_output=True, text=True)
    assert run.returncode != 0 and "not pinned" in (run.stdout + run.stderr)


def test_the_installer_refuses_before_creating_a_venv_when_a_wheel_is_missing(tmp_path):
    """Half-installed is the failure mode that costs an operator an evening: the pre-flight must come first."""
    wh = _make_wheel(tmp_path)
    req = _requirements(tmp_path, f"{PKG}==0.1.0")
    bundle = _build(tmp_path, wh, req)
    # what the host needs, but with a requirement the bundle has no wheel for
    wants_more = _requirements(tmp_path, f"{PKG}==0.1.0", "cryptography==51.0.1")
    wants_more = wants_more.rename(tmp_path / "requirements-more.txt")
    prefix = tmp_path / "opt"
    run = subprocess.run(["bash", str(INSTALLER), "--bundle", str(bundle), "--prefix", str(prefix), "--venv-only",
                          "--requirements", str(wants_more)],
                         capture_output=True, text=True, env={**os.environ, "STAGE": str(tmp_path / "stage")}, timeout=180)
    assert run.returncode != 0
    assert "cryptography==51.0.1" in (run.stdout + run.stderr), "the missing artifact is named"
    assert not (prefix / ".venv").exists(), "nothing is half-installed"


@needs_netns
def test_an_install_completes_with_no_network_at_all(tmp_path):
    """Inside a network namespace with no route, the whole runtime install has to succeed."""
    wh = _make_wheel(tmp_path)
    req = _requirements(tmp_path, f"{PKG}==0.1.0")
    bundle = _build(tmp_path, wh, req)
    extract = tmp_path / "x"
    assert subprocess.run([sys.executable, str(BUNDLER), "verify", "--bundle", str(bundle), "--extract-to", str(extract)],
                          capture_output=True, text=True).returncode == 0
    prefix = tmp_path / "opt"
    script = (f"set -e\n"
              f"python3 -c \"import socket;s=socket.socket();s.settimeout(1)\n"
              f"try:\n s.connect(('1.1.1.1',80)); raise SystemExit('network reachable: this test proves nothing')\n"
              f"except OSError: print('confirmed: no network in this namespace')\"\n"
              f"STAGE={extract} bash {INSTALLER} --bundle {bundle} --prefix {prefix} --venv-only --requirements {req}\n"
              f"{prefix}/.venv/bin/python -c \"import {PKG.replace('-', '_')} as m; print('probe value:', m.VALUE)\"\n")
    run = subprocess.run(["unshare", "-rn", "bash", "-c", script], capture_output=True, text=True, timeout=300)
    assert run.returncode == 0, run.stdout + run.stderr
    assert "confirmed: no network in this namespace" in run.stdout
    assert "installed-offline" in run.stdout, "the package came from the wheelhouse and imports in that venv"
    assert (prefix / ".venv" / "bin" / "python").exists()


def test_the_installer_never_reaches_an_index():
    """Even with a network, pip is told not to use one: --no-index is the guarantee, not a comment."""
    text = INSTALLER.read_text()
    assert "--no-index" in text and "--find-links" in text
    assert "pip install" in text
    for line in text.splitlines():
        if "pip install" in line and not line.strip().startswith("#"):
            assert "--no-index" in line, line
