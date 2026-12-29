"""Deployment assets: the systemd unit, the Kubernetes manifests, the install/upgrade scripts and the backup tool.

These tests check the files a careful operator will actually run. They do not pretend to build a container or apply a
cluster (no daemon or cluster exists in this environment), and the ones that execute a script run it in dry-run mode.
"""
from __future__ import annotations

import io
import json
import os
import sqlite3
import subprocess
import sys
import tarfile
from pathlib import Path

import pytest
import yaml

ROOT = Path(__file__).resolve().parents[2]
DEPLOY = ROOT / "deploy"


def test_systemd_unit_is_hardened_and_reads_secrets_from_a_file():
    unit = (DEPLOY / "systemd" / "netshield.service").read_text()
    assert "User=netshield" in unit and "Group=netshield" in unit
    assert "EnvironmentFile=/etc/netshield/netshield.env" in unit, "secrets must come from the environment file, not the unit"
    for directive in ("NoNewPrivileges=true", "ProtectSystem=strict", "ProtectHome=true", "PrivateTmp=true",
                      "RestrictAddressFamilies=", "MemoryDenyWriteExecute=true", "ReadWritePaths=/var/lib/netshield"):
        assert directive in unit, directive
    assert "ExecStart=/opt/netshield/.venv/bin/python -m app.main" in unit
    assert "Restart=on-failure" in unit and "KillSignal=SIGTERM" in unit
    settings = [ln for ln in unit.splitlines() if ln and not ln.lstrip().startswith("#") and not ln.startswith("[")]
    assert not any(ln.startswith("Environment=NETSHIELD_ADMIN_PASSWORD") or ln.startswith("Environment=NETSHIELD_SECRET_KEY") for ln in settings), "no secret value belongs in the unit file"


def test_kubernetes_manifests_parse_and_carry_probes_limits_and_a_locked_down_container():
    docs = list(yaml.safe_load_all((DEPLOY / "kubernetes" / "netshield.yaml").read_text()))
    kinds = {d["kind"] for d in docs}
    assert {"Namespace", "Secret", "PersistentVolumeClaim", "Deployment", "Service", "Ingress"} <= kinds
    dep = next(d for d in docs if d["kind"] == "Deployment")
    spec = dep["spec"]["template"]["spec"]
    assert spec["securityContext"]["runAsNonRoot"] is True
    c = spec["containers"][0]
    assert c["readinessProbe"]["httpGet"]["path"] == "/api/v1/ready"
    assert c["livenessProbe"]["httpGet"]["path"] == "/api/v1/health"
    assert c["resources"]["limits"] and c["resources"]["requests"]
    assert c["securityContext"]["allowPrivilegeEscalation"] is False
    assert c["securityContext"]["readOnlyRootFilesystem"] is True
    assert c["securityContext"]["capabilities"]["drop"] == ["ALL"]
    assert any(v["persistentVolumeClaim"]["claimName"] == "netshield-data" for v in spec["volumes"])
    assert dep["spec"]["strategy"]["type"] == "Recreate", "a ReadWriteOnce volume cannot roll"
    secret = next(d for d in docs if d["kind"] == "Secret")
    assert "NETSHIELD_SECRET_KEY" in secret["stringData"]


def test_the_dockerfile_runs_unprivileged_and_has_a_healthcheck():
    df = (ROOT / "backend" / "Dockerfile").read_text()
    # a numeric uid, created explicitly in the same file: a name could be shadowed by a passwd entry added later, and the
    # deeper checks (health check route, capabilities, secrets in layers) live in test_container_assets.py
    assert "USER 10001:10001" in df and "--uid 10001" in df
    assert "HEALTHCHECK" in df and "/api/v1/health" in df
    assert "NETSHIELD_ADMIN_PASSWORD" not in df, "no credentials baked into the image"


@pytest.mark.parametrize("script", ["scripts/install.sh", "scripts/upgrade.sh"])
def test_shell_scripts_are_syntactically_valid_and_have_a_dry_run(script):
    path = ROOT / script
    assert subprocess.run(["bash", "-n", str(path)], capture_output=True).returncode == 0
    text = path.read_text()
    assert "--dry-run" in text and "set -euo pipefail" in text


def test_install_dry_run_prints_a_plan_and_changes_nothing(tmp_path):
    env = {**os.environ, "PREFIX": str(tmp_path / "opt"), "DATA_DIR": str(tmp_path / "data"), "ETC_DIR": str(tmp_path / "etc")}
    out = subprocess.run(["bash", str(ROOT / "scripts" / "install.sh"), "--dry-run"], capture_output=True, text=True, env=env)
    assert out.returncode == 0, out.stderr
    assert "would run:" in out.stdout
    assert "netshield.env" in out.stdout
    assert not (tmp_path / "opt").exists() and not (tmp_path / "etc").exists(), "a dry run must not create anything"


def test_upgrade_backs_up_before_it_replaces_anything(tmp_path):
    env = {**os.environ, "PREFIX": str(tmp_path / "opt"), "DATA_DIR": str(tmp_path / "data"), "BACKUP_DIR": str(tmp_path / "bak")}
    out = subprocess.run(["bash", str(ROOT / "scripts" / "upgrade.sh"), "--dry-run"], capture_output=True, text=True, env=env)
    assert out.returncode == 0, out.stderr
    text = out.stdout
    assert text.index("backup.py") < text.index("rsync"), "the backup step must come before the code is replaced"
    assert "rolled back" in (ROOT / "scripts" / "upgrade.sh").read_text()


def _make_data_dir(root: Path) -> Path:
    d = root / "data"
    (d / "uploads").mkdir(parents=True)
    db = sqlite3.connect(d / "netshield.db")
    db.execute("CREATE TABLE t(x)")
    db.execute("INSERT INTO t VALUES (1)")
    db.commit()
    db.close()
    (d / "uploads" / "sample.pcap").write_bytes(b"\xd4\xc3\xb2\xa1" + b"0" * 100)
    (d / "secret.key").write_text("a" * 64)
    return d


def test_backup_and_verify_round_trip_excludes_the_secrets_key_by_default(tmp_path):
    d = _make_data_dir(tmp_path)
    out = tmp_path / "b.tar.gz"
    r = subprocess.run([sys.executable, str(ROOT / "scripts" / "backup.py"), "--data-dir", str(d), "--out", str(out), "--verify"],
                       capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr
    decoder = json.JSONDecoder()
    start = max(r.stdout.rfind('{"archive"'), r.stdout.rfind('{\n  "archive"'))
    report, _ = decoder.raw_decode(r.stdout[start:])
    assert report["ok"] is True and report["mismatched"] == [] and report["checked"] >= 2
    with tarfile.open(out) as tar:
        names = tar.getnames()
    assert "data/netshield.db" in names and "manifest.json" in names
    assert not any(n.endswith("secret.key") for n in names), "the secrets key is not in the backup by default"


def test_backup_can_include_the_key_when_asked(tmp_path):
    d = _make_data_dir(tmp_path)
    out = tmp_path / "b2.tar.gz"
    subprocess.run([sys.executable, str(ROOT / "scripts" / "backup.py"), "--data-dir", str(d), "--out", str(out), "--include-secrets-key"],
                   capture_output=True, text=True, check=True)
    with tarfile.open(out) as tar:
        assert any(n.endswith("secret.key") for n in tar.getnames())


def test_verify_rejects_an_archive_with_an_unsafe_path(tmp_path):
    evil = tmp_path / "evil.tar.gz"
    with tarfile.open(evil, "w:gz") as tar:
        payload = b"x"
        info = tarfile.TarInfo("../../etc/passwd")
        info.size = len(payload)
        tar.addfile(info, io.BytesIO(payload))
    sys.path.insert(0, str(ROOT / "scripts"))
    import backup as backup_mod

    with pytest.raises(SystemExit):
        backup_mod.verify(evil)
