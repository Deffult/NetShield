"""Data lifecycle: project export/import, retention dry-run, and the backup/restore pair."""
from __future__ import annotations

import io
import json
import sqlite3
import subprocess
import sys
import tarfile
from pathlib import Path

ROOT = Path(__file__).resolve().parents[2]
A = "/api/v1"


def test_project_export_then_import_reproduces_the_results(server, scenario_dir):
    cap, _ = server.analyze_file(scenario_dir / "10_mixed.pcap")
    st, bundle, headers = server.request("GET", f"{A}/projects/{cap['project_id']}/export")
    assert st == 200, bundle
    assert bundle["bundle_version"] == 1
    assert bundle["captures"] and bundle["findings"] and bundle["incidents"]
    assert any("sha256" in n for n in bundle["bundle_notes"])
    assert "attachment" in headers.get("content-disposition", "")
    st, out, _ = server.request("POST", f"{A}/projects/import?name=Imported", {"bundle": bundle})
    assert st == 201, out
    assert out["imported"]["findings"] == len(bundle["findings"])
    assert out["imported"]["incidents"] == len(bundle["incidents"])
    pid = out["project_id"]
    st, imported_findings, _ = server.request("GET", f"{A}/findings?project_id={pid}")
    assert imported_findings["total"] == len(bundle["findings"])
    st, imported_caps, _ = server.request("GET", f"{A}/captures?project_id={pid}")
    assert imported_caps["total"] == len(bundle["captures"])
    assert all(c["status"] == "imported" for c in imported_caps["items"])


def test_import_refuses_a_name_clash_and_a_wrong_bundle_version(server, scenario_dir):
    cap, _ = server.analyze_file(scenario_dir / "02_port_scan.pcap")
    bundle = server.request("GET", f"{A}/projects/{cap['project_id']}/export")[1]
    st, body, _ = server.request("POST", f"{A}/projects/import", {"bundle": bundle})
    assert st == 409 and "already exists" in json.dumps(body)
    bundle["bundle_version"] = 99
    st, body, _ = server.request("POST", f"{A}/projects/import?name=Other", {"bundle": bundle})
    assert st == 422 and "version" in json.dumps(body)


def test_retention_dry_run_reports_without_deleting(server, scenario_dir):
    cap, _ = server.analyze_file(scenario_dir / "01_normal_browsing.pcap")
    server.request("PATCH", f"{A}/settings", {"retention_days": 1})
    db = server.app.state.svc.db
    db.execute("UPDATE capture_sessions SET created_at=? WHERE id=?", (1.0, cap["id"]))
    st, preview, _ = server.request("POST", f"{A}/maintenance/purge?dry_run=1")
    assert st == 200, preview
    assert preview["dry_run"] is True and preview["counts"]["captures"] == 1
    assert preview["captures"][0]["id"] == cap["id"]
    st, still_there, _ = server.request("GET", f"{A}/captures/{cap['id']}")
    assert st == 200, "a dry run must not delete the capture"
    st, done, _ = server.request("POST", f"{A}/maintenance/purge")
    assert st == 200 and done["captures_removed"] == 1
    st, _, _ = server.request("GET", f"{A}/captures/{cap['id']}")
    assert st == 404


def _data_dir(root: Path) -> Path:
    d = root / "data"
    (d / "uploads").mkdir(parents=True)
    db = sqlite3.connect(d / "netshield.db")
    db.execute("CREATE TABLE t(x)")
    db.execute("INSERT INTO t VALUES (1)")
    db.commit()
    db.close()
    (d / "uploads" / "c.pcap").write_bytes(b"\xd4\xc3\xb2\xa1" + b"1" * 64)
    (d / "secret.key").write_text("b" * 64)
    return d


def test_backup_then_restore_reads_the_data_back(tmp_path):
    src = _data_dir(tmp_path / "src")
    archive = tmp_path / "b.tar.gz"
    subprocess.run([sys.executable, str(ROOT / "scripts" / "backup.py"), "--data-dir", str(src), "--out", str(archive)], check=True, capture_output=True)
    target = tmp_path / "restored"
    r = subprocess.run([sys.executable, str(ROOT / "scripts" / "restore.py"), "--archive", str(archive), "--data-dir", str(target)], capture_output=True, text=True)
    assert r.returncode == 0, r.stdout + r.stderr
    report = json.loads(r.stdout)
    assert report["files"] >= 2 and report["secrets_key_in_backup"] is False
    db = sqlite3.connect(target / "netshield.db")
    assert db.execute("SELECT x FROM t").fetchone()[0] == 1
    assert (target / "uploads" / "c.pcap").read_bytes().startswith(b"\xd4\xc3\xb2\xa1")


def test_restore_refuses_a_non_empty_directory_without_force(tmp_path):
    src = _data_dir(tmp_path / "src")
    archive = tmp_path / "b.tar.gz"
    subprocess.run([sys.executable, str(ROOT / "scripts" / "backup.py"), "--data-dir", str(src), "--out", str(archive)], check=True, capture_output=True)
    target = tmp_path / "busy"
    target.mkdir()
    (target / "keep.txt").write_text("do not clobber me")
    r = subprocess.run([sys.executable, str(ROOT / "scripts" / "restore.py"), "--archive", str(archive), "--data-dir", str(target)], capture_output=True, text=True)
    assert r.returncode != 0 and "not empty" in (r.stderr + r.stdout)
    assert (target / "keep.txt").exists()
    r2 = subprocess.run([sys.executable, str(ROOT / "scripts" / "restore.py"), "--archive", str(archive), "--data-dir", str(target), "--force"], capture_output=True, text=True)
    assert r2.returncode == 0, r2.stdout + r2.stderr


def test_restore_rejects_a_damaged_archive(tmp_path):
    src = _data_dir(tmp_path / "src")
    archive = tmp_path / "b.tar.gz"
    subprocess.run([sys.executable, str(ROOT / "scripts" / "backup.py"), "--data-dir", str(src), "--out", str(archive)], check=True, capture_output=True)
    bad = tmp_path / "bad.tar.gz"
    with tarfile.open(archive) as src_tar, tarfile.open(bad, "w:gz") as dst_tar:
        for m in src_tar.getmembers():
            data = src_tar.extractfile(m).read() if m.isfile() else None
            if m.name == "manifest.json":
                manifest = json.loads(data)
                manifest["files"][0]["sha256"] = "0" * 64
                data = json.dumps(manifest).encode()
                m.size = len(data)
            dst_tar.addfile(m, io.BytesIO(data) if data is not None else None)
    r = subprocess.run([sys.executable, str(ROOT / "scripts" / "restore.py"), "--archive", str(bad), "--data-dir", str(tmp_path / "x")], capture_output=True, text=True)
    assert r.returncode != 0 and "damaged" in (r.stderr + r.stdout)
