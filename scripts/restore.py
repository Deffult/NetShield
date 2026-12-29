#!/usr/bin/env python3
"""Restore a NetShield backup into a data directory.

Refuses to write into a directory that already holds data unless --force is given, checks every hash in the archive's
manifest before it copies anything, and prints what it restored.

    python3 scripts/restore.py --archive /var/backups/netshield/2026-12-28.tar.gz --data-dir /srv/restore-test
"""
from __future__ import annotations

import argparse
import hashlib
import json
import shutil
import sys
import tarfile
import tempfile
from pathlib import Path


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def restore(archive: Path, data_dir: Path, force: bool = False) -> dict:
    archive, data_dir = archive.resolve(), data_dir.resolve()
    if not archive.is_file():
        raise SystemExit(f"{archive} does not exist")
    if data_dir.exists() and any(data_dir.iterdir()) and not force:
        raise SystemExit(f"{data_dir} is not empty; pass --force to restore into it anyway (existing files are replaced)")
    with tempfile.TemporaryDirectory() as tmp:
        with tarfile.open(archive, "r:gz") as tar:
            names = tar.getnames()
            if any(n.startswith("/") or ".." in Path(n).parts for n in names):
                raise SystemExit("archive contains an unsafe path; refusing to extract it")
            tar.extractall(tmp, filter="data")
        root = Path(tmp)
        manifest_path = root / "manifest.json"
        if not manifest_path.exists():
            raise SystemExit("archive has no manifest.json; it was not produced by scripts/backup.py")
        manifest = json.loads(manifest_path.read_text())
        bad = [f["path"] for f in manifest["files"]
               if not (root / "data" / f["path"]).exists() or _sha256(root / "data" / f["path"]) != f["sha256"]]
        if bad:
            raise SystemExit(f"archive is damaged: {len(bad)} file(s) do not match the manifest: {bad[:5]}")
        data_dir.mkdir(parents=True, exist_ok=True)
        for item in (root / "data").iterdir():
            target = data_dir / item.name
            if item.is_dir():
                shutil.copytree(item, target, dirs_exist_ok=True)
            else:
                shutil.copy2(item, target)
    return {"restored_into": str(data_dir), "files": len(manifest["files"]), "database": manifest.get("database"),
            "backup_created_at": manifest.get("created_at"), "secrets_key_in_backup": manifest.get("secrets_key_included", False)}


def main() -> int:
    ap = argparse.ArgumentParser(description="Restore a NetShield backup")
    ap.add_argument("--archive", required=True)
    ap.add_argument("--data-dir", required=True)
    ap.add_argument("--force", action="store_true", help="restore into a directory that already has data")
    a = ap.parse_args()
    print(json.dumps(restore(Path(a.archive), Path(a.data_dir), a.force), indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
