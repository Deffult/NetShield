#!/usr/bin/env python3
"""Back up a NetShield data directory into one archive, safely while the server is running.

What goes in: the SQLite database (copied with SQLite's own online backup API, so a concurrent write cannot tear it),
every capture file, and a manifest with sizes and a SHA-256 per file. What does not go in: the secrets key file, which
is deliberately kept separate so a stolen backup alone cannot open the sealed secrets.

    python3 scripts/backup.py --data-dir /var/lib/netshield --out /var/backups/netshield/netshield-2026-12-28.tar.gz
    python3 scripts/backup.py --data-dir ./data --out /tmp/x.tar.gz --verify   # also restore into a temp dir and compare
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import sqlite3
import sys
import tarfile
import tempfile
import time
from pathlib import Path


def _sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _db_path(data_dir: Path) -> Path:
    for name in ("netshield.db", "netshield.sqlite3", "netshield.sqlite"):
        p = data_dir / name
        if p.exists():
            return p
    found = sorted(data_dir.glob("*.db")) + sorted(data_dir.glob("*.sqlite3"))
    if not found:
        raise SystemExit(f"no database found in {data_dir}")
    return found[0]


def backup(data_dir: Path, out: Path, exclude_key: bool = True) -> dict:
    data_dir, out = data_dir.resolve(), out.resolve()
    if not data_dir.is_dir():
        raise SystemExit(f"{data_dir} is not a directory")
    out.parent.mkdir(parents=True, exist_ok=True)
    db = _db_path(data_dir)
    with tempfile.TemporaryDirectory() as tmp:
        tmpdb = Path(tmp) / db.name
        src = sqlite3.connect(f"file:{db}?mode=ro", uri=True)
        dst = sqlite3.connect(tmpdb)
        try:
            src.backup(dst)  # online backup: consistent even while the server is writing
        finally:
            dst.close()
            src.close()
        manifest = {"created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()), "data_dir": str(data_dir),
                    "database": db.name, "files": [], "secrets_key_included": not exclude_key}
        with tarfile.open(out, "w:gz") as tar:
            tar.add(tmpdb, arcname=f"data/{db.name}")
            manifest["files"].append({"path": db.name, "bytes": tmpdb.stat().st_size, "sha256": _sha256(tmpdb)})
            for p in sorted(data_dir.rglob("*")):
                if not p.is_file() or p.resolve() == db or p.name.endswith(("-wal", "-shm")):
                    continue
                if exclude_key and p.name == "secret.key":
                    continue
                rel = p.relative_to(data_dir)
                tar.add(p, arcname=f"data/{rel}")
                manifest["files"].append({"path": str(rel), "bytes": p.stat().st_size, "sha256": _sha256(p)})
            payload = json.dumps(manifest, indent=2).encode()
            info = tarfile.TarInfo("manifest.json")
            info.size, info.mtime = len(payload), int(time.time())
            import io

            tar.addfile(info, io.BytesIO(payload))
    return {"archive": str(out), "bytes": out.stat().st_size, "files": len(manifest["files"]), "manifest": manifest}


def verify(archive: Path) -> dict:
    """Restore into a temporary directory and check every recorded hash. This is the test the backup has to pass."""
    with tempfile.TemporaryDirectory() as tmp:
        with tarfile.open(archive, "r:gz") as tar:
            names = tar.getnames()
            if any(n.startswith("/") or ".." in Path(n).parts for n in names):
                raise SystemExit("archive contains an unsafe path")
            tar.extractall(tmp, filter="data")
        manifest = json.loads((Path(tmp) / "manifest.json").read_text())
        bad = []
        for f in manifest["files"]:
            p = Path(tmp) / "data" / f["path"]
            if not p.exists() or _sha256(p) != f["sha256"]:
                bad.append(f["path"])
        return {"archive": str(archive), "checked": len(manifest["files"]), "mismatched": bad, "ok": not bad}


def main() -> int:
    ap = argparse.ArgumentParser(description="Back up a NetShield data directory")
    ap.add_argument("--data-dir", default=os.environ.get("NETSHIELD_DATA_DIR", "./data"))
    ap.add_argument("--out", required=True)
    ap.add_argument("--include-secrets-key", action="store_true", help="include secret.key (makes the backup open the sealed secrets)")
    ap.add_argument("--verify", action="store_true", help="restore into a temp directory and check every hash")
    a = ap.parse_args()
    res = backup(Path(a.data_dir), Path(a.out), exclude_key=not a.include_secrets_key)
    print(json.dumps({"archive": res["archive"], "bytes": res["bytes"], "files": res["files"]}, indent=2))
    if a.verify:
        v = verify(Path(a.out))
        print(json.dumps(v, indent=2))
        return 0 if v["ok"] else 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
