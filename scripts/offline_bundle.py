#!/usr/bin/env python3
"""Build, verify and check an offline install bundle for NetShield.

The point of the bundle is an install on a host with **no network at all**: no package index, no registry, no DNS. That
only works if every wheel the install needs is inside the bundle, so the parts that can fail silently are made loud here:

* ``build`` refuses to produce a bundle when a pinned requirement has no wheel in the wheelhouse. A bundle missing one
  wheel is a bundle that fails on the air-gapped host at the worst moment; refusing here names the artifact instead.
* ``build`` writes ``MANIFEST.sha256`` over every file in the bundle, and ``verify`` refuses a bundle whose files do not
  match it, naming the file. A bundle that was truncated in transit must not install.
* ``check-wheelhouse`` is the same pre-flight the installer runs before it touches a virtualenv, so a missing artifact is
  reported before anything is half-installed.

``build --download`` fetches the wheels with pip and needs the internet; that is the build machine's job. ``build`` with
``--wheelhouse`` assembles from wheels someone already downloaded, and works with no network, which is how it is tested.
"""
from __future__ import annotations

import argparse
import hashlib
import json
import os
import re
import subprocess
import sys
import tarfile
import time
from pathlib import Path

ROOT = Path(__file__).resolve().parent.parent
EXCLUDE = {".git", ".venv", "__pycache__", ".pytest_cache", "data", "node_modules", ".mypy_cache"}


def normalise(name: str) -> str:
    return re.sub(r"[-_.]+", "-", name).lower()


def requirements(path: Path) -> list[tuple[str, str | None]]:
    """(name, version) for every pinned requirement. An unpinned one is an error: a bundle must be exact."""
    out: list[tuple[str, str | None]] = []
    for line in path.read_text().splitlines():
        line = line.split("#", 1)[0].strip()
        if not line:
            continue
        if "==" not in line:
            raise SystemExit(f"{path}: {line!r} is not pinned to an exact version, so it cannot be bundled")
        name, _, version = line.partition("==")
        out.append((normalise(name.strip()), version.strip()))
    return out


def wheel_present(wheelhouse: Path, name: str, version: str) -> bool:
    want = f"{name}-{version}-"
    for p in wheelhouse.glob("*.whl"):
        if normalise(p.name).startswith(normalise(want)):
            return True
    return False


def check_wheelhouse(wheelhouse: Path, req_file: Path) -> list[str]:
    """Return the requirements with no wheel in the wheelhouse, as 'name==version' strings."""
    if not wheelhouse.is_dir():
        return [f"{n}=={v}" for n, v in requirements(req_file)]
    return [f"{n}=={v}" for n, v in requirements(req_file) if not wheel_present(wheelhouse, n, v)]


def sha256(path: Path) -> str:
    h = hashlib.sha256()
    with path.open("rb") as f:
        for chunk in iter(lambda: f.read(1 << 20), b""):
            h.update(chunk)
    return h.hexdigest()


def _files(root: Path) -> list[Path]:
    out = []
    for dirpath, dirnames, filenames in os.walk(root):
        dirnames[:] = [d for d in dirnames if d not in EXCLUDE]
        for fn in filenames:
            out.append(Path(dirpath) / fn)
    return sorted(out)


def build(wheelhouse: Path, out: Path, req_file: Path, version: str, app_root: Path = ROOT) -> dict:
    missing = check_wheelhouse(wheelhouse, req_file)
    if missing:
        raise SystemExit("refusing to build an offline bundle: no wheel for " + ", ".join(missing)
                         + f" in {wheelhouse}. The air-gapped host cannot fetch it, so the bundle would fail there.")
    staging = out.parent / f".bundle-{os.getpid()}"
    if staging.exists():
        import shutil

        shutil.rmtree(staging)
    (staging / "app").mkdir(parents=True)
    (staging / "wheelhouse").mkdir()
    for p in _files(app_root):
        rel = p.relative_to(app_root)
        if rel.parts and rel.parts[0] == "wheelhouse":
            continue
        dest = staging / "app" / rel
        dest.parent.mkdir(parents=True, exist_ok=True)
        dest.write_bytes(p.read_bytes())
    wheels = sorted(wheelhouse.glob("*.whl"))
    for w in wheels:
        (staging / "wheelhouse" / w.name).write_bytes(w.read_bytes())
    manifest = []
    for p in _files(staging):
        manifest.append(f"{sha256(p)}  {p.relative_to(staging).as_posix()}")
    (staging / "MANIFEST.sha256").write_text("\n".join(manifest) + "\n")
    meta = {"product": "NetShield", "version": version, "created_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "requirements": [f"{n}=={v}" for n, v in requirements(req_file)], "wheels": [w.name for w in wheels],
            "files": len(manifest), "offline": True}
    (staging / "BUNDLE.json").write_text(json.dumps(meta, indent=1) + "\n")
    out.parent.mkdir(parents=True, exist_ok=True)
    with tarfile.open(out, "w:gz") as tar:
        for p in sorted(staging.rglob("*")):
            tar.add(p, arcname=p.relative_to(staging).as_posix(), recursive=False)
    import shutil

    shutil.rmtree(staging)
    return {**meta, "path": str(out), "bytes": out.stat().st_size}


def verify(bundle: Path, extract_to: Path) -> dict:
    """Extract and check every file against the manifest. Returns the bundle metadata."""
    if not bundle.is_file():
        raise SystemExit(f"no bundle at {bundle}")
    extract_to.mkdir(parents=True, exist_ok=True)
    with tarfile.open(bundle, "r:gz") as tar:
        for m in tar.getmembers():
            if m.name.startswith("/") or ".." in Path(m.name).parts:
                raise SystemExit(f"refusing a bundle with an unsafe path: {m.name}")
        tar.extractall(extract_to)
    manifest = extract_to / "MANIFEST.sha256"
    if not manifest.is_file():
        raise SystemExit("the bundle has no MANIFEST.sha256, so its contents cannot be trusted")
    bad, checked = [], 0
    for line in manifest.read_text().splitlines():
        if not line.strip():
            continue
        want, _, rel = line.partition("  ")
        p = extract_to / rel
        checked += 1
        if not p.is_file():
            bad.append(f"{rel} (missing)")
        elif sha256(p) != want:
            bad.append(f"{rel} (checksum differs)")
    if bad:
        raise SystemExit("the bundle does not match its manifest: " + "; ".join(bad[:10])
                         + (f" and {len(bad) - 10} more" if len(bad) > 10 else ""))
    meta = json.loads((extract_to / "BUNDLE.json").read_text()) if (extract_to / "BUNDLE.json").is_file() else {}
    return {**meta, "checked": checked, "extracted_to": str(extract_to)}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Build, verify and check an offline NetShield bundle.")
    sub = ap.add_subparsers(dest="cmd", required=True)
    b = sub.add_parser("build", help="assemble a bundle from a wheelhouse (works offline)")
    b.add_argument("--wheelhouse", type=Path, required=True)
    b.add_argument("--out", type=Path, required=True)
    b.add_argument("--requirements", type=Path, default=ROOT / "backend" / "requirements.txt")
    b.add_argument("--version", default=os.environ.get("NETSHIELD_VERSION", "0.1.0"))
    b.add_argument("--download", action="store_true", help="pip download the wheels first (needs the internet)")
    v = sub.add_parser("verify", help="extract a bundle and check it against its manifest")
    v.add_argument("--bundle", type=Path, required=True)
    v.add_argument("--extract-to", type=Path, required=True)
    c = sub.add_parser("check-wheelhouse", help="report pinned requirements with no wheel (the installer's pre-flight)")
    c.add_argument("--wheelhouse", type=Path, required=True)
    c.add_argument("--requirements", type=Path, default=ROOT / "backend" / "requirements.txt")
    a = ap.parse_args(argv)
    if a.cmd == "build":
        if a.download:
            a.wheelhouse.mkdir(parents=True, exist_ok=True)
            run = subprocess.run([sys.executable, "-m", "pip", "download", "--only-binary=:all:", "-r", str(a.requirements),
                                  "-d", str(a.wheelhouse)], capture_output=True, text=True)
            if run.returncode != 0:
                print(run.stdout + run.stderr, file=sys.stderr)
                return 2
        print(json.dumps(build(a.wheelhouse, a.out, a.requirements, a.version), indent=1))
        return 0
    if a.cmd == "verify":
        print(json.dumps(verify(a.bundle, a.extract_to), indent=1))
        return 0
    missing = check_wheelhouse(a.wheelhouse, a.requirements)
    if missing:
        print("missing from the wheelhouse: " + ", ".join(missing))
        return 1
    print("every pinned requirement has a wheel in " + str(a.wheelhouse))
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
