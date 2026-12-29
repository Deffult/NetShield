"""Dependency vulnerability gate: the pinned set is checked against advisories, and a change to the set is visible.

Two questions a reviewer asks, answered separately:

* **"Is what you run known-vulnerable?"** Every pinned dependency is queried against OSV (the PyPI ecosystem). Any
  advisory that affects the pinned version fails the gate, with its id, aliases and summary.
* **"When was that last checked, and against exactly which versions?"** The answer is recorded in
  ``docs/dependency-audit.json``: the pinned set, each package's verdict, and when the record was made. CI runs the gate
  in **offline** mode, comparing today's pins against that record. A dependency added, removed or bumped without
  re-recording fails the gate, so the record cannot quietly go stale.

Usage::

    python3 scripts/check_dependencies.py --record          # needs network: query OSV, write the record
    python3 scripts/check_dependencies.py                   # offline: pins vs record, fail on drift or advisories
    python3 scripts/check_dependencies.py --online          # re-query OSV now (a human checking for new advisories)
    python3 scripts/check_dependencies.py --json

Deliberately limited, and the limits are in docs/DEPENDENCIES.md rather than implied: this covers the dependencies that
are **pinned** in the requirements files. Transitive dependencies are resolved by the installer at install time and are
not pinned here, so they are not audited by this gate - a full lock file is the next step, not a thing this pretends to
do.
"""
from __future__ import annotations

import argparse
import json
import re
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path
from typing import Any

ROOT = Path(__file__).resolve().parents[1]
PIN_FILES = (ROOT / "backend" / "requirements.txt", ROOT / "backend" / "requirements-dev.txt")
SNAPSHOT = ROOT / "docs" / "dependency-audit.json"
OSV_URL = "https://api.osv.dev/v1/query"
HTTP_TIMEOUT = 20
PIN_RE = re.compile(r"^(?P<name>[A-Za-z0-9][A-Za-z0-9._-]*)\s*==\s*(?P<version>[^\s;#]+)\s*$")


class GateError(RuntimeError):
    pass


def parse_pins(paths: tuple[Path, ...] | None = None) -> dict[str, str]:
    """Every requirement must be pinned exactly. A range is refused: a gate cannot check "whatever installs today"."""
    paths = PIN_FILES if paths is None else paths
    pins: dict[str, str] = {}
    problems: list[str] = []
    for path in paths:
        if not path.exists():
            problems.append(f"{path} does not exist")
            continue
        for lineno, raw in enumerate(path.read_text().splitlines(), 1):
            line = raw.split("#", 1)[0].strip()
            if not line:
                continue
            m = PIN_RE.match(line)
            if not m:
                problems.append(f"{path.name}:{lineno}: {raw.strip()!r} is not pinned as name==version")
                continue
            name = m.group("name").lower().replace("_", "-")
            version = m.group("version")
            if name in pins and pins[name] != version:
                problems.append(f"{path.name}:{lineno}: {name} is pinned twice, at {pins[name]} and {version}")
            pins[name] = version
    if problems:
        raise GateError("the dependency set is not fully pinned:\n  " + "\n  ".join(problems))
    if not pins:
        raise GateError("no pinned dependencies found: the gate would pass without checking anything")
    return pins


def osv_query(name: str, version: str) -> list[dict[str, Any]]:
    body = json.dumps({"package": {"name": name, "ecosystem": "PyPI"}, "version": version}).encode()
    req = urllib.request.Request(OSV_URL, data=body, headers={"Content-Type": "application/json"})
    try:
        with urllib.request.urlopen(req, timeout=HTTP_TIMEOUT) as r:  # noqa: S310 - fixed https endpoint
            payload = json.loads(r.read(2 * 1024 * 1024))
    except (urllib.error.URLError, OSError) as exc:
        raise GateError(f"could not reach OSV for {name} {version}: {exc}") from None
    except ValueError:
        raise GateError(f"OSV returned a non-JSON answer for {name} {version}") from None
    out = []
    for vuln in payload.get("vulns", []) or []:
        out.append({"id": vuln.get("id", ""), "aliases": vuln.get("aliases", []),
                    "summary": (vuln.get("summary") or "").strip()[:300],
                    "severity": (vuln.get("database_specific") or {}).get("severity", "")})
    return out


def record(snapshot_path: Path = SNAPSHOT, fetcher=osv_query) -> dict[str, Any]:
    pins = parse_pins()
    packages = {}
    for name, version in sorted(pins.items()):
        packages[name] = {"version": version, "checked": True, "vulnerabilities": fetcher(name, version)}
    doc = {"recorded_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
           "source": "OSV (api.osv.dev), PyPI ecosystem, queried per pinned version",
           "tool": "scripts/check_dependencies.py",
           "covers": "the dependencies pinned in backend/requirements.txt and backend/requirements-dev.txt",
           "does_not_cover": "transitive dependencies: they are resolved at install time and are not pinned",
           "packages": packages}
    snapshot_path.parent.mkdir(parents=True, exist_ok=True)
    snapshot_path.write_text(json.dumps(doc, indent=2, sort_keys=True) + "\n")
    return doc


def load_snapshot(snapshot_path: Path = SNAPSHOT) -> dict[str, Any]:
    if not snapshot_path.exists():
        raise GateError(f"{snapshot_path} does not exist: run `python3 scripts/check_dependencies.py --record` first")
    try:
        return json.loads(snapshot_path.read_text())  # type: ignore[no-any-return]
    except ValueError:
        raise GateError(f"{snapshot_path} is not valid JSON") from None


def check(snapshot_path: Path = SNAPSHOT) -> dict[str, Any]:
    """Offline: the pins must be exactly what was recorded, and nothing recorded may carry an advisory."""
    pins = parse_pins()
    snap = load_snapshot(snapshot_path)
    recorded = {name: (info.get("version"), info.get("vulnerabilities") or [], info.get("checked"))
                for name, info in (snap.get("packages") or {}).items()}
    if not recorded:
        raise GateError("the audit record contains no packages: it would pass without checking anything")
    added = sorted(set(pins) - set(recorded))
    removed = sorted(set(recorded) - set(pins))
    changed = {n: {"recorded": recorded[n][0], "pinned": pins[n]} for n in sorted(set(pins) & set(recorded))
               if recorded[n][0] != pins[n]}
    drift = []
    if added:
        drift.append(f"added since the audit: {', '.join(f'{n}=={pins[n]}' for n in added)}")
    if removed:
        drift.append(f"removed since the audit: {', '.join(removed)}")
    for name, change in changed.items():
        drift.append(f"{name}: audited at {change['recorded']}, now pinned at {change['pinned']}")
    unchecked = sorted(n for n, (_v, _vu, checked) in recorded.items() if not checked)
    advisories = {name: vulns for name, (_v, vulns, _c) in recorded.items() if vulns}
    ok = not drift and not unchecked and not advisories
    return {"ok": ok, "pins": pins, "recorded_at": snap.get("recorded_at"), "drift": drift,
            "unchecked": unchecked, "advisories": advisories,
            "packages_checked": len(recorded),
            "summary": "the pinned set matches the recorded audit and carries no known advisory" if ok else
                       "; ".join(drift + [f"{n} has {len(v)} known advisor{'y' if len(v) == 1 else 'ies'}" for n, v in advisories.items()]
                                 + [f"recorded as unchecked: {', '.join(unchecked)}" if unchecked else ""]).strip("; ")}


def online(snapshot_path: Path = SNAPSHOT) -> dict[str, Any]:
    """Re-query OSV for the current pins. Reports new advisories without rewriting the record."""
    pins = parse_pins()
    snap = load_snapshot(snapshot_path)
    recorded = {n: (i.get("version"), [v.get("id") for v in (i.get("vulnerabilities") or [])])
                for n, i in (snap.get("packages") or {}).items()}
    findings = {}
    for name, version in sorted(pins.items()):
        vulns = osv_query(name, version)
        known = set(recorded.get(name, (None, []))[1])
        new = [v for v in vulns if v["id"] not in known]
        if vulns:
            findings[name] = {"version": version, "total": len(vulns), "new_since_record": [v["id"] for v in new],
                              "vulnerabilities": vulns}
    return {"ok": not findings, "pins": pins, "findings": findings,
            "summary": "no advisory affects the current pins" if not findings
                       else "advisories affect: " + ", ".join(f"{n} ({f['total']})" for n, f in findings.items())}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Check the pinned dependency set against known advisories.")
    ap.add_argument("--record", action="store_true", help="query OSV and write the audit record (needs network)")
    ap.add_argument("--online", action="store_true", help="re-query OSV for the current pins (needs network)")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--snapshot", default=str(SNAPSHOT))
    args = ap.parse_args(argv)
    path = Path(args.snapshot)
    try:
        if args.record:
            out = record(path)
            print(json.dumps(out, indent=2) if args.json else
                  f"recorded {len(out['packages'])} pinned dependencies at {out['recorded_at']} in {path}")
            return 0
        result = online(path) if args.online else check(path)
    except GateError as exc:
        print(f"dependency gate: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(result, indent=2))
    else:
        print(result["summary"])
        for name, vulns in (result.get("advisories") or result.get("findings") or {}).items():
            items = vulns if isinstance(vulns, list) else vulns.get("vulnerabilities", [])
            for v in items:
                print(f"  {name}: {v['id']} {'(' + ', '.join(v.get('aliases', [])) + ')' if v.get('aliases') else ''} {v.get('summary', '')}")
    return 0 if result["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
