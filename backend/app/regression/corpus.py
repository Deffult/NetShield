"""The detection regression corpus: versioned captures with recorded expectations, run in CI.

A per-capture baseline stored in the database answers "did this capture change?". The corpus answers the question a
company actually needs before it changes a threshold: **did the change make us blind to something we used to see, or
loud about something we used to ignore?** It does that by pinning a set of small captures in the repository, with the
findings each one is expected to produce and a sentence saying why, and failing loudly when a run disagrees.

Three things make it trustworthy rather than decorative:

* **The capture is pinned, not just named.** Each entry records the generator scenario, the seed, and the SHA-256 of
  the bytes the generator produced. If a generator change alters a capture, the run refuses with a hash mismatch
  instead of silently comparing a different capture against the old expectations.
* **Expectations are exact.** Every expected rule must fire with the recorded count, and a rule that fires without
  being expected is a failure too. "No new noise" and "nothing went blind" are the same gate.
* **Changing an expectation is a deliberate act.** ``--update`` rewrites the manifest only with a ``--reason``, prints
  what changed, and appends the change and its reason to ``corpus/CHANGELOG.md``. A rule change that moves the corpus
  cannot pass quietly; someone has to say why it should.

Usage::

    python3 -m app.regression.corpus --manifest ../corpus/manifest.json          # check, exit 1 on any difference
    python3 -m app.regression.corpus --manifest ../corpus/manifest.json --json    # the same result as JSON
    python3 -m app.regression.corpus --manifest ../corpus/manifest.json --update --reason "why the change is right"
"""
from __future__ import annotations

import argparse
import hashlib
import json
import sys
import tempfile
import time
from pathlib import Path
from typing import Any

from ..core.config import Settings
from ..detection.engine import run_detection
from ..services.analysis import load_enabled_rules, load_rule_config
from ..services.pipeline import process_capture
from ..testdata.generator import SCENARIOS, write_scenario

MANIFEST_VERSION = 1


class CorpusError(RuntimeError):
    pass


def load_manifest(path: str | Path) -> dict[str, Any]:
    p = Path(path)
    if not p.exists():
        raise CorpusError(f"corpus manifest {p} does not exist")
    data = json.loads(p.read_text())
    if data.get("version") != MANIFEST_VERSION:
        raise CorpusError(f"manifest version {data.get('version')} is not the supported version {MANIFEST_VERSION}")
    names = [c.get("name") for c in data.get("captures", [])]
    if not names or len(set(names)) != len(names):
        raise CorpusError("every capture needs a unique name")
    for c in data["captures"]:
        for key in ("name", "scenario", "seed", "why"):
            if not c.get(key):
                raise CorpusError(f"capture {c.get('name') or '?'} is missing '{key}'")
        if c["scenario"] not in SCENARIOS:
            raise CorpusError(f"capture {c['name']} names scenario {c['scenario']!r}, which the generator does not have")
        if not isinstance(c.get("expect", []), list):
            raise CorpusError(f"capture {c['name']}: 'expect' must be a list")
    return data


def materialise(capture: dict[str, Any], workdir: Path) -> tuple[Path, str]:
    """Generate the capture from its pinned scenario and seed, and return it with its SHA-256."""
    path = workdir / f"{capture['name']}.pcap"
    write_scenario(SCENARIOS[capture["scenario"]](int(capture["seed"])), str(path))
    return path, hashlib.sha256(path.read_bytes()).hexdigest()


def analyse(path: Path, settings: Settings, db: Any) -> dict[str, Any]:
    """Run one capture through the real pipeline and detection, exactly as an upload would (no HTTP, same code)."""
    t0 = time.perf_counter()
    res = process_capture(str(path), settings)
    det = run_detection(res.ctx, load_rule_config(db), load_enabled_rules(db))
    counts: dict[str, int] = {}
    for f in det.findings:
        counts[f.rule_id] = counts.get(f.rule_id, 0) + 1
    return {"counts": counts, "packets": res.ctx.packets, "flows": len(res.ctx.flows),
            "rule_errors": det.rule_errors, "seconds": round(time.perf_counter() - t0, 3)}


def _diff(capture: dict[str, Any], counts: dict[str, int]) -> dict[str, Any]:
    expected = {e["rule_id"]: int(e.get("count", 1)) for e in capture.get("expect", [])}
    missing = sorted(r for r in expected if counts.get(r, 0) == 0)
    changed = {r: {"expected": expected[r], "found": counts[r]} for r in expected if 0 < counts.get(r, 0) != expected[r]}
    extra = sorted(r for r in counts if r not in expected)
    ok = not missing and not changed and not extra
    parts = []
    if missing:
        parts.append(f"went blind: {', '.join(missing)} produced nothing (expected "
                     f"{', '.join(str(expected[r]) for r in missing)})")
    for rule, d in sorted(changed.items()):
        parts.append(f"{rule} fired {d['found']} times, expected {d['expected']}")
    if extra:
        parts.append(f"new noise: {', '.join(f'{r} x{counts[r]}' for r in extra)} fired without an expectation")
    return {"ok": ok, "missing": missing, "count_changed": changed, "extra": extra, "message": "; ".join(parts)}


def run(manifest_path: str | Path, workdir: str | Path | None = None, *, only: list[str] | None = None,
        rule_edit: dict[str, dict[str, Any]] | None = None) -> dict[str, Any]:
    """Check the corpus. ``rule_edit`` applies rule parameters before running, which is how a test proves a rule change
    that blinds a rule is caught rather than being replayed against the configuration the expectations were recorded on."""
    manifest = load_manifest(manifest_path)
    captures = [c for c in manifest["captures"] if not only or c["name"] in only]
    tmp = Path(workdir) if workdir else Path(tempfile.mkdtemp(prefix="netshield-corpus-"))
    tmp.mkdir(parents=True, exist_ok=True)
    settings = Settings(data_dir=tmp / "data", host="127.0.0.1", auth_enabled=False)
    from ..main import create_app  # imported here so the module stays importable without building an app

    app = create_app(settings)
    db = app.state.svc.db
    if rule_edit:
        for rule_id, patch in rule_edit.items():
            row = db.one("SELECT params FROM detection_rules WHERE id=?", (rule_id,))
            if row is None:
                raise CorpusError(f"rule {rule_id} does not exist, so it cannot be edited for this run")
            params = json.loads(row["params"] or "{}")
            params.update(patch)
            db.execute("UPDATE detection_rules SET params=? WHERE id=?", (json.dumps(params), rule_id))
    results = []
    try:
        results = _check_all(captures, tmp, settings, db)
    finally:
        try:
            app.state.svc.shutdown()  # stop the retention scheduler thread; the process should not outlive the check
        except Exception:  # pragma: no cover - shutdown must never mask the corpus result
            pass
    failed = [r for r in results if not r["ok"]]
    return {"manifest": str(manifest_path), "version": manifest.get("version"), "captures": results,
            "total": len(results), "failed": len(failed), "ok": not failed,
            "summary": "the corpus matches its recorded expectations" if not failed
                       else f"{len(failed)} of {len(results)} captures no longer match: "
                            + "; ".join(f"{r['name']}: {r['message']}" for r in failed)}


def _check_all(captures: list[dict[str, Any]], tmp: Path, settings: Settings, db: Any) -> list[dict[str, Any]]:
    results: list[dict[str, Any]] = []
    for capture in captures:
        path, digest = materialise(capture, tmp)
        pinned = capture.get("sha256")
        if pinned and pinned != digest:
            results.append({"name": capture["name"], "ok": False, "hash_mismatch": {"expected": pinned, "found": digest},
                            "message": "the capture bytes changed: the generator or the scenario moved, so the recorded "
                                       "expectations were made against a different capture. Review the change, then "
                                       "re-record with --update --reason."})
            continue
        out = analyse(path, settings, db)
        verdict = _diff(capture, out["counts"])
        results.append({"name": capture["name"], "why": capture["why"], "ok": verdict["ok"], "sha256": digest,
                        "expected": capture.get("expect", []), "found": out["counts"], "packets": out["packets"],
                        "flows": out["flows"], "rule_errors": out["rule_errors"], "seconds": out["seconds"],
                        "missing": verdict["missing"], "count_changed": verdict["count_changed"],
                        "extra": verdict["extra"], "message": verdict["message"]})
    return results


def update(manifest_path: str | Path, reason: str, *, workdir: str | Path | None = None) -> dict[str, Any]:
    """Re-record every expectation from a fresh run. Requires a reason, and records it in corpus/CHANGELOG.md."""
    reason = (reason or "").strip()
    if len(reason) < 12:
        raise CorpusError("--update needs --reason with at least 12 characters: a moved expectation is a decision, "
                          "and the next person needs to know why")
    manifest = load_manifest(manifest_path)
    run_out = run(manifest_path, workdir)
    changes = []
    for result in run_out["captures"]:
        if result.get("hash_mismatch"):
            changes.append(f"{result['name']}: capture bytes re-pinned")
        elif not result["ok"]:
            changes.append(f"{result['name']}: {result['message']}")
    by_name = {r["name"]: r for r in run_out["captures"]}
    for capture in manifest["captures"]:
        r = by_name[capture["name"]]
        if r.get("sha256"):
            capture["sha256"] = r["sha256"]
        capture["expect"] = [{"rule_id": rule, "count": n} for rule, n in sorted(r["found"].items())]
    p = Path(manifest_path)
    p.write_text(json.dumps(manifest, indent=2) + "\n")
    log = p.parent / "CHANGELOG.md"
    stamp = time.strftime("%Y-%m-%d %H:%M:%S")
    entry = f"## {stamp}\n\nReason: {reason}\n\n" + ("\n".join(f"* {c}" for c in changes) if changes else "* no expectation changed")
    header = "# Corpus changes\n\nEvery move of a recorded expectation, with the reason given at the time.\n\n" if not log.exists() else ""
    with log.open("a") as fh:
        fh.write(header + entry + "\n\n")
    return {"updated": str(p), "changes": changes, "reason": reason, "changelog": str(log)}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Check the detection regression corpus.")
    ap.add_argument("--manifest", default=str(Path(__file__).resolve().parents[3] / "corpus" / "manifest.json"))
    ap.add_argument("--json", action="store_true", help="print the result as JSON")
    ap.add_argument("--update", action="store_true", help="re-record expectations from this run")
    ap.add_argument("--reason", default="", help="why the expectations moved (required with --update)")
    ap.add_argument("--only", default="", help="comma-separated capture names")
    args = ap.parse_args(argv)
    try:
        if args.update:
            out = update(args.manifest, args.reason)
            print(json.dumps(out, indent=2) if args.json else
                  f"updated {out['updated']}\n" + "\n".join(f"  {c}" for c in out["changes"]) + f"\nreason recorded in {out['changelog']}")
            return 0
        only = [n.strip() for n in args.only.split(",") if n.strip()]
        out = run(args.manifest, only=only or None)
    except CorpusError as exc:
        print(f"corpus: {exc}", file=sys.stderr)
        return 2
    if args.json:
        print(json.dumps(out, indent=2))
    else:
        for r in out["captures"]:
            print(f"[{'ok' if r['ok'] else 'FAIL'}] {r['name']}: {r['message'] or 'as expected'}"
                  + (f" ({r['seconds']}s, {r['packets']} packets)" if r.get("seconds") else ""))
        print(out["summary"])
    return 0 if out["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
