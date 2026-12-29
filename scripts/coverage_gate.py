"""A coverage gate that needs no third-party package.

Why not coverage.py: it is not installed in this project's build environment, and a quality gate that cannot run where
the tests run is decoration. This uses the standard library's ``trace`` module, runs pytest under it, and reports line
coverage for one directory.

The threshold is meant to be *measured*, not guessed: run this with ``--min 0`` once, read the number it prints, and
put that number (or a point below it) in CI. It exits non-zero when coverage is under the threshold, so a pull request
that drops it fails.

Usage:
    python scripts/coverage_gate.py --source backend/app --min 0 -- backend/tests
    python scripts/coverage_gate.py --source backend/app --min 55 -- --ignore=backend/tests/test_frontend_e2e.py
"""
from __future__ import annotations

import argparse
import json
import runpy
import sys
import threading
import trace
from pathlib import Path


def executable_lines(path: Path) -> set[int]:
    """Line numbers Python considers executable in this file."""
    try:
        return set(trace._find_executable_linenos(str(path)).keys())
    except Exception:
        return set()


def summarise(counts: dict, source: Path) -> dict[str, dict[str, int]]:
    """Per-file executed / total lines for everything under ``source``.

    ``trace`` keys its counts by ``(filename, lineno)``, so the lines are grouped by file first.
    """
    source = source.resolve()
    by_file: dict[str, set[int]] = {}
    for key in counts:
        filename, lineno = key if isinstance(key, tuple) else (key, None)
        if lineno is None:
            continue
        by_file.setdefault(filename, set()).add(lineno)
    out: dict[str, dict[str, int]] = {}
    for filename, hits in by_file.items():
        path = Path(filename).resolve()
        try:
            path.relative_to(source)
        except ValueError:
            continue
        if path.suffix != ".py" or path.name == "__init__.py" and not hits:
            continue
        total = executable_lines(path)
        if not total:
            continue
        executed = {line for line in hits if line in total}
        out[str(path.relative_to(source))] = {"executed": len(executed), "total": len(total)}
    return out


def percentage(files: dict[str, dict[str, int]]) -> float:
    executed = sum(f["executed"] for f in files.values())
    total = sum(f["total"] for f in files.values())
    return 0.0 if not total else round(100.0 * executed / total, 1)


def main(argv: list[str] | None = None) -> int:
    argv = list(sys.argv[1:] if argv is None else argv)
    pytest_args: list[str] = []
    if "--" in argv:
        split = argv.index("--")
        argv, pytest_args = argv[:split], argv[split + 1:]
    ap = argparse.ArgumentParser(description="Line coverage for one source tree, with a threshold.")
    ap.add_argument("--source", default="backend/app", help="directory to measure")
    ap.add_argument("--min", type=float, default=0.0, help="fail under this percentage (0 = report only)")
    ap.add_argument("--json-out", default="", help="also write the per-file result here")
    ap.add_argument("--fast", action="store_true",
                    help="count line events with a minimal tracer instead of trace.Trace (faster, same line numbers)")
    ap.add_argument("--merge", nargs="*", default=None,
                    help="merge these earlier --json-out files instead of running pytest (use with --json-out and --min)")
    args = ap.parse_args(argv)

    if args.merge is not None:
        return _merge(args)

    source = Path(args.source)
    sys.argv = ["pytest", *pytest_args]
    if args.fast:
        counts = _run_fast()
        code = int(counts.pop("__exit__", 0))
    else:
        tracer = trace.Trace(count=1, trace=0, ignoredirs=[sys.prefix, sys.exec_prefix])
        try:
            tracer.runfunc(runpy.run_module, "pytest", run_name="__main__")
            code = 0
        except SystemExit as exc:  # pytest exits through SystemExit
            code = int(exc.code or 0)
        counts = tracer.results().counts
    files = summarise(counts, source)
    pct = percentage(files)
    worst = sorted(files.items(), key=lambda kv: (kv[1]["executed"] / kv[1]["total"] if kv[1]["total"] else 1))[:10]
    print(f"\ncoverage: {pct}% of {args.source} ({len(files)} files measured)")
    for name, f in worst:
        print(f"  {name}: {f['executed']}/{f['total']} ({100.0 * f['executed'] / f['total']:.0f}%)")
    if args.json_out:
        Path(args.json_out).write_text(json.dumps({"percentage": pct, "files": files, "threshold": args.min}, indent=1))
    if args.min and pct < args.min:
        print(f"FAIL: {pct}% is under the {args.min}% threshold")
        return 1
    if args.min:
        print(f"OK: {pct}% meets the {args.min}% threshold")
    return code


def _run_fast() -> dict:
    """Line-event counting only: same line numbers as trace.Trace, materially less overhead on slow test files."""
    hits: dict[tuple[str, int], int] = {}
    mine = threading.get_ident()

    def local(frame, event, arg):
        if event == "line":
            hits[(frame.f_code.co_filename, frame.f_lineno)] = 1
        return local

    def global_trace(frame, event, arg):
        if threading.get_ident() != mine or event != "call":
            return None
        return local

    code = 0
    sys.settrace(global_trace)
    threading.settrace(global_trace)
    try:
        runpy.run_module("pytest", run_name="__main__")
    except SystemExit as exc:
        code = int(exc.code or 0)
    finally:
        sys.settrace(None)
        threading.settrace(None)
    hits[("__exit__", 0)] = code  # type: ignore[index]
    return hits


def _merge(args: argparse.Namespace) -> int:
    """Combine per-chunk results. The full suite does not fit in one traced run here, so it is measured in chunks and merged."""
    merged: dict[str, dict[str, int]] = {}
    for name in args.merge:
        data = json.loads(Path(name).read_text())
        for path, f in data["files"].items():
            cur = merged.setdefault(path, {"executed": 0, "total": f["total"]})
            cur["total"] = max(cur["total"], f["total"])
            cur["executed"] = max(cur["executed"], f["executed"])
    pct = percentage(merged)
    print(f"\ncoverage: {pct}% of {args.source} ({len(merged)} files, merged from {len(args.merge)} runs)")
    for name, f in sorted(merged.items(), key=lambda kv: kv[1]["executed"] / kv[1]["total"] if kv[1]["total"] else 1)[:10]:
        print(f"  {name}: {f['executed']}/{f['total']} ({100.0 * f['executed'] / f['total']:.0f}%)")
    if args.json_out:
        Path(args.json_out).write_text(json.dumps({"percentage": pct, "files": merged, "threshold": args.min}, indent=1))
    if args.min and pct < args.min:
        print(f"FAIL: {pct}% is under the {args.min}% threshold")
        return 1
    if args.min:
        print(f"OK: {pct}% meets the {args.min}% threshold")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
