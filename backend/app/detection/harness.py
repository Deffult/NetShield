"""Rule test harness: run one NSL rule against a capture and report what it found.

A detection that cannot be tested before it runs is a guess. The harness compiles a rule, runs it
against a capture (a stored upload, a file path, or one of the deterministic demo scenarios), and
compares the result with what the author expected:

* ``min_findings`` / ``max_findings`` bound how many findings the rule may produce,
* ``expect_entity`` pins the source the rule is supposed to point at (usually one internal IP).

Nothing here writes to the analysis tables: the harness re-reads the capture through the same pipeline
the real analysis uses, so what it reports is what an analysis would produce.
"""
from __future__ import annotations

import os
import tempfile
import time
from dataclasses import dataclass, field
from typing import Any

from ..core.config import Settings
from ..database.db import Database
from ..services.pipeline import process_capture
from ..testdata.generator import SCENARIOS, write_scenario
from .context import AnalysisContext
from .dsl import CompiledRule, DslError, compile_rule

SCENARIO_PREFIX = "scenario:"


@dataclass
class HarnessResult:
    ok: bool
    capture_ref: str
    findings: list[dict[str, Any]] = field(default_factory=list)
    events_considered: int = 0
    duration_ms: float = 0.0
    problems: list[str] = field(default_factory=list)
    expectation: dict[str, Any] = field(default_factory=dict)

    def as_dict(self) -> dict[str, Any]:
        return {"ok": self.ok, "capture_ref": self.capture_ref, "findings": self.findings, "events_considered": self.events_considered,
                "duration_ms": round(self.duration_ms, 1), "problems": self.problems, "expectation": self.expectation}


def _summarise(f: Any) -> dict[str, Any]:
    return {"rule_id": f.rule_id, "title": f.title, "entity": f.entity, "src_ip": f.src_ip, "dst_ips": f.dst_ips[:10],
            "first_seen": f.first_seen, "last_seen": f.last_seen, "summary": f.summary, "severity": f.rule_severity,
            "metrics": f.evidence.get("metrics", {})}


def scenario_names() -> list[str]:
    return sorted(SCENARIOS)


def build_scenario(name: str, seed: int, directory: str) -> str:
    if name not in SCENARIOS:
        raise DslError(f"unknown demo scenario {name!r}; available: {', '.join(scenario_names())}")
    path = os.path.join(directory, f"{name}-{seed}.pcap")
    write_scenario(SCENARIOS[name](seed), path)
    return path


def resolve_capture(db: Database, ref: str) -> str:
    """Turn a capture reference into a file path. ``scenario:<name>`` builds a demo capture; ``capture:<id>`` uses a stored upload."""
    if ref.startswith(SCENARIO_PREFIX):
        name = ref[len(SCENARIO_PREFIX):]
        seed = 101
        if "@" in name:
            name, _, seed_text = name.partition("@")
            seed = int(seed_text)
        return build_scenario(name, seed, tempfile.mkdtemp(prefix="ns-harness-"))
    if ref.startswith("capture:"):
        cid = int(ref.split(":", 1)[1])
        row = db.one("SELECT file_path FROM capture_sessions WHERE id=?", (cid,))
        if row is None or not row["file_path"]:
            raise DslError(f"capture #{cid} has no stored file")
        if not os.path.exists(row["file_path"]):
            raise DslError(f"capture #{cid} file is missing from disk")
        return str(row["file_path"])
    raise DslError("capture reference must be 'scenario:<name>' or 'capture:<id>'")


def run_on_path(compiled: CompiledRule, path: str, settings: Settings, expectation: dict[str, Any] | None = None) -> HarnessResult:
    expectation = expectation or {}
    t0 = time.perf_counter()
    res = HarnessResult(ok=False, capture_ref=path, expectation=expectation)
    try:
        pipe = process_capture(path, settings)
        ctx: AnalysisContext = pipe.ctx
        found = compiled.run(ctx)
        res.events_considered = sum(1 for e in _events(compiled, ctx))
        res.findings = [_summarise(f) for f in found]
    except Exception as exc:  # a rule that crashes must be reported, not raised at the author
        res.problems.append(f"rule failed on this capture: {type(exc).__name__}: {exc}")
        res.duration_ms = (time.perf_counter() - t0) * 1000
        return res
    res.duration_ms = (time.perf_counter() - t0) * 1000
    problems: list[str] = []
    lo = int(expectation.get("min_findings", 0) or 0)
    hi = expectation.get("max_findings")
    n = len(res.findings)
    if n < lo:
        problems.append(f"expected at least {lo} finding(s), got {n}")
    if hi is not None and n > int(hi):
        problems.append(f"expected at most {int(hi)} finding(s), got {n}")
    entity = (expectation.get("expect_entity") or "").strip()
    if entity and entity not in {f.get("entity") for f in res.findings}:
        problems.append(f"expected a finding for {entity}, got {sorted({f.get('entity') for f in res.findings}, key=str)}")
    res.problems.extend(problems)
    res.ok = not problems
    return res


def _events(compiled: CompiledRule, ctx: AnalysisContext) -> list[dict[str, Any]]:
    from .dsl import events_from_context

    return events_from_context(ctx).get(compiled.spec.match, [])


def run_rule_source(source: str, db: Database, settings: Settings, capture_ref: str, expectation: dict[str, Any] | None = None) -> HarnessResult:
    """Compile ``source`` and run it. Compile errors come back as a failed result, never as an exception."""
    try:
        compiled = compile_rule(source)
        path = resolve_capture(db, capture_ref)
    except DslError as exc:
        return HarnessResult(ok=False, capture_ref=capture_ref, problems=[exc.message], expectation=expectation or {})
    return run_on_path(compiled, path, settings, expectation)
