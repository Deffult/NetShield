"""The honest evaluation page: the recorded evaluation artifact, shown as it was produced."""
from __future__ import annotations

import json
from pathlib import Path
from typing import Any

from starlette.requests import Request

from ..common import ApiError, route, services

ARTIFACT = Path(__file__).resolve().parents[3] / "evaluation" / "last_run.json"


@route("GET", "/evaluation/latest", "The recorded evaluation run: corpus, device-level result, per-rule recall and the nine evasion probes", "Detection")
def latest(request: Request) -> dict[str, Any]:
    if not ARTIFACT.exists():
        raise ApiError(404, "not_found", "no evaluation artifact on this install: run `python3 -m app.evaluation.evaluate --seeds 501-520 --no-scale --out app/evaluation/last_run.json`")
    doc = json.loads(ARTIFACT.read_text())
    ev = doc.get("evaluation", {})
    probes = doc.get("evasion_probes", {})
    caught = sum(1 for p in probes.values() if p.get("detected_expected_rule_for_actor"))
    return {
        "generated_at": doc.get("generated_at"),
        "environment": doc.get("environment"),
        "corpus": {"captures": ev.get("runs"), "scenarios": ev.get("scenarios"), "seeds": ev.get("seeds"),
                   "throughput": ev.get("throughput"), "source": "synthetic captures from app/testdata/generator.py"},
        "device_level": ev.get("device_level"),
        "per_rule_recall": ev.get("per_rule_recall"),
        "per_scenario": ev.get("per_scenario"),
        "false_positives": ev.get("false_positives"),
        "false_negatives": ev.get("false_negatives"),
        "evasion": {"probes": probes, "caught": caught, "total": len(probes),
                    "note": "These variants sit outside the rules' design envelope on purpose. They are not part of precision or recall; they document blind spots."},
        "honesty": [
            "Every capture in the corpus is synthetic: generated traffic, not a real network. Real captures will produce different numbers.",
            "Precision here is measured against labelled synthetic ground truth, not against an analyst's judgement.",
            "The evasion probes are adversarial variants written by the same author as the rules, so they are a floor on blind spots, not a complete list.",
            "Rules added after this run are listed in per_rule_recall with their own result; a published figure is only valid for the build that produced it.",
        ],
        "reproduce": "python3 -m app.evaluation.evaluate --seeds 501-520 --no-scale --out app/evaluation/last_run.json",
    }
