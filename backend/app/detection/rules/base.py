"""Rule base class, Finding model and shared sliding-window helpers."""
from __future__ import annotations

import bisect
from abc import ABC, abstractmethod
from collections import Counter
from dataclasses import dataclass, field
from typing import Any, Hashable, Sequence

from ..context import AnalysisContext


@dataclass
class Finding:
    rule_id: str
    title: str
    entity: str  # correlation key: source IP, or "mac:<addr>" when no IP can be resolved
    src_ip: str | None
    dst_ips: list[str]
    first_seen: float
    last_seen: float
    summary: str
    evidence: dict[str, Any]
    flow_idx: list[int] = field(default_factory=list)  # indices into ctx.flows (sample of supporting flows)
    # scoring inputs, all in 0..1
    magnitude: float = 0.0
    breadth: float = 0.0
    exposure: float = 1.0
    quality: float = 0.5
    temporal: float = 0.0
    # filled by scoring
    severity: str = "info"
    risk_score: float = 0.0
    confidence_score: float = 0.0
    score_breakdown: dict[str, Any] = field(default_factory=dict)
    rule_severity: str = "medium"


def indicator(name: str, value: Any, threshold: Any, met: bool, description: str) -> dict[str, Any]:
    return {"name": name, "value": value, "threshold": threshold, "met": bool(met), "description": description}


class Rule(ABC):
    id: str = ""
    name: str = ""
    description: str = ""
    category: str = ""
    severity: str = "medium"
    default_params: dict[str, Any] = {}
    limitations: str = ""
    # Rule dependencies (see engine.apply_dependencies). Both are scoped to the finding's entity: a dependency is about
    # the same host, not about the capture as a whole. Declaring one requires a reason, which the API and the docs show.
    requires: tuple[str, ...] = ()   # findings only stand when one of these rules also produced a finding for the entity
    excludes: tuple[str, ...] = ()   # findings are explained away when one of these rules produced a finding for it
    dependency_note: str = ""        # why the edges above exist, in one sentence a reviewer can check
    # What this rule reads from the context (see context.CAPABILITIES). A source that does not carry it - a log-only
    # import has flows and no packets, no payload, no DNS events - skips the rule and records why, instead of evaluating
    # it on empty data and producing a finding that looks complete.
    needs: tuple[str, ...] = ()
    # The softer half: the rule still runs, but says on every finding what it could not check because the source does not
    # carry a capability (capability -> one sentence, in the finding's evidence under ``not_checked``). ioc_match is the
    # model: IP indicators still match from flows, but domain and SNI indicators cannot be checked without DNS and TLS.
    partial_without: dict[str, str] = {}

    @abstractmethod
    def evaluate(self, ctx: AnalysisContext, params: dict[str, Any]) -> list[Finding]:
        ...

    def merged_params(self, overrides: dict[str, Any] | None) -> dict[str, Any]:
        p = dict(self.default_params)
        if overrides:
            for k, v in overrides.items():
                if k in p:
                    p[k] = v
        return p


def unique_episodes(events: Sequence[tuple[float, Hashable]], window: float, threshold: int) -> list[tuple[float, float, int]]:
    """Find time-ordered episodes where >= ``threshold`` distinct keys occur inside any ``window``-second span.

    ``events`` must be sorted by time. Returns merged ``(start, end, max_unique_in_window)`` episodes.
    Overlapping hit windows are merged; episodes separated by more than ``window`` seconds stay separate.
    """
    hits: list[tuple[float, float, int]] = []
    cnt: Counter[Hashable] = Counter()
    left = 0
    for right, (t, k) in enumerate(events):
        cnt[k] += 1
        while events[left][0] < t - window:
            lk = events[left][1]
            cnt[lk] -= 1
            if cnt[lk] == 0:
                del cnt[lk]
            left += 1
        if len(cnt) >= threshold:
            hits.append((events[left][0], t, len(cnt)))
    merged: list[list[float]] = []
    for s, e, u in hits:
        if merged and s <= merged[-1][1] + window:
            merged[-1][1] = max(merged[-1][1], e)
            merged[-1][2] = max(merged[-1][2], u)
        else:
            merged.append([s, e, u])
    return [(a, b, int(c)) for a, b, c in merged]


def slice_by_time(times: list[float], start: float, end: float) -> tuple[int, int]:
    return bisect.bisect_left(times, start), bisect.bisect_right(times, end)
