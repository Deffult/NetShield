"""Correlation: group findings about the same entity and overlapping/adjacent time into one incident."""
from __future__ import annotations

from collections import defaultdict
from dataclasses import dataclass, field

from .rules.base import Finding


@dataclass
class Group:
    entity: str
    findings: list[Finding] = field(default_factory=list)

    @property
    def first_seen(self) -> float:
        return min(f.first_seen for f in self.findings)

    @property
    def last_seen(self) -> float:
        return max(f.last_seen for f in self.findings)


def correlate(findings: list[Finding], window_seconds: float = 120.0) -> list[Group]:
    """One group per (entity, time cluster). A finding joins the open group of its entity when it starts
    no later than ``window_seconds`` after the group's latest end (so overlapping findings always merge
    and sequential stages of one activity remain together). Findings of different entities are never merged;
    their relationship is kept in the incident's source/destination lists.
    """
    by_entity: dict[str, list[Finding]] = defaultdict(list)
    for f in findings:
        by_entity[f.entity].append(f)
    groups: list[Group] = []
    for entity, fs in by_entity.items():
        fs.sort(key=lambda f: f.first_seen)
        cur: Group | None = None
        for f in fs:
            if cur is not None and f.first_seen <= cur.last_seen + window_seconds:
                cur.findings.append(f)
            else:
                cur = Group(entity, [f])
                groups.append(cur)
    groups.sort(key=lambda g: g.first_seen)
    return groups
