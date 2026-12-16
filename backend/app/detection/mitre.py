"""MITRE ATT&CK mapping for NetShield detections.

The mapping is a static table written by the NetShield author. It says which ATT&CK technique each rule's *pattern is consistent
with*; it is context for an analyst, not proof that the technique was used (every NetShield rule is an indicator). Rules whose
pattern has no clean technique (NS-R006, NS-B001 behaviour deviation, NS-R010 whose technique depends on the indicator) are
deliberately left unmapped rather than stretched to fit.

Technique ids and names are from ATT&CK Enterprise; the table was typed from memory of the public matrix and has not been
checked against a specific ATT&CK release - verify ids before quoting them in a formal report.
External detectors (Suricata) may supply their own technique ids in alert metadata; those are shown as given.
"""
from __future__ import annotations

import re
from typing import Any

TACTICS = {
    "TA0006": "Credential Access", "TA0007": "Discovery", "TA0008": "Lateral Movement", "TA0009": "Collection",
    "TA0010": "Exfiltration", "TA0011": "Command and Control",
}
TECHNIQUES: dict[str, dict[str, Any]] = {
    "T1046": {"name": "Network Service Discovery", "tactics": ["TA0007"]},
    "T1018": {"name": "Remote System Discovery", "tactics": ["TA0007"]},
    "T1071": {"name": "Application Layer Protocol", "tactics": ["TA0011"]},
    "T1071.004": {"name": "Application Layer Protocol: DNS", "tactics": ["TA0011"]},
    "T1557.002": {"name": "Adversary-in-the-Middle: ARP Cache Poisoning", "tactics": ["TA0006", "TA0009"]},
    "T1041": {"name": "Exfiltration Over C2 Channel", "tactics": ["TA0010"]},
    "T1048": {"name": "Exfiltration Over Alternative Protocol", "tactics": ["TA0010"]},
    "T1110": {"name": "Brute Force", "tactics": ["TA0006"]},
    "T1021": {"name": "Remote Services", "tactics": ["TA0008"]},
}
RULE_TECHNIQUES: dict[str, list[str]] = {
    "NS-R001": ["T1046"],
    "NS-R002": ["T1018", "T1046"],
    "NS-R003": ["T1071.004"],
    "NS-R004": ["T1071"],
    "NS-R005": ["T1557.002"],
    "NS-R006": [],
    "NS-R007": ["T1041", "T1048"],
    "NS-R008": ["T1110"],
    "NS-R009": ["T1021"],
    "NS-R010": [],
    "NS-R011": [],
    "NS-X001": [],  # techniques come from the alert metadata when Suricata supplies them
    "NS-X002": [],
    "NS-B001": [],
}
_ID = re.compile(r"^T\d{4}(\.\d{3})?$")


def _url(tid: str) -> str:
    return "https://attack.mitre.org/techniques/" + tid.replace(".", "/") + "/"


def describe(tid: str) -> dict[str, Any]:
    t = TECHNIQUES.get(tid)
    return {"id": tid, "name": t["name"] if t else "", "tactics": [TACTICS.get(x, x) for x in (t["tactics"] if t else [])], "url": _url(tid)}


def techniques_for(rule_id: str, evidence: dict[str, Any] | None = None) -> list[dict[str, Any]]:
    """Techniques for a finding: the rule's table entry plus any well-formed ids an external detector put in evidence['mitre']."""
    ids = list(RULE_TECHNIQUES.get(rule_id, []))
    extra = (evidence or {}).get("mitre")
    if isinstance(extra, list):
        for x in extra[:10]:
            if isinstance(x, str) and _ID.match(x) and x not in ids:
                ids.append(x)
    return [describe(i) for i in ids]


def merge(lists: list[list[dict[str, Any]]]) -> list[dict[str, Any]]:
    seen: dict[str, dict[str, Any]] = {}
    for lst in lists:
        for t in lst:
            seen.setdefault(t["id"], t)
    return sorted(seen.values(), key=lambda t: t["id"])


def coverage(rule_names: dict[str, str]) -> dict[str, Any]:
    """ATT&CK coverage of the rules shipped: tactic -> technique -> rules, plus rules with no mapping."""
    by_tid: dict[str, list[str]] = {}
    for rid, tids in RULE_TECHNIQUES.items():
        for tid in tids:
            by_tid.setdefault(tid, []).append(rid)
    tactics: dict[str, list[dict[str, Any]]] = {}
    for tid, rids in sorted(by_tid.items()):
        d = describe(tid)
        for tac in TECHNIQUES[tid]["tactics"]:
            tactics.setdefault(TACTICS[tac], []).append({**d, "rules": [{"id": r, "name": rule_names.get(r, r)} for r in rids]})
    unmapped = [{"id": r, "name": rule_names.get(r, r)} for r, t in RULE_TECHNIQUES.items() if not t]
    return {"tactics": [{"tactic": k, "techniques": v} for k, v in sorted(tactics.items())], "unmapped_rules": unmapped,
            "note": "Mapping is consistent-with, not proof. Only techniques with at least one NetShield rule are listed; this is NOT a claim of coverage of the ATT&CK matrix."}
