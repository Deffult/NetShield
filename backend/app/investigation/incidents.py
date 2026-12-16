"""Incident construction from correlated finding groups."""
from __future__ import annotations

from typing import Any

from ..detection.correlation import Group
from ..detection.scoring import band, score_incident

RECOMMENDATIONS: dict[str, list[str]] = {
    "Reconnaissance": [
        "Check whether the source is an authorised scanner (vulnerability scanner, inventory or monitoring tool) before treating this as hostile.",
        "Identify the device owner and review the source host for signs of compromise (unexpected processes, recent logins).",
        "Review logs and exposed services on the targeted host(s); note which ports answered.",
        "If unauthorised, consider restricting the source at your firewall after verification (manual decision - NetShield does not change network configuration).",
    ],
    "DNS anomaly": [
        "Identify which process or application on the client generates the queries.",
        "Review resolver logs for the dominant domain and assess it with your own threat-intelligence sources.",
        "Remember encrypted DNS is invisible here; compare with the client's other traffic before concluding.",
    ],
    "Command and control indicators": [
        "Identify the owner and reputation of the destination using your own sources.",
        "Determine which process on the source host opens these connections and whether it matches known software (updaters, agents, monitoring).",
        "Capture a longer period to confirm the interval and look for payload-size or destination changes.",
    ],
    "Man-in-the-middle indicators": [
        "Verify the legitimate MAC address of the claimed IP (switch/router interface or ARP table).",
        "Locate the device with the conflicting MAC (switch CAM table) and check whether it is authorised (failover, NIC replacement, VM migration).",
        "If unauthorised, consider switch protections such as Dynamic ARP Inspection / port security (manual configuration decision).",
    ],
    "Data exfiltration indicators": [
        "Identify what the source host was uploading and to whom: check the owner of the destination and any approved backup, sync or submission jobs.",
        "If it is not an approved transfer, treat data on the source host as potentially exposed and review what it can access.",
        "Add the destination to the rule's allow list only after confirming it is legitimate.",
    ],
    "Credential attack indicators": [
        "Review authentication logs on the target service for the same period (failed and successful logins from the source).",
        "Check whether the source is automation (monitoring, configuration management, backup) before treating it as hostile.",
        "If hostile, consider account lockout, MFA and source restrictions on the target (manual decision - NetShield does not change configuration).",
    ],
    "Lateral movement indicators": [
        "Confirm whether the source is an administrator workstation or management/patching system; if not, treat it as potentially compromised.",
        "Review logins on the contacted hosts for the same period and which accounts were used.",
        "Check the contacted hosts for new services, scheduled tasks or files created at that time.",
    ],
    "Threat-intelligence match": [
        "Check the source of the matching indicator and how current it is; shared hosting and CDN addresses cause false matches.",
        "Identify the process on the host that made the connection or lookup and review the host for compromise.",
        "Search other captures and logs for further contact with the same indicator.",
    ],
    "TLS client anomaly": [
        "Identify the program that makes these TLS connections (process list or EDR on the host, or the server names listed in the finding).",
        "If it is software you know (a developer tool, script, VPN or IoT client), add its JA3 to the knowledge of your team and consider silencing the indicator for this host.",
        "If you do not recognise the program, treat the host as suspicious and check what the server names resolve to.",
    ],
    "External detector alert": [
        "Open the original alert in Suricata or Zeek (signature text, rule reference, payload where the tool kept it) and judge whether it is a true match.",
        "Check whether NetShield's own findings for the same host agree; independent agreement raises confidence.",
        "If the signature is noisy for your network, add it to this rule's ignore list after reviewing several alerts.",
    ],
    "Traffic anomaly": [
        "Ask the device owner about scheduled jobs, backups or migrations in this period.",
        "Inspect the related flows to see which destinations and protocols changed.",
    ],
    "Behavioural anomaly": [
        "Compare the deviating metrics against the device's expected role and recent changes.",
        "Review the related flows; if a rule-based finding is linked, prioritise that evidence.",
    ],
}
CATEGORY_PRIORITY = ["Threat-intelligence match", "External detector alert", "Man-in-the-middle indicators", "Data exfiltration indicators", "Lateral movement indicators", "Credential attack indicators", "Reconnaissance", "Command and control indicators", "DNS anomaly", "TLS client anomaly", "Traffic anomaly", "Behavioural anomaly"]


def build_incident(group: Group, category_by_rule: dict[str, str]) -> dict[str, Any]:
    fs = group.findings
    scored = [{"rule_id": f.rule_id, "risk_score": f.risk_score, "confidence_score": f.confidence_score} for f in fs]
    risk, conf, breakdown = score_incident(scored)
    cats = {category_by_rule.get(f.rule_id, f.rule_id) for f in fs}
    primary_f = max((f for f in fs if category_by_rule.get(f.rule_id) != "Behavioural anomaly") or fs, key=lambda f: f.risk_score)
    category = category_by_rule.get(primary_f.rule_id, "Unknown")
    src_ips = sorted({f.src_ip for f in fs if f.src_ip} | ({group.entity} if not group.entity.startswith("mac:") else set()))
    dst_ips = sorted({d for f in fs for d in f.dst_ips})
    sources = sorted({f.rule_id for f in fs})
    who = group.entity
    title = f"{category}: {who}" if len(cats) == 1 else f"{category} with related activity: {who}"
    recs: list[str] = []
    for c in sorted(cats, key=lambda c: CATEGORY_PRIORITY.index(c) if c in CATEGORY_PRIORITY else 99):
        for r in RECOMMENDATIONS.get(c, []):
            if r not in recs:
                recs.append(r)
    summary = (
        f"{len(fs)} finding(s) from {len(sources)} detection source(s) ({', '.join(sources)}) about {who} between the first and last observation. "
        + (f"Independent rule-based and behavioural evidence agree. " if len(sources) > 1 else "Single detection source; treat as an indicator, not a confirmed attack. ")
        + "Scores are heuristic."
    )
    return {
        "title": title, "category": category, "severity": band(risk), "risk_score": risk, "confidence_score": conf, "score_breakdown": breakdown,
        "first_seen": group.first_seen, "last_seen": group.last_seen, "src_ips": src_ips, "dst_ips": dst_ips, "summary": summary,
        "recommendations": recs, "entity": group.entity,
    }
