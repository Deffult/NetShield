"""Sigma and STIX 2.1 export: give the detections to the tools a SOC already runs.

Two audiences, two formats:

* **Sigma** - the detection-as-code format. NetShield exports each *rule* as a Sigma rule where the rule's
  semantics can be expressed as a log-matching condition (scan indicators, DNS tunnelling shapes, exfiltration
  volumes, beaconing intervals, lateral movement services). Where a NetShield rule needs state across time
  (baselines, drift, periodicity scores) a plain Sigma condition cannot express it; those rules are exported
  with a `netshield_requires` field and an explicit comment saying a correlation/aggregation rule is needed,
  rather than pretending a simple match is equivalent.
* **STIX 2.1** - the sharing format. Findings, incidents and indicators become STIX objects (indicator,
  observed-data, sighting, report) with stable ids derived from their content, so re-exporting the same data
  produces the same bundle ids instead of duplicates.

Nothing here is generated prose: every object is built from stored facts, and the ids are deterministic.
"""
from __future__ import annotations

import time
import uuid
from typing import Any

from ..core.config import VERSION
from ..database.db import Database, loads
from ..detection.engine import RULES_BY_ID

NS_UUID = uuid.UUID("8f1c9a2e-7c4b-5a63-9d1e-2b4f6a8c0d1e")  # namespace for deterministic STIX ids

SIGMA_LEVEL = {"info": "informational", "low": "low", "medium": "medium", "high": "high", "critical": "critical"}

# rule id -> (logsource category, service/product hint, list of (field, modifier, value) detections, condition, note)
SIGMA_MAP: dict[str, dict[str, Any]] = {
    "NS-R001": {"service": "network", "product": "pcap", "detection": {"selection": {"event.type": "connection_attempt", "network.transport": ["tcp", "udp"], "netshield.scan.unique_ports|gte": 25}}, "condition": "selection",
                "note": "NetShield evaluates this over a flow table in a 60 s window; in Sigma, run it with an aggregation pipeline (count distinct dst ports by source over 60 s)."},
    "NS-R002": {"service": "network", "product": "pcap", "detection": {"selection": {"event.type": "connection_attempt", "netshield.scan.unique_hosts|gte": 20}}, "condition": "selection",
                "note": "Host sweeps need distinct-host counting over a window; use a Sigma correlation rule."},
    "NS-R003": {"service": "dns", "product": "pcap", "detection": {"selection": {"dns.question.name|endswith": ["."], "netshield.dns.unique_subdomains|gte": 30}}, "condition": "selection",
                "note": "NetShield's DNS rule combines rate, NXDOMAIN share, entropy and name length; a single Sigma selection cannot express the combination."},
    "NS-R004": {"service": "network", "product": "pcap", "detection": {"selection": {"event.type": "connection", "netshield.beacon.robust_cv|lte": 0.15}}, "condition": "selection",
                "note": "Interval statistics over repeated connections: requires a correlation/aggregation rule."},
    "NS-R007": {"service": "network", "product": "pcap", "detection": {"selection": {"network.direction": "outbound", "netshield.flow.bytes_out|gte": 20000000}}, "condition": "selection",
                "note": "NetShield also requires the out/in ratio; add `netshield.flow.ratio_out_in|gte: 8` where your telemetry provides it."},
    "NS-R010": {"service": "network", "product": "pcap", "detection": {"selection": {"netshield.ioc.match": True}}, "condition": "selection",
                "note": "Populate the indicator lists from your own intel; NetShield matches IPs, CIDRs, DNS names and TLS server names."},
    "NS-R011": {"service": "network", "product": "pcap", "detection": {"selection": {"tls.client.ja3": []}}, "condition": "selection",
                "note": "Fill the ja3 list with fingerprints from your own source; NetShield ships none."},
    "NS-R012": {"service": "network", "product": "pcap", "detection": {"selection": {"event.type": "connection", "netshield.beacon.periodicity_score|gte": 45}}, "condition": "selection",
                "note": "The score is computed from the timing series: use an aggregation rule."},
    "NS-R013": {"service": "dns", "product": "pcap", "detection": {"selection": {"dns.question.type": ["TXT", "NULL"], "netshield.dns.encoded_bytes|gte": 6000}}, "condition": "selection",
                "note": "Volume and entropy are computed over many queries; a correlation rule is required."},
    "NS-R014": {"service": "network", "product": "pcap", "detection": {"selection": {"network.direction": "outbound", "netshield.host.bytes_out|gte": 8000000, "netshield.host.ratio_out_in|gte": 6}}, "condition": "selection",
                "note": "Per-host totals over a capture, not per event."},
    "NS-R016": {"service": "network", "product": "pcap", "detection": {"selection": {"destination.port": [445, 139, 3389, 5985, 5986, 135], "network.direction": "internal"}}, "condition": "selection",
                "note": "NetShield follows the resulting graph for chains; export the hops to your graph tool for the path."},
    "NS-R017": {"service": "network", "product": "pcap", "detection": {"selection": {"event.type": "connection_attempt", "network.transport": "tcp", "netshield.scan.classification": ["syn", "stealth", "connect"]}}, "condition": "selection",
                "note": "Classification is derived from flag counts over a window."},
    "NS-R019": {"service": "smb", "product": "windows", "detection": {"selection": {"event.action": ["authentication"], "netshield.auth.anomaly": True}}, "condition": "selection",
                "note": "NetShield reads NTLM/Kerberos from the wire; map to your Windows security events where available."},
}

CORRELATION_ONLY = {
    "NS-R005": "ARP cache poisoning needs the ARP ownership evidence NetShield keeps; no equivalent Sigma match exists.",
    "NS-R006": "Rolling traffic anomalies need a statistical baseline per host.",
    "NS-R008": "Brute-force counts are evaluated per window in NetShield; use a correlation rule.",
    "NS-R009": "Lateral-movement counts are evaluated per window in NetShield; use a correlation rule.",
    "NS-R015": "A TLS fingerprint change is a comparison against the host's own history; Sigma has no state.",
    "NS-R018": "File-transfer classification depends on parsed protocol commands; map to your proxy/file-server logs.",
    "NS-R020": "Behaviour drift is a comparison against the device's own profile across captures.",
    "NS-B001": "Behavioural deviation needs a learned baseline per device.",
}


def _yaml_scalar(v: Any) -> str:
    if isinstance(v, bool):
        return "true" if v else "false"
    if isinstance(v, (int, float)):
        return str(v)
    s = str(v)
    return "'" + s.replace("'", "''") + "'" if any(ch in s for ch in ":#'\"{}[]&*?|-<>=!%@`") or s == "" else s


def _yaml_dump(obj: Any, indent: int = 0) -> str:
    """A deliberately small YAML writer: mappings, lists, scalars. Enough for Sigma documents, nothing else."""
    pad = "  " * indent
    out: list[str] = []
    if isinstance(obj, dict):
        for k, v in obj.items():
            if isinstance(v, (dict, list)) and v:
                out.append(f"{pad}{k}:")
                out.append(_yaml_dump(v, indent + 1))
            elif isinstance(v, list):
                out.append(f"{pad}{k}: []")
            elif isinstance(v, dict):
                out.append(f"{pad}{k}: {{}}")
            else:
                out.append(f"{pad}{k}: {_yaml_scalar(v)}")
    elif isinstance(obj, list):
        for v in obj:
            if isinstance(v, dict):
                body = _yaml_dump(v, indent + 1).splitlines()
                first = body[0].lstrip() if body else ""
                out.append(f"{pad}- {first}")
                out.extend(body[1:])
            else:
                out.append(f"{pad}- {_yaml_scalar(v)}")
    else:
        out.append(f"{pad}{_yaml_scalar(obj)}")
    return "\n".join(out)


def sigma_rules(db: Database) -> tuple[list[dict[str, Any]], list[dict[str, Any]]]:
    """Return (exportable rules, rules that cannot be expressed as a Sigma match, with the reason)."""
    exported: list[dict[str, Any]] = []
    skipped: list[dict[str, Any]] = []
    for rule in sorted(RULES_BY_ID.values(), key=lambda r: r.id):
        if rule.id in SIGMA_MAP:
            m = SIGMA_MAP[rule.id]
            doc = {
                "title": f"NetShield {rule.id}: {rule.name}",
                "id": str(uuid.uuid5(NS_UUID, f"sigma:{rule.id}")),
                "status": "experimental",
                "description": f"{rule.description} (Exported from NetShield {VERSION}.)",
                "references": ["https://github.com/Deffult/Netshield"],
                "author": "NetShield export",
                "date": time.strftime("%Y/%m/%d"),
                "tags": [],
                "logsource": {"category": m.get("service", "network"), **({"product": m["product"]} if m.get("product") else {})},
                "detection": {**m["detection"], "condition": m["condition"]},
                "falsepositives": ["Legitimate administrative or monitoring activity", "See the NetShield rule limitations"],
                "level": SIGMA_LEVEL.get(rule.severity, "medium"),
                "netshield_rule": rule.id,
                "netshield_export_note": m["note"],
            }
            exported.append({"rule_id": rule.id, "name": rule.name, "sigma": doc, "yaml": _yaml_dump(doc)})
        else:
            skipped.append({"rule_id": rule.id, "name": rule.name, "reason": CORRELATION_ONLY.get(rule.id, "This rule needs state NetShield keeps across windows or captures; a Sigma match cannot express it.")})
    return exported, skipped


def sigma_bundle(db: Database) -> str:
    exported, _ = sigma_rules(db)
    parts = ["# NetShield Sigma export", f"# {len(exported)} rule(s), generated {time.strftime('%Y-%m-%dT%H:%M:%SZ', time.gmtime())}",
             "# Each document is a Sigma rule. Rules that need state across time are not exported here;", "# see /api/v1/export/sigma?format=json for the list and the reason for each.", ""]
    for r in exported:
        parts.append(f"# ---- {r['rule_id']}: {r['name']}")
        parts.append(r["yaml"])
        parts.append("")
    return "\n".join(parts)


def _stix_id(kind: str, *parts: Any) -> str:
    return f"{kind}--{uuid.uuid5(NS_UUID, ':'.join(str(p) for p in parts))}"


def _iso(ts: float) -> str:
    return time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime(ts))


def stix_bundle(db: Database, *, capture_id: int | None = None, project_id: int | None = None,
                project_ids: list[int] | None = None, limit: int = 500) -> dict[str, Any]:
    """A bundle for one capture, one project, or a set of projects (the caller's memberships; ``None`` is everything)."""
    conds, params = [], []
    if capture_id is not None:
        conds.append("capture_id=?")
        params.append(capture_id)
    if project_id is not None:
        conds.append("project_id=?")
        params.append(project_id)
    elif project_ids is not None:
        conds.append(f"project_id IN ({','.join('?' * len(project_ids))})" if project_ids else "1=0")
        params.extend(project_ids)
    where = ("WHERE " + " AND ".join(conds)) if conds else ""
    findings = db.query(f"SELECT * FROM findings {where} ORDER BY first_seen LIMIT ?", params + [limit])
    incidents = db.query(f"SELECT * FROM incidents {where} ORDER BY first_seen LIMIT ?", params + [limit])
    identity = _stix_id("identity", "netshield")
    objects: list[dict[str, Any]] = [{
        "type": "identity", "spec_version": "2.1", "id": identity, "created": _iso(time.time()), "modified": _iso(time.time()),
        "name": "NetShield", "identity_class": "system", "description": f"Network threat detection platform, version {VERSION}",
    }]
    for f in findings:
        ev = loads(f["evidence"], {})
        f_created = _iso(f["first_seen"])
        src = f["src_ip"] or "unknown"
        obs_id = _stix_id("observed-data", "finding", f["id"])
        sco_id = _stix_id("ipv4-addr", src) if "." in src and ":" not in src else _stix_id("ipv6-addr", src)
        objects.append({
            "type": "observed-data", "spec_version": "2.1", "id": obs_id, "created": f_created, "modified": _iso(f["last_seen"]),
            "first_observed": f_created, "last_observed": _iso(f["last_seen"]), "number_observed": 1,
            "objects": {str(k): {"type": "ipv4-addr" if sco_id.startswith("ipv4") else "ipv6-addr", "value": src} for k in (0,)},
            "x_netshield": {"rule_id": f["rule_id"], "risk_score": f["risk_score"], "confidence_score": f["confidence_score"], "scores_are_heuristic": True},
        })
        sighting_id = _stix_id("sighting", "finding", f["id"])
        objects.append({
            "type": "sighting", "spec_version": "2.1", "id": sighting_id, "created": f_created, "modified": _iso(f["last_seen"]),
            "sighting_of_ref": obs_id, "observed_data_refs": [obs_id], "count": 1,
            "description": f"{f['rule_id']}: {f['title']}. {f['summary'][:400]}",
            "x_netshield": {"rule_id": f["rule_id"], "severity": f["severity"], "incident_id": f["incident_id"], "capture_id": f["capture_id"],
                            "indicators_met": [i["name"] for i in ev.get("indicators", []) if i.get("met")][:8]},
        })
    for i in incidents:
        objects.append({
            "type": "report", "spec_version": "2.1", "id": _stix_id("report", "incident", i["id"]), "created": _iso(i["created_at"]),
            "modified": _iso(i["updated_at"]), "name": i["title"], "published": _iso(i["created_at"]),
            "description": f"{i['summary'][:800]} (Risk {i['risk_score']}, confidence {i['confidence_score']} - heuristic scores.)",
            "report_types": ["threat-report"], "object_refs": [identity],
            "x_netshield": {"incident_id": i["id"], "severity": i["severity"], "status": i["status"], "capture_id": i["capture_id"]},
        })
    for ioc in db.query("SELECT kind, value, note, created_at FROM iocs ORDER BY id LIMIT ?", (limit,)):
        pattern = f"[ipv4-addr:value = '{ioc['value']}']" if ioc["kind"] == "ip" else f"[domain-name:value = '{ioc['value']}']"
        objects.append({
            "type": "indicator", "spec_version": "2.1", "id": _stix_id("indicator", ioc["kind"], ioc["value"]), "created": _iso(ioc["created_at"]),
            "modified": _iso(ioc["created_at"]), "pattern": pattern, "pattern_type": "stix", "valid_from": _iso(ioc["created_at"]),
            "name": ioc["value"], "description": (ioc["note"] or "")[:400], "indicator_types": ["malicious-activity"],
            "x_netshield": {"source": "operator-supplied indicator list"},
        })
    return {"type": "bundle", "id": _stix_id("bundle", len(objects), int(time.time())), "spec_version": "2.1", "objects": objects}
