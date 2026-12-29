"""NS-X001 / NS-X002 / NS-X003: alerts imported from Suricata, Zeek and syslog, turned into findings so they are
scored and correlated with NetShield's own."""
from __future__ import annotations

from collections import defaultdict
from typing import Any

from ...processing.normalizer import ip_scope
from ..context import AnalysisContext
from ..scoring import temporal_consistency
from .base import Finding, Rule, indicator

SEV_MAG = {1: 0.8, 2: 0.5, 3: 0.2}


class _External(Rule):
    source = ""
    category = "External detector alert"
    default_params: dict[str, Any] = {"ignore_signatures": [], "min_alerts": 1}

    def evaluate(self, ctx: AnalysisContext, params: dict[str, Any]) -> list[Finding]:
        p = self.merged_params(params)
        ignore = {str(x).lower() for x in p["ignore_signatures"]}
        groups: dict[tuple[str, str, str], list[dict[str, Any]]] = defaultdict(list)
        for a in ctx.external_alerts:
            if a["source"] != self.source:
                continue
            if str(a["sid"]).lower() in ignore or str(a["signature"]).lower() in ignore:
                continue
            src, dst = str(a["src_ip"]), str(a["dst_ip"])
            entity = src if ip_scope(src) == "internal" or ip_scope(dst) != "internal" else dst  # an inbound attack is about the victim
            groups[(entity, str(a["sid"]), str(a["signature"]))].append(a)
        pair_flows: dict[tuple[str, str], list[int]] = defaultdict(list)
        if groups:
            for i, f in enumerate(ctx.flows):
                pair_flows[(f.src_ip, f.dst_ip)].append(i)
        out: list[Finding] = []
        for (entity, sid, sig), alerts in groups.items():
            if len(alerts) < p["min_alerts"]:
                continue
            ts = sorted(float(a["ts"]) for a in alerts)  # type: ignore[arg-type]
            # a syslog event has no destination: an empty address is dropped rather than carried as a peer
            dsts = sorted({str(a["dst_ip"]) if str(a["src_ip"]) == entity else str(a["src_ip"]) for a in alerts} - {""})
            sev = min(int(a["severity"]) for a in alerts)
            techniques = sorted({t for a in alerts for t in a.get("mitre", [])})
            flow_idx: list[int] = []
            for a in alerts[:50]:
                for key in ((str(a["src_ip"]), str(a["dst_ip"])), (str(a["dst_ip"]), str(a["src_ip"]))):
                    for i in pair_flows.get(key, []):
                        f = ctx.flows[i]
                        if f.first_seen - 5 <= float(a["ts"]) <= f.last_seen + 5 and i not in flow_idx:  # type: ignore[arg-type]
                            flow_idx.append(i)
                if len(flow_idx) >= 20:
                    break
            n = len(alerts)
            label = {"suricata": "Suricata", "zeek": "Zeek", "syslog": "Syslog"}.get(self.source, self.source)
            fnd = Finding(
                rule_id=self.id, title=f"{label} alert: {sig[:120]}", entity=entity, src_ip=entity, dst_ips=dsts[:50], first_seen=ts[0], last_seen=ts[-1],
                summary=(f"{label} reported {n} alert(s) for '{sig[:120]}'" + (f" (sid {sid})" if sid else "") + f" involving {entity}. "
                         f"This is the other tool's verdict, imported as is; NetShield did not re-verify the match."),
                evidence={
                    "indicators": [
                        indicator("detector_flagged", n, 1, True, f"alerts raised by {label} for this signature and host"),
                        indicator("repeated_alerts", n, 3, n >= 3, "the same signature fired repeatedly"),
                        indicator("detector_high_severity", sev, 1, sev == 1, "the detector rated it its highest severity (1)"),
                    ],
                    "metrics": {"source": self.source, "signature": sig, "sid": sid, "detector_category": alerts[0].get("category", ""), "alerts": n,
                                "detector_severity": sev, "peers": dsts[:20]},
                    **({"mitre": techniques} if techniques else {}),
                },
                flow_idx=flow_idx[:20], magnitude=SEV_MAG.get(sev, 0.5), breadth=min(1.0, len(dsts) / 10), exposure=1.0 if all(ip_scope(d) == "internal" for d in dsts) else 0.6,
                quality=0.8, temporal=temporal_consistency(ts),
            )
            fnd.rule_severity = self.severity
            out.append(fnd)
        return out


class SuricataAlerts(_External):
    id = "NS-X001"
    name = "Suricata alerts (imported)"
    source = "suricata"
    description = "Alerts from a Suricata eve.json file imported for this capture, grouped per host and signature."
    severity = "medium"
    limitations = ("NetShield trusts the file: it cannot tell whether the alert was a true match, and quality depends on the Suricata ruleset and version that produced it. "
                   "Alerts whose timestamps fall outside the capture window are rejected at import. Signature-based detection sees what its rules describe and nothing else.")


class ZeekNotices(_External):
    id = "NS-X002"
    name = "Zeek notices (imported)"
    source = "zeek"
    description = "Notices and Intel-framework matches from a Zeek notice.log or intel.log imported for this capture, grouped per host and note type."
    severity = "medium"
    limitations = ("Only notice.log and intel.log are read; Zeek's conn, dns and other logs are not analysed here. Zeek notices vary widely in meaning "
                   "(a scan notice and a certificate-expiry notice score alike), so tune with the ignore list.")


class SyslogEvents(_External):
    id = "NS-X003"
    name = "Syslog events (imported)"
    source = "syslog"
    description = ("Messages received by the syslog listener and imported for this capture, grouped per sending host and "
                   "message. The sending address is the only part NetShield knows for itself.")
    severity = "low"
    limitations = ("A syslog message is whatever the sender wrote. The source address is the one fact NetShield has, the "
                   "destination is unknown because a syslog line carries none, the application and facility come from the "
                   "header and are not verified, and the severity is the sender's own claim mapped to a coarse scale "
                   "(0-3 highest, 4 middle, 5-7 lowest). Nothing here says the message is true, only that it arrived.")
