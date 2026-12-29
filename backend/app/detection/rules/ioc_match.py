"""NS-R010 matches against the analyst-maintained list of known-bad IP addresses, networks and domains."""
from __future__ import annotations

from collections import defaultdict
from typing import Any

from ...processing.normalizer import ip_scope
from ..context import AnalysisContext
from ..scoring import temporal_consistency
from .base import Finding, Rule, indicator


def domain_match(qname: str, iocs: dict[str, str]) -> str | None:
    q = qname.lower().rstrip(".")
    while q:
        if q in iocs:
            return q
        _, _, q = q.partition(".")
    return None


class IocMatch(Rule):
    id = "NS-R010"
    # Not a hard requirement: IP indicators still match from flow records. The softer declarations say on every finding
    # what this source could not be checked for, so a flow-only import does not read as "no domain indicators found".
    partial_without = {
        "dns": "domain indicators were not checked: this source carries no DNS events",
        "tls_hello": "SNI indicators were not checked: this source carries no TLS ClientHellos",
    }

    name = "Known indicator (IOC) match"
    description = "An internal host contacted an IP address / network, or resolved a domain, that is on the indicator list kept in Threat Detection > Indicators."
    category = "Threat-intelligence match"
    severity = "high"
    default_params = {"ignore_unanswered_connections": False}
    limitations = ("A deterministic lookup: it is exactly as good as the list. Stale or over-broad entries (shared hosting, CDN addresses, parent domains) cause false positives; entries you do not have cannot match. "
                   "DNS over HTTPS/TLS hides queried names (a TLS server name is still seen unless the hello is split across segments, uses ECH, or is QUIC); only IP contact may then be visible. A match shows contact, not compromise.")

    def evaluate(self, ctx: AnalysisContext, params: dict[str, Any]) -> list[Finding]:
        p = self.merged_params(params)
        if not (ctx.ioc_ips or ctx.ioc_cidrs or ctx.ioc_domains):
            return []
        hits: dict[str, dict[str, Any]] = defaultdict(lambda: {"ips": defaultdict(list), "domains": defaultdict(list), "flow_idx": []})
        for i, f in enumerate(ctx.flows):
            for host, other in ((f.src_ip, f.dst_ip), (f.dst_ip, f.src_ip)):
                if ip_scope(host) != "internal" or ip_scope(other) == "internal":
                    continue
                m = ctx.ioc_ip_match(other)
                if m is None:
                    continue
                if p["ignore_unanswered_connections"] and f.packets_rev == 0:
                    continue
                h = hits[host]
                h["ips"][(other, m[0], m[1])].append(f.first_seen)
                h["flow_idx"].append(i)
        for e in ctx.dns:
            if e.qr or ip_scope(e.src) != "internal":
                continue
            dm = domain_match(e.qname, ctx.ioc_domains)
            if dm:
                hits[e.src]["domains"][(e.qname.lower(), dm, ctx.ioc_domains[dm])].append(e.ts)
        for t in ctx.tls_hellos:  # the TLS server name catches HTTPS to a listed domain even without a DNS query in the capture (cached, DoH, other resolver)
            if t.sni and ip_scope(t.src) == "internal":
                dm = domain_match(t.sni, ctx.ioc_domains)
                if dm:
                    hits[t.src]["domains"][(t.sni, dm, ctx.ioc_domains[dm])].append(t.ts)
        out: list[Finding] = []
        for host, h in hits.items():
            if not h["ips"] and not h["domains"]:
                continue
            ip_n = sum(len(v) for v in h["ips"].values())
            dom_n = sum(len(v) for v in h["domains"].values())
            times = [t for v in h["ips"].values() for t in v] + [t for v in h["domains"].values() for t in v]
            matched = [{"kind": "ip", "observed": k[0], "indicator": k[1], "note": k[2], "count": len(v)} for k, v in h["ips"].items()] + \
                      [{"kind": "domain", "observed": k[0], "indicator": k[1], "note": k[2], "count": len(v)} for k, v in h["domains"].items()]
            matched.sort(key=lambda m: -m["count"])
            inds = [
                indicator("ip_indicator_contacts", ip_n, 1, ip_n >= 1, "connections to listed IPs / networks"),
                indicator("domain_indicator_lookups", dom_n, 1, dom_n >= 1, "DNS queries or TLS server names (SNI) for listed domains"),
                indicator("repeated_contact", ip_n + dom_n, 3, ip_n + dom_n >= 3, "more than a one-off contact"),
                indicator("both_dns_and_connection", min(ip_n, dom_n), 1, ip_n >= 1 and dom_n >= 1, "name lookup/SNI and connection both seen"),
            ]
            first, last = min(times), max(times)
            top = matched[0]
            fnd = Finding(
                self.id, f"Contact with known indicator(s) from {host}", host, host, sorted({m["observed"] for m in matched if m["kind"] == "ip"})[:20], first, last,
                f"{host} contacted {len({m['observed'] for m in matched})} listed indicator(s) ({ip_n} connection(s), {dom_n} DNS lookup(s)); first match: {top['observed']} ({top['note'] or 'no note'}). A match shows contact with something on your list, not that the host is compromised.",
                {"indicators": inds, "metrics": {"matches": matched[:30], "connections": ip_n, "dns_lookups": dom_n}},
                sorted(set(h["flow_idx"]))[:30], min(1.0, 0.4 + 0.2 * min(ip_n + dom_n, 3)), min(1.0, len(matched) / 5), 0.6, 0.9, temporal_consistency(times) if len(times) >= 3 else 0.5,
            )
            fnd.rule_severity = self.severity
            out.append(fnd)
        return out
