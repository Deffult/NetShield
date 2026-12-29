"""NS-R003 DNS anomaly indicators (visible, unencrypted DNS only)."""
from __future__ import annotations

import math
import statistics
from collections import Counter, defaultdict
from typing import Any

from ..context import AnalysisContext, DnsEvent
from ..scoring import magnitude, temporal_consistency
from .base import Finding, Rule, indicator

_SLD = {"co", "com", "org", "net", "gov", "edu", "ac"}


def base_domain(qname: str) -> str:
    """Naive registrable-domain guess (no public-suffix list): last 2 labels, last 3 for xx.co.yy style."""
    parts = [p for p in qname.rstrip(".").split(".") if p]
    if len(parts) >= 3 and len(parts[-1]) == 2 and parts[-2] in _SLD:
        return ".".join(parts[-3:])
    return ".".join(parts[-2:]) if len(parts) >= 2 else qname


def shannon_entropy(s: str) -> float:
    if not s:
        return 0.0
    c = Counter(s)
    n = len(s)
    return -sum(v / n * math.log2(v / n) for v in c.values())


class DnsAnomaly(Rule):
    id = "NS-R003"
    needs = ("dns",)  # reads DNS events, which only a packet capture produces

    name = "DNS anomalies"
    description = "Unusual DNS behaviour from one client: high query rate, high NXDOMAIN ratio, many unique subdomains of one domain, very long names, high-entropy labels. At least two independent indicators are required."
    category = "DNS anomaly"
    severity = "medium"
    default_params = {
        "window_seconds": 60, "min_queries": 20, "max_query_rate": 1.5, "min_nxdomain_ratio": 0.5, "min_responses_for_ratio": 10,
        "min_unique_subdomains": 30, "long_name_length": 50, "min_long_name_share": 0.25, "entropy_threshold": 3.3,
        "min_entropy_label_length": 16, "min_entropy_share": 0.5, "min_indicators": 2,
        "slow_enabled": True, "slow_window_seconds": 1800.0, "slow_min_unique_subdomains": 60,
    }
    limitations = "Only unencrypted DNS (UDP/53) is visible; DoH/DoT is invisible. Name length alone never triggers the rule. CDNs, security products and DNS-based blocklists can legitimately produce high rates or many unique names. Base-domain extraction is heuristic (no public-suffix list)."

    def evaluate(self, ctx: AnalysisContext, params: dict[str, Any]) -> list[Finding]:
        p = self.merged_params(params)
        W = p["window_seconds"]
        queries: dict[tuple[str, int], list[DnsEvent]] = defaultdict(list)
        responses: dict[tuple[str, int], list[DnsEvent]] = defaultdict(list)
        for e in ctx.dns:
            w = int(e.ts // W)
            if e.qr:
                responses[(e.dst, w)].append(e)  # response goes to the client
            else:
                queries[(e.src, w)].append(e)
        flagged: dict[str, list[tuple[int, dict[str, Any], list[DnsEvent]]]] = defaultdict(list)
        for (src, w), qs in queries.items():
            if len(qs) < p["min_queries"]:
                continue
            rs = responses.get((src, w), [])
            names = [q.qname for q in qs]
            rate = len(qs) / W
            nx = (sum(1 for r in rs if r.rcode == 3) / len(rs)) if len(rs) >= p["min_responses_for_ratio"] else None
            per_base: dict[str, set[str]] = defaultdict(set)
            for n in names:
                per_base[base_domain(n)].add(n)
            top_base, subs = max(per_base.items(), key=lambda kv: len(kv[1]))
            long_share = sum(1 for n in names if len(n) >= p["long_name_length"]) / len(names)
            ent_share = sum(1 for n in names if len(n.split(".")[0]) >= p["min_entropy_label_length"] and shannon_entropy(n.split(".")[0]) >= p["entropy_threshold"]) / len(names)
            inds = [
                indicator("query_rate_per_sec", round(rate, 2), p["max_query_rate"], rate >= p["max_query_rate"], "DNS queries per second from this client"),
                indicator("nxdomain_ratio", None if nx is None else round(nx, 3), p["min_nxdomain_ratio"], nx is not None and nx >= p["min_nxdomain_ratio"], "share of visible responses that are NXDOMAIN (needs enough responses)"),
                indicator("unique_subdomains_one_domain", len(subs), p["min_unique_subdomains"], len(subs) >= p["min_unique_subdomains"], f"distinct names under {top_base}"),
                indicator("long_query_names", round(long_share, 3), p["min_long_name_share"], long_share >= p["min_long_name_share"], f"share of names >= {p['long_name_length']} chars (never sufficient alone)"),
                indicator("high_entropy_labels", round(ent_share, 3), p["min_entropy_share"], ent_share >= p["min_entropy_share"], "share of names whose first label looks random (Shannon entropy)"),
            ]
            if sum(1 for i in inds if i["met"]) >= p["min_indicators"]:
                flagged[src].append((w, {"inds": inds, "top_base": top_base, "median_len": statistics.median(len(n) for n in names), "n": len(qs), "responses": len(rs), "nx": nx, "subs": len(subs), "rate": rate}, qs))
        out: list[Finding] = []
        for src, wins in flagged.items():
            wins.sort(key=lambda x: x[0])
            groups: list[list[tuple[int, dict[str, Any], list[DnsEvent]]]] = []
            for item in wins:
                if groups and item[0] - groups[-1][-1][0] <= 1:
                    groups[-1].append(item)
                else:
                    groups.append([item])
            for g in groups:
                best = max(g, key=lambda x: sum(1 for i in x[1]["inds"] if i["met"]) * 1e6 + x[1]["n"])
                qs = [q for _, _, ql in g for q in ql]
                total_q = len(qs)
                resp = sum(m["responses"] for _, m, _ in g)
                resolvers = sorted({q.dst for q in qs})
                met = [i["name"] for i in best[1]["inds"] if i["met"]]
                bm = best[1]
                fnd = Finding(
                    self.id, f"DNS anomaly indicators from {src}", src, src, resolvers[:20], min(q.ts for q in qs), max(q.ts for q in qs),
                    f"{src} sent {total_q} DNS queries ({bm['rate']:.1f}/s peak window); indicators met: {', '.join(met)}. Dominant domain: {bm['top_base']}. This is an anomaly indicator, not proof of DNS tunnelling.",
                    {"indicators": best[1]["inds"], "metrics": {"queries": total_q, "windows": len(g), "dominant_domain": bm["top_base"], "unique_subdomains_peak_window": bm["subs"], "median_name_length": bm["median_len"], "nxdomain_ratio_peak_window": None if bm["nx"] is None else round(bm["nx"], 3), "sample_queries": [q.qname for q in qs[:10]]}},
                    [], magnitude(bm["rate"], p["max_query_rate"]), min(1.0, bm["subs"] / 200), 0.6, min(1.0, 0.5 + 0.5 * resp / max(total_q, 1)),
                    temporal_consistency([q.ts for q in qs]),
                )
                fnd.rule_severity = self.severity
                out.append(fnd)
        if p["slow_enabled"]:
            out.extend(self._slow(ctx, p, {f.src_ip for f in out if f.src_ip}))
        return out

    def _slow(self, ctx: AnalysisContext, p: dict[str, Any], skip: set[str]) -> list[Finding]:
        """Low-rate DNS tunnelling: too few queries per minute for the per-window pass, but many unique, random-looking
        subdomains of ONE domain accumulate over a long window. Needs both volume and randomness."""
        per: dict[tuple[str, str], list[DnsEvent]] = defaultdict(list)
        for e in ctx.dns:
            if not e.qr and e.src not in skip:
                per[(e.src, base_domain(e.qname))].append(e)
        res: list[Finding] = []
        W = p["slow_window_seconds"]
        for (src, base), qs in per.items():
            if len(qs) < p["slow_min_unique_subdomains"]:
                continue
            qs.sort(key=lambda q: q.ts)
            best: list[DnsEvent] = []
            lo = 0
            for hi in range(len(qs)):
                while qs[hi].ts - qs[lo].ts > W:
                    lo += 1
                if len({q.qname for q in qs[lo:hi + 1]}) >= p["slow_min_unique_subdomains"] and hi - lo + 1 > len(best):
                    best = qs[lo:hi + 1]
            if not best:
                continue
            names = {q.qname for q in best}
            lab = [n for n in names if len(n.split(".")[0]) >= p["min_entropy_label_length"]]
            ent_share = sum(1 for n in lab if shannon_entropy(n.split(".")[0]) >= p["entropy_threshold"]) / len(names)
            long_share = sum(1 for n in names if len(n) >= p["long_name_length"]) / len(names)
            if ent_share < p["min_entropy_share"]:
                continue  # volume of unique names alone (CDNs, blocklist lookups) is not enough
            span = best[-1].ts - best[0].ts
            inds = [
                indicator("unique_subdomains_one_domain", len(names), p["slow_min_unique_subdomains"], True, f"distinct names under {base} within {W:.0f}s (slow pass)"),
                indicator("high_entropy_labels", round(ent_share, 3), p["min_entropy_share"], True, "share of names whose first label looks random (Shannon entropy)"),
                indicator("long_query_names", round(long_share, 3), p["min_long_name_share"], long_share >= p["min_long_name_share"], f"share of names >= {p['long_name_length']} chars (never sufficient alone)"),
                indicator("query_rate_per_sec", round(len(best) / max(span, 1.0), 3), p["max_query_rate"], False, "the rate stays low: this is the slow-and-low shape"),
            ]
            fnd = Finding(
                self.id, f"Slow DNS anomaly indicators from {src}", src, src, sorted({q.dst for q in best})[:20], best[0].ts, best[-1].ts,
                f"{src} sent {len(best)} DNS queries over {span:.0f}s ({len(best) / max(span, 1.0):.2f}/s) with {len(names)} unique random-looking subdomains of {base}. A low-rate pattern consistent with DNS tunnelling/exfiltration; not proof.",
                {"indicators": inds, "metrics": {"queries": len(best), "dominant_domain": base, "unique_subdomains": len(names), "span_s": round(span, 1), "pass": "slow"}},
                [], magnitude(len(names), p["slow_min_unique_subdomains"]), min(1.0, len(names) / 300), 0.6, 0.5, temporal_consistency([q.ts for q in best]),
            )
            fnd.rule_severity = self.severity
            res.append(fnd)
        return res
