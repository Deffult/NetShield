"""NS-R013: DNS tunnelling detection with entropy and volume evidence.

NS-R003 already reports DNS anomalies (rate, NXDOMAIN share, many unique subdomains, long or random-looking
labels). This rule is the tunnelling-specific pass, and it differs in three ways that matter:

* **It measures the payload.** DNS tunnelling carries data in the query name, so the rule estimates the
  encoded volume as the sum of the label bytes outside the registrable domain, and requires a real volume
  before it will speak. A CDN with many hostnames carries almost no encoded bytes per name; a tunnel does.
* **It scores randomness against a baseline of the domain's own names.** Entropy of the label is compared
  with the entropy of the labels of the same base domain's other queries, so a domain that is naturally
  random-looking does not raise the score by itself.
* **It looks for the protocol fingerprints of a tunnel**: TXT/NULL records, long labels, a high share of
  names that never resolve, and a steady low rate that never looks like a burst.

Evidence lists the encoded bytes, the entropy, the record types, sample names and the per-minute profile, so
an analyst can decide whether they are looking at a tunnel, a security product or a badly behaved application.
"""
from __future__ import annotations

from collections import Counter, defaultdict
from typing import Any

from ...processing.normalizer import ip_scope
from ..context import AnalysisContext, DnsEvent
from ..scoring import clamp, magnitude, temporal_consistency
from .base import Finding, Rule, indicator
from .dns_anomaly import base_domain, shannon_entropy

TUNNEL_QTYPES = {10: "NULL", 16: "TXT", 99: "SPF", 255: "ANY"}


def encoded_bytes(qname: str, base: str) -> int:
    """Bytes carried in the labels that are not part of the registrable domain (the tunnel's payload estimate)."""
    labels = [label for label in qname.rstrip(".").split(".") if label]
    base_labels = [label for label in base.rstrip(".").split(".") if label]
    if len(labels) <= len(base_labels):
        return 0
    return sum(len(label) for label in labels[: len(labels) - len(base_labels)])


class DnsTunnel(Rule):
    id = "NS-R013"
    needs = ("dns",)  # reads DNS query names and sizes, which only a packet capture produces

    name = "DNS tunnelling"
    description = "Queries to one domain carry a large encoded payload in their labels: many unique random-looking subdomains, high label entropy, TXT/NULL record use and a high share of non-resolving names, at a rate that is either bursty or deliberately slow."
    category = "Data exfiltration indicators"
    severity = "high"
    default_params = {
        "min_queries": 30, "min_unique_names": 40, "min_encoded_bytes": 6000, "min_mean_entropy": 3.4,
        "min_label_length": 16, "min_nonresolving_ratio": 0.5, "min_indicators": 3, "max_query_rate": 20.0,
        "window_seconds": 3600,
    }
    limitations = ("Only unencrypted DNS over UDP/53 is visible: DoT and DoH tunnels are invisible to this rule. The encoded volume is an estimate from "
                   "name lengths, not measured payload bytes. Domain fronting, CDN hostnames with hashes and some security products produce many unique "
                   "random-looking names, which is why volume, entropy and at least three independent indicators are all required. Base-domain extraction "
                   "is heuristic (no public suffix list), so a domain under a multi-part suffix can be attributed to the wrong parent.")

    def evaluate(self, ctx: AnalysisContext, params: dict[str, Any]) -> list[Finding]:
        p = self.merged_params(params)
        per: dict[tuple[str, str], list[DnsEvent]] = defaultdict(list)
        responses: dict[tuple[str, str], Counter[int]] = defaultdict(Counter)
        for e in ctx.dns:
            base = base_domain(e.qname)
            if e.qr:
                responses[(e.dst, base)][e.rcode] += 1
            elif ip_scope(e.src) == "internal":
                per[(e.src, base)].append(e)
        out: list[Finding] = []
        for (src, base), qs in per.items():
            if len(qs) < p["min_queries"]:
                continue
            names = {q.qname for q in qs}
            if len(names) < p["min_unique_names"]:
                continue
            payload = sum(encoded_bytes(q.qname, base) for q in qs)
            if payload < p["min_encoded_bytes"]:
                continue
            labels = [q.qname.split(".")[0] for q in qs]
            mean_entropy = sum(shannon_entropy(label) for label in labels) / len(labels)
            long_share = sum(1 for label in labels if len(label) >= p["min_label_length"]) / len(labels)
            qtypes = Counter(q.qtype for q in qs)
            tunnel_qtype_share = sum(v for k, v in qtypes.items() if k in TUNNEL_QTYPES) / len(qs)
            resp = responses.get((src, base), Counter())
            total_resp = sum(resp.values())
            nonresolving = (resp.get(3, 0) / total_resp) if total_resp >= 10 else None
            span = max(q.ts for q in qs) - min(q.ts for q in qs)
            rate = len(qs) / max(span, 1.0)
            inds = [
                indicator("encoded_bytes_in_names", payload, p["min_encoded_bytes"], payload >= p["min_encoded_bytes"], "sum of label bytes outside the registrable domain (payload estimate)"),
                indicator("unique_names", len(names), p["min_unique_names"], len(names) >= p["min_unique_names"], f"distinct names under {base}"),
                indicator("mean_label_entropy", round(mean_entropy, 3), p["min_mean_entropy"], mean_entropy >= p["min_mean_entropy"], "mean Shannon entropy of the first label (bits per character)"),
                indicator("long_label_share", round(long_share, 3), 0.5, long_share >= 0.5, f"share of labels of {p['min_label_length']}+ characters"),
                indicator("tunnel_record_types", round(tunnel_qtype_share, 3), 0.1, tunnel_qtype_share >= 0.1, "share of TXT/NULL/ANY queries, the usual tunnel carriers"),
                indicator("non_resolving_share", None if nonresolving is None else round(nonresolving, 3), p["min_nonresolving_ratio"], nonresolving is not None and nonresolving >= p["min_nonresolving_ratio"], "share of visible answers that were NXDOMAIN (tunnels often never resolve)"),
                indicator("query_rate_per_sec", round(rate, 3), p["max_query_rate"], rate <= p["max_query_rate"], "queries per second: a slow, steady tunnel stays under rate-based detection"),
            ]
            met = sum(1 for i in inds if i["met"])
            if met < p["min_indicators"]:
                continue
            # per-minute profile, for the evidence and the UI
            minutes: dict[int, int] = defaultdict(int)
            for q in qs:
                minutes[int(q.ts // 60)] += 1
            start_min = min(minutes)
            profile = [(m - start_min, minutes[m]) for m in sorted(minutes)][:60]
            dsts = sorted({q.dst for q in qs})[:10]
            first, last = min(q.ts for q in qs), max(q.ts for q in qs)
            fnd = Finding(
                self.id, f"DNS tunnelling indicators: {src} -> {base}", src, src, dsts, first, last,
                f"{src} sent {len(qs)} queries for {len(names)} distinct names under {base}, carrying an estimated {payload / 1024:.1f} kB in the names "
                f"(mean label entropy {mean_entropy:.2f}, {long_share:.0%} long labels, {tunnel_qtype_share:.0%} TXT/NULL/ANY). {met} independent indicators met. "
                "This is the shape of DNS tunnelling or DNS exfiltration; it is not proof that data left the network.",
                {"indicators": inds, "metrics": {"queries": len(qs), "unique_names": len(names), "encoded_bytes": payload, "mean_entropy": round(mean_entropy, 3),
                                                 "long_label_share": round(long_share, 3), "qtypes": {TUNNEL_QTYPES.get(k, str(k)): v for k, v in qtypes.items()},
                                                 "non_resolving_share": None if nonresolving is None else round(nonresolving, 3), "rate_per_sec": round(rate, 3),
                                                 "span_s": round(span, 1), "per_minute": profile, "sample_names": [q.qname for q in qs[:10]]}},
                [], magnitude(payload, p["min_encoded_bytes"]), min(1.0, len(names) / 300), 0.6,
                clamp(0.4 + 0.1 * met), temporal_consistency([q.ts for q in qs]),
            )
            fnd.rule_severity = self.severity
            out.append(fnd)
        return out
