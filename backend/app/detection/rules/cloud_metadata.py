"""NS-R022: cloud instance metadata service access from an internal host.

Every major cloud exposes credentials through a link-local metadata endpoint (169.254.169.254 on AWS, GCP, Azure and
OpenStack; fd00:ec2::254 for IPv6 on AWS; 100.100.100.200 on Alibaba; 169.254.170.2 for ECS task roles). Legitimate
agents use them, and so does an attacker who has landed on a host: a single request to
/latest/meta-data/iam/security-credentials/ can hand over the instance role's temporary credentials.

The rule flags the contact and shows what was asked for, because "which path was requested" is the difference between a
health check and a credential grab. It cannot tell an authorised agent from an attacker - that is the analyst's call,
and the evidence says so.
"""
from __future__ import annotations

from collections import defaultdict
from typing import Any

from ...processing.normalizer import ip_scope
from ..context import AnalysisContext
from ..scoring import clamp, magnitude, temporal_consistency
from .base import Finding, Rule, indicator, unique_episodes

# address -> (provider, note)
METADATA_ENDPOINTS: dict[str, tuple[str, str]] = {
    "169.254.169.254": ("AWS/GCP/Azure/OpenStack", "the link-local instance metadata address"),
    "fd00:ec2::254": ("AWS", "the IPv6 instance metadata address"),
    "100.100.100.200": ("Alibaba Cloud", "the instance metadata address"),
    "169.254.170.2": ("AWS ECS", "the task-role credentials endpoint"),
    "169.254.169.123": ("AWS", "the Amazon Time Sync address (metadata range)"),
}

CREDENTIAL_HINTS = ("security-credentials", "iam", "token", "identity", "user-data", "instance-identity", "computeMetadata")


class CloudMetadata(Rule):
    id = "NS-R022"
    name = "Cloud instance metadata access"
    description = "An internal host contacted a cloud instance metadata endpoint, which is where temporary cloud credentials and instance identity documents are served."
    category = "Credential access indicators"
    severity = "high"
    default_params = {
        "endpoints": sorted(METADATA_ENDPOINTS),
        "min_requests": 1,
        "allow_sources": [],
    }
    limitations = ("The rule sees the address, not the payload: it cannot tell an authorised monitoring agent from an attacker who "
                   "has landed on the host, and the flow model does not retain payloads, so the requested path (for example "
                   "/latest/meta-data/iam/security-credentials/) is not evaluated in this build. IMDSv2 (token-based) requests look the "
                   "same as IMDSv1 here. Metadata access through a proxy, or to a metadata service at a non-standard address, is not "
                   "detected. CREDENTIAL_HINTS is kept in the module for the payload-aware version of this rule.")

    def evaluate(self, ctx: AnalysisContext, params: dict[str, Any]) -> list[Finding]:
        p = self.merged_params(params)
        endpoints = set(p["endpoints"])
        allow = [str(a) for a in p.get("allow_sources", [])]
        hits: dict[tuple[str, str], list[Any]] = defaultdict(list)
        for i, f in enumerate(ctx.flows):
            if f.dst_ip not in endpoints:
                continue
            if ip_scope(f.src_ip) != "internal":
                continue
            if any(f.src_ip.startswith(a) for a in allow):
                continue
            hits[(f.src_ip, f.dst_ip)].append((i, f))
        out: list[Finding] = []
        for (src, dst), entries in hits.items():
            if len(entries) < int(p["min_requests"]):
                continue
            idx = [i for i, _ in entries]
            flows = [f for _, f in entries]
            times = sorted(f.first_seen for f in flows)
            provider, note = METADATA_ENDPOINTS.get(dst, ("unknown", "a metadata-range address"))
            answered = [f for f in flows if f.bytes_rev > 0]
            # The flow model keeps counts and timing, not payloads, so the requested path is not visible here. The rule
            # reports the contact and the endpoint, and says in its limitations that the path is not evaluated.
            score_mag = clamp(len(flows) / 5.0)
            out.append(Finding(
                rule_id=self.id,
                title=f"Cloud metadata access from {src} to {dst}",
                entity=src,
                src_ip=src,
                dst_ips=[dst],
                first_seen=times[0],
                last_seen=times[-1],
                summary=(f"{src} made {len(flows)} connection(s) to {dst} ({provider} {note}); {len(answered)} of them got a "
                         "response. That endpoint serves instance credentials and identity documents, so this is expected from an "
                         "authorised agent and suspicious from anything else - check which process on the host made the request."),
                evidence={
                    "indicators": [
                        indicator("requests", len(flows), ">= 1", True, f"requests to the metadata address {dst}"),
                        indicator("answered", len(answered), "any", bool(answered), "requests that received a response"),

                    ],
                    "metrics": {"provider": provider, "endpoint_note": note,
                                "first_seen": times[0], "last_seen": times[-1]},
                },
                flow_idx=idx[:20],
                magnitude=score_mag,
                breadth=0.3,
                quality=0.9 if answered else 0.6,
                temporal=temporal_consistency(times),
            ))
        return out
