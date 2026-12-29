"""NS-R023: a covert channel over ICMP, judged by payload size and cadence together.

A ping is one of the few things a network will carry to anywhere without question, so ICMP is a favourite carrier for
tunnels. The distinguishing evidence is not "there was ICMP" - most networks have some - and not "there was a lot of it"
either, because a monitoring system pings constantly. It is the combination:

* **payload**: an ordinary ping carries 8 to 56 bytes. A tunnel has to carry data, so its payloads sit well above that.
* **cadence**: a tunnel is a program, so its packets arrive at a machine-regular interval. A human pinging, or a monitor
  with jitter, does not. The rule measures the coefficient of variation of the gaps and requires it to be small.
* **volume**: a handful of large packets is a test; a sustained run is a channel.

What this rule cannot see, and says so on every finding it raises: the payload itself (only its size), so an encrypted
tunnel looks like a large ping and a tunnel that pads to 56 bytes is invisible here; fragmented ICMP, where the frame
sizes say nothing about the reassembled payload; and ICMPv6 tunnelling that hides inside neighbour discovery. Payload
size is derived from the frame length minus the headers, so a link type with different framing shifts it a little.
"""
from __future__ import annotations

import statistics
from collections import defaultdict
from typing import Any

from ..context import AnalysisContext, IcmpEvent
from ..scoring import clamp, magnitude
from .base import Finding, Rule, indicator

ECHO_REQUEST = 8
ECHO_REPLY = 0


def _gaps(events: list[IcmpEvent]) -> list[float]:
    return [b.ts - a.ts for a, b in zip(events, events[1:])]


class IcmpTunnel(Rule):
    id = "NS-R023"
    name = "ICMP tunnelling"
    description = ("A host sending ICMP with payloads far above a normal ping, at a machine-regular cadence and in "
                   "volume: the shape of a covert channel over ICMP rather than an ordinary ping.")
    category = "Command and control indicators"
    severity = "high"
    needs = ("packets",)
    limitations = ("Payload size is derived from the frame length, not read from the payload; an encrypted tunnel looks "
                   "like a large ping, a tunnel that pads to normal size is invisible, fragmented ICMP defeats the size "
                   "test, and ICMPv6 neighbour discovery is not examined.")
    default_params = {
        "min_packets": 20,          # fewer than this is a test, not a channel
        "min_median_payload": 96,   # an ordinary ping tops out at 56 bytes
        "max_interval_cv": 0.35,    # machine-regular: standard deviation under a third of the mean gap
        "min_span_seconds": 20.0,   # spread over time, not a burst
    }

    def evaluate(self, ctx: AnalysisContext, params: dict[str, Any]) -> list[Finding]:
        p = self.merged_params(params)
        pairs: dict[tuple[str, str], list[IcmpEvent]] = defaultdict(list)
        for ev in ctx.icmp:
            if ev.icmp_type == ECHO_REQUEST and ev.payload_len > 0:
                pairs[(ev.src, ev.dst)].append(ev)

        findings: list[Finding] = []
        for (src, dst), events in pairs.items():
            events.sort(key=lambda e: e.ts)
            if len(events) < int(p["min_packets"]):
                continue
            payloads = [e.payload_len for e in events]
            median_payload = statistics.median(payloads)
            if median_payload < float(p["min_median_payload"]):
                continue
            gaps = _gaps(events)
            span = events[-1].ts - events[0].ts
            if span < float(p["min_span_seconds"]):
                continue
            mean_gap = statistics.fmean(gaps)
            if mean_gap <= 0:
                continue
            cv = statistics.pstdev(gaps) / mean_gap
            if cv > float(p["max_interval_cv"]):
                continue
            volume = sum(payloads)
            findings.append(
                Finding(
                    rule_id=self.id,
                    title=f"ICMP tunnel suspected from {src} to {dst}",
                    entity=src,
                    src_ip=src,
                    dst_ips=[dst],
                    first_seen=events[0].ts,
                    last_seen=events[-1].ts,
                    summary=(f"{len(events)} ICMP echo requests from {src} to {dst} carried a median of "
                             f"{int(median_payload)} bytes each (maximum {max(payloads)}) over {span:.0f} s, arriving "
                             f"every {mean_gap:.2f} s with a variation of {cv:.2f}. Payload size and cadence together "
                             f"are the shape of a covert channel, not a ping."),
                    evidence={
                        "indicators": [
                            indicator("Echo requests", len(events), f">= {p['min_packets']}", True,
                                      "Enough packets to carry data rather than test reachability."),
                            indicator("Median payload (bytes)", int(median_payload), f">= {p['min_median_payload']}",
                                      True, "Ordinary ping payloads are 8-56 bytes; this is far above that."),
                            indicator("Interval variation (CV)", round(cv, 3), f"<= {p['max_interval_cv']}", True,
                                      "Low variation means a program is sending, not a person."),
                            indicator("Span (s)", round(span, 1), f">= {p['min_span_seconds']}", True,
                                      "Sustained over time rather than a burst."),
                        ],
                        "packets": len(events),
                        "payload_bytes": {"median": int(median_payload), "max": max(payloads), "min": min(payloads),
                                          "total": volume},
                        "interval_seconds": {"mean": round(mean_gap, 3), "stdev": round(statistics.pstdev(gaps), 3),
                                             "cv": round(cv, 3)},
                        "endpoints": {"src": src, "dst": dst},
                        "payload_size_source": "derived from frame length minus Ethernet/IP/ICMP headers",
                        "not_checked": [
                            "the payload itself: an encrypted tunnel and a large ping look identical from sizes alone",
                            "fragmented ICMP, where frame sizes say nothing about the reassembled payload",
                            "a tunnel that pads every packet to a normal ping size",
                        ],
                    },
                    magnitude=magnitude(median_payload, float(p["min_median_payload"])),
                    breadth=clamp(len(events) / 200.0),
                    quality=clamp(1.0 - cv / max(0.001, float(p["max_interval_cv"]))),
                    temporal=clamp(span / 600.0),
                )
            )
        return findings
