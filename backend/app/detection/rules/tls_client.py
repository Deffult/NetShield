"""NS-R011: TLS client fingerprints (JA3) - operator-listed bad fingerprints and clients that stand out on the network."""
from __future__ import annotations

import re
from collections import defaultdict
from typing import Any

from ...processing.normalizer import ip_scope
from ..context import AnalysisContext
from ..scoring import temporal_consistency
from .base import Finding, Rule, indicator

_MD5 = re.compile(r"^[0-9a-f]{32}$")


class TlsClient(Rule):
    id = "NS-R011"
    needs = ("tls_hello",)  # reads parsed TLS ClientHellos, which only a packet capture produces

    name = "TLS client fingerprint"
    description = ("An internal host used a TLS client fingerprint (JA3) that the operator listed as bad, or a fingerprint that no other internal host uses "
                   "although many hosts speak TLS (unusual client software).")
    category = "TLS client anomaly"
    severity = "low"
    default_params: dict[str, Any] = {"known_bad_ja3": [], "rare_enabled": True, "rare_min_devices": 5, "rare_min_handshakes": 5, "rare_max_devices": 1}
    limitations = ("Only ClientHellos that fit in one TCP segment are fingerprinted (no reassembly, no QUIC); ECH hides the server name. A JA3 identifies client software, not intent: "
                   "developer tools, scripts, IoT devices, VPN clients and updated browsers all produce 'rare' fingerprints, so the rare-client indicator is a low-severity lead, never a verdict. "
                   "NetShield ships no list of malicious fingerprints (they go stale and collide with legitimate software); you supply `known_bad_ja3` from a source you trust. "
                   "Evaluation of this rule used only synthetic hellos.")

    def evaluate(self, ctx: AnalysisContext, params: dict[str, Any]) -> list[Finding]:
        p = self.merged_params(params)
        bad = {str(x).lower() for x in p["known_bad_ja3"] if _MD5.match(str(x).lower())}
        by_dev: dict[str, dict[str, list[Any]]] = defaultdict(lambda: defaultdict(list))
        for t in ctx.tls_hellos:
            if ip_scope(t.src) == "internal":
                by_dev[t.src][t.ja3].append(t)
        out: list[Finding] = []
        users: dict[str, set[str]] = defaultdict(set)
        for dev, d in by_dev.items():
            for j in d:
                users[j].add(dev)
        for dev, d in by_dev.items():
            for ja3, hs in d.items():
                ts = sorted(h.ts for h in hs)
                snis = sorted({h.sni for h in hs if h.sni})[:10]
                dsts = sorted({h.dst for h in hs})[:30]
                n = len(hs)
                is_bad = ja3 in bad
                rare = (p["rare_enabled"] and len(by_dev) >= p["rare_min_devices"] and len(users[ja3]) <= p["rare_max_devices"] and n >= p["rare_min_handshakes"] and not is_bad)
                if not (is_bad or rare):
                    continue
                inds = [
                    indicator("listed_bad_fingerprint", int(is_bad), 1, is_bad, "the fingerprint is on the operator's known-bad list"),
                    indicator("fingerprint_unique_to_host", len(users[ja3]), p["rare_max_devices"], len(users[ja3]) <= p["rare_max_devices"], "no other internal host uses this fingerprint"),
                    indicator("repeated_handshakes", n, p["rare_min_handshakes"], n >= p["rare_min_handshakes"], "the host used it repeatedly"),
                    indicator("many_peers", len(dsts), 3, len(dsts) >= 3, "to several different servers"),
                ]
                title = ("Known-bad TLS client fingerprint" if is_bad else "Unusual TLS client fingerprint") + f" on {dev}"
                summary = (f"{dev} made {n} TLS handshake(s) with JA3 {ja3}" + (f" (server names: {', '.join(snis[:4])})" if snis else "") + ". "
                           + ("This fingerprint is on your known-bad list." if is_bad else f"No other of the {len(by_dev)} TLS-speaking internal hosts uses it. That is a lead about client software, not evidence of malware."))
                fnd = Finding(self.id, title, dev, dev, dsts, ts[0], ts[-1], summary, {"indicators": inds, "metrics": {"ja3": ja3, "handshakes": n, "server_names": snis, "hosts_using": len(users[ja3]), "tls_hosts": len(by_dev)}},
                              [], 0.8 if is_bad else 0.15, min(1.0, len(dsts) / 10), 0.6, 0.9 if is_bad else 0.5, temporal_consistency(ts) if n >= 3 else 0.5)
                fnd.rule_severity = "high" if is_bad else self.severity
                out.append(fnd)
        return out
