"""NS-R019: authentication-protocol anomalies on the wire (Kerberos, NTLM/SMB, LDAP).

Three questions an analyst asks about authentication traffic, answered from flow metadata alone:

* **Did a host authenticate across the perimeter?** An internal host opening Kerberos, LDAP, kpasswd or SMB
  sessions to an external address is either a federated design nobody documented or credentials leaving the
  building. Reported with the destinations.
* **Was NTLM used where Kerberos was available?** If the same client authenticated to a server over both
  Kerberos (88/464) and NTLM-carrying SMB (445/139) in one capture, the NTLM leg is a downgrade indicator - the
  classic signal for relay and pass-the-hash, where the attacker cannot produce a Kerberos ticket.
* **Did one host fan out authentication to many servers?** A single client authenticating to an unusual number of
  distinct servers in a short window looks like relay/spray spread rather than a user opening a share.

**What this rule cannot see.** The pipeline reads flow metadata, not protocol payloads: it cannot tell success
from failure, cannot read a principal or a realm, and cannot distinguish NTLM from Kerberos inside a single port
if the environment tunnels one in the other. Every finding says which of the three signals fired and leaves
"who authenticated as whom" to the domain logs.
"""
from __future__ import annotations

from collections import defaultdict
from typing import Any

from ...processing.normalizer import ip_scope
from ..context import AnalysisContext
from ..scoring import clamp, magnitude, temporal_consistency
from .base import Finding, Rule, indicator

KERBEROS_PORTS = {88, 464}
NTLM_PORTS = {445, 139}
LDAP_PORTS = {389, 636, 3268, 3269}
AUTH_PORTS = KERBEROS_PORTS | NTLM_PORTS | LDAP_PORTS


class AuthAnomaly(Rule):
    id = "NS-R019"
    name = "Authentication protocol anomaly (Kerberos / NTLM / LDAP)"
    description = "Authentication traffic crosses the perimeter, NTLM is used to a server that also served Kerberos (a downgrade signal), or one client fans authentication out to an unusual number of servers."
    category = "Credential access indicators"
    severity = "high"
    default_params = {"min_servers_for_spread": 8, "window_seconds": 900, "min_bytes": 120, "allow_destinations": []}
    limitations = ("Flow metadata only: no success/failure, no principals, no realms, and no way to see which of NTLM or Kerberos a session really used "
                   "when they share a port. A flow must carry bytes in both directions to count, so a port scan that touches 445 is not read as authentication. "
                   "when they share a port. An external identity provider or a cloud LDAP service is a legitimate reason for authentication to leave the "
                   "building - list it in allow_destinations. Kerberos traffic to a domain controller outside the capture's internal ranges is reported as "
                   "perimeter authentication, so set the internal ranges to match the site before reading that finding as an incident.")

    def evaluate(self, ctx: AnalysisContext, params: dict[str, Any]) -> list[Finding]:
        p = self.merged_params(params)
        allow = {str(a).strip() for a in (p.get("allow_destinations") or []) if str(a).strip()}
        per_client: dict[str, dict[str, Any]] = defaultdict(lambda: {"servers": defaultdict(set), "bytes": defaultdict(int),
                                                                    "times": [], "ports": defaultdict(set)})
        for f in ctx.flows:
            if f.proto not in ("TCP", "UDP"):
                continue
            # a bare SYN or a reset is a probe, not an authentication attempt: require bytes in both directions
            if f.bytes_fwd < p["min_bytes"] or f.bytes_rev < p["min_bytes"]:
                continue
            dport, sport = f.dst_port or 0, f.src_port or 0
            if dport in AUTH_PORTS:
                client, server, port = f.src_ip, f.dst_ip, dport
            elif sport in AUTH_PORTS:
                client, server, port = f.dst_ip, f.src_ip, sport
            else:
                continue
            if server in allow:
                continue
            family = "kerberos" if port in KERBEROS_PORTS else ("ntlm" if port in NTLM_PORTS else "ldap")
            c = per_client[client]
            c["servers"][server].add(family)
            c["bytes"][server] += max(f.bytes_fwd, f.bytes_rev)
            c["times"].append(f.first_seen)
            c["ports"][server].add(port)

        out: list[Finding] = []
        for client, c in per_client.items():
            servers: dict[str, set[str]] = c["servers"]
            external = sorted(s for s in servers if ip_scope(s) == "external")
            downgrade = sorted(s for s, fams in servers.items() if "ntlm" in fams and "kerberos" in fams)
            auth_servers = sorted(s for s, fams in servers.items() if fams & {"kerberos", "ntlm"})
            spread = len(auth_servers) >= p["min_servers_for_spread"]
            if not (external or downgrade or spread):
                continue
            fired = [n for n, on in (("authentication_across_the_perimeter", bool(external)),
                                     ("ntlm_where_kerberos_was_available", bool(downgrade)),
                                     ("wide_authentication_fan_out", spread)) if on]
            total = sum(c["bytes"].values())
            inds = [
                indicator("external_auth_servers", len(external), 0, bool(external), "authentication servers outside the internal ranges"),
                indicator("ntlm_downgrade_servers", len(downgrade), 0, bool(downgrade),
                          "servers this client reached with both Kerberos and NTLM, which is what relay and pass-the-hash look like"),
                indicator("distinct_auth_servers", len(auth_servers), p["min_servers_for_spread"], spread,
                          "servers this client authenticated to in this capture"),
                indicator("bytes", total, p["min_bytes"], True, "bytes exchanged on the authentication flows"),
                indicator("attempt_outcome", None, "success/failure", False, "flow metadata carries no result: this rule cannot tell a failed attempt from a successful one"),
            ]
            top = sorted(c["bytes"].items(), key=lambda kv: -kv[1])[:6]
            fnd = Finding(
                self.id, f"Authentication anomaly on {client}", client, client, auth_servers[:20] + external[:20],
                min(c["times"]), max(c["times"]),
                f"{client} shows {', '.join(fired).replace('_', ' ')}: {len(auth_servers)} authentication server(s) in this capture"
                + (f", {len(external)} of them outside the internal ranges ({', '.join(external[:4])})" if external else "")
                + (f", and NTLM used where Kerberos was also used ({', '.join(downgrade[:3])})" if downgrade else "")
                + ". Flow metadata only: the rule cannot say whether an attempt succeeded, as whom, or in which realm.",
                {"indicators": inds, "signals": fired,
                 "metrics": {"client": client, "external_servers": external, "downgrade_servers": downgrade,
                             "auth_servers": len(auth_servers), "bytes": total,
                             "top_servers": [{"server": s, "bytes": b} for s, b in top]}},
                [], magnitude(total, max(p["min_bytes"], 1)), clamp(len(auth_servers) / 10),
                0.9 if external else 0.6, 0.5, temporal_consistency(c["times"]) if len(c["times"]) >= 3 else 0.4,
            )
            fnd.rule_severity = self.severity
            out.append(fnd)
        return out
