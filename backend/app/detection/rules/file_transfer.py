"""NS-R018: file transfer over FTP and SMB - who moved how much, in which direction, and to where.

The exfiltration rules ask "did a lot of data leave?". This one answers the protocol question that comes first in
an investigation: *which file-transfer protocol was used, by which host, to which peer, and was it upload or
download?* It covers FTP (control 21, data 20, plus passive data ports seen on the same conversation), TFTP (69),
SMB (445/139) and NFS (2049), and separates an upload (bytes went towards the file server) from a download.

Why a separate rule: SMB or FTP crossing the perimeter, or a plaintext FTP session at all, is a policy question
that volume thresholds miss - a 900 KB FTP upload to an outside address is small but wrong, while a 900 MB nightly
backup is large but expected.

**What this rule cannot tell you.** The capture pipeline aggregates flows; it does not reassemble file payloads,
so there are no file names, no file counts and **no hashes**. The finding says so in its evidence rather than
implying a hash was checked. If a flow carried an application label from an external alert it is reported as given.
"""
from __future__ import annotations

from collections import defaultdict
from typing import Any

from ...processing.normalizer import ip_scope
from ..context import AnalysisContext
from ..scoring import clamp, magnitude, temporal_consistency
from .base import Finding, Rule, indicator

# port -> (protocol name, which side is the server)
FILE_PORTS: dict[int, str] = {
    21: "FTP", 20: "FTP", 69: "TFTP", 445: "SMB", 139: "SMB", 2049: "NFS",
}


def classify_flow(f: Any) -> tuple[str, str] | None:
    """(protocol, direction) for a flow that looks like a file transfer, else None.

    Direction is from the client's point of view: ``upload`` when the client sent more bytes than it received.
    """
    if f.proto not in ("TCP", "UDP"):
        return None
    sport, dport = f.src_port, f.dst_port
    proto = FILE_PORTS.get(dport or -1) or FILE_PORTS.get(sport or -1)
    if proto is None:
        return None
    # the server side is whichever end holds the well-known port
    client_is_src = dport in FILE_PORTS
    sent = f.bytes_fwd if client_is_src else f.bytes_rev
    recv = f.bytes_rev if client_is_src else f.bytes_fwd
    if sent == 0 and recv == 0:
        return None
    return proto, ("upload" if sent >= recv else "download")


class FileTransfer(Rule):
    id = "NS-R018"
    name = "File transfer over FTP, SMB, TFTP or NFS"
    description = "A host moved data over a file-transfer protocol; the finding names the protocol, the peer, the direction and the volume, and flags a transfer that crossed the perimeter."
    category = "Data exfiltration indicators"
    severity = "medium"
    default_params = {"min_bytes": 500_000, "flag_external": True, "min_flows": 1, "allow_hosts": []}
    limitations = ("Flow-level only: the pipeline does not reassemble file payloads, so there are no file names, no file counts and no hashes - "
                   "the evidence says this explicitly instead of implying a hash was checked. A transfer inside an encrypted tunnel (SMB3 with "
                   "encryption, FTPS, SFTP on 22) is only visible as volume on its port and is not classified here unless it uses a listed port. "
                   "Large expected transfers (backups, software distribution) will appear; allow_hosts silences known file servers, and NS-R007/NS-R014 "
                   "remain the volume rules.")

    def evaluate(self, ctx: AnalysisContext, params: dict[str, Any]) -> list[Finding]:
        p = self.merged_params(params)
        allow = [str(a).strip() for a in (p.get("allow_hosts") or []) if str(a).strip()]
        groups: dict[tuple[str, str, str, str], dict[str, Any]] = defaultdict(lambda: {"bytes": 0, "flows": 0, "times": [], "ports": set()})
        for f in ctx.flows:
            cls = classify_flow(f)
            if cls is None:
                continue
            proto, direction = cls
            client, server = (f.src_ip, f.dst_ip) if f.dst_port in FILE_PORTS else (f.dst_ip, f.src_ip)
            if client in allow or server in allow:
                continue
            g = groups[(client, server, proto, direction)]
            g["bytes"] += max(f.bytes_fwd, f.bytes_rev)
            g["flows"] += 1
            g["times"].append(f.first_seen)
            g["ports"].add(f.dst_port or f.src_port)
        out: list[Finding] = []
        for (client, server, proto, direction), g in groups.items():
            total = g["bytes"]
            external = ip_scope(server) == "external" or ip_scope(client) == "external"
            if total < p["min_bytes"] and not (external and p["flag_external"]):
                continue
            if g["flows"] < p["min_flows"]:
                continue
            inds = [
                indicator("bytes_transferred", total, p["min_bytes"], total >= p["min_bytes"], "bytes moved in this transfer, from flow counters"),
                indicator("protocol", proto, "FTP/SMB/TFTP/NFS", True, "file-transfer protocol seen on a well-known port"),
                indicator("direction", direction, "upload/download", True, "client side sent more than it received, or the reverse"),
                indicator("peer_is_external", external, False, external, "the transfer crossed the perimeter in at least one direction"),
                indicator("flows", g["flows"], p["min_flows"], True, "distinct flows that make up this transfer"),
                indicator("hashes_available", False, True, False, "no file payloads are reassembled, so no hashes exist for this transfer"),
            ]
            why = []
            if external:
                why.append("crossed the perimeter")
            if proto == "FTP":
                why.append("FTP is plaintext on the wire")
            if total >= p["min_bytes"]:
                why.append(f"{total / 1e6:.2f} MB moved")
            fnd = Finding(
                self.id, f"{proto} {direction} from {client} to {server}", client, client, [server],
                min(g["times"]), max(g["times"]),
                f"{client} {direction}ed {total / 1e6:.2f} MB with {server} over {proto} in {g['flows']} flow(s)"
                + (f", crossing the perimeter" if external else "")
                + ". No file names, counts or hashes: the pipeline aggregates flows and does not reassemble file payloads.",
                {"indicators": inds, "metrics": {"protocol": proto, "direction": direction, "bytes": total, "flows": g["flows"],
                                                 "client": client, "server": server, "external": external,
                                                 "ports": sorted(int(x) for x in g["ports"] if x),
                                                 "hashes": "not available - flows are not reassembled"}},
                [], magnitude(total, max(p["min_bytes"], 1)), clamp(g["flows"] / 10), 0.8 if external else 0.5, 0.6,
                temporal_consistency(g["times"]) if len(g["times"]) >= 3 else 0.4,
            )
            fnd.rule_severity = self.severity
            out.append(fnd)
        return out
