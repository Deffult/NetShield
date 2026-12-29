"""Direction-aware bidirectional flow extraction with bounded memory.

Flow key (documented in docs/ARCHITECTURE.md):
    (proto, endpoint_a, endpoint_b) where endpoints are (ip, port) tuples ordered
    canonically, so both directions of a conversation map to one flow. The *initiator*
    (first packet seen) becomes ``src``; packets from the other endpoint count as reverse.

Expiry uses packet timestamps (not wall-clock) so offline and live processing behave
identically: idle timeout, active timeout, and a hard cap on concurrently tracked flows
(oldest-idle evicted first, counted in ``evicted``).
"""
from __future__ import annotations

from dataclasses import dataclass, field
from typing import Callable

from .normalizer import Packet, flags_to_str
from .protocol_metadata import app_proto

FIN, SYN, RST, PSH, ACK = 0x01, 0x02, 0x04, 0x08, 0x10


@dataclass(slots=True)
class Flow:
    proto: str
    src_ip: str
    dst_ip: str
    src_port: int | None
    dst_port: int | None
    first_seen: float
    last_seen: float
    packets_fwd: int = 0
    packets_rev: int = 0
    bytes_fwd: int = 0
    bytes_rev: int = 0
    flags_fwd: int = 0
    flags_rev: int = 0
    fin_fwd: bool = False
    fin_rev: bool = False
    first_is_syn: bool = False
    app: str = ""
    dns_queries: int = 0

    @property
    def state(self) -> str:
        if self.proto == "TCP":
            if self.flags_rev & RST and not (self.flags_rev & SYN) and self.packets_rev <= 2 and self.flags_fwd & SYN:
                return "rejected"
            if self.flags_fwd & RST or self.flags_rev & RST:
                return "reset"
            if self.packets_rev == 0:
                return "attempt" if self.flags_fwd & SYN else "unidirectional"
            if (self.flags_rev & SYN) and (self.flags_rev & ACK):
                return "closed" if self.fin_fwd and self.fin_rev else "established"
            return "midstream"
        return "bidirectional" if self.packets_rev else "unidirectional"

    @property
    def failed(self) -> bool:
        """True when a TCP connection attempt got no useful answer (unanswered SYN or RST)."""
        return self.proto == "TCP" and self.state in ("attempt", "rejected")

    @property
    def duration(self) -> float:
        return max(0.0, self.last_seen - self.first_seen)

    @property
    def tcp_flags(self) -> str:
        return flags_to_str(self.flags_fwd | self.flags_rev)


FlowCallback = Callable[[Flow], None]


class FlowTable:
    def __init__(self, on_expire: FlowCallback, idle_timeout: float = 120, active_timeout: float = 1800, max_flows: int = 200_000, sweep_interval: float = 5.0):
        self.on_expire = on_expire
        self.idle = idle_timeout
        self.active = active_timeout
        self.max_flows = max_flows
        self.sweep_interval = sweep_interval
        self._flows: dict[tuple, Flow] = {}
        self._last_sweep = 0.0
        self.evicted = 0
        self.total_flows = 0

    @staticmethod
    def key(p: Packet) -> tuple:
        a = (p.src_ip, p.src_port or 0)
        b = (p.dst_ip, p.dst_port or 0)
        return (p.proto, a, b) if a <= b else (p.proto, b, a)

    def add(self, p: Packet) -> None:
        if p.src_ip is None or p.dst_ip is None or p.proto not in ("TCP", "UDP", "ICMP", "ICMPv6"):
            return
        k = self.key(p)
        f = self._flows.get(k)
        syn_only = p.proto == "TCP" and (p.tcp_flags & SYN) and not (p.tcp_flags & ACK)
        if f is not None:
            # A fresh SYN on a finished/reset connection, or an expired flow, starts a new flow.
            finished = (f.fin_fwd and f.fin_rev) or (f.flags_fwd | f.flags_rev) & RST
            if (syn_only and finished) or p.ts - f.last_seen > self.idle or p.ts - f.first_seen > self.active:
                self._expire(k)
                f = None
        if f is None:
            if len(self._flows) >= self.max_flows:
                self._evict_oldest()
            f = Flow(p.proto, p.src_ip, p.dst_ip, p.src_port, p.dst_port, p.ts, p.ts, first_is_syn=bool(syn_only))
            f.app = app_proto(p.proto, p.src_port, p.dst_port)
            self._flows[k] = f
            self.total_flows += 1
        forward = p.src_ip == f.src_ip and (p.src_port or 0) == (f.src_port or 0)
        if forward:
            f.packets_fwd += 1
            f.bytes_fwd += p.length
            f.flags_fwd |= p.tcp_flags
            if p.tcp_flags & FIN:
                f.fin_fwd = True
        else:
            f.packets_rev += 1
            f.bytes_rev += p.length
            f.flags_rev |= p.tcp_flags
            if p.tcp_flags & FIN:
                f.fin_rev = True
        if p.ts > f.last_seen:
            f.last_seen = p.ts
        if p.dns and not p.dns["qr"] and forward:
            f.dns_queries += 1
        if p.ts - self._last_sweep >= self.sweep_interval:
            self._sweep(p.ts)

    def _sweep(self, now: float) -> None:
        self._last_sweep = now
        for k in [k for k, f in self._flows.items() if now - f.last_seen > self.idle or now - f.first_seen > self.active]:
            self._expire(k)

    def _expire(self, k: tuple) -> None:
        f = self._flows.pop(k, None)
        if f is not None:
            self.on_expire(f)

    def _evict_oldest(self) -> None:
        k = min(self._flows, key=lambda x: self._flows[x].last_seen)
        self.evicted += 1
        self._expire(k)

    def flush(self) -> None:
        for k in list(self._flows):
            self._expire(k)

    def pending(self) -> list[Flow]:
        """The flows still open, without closing them.

        A capture analysed in passes needs this: closing every open flow at the end of a pass would report one flow as
        two (and a long scan as two shorter ones) whenever it straddles the boundary. The caller reports these as they
        stand and hands the same objects to the next pass, which keeps accumulating on them."""
        return list(self._flows.values())

    def __len__(self) -> int:
        return len(self._flows)
