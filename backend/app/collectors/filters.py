"""Capture filter validation and evaluation (a safe BPF-like subset).

Filters are *never* passed to a shell or to the kernel as free text. They are tokenised against a
strict grammar, validated, and compiled into a Python predicate that runs on parsed packets:

    expr    := term ("or" term)*
    term    := factor ("and" factor)*
    factor  := "not" factor | "(" expr ")" | primitive
    primitive := tcp | udp | icmp | arp | ip | ip6    (tcp/udp/icmp may be followed directly by port/host/src/dst/net)
               | [src|dst] host <ip> | [src|dst] port <n> | net <cidr>
"""
from __future__ import annotations

import ipaddress
import re
from typing import Callable

from ..processing.normalizer import Packet

MAX_FILTER_LEN = 256
_TOKEN = re.compile(r"\s*(\(|\)|[A-Za-z0-9_.:/-]+)")
KEYWORDS = {"and", "or", "not", "tcp", "udp", "icmp", "arp", "ip", "ip6", "host", "port", "net", "src", "dst"}


class FilterError(ValueError):
    pass


def _tokenize(expr: str) -> list[str]:
    if len(expr) > MAX_FILTER_LEN:
        raise FilterError(f"filter longer than {MAX_FILTER_LEN} characters")
    pos, out = 0, []
    expr = expr.strip()
    while pos < len(expr):
        m = _TOKEN.match(expr, pos)
        if not m:
            raise FilterError(f"unexpected character {expr[pos:pos + 1]!r} at position {pos}")
        out.append(m.group(1).lower() if m.group(1).lower() in KEYWORDS else m.group(1))
        pos = m.end()
    return out


Pred = Callable[[Packet], bool]


class _Parser:
    def __init__(self, toks: list[str]):
        self.t, self.i = toks, 0

    def peek(self) -> str | None:
        return self.t[self.i] if self.i < len(self.t) else None

    def take(self) -> str:
        if self.i >= len(self.t):
            raise FilterError("unexpected end of filter")
        v = self.t[self.i]
        self.i += 1
        return v

    def parse(self) -> Pred:
        p = self.expr()
        if self.peek() is not None:
            raise FilterError(f"unexpected token {self.peek()!r}")
        return p

    def expr(self) -> Pred:
        left = self.term()
        while self.peek() == "or":
            self.take()
            lhs, rhs = left, self.term()
            left = (lambda a, b: lambda p: a(p) or b(p))(lhs, rhs)
        return left

    def term(self) -> Pred:
        left = self.factor()
        while self.peek() == "and":
            self.take()
            lhs, rhs = left, self.factor()
            left = (lambda a, b: lambda p: a(p) and b(p))(lhs, rhs)
        return left

    def factor(self) -> Pred:
        t = self.peek()
        if t == "not":
            self.take()
            inner = self.factor()
            return lambda p: not inner(p)
        if t == "(":
            self.take()
            e = self.expr()
            if self.take() != ")":
                raise FilterError("missing closing parenthesis")
            return e
        return self.primitive()

    def primitive(self) -> Pred:
        t = self.take()
        if t in ("tcp", "udp", "icmp", "arp"):
            name = t.upper()
            def proto_pred(p: Packet) -> bool:
                return p.proto == name or (name == "ICMP" and p.proto == "ICMPv6")
            if self.peek() in ("port", "host", "src", "dst", "net"):  # BPF shorthand: "udp port 53" == "udp and port 53"
                qualifier = self.primitive()
                return lambda p: proto_pred(p) and qualifier(p)
            return proto_pred
        if t == "ip":
            return lambda p: p.ip_version == 4
        if t == "ip6":
            return lambda p: p.ip_version == 6
        direction = ""
        if t in ("src", "dst"):
            direction, t = t, self.take()
        if t == "host":
            try:
                ip = str(ipaddress.ip_address(self.take()))
            except ValueError as exc:
                raise FilterError(f"invalid IP address: {exc}") from None
            if direction == "src":
                return lambda p: p.src_ip == ip
            if direction == "dst":
                return lambda p: p.dst_ip == ip
            return lambda p: p.src_ip == ip or p.dst_ip == ip
        if t == "port":
            v = self.take()
            if not v.isdigit() or not 0 < int(v) < 65536:
                raise FilterError(f"invalid port {v!r}")
            port = int(v)
            if direction == "src":
                return lambda p: p.src_port == port
            if direction == "dst":
                return lambda p: p.dst_port == port
            return lambda p: p.src_port == port or p.dst_port == port
        if t == "net":
            if direction:
                raise FilterError("'net' does not take src/dst")
            try:
                net = ipaddress.ip_network(self.take(), strict=False)
            except ValueError as exc:
                raise FilterError(f"invalid network: {exc}") from None

            def in_net(p: Packet) -> bool:
                for ip in (p.src_ip, p.dst_ip):
                    if ip:
                        a = ipaddress.ip_address(ip)
                        if a.version == net.version and a in net:
                            return True
                return False

            return in_net
        raise FilterError(f"unknown filter keyword {t!r}")


def compile_filter(expr: str | None) -> Pred:
    """Compile a filter expression; empty/None accepts every packet. Raises FilterError if invalid."""
    if expr is None or not expr.strip():
        return lambda p: True
    return _Parser(_tokenize(expr)).parse()


def validate_filter(expr: str | None) -> str:
    compile_filter(expr)
    return (expr or "").strip()
