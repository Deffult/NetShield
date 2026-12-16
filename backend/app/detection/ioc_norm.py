"""Normalisation of indicator values (shared by the manual list and feed imports)."""
from __future__ import annotations

import ipaddress
import re

LABEL = re.compile(r"^(?!-)[a-z0-9-]{1,63}(?<!-)$")


def normalize(kind: str, value: str) -> str:
    """Return the canonical form or raise ValueError with a message that says what is wrong."""
    v = value.strip().lower()
    if kind == "ip":
        try:
            if "/" in v:
                net = ipaddress.ip_network(v, strict=False)
                if net.prefixlen < (8 if net.version == 4 else 32):
                    raise ValueError(f"network {net} is too broad to be a useful indicator (minimum /8 for IPv4, /32 for IPv6)")
                return str(net)
            return str(ipaddress.ip_address(v))
        except ValueError as e:
            if "too broad" in str(e):
                raise
            raise ValueError("not a valid IP address or CIDR network") from None
    v = v.removeprefix("*.").rstrip(".")
    if len(v) > 253 or "." not in v or not all(LABEL.match(x) for x in v.split(".")):
        raise ValueError("not a valid domain name (need at least two labels, letters/digits/hyphens)")
    if not any(c.isalpha() for c in v.rsplit(".", 1)[1]):
        raise ValueError("not a valid domain name (the last label must contain a letter; a mistyped IP address looks like this)")
    return v


def guess_kind(value: str) -> str:
    v = value.strip()
    try:
        ipaddress.ip_network(v, strict=False)
        return "ip"
    except ValueError:
        return "domain"
