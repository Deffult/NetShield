"""Parsers for threat-intelligence feed files: plain lists, CSV (abuse.ch style), MISP JSON and STIX 2.x bundles.

Files are read as data only. NetShield never downloads feeds itself (no outbound calls); the operator fetches a file and imports it.
Everything is normalised with the same validator as manual indicators; entries that fail it are counted, not stored.
"""
from __future__ import annotations

import csv
import io
import json
import re
from dataclasses import dataclass, field
from typing import Any

from ..detection.ioc_norm import guess_kind, normalize

MAX_ENTRIES = 50_000
FORMATS = ("auto", "text", "csv", "misp", "stix")
_STIX = re.compile(r"(ipv4-addr|ipv6-addr|domain-name):value\s*=\s*'([^']{1,260})'")
_COLS = ("dst_ip", "ip_address", "ip", "ioc", "indicator", "value", "domain", "hostname", "host", "address")
_NOTE_COLS = ("malware", "threat", "threat_type", "family", "description", "note", "comment", "source")


@dataclass
class FeedResult:
    format: str = ""
    entries: list[tuple[str, str, str]] = field(default_factory=list)  # (kind, value, note)
    invalid: int = 0
    ignored: int = 0
    truncated: bool = False
    examples: list[str] = field(default_factory=list)

    def add(self, raw: str, note: str = "") -> None:
        raw = (raw or "").strip()
        if not raw:
            return
        try:
            kind = guess_kind(raw)
            val = normalize(kind, raw)
        except ValueError as e:
            self.invalid += 1
            if len(self.examples) < 3:
                self.examples.append(f"{raw[:60]}: {e}")
            return
        if len(self.entries) >= MAX_ENTRIES:
            self.truncated = True
            return
        self.entries.append((kind, val, "".join(c for c in note if c.isprintable()).strip()[:160]))


def _text(t: str, r: FeedResult) -> None:
    for ln in t.splitlines():
        ln = ln.strip()
        if not ln or ln[0] in "#;":
            continue
        raw = re.split(r"[,\s;]", ln, maxsplit=1)[0]
        note = ln[len(raw):].lstrip(" ,;\t")
        r.add(raw, note)


def _csv(t: str, r: FeedResult) -> None:
    lines = [ln for ln in t.splitlines() if ln.strip() and not ln.lstrip().startswith("#")]
    if not lines:
        return
    rows = list(csv.reader(io.StringIO("\n".join(lines))))
    header = [h.strip().strip('"').lower() for h in rows[0]]
    col = next((header.index(c) for c in _COLS if c in header), None)
    if col is None:
        raise ValueError("CSV needs a header with one of: " + ", ".join(_COLS))
    ncol = next((header.index(c) for c in _NOTE_COLS if c in header), None)
    for row in rows[1:]:
        if len(row) <= col:
            r.invalid += 1
            continue
        r.add(row[col].strip().strip('"'), row[ncol] if ncol is not None and len(row) > ncol else "")


def _misp(o: Any, r: FeedResult) -> None:
    events: list[Any] = []

    def collect(x: Any) -> None:
        if isinstance(x, list):
            for i in x:
                collect(i)
        elif isinstance(x, dict):
            if "Event" in x:
                collect(x["Event"])
            elif "response" in x:
                collect(x["response"])
            else:
                events.append(x)

    collect(o)
    for ev in events:
        info = str(ev.get("info", ""))[:100]
        attrs = list(ev.get("Attribute") or [])
        for obj in ev.get("Object") or []:
            attrs += obj.get("Attribute") or []
        for a in attrs:
            if not isinstance(a, dict):
                continue
            typ, val = str(a.get("type", "")), str(a.get("value", ""))
            if typ in ("ip-src", "ip-dst", "domain", "hostname"):
                r.add(val, info)
            elif typ in ("domain|ip", "hostname|port") and "|" in val:
                r.add(val.split("|")[0], info)
                if typ == "domain|ip":
                    r.add(val.split("|")[1], info)
            else:
                r.ignored += 1


def _stix(o: Any, r: FeedResult) -> None:
    objs = o.get("objects") if isinstance(o, dict) else None
    if not isinstance(objs, list):
        raise ValueError("not a STIX bundle (no 'objects' list)")
    for ob in objs:
        if not isinstance(ob, dict) or ob.get("type") != "indicator":
            r.ignored += 1
            continue
        hits = _STIX.findall(str(ob.get("pattern", "")))
        if not hits:
            r.ignored += 1  # file hashes, URLs and other observable types are outside what NetShield matches
            continue
        for _, v in hits:
            r.add(v, str(ob.get("name", "")))


def parse(text: str, fmt: str = "auto") -> FeedResult:
    r = FeedResult()
    t = text.lstrip("﻿")
    stripped = t.lstrip()
    if fmt == "auto":
        if stripped[:1] in "{[":
            try:
                o = json.loads(t)
            except ValueError:
                raise ValueError("looks like JSON but is not valid JSON") from None
            fmt = "stix" if isinstance(o, dict) and ("objects" in o or o.get("type") == "bundle") else "misp"
        else:
            body = [ln for ln in t.splitlines() if ln.strip() and not ln.lstrip().startswith("#")]
            first = body[0] if body else ""
            head = [h.strip().strip('"').lower() for h in first.split(",")]
            fmt = "csv" if len(head) > 1 and any(h in _COLS for h in head) else "text"
    r.format = fmt
    if fmt == "text":
        _text(t, r)
    elif fmt == "csv":
        _csv(t, r)
    elif fmt in ("misp", "stix"):
        try:
            o = json.loads(t)
        except ValueError:
            raise ValueError("not valid JSON") from None
        (_misp if fmt == "misp" else _stix)(o, r)
    else:
        raise ValueError("format must be auto, text, csv, misp or stix")
    return r
