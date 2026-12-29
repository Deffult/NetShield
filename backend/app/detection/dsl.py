"""NSL - the NetShield rule language for analyst-written detections.

Why a language: every detection in NetShield 5 is Python. That makes a new detection a code change,
a code review and a restart, which is not how a security team works: an analyst who spots a pattern
wants to write it down, test it against last week's capture, and only then let it run.

An NSL rule is a small declarative document (JSON or a YAML subset - no third-party parser). It selects
one event stream (``flow``, ``dns``, ``tls``, ``l7``), filters it, groups it, aggregates it over tumbling
windows, and emits one finding per group that satisfies the ``having`` conditions::

    id: CUS-large-uploads
    name: Large uploads to one external host
    severity: medium
    category: Custom detection
    match: flow
    where: src_scope == 'internal' and dst_scope == 'external' and bytes_fwd > 500000
    window_seconds: 600
    group_by: [src_ip, dst_ip]
    aggregate:
      uploads: count()
      sent: sum(bytes_fwd)
    having:
      - uploads >= 3
      - sent > 5000000
    entity: src_ip
    title: "{uploads} large uploads from {src_ip} to {dst_ip}"
    summary: "Sent {sent} bytes in {uploads} flows inside one {window_seconds}s window."

Design rules, in the spirit of the rest of the project:

* **No ``eval``.** The expression language is tokenised and parsed into an AST that is walked with an
  explicit evaluator. There is no attribute access on Python objects, no imports, no calls to anything
  that is not on the allow-list of pure functions below.
* **No invented semantics.** Windows are tumbling (anchored at the first matching event), not sliding;
  that is stated in the grammar endpoint and in the docs, because a sliding window would quietly find
  more groups than an analyst expects.
* **Fail loudly, at authoring time.** ``validate()`` returns a list of problems with line numbers where
  the parser knows them; a rule that does not validate is never stored and never run.
* **A broken rule never takes the engine down.** At analysis time a rule that raises is reported in the
  analysis statistics like any built-in rule error.
"""
from __future__ import annotations

import hashlib
import json
import math
import re
from dataclasses import dataclass, field
from typing import Any, Callable

from ..processing.normalizer import ip_scope
from .context import AnalysisContext
from .rules.base import Finding, indicator
from .scoring import clamp, temporal_consistency

MAX_SOURCE_BYTES = 32_768
MAX_EVENTS = 2_000_000
MAX_GROUPS = 20_000
MAX_FINDINGS = 200
MAX_REGEX_LEN = 200
MAX_SAMPLES = 10

KINDS = ("flow", "dns", "tls", "l7")
SEVERITIES = ("info", "low", "medium", "high", "critical")
REQUIRED_KEYS = ("id", "name", "severity", "category", "match")
OPTIONAL_KEYS = ("description", "limitations", "where", "window_seconds", "group_by", "aggregate", "having", "entity", "title", "summary", "mitre")
RULE_ID_RE = re.compile(r"^[A-Za-z][A-Za-z0-9_-]{2,39}$")


class DslError(ValueError):
    """A rule document that cannot be parsed or does not make sense. ``line`` is 1-based when known."""

    def __init__(self, message: str, line: int | None = None):
        super().__init__(f"line {line}: {message}" if line else message)
        self.message, self.line = message, line


# ======================================================================
# A small YAML subset parser: mappings, sequences, scalars, comments.
# Deliberately not a YAML implementation: no anchors, no tags, no multi-document,
# no block scalars. A document that needs those is written as JSON instead.
# ======================================================================
def _strip_comment(line: str) -> str:
    out, quote = [], None
    for i, ch in enumerate(line):
        if quote:
            out.append(ch)
            if ch == quote and (i == 0 or line[i - 1] != "\\"):
                quote = None
            continue
        if ch in "\"'":
            quote = ch
            out.append(ch)
            continue
        if ch == "#" and (i == 0 or line[i - 1] in " \t"):
            break
        out.append(ch)
    return "".join(out).rstrip()


def _split_top(text: str) -> list[str]:
    """Split on commas that are not inside quotes or brackets."""
    parts, buf, depth, quote = [], [], 0, None
    for ch in text:
        if quote:
            buf.append(ch)
            if ch == quote:
                quote = None
            continue
        if ch in "\"'":
            quote = ch
            buf.append(ch)
            continue
        if ch in "[{(":
            depth += 1
        elif ch in "]})":
            depth -= 1
        if ch == "," and depth == 0:
            parts.append("".join(buf))
            buf = []
            continue
        buf.append(ch)
    if buf:
        parts.append("".join(buf))
    return [p.strip() for p in parts if p.strip()]


def _scalar(text: str, line: int) -> Any:
    t = text.strip()
    if not t:
        return None
    if t[0] == "{" or (t[0] == "[" and t[-1] == "]"):
        try:
            return json.loads(t)
        except ValueError:
            if t[0] == "{":
                raise DslError("inline mappings must be written as JSON with double-quoted keys", line) from None
            # a flow list such as [src_ip, dst_ip] is read as a list of scalars
            inner = t[1:-1].strip()
            if not inner:
                return []
            return [_scalar(part, line) for part in _split_top(inner)]
    if len(t) >= 2 and t[0] == t[-1] and t[0] in "\"'":
        body = t[1:-1]
        if t[0] == '"':
            try:
                return json.loads(t)
            except ValueError:
                return body
        return body.replace("''", "'")
    low = t.lower()
    if low in ("true", "yes"):
        return True
    if low in ("false", "no"):
        return False
    if low in ("null", "~", "none"):
        return None
    try:
        return int(t, 10)
    except ValueError:
        pass
    try:
        return float(t)
    except ValueError:
        pass
    return t


def _parse_block(lines: list[tuple[int, int, str]], pos: int, indent: int) -> tuple[Any, int]:
    """Parse one block starting at ``pos`` whose lines are indented exactly ``indent``. Returns (value, next_pos)."""
    if pos >= len(lines):
        return None, pos
    first_indent, first_lineno, first_text = lines[pos]
    if first_text.startswith("- "):
        items: list[Any] = []
        while pos < len(lines) and lines[pos][0] == indent and lines[pos][2].startswith("- "):
            _, lineno, text = lines[pos]
            rest = text[2:].strip()
            pos += 1
            if not rest:  # a list item that is itself a nested block
                if pos < len(lines) and lines[pos][0] > indent:
                    val, pos = _parse_block(lines, pos, lines[pos][0])
                    items.append(val)
                else:
                    items.append(None)
                continue
            if ":" in rest and not rest.startswith(("'", '"', "[", "{")):
                # a mapping inside a list item ("- key: value"): re-read the remainder as a mapping block
                key, _, val_text = rest.partition(":")
                item: dict[str, Any] = {}
                if val_text.strip():
                    item[key.strip()] = _scalar(val_text, lineno)
                else:
                    if pos < len(lines) and lines[pos][0] > indent:
                        val, pos = _parse_block(lines, pos, lines[pos][0])
                        item[key.strip()] = val
                    else:
                        item[key.strip()] = None
                while pos < len(lines) and lines[pos][0] > indent:
                    sub_indent, sub_line, sub_text = lines[pos]
                    if sub_text.startswith("- "):
                        break
                    k, _, v = sub_text.partition(":")
                    if not _:
                        raise DslError("expected 'key: value'", sub_line)
                    pos += 1
                    if v.strip():
                        item[k.strip()] = _scalar(v, sub_line)
                    elif pos < len(lines) and lines[pos][0] > sub_indent:
                        val, pos = _parse_block(lines, pos, lines[pos][0])
                        item[k.strip()] = val
                    else:
                        item[k.strip()] = None
                items.append(item)
            else:
                items.append(_scalar(rest, lineno))
        return items, pos
    mapping: dict[str, Any] = {}
    while pos < len(lines) and lines[pos][0] == indent:
        _, lineno, text = lines[pos]
        if text.startswith("- "):
            raise DslError("unexpected list item inside a mapping", lineno)
        key, sep, rest = text.partition(":")
        if not sep:
            raise DslError("expected 'key: value'", lineno)
        key = key.strip()
        if not key:
            raise DslError("empty key", lineno)
        pos += 1
        if rest.strip():
            mapping[key] = _scalar(rest, lineno)
        elif pos < len(lines) and lines[pos][0] > indent:
            mapping[key], pos = _parse_block(lines, pos, lines[pos][0])
        elif pos < len(lines) and lines[pos][0] == indent and lines[pos][2].startswith("- "):
            mapping[key], pos = _parse_block(lines, pos, indent)
        else:
            mapping[key] = None
    return mapping, pos


def parse_document(text: str) -> dict[str, Any]:
    """Parse a rule document: JSON if it starts with '{', otherwise the YAML subset above."""
    if not isinstance(text, str):
        raise DslError("rule source must be text")
    if len(text.encode("utf-8")) > MAX_SOURCE_BYTES:
        raise DslError(f"rule source is larger than {MAX_SOURCE_BYTES} bytes")
    stripped = text.lstrip()
    if not stripped:
        raise DslError("rule source is empty")
    if stripped.startswith("{"):
        try:
            doc = json.loads(text)
        except ValueError as exc:
            raise DslError(f"invalid JSON: {exc}") from None
        if not isinstance(doc, dict):
            raise DslError("a rule document must be an object")
        return doc
    lines: list[tuple[int, int, str]] = []
    for n, raw in enumerate(text.splitlines(), start=1):
        if "\t" in raw[: len(raw) - len(raw.lstrip())]:
            raise DslError("indent with spaces, not tabs", n)
        line = _strip_comment(raw)
        if not line.strip():
            continue
        if line.strip() == "---":
            continue
        indent = len(line) - len(line.lstrip(" "))
        lines.append((indent, n, line.strip()))
    if not lines:
        raise DslError("rule source is empty")
    base = min(ind for ind, _, _ in lines)
    doc, pos = _parse_block(lines, 0, base)
    if pos != len(lines):
        raise DslError("unexpected indentation", lines[pos][1])
    if not isinstance(doc, dict):
        raise DslError("a rule document must be a mapping of keys to values")
    return doc


# ======================================================================
# Expressions: tokeniser, parser, evaluator
# ======================================================================
_KEYWORDS = {"and", "or", "not", "in", "true", "false", "null"}
_TOKEN_RE = re.compile(
    r"""\s*(?:
        (?P<num>-?\d+\.\d+(?:[eE][+-]?\d+)?|-?\d+)
      | (?P<str>'(?:[^'\\]|\\.)*'|"(?:[^"\\]|\\.)*")
      | (?P<op><=|>=|==|!=|<|>|\+|-|\*|/|%|\(|\)|\[|\]|,)
      | (?P<name>[A-Za-z_][A-Za-z0-9_.]*)
    )""",
    re.VERBOSE,
)


def tokenize(expr: str) -> list[tuple[str, Any]]:
    out: list[tuple[str, Any]] = []
    pos, n = 0, len(expr)
    while pos < n:
        m = _TOKEN_RE.match(expr, pos)
        if not m or m.end() == pos:
            if expr[pos:].strip() == "":
                break
            raise DslError(f"cannot tokenise expression near {expr[pos:pos + 20]!r}")
        pos = m.end()
        if m.group("num") is not None:
            text = m.group("num")
            out.append(("num", float(text) if ("." in text or "e" in text.lower()) else int(text)))
        elif m.group("str") is not None:
            raw = m.group("str")
            body = raw[1:-1]
            out.append(("str", body.replace("\\'", "'").replace('\\"', '"') if raw[0] == "'" else json.loads(raw)))
        elif m.group("op") is not None:
            out.append(("op", m.group("op")))
        else:
            name = m.group("name")
            out.append(("kw" if name in _KEYWORDS else "name", name))
    return out


class _ExprParser:
    def __init__(self, expr: str):
        self.expr = expr
        self.toks = tokenize(expr)
        self.i = 0

    def peek(self, offset: int = 0) -> tuple[str, Any] | None:
        j = self.i + offset
        return self.toks[j] if j < len(self.toks) else None

    def take(self) -> tuple[str, Any]:
        tok = self.peek()
        if tok is None:
            raise DslError(f"unexpected end of expression: {self.expr!r}")
        self.i += 1
        return tok

    def accept(self, kind: str, value: Any) -> bool:
        tok = self.peek()
        if tok is not None and tok[0] == kind and tok[1] == value:
            self.i += 1
            return True
        return False

    def parse(self) -> Any:
        node = self.parse_or()
        rest = self.peek()
        if rest is not None:
            raise DslError(f"unexpected {rest[1]!r} in expression {self.expr!r}")
        return node

    def parse_or(self) -> Any:
        node = self.parse_and()
        while self.accept("kw", "or"):
            node = ("or", node, self.parse_and())
        return node

    def parse_and(self) -> Any:
        node = self.parse_not()
        while self.accept("kw", "and"):
            node = ("and", node, self.parse_not())
        return node

    def parse_not(self) -> Any:
        if self.accept("kw", "not"):
            return ("not", self.parse_not())
        return self.parse_cmp()

    def parse_cmp(self) -> Any:
        node = self.parse_add()
        while True:
            tok = self.peek()
            if tok is None:
                return node
            if tok[0] == "op" and tok[1] in ("==", "!=", "<", "<=", ">", ">="):
                self.i += 1
                node = ("cmp", tok[1], node, self.parse_add())
            elif tok[0] == "kw" and tok[1] == "in":
                self.i += 1
                node = ("in", node, self.parse_add())
            else:
                return node

    def parse_add(self) -> Any:
        node = self.parse_mul()
        while True:
            tok = self.peek()
            if tok is not None and tok[0] == "op" and tok[1] in ("+", "-"):
                self.i += 1
                node = ("arith", tok[1], node, self.parse_mul())
            else:
                return node

    def parse_mul(self) -> Any:
        node = self.parse_unary()
        while True:
            tok = self.peek()
            if tok is not None and tok[0] == "op" and tok[1] in ("*", "/", "%"):
                self.i += 1
                node = ("arith", tok[1], node, self.parse_unary())
            else:
                return node

    def parse_unary(self) -> Any:
        if self.accept("op", "-"):
            return ("neg", self.parse_unary())
        return self.parse_primary()

    def parse_primary(self) -> Any:
        tok = self.take()
        kind, value = tok
        if kind == "num":
            return ("lit", value)
        if kind == "str":
            return ("lit", value)
        if kind == "kw" and value in ("true", "false"):
            return ("lit", value == "true")
        if kind == "kw" and value == "null":
            return ("lit", None)
        if kind == "name":
            if self.accept("op", "("):
                args = []
                if not self.accept("op", ")"):
                    while True:
                        args.append(self.parse_or())
                        if self.accept("op", ")"):
                            break
                        if not self.accept("op", ","):
                            raise DslError(f"expected ',' or ')' in call to {value}()")
                return ("call", value, args)
            return ("field", value)
        if kind == "op" and value == "(":
            node = self.parse_or()
            if not self.accept("op", ")"):
                raise DslError("missing ')'")
            return node
        if kind == "op" and value == "[":
            items = []
            if not self.accept("op", "]"):
                while True:
                    items.append(self.parse_or())
                    if self.accept("op", "]"):
                        break
                    if not self.accept("op", ","):
                        raise DslError("expected ',' or ']' in list")
            return ("list", items)
        raise DslError(f"unexpected token {value!r} in expression {self.expr!r}")


def parse_expr(expr: str) -> Any:
    if not isinstance(expr, str) or not expr.strip():
        raise DslError("expression is empty")
    if len(expr) > 2000:
        raise DslError("expression is too long (2000 characters maximum)")
    return _ExprParser(expr).parse()


def _num(v: Any) -> float | None:
    if isinstance(v, bool):
        return None
    if isinstance(v, (int, float)):
        return float(v)
    return None


def _truthy(v: Any) -> bool:
    if v is None or v is False:
        return False
    if isinstance(v, (int, float)) and not isinstance(v, bool):
        return v != 0
    if isinstance(v, str):
        return v != ""
    if isinstance(v, (list, dict, tuple)):
        return len(v) > 0
    return bool(v)


def _fn_matches(text: Any, pattern: Any) -> bool:
    if not isinstance(text, str) or not isinstance(pattern, str):
        return False
    if len(pattern) > MAX_REGEX_LEN:
        raise DslError(f"regular expression is longer than {MAX_REGEX_LEN} characters")
    try:
        return re.search(pattern, text[:4096]) is not None
    except re.error as exc:
        raise DslError(f"invalid regular expression {pattern!r}: {exc}") from None


def _fn_int(v: Any) -> int:
    """int(x): a number truncated, or a signed digit string parsed; anything else is 0."""
    n = _num(v)
    if n is not None:
        return int(n)
    return int(v) if isinstance(v, str) and v.strip().lstrip("-").isdigit() else 0


def _fn_min(*a: Any) -> float:
    return min([n for n in (_num(x) for x in a) if n is not None], default=0.0)


def _fn_max(*a: Any) -> float:
    return max([n for n in (_num(x) for x in a) if n is not None], default=0.0)


FUNCTIONS: dict[str, Callable[..., Any]] = {
    "len": lambda v: len(v) if isinstance(v, (str, list, dict, tuple)) else 0,
    "lower": lambda v: v.lower() if isinstance(v, str) else "",
    "upper": lambda v: v.upper() if isinstance(v, str) else "",
    "contains": lambda a, b: (str(b) in str(a)) if a is not None and b is not None else False,
    "startswith": lambda a, b: (str(a).startswith(str(b))) if a is not None else False,
    "endswith": lambda a, b: (str(a).endswith(str(b))) if a is not None else False,
    "matches": _fn_matches,
    "int": _fn_int,
    "float": lambda v: _num(v) or 0.0,
    "abs": lambda v: abs(_num(v) or 0.0),
    "min": _fn_min,
    "max": _fn_max,
    "coalesce": lambda *a: next((x for x in a if x is not None), None),
}
FUNCTION_ARITY = {"len": (1, 1), "lower": (1, 1), "upper": (1, 1), "contains": (2, 2), "startswith": (2, 2), "endswith": (2, 2), "matches": (2, 2),
                  "int": (1, 1), "float": (1, 1), "abs": (1, 1), "min": (1, 8), "max": (1, 8), "coalesce": (1, 8)}


def _field(row: dict[str, Any], name: str) -> Any:
    if name in row:
        return row[name]
    if "." in name:  # nested dict access, e.g. l7.size
        cur: Any = row
        for part in name.split("."):
            if not isinstance(cur, dict) or part not in cur:
                return None
            cur = cur[part]
        return cur
    return None


def evaluate(node: Any, row: dict[str, Any]) -> Any:
    """Walk the AST. Unknown fields evaluate to None, which makes comparisons false rather than raising."""
    kind = node[0]
    if kind == "lit":
        return node[1]
    if kind == "field":
        return _field(row, node[1])
    if kind == "list":
        return [evaluate(n, row) for n in node[1]]
    if kind == "not":
        return not _truthy(evaluate(node[1], row))
    if kind == "and":
        return _truthy(evaluate(node[1], row)) and _truthy(evaluate(node[2], row))
    if kind == "or":
        return _truthy(evaluate(node[1], row)) or _truthy(evaluate(node[2], row))
    if kind == "neg":
        v = _num(evaluate(node[1], row))
        return -(v or 0.0)
    if kind == "in":
        left = evaluate(node[1], row)
        right = evaluate(node[2], row)
        if isinstance(right, (list, tuple)):
            return left in right
        if isinstance(right, str) and isinstance(left, str):
            return left in right
        return False
    if kind == "cmp":
        op, left, right = node[1], evaluate(node[2], row), evaluate(node[3], row)
        if op == "==":
            return _eq(left, right)
        if op == "!=":
            return not _eq(left, right)
        ln, rn = _num(left), _num(right)
        if ln is None or rn is None:
            return False
        return {"<": ln < rn, "<=": ln <= rn, ">": ln > rn, ">=": ln >= rn}[op]
    if kind == "arith":
        op = node[1]
        ln, rn = _num(evaluate(node[2], row)), _num(evaluate(node[3], row))
        if ln is None or rn is None:
            return None
        if op == "+":
            return ln + rn
        if op == "-":
            return ln - rn
        if op == "*":
            return ln * rn
        if op == "/":
            return None if rn == 0 else ln / rn
        return None if rn == 0 else math.fmod(ln, rn)
    if kind == "call":
        name, args = node[1], node[2]
        fn = FUNCTIONS.get(name)
        if fn is None:
            raise DslError(f"unknown function {name}()")
        lo, hi = FUNCTION_ARITY[name]
        if not lo <= len(args) <= hi:
            raise DslError(f"{name}() takes between {lo} and {hi} arguments")
        return fn(*[evaluate(a, row) for a in args])
    raise DslError(f"cannot evaluate node {kind}")


def _eq(a: Any, b: Any) -> bool:
    if isinstance(a, bool) or isinstance(b, bool):
        return a is b
    an, bn = _num(a), _num(b)
    if an is not None and bn is not None:
        return an == bn
    return a == b


# ======================================================================
# Aggregates
# ======================================================================
AGG_RE = re.compile(r"^\s*(count|count_distinct|sum|distinct|min|max|avg|median|first|last)\s*\((.*)\)\s*$")


def parse_aggregate(spec: dict[str, Any]) -> dict[str, tuple[str, Any]]:
    out: dict[str, tuple[str, Any]] = {}
    if not isinstance(spec, dict) or not spec:
        raise DslError("aggregate must be a mapping of output name to an aggregate call, e.g. n: count()")
    for name, expr in spec.items():
        if not re.match(r"^[A-Za-z_][A-Za-z0-9_]{0,39}$", str(name)):
            raise DslError(f"aggregate name {name!r} must be a simple identifier")
        if not isinstance(expr, str):
            raise DslError(f"aggregate {name!r} must be a string like 'count()' or 'sum(bytes_fwd)'")
        m = AGG_RE.match(expr)
        if not m:
            raise DslError(f"aggregate {name!r}: expected count(), sum(expr), distinct(expr), min/max/avg/median(expr), first/last(expr)")
        fn, arg = m.group(1), m.group(2).strip()
        if fn == "count":
            if arg:
                raise DslError(f"aggregate {name!r}: count() takes no argument")
            out[name] = ("count", None)
            continue
        if not arg:
            raise DslError(f"aggregate {name!r}: {fn}() needs an expression")
        out[name] = (fn, parse_expr(arg))
    return out


def aggregate(spec: dict[str, tuple[str, Any]], rows: list[dict[str, Any]]) -> dict[str, Any]:
    out: dict[str, Any] = {}
    for name, (fn, ast) in spec.items():
        if fn == "count":
            out[name] = len(rows)
            continue
        vals = [evaluate(ast, r) for r in rows]
        if fn in ("distinct", "count_distinct"):
            seen: list[Any] = []
            for v in vals:
                if v is not None and v not in seen:
                    seen.append(v)
            out[name] = len(seen) if fn == "count_distinct" else seen
            continue
        if fn == "first":
            out[name] = vals[0] if vals else None
            continue
        if fn == "last":
            out[name] = vals[-1] if vals else None
            continue
        nums = [v for v in (_num(x) for x in vals) if v is not None]
        if not nums:
            out[name] = 0 if fn in ("sum", "avg", "median") else None
            continue
        if fn == "sum":
            out[name] = sum(nums)
        elif fn == "min":
            out[name] = min(nums)
        elif fn == "max":
            out[name] = max(nums)
        elif fn == "avg":
            out[name] = sum(nums) / len(nums)
        else:  # median
            s = sorted(nums)
            k = len(s) // 2
            out[name] = s[k] if len(s) % 2 else (s[k - 1] + s[k]) / 2
    return out


# ======================================================================
# Events
# ======================================================================
def _flow_event(idx: int, f: Any) -> dict[str, Any]:
    return {
        "kind": "flow", "idx": idx, "ts": f.first_seen, "first_seen": f.first_seen, "last_seen": f.last_seen, "duration": f.duration,
        "src_ip": f.src_ip, "dst_ip": f.dst_ip, "src_port": f.src_port, "dst_port": f.dst_port, "dport": f.dst_port, "sport": f.src_port,
        "proto": f.proto, "app": f.app or "", "state": f.state, "failed": bool(f.failed),
        "packets_fwd": f.packets_fwd, "packets_rev": f.packets_rev, "packets": f.packets_fwd + f.packets_rev,
        "bytes_fwd": f.bytes_fwd, "bytes_rev": f.bytes_rev, "bytes": f.bytes_fwd + f.bytes_rev,
        "src_scope": ip_scope(f.src_ip), "dst_scope": ip_scope(f.dst_ip),
        "src_internal": ip_scope(f.src_ip) == "internal", "dst_internal": ip_scope(f.dst_ip) == "internal",
    }


def _dns_event(e: Any) -> dict[str, Any]:
    from .rules.dns_anomaly import base_domain, shannon_entropy

    label = e.qname.split(".")[0] if e.qname else ""
    return {"kind": "dns", "ts": e.ts, "src": e.src, "dst": e.dst, "src_ip": e.src, "dst_ip": e.dst, "qname": e.qname, "qtype": e.qtype,
            "rcode": e.rcode, "response": bool(e.qr), "base": base_domain(e.qname), "label": label, "label_len": len(label),
            "name_len": len(e.qname), "entropy": round(shannon_entropy(label), 3), "src_scope": ip_scope(e.src), "dst_scope": ip_scope(e.dst)}


def _tls_event(h: Any) -> dict[str, Any]:
    return {"kind": "tls", "ts": h.ts, "src": h.src, "dst": h.dst, "src_ip": h.src, "dst_ip": h.dst, "dst_port": h.dport, "dport": h.dport,
            "ja3": h.ja3, "sni": h.sni, "version": h.version, "src_scope": ip_scope(h.src), "dst_scope": ip_scope(h.dst)}


def events_from_context(ctx: AnalysisContext) -> dict[str, list[dict[str, Any]]]:
    """The four event streams an NSL rule can select. Built once per analysis and cached on the context."""
    cached = getattr(ctx, "_dsl_events", None)
    if cached is not None:
        return cached
    out: dict[str, list[dict[str, Any]]] = {"flow": [], "dns": [], "tls": [], "l7": []}
    for i, f in enumerate(ctx.flows[:MAX_EVENTS]):
        out["flow"].append(_flow_event(i, f))
    for e in ctx.dns:
        out["dns"].append(_dns_event(e))
    for h in ctx.tls_hellos:
        out["tls"].append(_tls_event(h))
    for rec in getattr(ctx, "l7", []) or []:
        out["l7"].append(dict(rec, kind="l7"))
    ctx._dsl_events = out  # type: ignore[attr-defined]
    return out


# ======================================================================
# Rules
# ======================================================================
@dataclass
class RuleSpec:
    id: str
    name: str
    severity: str
    category: str
    match: str
    description: str = ""
    limitations: str = ""
    where: str = ""
    window_seconds: int = 0
    group_by: list[str] = field(default_factory=list)
    aggregate: dict[str, str] = field(default_factory=dict)
    having: list[str] = field(default_factory=list)
    entity: str = ""
    title: str = ""
    summary: str = ""
    mitre: list[str] = field(default_factory=list)
    source: str = ""
    content_hash: str = ""

    def as_dict(self) -> dict[str, Any]:
        return {k: getattr(self, k) for k in ("id", "name", "severity", "category", "match", "description", "limitations", "where", "window_seconds",
                                              "group_by", "aggregate", "having", "entity", "title", "summary", "mitre", "content_hash")}


def _str_list(v: Any, key: str) -> list[str]:
    if v is None:
        return []
    if isinstance(v, str):
        return [v]
    if isinstance(v, list) and all(isinstance(x, str) for x in v):
        return list(v)
    raise DslError(f"{key} must be a string or a list of strings")


def validate(doc: dict[str, Any]) -> list[str]:
    """Return human-readable problems (empty list = the rule is usable)."""
    problems: list[str] = []
    if not isinstance(doc, dict):
        return ["a rule document must be a mapping of keys to values"]
    for k in REQUIRED_KEYS:
        if k not in doc or doc[k] in (None, ""):
            problems.append(f"missing required key '{k}'")
    for k in doc:
        if k not in REQUIRED_KEYS and k not in OPTIONAL_KEYS:
            problems.append(f"unknown key '{k}' (allowed: {', '.join(REQUIRED_KEYS + OPTIONAL_KEYS)})")
    rid = doc.get("id")
    if isinstance(rid, str) and not RULE_ID_RE.match(rid):
        problems.append("id must start with a letter and contain only letters, digits, '-' or '_' (3-40 characters)")
    if doc.get("severity") not in SEVERITIES:
        problems.append(f"severity must be one of {', '.join(SEVERITIES)}")
    if doc.get("match") not in KINDS:
        problems.append(f"match must be one of {', '.join(KINDS)}")
    for k in ("description", "limitations", "where", "entity", "title", "summary", "category", "name"):
        if k in doc and doc[k] is not None and not isinstance(doc[k], str):
            problems.append(f"{k} must be a string")
    try:
        if doc.get("where"):
            parse_expr(str(doc["where"]))
    except DslError as exc:
        problems.append(f"where: {exc.message}")
    try:
        having = _str_list(doc.get("having"), "having")
        for h in having:
            parse_expr(h)
    except DslError as exc:
        problems.append(f"having: {exc.message}")
    try:
        if doc.get("aggregate") is not None:
            parse_aggregate(doc["aggregate"])
    except DslError as exc:
        problems.append(f"aggregate: {exc.message}")
    try:
        gb = _str_list(doc.get("group_by"), "group_by")
        for g in gb:
            if not re.match(r"^[A-Za-z_][A-Za-z0-9_.]{0,40}$", g):
                problems.append(f"group_by field {g!r} is not a valid field name")
    except DslError as exc:
        problems.append(f"group_by: {exc.message}")
    w = doc.get("window_seconds", 0)
    if w not in (None, "") and (not isinstance(w, int) or isinstance(w, bool) or w < 0 or w > 86400):
        problems.append("window_seconds must be an integer between 0 and 86400 (0 = whole capture)")
    if not doc.get("aggregate") and not doc.get("having"):
        problems.append("a rule needs at least one of aggregate or having, otherwise every matching event would be a finding")
    try:
        mitre = _str_list(doc.get("mitre"), "mitre")
        for t in mitre:
            if not re.match(r"^T\d{4}(\.\d{3})?$", t):
                problems.append(f"mitre technique {t!r} must look like T1071 or T1071.001")
    except DslError as exc:
        problems.append(f"mitre: {exc.message}")
    if doc.get("match") == "l7" and not doc.get("where"):
        problems.append("l7 rules must filter on something (for example protocol == 'ftp'), because the l7 stream mixes protocols")
    return problems


@dataclass
class CompiledRule:
    spec: RuleSpec
    where_ast: Any
    having_asts: list[Any]
    aggregates: dict[str, tuple[str, Any]]
    group_fields: list[str]

    def run(self, ctx: AnalysisContext) -> list[Finding]:
        events = events_from_context(ctx).get(self.spec.match, [])
        rows: list[dict[str, Any]] = []
        for e in events:
            if self.where_ast is None or _truthy(evaluate(self.where_ast, e)):
                rows.append(e)
                if len(rows) >= MAX_EVENTS:
                    break
        if not rows:
            return []
        rows.sort(key=lambda r: r.get("ts") or 0.0)
        t0 = rows[0].get("ts") or 0.0
        window = self.spec.window_seconds or 0
        groups: dict[tuple[Any, ...], list[dict[str, Any]]] = {}
        for r in rows:
            ts = r.get("ts") or 0.0
            w = int((ts - t0) // window) if window > 0 else 0
            key = tuple(_hashable(_field(r, g)) for g in self.group_fields) + (w,)
            if key not in groups:
                if len(groups) >= MAX_GROUPS:
                    continue
                groups[key] = []
            groups[key].append(r)
        findings: list[Finding] = []
        for key, grows in groups.items():
            aggs = aggregate(self.aggregates, grows)
            names = {**{g: key[i] for i, g in enumerate(self.group_fields)}, **aggs}
            names["window_seconds"] = window
            ok = True
            met: list[dict[str, Any]] = []
            for ast in self.having_asts:
                try:
                    val = _truthy(evaluate(ast, names))
                except DslError:
                    raise
                met.append({"name": ast, "value": None, "threshold": None, "met": val, "description": "condition written in the rule"})
                if not val:
                    ok = False
            if not ok:
                continue
            first = grows[0].get("ts") or 0.0
            last = max((r.get("last_seen") or r.get("ts") or 0.0) for r in grows)
            entity = str(names.get(self.spec.entity) or (key[0] if key else "")) if self.spec.entity else str(key[0] if key else "")
            dsts = _destinations(grows, aggs)
            flow_idx = [int(r["idx"]) for r in grows if isinstance(r.get("idx"), int)][:30]
            inds = met + [_agg_indicator(k, v) for k, v in aggs.items()]
            f = Finding(
                rule_id=self.spec.id,
                title=_template(self.spec.title or self.spec.name, names),
                entity=entity,
                src_ip=entity if re.match(r"^[0-9a-fA-F:.]+$", entity or "") else None,
                dst_ips=dsts,
                first_seen=first,
                last_seen=last,
                summary=_template(self.spec.summary or f"{len(grows)} matching events.", names),
                evidence={
                    "indicators": inds,
                    "metrics": {**{k: (v if not isinstance(v, float) else round(v, 3)) for k, v in aggs.items()}, "matched_events": len(grows), "window_seconds": window},
                    "sample_events": [_sample(r) for r in grows[:MAX_SAMPLES]],
                    "rule_source": self.spec.source,
                    "rule_hash": self.spec.content_hash,
                },
                flow_idx=flow_idx,
                magnitude=_magnitude(met, aggs),
                breadth=clamp(len(dsts) / 20.0) if dsts else clamp(len(grows) / 50.0),
                exposure=0.6 if dsts and all(ip_scope(d) == "external" for d in dsts) else 1.0,
                quality=0.5,
                temporal=temporal_consistency([r.get("ts") or 0.0 for r in grows]),
            )
            f.rule_severity = self.spec.severity
            findings.append(f)
            if len(findings) >= MAX_FINDINGS:
                break
        return findings


def _hashable(v: Any) -> Any:
    if isinstance(v, list):
        return tuple(_hashable(x) for x in v)
    if isinstance(v, float) and v.is_integer():
        return int(v)
    return v


def _sample(row: dict[str, Any]) -> dict[str, Any]:
    keep = ("ts", "src_ip", "dst_ip", "dst_port", "proto", "qname", "ja3", "sni", "bytes_fwd", "bytes_rev", "protocol", "command", "filename", "size")
    return {k: row[k] for k in keep if k in row and row[k] not in (None, "")}


def _destinations(rows: list[dict[str, Any]], aggs: dict[str, Any]) -> list[str]:
    for v in aggs.values():
        if isinstance(v, list) and v and all(isinstance(x, str) and re.match(r"^[0-9a-fA-F:.]+$", x) for x in v):
            return [str(x) for x in v][:50]
    out: list[str] = []
    for r in rows:
        d = r.get("dst_ip")
        if isinstance(d, str) and d and d not in out:
            out.append(d)
    return out[:50]


def _agg_indicator(name: str, value: Any) -> dict[str, Any]:
    shown = value if not isinstance(value, list) else len(value)
    return indicator(f"aggregate_{name}", shown if not isinstance(shown, float) else round(shown, 3), None, True, f"value of the rule's '{name}' aggregate")


def _magnitude(met: list[dict[str, Any]], aggs: dict[str, Any]) -> float:
    """A transparent stand-in for a rule-authored magnitude: how far the numeric aggregates reach past small values."""
    nums = [abs(v) for v in aggs.values() if isinstance(v, (int, float)) and not isinstance(v, bool)]
    if not nums:
        return 0.3
    return clamp(math.log2(max(max(nums), 1.0)) / 20.0) * 0.8 + 0.1


def _template(text: str, names: dict[str, Any]) -> str:
    def sub(m: re.Match[str]) -> str:
        key = m.group(1)
        if key not in names:
            return m.group(0)
        v = names[key]
        if isinstance(v, list):
            return ", ".join(str(x) for x in v[:5]) + (f" (+{len(v) - 5})" if len(v) > 5 else "")
        if isinstance(v, float):
            return f"{v:.0f}" if v.is_integer() else f"{v:.2f}"
        return str(v)

    return re.sub(r"\{([A-Za-z_][A-Za-z0-9_]*)\}", sub, text)[:2000]


def compile_rule(source: str) -> CompiledRule:
    """Parse, validate and compile a rule document. Raises DslError with a readable message."""
    doc = parse_document(source)
    problems = validate(doc)
    if problems:
        raise DslError("; ".join(problems))
    spec = RuleSpec(
        id=str(doc["id"]), name=str(doc["name"]), severity=str(doc["severity"]), category=str(doc["category"]), match=str(doc["match"]),
        description=str(doc.get("description") or ""), limitations=str(doc.get("limitations") or ""), where=str(doc.get("where") or ""),
        window_seconds=int(doc.get("window_seconds") or 0), group_by=_str_list(doc.get("group_by"), "group_by"),
        aggregate=dict(doc.get("aggregate") or {}), having=_str_list(doc.get("having"), "having"), entity=str(doc.get("entity") or ""),
        title=str(doc.get("title") or ""), summary=str(doc.get("summary") or ""), mitre=_str_list(doc.get("mitre"), "mitre"),
        source=source, content_hash=hashlib.sha256(source.encode("utf-8")).hexdigest(),
    )
    return CompiledRule(
        spec=spec,
        where_ast=parse_expr(spec.where) if spec.where else None,
        having_asts=[parse_expr(h) for h in spec.having],
        aggregates=parse_aggregate(spec.aggregate),
        group_fields=spec.group_by,
    )


def grammar() -> dict[str, Any]:
    """Machine-readable description of the language, served by the API and shown in the UI."""
    return {
        "version": "1",
        "document": {"format": "JSON or a YAML subset (mappings, lists, scalars, comments; no anchors, tags or block scalars)",
                     "required": list(REQUIRED_KEYS), "optional": list(OPTIONAL_KEYS)},
        "streams": {
            "flow": ["app", "bytes", "bytes_fwd", "bytes_rev", "dport", "dst_internal", "dst_ip", "dst_port", "dst_scope", "duration", "failed", "first_seen", "kind",
                     "last_seen", "packets", "packets_fwd", "packets_rev", "proto", "sport", "src_internal", "src_ip", "src_port", "src_scope", "state", "ts"],
            "dns": ["base", "dst", "dst_scope", "entropy", "label", "label_len", "name_len", "qname", "qtype", "rcode", "response", "src", "src_scope", "ts"],
            "tls": ["dport", "dst", "dst_port", "dst_scope", "ja3", "sni", "src", "src_scope", "ts", "version"],
            "l7": ["command", "dst", "dst_port", "filename", "kind", "protocol", "size", "src", "src_port", "ts", "user"],
        },
        "operators": ["==", "!=", "<", "<=", ">", ">=", "+", "-", "*", "/", "%", "and", "or", "not", "in"],
        "functions": {k: {"min_args": v[0], "max_args": v[1]} for k, v in FUNCTION_ARITY.items()},
        "aggregates": ["count()", "count_distinct(expr)", "sum(expr)", "distinct(expr)", "min(expr)", "max(expr)", "avg(expr)", "median(expr)", "first(expr)", "last(expr)"],
        "semantics": {
            "windows": "tumbling windows of window_seconds anchored at the first matching event; 0 means the whole capture",
            "missing_fields": "a field the event does not have evaluates to null, so comparisons on it are false",
            "limits": {"max_source_bytes": MAX_SOURCE_BYTES, "max_findings_per_rule": MAX_FINDINGS, "max_groups": MAX_GROUPS},
        },
        "example": (
            "id: CUS-large-uploads\n"
            "name: Large uploads to one external host\n"
            "severity: medium\n"
            "category: Custom detection\n"
            "match: flow\n"
            "where: src_scope == 'internal' and dst_scope == 'external' and bytes_fwd > 500000\n"
            "window_seconds: 600\n"
            "group_by: [src_ip, dst_ip]\n"
            "aggregate:\n"
            "  uploads: count()\n"
            "  sent: sum(bytes_fwd)\n"
            "having:\n"
            "  - uploads >= 3\n"
            "  - sent > 5000000\n"
            "entity: src_ip\n"
            "title: \"{uploads} large uploads from {src_ip} to {dst_ip}\"\n"
            "summary: \"Sent {sent} bytes in {uploads} flows inside one {window_seconds}s window.\"\n"
        ),
    }
