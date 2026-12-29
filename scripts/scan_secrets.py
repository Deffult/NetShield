"""Secret scanning: fail the build if a credential-looking string reaches the repository.

A scanner earns its place only if it is right in both directions, so the corpus under ``scripts/secret_corpus`` holds two
sets: strings it **must** catch and strings it **must not** flag. A scanner with only positive tests gets muted by the team
in a week, and a scanner that flags every hash and placeholder gets ignored even faster.

Design decisions worth knowing:

* **The value is never printed.** A finding reports the file, the line, the rule and a masked preview. Echoing the secret
  into a CI log is how a leak becomes permanent.
* **Allowlisting is explicit and local.** A line may end with ``# pragma: allowlist secret`` (or ``//`` or ``<!-- -->``
  in other file types) to say "this looks like a credential and it is a test fixture". The marker is visible in review,
  which is the point: the decision to ignore a hit is a decision someone made, not a silent default.
* **No bare entropy scanning.** Random-looking hex is everywhere in this repository on purpose - SHA-256 pins in the
  corpus manifest, hashes in the SBOM, test vectors. Entropy is only consulted *inside* a credential-shaped assignment,
  where the shape has already narrowed it.

Usage::

    python3 scripts/scan_secrets.py                 # scan the repository, exit 1 on any finding
    python3 scripts/scan_secrets.py --json
    python3 scripts/scan_secrets.py --check-corpus   # assert the corpus: must-catch caught, must-not-flag clean
"""
from __future__ import annotations

import argparse
import json
import math
import re
import sys
from dataclasses import dataclass
from pathlib import Path
from typing import Any, Iterable

ROOT = Path(__file__).resolve().parents[1]
CORPUS = ROOT / "scripts" / "secret_corpus"
MARKER = "allowlist secret"
SCAN_DIRS = ("backend/app", "backend/tests", "scripts", "docs", "frontend/js", "corpus", ".github")
SCAN_FILES = ("README.md", "CHANGELOG.md", "Makefile")
SKIP_SUFFIXES = {".png", ".jpg", ".jpeg", ".gif", ".webp", ".ico", ".pdf", ".zip", ".pcap", ".pcapng", ".pyc",
                 ".woff", ".woff2", ".ttf", ".mp4", ".webm"}
SKIP_PARTS = {"__pycache__", "node_modules", ".git", "test-evidence", "screenshots", "htmlcov",
              "must_catch"}  # the scanner's own fixtures are secret-shaped on purpose
MAX_FILE_BYTES = 2 * 1024 * 1024


@dataclass(frozen=True)
class Rule:
    name: str
    pattern: re.Pattern[str]
    description: str
    min_entropy: float = 0.0   # only consulted when set: applies to the first group of the match


RULES: tuple[Rule, ...] = (
    Rule("aws_access_key_id", re.compile(r"\b(?:AKIA|ASIA)[0-9A-Z]{16}\b"),
         "an AWS access key id"),
    Rule("aws_secret_access_key", re.compile(r"(?i)aws_?secret_?access_?key\s*[=:]\s*['\"]?([A-Za-z0-9/+=]{40})"),
         "an AWS secret access key", min_entropy=3.5),
    Rule("private_key", re.compile(r"-----BEGIN (?:RSA |EC |DSA |OPENSSH |PGP )?PRIVATE KEY(?: BLOCK)?-----"),
         "a private key block"),
    Rule("github_token", re.compile(r"\bgh[pousr]_[A-Za-z0-9]{36,}\b"), "a GitHub token"),
    Rule("slack_token", re.compile(r"\bxox[abprs]-[A-Za-z0-9-]{10,}\b"), "a Slack token"),
    Rule("google_api_key", re.compile(r"\bAIza[0-9A-Za-z_-]{35}\b"), "a Google API key"),
    Rule("jwt", re.compile(r"\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\b"), "a JSON Web Token"),
    Rule("basic_auth_url", re.compile(r"\b[a-z][a-z0-9+.-]*://[^/\s:@'\"]+:[^/\s:@'\"]{3,}@"), "credentials in a URL"),
    Rule("credential_assignment",
         re.compile(r"(?i)\b\w*(?:password|passwd|pwd|secret|api[_-]?key|access[_-]?key|auth[_-]?token|token)\b\s*[=:]\s*"
                    r"['\"]([^'\"\s]{8,})['\"]"),
         "a credential assigned to a literal", min_entropy=3.0),
)

# Values that are obviously not credentials: a placeholder, a mask, an environment reference. Kept short and explicit so
# adding one is a reviewed decision rather than a regex that quietly swallows a class of real hits.
PLACEHOLDERS = {
    "***", "***redacted***", "redacted", "changeme", "change-me", "example", "placeholder", "your-token-here",
    "not-a-real-key", "none", "null", "todo", "xxxxxxxx", "aaaaaaaa",
}


def entropy(value: str) -> float:
    if not value:
        return 0.0
    counts = {ch: value.count(ch) for ch in set(value)}
    return -sum((n / len(value)) * math.log2(n / len(value)) for n in counts.values())


def _masked(value: str) -> str:
    """Never return the secret itself: four characters and a length is enough to find the line."""
    if len(value) <= 4:
        return "*" * len(value)
    return value[:4] + "*" * min(12, len(value) - 4)


def _skip(path: Path) -> bool:
    if path.suffix.lower() in SKIP_SUFFIXES:
        return True
    if any(part in SKIP_PARTS for part in path.parts):
        return True
    try:
        return path.stat().st_size > MAX_FILE_BYTES
    except OSError:
        return True


def scan_text(text: str, *, path: str = "<text>") -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for lineno, line in enumerate(text.splitlines(), 1):
        if MARKER in line:
            continue  # an explicit, reviewable decision to allow this line
        for rule in RULES:
            for match in rule.pattern.finditer(line):
                value = match.group(1) if rule.pattern.groups and match.group(1) else match.group(0)
                if value.strip().strip("*").lower() in PLACEHOLDERS or set(value.strip()) <= {"*", "x", "X"}:
                    continue
                if rule.min_entropy and entropy(value) < rule.min_entropy:
                    continue
                findings.append({"path": path, "line": lineno, "rule": rule.name, "what": rule.description,
                                 "preview": _masked(value)})
    return findings


def scan_paths(paths: Iterable[Path], root: Path = ROOT) -> list[dict[str, Any]]:
    findings: list[dict[str, Any]] = []
    for path in paths:
        if path.is_dir():
            for child in sorted(path.rglob("*")):
                if child.is_file() and not _skip(child):
                    findings.extend(scan_text(_read(child), path=str(child.relative_to(root))))
        elif path.is_file() and not _skip(path):
            findings.extend(scan_text(_read(path), path=str(path.relative_to(root))))
    return findings


def _read(path: Path) -> str:
    try:
        return path.read_text(errors="replace")
    except OSError:
        return ""


def scan_repository(root: Path = ROOT) -> list[dict[str, Any]]:
    targets = [root / d for d in SCAN_DIRS] + [root / f for f in SCAN_FILES]
    return scan_paths([t for t in targets if t.exists()], root=root)


def check_corpus(corpus: Path = CORPUS) -> dict[str, Any]:
    """The corpus is the scanner's own test: what it must catch, and what it must leave alone."""
    manifest = json.loads((corpus / "manifest.json").read_text())
    problems: list[str] = []
    caught_count = 0
    for name, expected in (manifest.get("must_catch") or {}).items():
        path = corpus / "must_catch" / name
        found = scan_text(path.read_text(), path=name)
        caught = {f["rule"] for f in found}
        caught_count += len(found)
        missing = [rule for rule in expected if rule not in caught]
        if missing:
            problems.append(f"{name}: not caught by {', '.join(missing)} (caught: {', '.join(sorted(caught)) or 'nothing'})")
    benign_clean = 0
    for name in manifest.get("must_not_flag") or []:
        path = corpus / "must_not_flag" / name
        found = scan_text(path.read_text(), path=name)
        benign_clean += 1
        if found:
            problems.append(f"{name}: flagged {', '.join(sorted({f['rule'] for f in found}))} but it must stay quiet")
    if not (manifest.get("must_catch") and manifest.get("must_not_flag")):
        problems.append("the corpus must hold both a must-catch and a must-not-flag set, or it proves nothing")
    if caught_count == 0:
        problems.append("the must-catch set produced no findings at all: the scanner is not running")
    return {"ok": not problems, "problems": problems,
            "must_catch_files": len(manifest.get("must_catch") or {}),
            "must_not_flag_files": len(manifest.get("must_not_flag") or []),
            "findings_in_corpus": caught_count,
            "summary": "the corpus passes in both directions" if not problems else "; ".join(problems)}


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Scan the repository for credential-looking strings.")
    ap.add_argument("--json", action="store_true")
    ap.add_argument("--check-corpus", action="store_true", help="assert the must-catch and must-not-flag corpus")
    ap.add_argument("--path", action="append", default=[], help="scan only these paths (default: the repository)")
    args = ap.parse_args(argv)
    if args.check_corpus:
        out = check_corpus()
        print(json.dumps(out, indent=2) if args.json else out["summary"])
        return 0 if out["ok"] else 1
    findings = scan_paths([Path(p) for p in args.path]) if args.path else scan_repository()
    out = {"ok": not findings, "findings": findings, "count": len(findings),
           "summary": "no credential-looking strings found" if not findings else
                      f"{len(findings)} credential-looking string(s) found: " +
                      ", ".join(f"{f['path']}:{f['line']} ({f['rule']})" for f in findings)}
    if args.json:
        print(json.dumps(out, indent=2))
    else:
        for f in findings:
            print(f"{f['path']}:{f['line']}: {f['what']} ({f['rule']}) {f['preview']}")
        print(out["summary"])
    return 0 if out["ok"] else 1


if __name__ == "__main__":
    raise SystemExit(main())
