"""Generate a CycloneDX-style SBOM from the pinned requirements files.

Why this and not a heavyweight tool: the project has no package manager beyond pip and a pinned requirements file, so
the SBOM can be generated from the pins themselves, with no network access and nothing to install. It records every
direct dependency with its exact version, its purl, and which file pinned it. It does not invent transitive
dependencies it cannot see: those are marked in `metadata.properties` as not enumerated, which is the honest statement.

Usage: python scripts/make_sbom.py [--out docs/SBOM.json]
"""
from __future__ import annotations

import argparse
import json
import platform
import sys
from datetime import datetime, timezone
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
REQUIREMENTS = ("backend/requirements.txt", "backend/requirements-dev.txt")


def parse_requirements(path: Path) -> list[dict[str, str]]:
    out = []
    for raw in path.read_text().splitlines():
        line = raw.split("#", 1)[0].strip()
        if not line:
            continue
        if "==" not in line:
            raise SystemExit(f"{path}: '{line}' is not pinned to an exact version")
        name, version = (x.strip() for x in line.split("==", 1))
        out.append({"name": name, "version": version, "pinned_in": str(path.relative_to(ROOT))})
    return out


def build() -> dict:
    components = []
    for rel in REQUIREMENTS:
        for dep in parse_requirements(ROOT / rel):
            components.append({
                "type": "library",
                "name": dep["name"],
                "version": dep["version"],
                "purl": f"pkg:pypi/{dep['name'].lower()}@{dep['version']}",
                "properties": [{"name": "pinned_in", "value": dep["pinned_in"]}],
            })
    components.sort(key=lambda c: c["name"].lower())
    return {
        "bomFormat": "CycloneDX",
        "specVersion": "1.5",
        "version": 1,
        "metadata": {
            "timestamp": datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%SZ"),
            "component": {"type": "application", "name": "netshield", "version": "0.1.0"},
            "tools": [{"vendor": "NetShield", "name": "make_sbom.py", "version": "1"}],
            "properties": [
                {"name": "python", "value": platform.python_version()},
                {"name": "transitive_dependencies", "value": "not enumerated: only the direct pins are recorded"},
                {"name": "hashes", "value": "not recorded: the pins carry no hashes yet"},
            ],
        },
        "components": components,
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description="Generate the SBOM from the pinned requirements.")
    ap.add_argument("--out", default="docs/SBOM.json")
    args = ap.parse_args(argv)
    bom = build()
    out = ROOT / args.out
    out.parent.mkdir(parents=True, exist_ok=True)
    out.write_text(json.dumps(bom, indent=2) + "\n")
    print(f"wrote {args.out}: {len(bom['components'])} components")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
