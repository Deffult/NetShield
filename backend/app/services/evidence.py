"""Signed evidence packs: everything needed to hand one finding to somebody who was not in the room.

A pack carries the finding, the exact rule that produced it (id, description, parameters, limitations and the
SHA-256 of the rule's source file), the flow records from the capture that support it, the thresholds in force, and
an HMAC-SHA256 signature over the whole manifest.

Deliberate limits, stated in the pack itself:
* **Flow references, not packet offsets.** The pipeline stores flow records, not raw packets, so a pack points at
  5-tuples with timestamps and byte counters in the stored capture. Re-reading those packets needs the capture file.
* **The signature is this install's, not a timestamp authority.** HMAC proves the pack was produced here with this
  key and has not been edited since; it is not a public notarisation and does not prove when it was made.
* **The key lives beside the data.** The signing key is a file in the data directory (0600). Anyone who can read
  the data directory can sign a pack, so the signature protects against later edits, not against the host itself.
"""
from __future__ import annotations

import hashlib
import hmac
import json
import os
import time
from pathlib import Path
from typing import Any

from ..detection.engine import RULES_BY_ID

PACK_VERSION = 1
MAX_FLOWS = 200


class EvidenceError(RuntimeError):
    pass


def key_path(settings: Any) -> Path:
    return Path(settings.data_dir) / "evidence.key"


def signing_key(settings: Any) -> bytes:
    p = key_path(settings)
    if p.exists():
        return p.read_bytes().strip()
    p.parent.mkdir(parents=True, exist_ok=True)
    key = os.urandom(32).hex().encode()
    p.write_bytes(key)
    try:
        os.chmod(p, 0o600)
    except OSError:
        pass
    return key


def canonical(doc: dict[str, Any]) -> bytes:
    return json.dumps(doc, sort_keys=True, separators=(",", ":"), default=str).encode()


def sign(doc: dict[str, Any], key: bytes) -> str:
    return hmac.new(key, canonical(doc), hashlib.sha256).hexdigest()


def rule_fingerprint(rule_id: str) -> dict[str, Any]:
    """The rule as shipped: where its code lives and the SHA-256 of that file, so a pack names the exact code."""
    rule = RULES_BY_ID.get(rule_id)
    if rule is None:
        return {"rule_id": rule_id, "present": False, "note": "this rule is not registered in this build (custom or removed)"}
    import inspect

    path = inspect.getsourcefile(type(rule)) or ""
    sha = ""
    if path and os.path.exists(path):
        sha = hashlib.sha256(Path(path).read_bytes()).hexdigest()
    return {"rule_id": rule.id, "name": rule.name, "description": rule.description, "category": rule.category,
            "severity": rule.severity, "parameters": rule.default_params, "limitations": rule.limitations,
            "source_file": os.path.basename(path), "source_sha256": sha, "present": True}


def build(db: Any, settings: Any, finding_id: int, actor: str = "") -> dict[str, Any]:
    f = db.one("SELECT f.*, c.name AS capture_name, c.sha256 AS capture_sha256 FROM findings f LEFT JOIN capture_sessions c ON c.id=f.capture_id WHERE f.id=?", (finding_id,))
    if f is None:
        raise EvidenceError(f"finding {finding_id} does not exist")
    finding = dict(f)
    dst = json.loads(finding.get("dst_ips") or "[]")
    t0 = (finding["first_seen"] or 0) - 5
    t1 = (finding["last_seen"] or 0) + 5
    # The flows that support this finding, selected in a stated order: entity against the finding's destinations,
    # then any flow involving the entity in the window, then the window alone (a MAC-keyed finding has no IP).
    base_cols = ("src_ip,dst_ip,src_port,dst_port,proto,app_proto,first_seen,last_seen,packets_fwd,packets_rev,"
                 "bytes_fwd,bytes_rev,state")
    flows: list[Any] = []
    selection = "time window"
    if finding.get("src_ip"):
        flows = db.query(f"""SELECT {base_cols} FROM flows WHERE capture_id=? AND first_seen >= ? AND first_seen <= ?
                             AND src_ip=? AND (dst_ip IN (SELECT value FROM json_each(?)) OR dst_ip = ?)
                             ORDER BY first_seen LIMIT ?""",
                         (finding["capture_id"], t0, t1, finding["src_ip"], json.dumps(dst), finding["src_ip"], MAX_FLOWS))
        selection = "entity and its destinations"
        if not flows:
            flows = db.query(f"""SELECT {base_cols} FROM flows WHERE capture_id=? AND first_seen >= ? AND first_seen <= ?
                                 AND (src_ip=? OR dst_ip=?) ORDER BY first_seen LIMIT ?""",
                             (finding["capture_id"], t0, t1, finding["src_ip"], finding["src_ip"], MAX_FLOWS))
            selection = "any flow involving the entity, inside the finding's window"
    if not flows:
        flows = db.query(f"SELECT {base_cols} FROM flows WHERE capture_id=? AND first_seen >= ? AND first_seen <= ? ORDER BY first_seen LIMIT ?",
                         (finding["capture_id"], t0, t1, MAX_FLOWS))
        selection = "the capture's flows inside the finding's window"
    manifest = {
        "pack_version": PACK_VERSION,
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "generated_by": actor or "netshield",
        "finding": {k: finding.get(k) for k in ("id", "rule_id", "title", "severity", "risk_score", "confidence_score", "src_ip",
                                                 "first_seen", "last_seen", "summary", "capture_id", "incident_id")},
        "destinations": dst,
        "evidence": json.loads(finding.get("evidence") or "{}"),
        "score_breakdown": json.loads(finding.get("score_breakdown") or "{}"),
        "rule": rule_fingerprint(finding["rule_id"]),
        "capture": {"id": finding["capture_id"], "name": finding.get("capture_name"), "sha256": finding.get("capture_sha256")},
        "flows": [dict(r) for r in flows],
        "flow_selection": selection,
        "flow_reference_note": ("These are the capture's flow records that support the finding: 5-tuple, timestamps, packet and byte "
                                "counters. Raw packets are not stored, so re-reading them needs the capture file named above."),
        "signature_method": "HMAC-SHA256 over the canonical JSON of this manifest without the 'signature' field",
    }
    manifest["signature"] = sign(manifest, signing_key(settings))
    return manifest


def verify(settings: Any, pack: dict[str, Any]) -> dict[str, Any]:
    if not isinstance(pack, dict) or "signature" not in pack:
        raise EvidenceError("this is not an evidence pack: the signature field is missing")
    given = str(pack["signature"])
    body = {k: v for k, v in pack.items() if k != "signature"}
    expected = sign(body, signing_key(settings))
    return {"valid": hmac.compare_digest(given, expected), "finding_id": (pack.get("finding") or {}).get("id"),
            "generated_at": pack.get("generated_at"), "checked_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
            "note": "A valid signature means this pack was produced by this install with its key and has not been edited since."}
