"""Evaluate NetShield against a capture that comes with attack labels (CIC-IDS2017 style CSV, or a simple generic CSV).

This is the harness for the one thing the synthetic evaluation cannot show: behaviour on traffic nobody here wrote. It was tested
only on labels derived from the synthetic generator (see tests/test_labeled_eval.py), to prove the plumbing; **no real dataset was available when it
was written, so NetShield has no published result on one.** Do not quote the synthetic numbers as real-world accuracy.

Metrics (deliberately not the device-level ones from evaluate.py, because real datasets label flows, not devices):
- attack recall: a labelled attack (label, actor IP, merged time interval) is *detected* if some finding involves that IP (as entity, source or peer)
  and overlaps the interval (+/- slack). Reported per label.
- unexplained findings: findings that involve no labelled attack IP or lie outside every labelled interval. These are NOT all false positives:
  datasets are often incompletely labelled, so each one needs a human look. The list is included.

Run:  python -m app.evaluation.labeled --pcap day.pcap --labels labels.csv --format cic --tz-offset-hours -3 --out result.json
Generic CSV columns: ip,start,end,label   (start/end: epoch seconds or ISO 8601; rows labelled BENIGN are ignored)
CIC CSV: columns 'Source IP', 'Timestamp', 'Label' (leading spaces tolerated); timestamps have no timezone, so give --tz-offset-hours
(local time minus UTC, e.g. -3) after checking the dataset's documentation: a wrong offset silently makes every attack 'missed'.
"""
from __future__ import annotations

import argparse
import csv
import datetime as dt
import json
import sys
import tempfile
from collections import defaultdict
from pathlib import Path
from typing import Any

from ..core.config import Settings
from ..detection.engine import run_detection
from ..services.pipeline import process_capture

BENIGN = {"benign", "normal", ""}


def _when(v: str, tz_hours: float) -> float:
    v = v.strip()
    try:
        return float(v)
    except ValueError:
        pass
    for fmt in ("%m/%d/%Y %H:%M:%S", "%m/%d/%Y %H:%M", "%d/%m/%Y %H:%M:%S", "%Y-%m-%d %H:%M:%S", "%Y-%m-%d %H:%M:%S.%f"):
        try:
            return dt.datetime.strptime(v, fmt).replace(tzinfo=dt.timezone.utc).timestamp() - tz_hours * 3600
        except ValueError:
            continue
    d = dt.datetime.fromisoformat(v)
    if d.tzinfo is None:
        d = d.replace(tzinfo=dt.timezone.utc)
        return d.timestamp() - tz_hours * 3600
    return d.timestamp()


def read_labels(path: Path, fmt: str, tz_hours: float = 0.0, gap: float = 120.0) -> list[dict[str, Any]]:
    """Return merged attack intervals: [{label, ip, start, end, rows}]."""
    pts: dict[tuple[str, str], list[tuple[float, float]]] = defaultdict(list)
    with open(path, newline="", encoding="utf-8-sig", errors="replace") as fh:
        rd = csv.DictReader(fh)
        rd.fieldnames = [(x or "").strip() for x in (rd.fieldnames or [])]
        need = {"ip", "start", "end", "label"} if fmt == "generic" else {"Source IP", "Timestamp", "Label"}
        if not need <= set(rd.fieldnames):
            raise SystemExit(f"labels file needs columns {sorted(need)}; found {rd.fieldnames}")
        for row in rd:
            row = {k: (v or "").strip() for k, v in row.items() if k}
            label = row["label"] if fmt == "generic" else row["Label"]
            if label.lower() in BENIGN:
                continue
            try:
                if fmt == "generic":
                    ip, a, b = row["ip"], _when(row["start"], tz_hours), _when(row["end"], tz_hours)
                else:
                    ip, a = row["Source IP"], _when(row["Timestamp"], tz_hours)
                    b = a + (float(row.get("Flow Duration") or 0) / 1e6)  # CIC durations are microseconds
            except ValueError:
                continue
            pts[(label, ip)].append((a, max(a, b)))
    out: list[dict[str, Any]] = []
    for (label, ip), lst in pts.items():
        lst.sort()
        cur = [lst[0][0], lst[0][1], 1]
        for a, b in lst[1:]:
            if a - cur[1] <= gap:
                cur[1], cur[2] = max(cur[1], b), cur[2] + 1
            else:
                out.append({"label": label, "ip": ip, "start": cur[0], "end": cur[1], "rows": cur[2]})
                cur = [a, b, 1]
        out.append({"label": label, "ip": ip, "start": cur[0], "end": cur[1], "rows": cur[2]})
    return sorted(out, key=lambda x: (x["start"], x["ip"]))


def evaluate_labeled(pcap: Path, attacks: list[dict[str, Any]], slack: float = 120.0) -> dict[str, Any]:
    with tempfile.TemporaryDirectory() as w:
        res = process_capture(str(pcap), Settings(data_dir=Path(w)))
        det = run_detection(res.ctx)
    if res.ctx.first_ts is None or res.ctx.last_ts is None:
        raise SystemExit("the capture contains no readable packets")
    first, last = res.ctx.first_ts, res.ctx.last_ts
    inside = [a for a in attacks if a["end"] >= first - slack and a["start"] <= last + slack]
    skipped = len(attacks) - len(inside)

    def involves(f: Any, ip: str) -> bool:
        return ip == f.entity or ip == f.src_ip or ip in f.dst_ips

    def overlaps(f: Any, a: dict[str, Any]) -> bool:
        return f.last_seen >= a["start"] - slack and f.first_seen <= a["end"] + slack

    per_label: dict[str, dict[str, Any]] = {}
    detail = []
    for a in inside:
        hits = sorted({f.rule_id for f in det.findings if involves(f, a["ip"]) and overlaps(f, a)})
        s = per_label.setdefault(a["label"], {"attacks": 0, "detected": 0, "rules": defaultdict(int)})
        s["attacks"] += 1
        s["detected"] += bool(hits)
        for r in hits:
            s["rules"][r] += 1
        detail.append({**a, "detected_by": hits})
    unexplained = [{"rule": f.rule_id, "entity": f.entity, "first_seen": f.first_seen, "title": f.title}
                   for f in det.findings if not any(involves(f, a["ip"]) and overlaps(f, a) for a in inside)]
    n, d = len(inside), sum(1 for x in detail if x["detected_by"])
    return {
        "capture": {"file": pcap.name, "packets": res.ctx.packets, "first_ts": first, "last_ts": last},
        "labelled_attacks_in_capture_window": n, "labelled_attacks_outside_capture_window": skipped,
        "attack_recall": d / n if n else None,
        "per_label": {k: {"attacks": v["attacks"], "detected": v["detected"], "recall": v["detected"] / v["attacks"], "rules": dict(v["rules"])} for k, v in sorted(per_label.items())},
        "findings_total": len(det.findings), "unexplained_findings": unexplained,
        "attacks": detail,
        "caveats": ["Unexplained findings are not necessarily false positives: check them by hand and check how completely the dataset is labelled.",
                    "If labelled_attacks_outside_capture_window is large, the timezone offset or the pcap/label pairing is probably wrong.",
                    "Detectors here look at the network and transport layers; application-layer attacks (web, malware payloads) are outside most rules' reach."],
    }


def main(argv: list[str] | None = None) -> int:
    ap = argparse.ArgumentParser(description=__doc__, formatter_class=argparse.RawDescriptionHelpFormatter)
    ap.add_argument("--pcap", required=True, type=Path)
    ap.add_argument("--labels", required=True, type=Path)
    ap.add_argument("--format", choices=["generic", "cic"], default="generic")
    ap.add_argument("--tz-offset-hours", type=float, default=0.0)
    ap.add_argument("--slack-seconds", type=float, default=120.0)
    ap.add_argument("--out", type=Path)
    a = ap.parse_args(argv)
    result = evaluate_labeled(a.pcap, read_labels(a.labels, a.format, a.tz_offset_hours), a.slack_seconds)
    text = json.dumps(result, indent=2, default=str)
    if a.out:
        a.out.write_text(text)
    print(f"attacks in window: {result['labelled_attacks_in_capture_window']}  outside: {result['labelled_attacks_outside_capture_window']}  recall: {result['attack_recall']}")
    for k, v in result["per_label"].items():
        print(f"  {k}: {v['detected']}/{v['attacks']}  {v['rules']}")
    print(f"findings: {result['findings_total']}  unexplained: {len(result['unexplained_findings'])}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
