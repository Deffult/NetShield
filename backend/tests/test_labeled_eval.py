"""Plumbing tests for the labelled-capture harness. The labels here are derived from the synthetic generator's ground truth, so these tests prove the
harness reads formats, applies timezone offsets, merges intervals and counts correctly. They say nothing about accuracy on real datasets."""
from __future__ import annotations

import csv
import datetime as dt
from pathlib import Path

import pytest

from app.evaluation.labeled import evaluate_labeled, main, read_labels
from app.testdata.generator import SCENARIOS, write_scenario


@pytest.fixture(scope="module")
def scan(tmp_path_factory):
    d = tmp_path_factory.mktemp("lab")
    sc = SCENARIOS["02_port_scan"](7)
    p = d / "scan.pcap"
    write_scenario(sc, str(p))
    (attacker,) = sc.malicious
    return p, attacker, sc


def _generic(path: Path, rows: list[tuple]) -> Path:
    with open(path, "w", newline="") as f:
        w = csv.writer(f)
        w.writerow(["ip", "start", "end", "label"])
        w.writerows(rows)
    return path


def test_generic_labels_detect_the_scan_and_report_nothing_unexplained(scan, tmp_path):
    p, attacker, sc = scan
    r0 = evaluate_labeled(p, [])
    first = r0["capture"]["first_ts"]
    labels = _generic(tmp_path / "l.csv", [(attacker, sc.attack_start, r0["capture"]["last_ts"], "PortScan"), ("10.9.9.9", 1, 2, "BENIGN")])
    r = evaluate_labeled(p, read_labels(labels, "generic"))
    assert r["labelled_attacks_in_capture_window"] == 1 and r["attack_recall"] == 1.0
    assert r["per_label"]["PortScan"]["rules"].get("NS-R001") == 1
    assert r["unexplained_findings"] == []


def test_unlabelled_attack_is_reported_as_unexplained_not_silently_dropped(scan):
    p, attacker, _ = scan
    r = evaluate_labeled(p, [])
    assert r["attack_recall"] is None and any(u["entity"] == attacker and u["rule"] == "NS-R001" for u in r["unexplained_findings"])


def test_wrong_attacker_or_wrong_time_counts_as_a_miss(scan, tmp_path):
    p, attacker, _ = scan
    first = evaluate_labeled(p, [])["capture"]["first_ts"]
    bad_ip = read_labels(_generic(tmp_path / "a.csv", [("192.168.1.99", first, first + 600, "PortScan")]), "generic")
    assert evaluate_labeled(p, bad_ip)["attack_recall"] == 0.0
    far = read_labels(_generic(tmp_path / "b.csv", [(attacker, first + 10**6, first + 10**6 + 60, "PortScan")]), "generic")
    r = evaluate_labeled(p, far)
    assert r["labelled_attacks_outside_capture_window"] == 1 and r["labelled_attacks_in_capture_window"] == 0 and r["attack_recall"] is None


def test_cic_format_timezone_offset_and_interval_merging(scan, tmp_path):
    p, attacker, sc = scan
    cap = evaluate_labeled(p, [])["capture"]
    t0 = sc.attack_start
    local = lambda t: (dt.datetime.fromtimestamp(t, dt.timezone.utc) + dt.timedelta(hours=-3)).strftime("%m/%d/%Y %H:%M:%S")  # noqa: E731
    f = tmp_path / "cic.csv"
    with open(f, "w", newline="") as fh:
        w = csv.writer(fh)
        w.writerow([" Flow ID", " Source IP", " Destination IP", " Timestamp", " Flow Duration", " Label"])
        for k in range(30):  # many flow rows of one attack collapse into one interval
            w.writerow([k, attacker, "192.168.1.20", local(t0 + k), 1000, "PortScan"])
        w.writerow([99, "192.168.1.11", "8.8.8.8", local(t0), 10, "BENIGN"])
    att = read_labels(f, "cic", tz_hours=-3)
    assert len(att) == 1 and att[0]["rows"] == 30 and abs(att[0]["start"] - t0) < 1
    assert evaluate_labeled(p, att)["attack_recall"] == 1.0
    wrong = read_labels(f, "cic", tz_hours=0)  # forgetting the offset puts the attack 3 hours away: visible as 'outside window'
    assert evaluate_labeled(p, wrong)["labelled_attacks_outside_capture_window"] == 1


def test_bad_label_file_and_cli(scan, tmp_path, capsys):
    p, attacker, _ = scan
    bad = tmp_path / "bad.csv"
    bad.write_text("a,b\n1,2\n")
    with pytest.raises(SystemExit):
        read_labels(bad, "generic")
    first = evaluate_labeled(p, [])["capture"]["first_ts"]
    ok = _generic(tmp_path / "ok.csv", [(attacker, first, first + 3000, "PortScan")])
    out = tmp_path / "o.json"
    assert main(["--pcap", str(p), "--labels", str(ok), "--out", str(out)]) == 0
    assert "recall: 1.0" in capsys.readouterr().out and out.exists()
