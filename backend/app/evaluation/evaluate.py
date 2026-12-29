"""Reproducible evaluation harness over the synthetic scenarios (never hard-codes results).

Unit of evaluation: (scenario, internal device that sent traffic). A device is a *positive* if the scenario
ground truth lists it as malicious. It is *predicted positive* if any finding names it as the entity.
Per-rule recall additionally requires the *expected* rule to fire for the expected device.

Run:  python -m app.evaluation.evaluate --seeds 201-220 --out ../docs/evaluation_results.json
"""
from __future__ import annotations

import argparse
import json
import os
import platform
import resource
import statistics
import sys
import tempfile
import time
import tracemalloc
from pathlib import Path
from typing import Any

from ..core.config import Settings
from ..detection.correlation import correlate
from ..detection.engine import ALL_RULES, run_detection
from ..processing.normalizer import ip_scope
from ..services.pipeline import process_capture
from ..testdata.generator import SCENARIOS, write_scenario


def parse_seeds(spec: str) -> list[int]:
    out: list[int] = []
    for part in spec.split(","):
        if "-" in part:
            a, b = part.split("-")
            out += list(range(int(a), int(b) + 1))
        else:
            out.append(int(part))
    return out


def evaluate(seeds: list[int], workdir: str) -> dict[str, Any]:
    settings = Settings(data_dir=Path(workdir))
    tp = fp = fn = tn = 0
    rule_hits: dict[str, list[int]] = {}
    per_scenario: dict[str, dict[str, Any]] = {}
    fp_detail: list[dict[str, Any]] = []
    fn_detail: list[dict[str, Any]] = []
    incidents_per_actor: list[int] = []
    onset: dict[str, list[float]] = {}
    pkts_total = bytes_total = 0
    t_proc = 0.0
    for seed in seeds:
        for name, fn_gen in SCENARIOS.items():
            sc = fn_gen(seed)
            path = os.path.join(workdir, f"{name}-{seed}.pcap")
            write_scenario(sc, path)
            t0 = time.perf_counter()
            res = process_capture(path, settings)
            if sc.iocs:  # the analyst-supplied indicator list belongs to the scenario, like a deployed list would
                res.ctx.set_iocs([{"kind": k, "value": v, "note": n} for k, m in sc.iocs.items() for v, n in m.items()])
            det = run_detection(res.ctx)
            groups = correlate(det.findings, 120)
            t_proc += time.perf_counter() - t0
            pkts_total += res.ctx.packets
            bytes_total += res.ctx.bytes
            os.unlink(path)
            flagged: dict[str, set[str]] = {}
            for f in det.findings:
                flagged.setdefault(f.entity, set()).add(f.rule_id)
            devices = {ip for ip, d in res.ctx.devices.items() if ip_scope(ip) == "internal" and d.packets_out > 0}
            s = per_scenario.setdefault(name, {"runs": 0, "tp": 0, "fp": 0, "fn": 0, "tn": 0, "findings": 0, "incidents": 0, "errors": 0})
            s["runs"] += 1
            s["findings"] += len(det.findings)
            s["incidents"] += len(groups)
            s["errors"] += len(det.rule_errors)
            for dev in sorted(devices | set(sc.malicious)):
                truth = dev in sc.malicious
                pred = dev in flagged
                if truth and pred:
                    tp += 1
                    s["tp"] += 1
                elif truth:
                    fn += 1
                    s["fn"] += 1
                    fn_detail.append({"scenario": name, "seed": seed, "device": dev, "expected": sc.malicious[dev]})
                elif pred:
                    fp += 1
                    s["fp"] += 1
                    fp_detail.append({"scenario": name, "seed": seed, "device": dev, "rules": sorted(flagged[dev])})
                else:
                    tn += 1
                    s["tn"] += 1
                if truth:
                    for rid in sc.malicious[dev]:
                        hit = rid in flagged.get(dev, set())
                        rule_hits.setdefault(rid, []).append(int(hit))
                    incidents_per_actor.append(sum(1 for g in groups if g.entity == dev))
                    firsts = [f.first_seen for f in det.findings if f.entity == dev and f.rule_id in sc.malicious[dev]]
                    if firsts:
                        onset.setdefault(sc.malicious[dev][0], []).append(min(firsts) - sc.attack_start)
    prec = tp / (tp + fp) if tp + fp else None
    rec = tp / (tp + fn) if tp + fn else None
    f1 = 2 * prec * rec / (prec + rec) if prec and rec else None
    return {
        "seeds": seeds, "scenarios": len(SCENARIOS), "runs": len(seeds) * len(SCENARIOS),
        "device_level": {"tp": tp, "fp": fp, "fn": fn, "tn": tn, "precision": prec, "recall": rec, "f1": f1, "false_positive_rate": fp / (fp + tn) if fp + tn else None},
        "per_rule_recall": {r: {"detected": sum(v), "expected": len(v), "recall": sum(v) / len(v)} for r, v in sorted(rule_hits.items())},
        "per_scenario": per_scenario, "false_positives": fp_detail, "false_negatives": fn_detail,
        "incidents_per_malicious_actor": {"mean": statistics.fmean(incidents_per_actor) if incidents_per_actor else None, "max": max(incidents_per_actor, default=None)},
        "evidence_onset_offset_s": {r: {"median": statistics.median(v), "min": min(v), "max": max(v), "n": len(v)} for r, v in sorted(onset.items())},
        "throughput": {"packets": pkts_total, "bytes": bytes_total, "wall_seconds": round(t_proc, 3), "packets_per_second": round(pkts_total / t_proc), "megabytes_per_second": round(bytes_total / t_proc / 1e6, 2)},
    }


def scale_test(workdir: str, n_packets: int = 1_000_000) -> dict[str, Any]:
    """Throughput and memory on a large synthetic capture (single-direction bulk TCP + many flows)."""
    from ..processing.pcapio import PcapWriter
    from ..testdata import generator as g

    path = os.path.join(workdir, "scale.pcap")
    n_flows = 20_000
    frames = []
    for i in range(n_flows):  # one pre-built frame per flow, varied ports/addresses
        sip, dip = f"192.168.{1 + (i // 250) % 8}.{1 + i % 250}", f"198.51.100.{1 + i % 200}"
        frames.append(g.eth("02:00:00:00:01:01", "02:00:00:00:00:01", 0x0800, g.ipv4(sip, dip, 6, g.tcp(40000 + i % 20000, 443, 0x18, payload=bytes(200)))))
    with PcapWriter(path) as w:
        t = 1_700_000_000.0
        for i in range(n_packets):
            w.write(t, frames[i % n_flows])
            t += 0.0005
    size = os.path.getsize(path)
    settings = Settings(data_dir=Path(workdir))
    tracemalloc.start()
    t0 = time.perf_counter()
    res = process_capture(path, settings)
    t_parse = time.perf_counter() - t0
    det = run_detection(res.ctx)
    t_all = time.perf_counter() - t0
    cur, peak = tracemalloc.get_traced_memory()
    tracemalloc.stop()
    os.unlink(path)
    # un-instrumented timing (tracemalloc slows Python substantially)
    return {"packets": n_packets, "file_mb": round(size / 1e6, 1), "flows": len(res.ctx.flows), "findings": len(det.findings),
            "instrumented_seconds_total": round(t_all, 2), "instrumented_seconds_pipeline": round(t_parse, 2),
            "tracemalloc_peak_mb": round(peak / 1e6, 1), "process_max_rss_mb": round(resource.getrusage(resource.RUSAGE_SELF).ru_maxrss / 1024, 1), "note": "timing here includes tracemalloc overhead; see throughput in the scenario run for un-instrumented speed"}


def scale_timing_plain(workdir: str, n_packets: int = 1_000_000) -> dict[str, Any]:
    from ..processing.pcapio import PcapWriter
    from ..testdata import generator as g

    path = os.path.join(workdir, "scale2.pcap")
    n_flows = 20_000
    frames = [g.eth("02:00:00:00:01:01", "02:00:00:00:00:01", 0x0800, g.ipv4(f"192.168.{1 + (i // 250) % 8}.{1 + i % 250}", f"198.51.100.{1 + i % 200}", 6, g.tcp(40000 + i % 20000, 443, 0x18, payload=bytes(200)))) for i in range(n_flows)]
    with PcapWriter(path) as w:
        t = 1_700_000_000.0
        for i in range(n_packets):
            w.write(t, frames[i % n_flows])
            t += 0.0005
    t0 = time.perf_counter()
    res = process_capture(path, Settings(data_dir=Path(workdir), max_packets_per_job=n_packets + 1))
    t1 = time.perf_counter()
    run_detection(res.ctx)
    t2 = time.perf_counter()
    os.unlink(path)
    return {"packets": n_packets, "pipeline_seconds": round(t1 - t0, 2), "detection_seconds": round(t2 - t1, 2), "packets_per_second": round(n_packets / (t2 - t0))}


def evasion_probes(workdir: str) -> dict[str, Any]:
    """Variants deliberately outside the rules' design envelope. NOT part of precision/recall: they document known blind spots."""
    from ..processing.pcapio import PcapWriter
    from ..testdata import generator as g

    settings = Settings(data_dir=Path(workdir))
    T0 = g.T0
    probes: dict[str, tuple[Any, str, set[str]]] = {}

    def base(seed: int) -> g.Builder:
        b = g.Builder(seed)
        b.arp_baseline(g.LAN + [53], T0)
        b.normal(g.LAN, T0 + 1, T0 + 1800)
        return b

    b = base(301)  # 1 port per 5 s: 12 ports/min, far below 25 ports/60 s
    for i, port in enumerate(range(1, 201)):
        b.ip_pkt(T0 + 100 + i * 5, g.host_mac(14), g.host_mac(20), g.host_ip(14), g.host_ip(20), 6, g.tcp(41000 + i, port, g.SYN))
        b.ip_pkt(T0 + 100.001 + i * 5, g.host_mac(20), g.host_mac(14), g.host_ip(20), g.host_ip(14), 6, g.tcp(port, 41000 + i, g.RST | g.ACK))
    probes["slow_port_scan"] = (b, "192.168.1.14", {"NS-R001"})
    b = base(302)  # 1 host per 5 s
    for i, h in enumerate(range(100, 250)):
        b.ip_pkt(T0 + 100 + i * 5, g.host_mac(13), g.GATEWAY_MAC, g.host_ip(13), g.host_ip(h), 6, g.tcp(42000 + i, 445, g.SYN))
    probes["slow_host_scan"] = (b, "192.168.1.13", {"NS-R002"})
    b = base(303)  # +-40% jitter around 30 s
    t = T0 + 60
    while t < T0 + 1000:
        b.tcp_session(t, 11, "203.0.113.249", 8443, exchanges=1, req=120, resp=80)
        t += 30 * b.rng.uniform(0.6, 1.4)
    probes["jittered_beacon"] = (b, "192.168.1.11", {"NS-R004"})
    b = base(304)  # one random long query every 10 s (6/min)
    t = T0 + 100
    for _ in range(80):
        lab = "".join(b.rng.choice("abcdefghijklmnopqrstuvwxyz0123456789") for _ in range(40))
        b.dns_lookup(t, 12, f"{lab}.slow.example-c2.test", rcode=3)
        t += 10
    probes["slow_dns_exfil"] = (b, "192.168.1.12", {"NS-R003"})
    b = base(305)  # one long upload (single flow, volume only)
    t = T0 + 200
    b.ip_pkt(t, g.host_mac(10), g.GATEWAY_MAC, g.host_ip(10), "198.51.100.222", 6, g.tcp(51000, 443, g.SYN))
    for i in range(3000):
        b.ip_pkt(t + 0.1 + i * 0.02, g.host_mac(10), g.GATEWAY_MAC, g.host_ip(10), "198.51.100.222", 6, g.tcp(51000, 443, g.PSH | g.ACK, 1 + i * 1400, 1, bytes(1400)))
    probes["single_flow_upload_exfil"] = (b, "192.168.1.10", {"NS-R006", "NS-B001"})
    b = base(306)  # attacker claims the gateway IP BEFORE the real gateway is ever seen
    b.pkts = [p for p in b.pkts if not (p[1][12:14] == b"\x08\x06")]
    for v in (10, 11, 12):
        b.add(T0 + 0.5, g.eth(g.host_mac(15), g.host_mac(v), 0x0806, g.arp(2, g.host_mac(15), g.GATEWAY_IP, g.host_mac(v), g.host_ip(v))))
    for v in (10, 11, 12):
        b.add(T0 + 500, g.eth(g.GATEWAY_MAC, g.host_mac(v), 0x0806, g.arp(2, g.GATEWAY_MAC, g.GATEWAY_IP, g.host_mac(v), g.host_ip(v))))
    probes["arp_attacker_first"] = (b, "192.168.1.15", {"NS-R005"})
    b = base(307)  # 30 MB leaves in 6 pieces of 5 MB to 6 different servers: every destination stays under the 20 MB threshold
    for i in range(6):
        b.bulk_transfer(T0 + 150 + i * 60, 10, f"203.0.113.{200 + i}", 443, out_bytes=5_000_000, in_bytes=20_000, duration=40)
    probes["split_exfil_many_destinations"] = (b, "192.168.1.10", {"NS-R007"})
    b = base(308)  # 40 SSH attempts, one every 15 s (4/min): under the 15-attempts-in-2-minutes gate
    t = T0 + 100
    for _ in range(40):
        b.tcp_session(t, 14, g.host_ip(20), 22, exchanges=2, req=90, resp=120, server_mac=g.host_mac(20))
        t += 15
    probes["slow_brute_force"] = (b, "192.168.1.14", {"NS-R008"})
    b = base(309)  # admin sessions to 8 hosts but only one new host every 3 minutes: outside the 10-minute window
    t = T0 + 100
    for h in range(30, 38):
        b.tcp_session(t, 15, g.host_ip(h), 445, exchanges=3, req=400, resp=600, server_mac=g.host_mac(h))
        t += 180
    probes["slow_lateral_movement"] = (b, "192.168.1.15", {"NS-R009"})
    out: dict[str, Any] = {}
    for name, (bld, actor, expect) in probes.items():
        path = os.path.join(workdir, f"{name}.pcap")
        with PcapWriter(path) as w:
            for rec in bld.sorted():
                w.write(rec[0], rec[1], rec[2] if len(rec) > 2 else None)
        det = run_detection(process_capture(path, settings).ctx)
        os.unlink(path)
        fired = sorted({(f.entity, f.rule_id) for f in det.findings})
        out[name] = {"expected_actor": actor, "expected_rules": sorted(expect), "detected_expected_rule_for_actor": any(e == actor and r in expect for e, r in fired), "all_findings": [f"{e}:{r}" for e, r in fired]}
    return out


def environment() -> dict[str, Any]:
    return {"python": platform.python_version(), "platform": platform.platform(), "cpu_count": os.cpu_count(), "machine": platform.machine()}


def thresholds() -> dict[str, Any]:
    return {r.id: r.default_params for r in ALL_RULES}


def main() -> int:
    ap = argparse.ArgumentParser()
    ap.add_argument("--seeds", default="201-220")
    ap.add_argument("--out", default="evaluation_results.json")
    ap.add_argument("--no-scale", action="store_true")
    a = ap.parse_args()
    with tempfile.TemporaryDirectory() as wd:
        out: dict[str, Any] = {"generated_at": time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime()), "environment": environment(), "thresholds": thresholds(), "evaluation": evaluate(parse_seeds(a.seeds), wd)}
        if not a.no_scale:
            out["scale_test_instrumented"] = scale_test(wd)
            out["scale_test_plain"] = scale_timing_plain(wd)
        out["evasion_probes"] = evasion_probes(wd)
    Path(a.out).write_text(json.dumps(out, indent=2))
    d = out["evaluation"]["device_level"]
    print(json.dumps({"device_level": d, "per_rule_recall": out["evaluation"]["per_rule_recall"], "throughput": out["evaluation"]["throughput"]}, indent=2))
    print("false positives:", out["evaluation"]["false_positives"][:10])
    print("false negatives:", out["evaluation"]["false_negatives"][:10])
    print(json.dumps(out["evasion_probes"], indent=2))
    if not a.no_scale:
        print(json.dumps({k: out[k] for k in ("scale_test_instrumented", "scale_test_plain")}, indent=2))
    return 0


if __name__ == "__main__":
    sys.exit(main())
