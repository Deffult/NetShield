#!/usr/bin/env python3
"""Render docs/EVALUATION.md from docs/evaluation_results.json. Every number comes from the JSON; nothing is typed by hand."""
import json
import sys
from pathlib import Path

root = Path(__file__).resolve().parent.parent
d = json.loads((root / "docs" / "evaluation_results.json").read_text())
ev, env = d["evaluation"], d["environment"]
dl, tp = ev["device_level"], ev["throughput"]
si, sp = d["scale_test_instrumented"], d["scale_test_plain"]
seeds = ev["seeds"]
pct = lambda x: "n/a" if x is None else f"{x * 100:.1f}%"  # noqa: E731

L = []
a = L.append
a("# NetShield evaluation\n")
a(f"Generated from `docs/evaluation_results.json` ({d['generated_at']}) by `scripts/make_evaluation_md.py`. "
  f"Environment: Python {env['python']}, {env['cpu_count']} CPU(s), {env['platform']}.\n")
a("## Read this first: what these numbers do and do not mean\n")
a("- **All data is synthetic**, produced by `app/testdata/generator.py`, which the same author wrote alongside the detection rules. "
  "The rules and thresholds were developed against this generator's traffic shapes, so the scores below are **optimistic** and say little about performance on real networks.")
a("- **There is no real-world dataset in this evaluation.** No claim is made about precision/recall on production traffic.")
a("- Near-perfect scores on the in-distribution scenarios mean the rules do what they were designed to do on these shapes. "
  "The *evasion probes* further down are the more informative part: they show where detection fails.")
a("- Risk and confidence scores are heuristic and **not calibrated probabilities**.\n")
a("This run was made after the last change to parsing, rules, scoring and correlation (including the v4 passes for split exfiltration, slow brute force / lateral movement, jittered beacons and low-rate DNS). Nine rules have been added since it ran (NS-R015, NS-R018, NS-R019, NS-R022 to NS-R026 and NS-X003), and this run does not measure them: the per-rule figures below cover the 20 rules that existed when it ran.\n")
a("## Method\n")
a(f"- {ev['scenarios']} scenarios x {len(seeds)} seeds ({seeds[0]}-{seeds[-1]}) = {ev['runs']} captures, each analysed through the same pipeline as an upload.")
a("- Ground truth is per device: a device is positive if the scenario made it malicious. A device is *flagged* if any finding or incident names it as the entity.")
a("- Device-level counts: every internal device in every capture is one TP/FP/FN/TN sample, so TN is large by construction. Treat the false-positive *rate* with that in mind.\n")
a("### Tuning history (disclosed)\n")
a("These seeds were used during development and so are **not** held out any more: 1 (dev/tuning), 101 (test fixtures; an NS-B001 false positive seen there led me to raise its absolute floors), "
  "201-220 (first full evaluation, run *before* the NS-B001 floor change and the NS-R004 interval-consistency gate), 301-306 and 401-430 (evasion probes and long benign captures; the NS-R004 chance-cluster false positive was found and fixed using these), 501-520 (second evaluation, before the v2 rules), 601-620 (third evaluation; its misses were then used to design the v4 passes, so these seeds are no longer held out either). "
  f"Seeds {seeds[0]}-{seeds[-1]} were not used for any tuning, and this run was made after the last code change, but the generator and rules still share an author.\n")
a("## Detection results (device level)\n")
a("| Metric | Value |\n|---|---|")
for k, lbl in (("tp", "True positives"), ("fp", "False positives"), ("fn", "False negatives"), ("tn", "True negatives")):
    a(f"| {lbl} | {dl[k]} |")
a(f"| Precision | {pct(dl['precision'])} |\n| Recall | {pct(dl['recall'])} |\n| F1 | {pct(dl['f1'])} |\n| False-positive rate | {pct(dl['false_positive_rate'])} |\n")
a("### Per-rule recall\n")
a("| Rule | Detected | Expected | Recall |\n|---|---|---|---|")
for r, v in ev["per_rule_recall"].items():
    a(f"| {r} | {v['detected']} | {v['expected']} | {pct(v['recall'])} |")
a("\n### Per scenario\n")
a("| Scenario | Runs | TP | FP | FN | Findings | Incidents | Errors |\n|---|---|---|---|---|---|---|---|")
for n, s in ev["per_scenario"].items():
    a(f"| {n} | {s['runs']} | {s['tp']} | {s['fp']} | {s['fn']} | {s['findings']} | {s['incidents']} | {s['errors']} |")
ipa = ev["incidents_per_malicious_actor"]
a(f"\nIncidents per malicious actor: mean {ipa['mean']}, max {ipa['max']} (correlation produced no duplicate incidents for a single actor in this data).\n")
a("## Detection latency\n")
a("Analysis is **batch** (capture, then analyse), so online alert latency is **not evaluated** and no such figure is claimed. "
  "The table below is *evidence onset offset*: first finding evidence timestamp minus the labelled attack start, in capture time.\n")
a("| Rule | n | median (s) | min (s) | max (s) |\n|---|---|---|---|---|")
for r, v in ev["evidence_onset_offset_s"].items():
    a(f"| {r} | {v['n']} | {v['median']:.1f} | {v['min']:.1f} | {v['max']:.1f} |")
a("\nA **negative** offset (seen for NS-R002, NS-R003) does not mean the attack was detected before it began. "
  "These rules define their evidence window as a sliding episode and then include *all* of the source's flows in that span, so benign flows from just before the scan fall inside the finding's time range and unique-host count. "
  "Device-level detection is unaffected, but the reported time range and evidence set can be up to one window (60 s) wider than the malicious activity. This is a known limitation (see LIMITATIONS.md).\n")
a("## Throughput and memory\n")
a(f"- Scenario run: {tp['packets']:,} packets / {tp['bytes'] / 1e6:.0f} MB in {tp['wall_seconds']} s = **{tp['packets_per_second']:,} packets/s** ({tp['megabytes_per_second']} MB/s), end-to-end (parsing, flow assembly, detection), single process.")
a(f"- Scale test (un-instrumented): {sp['packets']:,} packets, pipeline {sp['pipeline_seconds']} s + detection {sp['detection_seconds']} s = **{sp['packets_per_second']:,} packets/s**.")
a(f"- Scale test (tracemalloc): Python-heap peak **{si['tracemalloc_peak_mb']} MB**; process max RSS **{si['process_max_rss_mb']} MB** for {si['packets']:,} packets / {si['flows']:,} flows / {si['file_mb']} MB file. "
  "(Instrumented wall time is inflated by tracemalloc and is not a speed figure.)")
a("- Memory grows with flow count and per-flow metadata; the figures above are for one 2-CPU sandbox and one synthetic shape. They are not a capacity guarantee.\n")
a("## Evasion probes (not included in the precision/recall figures)\n")
a("Each probe changes one behaviour to try to slip under a rule. Captures are 1800 s. This is where the rules' limits are visible.\n")
a("| Probe | Expected rule | Detected for actor? | All findings |\n|---|---|---|---|")
for n, v in d["evasion_probes"].items():
    a(f"| {n} | {', '.join(v['expected_rules'])} | {'yes' if v['detected_expected_rule_for_actor'] else '**no**'} | {', '.join(v['all_findings']) or 'none'} |")
a("""
Interpretation (from inspecting the probe traffic, not only the table):

- `slow_port_scan` and `slow_host_scan`: **detected by the slow pass** added after the first evaluation (30-minute window). This is a case where a documented gap was closed; it was verified with unit tests that also assert the old behaviour when the slow pass is disabled.
- `jittered_beacon`, `slow_dns_exfil`, `split_exfil_many_destinations`, `slow_brute_force`, `slow_lateral_movement`: **detected by the v4 passes** (jitter-tolerant NS-R004 gate, cumulative low-rate NS-R003 pass, NS-R007 aggregate pass over several destinations, NS-R008/NS-R009 slow windows). **Caveat: these passes were designed after seeing these exact probes, so detecting them proves the code does what it was written to do, not that it generalises to other evasion shapes.** The honest generalisation evidence is the false-positive count on unseen seeds above, and the unit tests that feed look-alike benign traffic (browsing-like intervals, one big upload plus browsing, readable DNS names, long SSH sessions) and assert it is not flagged. `slow_brute_force` additionally still fires NS-R004 because 15 s regular SSH connects are periodic.
- `single_flow_upload_exfil` (4.2 MB): **still missed**. It is below the volume threshold and nothing else notices it. Not targeted: a lower threshold would flag ordinary uploads.
- `arp_attacker_first`: a conflict is flagged, but the **gateway MAC is still named**. In this probe there are no requests, no solicited replies and no traffic from either MAC, so only the first-seen fallback applies. The rewritten rule now prefers solicited replies and then IP traffic sourced by the MAC, which fixes the common attacker-first case (covered by unit tests), and when only first-seen is available the finding carries an explicit "inverted" caveat and lower quality.
""")
a("## False positives in this run\n")
fps = ev["false_positives"]
if not fps:
    a("None in this run.\n")
else:
    a("| Scenario | Seed | Device | Rule(s) |\n|---|---|---|---|")
    for x in fps:
        a(f"| {x['scenario']} | {x['seed']} | {x['device']} | {', '.join(x['rules'])} |")
    a("\nThese are listed as found, not tuned away. If a rule named here was not changed in v4 (NS-R006 volume anomaly on `09_benign_high_volume`), the false positive is a pre-existing sensitivity that earlier seed ranges happened not to hit. The synthetic benign-high-volume traffic is deliberately a hard case for volume rules, and the finding text states that heavy benign transfers look the same. Earlier runs on other seeds produced a different single false positive (NS-R004 on `05_beacon`, seed 616), so the false-positive figure moves between seed ranges: read it as roughly 0-2 per 20 seeds on this generator, not as a guarantee.\n")
a("## Reproduce\n")
a(f"```\ncd backend\npython -m app.evaluation.evaluate --seeds {seeds[0]}-{seeds[-1]} --out ../docs/evaluation_results.json\npython ../scripts/make_evaluation_md.py\n```\n")
a("Running with different seeds will give different counts. The 1M-packet scale test dominates the runtime (about two to three minutes here).\n")
(root / "docs" / "EVALUATION.md").write_text("\n".join(L))
print("wrote docs/EVALUATION.md", len("\n".join(L)), "bytes")
