# NetShield evaluation

Generated from `docs/evaluation_results.json` (2026-12-13 15:34:51 UTC) by `scripts/make_evaluation_md.py`. Environment: Python 3.13.18, 2 CPU(s), Linux-6.18.44-fc-v1607-x86_64-with-glibc2.39.

## Read this first: what these numbers do and do not mean

- **All data is synthetic**, produced by `app/testdata/generator.py`, which the same author wrote alongside the detection rules. The rules and thresholds were developed against this generator's traffic shapes, so the scores below are **optimistic** and say little about performance on real networks.
- **There is no real-world dataset in this evaluation.** No claim is made about precision/recall on production traffic.
- Near-perfect scores on the in-distribution scenarios mean the rules do what they were designed to do on these shapes. The *evasion probes* further down are the more informative part: they show where detection fails.
- Risk and confidence scores are heuristic and **not calibrated probabilities**.

This run was made after the last change to parsing, rules, scoring and correlation (rules NS-R007 to NS-R010, slow-scan passes and the ARP ownership rewrite). Later changes only touched documentation, the SIEM export and the UI.

## Method

- 18 scenarios x 20 seeds (601-620) = 360 captures, each analysed through the same pipeline as an upload.
- Ground truth is per device: a device is positive if the scenario made it malicious. A device is *flagged* if any finding or incident names it as the entity.
- Device-level counts: every internal device in every capture is one TP/FP/FN/TN sample, so TN is large by construction. Treat the false-positive *rate* with that in mind.

### Tuning history (disclosed)

These seeds were used during development and so are **not** held out any more: 1 (dev/tuning), 101 (test fixtures; an NS-B001 false positive seen there led me to raise its absolute floors), 201-220 (first full evaluation, run *before* the NS-B001 floor change and the NS-R004 interval-consistency gate), 301-306 and 401-430 (evasion probes and long benign captures; the NS-R004 chance-cluster false positive was found and fixed using these), 501-520 (second evaluation, before the v2 rules). Seeds 601-620 were not used for any tuning, and this run was made after the last code change, but the generator and rules still share an author.

## Detection results (device level)

| Metric | Value |
|---|---|
| True positives | 320 |
| False positives | 1 |
| False negatives | 0 |
| True negatives | 2539 |
| Precision | 99.7% |
| Recall | 100.0% |
| F1 | 99.8% |
| False-positive rate | 0.0% |

### Per-rule recall

| Rule | Detected | Expected | Recall |
|---|---|---|---|
| NS-R001 | 60 | 60 | 100.0% |
| NS-R002 | 20 | 20 | 100.0% |
| NS-R003 | 40 | 40 | 100.0% |
| NS-R004 | 40 | 40 | 100.0% |
| NS-R005 | 60 | 60 | 100.0% |
| NS-R006 | 20 | 20 | 100.0% |
| NS-R007 | 20 | 20 | 100.0% |
| NS-R008 | 20 | 20 | 100.0% |
| NS-R009 | 20 | 20 | 100.0% |
| NS-R010 | 20 | 20 | 100.0% |

### Per scenario

| Scenario | Runs | TP | FP | FN | Findings | Incidents | Errors |
|---|---|---|---|---|---|---|---|
| 01_normal_browsing | 20 | 0 | 0 | 0 | 0 | 0 | 0 |
| 02_port_scan | 20 | 20 | 0 | 0 | 60 | 20 | 0 |
| 03_host_scan | 20 | 20 | 0 | 0 | 60 | 20 | 0 |
| 04_dns_anomaly | 20 | 20 | 0 | 0 | 60 | 20 | 0 |
| 05_beacon | 20 | 20 | 1 | 0 | 21 | 21 | 0 |
| 06_arp_spoof | 20 | 20 | 0 | 0 | 20 | 20 | 0 |
| 07_traffic_volume | 20 | 20 | 0 | 0 | 40 | 20 | 0 |
| 08_benign_periodic | 20 | 0 | 0 | 0 | 0 | 0 | 0 |
| 09_benign_high_volume | 20 | 0 | 0 | 0 | 0 | 0 | 0 |
| 10_mixed | 20 | 80 | 0 | 0 | 161 | 80 | 0 |
| 11_exfiltration | 20 | 20 | 0 | 0 | 20 | 20 | 0 |
| 12_brute_force | 20 | 20 | 0 | 0 | 20 | 20 | 0 |
| 13_lateral_movement | 20 | 20 | 0 | 0 | 20 | 20 | 0 |
| 14_slow_scan | 20 | 20 | 0 | 0 | 20 | 20 | 0 |
| 15_arp_attacker_first | 20 | 20 | 0 | 0 | 20 | 20 | 0 |
| 16_ioc_contact | 20 | 20 | 0 | 0 | 20 | 20 | 0 |
| 17_benign_symmetric_transfer | 20 | 0 | 0 | 0 | 0 | 0 | 0 |
| 18_benign_admin_work | 20 | 0 | 0 | 0 | 0 | 0 | 0 |

Incidents per malicious actor: mean 1.0, max 1 (correlation produced no duplicate incidents for a single actor in this data).

## Detection latency

Analysis is **batch** (capture, then analyse), so online alert latency is **not evaluated** and no such figure is claimed. The table below is *evidence onset offset*: first finding evidence timestamp minus the labelled attack start, in capture time.

| Rule | n | median (s) | min (s) | max (s) |
|---|---|---|---|---|
| NS-R001 | 60 | 0.0 | 0.0 | 340.0 |
| NS-R002 | 20 | 0.0 | 0.0 | 0.0 |
| NS-R003 | 40 | 107.6 | -19.9 | 240.0 |
| NS-R004 | 40 | 0.0 | 0.0 | 0.0 |
| NS-R005 | 60 | 0.0 | 0.0 | 390.0 |
| NS-R006 | 20 | 0.0 | 0.0 | 0.0 |
| NS-R007 | 20 | 0.0 | 0.0 | 0.0 |
| NS-R008 | 20 | 0.0 | 0.0 | 0.0 |
| NS-R009 | 20 | 0.0 | 0.0 | 0.0 |
| NS-R010 | 20 | 0.0 | 0.0 | 0.0 |

A **negative** offset (seen for NS-R002, NS-R003) does not mean the attack was detected before it began. These rules define their evidence window as a sliding episode and then include *all* of the source's flows in that span, so benign flows from just before the scan fall inside the finding's time range and unique-host count. Device-level detection is unaffected, but the reported time range and evidence set can be up to one window (60 s) wider than the malicious activity. This is a known limitation (see LIMITATIONS.md).

## Throughput and memory

- Scenario run: 4,171,950 packets / 2390 MB in 61.956 s = **67,338 packets/s** (38.57 MB/s), end-to-end (parsing, flow assembly, detection), single process.
- Scale test (un-instrumented): 1,000,000 packets, pipeline 13.31 s + detection 8.27 s = **46,328 packets/s**.
- Scale test (tracemalloc): Python-heap peak **103.7 MB**; process max RSS **314.8 MB** for 1,000,000 packets / 20,000 flows / 270.0 MB file. (Instrumented wall time is inflated by tracemalloc and is not a speed figure.)
- Memory grows with flow count and per-flow metadata; the figures above are for one 2-CPU sandbox and one synthetic shape. They are not a capacity guarantee.

## Evasion probes (not included in the precision/recall figures)

Each probe changes one behaviour to try to slip under a rule. Captures are 1800 s. This is where the rules' limits are visible.

| Probe | Expected rule | Detected for actor? | All findings |
|---|---|---|---|
| slow_port_scan | NS-R001 | yes | 192.168.1.14:NS-R001 |
| slow_host_scan | NS-R002 | yes | 192.168.1.13:NS-R002 |
| jittered_beacon | NS-R004 | **no** | none |
| slow_dns_exfil | NS-R003 | **no** | none |
| single_flow_upload_exfil | NS-B001, NS-R006 | **no** | none |
| arp_attacker_first | NS-R005 | **no** | mac:02:00:00:00:00:01:NS-R005 |
| split_exfil_many_destinations | NS-R007 | **no** | none |
| slow_brute_force | NS-R008 | **no** | 192.168.1.14:NS-R004 |
| slow_lateral_movement | NS-R009 | **no** | none |

Interpretation (from inspecting the probe traffic, not only the table):

- `slow_port_scan` and `slow_host_scan`: **detected by the slow pass** added after the first evaluation (30-minute window). This is a case where a documented gap was closed; it was verified with unit tests that also assert the old behaviour when the slow pass is disabled.
- `jittered_beacon`, `slow_dns_exfil`: **missed**. Regularity or rate is kept below the fixed thresholds. Low-and-slow behaviour defeats these rules by design.
- `single_flow_upload_exfil` (4.2 MB) and `split_exfil_many_destinations`: **missed**. NS-R007 needs about 20 MB to one destination, so small or split transfers evade it.
- `slow_brute_force` and `slow_lateral_movement`: **missed** by NS-R008/NS-R009. The attempt rate is below the per-window thresholds. For `slow_brute_force`, only NS-R004 (beaconing) fired, which is not the intended detection.
- `arp_attacker_first`: a conflict is flagged, but the **gateway MAC is still named**. In this probe there are no requests, no solicited replies and no traffic from either MAC, so only the first-seen fallback applies. The rewritten rule now prefers solicited replies and then IP traffic sourced by the MAC, which fixes the common attacker-first case (covered by unit tests), and when only first-seen is available the finding carries an explicit "inverted" caveat and lower quality.

## The one false positive

Scenario `05_beacon`, seed 616: a benign internal host (192.168.1.15) made 10 connections to one external HTTPS server about every 55 s (robust CV 0.143 against a 0.15 threshold; payload-size regularity and destination rarity did not fire). NS-R004 flagged it. This is the known limit of timing-only beacon detection: benign pollers look the same, and the finding text says so. I did not retune the threshold on this seed, since that would remove it from the held-out set.

## Reproduce

```
cd backend
python -m app.evaluation.evaluate --seeds 601-620 --out ../docs/evaluation_results.json
python ../scripts/make_evaluation_md.py
```

Running with different seeds will give different counts. The 1M-packet scale test dominates the runtime (about two to three minutes here).
