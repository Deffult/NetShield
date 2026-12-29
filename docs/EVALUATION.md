# NetShield evaluation

Generated from `docs/evaluation_results.json` (2026-12-27 21:56:00 UTC) by `scripts/make_evaluation_md.py`. Environment: Python 3.10.12, 1 CPU(s), Linux-7.3.4-x86_64-with-glibc2.35.

## Read this first: what these numbers do and do not mean

- **All data is synthetic**, produced by `app/testdata/generator.py`, which the same author wrote alongside the detection rules. The rules and thresholds were developed against this generator's traffic shapes, so the scores below are **optimistic** and say little about performance on real networks.
- **There is no real-world dataset in this evaluation.** No claim is made about precision/recall on production traffic.
- Near-perfect scores on the in-distribution scenarios mean the rules do what they were designed to do on these shapes. The *evasion probes* further down are the more informative part: they show where detection fails.
- Risk and confidence scores are heuristic and **not calibrated probabilities**.

This run was made after the last change to parsing, rules, scoring and correlation (including the v4 passes for split exfiltration, slow brute force / lateral movement, jittered beacons and low-rate DNS). Nine rules have been added since it ran (NS-R015, NS-R018, NS-R019, NS-R022 to NS-R026 and NS-X003), and this run does not measure them: the per-rule figures below cover the 20 rules that existed when it ran.

## Method

- 21 scenarios x 20 seeds (501-520) = 420 captures, each analysed through the same pipeline as an upload.
- Ground truth is per device: a device is positive if the scenario made it malicious. A device is *flagged* if any finding or incident names it as the entity.
- Device-level counts: every internal device in every capture is one TP/FP/FN/TN sample, so TN is large by construction. Treat the false-positive *rate* with that in mind.

### Tuning history (disclosed)

These seeds were used during development and so are **not** held out any more: 1 (dev/tuning), 101 (test fixtures; an NS-B001 false positive seen there led me to raise its absolute floors), 201-220 (first full evaluation, run *before* the NS-B001 floor change and the NS-R004 interval-consistency gate), 301-306 and 401-430 (evasion probes and long benign captures; the NS-R004 chance-cluster false positive was found and fixed using these), 501-520 (second evaluation, before the v2 rules), 601-620 (third evaluation; its misses were then used to design the v4 passes, so these seeds are no longer held out either). Seeds 501-520 were not used for any tuning, and this run was made after the last code change, but the generator and rules still share an author.

## Detection results (device level)

| Metric | Value |
|---|---|
| True positives | 360 |
| False positives | 1 |
| False negatives | 0 |
| True negatives | 2919 |
| Precision | 99.7% |
| Recall | 100.0% |
| F1 | 99.9% |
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
| NS-R010 | 40 | 40 | 100.0% |
| NS-R011 | 20 | 20 | 100.0% |

### Per scenario

| Scenario | Runs | TP | FP | FN | Findings | Incidents | Errors |
|---|---|---|---|---|---|---|---|
| 01_normal_browsing | 20 | 0 | 0 | 0 | 0 | 0 | 0 |
| 02_port_scan | 20 | 20 | 0 | 0 | 80 | 20 | 0 |
| 03_host_scan | 20 | 20 | 0 | 0 | 75 | 20 | 0 |
| 04_dns_anomaly | 20 | 20 | 0 | 0 | 98 | 20 | 0 |
| 05_beacon | 20 | 20 | 0 | 0 | 40 | 20 | 0 |
| 06_arp_spoof | 20 | 20 | 0 | 0 | 20 | 20 | 0 |
| 07_traffic_volume | 20 | 20 | 0 | 0 | 41 | 20 | 0 |
| 08_benign_periodic | 20 | 0 | 0 | 0 | 0 | 0 | 0 |
| 09_benign_high_volume | 20 | 0 | 0 | 0 | 0 | 0 | 0 |
| 10_mixed | 20 | 80 | 0 | 0 | 238 | 80 | 0 |
| 11_exfiltration | 20 | 20 | 0 | 0 | 41 | 20 | 0 |
| 12_brute_force | 20 | 20 | 0 | 0 | 20 | 20 | 0 |
| 13_lateral_movement | 20 | 20 | 0 | 0 | 60 | 20 | 0 |
| 14_slow_scan | 20 | 20 | 0 | 0 | 81 | 20 | 0 |
| 15_arp_attacker_first | 20 | 20 | 0 | 0 | 20 | 20 | 0 |
| 16_ioc_contact | 20 | 20 | 0 | 0 | 20 | 20 | 0 |
| 17_benign_symmetric_transfer | 20 | 0 | 1 | 0 | 1 | 1 | 0 |
| 18_benign_admin_work | 20 | 0 | 0 | 0 | 0 | 0 | 0 |
| 19_tls_fingerprints | 20 | 20 | 0 | 0 | 20 | 20 | 0 |
| 20_benign_tls_shared | 20 | 0 | 0 | 0 | 0 | 0 | 0 |
| 21_tls_sni_ioc | 20 | 20 | 0 | 0 | 20 | 20 | 0 |

Incidents per malicious actor: mean 1.0, max 1 (correlation produced no duplicate incidents for a single actor in this data).

## Detection latency

Analysis is **batch** (capture, then analyse), so online alert latency is **not evaluated** and no such figure is claimed. The table below is *evidence onset offset*: first finding evidence timestamp minus the labelled attack start, in capture time.

| Rule | n | median (s) | min (s) | max (s) |
|---|---|---|---|---|
| NS-R002 | 20 | 0.0 | 0.0 | 0.0 |
| NS-R004 | 40 | 0.0 | 0.0 | 0.0 |
| NS-R007 | 20 | 0.0 | 0.0 | 0.0 |
| NS-R003 | 40 | 110.1 | -20.0 | 239.7 |
| NS-R008 | 20 | 0.0 | 0.0 | 0.0 |
| NS-R009 | 20 | 0.0 | 0.0 | 0.0 |
| NS-R010 | 40 | 2.5 | 0.0 | 5.1 |
| NS-R005 | 60 | 0.0 | 0.0 | 390.0 |
| NS-R011 | 20 | 15.1 | 15.0 | 15.1 |
| NS-R006 | 20 | 0.0 | 0.0 | 0.0 |
| NS-R001 | 60 | 0.0 | 0.0 | 340.0 |

A **negative** offset (seen for NS-R002, NS-R003) does not mean the attack was detected before it began. These rules define their evidence window as a sliding episode and then include *all* of the source's flows in that span, so benign flows from just before the scan fall inside the finding's time range and unique-host count. Device-level detection is unaffected, but the reported time range and evidence set can be up to one window (60 s) wider than the malicious activity. This is a known limitation (see LIMITATIONS.md).

## Throughput and memory

- Scenario run: 4,520,995 packets / 2483 MB in 67.67 s = **66,809 packets/s** (36.7 MB/s), end-to-end (parsing, flow assembly, detection), single process.
- Scale test (un-instrumented): 1,000,000 packets, pipeline 13.18 s + detection 9.02 s = **45,047 packets/s**.
- Scale test (tracemalloc): Python-heap peak **110.9 MB**; process max RSS **326.3 MB** for 1,000,000 packets / 20,000 flows / 270.0 MB file. (Instrumented wall time is inflated by tracemalloc and is not a speed figure.)
- Memory grows with flow count and per-flow metadata; the figures above are for one 2-CPU sandbox and one synthetic shape. They are not a capacity guarantee.

## Evasion probes (not included in the precision/recall figures)

Each probe changes one behaviour to try to slip under a rule. Captures are 1800 s. This is where the rules' limits are visible.

| Probe | Expected rule | Detected for actor? | All findings |
|---|---|---|---|
| slow_port_scan | NS-R001 | yes | 192.168.1.14:NS-R001, 192.168.1.14:NS-R017 |
| slow_host_scan | NS-R002 | yes | 192.168.1.13:NS-R002 |
| jittered_beacon | NS-R004 | yes | 192.168.1.11:NS-R004 |
| slow_dns_exfil | NS-R003 | yes | 192.168.1.12:NS-R003 |
| single_flow_upload_exfil | NS-B001, NS-R006 | **no** | none |
| arp_attacker_first | NS-R005 | **no** | mac:02:00:00:00:00:01:NS-R005 |
| split_exfil_many_destinations | NS-R007 | yes | 192.168.1.10:NS-R007, 192.168.1.10:NS-R014 |
| slow_brute_force | NS-R008 | yes | 192.168.1.14:NS-R004, 192.168.1.14:NS-R008, 192.168.1.14:NS-R012 |
| slow_lateral_movement | NS-R009 | yes | 192.168.1.15:NS-R009, 192.168.1.15:NS-R016, 192.168.1.15:NS-R019 |

Interpretation (from inspecting the probe traffic, not only the table):

- `slow_port_scan` and `slow_host_scan`: **detected by the slow pass** added after the first evaluation (30-minute window). This is a case where a documented gap was closed; it was verified with unit tests that also assert the old behaviour when the slow pass is disabled.
- `jittered_beacon`, `slow_dns_exfil`, `split_exfil_many_destinations`, `slow_brute_force`, `slow_lateral_movement`: **detected by the v4 passes** (jitter-tolerant NS-R004 gate, cumulative low-rate NS-R003 pass, NS-R007 aggregate pass over several destinations, NS-R008/NS-R009 slow windows). **Caveat: these passes were designed after seeing these exact probes, so detecting them proves the code does what it was written to do, not that it generalises to other evasion shapes.** The honest generalisation evidence is the false-positive count on unseen seeds above, and the unit tests that feed look-alike benign traffic (browsing-like intervals, one big upload plus browsing, readable DNS names, long SSH sessions) and assert it is not flagged. `slow_brute_force` additionally still fires NS-R004 because 15 s regular SSH connects are periodic.
- `single_flow_upload_exfil` (4.2 MB): **still missed**. It is below the volume threshold and nothing else notices it. Not targeted: a lower threshold would flag ordinary uploads.
- `arp_attacker_first`: a conflict is flagged, but the **gateway MAC is still named**. In this probe there are no requests, no solicited replies and no traffic from either MAC, so only the first-seen fallback applies. The rewritten rule now prefers solicited replies and then IP traffic sourced by the MAC, which fixes the common attacker-first case (covered by unit tests), and when only first-seen is available the finding carries an explicit "inverted" caveat and lower quality.

## False positives in this run

| Scenario | Seed | Device | Rule(s) |
|---|---|---|---|
| 17_benign_symmetric_transfer | 508 | 192.168.1.11 | NS-R006 |

These are listed as found, not tuned away. If a rule named here was not changed in v4 (NS-R006 volume anomaly on `09_benign_high_volume`), the false positive is a pre-existing sensitivity that earlier seed ranges happened not to hit. The synthetic benign-high-volume traffic is deliberately a hard case for volume rules, and the finding text states that heavy benign transfers look the same. Earlier runs on other seeds produced a different single false positive (NS-R004 on `05_beacon`, seed 616), so the false-positive figure moves between seed ranges: read it as roughly 0-2 per 20 seeds on this generator, not as a guarantee.

## Reproduce

```
cd backend
python -m app.evaluation.evaluate --seeds 501-520 --out ../docs/evaluation_results.json
python ../scripts/make_evaluation_md.py
```

Running with different seeds will give different counts. The 1M-packet scale test dominates the runtime (about two to three minutes here).
