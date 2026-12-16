# Evaluating on real, labelled traffic

**Status: no real dataset was available when this was built, so NetShield has no published result on real traffic.** The numbers in
[EVALUATION.md](EVALUATION.md) come from synthetic captures written by the same author as the rules and are optimistic. This page gives you the
tool and the procedure to get a real number. Do that before claiming anything about accuracy.

## Tool

```bash
cd backend
python -m app.evaluation.labeled --pcap day.pcap --labels labels.csv --format cic --tz-offset-hours -3 --out result.json
```

| Option | Meaning |
|---|---|
| `--format generic` | CSV with columns `ip,start,end,label` (epoch seconds or ISO 8601). Rows labelled BENIGN are ignored. |
| `--format cic` | CIC-IDS2017-style CSV (`Source IP`, `Timestamp`, `Label`, optional `Flow Duration` in microseconds). Leading spaces in headers are fine. |
| `--tz-offset-hours` | Local time minus UTC for label timestamps without a timezone. Get this from the dataset's documentation; a wrong value makes every attack look "outside the capture window", which the report prints. |
| `--slack-seconds` | How far a finding may sit from a labelled interval and still count (default 120). |

## What it reports

- **Attack recall**, per label: an attack (label + actor IP + merged time interval) counts as detected when a finding involves that IP and overlaps the interval.
- **Unexplained findings**: findings matching no labelled attack. These are *not* automatically false positives, because public datasets are often incompletely labelled. Review each one by hand.
- Attacks outside the capture window (usually a time-zone or file-pairing mistake).

## Suggested procedure

1. Get a dataset with PCAPs **and** per-flow labels (for example CIC-IDS2017, which has one PCAP per day plus label CSVs; check its licence and terms). MAWI traces are unlabelled and useful only for measuring how many findings a normal backbone produces.
2. Run the tool per day. Keep each result JSON.
3. Do not tune thresholds on the same days you report. Split days: tune on some, report on the rest, and say which is which.
4. Expect misses: the rules are network-layer indicators. Web attacks, infiltration and malware payloads are mostly out of reach, and the CIC attacker address is often a NAT address.
5. Report the unexplained findings you reviewed and how you classified them.

## What was tested

`tests/test_labeled_eval.py` checks the plumbing only (formats, time-zone offset, interval merging, misses counted as misses), using labels derived from the synthetic generator. That is not evidence of real-world accuracy.
