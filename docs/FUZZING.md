# Fuzzing the capture readers

A malicious or corrupt capture is in the [threat model](THREAT_MODEL.md), so the readers get a harness instead of a
claim. `scripts/fuzz_pcap.py` mutates real captures and hand-built malformed files, feeds each one to
`app.processing.pcapio.read_packets`, and records what happened.

## What counts as a failure

| Outcome | Meaning | Fails the run |
| --- | --- | --- |
| crash | An exception other than the reader's own `CaptureFormatError` escaped. A bad file must be rejected, not take the process down. | yes |
| hang | One file took longer than the budget (default 5 s). A file must not be able to stall a queue worker. | yes |
| accepted | The reader returned packets. Not automatically wrong: a mutation inside a payload is still valid traffic. | no, counted |
| rejected | The reader raised `CaptureFormatError`. The expected outcome for a broken header. | no, counted |

## The corpus

Twelve seeds: four real captures from `data/samples`, and eight hand-built files - header only, one valid packet, an
absurd packet length with no payload, absurd timestamps, a truncated packet, a pcapng block header with nonsense
lengths, an empty file, and plain text.

Mutations are seeded: bit flips, truncation, extension, splicing random bytes, and rewriting the 24-byte global header
with hostile values (wrong magic, byte-swapped magic, pcapng magic, nonsense versions and snap length).

## Result, measured

```bash
cd backend && python3 ../scripts/fuzz_pcap.py --iterations 5000 --seed 20261228 --json-out ../docs/fuzz-results.json
```

| | |
| --- | --- |
| Iterations | 5000 |
| Seed | 20261228 (reproducible: same seed, same corpus, same result) |
| Accepted | 2858 |
| Rejected with `CaptureFormatError` | 2142 |
| Crashes | **0** |
| Hangs over 5 s | **0** |
| Slowest single file | 0.016 s |
| Wall time | 7.93 s |

Raw output: [fuzz-results.json](fuzz-results.json).

## What this does not prove

* **No coverage guidance.** Mutation fuzzing against a fixed corpus, not coverage-guided fuzzing (Atheris, libFuzzer).
  It explores near the seeds, not the whole input space.
* **One reader.** It exercises `pcapio.read_packets`, the entry point for uploaded captures. The protocol dissectors
  downstream (TCP, DNS, TLS, SMB) are fed by that reader but are not fuzzed directly here.
* **No memory-safety story.** Python will not segfault on a malformed buffer; the risk addressed is an unhandled
  exception, a pathological loop, or a crash in a C extension.
* **Not in CI yet.** It is a script plus a short campaign in `tests/test_fuzz_pcap.py`, not a scheduled job. A longer
  nightly campaign belongs in CI; that is a gap, stated rather than implied.

## Running a longer campaign

```bash
cd backend
python3 ../scripts/fuzz_pcap.py --iterations 50000 --seed 1 --json-out /tmp/fuzz-long.json
```

The harness exits non-zero on any crash or hang, so it can gate a release.
