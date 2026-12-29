# Measured performance

Every number on this page was measured on the machine below with the command below. They are not targets, and they are
not a claim about any other hardware. The raw JSON is in [load-results.json](load-results.json), written by the run.

## Machine

| | |
| --- | --- |
| Platform | Linux-7.3.4-x86_64-with-glibc2.35 |
| Processor | x86_64 |
| CPUs available | 1 |
| Python | 3.10.12 |
| SQLite | 3.37.2 |
| Network | none involved: client and server on 127.0.0.1 |
| Server | uvicorn, one process, in-process on 127.0.0.1, auth off, temporary SQLite database |

One CPU is the important caveat. Everything below is a single-core figure, with the API process and the queue worker
sharing that core.

## The command

```bash
cd backend
python3 ../scripts/load_test.py --read-requests 600 --concurrency 16 --rate-limit 100000 \
    --analysis-jobs 10 --large-multiplier 20 --json-out ../docs/load-results.json
```

`--rate-limit` raises the read and write limits for the measurement. With the product defaults the run stops early with
429s, which is itself a finding - see the last section.

## API reads under concurrency

600 requests per endpoint over 16 threads after one warm request.

| Endpoint | Requests | Mean | p50 | p95 | p99 | Throughput |
| --- | --- | --- | --- | --- | --- | --- |
| `GET /api/v1/findings?page_size=50` | 600 | 14.3 ms | 14.0 ms | 17.4 ms | 28.8 ms | 1099.0 req/s |
| `GET /api/v1/incidents?page_size=50` | 600 | 10.5 ms | 10.4 ms | 12.3 ms | 17.0 ms | 1497.5 req/s |

The data behind these reads is one analysed capture with 12 findings and 4 incidents. A page over hundreds of incidents
will be slower: this measures the query path, not a large database.

## Analysis pipeline

Ten uploads of `02_port_scan.pcap` (1,624,966 bytes) through the queue with one worker, each waited to
completion:

| | |
| --- | --- |
| Jobs | 10 |
| Wall time | 4.07 s |
| Jobs per minute | 147.5 |
| Mean job time | 0.21 s |
| p95 job time | 0.482 s |

## One large capture

| | |
| --- | --- |
| Capture | `large_mixed_x20.pcap` (63,724,984 bytes, built by repeating the mixed scenario 20 times) |
| Packets processed | 252,140 |
| Status | completed |
| Analysis time | 5.04 s |
| Rate | 50,028 packets/s |

That is about 12.1 MB/s of capture parsing and detection on one
core, with the API process still serving requests.

## What this does not measure

* **Saturation.** The client is one Python process on the same core, so it competes with the server. A proper saturation
  test needs a separate load generator.
* **Concurrent uploads.** Uploads are sequential here; parallel uploads contend on the same SQLite write lock.
* **Multiple workers.** The analysis figures are with one queue worker. `NETSHIELD_WORKER_COUNT` raises it, but on one
  core the gain is bounded by CPU, not by the queue.
* **Large databases.** Latency grows with table size; these tables are small.

## A finding from the run: the rate limiter is the first ceiling

With the product defaults (`NETSHIELD_RATE_LIMIT_READ=600` per caller per minute) the same command at 16 threads stops
with `429 Too Many Requests` partway through the read scenario. That is the limiter doing its job, and it means the
default configuration is the first limit a client meets, well before the machine is busy. An operator who needs more
read throughput per client raises `NETSHIELD_RATE_LIMIT_READ`; the numbers above are with it raised to 100000 so the
underlying capacity is visible rather than hidden behind the limiter.

## Rolling analysis of a live capture is now incremental

A live capture is snapshotted and re-analysed every 30 seconds while it runs. Until this change every snapshot was
parsed from byte 0, so a two-hour capture was re-read 240 times: cost grew with the square of the capture's length.
Each capture now keeps one analysis stream in memory (context, flow table, reader position), and a pass parses only the
bytes added since the previous one. Cost per pass is proportional to the growth, not to the file.

What that costs and what it does not:

* **Memory, not disk.** The stream holds the flows, DNS/TLS/ARP events and buckets for the whole capture, which the
  previous full re-read also did, but now it holds them between passes. For a capture large enough to matter, the
  bounded-memory question is #155's, and it is not solved here.
* **The resume point is a record boundary.** A record half-written when the snapshot was taken is parsed by the next
  pass, exactly once: the offset is the end of the last complete record, never EOF.
* **A file that shrank is refused.** Truncated or replaced captures raise `CaptureFormatError` naming the offset; they
  are never silently re-read from zero.
* **PCAPNG is not resumed.** Its blocks refer to an interface table earlier in the file, so a PCAPNG capture is read
  in full each pass. The rolling summary records `incremental: false` for those, and the format the live helper writes
  is classic PCAP.
* **Open flows are reported, not closed, between passes.** A flow that spans two passes stays one flow, so the stored
  result matches a full parse of the same file (tested as an equality, not an approximation).
* **The offset is stored with the rows it describes.** `capture_sessions.analysed_offset` is written inside the same
  transaction as the flows and findings, and the in-memory stream only advances after that commit. A pass whose
  persistence fails leaves the offset where it was, so the next pass re-parses those bytes instead of skipping them.

## Flow retention is bounded, and the bound is reported

Every finished flow used to be kept in memory until the analysis ended, so memory grew with the number of connections in
a capture: an hour of busy traffic could hold millions of flow objects, and nothing said so. Retention is now bounded by
`NETSHIELD_MAX_RETAINED_FLOWS` (default 200000).

The policy, stated exactly: when the retained list reaches the bound, the oldest tenth by `last_seen` is folded into a
per-source aggregate (flow count, packets, bytes, first and last timestamp, top sources capped at 2000) and released. So
a long capture keeps its recent activity in full detail, and what is lost is per-flow detail at the start of it.

Nothing is dropped silently:

* the capture's `stats.flow_retention` carries the limit, how many flows were folded away, their packet and byte totals,
  the time range they covered, the busiest sources among them, and a one-line policy statement. The field is absent when
  nothing was dropped, so a complete result never carries it;
* every finding from a bounded run carries `evidence.not_checked` naming the bound, the count and the cutoff timestamp,
  the same mechanism rules use when a source cannot answer part of their question;
* the packet and byte totals are unaffected: retention bounds per-flow detail, not traffic counting. A test asserts the
  packet count of a bounded run equals an unbounded one on the same file.

What this does not do: it does not make a capture of any size analysable in fixed memory. The analysis context still
holds devices, traffic buckets and per-device windows, which grow with the number of hosts and the capture's duration;
only flow retention is bounded here. A capture whose device count is itself large is #123's territory and is not solved
by this change - the honest statement is that flow memory is bounded and the rest is not.

Who may change the bound: it is an environment value read at startup (`NETSHIELD_MAX_RETAINED_FLOWS`), so it needs root
on the host and a restart, and it is not a stored setting, so changing it does not appear in the audit log. The
retention counters on a capture are written inside the analysis transaction and cannot be set by a request.

## Index review: what the query planner said, and what changed

These are **query-plan measurements, not latency benchmarks**. Wall-clock numbers from one sandbox with a warm page
cache would say more about the machine than about the schema, so the evidence recorded here is the plan SQLite chooses,
which is deterministic for a given schema and query. Seed: 60000 rows in `audit_logs` (append-only, and the table that
grows without bound in a real install) and 2000 rows in `incidents`, which is the shape a long-running instance reaches.
`backend/tests/test_query_plans.py` re-runs the same plans at a smaller seed and fails if any of them stops using its
index, so a dropped index cannot pass unnoticed.

| Query | Before | After | Index |
|---|---|---|---|
| Audit list, newest first (`WHERE ts >= ? ORDER BY ts DESC, id DESC LIMIT 50`) | `SCAN audit_logs` + `USE TEMP B-TREE FOR ORDER BY` | `SEARCH audit_logs USING INDEX ix_audit_ts (ts>?)` | `ix_audit_ts(ts, id)` |
| Audit count for the same filter | `SCAN audit_logs` | `SEARCH audit_logs USING COVERING INDEX ix_audit_ts (ts>?)` | same index, covering |
| Incident timeline (`WHERE action='incident.update' AND target=? ORDER BY id`) | `SCAN audit_logs` | `SEARCH audit_logs USING INDEX ix_audit_action_target (action=? AND target=?)` | `ix_audit_action_target(action, target)` |
| Audit grouped by action | `SCAN audit_logs` + temp B-tree for GROUP BY + temp B-tree for ORDER BY | index scan, GROUP BY B-tree gone (the ORDER BY on the aggregate count still sorts) | `ix_audit_action_target` |
| Cases list (`ORDER BY risk_score DESC, id DESC LIMIT 200`) | `SCAN incidents` + `USE TEMP B-TREE FOR ORDER BY` | `SCAN incidents USING INDEX ix_incident_risk` | `ix_incident_risk(risk_score DESC, id DESC)` |

The three indexes come from migration 30 and are also in the baseline schema, so a fresh install and an upgraded one end
up identical. What was deliberately **not** added: an index on `findings(severity)` for the metrics endpoint's
`GROUP BY severity` (the table is small relative to the write cost of another index, and the endpoint runs once per
scrape), and anything on `traffic_buckets`, which is already covered by its primary key `(capture_id, bucket_ts)`.

Costs accepted: three more indexes on tables that are written on every analysis and every audited action. `audit_logs`
is append-only, so the write cost is one B-tree insert per row; the reads it serves are the audit screen, the incident
timeline and the per-action summary, all of which now avoid a full scan of a table that never stops growing.

## Per-rule timing, and what it does not mean

Every analysis now records how long each detection rule took on that capture, in `stats.rule_ms` (slowest first), and
flags any rule that exceeded its budget in `stats.rule_budget_exceeded` with the measured milliseconds and the budget it
broke. The default budget is `NETSHIELD_RULE_BUDGET_MS` (2000 ms) and a rule's config may set its own `budget_ms`.

What the number is: a wall-clock measurement of one rule, on one capture, on one host, with no warm-up, taken while the
rest of the analysis holds memory. What it is not: a benchmark, a comparison between machines, or proof that a rule is
"slow". A rule at 40 ms next to a rule at 4 ms is not a problem. A rule at 4000 ms when everything else is under 50 is
the thing this exists to surface - usually an analyst-written rule in the Detection Studio walking every flow for every
packet.

A rule that did not run carries no time at all: disabled rules and rules that raised are absent from `rule_ms` rather than
recorded as 0 ms, because a 0 would read as "ran instantly" and hide the difference between cheap and skipped. The same
applies to a rule skipped because the source does not carry the data it needs.

