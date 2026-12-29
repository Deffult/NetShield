# Analysis queue

Analysis runs through a durable queue instead of a thread pool inside the request process.

## How a job moves

1. **Queued.** `POST /api/v1/analysis/{capture_id}/start` (and an upload with `auto_analyze=true`) inserts a row in
   `analysis_jobs` with `status='queued'`. The response returns immediately with the job id.
2. **Claimed.** A worker thread takes the oldest queued row inside a `BEGIN IMMEDIATE` transaction and stamps
   `worker` and `lease_until`. Two workers cannot take the same job; a second claim gets the next row, or nothing.
3. **Running.** The worker calls the pipeline and extends the lease on every progress tick (heartbeat). A long capture
   therefore keeps its job even when a second worker is idle.
4. **Finished.** The row is set to `completed`, `failed` or `cancelled` by the pipeline, and the claim is released.

## Resume after a restart

On startup `Services._recover_jobs()` runs `queue.recover()`:

* a job still `queued` is simply left queued, and the workers started at boot pick it up;
* a job left `running` with an expired lease (its process died) goes back to `queued` with `attempts + 1` and an
  explanatory `error` string;
* after `attempts` reaches `MAX_ATTEMPTS` (3) the job is marked `failed` with the reason
  "interrupted N times ... giving up" rather than being retried for ever.

This replaced the previous behaviour, which failed every job at startup with "interrupted by restart".

## Backpressure

`enqueue` counts queued jobs and refuses when the count is at `NETSHIELD_QUEUE_MAX` (default 100). The API answers
`429 queue_full` with the current depth in the message, so a script sees the limit instead of piling work up. Running
jobs do not count against the limit: the limit is about waiting work, not about work in flight.

## Configuration

| Variable | Default | Meaning |
| --- | --- | --- |
| `NETSHIELD_WORKER` | `on` | `off` runs analysis on the request-process thread pool instead (legacy path) |
| `NETSHIELD_WORKER_COUNT` | `1` | worker threads started at boot |
| `NETSHIELD_QUEUE_MAX` | `100` | queued jobs allowed before `enqueue` refuses |

## Limits, stated plainly

* The queue is SQLite, so it is **single host**. Several threads in one process are tested. Several *processes* against
  one database file are safe for claiming (the transaction serialises the select and the update) but there is no
  cross-process fairness: nothing stops one process from claiming most of the work.
* There is no dead-letter queue. A job that exhausts its attempts stays in `analysis_jobs` with `status='failed'` and a
  reason; there is no separate table. `POST /api/v1/analysis/{job_id}/replay` puts it back in the queue with a fresh
  attempt count and writes a `queue.replay` audit row. Nothing alerts on repeated failures.
* `queue.depth()` reports queued and running counts for the diagnostics endpoint, and `GET /api/v1/metrics` exports them:
  `netshield_analysis_queue_depth{state=...}` per state, `netshield_analysis_queue_oldest_waiting_seconds` for the oldest
  queued job, and `netshield_analysis_queue_failed` for the failed count. The Grafana dashboard in `deploy/grafana/`
  draws them. Nothing alerts on a growing backlog by itself; the alert rule is the operator's to write.
* Cancellation is cooperative: it sets a flag the pipeline checks between stages, so a cancel during a single long
  stage takes effect at the next checkpoint, not instantly.
