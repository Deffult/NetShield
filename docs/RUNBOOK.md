# Operator runbook

What to do when something is wrong, written against what the code does today. Each entry says how to confirm the
problem, what to do, and how to know it is fixed.

Every command here was run against this codebase except where an entry says otherwise. Where a step depends on your
deployment (systemd, Kubernetes, container) it is marked, because the container path is built but has never been
exercised end to end (see [LIMITATIONS.md](LIMITATIONS.md)).

## 1. A capture never finishes analysing

**Confirm.** `GET /api/v1/analysis/{job_id}` shows `queued` or `running` far longer than the capture should take. Check
the queue: `curl -s localhost:8000/api/v1/metrics | grep analysis_queue`.

* `netshield_analysis_queue_depth{state="queued"}` above zero and not falling: nothing is picking work up.
* `netshield_analysis_queue_oldest_waiting_seconds` climbing: the backlog is real, not a scrape artefact.
* `state="running"` stuck at one: a worker claimed a job and stopped.

**Do.**
1. `GET /api/v1/system/diagnostics` (admin) shows queue state, database health and disk usage together.
2. If no worker is running, the process was started with `NETSHIELD_WORKER=off` or every worker thread died. Restart the
   service; on start `queue.recover()` re-queues jobs whose lease expired, with `attempts + 1`.
3. If a job keeps dying it is failed after 3 attempts with the reason in `error`. Fix the cause, then
   `POST /api/v1/analysis/{job_id}/replay` puts it back with a fresh attempt count and writes a `queue.replay` audit row.

**Know it is fixed.** The job reaches `completed` and the queued depth returns to 0.

## 2. The queue backs up

**Confirm.** `netshield_analysis_queue_oldest_waiting_seconds` growing steadily while `state="queued"` climbs.

**Do.** Raise `NETSHIELD_WORKER_COUNT` (default 1) if the machine has spare cores; [PERFORMANCE.md](PERFORMANCE.md)
shows analysis is CPU-bound, so more workers than cores will not help. Submissions beyond `NETSHIELD_QUEUE_MAX`
(default 100) are refused with `429 queue_full` rather than piling up - that is backpressure working, not a fault.

**Know it is fixed.** The oldest-wait gauge falls back toward zero as the backlog drains.

## 3. A worker dies

**Confirm.** The service log has `queue recovery: N re-queued` at start, or a job's `error` says it was re-queued after
the previous worker stopped. Workers are daemon threads inside the API process, so if the process dies their leases
expire after 120 s.

**Do.** Restart the process. Recovery is automatic. A job that kills its worker three times is failed rather than retried
for ever; inspect it with `GET /api/v1/analysis/{job_id}` and replay after fixing the cause.

## 4. Disk fills up

**Confirm.** `/system/diagnostics` reports disk usage for the data directory. Captures, reports and the SQLite database
(plus its `-wal` file) live under `NETSHIELD_DATA_DIR`.

**Do.**
1. `GET /api/v1/maintenance/retention` shows what the retention policy would remove, per class, without removing it.
2. Set a policy if none is set: `PATCH /api/v1/settings {"retention": {"captures": {"days": 30}, "reports": {"days": 30}}}`.
3. `POST /api/v1/maintenance/retention` applies it and records the purge in the audit log.
4. To make it recurring, set `retention_interval_hours` in the same PATCH. The scheduler runs the purge on that interval
   and does nothing while every policy is off.
5. A capture that is capturing, queued or analyzing is never removed by retention: stop the capture first.

## 5. The secret key is lost or rotated

**Confirm.** Sealed values fail to unseal: `POST /api/v1/security/reseal` (admin) reports failures, or integration
credentials stop working. The key is `NETSHIELD_SECRET_KEY` if set, otherwise `secret.key` in the data directory with
mode 0600.

**There is no recovery path for a lost key.** Values sealed with it cannot be decrypted.

**Do.**
1. If the key file exists, back it up with the database: `scripts/backup.py` includes it.
2. If it is genuinely lost, start with a new key and re-enter integrations and credentials by hand. There is no reset
   endpoint and no way to make old values readable.
3. To rotate deliberately: set the new key, then `POST /api/v1/security/reseal`, which re-encrypts every sealed value
   with the current key and reports how many it changed.

## 6. The database is locked or slow

**Confirm.** Requests fail with `database is locked`, or latency climbs (see [PERFORMANCE.md](PERFORMANCE.md) for what
normal looks like on one core).

**Do.** SQLite allows one writer. Queue workers, the retention scheduler and request writes all contend. Check for a long
analysis of a huge capture and let it finish. Back up before changing anything: `python scripts/backup.py`.

## 7. A capture fails to parse

**Confirm.** The capture's status is `error` and the job error names the stage. Malformed packets are counted in
`packets_malformed` and reported as parse warnings rather than failing the whole file.

**Do.** Check the file is a pcap/pcapng this build can read, and whether the failure is at upload (size limit,
`NETSHIELD_UPLOAD_MAX_MB`) or during parsing. Partial captures still produce findings from the packets that parsed.

## 8. Sign-in fails for everyone

**Confirm.** `POST /api/v1/auth/login` returns 401 for a known-good account, or 429 with `account_locked`.

**Do.** Lockout is per account (5 failures, 15 minutes). The request rate limiter is per caller and shared across
processes through the `rate_limit_hits` table, so every worker enforces the same budget; clearing it means deleting the
caller's rows or waiting out the window. The auth lockout is still per process. There is no self-service password reset; recovery needs filesystem access to the data directory
and is documented in [INSTALLATION.md](INSTALLATION.md).

## 9. Escalation pages are not going out

**Confirm.** An incident has sat unacknowledged past its first step and no channel received anything.
`GET /api/v1/escalation/incidents/{id}` shows the steps: `pending` means nothing was due yet or nothing fired, and the
`chain` is empty. Then check that there is anything to fire: `GET /api/v1/escalation/policies` returns `steps: []` when
no policy is configured, and a policy for a *different* severity never fires for this incident.

**Do.**
1. `GET /api/v1/settings` and look at `escalation_sweep_seconds`. `0` means the timer is off: the sweep only runs on
   `POST /api/v1/escalation/sweep` or when someone opens `GET /api/v1/sla/status`. Set it back with
   `PATCH /api/v1/settings {"escalation_sweep_seconds": 60}` (admin; recorded in the audit log).
2. If the timer is on and the chain is still empty, run the sweep once by hand:
   `POST /api/v1/escalation/sweep`. A step that fires now but not on the timer means the process that serves requests is
   not the one that started the timer; check that the app was restarted after the setting changed, and check the service
   log for `scheduled escalation run failed`.
3. A chain entry with `outcome: failed` is a delivery failure, not a scheduling one: its `detail` carries the reason
   (refused connection, non-2xx, a deleted channel). Nothing retries it; fix the channel and expect the next step, or
   re-page by hand from the channel's own test call.
4. `outcome: skipped` means the incident was acknowledged before that step's time came. That is the intended answer, not
   a fault.

**Fixed when** a new unacknowledged incident produces a chain entry with `outcome: delivered` within one interval of its
step's `after_minutes`, with no request made for it.

## 10. Nothing in the UI loads but the API answers

**Confirm.** The API responds; the browser console shows a failed module load. The frontend is served by the same
process, so this usually means a stale cached bundle or a proxy that does not forward `/js` and `/api`.

**Do.** Hard-reload. If a reverse proxy is in front, confirm it forwards both paths and that `NETSHIELD_TRUST_PROXY` is
set only when that proxy is trusted for `X-Forwarded-For`.
