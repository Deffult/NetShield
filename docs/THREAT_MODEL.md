# Threat model

What NetShield defends against, what it assumes, and what it explicitly does not defend against. Written against the
code as it stands, including the gaps.

## What NetShield is

A local network threat detection and investigation tool. It ingests packet captures (uploaded or captured live), runs
rule-based and behavioural detection, correlates findings into incidents, and gives an analyst a place to investigate,
note and report. It is a defensive analysis tool, not a network control: **it changes nothing on the network**. It does
not block, quarantine or reconfigure anything, and the recommendations it produces are suggestions for a human.

## Assets

| Asset | Where it lives | Why it matters |
| --- | --- | --- |
| Captured traffic | `NETSHIELD_DATA_DIR` | Contains payloads and metadata about real people and hosts |
| Findings, incidents, notes | SQLite database | The investigation record, including analyst conclusions |
| Reports | Data directory | Exports of the above |
| Audit log | SQLite, append-only by trigger | Who did what, for accountability |
| Integration credentials (SMTP, ticketing, feeds) | SQLite, sealed with AES-256-GCM | Sending as the organisation, reaching internal systems |
| Accounts and sessions | SQLite | Access to everything above |
| The secret key | `NETSHIELD_SECRET_KEY` or `secret.key` (0600) | Unseals the credentials above |

## Adversaries considered

1. **A network attacker on the monitored segment.** Hiding activity, spoofing, beaconing, exfiltrating. Detection quality
   is covered in [EVALUATION.md](EVALUATION.md) and [REAL_DATA_EVALUATION.md](REAL_DATA_EVALUATION.md); evasion that
   defeats the current rules is in [LIMITATIONS.md](LIMITATIONS.md) rather than claimed away.
2. **An unauthenticated user of the web interface.** Addressed by sign-in, sessions, lockout, rate limits and the role
   model (viewer / analyst / admin), with per-project scoping of captures, findings and incidents.
3. **An authenticated user exceeding their role.** Addressed by server-side role checks on every route and by project
   membership scoping. The route/role matrix is tested in `tests/test_membership_sessions.py`, not asserted in prose.
4. **Someone with filesystem access to the host.** Only partly addressed. Secret values are sealed, but the database
   file itself is **not encrypted**, so captures, findings and notes are readable by anyone who can read the data
   directory. Disk encryption and file permissions are the operator's responsibility.
5. **A malicious capture file.** Addressed defensively: malformed packets are counted and reported rather than crashing
   the job, and analysis runs in the queue so a pathological file cannot block request handling. The parsers have not
   been fuzzed at scale; that is a known gap.
6. **A malicious insider with admin rights.** Not defended against beyond the audit log. An admin can delete data, change
   rules and read everything; the audit log records it and is append-only by trigger, but anyone who can write the
   database file can drop the trigger. The guarantee is against the application, not against root.

## Assumptions

* The host is trusted and patched; NetShield does not sandbox its own process.
* TLS is terminated by NetShield or by a proxy in front; the app supports its own certificate but does not manage
  certificate rotation.
* Time is roughly correct: findings, incidents and audit rows are timestamped from the host clock.
* One deployment, one database. SQLite means single host, and the queue is not a distributed system.

## What is explicitly not implemented

* **SSO / OIDC / LDAP.** Accounts are local. [SSO.md](SSO.md) describes the design; it is not built.
* **Encryption of the database file.** Only individual secret values are sealed (`enc:v1:`, AES-256-GCM).
* **A distributed or multi-host queue.** SQLite-backed, single host.
* **In-process lockout for sign-in.** The per-account auth lockout is in-process, so it is counted per worker process, unlike the shared request budget below.
* **Rate limiting that survives anything.** The budget is shared across processes through a SQLite counter table
  (`rate_limit_hits`), so N workers enforce one limit instead of N. It still lives in the same database file: a caller
  who can write that file can clear it, and the per-account auth lockout remains per process.
* **Fuzzing or formal verification of the parsers.** Not done.
* **Automatic response.** No blocking, no firewall changes, no host isolation. By design.
* **Per-field redaction in exports.** An export contains what the project contains; there is no partial export.

## Trust boundaries

* Browser to server: session cookie, HttpOnly, SameSite=Strict; the API is the only way in.
* Server to integrations: outbound only, credentials sealed at rest, every send recorded in the audit log.
* Server to the queue: in-process threads against a local database file; there is no network hop to protect.
* Analyst to analyst: project membership decides what is visible; the audit log records changes to membership.
