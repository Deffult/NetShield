# NetShield

[![CI](https://github.com/Deffult/NetShield/actions/workflows/ci.yml/badge.svg)](https://github.com/Deffult/NetShield/actions/workflows/ci.yml)
[![License: MIT](https://img.shields.io/badge/license-MIT-blue.svg)](LICENSE)

**Network detection and response for the network you own.**

NetShield is an on-premises network detection and response platform. It reads the traffic that already crosses the
operator's network, from captured packets to flow records, IDS and syslog logs, and turns it into findings, incidents
and evidence an analyst can work through.

It looks inward. Nothing is sent to the network it watches: no host is probed, no port is tested, nothing is blocked,
and no firewall or router is ever changed.

That is the difference from an exposure scanner. A scanner looks outward: it probes addresses and ports from outside
and reports what is reachable and what is misconfigured. NetShield answers the other question: what are the hosts
inside this network doing, and to whom. A clean scan says nothing about a workstation that is beaconing out at 3 a.m.;
watching the traffic is how that gets seen.

> **Status: working, not production-ready.** It has been evaluated only on synthetic traffic written by the same
> author as the rules, it has had no independent security review, and three deployment paths were run once by the
> repository owner on 2026-12-29 but are not covered by the automated suite (section 8). Read
> [LIMITATIONS](docs/LIMITATIONS.md) before trusting a result.

## 1. What you get

Every number on every page is read from the database. Every finding carries the indicators, thresholds and score
breakdown that produced it.

- **Ingest:** PCAP/PCAPNG upload, authorised live capture, Suricata `eve.json`, Zeek `conn.log`, NetFlow v5/v9 and
  IPFIX over UDP, and a syslog listener (RFC 5424 and RFC 3164).
- **Detection:** 29 rules across 16 families (section 4), all with per-project thresholds, a rule language and a rule
  editor for writing your own, suppressions with an expiry, and a dry-run against stored captures.
- **Correlation:** findings are grouped into one incident per actor and time cluster, with separate risk and
  confidence scores whose contributions are visible, and ATT&CK technique context on each finding.
- **Investigation:** triage queue with assignee and status, SLA targets per severity, escalation steps, a case view
  that reads one incident as an ordered narrative, entity timeline, flow pivots, search across findings, incidents,
  notes and indicators, and retro-hunts of a new indicator across every stored capture.
- **Output:** JSON and HTML reports, CEF and JSONL SIEM export, OpenSearch export, Sigma and STIX 2.1 export,
  HMAC-signed webhooks, syslog and email notifications, TAXII 2.1 pull, and a Jira/Slack hand-off.
- **Operators:** audit log, Prometheus metrics and a Grafana dashboard, a durable analysis queue, retention policies,
  backup and restore, project export and import, and a setup page that checks the server rather than remembering.

## 2. Getting it running

Prerequisites: Linux, Python 3.11 or newer ([INSTALLATION](docs/INSTALLATION.md) states the minimum; the CI workflow
pins 3.10), and nothing at runtime beyond `backend/requirements.txt`. The frontend has no build step. Live capture is
Linux-only and needs `CAP_NET_RAW`.

**Native install**, the only path that can do live capture:

```bash
make install && make run        # http://127.0.0.1:8000, API and UI
```

Without make: `cd backend && pip install -r requirements.txt && python -m app.main`.

On first start the user `admin` is created. Its password comes from `NETSHIELD_ADMIN_PASSWORD` if that is set,
otherwise one is generated, printed once and written to `<data dir>/initial_admin_password.txt`; either way it must be
changed at first sign-in. Data lives under `NETSHIELD_DATA_DIR` (default `./data`).

For anything beyond a single machine, serve it over HTTPS: built in with `NETSHIELD_TLS_CERT` and `NETSHIELD_TLS_KEY`,
or behind a proxy with `NETSHIELD_COOKIE_SECURE=on`. Each user can turn on TOTP two-step verification.

**Docker Compose:**

```bash
cp .env.example .env            # set NETSHIELD_ADMIN_PASSWORD (10+ characters)
docker compose up -d --build    # UI on http://127.0.0.1:8080
```

The compose file defines both images, keeps data in a named volume, and publishes only the frontend, on loopback. Offline PCAP analysis only: live capture in a container is deliberately not provided.

**Air-gapped host:** build a bundle on a connected machine with `scripts/offline_bundle.py build --download`, then
install from it with `scripts/install-offline.sh`; the installer verifies every file against the bundle's manifest and
refuses to start without a wheel for every pin.

The full instructions, including the live-capture permission step, are in [INSTALLATION](docs/INSTALLATION.md); the
install, upgrade and backup scripts are described in [deploy/README](deploy/README.md). Neither is duplicated here.

## 3. Architecture at a glance

```
 capture sources                        one pipeline per capture
   PCAP / PCAPNG upload
   live capture helper (Linux, CAP_NET_RAW)  ─┐
   Suricata eve.json, Zeek conn.log          ─┼─> pcapio ──> parser ──> flow extractor
   NetFlow v5 / v9 / IPFIX (UDP listener)    ─┘   streaming   normalised   bidirectional
                                                  reader      packets      flows, bounded
                                                                  │
                                                                  v
                                              AnalysisContext: flows, devices, traffic
                                              buckets, DNS / ARP / TLS / host events
                                                                  │
                                                                  v
                                   detection engine: 29 rules in declared dependency order
                                                                  │
                                          scoring (risk + confidence) ──> correlation
                                                                  │
                                                                  v
                                            SQLite (one transaction per analysis)
                                                                  │
                                     ┌────────────────────────────┴───────┐
                                     v                                    v
                      REST API /api/v1, OpenAPI generated                 reports (JSON, HTML)
                                     │                                    CEF and JSONL export
                                     v                                    OpenSearch, webhooks
                      browser SPA: 18 page modules, no build step
```

One Python process (Starlette + uvicorn) serves the API and the static frontend, and one SQLite file holds
everything. Live capture runs in a separate short-lived helper process that drops root, truncates packets after the
transport header so payloads are never written, and enforces its own limits. An uploaded PCAP and a live capture share
exactly one code path once the capture file exists. A capture imported from a sensor's logs runs the same pipeline over
flow records, with the packet-level rules skipped and the reason recorded on the capture.

The analyst surface is a dependency-free single-page frontend (one module per page under `frontend/js/pages/`,
hand-written SVG charts) over a REST API whose OpenAPI document is generated from the route registry and served at
`/api/v1/docs`. [ARCHITECTURE](docs/ARCHITECTURE.md) has the module map, the data model and why the stack differs from
the one originally asked for.

## 4. What it detects

29 rules: 25 network rules (`NS-R`), 3 that turn imported alerts into findings (`NS-X`), and 1 behavioural baseline
rule (`NS-B`). Counted from the registry in `backend/app/detection/engine.py`; the numbering has no `NS-R021`.

| Family | Rules | Count |
|---|---|---|
| Scanning and reconnaissance | NS-R001 port scan, NS-R002 host scan, NS-R017 scan type | 3 |
| DNS anomalies and tunnelling | NS-R003, NS-R013 | 2 |
| Beaconing and periodicity | NS-R004, NS-R012 | 2 |
| ARP spoofing | NS-R005 | 1 |
| Volume, exfiltration and egress | NS-R006, NS-R007, NS-R014 | 3 |
| Brute force and lateral movement | NS-R008, NS-R009, NS-R016 lateral path | 3 |
| Threat-intelligence match | NS-R010 IP, CIDR, DNS name and TLS SNI | 1 |
| TLS client fingerprints | NS-R011 JA3, NS-R015 fingerprint change on a known host | 2 |
| File transfer | NS-R018 over FTP, SMB, TFTP, NFS | 1 |
| Authentication protocols | NS-R019 Kerberos, NTLM, LDAP | 1 |
| Behavioural baselines | NS-B001 deviation, NS-R020 device drift | 2 |
| Cloud metadata access | NS-R022 | 1 |
| ICMP tunnelling | NS-R023 | 1 |
| UDP reflection and amplification | NS-R024 | 1 |
| DHCP | NS-R025 rogue server, NS-R026 starvation and rapid lease change | 2 |
| Imported and correlated alerts | NS-X001 Suricata, NS-X002 Zeek, NS-X003 syslog | 3 |

Every rule is an indicator: it says something matches a pattern, never that an attack is confirmed. Thresholds are
editable per project, and [DETECTION_RULES](docs/DETECTION_RULES.md) gives each rule's logic, defaults, who may change
it and what it does not catch, alongside the scoring and correlation formulas.

## 5. What it looks like

Every figure on these pages is read from the database; nothing on them is illustrative.

| | |
|---|---|
| ![Overview](docs/screenshots/overview.png) | ![One incident](docs/screenshots/incident-detail.png) |
| Overview: what the last analysis found | One incident, with the risk and confidence breakdown |
| ![Network map](docs/screenshots/map.png) | ![Traffic explorer](docs/screenshots/traffic.png) |
| Network map | Traffic explorer |
| ![Capture history](docs/screenshots/capture.png) | ![Threat detection](docs/screenshots/detection.png) |
| Capture history: every analysed capture with its packet, flow and incident counts | Threat detection |
| ![Incident list](docs/screenshots/incidents.png) | ![Full incident page](docs/screenshots/incident-detail-full.png) |
| Incident list | The full incident page, evidence and notes |

## 6. Deployment options

| Shape | What you run | State |
|---|---|---|
| Docker Compose | `docker compose up -d --build` | Built and started by the owner on 2026-12-29 and the health route answered; not covered by the suite (section 8) |
| Kubernetes | `kubectl apply -f deploy/kubernetes/netshield.yaml` | Parsed and asserted by the suite, and applied to a cluster by the owner on 2026-12-29; not covered by the suite |
| systemd, native | `sudo ./scripts/install.sh` | Installs a hardened unit, a service user and an environment file; the unit was never started here |
| Reverse proxy | `deploy/reverse-proxy/`: nginx, Caddy, Traefik | Written and checked; the nginx example was loaded by the owner on 2026-12-29, Caddy and Traefik are still unchecked |
| Grafana | `deploy/grafana/netshield-dashboard.json` | Covers every metric this build exports; never loaded into Grafana |

The Kubernetes manifests ship a placeholder Secret and run one replica, because the analysis queue is in process and
the data volume is `ReadWriteOnce`. Upgrade, backup and restore are `scripts/upgrade.sh`, `scripts/backup.py` and
`scripts/restore.py`. [deploy/README](deploy/README.md) has the commands and says what each shape was checked against;
[UPGRADE](docs/UPGRADE.md) covers moving a deployment forward and getting back.

## 7. Documentation

| Doc | What it covers |
|---|---|
| [ADDITIONS](docs/ADDITIONS.md) | What this build added on top of the base commit, one line per item with the test that proves it |
| [ADMIN_GUIDE](docs/ADMIN_GUIDE.md) | Running a live instance: accounts, projects, rules, retention, integrations, audit log |
| [API](docs/API.md) | REST reference, generated from the route registry |
| [ARCHITECTURE](docs/ARCHITECTURE.md) | Module map, data model, live-capture isolation, stack deviations |
| [CORPUS](docs/CORPUS.md) | The versioned regression corpus: captures and the findings each one must produce |
| [COVERAGE](docs/COVERAGE.md) | Measured line coverage, the method, and the weakest files |
| [DEMO_GUIDE](docs/DEMO_GUIDE.md) | A six-minute demo from generated captures to findings in the UI, with the expected result for each |
| [DEPENDENCIES](docs/DEPENDENCIES.md) | The pinned set, the OSV gate, and what the gate does not cover |
| [DETECTION_RULES](docs/DETECTION_RULES.md) | Rule logic, parameters, who may change them, limits, scoring and correlation |
| [EVALUATION](docs/EVALUATION.md) | The synthetic evaluation: method, results, per-rule recall, tuning history |
| [FUZZING](docs/FUZZING.md) | The capture-reader fuzz harness and its recorded campaign |
| [INSTALLATION](docs/INSTALLATION.md) | Prerequisites, native install, Docker, offline install, first run |
| [LIMITATIONS](docs/LIMITATIONS.md) | Everything not built, not tested or known to be weak, in one place |
| [PERFORMANCE](docs/PERFORMANCE.md) | Measured API and pipeline numbers, with the machine and the command |
| [PRIVACY](docs/PRIVACY.md) | What is stored, what is not, and what leaves the machine (nothing, by default) |
| [QUEUE](docs/QUEUE.md) | How an analysis job moves through the durable queue |
| [REAL_DATA_EVALUATION](docs/REAL_DATA_EVALUATION.md) | The tool and procedure for evaluating labelled real captures |
| [ROADMAP](docs/ROADMAP.md) | 200 numbered candidate items with priority, effort and status |
| [RUNBOOK](docs/RUNBOOK.md) | What to do when something is wrong, and how to confirm it is fixed |
| [SECRET_SCANNING](docs/SECRET_SCANNING.md) | The repository secret scanner and its two-sided corpus |
| [SECURITY](docs/SECURITY.md) | Threat model, implemented controls with their tests, known gaps, deployment guidance |
| [SSO](docs/SSO.md) | What sign-in exists today, and what does not |
| [TESTING](docs/TESTING.md) | How the suite is run, what the tests cover, and the evidence run |
| [TEST_REPORT](docs/TEST_REPORT.md) | The generated record of one full run: per-test result, purpose and UI screenshots |
| [THREAT_MODEL](docs/THREAT_MODEL.md) | What it defends against, what it assumes, what it does not defend |
| [UPGRADE](docs/UPGRADE.md) | Moving a deployment to the next version, and getting back if it goes wrong |
| [USER_GUIDE](docs/USER_GUIDE.md) | The pages an analyst works in, in the order a day uses them |
| [VERSIONING](docs/VERSIONING.md) | What major, minor and patch mean here, migration rules, release checklist |

## 8. Limitations

The full list is [LIMITATIONS](docs/LIMITATIONS.md). Three deployment paths in this tree are not covered by the
automated suite. The environment this was built in had no Docker daemon, no nginx, Caddy or Traefik and no cluster, so
the repository owner ran all three by hand on 2026-12-29 and reported them working. No log or screenshot from that run
is committed, so read them as owner-verified rather than suite-verified:

- **The full-stack compose build (#116).** Both Dockerfiles and the compose file are checked against the application:
  the health check probes a route the API serves, the port matches the app's default, the data volume matches
  `NETSHIELD_DATA_DIR`, the containers drop all capabilities and cannot write their root, no secret is baked into a
  layer. The owner built and started the stack on 2026-12-29 and the health route answered. The suite still builds
  no image.
- **The reverse-proxy configurations (#123).** Three examples (nginx, Caddy, Traefik) are checked for TLS, the security
  headers, the upload limit, and the forwarded client address the application is willing to trust. The owner loaded
  the nginx example on a real server on 2026-12-29. The Caddy and Traefik examples are still unchecked by anyone.
- **The Docker and Kubernetes install paths (#188).** `deploy/kubernetes/netshield.yaml` parses and is asserted by the
  test suite, and the owner applied it to a cluster on 2026-12-29. The suite still does not.

**The native install was verified end to end for the runtime**: the offline bundle installs into a fresh virtualenv
with the network namespace removed and the installed package imports (`backend/tests/test_offline_install.py`). The
privileged remainder (the service user, the systemd unit and starting the service) was never run here, so treat the
first `install.sh` as a test of those steps.

The rest, in short:

- **Evaluation is synthetic, and covers 20 of the 29 rules.** On 420 captures (21 scenarios x 20 seeds) the
  device-level result is TP 360, FP 1, FN 0, TN 2919, precision 99.7%, recall 100%. The generator and the rules share
  an author, the scenarios are in-distribution, and the evasion passes were written after seeing the probes they now
  detect. There is no result on real traffic. [EVALUATION](docs/EVALUATION.md) has the method, per-rule recall and the
  tuning history.
- **Thresholds are fixed defaults** tuned on synthetic seeds. Legitimate scanners, monitoring agents, update checkers
  and CDNs will trip rules on a real network.
- **Encrypted traffic is largely opaque.** TLS payloads are never inspected, only the ClientHello metadata, and only
  when it arrives in a single TCP segment: no reassembly, no QUIC or HTTP/3, no ECH. Encrypted DNS is invisible.
- **A capture imported from logs has flows and nothing else.** Packet-level rules are skipped and named on the
  capture, and there are no devices or MAC attribution.
- **Live capture was tested only on loopback, as root with the privilege drop.** Not on physical interfaces, not as a
  non-root user with file capabilities.
- **One replica per data volume.** The analysis queue lives in the process.
- **Sign-in is local, OIDC or SAML 2.0.** No SCIM provisioning, no Kerberos, no LDAP password bind (the LDAP work is
  group import), and no SAML single logout.

## 9. License

MIT, see [LICENSE](LICENSE). Contributions: [CONTRIBUTING](CONTRIBUTING.md). Only analyse traffic you are authorised to
monitor.
