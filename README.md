# NetShield

**Network Threat Detection & Investigation Platform**
*See the threat. Understand the evidence. Protect the network.*

> **Status: working MVP / graduation-project grade, not production-ready.** It has been evaluated only on synthetic data, has had no independent security review, and its Docker files were never built or run. Read [LIMITATIONS](docs/LIMITATIONS.md) and [EVALUATION](docs/EVALUATION.md) before trusting any result.

## 1. What it is

NetShield is a local-first analysis platform for network traffic. It reads PCAP/PCAPNG files (or runs an authorised live capture), extracts flows and devices, applies eleven rule-based detections plus a per-device behavioural baseline, correlates the findings into incidents, and presents evidence, a timeline and exportable reports.

Every number on screen is read from the database. Every finding comes from the detection engine and carries the indicators, thresholds and score breakdown that produced it. Nothing is blocked, and no firewall or router is ever changed.

## 2. The problem it addresses

An analyst triaging a capture usually has flow tables and raw packets but little help connecting "a port scan", "a DNS burst" and "an unusual traffic spike" from the same host into one explained lead. NetShield favours **explainability and restraint** over alert volume: benign periodic and benign high-volume traffic are deliberately left alone, scores are heuristic and shown with their components, and every rule documents its own limitations.

## 3. Features

**Ingest and analysis**
- PCAP and PCAPNG upload with validation, size limits, progress and cancellation; malformed, duplicate and unsupported packets are counted, never fatal.
- Authorised live capture through a separate helper process that drops privileges, filters, truncates (no payloads stored) and enforces limits. **Rolling analysis** re-analyses a snapshot every 30 s (configurable) so incidents appear while the capture is still running.
- Bidirectional flow extraction with bounded memory; IPv4/IPv6; TCP, UDP, ICMP, ARP, DNS question metadata and TLS ClientHello metadata.

**Detection** (all rules configurable; see [DETECTION_RULES](docs/DETECTION_RULES.md))

| Rule | Detects |
|---|---|
| NS-R001 / R002 | port scan / host scan (with slow-scan passes) |
| NS-R003 | DNS anomalies, including a low-rate tunnelling pass |
| NS-R004 | beaconing, including a jitter-tolerant gate |
| NS-R005 | ARP spoofing (ownership evidence decides who is the attacker) |
| NS-R006 | traffic volume anomaly |
| NS-R007 | data-exfiltration indicator, including an aggregate pass over several destinations |
| NS-R008 / R009 | brute-force / lateral-movement indicators, each with a slow pass |
| NS-R010 | threat-intelligence (IOC) match on IPs, CIDRs, DNS names and TLS SNI |
| NS-R011 | TLS client fingerprint (JA3): configured known-bad, or a rare client |
| NS-B001 | per-device behavioural deviation from a learned baseline |
| NS-X001 / X002 | imported Suricata `eve.json` / Zeek `notice.log` and `intel.log` alerts |

- Findings and incidents carry **MITRE ATT&CK** technique context (author-assigned, see LIMITATIONS).
- Findings are correlated into one incident per actor and time cluster, with separate **risk** and **confidence** scores whose contributions are visible.

**Investigation and response workflow**
- Incident workflow (new, investigating, resolved, closed), notes, timeline, evidence viewer, status history, JSON and HTML reports, CEF and JSON-lines SIEM export.
- **Notifications:** signed webhook, syslog (CEF) and email, once per new incident above a risk threshold you choose.
- **Threat-intel feeds:** import text, CSV, MISP JSON or STIX 2 files with an expiry; the incident names the feed that listed the indicator.
- **TLS clients tab:** inventory of JA3 fingerprints, hosts and server names.
- Eight-page dark-first UI including an SVG network map; REST API with generated OpenAPI.

**Access control and hardening**
- Local accounts with three roles (viewer, analyst, admin), scrypt password hashes, server-side sessions, login throttling and an audit log.
- **Two-step verification (TOTP)** per user, with single-use recovery codes and an administrator reset.
- **Built-in HTTPS** (`NETSHIELD_TLS_CERT` / `NETSHIELD_TLS_KEY`) with HSTS and `Secure` cookies; a helper script creates a self-signed certificate for lab use.
- Localhost binding by default, strict CSP, validated uploads and filters, parameterised SQL, escaped output, no telemetry.

## 4. Architecture and technology

Modular monolith: a Starlette API, a static ES-module frontend (no build step), SQLite, and an optional capture helper subprocess. Pipeline: `pcapio -> parser -> flow table -> analysis context -> rules -> scoring -> correlation -> incidents`. See [ARCHITECTURE](docs/ARCHITECTURE.md).

Python 3.13 (3.11+ intended), Starlette, pydantic, uvicorn, stdlib `sqlite3`, `hmac`/`ssl`/`smtplib`; hand-written SVG charts; pytest, mypy and Playwright for verification. The substitutions for the originally requested FastAPI/SQLAlchemy/Scapy/React/Vite stack, and why, are listed in [ARCHITECTURE](docs/ARCHITECTURE.md#deviations-from-the-original-stack-request-and-why).

## 5. Quick start

```bash
make install && make run            # http://127.0.0.1:8000
```

On first start the user `admin` is created. Its password comes from `NETSHIELD_ADMIN_PASSWORD` if set, otherwise a random one is printed once and written to `data/runtime/initial_admin_password.txt`; you must change it at first sign-in.

**With HTTPS (recommended beyond a single machine):**

```bash
scripts/make_self_signed_cert.sh my-host.lan 10.0.0.5      # lab certificate; use your own CA for real use
NETSHIELD_TLS_CERT=certs/netshield.crt NETSHIELD_TLS_KEY=certs/netshield.key make run     # https://...:8000
```

**Two-step verification:** Settings -> *Two-step verification* -> set up, add the key to an authenticator app, confirm with a code, and save the recovery codes.

Details, including live-capture permissions: [INSTALLATION](docs/INSTALLATION.md).

## 6. Try it with the demo data

`make demo-data` generates 21 synthetic captures (with ground truth in `manifest.json`) into `data/samples/`. Upload `10_mixed.pcap` in **Capture Manager**, or:

```bash
curl -F file=@data/samples/10_mixed.pcap http://127.0.0.1:8000/api/v1/captures/upload   # add a bearer token when sign-in is on
```

Walkthrough: [DEMO_GUIDE](docs/DEMO_GUIDE.md) and [USER_GUIDE](docs/USER_GUIDE.md).

## 7. Screenshots

Taken from the running application with the shipped `10_mixed.pcap` demo capture. The test run records many more (including MFA, notifications, feeds and TLS): [TEST_REPORT](docs/TEST_REPORT.md).

| Overview | Incident detail |
|---|---|
| ![Overview](docs/screenshots/overview.png) | ![Incident](docs/screenshots/incident-detail.png) |
| **Network map** | **Traffic explorer** |
| ![Map](docs/screenshots/map.png) | ![Traffic](docs/screenshots/traffic.png) |

More: [capture manager](docs/screenshots/capture.png), [threat detection](docs/screenshots/detection.png), [incident list](docs/screenshots/incidents.png), [full incident page](docs/screenshots/incident-detail-full.png).

## 8. Live capture

Linux only. The helper needs `CAP_NET_RAW`, or set `NETSHIELD_CAPTURE_HELPER_PREFIX="sudo -n"`. Pick an interface, an optional filter and limits, confirm authorisation, start, stop. The web application itself never runs as root. Tested on loopback as root with the privilege drop; **not** tested on physical interfaces or as a non-root user with file capabilities. Rolling analysis was tested with a simulated growing capture file, not with a real live run. If live capture is unavailable the UI says why and offline mode still works.

## 9. Docker

`docker compose up -d --build` -> <http://127.0.0.1:8080>. **The Docker files have not been built or run** (no daemon was available); only `docker compose config` was validated. Offline analysis only. See [INSTALLATION](docs/INSTALLATION.md#docker).

## 10. API

Generated OpenAPI at `/api/v1/docs` while running; endpoint reference in [API](docs/API.md).

## 11. Testing

Automated suite: unit, API against a real uvicorn server, live capture, TLS against a real handshake, and real Chromium end-to-end tests with screenshots, plus mypy and a JavaScript syntax check. `make test`; `make evidence` records per-test results and screenshots. Exact counts and every test's purpose are in the generated [TEST_REPORT](docs/TEST_REPORT.md); method in [TESTING](docs/TESTING.md).

## 12. Evaluation

On 420 synthetic captures (20 seeds, 501-520, x 21 scenarios) the device-level result is TP 360, FP 1, FN 0, TN 2919 (precision 99.7%, recall 100%). The scenario run processed 4,521,000 packets in 67.7 s (66,800 packets/s); a 1,000,000-packet scale test ran at 45,000 packets/s with a 326 MB peak resident size (110.9 MB Python heap). These numbers replace the earlier TP 360 / FP 2 / FN 0 / TN 2918 run: the false-positive count moved from 2 to 1 because the single NS-R006 hit on the benign high-volume scenario now sits inside its revised floors, and every rule added since that run (NS-R012 to NS-R020) is measured in the same run.

**Read this as optimistic.** The generator and the rules have the same author, the scenarios are in-distribution, and the evasion passes were written after seeing the probes they now detect. The false-positive count varies between seed ranges. Seven of the nine evasion probes are now caught; the same two are still missed (a single small upload under the volume floor; an ARP attacker present first, where only first-seen evidence exists). The evaluation page in the app shows this run with the probes and their limits, and refuses to show anything it cannot attribute to a recorded run. **There is no result on real traffic.** [EVALUATION](docs/EVALUATION.md) has the method, per-rule recall and the tuning history; [REAL_DATA_EVALUATION](docs/REAL_DATA_EVALUATION.md) gives the tool and procedure for labelled real captures.

## 13. Security and privacy

Local-first; sign-in with roles and optional TOTP; HTTPS built in; localhost binding by default; no telemetry; no payload storage in live capture; audit log; no automatic remediation. What is *not* there: SSO/LDAP/OIDC, password expiry, idle timeout, per-team data separation, encryption of the database at rest, and any independent security review. [SECURITY](docs/SECURITY.md), [PRIVACY](docs/PRIVACY.md).

## 14. Known limitations

Synthetic-only evaluation, fixed thresholds, remaining evasion misses, the ARP first-seen assumption, a TLS parser limited to single-segment ClientHellos, rolling analysis that re-reads the growing file, Linux-only live capture, untested Docker. Full list: [LIMITATIONS](docs/LIMITATIONS.md).

## 15. Roadmap

Evaluate on licensed public captures; periodicity baselines; TCP reassembly and QUIC; SSO/OIDC; calibration of confidence against labelled data; incremental (not snapshot) live analysis; a React/TypeScript frontend if a build toolchain is wanted.

## 16. License

MIT, see [LICENSE](LICENSE). Contributions: [CONTRIBUTING](CONTRIBUTING.md). Only analyse traffic you are authorised to monitor.
