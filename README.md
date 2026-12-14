# NetShield

**Network Threat Detection & Investigation Platform**  
*See the Threat. Understand the Evidence. Protect the Network.*

> **Status: working MVP, not production-ready.** Basic local authentication only (no SSO/MFA/TLS), evaluated only on synthetic data, Docker files untested. Read [LIMITATIONS](docs/LIMITATIONS.md) and [EVALUATION](docs/EVALUATION.md) before trusting any result.

## Quick start for judges (about 3 minutes)

```bash
git clone https://github.com/Deffult/NetShield.git && cd netshield
make install                       # venv + pinned dependencies (Python 3.11+)
make run                           # http://127.0.0.1:8000
```

1. **Sign in** as `admin`. The one-time password is printed in the server log and saved to `data/runtime/initial_admin_password.txt`, or set `NETSHIELD_ADMIN_PASSWORD` (10+ characters) before `make run`. You are asked to choose a new password.
2. Open **Capture Manager**, upload `data/samples/10_mixed.pcap` (synthetic traffic with a port scan, DNS anomaly, beacon and ARP spoof).
3. Open **Incidents**, pick one, and read the evidence, timeline and score breakdown. Then try **Network Map** and **Reports**.

No payloads are stored and nothing is sent off the machine. Full demo script: [DEMO_GUIDE](docs/DEMO_GUIDE.md).

## 1. Overview

NetShield is a local-first analysis platform. It reads PCAP/PCAPNG files (or runs an authorised live capture), extracts flows and devices, applies ten rule-based detections plus a per-device behavioural baseline, correlates findings into incidents, and presents evidence, a timeline and exportable reports. Every number on screen is read from the database; every finding comes from the detection engine and carries the indicators, thresholds and score breakdown that produced it.

## 2. Problem

Analysts triaging a capture usually have flow tables and raw packets but little help connecting "a port scan", "a DNS burst" and "an unusual traffic spike" from the same host into one explained lead. NetShield focuses on **explainability and restraint** over alert volume: benign periodic and benign high-volume traffic are deliberately left alone, scores are heuristic and shown with their components, and nothing is blocked or changed on your network.

## 3. Features

- PCAP and PCAPNG upload with validation, size limits, progress, cancellation and per-packet error tolerance (malformed/duplicate/unsupported packets are counted, never fatal).
- Authorised live capture through a separate helper process that drops privileges, filters and truncates (no payloads stored) and enforces limits.
- Bidirectional flow extraction with bounded memory; IPv4/IPv6; TCP, UDP, ICMP, ARP, DNS question metadata.
- Rules NS-R001 port scan, NS-R002 host scan, NS-R003 DNS anomalies, NS-R004 beaconing, NS-R005 ARP spoofing, NS-R006 traffic anomaly, NS-R007 data-exfiltration indicator, NS-R008 brute-force indicator, NS-R009 lateral-movement indicator, NS-R010 threat-intel (IOC) match; slow-scan passes for R001/R002; NS-B001 behavioural deviation (median/MAD, persisted per-device baselines, cold-start handling, reset).
- Correlation into one incident per actor/time cluster; separate **risk** and **confidence** scores with visible contributions.
- Incident workflow (new, investigating, resolved, closed), notes, timeline, evidence viewer, status history, JSON and HTML reports.
- Eight-page dark-first UI including an SVG network map; REST API with OpenAPI.

## 4. Architecture

Modular monolith: Starlette API + static frontend + SQLite + optional capture helper. See [ARCHITECTURE](docs/ARCHITECTURE.md).

## 5. Technology

Python 3.13 (3.11+ intended), Starlette, pydantic, uvicorn, stdlib `sqlite3`; frontend in dependency-free ES modules with hand-written SVG; pytest, mypy and Playwright for verification. **The rationale behind the technology stack choices and deviations is documented in [ARCHITECTURE](docs/ARCHITECTURE.md#deviations-from-the-original-stack-request-and-why).**

## 6. Screenshots

All taken from the running application with the shipped `10_mixed.pcap` demo capture.

| Overview | Incident detail |
|---|---|
| ![Overview](docs/screenshots/overview.png) | ![Incident](docs/screenshots/incident-detail.png) |
| **Network map** | **Traffic explorer** |
| ![Map](docs/screenshots/map.png) | ![Traffic](docs/screenshots/traffic.png) |

More: [capture manager](docs/screenshots/capture.png), [threat detection](docs/screenshots/detection.png), [incident list](docs/screenshots/incidents.png), [full incident page](docs/screenshots/incident-detail-full.png).

## 7. Installation

```bash
make install && make run        # http://127.0.0.1:8000
```

Details, including live-capture permissions: [INSTALLATION](docs/INSTALLATION.md).

## 8. Docker

`docker compose up -d --build` -> <http://127.0.0.1:8080>. **The Docker files have not been built or run** (no daemon was available); only `docker compose config` was validated. Offline analysis only. See [INSTALLATION](docs/INSTALLATION.md#docker).

## 9. PCAP usage

`make demo-data` generates eighteen synthetic captures into `data/samples/`. Upload `10_mixed.pcap` in **Capture Manager** (or `curl -F file=@data/samples/10_mixed.pcap http://127.0.0.1:8000/api/v1/captures/upload`). Walkthrough: [DEMO_GUIDE](docs/DEMO_GUIDE.md), [USER_GUIDE](docs/USER_GUIDE.md).

## 10. Live capture

Linux only; needs `CAP_NET_RAW` for the helper or `NETSHIELD_CAPTURE_HELPER_PREFIX="sudo -n"`. Pick an interface, optional filter, confirm authorisation, start, stop. Tested on loopback as root with the privilege drop; **not** tested on physical interfaces or as a non-root user with file capabilities. If unavailable, the UI states why and offline mode still works.

## 11. Detection capabilities

Ten rules (NS-R001 to NS-R010) and one behavioural analyzer (NS-B001), all configurable, each with documented logic, parameters and limitations: [DETECTION_RULES](docs/DETECTION_RULES.md). Indicators, not verdicts.

## 12. API

`/api/v1`, OpenAPI at `/api/v1/openapi.json`, docs at `/api/v1/docs`; reference in [API](docs/API.md).

## 13. Testing

274 automated tests (parser/flows, detection, scoring, API against a real server, live capture, Chromium end-to-end) plus mypy (0 errors). `make test`. Details and method: [TESTING](docs/TESTING.md).

## 14. Evaluation

On 360 synthetic captures (18 scenarios x 20 held-out seeds, 601-620): device-level TP 320, FP 1, FN 0, TN 2539, about 67k packets/s end-to-end. **This is optimistic**: same author for generator and rules, in-distribution scenarios. Nine evasion probes show the limits: slow scans are now caught by the 30-minute pass, while jittered beacons, slow DNS exfiltration, small or split uploads, slow brute force and slow lateral movement still get through. Full numbers, tuning history and caveats: [EVALUATION](docs/EVALUATION.md).

## 15. Security and privacy

Local-first, sign-in with roles, localhost binding by default, no telemetry, no payload storage in live capture, validated uploads and filters, parameterised SQL, escaped output, strict CSP, audit log, no auto-remediation. **Basic local sign-in with three roles (viewer, analyst, admin); no SSO, MFA or built-in TLS.** [SECURITY](docs/SECURITY.md), [PRIVACY](docs/PRIVACY.md).

## 16. Known limitations

Synthetic-only evaluation, fixed thresholds, evasion misses, ARP first-seen assumption, batch (not real-time) analysis, Linux-only live capture, untested Docker, basic local auth only. Full list: [LIMITATIONS](docs/LIMITATIONS.md).

## 17. Roadmap

Evaluate on licensed public captures; periodicity baselines; PCAPNG writer and fragment reassembly; SSO/MFA and built-in TLS; real-time windowed analysis; confidence calibration against labelled data; a React/TypeScript frontend if the build toolchain is wanted.

## Third-party components

Runtime dependencies: Starlette, pydantic, uvicorn and python-multipart (see `backend/requirements.txt`). Test tooling: pytest, mypy, Playwright. The frontend uses no third-party libraries. The PCAP files in `data/samples/` are synthetic and generated by `backend/app/testdata/generator.py`.

## 18. License

MIT, see [LICENSE](LICENSE). Contributions: [CONTRIBUTING](CONTRIBUTING.md). Only analyse traffic you are authorised to monitor.
