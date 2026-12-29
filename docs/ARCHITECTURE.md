# Architecture

NetShield is a **modular monolith**: one Python process (Starlette + uvicorn) serving the REST API and the static frontend, one SQLite file, and one optional short-lived helper process for live capture.

```
PCAP/PCAPNG upload ─┐                              ┌─> flows, devices, buckets ─┐
                    ├─> pcapio -> parser -> Packet ─> FlowTable -> AnalysisContext ─> rules (all 29 shipped)
Live capture helper ┘   (reader)  (never raises)    (bounded)       (windows, DNS, ARP)        │
 (separate process, PCAP file)                                                                 v
                                   SQLite <── persist (one transaction) <── scoring <── correlation -> incidents
                                      │
                                      └─> REST /api/v1 ─> SPA (hash-routed ES modules) ─> reports (JSON / HTML)
```

## Backend packages (`backend/app`)

| Package | Responsibility |
|---|---|
| `core/config.py` | `Settings` from `NETSHIELD_*` environment variables (misconfiguration, including unusable TLS files, fails loudly at start-up). |
| `core/totp.py` | RFC 6238 TOTP (standard library only) used by the optional second factor in `services/auth.py`. |
| `database/db.py` | Schema, per-thread connections, WAL, foreign keys, `transaction()` (BEGIN IMMEDIATE), audit log. |
| `processing/` | `pcapio` (streaming pcap/pcapng reader, classic pcap writer), `parser` (Ethernet/VLAN/SLL/NULL/RAW, IPv4/IPv6, TCP/UDP/ICMP/ICMPv6/ARP, DNS questions; counts malformed/duplicate/unsupported frames instead of raising), `flow_extractor` (bidirectional flows, idle/active timeouts, capped table), `normalizer`, `protocol_metadata`. |
| `detection/` | `context` (windows, DNS and ARP events), `rules/*` (the network, imported-alert and behavioural rules, one module per family), `baseline` (median/MAD, persisted per-device baselines), `scoring`, `correlation`, `engine`. |
| `investigation/` | Incident assembly, evidence selection, timeline. |
| `collectors/` | `filters` (safe filter grammar), `interfaces`, `pcap` (upload validation and safe storage), `capture_helper` (privileged helper, separate process), `live` (supervisor). |
| `services/` | `analysis` (background jobs, cancellation, transactional persistence, rolling analysis of running captures), `auth` (users, sessions, TOTP), `notify` (webhook/syslog/email), `container` (wiring, retention, the escalation sweep timer, shutdown), `scheduler` (the interval timers shared by retention and the escalation sweep). |
| `reporting/` | Script-free HTML and JSON reports. |
| `api/v1/` | Route registry (also feeds OpenAPI), consistent error schema, pagination, endpoints. |
| `testdata/`, `evaluation/` | Pure-Python synthetic scenario generator and the evaluation harness. |

PCAP uploads and live captures share exactly one code path after the capture file exists: `services.analysis` -> `processing` -> `detection`.

## Live capture isolation

The API process never opens a raw socket. `LiveCaptureManager` starts `capture_helper.py` as a **separate subprocess**. The helper opens one `AF_PACKET` socket bound to the chosen interface, then (if running as root) drops to uid/gid 65534 before applying the validated filter and writing packets. Frames are truncated after the transport header, so payloads are not written to disk. Limits on seconds, packets and bytes are enforced inside the helper; it reports through a small JSON status file and exits with code 3 on a permission error. One capture runs at a time. The web application itself should run as an unprivileged user; grant `CAP_NET_RAW` to the Python binary or use `NETSHIELD_CAPTURE_HELPER_PREFIX="sudo -n"`.

## Data model (SQLite)

`projects`, `capture_sessions`, `analysis_jobs`, `devices`, `flows`, `traffic_buckets`, `protocol_stats`, `detection_rules`, `findings`, `incidents`, `incident_evidence`, `investigation_notes`, `behavioral_baselines`, `reports`, `audit_logs`, `settings`. Foreign keys are enforced, timestamps are UTC epoch seconds, and analysis results are rewritten in a single transaction so a failed or cancelled job never leaves partial data.

## Frontend

A dependency-free single-page app in `frontend/` (no build step): `js/main.js` (router, capture-scope selector, theme), `js/api.js`, `js/ui.js` (DOM helpers that only use `textContent`), `js/charts.js` and `js/topology.js` (hand-written SVG), and one module per page in `js/pages/`. Pages render off-screen and are swapped in when ready.

## Deviations from the original stack request (and why)

| Requested | Used | Reason |
|---|---|---|
| FastAPI | Starlette + pydantic | FastAPI was not installed and packages could not be installed in the build sandbox. |
| SQLAlchemy | stdlib `sqlite3` with an explicit schema | Same. |
| Scapy | Own pcap/pcapng reader and protocol parser | Same; also keeps the parser bounded and testable. |
| React, Vite, TypeScript, Cytoscape.js, Recharts | Vanilla ES modules, SVG | Same; none could be installed. |
| React Testing Library, ESLint, Prettier | Playwright browser tests; `node --check`; mypy; ruff (pinned and run in CI) | Same, except ruff, which is installed and used as the linter. |

Nothing here is a hidden fallback: each deviation is a conscious replacement documented in this file.
