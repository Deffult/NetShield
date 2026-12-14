# Known limitations

This is an MVP for demonstration and learning. It is **not production-ready** and has not been reviewed by a third party.

## Detection quality

- **Evaluated only on synthetic data written by the same author as the rules.** Near-perfect scores in EVALUATION.md demonstrate that the rules do what they were designed to do on those traffic shapes, not real-world accuracy. No real-world capture was evaluated.
- **Evasion probes (documented in EVALUATION.md) show real misses:** jittered beacons (robust CV above ~15%), slow DNS exfiltration, bulk uploads below ~20 MB or split across many destinations, slow brute force and slow lateral movement (below the per-window attempt counts) were **not detected**. Slow port and host scans *are* now caught by a 30-minute slow pass; that pass can be disabled and costs more false-positive risk on busy hosts.
- **One false positive in the latest evaluation:** a benign host polling one HTTPS server every ~55 s was flagged by NS-R004. Timing-only beacon detection cannot separate this from malware; the finding text says so.
- **New rules NS-R007 to NS-R010 are indicators, not verdicts:** NS-R007 sees volume only (no content), NS-R008/NS-R009 need allow-lists for legitimate admin or scanner hosts, and NS-R010 is only as good as the indicator list the operator supplies (no feed is bundled).
- **ARP attribution:** ownership is decided by solicited replies, then IP traffic sourced by each MAC, then (weakest) first seen. When only first-seen is available (no requests, replies or traffic from either MAC), an attacker already present at capture start can still be mis-attributed; the finding then says so explicitly and lowers its quality.
- **NS-R002 evidence is widened:** the evidence window is a sliding episode that includes all the source's flows in that span, so benign flows shortly before a scan can appear in the finding's time range and host count. Device-level detection is unaffected.
- **Thresholds are fixed defaults tuned during development** on a few synthetic seeds (disclosed in EVALUATION.md). They will need adjustment on real networks. Legitimate scanners, monitoring tools, update checkers and CDNs can trigger rules.
- Encrypted DNS (DoH/DoT) is invisible to NS-R003. TLS payloads are never inspected. Detection of periodicity inside a single long-lived connection is not implemented.
- Risk and confidence are heuristic scores, not calibrated probabilities; no calibration was performed.
- Baselines are only as good as the traffic they are built from; a device already misbehaving at first sight contaminates its own baseline. There is no periodicity metric in the baseline.

## Processing and scale

- Analysis is **batch**: a live capture is recorded, then analysed after it stops. There is no real-time alerting, so online alert latency was **not evaluated**.
- Measured on one 2-CPU sandbox: ~60k packets/s end-to-end on the scenario set, ~42k packets/s and ~313 MB peak RSS for a 1M-packet / 20k-flow capture. Memory grows roughly 300 MB per million packets of this shape; the per-job packet cap (`NETSHIELD_MAX_PACKETS`, default 2,000,000) and active-flow cap exist to bound it.
- Classic pcap is written by the live helper; there is no PCAPNG writer. IP fragments are not reassembled. Only the link types listed in the Capture Manager are parsed.

## Product

- **Authentication is basic.** Local accounts with three roles (viewer, analyst, admin), scrypt password hashes, server-side sessions, login throttling and an audit log. There is **no SSO / LDAP / OIDC, no MFA, no password expiry or history, and no TLS termination** (put it behind an HTTPS reverse proxy). Sessions are fixed-length (`NETSHIELD_SESSION_HOURS`), not idle-timeout. The login throttle is in memory (reset on restart). Data is **not** separated per user or team: every signed-in user sees every capture.
- Live capture: Linux only (`AF_PACKET`), one capture at a time, needs `CAP_NET_RAW` or a sudo prefix, tested only on loopback as root (with privilege drop) in the sandbox. Not tested on physical interfaces, other kernels, or as a non-root user with file capabilities.
- Retention purge runs at startup or on demand, not continuously.
- The frontend is hand-written vanilla JavaScript with SVG charts and a simple force layout; it is tested in Chromium only, and the map is meant for hundreds, not tens of thousands, of nodes (the API caps edges).

## Platform

Developed and tested only on Python 3.13 on Linux. Python 3.11/3.12 are the intended minimum but were **not tested**.

## Docker

The Dockerfiles and Compose file were **never built or run** (no Docker daemon was available). Only `docker compose config` validation was performed. Live capture in Docker is intentionally not provided: a non-root container user does not receive added capabilities in its effective set, and running the web app as root to get around that would contradict the isolation requirement.

## Tooling not used

FastAPI, SQLAlchemy, Scapy, React, Vite, TypeScript, Cytoscape.js, Recharts, Ruff, ESLint and Prettier were not available and could not be installed in the build environment, so equivalents were written or substituted (see ARCHITECTURE.md). No ruff/ESLint/Prettier linting was run; mypy (0 errors) and `node --check` were. `package-lock.json` exists but the frontend has no dependencies.
