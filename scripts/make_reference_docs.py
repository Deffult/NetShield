#!/usr/bin/env python3
"""Generate docs/API.md and docs/DETECTION_RULES.md from the code (route registry, rule metadata, scoring module)."""
import json
import sys
from pathlib import Path

root = Path(__file__).resolve().parent.parent
sys.path.insert(0, str(root / "backend"))
import app.main  # noqa: E402,F401  (registers all routes)
from app.api.v1.endpoints.system import openapi_doc  # noqa: E402
from app.core.config import VERSION  # noqa: E402
from app.detection import scoring  # noqa: E402
from app.detection.engine import ALL_RULES  # noqa: E402

doc = openapi_doc()
L = [f"# NetShield REST API (v{VERSION})\n", "Generated from the route registry by `scripts/make_reference_docs.py`. The same data is served live at `/api/v1/openapi.json` and `/api/v1/docs`.\n",
     "Base path: `/api/v1`. Bodies are JSON unless noted. Every endpoint except those marked `public` requires sign-in: a browser session cookie (state-changing requests then also need the header `X-NetShield-CSRF: 1`) or `Authorization: Bearer <token>` from `POST /auth/login`. The *Role* column is the minimum role: viewer < analyst < admin (see SECURITY.md). The schema and docs pages (`/api/v1/openapi.json`, `/api/v1/docs`) are public.\n"]
L.append("## Conventions\n")
L.append("""- **Errors** always use one schema: `{"error": {"code": "...", "message": "...", "details": ...}}`. Codes seen: `validation_error` (422), `not_found` (404), `conflict` (409), `payload_too_large` (413), `invalid_capture` (422), `capture_error` (409), `bad_multipart` (400), `internal_error` (500), `unauthenticated` (401), `invalid_credentials` (401), `too_many_attempts` (429, with `Retry-After`), `forbidden` (403), `csrf_check_failed` (403), `password_change_required` (403).
- **Pagination**: list endpoints take `page` (from 1) and `page_size` (1-200) and return `{items, total, page, page_size, pages}`.
- **Sorting**: `sort` (whitelisted per endpoint, anything else is a 422) and `order` (`asc`|`desc`). SQL is always parameterised.
- **Times** are epoch seconds (UTC, float).
- **Heuristic scores**: `risk_score` and `confidence_score` are 0-100 heuristics, not probabilities, and always come with a `score_breakdown`.

### List filters and sort keys

| Endpoint | Filters | `sort` keys |
|---|---|---|
| `GET /captures` | `project_id`, `status`, `source` (pcap/live) | created, name, packets, status |
| `GET /flows` | `capture_id`, `project_id`, `proto`, `src_ip`, `dst_ip`, `dst_port`, `state`, `app_proto`, `ip` (src or dst), `port`, `q` (text), `time_from`, `time_to` | time, bytes, packets, src, dst, dport, proto, duration |
| `GET /devices` | `capture_id`, `project_id`, `scope` | ip, bytes_out, bytes_in, packets, last_seen |
| `GET /findings` | `capture_id`, `project_id`, `rule_id`, `severity`, `src_ip`, `incident_id`, `min_risk` | time, risk, confidence, severity, rule |
| `GET /incidents` | `capture_id`, `project_id`, `status`, `severity`, `category` | time, risk, confidence, severity, status, updated |
| `GET /reports` | - | created |

### Main request bodies

- `POST /projects`, `PATCH /projects/{id}`: `{name, description}`
- `POST /captures/upload`: `multipart/form-data` with `file` (required), `project_id`, `auto_analyze` (default true). Size-limited, magic-byte validated, stored under a server-generated name.
- `POST /captures/live/start`: `{interface, authorized: true, capture_filter?, name?, max_seconds?, max_packets?, project_id?}`. `authorized` must be `true`.
- `POST /captures/live/stop`: `{capture_id}`
- `PATCH /incidents/{id}`: `{status: new|investigating|resolved|closed}`; `POST /incidents/{id}/notes`: `{body, author?}` (with sign-in on, the author is always the signed-in user and `author` is ignored)
- `POST /auth/login`: `{username, password}` returns `{token, role, must_change, expires_in}` and sets the cookie; `POST /auth/change-password`: `{current_password, new_password}`; `GET|POST /users`, `PATCH|DELETE /users/{id}`: admin only (`{username, password, role}` / `{role?, enabled?, password?}`)
- `PATCH /detection-rules/{id}`: `{enabled?, severity?, params?, reset_params?}`; unknown or out-of-range params are rejected with 422.
- `POST /reports`: `{capture_id | incident_id, format: json|html}`; download with `GET /reports/{id}/download` (add `?inline=1` to view HTML in the browser).
- `PATCH /settings`: `{live_max_seconds?, live_max_packets?, retention_days?}`; `POST /maintenance/purge`; `GET|DELETE /baselines` (`?device_ip=` to reset one device).

## Endpoints\n""")
L.append("| Method | Path | Summary | Tag | Role |\n|---|---|---|---|---|")
for path, ops in sorted(doc["paths"].items()):
    for m, op in ops.items():
        # a summary is prose and may name a query parameter with alternatives in it (`?source=suricata|zeek`); an
        # unescaped pipe there ends the cell and splits the row, so it is escaped before it reaches the table.
        summary = op.get("summary", "").replace("|", "\\|")
        L.append(f"| {m.upper()} | `{path}` | {summary} | {', '.join(op.get('tags', []))} | {op.get('x-required-role', '')} |")
(root / "docs" / "API.md").write_text("\n".join(L) + "\n")

D = ["# Detection rules, behavioural analysis and scoring\n", "Generated by `scripts/make_reference_docs.py` from the rule definitions (description, defaults, limitations) so it cannot drift from the code. "
     "Every rule is an *indicator*: it says that something matches a pattern, never that an attack is confirmed.\n",
     "All thresholds are editable per project on the **Threat Detection → Rules** page or via `PATCH /detection-rules/{id}`; changes apply to the next analysis.\n"]
LOGIC = {
    "NS-R001": "Sliding window per (source, target host). Fires when unique destination ports >= `min_unique_ports` within `window_seconds` **and** either the failed/rejected share >= `min_failed_ratio` or the share of near-empty flows >= `min_low_data_ratio`, at a rate of at least `min_rate_per_sec`. A host that merely opens many ports it actually uses (busy client) fails the failed/low-data gate.",
    "NS-R002": "Sliding window per source over non-multicast/broadcast destinations. Fires when unique destination hosts >= `min_unique_hosts` and the unanswered share >= `min_unanswered_ratio`. Many hosts that all answer is ordinary fan-out (CDN, proxy) and is not reported. Evidence flows include everything the source did during the matched window, so benign flows just before a scan can be included (see LIMITATIONS.md).",
    "NS-R003": "Per client and window, five indicators are evaluated: query rate, NXDOMAIN ratio, unique subdomains of one base domain, long names, high-entropy labels. **At least `min_indicators` (2) must hold.** Name length alone never triggers. **Slow pass (`slow_enabled`):** for sources not already flagged, per (client, base domain), a sliding `slow_window_seconds` window; fires when it holds >= `slow_min_unique_subdomains` unique names **and** >= `min_entropy_share` of them have a high-entropy first label. Volume of unique names alone (CDNs, blocklists) never fires. Designed for tunnelling that stays below the per-window rate.",
    "NS-R004": "Per (source, destination, port) with >= `min_connections` connections: robust CV (MAD-based) of inter-arrival times <= `max_robust_cv`, **and** at least `min_regular_fraction` of intervals within `regular_tolerance` of the median (guards against chance clusters), with a benign-port exclusion list. Size consistency and destination rarity adjust confidence only. **Jitter gate (`jitter_enabled`):** if the strict gate fails, a run of at least `jitter_min_connections` connections is still accepted when robust CV <= `jitter_max_robust_cv`, >= `jitter_min_fraction` of intervals lie within +-`jitter_band` of the median, **and** transfer sizes are uniform (`max_size_cv`). Aimed at beacons with random jitter; human browsing has heavy-tailed gaps and varied sizes.",
    "NS-R005": "Decides which MAC owns the IP in this order: (1) the MAC that sent unique-top solicited replies to requests, (2) the MAC that sourced IP traffic for that address (`min_traffic_packets`), (3) the first MAC seen (weakest; the finding then carries an 'inverted' caveat and lower quality). A competing announcement from another MAC is a conflict; repeated, unsolicited, or multi-victim conflicts raise indicators. VRRP virtual MACs are ignored.",
    "NS-R006": "Per device, 10 s windows compared with the preceding `lookback_windows` windows of the same capture using a robust z-score (median/MAD). Needs >= `min_families` independent metric families (volume, connections, destinations, protocol mix) to deviate at once, with absolute floors so tiny absolute changes never fire.",
    "NS-R007": "Per (internal source, external destination), TCP flows are merged into sessions separated by `session_gap_seconds`. Fires when a session's outbound bytes >= `min_out_bytes`, the outbound:inbound ratio >= `min_out_in_ratio` and the session lasts >= `min_duration_seconds`. Destinations in `allow_destinations` are skipped. Many small uploads or uploads split across destinations stay below the threshold. **Aggregate pass (`agg_enabled`):** per internal source (not allow-listed via `allow_sources`/`allow_destinations`) and not already flagged, within `agg_window_seconds`: destinations that each received >= `agg_min_dest_bytes` count; fires when >= `agg_min_destinations` such destinations together received >= `agg_min_total_bytes`, the out/in ratio is >= `min_out_in_ratio`, and no single destination reaches `min_out_bytes` (otherwise the per-destination pass owns it).",
    "NS-R008": "Per (source, target host, authentication port): within `window_seconds` at least `min_attempts` connections, of which >= `min_short_ratio` are short-lived and >= `min_completed_ratio` completed the TCP handshake (a rejected/unanswered burst is a scan, not a credential attack). Sources in `allow_sources` are skipped. Slower guessing evades it. **Slow pass (`slow_enabled`):** episodes of >= `slow_min` attempts within `slow_window_seconds` that do not overlap a fast episode, subject to the same short-session and completed-ratio gates.",
    "NS-R009": "Per source: within `window_seconds` at least `min_hosts` distinct internal hosts reached on administrative ports (SMB, RDP, WinRM, SSH, ...) with >= `min_completed_ratio` completed handshakes. Sources in `allow_sources` (admin or management hosts) are skipped. **Slow pass (`slow_enabled`):** episodes reaching >= `slow_min` distinct hosts within `slow_window_seconds` that do not overlap a fast episode, with the same completed-ratio gate. `allow_sources` still applies.",
    "NS-R010": "Matches destination IPs (exact or CIDR) and DNS query names (domain and subdomains) against the analyst-managed indicator list. With `ignore_unanswered_connections` on, a connection attempt that never got a reply is not reported. A match says a listed indicator was contacted, not that the host is compromised; the list quality decides the result.",
    "NS-R011": "Every TLS ClientHello that fits in one TCP segment is parsed (no reassembly, no QUIC) into a JA3 hash (GREASE removed), SNI, version and ALPN. A fingerprint in `known_bad_ja3` fires with rule severity high (risk reaches medium or above). With `rare_enabled`, a fingerprint seen from <= `rare_max_devices` device, with >= `rare_min_handshakes` handshakes, while >= `rare_min_devices` devices are present in the capture, fires as low severity (risk stays below 40). A JA3 identifies a TLS *client implementation*, not intent: updated browsers, scripts and security tools all differ.",
    "NS-X001": "Not a traffic rule. Alerts imported from a Suricata `eve.json` for this capture are grouped per (host, signature id, signature). The host is the internal side of the alert (the victim for an inbound attack). Magnitude comes from Suricata's own severity (1 high to 3 low), breadth from the number of peers, and technique ids in the alert metadata are shown as ATT&CK chips. `ignore_signatures` (sids or exact signature text) silences noisy signatures; `min_alerts` raises the bar. NetShield does not verify the match.",
    "NS-X002": "Not a traffic rule. Records from a Zeek `notice.log` (JSON or TSV) or `intel.log` imported for this capture are grouped per (host, note). Same scoring approach and `ignore_signatures` / `min_alerts` parameters as NS-X001; Zeek notices carry no severity, so all score as medium. Other Zeek logs are not read.",
    "NS-X003": "Not a traffic rule. `POST /api/v1/captures/{id}/syslog-alerts` imports the stored syslog events whose header timestamp falls inside the capture's window (+/- 5 minutes) and re-analyses, and those events are grouped per (sending host, message id, message). The entity is the datagram's source address; the destination is empty because a syslog line carries none. Magnitude comes from the sender's own severity mapped to a coarse scale (0-3 highest, 4 middle, 5-7 lowest), breadth from the number of peers, and `ignore_signatures` (message ids or exact message text) and `min_alerts` work as they do for NS-X001. NetShield does not verify the message.",
    "NS-R022": "Matches a connection from an internal host to a known cloud instance metadata address (169.254.169.254, fd00:ec2::254, 100.100.100.200, 169.254.170.2, 169.254.169.123). Every connection is counted and the endpoint's provider is named; `min_requests` sets how many are needed and `allow_sources` silences a known agent by address. The rule sees addresses, not payloads, so the requested path is not evaluated: it cannot tell an authorised agent from an attacker who has landed on the host.",
    "NS-B001": "Compares each window with the device's persisted baseline (earlier captures of the project) plus leave-one-out within the capture (exact up to 60 windows; a trimmed global reference above that). Cold start below `min_windows`. Only access-pattern metrics (destinations, ports, connections, DNS queries) can create a finding; volume-only deviations are context. Windows near findings are excluded when baselines are updated, to limit contamination. Baselines can be reset per device or globally.",
}
for cls in ALL_RULES:
    r = cls() if isinstance(cls, type) else cls
    D += [f"## {r.id} - {r.name}\n", f"- **Category:** {r.category}\n- **Default severity:** {r.severity}\n", f"**What it looks for.** {r.description}\n", f"**Logic.** {LOGIC.get(r.id, 'Logic is described in the rule module; this generator has no entry for it yet.')}\n",
          "**Default parameters** (`default_params`):\n", "```json\n" + json.dumps(r.default_params, indent=2) + "\n```\n", f"**Limitations.** {r.limitations}\n"]
D.append("## Risk and confidence scoring\n")
D.append("Risk and confidence are separate. **Risk**: how harmful the activity could be if it is malicious. **Confidence**: how strongly the observed evidence supports the detection. "
         "Both are **heuristic scores from 0 to 100, not calibrated probabilities**; no calibration against real incident data has been performed. Every finding and incident returns its additive `score_breakdown`, and the UI shows it.\n")
D.append("```\n" + (scoring.__doc__ or "").split("Finding level", 1)[1].join(["Finding level", ""]).strip() + "\n```\n")
D.append(f"- Severity weights: `{json.dumps(scoring.SEVERITY_WEIGHT)}`\n- Risk bands (minimum risk -> band): `{scoring.RISK_BANDS}`\n- Confidence is capped at **{scoring.MAX_CONFIDENCE:.0f}** at every level.\n- Sources counted as one independent source: `{json.dumps(scoring.SOURCE_GROUP)}`\n")
D.append("## Correlation\n")
D.append("Findings are grouped per entity (source address) and time cluster using a 120 s window. Different entities are never merged. Re-analysing a capture updates incidents in place (matched by category and source), so analyst status and notes are preserved and duplicates are not created. Original findings stay individually accessible. The incident timeline lists each finding start/end and each supporting flow once, with the rules that cite it.\n")
(root / "docs" / "DETECTION_RULES.md").write_text("\n".join(D) + "\n")
print("wrote docs/API.md, docs/DETECTION_RULES.md")
