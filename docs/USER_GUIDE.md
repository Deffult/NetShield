# User guide

Start NetShield (`make run`) and open <http://127.0.0.1:8000>. Sign in (first start: user `admin`, see [INSTALLATION](INSTALLATION.md); you must set a new password). Your role decides what you can do: **viewer** reads everything; **analyst** also uploads, analyzes, triages incidents, adds notes and creates reports; **admin** also runs live capture, deletes data, edits detection rules and settings, and manages users. Controls you are not allowed to use are hidden or disabled. The selector at the top right limits every page to one capture, or to all of them.

1. **Capture Manager -> Upload.** Choose or drop a `.pcap` / `.pcapng` file. Invalid files are rejected with a reason. Analysis starts automatically; the history table shows stage and progress and has Cancel, Re-analyze, Details and Delete. *Details* shows parse warnings (malformed, duplicate, unsupported link type) and any rule errors.
2. **Entity Timeline.** Type an address and see everything that address did across every capture you can read - its flows, the findings that name it and the incidents built from them - on one time axis, newest first, each row saying which capture it came from. It is an address, not a person: this build has no identity mapping.
3. **Overview.** Totals, traffic trend, protocol mix, findings by rule and severity, and recent incidents, all read from the database. With no analyzed capture it says so instead of showing zeros dressed up as data. At the top, **Sensor health** says whether the feeds behind those numbers are actually receiving: a feed that went quiet is called out in red, and a feed that was never started says "not watching" rather than looking green.
4. **Traffic Explorer.** Every field in a flow is a pivot: click the source or destination address in the table, or any field in the flow drawer, and the list filters to every flow that shares it. `GET /api/v1/flows/pivotable` is the list of fields a pivot can use, and it says which ones this build has no data for. *Flows* (search, IP, protocol, port, state, app protocol, UTC time range, sortable columns; click a row for details and any findings that cite the flow), *Devices*, and *Statistics* (traffic over time, protocols, parser diagnostics).
5. **Network Map.** Circles are internal addresses, squares external or other. Red with "!" are sources of findings; a dashed amber ring marks a target; dashed red links are mostly failed connections. Scroll to zoom, drag to pan, click a node for its flows, findings, incidents and busiest conversations.
6. **Threat Detection.** *Findings* with severity, rule, source, risk and confidence (click for indicators, measured values and the full score breakdown). *Rules & thresholds*: enable/disable, severity, parameters (validated server-side), reset to defaults; changes apply on the next analysis. *Behavioral baselines*: per-device status (cold start or established) and reset.
7. **Incidents.** Open one to see scores and how they were computed, a timeline (UTC), related devices, evidence findings (expand for indicators) and flows, suggested next steps (suggestions for an analyst; NetShield never blocks or changes anything), status control (new, investigating, resolved, closed), notes, and status history.
8. **Reports.** Generate an HTML (print-friendly, no scripts) or JSON report for one incident or a whole capture; view or download from the table. Use the browser's print dialog for PDF.
9. **Settings.** Everyone: change my password. Administrators: user accounts and roles, live-capture defaults, retention and purge, read-only server limits and privacy flags, and the audit log (who did what, including failed sign-ins).

## Indicators of compromise (IOC)

**Threat Detection -> Indicators** holds the list that rule NS-R010 matches against: single IPs, CIDR networks and domains (a domain also matches its subdomains in DNS queries). Administrators add one entry or paste a list (one `value[,note]` per line, up to 5,000 lines, kind detected automatically; invalid lines are reported back, not silently dropped). The list applies to the **next** analysis, so use *Re-analyze* after changing it. A match means a listed indicator was contacted; it does not prove compromise, and the result is only as good as the list. NetShield ships no feed and does not download one.

## MITRE ATT&CK context

Findings, incidents, the rule list and the SIEM export show ATT&CK technique chips (for example T1046 Network Service Discovery for a port scan). **Threat Detection -> ATT&CK mapping** lists which techniques each shipped rule is consistent with and which rules have no mapping (NS-R006, NS-R010, NS-R011, NS-R015, NS-R020, NS-B001 and the three imported-alert rules NS-X001 to NS-X003 are left unmapped on purpose, each for the reason the rule module gives). The mapping means "this pattern is consistent with that technique", never "that technique was used", and it is **not** a claim of coverage of the ATT&CK matrix.

## Two-step verification (MFA)

**Settings -> Two-step verification -> Set up.** Add the displayed key to an authenticator app (time-based, 6 digits, 30 s; no QR code is drawn, so type the key or open the link on the phone), enter the current code to confirm, and **save the eight recovery codes**: they are shown once and each works once. From then on sign-in asks for a code after the password. A code can be used only once; five wrong codes lock the account like five wrong passwords. To turn it off you need your password and a current or recovery code. A user who lost both can be reset by an administrator (**Settings -> Users -> Reset MFA**), which also signs them out everywhere.

## HTTPS

Set `NETSHIELD_TLS_CERT` and `NETSHIELD_TLS_KEY` to PEM files before starting (`scripts/make_self_signed_cert.sh host-or-ip` makes a lab pair; browsers warn about self-signed certificates). NetShield then serves HTTPS only, sends HSTS and marks the session cookie `Secure`. It refuses to start if the files are missing, mismatched or only one is given.

## Importing Suricata and Zeek alerts

In **Capture Manager -> Details** on an analyzed capture, use *External detector alerts*: choose a Suricata `eve.json` (alert events), or a Zeek `notice.log` / `intel.log` (JSON or TSV), from the same traffic. Alerts become findings (NS-X001 Suricata, NS-X002 Zeek), are scored, and correlate with NetShield's own findings into the same incident when they involve the same host within 120 s; independent agreement raises the incident's risk. Alerts more than 5 minutes outside the capture's time range are rejected and counted; unreadable lines are counted and the first few reasons are shown. A new import from the same tool replaces the previous one. NetShield does **not** run Suricata or Zeek and does not verify their verdicts. Use the rules' `ignore_signatures` parameter (sid or exact signature text) to silence noisy signatures. Needs the analyst role; removing alerts needs admin.

## Notifications

**Settings -> Notifications** (admin only). Add a channel: *webhook* (JSON POST, signed with `X-NetShield-Signature: sha256=HMAC(secret, timestamp + "." + body)`), *syslog* (UDP or TCP, CEF payload) or *email* (SMTP, optional STARTTLS/login). Each channel has a minimum risk score. A message is sent **once per incident**, only for incidents with status *new*; use **Test** to send a test message. Secrets are masked after saving. Failures are retried once and shown in the delivery log.

## Threat-intelligence feeds

**Threat Detection -> Indicators -> Feeds**: choose a file (plain list, abuse.ch-style CSV, MISP JSON or STIX 2 bundle), give the feed a name and a lifetime in days, import. Re-importing the same name replaces that feed's entries; manual entries are never overwritten; expired entries are ignored. NetShield does not download feeds by itself.

## TLS clients

**Traffic Explorer -> TLS clients** lists JA3 fingerprints with host count, handshakes and server names (SNI). Rule NS-R011 flags configured known-bad fingerprints and, at low risk, a fingerprint used by a single device. A JA3 identifies a client implementation, not malicious intent.

## Rolling analysis during live capture

While a live capture runs, NetShield analyses a snapshot every `NETSHIELD_LIVE_ROLLING_SECONDS` (default 30, `0` = off, minimum 5). Incidents appear in the list before the capture ends and can trigger notifications. Interim results are replaced by the final analysis after you stop; behavioural baselines are updated only by the final analysis.

## Exporting to a SIEM

**Reports -> SIEM export** downloads findings and/or incidents as **CEF** (one line per event) or **JSON lines** (an ECS-like shape; scores are marked `netshield.scores_are_heuristic: true`). Filter by capture, project or minimum risk. At most 50,000 events are returned per download; the `X-NetShield-Truncated` header says when the limit was hit. Any signed-in user can export; every export is written to the audit log. Values are escaped for the target format and control characters are replaced, so hostile packet content cannot inject extra fields or lines. This export is a file download; the separate syslog export can also forward (`/api/v1/export/syslog?send=1`), and the OpenSearch export pushes to a cluster when you ask it to.

## Live capture

Capture Manager -> *Live capture*: choose an interface, optionally a filter (`tcp and port 443`, `udp port 53`, `host 10.0.0.5 or arp`; invalid filters are rejected), optional limits, tick the authorisation box, **Start capture**. Counters update every second. **Stop capture** (or a limit being reached) triggers analysis automatically. Only capture on networks you are authorised to monitor.

## Reading scores

*Risk* is how harmful the activity could be if it were malicious; *Confidence* is how strongly the evidence supports the detection. Both are 0-100 heuristics, not probabilities. An incident with low confidence is a lead to check, not a conclusion.
