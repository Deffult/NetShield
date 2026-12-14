# User guide

Start NetShield (`make run`) and open <http://127.0.0.1:8000>. Sign in (first start: user `admin`, see [INSTALLATION](INSTALLATION.md); you must set a new password). Your role decides what you can do: **viewer** reads everything; **analyst** also uploads, analyzes, triages incidents, adds notes and creates reports; **admin** also runs live capture, deletes data, edits detection rules and settings, and manages users. Controls you are not allowed to use are hidden or disabled. The selector at the top right limits every page to one capture, or to all of them.

1. **Capture Manager -> Upload.** Choose or drop a `.pcap` / `.pcapng` file. Invalid files are rejected with a reason. Analysis starts automatically; the history table shows stage and progress and has Cancel, Re-analyze, Details and Delete. *Details* shows parse warnings (malformed, duplicate, unsupported link type) and any rule errors.
2. **Overview.** Totals, traffic trend, protocol mix, findings by rule and severity, and recent incidents, all read from the database. With no analyzed capture it says so instead of showing zeros dressed up as data.
3. **Traffic Explorer.** *Flows* (search, IP, protocol, port, state, app protocol, UTC time range, sortable columns; click a row for details and any findings that cite the flow), *Devices*, and *Statistics* (traffic over time, protocols, parser diagnostics).
4. **Network Map.** Circles are internal addresses, squares external or other. Red with "!" are sources of findings; a dashed amber ring marks a target; dashed red links are mostly failed connections. Scroll to zoom, drag to pan, click a node for its flows, findings, incidents and busiest conversations.
5. **Threat Detection.** *Findings* with severity, rule, source, risk and confidence (click for indicators, measured values and the full score breakdown). *Rules & thresholds*: enable/disable, severity, parameters (validated server-side), reset to defaults; changes apply on the next analysis. *Behavioral baselines*: per-device status (cold start or established) and reset.
6. **Incidents.** Open one to see scores and how they were computed, a timeline (UTC), related devices, evidence findings (expand for indicators) and flows, suggested next steps (suggestions for an analyst; NetShield never blocks or changes anything), status control (new, investigating, resolved, closed), notes, and status history.
7. **Reports.** Generate an HTML (print-friendly, no scripts) or JSON report for one incident or a whole capture; view or download from the table. Use the browser's print dialog for PDF.
8. **Settings.** Everyone: change my password. Administrators: user accounts and roles, live-capture defaults, retention and purge, read-only server limits and privacy flags, and the audit log (who did what, including failed sign-ins).

## Indicators of compromise (IOC)

**Threat Detection -> Indicators** holds the list that rule NS-R010 matches against: single IPs, CIDR networks and domains (a domain also matches its subdomains in DNS queries). Administrators add one entry or paste a list (one `value[,note]` per line, up to 5,000 lines, kind detected automatically; invalid lines are reported back, not silently dropped). The list applies to the **next** analysis, so use *Re-analyze* after changing it. A match means a listed indicator was contacted; it does not prove compromise, and the result is only as good as the list. NetShield ships no feed and does not download one.

## Exporting to a SIEM

**Reports -> SIEM export** downloads findings and/or incidents as **CEF** (one line per event) or **JSON lines** (an ECS-like shape; scores are marked `netshield.scores_are_heuristic: true`). Filter by capture, project or minimum risk. At most 50,000 events are returned per download; the `X-NetShield-Truncated` header says when the limit was hit. Any signed-in user can export; every export is written to the audit log. Values are escaped for the target format and control characters are replaced, so hostile packet content cannot inject extra fields or lines. The export is a file download only; NetShield does not push to any system.

## Live capture

Capture Manager -> *Live capture*: choose an interface, optionally a filter (`tcp and port 443`, `udp port 53`, `host 10.0.0.5 or arp`; invalid filters are rejected), optional limits, tick the authorisation box, **Start capture**. Counters update every second. **Stop capture** (or a limit being reached) triggers analysis automatically. Only capture on networks you are authorised to monitor.

## Reading scores

*Risk* is how harmful the activity could be if it were malicious; *Confidence* is how strongly the evidence supports the detection. Both are 0-100 heuristics, not probabilities. An incident with low confidence is a lead to check, not a conclusion.
