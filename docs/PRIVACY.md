# Privacy

- **Local-first.** Analysis runs on your machine. The server makes **no outbound requests**; there is no telemetry, update check or cloud upload. The frontend loads no external fonts, scripts or images.
- **What is stored (SQLite + files under the data directory):** the uploaded capture file itself (until you delete it), per-flow metadata (addresses, ports, protocol, timing, byte/packet counts, TCP flags), per-device summaries (IP, MAC, scope, totals), DNS query **names** seen in unencrypted DNS (used by the DNS rule), findings, incidents, your notes, behavioural baselines (aggregate statistics per device), reports and an audit log.
- **What is not stored:** packet payloads. Live capture truncates each frame after its transport header (DNS keeps up to 300 bytes so names can be parsed) before writing; a test confirms a marker string sent over loopback never reaches the capture file. **Uploaded** PCAP files are stored as provided, so they contain whatever payloads they contain; delete them when finished.
- **Retention:** configurable in Settings (days; 0 = keep until deleted). If a retention period is set, expired captures are purged **when the server starts** and whenever you press `Purge expired captures now`. There is no periodic background deletion while the server is running.
- **Reports** include metadata and your notes, never payloads. Treat them as sensitive: addresses and DNS names can identify people and systems.
- The Settings page shows the server's own privacy flags (`payload_storage`, `external_telemetry`, `cloud_upload`) as returned by `/api/v1/settings`.
- Only analyse traffic you are authorised to monitor.
