# Demo guide (about 6 minutes)

Every command below was run end to end from a clean copy of the repository during development; the outputs quoted are the real ones. All findings come from the detection engine analysing the generated PCAPs. Nothing is inserted by hand.

## 0. Setup

```bash
make install            # once (needs network); or: pip install -r backend/requirements.txt
make demo-data          # writes data/samples/*.pcap + manifest.json (byte-for-byte reproducible, seed 1)
make run                # NetShield on http://127.0.0.1:8000
```

`data/samples/manifest.json` records the ground truth for each scenario (what each synthetic capture contains), so you can show that the detector is not told the answer.

| File | Contents | Expected |
|---|---|---|
| `01_normal_browsing.pcap` | six hosts, DNS + HTTPS | no findings |
| `02_port_scan.pcap` | .14 SYN-scans ports 1-1000 on .20 | NS-R001 |
| `03_host_scan.pcap` | .13 probes tcp/445 across the /24 | NS-R002 |
| `04_dns_anomaly.pcap` | .12 random long subdomains, 90% NXDOMAIN | NS-R003 |
| `05_beacon.pcap` | .11 calls 203.0.113.250:8443 every 30 s | NS-R004 |
| `06_arp_spoof.pcap` | .15 claims the gateway IP | NS-R005 |
| `07_traffic_volume.pcap` | .10 suddenly fans out with heavy upload | NS-R006 |
| `08_benign_periodic.pcap` | NTP + jittery HTTPS polling | **no findings** (benign periodic) |
| `09_benign_high_volume.pcap` | one big download | **no findings** (benign volume) |
| `10_mixed.pcap` | normal traffic + scan, DNS anomaly, beacon, ARP spoof | 4 incidents |
| `11_exfiltration.pcap` | .12 uploads ~30 MB to 203.0.113.99 | NS-R007 |
| `12_brute_force.pcap` | .14 makes 40 SSH sessions to .20 | NS-R008 |
| `13_lateral_movement.pcap` | .15 reaches 8 hosts over SMB/RDP | NS-R009 |
| `14_slow_scan.pcap` | .13 probes 60 ports over ~20 minutes | NS-R001 (slow pass) |
| `15_arp_attacker_first.pcap` | the attacker announces first | NS-R005 names the attacker |
| `16_ioc_contact.pcap` | contacts 203.0.113.66 and update-check.badcdn.test | NS-R010 only after adding both as indicators (Detection -> Indicators) |
| `17_benign_symmetric_transfer.pcap`, `18_benign_admin_work.pcap` | large two-way transfer; admin host on SMB/RDP | **no findings** (benign) |
| `19_tls_fingerprints.pcap` | three TLS clients, one rare | **NS-R011** on 192.168.1.15 only (low) |
| `20_benign_tls_shared.pcap` | TLS clients shared by many hosts | **no findings** (benign) |
| `21_tls_sni_ioc.pcap` | HTTPS to a listed domain, no DNS | **NS-R010** via SNI (after adding the domain as an IOC) |

## 1. Walkthrough in the UI

1. **Overview** is empty and says so ("No analyzed captures yet").
2. **Capture Manager -> Upload** `data/samples/10_mixed.pcap`. Watch the progress (parsing, detecting, persisting). Open *Details* to show 0 malformed packets.
3. **Overview**: 12,529 packets, 2,234 flows, 31 devices, 8 findings, 4 open incidents; traffic trend with the scan burst; protocol mix; findings by rule.
4. **Traffic Explorer**: filter IP `192.168.1.14`, sort by bytes, click a flow (shows which findings cite it).
5. **Network Map**: four red "!" sources, dashed amber rings on targets, the dashed red link is the failed scan traffic. Click `192.168.1.14` -> *View flows*.
6. **Incidents**: four incidents, one per actor (not one per finding): `192.168.1.14` reconnaissance (3 findings, risk 77.7 / confidence 80.3), `192.168.1.15` man-in-the-middle, `192.168.1.11` command-and-control, `192.168.1.12` DNS anomaly. Open the first.
7. **Incident detail**: score breakdowns (note risk and confidence differ and both say "heuristic"), timeline in UTC, evidence findings (expand to see indicators with thresholds), evidence flows, suggested next steps (suggestions only). Set status to *Investigating*, add a note.
8. **Reports**: generate the HTML report, open it (no scripts, print-friendly), print to PDF; generate the JSON report.
9. **Show the honest side:** upload `08_benign_periodic.pcap` and `09_benign_high_volume.pcap`: zero incidents. Then open `docs/EVALUATION.md` and show the evasion table (what it misses).
10. **Threat Detection -> Rules:** change `NS-R001` `min_unique_ports` to 2000, save, *Re-analyze* the port-scan capture: the NS-R001 finding disappears (the behavioural NS-B001 and NS-R006 findings for the same host remain, which is why correlation uses independent sources). Reset to defaults and re-analyze to bring it back. All of this was checked against the shipped sample.

## 2. Live capture (loopback, optional; Linux, needs raw-socket permission)

In **Capture Manager -> Live capture** choose `lo`, filter `tcp and port 9099`, tick the authorisation box, *Start capture*. In a terminal generate traffic:

```bash
python3 - <<'PY'
import socket, threading, time
srv = socket.socket(); srv.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1); srv.bind(("127.0.0.1", 9099)); srv.listen(20)
def acc():
    srv.settimeout(4)
    try:
        while True:
            c, _ = srv.accept(); c.recv(64); c.sendall(b"pong"); c.close()
    except OSError: pass
threading.Thread(target=acc, daemon=True).start()
for _ in range(30):
    s = socket.create_connection(("127.0.0.1", 9099)); s.sendall(b"ping"); s.recv(16); s.close(); time.sleep(0.03)
PY
```

Counters update live. *Stop capture*: it is analysed through the same pipeline. Measured in the clean-copy run: 300 packets kept, 30 flows, 0 malformed, helper had dropped privileges, stop reason `stopped`. (No findings are expected from benign loopback traffic.)

## 3. The same flow over HTTP (no browser)

```bash
B=http://127.0.0.1:8000/api/v1
curl -s -F file=@data/samples/10_mixed.pcap $B/captures/upload          # returns capture id and job_id
curl -s $B/analysis/1                                                   # poll until status=completed
curl -s "$B/incidents?sort=risk&order=desc"                             # four incidents
curl -s -X PATCH -H 'Content-Type: application/json' -d '{"status":"investigating"}' $B/incidents/3
curl -s -X POST  -H 'Content-Type: application/json' -d '{"incident_id":3,"format":"html"}' $B/reports
```

Observed incidents from the clean-copy run: #3 high 77.7/80.3 (.14), #4 high 73.8/64.4 (.15), #1 medium 56.7/64.1 (.11), #2 medium 56.1/79.8 (.12).

## 4. Talking points

Explainability (every score has a breakdown), restraint (benign periodic and benign high-volume traffic stay quiet; `Confidence` is capped at 95), privacy (no payloads, no telemetry), and honesty (EVALUATION.md and LIMITATIONS.md list the misses).
