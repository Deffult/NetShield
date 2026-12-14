"""Self-contained, print-friendly HTML report (no scripts, no external resources; all values escaped)."""
from __future__ import annotations

import html
import time
from typing import Any

CSS = """body{font:14px/1.5 system-ui,Segoe UI,sans-serif;color:#111;max-width:980px;margin:24px auto;padding:0 16px}
h1{font-size:22px}h2{font-size:17px;border-bottom:1px solid #ccc;padding-bottom:4px;margin-top:28px}h3{font-size:15px}
table{border-collapse:collapse;width:100%;margin:8px 0;font-size:13px}th,td{border:1px solid #ccc;padding:4px 8px;text-align:left;vertical-align:top}th{background:#f1f3f5}
.sev{display:inline-block;padding:1px 8px;border-radius:10px;font-weight:600;font-size:12px;border:1px solid #888}
.critical{background:#ffd6d6}.high{background:#ffe3c2}.medium{background:#fff3b8}.low{background:#dff3d9}.info{background:#e6eefb}
.note{background:#f6f6f6;border-left:4px solid #888;padding:8px 12px;margin:12px 0}.small{color:#555;font-size:12px}
@media print{body{margin:0}h2{page-break-after:avoid}.incident{page-break-inside:avoid}}"""


def e(x: Any) -> str:
    return html.escape("" if x is None else str(x), quote=True)


def ts(t: Any) -> str:
    return time.strftime("%Y-%m-%d %H:%M:%S UTC", time.gmtime(t)) if isinstance(t, (int, float)) else ""


def render_html(rep: dict[str, Any]) -> str:
    cap = rep["capture"]
    st = cap.get("stats", {})
    parts = [f"<!doctype html><html lang='en'><head><meta charset='utf-8'><title>NetShield report - {e(cap['name'])}</title><style>{CSS}</style></head><body>",
             "<h1>NetShield investigation report</h1>",
             f"<p class='small'>Generated {e(ts(rep['generated_at']))} by {e(rep['generator'])}</p>",
             f"<div class='note'>{e(rep['disclaimer'])}</div>",
             "<h2>Capture</h2><table>"]
    for k, v in [("Name", cap["name"]), ("Source", cap["source"]), ("Interface", cap.get("interface")), ("Capture filter", cap.get("capture_filter")), ("SHA-256", cap.get("sha256")),
                 ("Packets parsed / total", f"{cap['packets_parsed']} / {cap['packets_total']}"), ("Malformed packets", cap["packets_malformed"]),
                 ("Flows", st.get("flows")), ("Devices", st.get("devices")), ("First packet", ts(cap.get("first_ts"))), ("Last packet", ts(cap.get("last_ts")))]:
        parts.append(f"<tr><th>{e(k)}</th><td>{e(v)}</td></tr>")
    parts.append("</table>")
    parts.append(f"<h2>Incidents ({len(rep['incidents'])})</h2>")
    if not rep["incidents"]:
        parts.append("<p>No incidents were generated from this capture.</p>")
    for i in rep["incidents"]:
        parts.append(f"<div class='incident'><h3>#{i['id']} {e(i['title'])} <span class='sev {e(i['severity'])}'>{e(i['severity'])}</span></h3>")
        parts.append(f"<p>Status: <b>{e(i['status'])}</b> &middot; Category: {e(i['category'])} &middot; Risk {i['risk_score']} &middot; Confidence {i['confidence_score']} (heuristic, 0-100)<br>")
        parts.append(f"First seen {e(ts(i['first_seen']))} &middot; Last seen {e(ts(i['last_seen']))}<br>Sources: {e(', '.join(i['src_ips']))} &middot; Destinations: {e(', '.join(i['dst_ips'][:20]))}</p>")
        parts.append(f"<p>{e(i['summary'])}</p>")
        bd = i.get("score_breakdown", {})
        for label in ("risk", "confidence"):
            if bd.get(label):
                parts.append(f"<table><tr><th colspan='4'>{label.title()} score contributions</th></tr><tr><th>Component</th><th>Value</th><th>Weight</th><th>Contribution</th></tr>")
                for p in bd[label]:
                    parts.append(f"<tr><td>{e(p['component'])}<div class='small'>{e(p['note'])}</div></td><td>{e(p['value'])}</td><td>{e(p['weight'])}</td><td>{e(p['contribution'])}</td></tr>")
                parts.append("</table>")
        parts.append("<h4>Timeline</h4><table><tr><th>Time (UTC)</th><th>Event</th></tr>")
        for t in i["timeline"]:
            parts.append(f"<tr><td>{e(ts(t['ts']))}</td><td>{e(t['text'])}</td></tr>")
        parts.append("</table><h4>Findings</h4>")
        for f in i["evidence"]["findings"]:
            parts.append(f"<p><b>{e(f['rule_id'])}</b> {e(f['title'])} <span class='sev {e(f['severity'])}'>{e(f['severity'])}</span> risk {f['risk_score']} / confidence {f['confidence_score']}<br>{e(f['summary'])}</p>")
            parts.append("<table><tr><th>Indicator</th><th>Value</th><th>Threshold</th><th>Met</th></tr>")
            for ind in f["evidence"].get("indicators", []):
                parts.append(f"<tr><td>{e(ind['name'])}<div class='small'>{e(ind['description'])}</div></td><td>{e(ind['value'])}</td><td>{e(ind['threshold'])}</td><td>{'yes' if ind['met'] else 'no'}</td></tr>")
            parts.append("</table>")
        if i["evidence"]["flows"]:
            parts.append(f"<h4>Supporting flows (sample of {len(i['evidence']['flows'])})</h4><table><tr><th>First seen</th><th>Proto</th><th>Source</th><th>Destination</th><th>State</th><th>Pkts</th><th>Bytes</th></tr>")
            for fl in i["evidence"]["flows"][:40]:
                parts.append(f"<tr><td>{e(ts(fl['first_seen']))}</td><td>{e(fl['proto'])}</td><td>{e(fl['src_ip'])}:{e(fl['src_port'])}</td><td>{e(fl['dst_ip'])}:{e(fl['dst_port'])}</td><td>{e(fl['state'])}</td><td>{fl['packets']}</td><td>{fl['bytes']}</td></tr>")
            parts.append("</table>")
        parts.append("<h4>Recommended actions (manual - NetShield changes nothing on your network)</h4><ul>" + "".join(f"<li>{e(r)}</li>" for r in i["recommendations"]) + "</ul>")
        if i["notes"]:
            parts.append("<h4>Investigation notes</h4><ul>" + "".join(f"<li><b>{e(n['author'])}</b> ({e(ts(n['created_at']))}): {e(n['body'])}</li>" for n in i["notes"]) + "</ul>")
        parts.append("</div>")
    parts.append("</body></html>")
    return "".join(parts)
