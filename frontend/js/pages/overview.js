import { get } from "../api.js";
import { h, clear, loading, errorBox, emptyState, fmtNum, fmtTs, sevBadge, statusBadge, SEVERITIES, select, mono } from "../ui.js";
import { lineChart, donut, bars } from "../charts.js";

export async function render(ctx) {
  const { root, scope } = ctx;
  let metric = "packets";
  const head = h("div", { class: "page-head" }, h("div", {}, h("h1", {}, "Overview"), h("p", {}, scope.captureId ? `Showing capture #${scope.captureId}` : "Showing all analyzed captures. Every figure is read from the database.")));
  const body = h("div", {});
  root.append(head, body);
  async function load() {
    clear(body).append(loading());
    let o;
    try { o = await get("/overview", { capture_id: scope.captureId }); } catch (e) { clear(body).append(errorBox(e, load)); return; }
    clear(body);
    if (!o.captures_analyzed) {
      body.append(emptyState("No analyzed captures yet", "Upload a PCAP/PCAPNG file or run an authorized live capture. Results will appear here once analysis finishes.", h("a", { class: "btn btn-primary", href: "#/capture" }, "Go to Capture Manager")));
      return;
    }
    const tile = (n, l) => h("div", { class: "card tile" }, h("div", { class: "num" }, fmtNum(n)), h("div", { class: "lbl" }, l));
    body.append(h("div", { class: "grid tiles" }, tile(o.packets_analyzed, "Packets analyzed"), tile(o.flows, "Flows processed"), tile(o.devices, "Observed devices"), tile(o.active_findings, "Active findings"), tile(o.open_incidents, "Open incidents"), tile(o.captures_analyzed, "Captures analyzed")));
    const trendBox = h("div", {});
    const drawTrend = () => clear(trendBox).append(lineChart(o.traffic_trend, metric, "Traffic trend"));
    drawTrend();
    const sevMap = Object.fromEntries(o.detection_by_severity.map((s) => [s.severity, s.count]));
    body.append(h("div", { class: "grid g2", style: { marginTop: "14px" } },
      h("section", { class: "card" }, h("div", { class: "row between" }, h("h2", {}, "Traffic trend"), select([["packets", "Packets"], ["bytes", "Bytes"]], metric, (v) => { metric = v; drawTrend(); }, { "aria-label": "Trend metric" })),
        h("p", { class: "muted" }, o.scope.trend_capture_name ? `From capture “${o.scope.trend_capture_name}” (UTC)` : ""), trendBox),
      h("section", { class: "card" }, h("h2", {}, "Protocol distribution (packets)"), donut(o.protocol_distribution.slice(0, 8).map((p) => ({ label: p.proto, value: p.packets })), "Protocol distribution")),
      h("section", { class: "card" }, h("h2", {}, "Detection activity by rule"), o.detection_by_rule.length ? bars(o.detection_by_rule.map((r) => ({ label: r.rule_id, value: r.count })), "Findings by rule") : h("p", { class: "muted" }, "No findings in the analyzed data.")),
      h("section", { class: "card" }, h("h2", {}, "Findings by severity"), o.detection_by_severity.length ? bars(SEVERITIES.filter((s) => sevMap[s]).map((s) => ({ label: s, value: sevMap[s], cls: `sev-${s}` })), "Findings by severity") : h("p", { class: "muted" }, "No findings in the analyzed data."))));
    body.append(h("section", { class: "card", style: { marginTop: "14px" } }, h("div", { class: "row between" }, h("h2", {}, "Recent incidents"), h("a", { href: "#/incidents" }, "All incidents →")),
      o.recent_incidents.length ? h("div", { class: "table-wrap" }, h("table", { class: "table" }, h("thead", {}, h("tr", {}, ["Severity", "Title", "Source", "Risk", "Confidence", "Status", "First seen (UTC)"].map((x) => h("th", { scope: "col" }, x)))),
        h("tbody", {}, o.recent_incidents.map((i) => h("tr", {}, h("td", {}, sevBadge(i.severity)), h("td", {}, h("a", { href: `#/incidents/${i.id}` }, i.title)), h("td", {}, mono(i.src_ips.join(", "))), h("td", { class: "num" }, i.risk_score.toFixed(1)), h("td", { class: "num" }, i.confidence_score.toFixed(1)), h("td", {}, statusBadge(i.status)), h("td", {}, fmtTs(i.first_seen))))))) : h("p", { class: "muted" }, "No incidents were generated from the analyzed data."),
      h("p", { class: "muted" }, "Risk and confidence are heuristic scores (0–100), not calibrated probabilities.")));
  }
  await load();
}
