import { get } from "../api.js";
import { h, clear, loading, errorBox, emptyState, fmtNum, fmtTs, fmtScore, sevBadge, statusBadge, SEVERITIES, select, mono } from "../ui.js";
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
    // The sensor panel goes above the captures check on purpose: a fresh install with nothing watched is exactly when
    // "no feed has ever started" needs to be visible, and it must not be hidden behind an empty-state page.
    body.append(sensorPanel(o.sensor_health));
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
      h("section", { class: "card" }, h("h2", {}, "Protocol distribution (packets)"), h("p", { class: "muted" }, o.scope.trend_capture_name ? `From capture “${o.scope.trend_capture_name}”` : ""), donut(o.protocol_distribution.slice(0, 8).map((p) => ({ label: p.proto, value: p.packets })), "Protocol distribution")),
      h("section", { class: "card" }, h("h2", {}, "Detection activity by rule"), o.detection_by_rule.length ? bars(o.detection_by_rule.map((r) => ({ label: r.rule_id, value: r.count })), "Findings by rule") : h("p", { class: "muted" }, "No findings in the analyzed data.")),
      h("section", { class: "card" }, h("h2", {}, "Findings by severity"), o.detection_by_severity.length ? bars(SEVERITIES.filter((s) => sevMap[s]).map((s) => ({ label: s, value: sevMap[s], cls: `sev-${s}` })), "Findings by severity") : h("p", { class: "muted" }, "No findings in the analyzed data."))));
    body.append(h("section", { class: "card", style: { marginTop: "14px" } }, h("div", { class: "row between" }, h("h2", {}, "Recent incidents"), h("a", { href: "#/incidents" }, "All incidents →")),
      o.recent_incidents.length ? h("div", { class: "table-wrap" }, h("table", { class: "table" }, h("thead", {}, h("tr", {}, ["Severity", "Title", "Source", "Risk", "Confidence", "Status", "First seen (UTC)"].map((x) => h("th", { scope: "col" }, x)))),
        h("tbody", {}, o.recent_incidents.map((i) => h("tr", {}, h("td", {}, sevBadge(i.severity)), h("td", {}, h("a", { href: `#/incidents/${i.id}` }, i.title)), h("td", {}, mono(i.src_ips.join(", "))), h("td", { class: "num" }, fmtScore(i.risk_score)), h("td", { class: "num" }, fmtScore(i.confidence_score)), h("td", {}, statusBadge(i.status)), h("td", {}, fmtTs(i.first_seen))))))) : h("p", { class: "muted" }, "No incidents were generated from the analyzed data."),
      h("p", { class: "muted" }, "Risk and confidence are heuristic scores (0–100), not calibrated probabilities.")));
  }
  await load();
}

// ---------------------------------------------------------------- sensor health
// A feed that stopped receiving an hour ago looks like a quiet network on a page that counts flows: the counter is
// large and nothing is red. So the panel leads with the state, which comes from when data last arrived.
const SENSOR_STATE = {
  healthy: "Receiving",
  stale: "Silent",
  never_started: "Not watching",
  started_no_data: "Waiting for data",
  failed: "Failed",
  unwatched: "Not judged",
};

function ago(seconds) {
  if (seconds === null || seconds === undefined) return "never";
  const n = Math.max(0, Math.round(seconds));
  if (n < 90) return `${n} s ago`;
  if (n < 3600) return `${Math.round(n / 60)} min ago`;
  if (n < 172800) return `${Math.round(n / 3600)} h ago`;
  return `${Math.round(n / 86400)} d ago`;
}

function headline(sensors, worst) {
  // "All watched feeds are receiving" must never appear next to a feed that is not watching: that is the green board
  // this panel exists to contradict.
  if (worst === "stale") return "A feed has gone quiet";
  if (worst === "failed") return "A feed is failing";
  if (!sensors.length) return "No feed is configured";
  if (sensors.every((s) => s.state === "never_started")) return "No feed is watching";
  if (sensors.some((s) => s.state === "started_no_data")) return "Waiting for the first data";
  if (sensors.some((s) => s.state === "unwatched")) return "Silence is not judged";
  return "All watched feeds are receiving";
}

function sensorPanel(sh) {
  const sensors = (sh && sh.sensors) || [];
  const worst = (sh && sh.worst) || "ok";
  const stale = (sh && sh.stale) || [];
  const card = h("section", { class: "card", id: "sensor-health", style: { marginBottom: "14px" } },
    h("div", { class: "row between" }, h("h2", {}, "Sensor health"),
      h("span", { class: "muted" }, headline(sensors, worst))));
  if (worst === "stale") {
    card.append(h("div", { class: "notice bad", role: "alert", style: { marginBottom: "10px" } },
      h("strong", {}, "No data received: "), `${stale.join(", ")}. Every figure on this page that depends on that feed is stale until it resumes.`));
  } else if (worst === "failed") {
    card.append(h("div", { class: "notice bad", role: "alert", style: { marginBottom: "10px" } },
      h("strong", {}, "A feed is failing. "), "It is not silent, it is broken: the reason is in the state below."));
  }
  if (!sensors.length) {
    card.append(h("p", { class: "muted" }, "No continuous feed is configured in this build."));
    return card;
  }
  card.append(h("div", { class: "table-wrap" }, h("table", { class: "table" },
    h("thead", {}, h("tr", {}, ["Feed", "State", "Last data", "Judged after"].map((x) => h("th", { scope: "col" }, x)))),
    h("tbody", {}, sensors.map((s) => h("tr", {},
      h("td", {}, mono(s.name), s.kind ? h("span", { class: "muted" }, ` (${s.kind})`) : null),
      h("td", {}, h("span", { class: `ss-${s.state}` }, SENSOR_STATE[s.state] || s.state),
        s.detail ? h("div", { class: "muted", style: { fontSize: "12px" } }, s.detail) : null),
      h("td", {}, ago(s.seconds_since)),
      h("td", {}, s.state === "unwatched" ? "not judged" : `${fmtNum(s.stale_after_seconds)} s`)))))));
  const off = sensors.every((s) => s.state === "never_started");
  card.append(h("p", { class: "muted" },
    off
      ? "No feed is running, so nothing is being watched here. Silence is not the same failure as a feed that went quiet, and this panel says which one you have."
      : "A feed's state comes from when data last arrived, not from a counter being zero: a large counter with an hour of silence reads as silent. File imports are not judged here, because an import arrives when someone imports it."));
  return card;
}
