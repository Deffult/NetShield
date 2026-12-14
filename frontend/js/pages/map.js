import { get } from "../api.js";
import { h, clear, loading, errorBox, emptyState, fmtNum, fmtBytes, kv, mono, field, select, sevBadge } from "../ui.js";
import { renderTopology } from "../topology.js";

export async function render(ctx) {
  const { root, scope } = ctx;
  root.append(h("div", { class: "page-head" }, h("div", {}, h("h1", {}, "Network Map"), h("p", {}, "Devices and conversations observed in the processed traffic. Nothing here is synthesized by the UI."))));
  const box = h("div", {});
  root.append(box);
  let data;
  const flt = { external: true, suspiciousOnly: false, minFlows: 1 };
  try { data = await get("/topology", { capture_id: scope.captureId }); } catch (e) { box.append(errorBox(e, ctx.rerender)); return; }
  if (!data.nodes.length) { box.append(emptyState("No topology yet", "Analyze a capture to see observed devices and relationships.", h("a", { class: "btn btn-primary", href: "#/capture" }, "Go to Capture Manager"))); return; }
  const wrap = h("div", { class: "topo-wrap" }), side = h("aside", { class: "card" }, h("p", { class: "muted" }, "Select a node to see details."));
  let topo = null;
  function draw() {
    const nodes = data.nodes.filter((n) => (flt.external || n.kind === "internal" || n.suspicious || n.targeted) && (!flt.suspiciousOnly || n.suspicious || n.targeted));
    const ids = new Set(nodes.map((n) => n.id));
    const edges = data.edges.filter((e) => ids.has(e.source) && ids.has(e.target) && e.flows >= flt.minFlows);
    clear(wrap);
    if (!nodes.length) { wrap.append(h("div", { style: { padding: "24px" } }, emptyState("Nothing matches the filters"))); return; }
    topo = renderTopology(nodes, edges, { onSelect: (n) => { topo.highlight(n ? n.id : null); showNode(n, edges); } });
    wrap.append(topo.svg, h("div", { class: "topo-tools" }, h("button", { class: "btn btn-sm", "aria-label": "Zoom in", onclick: () => topo.zoom(1.25) }, "+"), h("button", { class: "btn btn-sm", "aria-label": "Zoom out", onclick: () => topo.zoom(0.8) }, "−"), h("button", { class: "btn btn-sm", onclick: () => topo.reset() }, "Reset")));
    clear(side).append(h("p", { class: "muted" }, `${nodes.length} devices, ${edges.length} relationships. Select a node for details.`));
  }
  function showNode(n, edges) {
    clear(side);
    if (!n) { side.append(h("p", { class: "muted" }, "Select a node to see details.")); return; }
    const nb = edges.filter((e) => e.source === n.id || e.target === n.id).sort((a, b) => b.flows - a.flows).slice(0, 8);
    const cap = scope.captureId ? `&capture_id=${scope.captureId}` : "";
    const incs = [...new Set([...(n.incident_ids || []), ...(n.targeted_by || [])])];
    side.append(h("h2", {}, mono(n.id)), kv([["Kind", n.kind], ["Role", n.role], ["MAC", n.mac ? mono(n.mac) : "–"], ["Traffic out", `${fmtBytes(n.bytes_out)} (${fmtNum(n.packets_out)} pkts)`], ["Traffic in", `${fmtBytes(n.bytes_in)} (${fmtNum(n.packets_in)} pkts)`], ["Findings", fmtNum(n.findings)],
      ["Status", n.suspicious ? "Associated with findings as a source" : n.targeted ? "Targeted by an incident" : "No active findings"]]),
      h("div", { class: "row", style: { margin: "10px 0" } }, h("a", { class: "btn", href: `#/traffic?ip=${encodeURIComponent(n.id)}${cap}&tab=flows` }, "View flows"), h("a", { class: "btn", href: `#/detection?src_ip=${encodeURIComponent(n.id)}${cap}` }, "View findings")),
      incs.length ? h("section", {}, h("h3", {}, "Related incidents"), h("ul", {}, incs.map((i) => h("li", {}, h("a", { href: `#/incidents/${i}` }, `Incident #${i}`), (n.targeted_by || []).includes(i) && !(n.incident_ids || []).includes(i) ? " (as target)" : "")))) : null,
      h("section", {}, h("h3", {}, "Top conversations"), nb.length ? h("ul", {}, nb.map((e) => h("li", {}, mono(e.source === n.id ? `→ ${e.target}` : `← ${e.source}`), ` · ${e.flows} flows${e.failed ? `, ${e.failed} failed` : ""}`))) : h("p", { class: "muted" }, "None visible with the current filters.")));
  }
  box.append(h("div", {}, h("div", { class: "filters" },
    h("label", { class: "row" }, h("input", { type: "checkbox", checked: true, onchange: (e) => { flt.external = e.target.checked; draw(); } }), "Show external"),
    h("label", { class: "row" }, h("input", { type: "checkbox", onchange: (e) => { flt.suspiciousOnly = e.target.checked; draw(); } }), "Only devices with findings"),
    field("Min flows per link", select([[1, "1"], [2, "2"], [5, "5"], [10, "10"], [25, "25"]], 1, (v) => { flt.minFlows = Number(v); draw(); }, { "aria-label": "Minimum flows" }))),
    h("div", { class: "split" }, wrap, side),
    h("div", { class: "row muted", style: { marginTop: "8px" } }, h("span", { class: "chip" }, "● circle = internal"), h("span", { class: "chip" }, "■ square = external / other"), h("span", { class: "chip" }, "red fill + “!” = source of findings"), h("span", { class: "chip" }, "dashed amber ring = targeted"), h("span", { class: "chip" }, "dashed red link = mostly failed"), h("span", { class: "chip" }, "Scroll to zoom, drag to pan")),
    data.truncated ? h("div", { class: "notice", style: { marginTop: "8px" } }, `Showing the ${fmtNum(data.max_edges)} busiest links only; the capture has more.`) : null));
  draw();
}
