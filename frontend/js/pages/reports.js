import { get, post } from "../api.js";
import { can, readOnlyNote } from "../auth.js";
import { h, clear, loading, errorBox, emptyState, toast, fmtBytes, fmtTs, field, select, dataTable, pager } from "../ui.js";

export async function render(ctx) {
  const { root, scope } = ctx;
  let page = 1;
  root.append(h("div", { class: "page-head" }, h("div", {}, h("h1", {}, "Reports"), h("p", {}, "Export an investigation as a self-contained HTML page (print-friendly, no scripts) or as JSON."))));
  let caps, incs;
  try { [caps, incs] = await Promise.all([get("/captures", { page_size: 200, sort: "created", order: "desc" }), get("/incidents", { page_size: 200, capture_id: scope.captureId })]); } catch (e) { root.append(errorBox(e, ctx.rerender)); return; }
  const analyzed = caps.items.filter((c) => c.status === "analyzed");
  let kind = incs.items.length ? "incident" : "capture";
  const target = h("span", {});
  const format = select([["html", "HTML (print-friendly)"], ["json", "JSON"]], "html", () => {}, { "aria-label": "Format" });
  const kindSel = select([["incident", "A single incident"], ["capture", "A whole capture"]], kind, (v) => { kind = v; drawTarget(); }, { "aria-label": "Report scope" });
  let pick;
  const drawTarget = () => {
    clear(target);
    pick = kind === "incident" ? select(incs.items.map((i) => [i.id, `#${i.id} ${i.title}`]), incs.items[0] && incs.items[0].id, () => {}, { "aria-label": "Incident" }) : select(analyzed.map((c) => [c.id, `#${c.id} ${c.name}`]), scope.captureId || (analyzed[0] && analyzed[0].id), () => {}, { "aria-label": "Capture" });
    target.append(field(kind === "incident" ? "Incident" : "Capture", pick));
  };
  drawTarget();
  const list = h("div", {});
  const gen = h("button", { class: "btn btn-primary", disabled: !(incs.items.length || analyzed.length), onclick: async () => {
    if (!pick.value) { toast("Nothing to report on yet.", "error"); return; }
    gen.disabled = true;
    try { const r = await post("/reports", { [kind === "incident" ? "incident_id" : "capture_id"]: Number(pick.value), format: format.value }); toast(`Report #${r.id} created`, "success"); await load(); }
    catch (e) { toast(`Could not create report: ${e.message}`, "error"); } finally { gen.disabled = false; }
  } }, "Generate report");
  root.append(h("section", { class: "card" }, h("h2", {}, "New report"), !can("analyst") ? readOnlyNote("Your role (viewer) is read-only. Analysts and administrators can generate reports; you can still open existing ones below.") : analyzed.length || incs.items.length ? h("div", { class: "row" }, field("Report on", kindSel), target, field("Format", format), h("div", {}, gen)) : emptyState("Nothing to report on", "Analyze a capture first.", h("a", { class: "btn", href: "#/capture" }, "Capture Manager"))),
    h("section", { class: "card", style: { marginTop: "14px" } }, h("h2", {}, "Generated reports"), list),
    siemCard(scope),
    h("p", { class: "hint" }, "Reports contain findings, scores and their explanations, evidence flows (metadata only), the timeline and analyst notes. They never contain packet payloads."));
  async function load() {
    clear(list).append(loading());
    let d;
    try { d = await get("/reports", { page, page_size: 15 }); } catch (e) { clear(list).append(errorBox(e, load)); return; }
    clear(list);
    if (!d.items.length) { list.append(emptyState("No reports yet")); return; }
    list.append(dataTable({ caption: "Reports", columns: [{ label: "ID", render: (r) => `#${r.id}` }, { label: "Scope", render: (r) => (r.incident_id ? `Incident #${r.incident_id}` : `Capture #${r.capture_id}`) }, { label: "Format", render: (r) => r.format.toUpperCase() }, { label: "Size", cls: "num", render: (r) => fmtBytes(r.size) }, { label: "Created (UTC)", render: (r) => fmtTs(r.created_at) },
      { label: "", render: (r) => h("div", { class: "row" }, r.format === "html" ? h("a", { class: "btn btn-sm", href: `${r.download_url}?inline=1`, target: "_blank", rel: "noopener" }, "View / print") : null, h("a", { class: "btn btn-sm", href: r.download_url, download: "" }, "Download")) }], rows: d.items }), pager(d, (p) => { page = p; load(); }));
  }
  await load();
}

// Export for a log pipeline / SIEM. A plain download link: the browser sends the session cookie, so no script handles the data.
function siemCard(scope) {
  const fmt = select([["jsonl", "JSON lines (one event per line)"], ["cef", "CEF (ArcSight, Splunk, QRadar, Sentinel)"]], "jsonl", update, { "aria-label": "Export format", id: "siem-format" });
  const kind = select([["both", "Findings and incidents"], ["incidents", "Incidents only"], ["findings", "Findings only"]], "both", update, { "aria-label": "Events to export", id: "siem-kind" });
  const risk = h("input", { type: "number", min: 0, max: 100, step: 1, value: 0, "aria-label": "Minimum risk", id: "siem-risk", style: { width: "90px" }, oninput: update });
  const link = h("a", { class: "btn btn-primary", id: "siem-download", download: "" }, "Download events");
  function update() {
    const q = new URLSearchParams({ format: fmt.value, kind: kind.value });
    if (scope.captureId) q.set("capture_id", String(scope.captureId));
    if (Number(risk.value) > 0) q.set("min_risk", String(Number(risk.value)));
    link.href = `/api/v1/export/events?${q}`;
    link.setAttribute("download", `netshield-events.${fmt.value}`);
  }
  update();
  return h("section", { class: "card", style: { marginTop: "14px" } }, h("h2", {}, "Export for a SIEM"),
    h("p", { class: "muted" }, scope.captureId ? `Events of the selected capture (#${scope.captureId}).` : "Events of all captures (choose a capture in the top bar to narrow this down)."),
    h("div", { class: "row" }, field("Format", fmt), field("Events", kind), field("Minimum risk (0-100)", risk), h("div", {}, link)),
    h("p", { class: "hint" }, "Metadata only: titles, summaries, scores (heuristic), addresses and times. No packet payloads. Text taken from traffic is escaped so it cannot add fields or lines."));
}
