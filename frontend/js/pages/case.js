// Case view: one incident as a single ordered narrative, with its sources and a Markdown export.
import { get, post } from "../api.js";
import { h, clear, loading, errorBox, emptyState, toast, fmtTs, fmtScore, sevBadge, statusBadge, dataTable, kv, mono, drawer, tabs } from "../ui.js";
import { can } from "../auth.js";
import { findingDrawer } from "./detection.js";

const KIND_LABEL = { detection_start: "detection", detection_end: "detection", flow: "flow", note: "analyst", status: "status", context: "context", alert: "external alert" };

export async function render(ctx) {
  const { root, rest } = ctx;
  if (rest[0]) return detail(ctx, Number(rest[0]));
  root.append(h("div", { class: "page-head" }, h("div", {}, h("h1", {}, "Case Files"),
    h("p", {}, "One incident, told once, in time order: detections, the flows behind them, your notes, status changes and the context that says whose asset it is."))));
  const body = h("div", {});
  root.append(body);
  clear(body).append(loading());
  let d;
  try { d = await get("/cases", { capture_id: ctx.scope.captureId }); } catch (e) { clear(body).append(errorBox(e)); return; }
  clear(body);
  if (!d.items.length) { body.append(emptyState("No cases yet", "Cases are built from incidents. Analyse a capture first.")); return; }
  body.append(dataTable({ caption: "Cases", onRow: (r) => { location.hash = `#/case/${r.id}`; },
    columns: [{ label: "ID", render: (r) => `#${r.id}` }, { label: "Severity", render: (r) => sevBadge(r.severity) }, { label: "Title", cls: "wrap", render: (r) => r.title },
      { label: "Category", render: (r) => r.category }, { label: "Sources", render: (r) => mono(r.src_ips.join(", ")) }, { label: "Risk", cls: "num", render: (r) => fmtScore(r.risk_score) },
      { label: "Status", render: (r) => statusBadge(r.status) }, { label: "First seen (UTC)", render: (r) => fmtTs(r.first_seen) }], rows: d.items }));
}

async function detail(ctx, id) {
  const { root } = ctx;
  // detail() renders the whole page and is called again after a note is added, so it has to start from an empty root:
  // appending to the previous render showed the case twice, and once more with every note.
  clear(root);
  root.append(h("p", {}, h("a", { href: "#/case" }, "← All cases")));
  const box = h("div", {});
  root.append(box);
  clear(box).append(loading());
  let c;
  try { c = await get(`/cases/${id}`); } catch (e) { clear(box).append(e.status === 404 ? emptyState("Case not found", `No incident #${id}.`) : errorBox(e)); return; }
  clear(box);
  const i = c.incident;
  box.append(h("div", { class: "page-head" },
    h("div", {}, h("div", { class: "row" }, sevBadge(i.severity), statusBadge(i.status), h("span", { class: "muted" }, `Case #${i.id} · ${i.category} · capture #${i.capture_id}`)), h("h1", {}, i.title), h("p", {}, i.summary)),
    h("div", { class: "row" }, h("a", { class: "btn", href: `/api/v1/cases/${id}/export` }, "Download Markdown"))));
  box.append(h("section", { class: "card" }, kv([["Sources", mono(i.src_ips.join(", "))], ["Destinations", mono(i.dst_ips.slice(0, 12).join(", ") || "–")],
    ["Window (UTC)", `${fmtTs(i.first_seen)} → ${fmtTs(i.last_seen)}`], ["Risk / confidence", `${fmtScore(i.risk_score)} / ${fmtScore(i.confidence_score)} (heuristic)`],
    ["Events", String(c.counts.events)], ["Findings", String(c.counts.findings)]]), h("p", { class: "hint" }, c.note)));
  const narrative = h("section", { class: "card", style: { marginTop: "14px" } }, h("h2", {}, "Narrative (UTC)"));
  for (const e of c.events) {
    narrative.append(h("div", { class: `case-event k-${e.kind}` },
      h("div", { class: "case-when mono" }, fmtTs(e.ts, true)),
      h("div", { class: "case-body" },
        h("div", { class: "row" }, h("span", { class: "badge" }, KIND_LABEL[e.kind] || e.kind), h("strong", {}, e.title)),
        e.detail ? h("div", { class: "case-detail" }, e.detail) : null,
        h("div", { class: "hint" }, `source: ${e.source}`),
        e.ref && e.ref.finding_id ? h("button", { class: "btn btn-sm", onclick: () => findingDrawer(e.ref.finding_id) }, "Open finding") : null)));
  }
  box.append(narrative);
  box.append(h("section", { class: "card", style: { marginTop: "14px" } }, h("h2", {}, "Suggested next steps"), h("ul", {}, (i.recommendations || []).map((r) => h("li", {}, r))),
    h("p", { class: "hint" }, "Suggestions for an analyst. NetShield takes no automatic action.")));
  const ta = h("textarea", { rows: 3, maxlength: 4000, "aria-label": "Case note", placeholder: "Add a note to this case…" });
  box.append(h("section", { class: "card", style: { marginTop: "14px" } }, h("h2", {}, "Add a note"),
    can("analyst") ? [ta, h("div", { class: "row", style: { marginTop: "8px" } }, h("button", { class: "btn btn-primary", onclick: async () => {
      if (!ta.value.trim()) { toast("Write a note first", "error"); return; }
      try { await post(`/incidents/${id}/notes`, { body: ta.value }); toast("Note added", "success"); detail(ctx, id); } catch (e) { toast(e.message, "error"); }
    } }, "Add note"))] : h("p", { class: "muted" }, "Viewers cannot add notes.")));
}
