// Triage queue: who owns what, and time-boxed suppression with a reason.
import { get, patch, del } from "../api.js";
import { h, clear, loading, errorBox, emptyState, toast, confirmDialog, fmtTs, fmtScore, sevBadge, statusBadge, dataTable, field, select, drawer, kv, mono } from "../ui.js";
import { can, session, readOnlyNote } from "../auth.js";
import { findingDrawer } from "./detection.js";

const STATUSES = ["new", "assigned", "in_progress", "suppressed", "closed"];
const LABEL = { new: "New", assigned: "Assigned", in_progress: "In progress", suppressed: "Suppressed", closed: "Closed" };

export async function render(ctx) {
  const { root } = ctx;
  root.append(h("div", { class: "page-head" },
    h("div", {}, h("h1", {}, "Triage Queue"), h("p", {}, "Every finding and incident with its owner and state. Suppression is time-boxed, needs a reason, and expires on its own: nothing is deleted and nothing is hidden for ever."))));
  const f = { status: "", assignee: "", include: false };
  const bar = h("div", { class: "row", style: { marginBottom: "10px" } });
  const filters = h("div", { class: "filters" });
  const body = h("div", {});
  root.append(bar, filters, body);

  async function load() {
    clear(body).append(loading());
    let d;
    try { d = await get("/triage", { status: f.status, assignee: f.assignee, include_suppressed: f.include ? 1 : "" }); }
    catch (e) { clear(body).append(errorBox(e, load)); return; }
    clear(bar).append(...STATUSES.map((s) => h("span", { class: "badge" }, `${LABEL[s]}: ${d.counts[s] || 0}`)),
      h("span", { class: "hint" }, d.note));
    clear(filters).append(
      field("Status", select([["", "Any"], ...STATUSES.map((s) => [s, LABEL[s]])], f.status, (v) => { f.status = v; load(); }, { "aria-label": "Status" })),
      field("Assignee", h("input", { value: f.assignee, placeholder: "name", "aria-label": "Assignee", onchange: (e) => { f.assignee = e.target.value.trim(); load(); } })),
      h("label", { class: "row" }, h("input", { type: "checkbox", checked: f.include, onchange: (e) => { f.include = e.target.checked; load(); } }), "Show suppressed"));
    clear(body);
    if (!d.items.length) { body.append(emptyState("Queue empty", f.status || f.assignee ? "Nothing matches these filters." : "No findings or incidents yet: analyse a capture.")); return; }
    body.append(dataTable({ caption: "Triage queue", onRow: (r) => open(r),
      columns: [
        { label: "Item", render: (r) => r.kind === "incident" ? h("a", { href: `#/case/${r.id}`, onclick: (e) => e.stopPropagation() }, `incident #${r.id}`) : h("span", { onclick: (e) => { e.stopPropagation(); findingDrawer(r.id); } }, `finding #${r.id}`) },
        { label: "Severity", render: (r) => sevBadge(r.severity) },
        { label: "Title", render: (r) => r.title.length > 40 ? r.title.slice(0, 40) + "…" : r.title },
        { label: "Risk", cls: "num", render: (r) => fmtScore(r.risk_score) },
        { label: "Status", render: (r) => h("span", { class: `badge st-${r.status === "in_progress" ? "investigating" : r.status}` }, LABEL[r.status] || r.status) },
        { label: "Assignee", render: (r) => r.assignee || h("span", { class: "muted" }, "unassigned") },
        { label: "Suppressed until", render: (r) => r.suppressed ? fmtTs(r.suppression_until).slice(5, 16) : "–" }], rows: d.items }));
  }

  async function open(r) {
    const dr = drawer(`${r.kind} #${r.id}`);
    const assignee = h("input", { value: r.assignee || "", maxlength: 80, "aria-label": "Assignee", disabled: !can("analyst") });
    const status = select(STATUSES.map((s) => [s, LABEL[s]]), r.status, () => {}, { "aria-label": "Status", disabled: !can("analyst") });
    const minutes = select([["60", "1 hour"], ["480", "8 hours"], ["1440", "1 day"], ["10080", "1 week"]], "1440", () => {}, { "aria-label": "Suppression length" });
    const reason = h("input", { placeholder: "why is this being suppressed?", maxlength: 500, "aria-label": "Suppression reason", disabled: !can("analyst") });
    const save = async (extra) => {
      try { await patch(`/triage/${r.kind}/${r.id}`, { assignee: assignee.value, status: status.value, ...(extra || {}) }); toast("Saved", "success"); dr.close(); load(); }
      catch (e) { toast(e.message, "error"); }
    };
    clear(dr.body).append(
      h("p", {}, r.title),
      kv([["Severity", r.severity], ["Risk", fmtScore(r.risk_score)], ["Source", mono(r.src_ip || "–")], ["First seen (UTC)", fmtTs(r.first_seen)],
        ["Current state", `${LABEL[r.status] || r.status}${r.assignee ? " · " + r.assignee : ""}`], ["Suppression", r.suppressed ? `until ${fmtTs(r.suppression_until)} (${r.reason})` : "none"]]),
      h("div", { class: "grid g2", style: { marginTop: "12px" } }, field("Assignee", assignee), field("Status", status)),
      can("analyst") ? [h("h3", { style: { marginTop: "14px" } }, "Suppress for a while"),
        h("p", { class: "hint" }, "Suppression hides this item from the queue and from notifications until it expires. It needs a reason, and it is visible to everyone with ?include_suppressed."),
        h("div", { class: "grid g2" }, field("For", minutes), field("Reason", reason)),
        h("div", { class: "row", style: { marginTop: "8px" } }, h("button", { class: "btn btn-primary", onclick: () => save({ suppression_minutes: Number(minutes.value), reason: reason.value }) }, "Save and suppress"),
          h("button", { class: "btn", onclick: () => save() }, "Save without suppressing"),
          h("button", { class: "btn btn-danger", onclick: async () => { if (await confirmDialog("Clear triage state?", "The item returns to 'new' with no assignee and no suppression.", "Clear", true)) { try { await del(`/triage/${r.kind}/${r.id}`); toast("Cleared", "success"); dr.close(); load(); } catch (e) { toast(e.message, "error"); } } } }, "Clear state"))]
        : readOnlyNote("Viewers can read the queue but not change it."));
  }

  await load();
}
