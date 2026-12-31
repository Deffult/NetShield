// Audit log: every state-changing action, who did it, and what the value was before. Append-only by database trigger.
import { get } from "../api.js";
import { h, clear, loading, errorBox, fmtTs, dataTable, pager, mono } from "../ui.js";

export async function render(ctx) {
  const { root } = ctx;
  root.append(h("div", { class: "page-head" }, h("div", {}, h("h1", {}, "Audit log"),
    h("p", {}, "Every state-changing action with the actor, the time and the prior value where one applies. The log is append-only: the application cannot edit or delete a row, and the database enforces that with triggers."))));
  const out = h("div", {});
  const actions = h("div", { class: "row wrap" });
  root.append(actions, out);
  let page = 1;
  let filter = "";
  const load = async () => {
    clear(out).append(loading());
    try {
      const d = await get("/audit", { page, page_size: 50, ...(filter ? { action: filter } : {}) });
      clear(out).append(
        dataTable({ caption: "Audit entries", columns: [
          { label: "When", render: (r) => fmtTs(r.ts) },
          { label: "Actor", render: (r) => mono(r.actor) },
          { label: "Action", render: (r) => mono(r.action) },
          { label: "Target", cls: "wrap", render: (r) => r.target || "—" },
          { label: "Before", cls: "wrap", render: (r) => (r.before ? mono(JSON.stringify(r.before)) : "—") },
          { label: "After", cls: "wrap", render: (r) => mono(JSON.stringify(r.detail)) },
        ], rows: d.items }),
        pager(d, (p) => { page = p; load(); }));
    } catch (e) { clear(out).append(errorBox(e, load)); }
  };
  const loadActions = async () => {
    try {
      const a = await get("/audit/actions");
      // Element.append() turns an array into one text node ("[object HTMLButtonElement]"); the buttons go in one at a time.
      clear(actions).append(h("button", { class: "btn btn-sm", onclick: () => { filter = ""; page = 1; load(); } }, "All actions"),
        ...a.items.slice(0, 12).map((x) => h("button", { class: "btn btn-sm", onclick: () => { filter = x.action; page = 1; load(); } }, `${x.action} (${x.n})`)));
    } catch (e) { /* the table already shows the failure */ }
  };
  loadActions();
  load();
}
