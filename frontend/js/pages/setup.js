// First-run setup. Every step here calls an endpoint that already existed for another purpose; the page adds no second
// settings API. It reports what the server says is still undone and never marks a step complete on its own.
import { get, patch, post } from "../api.js";
import { h, clear, loading, errorBox, toast, copyLink, fmtNum } from "../ui.js";
import { can } from "../auth.js";

export async function render(ctx) {
  const { root } = ctx;
  root.append(h("div", { class: "page-head" }, h("div", {},
    h("h1", {}, "First-run setup"),
    h("p", {}, "Three steps to a working install. Each one is checked against the server, not against what this page remembers doing."))));
  const body = h("div", {});
  root.append(body);

  async function load() {
    clear(body).append(loading());
    let d;
    try { d = await get("/setup"); } catch (e) { clear(body).append(errorBox(e, load)); return; }
    clear(body);
    body.append(h("p", { class: "hint" }, d.complete
      ? "Everything is set up. This page stays available so you can re-run any step."
      : `${d.steps.filter((s) => !s.done).length} of ${d.steps.length} steps remain.`));

    for (const s of d.steps) {
      const row = h("section", { class: "card" },
        h("div", { class: "row" }, h("span", { class: s.done ? "badge" : "badge sev-medium" }, s.done ? "done" : "to do"), h("h2", {}, s.title)),
        h("p", {}, s.detail),
        h("p", { class: "hint" }, `Endpoint: ${s.endpoint}`));
      if (s.key === "admin_password" && !s.done) {
        row.append(h("a", { class: "btn", href: "#/security" }, "Change the password"));
      }
      if (s.key === "retention") {
        const days = h("input", { type: "number", min: "0", max: "3650", value: "90", "aria-label": "Retention days", disabled: !can("admin") });
        row.append(h("div", { class: "row" }, days, h("button", {
          class: "btn", disabled: !can("admin"), onclick: async () => {
            try {
              await patch("/settings", { retention_days: Number(days.value) });
              toast("Retention saved", "success");
            } catch (e) { toast(e.message, "error"); }
            load();
          },
        }, "Save retention")));
        row.append(h("p", { class: "hint" }, "0 keeps data until you delete it. The scheduled sweep applies this policy."));
      }
      if (s.key === "sample" && !s.done) {
        const btn = h("button", {
          class: "btn btn-primary", disabled: !can("admin"), onclick: async () => {
            btn.disabled = true;
            try {
              const out = await post("/setup/sample");
              // the endpoint queues the work: say queued, and give the way to watch it
              toast(`Sample analysis queued as capture #${out.capture_id}`, "success");
              row.append(h("p", {}, h("a", { href: `#/capture/${out.capture_id}` }, `Open capture #${out.capture_id}`),
                h("span", { class: "hint" }, " - the status there is the truth; this page does not guess when it finishes.")));
            } catch (e) { toast(e.message, "error"); btn.disabled = false; }
          },
        }, "Analyse the bundled sample");
        row.append(btn, h("p", { class: "hint" }, `Samples available: ${(d.samples || []).join(", ") || "none installed"}`));
      }
      body.append(row);
    }

    body.append(h("section", { class: "card" },
      h("h2", {}, "Data directory"),
      h("p", { class: "mono" }, d.data_dir.path),
      h("p", {}, d.data_dir.note)));
    if (d.steps.some((s) => s.done)) body.append(copyLink("#/setup", "Copy link to this page"));
    if (d.complete) body.append(h("p", { class: "hint" }, `Setup complete. ${fmtNum(d.steps.length)} steps checked.`));
  }

  load();
}
