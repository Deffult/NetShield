// Rule regression harness: save what a capture produces today, replay it after a rule change, see exactly what moved.
import { get, post, del } from "../api.js";
import { h, clear, loading, errorBox, toast, fmtNum, fmtTs, dataTable, field, select, mono, kv } from "../ui.js";
import { can, readOnlyNote } from "../auth.js";

export async function render(ctx) {
  const { root } = ctx;
  root.append(h("div", { class: "page-head" }, h("div", {}, h("h1", {}, "Rule regression"),
    h("p", {}, "A baseline is the finding set one capture produces with the rules as they are now. Compare replays the same capture and lists what appeared, what disappeared and what changed severity, so a rule edit cannot quietly change old results."))));
  root.append(snapshotCard(), diffCard());
}

function snapshotCard() {
  const out = h("div", {});
  const cap = h("input", { placeholder: "capture id", type: "number", "aria-label": "Capture id" });
  const label = h("input", { placeholder: "label, e.g. before NS-R018 change", "aria-label": "Baseline label" });
  const load = async () => {
    clear(out).append(loading());
    try {
      const d = await get("/regression/baselines");
      clear(out).append(d.count ? dataTable({ caption: "Baselines", columns: [
        { label: "#", render: (r) => mono(r.id) }, { label: "Capture", render: (r) => `#${r.capture_id}` },
        { label: "Label", cls: "wrap", render: (r) => r.label }, { label: "Findings", render: (r) => fmtNum(r.findings) },
        { label: "Saved", render: (r) => fmtTs(r.created_at) }, { label: "By", render: (r) => r.created_by || "—" },
        { label: "", render: (r) => can("analyst") ? h("button", { class: "btn btn-sm", onclick: () => remove(r.id) }, "Delete") : "" },
      ], rows: d.baselines }) : h("p", { class: "muted" }, "No baseline saved yet."), h("p", { class: "hint" }, d.note));
    } catch (e) { clear(out).append(errorBox(e, load)); }
  };
  const save = async () => {
    try {
      const r = await post("/regression/baselines", { capture_id: Number(cap.value), label: label.value || "baseline" });
      toast(`baseline #${r.id}: ${r.findings} finding(s) in ${r.seconds}s`, "success"); load();
    } catch (e) { toast(e.message, "error"); }
  };
  const remove = async (id) => {
    try { await del(`/regression/baselines?baseline_id=${id}`); toast("deleted", "success"); } catch (e) { toast(e.message, "error"); }
    load();
  };
  load();
  return h("section", { class: "card", style: { marginBottom: "14px" } },
    h("h2", {}, "Baselines"),
    h("p", { class: "hint" }, "Saving a baseline replays the capture now (a few seconds for the sample captures) and stores the finding identities and severities."),
    can("analyst") ? h("div", { class: "row wrap" }, field("Capture", cap), field("Label", label), h("button", { class: "btn btn-primary", onclick: save }, "Save baseline")) : readOnlyNote("Analysts manage baselines."),
    out);
}

function diffCard() {
  const out = h("div", {});
  const bid = h("input", { placeholder: "baseline id", type: "number", "aria-label": "Baseline id" });
  const run = async () => {
    clear(out).append(loading());
    try {
      const d = await post("/regression/compare", { baseline_id: Number(bid.value) });
      const rows = [
        ...d.added.map((x) => ({ kind: "new", what: x })),
        ...d.removed.map((x) => ({ kind: "gone", what: x })),
        ...d.severity_changed.map((x) => ({ kind: "severity", what: x })),
      ];
      clear(out).append(
        h("p", { class: d.unchanged ? "ok-text" : "bad-text" }, d.verdict),
        kv([["Baseline", `#${d.baseline_id} ${d.label}`], ["Findings before", fmtNum(d.before.findings)], ["Findings now", fmtNum(d.after.findings)],
            ["Replay time", `${d.seconds}s`], ["Rules before", d.before.rules.join(", ") || "none"], ["Rules now", d.after.rules.join(", ") || "none"]]),
        rows.length ? dataTable({ caption: "Differences", columns: [{ label: "Change", render: (r) => r.kind }, { label: "Finding (rule|entity|title)", cls: "wrap", render: (r) => r.what }], rows })
                    : h("p", { class: "muted" }, "No differences: every finding in the baseline is produced again, nothing new appeared and no severity moved."));
    } catch (e) { clear(out).append(errorBox(e, run)); }
  };
  return h("section", { class: "card" },
    h("h2", {}, "Compare a baseline"),
    h("p", { class: "hint" }, "The replay uses today's rule configuration, indicators and baselines against the capture file on disk, so an indicator list change shows up here too."),
    h("div", { class: "row" }, field("Baseline", bid), h("button", { class: "btn btn-primary", onclick: run }, "Replay and diff")), out);
}
