// Assets: every internal address the project has seen, with first/last seen and analyst ownership tags.
import { get, patch, post } from "../api.js";
import { h, clear, loading, errorBox, emptyState, toast, fmtNum, fmtTs, dataTable, field, select, kv, mono, drawer, confirmDialog, copyLink } from "../ui.js";
import { can, readOnlyNote } from "../auth.js";
import { findingDrawer } from "./detection.js";

const CRIT = ["", "low", "medium", "high", "critical"];

export async function render(ctx) {
  const { root } = ctx;
  root.append(h("div", { class: "page-head" },
    h("div", {}, h("h1", {}, "Assets"), h("p", {}, "One row per internal address, across every analysed capture: when it was first and last seen, its MAC addresses, and the ownership a person supplies. Refreshes never overwrite what an analyst typed.")),
    can("analyst") ? h("button", { class: "btn", onclick: async () => { try { const r = await post("/assets/sync", {}); toast(`${r.assets} asset(s) refreshed`, "success"); load(); } catch (e) { toast(e.message, "error"); } } }, "Refresh from captures") : readOnlyNote("Analysts can refresh the inventory.")));
  const summary = h("div", { class: "row", style: { marginBottom: "10px" } });
  const filters = h("div", { class: "filters" });
  const body = h("div", {});
  root.append(summary, filters, body);
  const f = { q: "", owner: "", tag: "", criticality: "", unowned: false };

  async function load() {
    clear(body).append(loading());
    let d;
    try { d = await get("/assets", { q: f.q, owner: f.owner, tag: f.tag, criticality: f.criticality, unowned: f.unowned ? 1 : "" }); }
    catch (e) { clear(body).append(errorBox(e, load)); return; }
    clear(summary).append(
      h("span", { class: "badge" }, `${fmtNum(d.summary.total)} assets`),
      h("span", { class: "badge" }, `${fmtNum(d.summary.owned)} with an owner`),
      h("span", { class: "badge" }, `${fmtNum(d.summary.unowned)} unowned`),
      ...Object.entries(d.summary.by_criticality).filter(([k]) => k).map(([k, v]) => h("span", { class: `badge sev-${k}` }, `${k}: ${v}`)));
    clear(filters).append(
      field("Search", h("input", { value: f.q, placeholder: "ip, mac, owner", "aria-label": "Search assets", onchange: (e) => { f.q = e.target.value.trim(); load(); } })),
      field("Owner", select([["", "Any"], ...d.summary.owners.map((o) => [o, o])], f.owner, (v) => { f.owner = v; load(); }, { "aria-label": "Owner" })),
      field("Tag", select([["", "Any"], ...d.summary.tags.map((t) => [t, t])], f.tag, (v) => { f.tag = v; load(); }, { "aria-label": "Tag" })),
      field("Criticality", select(CRIT.map((c) => [c, c || "Any"]), f.criticality, (v) => { f.criticality = v; load(); }, { "aria-label": "Criticality" })),
      h("label", { class: "row" }, h("input", { type: "checkbox", checked: f.unowned, onchange: (e) => { f.unowned = e.target.checked; load(); } }), "Unowned only"));
    clear(body);
    if (!d.items.length) { body.append(emptyState("No assets", "Analyse a capture: internal addresses become assets automatically.")); return; }
    body.append(dataTable({ caption: "Asset inventory", onRow: (r) => open(r.ip),
      columns: [
        { label: "Address", render: (r) => mono(r.ip) },
        { label: "MAC", render: (r) => mono(r.mac || "–") },
        { label: "Seen (UTC)", render: (r) => h("span", {}, fmtTs(r.first_seen).slice(5, 16), h("div", { class: "hint" }, "to " + fmtTs(r.last_seen).slice(5, 16))) },
        { label: "Captures", cls: "num", render: (r) => (r.captures || []).length },
        { label: "Owner", render: (r) => r.owner || h("span", { class: "muted" }, "unowned") },
        { label: "Tags", render: (r) => (r.tags || []).map((t) => h("span", { class: "chip" }, t)) },
        { label: "Criticality", render: (r) => r.criticality ? h("span", { class: `badge sev-${r.criticality}` }, r.criticality) : "–" }], rows: d.items }));
    body.append(h("p", { class: "hint" }, "Open a row to set the owner, tags, criticality and notes, and to see the findings and incidents that name the address."));
  }

  // a link to one asset opens that asset (#/assets/10.0.0.5)
  const linked = ctx.rest && ctx.rest[0] ? decodeURIComponent(ctx.rest[0]) : "";
  if (linked) open(linked);

  async function open(ip) {
    const dr = drawer(`Asset ${ip}`);
    dr.body.append(loading());
    let a;
    try { a = await get(`/assets/${encodeURIComponent(ip)}`); } catch (e) { clear(dr.body).append(errorBox(e)); return; }
    const owner = h("input", { value: a.owner, maxlength: 80, "aria-label": "Owner", disabled: !can("analyst") });
    const tags = h("input", { value: (a.tags || []).join(", "), placeholder: "laptop, finance", "aria-label": "Tags", disabled: !can("analyst") });
    const crit = select(CRIT.map((c) => [c, c || "none"]), a.criticality, () => {}, { "aria-label": "Criticality", disabled: !can("analyst") });
    const notes = h("textarea", { rows: 3, maxlength: 2000, "aria-label": "Notes", disabled: !can("analyst") });
    notes.value = a.notes || "";
    clear(dr.body).append(copyLink(`#/assets/${encodeURIComponent(ip)}`, "Copy link to this asset"),
      kv([["Address", mono(a.ip)], ["MAC", mono(a.mac || "–")], ["All MACs", mono((a.macs || []).join(", ") || "–")],
        ["First seen (UTC)", fmtTs(a.first_seen)], ["Last seen (UTC)", fmtTs(a.last_seen)], ["Captures", (a.captures || []).map((c) => `#${c}`).join(", ") || "–"]]),
      h("div", { class: "grid g2", style: { marginTop: "12px" } }, field("Owner", owner), field("Tags (comma separated)", tags), field("Criticality", crit)),
      field("Notes", notes),
      can("analyst") ? h("button", { class: "btn btn-primary", style: { marginTop: "8px" }, onclick: async () => {
        try {
          await patch(`/assets/${encodeURIComponent(ip)}`, { owner: owner.value, tags: tags.value.split(",").map((x) => x.trim()).filter(Boolean), criticality: crit.value, notes: notes.value });
          toast("Asset saved", "success"); load();
        } catch (e) { toast(e.message, "error"); }
      } }, "Save") : readOnlyNote("Viewers cannot change ownership."),
      h("section", { style: { marginTop: "14px" } }, h("h3", {}, "Findings on this address"), a.findings.length
        ? h("div", {}, a.findings.map((x) => h("div", { class: "row" }, h("span", { class: `badge sev-${x.severity}` }, x.severity), h("span", {}, `${x.rule_id} ${x.title}`), h("button", { class: "btn btn-sm", onclick: () => findingDrawer(x.id) }, "Evidence"))))
        : h("p", { class: "muted" }, "No findings name this address.")),
      h("section", {}, h("h3", {}, "Incidents"), a.incidents.length ? h("div", {}, a.incidents.map((i) => h("div", { class: "row" }, h("a", { href: `#/incidents/${i.id}` }, `#${i.id}`), h("span", {}, i.title), h("span", { class: "badge" }, i.status)))) : h("p", { class: "muted" }, "None.")));
  }

  await load();
}
