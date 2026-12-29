// Entity timeline: one host across every capture, on one time axis. The question an investigation actually asks.
import { get } from "../api.js";
import { h, clear, loading, errorBox, emptyState, fmtNum, fmtTs, sevBadge, statusBadge, mono, field } from "../ui.js";

export async function render(ctx) {
  const { root, params } = ctx;
  root.append(h("div", { class: "page-head" },
    h("div", {}, h("h1", {}, "Entity Timeline"),
      h("p", {}, "One address across every capture you can read: its flows, findings and incidents on one time axis, newest first. This is an address, not a person - the build has no identity mapping."))));
  const input = h("input", { class: "input", type: "text", placeholder: "10.0.0.5", value: params.ip || "", "aria-label": "Address", id: "entity-ip" });
  const summary = h("div", { class: "row", id: "entity-summary", style: { marginBottom: "10px" } });
  const body = h("div", {});
  root.append(h("div", { class: "card", style: { marginBottom: "14px" } },
    h("div", { class: "row" },
      field("Address", input),
      h("button", { class: "btn btn-primary", id: "entity-load", onclick: () => load() }, "Show timeline"),
      h("span", { class: "muted" }, "Pick an address from a finding or an asset, or type one."))), summary, body);

  async function load() {
    const ip = input.value.trim();
    clear(summary);
    if (!ip) { clear(body).append(emptyState("Enter an address", "The timeline is per address: type one above or open an asset and copy its IP.")); return; }
    clear(body).append(loading());
    let d;
    try { d = await get(`/timeline/${encodeURIComponent(ip)}`, { page_size: 100 }); }
    catch (e) { clear(body).append(errorBox(e, load)); return; }
    const e0 = d.entity;
    clear(summary).append(
      h("span", { class: "badge" }, mono(e0.ip)),
      h("span", { class: "badge" }, `${fmtNum(e0.captures)} capture(s)`),
      h("span", { class: "badge" }, `${fmtNum(d.total)} event(s)`),
      ...Object.entries(d.counts).map(([k, v]) => h("span", { class: "badge" }, `${k}: ${fmtNum(v)}`)),
      e0.asset ? h("span", { class: "badge" }, e0.asset.owner ? `owner: ${e0.asset.owner}` : "asset, no owner") : h("span", { class: "badge" }, "no asset record"));
    clear(body);
    if (!d.items.length) {
      body.append(emptyState("Nothing for this address", "No flow, finding or incident in the captures you can read mentions it. Check the address, or that the capture holding it is analysed."));
      return;
    }
    body.append(h("section", { class: "card" },
      h("div", { class: "row between" },
        h("h2", {}, "Activity"),
        h("span", { class: "muted" }, e0.first_seen ? `${fmtTs(e0.first_seen)} → ${fmtTs(e0.last_seen)} (UTC)` : "")),
      h("div", { class: "table-wrap" }, h("table", { class: "table", id: "entity-timeline" },
        h("thead", {}, h("tr", {}, ["Time (UTC)", "Kind", "What", "Capture", "Detail"].map((x) => h("th", { scope: "col" }, x)))),
        h("tbody", {}, d.items.map((i) => h("tr", { class: `ev-${i.kind}` },
          h("td", {}, fmtTs(i.ts)),
          h("td", {}, h("span", { class: "badge" }, i.kind)),
          h("td", {}, i.kind === "incident" ? h("a", { href: `#/incidents/${i.id}` }, i.title)
            : i.kind === "finding" ? h("a", { href: `#/detection?finding=${i.id}` }, i.title) : mono(i.title)),
          h("td", {}, h("a", { href: `#/capture` }, i.capture_name)),
          h("td", {}, i.severity ? sevBadge(i.severity) : null, i.status ? statusBadge(i.status) : null,
            i.kind === "flow" ? h("span", { class: "muted" }, ` ${fmtNum(i.packets)} pkts, ${fmtNum(i.bytes)} B${i.state ? `, ${i.state}` : ""}`) : null))))))));
    body.append(h("p", { class: "muted" }, d.note));
  }
  if (input.value) await load();
}
