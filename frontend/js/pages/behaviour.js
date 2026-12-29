// Behaviour: what each internal device has been seen doing, and what changed.
import { get, del } from "../api.js";
import { replaceParams } from "../main.js";
import { h, clear, loading, errorBox, emptyState, toast, confirmDialog, fmtNum, fmtTs, dataTable, field, select, kv, mono, drawer, tabs } from "../ui.js";
import { can, readOnlyNote } from "../auth.js";
import { findingDrawer } from "./detection.js";

const LABELS = { protocols: "Protocols", ports: "Destination ports", peers: "External peers", dns_bases: "Domains looked up", ja3: "TLS fingerprints (JA3)", hours: "Active hours (UTC)" };

export async function render(ctx) {
  const { root, params } = ctx;
  let tab = params.tab || "devices";
  root.append(h("div", { class: "page-head" },
    h("div", {}, h("h1", {}, "Device Behaviour"), h("p", {}, "Each internal device has a profile learned from every analysed capture of this project: protocols, ports, external peers, domains, TLS fingerprints and hours of activity. A drift finding fires when a device does something its own history does not contain.")),
    can("admin") ? h("button", { class: "btn btn-danger", onclick: async () => {
      if (await confirmDialog("Forget every profile?", "All learned behaviour profiles for this project are deleted. The next analyses start from scratch and will not report drift until they have history again.", "Reset all", true)) {
        try { const r = await del("/profiles"); toast(`Reset ${r.reset_rows} profile(s)`, "success"); load(); } catch (e) { toast(e.message, "error"); }
      }
    } }, "Reset all profiles") : readOnlyNote("Only administrators can reset profiles.")));
  const tabBar = h("div", {});
  const body = h("div", {});
  root.append(tabBar, body);
  const drawTabs = () => clear(tabBar).append(tabs([["devices", "Devices"], ["tls", "TLS fingerprints"]], tab, (t) => { tab = t; replaceParams({ tab: t }); drawTabs(); load(); }));

  async function load() {
    drawTabs();
    if (tab === "tls") return loadTls();
    clear(body).append(loading());
    let d, drift;
    try {
      d = await get("/profiles", { project_id: scope.captureId ? undefined : undefined });
      drift = await get("/drift");
    } catch (e) { clear(body).append(errorBox(e, load)); return; }
    clear(body);
    body.append(h("p", { class: "hint" }, d.note));
    if (!d.items.length) { body.append(emptyState("No profiles yet", "Profiles are learned when a capture is analysed. Analyse two captures with the same device in both to see drift.")); return; }
    const cols = [{ label: "Device", render: (r) => mono(r.device_ip) }, ...["protocols", "ports", "peers", "dns_bases", "ja3", "hours"].map((k) => ({ label: LABELS[k].split(" ")[0], cls: "num", render: (r) => fmtNum(r.counts[k] || 0) })),
      { label: "Captures", cls: "num", render: (r) => (r.captures || []).length }, { label: "Drift", cls: "num", render: (r) => r.drift_events ? h("span", { class: "bad-text" }, String(r.drift_events)) : "0" },
      { label: "Last seen (UTC)", render: (r) => fmtTs(r.last_seen) }];
    body.append(dataTable({ caption: "Device profiles", columns: cols, rows: d.items, onRow: (r) => open(r.device_ip) }));
    body.append(h("h2", { style: { marginTop: "18px" } }, "Recent drift"));
    if (!drift.items.length) body.append(h("p", { class: "muted" }, "No drift recorded. Either every device is behaving as before, or there is not enough history yet."));
    else body.append(dataTable({ caption: "Drift events", columns: [{ label: "When (UTC)", render: (r) => fmtTs(r.first_seen) }, { label: "Device", render: (r) => mono(r.device_ip) }, { label: "Capture", render: (r) => `#${r.capture_id}` },
      { label: "Feature", render: (r) => LABELS[r.feature] || r.feature }, { label: "New values", cls: "wrap", render: (r) => mono(r.observed_value) }], rows: drift.items.slice(0, 40) }));
  }

  async function loadTls() {
    clear(body).append(loading());
    let inv, changes;
    try { inv = await get("/tls/inventory"); changes = await get("/tls/changes"); } catch (e) { clear(body).append(errorBox(e, load)); return; }
    clear(body);
    body.append(h("p", { class: "hint" }, inv.note));
    if (!inv.items.length) { body.append(emptyState("No TLS fingerprints yet", "ClientHellos are fingerprinted during analysis. Analyse two captures that speak TLS from the same host to see the inventory build up and any change reported.")); return; }
    body.append(dataTable({ caption: "TLS fingerprint inventory", columns: [
      { label: "Device", render: (r) => mono(r.device_ip) }, { label: "Server", render: (r) => mono(r.server) }, { label: "JA3", render: (r) => mono(r.ja3.slice(0, 16) + "…") },
      { label: "Handshakes", cls: "num", render: (r) => fmtNum(r.handshakes) }, { label: "Captures", cls: "num", render: (r) => (r.captures || []).length },
      { label: "Changes", cls: "num", render: (r) => r.changes ? h("span", { class: "bad-text" }, String(r.changes)) : "0" },
      { label: "Last seen (UTC)", render: (r) => fmtTs(r.last_seen) }], rows: inv.items }));
    body.append(h("h2", { style: { marginTop: "18px" } }, "Fingerprint changes"));
    if (!changes.items.length) body.append(h("p", { class: "muted" }, "No change recorded: every device presented the same fingerprint to each server it had used before."));
    else body.append(dataTable({ caption: "Fingerprint changes", columns: [
      { label: "When (UTC)", render: (r) => fmtTs(r.observed_at) }, { label: "Device", render: (r) => mono(r.device_ip) }, { label: "Server", render: (r) => mono(r.server) },
      { label: "Old JA3", render: (r) => mono(r.old_ja3.slice(0, 12) + "…") }, { label: "New JA3", render: (r) => mono(r.new_ja3.slice(0, 12) + "…") },
      { label: "Capture", render: (r) => `#${r.capture_id}` }], rows: changes.items.slice(0, 40) }));
  }

  async function open(ip) {
    const dr = drawer(`Behaviour: ${ip}`);
    dr.body.append(loading());
    try {
      const p = await get(`/profiles/${ip}`);
      clear(dr.body).append(
        kv([["First seen (UTC)", fmtTs(p.first_seen)], ["Last seen (UTC)", fmtTs(p.last_seen)], ["Captures", (p.captures || []).map((c) => `#${c}`).join(", ") || "–"], ["Drift events", String(p.drift.length)]]),
        ...Object.entries(p.features).map(([k, v]) => h("section", {}, h("h3", {}, LABELS[k] || k), h("div", { class: "hint mono" }, (v || []).join(", ") || "none"))),
        p.findings.length ? h("section", {}, h("h3", {}, "Drift findings"), ...p.findings.map((f) => h("div", { class: "row" }, h("a", { href: "#/detection?rule_id=NS-R020" }, `${f.title}`), h("span", { class: "hint" }, `capture #${f.capture_id} · risk ${f.risk_score}`), h("button", { class: "btn btn-sm", onclick: () => findingDrawer(f.id) }, "Evidence")))) : null,
        can("admin") ? h("button", { class: "btn btn-danger", onclick: async () => { if (await confirmDialog("Forget this device's profile?", `The learned features for ${ip} are deleted.`, "Reset", true)) { try { await del("/profiles", { device_ip: ip }); toast("Profile reset", "success"); dr.close(); load(); } catch (e) { toast(e.message, "error"); } } } }, "Reset this profile") : null);
    } catch (e) { clear(dr.body).append(errorBox(e)); }
  }

  await load();
}
