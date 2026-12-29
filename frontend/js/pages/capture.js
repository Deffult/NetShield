import { get, post, del, upload } from "../api.js";
import { h, clear, loading, errorBox, emptyState, toast, confirmDialog, fmtNum, fmtBytes, fmtTs, statusBadge, field, select, kv, drawer, pager, mono, errText } from "../ui.js";
import { setScope } from "../main.js";
import { can, readOnlyNote } from "../auth.js";

const changed = () => window.dispatchEvent(new Event("ns:captures-changed"));

export async function render(ctx) {
  const { root } = ctx;
  let page = 1, projects = [], ifaceInfo = null, liveTimer = null, listTimer = null;
  const stopLive = () => { if (liveTimer) clearInterval(liveTimer); liveTimer = null; };
  const stopList = () => { if (listTimer) clearInterval(listTimer); listTimer = null; };
  ctx.onCleanup(() => { stopLive(); stopList(); });
  root.append(h("div", { class: "page-head" }, h("div", {}, h("h1", {}, "Capture Manager"), h("p", {}, "Upload PCAP/PCAPNG files or run an authorized live capture. Both go through the same analysis pipeline."))));
  const top = h("div", { class: "grid g2" });
  const listBox = h("section", { class: "card", style: { marginTop: "14px" } });
  root.append(top, listBox);

  try { projects = (await get("/projects", { page_size: 200 })).items; } catch (e) { top.append(errorBox(e)); return; }

  // ---------- upload ----------
  const projSel = h("select", { "aria-label": "Project" }, projects.map((p) => h("option", { value: p.id }, p.name)));
  const fileInput = h("input", { type: "file", accept: ".pcap,.pcapng,.cap", id: "file", class: "sr-only" });
  const bar = h("div", { class: "progress", hidden: true }, h("div", { style: { width: "0%" } }));
  const msg = h("p", { class: "muted", role: "status" });
  const drop = h("div", { class: "drop", tabindex: 0, role: "button", "aria-label": "Choose a capture file to upload" }, h("strong", {}, "Drop a capture file here"), h("div", {}, "or click to choose"), h("div", { class: "hint" }, "Supported: PCAP (µs/ns, either endianness) and PCAPNG. Link types: Ethernet, VLAN, Linux cooked, raw IP, loopback."));
  async function doUpload(file) {
    if (!file) return;
    bar.hidden = false; bar.firstChild.style.width = "0%"; msg.textContent = `Uploading ${file.name} (${fmtBytes(file.size)})…`;
    try {
      const cap = await upload(file, { project_id: projSel.value, auto_analyze: "true" }, (f) => { bar.firstChild.style.width = `${(f * 100).toFixed(0)}%`; });
      msg.textContent = `Uploaded as capture #${cap.id}; analysis started.`;
      toast(`Capture #${cap.id} uploaded`, "success");
      changed(); await loadList();
    } catch (e) { msg.textContent = ""; toast(`Upload rejected: ${e.message}`, "error"); }
    finally { bar.hidden = true; fileInput.value = ""; }
  }
  drop.addEventListener("click", () => fileInput.click());
  drop.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); fileInput.click(); } });
  drop.addEventListener("dragover", (e) => { e.preventDefault(); drop.classList.add("over"); });
  drop.addEventListener("dragleave", () => drop.classList.remove("over"));
  drop.addEventListener("drop", (e) => { e.preventDefault(); drop.classList.remove("over"); doUpload(e.dataTransfer.files[0]); });
  fileInput.addEventListener("change", () => doUpload(fileInput.files[0]));
  top.append(can("analyst") ? h("section", { class: "card" }, h("h2", {}, "Upload a capture"), field("Project", projSel), h("div", { style: { height: "8px" } }), drop, fileInput, h("div", { style: { height: "8px" } }), bar, msg)
    : h("section", { class: "card" }, h("h2", {}, "Upload a capture"), readOnlyNote("Your role (viewer) is read-only. Analysts and administrators can upload and analyze captures.")));

  // ---------- live ----------
  const live = h("section", { class: "card" }, h("h2", {}, "Live capture"));
  top.append(live);
  async function renderLive() {
    clear(live).append(h("h2", {}, "Live capture"));
    if (!can("admin")) { live.append(readOnlyNote("Starting and stopping live capture is restricted to administrators.")); return; }
    try { ifaceInfo = await get("/captures/interfaces"); } catch (e) { live.append(errorBox(e, renderLive)); return; }
    const perm = ifaceInfo.permission;
    const active = (await get("/captures", { status: "capturing" }).catch(() => ({ items: [] }))).items[0];
    if (active) return renderActive(active.id);
    live.append(h("div", { class: `notice ${perm.available ? "ok" : ""}` }, perm.available ? "Raw packet capture is available. The capture runs in a separate helper process that drops privileges after opening the socket." : `Live capture is unavailable here: ${perm.reason}`));
    const iface = h("select", { "aria-label": "Interface" }, ifaceInfo.interfaces.map((i) => h("option", { value: i.name }, `${i.name} (${i.state}${i.loopback ? ", loopback" : ""})`)));
    const filt = h("input", { placeholder: "e.g. tcp and port 443", maxlength: 256, "aria-label": "Capture filter" });
    const secs = h("input", { type: "number", min: 1, max: 86400, placeholder: "default", "aria-label": "Max seconds" });
    const pk = h("input", { type: "number", min: 1, placeholder: "default", "aria-label": "Max packets" });
    const auth = h("input", { type: "checkbox", id: "auth" });
    const startBtn = h("button", { class: "btn btn-primary", disabled: !perm.available, onclick: async () => {
      if (!auth.checked) { toast("Confirm that you are authorized to monitor this interface first.", "error"); return; }
      startBtn.disabled = true;
      try {
        const r = await post("/captures/live/start", { interface: iface.value, capture_filter: filt.value.trim(), authorized: true, max_seconds: secs.value ? Number(secs.value) : null, max_packets: pk.value ? Number(pk.value) : null });
        toast(`Live capture #${r.capture_id} started`, "success"); changed(); await renderLive(); await loadList();
      } catch (e) { toast(`Could not start capture: ${e.message}`, "error"); startBtn.disabled = !perm.available; await loadList(); }
    } }, "Start capture");
    live.append(h("div", { class: "grid" }, field("Interface", iface), field("Capture filter (optional)", filt, "Allowed: tcp/udp/icmp/arp/ip/ip6, [src|dst] host/port/net, and/or/not, parentheses. Validated server-side."),
      h("div", { class: "row" }, field("Max seconds", secs), field("Max packets", pk)),
      h("label", { class: "row" }, auth, h("span", {}, "I am authorized to monitor traffic on this interface.")), h("div", {}, startBtn)),
      h("p", { class: "hint" }, "Packets are truncated after the transport header (no payloads stored), then analyzed after you stop. NetShield never changes firewall rules or blocks traffic."));
  }
  function rollingText(r) {
    if (!r || !r.interval_seconds) return "off";
    if (r.error) return `last run failed: ${r.error}`;
    if (!r.runs) return `every ${r.interval_seconds} s (waiting for first run)`;
    return `run ${r.runs}, ${fmtNum(r.incidents)} incident(s), ${fmtNum(r.findings)} finding(s) so far (interim; final analysis follows the stop)`;
  }
  function renderActive(id) {
    clear(live).append(h("h2", {}, "Live capture running"));
    const stats = h("div", {});
    const stopBtn = h("button", { class: "btn btn-danger", onclick: async () => { stopBtn.disabled = true; try { await post("/captures/live/stop", { capture_id: id }); toast("Capture stopped; analysis started", "success"); } catch (e) { toast(`Stop failed: ${e.message}`, "error"); } stopLive(); changed(); await renderLive(); await loadList(); } }, "Stop capture");
    live.append(stats, h("div", { style: { marginTop: "10px" } }, stopBtn));
    const tick = async () => {
      try {
        const c = await get(`/captures/${id}`);
        if (c.status !== "capturing") { stopLive(); changed(); await renderLive(); await loadList(); return; }
        const s = c.live || {};
        clear(stats).append(kv([["Capture", `#${id} on ${c.interface}`], ["Filter", c.capture_filter || "none"], ["State", s.state], ["Packets kept", fmtNum(s.packets)], ["Packets seen", fmtNum(s.seen)], ["Bytes written", fmtBytes(s.bytes_written)], ["Kernel drops", fmtNum(s.dropped_by_kernel)], ["Elapsed", `${(s.elapsed || 0).toFixed(1)} s`], ["Privileges dropped", s.dropped_privileges ? "yes" : "no"], ["Interim analysis", rollingText(c.rolling)]]), c.rolling && c.rolling.runs ? h("div", { style: { marginTop: "8px" } }, h("button", { id: "roll-view", class: "btn btn-sm", onclick: () => { setScope(id); location.hash = "#/incidents"; } }, "View interim incidents")) : null);
      } catch (e) { clear(stats).append(errorBox(e)); stopLive(); }
    };
    tick(); stopLive(); liveTimer = setInterval(tick, 1000);
  }
  await renderLive();

  // ---------- history ----------
  async function loadList() {
    let d;
    try { d = await get("/captures", { page, page_size: 15, sort: "created", order: "desc" }); } catch (e) { clear(listBox).append(h("h2", {}, "Capture history"), errorBox(e, loadList)); return; }
    clear(listBox).append(h("h2", {}, "Capture history"));
    if (!d.items.length) { listBox.append(emptyState("No captures yet", "Upload a file above to get started.")); return; }
    const busy = d.items.some((c) => ["queued", "analyzing"].includes(c.status) || (c.job && ["queued", "running"].includes(c.job.status)));
    const rows = d.items.map((c) => {
      const j = c.job, running = j && ["queued", "running"].includes(j.status);
      return h("tr", {}, h("td", {}, `#${c.id}`), h("td", { class: "wrap" }, c.name), h("td", {}, c.source), h("td", {}, statusBadge(c.status), running ? h("div", { class: "progress", style: { width: "90px", marginTop: "4px" } }, h("div", { style: { width: `${(j.progress * 100).toFixed(0)}%` } })) : null, running ? h("div", { class: "hint" }, `${j.stage} ${(j.progress * 100).toFixed(0)}%`) : null),
        h("td", { class: "num" }, fmtNum(c.packets_parsed || c.packets_total)), h("td", { class: "num" }, c.packets_malformed ? h("span", { class: "sev-medium" }, fmtNum(c.packets_malformed)) : "0"), h("td", { class: "num" }, c.stats && c.stats.flows !== undefined ? fmtNum(c.stats.flows) : "–"),
        h("td", { class: "num" }, c.stats && c.stats.incidents !== undefined ? fmtNum(c.stats.incidents) : "–"), h("td", {}, fmtTs(c.created_at)),
        h("td", {}, h("div", { class: "row" },
          h("button", { class: "btn btn-sm", onclick: () => details(c.id) }, "Details"),
          c.status === "analyzed" ? h("button", { class: "btn btn-sm", onclick: () => { setScope(c.id); location.hash = "#/incidents"; } }, "Incidents") : null,
          running && can("analyst") ? h("button", { class: "btn btn-sm btn-danger", onclick: async () => { try { await post(`/analysis/${j.id}/cancel`); toast("Cancellation requested"); } catch (e) { toast(e.message, "error"); } await loadList(); } }, "Cancel")
            : running && can("analyst") ? h("button", { class: "btn btn-sm btn-danger", onclick: async () => {
              if (!(await confirmDialog("Cancel analysis", `Stop analysing ${c.name}? Packets already parsed stay stored; the rest are not analysed.`, "Cancel analysis", true))) return;
              try {
                const out = await post(`/analysis/${c.job.id}/cancel`);
                // the endpoint waits for the worker and reports what happened, so say what it said
                if (out.stopped) toast(`Analysis stopped (${out.status})`);
                else toast(`Cancellation requested, still running: ${out.note}`, "error");
              } catch (e) { toast(errText(e), "error"); }
              await loadList();
            } }, "Cancel") : null,
            c.status !== "capturing" && !running && can("analyst") ? h("button", { class: "btn btn-sm", onclick: async () => { try { await post(`/analysis/${c.id}/start`); toast("Re-analysis started"); } catch (e) { toast(errText(e), "error"); } await loadList(); } }, c.status === "uploaded" || c.status === "captured" ? "Analyze" : "Re-analyze") : null,
          c.status !== "capturing" && !running && can("admin") ? h("button", { class: "btn btn-sm btn-danger", onclick: async () => { if (await confirmDialog("Delete capture?", `Capture #${c.id} (${c.name}), its stored file, flows, findings and incidents will be permanently deleted.`, "Delete", true)) { try { await del(`/captures/${c.id}`); toast("Capture deleted", "success"); changed(); } catch (e) { toast(e.message, "error"); } await loadList(); } } }, "Delete") : null)));
    });
    listBox.append(h("div", { class: "table-wrap" }, h("table", { class: "table" }, h("thead", {}, h("tr", {}, ["ID", "Name", "Source", "Status", "Packets", "Malformed", "Flows", "Incidents", "Created (UTC)", "Actions"].map((x) => h("th", { scope: "col" }, x)))), h("tbody", {}, rows))), pager(d, (p) => { page = p; loadList(); }));
    if (busy && !listTimer) listTimer = setInterval(async () => { if (!ctx.isCurrent()) return stopList(); await loadList(); changed(); }, 1500);
    if (!busy) stopList();  // nothing left to wait for
  }
  async function details(id) {
    const dr = drawer(`Capture #${id}`);
    dr.body.append(loading());
    try {
      const c = await get(`/captures/${id}`), s = await get(`/captures/${id}/statistics`);
      clear(dr.body).append(kv([["Name", c.name], ["Status", statusBadge(c.status)], ["SHA-256", c.sha256 ? mono(c.sha256) : "–"], ["Size", fmtBytes(c.file_size)], ["Format", c.stats && c.stats.capture_format], ["Packets total", fmtNum(c.packets_total)], ["Parsed", fmtNum(c.packets_parsed)], ["Malformed", fmtNum(c.packets_malformed)],
        ["Duplicates dropped", fmtNum(c.parse_warnings && c.parse_warnings.duplicates)], ["Unsupported link type", fmtNum(c.parse_warnings && c.parse_warnings.unsupported_linktype)], ["Time range (UTC)", `${fmtTs(c.first_ts)} → ${fmtTs(c.last_ts)}`], ["Error", c.error]]));
      const w = (c.parse_warnings && c.parse_warnings.warnings) || {};
      dr.body.append(h("section", {}, h("h3", {}, "Parsing warnings"), Object.keys(w).length ? kv(Object.entries(w).map(([k, v]) => [k, fmtNum(v)])) : h("p", { class: "muted" }, "None reported.")));
      const re = (c.stats && c.stats.rule_errors) || {};
      if (Object.keys(re).length) dr.body.append(h("div", { class: "notice bad" }, h("strong", {}, "Detection rule errors"), kv(Object.entries(re))));
      if (s.live && Object.keys(s.live).length) dr.body.append(h("section", {}, h("h3", {}, "Live capture result"), kv([["Stop reason", s.live.stop_reason], ["Packets kept / seen", `${fmtNum(s.live.packets)} / ${fmtNum(s.live.seen)}`], ["Kernel drops", fmtNum(s.live.dropped_by_kernel)], ["Privileges dropped", s.live.dropped_privileges ? "yes" : "no"]])));
      try { dr.body.append(await externalCard(id, c)); } catch (e) { dr.body.append(errorBox(e)); }
    } catch (e) { clear(dr.body).append(errorBox(e)); }
  }
  await loadList();

  async function externalCard(id, c) {
    const info = await get(`/captures/${id}/external-alerts`);
    const sec = h("section", { id: "ext-card" }, h("h3", {}, "External detector alerts (Suricata / Zeek)"),
      h("p", { class: "hint" }, "Import the alert output of another tool for this same traffic. Each alert becomes a finding that is scored and correlated with NetShield's own. NetShield does not re-check the other tool's verdict."));
    if (info.sources.length) sec.append(kv(info.sources.map((x) => [x.source, `${fmtNum(x.n)} alerts, imported by ${x.imported_by || "–"}`])),
      h("ul", {}, info.top_signatures.slice(0, 5).map((x) => h("li", {}, `${x.source}: ${x.signature} (${fmtNum(x.n)})`))));
    else sec.append(h("p", { class: "muted" }, "Nothing imported."));
    if (!can("analyst")) return sec.appendChild(readOnlyNote("analyst")) && sec;
    if (c.first_ts == null) return sec.append(h("p", { class: "muted" }, "Analyze the capture first.")) || sec;
    const file = h("input", { type: "file", id: "ext-file", accept: ".json,.log,.txt,.jsonl" });
    const src = select([["auto", "Detect automatically"], ["suricata", "Suricata eve.json"], ["zeek", "Zeek notice.log / intel.log"]], "auto");
    src.id = "ext-source";
    const msg = h("div", { id: "ext-msg", role: "status" });
    const go = h("button", { class: "btn", id: "ext-import", onclick: async () => {
      const f = file.files[0];
      if (!f) { toast("Choose a file first", "bad"); return; }
      go.disabled = true;
      try {
        const r = await post(`/captures/${id}/external-alerts`, { text: await f.text(), source: src.value });
        clear(msg).append(h("div", { class: "notice" }, `Imported ${fmtNum(r.accepted)} ${r.source} alert(s). ${r.rejected_outside_capture_window} outside the capture's time range, ${r.invalid_lines} unreadable lines, ${r.ignored_non_alert_events} non-alert events skipped. Re-analysis started.`));
        changed();
      } catch (e) { clear(msg).append(errorBox(e)); } finally { go.disabled = false; }
    } }, "Import and re-analyze");
    sec.append(h("div", { class: "form-row" }, field("Alert file (up to ~12 MB)", file), field("Format", src), go), msg);
    if (can("admin") && info.sources.length) sec.append(h("button", { class: "btn btn-sm btn-danger", id: "ext-remove", onclick: async () => {
      if (!(await confirmDialog("Remove imported alerts", "Remove all imported Suricata/Zeek alerts for this capture and re-analyze it?", "Remove", true))) return;
      try { await del(`/captures/${id}/external-alerts`); toast("Removed; re-analysis started"); changed(); } catch (e) { toast(e.message, "bad"); }
    } }, "Remove imported alerts"));
    return sec;
  }
}
