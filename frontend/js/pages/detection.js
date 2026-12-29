import { get, post, patch, del } from "../api.js";
import { h, clear, loading, errorBox, emptyState, toast, confirmDialog, copyLink, fmtNum, fmtTs, fmtScore, sevBadge, statusBadge, dataTable, pager, field, select, tabs, drawer, kv, mono, scoreMeter, SEVERITIES } from "../ui.js";
import { replaceParams } from "../main.js";
import { can, readOnlyNote } from "../auth.js";

export function indicatorList(inds) {
  return h("div", {}, (inds || []).map((i) => h("div", { class: "ind" }, h("span", { class: i.met ? "met" : "unmet", "aria-label": i.met ? "indicator met" : "indicator not met" }, i.met ? "✔" : "○"),
    h("span", {}, h("strong", {}, i.name), h("div", { class: "hint" }, i.description)), h("span", { class: "mono" }, `${i.value === null || i.value === undefined ? "not triggered" : i.value} ${i.threshold !== undefined && i.threshold !== null ? `(threshold ${i.threshold})` : ""}`))));
}
export function breakdownTable(rows, title) {
  return h("div", {}, h("h4", {}, title), h("div", { class: "table-wrap" }, h("table", { class: "table" }, h("thead", {}, h("tr", {}, ["Component", "Value", "Weight", "Contribution", "Why"].map((x) => h("th", { scope: "col" }, x)))),
    h("tbody", {}, (rows || []).map((r) => h("tr", {}, h("td", {}, r.component), h("td", { class: "num" }, String(r.value)), h("td", { class: "num" }, String(r.weight)), h("td", { class: "num" }, fmtScore(r.contribution)), h("td", { class: "wrap" }, r.note || "")))))));
}
export function mitreChips(list) {
  if (!list || !list.length) return h("span", { class: "muted" }, "none mapped");
  return h("span", { class: "warnbar" }, list.map((t) => h("a", { class: "chip", href: t.url, target: "_blank", rel: "noopener noreferrer", title: `${t.name}${t.tactics.length ? " (" + t.tactics.join(", ") + ")" : ""}` }, `${t.id} ${t.name}`.trim())));
}
export async function findingDrawer(id) {
  const dr = drawer(`Finding #${id}`);
  dr.body.append(loading());
  try {
    const f = await get(`/findings/${id}`);
    clear(dr.body).append(copyLink(`#/detection/${id}`, "Copy link to this finding"),
      h("div", { class: "row" }, sevBadge(f.severity), h("strong", {}, f.rule_id), h("span", {}, f.title)), h("p", {}, f.summary),
      h("div", { class: "grid" }, scoreMeter("Risk (heuristic)", f.risk_score, "risk"), scoreMeter("Confidence (heuristic)", f.confidence_score, "conf")),
      kv([["Source", mono(f.src_ip)], ["Destinations", f.dst_ips.length ? mono(f.dst_ips.slice(0, 15).join(", ") + (f.dst_ips.length > 15 ? ` … +${f.dst_ips.length - 15}` : "")) : "–"], ["Window (UTC)", `${fmtTs(f.first_seen)} → ${fmtTs(f.last_seen)}`], ["Incident", f.incident_id ? h("a", { href: `#/incidents/${f.incident_id}` }, `#${f.incident_id}`) : "none"]]),
      h("section", {}, h("h3", {}, "Indicators"), indicatorList(f.evidence.indicators)),
      h("section", {}, h("h3", {}, "Measured values"), kv(Object.entries(f.evidence.metrics || {}).map(([k, v]) => [k, typeof v === "object" ? mono(JSON.stringify(v)) : String(v)]))),
      h("section", {}, h("h3", {}, "How the scores were computed"), breakdownTable(f.score_breakdown.risk, "Risk"), breakdownTable(f.score_breakdown.confidence, "Confidence"), h("p", { class: "hint" }, f.score_breakdown.note || "Scores are heuristic, not calibrated probabilities.")),
      h("section", {}, h("h3", {}, "MITRE ATT&CK"), mitreChips(f.mitre), h("p", { class: "hint" }, "Consistent with, not proof of, the technique.")),
      f.rule ? h("section", {}, h("h3", {}, `About ${f.rule_id}`), h("p", {}, f.rule.description), h("p", { class: "hint" }, `Limitations: ${f.rule.limitations}`)) : null,
      h("p", {}, h("a", { href: `#/traffic?ip=${encodeURIComponent(f.src_ip)}&capture_id=${f.capture_id}&tab=flows` }, "View this source's flows →")));
  } catch (e) { clear(dr.body).append(errorBox(e)); }
}

export async function render(ctx) {
  const { root, scope, params } = ctx;
  // a link to one finding opens that finding, not the list (#/detection/123)
  const linked = Number(ctx.rest[0]);
  if (linked) findingDrawer(linked);
  let tab = params.tab || "findings";
  root.append(h("div", { class: "page-head" }, h("div", {}, h("h1", {}, "Threat Detection"), h("p", {}, "Findings are indicators, not verdicts. Each one lists the evidence and how its scores were computed."))));
  const tabBar = h("div", {}), body = h("div", {});
  root.append(tabBar, body);
  const drawTabs = () => clear(tabBar).append(tabs([["findings", "Findings"], ["rules", "Rules & thresholds"], ["baselines", "Behavioral baselines"], ["iocs", "Indicators (IOC)"], ["attack", "ATT&CK mapping"]], tab, (t) => { tab = t; replaceParams({ tab: t }); drawTabs(); show(); }));
  const show = () => ({ findings, rules, baselines, iocs, attack })[tab]();

  async function findings() {
    clear(body);
    const f = { rule_id: params.rule_id || "", severity: "", src_ip: params.src_ip || "", sort: "risk", order: "desc", page: 1 };
    const results = h("div", {});
    let ruleOpts = [["", "Any"]];
    try { ruleOpts = ruleOpts.concat((await get("/detection-rules")).items.map((r) => [r.id, r.id])); } catch (e) { body.append(errorBox(e)); return; }
    body.append(h("div", { class: "filters" }, field("Rule", select(ruleOpts, f.rule_id, (v) => { f.rule_id = v; f.page = 1; load(); }, { "aria-label": "Rule" })), field("Severity", select([["", "Any"], ...SEVERITIES.map((s) => [s, s])], "", (v) => { f.severity = v; f.page = 1; load(); }, { "aria-label": "Severity" })),
      field("Source IP", h("input", { value: f.src_ip, placeholder: "192.168.1.14", "aria-label": "Source IP", onchange: (e) => { f.src_ip = e.target.value.trim(); f.page = 1; load(); } }))), results);
    async function load() {
      clear(results).append(loading());
      let d;
      try { d = await get("/findings", { capture_id: scope.captureId, ...f, page_size: 25 }); } catch (e) { clear(results).append(errorBox(e, load)); return; }
      clear(results);
      if (!d.items.length) { results.append(emptyState("No findings", "Nothing matched. Either the traffic was clean under the current thresholds, or no capture has been analyzed.")); return; }
      results.append(dataTable({ caption: "Findings", sort: { key: f.sort, order: f.order }, onSort: (k, o) => { f.sort = k; f.order = o; load(); }, onRow: (r) => findingDrawer(r.id),
        columns: [{ label: "Severity", sort: "severity", render: (r) => sevBadge(r.severity) }, { label: "Rule", sort: "rule", render: (r) => r.rule_id }, { label: "Title", cls: "wrap", render: (r) => r.title }, { label: "Source", render: (r) => mono(r.src_ip) },
          { label: "Destinations", render: (r) => (r.dst_ips.length > 1 ? `${r.dst_ips.length} hosts` : r.dst_ips[0] || "–") }, { label: "First seen (UTC)", sort: "time", render: (r) => fmtTs(r.first_seen) }, { label: "Risk", sort: "risk", cls: "num", render: (r) => fmtScore(r.risk_score) }, { label: "Conf.", sort: "confidence", cls: "num", render: (r) => fmtScore(r.confidence_score) },
          { label: "Incident", render: (r) => (r.incident_id ? h("a", { href: `#/incidents/${r.incident_id}`, onclick: (e) => e.stopPropagation() }, `#${r.incident_id}`) : "–") }], rows: d.items }), pager(d, (p) => { f.page = p; load(); }),
        h("p", { class: "hint" }, "Risk = how harmful the activity could be if malicious. Confidence = how strongly the evidence supports the detection. Both are heuristic scores, not probabilities."));
    }
    load();
  }

  async function rules() {
    clear(body).append(loading());
    let d;
    try { d = await get("/detection-rules"); } catch (e) { clear(body).append(errorBox(e, rules)); return; }
    clear(body).append(can("admin") ? h("p", { class: "muted" }, "Changes apply to the next analysis. Re-analyze a capture from the Capture Manager to see their effect.") : readOnlyNote("Detection rules can be changed by administrators only. You can see the current settings."));
    const ro = !can("admin");
    for (const r of d.items) {
      const inputs = {};
      const grid = h("div", { class: "row" });
      for (const [k, v] of Object.entries(r.params)) {
        const isBool = typeof v === "boolean", isList = Array.isArray(v);
        const el = isBool ? h("input", { type: "checkbox", checked: v, disabled: ro }) : isList ? h("input", { value: v.join(","), disabled: ro, "aria-label": k }) : h("input", { type: "number", step: "any", value: v, disabled: ro, style: { width: "110px" }, "aria-label": k });
        inputs[k] = [el, isBool ? "bool" : isList ? "list" : "num"];
        grid.append(field(k, el, `default: ${JSON.stringify(r.default_params[k])}`));
      }
      const en = h("input", { type: "checkbox", checked: r.enabled, disabled: ro, "aria-label": `Enable ${r.id}` });
      const sev = select(SEVERITIES.map((s) => [s, s]), r.severity, () => {}, { "aria-label": `Severity of ${r.id}`, disabled: ro });
      const collect = () => Object.fromEntries(Object.entries(inputs).map(([k, [el, t]]) => [k, t === "bool" ? el.checked : t === "list" ? el.value.split(",").map((x) => x.trim()).filter(Boolean).map((x) => (Number.isNaN(Number(x)) ? x : Number(x))) : Number(el.value)]));
      const save = async (extra) => { try { await patch(`/detection-rules/${r.id}`, extra || { enabled: en.checked, severity: sev.value, params: collect() }); toast(`${r.id} saved`, "success"); } catch (e) { toast(`${r.id}: ${e.message}${e.details ? " – " + JSON.stringify(e.details) : ""}`, "error"); } };
      body.append(h("section", { class: "card", style: { marginBottom: "12px" } }, h("div", { class: "row between" }, h("h2", {}, `${r.id} · ${r.name}`), h("label", { class: "row" }, en, "Enabled")), h("p", {}, r.description), h("p", { class: "hint" }, `Category: ${r.category}. Limitations: ${r.limitations}`), grid,
        h("div", { class: "row", style: { marginTop: "10px" } }, field("Severity", sev), ro ? null : h("button", { class: "btn btn-primary", onclick: () => save() }, "Save"), ro ? null : h("button", { class: "btn", onclick: async () => { await save({ reset_params: true }); rules(); } }, "Reset to defaults"))));
    }
  }

  async function baselines() {
    clear(body).append(loading());
    let d;
    try { d = await get("/baselines"); } catch (e) { clear(body).append(errorBox(e, baselines)); return; }
    clear(body);
    body.append(h("div", { class: "row between" }, h("p", { class: "muted" }, `Per-device median/MAD baselines over ${d.window_seconds}s windows. A device is “established” after ${d.min_windows_for_established} windows; before that it is cold-start and deviations are not asserted.`),
      can("admin") ? h("button", { class: "btn btn-danger", disabled: !d.items.length, onclick: async () => { if (await confirmDialog("Reset all baselines?", "All learned per-device baselines for this project are deleted. The next analysis rebuilds them from scratch.", "Reset all", true)) { try { const r = await del("/baselines"); toast(`Reset ${r.reset_rows} baseline rows`, "success"); } catch (e) { toast(e.message, "error"); } baselines(); } } }, "Reset all") : null));
    if (!d.items.length) { body.append(emptyState("No baselines yet", "Baselines are learned when captures are analyzed.")); return; }
    body.append(dataTable({ caption: "Baselines", columns: [{ label: "Device", render: (r) => mono(r.device_ip) }, { label: "Status", render: (r) => h("span", { class: `badge ${r.status === "established" ? "st-resolved" : "st-investigating"}` }, r.status) }, { label: "Windows", cls: "num", render: (r) => fmtNum(r.samples) }, { label: "Captures", render: (r) => r.captures.map((c) => `#${c}`).join(", ") },
      { label: "Updated (UTC)", render: (r) => fmtTs(r.updated_at) }, { label: "Metrics (median ± MAD)", cls: "wrap", render: (r) => r.metrics.map((m) => `${m.metric} ${m.median}±${m.mad}`).join(" · ") },
      { label: "", render: (r) => !can("admin") ? "" : h("button", { class: "btn btn-sm btn-danger", onclick: async () => { if (await confirmDialog("Reset baseline?", `Delete the learned baseline for ${r.device_ip}?`, "Reset", true)) { try { await del("/baselines", { device_ip: r.device_ip }); toast("Baseline reset", "success"); } catch (e) { toast(e.message, "error"); } baselines(); } } }, "Reset") }], rows: d.items }));
  }
  async function attack() {
    clear(body).append(loading());
    try {
      const c = await get("/mitre/coverage");
      clear(body).append(h("section", { class: "card" }, h("h2", {}, "MITRE ATT&CK mapping of the shipped rules"), h("p", { class: "hint" }, c.note),
        ...c.tactics.map((t) => h("div", { class: "attack-tactic" }, h("h3", {}, t.tactic), h("div", { class: "table-wrap" }, h("table", { class: "table" }, h("thead", {}, h("tr", {}, ["Technique", "Name", "NetShield rules"].map((x) => h("th", { scope: "col" }, x)))),
          h("tbody", {}, t.techniques.map((q) => h("tr", {}, h("td", {}, h("a", { href: q.url, target: "_blank", rel: "noopener noreferrer" }, q.id)), h("td", {}, q.name), h("td", {}, q.rules.map((r) => `${r.id} ${r.name}`).join("; "))))))))),
        h("h3", {}, "Rules with no technique mapped"), h("p", {}, c.unmapped_rules.map((r) => `${r.id} ${r.name}`).join("; ") || "none")));
    } catch (e) { clear(body).append(errorBox(e)); }
  }

  async function iocs() {
    clear(body);
    const admin = can("admin");
    const f = { kind: "", q: "", page: 1 };
    const results = h("div", {});
    const intro = h("p", { class: "muted" }, "Known-bad IP addresses, networks (CIDR) and domains. Rule NS-R010 reports internal hosts that contacted or looked up anything on this list. Changes apply to the next analysis: re-analyze a capture from the Capture Manager to apply them to it. A match shows contact, not compromise.");
    body.append(intro);
    if (admin) {
      const kind = select([["ip", "IP address or network"], ["domain", "Domain"]], "ip", () => {}, { "aria-label": "Indicator type", id: "ioc-kind" });
      const value = h("input", { id: "ioc-value", placeholder: "203.0.113.66  or  198.51.100.0/24  or  bad.example.test", "aria-label": "Indicator value", maxlength: 260, style: { minWidth: "320px" } });
      const note = h("input", { id: "ioc-note", placeholder: "why it is listed (optional)", "aria-label": "Note", maxlength: 200 });
      const add = h("button", { class: "btn btn-primary", onclick: async () => {
        add.disabled = true;
        try { await post("/iocs", { kind: kind.value, value: value.value, note: note.value }); toast("Indicator added", "success"); value.value = ""; note.value = ""; f.page = 1; load(); }
        catch (e) { toast(e.message, "error"); } finally { add.disabled = false; }
      } }, "Add");
      const bulk = h("textarea", { id: "ioc-bulk", rows: 4, placeholder: "# one per line: value[,note]\n203.0.113.66,c2 server\nbad.example.test,phishing", "aria-label": "Bulk import" });
      const report = h("div", {});
      const imp = h("button", { class: "btn", onclick: async () => {
        imp.disabled = true;
        try {
          const r = await post("/iocs/import", { text: bulk.value });
          toast(`Imported ${r.added}, ${r.duplicates} already listed, ${r.invalid_total} invalid`, r.invalid_total ? "info" : "success");
          clear(report).append(r.invalid_total ? h("div", {}, h("p", { class: "hint" }, "Lines that were not imported:"), h("ul", {}, r.invalid.map((x) => h("li", {}, h("span", { class: "mono" }, x.text), ` – ${x.reason}`)))) : "");
          if (!r.invalid_total) bulk.value = "";
          f.page = 1; load();
        } catch (e) { toast(e.message, "error"); } finally { imp.disabled = false; }
      } }, "Import");
      body.append(h("section", { class: "card", style: { marginBottom: "14px" } }, h("h2", {}, "Add indicators"), h("div", { class: "row" }, field("Type", kind), field("Value", value), field("Note", note), h("div", {}, add)),
        h("details", { style: { marginTop: "10px" } }, h("summary", {}, "Bulk import"), field("Lines", bulk), h("div", { class: "row" }, imp), report)));
    } else body.append(readOnlyNote("The indicator list can be changed by administrators only."));
    const feedBox = h("div", {});
    async function loadFeeds() {
      let d;
      try { d = await get("/iocs/feeds"); } catch (e) { clear(feedBox).append(errorBox(e, loadFeeds)); return; }
      clear(feedBox).append(d.items.length ? dataTable({ caption: "Imported feeds", columns: [
        { label: "Feed", render: (x) => h("strong", {}, x.name) }, { label: "Format", render: (x) => x.format }, { label: "Live indicators", render: (x) => fmtNum(x.live) },
        { label: "Imported (UTC)", render: (x) => fmtTs(x.imported_at) }, { label: "Expires (UTC)", render: (x) => (x.expires_at ? fmtTs(x.expires_at) : "never") },
        { label: "Skipped / invalid", render: (x) => `${fmtNum(x.skipped_existing)} / ${fmtNum(x.invalid)}` },
        { label: "", render: (x) => (admin ? h("button", { class: "btn btn-sm btn-danger", onclick: async () => { if (await confirmDialog("Remove feed?", `${x.name} and its ${x.live} indicators will be removed.`, "Remove", true)) { try { await del(`/iocs/feeds/${encodeURIComponent(x.name)}`); } catch (e) { toast(e.message, "error"); } loadFeeds(); load(); } } }, "Remove") : null) },
      ], rows: d.items }) : h("p", { class: "muted" }, "No feeds imported. NetShield never downloads feeds itself: fetch a file yourself and import it here."));
    }
    if (admin) {
      const fname = h("input", { id: "feed-name", maxlength: 60, placeholder: "e.g. feodo-ipblocklist", "aria-label": "Feed name" });
      const ffmt = select([["auto", "Detect automatically"], ["text", "Plain list"], ["csv", "CSV (abuse.ch style)"], ["misp", "MISP JSON"], ["stix", "STIX 2 bundle"]], "auto", () => {}, { id: "feed-format", "aria-label": "Feed format" });
      const fttl = h("input", { id: "feed-ttl", type: "number", min: 0, max: 3650, value: 30, "aria-label": "Days until entries expire" });
      const ffile = h("input", { id: "feed-file", type: "file", accept: ".txt,.csv,.json,.list", "aria-label": "Feed file" });
      const fmsg = h("div", { id: "feed-msg", role: "status" });
      const fgo = h("button", { class: "btn btn-primary", id: "feed-import", onclick: async () => {
        const file = ffile.files[0];
        if (!file) { toast("Choose a feed file first", "error"); return; }
        fgo.disabled = true;
        try {
          const r = await post("/iocs/feeds", { name: fname.value.trim(), text: await file.text(), format: ffmt.value, ttl_days: Number(fttl.value) });
          clear(fmsg).append(h("div", { class: "notice" }, `Feed "${r.name}" (${r.format}): ${fmtNum(r.added)} added, ${fmtNum(r.skipped_existing)} already listed, ${fmtNum(r.invalid)} invalid, ${fmtNum(r.ignored_other_types)} of other types ignored. ${r.note}`));
          loadFeeds(); f.page = 1; load();
        } catch (e) { clear(fmsg).append(errorBox(e)); } finally { fgo.disabled = false; }
      } }, "Import feed");
      body.append(h("section", { class: "card", id: "feed-card", style: { marginBottom: "14px" } }, h("h2", {}, "Threat-intelligence feeds"),
        h("p", { class: "hint" }, "Import a feed file (plain list, abuse.ch CSV, MISP JSON or STIX 2 bundle). Importing the same name again replaces that feed's earlier entries. Your own entries are never overwritten. Entries expire after the chosen number of days (0 = never)."),
        h("div", { class: "row" }, field("Feed name", fname), field("Format", ffmt), field("Expire after (days)", fttl), field("File", ffile), h("div", {}, fgo)), fmsg, feedBox));
    } else body.append(h("section", { class: "card", style: { marginBottom: "14px" } }, h("h2", {}, "Threat-intelligence feeds"), feedBox));
    loadFeeds();
    body.append(h("div", { class: "filters" }, field("Type", select([["", "Any"], ["ip", "IP / network"], ["domain", "Domain"]], f.kind, (v) => { f.kind = v; f.page = 1; load(); }, { "aria-label": "Type filter" })),
      field("Search", h("input", { placeholder: "value or note", "aria-label": "Search indicators", onchange: (e) => { f.q = e.target.value.trim(); f.page = 1; load(); } }))), results);
    async function load() {
      clear(results).append(loading());
      let d;
      try { d = await get("/iocs", { ...f, sort: "created", page_size: 25 }); } catch (e) { clear(results).append(errorBox(e, load)); return; }
      if (!d.total) { clear(results).append(emptyState("No indicators", f.kind || f.q ? "Nothing matches the filter." : "NS-R010 stays silent until you list at least one.")); return; }
      clear(results).append(dataTable({ caption: "Indicators", columns: [
        { label: "Value", render: (r) => mono(r.value) }, { label: "Type", render: (r) => (r.kind === "ip" ? (r.value.includes("/") ? "network" : "IP") : "domain") },
        { label: "Note", render: (r) => r.note || "–" }, { label: "Source", render: (r) => r.feed || "manual" }, { label: "Added by", render: (r) => r.added_by || "–" }, { label: "Added (UTC)", render: (r) => fmtTs(r.created_at) },
        { label: "", render: (r) => (admin ? h("button", { class: "btn btn-sm btn-danger", onclick: async () => { if (await confirmDialog("Remove indicator?", `${r.value} will no longer be matched in future analyses.`, "Remove", true)) { try { await del(`/iocs/${r.id}`); toast("Indicator removed", "success"); load(); } catch (e) { toast(e.message, "error"); } } } }, "Remove") : "") },
      ], rows: d.items }), pager(d, (p) => { f.page = p; load(); }));
    }
    load();
  }

  drawTabs(); show();
}

