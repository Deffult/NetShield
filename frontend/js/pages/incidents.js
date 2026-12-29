import { get, patch, post } from "../api.js";
import { h, clear, loading, errorBox, emptyState, toast, copyLink, fmtNum, fmtBytes, fmtTs, fmtScore, sevBadge, statusBadge, dataTable, pager, field, select, kv, mono, scoreMeter, SEVERITIES } from "../ui.js";
import { indicatorList, breakdownTable, findingDrawer, mitreChips } from "./detection.js";
import { navigate } from "../main.js";
import { can, session, readOnlyNote } from "../auth.js";

const STATUSES = ["new", "investigating", "resolved", "closed"];

export async function render(ctx) {
  if (ctx.rest[0]) return detail(ctx, Number(ctx.rest[0]));
  const { root, scope } = ctx;
  const f = { status: "", severity: "", category: "", sort: "risk", order: "desc", page: 1 };
  root.append(h("div", { class: "page-head" }, h("div", {}, h("h1", {}, "Incident Investigation"), h("p", {}, "Related findings are correlated into one incident per actor and time window. Open one to inspect evidence."))));
  const results = h("div", {});
  root.append(h("div", { class: "filters" }, field("Status", select([["", "Any"], ...STATUSES.map((s) => [s, s])], "", (v) => { f.status = v; f.page = 1; load(); }, { "aria-label": "Status" })),
    field("Severity", select([["", "Any"], ...SEVERITIES.map((s) => [s, s])], "", (v) => { f.severity = v; f.page = 1; load(); }, { "aria-label": "Severity" }))), results);
  async function load() {
    clear(results).append(loading());
    let d;
    try { d = await get("/incidents", { capture_id: scope.captureId, ...f, page_size: 25 }); } catch (e) { clear(results).append(errorBox(e, load)); return; }
    clear(results);
    if (!d.items.length) {
      let why = f.status || f.severity ? "No incident matches these filters." : "No incident was generated from the analyzed data. That means no rule fired under the current thresholds, not that the network is safe.";
      // a signed-in user who belongs to no project sees an empty app for a reason worth naming, not "no rule fired"
      if (!f.status && !f.severity && session.authEnabled) {
        try { const p = await get("/projects", { page_size: 1 }); if (!p.items.length) why = "You are not a member of any project, so there is nothing to show. Ask an administrator to add you to the project you need."; } catch { /* keep the generic explanation */ }
      }
      results.append(emptyState("No incidents", why)); return;
    }
    results.append(dataTable({ caption: "Incidents", sort: { key: f.sort, order: f.order }, onSort: (k, o) => { f.sort = k; f.order = o; load(); }, onRow: (r) => navigate("incidents", [r.id]),
      columns: [{ label: "ID", render: (r) => `#${r.id}` }, { label: "Severity", sort: "severity", render: (r) => sevBadge(r.severity) }, { label: "Title", cls: "wrap", render: (r) => r.title }, { label: "Category", render: (r) => r.category }, { label: "Source", render: (r) => mono(r.src_ips.join(", ")) },
        { label: "Findings", cls: "num", render: (r) => r.finding_count }, { label: "Risk", sort: "risk", cls: "num", render: (r) => fmtScore(r.risk_score) }, { label: "Conf.", sort: "confidence", cls: "num", render: (r) => fmtScore(r.confidence_score) },
        { label: "Status", sort: "status", render: (r) => statusBadge(r.status) }, { label: "First seen (UTC)", sort: "time", render: (r) => fmtTs(r.first_seen) }], rows: d.items }), pager(d, (p) => { f.page = p; load(); }));
  }
  await load();
}

async function detail(ctx, id) {
  const { root } = ctx;
  root.append(h("p", {}, h("a", { href: "#/incidents" }, "← All incidents")));
  const box = h("div", {});
  root.append(box);
  async function load() {
    clear(box).append(loading());
    let i;
    try { i = await get(`/incidents/${id}`); } catch (e) { clear(box).append(e.status === 404 ? emptyState("Incident not found", `No incident #${id}. It may have been removed by re-analysis or retention.`, h("a", { class: "btn", href: "#/incidents" }, "Back to list")) : errorBox(e, load)); return; }
    clear(box);
    const statusSel = select(STATUSES.map((s) => [s, s]), i.status, async (v) => { try { await patch(`/incidents/${id}`, { status: v }); toast(`Status set to ${v}`, "success"); } catch (e) { toast(e.message, "error"); } load(); }, { "aria-label": "Incident status", disabled: !can("analyst") });
    const mkReport = async (format) => { try { const r = await post("/reports", { incident_id: id, format }); toast(`${format.toUpperCase()} report created`, "success"); window.open(`${r.download_url}${format === "html" ? "?inline=1" : ""}`, "_blank", "noopener"); } catch (e) { toast(e.message, "error"); } };
    box.append(h("div", { class: "page-head" }, h("div", {}, h("div", { class: "row" }, sevBadge(i.severity), h("span", { class: "muted" }, `Incident #${i.id} · ${i.category}`)), h("h1", {}, i.title), h("p", {}, i.summary)),
      copyLink(`#/incidents/${i.id}`),
      h("div", { class: "row" }, field("Status", statusSel), can("analyst") ? h("button", { class: "btn", onclick: () => mkReport("html") }, "HTML report") : null, can("analyst") ? h("button", { class: "btn", onclick: () => mkReport("json") }, "JSON report") : null)));
    box.append(h("div", { class: "grid g2" },
      h("section", { class: "card", style: { gridColumn: "1 / -1" } }, h("h2", {}, "Scores"), h("div", { class: "grid g2" }, scoreMeter("Risk", i.risk_score, "risk"), scoreMeter("Confidence", i.confidence_score, "conf")),
        h("p", { class: "hint" }, i.score_breakdown.note || "Heuristic scores, not calibrated probabilities."), h("div", { class: "grid g2" }, breakdownTable(i.score_breakdown.risk, "How risk was computed"), breakdownTable(i.score_breakdown.confidence, "How confidence was computed"))),
      h("section", { class: "card" }, h("h2", {}, "Overview"), kv([["Sources", mono(i.src_ips.join(", "))], ["Destinations", mono(i.dst_ips.slice(0, 12).join(", ") + (i.dst_ips.length > 12 ? ` … +${i.dst_ips.length - 12}` : "")) || "–"], ["First seen (UTC)", fmtTs(i.first_seen, true)], ["Last seen (UTC)", fmtTs(i.last_seen, true)], ["Capture", `#${i.capture_id}`], ["Findings", fmtNum(i.evidence.findings.length)], ["MITRE ATT&CK", mitreChips(i.mitre)]]),
        h("h3", { style: { marginTop: "14px" } }, "Suggested next steps"), h("ul", {}, i.recommendations.map((r) => h("li", {}, r))), h("p", { class: "hint" }, "These are suggestions for an analyst. NetShield takes no automatic action and changes no firewall or router settings.")),
      h("section", { class: "card" }, h("h2", {}, "Timeline (UTC)"), i.timeline.length ? h("ol", { class: "timeline" }, i.timeline.map((t) => h("li", { class: `t-${t.type}` }, h("div", { class: "mono" }, fmtTs(t.ts, true)), h("div", {}, t.text), t.rule_id ? h("span", { class: "hint" }, t.rule_id) : null))) : h("p", { class: "muted" }, "No timeline events.")),
      h("section", { class: "card" }, h("h2", {}, "Related devices"), i.devices.length ? h("div", { class: "table-wrap" }, h("table", { class: "table table-fit" }, h("thead", {}, h("tr", {}, ["IP", "Scope", "MAC", "Out", "In"].map((x) => h("th", { scope: "col" }, x)))), h("tbody", {}, i.devices.map((d) => h("tr", {}, h("td", {}, h("a", { href: `#/traffic?ip=${encodeURIComponent(d.ip)}&capture_id=${d.capture_id}&tab=flows` }, d.ip)), h("td", {}, d.scope), h("td", {}, mono(d.mac || "–")), h("td", { class: "num" }, fmtBytes(d.bytes_out)), h("td", { class: "num" }, fmtBytes(d.bytes_in))))))) : h("p", { class: "muted" }, "No device records."))));
    box.append(h("section", { class: "card", style: { marginTop: "14px" } }, h("h2", {}, "Evidence: findings"), ...i.evidence.findings.map((fi) => h("details", { open: false },
      h("summary", {}, `${fi.rule_id} · ${fi.title} · risk ${fmtScore(fi.risk_score)} · confidence ${fmtScore(fi.confidence_score)}`), h("p", {}, fi.summary), indicatorList(fi.evidence.indicators), h("button", { class: "btn btn-sm", onclick: () => findingDrawer(fi.id) }, "Full finding details")))));
    const fl = i.evidence.flows;
    const flowTable = fl.length ? dataTable({ caption: "Evidence flows", columns: [{ label: "First seen (UTC)", render: (r) => fmtTs(r.first_seen) }, { label: "Source", render: (r) => mono(`${r.src_ip}${r.src_port != null ? ":" + r.src_port : ""}`) }, { label: "Destination", render: (r) => mono(`${r.dst_ip}${r.dst_port != null ? ":" + r.dst_port : ""}`) }, { label: "Proto", render: (r) => r.proto }, { label: "State", render: (r) => r.state }, { label: "Pkts", cls: "num", render: (r) => fmtNum(r.packets) }, { label: "Bytes", cls: "num", render: (r) => fmtBytes(r.bytes) }], rows: fl }) : h("p", { class: "muted" }, "No flow evidence is attached (for example ARP findings are not flow based).");
    box.append(h("section", { class: "card", style: { marginTop: "14px" } }, h("h2", {}, "Evidence: flows"), fl.length > 10 ? h("details", {}, h("summary", {}, `Show ${fl.length} sampled evidence flows`), flowTable) : flowTable));
    // notes
    const ta = h("textarea", { rows: 3, maxlength: 5000, "aria-label": "Investigation note", placeholder: "Add an investigation note…" });
    const author = session.authEnabled ? null : h("input", { value: "analyst", maxlength: 60, "aria-label": "Author", style: { width: "140px" } });  // with sign-in on, the server records the real user
    const add = h("button", { class: "btn btn-primary", onclick: async () => { if (!ta.value.trim()) { toast("Write a note first.", "error"); return; } add.disabled = true; try { await post(`/incidents/${id}/notes`, { body: ta.value, author: author ? author.value.trim() || "analyst" : undefined }); toast("Note added", "success"); load(); } catch (e) { toast(e.message, "error"); add.disabled = false; } } }, "Add note");
    box.append(h("div", { class: "grid g2", style: { marginTop: "14px" } },
      h("section", { class: "card" }, h("h2", {}, "Investigation notes"), i.notes.length ? i.notes.map((n) => h("div", { class: "note", style: { marginBottom: "8px" } }, h("div", { class: "meta" }, `${n.author} · ${fmtTs(n.created_at)} UTC`), h("div", { class: "pre" }, n.body))) : h("p", { class: "muted" }, "No notes yet."), can("analyst") ? [ta, h("div", { class: "row", style: { marginTop: "8px" } }, author, add)] : readOnlyNote("Viewers cannot add notes.")),
      h("section", { class: "card" }, h("h2", {}, "Status history"), i.status_history.length ? h("ul", {}, i.status_history.map((s) => h("li", {}, `${fmtTs(s.ts)} UTC: `, statusBadge(s.from), " → ", statusBadge(s.to)))) : h("p", { class: "muted" }, "Status has not changed since creation."))));
  }
  await load();
}
