import { get } from "../api.js";
import { h, clear, loading, errorBox, emptyState, fmtNum, fmtBytes, fmtTs, fmtDur, dataTable, pager, field, select, tabs, drawer, kv, mono, debounce, sevBadge } from "../ui.js";

// A pivot filters this page by one field of a flow. The parameter names are the ones the API accepts (GET
// /flows/pivotable is the source of truth and the backend test walks that list), so a link cannot filter on something
// that does not exist. Fields this build has no data for - ASN, JA3/JA4, country - are deliberately absent.
const PIVOT = {
  src_ip: "src_ip", dst_ip: "dst_ip", src_port: "src_port", dst_port: "dst_port",
  proto: "proto", app_proto: "app_proto", state: "state", capture_id: "capture_id",
};

function pivotLink(field, value, text) {
  if (value === null || value === undefined || value === "" || !(field in PIVOT)) return text ? h("span", {}, text) : null;
  const href = `#/traffic?${PIVOT[field]}=${encodeURIComponent(value)}`;
  return h("a", { href, class: "pivot", title: `Pivot: every flow with ${field} = ${value}`, "data-pivot": field }, text || String(value));
}
import { lineChart, donut } from "../charts.js";
import { replaceParams } from "../main.js";

export async function render(ctx) {
  const { root, scope, params } = ctx;
  let tab = params.tab || "flows";
  // every pivot parameter the page accepts is read from the URL, so a pivot link lands on a filtered view
  const f = { q: params.q || "", ip: params.ip || "", src_ip: params.src_ip || "", dst_ip: params.dst_ip || "", src_port: params.src_port || "",
    dst_port: params.dst_port || "", proto: params.proto || "", state: params.state || "", app_proto: params.app_proto || "", capture_id: params.capture_id || "",
    time_from: "", time_to: "", sort: "time", order: "asc", page: 1 };
  root.append(h("div", { class: "page-head" }, h("div", {}, h("h1", {}, "Traffic Explorer"), h("p", {}, "Flows, devices and statistics extracted from the selected capture(s)."))));
  const tabBar = h("div", {}), body = h("div", {});
  root.append(tabBar, body);
  const drawTabs = () => clear(tabBar).append(tabs([["flows", "Flows"], ["devices", "Devices"], ["stats", "Statistics"], ["tls", "TLS clients"]], tab, (t) => { tab = t; replaceParams({ tab: t }); drawTabs(); show(); }));
  const show = () => ({ flows, devices, stats, tls })[tab]();

  // datetime-local is interpreted as UTC to match the UTC timestamps shown everywhere
  const toEpoch = (v) => (v ? Date.parse(v + "Z") / 1000 : "");
  async function flows() {
    clear(body);
    const results = h("div", {});
    // A pivot is a filter like any other, so it has to be visible and removable: a filter the reader cannot see is one
    // they cannot undo, and the URL is not where anyone looks for it.
    const chips = () => {
      const active = Object.keys(PIVOT).filter((k) => f[k]);
      if (!active.length) return h("div", {});
      return h("div", { class: "row", id: "pivot-chips", style: { margin: "6px 0 10px" } },
        h("span", { class: "muted" }, "Pivoted on:"),
        ...active.map((k) => h("span", { class: "badge" }, `${k} = ${f[k]} `,
          h("button", { class: "btn btn-ghost btn-sm", "aria-label": `Remove the ${k} pivot`, onclick: () => {
            f[k] = ""; f.page = 1; replaceParams({ [k]: "" }); show();
          } }, "✕"))));
    };
    const inp = (key, ph, w) => h("input", { value: f[key], placeholder: ph, style: { width: w }, "aria-label": ph, oninput: debounce((e) => { f[key] = e.target.value.trim(); f.page = 1; load(); }) });
    const sel = (key, opts, label) => select(opts, f[key], (v) => { f[key] = v; f.page = 1; load(); }, { "aria-label": label });
    body.append(h("div", { class: "filters" },
      field("Search", inp("q", "IP, port, protocol…", "190px")), field("IP (src or dst)", inp("ip", "192.168.1.14", "140px")),
      field("Protocol", sel("proto", [["", "Any"], ["TCP", "TCP"], ["UDP", "UDP"], ["ICMP", "ICMP"], ["ICMPv6", "ICMPv6"]], "Protocol")), field("Dst port", inp("dst_port", "443", "80px")),
      field("State", sel("state", [["", "Any"], ...["attempt", "bidirectional", "closed", "midstream", "rejected", "reset"].map((x) => [x, x])], "State")),
      field("App protocol", sel("app_proto", [["", "Any"], ...["DNS", "HTTP", "HTTPS", "SSH", "NTP", "SMB", "RDP", "SMTP", "DHCP", "MDNS", "SSDP"].map((x) => [x, x])], "Application protocol")),
      field("From (UTC)", h("input", { type: "datetime-local", step: 1, onchange: (e) => { f.time_from = toEpoch(e.target.value); f.page = 1; load(); } })),
      field("To (UTC)", h("input", { type: "datetime-local", step: 1, onchange: (e) => { f.time_to = toEpoch(e.target.value); f.page = 1; load(); } }))), chips(), results);
    async function load() {
      clear(results).append(loading());
      let d;
      try { d = await get("/flows", { capture_id: f.capture_id || scope.captureId, q: f.q, ip: f.ip, src_ip: f.src_ip, dst_ip: f.dst_ip, src_port: f.src_port, dst_port: f.dst_port, proto: f.proto, state: f.state, app_proto: f.app_proto, time_from: f.time_from, time_to: f.time_to, sort: f.sort, order: f.order, page: f.page, page_size: 50 }); }
      catch (e) { clear(results).append(errorBox(e, load)); return; }
      clear(results);
      if (!d.items.length) { results.append(emptyState("No flows match", "Adjust the filters, or analyze a capture first.")); return; }
      results.append(dataTable({ caption: "Flows", sort: { key: f.sort, order: f.order }, onSort: (k, o) => { f.sort = k; f.order = o; load(); }, onRow: (r) => flowDrawer(r.id),
        columns: [{ label: "First seen (UTC)", sort: "time", render: (r) => fmtTs(r.first_seen) }, { label: "Source", sort: "src", render: (r) => h("span", { class: "mono" }, pivotLink("src_ip", r.src_ip), r.src_port != null ? `:${r.src_port}` : "") }, { label: "Destination", sort: "dst", render: (r) => h("span", { class: "mono" }, pivotLink("dst_ip", r.dst_ip), r.dst_port != null ? `:${r.dst_port}` : "") },
          { label: "Proto", sort: "proto", render: (r) => r.app_proto && r.app_proto !== r.proto ? `${r.proto}/${r.app_proto}` : r.proto }, { label: "State", render: (r) => r.state }, { label: "Pkts", sort: "packets", cls: "num", render: (r) => fmtNum(r.packets) },
          { label: "Bytes", sort: "bytes", cls: "num", render: (r) => fmtBytes(r.bytes) }, { label: "Duration", sort: "duration", cls: "num", render: (r) => fmtDur(r.duration) }, { label: "Flags", render: (r) => mono(r.tcp_flags || "") }], rows: d.items }), pager(d, (p) => { f.page = p; load(); }));
    }
    load();
  }
  async function flowDrawer(id) {
    const dr = drawer(`Flow #${id}`);
    dr.body.append(loading());
    try {
      const r = await get(`/flows/${id}`);
      clear(dr.body).append(kv([["Source", h("span", { class: "mono" }, pivotLink("src_ip", r.src_ip), ":", r.src_port != null ? pivotLink("src_port", r.src_port) : "–")], ["Destination", h("span", { class: "mono" }, pivotLink("dst_ip", r.dst_ip), ":", r.dst_port != null ? pivotLink("dst_port", r.dst_port) : "–")],
        ["Protocol", h("span", {}, pivotLink("proto", r.proto), r.app_proto && r.app_proto !== r.proto ? h("span", {}, " / ", pivotLink("app_proto", r.app_proto)) : null)], ["State", pivotLink("state", r.state)], ["TCP flags seen", r.tcp_flags || "–"],
        ["First seen (UTC)", fmtTs(r.first_seen, true)], ["Last seen (UTC)", fmtTs(r.last_seen, true)], ["Duration", fmtDur(r.duration)], ["Forward", `${fmtNum(r.packets_fwd)} pkts, ${fmtBytes(r.bytes_fwd)}`], ["Reverse", `${fmtNum(r.packets_rev)} pkts, ${fmtBytes(r.bytes_rev)}`], ["Capture", `#${r.capture_id}`]]));
      dr.body.append(h("p", { class: "hint" }, "“Forward” is the direction of the first packet seen. Payloads are never stored."));
      const rel = r.related_findings || [];
      dr.body.append(h("section", {}, h("h3", {}, "Related findings"), rel.length ? h("ul", {}, rel.map((x) => h("li", {}, sevBadge(x.severity), " ", x.rule_id, " – ", x.incident_id ? h("a", { href: `#/incidents/${x.incident_id}` }, x.title) : x.title))) : h("p", { class: "muted" }, "This flow is not cited as evidence by any finding.")));
    } catch (e) { clear(dr.body).append(errorBox(e)); }
  }

  async function devices() {
    clear(body);
    let scopeSel = "", sort = "bytes_out", order = "desc", page = 1;
    const results = h("div", {});
    body.append(h("div", { class: "filters" }, field("Scope", select([["", "Any"], ["internal", "Internal"], ["external", "External"], ["multicast", "Multicast"], ["broadcast", "Broadcast"], ["unknown", "Unknown"]], "", (v) => { scopeSel = v; page = 1; load(); }, { "aria-label": "Address scope" }))), results);
    async function load() {
      clear(results).append(loading());
      let d;
      try { d = await get("/devices", { capture_id: scope.captureId, scope: scopeSel, sort, order, page, page_size: 50 }); } catch (e) { clear(results).append(errorBox(e, load)); return; }
      clear(results);
      if (!d.items.length) { results.append(emptyState("No devices", "Analyze a capture to populate devices.")); return; }
      results.append(dataTable({ caption: "Devices", sort: { key: sort, order }, onSort: (k, o) => { sort = k; order = o; load(); },
        columns: [{ label: "IP", sort: "ip", render: (r) => h("a", { href: `#/traffic?ip=${encodeURIComponent(r.ip)}&capture_id=${r.capture_id}&tab=flows` }, r.ip) }, { label: "MAC", render: (r) => mono(r.mac || "–") }, { label: "Scope", render: (r) => r.scope },
          { label: "Out (bytes)", sort: "bytes_out", cls: "num", render: (r) => fmtBytes(r.bytes_out) }, { label: "In (bytes)", sort: "bytes_in", cls: "num", render: (r) => fmtBytes(r.bytes_in) }, { label: "Packets", sort: "packets", cls: "num", render: (r) => fmtNum(r.packets_in + r.packets_out) }, { label: "Last seen (UTC)", sort: "last_seen", render: (r) => fmtTs(r.last_seen) }], rows: d.items }), pager(d, (p) => { page = p; load(); }));
    }
    load();
  }

  async function tls() {
    clear(body).append(loading());
    let d;
    try { d = await get("/tls/fingerprints", { capture_id: scope.captureId }); } catch (e) { clear(body).append(errorBox(e, tls)); return; }
    clear(body);
    body.append(h("p", { class: "hint" }, d.note + " Only ClientHellos that fit in one TCP segment are fingerprinted (no QUIC, no reassembly)."));
    if (!d.items.length) { body.append(emptyState("No TLS client fingerprints", "Nothing in the selected capture(s) had a parsable TLS ClientHello, or no capture has been analyzed.")); return; }
    body.append(dataTable({ caption: "TLS client fingerprints", columns: [
      { label: "JA3", render: (r) => mono(r.ja3) }, { label: "Hosts", cls: "num", render: (r) => fmtNum(r.host_count) },
      { label: "Handshakes", cls: "num", render: (r) => fmtNum(r.handshakes) }, { label: "Internal hosts", render: (r) => r.hosts.slice(0, 5).join(", ") + (r.host_count > 5 ? " …" : "") },
      { label: "Server names (sample)", render: (r) => r.server_names.slice(0, 3).join(", ") || "–" },
      { label: "Listed bad", render: (r) => (r.known_bad ? sevBadge("high") : "–") },
    ], rows: d.items }));
  }

  async function stats() {
    clear(body);
    if (!scope.captureId) { body.append(emptyState("Select a capture", "Statistics are per capture. Choose one in the selector at the top right.")); return; }
    body.append(loading());
    try {
      const s = await get(`/captures/${scope.captureId}/statistics`);
      clear(body);
      let metric = "packets"; const box = h("div", {});
      const draw = () => clear(box).append(lineChart(s.traffic, metric, "Traffic over time"));
      draw();
      body.append(h("div", { class: "grid tiles" }, ...[["Packets", s.packets_parsed], ["Malformed", s.packets_malformed], ["Bytes", null, fmtBytes(s.bytes_total)], ["Flows", s.flows], ["Devices", s.devices], ["Findings", s.findings]].map(([l, n, t]) => h("div", { class: "card tile" }, h("div", { class: "num" }, t || fmtNum(n)), h("div", { class: "lbl" }, l)))),
        h("div", { class: "grid g2", style: { marginTop: "14px" } }, h("section", { class: "card" }, h("div", { class: "row between" }, h("h2", {}, "Traffic over time"), select([["packets", "Packets"], ["bytes", "Bytes"]], metric, (v) => { metric = v; draw(); }, { "aria-label": "Metric" })), box),
          h("section", { class: "card" }, h("h2", {}, "Protocols (packets)"), donut(s.protocols.slice(0, 8).map((p) => ({ label: p.proto, value: p.packets })), "Protocols"))));
      const w = (s.parse_warnings && s.parse_warnings.warnings) || {};
      body.append(h("section", { class: "card", style: { marginTop: "14px" } }, h("h2", {}, "Parser diagnostics"), Object.keys(w).length ? kv(Object.entries(w).map(([k, v]) => [k, fmtNum(v)])) : h("p", { class: "muted" }, "No parsing warnings.")));
    } catch (e) { clear(body).append(errorBox(e)); }
  }
  drawTabs(); show();
}
