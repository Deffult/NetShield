// Integrations: the formats a SOC already speaks - Sigma, STIX 2.1 and syslog/CEF.
import { get, post, del } from "../api.js";
import { h, clear, loading, errorBox, toast, fmtNum, fmtTs, dataTable, field, select, mono, kv } from "../ui.js";
import { can, readOnlyNote } from "../auth.js";

export async function render(ctx) {
  const { root, scope } = ctx;
  root.append(h("div", { class: "page-head" },
    h("div", {}, h("h1", {}, "Integrations"), h("p", {}, "Hand the detections and findings to the tools that already run in the SOC. Nothing here needs an internet connection: every export is built from the local database."))));
  root.append(taxiiCard(scope), ticketCard(scope), sigmaCard(), stixCard(scope), syslogCard(scope));
}

function sigmaCard() {
  const out = h("div", {});
  const load = async () => {
    clear(out).append(loading());
    try {
      const d = await get("/export/sigma", { format: "json" });
      clear(out).append(
        h("p", { class: "muted" }, `${d.count} of the shipped rules can be written as a Sigma match. The rest need state across windows or captures and are listed with the reason instead of being approximated.`),
        dataTable({ caption: "Sigma rules", columns: [{ label: "Rule", render: (r) => mono(r.rule_id) }, { label: "Title", cls: "wrap", render: (r) => r.sigma.title },
          { label: "Level", render: (r) => r.sigma.level }, { label: "Logsource", render: (r) => `${r.sigma.logsource.category}${r.sigma.logsource.product ? "/" + r.sigma.logsource.product : ""}` }], rows: d.exported }),
        h("h4", {}, "Not exportable as a Sigma match"),
        dataTable({ caption: "Rules needing correlation", columns: [{ label: "Rule", render: (r) => mono(r.rule_id) }, { label: "Why", cls: "wrap", render: (r) => r.reason }], rows: d.not_exportable }));
    } catch (e) { clear(out).append(errorBox(e, load)); }
  };
  load();
  return h("section", { class: "card", style: { marginBottom: "14px" } },
    h("div", { class: "row between" }, h("h2", {}, "Sigma rules"), h("a", { class: "btn", href: "/api/v1/export/sigma" }, "Download .yml")),
    h("p", { class: "hint" }, "Detection-as-code: each rule becomes a Sigma document with its logsource, detection, level and a note about what a plain match cannot express."), out);
}

function stixCard(scope) {
  const out = h("div", {});
  const target = select([["scope", "Current capture scope"], ["all", "Everything in this project"]], "scope", () => {});
  const load = async () => {
    clear(out).append(loading());
    try {
      const q = target.value === "scope" && scope.captureId ? { capture_id: scope.captureId, limit: 200 } : { limit: 200 };
      const b = await get("/export/stix", q);
      const counts = {};
      for (const o of b.objects) counts[o.type] = (counts[o.type] || 0) + 1;
      clear(out).append(h("p", { class: "muted" }, `Bundle ${b.id.slice(0, 20)}… with ${fmtNum(b.objects.length)} objects. Ids are derived from the content, so exporting the same data twice produces the same bundle instead of duplicates.`),
        kv(Object.entries(counts).map(([k, v]) => [k, fmtNum(v)])));
    } catch (e) { clear(out).append(errorBox(e, load)); }
  };
  load();
  const href = () => `/api/v1/export/stix?${target.value === "scope" && scope.captureId ? `capture_id=${scope.captureId}` : ""}`;
  return h("section", { class: "card", style: { marginBottom: "14px" } },
    h("div", { class: "row between" }, h("h2", {}, "STIX 2.1 bundle"), h("div", { class: "row" }, field("Scope", target), h("a", { class: "btn", href: href() }, "Download bundle"))),
    h("p", { class: "hint" }, "Findings become observed-data plus sightings, incidents become reports, and your indicator list becomes STIX indicators."), out);
}

function syslogCard(scope) {
  const out = h("div", {});
  const target = h("input", { placeholder: "collector.example:514", value: "127.0.0.1:5514", "aria-label": "Syslog target" });
  // A failed export answers with a JSON error, and reading the body without checking the status showed that error as if
  // it were the message list (and, for a send, reported a failure with a green "sent" toast).
  const exportText = async (url) => {
    const r = await fetch(url, { headers: { "X-NetShield-CSRF": "1" } });
    const text = await r.text();
    if (!r.ok) {
      let message = r.statusText || `HTTP ${r.status}`;
      try { message = JSON.parse(text).error?.message || message; } catch (e) { /* not JSON: keep the status text */ }
      throw new Error(message);
    }
    return text;
  };
  const preview = async () => {
    clear(out).append(loading());
    try {
      const text = await exportText(`/api/v1/export/syslog${scope.captureId ? `?capture_id=${scope.captureId}` : ""}`);
      const lines = text.split("\n").filter(Boolean);
      clear(out).append(h("p", { class: "muted" }, `${lines.length} RFC 5424 message(s), one CEF payload each.`),
        h("pre", { class: "code-block" }, lines.slice(0, 3).join("\n") || "no events yet"));
    } catch (e) { clear(out).append(h("p", { class: "bad-text" }, e.message)); }
  };
  preview();
  return h("section", { class: "card" },
    h("div", { class: "row between" }, h("h2", {}, "Syslog / CEF"), h("a", { class: "btn", href: `/api/v1/export/syslog${scope.captureId ? `?capture_id=${scope.captureId}` : ""}` }, "Download .log")),
    h("p", { class: "hint" }, "RFC 5424 framing around CEF: priority from severity, hostname, app-name, MSGID = rule id. Control characters are stripped, so a captured DNS name cannot forge a second log line."),
    h("div", { class: "row" }, field("Forward to (UDP)", target), can("analyst") ? h("button", { class: "btn btn-primary", onclick: async () => {
      try {
        const r = await exportText(`/api/v1/export/syslog?send=1&target=${encodeURIComponent(target.value)}${scope.captureId ? `&capture_id=${scope.captureId}` : ""}`);
        toast(r.trim(), "success");
      } catch (e) { toast(`Not sent: ${e.message}`, "error"); }
    } }, "Send now") : readOnlyNote("Analysts can forward events.")),
    out);
}

function taxiiCard(scope) {
  const out = h("div", {});
  const name = h("input", { placeholder: "feed name", "aria-label": "Source name" });
  const root = h("input", { placeholder: "https://taxii.example/taxii2/api1", "aria-label": "API root" });
  const coll = h("input", { placeholder: "collection id", "aria-label": "Collection id" });
  const user = h("input", { placeholder: "username (optional)", "aria-label": "Username" });
  const secret = h("input", { type: "password", placeholder: "password or token (optional)", "aria-label": "Secret" });
  const load = async () => {
    clear(out).append(loading());
    try {
      const d = await get("/integrations/taxii");
      clear(out).append(d.count ? dataTable({
        caption: "TAXII 2.1 sources",
        columns: [
          { label: "Name", render: (r) => mono(r.name) },
          { label: "API root", cls: "wrap", render: (r) => r.api_root.replace(/^https?:\/\//, "") },
          { label: "Collection", render: (r) => mono(r.collection_id) },
          { label: "Last pull", render: (r) => (r.last_poll ? fmtTs(r.last_poll) : "never") },
          { label: "Status", render: (r) => h("span", { class: r.last_status === "ok" ? "ok-text" : (r.last_status === "error" ? "bad-text" : "muted") }, r.last_status || "not polled") },
          { label: "", render: (r) => can("analyst") ? h("div", { class: "row", style: { gap: "6px", flexWrap: "nowrap", whiteSpace: "nowrap" } }, h("button", { class: "btn btn-sm", onclick: () => poll(r.name) }, "Pull now"),
              h("button", { class: "btn btn-sm", onclick: () => remove(r.name) }, "Remove")) : "" },
        ],
        rows: d.sources,
      }) : h("p", { class: "muted" }, "No TAXII source configured. Add the API root and collection id your intel provider gave you."));
    } catch (e) { clear(out).append(errorBox(e, load)); }
  };
  const poll = async (n) => {
    try {
      const r = await post(`/integrations/taxii/poll?name=${encodeURIComponent(n)}`);
      toast(`${n}: ${r.fetched.objects} object(s) in ${r.fetched.pages} page(s), ${r.added} new indicator(s), ${r.parsed.unsupported_pattern} pattern(s) not understood`, "success");
    } catch (e) { toast(e.message, "error"); }
    load();
  };
  const remove = async (n) => {
    try { await del(`/integrations/taxii?name=${encodeURIComponent(n)}`); toast("source removed", "success"); } catch (e) { toast(e.message, "error"); }
    load();
  };
  const add = async () => {
    try {
      await post("/integrations/taxii", { name: name.value.trim(), api_root: root.value.trim(), collection_id: coll.value.trim(), username: user.value.trim(), secret: secret.value });
      toast("source saved", "success"); name.value = root.value = coll.value = user.value = secret.value = ""; load();
    } catch (e) { toast(e.message, "error"); }
  };
  load();
  return h("section", { class: "card", style: { marginBottom: "14px" } },
    h("h2", {}, "TAXII 2.1 intel pull"),
    h("p", { class: "hint" }, "Point this at a collection you already subscribe to and its STIX indicators land in the local indicator list, tagged with the feed name and an expiry. Only simple ipv4-addr, ipv6-addr and domain-name patterns are imported; anything else is counted and skipped, not guessed."),
    can("analyst") ? h("div", { class: "row wrap" }, field("Name", name), field("API root", root), field("Collection", coll), field("User", user), field("Secret", secret),
      h("button", { class: "btn btn-primary", onclick: add }, "Save source")) : readOnlyNote("Analysts manage intel sources."),
    out);
}

function ticketCard(scope) {
  const out = h("div", {});
  const name = h("input", { placeholder: "target name", "aria-label": "Target name" });
  const kind = select([["jira", "Jira"], ["slack", "Slack webhook"], ["webhook", "Generic JSON webhook"]], "jira", () => {});
  const url = h("input", { placeholder: "https://yourorg.atlassian.net", "aria-label": "URL" });
  const project = h("input", { placeholder: "PROJECT key (Jira)", "aria-label": "Project key" });
  const user = h("input", { placeholder: "username (Jira)", "aria-label": "Username" });
  const secret = h("input", { type: "password", placeholder: "token / password", "aria-label": "Secret" });
  const load = async () => {
    clear(out).append(loading());
    try {
      const d = await get("/integrations/tickets");
      clear(out).append(
        d.count ? dataTable({ caption: "Ticketing targets", columns: [
          { label: "Name", render: (r) => mono(r.name) }, { label: "Kind", render: (r) => r.kind },
          { label: "URL", cls: "wrap", render: (r) => r.url.replace(/^https?:\/\//, "") }, { label: "Project", render: (r) => r.project_key || "—" },
          { label: "Secret", render: (r) => (r.has_secret ? "set" : "—") },
          { label: "", render: (r) => can("analyst") ? h("button", { class: "btn btn-sm", onclick: () => remove(r.name) }, "Remove") : "" },
        ], rows: d.targets }) : h("p", { class: "muted" }, "No ticketing target yet."),
        h("h4", {}, "Recent pushes"),
        d.recent.length ? dataTable({ caption: "Pushes", columns: [
          { label: "When", render: (r) => fmtTs(r.created_at) }, { label: "Target", render: (r) => mono(r.target) },
          { label: "Finding", render: (r) => (r.finding_id ? `#${r.finding_id}` : `incident #${r.incident_id}`) },
          { label: "Status", render: (r) => h("span", { class: r.status === "created" ? "ok-text" : "bad-text" }, r.status) },
          { label: "Key", render: (r) => r.external_key || "—" }, { label: "Detail", cls: "wrap", render: (r) => r.detail || "" },
        ], rows: d.recent }) : h("p", { class: "muted" }, "Nothing pushed yet."));
    } catch (e) { clear(out).append(errorBox(e, load)); }
  };
  const remove = async (n) => {
    try { await del(`/integrations/tickets?name=${encodeURIComponent(n)}`); toast("target removed", "success"); } catch (e) { toast(e.message, "error"); }
    load();
  };
  const add = async () => {
    try {
      await post("/integrations/tickets", { name: name.value.trim(), kind: kind.value, url: url.value.trim(), project_key: project.value.trim(), username: user.value.trim(), secret: secret.value });
      toast("target saved", "success"); name.value = url.value = project.value = user.value = secret.value = ""; load();
    } catch (e) { toast(e.message, "error"); }
  };
  load();
  return h("section", { class: "card", style: { marginBottom: "14px" } },
    h("h2", {}, "Ticketing and chat hand-off"),
    h("p", { class: "hint" }, "Push a finding or incident into Jira, Slack or a JSON webhook from the finding page. The push records the external key it got back; a failed push is recorded as failed with the server's answer instead of being retried silently."),
    can("analyst") ? h("div", { class: "row wrap" }, field("Name", name), field("Kind", kind), field("URL", url), field("Project", project), field("User", user), field("Secret", secret),
      h("button", { class: "btn btn-primary", onclick: add }, "Save target")) : readOnlyNote("Analysts manage ticketing targets."),
    out);
}
