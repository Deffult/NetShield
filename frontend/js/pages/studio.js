// Detection Studio: write, validate, test and version an NSL detection rule.
import { get, post, put, patch, del } from "../api.js";
import { h, clear, loading, errorBox, emptyState, toast, confirmDialog, fmtNum, fmtTs, dataTable, field, select, kv, mono, tabs, sevBadge, SEVERITIES } from "../ui.js";
import { can, readOnlyNote } from "../auth.js";
import { replaceParams } from "../main.js";

const TEMPLATE = `id: CUS-my-detection
name: Short description of the behaviour
severity: medium
category: Custom detection
description: What this rule looks for, in one sentence.
limitations: What it will miss, and what benign traffic looks like it.
match: flow
where: src_scope == 'internal' and dst_scope == 'external'
window_seconds: 600
group_by: [src_ip]
aggregate:
  events: count()
  targets: count_distinct(dst_ip)
having:
  - events >= 20
entity: src_ip
title: "{events} connections from {src_ip} to {targets} external hosts"
summary: "Written by hand in the Detection Studio. {events} matching flows in one {window_seconds}s window."
`;

export async function render(ctx) {
  const { root, params } = ctx;
  const state = { rules: [], selected: params.rule || null, source: "", dirty: false, tab: params.tab || "editor", scenarios: [] };
  root.append(h("div", { class: "page-head" },
    h("div", {}, h("h1", {}, "Detection Studio"),
      h("p", {}, "Write a detection in the NetShield rule language, test it against a capture, and version it before it runs. Nothing here is a template: a saved rule runs in the next analysis.")),
    h("div", { class: "row" }, h("button", { class: "btn btn-primary", onclick: () => newRule() }, "New rule"))));
  const list = h("div", { class: "studio-list" });
  const main = h("div", { class: "studio-main" });
  root.append(h("div", { class: "studio" }, list, main));

  try { state.scenarios = (await get("/studio/scenarios")).scenarios; } catch (e) { /* the selector degrades to uploaded captures only */ }

  async function loadList() {
    clear(list).append(loading());
    let d;
    try { d = await get("/studio/rules"); } catch (e) { clear(list).append(errorBox(e, loadList)); return; }
    state.rules = d.items;
    clear(list);
    list.append(h("div", { class: "studio-counts" }, `${fmtNum(d.counts.rules)} rule(s) · ${fmtNum(d.counts.enabled)} enabled · ${fmtNum(d.counts.tests)} test case(s) · ${fmtNum(d.counts.revisions)} saved version(s)`));
    if (!d.items.length) { list.append(emptyState("No custom rules yet", "Create one, or start from the example in the language reference.")); return; }
    for (const r of d.items) {
      const last = r.last_run;
      list.append(h("button", { class: `studio-item${r.id === state.selected ? " active" : ""}`, onclick: () => open(r.id) },
        h("div", { class: "row between" }, h("strong", {}, r.id), sevBadge(r.severity)),
        h("div", { class: "studio-item-name" }, r.name),
        h("div", { class: "row hint" }, h("span", {}, `v${r.version}`), h("span", {}, `${r.tests} test(s)`),
          last ? h("span", { class: last.ok ? "ok-text" : "bad-text" }, last.ok ? "last run passed" : "last run failed") : h("span", {}, "never run"),
          r.enabled ? null : h("span", { class: "bad-text" }, "disabled"))));
    }
  }

  async function open(id) {
    state.selected = id;
    state.dirty = false;
    replaceParams({ rule: id });
    await loadList();
    await loadRule();
  }

  async function loadRule() {
    clear(main);
    if (!state.selected) {
      main.append(emptyState("Nothing selected", "Pick a rule on the left, or create a new one. The language reference below lists every key, stream and function."));
      main.append(grammarCard());
      return;
    }
    main.append(loading());
    let r;
    try { r = await get(`/studio/rules/${state.selected}`); } catch (e) { clear(main).append(errorBox(e, loadRule)); return; }
    state.rule = r;
    state.source = r.source;
    clear(main);
    const enabled = h("input", { type: "checkbox", checked: r.enabled, "aria-label": "Rule enabled", disabled: !can("analyst") });
    enabled.addEventListener("change", async () => {
      try { await patch(`/studio/rules/${r.id}`, { enabled: enabled.checked }); toast(`${r.id} ${enabled.checked ? "enabled" : "disabled"}: it applies to the next analysis`, "success"); await loadList(); }
      catch (e) { enabled.checked = !enabled.checked; toast(e.message, "error"); }
    });
    main.append(h("div", { class: "page-head" },
      h("div", {}, h("div", { class: "row" }, sevBadge(r.severity), h("strong", {}, r.id), h("span", { class: "muted" }, `version ${r.version} · hash ${r.content_hash.slice(0, 12)}…`)), h("h2", { style: { margin: "6px 0 0" } }, r.name), h("p", { class: "hint" }, `${r.match_kind} stream · ${r.category}`)),
      h("div", { class: "row" }, h("label", { class: "row" }, enabled, "Enabled"),
        can("analyst") ? h("button", { class: "btn btn-danger", onclick: () => remove(r.id) }, "Delete") : null)));

    const tabBar = h("div", {}), body = h("div", {});
    const draw = () => clear(tabBar).append(tabs([["editor", "Editor & test"], ["versions", `Versions (${r.versions.length})`], ["reference", "Language reference"]], state.tab,
      (t) => { state.tab = t; replaceParams({ tab: t }); draw(); }));

    function drawBody() {
      clear(body);
      if (state.tab === "versions") body.append(versionsCard(r));
      else if (state.tab === "reference") body.append(grammarCard());
      else body.append(editorCard(r), testsCard(r), runsCard(r));
    }
    draw(); drawBody();
    main.append(tabBar, body);

    async function remove(id) {
      if (!(await confirmDialog("Delete this rule?", `${id} and its versions and tests are removed. Findings it already produced stay in their captures.`, "Delete", true))) return;
      try { await del(`/studio/rules/${id}`); toast(`${id} deleted`, "success"); state.selected = null; replaceParams({ rule: "" }); await loadList(); await loadRule(); }
      catch (e) { toast(e.message, "error"); }
    }
  }

  function editorCard(r) {
    const ta = h("textarea", { class: "code-editor", rows: 22, spellcheck: "false", "aria-label": "Rule source", value: state.source });
    ta.value = state.source;
    ta.addEventListener("input", () => { state.source = ta.value; state.dirty = true; });
    const status = h("div", { class: "studio-status" });
    const resultBox = h("div", {});

    const captureSelect = select([...(state.scenarios.map((s) => [s.ref, `${s.name} (demo capture)`]))], state.scenarios[0] ? state.scenarios[0].ref : "", () => {});
    const minIn = h("input", { type: "number", min: "0", value: "1", style: { width: "80px" }, "aria-label": "Minimum findings" });
    const maxIn = h("input", { type: "number", min: "0", placeholder: "any", style: { width: "80px" }, "aria-label": "Maximum findings" });
    const entityIn = h("input", { placeholder: "192.168.1.14", style: { width: "150px" }, "aria-label": "Expected source" });

    const doValidate = async () => {
      clear(status).append(loading("Validating…"));
      try {
        const v = await post("/studio/validate", { source: state.source });
        clear(status);
        if (v.ok) status.append(h("div", { class: "ok-text" }, `Valid. id ${v.spec.id}, ${v.spec.match} stream, ${v.spec.having.length} condition(s), hash ${v.hash.slice(0, 12)}…`));
        else status.append(h("div", { class: "bad-text" }, h("strong", {}, "Not valid:"), h("ul", {}, v.problems.map((p) => h("li", {}, p)))));
      } catch (e) { clear(status).append(errorBox(e)); }
    };
    const doSave = async () => {
      try {
        const saved = await put(`/studio/rules/${r.id}`, { source: state.source });
        state.dirty = false;
        toast(saved.version > r.version ? `Saved as version ${saved.version}` : "Saved (unchanged text, no new version)", "success");
        await loadList(); await loadRule();
      } catch (e) { toast(`${e.message}${e.details && e.details.problems ? " – " + e.details.problems.join("; ") : ""}`, "error"); }
    };
    const doRun = async () => {
      clear(resultBox).append(loading("Running the rule against the capture…"));
      try {
        const res = await post("/studio/run", { source: state.source, capture_ref: captureSelect.value, min_findings: Number(minIn.value || 0), max_findings: maxIn.value === "" ? null : Number(maxIn.value), expect_entity: entityIn.value.trim() });
        clear(resultBox);
        resultBox.append(h("div", { class: res.ok ? "ok-text" : "bad-text" }, res.ok ? `Passed: ${res.findings.length} finding(s) in ${res.duration_ms} ms.` : `Failed: ${res.problems.join("; ")}`),
          res.findings.length ? dataTable({ caption: "Findings from this run", columns: [{ label: "Entity", render: (x) => mono(x.entity) }, { label: "Title", cls: "wrap", render: (x) => x.title }, { label: "First seen (UTC)", render: (x) => fmtTs(x.first_seen) },
            { label: "Metrics", cls: "wrap", render: (x) => mono(JSON.stringify(x.metrics)) }], rows: res.findings }) : h("p", { class: "muted" }, "No findings. That can be right (the capture is clean for this behaviour) or wrong (the rule is too narrow)."));
      } catch (e) { clear(resultBox).append(errorBox(e)); }
    };

    return h("section", { class: "card" },
      h("h3", {}, "Rule source"), h("p", { class: "hint" }, "JSON or the YAML subset: mappings, lists, scalars and comments. Saving a changed document creates a new version; every finding records the hash of the exact text that produced it."),
      ta,
      h("div", { class: "row", style: { marginTop: "10px" } }, h("button", { class: "btn", onclick: doValidate }, "Validate"), can("analyst") ? h("button", { class: "btn btn-primary", onclick: doSave }, "Save new version") : readOnlyNote("Viewers can read rules but not change them."), h("span", { class: "hint" }, "Validation never stores anything.")),
      status,
      h("h3", { style: { marginTop: "16px" } }, "Test harness"), h("p", { class: "hint" }, "Runs this text against a capture through the real pipeline and compares the result with your expectation. Nothing is written to the analysis tables."),
      h("div", { class: "row" }, field("Capture", captureSelect), field("Min findings", minIn), field("Max findings", maxIn), field("Expected source", entityIn), h("button", { class: "btn", onclick: doRun }, "Run now")),
      resultBox);
  }

  function testsCard(r) {
    const body = h("div", {});
    const nameIn = h("input", { placeholder: "finds the scan", "aria-label": "Test name" });
    const refIn = select(state.scenarios.map((s) => [s.ref, s.name]), state.scenarios[0] ? state.scenarios[0].ref : "", () => {});
    const minIn = h("input", { type: "number", min: "0", value: "1", style: { width: "80px" }, "aria-label": "Minimum findings" });
    const maxIn = h("input", { type: "number", min: "0", placeholder: "any", style: { width: "80px" }, "aria-label": "Maximum findings" });
    const entIn = h("input", { placeholder: "192.168.1.14", style: { width: "150px" }, "aria-label": "Expected source" });
    const add = async () => {
      try {
        await post(`/studio/rules/${r.id}/tests`, { name: nameIn.value || "test", capture_ref: refIn.value, min_findings: Number(minIn.value || 0), max_findings: maxIn.value === "" ? null : Number(maxIn.value), expect_entity: entIn.value.trim() });
        toast("Test case added", "success"); await loadRule();
      } catch (e) { toast(e.message, "error"); }
    };
    const runAll = async () => {
      try { const res = await post(`/studio/rules/${r.id}/run`, {}); toast(`${res.passed}/${res.tests} test(s) passed`, res.passed === res.tests ? "success" : "error"); await loadList(); await loadRule(); }
      catch (e) { toast(e.message, "error"); }
    };
    body.append(can("analyst") ? h("div", { class: "row" }, field("Name", nameIn), field("Capture", refIn), field("Min", minIn), field("Max", maxIn), field("Expected source", entIn), h("button", { class: "btn", onclick: add }, "Add test case")) : null);
    if (!r.tests.length) body.append(h("p", { class: "muted" }, "No test cases yet. A rule with no test is a rule nobody has checked."));
    else {
      body.append(dataTable({ caption: "Test cases", columns: [{ label: "Name", render: (t) => t.name }, { label: "Capture", render: (t) => mono(t.capture_ref) }, { label: "Expect", render: (t) => h("span", {}, `${t.min_findings}..${t.max_findings ?? "any"}`, t.expect_entity ? h("div", { class: "hint mono" }, t.expect_entity) : null) },
        { label: "Last result", render: (t) => t.last_run ? h("span", { class: t.last_run.ok ? "ok-text" : "bad-text" }, `${t.last_run.ok ? "pass" : "fail"} · ${t.last_run.findings} found`, h("div", { class: "hint" }, fmtTs(t.last_run.at).slice(5, 16))) : h("span", { class: "muted" }, "never run") },
        { label: "", render: (t) => can("analyst") ? h("div", { class: "row" }, h("button", { class: "btn btn-sm", onclick: async () => { try { const x = await post(`/studio/tests/${t.id}/run`, {}); toast(x.ok ? "Test passed" : `Test failed: ${JSON.parse(x.problems).join("; ")}`, x.ok ? "success" : "error"); await loadList(); await loadRule(); } catch (e) { toast(e.message, "error"); } } }, "Run"),
          h("button", { class: "btn btn-sm btn-danger", onclick: async () => { try { await del(`/studio/tests/${t.id}`); await loadRule(); } catch (e) { toast(e.message, "error"); } } }, "Remove")) : "" }], rows: r.tests }));
    }
    return h("section", { class: "card", style: { marginTop: "14px" } }, h("div", { class: "row between" }, h("h3", {}, "Regression test cases"), can("analyst") ? h("button", { class: "btn", onclick: runAll, disabled: !r.tests.length }, "Run all") : null), body);
  }

  function runsCard(r) {
    if (!r.runs.length) return h("section", { class: "card", style: { marginTop: "14px" } }, h("h3", {}, "Recent harness runs"), h("p", { class: "muted" }, "No runs recorded yet."));
    return h("section", { class: "card", style: { marginTop: "14px" } }, h("h3", {}, "Recent harness runs"),
      dataTable({ caption: "Harness runs", columns: [{ label: "When (UTC)", render: (x) => fmtTs(x.created_at) }, { label: "Version", render: (x) => `v${x.rule_version}` }, { label: "Capture", render: (x) => mono(String(x.capture_ref).split("/").pop()) },
        { label: "Result", render: (x) => h("span", { class: x.ok ? "ok-text" : "bad-text" }, x.ok ? "pass" : "fail") }, { label: "Found", cls: "num", render: (x) => x.findings },
        { label: "Entity", render: (x) => mono((x.entities || []).filter(Boolean).join(", ") || "–") }, { label: "Problems", cls: "wrap", render: (x) => (x.problems || []).join("; ") || "–" }], rows: r.runs.slice(0, 8) }));
  }

  function versionsCard(r) {
    return h("section", { class: "card" }, h("h3", {}, "Versions"),
      h("p", { class: "hint" }, "Every save with different text is a version. The hash is the SHA-256 of the source, and each finding this rule produced records the hash it ran under."),
      dataTable({ caption: "Versions", columns: [{ label: "Version", render: (v) => `v${v.version}` }, { label: "Hash", render: (v) => mono(v.content_hash.slice(0, 16) + "…") }, { label: "Saved (UTC)", render: (v) => fmtTs(v.created_at) }, { label: "By", render: (v) => v.created_by || "–" }], rows: r.versions }));
  }

  function grammarCard() {
    const box = h("section", { class: "card" }, loading());
    get("/studio/grammar").then((g) => {
      clear(box);
      box.append(h("h3", {}, "The rule language"),
        h("p", {}, "A rule selects one event stream, filters it, groups it, aggregates it over tumbling windows and emits one finding per group that meets every having condition."),
        kv([["Required keys", g.document.required.join(", ")], ["Optional keys", g.document.optional.join(", ")], ["Operators", g.operators.join("  ")], ["Aggregates", g.aggregates.join("  ")],
          ["Windows", g.semantics.windows], ["Missing fields", g.semantics.missing_fields]]),
        h("h4", {}, "Fields per stream"),
        ...Object.entries(g.streams).map(([k, v]) => h("div", {}, h("strong", {}, k), h("div", { class: "hint mono" }, v.join(", ")))),
        h("h4", {}, "Functions"), h("div", { class: "hint mono" }, Object.entries(g.functions).map(([k, v]) => `${k}(${v.min_args === v.max_args ? v.min_args : v.min_args + ".." + v.max_args})`).join("  ")),
        h("h4", {}, "Example"), h("pre", { class: "code-block" }, g.example));
    }).catch((e) => { clear(box).append(errorBox(e)); });
    return box;
  }

  async function newRule() {
    state.selected = null;
    replaceParams({ rule: "" });
    await loadList();
    clear(main);
    const ta = h("textarea", { class: "code-editor", rows: 22, spellcheck: "false", "aria-label": "New rule source" });
    ta.value = TEMPLATE;
    const status = h("div", {});
    const create = async () => {
      try {
        const saved = await post("/studio/rules", { source: ta.value });
        toast(`Created ${saved.id}`, "success");
        await open(saved.id);
      } catch (e) { clear(status).append(h("div", { class: "bad-text" }, `${e.message}${e.details && e.details.problems ? ": " + e.details.problems.join("; ") : ""}`)); }
    };
    main.append(h("section", { class: "card" }, h("h2", {}, "New rule"), h("p", { class: "hint" }, "The template below is valid as it stands: it finds hosts that talk to many external destinations in ten minutes. Change the id first."),
      ta, h("div", { class: "row", style: { marginTop: "10px" } }, can("analyst") ? h("button", { class: "btn btn-primary", onclick: create }, "Create rule") : readOnlyNote("Analysts and administrators can create rules.")), status));
    main.append(grammarCard());
  }

  await loadList();
  await loadRule();
}
