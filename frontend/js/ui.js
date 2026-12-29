// DOM helpers. All dynamic text is written with textContent / text nodes: capture data (hostnames, DNS names,
// analyst notes) is attacker-controlled and must never be parsed as HTML.
export function h(tag, attrs, ...kids) {
  const svgTags = new Set(["svg", "g", "path", "circle", "rect", "line", "text", "title", "polyline", "polygon", "defs", "marker"]);
  const el = svgTags.has(tag) ? document.createElementNS("http://www.w3.org/2000/svg", tag) : document.createElement(tag);
  for (const [k, v] of Object.entries(attrs || {})) {
    if (v === undefined || v === null || v === false) continue;
    if (k === "class") el.setAttribute("class", v);
    else if (k === "text") el.textContent = v;
    else if (k.startsWith("on") && typeof v === "function") el.addEventListener(k.slice(2).toLowerCase(), v);
    else if (k === "style" && typeof v === "object") Object.assign(el.style, v);
    else if (k === "value" || k === "checked" || k === "disabled" || k === "selected") el[k] = v;
    else el.setAttribute(k, v === true ? "" : String(v));
  }
  append(el, kids);
  return el;
}
function append(el, kids) {
  for (const k of kids.flat(Infinity)) {
    if (k === null || k === undefined || k === false) continue;
    el.append(k instanceof Node ? k : document.createTextNode(String(k)));
  }
}
export const clear = (el) => { while (el.firstChild) el.removeChild(el.firstChild); return el; };

// ---------- formatting ----------
export const fmtNum = (n) => (n === null || n === undefined ? "–" : Number(n).toLocaleString("en-US"));
export function fmtBytes(n) {
  if (n === null || n === undefined) return "–";
  const u = ["B", "KB", "MB", "GB", "TB"];
  let i = 0, v = Number(n);
  while (v >= 1024 && i < u.length - 1) { v /= 1024; i++; }
  return `${v.toFixed(i === 0 ? 0 : 1)} ${u[i]}`;
}
export function fmtTs(ts, ms = false) {
  if (ts === null || ts === undefined) return "–";
  const d = new Date(ts * 1000);
  if (Number.isNaN(d.getTime())) return "–";
  return d.toISOString().replace("T", " ").slice(0, ms ? 23 : 19);
}
export function fmtDur(s) {
  if (s === null || s === undefined) return "–";
  if (s < 1) return `${(s * 1000).toFixed(0)} ms`;
  if (s < 120) return `${s.toFixed(1)} s`;
  if (s < 7200) return `${(s / 60).toFixed(1)} min`;
  return `${(s / 3600).toFixed(1)} h`;
}
export const fmtScore = (x) => (x === null || x === undefined ? "–" : Number(x).toFixed(1));
export const cap1 = (s) => (s ? s[0].toUpperCase() + s.slice(1) : "");

// ---------- small components ----------
export const SEVERITIES = ["critical", "high", "medium", "low", "info"];
export const sevBadge = (s) => h("span", { class: `badge sev-${s}`, title: `Severity: ${s}` }, cap1(s));
export const statusBadge = (s) => h("span", { class: `badge st-${s}` }, cap1(s));
export const mono = (t) => h("span", { class: "mono" }, t);

export function link(href, text, attrs) {
  return h("a", { href, ...(attrs || {}) }, text);
}

export function scoreMeter(label, value, kind) {
  const v = Math.max(0, Math.min(100, Number(value) || 0));
  return h("div", { class: "meter", role: "meter", "aria-label": `${label} ${v.toFixed(0)} of 100 (heuristic)`, "aria-valuemin": 0, "aria-valuemax": 100, "aria-valuenow": v },
    h("div", { class: "meter-head" }, h("span", { class: "meter-label" }, label), h("span", { class: "meter-value" }, v.toFixed(1))),
    h("div", { class: "meter-track" }, h("div", { class: `meter-fill ${kind}`, style: { width: `${v}%` } })));
}

export function loading(msg = "Loading…") {
  return h("div", { class: "state state-loading", role: "status" }, h("span", { class: "spinner", "aria-hidden": "true" }), h("span", {}, msg));
}
export function emptyState(title, detail, action) {
  return h("div", { class: "state state-empty" }, h("strong", {}, title), detail ? h("p", {}, detail) : null, action || null);
}
export function errorBox(err, retry) {
  const msg = err && err.message ? err.message : String(err);
  return h("div", { class: "state state-error", role: "alert" }, h("strong", {}, "Something went wrong"), h("p", {}, msg),
    reference(err),
    err && err.details ? h("pre", { class: "details" }, JSON.stringify(err.details, null, 2)) : null,
    retry ? h("button", { class: "btn", onclick: retry }, "Retry") : null);
}

// The request id an admin can search the server log for. Rendered only when the server supplied one, so a network
// failure (which never reached the server) does not show a reference that means nothing.
export function reference(err) {
  const id = err && err.requestId ? String(err.requestId) : "";
  if (!id) return null;
  return h("p", { class: "error-reference" }, "Reference: ", h("code", {}, id),
    " - give this to an administrator to find the request in the server log.");
}

export function errText(err) {
  const msg = err && err.message ? err.message : String(err);
  return err && err.requestId ? `${msg} (reference ${err.requestId})` : msg;
}

export function toast(message, kind = "info") {
  const region = document.getElementById("toasts");
  const t = h("div", { class: `toast toast-${kind}`, role: kind === "error" ? "alert" : "status" }, message);
  region.append(t);
  setTimeout(() => t.remove(), kind === "error" ? 9000 : 4500);
}

export function confirmDialog(title, body, confirmLabel = "Confirm", danger = false) {
  return new Promise((resolve) => {
    const prev = document.activeElement;
    const done = (v) => { dlg.close(); dlg.remove(); if (prev && prev.focus) prev.focus(); resolve(v); };
    const dlg = h("dialog", { class: "dialog", "aria-labelledby": "dlg-title", onclose: () => resolve(false) },
      h("h3", { id: "dlg-title" }, title), h("p", {}, body),
      h("div", { class: "row end" }, h("button", { class: "btn", onclick: () => done(false) }, "Cancel"),
        h("button", { class: danger ? "btn btn-danger" : "btn btn-primary", onclick: () => done(true) }, confirmLabel)));
    document.body.append(dlg);
    dlg.showModal();
  });
}

// Side drawer; returns {body, close}
export function drawer(title, onClose) {
  const prev = document.activeElement;
  const body = h("div", { class: "drawer-body" });
  const close = () => { wrap.remove(); document.removeEventListener("keydown", onKey); if (prev && prev.focus) prev.focus(); if (onClose) onClose(); };
  const onKey = (e) => { if (e.key === "Escape") close(); };
  const closeBtn = h("button", { class: "btn btn-ghost", "aria-label": "Close panel", onclick: close }, "✕");
  const wrap = h("div", { class: "drawer-wrap" }, h("div", { class: "drawer-scrim", onclick: close }),
    h("aside", { class: "drawer", role: "dialog", "aria-label": title }, h("div", { class: "drawer-head" }, h("h3", {}, title), closeBtn), body));
  document.body.append(wrap);
  document.addEventListener("keydown", onKey);
  closeBtn.focus();
  return { body, close };
}

export function tabs(items, active, onSelect) {
  return h("div", { class: "tabs", role: "tablist" }, items.map(([id, label]) =>
    h("button", { class: `tab${id === active ? " active" : ""}`, role: "tab", "aria-selected": id === active ? "true" : "false", onclick: () => onSelect(id) }, label)));
}

// Sortable table. columns: [{key, label, sort?: serverSortKey, render?: row => Node|string, cls?}]
export function dataTable({ columns, rows, sort, onSort, onRow, caption }) {
  if (!Array.isArray(rows)) throw new Error("dataTable: `rows` must be an array");
  const head = h("tr", {}, columns.map((c) => {
    if (!c.sort) return h("th", { scope: "col", class: c.cls }, c.label);
    const active = sort && sort.key === c.sort;
    const arrow = active ? (sort.order === "asc" ? " ▲" : " ▼") : "";
    return h("th", { scope: "col", class: c.cls, "aria-sort": active ? (sort.order === "asc" ? "ascending" : "descending") : "none" },
      h("button", { class: "th-btn", onclick: () => onSort(c.sort, active && sort.order === "desc" ? "asc" : "desc") }, c.label + arrow));
  }));
  const body = rows.map((r) => h("tr", { class: onRow ? "clickable" : null, tabindex: onRow ? 0 : null,
    onclick: onRow ? () => onRow(r) : null, onkeydown: onRow ? (e) => { if (e.key === "Enter") onRow(r); } : null },
    columns.map((c) => h("td", { class: c.cls }, c.render ? c.render(r) : r[c.key] ?? "–"))));
  return h("div", { class: "table-wrap" }, h("table", { class: "table" }, caption ? h("caption", { class: "sr-only" }, caption) : null, h("thead", {}, head), h("tbody", {}, body)));
}

export function pager(data, onPage) {
  if (!data || data.pages <= 1) return h("div", { class: "pager muted" }, data ? `${fmtNum(data.total)} result${data.total === 1 ? "" : "s"}` : "");
  return h("div", { class: "pager" }, h("span", { class: "muted" }, `${fmtNum(data.total)} results · page ${data.page} of ${data.pages}`),
    h("div", { class: "row" },
      h("button", { class: "btn", disabled: data.page <= 1, onclick: () => onPage(1) }, "« First"),
      h("button", { class: "btn", disabled: data.page <= 1, onclick: () => onPage(data.page - 1) }, "‹ Prev"),
      h("button", { class: "btn", disabled: data.page >= data.pages, onclick: () => onPage(data.page + 1) }, "Next ›"),
      h("button", { class: "btn", disabled: data.page >= data.pages, onclick: () => onPage(data.pages) }, "Last »")));
}

export function field(label, control, hint) {
  return h("label", { class: "field" }, h("span", { class: "field-label" }, label), control, hint ? h("span", { class: "hint" }, hint) : null);
}
export function select(options, value, onChange, attrs) {
  return h("select", { ...(attrs || {}), onchange: (e) => onChange && onChange(e.target.value) },
    options.map(([v, l]) => h("option", { value: v, selected: String(v) === String(value) }, l)));
}
export function debounce(fn, ms = 300) {
  let t;
  return (...a) => { clearTimeout(t); t = setTimeout(() => fn(...a), ms); };
}
export function kv(pairs) {
  return h("dl", { class: "kv" }, pairs.filter(Boolean).map(([k, v]) => [h("dt", {}, k), h("dd", {}, v ?? "–")]));
}

// A stable link to one entity. The app is usually served from http://127.0.0.1, where navigator.clipboard is not
// available (it needs a secure context), so the fallback selects a hidden textarea and copies from it. If both fail the
// link is shown in the message: a copy button that silently does nothing is worse than no button.
export function copyLink(hash, label = "Copy link") {
  return h("button", { class: "btn btn-sm", type: "button", onclick: async () => {
    const url = new URL(hash, `${location.origin}${location.pathname}`).toString();
    try {
      if (navigator.clipboard && window.isSecureContext) {
        await navigator.clipboard.writeText(url);
      } else {
        const ta = document.createElement("textarea");
        ta.value = url;
        ta.setAttribute("readonly", "");
        ta.style.position = "fixed";
        ta.style.opacity = "0";
        document.body.append(ta);
        ta.select();
        const ok = document.execCommand && document.execCommand("copy");
        ta.remove();
        if (!ok) throw new Error("the browser refused the copy");
      }
      toast("Link copied", "success");
    } catch (e) {
      toast(`Could not copy automatically - the link is ${url}`, "error");
    }
  } }, label);
}
