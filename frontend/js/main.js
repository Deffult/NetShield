// App shell: hash router, capture-scope selector, theme, page lifecycle.
import { get, ApiError } from "./api.js";
import { h, clear, loading, errorBox, errText, toast } from "./ui.js";
import { session, loadSession, showLogin, forcePasswordChange, signOut } from "./auth.js";

const PAGES = [
  ["overview", "Overview", "◎", () => import("./pages/overview.js")],
  ["capture", "Capture Manager", "⬆", () => import("./pages/capture.js")],
  ["traffic", "Traffic Explorer", "☰", () => import("./pages/traffic.js")],
  ["map", "Network Map", "⌘", () => import("./pages/map.js")],
  ["detection", "Threat Detection", "⚑", () => import("./pages/detection.js")],
  ["studio", "Detection Studio", "⌗", () => import("./pages/studio.js")],
  ["behaviour", "Device Behaviour", "◈", () => import("./pages/behaviour.js")],
  ["assets", "Assets", "▦", () => import("./pages/assets.js")],
  ["timeline", "Entity Timeline", "⏱", () => import("./pages/timeline.js")],
  ["incidents", "Incidents", "✱", () => import("./pages/incidents.js")],
  ["case", "Case Files", "❐", () => import("./pages/case.js")],
  ["triage", "Triage Queue", "◫", () => import("./pages/triage.js")],
  ["reports", "Reports", "▤", () => import("./pages/reports.js")],
  ["setup", "Setup", "◔", () => import("./pages/setup.js")],
  ["integrations", "Integrations", "⇄", () => import("./pages/integrations.js")],
  ["regression", "Rule Regression", "⟲", () => import("./pages/regression.js")],
  ["evidence", "Evidence Packs", "⌸", () => import("./pages/evidence.js")],
  ["evaluation", "Evaluation", "◎", () => import("./pages/evaluation.js")],
  ["security", "Security Model", "⛨", () => import("./pages/security.js")],
  ["audit", "Audit Log", "⌚", () => import("./pages/audit.js")],
  ["settings", "Settings", "⚙", () => import("./pages/settings.js")],
];

const store = {
  get(k) { try { return localStorage.getItem(k); } catch (e) { return null; } },
  set(k, v) { try { localStorage.setItem(k, v); } catch (e) { /* storage may be blocked; the UI works without it */ } },
};

export const scope = { captureId: null, captures: [] };
let cleanups = [];
const main = document.getElementById("main");

export function parseHash() {
  const raw = location.hash.replace(/^#\/?/, "");
  const [pathPart, query = ""] = raw.split("?");
  const parts = pathPart.split("/").filter(Boolean);
  return { page: parts[0] || "overview", rest: parts.slice(1), params: Object.fromEntries(new URLSearchParams(query)) };
}
export function hashFor(page, rest = [], params = {}) {
  const q = new URLSearchParams(Object.entries(params).filter(([, v]) => v !== undefined && v !== null && v !== ""));
  return `#/${[page, ...rest].join("/")}${q.toString() ? "?" + q : ""}`;
}
export function navigate(page, rest, params) { location.hash = hashFor(page, rest, params); }
export function replaceParams(params) {  // update the URL query without re-rendering
  const r = parseHash();
  history.replaceState(null, "", hashFor(r.page, r.rest, { ...r.params, ...params }));
}
export function setScope(id) {
  scope.captureId = id ? Number(id) : null;
  store.set("ns.scope", scope.captureId ? String(scope.captureId) : "");
  renderScopeSelect();
}

export async function refreshCaptures() {
  try {
    const d = await get("/captures", { page_size: 200, sort: "created", order: "desc" });
    scope.captures = d.items;
  } catch (e) {
    scope.captures = [];
    toast(`Could not load captures: ${errText(e)}`, "error");
  }
  if (scope.captureId && !scope.captures.some((c) => c.id === scope.captureId)) scope.captureId = null;
  renderScopeSelect();
}
function renderScopeSelect() {
  const sel = document.getElementById("scope");
  clear(sel);
  sel.append(h("option", { value: "" }, "All captures"));
  for (const c of scope.captures) sel.append(h("option", { value: c.id, selected: c.id === scope.captureId }, `#${c.id} ${c.name}${c.status === "analyzed" ? "" : ` (${c.status})`}`));
  sel.value = scope.captureId ? String(scope.captureId) : "";
}
window.addEventListener("ns:captures-changed", async () => { await refreshCaptures(); });

function buildNav(active) {
  const nav = document.getElementById("nav");
  clear(nav);
  for (const [id, label, ico] of PAGES) nav.append(h("a", { href: `#/${id}`, "aria-current": id === active ? "page" : null }, h("span", { class: "ico", "aria-hidden": "true" }, ico), label));
}

async function render() {
  for (const f of cleanups) { try { f(); } catch (e) { console.error("cleanup failed", e); } }
  cleanups = [];
  document.querySelectorAll(".drawer-wrap").forEach((n) => n.remove());
  const route = parseHash();
  const entry = PAGES.find((p) => p[0] === route.page);
  buildNav(entry ? entry[0] : "");
  document.getElementById("nav").classList.remove("open");
  document.getElementById("nav-toggle").setAttribute("aria-expanded", "false");
  if (route.params.capture_id) setScope(route.params.capture_id);
  clear(main).append(loading());
  if (!entry) {
    clear(main).append(h("div", { class: "state state-empty" }, h("strong", {}, "Page not found"), h("a", { href: "#/overview" }, "Go to Overview")));
    return;
  }
  document.title = `${entry[1]} – NetShield`;
  const myRun = (render.n = (render.n || 0) + 1);
  try {
    const mod = await entry[3]();
    if (myRun !== render.n) return;  // a newer navigation superseded this one
    const view = h("div", { class: "view" });  // built off-screen; swapped in only when ready so the spinner never flickers to blank
    const ctx = {
      root: view, params: route.params, rest: route.rest, scope,
      onCleanup: (f) => cleanups.push(f),
      rerender: () => render(),
      isCurrent: () => myRun === render.n,
    };
    await mod.render(ctx);
    if (myRun === render.n) clear(main).append(view);
  } catch (e) {
    console.error(e);
    if (myRun === render.n) clear(main).append(errorBox(e instanceof ApiError ? e : new Error(`Page failed to render: ${e.message}`), () => render()));
  }
  main.focus({ preventScroll: true });
}

function initTheme() {
  const saved = store.get("ns.theme");
  document.documentElement.dataset.theme = saved === "light" ? "light" : "dark";  // dark first
  document.getElementById("theme").addEventListener("click", () => {
    const t = document.documentElement.dataset.theme === "dark" ? "light" : "dark";
    document.documentElement.dataset.theme = t;
    store.set("ns.theme", t);
  });
}

function paintUser() {
  const on = session.authEnabled && !!session.username;
  document.getElementById("whoami").hidden = !on;
  document.getElementById("signout").hidden = !on;
  document.getElementById("who-name").textContent = session.username;
  const r = document.getElementById("who-role");
  r.textContent = session.role;
  r.className = `badge role-badge role-${session.role}`;
}

let started = false;
async function enter() {  // runs once a valid session exists
  paintUser();
  await refreshCaptures();
  if (!started) {
    started = true;
    window.addEventListener("hashchange", render);
  }
  if (!location.hash) location.hash = "#/overview"; else render();
}

// One sign-in prompt at a time: several requests can fail with 401 together, and they must all share the same prompt.
let loginPending = null;
function requireLogin(message) {
  if (loginPending) return loginPending;
  loginPending = (async () => {
    clear(main);
    cleanups.forEach((f) => { try { f(); } catch (e) { console.error("cleanup failed", e); } });
    cleanups = [];
    scope.captures = [];
    Object.assign(session, { username: "", role: "viewer", mustChange: false });  // nothing of the previous user stays in the page
    paintUser();
    renderScopeSelect();
    await showLogin(message);
    await enter();
  })().finally(() => { loginPending = null; });
  return loginPending;
}

async function boot() {
  initTheme();
  main.append(loading());  // visible from the first paint; the session check below happens before the first page renders
  document.getElementById("nav-toggle").addEventListener("click", () => {
    const nav = document.getElementById("nav");
    const open = nav.classList.toggle("open");
    document.getElementById("nav-toggle").setAttribute("aria-expanded", String(open));
  });
  document.getElementById("scope").addEventListener("change", (e) => { setScope(e.target.value); render(); });
  document.getElementById("signout").addEventListener("click", async () => { await signOut(); await requireLogin("You have been signed out."); });
  window.addEventListener("ns:signed-out", () => { requireLogin("Your session ended. Please sign in again."); });  // expired or revoked session
  window.addEventListener("ns:password-change-required", async () => { await forcePasswordChange(); render(); });
  const saved = store.get("ns.scope");
  if (saved) scope.captureId = Number(saved) || null;
  try {
    const v = await get("/version");
    document.getElementById("ver").textContent = `v${v.version}`;
  } catch (e) { /* the page render below reports server problems visibly */ }
  let ok = false;
  try { ok = await loadSession(); } catch (e) { clear(main).append(errorBox(e, () => location.reload())); return; }
  if (!ok) { await requireLogin(); return; }
  if (session.mustChange) await forcePasswordChange();
  await enter();
}
// Anything that escapes a page's own error handling must still be visible to the user, never silent.
window.addEventListener("unhandledrejection", (e) => { console.error(e.reason); toast(`Unexpected error: ${errText(e.reason && e.reason.message ? e.reason : new Error(String(e.reason)))}`, "error"); });
window.addEventListener("error", (e) => { toast(`Unexpected error: ${errText(e.error || e)}`, "error"); });
boot();
