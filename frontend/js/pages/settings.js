import { get, patch, post, del } from "../api.js";
import { can, session, changePasswordCard, mfaCard, readOnlyNote } from "../auth.js";
import { h, clear, loading, errorBox, toast, confirmDialog, fmtNum, fmtTs, field, select, kv, dataTable, pager, mono } from "../ui.js";

export async function render(ctx) {
  const { root } = ctx;
  root.append(h("div", { class: "page-head" }, h("div", {}, h("h1", {}, "Settings"), h("p", {}, "Capture defaults, retention, limits and privacy. Detection thresholds are on the Threat Detection page."))));
  const box = h("div", {});
  root.append(box);
  let s, v;
  try { [s, v] = await Promise.all([get("/settings"), get("/version")]); } catch (e) { box.append(errorBox(e, ctx.rerender)); return; }
  const secs = h("input", { type: "number", min: 1, value: s.live_defaults.max_seconds, "aria-label": "Default live capture seconds" });
  const pks = h("input", { type: "number", min: 1, value: s.live_defaults.max_packets, "aria-label": "Default live capture packets" });
  const ret = h("input", { type: "number", min: 0, value: s.retention_days, "aria-label": "Retention days" });
  const saveCap = h("button", { class: "btn btn-primary", onclick: async () => { try { await patch("/settings", { live_max_seconds: Number(secs.value), live_max_packets: Number(pks.value) }); toast("Capture defaults saved", "success"); } catch (e) { toast(e.message, "error"); } } }, "Save");
  const saveRet = h("button", { class: "btn btn-primary", onclick: async () => { try { await patch("/settings", { retention_days: Number(ret.value) }); toast("Retention saved", "success"); } catch (e) { toast(e.message, "error"); } } }, "Save");
  const purge = h("button", { class: "btn btn-danger", onclick: async () => {
    if (!(await confirmDialog("Purge old captures?", `Captures older than the retention period (${ret.value || s.retention_days} days) and their derived data will be permanently deleted. Save the retention value first if you changed it.`, "Purge now", true))) return;
    try { const r = await post("/maintenance/purge"); toast(`Removed ${r.captures_removed} capture(s)`, "success"); window.dispatchEvent(new Event("ns:captures-changed")); } catch (e) { toast(e.message, "error"); }
  } }, "Purge expired captures now");
  const admin = can("admin");
  if (!admin) for (const el of [secs, pks, ret, saveCap, saveRet, purge]) el.disabled = true;
  const yn = (b) => (b ? "yes" : "no");
  box.append(h("div", { class: "grid g2" },
    h("section", { class: "card" }, h("h2", {}, "Live capture defaults"), h("div", { class: "grid" }, field("Max seconds", secs, `Hard limit: ${fmtNum(s.limits.live_hard_max_seconds)} s`), field("Max packets", pks, `Hard limit: ${fmtNum(s.limits.live_hard_max_packets)}`), h("div", {}, saveCap))),
    h("section", { class: "card" }, h("h2", {}, "Data retention"), h("div", { class: "grid" }, field("Retention (days, 0 = keep until deleted)", ret), h("div", { class: "row" }, saveRet, purge)), h("p", { class: "hint" }, "With a retention period set, expired captures are purged when the server starts or when you press the purge button. Otherwise files are kept until you delete them.")),
    h("section", { class: "card" }, h("h2", {}, "Limits (set by server configuration)"), kv([["Max upload size", `${s.limits.max_upload_mb} MB`], ["Max packets per analysis", fmtNum(s.limits.max_packets_per_job)], ["Max active flows in memory", fmtNum(s.limits.max_active_flows)], ["Flow idle timeout", `${s.limits.flow_idle_timeout_s} s`], ["Flow active timeout", `${s.limits.flow_active_timeout_s} s`]]), h("p", { class: "hint" }, "Change these with NETSHIELD_* environment variables and restart; see .env.example.")),
    h("section", { class: "card" }, h("h2", {}, "Privacy (read from the running server)"), kv([["Packet payloads stored", yn(s.privacy.payload_storage)], ["External telemetry", yn(s.privacy.external_telemetry)], ["Cloud upload of captures", yn(s.privacy.cloud_upload)], ["Raw uploads kept until deleted", yn(s.privacy.raw_uploads_retained_until_deleted)]]), h("p", { class: "hint" }, "Capture metadata (addresses, ports, sizes, timing, DNS query names) is stored locally in SQLite.")),
    h("section", { class: "card" }, h("h2", {}, "About"), kv([["Version", v.version], ["API", v.api], ["OpenAPI", h("a", { href: "/api/v1/docs", target: "_blank", rel: "noopener" }, "API documentation")]]), h("p", { class: "hint" }, "NetShield is an MVP detection and investigation aid with heuristic scoring. It is not production-hardened: run it on a trusted network behind TLS (see docs/SECURITY.md)."))));
  if (session.authEnabled) {
    const pwBox = h("section", { class: "card", style: { marginTop: "14px", maxWidth: "460px" } }, changePasswordCard());
    box.append(pwBox);
    box.append(mfaCard());
  }
  if (!admin) { box.append(h("section", { class: "card", style: { marginTop: "14px" } }, h("h2", {}, "Administration"), readOnlyNote("Settings, user management and the audit log are available to administrators only."))); return; }
  if (session.authEnabled) box.append(usersCard());
  box.append(notificationsCard());
  const logBox = h("div", {});
  box.append(h("section", { class: "card", style: { marginTop: "14px" } }, h("h2", {}, "Audit log"), logBox));
  let page = 1;
  async function logs() {
    clear(logBox).append(loading());
    try { const d = await get("/audit-logs", { page, page_size: 15 }); clear(logBox).append(dataTable({ caption: "Audit log", columns: [{ label: "Time (UTC)", render: (r) => fmtTs(r.ts) }, { label: "Actor", render: (r) => r.actor }, { label: "Action", render: (r) => mono(r.action) }, { label: "Target", render: (r) => r.target || "–" }], rows: d.items }), pager(d, (p) => { page = p; logs(); })); }
    catch (e) { clear(logBox).append(errorBox(e, logs)); }
  }
  logs();
}

function usersCard() {
  const card = h("section", { class: "card", style: { marginTop: "14px" } });
  const list = h("div", {});
  const ROLE_OPTS = [["viewer", "viewer – read only"], ["analyst", "analyst – investigate"], ["admin", "admin – everything"]];
  async function load() {
    clear(list).append(loading());
    let d;
    try { d = await get("/users"); } catch (e) { clear(list).append(errorBox(e, load)); return; }
    clear(list).append(dataTable({ caption: "Users", columns: [
      { label: "Username", render: (u) => h("strong", {}, u.username) },
      { label: "Role", render: (u) => select(ROLE_OPTS, u.role, async (v) => { try { await patch(`/users/${u.id}`, { role: v }); toast(`${u.username} is now ${v}`, "success"); } catch (e) { toast(e.message, "error"); } load(); }, { "aria-label": `Role of ${u.username}` }) },
      { label: "Status", render: (u) => h("span", {}, h("span", { class: `badge ${u.enabled ? "st-resolved" : "st-closed"}` }, u.enabled ? "enabled" : "disabled"), u.must_change ? h("span", { class: "hint" }, " · must change password") : null) },
      { label: "MFA", render: (u) => (u.mfa_enabled ? "on" : "off") },
      { label: "Last login (UTC)", render: (u) => (u.last_login ? fmtTs(u.last_login) : "never") },
      { label: "", render: (u) => h("div", { class: "row" },
        h("button", { class: "btn btn-sm", onclick: async () => { try { await patch(`/users/${u.id}`, { enabled: !u.enabled }); toast(`${u.username} ${u.enabled ? "disabled" : "enabled"}`, "success"); } catch (e) { toast(e.message, "error"); } load(); } }, u.enabled ? "Disable" : "Enable"),
        h("button", { class: "btn btn-sm", onclick: () => resetPw(u) }, "Reset password"),
        u.mfa_enabled ? h("button", { class: "btn btn-sm", onclick: async () => { if (await confirmDialog("Reset two-step verification?", `${u.username} will be signed out everywhere and can sign in with the password alone until they enrol again.`)) { try { await post(`/users/${u.id}/mfa/reset`, {}); toast(`MFA reset for ${u.username}`, "success"); load(); } catch (e) { toast(e.message, "error"); } } } }, "Reset MFA") : null,
        u.username === session.username ? null : h("button", { class: "btn btn-sm btn-danger", onclick: async () => { if (await confirmDialog("Delete user?", `${u.username} will be deleted and signed out. Their past audit entries and notes are kept.`, "Delete", true)) { try { await del(`/users/${u.id}`); toast("User deleted", "success"); } catch (e) { toast(e.message, "error"); } load(); } } }, "Delete")) }], rows: d.items }));
  }
  function resetPw(u) {
    const pw = h("input", { type: "password", autocomplete: "new-password", "aria-label": `New password for ${u.username}` });
    const dlg = h("dialog", { class: "dialog" }, h("h3", {}, `Reset password: ${u.username}`), h("p", { class: "hint" }, "The user is signed out everywhere and must choose their own password at next sign-in."), field("Temporary password", pw, "At least 10 characters."),
      h("div", { class: "row end" }, h("button", { class: "btn", onclick: () => { dlg.close(); dlg.remove(); } }, "Cancel"),
        h("button", { class: "btn btn-primary", onclick: async () => { try { await patch(`/users/${u.id}`, { password: pw.value }); toast("Password reset", "success"); dlg.close(); dlg.remove(); load(); } catch (e) { toast(e.message, "error"); } } }, "Reset")));
    document.body.append(dlg);
    dlg.showModal();
  }
  const name = h("input", { id: "new-user", autocomplete: "off", maxlength: 40, "aria-label": "New username" });
  const pw = h("input", { id: "new-user-pw", type: "password", autocomplete: "new-password", "aria-label": "Temporary password" });
  const role = select(ROLE_OPTS, "analyst", () => {}, { "aria-label": "New user role", id: "new-user-role" });
  const create = h("button", { class: "btn btn-primary", onclick: async () => {
    create.disabled = true;
    try { await post("/users", { username: name.value.trim(), password: pw.value, role: role.value }); toast(`User ${name.value.trim()} created; they must change the password at first sign-in`, "success"); name.value = ""; pw.value = ""; load(); }
    catch (e) { toast(e.message, "error"); } finally { create.disabled = false; }
  } }, "Create user");
  card.append(h("h2", {}, "Users and roles"), h("p", { class: "hint" }, "Viewer: read only. Analyst: upload, analyze, triage incidents, notes, reports. Admin: also live capture, deleting data, detection rules, settings and users."), list,
    h("h3", { style: { marginTop: "14px" } }, "Add a user"), h("div", { class: "row" }, field("Username", name), field("Temporary password", pw), field("Role", role), h("div", {}, create)));
  load();
  return card;
}

function notificationsCard() {
  const card = h("section", { class: "card", id: "notif-card", style: { marginTop: "14px" } });
  const list = h("div", {});
  const KINDS = [["webhook", "Webhook (signed JSON)"], ["syslog", "Syslog (CEF)"], ["email", "E-mail (SMTP)"]];
  async function load() {
    clear(list).append(loading());
    let d, lg;
    try { [d, lg] = await Promise.all([get("/notification-channels"), get("/notification-log", { limit: 8 })]); } catch (e) { clear(list).append(errorBox(e, load)); return; }
    clear(list).append(
      d.items.length ? dataTable({ caption: "Notification channels", columns: [
        { label: "Name", render: (c) => h("strong", {}, c.name) },
        { label: "Kind", render: (c) => c.kind },
        { label: "Target", render: (c) => mono(c.config.url || `${c.config.host}:${c.config.port}`) },
        { label: "Min risk", render: (c) => fmtNum(c.min_risk) },
        { label: "Last delivery", render: (c) => (c.last_delivery ? `${c.last_delivery.ok ? "ok" : "FAILED"} (${c.last_delivery.kind}) ${fmtTs(c.last_delivery.ts)}` : "none") },
        { label: "", render: (c) => h("div", { class: "row" },
          h("button", { class: "btn btn-sm", onclick: async () => { try { const r = await post(`/notification-channels/${c.id}/test`); toast(r.ok ? "Test message delivered" : `Test failed: ${r.detail}`, r.ok ? "success" : "error"); } catch (e) { toast(e.message, "error"); } load(); } }, "Send test"),
          h("button", { class: "btn btn-sm", onclick: async () => { try { await patch(`/notification-channels/${c.id}`, { enabled: !c.enabled }); } catch (e) { toast(e.message, "error"); } load(); } }, c.enabled ? "Disable" : "Enable"),
          h("button", { class: "btn btn-sm btn-danger", onclick: async () => { if (await confirmDialog("Delete channel?", `${c.name} and its delivery log will be deleted.`, "Delete", true)) { try { await del(`/notification-channels/${c.id}`); } catch (e) { toast(e.message, "error"); } load(); } } }, "Delete")) },
      ], rows: d.items }) : h("p", { class: "muted" }, "No channels yet. Nothing is sent anywhere until you add one."),
      h("h3", { style: { marginTop: "12px" } }, "Recent deliveries"),
      lg.items.length ? dataTable({ caption: "Recent deliveries", columns: [
        { label: "Time (UTC)", render: (x) => fmtTs(x.ts) }, { label: "Channel", render: (x) => x.channel }, { label: "Type", render: (x) => (x.incident_id ? `incident #${x.incident_id}` : x.kind) },
        { label: "Result", render: (x) => (x.ok ? "delivered" : `failed: ${x.detail}`) }], rows: lg.items }) : h("p", { class: "muted" }, "No deliveries yet."));
  }
  const kind = select(KINDS, "webhook", () => draw(), { id: "nc-kind", "aria-label": "Channel kind" });
  const name = h("input", { id: "nc-name", maxlength: 60, "aria-label": "Channel name" });
  const risk = h("input", { id: "nc-risk", type: "number", min: 0, max: 100, value: 70, "aria-label": "Minimum risk" });
  const fields = h("div", { class: "row" });
  const inputs = {};
  const F = { webhook: [["url", "URL (http/https)"], ["secret", "Signing secret (optional)", "password"]], syslog: [["host", "Host"], ["port", "Port", "number"], ["protocol", "Protocol (udp/tcp)"]],
    email: [["host", "SMTP host"], ["port", "Port", "number"], ["from", "From address"], ["to", "To (comma separated)"], ["username", "Username (optional)"], ["password", "Password (optional)", "password"]] };
  function draw() {
    clear(fields); for (const k of Object.keys(inputs)) delete inputs[k];
    for (const [k, label, type] of F[kind.value]) { inputs[k] = h("input", { id: `nc-${k}`, type: type || "text", autocomplete: "off", "aria-label": label }); if (k === "protocol") inputs[k].value = "udp"; if (k === "port") inputs[k].value = kind.value === "syslog" ? "514" : "25"; fields.append(field(label, inputs[k])); }
  }
  draw();
  const add = h("button", { class: "btn btn-primary", id: "nc-add", onclick: async () => {
    const cfg = {}; for (const [k, el] of Object.entries(inputs)) { cfg[k] = el.type === "number" ? Number(el.value) : el.value; }
    if (kind.value === "email") cfg.to = String(cfg.to || "").split(",").map((x) => x.trim()).filter(Boolean);
    add.disabled = true;
    try { await post("/notification-channels", { name: name.value.trim(), kind: kind.value, config: cfg, min_risk: Number(risk.value) }); toast("Channel added", "success"); name.value = ""; load(); }
    catch (e) { toast(e.message, "error"); } finally { add.disabled = false; }
  } }, "Add channel");
  card.append(h("h2", {}, "Notifications"), h("p", { class: "hint" }, "Send new incidents at or above a risk threshold to a webhook, syslog or e-mail. Each incident is sent once per channel, only while its status is still 'new'. Notifications never block or change anything. Secrets are stored in the database and are never shown again."), list,
    h("h3", { style: { marginTop: "14px" } }, "Add a channel"), h("div", { class: "row" }, field("Name", name), field("Kind", kind), field("Minimum risk (0-100)", risk)), fields, h("div", {}, add));
  load();
  return card;
}
