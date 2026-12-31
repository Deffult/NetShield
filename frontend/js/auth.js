// Session state, sign-in screen, forced password change and role helpers.
import { get, post, ApiError } from "./api.js";
import { h, clear, field, toast } from "./ui.js";

const RANK = { viewer: 0, analyst: 1, admin: 2 };
export const session = { username: "local", role: "admin", authEnabled: false, mustChange: false };
export const can = (role) => RANK[session.role] >= RANK[role];

// Returns true when a usable session exists; false when the sign-in screen must be shown.
export async function loadSession() {
  try {
    const me = await get("/auth/me");
    Object.assign(session, { username: me.username, role: me.role, authEnabled: !!me.auth_enabled, mustChange: !!me.must_change });
    return true;
  } catch (e) {
    if (e instanceof ApiError && e.status === 401) return false;
    throw e;
  }
}

function passwordForm({ title, intro, submitLabel, current, onDone }) {
  const cur = h("input", { type: "password", autocomplete: "current-password", id: "pw-current", required: true });
  const pw1 = h("input", { type: "password", autocomplete: "new-password", id: "pw-new", required: true, minlength: 10 });
  const pw2 = h("input", { type: "password", autocomplete: "new-password", id: "pw-new2", required: true });
  const err = h("p", { class: "form-error", role: "alert" });
  const btn = h("button", { class: "btn btn-primary", type: "submit" }, submitLabel);
  const form = h("form", { class: "auth-form", onsubmit: async (e) => {
    e.preventDefault();
    err.textContent = "";
    if (pw1.value !== pw2.value) { err.textContent = "The two new passwords do not match."; return; }
    btn.disabled = true;
    try {
      await post("/auth/change-password", { current_password: cur.value, new_password: pw1.value });
      session.mustChange = false;
      onDone();
    } catch (ex) { err.textContent = ex.message; btn.disabled = false; }
  } },
    h("h2", {}, title), intro ? h("p", { class: "hint" }, intro) : null,
    current === false ? null : field("Current password", cur),
    field("New password", pw1, "At least 10 characters; not your username; not trivially simple."), field("Repeat new password", pw2), err, h("div", { class: "row end" }, btn));
  return form;
}

export function changePasswordCard(onDone) {
  return passwordForm({ title: "Change my password", submitLabel: "Change password", onDone: () => { toast("Password changed. Other sessions were signed out.", "success"); if (onDone) onDone(); } });
}

// Full-page overlay; resolves once the user is signed in (and has set a real password if the account demands it).
export function showLogin(message) {
  return new Promise((resolve) => {
    document.querySelectorAll(".auth-wrap").forEach((n) => n.remove());
    const user = h("input", { type: "text", id: "login-user", autocomplete: "username", required: true, autofocus: true });
    const pass = h("input", { type: "password", id: "login-pass", autocomplete: "current-password", required: true });
    const otp = h("input", { type: "text", id: "login-otp", autocomplete: "one-time-code", inputmode: "numeric", maxlength: "20" });
    const otpField = field("Verification code", otp, "From your authenticator app, or a recovery code.");
    otpField.hidden = true;
    const err = h("p", { class: "form-error", role: "alert" }, message || "");
    const btn = h("button", { class: "btn btn-primary", type: "submit" }, "Sign in");
    const wrap = h("div", { class: "auth-wrap" });
    const finish = () => { wrap.remove(); resolve(); };
    const form = h("form", { class: "auth-form card", onsubmit: async (e) => {
      e.preventDefault();
      err.textContent = "";
      btn.disabled = true;
      try {
        const r = await post("/auth/login", { username: user.value.trim(), password: pass.value, otp: otp.value.trim() });
        Object.assign(session, { username: r.username, role: r.role, authEnabled: true, mustChange: !!r.must_change });
        if (r.must_change) {
          clear(wrap).append(h("div", { class: "card auth-form-wrap" }, passwordForm({ title: "Set a new password", intro: "This account must choose its own password before it can be used.", submitLabel: "Set password", onDone: finish })));
        } else finish();
      } catch (ex) {
        if (ex.code === "mfa_required") { otpField.hidden = false; otp.focus(); err.textContent = "Enter the verification code from your authenticator app."; btn.disabled = false; return; }
        err.textContent = ex.status === 429 ? `${ex.message}` : ex.message;
        if (otpField.hidden) pass.value = "";
        otp.value = "";
        btn.disabled = false;
      }
    } },
      h("div", { class: "brand" }, h("svg", { viewBox: "0 0 32 32", width: 28, height: 28, "aria-hidden": "true" }, h("path", { d: "M16 2 4 7v9c0 7 5 12 12 14 7-2 12-7 12-14V7z", fill: "currentColor" })), h("span", {}, "NetShield")),
      h("h1", {}, "Sign in"), h("p", { class: "hint" }, "Network threat detection & investigation. Sessions end after inactivity limits set by the administrator."),
      field("Username", user), field("Password", pass), otpField, err, h("div", { class: "row end" }, btn));
    wrap.append(form);
    document.body.append(wrap);
    user.focus();
  });
}

// Used when the server says the account must change its password mid-session. One overlay serves every caller: a
// second request joins the first promise instead of returning an unresolved one (which left its caller waiting for ever).
let passwordChange = null;
export function forcePasswordChange() {
  if (passwordChange) return passwordChange;
  passwordChange = new Promise((resolve) => {
    const wrap = h("div", { class: "auth-wrap" });
    const done = () => { wrap.remove(); resolve(); };
    wrap.append(h("div", { class: "card auth-form-wrap" }, passwordForm({ title: "Set a new password", intro: "This account must choose its own password before it can be used.", submitLabel: "Set password", onDone: done })));
    document.body.append(wrap);
  }).finally(() => { passwordChange = null; });
  return passwordChange;
}

export async function signOut() {
  try { await post("/auth/logout"); } catch (e) { /* the session may already be gone; either way we return to the sign-in screen */ }
}

export const readOnlyNote = (text) => h("p", { class: "readonly-note" }, text);

// Two-step verification (TOTP). Enrolment shows the secret as text and as an otpauth:// URI; no QR image is drawn (no library, nothing leaves the page).
export function mfaCard() {
  const card = h("section", { class: "card", id: "mfa-card", style: { marginTop: "14px", maxWidth: "460px" } });
  async function load() {
    clear(card).append(h("h2", {}, "Two-step verification"));
    let st;
    try { st = await get("/auth/mfa"); } catch (e) { card.append(h("p", { class: "form-error" }, e.message)); return; }
    if (st.enabled) return enabledView(st);
    card.append(h("p", { class: "hint" }, "Add a time-based code (TOTP) from an authenticator app as a second step at sign-in."), h("button", { class: "btn", id: "mfa-start", onclick: start }, "Set up two-step verification"));
  }
  async function start() {
    const s = await post("/auth/mfa/setup", {});
    const code = h("input", { type: "text", id: "mfa-code", inputmode: "numeric", maxlength: "10", autocomplete: "off" });
    const err = h("p", { class: "form-error", role: "alert" });
    clear(card).append(h("h2", {}, "Set up two-step verification"),
      h("p", {}, "In your authenticator app choose 'enter a setup key' and type this key (time-based, 6 digits, 30 s):"),
      h("p", {}, h("code", { id: "mfa-secret" }, s.secret)),
      h("p", { class: "hint" }, "Or open this link on the device that has the app: ", h("a", { href: s.otpauth_uri }, "otpauth link")),
      field("Code from the app", code), err,
      h("div", { class: "row end" }, h("button", { class: "btn", onclick: load }, "Cancel"), h("button", { class: "btn btn-primary", id: "mfa-confirm", onclick: async () => {
        err.textContent = "";
        try { const r = await post("/auth/mfa/enable", { code: code.value.trim() }); showCodes(r.recovery_codes); } catch (e) { err.textContent = e.message; }
      } }, "Turn on")));
  }
  function showCodes(codes) {
    clear(card).append(h("h2", {}, "Two-step verification is on"),
      h("p", {}, "Save these recovery codes now. Each works once if you lose the device. They are not shown again."),
      h("pre", { id: "mfa-codes" }, codes.join("\n")), h("div", { class: "row end" }, h("button", { class: "btn", id: "mfa-done", onclick: load }, "I saved them")));
  }
  function enabledView(st) {
    const pw = h("input", { type: "password", id: "mfa-off-pw", autocomplete: "current-password" });
    const code = h("input", { type: "text", id: "mfa-off-code", autocomplete: "off" });
    const err = h("p", { class: "form-error", role: "alert" });
    card.append(h("p", {}, h("span", { class: "badge st-resolved" }, "on"), ` ${st.recovery_codes_left} recovery code(s) left.`),
      h("p", { class: "hint" }, "To turn it off, confirm your password and a current code."), field("Password", pw), field("Code or recovery code", code), err,
      h("div", { class: "row end" }, h("button", { class: "btn btn-danger", id: "mfa-off", onclick: async () => {
        err.textContent = "";
        try { await post("/auth/mfa/disable", { password: pw.value, code: code.value.trim() }); toast("Two-step verification turned off", "success"); load(); } catch (e) { err.textContent = e.message; }
      } }, "Turn off")));
  }
  load();
  return card;
}
