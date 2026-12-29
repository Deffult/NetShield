// Signed evidence packs: hand one finding to somebody who was not in the room.
import { get, post } from "../api.js";
import { h, clear, loading, errorBox, toast, fmtNum, fmtTs, dataTable, field, mono, kv } from "../ui.js";

export async function render(ctx) {
  const { root } = ctx;
  root.append(h("div", { class: "page-head" }, h("div", {}, h("h1", {}, "Evidence packs"),
    h("p", {}, "A pack carries the finding, the exact rule that produced it (with the SHA-256 of its source file), the supporting flow records, the capture hash and an HMAC-SHA256 signature over the whole manifest."))));
  root.append(buildCard(), verifyCard());
}

function buildCard() {
  const out = h("div", {});
  const fid = h("input", { placeholder: "finding id", type: "number", "aria-label": "Finding id" });
  const build = async () => {
    clear(out).append(loading());
    try {
      const p = await fetch(`/api/v1/findings/${Number(fid.value)}/evidence-pack`, { headers: { "X-NetShield-CSRF": "1" } }).then(async (r) => {
        if (!r.ok) throw new Error((await r.json()).error?.message || r.statusText);
        return r.json();
      });
      clear(out).append(
        h("p", { class: "muted" }, `Pack for finding #${p.finding.id}: ${p.finding.rule_id} ${p.finding.title}`),
        kv([["Rule source", `${p.rule.source_file} (sha256 ${String(p.rule.source_sha256).slice(0, 16)}…)`],
            ["Capture", `${p.capture.name || "—"} (sha256 ${String(p.capture.sha256 || "").slice(0, 16)}…)`],
            ["Flow references", fmtNum(p.flows.length)], ["Generated", p.generated_at], ["Signature", `${p.signature.slice(0, 32)}…`]]),
        h("pre", { class: "code-block" }, JSON.stringify({ finding: p.finding, rule: { id: p.rule.rule_id, parameters: p.rule.parameters }, flows: p.flows.slice(0, 2) }, null, 2)),
        h("p", { class: "hint" }, p.flow_reference_note),
        h("p", {}, h("a", { class: "btn", href: `/api/v1/findings/${p.finding.id}/evidence-pack` }, "Download pack (.json)")));
    } catch (e) { clear(out).append(errorBox(e, build)); }
  };
  return h("section", { class: "card", style: { marginBottom: "14px" } },
    h("h2", {}, "Build a pack"),
    h("p", { class: "hint" }, "The signature is this install's key (a 0600 file in the data directory). It proves the pack was produced here and not edited since; it is not a public timestamp."),
    h("div", { class: "row" }, field("Finding", fid), h("button", { class: "btn btn-primary", onclick: build }, "Build pack")), out);
}

function verifyCard() {
  const out = h("div", {});
  const box = h("textarea", { class: "input", rows: "6", placeholder: "paste a pack (JSON) here", "aria-label": "Pack JSON" });
  const check = async () => {
    clear(out).append(loading());
    try {
      const pack = JSON.parse(box.value);
      const r = await post("/evidence/verify", { pack });
      clear(out).append(h("p", { class: r.valid ? "ok-text" : "bad-text" }, r.valid ? `Signature valid for finding #${r.finding_id}, generated ${r.generated_at}.` : "Signature does not match this install's key."),
        h("p", { class: "hint" }, r.note));
    } catch (e) { clear(out).append(h("p", { class: "bad-text" }, e.message)); }
  };
  return h("section", { class: "card" },
    h("h2", {}, "Verify a pack"),
    h("p", { class: "hint" }, "Recomputes the HMAC over the manifest. An edited pack fails; a pack signed by another install fails too, which is the point."),
    h("div", { class: "row" }, box, h("button", { class: "btn", onclick: check }, "Verify")), out);
}
