// Signed evidence packs: hand one finding to somebody who was not in the room.
import { CSRF, post } from "../api.js";
import { h, clear, loading, errorBox, fmtNum, field, kv } from "../ui.js";

export async function render(ctx) {
  const { root } = ctx;
  root.append(h("div", { class: "page-head" }, h("div", {}, h("h1", {}, "Evidence packs"),
    h("p", {}, "A pack carries the finding, the exact rule that produced it (with the SHA-256 of its source file), the supporting flow records, the capture hash and an HMAC-SHA256 signature over the whole manifest."))));
  root.append(buildCard(), verifyCard());
}

function buildCard() {
  const out = h("div", {});
  const fid = h("input", { placeholder: "finding id", type: "number", "aria-label": "Finding id" });
  const real = h("input", { type: "checkbox", "aria-label": "Include real addresses" });
  const build = async () => {
    clear(out).append(loading());
    // Addresses are pseudonyms unless the analyst asks for the real ones. A redacted pack carries no signature: the HMAC
    // covered the original content, so the server drops it rather than ship it over content it no longer describes.
    const q = real.checked ? "?redact=0" : "";
    try {
      const p = await fetch(`/api/v1/findings/${Number(fid.value)}/evidence-pack${q}`, { headers: CSRF }).then(async (r) => {
        if (!r.ok) throw new Error((await r.json()).error?.message || r.statusText);
        return r.json();
      });
      const sig = typeof p.signature === "string" ? p.signature : "";
      const rows = [
        h("p", { class: "muted" }, `Pack for finding #${p.finding.id}: ${p.finding.rule_id} ${p.finding.title}`),
        kv([["Rule source", `${p.rule.source_file} (sha256 ${String(p.rule.source_sha256).slice(0, 16)}…)`],
            ["Capture", `${p.capture.name || "—"} (sha256 ${String(p.capture.sha256 || "").slice(0, 16)}…)`],
            ["Flow references", fmtNum(p.flows.length)], ["Generated", p.generated_at],
            ["Signature", sig ? `${sig.slice(0, 32)}…` : "None: redacted packs are unsigned"]]),
        p.redaction && p.redaction.applied ? h("div", { class: "notice" }, h("p", {}, p.redaction.note)) : null,
        h("pre", { class: "code-block" }, JSON.stringify({ finding: p.finding, rule: { id: p.rule.rule_id, parameters: p.rule.parameters }, flows: p.flows.slice(0, 2) }, null, 2)),
        h("p", { class: "hint" }, p.flow_reference_note),
        h("p", {}, h("a", { class: "btn", href: `/api/v1/findings/${p.finding.id}/evidence-pack${q}` },
          real.checked ? "Download pack (.json)" : "Download pack (.json, redacted)")),
      ].filter(Boolean);  // Element.append() would render a null child as the text "null"
      clear(out).append(...rows);
    } catch (e) { clear(out).append(errorBox(e, build)); }
  };
  return h("section", { class: "card", style: { marginBottom: "14px" } },
    h("h2", {}, "Build a pack"),
    h("p", { class: "hint" }, "The signature is this install's key (a 0600 file in the data directory). It proves the pack was produced here and not edited since; it is not a public timestamp. Addresses are pseudonyms unless you ask for the real ones, and a redacted pack is unsigned."),
    h("div", { class: "row" }, field("Finding", fid), h("label", { class: "row" }, real, "Include real addresses"), h("button", { class: "btn btn-primary", onclick: build }, "Build pack")), out);
}

function verifyCard() {
  const out = h("div", {});
  const box = h("textarea", { class: "input", rows: "6", placeholder: "paste a pack (JSON) here", "aria-label": "Pack JSON" });
  const check = async () => {
    const text = box.value.trim();
    clear(out);
    if (!text) { out.append(h("p", { class: "bad-text" }, "Paste a pack first.")); return; }
    out.append(loading());
    try {
      // The pasted text goes to the server as text: parsing and re-serialising it here would turn 1.0 into 1 and break
      // the HMAC over the manifest, which reads as tampering when nothing was edited.
      const r = await post("/evidence/verify", { pack: text });
      if (r.valid) clear(out).append(h("p", { class: "ok-text" }, `Signature valid for finding #${r.finding_id}, generated ${r.generated_at}.`), h("p", { class: "hint" }, r.note));
      else if (r.reason === "signature_removed_by_redaction") clear(out).append(h("p", { class: "hint" }, r.explanation));
      else clear(out).append(h("p", { class: "bad-text" }, "Signature does not match this install's key."), h("p", { class: "hint" }, r.note || ""));
    } catch (e) { clear(out).append(h("p", { class: "bad-text" }, e.message)); }
  };
  return h("section", { class: "card" },
    h("h2", {}, "Verify a pack"),
    h("p", { class: "hint" }, "Recomputes the HMAC over the manifest. An edited pack fails; a pack signed by another install fails too, which is the point."),
    h("div", { class: "row" }, box, h("button", { class: "btn", onclick: check }, "Verify")), out);
}
