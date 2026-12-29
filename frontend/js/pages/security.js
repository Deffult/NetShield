// Security model: the page a customer's security team reads. Everything here comes from the server, which reports
// what this build actually does, including what it does not do.
import { get } from "../api.js";
import { h, clear, loading, errorBox, kv, mono } from "../ui.js";

export async function render(ctx) {
  const { root } = ctx;
  root.append(h("div", { class: "page-head" }, h("div", {}, h("h1", {}, "Security model"),
    h("p", {}, "What this build protects, what it does not, and where the boundaries are. Written to be true of the code that is running, not of a roadmap."))));
  const out = h("div", {});
  root.append(out);
  clear(out).append(loading());
  try {
    const d = await get("/security/model");
    clear(out).append(
      h("section", { class: "card", style: { marginBottom: "14px" } },
        h("h2", {}, "Trust boundaries"),
        h("div", { class: "table-wrap" }, h("table", { class: "table" },
          h("thead", {}, h("tr", {}, h("th", { scope: "col" }, "Boundary"), h("th", { scope: "col" }, "What crosses it"))),
          h("tbody", {}, d.boundaries.map((b) => h("tr", {}, h("td", {}, b.name), h("td", { class: "wrap" }, b.detail))))))),
      h("section", { class: "card", style: { marginBottom: "14px" } },
        h("h2", {}, "What is protected"),
        h("ul", {}, d.protected.map((t) => h("li", {}, t)))),
      h("section", { class: "card", style: { marginBottom: "14px" } },
        h("h2", {}, "What is not protected"),
        h("p", { class: "hint" }, "Listed because a security team needs it, not hidden because it is inconvenient."),
        h("ul", {}, d.not_protected.map((t) => h("li", {}, t)))),
      h("section", { class: "card", style: { marginBottom: "14px" } },
        h("h2", {}, "Who may change a security-relevant decision"),
        h("p", { class: "hint" }, "Every decision the product lets someone make that affects security, who may make it, and whether the change is recorded in the audit log."),
        h("div", { class: "table-wrap" }, h("table", { class: "table" },
          h("thead", {}, h("tr", {},
            h("th", { scope: "col" }, "Decision"),
            h("th", { scope: "col" }, "Who may change it"),
            h("th", { scope: "col" }, "Audited"),
            h("th", { scope: "col" }, "Where"))),
          h("tbody", {}, d.decisions.map((x) => h("tr", {},
            h("td", { class: "wrap" }, x.decision, x.note ? h("div", { class: "hint" }, x.note) : null),
            h("td", {}, x.who),
            h("td", {}, x.audited ? "yes" : "no"),
            h("td", { class: "wrap" }, mono(x.where)))))))),
      h("section", { class: "card", style: { marginBottom: "14px" } },
        h("h2", {}, "Key material"),
        kv([["Secrets key", mono(d.key_management.secrets_key_source)], ["Rotate", d.key_management.rotate]]),
        h("p", { class: "hint" }, d.key_management.note)),
      h("section", { class: "card" },
        h("h2", {}, "Roles and data handling"),
        kv([...Object.entries(d.roles), ["Data directory", mono(d.data_handling.data_directory)], ["Retention", d.data_handling.retention], ["Audit log", d.data_handling.audit], ["Reporting", d.reporting]])));
  } catch (e) { clear(out).append(errorBox(e)); }
}
