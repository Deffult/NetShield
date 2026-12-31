// Force-directed network topology on plain SVG (no libraries). Deterministic initial layout, pan/zoom, selection.
import { h } from "./ui.js";

function hash(s) {
  let x = 2166136261;
  for (let i = 0; i < s.length; i++) { x ^= s.charCodeAt(i); x = Math.imul(x, 16777619); }
  return (x >>> 0) / 4294967295;
}

export function layout(nodes, edges, W = 1000, H = 700) {
  const n = nodes.length;
  const idx = new Map(nodes.map((nd, i) => [nd.id, i]));
  const pos = nodes.map((nd) => {
    const a = hash(nd.id) * Math.PI * 2, rad = (nd.kind === "internal" ? 0.28 : 0.42) * Math.min(W, H) * (0.6 + 0.4 * hash(nd.id + "r"));
    return { x: W / 2 + rad * Math.cos(a), y: H / 2 + rad * Math.sin(a), dx: 0, dy: 0 };
  });
  const es = edges.filter((e) => idx.has(e.source) && idx.has(e.target)).map((e) => [idx.get(e.source), idx.get(e.target), e]);
  const k = 1.7 * Math.sqrt((W * H) / Math.max(n, 1));
  let temp = W / 8;
  const iters = n > 250 ? 120 : 250;
  for (let it = 0; it < iters; it++) {
    for (const p of pos) { p.dx = 0; p.dy = 0; }
    for (let i = 0; i < n; i++) for (let j = i + 1; j < n; j++) {
      let dx = pos[i].x - pos[j].x, dy = pos[i].y - pos[j].y;
      let d2 = dx * dx + dy * dy;
      if (d2 < 0.01) { dx = hash(nodes[i].id + j) - 0.5; dy = hash(nodes[j].id + i) - 0.5; d2 = dx * dx + dy * dy + 0.01; }
      const d = Math.sqrt(d2), f = (k * k) / d;
      pos[i].dx += (dx / d) * f; pos[i].dy += (dy / d) * f; pos[j].dx -= (dx / d) * f; pos[j].dy -= (dy / d) * f;
    }
    for (const [a, b] of es) {
      const dx = pos[a].x - pos[b].x, dy = pos[a].y - pos[b].y, d = Math.sqrt(dx * dx + dy * dy) || 0.01, f = (d * d) / k;
      pos[a].dx -= (dx / d) * f; pos[a].dy -= (dy / d) * f; pos[b].dx += (dx / d) * f; pos[b].dy += (dy / d) * f;
    }
    for (const p of pos) {  // gravity keeps disconnected components in view
      p.dx += (W / 2 - p.x) * 0.008; p.dy += (H / 2 - p.y) * 0.008;
      const d = Math.sqrt(p.dx * p.dx + p.dy * p.dy) || 0.01, s = Math.min(d, temp) / d;
      p.x = Math.min(W - 20, Math.max(20, p.x + p.dx * s)); p.y = Math.min(H - 20, Math.max(20, p.y + p.dy * s));
    }
    temp *= 0.97;
  }
  return new Map(nodes.map((nd, i) => [nd.id, { x: pos[i].x, y: pos[i].y }]));
}

// opts: {onSelect(node|null), selectedId}
export function renderTopology(nodes, edges, opts = {}) {
  const W = 1000, H = 700;
  const pos = layout(nodes, edges, W, H);
  const svg = h("svg", { viewBox: `0 0 ${W} ${H}`, class: "topo", role: "img", "aria-label": `Network map with ${nodes.length} devices and ${edges.length} connections` });
  const root = h("g", {});
  svg.append(root);
  const maxFlows = Math.max(1, ...edges.map((e) => e.flows));
  const edgeEls = new Map();
  for (const e of edges) {
    const a = pos.get(e.source), b = pos.get(e.target);
    if (!a || !b) continue;
    const bad = e.failed / Math.max(e.flows, 1) >= 0.5;
    const line = h("line", { x1: a.x, y1: a.y, x2: b.x, y2: b.y, class: `edge${bad ? " edge-failed" : ""}`, "stroke-width": (0.6 + 3.2 * Math.log1p(e.flows) / Math.log1p(maxFlows)).toFixed(2) },
      h("title", {}, `${e.source} → ${e.target}: ${e.flows} flows, ${e.failed} failed, ${e.protocols.join("/")}`));
    edgeEls.set(e, line);
    root.append(line);
  }
  const nodeEls = new Map();
  const r = (nd) => 5 + Math.min(9, Math.log10(1 + nd.bytes_out + nd.bytes_in) * 1.1);
  for (const nd of nodes) {
    const p = pos.get(nd.id);
    const cls = `node kind-${nd.kind}${nd.suspicious ? " suspicious" : ""}${nd.targeted ? " targeted" : ""}`;
    const g = h("g", { class: cls, transform: `translate(${p.x.toFixed(1)},${p.y.toFixed(1)})`, tabindex: 0, role: "button",
      "aria-label": `${nd.id}, ${nd.kind}${nd.suspicious ? ", suspicious" : ""}${nd.targeted ? ", targeted" : ""}` });
    const rad = r(nd);
    g.append(nd.kind === "internal" ? h("circle", { r: rad }) : h("rect", { x: -rad, y: -rad, width: rad * 2, height: rad * 2, rx: 2 }));
    if (nd.suspicious) g.append(h("text", { class: "mark", y: 4, "text-anchor": "middle" }, "!"));
    const showLabel = nd.kind === "internal" || nd.suspicious || nd.targeted;
    g.append(h("text", { class: `lbl${showLabel ? "" : " lbl-ext"}`, y: -rad - 4, "text-anchor": "middle" }, nd.id));
    g.append(h("title", {}, `${nd.id} (${nd.kind}${nd.role ? ", " + nd.role : ""})`));
    const select = () => opts.onSelect && opts.onSelect(nd);
    g.addEventListener("click", (e) => { e.stopPropagation(); select(); });
    g.addEventListener("keydown", (e) => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); select(); } });
    nodeEls.set(nd.id, g);
    root.append(g);
  }
  // pan / zoom
  let tx = 0, ty = 0, sc = 1, drag = null;
  const apply = () => root.setAttribute("transform", `translate(${tx},${ty}) scale(${sc})`);
  const toSvg = (e) => { const b = svg.getBoundingClientRect(); return [((e.clientX - b.left) / b.width) * W, ((e.clientY - b.top) / b.height) * H]; };
  svg.addEventListener("wheel", (e) => {
    e.preventDefault();
    const [mx, my] = toSvg(e), f = e.deltaY < 0 ? 1.15 : 1 / 1.15, ns = Math.min(6, Math.max(0.4, sc * f));
    tx = mx - ((mx - tx) / sc) * ns; ty = my - ((my - ty) / sc) * ns; sc = ns; apply();
  }, { passive: false });
  // Capture is taken only once a drag really starts: capturing on pointerdown retargets the pointerup (and the click
  // derived from it) to the svg, so a click on a node never reached the node's own handler.
  svg.addEventListener("pointerdown", (e) => { drag = { x: e.clientX, y: e.clientY, tx, ty, moved: false }; });
  svg.addEventListener("pointermove", (e) => {
    if (!drag) return;
    const b = svg.getBoundingClientRect();
    const dx = ((e.clientX - drag.x) / b.width) * W, dy = ((e.clientY - drag.y) / b.height) * H;
    if (!drag.moved && Math.abs(dx) + Math.abs(dy) > 3) {
      drag.moved = true;
      try { svg.setPointerCapture(e.pointerId); } catch (err) { /* the pointer may already be gone */ }
    }
    if (!drag.moved) return;
    tx = drag.tx + dx; ty = drag.ty + dy; apply();
  });
  // A release over a node is that node's click, handled by its own listener; only empty canvas clears the selection.
  svg.addEventListener("pointerup", (e) => {
    const moved = drag && drag.moved;
    drag = null;
    if (moved || !opts.onSelect || (e.target.closest && e.target.closest(".node"))) return;
    opts.onSelect(null);
  });
  svg.addEventListener("keydown", (e) => {
    if (e.target !== svg) return;
    if (e.key === "+" || e.key === "=") { sc = Math.min(6, sc * 1.15); apply(); }
    if (e.key === "-") { sc = Math.max(0.4, sc / 1.15); apply(); }
  });
  const api = {
    svg,
    reset() { tx = ty = 0; sc = 1; apply(); },
    zoom(f) { sc = Math.min(6, Math.max(0.4, sc * f)); apply(); },
    highlight(id) {
      const nb = new Set([id]);
      for (const e of edges) { if (e.source === id) nb.add(e.target); if (e.target === id) nb.add(e.source); }
      for (const [nid, g] of nodeEls) { g.classList.toggle("selected", nid === id); g.classList.toggle("dim", id !== null && !nb.has(nid)); }
      for (const [e, l] of edgeEls) l.classList.toggle("dim", id !== null && e.source !== id && e.target !== id);
    },
  };
  return api;
}
