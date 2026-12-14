// Dependency-free SVG charts. Every chart has an accessible name and a text alternative; legends carry values,
// so meaning never depends on colour alone.
import { h, fmtNum, fmtBytes, fmtTs } from "./ui.js";

const NS = "http://www.w3.org/2000/svg";
export const PALETTE = ["#4f9dff", "#a78bfa", "#34d399", "#f5c542", "#fb7185", "#22d3ee", "#fb923c", "#94a3b8"];

function niceMax(v) {
  if (v <= 0) return 1;
  const p = 10 ** Math.floor(Math.log10(v));
  const f = v / p;
  return (f <= 1 ? 1 : f <= 2 ? 2 : f <= 5 ? 5 : 10) * p;
}

// points: [{ts, packets, bytes}], metric: "packets" | "bytes"
export function lineChart(points, metric = "packets", label = "Traffic over time") {
  const W = 760, H = 240, m = { l: 56, r: 12, t: 12, b: 28 };
  const wrap = h("div", { class: "chart" });
  if (!points.length) return h("div", { class: "muted" }, "No traffic data.");
  const xs = points.map((p) => p.ts), ys = points.map((p) => p[metric]);
  const x0 = Math.min(...xs), x1 = Math.max(...xs) || x0 + 1, ymax = niceMax(Math.max(...ys));
  const sx = (x) => m.l + ((x - x0) / Math.max(x1 - x0, 1)) * (W - m.l - m.r);
  const sy = (y) => H - m.b - (y / ymax) * (H - m.t - m.b);
  const fmtY = metric === "bytes" ? fmtBytes : fmtNum;
  const svg = h("svg", { viewBox: `0 0 ${W} ${H}`, class: "svg-chart", role: "img", "aria-label": `${label}: ${metric} per bucket, ${points.length} points, peak ${fmtY(Math.max(...ys))}` });
  for (let i = 0; i <= 4; i++) {
    const v = (ymax / 4) * i, y = sy(v);
    svg.append(h("line", { x1: m.l, x2: W - m.r, y1: y, y2: y, class: "grid" }), h("text", { x: m.l - 6, y: y + 4, class: "axis", "text-anchor": "end" }, fmtY(v)));
  }
  for (let i = 0; i <= 4; i++) {
    const t = x0 + ((x1 - x0) / 4) * i;
    svg.append(h("text", { x: sx(t), y: H - 8, class: "axis", "text-anchor": i === 0 ? "start" : i === 4 ? "end" : "middle" }, fmtTs(t).slice(11)));
  }
  const d = points.map((p, i) => `${i ? "L" : "M"}${sx(p.ts).toFixed(1)},${sy(p[metric]).toFixed(1)}`).join("");
  svg.append(h("path", { d: `${d}L${sx(points[points.length - 1].ts)},${sy(0)}L${sx(points[0].ts)},${sy(0)}Z`, class: "area" }), h("path", { d, class: "line" }));
  const cross = h("line", { y1: m.t, y2: H - m.b, class: "cross", visibility: "hidden" });
  const dot = h("circle", { r: 4, class: "dot", visibility: "hidden" });
  svg.append(cross, dot);
  const tip = h("div", { class: "tooltip", hidden: true });
  svg.addEventListener("mousemove", (e) => {
    const r = svg.getBoundingClientRect();
    const vx = ((e.clientX - r.left) / r.width) * W;
    let best = points[0];
    for (const p of points) if (Math.abs(sx(p.ts) - vx) < Math.abs(sx(best.ts) - vx)) best = p;
    cross.setAttribute("x1", sx(best.ts)); cross.setAttribute("x2", sx(best.ts)); cross.setAttribute("visibility", "visible");
    dot.setAttribute("cx", sx(best.ts)); dot.setAttribute("cy", sy(best[metric])); dot.setAttribute("visibility", "visible");
    tip.hidden = false;
    tip.textContent = `${fmtTs(best.ts)} UTC · ${fmtNum(best.packets)} pkts · ${fmtBytes(best.bytes)}`;
  });
  svg.addEventListener("mouseleave", () => { cross.setAttribute("visibility", "hidden"); dot.setAttribute("visibility", "hidden"); tip.hidden = true; });
  wrap.append(svg, tip);
  return wrap;
}

// slices: [{label, value}] -> donut + legend with value and share
export function donut(slices, label = "Distribution", fmt = fmtNum) {
  const total = slices.reduce((a, s) => a + s.value, 0);
  if (!total) return h("div", { class: "muted" }, "No data.");
  const R = 60, r = 38, C = 70;
  const svg = h("svg", { viewBox: "0 0 140 140", class: "svg-donut", role: "img", "aria-label": `${label}: ${slices.map((s) => `${s.label} ${((s.value / total) * 100).toFixed(1)}%`).join(", ")}` });
  let a0 = -Math.PI / 2;
  slices.forEach((s, i) => {
    const frac = s.value / total;
    const a1 = a0 + Math.min(frac, 0.99999) * 2 * Math.PI;
    const big = a1 - a0 > Math.PI ? 1 : 0;
    const p = (rad, a) => `${(C + rad * Math.cos(a)).toFixed(2)},${(C + rad * Math.sin(a)).toFixed(2)}`;
    svg.append(h("path", { d: `M${p(R, a0)}A${R},${R} 0 ${big} 1 ${p(R, a1)}L${p(r, a1)}A${r},${r} 0 ${big} 0 ${p(r, a0)}Z`, fill: PALETTE[i % PALETTE.length] }, h("title", {}, `${s.label}: ${fmt(s.value)} (${(frac * 100).toFixed(1)}%)`)));
    a0 = a1;
  });
  const legend = h("ul", { class: "legend" }, slices.map((s, i) => h("li", {}, h("span", { class: "swatch", style: { background: PALETTE[i % PALETTE.length] } }), h("span", { class: "legend-label" }, s.label), h("span", { class: "legend-val" }, `${fmt(s.value)} · ${((s.value / total) * 100).toFixed(1)}%`))));
  return h("div", { class: "donut-wrap" }, svg, legend);
}

// rows: [{label, value, cls?}] -> horizontal bars (div based, value printed on each row)
export function bars(rows, label = "Counts") {
  if (!rows.length) return h("div", { class: "muted" }, "No data.");
  const max = Math.max(...rows.map((r) => r.value), 1);
  return h("div", { class: "bars", role: "list", "aria-label": label }, rows.map((r) => h("div", { class: "bar-row", role: "listitem" },
    h("span", { class: "bar-label" }, r.label), h("span", { class: "bar-track" }, h("span", { class: `bar-fill ${r.cls || ""}`, style: { width: `${(r.value / max) * 100}%` } })), h("span", { class: "bar-val" }, fmtNum(r.value)))));
}
