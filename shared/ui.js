// shared/ui.js — DOM helpers, icons and SVG widgets used by every page.
import { escapeHtml, formatBytes } from "../src/engine/utils.js";
const esc = escapeHtml;
const fmtBytes = formatBytes;
export { esc, fmtBytes };

export const $ = (s, r = document) => r.querySelector(s);
export const $$ = (s, r = document) => [...r.querySelectorAll(s)];

const ICONS = {
  shield: '<path d="M20 13c0 5-3.5 7.5-7.66 8.95a1 1 0 0 1-.67-.01C7.5 20.5 4 18 4 13V6a1 1 0 0 1 1-1c2 0 4.5-1.2 6.24-2.72a1.17 1.17 0 0 1 1.52 0C14.51 3.81 17 5 19 5a1 1 0 0 1 1 1z"/>',
  sliders: '<path d="M4 21v-7M4 10V3M12 21v-9M12 8V3M20 21v-5M20 12V3M2 14h4M10 8h4M18 16h4"/>',
  grid: '<rect width="7" height="9" x="3" y="3" rx="1"/><rect width="7" height="5" x="14" y="3" rx="1"/><rect width="7" height="9" x="14" y="12" rx="1"/><rect width="7" height="5" x="3" y="16" rx="1"/>',
  activity: '<path d="M22 12h-4l-3 9L9 3l-3 9H2"/>',
  scan: '<path d="M14 2H6a2 2 0 0 0-2 2v16a2 2 0 0 0 2 2h12a2 2 0 0 0 2-2V8z"/><path d="M14 2v6h6"/><circle cx="11.5" cy="14.5" r="2.5"/><path d="m13.3 16.3 2.2 2.2"/>',
  link: '<path d="M10 13a5 5 0 0 0 7.54.54l3-3a5 5 0 0 0-7.07-7.07l-1.72 1.71"/><path d="M14 11a5 5 0 0 0-7.54-.54l-3 3a5 5 0 0 0 7.07 7.07l1.71-1.71"/>',
  flask: '<path d="M10 2v7.31M14 9.3V1.99M8.5 2h7"/><path d="M14 9.3a6.5 6.5 0 1 1-4 0"/><path d="M5.52 16h12.96"/>',
  check: '<path d="M20 6 9 17l-5-5"/>',
  x: '<path d="M18 6 6 18M6 6l12 12"/>',
  alert: '<path d="m21.73 18-8-14a2 2 0 0 0-3.48 0l-8 14A2 2 0 0 0 4 21h16a2 2 0 0 0 1.73-3"/><path d="M12 9v4M12 17h.01"/>',
  copy: '<rect width="14" height="14" x="8" y="8" rx="2"/><path d="M4 16c-1.1 0-2-.9-2-2V4c0-1.1.9-2 2-2h10c1.1 0 2 .9 2 2"/>',
  external: '<path d="M15 3h6v6M10 14 21 3"/><path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"/>',
  download: '<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4M7 10l5 5 5-5M12 15V3"/>',
  trash: '<path d="M3 6h18M19 6v14c0 1-1 2-2 2H7c-1 0-2-1-2-2V6M8 6V4c0-1 1-2 2-2h4c1 0 2 1 2 2v2"/>',
  moon: '<path d="M12 3a6 6 0 0 0 9 9 9 9 0 1 1-9-9Z"/>',
  sun: '<circle cx="12" cy="12" r="4"/><path d="M12 2v2M12 20v2M4.93 4.93l1.41 1.41M17.66 17.66l1.41 1.41M2 12h2M20 12h2M6.34 17.66l-1.41 1.41M19.07 4.93l-1.41 1.41"/>',
  printer: '<path d="M6 9V2h12v7"/><path d="M6 18H4a2 2 0 0 1-2-2v-5a2 2 0 0 1 2-2h16a2 2 0 0 1 2 2v5a2 2 0 0 1-2 2h-2"/><rect width="12" height="8" x="6" y="14"/>',
  ban: '<circle cx="12" cy="12" r="10"/><path d="m4.9 4.9 14.2 14.2"/>',
  play: '<polygon points="6 3 20 12 6 21 6 3"/>',
  search: '<circle cx="11" cy="11" r="8"/><path d="m21 21-4.3-4.3"/>',
  upload: '<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4M17 8l-5-5-5 5M12 3v12"/>',
  lock: '<rect width="18" height="11" x="3" y="11" rx="2"/><path d="M7 11V7a5 5 0 0 1 10 0v4"/>',
  back: '<path d="m15 18-6-6 6-6"/>'
};
export function icon(name, size = 16) {
  return `<svg class="ico" width="${size}" height="${size}" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true">${ICONS[name] || ""}</svg>`;
}
export function hydrateIcons(root = document) {
  $$("[data-icon]", root).forEach(el => { el.innerHTML = icon(el.dataset.icon, +el.dataset.size || 16) + (el.dataset.label ? `<span>${esc(el.dataset.label)}</span>` : ""); });
}

export const LOGO_SVG = `<svg viewBox="0 0 32 32" width="30" height="30" aria-hidden="true"><defs><linearGradient id="lg" x1="0" y1="0" x2="1" y2="1"><stop offset="0" stop-color="#7C9CFF"/><stop offset="1" stop-color="#5EEAD4"/></linearGradient></defs><path d="M16 2.5 4.5 6.8v8.6c0 7 4.8 11.7 11.5 14.1 6.7-2.4 11.5-7.1 11.5-14.1V6.8z" fill="url(#lg)"/><path d="M16 8.5v15M10.5 12.5 16 16l5.5-3.5" stroke="#0B1020" stroke-width="2.2" fill="none" stroke-linecap="round" stroke-linejoin="round"/></svg>`;

/* ---------- theme ---------- */
export function applyTheme(theme = "auto") {
  const dark = theme === "auto" ? matchMedia("(prefers-color-scheme: dark)").matches : theme === "dark";
  document.documentElement.dataset.theme = dark ? "dark" : "light";
}

/* ---------- formatting ---------- */
export function timeAgo(iso) {
  const s = Math.max(0, (Date.now() - new Date(iso).getTime()) / 1000);
  if (s < 60) return "just now";
  if (s < 3600) return `${Math.floor(s / 60)} min ago`;
  if (s < 86400) return `${Math.floor(s / 3600)} h ago`;
  return `${Math.floor(s / 86400)} d ago`;
}
export const riskVar = (score) => (score >= 65 ? "var(--danger)" : score >= 30 ? "var(--warn)" : "var(--safe)");
export const verdictLabel = { SAFE: "Safe", SUSPICIOUS: "Suspicious", MALICIOUS: "Malicious" };
export function badge(verdict) {
  return `<span class="badge ${verdict}">${verdictLabel[verdict] || verdict}</span>`;
}
export function toast(msg, ms = 2200) {
  let el = $("#toast");
  if (!el) { el = document.createElement("div"); el.id = "toast"; el.setAttribute("role", "status"); document.body.appendChild(el); }
  el.textContent = msg; el.classList.add("show");
  clearTimeout(el._t); el._t = setTimeout(() => el.classList.remove("show"), ms);
}
export async function copyText(text, label = "Copied") {
  try { await navigator.clipboard.writeText(text); toast(label); } catch { toast("Copy failed"); }
}

/* ---------- SVG widgets ---------- */
const polar = (v, r, cx = 100, cy = 100) => { const t = Math.PI - (v / 100) * Math.PI; return [cx + r * Math.cos(t), cy - r * Math.sin(t)]; };

/** Semicircular risk gauge with the Suspicious (30) and Malicious (65) thresholds ticked. */
export function gaugeSVG(score, { label = "risk", small = false } = {}) {
  const color = riskVar(score);
  const ticks = [30, 65].map(v => { const [x1, y1] = polar(v, 58), [x2, y2] = polar(v, 80); return `<line x1="${x1.toFixed(1)}" y1="${y1.toFixed(1)}" x2="${x2.toFixed(1)}" y2="${y2.toFixed(1)}" class="g-tick"/>`; }).join("");
  return `<svg class="gauge${small ? " small" : ""}" viewBox="0 0 200 118" role="img" aria-label="${esc(label)} ${score} out of 100">
    <path d="M 30 100 A 70 70 0 0 1 170 100" class="g-track" pathLength="100"/>
    ${score > 0 ? `<path d="M 30 100 A 70 70 0 0 1 170 100" class="g-value" pathLength="100" style="stroke:${color};stroke-dasharray:${score} 100"/>` : ""}
    ${ticks}
    <text x="100" y="92" class="g-num" text-anchor="middle">${score}</text>
    <text x="100" y="112" class="g-label" text-anchor="middle">${esc(label)}</text>
  </svg>`;
}

export function donutSVG(parts, centerLabel = "") {
  const total = parts.reduce((a, p) => a + p.value, 0);
  let acc = 0;
  const segs = total ? parts.filter(p => p.value > 0).map(p => {
    const pct = (p.value / total) * 100;
    const s = `<circle cx="50" cy="50" r="38" pathLength="100" class="d-seg" stroke="${p.color}" stroke-dasharray="${Math.max(pct - 0.8, 0.1)} ${100 - Math.max(pct - 0.8, 0.1)}" stroke-dashoffset="${-acc}"/>`;
    acc += pct; return s;
  }).join("") : "";
  return `<svg class="donut" viewBox="0 0 100 100" role="img" aria-label="Verdict distribution"><circle cx="50" cy="50" r="38" pathLength="100" class="d-track"/><g transform="rotate(-90 50 50)">${segs}</g>
    <text x="50" y="52" text-anchor="middle" class="d-num">${total}</text><text x="50" y="64" text-anchor="middle" class="d-label">${esc(centerLabel)}</text></svg>`;
}

export function sparkSVG(values, { w = 140, h = 36 } = {}) {
  if (!values.length) return `<svg class="spark" viewBox="0 0 ${w} ${h}"><line x1="0" x2="${w}" y1="${h - 2}" y2="${h - 2}" class="s-base"/></svg>`;
  const pts = values.map((v, i) => [values.length === 1 ? w / 2 : (i / (values.length - 1)) * (w - 6) + 3, h - 4 - (v / 100) * (h - 10)]);
  const line = pts.map(p => p.map(n => n.toFixed(1)).join(",")).join(" ");
  const last = pts[pts.length - 1];
  return `<svg class="spark" viewBox="0 0 ${w} ${h}" aria-hidden="true"><line x1="0" x2="${w}" y1="${h - 2}" y2="${h - 2}" class="s-base"/><polyline points="${line}" class="s-line"/><circle cx="${last[0].toFixed(1)}" cy="${last[1].toFixed(1)}" r="2.6" class="s-dot"/></svg>`;
}

/** Entropy map: one bar per block, heat-coloured from calm teal (low) to hot red (8 bits/byte). */
export function entropyStripSVG(map, { height = 64 } = {}) {
  if (!map?.length) return `<div class="muted small">No byte data was captured for this item.</div>`;
  const W = 480, bw = W / map.length;
  const bars = map.map((e, i) => {
    const h = Math.max(2, (e / 8) * (height - 8));
    const hue = Math.round(165 - (e / 8) * 165);
    return `<rect x="${(i * bw + 0.6).toFixed(1)}" y="${(height - h).toFixed(1)}" width="${(bw - 1.2).toFixed(1)}" height="${h.toFixed(1)}" rx="1.5" fill="hsl(${hue} 78% 58%)"><title>Block ${i + 1}: ${e} bits/byte</title></rect>`;
  }).join("");
  const thr = (7.2 / 8) * (height - 8);
  return `<svg class="estrip" viewBox="0 0 ${W} ${height}" preserveAspectRatio="none" role="img" aria-label="Entropy per block of the file">${bars}<line x1="0" x2="${W}" y1="${(height - thr).toFixed(1)}" y2="${(height - thr).toFixed(1)}" class="e-thr"/></svg>`;
}

/** Stacked daily bars. days = [{label, SAFE, SUSPICIOUS, MALICIOUS}] */
export function timelineSVG(days) {
  const W = 420, H = 130, pad = 22, max = Math.max(1, ...days.map(d => d.SAFE + d.SUSPICIOUS + d.MALICIOUS));
  const bw = (W - 10) / days.length;
  const bars = days.map((d, i) => {
    let y = H - pad; const x = 5 + i * bw + bw * 0.18, w = bw * 0.64;
    const seg = (n, cls) => { if (!n) return ""; const h = (n / max) * (H - pad - 10); y -= h; return `<rect x="${x.toFixed(1)}" y="${y.toFixed(1)}" width="${w.toFixed(1)}" height="${h.toFixed(1)}" rx="2" class="t-${cls}"/>`; };
    return `<g>${seg(d.SAFE, "safe")}${seg(d.SUSPICIOUS, "warn")}${seg(d.MALICIOUS, "danger")}<text x="${(x + w / 2).toFixed(1)}" y="${H - 6}" text-anchor="middle" class="t-label">${esc(d.label)}</text><title>${esc(d.label)}: ${d.SAFE + d.SUSPICIOUS + d.MALICIOUS} scans</title></g>`;
  }).join("");
  return `<svg class="timeline" viewBox="0 0 ${W} ${H}" role="img" aria-label="Scans per day">${bars}</svg>`;
}

export function histogramSVG(buckets) {
  const W = 300, H = 90, max = Math.max(1, ...buckets.map(b => b.n)), bw = W / buckets.length;
  return `<svg class="timeline" viewBox="0 0 ${W} ${H + 16}" role="img" aria-label="Entropy distribution">${buckets.map((b, i) => {
    const h = (b.n / max) * (H - 8), hue = Math.round(165 - (i / (buckets.length - 1)) * 165);
    return `<g><rect x="${(i * bw + 3).toFixed(1)}" y="${(H - h).toFixed(1)}" width="${(bw - 6).toFixed(1)}" height="${Math.max(h, 1).toFixed(1)}" rx="2" fill="hsl(${hue} 78% 58%)"/><text x="${(i * bw + bw / 2).toFixed(1)}" y="${H + 12}" text-anchor="middle" class="t-label">${esc(b.label)}</text><title>${b.n} scans</title></g>`;
  }).join("")}</svg>`;
}

export function csvEscape(v) {
  const s = String(v ?? "");
  return /[",\n\r]/.test(s) || /^[=+\-@]/.test(s) ? `"${s.replace(/"/g, '""').replace(/^([=+\-@])/, "'$1")}"` : s;
}
export function download(filename, text, type) {
  const url = URL.createObjectURL(new Blob([text], { type }));
  const a = Object.assign(document.createElement("a"), { href: url, download: filename });
  document.body.appendChild(a); a.click(); a.remove();
  setTimeout(() => URL.revokeObjectURL(url), 5000);
}
