// dashboard/dashboard.js — analytics + searchable scan history.
import { getSettings, saveSettings, getLogs, getStats } from "../shared/store.js";
import { $, $$, esc, fmtBytes, icon, hydrateIcons, LOGO_SVG, applyTheme, timeAgo, riskVar, badge, toast, gaugeSVG, donutSVG, timelineSVG, histogramSVG, entropyStripSVG, csvEscape, download } from "../shared/ui.js";
import { mitreUrl, MITRE_NAMES } from "../src/engine/signatures.js";

const st = { settings: null, logs: [], stats: null, filter: "ALL", q: "", sort: "timestamp", dir: -1 };
init();

async function init() {
  $("#logo").innerHTML = LOGO_SVG;
  hydrateIcons();
  bind();
  await refresh();
  chrome.storage.onChanged.addListener(refresh);
}

async function refresh() {
  [st.settings, st.logs, st.stats] = await Promise.all([getSettings(), getLogs(), getStats()]);
  st.sites = (await chrome.storage.local.get("siteAlerts")).siteAlerts || [];
  applyTheme(st.settings.theme);
  $("#themeBtn").innerHTML = icon(document.documentElement.dataset.theme === "dark" ? "sun" : "moon", 16);
  $("#shieldToggle").checked = st.settings.protectionEnabled;
  render();
}

function bind() {
  $("#shieldToggle").addEventListener("change", async e => { await saveSettings({ protectionEnabled: e.target.checked }); chrome.runtime.sendMessage({ type: "SHIELD_CHANGED" }); });
  $("#themeBtn").addEventListener("click", async () => { const dark = document.documentElement.dataset.theme === "dark"; await saveSettings({ theme: dark ? "light" : "dark" }); });
  $("#optBtn").addEventListener("click", () => chrome.runtime.openOptionsPage());
  $("#q").addEventListener("input", e => { st.q = e.target.value.trim().toLowerCase(); renderTable(); });
  $("#chips").addEventListener("click", e => { const c = e.target.closest(".chip"); if (!c) return; st.filter = c.dataset.f; $$("#chips .chip").forEach(x => x.classList.toggle("active", x === c)); renderTable(); });
  $("#tbl thead").addEventListener("click", e => { const th = e.target.closest("th[data-s]"); if (!th) return; st.dir = st.sort === th.dataset.s ? -st.dir : -1; st.sort = th.dataset.s; renderTable(); });
  $("#rows").addEventListener("click", e => { const tr = e.target.closest("tr[data-id]"); if (tr) openDrawer(st.logs.find(l => l.id === tr.dataset.id)); });
  $("#clearBtn").addEventListener("click", async () => { if (st.logs.length && confirm("Delete all scan history and statistics?")) { await chrome.runtime.sendMessage({ type: "CLEAR_LOGS" }); closeDrawer(); toast("History cleared"); } });
  $("#jsonBtn").addEventListener("click", () => download("SentinelGuard_history.json", JSON.stringify(st.logs, null, 2), "application/json"));
  $("#csvBtn").addEventListener("click", () => {
    const head = ["time", "filename", "type", "size_bytes", "entropy", "risk", "verdict", "action", "sha256", "url", "top_finding"];
    const rows = st.logs.map(l => [l.timestamp, l.filename, l.detectedType, l.sizeBytes, l.entropy, l.riskScore, l.verdict, l.action, l.sha256, l.url, l.findings[0]?.rule].map(csvEscape).join(","));
    download("SentinelGuard_history.csv", [head.join(","), ...rows].join("\n"), "text/csv");
  });
  document.addEventListener("keydown", e => { if (e.key === "Escape") closeDrawer(); });
}

function render() {
  const { logs, stats } = st;
  const files = logs.filter(l => l.kind === "file");
  $("#sub").textContent = st.settings.protectionEnabled ? `Live protection on · ${st.settings.mode} mode` : "Live protection is paused";

  const clean = files.length ? Math.round((files.filter(l => l.verdict === "SAFE").length / files.length) * 100) : 100;
  $("#kpis").innerHTML = [
    ["", "Files scanned", stats.totalScanned],
    ["danger", "Threats blocked", stats.threatsBlocked],
    ["warn", "Flagged for review", stats.suspiciousFlagged],
    ["safe", "Clean rate", clean + "%"],
    ["", "Data inspected", fmtBytes(stats.bytesScanned)]
  ].map(([c, l, v]) => `<div class="kpi ${c}"><span>${l}</span><b>${v}</b></div>`).join("");

  const day = files.filter(l => Date.now() - new Date(l.timestamp).getTime() < 864e5);
  const top = day.reduce((m, l) => (l.riskScore > m.riskScore ? l : m), { riskScore: 0 });
  $("#gaugeBox").innerHTML = gaugeSVG(top.riskScore, { label: "highest risk" });
  $("#gaugeNote").textContent = top.filename ? `${top.filename}` : "No scans in the last 24 hours";

  const days = [...Array(7)].map((_, i) => { const d = new Date(); d.setHours(0, 0, 0, 0); d.setDate(d.getDate() - (6 - i)); return d; });
  $("#timeline").innerHTML = timelineSVG(days.map(d => {
    const n = new Date(d); n.setDate(n.getDate() + 1);
    const inDay = files.filter(l => { const t = new Date(l.timestamp); return t >= d && t < n; });
    return { label: d.toLocaleDateString(undefined, { weekday: "short" }), SAFE: inDay.filter(l => l.verdict === "SAFE").length, SUSPICIOUS: inDay.filter(l => l.verdict === "SUSPICIOUS").length, MALICIOUS: inDay.filter(l => l.verdict === "MALICIOUS").length };
  }));

  const c = v => files.filter(l => l.verdict === v).length;
  const parts = [{ label: "Safe", value: c("SAFE"), color: "var(--safe)" }, { label: "Suspicious", value: c("SUSPICIOUS"), color: "var(--warn)" }, { label: "Malicious", value: c("MALICIOUS"), color: "var(--danger)" }];
  $("#donut").innerHTML = donutSVG(parts, "scans");
  $("#donutLegend").innerHTML = parts.map(p => `<span><i style="background:${p.color}"></i>${p.label} <b>${p.value}</b></span>`).join("");

  const ruleCount = new Map(), mitreCount = new Map();
  for (const l of files) for (const f of l.findings) {
    if (f.weight > 0) ruleCount.set(f.rule, (ruleCount.get(f.rule) || 0) + 1);
    if (f.mitre) mitreCount.set(f.mitre, (mitreCount.get(f.mitre) || 0) + 1);
  }
  const rules = [...ruleCount].sort((a, b) => b[1] - a[1]).slice(0, 6);
  $("#topRules").innerHTML = rules.length ? `<div class="bars">${rules.map(([n, v]) => `<div class="brow"><span class="nm" title="${esc(n)}">${esc(n)}</span><div class="bg"><div class="fg" style="width:${(v / rules[0][1]) * 100}%"></div></div><b>${v}</b></div>`).join("")}</div>` : `<div class="muted small">No detections yet — everything scanned so far was clean.</div>`;
  const techs = [...mitreCount].sort((a, b) => b[1] - a[1]);
  $("#mitre").innerHTML = techs.length ? `<div class="techs">${techs.map(([id, n]) => `<a class="tech" href="${mitreUrl(id)}" target="_blank" rel="noopener"><b>${esc(id)} ×${n}</b><i>${esc(MITRE_NAMES[id] || "Technique")}</i></a>`).join("")}</div>` : `<div class="muted small">No ATT&amp;CK techniques have been triggered yet.</div>`;

  const labels = ["0–2", "2–4", "4–5", "5–6", "6–7", "7–7.5", "7.5–8"], edges = [0, 2, 4, 5, 6, 7, 7.5, 8.01];
  $("#hist").innerHTML = histogramSVG(labels.map((label, i) => ({ label, n: files.filter(l => l.entropy >= edges[i] && l.entropy < edges[i + 1]).length })));
  $("#siteCount").textContent = `${st.stats.sitesChecked || 0} websites checked`;
  $("#siteAlerts").innerHTML = st.sites.length ? `<table><thead><tr><th>When</th><th>Website</th><th>Verdict</th><th>Why</th></tr></thead><tbody>${st.sites.slice(0, 10).map(a => `<tr><td class="muted small">${timeAgo(a.timestamp)}</td><td class="mono">${esc(a.host)}</td><td>${badge(a.verdict)}</td><td class="muted small">${esc(a.reason)}</td></tr>`).join("")}</tbody></table>` : `<div class="muted small">No risky websites seen. Safe pages show a green ✓ on the toolbar icon.</div>`;
  renderTable();
}

function renderTable() {
  let items = st.logs.filter(l => (st.filter === "ALL" || l.verdict === st.filter) && (!st.q || [l.filename, l.detectedType, l.sha256, l.url].some(v => String(v || "").toLowerCase().includes(st.q))));
  const key = st.sort;
  items = [...items].sort((a, b) => (a[key] > b[key] ? 1 : a[key] < b[key] ? -1 : 0) * st.dir);
  $("#rows").innerHTML = items.map(l => `<tr data-id="${esc(l.id)}">
    <td class="muted small" title="${esc(new Date(l.timestamp).toLocaleString())}">${timeAgo(l.timestamp)}</td>
    <td class="name" title="${esc(l.filename)}">${esc(l.filename)}</td><td>${esc(l.detectedType)}</td><td>${fmtBytes(l.sizeBytes)}</td>
    <td class="mono">${l.entropy}</td><td class="risk" style="color:${riskVar(l.riskScore)}">${l.riskScore}</td><td>${badge(l.verdict)}</td>
    <td>${l.action === "blocked" ? `<span class="badge MALICIOUS">Blocked</span>` : `<span class="muted small">${esc(l.action === "flagged" ? "Flagged" : l.action === "allowed" ? "Allowed" : "Manual scan")}</span>`}</td></tr>`).join("");
  $("#tblEmpty").innerHTML = items.length ? "" : `<div class="empty" style="margin-top:10px"><strong>${st.logs.length ? "No matches" : "No scans yet"}</strong>${st.logs.length ? "Change the filter or search text." : "Download a file, or use the popup's Lab tab to generate test detections."}</div>`;
}

function openDrawer(r) {
  if (!r) return;
  const real = r.findings.filter(f => f.weight > 0);
  const d = $("#drawer");
  d.innerHTML = `
    <div class="drawer-head"><div><h2>${esc(r.filename)}</h2><div class="muted small">${esc(r.detectedType)} · ${fmtBytes(r.sizeBytes)} · ${esc(new Date(r.timestamp).toLocaleString())}</div></div>
      <button class="icon-btn" id="closeDrawer" aria-label="Close details">${icon("x", 16)}</button></div>
    <div class="gauge-box">${gaugeSVG(r.riskScore, { label: "risk score" })}</div>
    <div style="text-align:center">${badge(r.verdict)} ${r.action === "blocked" ? `<span class="badge MALICIOUS">Blocked</span>` : ""}</div>
    <section><h4>Findings</h4><div class="findings">${(real.length ? real : r.findings).slice(0, 6).map(f => `<div class="finding ${f.severity}"><div class="t">${esc(f.rule)}${f.mitre ? ` <a class="mitre" href="${mitreUrl(f.mitre)}" target="_blank" rel="noopener">${esc(f.mitre)}</a>` : ""}</div><div class="d">${esc(f.detail)}</div></div>`).join("")}</div></section>
    <section><h4>Entropy map · ${r.entropy}/8.0</h4>${entropyStripSVG(r.entropyMap)}</section>
    <section><h4>SHA-256</h4><code class="mono small" style="word-break:break-all;color:var(--accent-2)">${esc(r.sha256)}</code></section>
    <section style="display:flex;gap:8px"><a class="btn primary" href="../forensic/report.html?id=${encodeURIComponent(r.id)}" target="_blank">${icon("scan", 15)}Full forensic report</a></section>`;
  d.classList.add("open"); d.setAttribute("aria-hidden", "false");
  $("#closeDrawer").addEventListener("click", closeDrawer);
}
function closeDrawer() { const d = $("#drawer"); d.classList.remove("open"); d.setAttribute("aria-hidden", "true"); }
