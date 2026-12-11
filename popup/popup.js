// popup/popup.js
import { analyzeBuffer, analyzeUrl, ENGINE_VERSION } from "../src/analyzer.js";
import { runSelfTest } from "../src/selftest.js";
import { getSettings, saveSettings, getLogs, getStats, MODES, hostMatches } from "../shared/store.js";
import { registeredDomain } from "../src/engine/urlcheck.js";
import { $, $$, esc, fmtBytes, icon, hydrateIcons, LOGO_SVG, applyTheme, timeAgo, riskVar, badge, toast, copyText, gaugeSVG, sparkSVG } from "../shared/ui.js";
import { mitreUrl } from "../src/engine/signatures.js";

const state = { settings: null, logs: [], stats: null, filter: "ALL", q: "", openId: null };

init();

async function init() {
  $("#logo").innerHTML = LOGO_SVG;
  hydrateIcons();
  bindTabs(); bindControls(); bindFeed(); bindScan(); bindUrl(); bindLab();
  await refresh();
  chrome.storage.onChanged.addListener(refresh);
  loadSite(false);
}

async function refresh() {
  [state.settings, state.logs, state.stats] = await Promise.all([getSettings(), getLogs(), getStats()]);
  applyTheme(state.settings.theme);
  renderHero(); renderFeed();
}

/* ---------------- current website ---------------- */
async function loadSite(force) {
  const card = $("#siteCard");
  let tab;
  try { [tab] = await chrome.tabs.query({ active: true, currentWindow: true }); } catch { /* ignore */ }
  if (!tab || !/^https?:/i.test(tab.url || "")) {
    card.className = "site card";
    card.innerHTML = `<div class="site-ico">${icon("shield", 22)}</div><div><h2>Browser page</h2><div class="host">Open a website to see its safety status here.</div></div>`;
    return;
  }
  card.className = "site card";
  card.innerHTML = `<div class="site-ico">${icon("activity", 22)}</div><div><h2>Checking this website…</h2><div class="host">${esc(new URL(tab.url).hostname)}</div></div>`;
  let site = null;
  try { site = (await chrome.runtime.sendMessage({ type: "GET_SITE", tabId: tab.id, url: tab.url, force })).site; } catch { /* worker asleep */ }
  if (!site) { card.innerHTML = `<div class="site-ico">${icon("alert", 22)}</div><div><h2>Could not check this page</h2><div class="host">Try the Re-check button.</div></div>`; return; }
  renderSite(site);
}

function renderSite(r) {
  const card = $("#siteCard");
  const titles = { SAFE: "This website looks safe", SUSPICIOUS: "Be careful on this website", MALICIOUS: "Dangerous website — leave it" };
  const ico = { SAFE: "check", SUSPICIOUS: "alert", MALICIOUS: "x" }[r.verdict];
  const flags = r.findings.filter(f => f.weight > 0);
  const hasKey = !!state.settings.vtApiKey;
  let vt;
  if (r.vt?.found) vt = `<a class="pill" href="${esc(r.vt.link)}" target="_blank" rel="noopener" title="Open on VirusTotal">VirusTotal: ${r.vt.malicious} / ${r.vt.total} engines flag it</a>`;
  else if (r.vt?.found === false) vt = `<span class="pill">VirusTotal: not seen before</span>`;
  else if (r.vt?.error === "bad-key") vt = `<span class="pill">VirusTotal key rejected</span>`;
  else if (r.vt?.skipped === "rate" || r.vt?.error === "quota") vt = `<span class="pill">VirusTotal busy — try again in a minute</span>`;
  else if (!hasKey && !r.trusted) vt = `<a class="pill" href="#" id="addKey">Add VirusTotal key for global reputation</a>`;
  else vt = "";
  card.className = `site card ${r.verdict}`;
  card.innerHTML = `
    <div class="site-ico">${icon(ico, 24)}</div>
    <div><h2>${titles[r.verdict]}</h2><div class="host" title="${esc(r.url)}">${esc(r.host)}</div></div>
    <div class="site-extra">
      <div class="site-chips">
        <span class="pill">${r.trusted ? "Trusted by your policy" : flags.length ? `${flags.length} warning sign${flags.length > 1 ? "s" : ""}` : "No warning signs"}</span>${vt}
      </div>
      ${flags.length ? `<div class="findings">${flags.slice(0, 2).map(f => `<div class="finding ${f.severity}"><div class="t">${esc(f.rule)}</div><div class="d">${esc(f.detail)}</div></div>`).join("")}</div>` : ""}
      <div class="row-actions"><button class="btn sm" id="recheck">${icon("activity", 13)}Re-check</button>${r.trusted ? "" : `<button class="btn sm" id="trustSite">${icon("check", 13)}Trust</button>`}<button class="btn sm danger" id="blockSite">${icon("ban", 13)}Block</button></div>
    </div>`;
  $("#recheck").addEventListener("click", () => loadSite(true));
  $("#trustSite")?.addEventListener("click", async () => { await trustDomain(r.url); loadSite(true); });
  $("#blockSite").addEventListener("click", async () => { await blockDomain(r.url); loadSite(true); });
  $("#addKey")?.addEventListener("click", e => { e.preventDefault(); chrome.runtime.openOptionsPage(); });
}

/* ---------------- header & hero ---------------- */
function renderHero() {
  const { settings: s, logs, stats } = state;
  $("#shieldToggle").checked = s.protectionEnabled;
  $("#statusLine").textContent = s.protectionEnabled ? `Protection active · ${MODES[s.mode].label} mode` : "Protection paused — downloads are not scanned";
  $("#statScanned").textContent = stats.totalScanned;
  $("#statBlocked").textContent = stats.threatsBlocked;
  $("#statSuspicious").textContent = stats.suspiciousFlagged;
  $$(".mode").forEach(b => b.classList.toggle("active", b.dataset.mode === s.mode));
  const day = logs.filter(l => Date.now() - new Date(l.timestamp).getTime() < 864e5 && l.kind === "file");
  const top = day.reduce((m, l) => Math.max(m, l.riskScore), 0);
  $("#heroGauge").innerHTML = gaugeSVG(top, { label: "highest risk · 24 h" });
  $("#heroSpark").innerHTML = sparkSVG(logs.slice(0, 20).map(l => l.riskScore).reverse(), { w: 190, h: 36 });
  $("#engineInfo").textContent = `Engine v${ENGINE_VERSION} · entropy limit ${s.entropyThreshold}`;
}

function bindControls() {
  $("#shieldToggle").addEventListener("change", async e => {
    await saveSettings({ protectionEnabled: e.target.checked });
    chrome.runtime.sendMessage({ type: "SHIELD_CHANGED" });
  });
  $$(".mode").forEach(b => b.addEventListener("click", async () => {
    await saveSettings({ mode: b.dataset.mode });
    toast(`${MODES[b.dataset.mode].label}: ${MODES[b.dataset.mode].blurb}`, 3200);
  }));
  const dash = () => chrome.tabs.create({ url: chrome.runtime.getURL("dashboard/dashboard.html") });
  $("#dashBtn").addEventListener("click", dash);
  $("#openDash2").addEventListener("click", dash);
  $("#optBtn").addEventListener("click", () => chrome.runtime.openOptionsPage());
}

function bindTabs() {
  $$(".tab").forEach(t => t.addEventListener("click", () => {
    $$(".tab").forEach(x => x.classList.toggle("active", x === t));
    $$(".panel").forEach(p => p.classList.toggle("active", p.id === t.dataset.tab));
  }));
}

/* ---------------- feed ---------------- */
function bindFeed() {
  $("#feedSearch").addEventListener("input", e => { state.q = e.target.value.trim().toLowerCase(); renderFeed(); });
  $("#feedChips").addEventListener("click", e => {
    const c = e.target.closest(".chip"); if (!c) return;
    state.filter = c.dataset.f;
    $$("#feedChips .chip").forEach(x => x.classList.toggle("active", x === c));
    renderFeed();
  });
  $("#clearBtn").addEventListener("click", async () => {
    if (!state.logs.length) return;
    await chrome.runtime.sendMessage({ type: "CLEAR_LOGS" });
    toast("History cleared");
  });
  $("#feedList").addEventListener("click", async e => {
    const row = e.target.closest(".row"); if (!row) return;
    const id = row.dataset.id;
    const act = e.target.closest("[data-act]")?.dataset.act;
    const rep = state.logs.find(l => l.id === id);
    if (act === "report") return openReport(id);
    if (act === "trust" && rep) return trustDomain(rep.url);
    if (act === "block" && rep) return blockDomain(rep.url);
    state.openId = state.openId === id ? null : id;
    renderFeed();
  });
}

function renderFeed() {
  const list = $("#feedList");
  const items = state.logs.filter(l =>
    (state.filter === "ALL" || l.verdict === state.filter) &&
    (!state.q || [l.filename, l.detectedType, l.sha256, l.url].some(v => String(v || "").toLowerCase().includes(state.q)))
  );
  if (!state.logs.length) {
    list.innerHTML = `<div class="empty"><strong>Nothing scanned yet</strong>Downloads are inspected automatically as they start. Try the <b>Lab</b> tab to see the detector in action.</div>`;
    return;
  }
  if (!items.length) { list.innerHTML = `<div class="empty"><strong>No matches</strong>Change the filter or search text.</div>`; return; }
  list.innerHTML = items.map(l => {
    const open = state.openId === l.id;
    const top = l.findings.filter(f => f.weight > 0).slice(0, 3);
    return `<article class="row ${l.verdict}${open ? " open" : ""}" data-id="${esc(l.id)}">
      <div class="row-main">
        <div class="row-text">
          <div class="row-name" title="${esc(l.filename)}">${esc(l.filename)}</div>
          <div class="row-meta">${esc(l.detectedType)} · ${fmtBytes(l.sizeBytes)} · ${timeAgo(l.timestamp)}</div>
        </div>
        <div class="row-score"><b style="color:${riskVar(l.riskScore)}">${l.riskScore}</b>${l.action === "blocked" ? `<span class="badge MALICIOUS">Blocked</span>` : badge(l.verdict)}</div>
      </div>
      <div class="row-detail">
        <div class="findings">${top.length ? top.map(f => `<div class="finding ${f.severity}"><div class="t">${esc(f.rule)}</div><div class="d">${esc(f.detail)}</div></div>`).join("") : `<div class="muted small">No suspicious indicators.</div>`}</div>
        <div class="row-actions">
          <button class="btn sm primary" data-act="report">${icon("scan", 13)}Forensic report</button>
          ${/^https?:/i.test(l.url) ? `<button class="btn sm" data-act="trust">${icon("check", 13)}Trust site</button><button class="btn sm danger" data-act="block">${icon("ban", 13)}Block site</button>` : ""}
        </div>
      </div>
    </article>`;
  }).join("");
}

function openReport(id) { chrome.tabs.create({ url: chrome.runtime.getURL(`forensic/report.html?id=${encodeURIComponent(id)}`) }); }

async function trustDomain(url) {
  const d = registeredDomain(new URL(url).hostname);
  const s = await getSettings();
  await saveSettings({ whitelistedDomains: [...new Set([...s.whitelistedDomains, d])], blockedDomains: s.blockedDomains.filter(x => x !== d) });
  toast(`${d} is now trusted — its downloads skip scanning`, 3000);
}
async function blockDomain(url) {
  const d = registeredDomain(new URL(url).hostname);
  const s = await getSettings();
  await saveSettings({ blockedDomains: [...new Set([...s.blockedDomains, d])], whitelistedDomains: s.whitelistedDomains.filter(x => x !== d) });
  toast(`${d} is now blocked — its downloads are cancelled`, 3000);
}

/* ---------------- file sandbox ---------------- */
function bindScan() {
  const dz = $("#dropZone"), fi = $("#fileInput");
  dz.addEventListener("click", () => fi.click());
  dz.addEventListener("keydown", e => { if (e.key === "Enter" || e.key === " ") { e.preventDefault(); fi.click(); } });
  dz.addEventListener("dragover", e => { e.preventDefault(); dz.classList.add("over"); });
  dz.addEventListener("dragleave", () => dz.classList.remove("over"));
  dz.addEventListener("drop", e => { e.preventDefault(); dz.classList.remove("over"); scanFiles([...e.dataTransfer.files]); });
  fi.addEventListener("change", () => { scanFiles([...fi.files]); fi.value = ""; });
}

async function scanFiles(files) {
  const out = $("#scanResults");
  for (const file of files) {
    const holder = document.createElement("div");
    holder.className = "empty"; holder.textContent = `Analyzing ${file.name}…`;
    out.prepend(holder);
    try {
      const max = state.settings.maxScanMB * 1048576;
      const bytes = new Uint8Array(await file.slice(0, max).arrayBuffer());
      const report = await analyzeBuffer({ filename: file.name, bytes, totalSize: file.size, partial: file.size > max, contentType: file.type, settings: state.settings, source: "sandbox" });
      report.action = "scanned";
      let final = report;
      try { const r = await chrome.runtime.sendMessage({ type: "VT_ENRICH", report }); if (r?.report) final = r.report; } catch { /* VirusTotal optional */ }
      Object.assign(report, final);
      await chrome.runtime.sendMessage({ type: "SAVE_REPORT", report });
      holder.replaceWith(resultCard(report));
    } catch (err) {
      holder.textContent = `Could not analyze ${file.name}: ${err.message}`;
    }
  }
}

function resultCard(r) {
  const el = document.createElement("div");
  el.className = "result";
  const top = r.findings.filter(f => f.weight > 0).slice(0, 4);
  el.innerHTML = `
    <div class="result-head">
      ${gaugeSVG(r.riskScore, { label: "risk", small: true })}
      <div>
        <h4>${esc(r.filename)}</h4>
        <div>${badge(r.verdict)} <span class="muted small">${esc(r.detectedType)}</span></div>
        <div class="muted small mono" style="margin-top:4px">${fmtBytes(r.sizeBytes)} · entropy ${r.entropy}/8</div>
      </div>
    </div>
    <div class="findings">${top.length ? top.map(f => `<div class="finding ${f.severity}"><div class="t">${esc(f.rule)}</div><div class="d">${esc(f.detail)}</div></div>`).join("") : `<div class="finding INFO"><div class="t">Clean static profile</div><div class="d">No spoofing, packing or malicious indicators found.</div></div>`}</div>
    <div class="row-actions">
      <button class="btn sm primary" data-a="report">${icon("scan", 13)}Full forensic report</button>
      <button class="btn sm" data-a="copy">${icon("copy", 13)}Copy SHA-256</button>
    </div>`;
  el.querySelector('[data-a="report"]').addEventListener("click", () => openReport(r.id));
  el.querySelector('[data-a="copy"]').addEventListener("click", () => copyText(r.sha256, "SHA-256 copied"));
  return el;
}

/* ---------------- URL audit ---------------- */
function bindUrl() {
  const run = () => {
    let raw = $("#urlInput").value.trim(); if (!raw) return;
    if (!/^[a-z][a-z0-9+.-]*:/i.test(raw)) raw = "https://" + raw;
    const r = analyzeUrl(raw, state.settings);
    const el = document.createElement("div");
    el.className = "result";
    el.innerHTML = `
      <div class="result-head">
        ${gaugeSVG(r.riskScore, { label: "risk", small: true })}
        <div><h4>${esc(r.host || raw)}</h4>${badge(r.verdict)}
        <div class="muted small" style="margin-top:4px">Registered domain: <span class="mono">${esc(r.domain || "—")}</span></div></div>
      </div>
      <div class="findings">${r.findings.map(f => `<div class="finding ${f.severity}"><div class="t">${esc(f.rule)} ${f.mitre ? `<a class="mitre" href="${mitreUrl(f.mitre)}" target="_blank" rel="noopener">${esc(f.mitre)}</a>` : ""}</div><div class="d">${esc(f.detail)}</div></div>`).join("")}</div>
      ${r.host ? `<div class="row-actions"><button class="btn sm" data-a="trust">${icon("check", 13)}Trust domain</button><button class="btn sm danger" data-a="block">${icon("ban", 13)}Block domain</button></div>` : ""}`;
    el.querySelector('[data-a="trust"]')?.addEventListener("click", () => trustDomain(r.url));
    el.querySelector('[data-a="block"]')?.addEventListener("click", () => blockDomain(r.url));
    $("#urlResult").replaceChildren(el);
  };
  $("#scanUrlBtn").addEventListener("click", run);
  $("#urlInput").addEventListener("keydown", e => { if (e.key === "Enter") run(); });
}

/* ---------------- lab ---------------- */
function bindLab() {
  $("#runLabBtn").addEventListener("click", async e => {
    const btn = e.currentTarget; btn.disabled = true;
    $("#labList").innerHTML = ""; $("#labSummary").innerHTML = `<div class="empty">Running tests…</div>`;
    const results = await runSelfTest(state.settings);
    const passed = results.filter(r => r.pass).length;
    $("#labSummary").innerHTML = `<div class="lab-sum ${passed === results.length ? "good" : "bad"}">${icon(passed === results.length ? "check" : "alert", 18)}${passed} of ${results.length} detections correct</div>`;
    $("#labList").innerHTML = results.map(r => `<div class="lab-row" title="${esc(r.what)}">
        <span class="${r.pass ? "ok" : "no"}">${icon(r.pass ? "check" : "x", 16)}</span>
        <div style="min-width:0"><div class="nm">${esc(r.name)}</div><div class="muted small">expected ${esc(r.expect.toLowerCase())} · got ${esc(r.got.toLowerCase())}</div></div>
        <b style="color:${riskVar(r.score)}" class="mono">${r.score}</b></div>`).join("");
    btn.disabled = false;
  });
}
