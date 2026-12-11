// src/background.js — MV3 service worker: intercepts downloads, scans them, blocks threats.
import { analyzeBuffer, analyzeMetadataOnly, analyzeUrl } from "./analyzer.js";
import { makeFinding } from "./engine/utils.js";
import { registeredDomain } from "./engine/urlcheck.js";
import { vtLookup, vtTestKey, applyVt, enrichFile } from "./vt.js";
import { getSettings, blockThreshold, hostMatches, DEFAULT_SETTINGS, EMPTY_STATS } from "../shared/store.js";

const GREEN = "#34d399", AMBER = "#fbbf24", RED = "#fb7185", GREY = "#64748b";

/* ---------- storage: every write goes through one queue so concurrent scans never lose updates ---------- */
let writeChain = Promise.resolve();
function enqueue(fn) {
  writeChain = writeChain.then(fn, fn).catch(e => console.warn("SentinelGuard queue:", e));
  return writeChain;
}
function saveReport(report) {
  return enqueue(async () => {
    const { scanLogs = [], stats = EMPTY_STATS, settings } = await chrome.storage.local.get(["scanLogs", "stats", "settings"]);
    const s = { ...EMPTY_STATS, ...stats };
    const cap = (settings?.maxLogs) || DEFAULT_SETTINGS.maxLogs;
    s.totalScanned += 1;
    s.bytesScanned += report.scannedBytes || 0;
    if (report.action === "blocked") s.threatsBlocked += 1;
    if (report.verdict === "SUSPICIOUS" || (report.verdict === "MALICIOUS" && report.action !== "blocked")) s.suspiciousFlagged += 1;
    await chrome.storage.local.set({ scanLogs: [report, ...scanLogs].slice(0, cap), stats: s });
  });
}
function bumpStat(key) {
  return enqueue(async () => {
    const { stats = EMPTY_STATS } = await chrome.storage.local.get("stats");
    const s = { ...EMPTY_STATS, ...stats }; s[key] += 1;
    await chrome.storage.local.set({ stats: s });
  });
}

/* ---------- badge ---------- */
function setBadge(text, color, title) {
  chrome.action.setBadgeText({ text });
  chrome.action.setBadgeBackgroundColor({ color });
  if (title) chrome.action.setTitle({ title });
}
async function resetBadge() {
  const s = await getSettings();
  s.protectionEnabled ? setBadge("ON", GREEN, "SentinelGuard Pro — protection active") : setBadge("OFF", GREY, "SentinelGuard Pro — protection paused");
}
function flashBadge(text, color) {
  setBadge(text, color);
  chrome.alarms.create("badge-reset", { delayInMinutes: 5 });
}
chrome.alarms.onAlarm.addListener(a => { if (a.name === "badge-reset") resetBadge(); });

/* ---------- lifecycle ---------- */
chrome.runtime.onInstalled.addListener(async () => {
  const cur = await chrome.storage.local.get(["settings", "scanLogs", "stats"]);
  await chrome.storage.local.set({
    settings: { ...DEFAULT_SETTINGS, ...(cur.settings || {}) },
    scanLogs: cur.scanLogs || [],
    stats: { ...EMPTY_STATS, ...(cur.stats || {}) }
  });
  chrome.contextMenus.removeAll(() => {
    chrome.contextMenus.create({ id: "sg-scan-link", title: "Scan link with SentinelGuard", contexts: ["link"] });
    chrome.contextMenus.create({ id: "sg-scan-media", title: "Scan this file with SentinelGuard", contexts: ["image", "video", "audio"] });
  });
  resetBadge();
  sweepOpenTabs();
});
chrome.runtime.onStartup.addListener(() => { resetBadge(); sweepOpenTabs(); });

/* ---------- notifications ---------- */
function notify(id, title, message) {
  // getURL gives an absolute path; a relative one would resolve inside src/ and fail.
  Promise.resolve(chrome.notifications.create(id, { type: "basic", iconUrl: chrome.runtime.getURL("icons/icon128.png"), title, message, priority: 2 })).catch(e => console.warn("SentinelGuard notification:", e));
}
chrome.notifications.onClicked.addListener(id => {
  if (/^\d+-[a-z0-9]+$/.test(id)) chrome.tabs.create({ url: chrome.runtime.getURL(`forensic/report.html?id=${id}`) });
  chrome.notifications.clear(id);
});

/* ---------- fetching with a byte budget ---------- */
async function fetchLimited(url, maxBytes, timeoutMs) {
  const controller = new AbortController();
  const timer = setTimeout(() => controller.abort(), timeoutMs);
  try {
    const res = await fetch(url, { signal: controller.signal, credentials: "include", redirect: "follow" });
    if (!res.ok) throw new Error(`HTTP ${res.status}`);
    const total = Number(res.headers.get("content-length")) || null;
    const reader = res.body.getReader();
    const chunks = []; let got = 0, partial = false;
    for (;;) {
      const { value, done } = await reader.read();
      if (done) break;
      chunks.push(value); got += value.length;
      if (got >= maxBytes) { partial = true; await reader.cancel(); break; }
    }
    const bytes = new Uint8Array(Math.min(got, maxBytes));
    let o = 0;
    for (const c of chunks) { const take = c.subarray(0, Math.max(0, bytes.length - o)); bytes.set(take, o); o += take.length; }
    return { bytes, partial, total, contentType: res.headers.get("content-type") || "", disposition: res.headers.get("content-disposition") || "" };
  } finally { clearTimeout(timer); }
}
function filenameFromDisposition(d) {
  const star = /filename\*\s*=\s*(?:UTF-8'')?([^;]+)/i.exec(d);
  if (star) { try { return decodeURIComponent(star[1].trim().replace(/^"|"$/g, "")); } catch { /* fall through */ } }
  const plain = /filename\s*=\s*("([^"]+)"|[^;]+)/i.exec(d);
  return plain ? (plain[2] || plain[1]).trim() : "";
}
function nameFromUrl(u) {
  try { return decodeURIComponent(new URL(u).pathname.split("/").pop() || "") || "download.bin"; } catch { return "download.bin"; }
}

/* ---------- removing a blocked download, even if it already finished ---------- */
async function destroyDownload(id) {
  try { await chrome.downloads.cancel(id); } catch { /* already finished */ }
  try { await chrome.downloads.removeFile(id); } catch { /* nothing on disk yet */ }
  try { await chrome.downloads.erase({ id }); } catch { /* ignore */ }
}

/* ---------- the live interceptor ---------- */
chrome.downloads.onCreated.addListener(item => { handleDownload(item).catch(e => console.warn("SentinelGuard:", e)); });

const seenDownloads = new Set();
async function handleDownload(item) {
  // Only brand-new, still-downloading items. Browsers replay old history entries after a restart; ignore those.
  if (item.state && item.state !== "in_progress") return;
  if (item.startTime && Date.now() - Date.parse(item.startTime) > 60000) return;
  if (seenDownloads.has(item.id)) return;
  seenDownloads.add(item.id);
  const settings = await getSettings();
  if (!settings.protectionEnabled) return;
  const url = item.finalUrl || item.url || "";
  if (!/^https?:/i.test(url)) return; // blob:, data:, file: are created locally by pages / extensions

  if (hostMatches(url, settings.whitelistedDomains)) { await bumpStat("skippedTrusted"); return; }

  const baseName = (item.filename || "").split(/[\\/]/).pop() || nameFromUrl(url);

  // Blocklisted domain: stop immediately, no need to read the file.
  if (hostMatches(url, settings.blockedDomains)) {
    await destroyDownload(item.id);
    const r = await analyzeMetadataOnly({ filename: baseName, url, settings, note: "Blocked by domain policy before any data was read.", extraFindings: [makeFinding("domain-blocklist", "Domain is on your blocklist", 100, "This host is in your blocked-domain policy.")] });
    r.action = "blocked";
    await saveReport(r);
    flashBadge("!", RED);
    if (settings.notifications) notify(r.id, "Download blocked — SentinelGuard Pro", `${r.filename} came from a blocklisted domain.`);
    return;
  }

  try { await chrome.downloads.pause(item.id); } catch { /* may already be complete */ }

  let report;
  try {
    const got = await fetchLimited(url, settings.maxScanMB * 1048576, settings.timeoutSec * 1000);
    const name = filenameFromDisposition(got.disposition) || baseName;
    report = await analyzeBuffer({ filename: name, url, bytes: got.bytes, contentType: got.contentType, totalSize: got.total, partial: got.partial, settings, source: "download" });
  } catch (err) {
    report = await analyzeMetadataOnly({ filename: baseName, url, settings, note: `File body could not be read (${err.message || err}). Judged by name, URL and server metadata only.` });
  }

  try { await enrichFile(report, settings); } catch { /* VirusTotal is optional */ }

  const threshold = blockThreshold(settings);
  const shouldBlock = threshold !== null && report.riskScore >= threshold;
  if (shouldBlock) {
    await destroyDownload(item.id);
    report.action = "blocked";
  } else {
    try { await chrome.downloads.resume(item.id); } catch { /* ignore */ }
    report.action = report.verdict === "SAFE" ? "allowed" : "flagged";
  }
  await saveReport(report);

  if (report.action === "blocked") {
    flashBadge("!", RED);
    if (settings.notifications) notify(report.id, "Threat blocked — SentinelGuard Pro", `"${report.filename}" scored ${report.riskScore}/100. ${report.findings[0]?.rule || ""}`);
  } else if (report.verdict !== "SAFE") {
    flashBadge("WARN", AMBER);
    if (settings.notifications) notify(report.id, "Suspicious file — inspect before opening", `"${report.filename}" scored ${report.riskScore}/100. Click for the forensic report.`);
  } else if (settings.notifyOnSafe) {
    notify(report.id, "Download scanned — clean", `"${report.filename}" scored ${report.riskScore}/100.`);
  }
  if (settings.autoOpenReport && report.verdict !== "SAFE") chrome.tabs.create({ url: chrome.runtime.getURL(`forensic/report.html?id=${report.id}`), active: false });
}

/* ---------- context menu: scan any link or media file on demand ---------- */
chrome.contextMenus.onClicked.addListener(async (info) => {
  const target = info.menuItemId === "sg-scan-link" ? info.linkUrl : info.srcUrl;
  if (!target || !/^https?:/i.test(target)) return;
  const settings = await getSettings();
  let report;
  try {
    const got = await fetchLimited(target, settings.maxScanMB * 1048576, settings.timeoutSec * 1000);
    report = await analyzeBuffer({ filename: filenameFromDisposition(got.disposition) || nameFromUrl(target), url: target, bytes: got.bytes, contentType: got.contentType, totalSize: got.total, partial: got.partial, settings, source: "context-menu" });
  } catch (err) {
    report = await analyzeMetadataOnly({ filename: nameFromUrl(target), url: target, settings, note: `Link body could not be read (${err.message || err}). Judged by URL heuristics.` });
    report.source = "context-menu";
  }
  report.action = "scanned";
  await saveReport(report);
  notify(report.id, `${report.verdict === "SAFE" ? "Link looks clean" : "Link flagged: " + report.verdict}`, `${report.filename} — risk ${report.riskScore}/100. Click to open the report.`);
});

/* ---------- messages from popup / dashboard ---------- */
chrome.runtime.onMessage.addListener((msg, _sender, sendResponse) => {
  if (msg.type === "SAVE_REPORT") { saveReport(msg.report).then(() => sendResponse({ ok: true })); return true; }
  if (msg.type === "SHIELD_CHANGED") { resetBadge().then(() => sendResponse({ ok: true })); return true; }
  if (msg.type === "CLEAR_LOGS") {
    enqueue(() => chrome.storage.local.set({ scanLogs: [], stats: { ...EMPTY_STATS } })).then(() => sendResponse({ ok: true }));
    return true;
  }
  if (msg.type === "GET_SITE") { getSite(msg.tabId, msg.url, !!msg.force).then(site => sendResponse({ site })).catch(() => sendResponse({ site: null })); return true; }
  if (msg.type === "TEST_VT_KEY") { vtTestKey(msg.key).then(sendResponse); return true; }
  if (msg.type === "VT_ENRICH") { getSettings().then(st => enrichFile(msg.report, st)).then(report => sendResponse({ report })).catch(() => sendResponse({ report: msg.report })); return true; }
  if (msg.type === "ANALYZE_URL") { getSettings().then(s => sendResponse({ report: analyzeUrl(msg.url, s) })); return true; }
});


/* =====================================================================================
 * Website safety badge: every http(s) page you open is checked and the toolbar icon shows
 *   ✓ green = looks safe · ! amber = be careful · ✕ red = dangerous · … grey = checking
 * Local URL heuristics always run; VirusTotal domain reputation is added when an API key is set.
 * ===================================================================================== */
const SITE_STYLE = {
  SAFE:       { text: "\u2713", color: GREEN, label: "Website looks safe" },
  SUSPICIOUS: { text: "!",      color: AMBER, label: "Be careful on this website" },
  MALICIOUS:  { text: "\u2715", color: RED,   label: "Dangerous website" },
  PENDING:    { text: "\u2026", color: GREY,  label: "Checking website…" }
};
const lastChecked = new Map();   // tabId -> url already handled
const inFlight = new Map();      // "tabId|url" -> Promise
const iconCache = {};

async function dotIcon(color) {
  if (iconCache[color]) return iconCache[color];
  const blob = await (await fetch(chrome.runtime.getURL("icons/icon48.png"))).blob();
  const bmp = await createImageBitmap(blob);
  const out = {};
  for (const size of [16, 32]) {
    const c = new OffscreenCanvas(size, size), x = c.getContext("2d");
    x.drawImage(bmp, 0, 0, size, size);
    const r = size * 0.32;
    x.beginPath(); x.arc(size - r, size - r, r, 0, Math.PI * 2); x.fillStyle = color; x.fill();
    x.lineWidth = size / 10; x.strokeStyle = "#0a0f1e"; x.stroke();
    out[size] = x.getImageData(0, 0, size, size);
  }
  return (iconCache[color] = out);
}
async function paintTab(tabId, key, extraTitle = "") {
  const st = SITE_STYLE[key];
  try {
    await chrome.action.setBadgeText({ tabId, text: st.text });
    await chrome.action.setBadgeBackgroundColor({ tabId, color: st.color });
    if (chrome.action.setBadgeTextColor) await chrome.action.setBadgeTextColor({ tabId, color: "#0a0f1e" });
    await chrome.action.setTitle({ tabId, title: `SentinelGuard Pro — ${st.label}${extraTitle ? "\n" + extraTitle : ""}` });
    try { await chrome.action.setIcon({ tabId, imageData: await dotIcon(st.color) }); } catch { /* icon overlay is cosmetic */ }
  } catch { /* tab closed */ }
}
async function clearTab(tabId) {
  lastChecked.delete(tabId);
  try { await chrome.action.setBadgeText({ tabId, text: "" }); await chrome.action.setTitle({ tabId, title: "SentinelGuard Pro" }); } catch { /* tab gone */ }
}
async function loadSite(tabId) {
  const k = "site:" + tabId;
  const o = await (chrome.storage.session || chrome.storage.local).get(k);
  return o[k] || null;
}
function summaryLine(r) {
  const top = r.findings.find(f => f.weight > 0);
  const vt = r.vt?.found ? ` · VirusTotal ${r.vt.malicious}/${r.vt.total}` : "";
  return (top ? top.rule : r.trusted ? "Trusted site (your policy)" : "No warning signs found") + vt;
}

async function runSiteCheck(tabId, url, { useVt = true } = {}) {
  const settings = await getSettings();
  const host = new URL(url).hostname.toLowerCase();
  const trusted = hostMatches(url, settings.whitelistedDomains);
  const res = analyzeUrl(url, settings);
  res.tabId = tabId; res.kind = "site"; res.trusted = trusted;
  if (trusted && !hostMatches(url, settings.blockedDomains)) {
    res.findings = [makeFinding("site-trusted", "Trusted site (your policy)", 0, "This domain is on your trusted list.", null, "INFO")];
    res.riskScore = 0; res.verdict = "SAFE";
  } else if (useVt && settings.vtApiKey && settings.vtCheckSites) {
    const vt = await vtLookup("domain", registeredDomain(host), { key: settings.vtApiKey });
    applyVt(res, vt, "domain");
  }
  res.checkedAt = Date.now();
  return res;
}

async function checkTab(tabId, url, { force = false, useVt = true } = {}) {
  if (tabId == null || tabId < 0) return null;
  const settings = await getSettings();
  if (!settings.protectionEnabled || !settings.siteCheckEnabled || !/^https?:/i.test(url || "")) { await clearTab(tabId); return null; }
  if (!force && lastChecked.get(tabId) === url) {
    const existing = await loadSite(tabId);
    if (existing && existing.url === url) { await paintTab(tabId, existing.verdict, summaryLine(existing)); return existing; }
  }
  const key = tabId + "|" + url;
  if (inFlight.has(key)) return inFlight.get(key);
  lastChecked.set(tabId, url);
  const job = (async () => {
    await paintTab(tabId, "PENDING");
    const res = await runSiteCheck(tabId, url, { useVt });
    if (lastChecked.get(tabId) !== url) return res;          // user already navigated away
    await (chrome.storage.session || chrome.storage.local).set({ ["site:" + tabId]: res });
    await paintTab(tabId, res.verdict, summaryLine(res));
    await bumpStat("sitesChecked");
    if (res.verdict !== "SAFE") await recordSiteAlert(res, settings);
    return res;
  })().catch(e => { console.warn("SentinelGuard site check:", e); return null; }).finally(() => inFlight.delete(key));
  inFlight.set(key, job);
  return job;
}

function recordSiteAlert(res, settings) {
  return enqueue(async () => {
    const { siteAlerts = [] } = await chrome.storage.local.get("siteAlerts");
    const prev = siteAlerts.find(a => a.host === res.host);
    const next = [{ host: res.host, url: res.url, verdict: res.verdict, riskScore: res.riskScore, reason: summaryLine(res), vt: res.vt?.found ? { malicious: res.vt.malicious, total: res.vt.total } : null, timestamp: new Date().toISOString() }, ...siteAlerts.filter(a => a.host !== res.host)].slice(0, 50);
    await chrome.storage.local.set({ siteAlerts: next });
    const fresh = !prev || Date.now() - new Date(prev.timestamp).getTime() > 3600e3;
    if (res.verdict === "MALICIOUS" && settings.notifications && fresh) notify("site-" + res.host, "Dangerous website — SentinelGuard Pro", `${res.host}: ${summaryLine(res)}`);
  });
}

async function getSite(tabId, url, force) {
  if (!/^https?:/i.test(url || "")) return null;
  const existing = await loadSite(tabId);
  const st = await getSettings();
  // If VirusTotal could not answer earlier (busy / newly added key), try again when the popup is opened.
  const vtMissing = st.vtApiKey && st.vtCheckSites && existing && !existing.trusted && (!existing.vt || existing.vt.skipped || existing.vt.error);
  if (!force && existing && existing.url === url && !vtMissing) return existing;
  return checkTab(tabId, url, { force: true });
}

async function sweepOpenTabs() {
  try {
    const tabs = await chrome.tabs.query({});
    for (const t of tabs.slice(0, 30)) if (/^https?:/i.test(t.url || "")) await checkTab(t.id, t.url, { useVt: false });
  } catch { /* ignore */ }
}

chrome.tabs.onUpdated.addListener((tabId, info, tab) => {
  if (!(info.url || info.status === "loading" || info.status === "complete")) return;
  const url = info.url || tab.url;
  if (url) checkTab(tabId, url).catch(() => {});
});
chrome.tabs.onActivated.addListener(async ({ tabId }) => {
  try { const t = await chrome.tabs.get(tabId); if (t.url) checkTab(tabId, t.url); } catch { /* ignore */ }
});
chrome.tabs.onRemoved.addListener(tabId => {
  lastChecked.delete(tabId);
  (chrome.storage.session || chrome.storage.local).remove("site:" + tabId).catch(() => {});
});
chrome.storage.onChanged.addListener((changes, area) => {
  if (area === "local" && changes.settings) {
    const o = changes.settings.oldValue || {}, n = changes.settings.newValue || {};
    if (o.siteCheckEnabled !== n.siteCheckEnabled || o.protectionEnabled !== n.protectionEnabled || o.vtApiKey !== n.vtApiKey) {
      lastChecked.clear(); sweepOpenTabs();
    }
  }
});
