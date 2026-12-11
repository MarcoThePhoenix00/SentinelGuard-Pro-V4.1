// src/vt.js — VirusTotal v3 client (free-tier friendly: cache + 4 req/min + 500/day limiter).
// Only a domain name or a file's SHA-256 hash is ever sent. Files and full URLs never leave the computer.
import { makeFinding, combineScore, verdictFor } from "./engine/utils.js";

export const VT = { base: "https://www.virustotal.com/api/v3" };
const TTL = { domain: 24 * 3600e3, file: 7 * 24 * 3600e3, miss: 3600e3 };
let writeChain = Promise.resolve();
const serialize = fn => (writeChain = writeChain.then(fn, fn));
const slotStore = () => chrome.storage.session || chrome.storage.local;

function takeSlot() {
  return serialize(async () => {
    const now = Date.now();
    const store = slotStore();
    const { vtSlots = [] } = await store.get("vtSlots");
    const active = vtSlots.filter(t => now - t <= 60000);
    if (active.length < 4) {
      active.push(now);
      await store.set({ vtSlots: active });
      return true;
    }
    if (active.length !== vtSlots.length) await store.set({ vtSlots: active });
    return false;
  });
}
async function acquire(maxWait) {
  const end = Date.now() + maxWait;
  for (;;) {
    if (await takeSlot()) return true;
    if (Date.now() >= end) return false;
    await new Promise(r => setTimeout(r, 1000));
  }
}
function dailyOk() {
  return serialize(async () => {
    const day = new Date().toISOString().slice(0, 10);
    const { vtDaily } = await chrome.storage.local.get("vtDaily");
    const d = vtDaily && vtDaily.day === day ? vtDaily : { day, count: 0 };
    if (d.count >= 480) return false;
    d.count++;
    await chrome.storage.local.set({ vtDaily: d });
    return true;
  });
}
async function call(path, key) {
  const r = await fetch(VT.base + path, { headers: { "x-apikey": key, accept: "application/json" } });
  if (r.status === 404) return { found: false };
  if (r.status === 401 || r.status === 403) return { error: "bad-key" };
  if (r.status === 429) return { error: "quota" };
  if (!r.ok) return { error: "http-" + r.status };
  return { found: true, json: await r.json() };
}
function summarize(attrs, link) {
  const s = attrs.last_analysis_stats || {};
  const total = (s.malicious || 0) + (s.suspicious || 0) + (s.harmless || 0) + (s.undetected || 0) + (s.timeout || 0);
  return { found: true, malicious: s.malicious || 0, suspicious: s.suspicious || 0, harmless: s.harmless || 0, undetected: s.undetected || 0, total, reputation: attrs.reputation ?? null, categories: attrs.categories ? [...new Set(Object.values(attrs.categories))].slice(0, 3) : [], link, checkedAt: Date.now() };
}

/** kind: "domain" | "file". Returns {found,...} | {skipped} | {error}. */
export async function vtLookup(kind, id, { key, maxWait = 0 } = {}) {
  if (!key) return { skipped: "no-key" };
  const ck = `${kind}:${id}`;
  const { vtCache = {} } = await chrome.storage.local.get("vtCache");
  const hit = vtCache[ck];
  if (hit && Date.now() - hit.t < (hit.data.found ? TTL[kind] : TTL.miss)) return { ...hit.data, cached: true };
  if (!(await acquire(maxWait))) return { skipped: "rate" };
  if (!(await dailyOk())) return { skipped: "daily" };
  let out;
  try {
    const res = await call(`/${kind === "domain" ? "domains" : "files"}/${encodeURIComponent(id)}`, key);
    if (res.error) return { error: res.error };
    out = res.found ? summarize(res.json?.data?.attributes || {}, `https://www.virustotal.com/gui/${kind}/${id}`) : { found: false, link: `https://www.virustotal.com/gui/${kind}/${id}` };
  } catch {
    return { error: "network" };
  }
  await serialize(async () => {
    const { vtCache: latest = {} } = await chrome.storage.local.get("vtCache");
    latest[ck] = { t: Date.now(), data: out };
    const keys = Object.keys(latest);
    if (keys.length > 300) keys.sort((a, b) => latest[a].t - latest[b].t).slice(0, 100).forEach(k => delete latest[k]);
    await chrome.storage.local.set({ vtCache: latest });
  });
  return out;
}

export async function vtTestKey(key) {
  if (!key) return { ok: false, message: "Enter an API key first." };
  try {
    const r = await call("/domains/example.com", key);
    if (r.error === "bad-key") return { ok: false, message: "VirusTotal rejected this key. Check it was copied completely." };
    if (r.error === "quota") return { ok: true, message: "Key is valid (rate-limit reached right now)." };
    if (r.error) return { ok: false, message: "VirusTotal returned an error (" + r.error + ")." };
    return { ok: true, message: "Key works. VirusTotal is connected." };
  } catch {
    return { ok: false, message: "Could not reach virustotal.com. Check your internet connection." };
  }
}

/** Adds VirusTotal evidence to a report (file or site) and recomputes score + verdict. */
export function applyVt(report, res, kind) {
  report.vt = { kind, ...res };
  if (!res.found) return report;
  const m = res.malicious, s = res.suspicious;
  let w = 0;
  if (kind === "file") w = m >= 5 ? 95 : m >= 2 ? 70 : m === 1 ? 35 : s >= 3 ? 30 : 0;
  else w = m >= 3 ? 90 : m >= 1 ? 40 : s >= 2 ? 25 : 0;
  const label = `${m} of ${res.total} VirusTotal engines flag this ${kind === "file" ? "file" : "domain"}`;
  const f = w
    ? makeFinding("vt-detect", "VirusTotal detections", w, label + (s ? ` (+${s} suspicious)` : "") + ".", null)
    : makeFinding("vt-clean", "VirusTotal: no engine flags this", 0, `${res.total} engines checked; none reported a threat.`, null, "INFO");
  report.findings = report.findings.filter(x => !(w && x.id === "clean"));
  report.findings.push(f);
  report.findings.sort((a, b) => b.weight - a.weight);
  report.riskScore = combineScore(report.findings);
  report.verdict = verdictFor(report.riskScore);
  return report;
}

export async function enrichFile(report, settings) {
  if (!settings.vtApiKey || !settings.vtCheckHashes || !report.sha256 || report.partial || report.metadataOnly) return report;
  const res = await vtLookup("file", report.sha256, { key: settings.vtApiKey, maxWait: 15000 });
  return applyVt(report, res, "file");
}
