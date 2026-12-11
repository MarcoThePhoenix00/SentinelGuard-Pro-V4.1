// shared/store.js — settings, logs and stats persisted in chrome.storage.local.
export const DEFAULT_SETTINGS = {
  protectionEnabled: true,
  mode: "balanced",            // monitor | balanced | strict
  autoBlockMalicious: true,
  entropyThreshold: 7.2,
  maxScanMB: 16,
  timeoutSec: 15,
  notifications: true,
  notifyOnSafe: false,
  autoOpenReport: false,
  theme: "auto",               // auto | dark | light
  whitelistedDomains: ["github.com", "microsoft.com", "google.com"],
  blockedDomains: [],
  maxLogs: 200,
  siteCheckEnabled: true,      // check every website you open and show a badge on the icon
  vtApiKey: "",                // VirusTotal API key (optional, free tier is enough)
  vtCheckSites: true,
  vtCheckHashes: true
};

export const MODES = {
  monitor:  { label: "Monitor",  blurb: "Scan and log everything. Never cancels a download.", blockAt: null },
  balanced: { label: "Balanced", blurb: "Cancels and deletes downloads scored Malicious (65+).", blockAt: 65 },
  strict:   { label: "Strict",   blurb: "Also blocks Suspicious downloads (45+). Best for shared or lab machines.", blockAt: 45 }
};

export const EMPTY_STATS = { totalScanned: 0, threatsBlocked: 0, suspiciousFlagged: 0, skippedTrusted: 0, bytesScanned: 0, sitesChecked: 0 };

export function blockThreshold(settings) {
  if (!settings.autoBlockMalicious) return null;
  const mode = MODES[settings.mode] || MODES.balanced;
  return mode.blockAt; // null in Monitor mode: never block
}

export async function getSettings() {
  const { settings } = await chrome.storage.local.get("settings");
  return { ...DEFAULT_SETTINGS, ...(settings || {}) };
}
export async function saveSettings(patch) {
  const next = { ...(await getSettings()), ...patch };
  await chrome.storage.local.set({ settings: next });
  return next;
}
export async function getLogs() {
  const { scanLogs = [] } = await chrome.storage.local.get("scanLogs");
  return scanLogs;
}
export async function getStats() {
  const { stats } = await chrome.storage.local.get("stats");
  return { ...EMPTY_STATS, ...(stats || {}) };
}
export function hostMatches(urlOrHost, list = []) {
  let host = urlOrHost;
  try { host = new URL(urlOrHost).hostname; } catch { /* already a host */ }
  host = host.toLowerCase();
  return list.some(d => host === d || host.endsWith("." + d));
}
export function cleanDomainList(text) {
  return [...new Set(text.split(/[\n,]/).map(d => d.trim().toLowerCase().replace(/^https?:\/\//, "").replace(/\/.*$/, "")).filter(Boolean))];
}
