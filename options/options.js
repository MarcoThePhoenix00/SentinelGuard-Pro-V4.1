// options/options.js — autosaving settings page.
import { getSettings, saveSettings, DEFAULT_SETTINGS, cleanDomainList } from "../shared/store.js";
import { $, $$, hydrateIcons, LOGO_SVG, applyTheme, toast, download } from "../shared/ui.js";

init();

async function init() {
  $("#logo").innerHTML = LOGO_SVG;
  hydrateIcons();
  await load();

  $$("[data-key]").forEach(el => el.addEventListener("change", async () => {
    const k = el.dataset.key;
    let v = el.type === "checkbox" ? el.checked : el.type === "range" || el.tagName === "SELECT" && /^\d/.test(el.value) ? Number(el.value) : el.value;
    const next = await saveSettings({ [k]: v });
    if (k === "theme") applyTheme(next.theme);
    toast("Saved");
  }));
  $("#entropyThreshold").addEventListener("input", e => { $("#entVal").textContent = Number(e.target.value).toFixed(1); });
  $$('input[name="mode"]').forEach(r => r.addEventListener("change", async () => { await saveSettings({ mode: r.value }); toast("Mode saved"); }));

  $("#saveDomains").addEventListener("click", async () => {
    const white = cleanDomainList($("#whitelist").value);
    const black = cleanDomainList($("#blocklist").value).filter(d => !white.includes(d));
    await saveSettings({ whitelistedDomains: white, blockedDomains: black });
    await load(); toast("Domain lists saved");
  });

  const vtMsg = (text, ok) => { const el = $("#vtStatus"); el.textContent = text; el.className = "small " + (ok ? "ok" : "bad"); };
  $("#vtSave").addEventListener("click", async () => {
    const key = $("#vtKey").value.trim();
    await saveSettings({ vtApiKey: key });
    vtMsg(key ? "Key saved. Checking it…" : "Key removed — VirusTotal is off.", !!key);
    if (key) { const r = await chrome.runtime.sendMessage({ type: "TEST_VT_KEY", key }); vtMsg(r.message, r.ok); }
  });
  $("#vtTest").addEventListener("click", async () => {
    vtMsg("Testing…", true);
    const r = await chrome.runtime.sendMessage({ type: "TEST_VT_KEY", key: $("#vtKey").value.trim() });
    vtMsg(r.message, r.ok);
  });
  $("#dashBtn").addEventListener("click", () => { location.href = chrome.runtime.getURL("dashboard/dashboard.html"); });
  $("#exportSettings").addEventListener("click", async () => download("SentinelGuard_settings.json", JSON.stringify(await getSettings(), null, 2), "application/json"));
  $("#importSettings").addEventListener("click", () => $("#importFile").click());
  $("#importFile").addEventListener("change", async e => {
    const f = e.target.files[0]; if (!f) return;
    try {
      const data = JSON.parse(await f.text());
      const clean = {};
      for (const k of Object.keys(DEFAULT_SETTINGS)) if (k in data && typeof data[k] === typeof DEFAULT_SETTINGS[k]) clean[k] = data[k];
      await saveSettings(clean); await load(); toast("Settings imported");
    } catch { toast("That file is not a valid settings export"); }
    e.target.value = "";
  });
  $("#resetSettings").addEventListener("click", async () => {
    if (!confirm("Reset all settings to their defaults?")) return;
    await chrome.storage.local.set({ settings: { ...DEFAULT_SETTINGS } }); await load(); toast("Defaults restored");
  });
  $("#clearHistory").addEventListener("click", async () => {
    if (!confirm("Delete all scan history and statistics?")) return;
    await chrome.runtime.sendMessage({ type: "CLEAR_LOGS" }); toast("History cleared");
  });
}

async function load() {
  const s = await getSettings();
  applyTheme(s.theme);
  $$("[data-key]").forEach(el => { const v = s[el.dataset.key]; if (el.type === "checkbox") el.checked = !!v; else el.value = v; });
  $("#vtKey").value = s.vtApiKey || "";
  const { vtDaily } = await chrome.storage.local.get("vtDaily");
  if (s.vtApiKey && vtDaily && vtDaily.day === new Date().toISOString().slice(0, 10)) { const el = $("#vtStatus"); el.textContent = `VirusTotal lookups used today: ${vtDaily.count} of 500`; el.className = "small muted"; }
  $("#entVal").textContent = Number(s.entropyThreshold).toFixed(1);
  $$('input[name="mode"]').forEach(r => { r.checked = r.value === s.mode; });
  $("#whitelist").value = s.whitelistedDomains.join("\n");
  $("#blocklist").value = s.blockedDomains.join("\n");
}
