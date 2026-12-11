// forensic/report.js — full forensic report for one scan record.
import { getLogs, getSettings, saveSettings } from "../shared/store.js";
import { $, esc, fmtBytes, icon, hydrateIcons, LOGO_SVG, applyTheme, badge, toast, copyText, gaugeSVG, entropyStripSVG, download, riskVar } from "../shared/ui.js";
import { mitreUrl, MITRE_NAMES } from "../src/engine/signatures.js";
import { registeredDomain } from "../src/engine/urlcheck.js";

const defang = s => String(s).replace(/^http/i, "hxxp").replace(/\./g, "[.]");

init();

async function init() {
  $("#logo").innerHTML = LOGO_SVG;
  hydrateIcons();
  const settings = await getSettings();
  applyTheme(settings.theme);
  const id = new URLSearchParams(location.search).get("id");
  const logs = await getLogs();
  const r = logs.find(l => l.id === id) || logs[0];
  if (!r) { $("#app").innerHTML = `<div class="empty"><strong>No forensic record found</strong>Scan a file from the popup or wait for a download to be intercepted.</div>`; return; }
  document.title = `${r.filename} — SentinelGuard Pro report`;
  render(r);
  $("#printBtn").addEventListener("click", () => window.print());
  $("#jsonBtn").addEventListener("click", () => download(`SentinelGuard_${r.filename.replace(/[^\w.-]+/g, "_")}.json`, JSON.stringify(r, null, 2), "application/json"));
}

function summary(r) {
  const real = r.findings.filter(f => f.weight > 0);
  const act = r.action === "blocked" ? "The download was cancelled and removed. " : "";
  if (!real.length) return `${act}No spoofing, packing, structural anomalies or malicious indicators were found by the static engine. Static analysis cannot prove a file is safe — only that nothing known was detected.`;
  const n = real.length;
  return `${act}${n} independent indicator${n > 1 ? "s" : ""} contributed to this score. The strongest is “${real[0].rule}”. Review the breakdown below before opening the file.`;
}

function render(r) {
  const real = r.findings.filter(f => f.weight > 0);
  const when = new Date(r.timestamp).toLocaleString();
  const mitres = [...new Set(r.findings.map(f => f.mitre).filter(Boolean))];

  $("#app").innerHTML = `
  <section class="card hero">
    <div>${gaugeSVG(r.riskScore, { label: "risk score / 100" })}</div>
    <div>
      <div>${badge(r.verdict)} ${r.action === "blocked" ? `<span class="badge MALICIOUS">Download blocked</span>` : ""} ${r.metadataOnly ? `<span class="pill">Metadata only</span>` : ""}</div>
      <h2>${esc(r.filename)}</h2>
      <div class="muted">${esc(r.detectedType)} · ${fmtBytes(r.sizeBytes)} · scanned ${esc(when)}</div>
      <p class="summary">${esc(summary(r))}</p>
      <div class="chips-row">${mitres.map(m => `<a class="mitre" href="${mitreUrl(m)}" target="_blank" rel="noopener" title="${esc(MITRE_NAMES[m] || "")}">${esc(m)}${MITRE_NAMES[m] ? " · " + esc(MITRE_NAMES[m]) : ""}</a>`).join("") || `<span class="muted small">No ATT&amp;CK techniques triggered.</span>`}</div>
    </div>
  </section>

  <div class="grid2">
    <div class="stack">
      <section class="card"><h3>Findings <span class="muted">${real.length} scoring · ${r.findings.length - real.length} informational</span></h3>
        <div class="findings">${r.findings.map(f => `<div class="finding ${f.severity}"><div class="t"><span class="sev ${f.severity}">${f.severity}</span>${esc(f.rule)}${f.mitre ? `<a class="mitre" href="${mitreUrl(f.mitre)}" target="_blank" rel="noopener">${esc(f.mitre)}</a>` : ""}${f.weight ? `<span class="muted small mono">+${f.weight}</span>` : ""}</div><div class="d">${esc(f.detail)}</div></div>`).join("")}</div>
      </section>

      <section class="card"><h3>Score breakdown <span class="muted">how ${r.riskScore}/100 was reached</span></h3>
        ${real.length ? `<div class="contrib">${real.map(f => `<div class="contrib-row"><span class="nm" title="${esc(f.rule)}">${esc(f.rule)}</span><div class="bar-bg"><div class="bar-fg" style="width:${f.weight}%;background:${riskVar(f.weight * 1.3)}"></div></div><b class="mono">${f.weight}</b></div>`).join("")}</div>` : `<div class="muted">No scoring findings.</div>`}
        <div class="formula mono">risk = 100 × (1 − Π(1 − weightᵢ/100)) = ${r.riskScore} &nbsp;·&nbsp; Safe &lt; 30 ≤ Suspicious &lt; 65 ≤ Malicious</div>
      </section>

      <section class="card"><h3>Entropy map <span class="muted">overall ${r.entropy} / 8.0 bits per byte</span></h3>
        ${r.partial ? `<div class="note">${icon("alert", 15)}Only the first ${fmtBytes(r.scannedBytes)} of ${fmtBytes(r.sizeBytes)} were analysed.</div>` : ""}
        ${entropyStripSVG(r.entropyMap)}
        <div class="scale"><span>start of file</span><span>dashed line = alert threshold 7.2</span><span>end</span></div>
        <p class="muted small" style="margin-top:8px">Plain text and code sit around 4–6, compressed media and archives near 8. Packed or encrypted malware shows a sustained high plateau inside a file type that should not be compressed.</p>
      </section>

      ${r.pe ? peCard(r.pe) : ""}
      ${r.zip ? zipCard(r.zip) : ""}

      <section class="card"><h3>Header hex dump <span class="muted">first 160 bytes</span></h3><pre class="hex">${esc(r.hexDump || "No binary data captured.")}</pre></section>
    </div>

    <div class="stack">
      <section class="card"><h3>Artifact identity</h3>
        <dl class="kv">
          <dt>Name</dt><dd class="mono">${esc(r.filename)}</dd>
          <dt>True type</dt><dd>${esc(r.detectedType)}</dd>
          <dt>Magic bytes</dt><dd class="mono">${esc(r.hexHeader || "n/a")}</dd>
          <dt>Server MIME</dt><dd class="mono">${esc(r.contentType || "not provided")}</dd>
          <dt>Size</dt><dd>${r.sizeBytes.toLocaleString()} bytes (${fmtBytes(r.sizeBytes)})</dd>
          <dt>Source</dt><dd>${esc(r.source || "n/a")}</dd>
          <dt>Origin URL</dt><dd class="mono">${/^https?:/i.test(r.url) ? esc(defang(r.url)) : esc(r.url)}</dd>
          <dt>Scan time</dt><dd>${r.durationMs ?? "—"} ms · engine v${esc(r.engine || "?")}</dd>
        </dl>
      </section>

      <section class="card"><h3>Cryptographic hashes</h3>
        ${[["SHA-256", r.sha256], ["SHA-1", r.sha1]].filter(h => h[1]).map(([n, v]) => `<div style="margin-bottom:9px"><div class="muted small">${n}${r.partial ? " (of scanned portion)" : ""}</div><div class="hash"><code class="mono">${esc(v)}</code><button class="icon-btn" data-copy="${esc(v)}" title="Copy ${n}" aria-label="Copy ${n}">${icon("copy", 14)}</button></div></div>`).join("")}
        <a class="btn sm" href="https://www.virustotal.com/gui/file/${esc(r.sha256)}" target="_blank" rel="noopener">${icon("external", 13)}Look up hash on VirusTotal</a>
        <p class="muted small" style="margin-top:7px">Only the hash is sent when you click — never the file.</p>
      </section>

      <section class="card"><h3>VirusTotal</h3>${vtCard(r)}</section>

      <section class="card"><h3>Indicators of compromise</h3>${iocCard(r)}</section>

      ${/^https?:/i.test(r.url) ? `<section class="card"><h3>Source policy</h3><div class="row-actions" style="display:flex;gap:8px;flex-wrap:wrap"><button class="btn sm" id="trustBtn">${icon("check", 13)}Trust this site</button><button class="btn sm danger" id="blockBtn">${icon("ban", 13)}Block this site</button></div></section>` : ""}
    </div>
  </div>`;

  document.querySelectorAll("[data-copy]").forEach(b => b.addEventListener("click", () => copyText(b.dataset.copy, "Hash copied")));
  $("#trustBtn")?.addEventListener("click", async () => { const d = registeredDomain(new URL(r.url).hostname); const s = await getSettings(); await saveSettings({ whitelistedDomains: [...new Set([...s.whitelistedDomains, d])], blockedDomains: s.blockedDomains.filter(x => x !== d) }); toast(`${d} is now trusted`); });
  $("#blockBtn")?.addEventListener("click", async () => { const d = registeredDomain(new URL(r.url).hostname); const s = await getSettings(); await saveSettings({ blockedDomains: [...new Set([...s.blockedDomains, d])], whitelistedDomains: s.whitelistedDomains.filter(x => x !== d) }); toast(`${d} is now blocked`); });
}

function iocCard(r) {
  const { urls = [], ips = [], domains = [] } = r.iocs || {};
  if (!urls.length && !ips.length && !domains.length) return `<div class="muted small">No URLs, IP addresses or domains were extracted from the file's strings.</div>`;
  const list = (title, arr) => arr.length ? `<div><div class="muted small" style="margin:6px 0 3px">${title} (${arr.length})</div><div class="ioc-list">${arr.map(x => `<code>${esc(defang(x))}</code>`).join("")}</div></div>` : "";
  return list("URLs", urls.slice(0, 10)) + list("IP addresses", ips) + list("Domains", domains.slice(0, 10)) + `<p class="muted small" style="margin-top:8px">Values are defanged (hxxp, [.]) so they cannot be clicked by accident.</p>`;
}

function peCard(pe) {
  return `<section class="card"><h3>Windows PE structure <span class="muted">${esc(pe.machine)} · ${esc(pe.subsystem)}${pe.isDll ? " · DLL" : ""}${pe.signed ? " · signature block present" : ""}</span></h3>
  <div class="tbl-wrap"><table><thead><tr><th>Section</th><th>Perms</th><th>Virtual size</th><th>Raw size</th><th>Entropy</th></tr></thead><tbody>
  ${pe.sections.map(s => `<tr><td class="mono">${esc(s.name || "(blank)")}</td><td class="mono">${esc(s.perms)}</td><td>${fmtBytes(s.vsize)}</td><td>${fmtBytes(s.rawSize)}</td><td class="mono" style="color:${s.entropy >= 7.2 ? "var(--danger)" : s.entropy >= 6.5 ? "var(--warn)" : "var(--safe)"}">${s.entropy ?? "—"}</td></tr>`).join("")}
  </tbody></table></div>
  ${pe.overlay ? `<p class="muted small" style="margin-top:8px">Overlay: ${fmtBytes(pe.overlay.size)} appended after the last section (entropy ${pe.overlay.entropy}).</p>` : ""}</section>`;
}
function zipCard(z) {
  return `<section class="card"><h3>Archive contents <span class="muted">${z.count} entries${z.entries.length < z.count ? ` (first ${z.entries.length} shown)` : ""}</span></h3>
  <div class="tbl-wrap"><table><thead><tr><th>Entry</th><th>Size</th><th></th></tr></thead><tbody>
  ${z.entries.map(e => `<tr><td class="mono">${esc(e.name)}</td><td>${fmtBytes(e.size)}</td><td>${e.encrypted ? icon("lock", 14) : ""}</td></tr>`).join("")}
  </tbody></table></div></section>`;
}

function vtCard(r) {
  const v = r.vt;
  if (v?.found) return `<div style="font-size:22px;font-weight:700;color:${v.malicious ? "var(--danger)" : "var(--safe)"}">${v.malicious} / ${v.total}</div><div class="muted small">antivirus engines flag this file${v.suspicious ? ` (+${v.suspicious} suspicious)` : ""}.</div><a class="btn sm" style="margin-top:9px" href="${esc(v.link)}" target="_blank" rel="noopener">${icon("external", 13)}Open full VirusTotal report</a>`;
  if (v?.found === false) return `<div class="muted small">VirusTotal has never seen this exact file. That is normal for new or private files and is not proof it is safe.</div>`;
  if (v?.error === "bad-key") return `<div class="muted small">VirusTotal rejected the API key. Fix it in Settings.</div>`;
  if (v?.skipped === "rate" || v?.error === "quota") return `<div class="muted small">VirusTotal's free limit was reached, so this file was checked locally only.</div>`;
  return `<div class="muted small">Not checked. Add a free VirusTotal API key in Settings to compare every scanned file's hash with 70+ antivirus engines.</div>`;
}
