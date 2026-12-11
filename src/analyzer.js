// src/analyzer.js — SentinelGuard Pro analysis engine v3.
// Pipeline: filename → magic bytes → structure (PE / ZIP / image trailer / PDF) → entropy → strings/IOCs → URL → score.
import {
  calculateShannonEntropy, entropyMap, digestHex, bytesToLatin1, extractWide, looksLikeText,
  extractHexDump, makeFinding, combineScore, verdictFor
} from "./engine/utils.js";
import {
  matchMagic, RISKY_EXT, EXEC_EXTS, SCRIPT_EXTS, DECOY_EXTS, GENERIC_EXTS, COMPRESSED_EXTS, PACKER_SECTION
} from "./engine/signatures.js";
import { parsePE, parseZip, readZipEntryText, imageTrailer } from "./engine/parsers.js";
import { runRules, extractIOCs } from "./engine/rules.js";
import { urlFindings, analyzeUrl } from "./engine/urlcheck.js";

export { calculateShannonEntropy, analyzeUrl };
export const ENGINE_VERSION = "3.0.0";
const STRING_SCAN_BYTES = 1048576;

function classify(sig, bytes, ext) {
  if (sig) {
    if (sig.cat === "executable") return "binary";
    if (sig.cat === "document") return "office";
    return "media"; // archives/images/media: compressed, strings are noise
  }
  if (looksLikeText(bytes) || SCRIPT_EXTS.has(ext)) return looksLikeText(bytes) ? "script" : "binary";
  return "binary";
}

export async function analyzeBuffer(opts) {
  const t0 = Date.now();
  const {
    filename = "unknown.bin", url = "Local file", contentType = "", totalSize = null,
    partial = false, settings = {}, source = "sandbox", extraFindings = []
  } = opts;
  const bytes = opts.bytes ?? new Uint8Array(opts.arrayBuffer || new ArrayBuffer(0));
  const entropyThreshold = settings.entropyThreshold ?? 7.2;
  const findings = [...extraFindings];
  const add = (...a) => findings.push(makeFinding(...a));

  // ---- 1. Filename -------------------------------------------------------------------------
  const rawName = (filename.split(/[\\/]/).pop() || "unknown.bin");
  const hasRtlo = /[\u202A-\u202E\u2066-\u2069]/.test(rawName);
  const cleanName = rawName.replace(/[\u202A-\u202E\u2066-\u2069]/g, "").trim() || "unknown.bin";
  const lower = cleanName.toLowerCase().replace(/\.(crdownload|part|download)$/, "");
  const parts = lower.split(".");
  const ext = parts.length > 1 ? parts.pop().trim() : "";

  if (hasRtlo) add("name-rtlo", "Right-to-Left Override in filename", 60, "Hidden Unicode control characters reverse the visible text so an executable looks like a harmless file.", "T1036.002");
  if (/\s{5,}\.[a-z0-9]{2,5}$/i.test(rawName)) add("name-padding", "Whitespace padding before extension", 30, "Long runs of spaces push the real extension out of view.", "T1036.007");
  if (parts.length >= 2 && DECOY_EXTS.has(parts[parts.length - 1]) && RISKY_EXT[ext]) {
    add("name-double-ext", "Double extension masquerading", 45, `Executable type (.${ext}) hidden behind decoy extension (.${parts[parts.length - 1]}).`, "T1036.007");
  }
  if (RISKY_EXT[ext]) {
    add("name-risky-ext", `Code-capable file type (.${ext})`, RISKY_EXT[ext], `.${ext} files can run code on the host when opened.`);
  }

  // ---- 2. Magic bytes ----------------------------------------------------------------------
  const hexHeader = Array.from(bytes.slice(0, 16)).map(x => x.toString(16).padStart(2, "0").toUpperCase()).join("");
  const sig = matchMagic(bytes);
  const detectedType = sig ? sig.type : (looksLikeText(bytes) ? "Plain Text / Script" : (bytes.length ? "Unknown / Raw Data" : "Empty / Not Downloaded"));
  const fileClass = classify(sig, bytes, ext);
  const isPE = sig?.cat === "executable" && sig.sig[0] === 0x4d;

  if (sig && ext && !GENERIC_EXTS.has(ext) && !sig.exts.includes(ext)) {
    if (sig.cat === "executable" && !EXEC_EXTS.has(ext)) {
      add("type-spoof-exec", "Executable disguised as another file type", 55, `Header says "${sig.type}" but the name claims .${ext}.`, "T1036");
    } else if (sig.cat === "executable") {
      add("type-mismatch", "Extension does not match executable format", 20, `Header says "${sig.type}" but the extension is .${ext}.`, "T1036");
    } else if (EXEC_EXTS.has(ext) || RISKY_EXT[ext]) {
      add("type-mismatch", "Code-type extension on non-code content", 30, `Named .${ext} but the content is "${sig.type}".`, "T1036");
    } else {
      add("type-mismatch", "File extension does not match content", 20, `Header says "${sig.type}" but the extension is .${ext}.`, "T1036");
    }
  }
  const mime = (contentType || "").split(";")[0].trim().toLowerCase();
  if (mime && sig?.cat === "executable" && /^(image|video|audio)\//.test(mime) || (mime === "application/pdf" && sig?.cat === "executable") || (mime === "text/plain" && sig?.cat === "executable")) {
    add("mime-mismatch", "Server MIME type contradicts content", 50, `Server declared "${mime}" but the bytes are an executable.`, "T1036");
  }

  // ---- 3. Structure ------------------------------------------------------------------------
  let pe = null, zip = null;
  if (isPE) {
    pe = parsePE(bytes, partial);
    if (!pe.valid) {
      add("pe-malformed", "Malformed PE header", 25, pe.reason, "T1027");
    } else {
      const packerSec = pe.sections.find(s => PACKER_SECTION.test(s.name));
      if (packerSec) add("pe-packer", `Packer section "${packerSec.name}"`, 30, "Section names match a known executable packer/protector.", "T1027.002");
      const hot = pe.sections.filter(s => s.exec && s.entropy >= 7.2 && s.rawSize > 2048);
      if (hot.length) add("pe-high-entropy", "High-entropy code section", 20, `${hot.map(s => `${s.name} (${s.entropy})`).join(", ")} looks compressed or encrypted.`, "T1027.002");
      const rwx = pe.sections.filter(s => s.exec && s.write);
      if (rwx.length) add("pe-rwx", "Writable + executable section", 20, `${rwx.map(s => s.name).join(", ")} can be modified and run — typical for self-unpacking code.`, "T1027.002");
      if (pe.entrySection && pe.entrySectionExec === false) add("pe-ep-noexec", "Entry point outside executable section", 20, `Execution starts in "${pe.entrySection}", which is not marked executable.`, "T1027");
      if (pe.sections.some(s => /[^\x20-\x7e]/.test(s.name) || s.name === "")) add("pe-odd-sections", "Unprintable section names", 15, "Section names contain non-ASCII or are blank.", "T1027");
      if (pe.overlay && pe.overlay.size > 4096 && pe.overlay.entropy >= 7.2) add("pe-overlay", "Large encrypted overlay", 15, `${pe.overlay.size.toLocaleString()} bytes appended after the last section (entropy ${pe.overlay.entropy}).`, "T1027.009");
      const now = Date.now() / 1000;
      if (pe.timestamp === 0 || pe.timestamp > now + 86400) add("pe-timestamp", "Suspicious compile timestamp", 10, pe.timestamp === 0 ? "Timestamp is zeroed." : "Timestamp lies in the future — forged or tampered.", "T1027");
      add("pe-info", `${pe.machine} · ${pe.subsystem}${pe.isDll ? " · DLL" : ""}`, 0, `${pe.sections.length} sections, entry point in ${pe.entrySection || "unknown"}. ${pe.signed ? "Contains an Authenticode signature block (validity NOT verified offline)." : "No Authenticode signature block."}`, null, "INFO");
    }
  }

  const isZipFamily = sig && (sig.type.startsWith("ZIP"));
  if (isZipFamily) {
    zip = parseZip(bytes);
    if (zip.valid) {
      const names = zip.entries.map(e => e.name);
      const lowerNames = names.map(n => n.toLowerCase());
      const execIn = names.filter(n => EXEC_EXTS.has(n.toLowerCase().split(".").pop()) && !/^META-INF\//i.test(n));
      const scriptIn = names.filter(n => /\.(bat|cmd|ps1|vbs|vbe|js|jse|wsf|hta|lnk|scr)$/i.test(n));
      const doubleIn = names.filter(n => { const p = n.toLowerCase().split("/").pop().split("."); return p.length >= 3 && DECOY_EXTS.has(p[p.length - 2]) && RISKY_EXT[p[p.length - 1]]; });
      const traversal = names.filter(n => /(^|\/)\.\.(\/|$)/.test(n) || /^[a-z]:[\\/]/i.test(n));
      const ratioBomb = zip.entries.some(e => e.compSize > 0 && e.size / e.compSize > 200 && e.size > 50 * 1048576);
      const isOffice = lowerNames.some(n => n.startsWith("word/") || n.startsWith("xl/") || n.startsWith("ppt/"));
      const isJarOrApk = lowerNames.includes("meta-inf/manifest.mf") || lowerNames.includes("androidmanifest.xml");

      if (execIn.length && !isJarOrApk) add("zip-exec", "Archive contains executables", 30, `${execIn.slice(0, 4).join(", ")}${execIn.length > 4 ? ` (+${execIn.length - 4} more)` : ""}`, "T1204.002");
      if (scriptIn.length && !isOffice) add("zip-script", "Archive contains script / shortcut files", 20, scriptIn.slice(0, 4).join(", "), "T1204.002");
      if (doubleIn.length) add("zip-double-ext", "Double extension inside archive", 40, doubleIn.slice(0, 3).join(", "), "T1036.007");
      if (traversal.length) add("zip-traversal", "Path traversal in archive (Zip Slip)", 50, traversal.slice(0, 3).join(", "), "T1036");
      if (ratioBomb) add("zip-bomb", "Extreme compression ratio (zip bomb)", 40, "An entry expands more than 200× to over 50 MB.", "T1499");
      if (zip.entries.some(e => e.encrypted)) add("zip-encrypted", "Password-protected entries", 20, "Contents cannot be inspected — a common way to dodge scanners.", "T1027");
      if (zip.entries.length > 3000) add("zip-many", "Unusually many entries", 10, `${zip.entries.length} entries.`);
      if (lowerNames.some(n => n.endsWith("vbaproject.bin"))) add("zip-vba", "Embedded VBA macro project", 30, "Office file carries a macro project (vbaProject.bin).", "T1059.005");
      if (isOffice) {
        for (const e of zip.entries.filter(en => /\.rels$/i.test(en.name)).slice(0, 12)) {
          const txt = await readZipEntryText(bytes, e);
          if (/attachedTemplate[^>]*TargetMode="External"|TargetMode="External"[^>]*attachedTemplate/i.test(txt) || /oleObject[^>]*Target="https?:/i.test(txt) || (/Target="https?:\/\/[^"]+\.(dotm?|docm|xlsm|rtf|hta|exe)"/i.test(txt))) {
            add("zip-remote-template", "Remote template / external object link", 45, `${e.name} references a remote resource that Office fetches on open.`, "T1221");
            break;
          }
        }
      }
      if (!findings.some(f => f.id.startsWith("zip-"))) add("zip-info", `${zip.entries.length} archive entries`, 0, "No executables, traversal paths or encrypted entries found.", null, "INFO");
    }
  }

  if (sig && (sig.type === "PNG Image" || sig.type === "JPEG Image") && !partial) {
    const tr = imageTrailer(bytes, sig.type.startsWith("PNG") ? "png" : "jpeg");
    if (tr && tr.trailing > 16) {
      const tail = bytes.subarray(tr.end, tr.end + 8);
      const tailSig = matchMagic(tail);
      if (tailSig && ["executable", "archive"].includes(tailSig.cat)) {
        add("img-polyglot", "Executable/archive hidden after image data", 65, `${tr.trailing.toLocaleString()} extra bytes follow the image and start with "${tailSig.type}" — a polyglot or steganographic dropper.`, "T1027.003");
      } else {
        add("img-trailing", "Hidden data appended to image", 30, `${tr.trailing.toLocaleString()} bytes sit after the end of the image (possible steganography).`, "T1027.003");
      }
    }
    if (tr && tr.bigMeta) add("img-meta", "Oversized text metadata chunk", 15, `A ${tr.bigMeta.toLocaleString()}-byte text chunk can carry hidden payloads.`, "T1027.003");
  }

  // ---- 4. Entropy --------------------------------------------------------------------------
  const entropy = calculateShannonEntropy(bytes);
  const eMap = entropyMap(bytes);
  if (entropy >= entropyThreshold && bytes.length > 1024) {
    const compressed = COMPRESSED_EXTS.has(ext) || (sig && ["archive", "image", "media"].includes(sig.cat)) || sig?.type === "PDF Document";
    if (compressed) {
      add("entropy-normal", "High entropy is normal here", 0, `${entropy}/8.0 is expected for compressed ${sig ? sig.type : "." + ext} content.`, null, "INFO");
    } else if (pe?.valid) {
      /* section-level checks above are more precise */
    } else {
      const w = fileClass === "script" ? 30 : fileClass === "office" ? 25 : 30;
      add("entropy-high", "High Shannon entropy (packed / encrypted)", w, `Entropy ${entropy}/8.0 (limit ${entropyThreshold}) indicates encryption, packing or encoded payload data.`, "T1027");
    }
  }

  // ---- 5. Strings & IOCs ---------------------------------------------------------------------
  const sample = bytes.subarray(0, STRING_SCAN_BYTES);
  const text = bytesToLatin1(sample);
  const wide = fileClass === "binary" || fileClass === "office" ? extractWide(sample) : "";
  const hits = runRules(text, wide, fileClass);
  const matchedIOCs = [];
  for (const { rule, matches } of hits) {
    matchedIOCs.push(rule.label);
    add(rule.id, rule.label, rule.weight, `${rule.detail} (${matches} indicator${matches > 1 ? "s" : ""} matched)`, rule.mitre);
  }
  // Wide-string OLE macro marker (VBA storage names are UTF-16 in the directory).
  if (sig?.type.startsWith("OLE2") && /_VBA_PROJECT|VBA\\?\/?(ThisDocument|Module\d)|\bMacros\b/.test(wide)) {
    add("ole-vba", "Legacy Office file contains VBA macros", 30, "OLE directory lists a VBA project.", "T1059.005");
  }
  // MZ payload embedded in something that is not itself a PE.
  const dos = "This program cannot be run in DOS mode";
  const dosAt = text.indexOf(dos);
  if (!isPE && dosAt > 0 && fileClass !== "media") add("embedded-pe", "Executable embedded in the file", 45, `A DOS/PE stub appears at offset 0x${dosAt.toString(16)} inside a non-executable container.`, "T1027.009");
  if (!isPE && fileClass === "media" && !partial && !zip?.valid) {
    const idx = text.indexOf(dos);
    if (idx > 0 && !findings.some(f => f.id === "img-polyglot")) add("embedded-pe", "Executable embedded in the file", 45, `A DOS/PE stub appears at offset 0x${idx.toString(16)}.`, "T1027.009");
  }
  if (isPE && pe?.valid && (text.split(dos).length - 1) >= 2) add("pe-dropper", "Multiple PE images inside executable", 30, "More than one DOS/PE stub — likely a dropper carrying a second-stage payload.", "T1027.009");

  const iocs = extractIOCs(text);

  // ---- 6. Source URL -------------------------------------------------------------------------
  if (url && /^https?:/i.test(url)) {
    const u = urlFindings(url);
    // Real download links are routinely long and heavily encoded (signed/tracking URLs), so these two are not evidence here.
    findings.push(...u.findings.filter(f => f.id !== "url-long" && f.id !== "url-encoded"));
    if (u.findings.some(f => f.id === "url-ip") && RISKY_EXT[ext]) {
      add("url-ip-exec", "Executable served from a raw IP address", 35, "Code-capable file fetched from an IP instead of a named domain — a common malware-delivery pattern.", "T1105");
    }
  }

  // ---- 7. Score ------------------------------------------------------------------------------
  const riskScore = combineScore(findings);
  const verdict = verdictFor(riskScore);
  if (!findings.some(f => f.weight > 0)) {
    findings.unshift(makeFinding("clean", "Clean static profile", 0, "No spoofing, packing, structural anomalies or malicious indicators were found.", null, "INFO"));
  }
  findings.sort((a, b) => b.weight - a.weight);

  const [sha256, sha1] = await Promise.all([digestHex("SHA-256", bytes), digestHex("SHA-1", bytes)]);
  return {
    id: `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`,
    timestamp: new Date().toISOString(),
    kind: "file", source, engine: ENGINE_VERSION,
    filename: cleanName, displayName: rawName, url,
    sizeBytes: totalSize ?? bytes.length, scannedBytes: bytes.length, partial,
    contentType: mime, sha256, sha1, entropy, entropyMap: eMap, hexHeader, detectedType, fileClass,
    riskScore, verdict, findings, matchedIOCs, iocs,
    pe: pe?.valid ? { machine: pe.machine, subsystem: pe.subsystem, isDll: pe.isDll, signed: pe.signed, entrySection: pe.entrySection, timestamp: pe.timestamp, overlay: pe.overlay, sections: pe.sections.map(({ name, vsize, rawSize, entropy, perms }) => ({ name, vsize, rawSize, entropy, perms })) } : null,
    zip: zip?.valid ? { count: zip.entries.length, entries: zip.entries.slice(0, 40).map(e => ({ name: e.name, size: e.size, encrypted: e.encrypted })) } : null,
    hexDump: extractHexDump(bytes, 160),
    durationMs: Date.now() - t0, action: "none"
  };
}

/** Report for a download we could not read (auth-gated, streaming, blocklisted…). */
export async function analyzeMetadataOnly({ filename, url, settings, extraFindings = [], note }) {
  const r = await analyzeBuffer({ filename, url, bytes: new Uint8Array(0), settings, extraFindings, source: "download" });
  r.findings = r.findings.filter(f => f.id !== "clean");
  if (note) r.findings.unshift(makeFinding("meta-only", "Metadata-only inspection", 0, note, null, "INFO"));
  r.metadataOnly = true;
  return r;
}
