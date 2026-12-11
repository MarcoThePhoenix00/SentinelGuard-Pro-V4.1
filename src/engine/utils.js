// src/engine/utils.js — pure helpers shared by the engine and every UI page.

export function calculateShannonEntropy(bytes) {
  if (!bytes || bytes.length === 0) return 0;
  const freq = new Uint32Array(256);
  for (let i = 0; i < bytes.length; i++) freq[bytes[i]]++;
  let e = 0;
  const n = bytes.length;
  for (let i = 0; i < 256; i++) {
    if (freq[i]) {
      const p = freq[i] / n;
      e -= p * Math.log2(p);
    }
  }
  return Number(e.toFixed(3));
}

/** Entropy of consecutive blocks — drives the "entropy map" widget. */
export function entropyMap(bytes, blocks = 48) {
  if (!bytes.length) return [];
  const size = Math.max(256, Math.ceil(bytes.length / blocks));
  const out = [];
  for (let i = 0; i < bytes.length && out.length < blocks; i += size) {
    out.push(calculateShannonEntropy(bytes.subarray(i, i + size)));
  }
  return out;
}

export async function digestHex(algo, bytes) {
  const buf = await crypto.subtle.digest(algo, bytes);
  return Array.from(new Uint8Array(buf)).map(b => b.toString(16).padStart(2, "0")).join("");
}

export function bytesToLatin1(bytes, max = bytes.length) {
  const n = Math.min(bytes.length, max);
  let out = "";
  for (let i = 0; i < n; i += 8192) {
    out += String.fromCharCode.apply(null, bytes.subarray(i, Math.min(n, i + 8192)));
  }
  return out;
}

/** Pulls UTF-16LE ASCII runs (how Windows/Office binaries store many strings). */
export function extractWide(bytes, max = 1048576) {
  const n = Math.min(bytes.length, max);
  const out = [];
  let run = 0;
  for (let i = 0; i + 1 < n;) {
    const b = bytes[i];
    if (bytes[i + 1] === 0 && b >= 32 && b < 127) {
      out.push(String.fromCharCode(b));
      i += 2;
      run++;
    } else {
      if (run >= 4) out.push("\n");
      run = 0;
      i++;
    }
  }
  return out.join("");
}

export function looksLikeText(bytes) {
  const n = Math.min(bytes.length, 4096);
  if (!n) return false;
  let printable = 0;
  for (let i = 0; i < n; i++) {
    const b = bytes[i];
    if (b === 0) return false;
    if (b === 9 || b === 10 || b === 13 || (b >= 32 && b < 127) || b >= 160) printable++;
  }
  return printable / n > 0.95;
}

export function extractHexDump(bytes, maxBytes = 160) {
  const slice = bytes.slice(0, maxBytes);
  const lines = [];
  for (let i = 0; i < slice.length; i += 16) {
    const chunk = slice.slice(i, i + 16);
    const off = i.toString(16).padStart(4, "0").toUpperCase();
    const hex = Array.from(chunk).map(b => b.toString(16).padStart(2, "0").toUpperCase()).join(" ").padEnd(47, " ");
    const asc = Array.from(chunk).map(b => (b >= 32 && b <= 126 ? String.fromCharCode(b) : ".")).join("");
    lines.push(`${off}  ${hex}  |${asc}|`);
  }
  return lines.join("\n");
}

const CRC_TABLE = (() => {
  const t = new Uint32Array(256);
  for (let n = 0; n < 256; n++) {
    let c = n;
    for (let k = 0; k < 8; k++) c = c & 1 ? 0xedb88320 ^ (c >>> 1) : c >>> 1;
    t[n] = c >>> 0;
  }
  return t;
})();
export function crc32(bytes) {
  let c = 0xffffffff;
  for (let i = 0; i < bytes.length; i++) c = CRC_TABLE[(c ^ bytes[i]) & 255] ^ (c >>> 8);
  return (c ^ 0xffffffff) >>> 0;
}

export function escapeHtml(v) {
  return String(v ?? "").replace(/[&<>"']/g, c => ({ "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[c]));
}

export function formatBytes(n) {
  if (n == null) return "—";
  if (n < 1024) return `${n} B`;
  const u = ["KB", "MB", "GB", "TB"];
  let i = -1;
  do { n /= 1024; i++; } while (n >= 1024 && i < u.length - 1);
  return `${n.toFixed(n >= 100 ? 0 : 1)} ${u[i]}`;
}

/** Findings carry a weight 0–100. Severity is derived from it so the two never disagree. */
export function severityFor(w) {
  if (w >= 50) return "CRITICAL";
  if (w >= 30) return "HIGH";
  if (w >= 15) return "MEDIUM";
  if (w > 0) return "LOW";
  return "INFO";
}

/** Noisy-OR: independent signals reinforce each other but can never exceed 100. */
export function combineScore(findings) {
  let safe = 1;
  for (const f of findings) safe *= 1 - Math.min(100, Math.max(0, f.weight || 0)) / 100;
  return Math.round((1 - safe) * 100);
}

export function verdictFor(score) {
  if (score >= 65) return "MALICIOUS";
  if (score >= 30) return "SUSPICIOUS";
  return "SAFE";
}

export function makeFinding(id, rule, weight, detail, mitre = null, severity = null) {
  return { id, rule, weight, severity: severity || severityFor(weight), detail, mitre };
}
