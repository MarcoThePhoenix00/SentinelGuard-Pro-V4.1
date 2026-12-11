// src/engine/parsers.js — lightweight structural parsers (PE, ZIP, PNG/JPEG trailers).
import { calculateShannonEntropy } from "./utils.js";

const MACHINES = { 0x14c: "x86 (i386)", 0x8664: "x64 (AMD64)", 0x1c0: "ARM", 0xaa64: "ARM64", 0x200: "IA-64" };
const SUBSYSTEMS = { 1: "Native", 2: "Windows GUI", 3: "Windows Console", 5: "OS/2", 7: "POSIX", 9: "Windows CE", 10: "EFI App", 14: "Xbox" };

export function parsePE(bytes, partial = false) {
  try {
    if (bytes.length < 64) return { valid: false, reason: "File is shorter than a DOS header." };
    const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const lfanew = dv.getUint32(0x3c, true);
    if (lfanew < 64 || lfanew + 24 > bytes.length) return { valid: false, reason: `e_lfanew (0x${lfanew.toString(16)}) points outside the file.` };
    if (dv.getUint32(lfanew, true) !== 0x4550) return { valid: false, reason: "No 'PE\\0\\0' signature at e_lfanew." };

    const nSec = dv.getUint16(lfanew + 6, true);
    const timestamp = dv.getUint32(lfanew + 8, true);
    const optSize = dv.getUint16(lfanew + 20, true);
    const chars = dv.getUint16(lfanew + 22, true);
    const opt = lfanew + 24;
    const is64 = dv.getUint16(opt, true) === 0x20b;
    const entryPoint = dv.getUint32(opt + 16, true);
    const subsystem = dv.getUint16(opt + 68, true);
    const ddStart = opt + (is64 ? 112 : 96);
    let signed = false;
    if (ddStart + 40 <= bytes.length) signed = dv.getUint32(ddStart + 4 * 8 + 4, true) > 0;

    const sections = [];
    const secTable = opt + optSize;
    if (nSec > 96) return { valid: false, reason: `Implausible section count (${nSec}).` };
    for (let i = 0; i < nSec; i++) {
      const o = secTable + i * 40;
      if (o + 40 > bytes.length) break;
      let name = "";
      for (let k = 0; k < 8 && bytes[o + k]; k++) name += String.fromCharCode(bytes[o + k]);
      const vsize = dv.getUint32(o + 8, true);
      const va = dv.getUint32(o + 12, true);
      const rawSize = dv.getUint32(o + 16, true);
      const rawPtr = dv.getUint32(o + 20, true);
      const flags = dv.getUint32(o + 36, true);
      let entropy = null;
      if (rawSize > 0 && rawPtr < bytes.length) {
        entropy = calculateShannonEntropy(bytes.subarray(rawPtr, Math.min(bytes.length, rawPtr + Math.min(rawSize, 2097152))));
      }
      sections.push({
        name, vsize, va, rawSize, rawPtr, entropy,
        exec: !!(flags & 0x20000000) || !!(flags & 0x20),
        write: !!(flags & 0x80000000),
        read: !!(flags & 0x40000000),
        perms: `${flags & 0x40000000 ? "R" : "-"}${flags & 0x80000000 ? "W" : "-"}${flags & 0x20000000 ? "X" : "-"}`
      });
    }

    const entrySection = sections.find(s => entryPoint >= s.va && entryPoint < s.va + Math.max(s.vsize, s.rawSize)) || null;
    let overlay = null;
    if (!partial && sections.length) {
      const end = Math.max(...sections.map(s => s.rawPtr + s.rawSize));
      if (end < bytes.length) {
        overlay = { offset: end, size: bytes.length - end, entropy: calculateShannonEntropy(bytes.subarray(end, Math.min(bytes.length, end + 2097152))) };
      }
    }
    return {
      valid: true, is64, machine: MACHINES[dv.getUint16(lfanew + 4, true)] || `0x${dv.getUint16(lfanew + 4, true).toString(16)}`,
      isDll: !!(chars & 0x2000), subsystem: SUBSYSTEMS[subsystem] || String(subsystem),
      timestamp, entryPoint, entrySection: entrySection ? entrySection.name : null, entrySectionExec: entrySection ? entrySection.exec : null,
      signed, sections, overlay
    };
  } catch (e) {
    return { valid: false, reason: "Header truncated or unreadable." };
  }
}

export function parseZip(bytes) {
  try {
    const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    let eocd = -1;
    for (let i = bytes.length - 22; i >= Math.max(0, bytes.length - 65557); i--) {
      if (dv.getUint32(i, true) === 0x06054b50) { eocd = i; break; }
    }
    if (eocd < 0) return { valid: false, reason: "No end-of-central-directory record (file may be truncated)." };
    const total = dv.getUint16(eocd + 10, true);
    const cdOffset = dv.getUint32(eocd + 16, true);
    if (cdOffset >= bytes.length) return { valid: false, reason: "Central directory offset is out of range." };
    const entries = [];
    let p = cdOffset;
    while (p + 46 <= bytes.length && dv.getUint32(p, true) === 0x02014b50 && entries.length < 5000) {
      const flags = dv.getUint16(p + 8, true);
      const method = dv.getUint16(p + 10, true);
      const compSize = dv.getUint32(p + 20, true);
      const size = dv.getUint32(p + 24, true);
      const nameLen = dv.getUint16(p + 28, true);
      const extraLen = dv.getUint16(p + 30, true);
      const commentLen = dv.getUint16(p + 32, true);
      const offset = dv.getUint32(p + 42, true);
      const name = new TextDecoder("utf-8", { fatal: false }).decode(bytes.subarray(p + 46, p + 46 + nameLen));
      entries.push({ name, encrypted: !!(flags & 1), method, compSize, size, offset });
      p += 46 + nameLen + extraLen + commentLen;
    }
    return { valid: true, declared: total, entries };
  } catch (e) {
    return { valid: false, reason: "Unreadable ZIP structure." };
  }
}

async function inflateRaw(data, limit) {
  const stream = new Blob([data]).stream().pipeThrough(new DecompressionStream("deflate-raw"));
  const reader = stream.getReader();
  const chunks = [];
  let total = 0;
  for (;;) {
    const { value, done } = await reader.read();
    if (done) break;
    chunks.push(value);
    total += value.length;
    if (total >= limit) { await reader.cancel(); break; }
  }
  const out = new Uint8Array(total);
  let o = 0;
  for (const c of chunks) { out.set(c, o); o += c.length; }
  return out;
}

/** Reads (and inflates) one small ZIP entry as text. Returns "" on any problem. */
export async function readZipEntryText(bytes, entry, limit = 65536) {
  try {
    const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    const o = entry.offset;
    if (dv.getUint32(o, true) !== 0x04034b50 || entry.encrypted || entry.compSize > 1048576) return "";
    const start = o + 30 + dv.getUint16(o + 26, true) + dv.getUint16(o + 28, true);
    const raw = bytes.subarray(start, start + entry.compSize);
    const data = entry.method === 0 ? raw : entry.method === 8 ? await inflateRaw(raw, limit) : null;
    return data ? new TextDecoder("utf-8", { fatal: false }).decode(data.subarray(0, limit)) : "";
  } catch {
    return "";
  }
}

/** Bytes that sit after the logical end of a PNG/JPEG — classic steganography / polyglot carrier. */
export function imageTrailer(bytes, kind) {
  if (kind === "png") {
    let pos = 8;
    const dv = new DataView(bytes.buffer, bytes.byteOffset, bytes.byteLength);
    let bigMeta = 0;
    while (pos + 12 <= bytes.length) {
      const len = dv.getUint32(pos, false);
      const type = String.fromCharCode(bytes[pos + 4], bytes[pos + 5], bytes[pos + 6], bytes[pos + 7]);
      if (!/^[A-Za-z]{4}$/.test(type) || pos + 12 + len > bytes.length) return null;
      if (/^(tEXt|zTXt|iTXt)$/.test(type) && len > 4096) bigMeta = Math.max(bigMeta, len);
      pos += 12 + len;
      if (type === "IEND") return { end: pos, trailing: bytes.length - pos, bigMeta };
    }
    return null;
  }
  if (kind === "jpeg") {
    for (let i = bytes.length - 2; i > 2; i--) {
      if (bytes[i] === 0xff && bytes[i + 1] === 0xd9) return { end: i + 2, trailing: bytes.length - (i + 2), bigMeta: 0 };
    }
  }
  return null;
}
