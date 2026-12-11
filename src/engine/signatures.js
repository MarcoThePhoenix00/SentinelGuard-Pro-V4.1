// src/engine/signatures.js — file-type knowledge: magic bytes, extension policy, MITRE names.

const b = (hex) => hex.match(/../g).map(h => parseInt(h, 16));

// cat: executable | archive | document | image | media | script | data
export const MAGIC = [
  { sig: b("4D5A"), type: "Windows Executable (PE/EXE/DLL)", cat: "executable", exts: ["exe", "dll", "scr", "sys", "com", "cpl", "ocx", "drv", "efi", "xll", "pif"] },
  { sig: b("7F454C46"), type: "Linux ELF Binary", cat: "executable", exts: ["elf", "bin", "so", "out", "ko", "run", "o"] },
  { sig: b("CFFAEDFE"), type: "Mach-O Binary (macOS)", cat: "executable", exts: ["macho", "dylib", "bin", "out", "o"] },
  { sig: b("CAFEBABE"), type: "Java Class / Mach-O Fat Binary", cat: "executable", exts: ["class", "bin", "dylib"] },
  { sig: b("4C0000000114020000000000C000000000000046"), type: "Windows Shortcut (LNK)", cat: "executable", exts: ["lnk"] },
  { sig: b("0061736D"), type: "WebAssembly Module", cat: "executable", exts: ["wasm"] },
  { sig: b("504B0304"), type: "ZIP / Office OpenXML / JAR / APK", cat: "archive", exts: ["zip", "docx", "xlsx", "pptx", "docm", "xlsm", "pptm", "dotx", "xltx", "potx", "jar", "war", "apk", "aab", "odt", "ods", "odp", "epub", "xpi", "crx", "vsix", "whl", "nupkg", "msix", "appx", "ipa", "kmz", "xapk", "zipx", "sketch", "pages", "numbers", "key", "3mf", "sb3"] },
  { sig: b("504B0506"), type: "ZIP Archive (empty)", cat: "archive", exts: ["zip", "docx", "xlsx", "pptx", "jar", "apk"] },
  { sig: b("D0CF11E0A1B11AE1"), type: "OLE2 Compound (Legacy Office / MSI)", cat: "document", exts: ["doc", "xls", "ppt", "msi", "msp", "msg", "vsd", "pub", "dot", "xlt", "pot", "mpp", "wiz"] },
  { sig: b("25504446"), type: "PDF Document", cat: "document", exts: ["pdf", "ai"] },
  { sig: b("7B5C72746631"), type: "Rich Text Format (RTF)", cat: "document", exts: ["rtf", "doc"] },
  { sig: b("526172211A07"), type: "RAR Archive", cat: "archive", exts: ["rar"] },
  { sig: b("377ABCAF271C"), type: "7-Zip Archive", cat: "archive", exts: ["7z"] },
  { sig: b("1F8B08"), type: "GZIP Archive", cat: "archive", exts: ["gz", "tgz", "svgz"] },
  { sig: b("425A68"), type: "BZIP2 Archive", cat: "archive", exts: ["bz2", "tbz2"] },
  { sig: b("FD377A585A00"), type: "XZ Archive", cat: "archive", exts: ["xz", "txz"] },
  { sig: b("4D534346"), type: "Microsoft Cabinet (CAB)", cat: "archive", exts: ["cab"] },
  { sig: b("7573746172"), offset: 257, type: "TAR Archive", cat: "archive", exts: ["tar"] },
  { sig: b("4344303031"), offset: 32769, type: "ISO 9660 Disc Image", cat: "archive", exts: ["iso"] },
  { sig: b("89504E470D0A1A0A"), type: "PNG Image", cat: "image", exts: ["png", "apng"] },
  { sig: b("FFD8FF"), type: "JPEG Image", cat: "image", exts: ["jpg", "jpeg", "jfif", "jpe"] },
  { sig: b("47494638"), type: "GIF Image", cat: "image", exts: ["gif"] },
  { sig: b("57454250"), offset: 8, type: "WebP Image", cat: "image", exts: ["webp"] },
  { sig: b("00000100"), type: "Windows Icon (ICO)", cat: "image", exts: ["ico"] },
  { sig: b("66747970"), offset: 4, type: "MP4 / QuickTime / HEIF Container", cat: "media", exts: ["mp4", "m4v", "m4a", "mov", "3gp", "3g2", "heic", "heif", "avif", "f4v", "m4b"] },
  { sig: b("1A45DFA3"), type: "Matroska / WebM Video", cat: "media", exts: ["mkv", "webm", "mka"] },
  { sig: b("41564920"), offset: 8, type: "AVI Video", cat: "media", exts: ["avi"] },
  { sig: b("57415645"), offset: 8, type: "WAV Audio", cat: "media", exts: ["wav"] },
  { sig: b("494433"), type: "MP3 Audio (ID3)", cat: "media", exts: ["mp3"] },
  { sig: b("4F676753"), type: "Ogg Container", cat: "media", exts: ["ogg", "oga", "ogv", "opus"] },
  { sig: b("664C6143"), type: "FLAC Audio", cat: "media", exts: ["flac"] },
  { sig: b("53514C69746520666F726D6174203300"), type: "SQLite Database", cat: "data", exts: ["db", "sqlite", "sqlite3"] }
];

export function matchMagic(bytes) {
  for (const m of MAGIC) {
    const off = m.offset || 0;
    if (bytes.length < off + m.sig.length) continue;
    let ok = true;
    for (let i = 0; i < m.sig.length; i++) if (bytes[off + i] !== m.sig[i]) { ok = false; break; }
    if (ok) return m;
  }
  return null;
}

// Extension → base risk weight (can the file execute code by itself when opened?).
export const RISKY_EXT = {
  exe: 25, scr: 35, com: 30, pif: 35, dll: 25, sys: 25, cpl: 30, msi: 25, msp: 25, bat: 25, cmd: 25,
  ps1: 25, psm1: 20, vbs: 30, vbe: 35, js: 20, jse: 35, wsf: 30, wsh: 30, hta: 35, reg: 25, lnk: 25,
  iso: 20, img: 15, vhd: 20, vhdx: 20, jar: 20, xll: 30, chm: 25, application: 30, gadget: 30,
  docm: 20, xlsm: 20, pptm: 20, appx: 15, msix: 15, ws: 25, scf: 30, url: 20, one: 15
};
export const EXEC_EXTS = new Set(["exe", "scr", "com", "pif", "dll", "sys", "cpl", "ocx", "drv", "efi", "xll", "msi", "msp"]);
export const SCRIPT_EXTS = new Set(["bat", "cmd", "ps1", "psm1", "vbs", "vbe", "js", "jse", "wsf", "wsh", "hta", "sh", "py", "pl", "reg", "ws", "scf", "url", "html", "htm", "svg", "xml", "txt", "csv", "json", "md", "log", "ini", "php", "rb"]);
export const DECOY_EXTS = new Set(["pdf", "doc", "docx", "xls", "xlsx", "ppt", "pptx", "jpg", "jpeg", "png", "gif", "txt", "mp4", "mp3", "zip", "rtf", "csv", "webp", "mov", "avi"]);
export const GENERIC_EXTS = new Set(["", "bin", "dat", "tmp", "crdownload", "part", "download", "unknown", "temp", "file", "data"]);
export const COMPRESSED_EXTS = new Set(["zip", "rar", "7z", "gz", "tgz", "bz2", "xz", "cab", "png", "jpg", "jpeg", "gif", "webp", "heic", "avif", "mp4", "m4a", "m4v", "mov", "mkv", "webm", "mp3", "ogg", "flac", "pdf", "docx", "xlsx", "pptx", "jar", "apk", "epub", "odt", "woff", "woff2"]);

export const PACKER_SECTION = /^(UPX\d|\.?aspack|\.adata|\.themida|\.vmp\d|\.petite|\.nsp\d|MPRESS\d|\.enigma\d|\.packed|\.boom|\.perplex|\.winlice|pec\d|PEC2)/i;

export const MITRE_NAMES = {
  "T1036": "Masquerading", "T1036.002": "Right-to-Left Override", "T1036.007": "Double File Extension",
  "T1027": "Obfuscated Files or Information", "T1027.002": "Software Packing", "T1027.003": "Steganography",
  "T1027.009": "Embedded Payloads", "T1055": "Process Injection", "T1059.001": "PowerShell",
  "T1059.005": "Visual Basic", "T1059.007": "JavaScript", "T1105": "Ingress Tool Transfer",
  "T1218": "System Binary Proxy Execution", "T1622": "Debugger Evasion", "T1497.001": "System Checks (VM/Sandbox)",
  "T1547.001": "Registry Run Keys / Startup Folder", "T1053.005": "Scheduled Task", "T1562.001": "Disable or Modify Tools",
  "T1490": "Inhibit System Recovery", "T1486": "Data Encrypted for Impact", "T1003.001": "LSASS Memory",
  "T1555.003": "Credentials from Web Browsers", "T1056.001": "Keylogging", "T1102": "Web Service (C2)",
  "T1567": "Exfiltration Over Web Service", "T1572": "Protocol Tunneling", "T1071.001": "Web Protocols (C2)",
  "T1204.002": "Malicious File", "T1204.004": "Malicious Copy and Paste", "T1221": "Template Injection",
  "T1566.002": "Spearphishing Link", "T1583.001": "Acquire Domains", "T1190": "Exploit Public-Facing Application",
  "T1203": "Exploitation for Client Execution", "T1137": "Office Application Startup", "T1090.003": "Multi-hop Proxy"
};

export function mitreUrl(id) {
  return `https://attack.mitre.org/techniques/${id.replace(".", "/")}/`;
}
