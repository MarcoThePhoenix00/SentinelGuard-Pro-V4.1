// src/engine/rules.js — static string/IOC rules.
// A rule fires when at least `min` of its patterns match. Requiring several indicators
// (instead of one API name) keeps false positives on legitimate software low.
//
// scope: which file classes the rule applies to.
//   script = any text file, binary = PE/ELF/unknown binary, office = OLE/PDF/RTF, * = everything
const ALL_CODE = ["script", "binary", "office"];

export const IOC_RULES = [
  { id: "ioc-eicar", label: "EICAR antivirus test signature", weight: 95, mitre: null, scope: ["*"], min: 1,
    patterns: [/X5O!P%@AP\[4\\PZX54\(P\^\)7CC\)7\}\$EICAR-STANDARD-ANTIVIRUS-TEST-FILE!\$H\+H\*/],
    detail: "Standard harmless test string that every antivirus engine must detect. Confirms the scanner works." },

  { id: "ioc-inject", label: "Process-injection API combination", weight: 40, mitre: "T1055", scope: ["binary"], min: 3,
    patterns: [/VirtualAllocEx?/, /WriteProcessMemory/, /CreateRemoteThread/, /(Nt|Zw)UnmapViewOfSection/, /QueueUserAPC/, /SetThreadContext/],
    detail: "Three or more APIs that together allocate, write and start code inside another process." },

  { id: "ioc-ps-obf", label: "Obfuscated / hidden PowerShell", weight: 40, mitre: "T1059.001", scope: ["script", "binary", "office"], min: 2,
    patterns: [/-(enc|encodedcommand)\s+[A-Za-z0-9+\/=]{20,}/i, /-w(indowstyle)?\s+hidden/i, /-(ep|executionpolicy)\s+bypass/i, /-nop(rofile)?\b/i],
    detail: "PowerShell launched with encoded commands, hidden window or execution-policy bypass flags." },

  { id: "ioc-ps-cradle", label: "Download-and-execute cradle", weight: 35, mitre: "T1105", scope: ALL_CODE, min: 2,
    patterns: [/New-Object\s+(System\.)?Net\.WebClient/i, /Download(String|File|Data)/i, /Invoke-(WebRequest|RestMethod)|\biwr\s/i, /\bIEX\b|Invoke-Expression/i, /FromBase64String/i, /Start-Process/i],
    detail: "Code that fetches a remote payload and runs it directly." },

  { id: "ioc-wsh", label: "Windows Script Host dropper objects", weight: 35, mitre: "T1059.005", scope: ["script", "binary", "office"], min: 2,
    patterns: [/WScript\.Shell/i, /Shell\.Application/i, /Scripting\.FileSystemObject/i, /ADODB\.Stream/i, /MSXML2\.(Server)?XMLHTTP/i, /WinHttp\.WinHttpRequest/i],
    detail: "COM objects commonly chained to download, write and execute a payload." },

  { id: "ioc-lolbin", label: "Living-off-the-land binary abuse", weight: 40, mitre: "T1218", scope: ALL_CODE, min: 1,
    patterns: [/certutil(\.exe)?\s+[^\n]*-(urlcache|decode|encode)/i, /bitsadmin(\.exe)?\s+\/transfer/i, /mshta(\.exe)?\s+(https?|vbscript|javascript)/i, /regsvr32(\.exe)?\s+[^\n]*\/i:(https?|\\\\)/i, /wmic\s+[^\n]*process\s+call\s+create/i, /cmd(\.exe)?\s+\/c\s+[^\n]*(powershell|certutil|bitsadmin|curl)/i],
    detail: "Trusted Windows tools abused to download or proxy-execute code." },

  { id: "ioc-dl-exec", label: "Download-to-disk command", weight: 30, mitre: "T1105", scope: ["script", "office"], min: 1,
    patterns: [/(curl|wget)\s+[^\n]*https?:[^\n]*(-o|>)\s*\S*\.(exe|dll|ps1|bat|vbs|js)/i],
    detail: "curl/wget saving an executable or script to disk." },

  { id: "ioc-antidebug", label: "Anti-debugging routines", weight: 20, mitre: "T1622", scope: ["binary"], min: 2,
    patterns: [/IsDebuggerPresent/, /CheckRemoteDebuggerPresent/, /NtQueryInformationProcess/, /OutputDebugString/],
    detail: "Multiple checks used to detect analysis tools." },

  { id: "ioc-antivm", label: "VM / sandbox detection", weight: 25, mitre: "T1497.001", scope: ["binary", "script"], min: 2,
    patterns: [/VBox(Service|Guest|Mouse)/i, /vmtoolsd|VMware/i, /SbieDll|Sandboxie/i, /wine_get_unix_file_name/, /Services\\Disk\\Enum/i],
    detail: "Strings that look for virtual-machine or sandbox artifacts." },

  { id: "ioc-persist", label: "Persistence mechanism", weight: 25, mitre: "T1547.001", scope: ALL_CODE, min: 1,
    patterns: [/CurrentVersion\\Run(Once)?\b/i, /schtasks(\.exe)?\s+\/create/i, /Start Menu\\Programs\\Startup/i],
    detail: "Registry Run key, scheduled task or Startup-folder write." },

  { id: "ioc-defense-evasion", label: "Security tooling tampering", weight: 45, mitre: "T1562.001", scope: ALL_CODE, min: 1,
    patterns: [/Add-MpPreference\s+[^\n]*-Exclusion/i, /Set-MpPreference\s+[^\n]*-Disable/i, /DisableRealtimeMonitoring/i, /netsh\s+(adv)?firewall\s+[^\n]*(off|disable)/i, /wevtutil(\.exe)?\s+cl\b/i, /taskkill\s+[^\n]*(MsMpEng|defender)/i],
    detail: "Attempts to disable antivirus, firewall or event logging." },

  { id: "ioc-shadow", label: "Shadow-copy / backup destruction", weight: 55, mitre: "T1490", scope: ALL_CODE, min: 1,
    patterns: [/vssadmin(\.exe)?\s+delete\s+shadows/i, /wmic\s+shadowcopy\s+delete/i, /bcdedit[^\n]*recoveryenabled\s+no/i, /wbadmin\s+delete/i],
    detail: "Deletes recovery points — a hallmark of ransomware." },

  { id: "ioc-ransom", label: "Ransom-note language", weight: 50, mitre: "T1486", scope: ALL_CODE, min: 3,
    patterns: [/files (have been|are) (encrypted|locked)/i, /decrypt(ion)? (key|your files|tool)/i, /bitcoin|\bBTC\b|monero/i, /pay[^\n]{0,40}(ransom|bitcoin)/i, /\.onion\b/i],
    detail: "Text typical of a ransomware demand." },

  { id: "ioc-credtheft", label: "Credential dumping tooling", weight: 55, mitre: "T1003.001", scope: ALL_CODE, min: 1,
    patterns: [/mimikatz|sekurlsa|logonpasswords/i, /comsvcs\.dll[^\n]*MiniDump/i, /lsass(\.exe)?[^\n]{0,40}(MiniDump|procdump)/i],
    detail: "References to LSASS memory dumping or Mimikatz." },

  { id: "ioc-browser-steal", label: "Browser credential stealer", weight: 45, mitre: "T1555.003", scope: ["binary", "script"], min: 3,
    patterns: [/Login Data/, /(Google\\Chrome|Microsoft\\Edge|BraveSoftware)\\[^\n]{0,24}User Data/i, /Local State/, /CryptUnprotectData/, /cookies\.sqlite|key4\.db|logins\.json/i],
    detail: "Combination of paths and APIs used to read saved browser passwords." },

  { id: "ioc-keylog", label: "Keylogger APIs", weight: 30, mitre: "T1056.001", scope: ["binary"], min: 2,
    patterns: [/GetAsyncKeyState/, /SetWindowsHookEx/, /GetKeyboardState/, /GetForegroundWindow/],
    detail: "Hooks and polling APIs used to capture keystrokes." },

  { id: "ioc-telegram", label: "Telegram bot C2 / exfiltration", weight: 35, mitre: "T1102", scope: ["script", "binary"], min: 1,
    patterns: [/api\.telegram\.org\/bot\d+:/i], detail: "Hard-coded Telegram bot endpoint (popular with infostealers)." },

  { id: "ioc-discord", label: "Discord webhook exfiltration", weight: 35, mitre: "T1567", scope: ["script", "binary"], min: 1,
    patterns: [/discord(app)?\.com\/api\/webhooks\/\d+/i], detail: "Hard-coded Discord webhook used to send stolen data out." },

  { id: "ioc-paste", label: "Paste-site payload host", weight: 20, mitre: "T1102", scope: ["script", "binary"], min: 1,
    patterns: [/pastebin\.com\/raw|paste\.ee\/r\/|hastebin\.com\/raw/i], detail: "Payload or config fetched from a paste service." },

  { id: "ioc-tunnel", label: "Tunnelling / Tor endpoint", weight: 30, mitre: "T1572", scope: ["script", "binary"], min: 1,
    patterns: [/ngrok\.io|trycloudflare\.com|serveo\.net/i, /[a-z2-7]{16,56}\.onion\b/i], detail: "Traffic relay or hidden-service address embedded in the file." },

  { id: "ioc-rawip", label: "Hard-coded raw-IP URL", weight: 25, mitre: "T1071.001", scope: ["script", "binary", "office"], min: 1,
    patterns: [/https?:\/\/(?!(127\.|10\.|192\.168\.|0\.0\.0\.0|localhost))\d{1,3}(\.\d{1,3}){3}/i], detail: "Command-and-control style URL that uses an IP address instead of a domain." },

  { id: "ioc-macro-auto", label: "Macro auto-execute trigger", weight: 25, mitre: "T1204.002", scope: ["script", "office"], min: 1,
    patterns: [/\b(AutoOpen|Auto_Open|Document_Open|Workbook_Open|AutoExec)\b/], detail: "Code that runs automatically when a document is opened." },

  { id: "ioc-macro-exec", label: "Macro shell / download calls", weight: 30, mitre: "T1059.005", scope: ["script", "office"], min: 2,
    patterns: [/CreateObject\s*\(/i, /\bShell\s*\(/i, /URLDownloadToFile/i, /WScript\.Shell/i, /Environ\s*\(/i],
    detail: "VBA calls that spawn processes or download files." },

  { id: "ioc-js-obf", label: "Obfuscated JavaScript", weight: 30, mitre: "T1027", scope: ["script"], min: 2,
    patterns: [/\beval\s*\(/, /\b(unescape|atob|String\.fromCharCode)\s*\(/, /(\\x[0-9a-f]{2}){20,}/i, /(_0x[0-9a-f]{4,6}\s*[=(]){3,}/],
    detail: "eval + decoding routines or hex-escaped strings typical of packed droppers." },

  { id: "ioc-b64-pe", label: "Base64-encoded executable inside the file", weight: 60, mitre: "T1027.009", scope: ["script", "binary", "office"], min: 1,
    patterns: [/TVqQAAMAAAAEAAAA/, /TVpQAAIAAAAEAA8A/, /TVqAAAEAAAAEAP\/\//],
    detail: "A Base64 blob that decodes to a Windows executable header (MZ)." },

  { id: "ioc-nop", label: "NOP sled", weight: 20, mitre: "T1055", scope: ["binary"], min: 1,
    patterns: [/\u0090{64,}/], detail: "A long run of 0x90 bytes, used to make shellcode jumps reliable." },

  { id: "ioc-html-vbs", label: "Legacy script engine in HTML", weight: 25, mitre: "T1059.005", scope: ["script"], min: 1,
    patterns: [/<script[^>]*language\s*=\s*["']?(vbscript|jscript)/i, /<hta:application/i], detail: "HTML page using VBScript/JScript or HTA privileges." },

  { id: "ioc-clickfix", label: "ClickFix clipboard-paste lure", weight: 45, mitre: "T1204.004", scope: ["script"], min: 2,
    patterns: [/navigator\.clipboard\.writeText\s*\(/i, /(powershell|mshta|cmd\.exe)/i, /(Win\s*\+\s*R|Windows\s*\+\s*R|press\s+Win)/i],
    detail: "Page copies a command to the clipboard and tells the visitor to run it (fake CAPTCHA / fake fix)." }
];

export function runRules(text, wideText, fileClass) {
  const hits = [];
  for (const r of IOC_RULES) {
    if (!r.scope.includes("*") && !r.scope.includes(fileClass)) continue;
    let n = 0;
    const matched = [];
    for (const p of r.patterns) {
      if (p.test(text) || (wideText && p.test(wideText))) { n++; matched.push(p.source.slice(0, 40)); }
    }
    if (n >= r.min) hits.push({ rule: r, matches: n });
  }
  return hits;
}

export function extractIOCs(text) {
  const urls = [...new Set((text.match(/https?:\/\/[^\s"'<>\\)\]]{4,200}/gi) || []))].slice(0, 25);
  const ips = [...new Set((text.match(/\b(?:\d{1,3}\.){3}\d{1,3}\b/g) || []).filter(ip => ip.split(".").every(o => +o <= 255) && !/^(0|127)\./.test(ip)))].slice(0, 15);
  const domains = [...new Set(urls.map(u => { try { return new URL(u).hostname; } catch { return null; } }).filter(Boolean))].slice(0, 20);
  return { urls, ips, domains };
}
