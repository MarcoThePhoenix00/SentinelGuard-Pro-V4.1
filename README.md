# SentinelGuard Pro v3 — Live Malware & Forensic Shield

A Manifest V3 browser extension (Chrome / Edge / Brave) that **intercepts every download as it starts, analyses it locally, and cancels and deletes it if it looks malicious**. No file ever leaves the computer.

## Install (2 minutes)
1. Unzip the folder.
2. Open `chrome://extensions` (or `edge://extensions`) and switch on **Developer mode**.
3. Click **Load unpacked** and choose the `SentinelGuard-Pro` folder (the one containing `manifest.json`).
4. Pin the shield icon. Open it and go to the **Lab** tab → **Run** to see 15/15 detections pass.

## New in 3.1: website safety badge + VirusTotal
* Every http(s) page you open is checked automatically. The toolbar icon shows **✓ green = looks safe · ! amber = be careful · ✕ red = dangerous · … = checking**, with a coloured dot on the shield. Hover the icon for the reason.
* Open the popup to see the **"This website"** card: warning signs, VirusTotal result, Re-check / Trust / Block.
* **VirusTotal** (Settings → VirusTotal): paste a free API key. Websites are checked by *domain name* and downloads by *SHA-256 hash*. Files and full URLs are never uploaded. Free limits (4/min, 500/day) are handled with caching and a rate limiter.
* Dashboard shows a **Websites flagged** table.

## How to use
| Where | What you get |
|---|---|
| **Popup → Feed** | Live list of intercepted downloads, search, verdict filters, one-click *Trust site* / *Block site* |
| **Popup → Scan file** | Drag in any file for an instant local analysis |
| **Popup → Check URL** | Phishing / malware-delivery heuristics for any link |
| **Popup → Lab** | Built-in test suite (harmless in-memory samples incl. EICAR) |
| **Mode switch** | Monitor (log only) · Balanced (block 65+) · Strict (block 45+) |
| **Right-click a link** | "Scan link with SentinelGuard" |
| **Command Center** | KPIs, 7-day timeline, verdict donut, top rules, MITRE ATT&CK techniques, entropy histogram, sortable history, CSV/JSON export |
| **Forensic report** | Gauge, findings with MITRE links, score breakdown, entropy map, PE sections / ZIP contents, defanged IOCs, hashes, hex dump, Print → PDF |
| **Settings** | Mode, notifications, entropy threshold, scan size/time limits, trusted & blocked domains, theme, import/export |

## How detection works
```
download starts → pause → fetch bytes (size-capped) → analyse → score → release or cancel+delete → log + notify
```
1. **Filename** – double extensions, Right-to-Left-Override (U+202E), whitespace padding, code-capable types
2. **Magic bytes** – 30+ signatures; extension/content/server-MIME mismatch (T1036)
3. **Structure** – PE parser (sections, packers UPX/ASPack/Themida, RWX, entry point, overlay, timestamp) · ZIP/OOXML parser (executables inside, zip-slip, zip-bomb, encrypted entries, VBA macros, remote-template injection T1221) · PNG/JPEG trailer check (steganography / polyglot, T1027.003)
4. **Shannon entropy** – whole file plus a per-block entropy map; compressed formats exempt
5. **Static indicators** – 27 multi-indicator rules (injection APIs, encoded PowerShell, LOLBins, ransomware, credential theft, C2/exfil channels, ClickFix lures…) each mapped to MITRE ATT&CK. Rules need several matches, which keeps false positives low
6. **URL heuristics** – raw IP, `@` trick, punycode, typosquatting (Levenshtein), brand abuse, risky TLDs, shorteners, HTTP
7. **Scoring** – noisy-OR: `risk = 100 × (1 − Π(1 − wᵢ/100))`. Safe < 30 ≤ Suspicious < 65 ≤ Malicious. Every point of the score is explained in the report.

## Project layout
```
manifest.json
src/background.js        live interceptor (service worker)
src/analyzer.js          analysis pipeline
src/engine/              utils · signatures · parsers · rules · urlcheck
src/selftest.js          Lab test-suite
shared/                  store (settings/logs) · ui (SVG widgets) · base.css (design tokens)
popup/  dashboard/  forensic/  options/
```

## Testing performed
* Engine: 15/15 built-in detections, plus real JPEG/PNG/ZIP/DOCX/ELF/JS files all scored Safe (no false positives).
* Interceptor (mocked Chrome API, real HTTP): clean file allowed; EICAR and fake `invoice.pdf.exe` blocked; Monitor mode only flags; blocklisted domain cancelled instantly; trusted domain skipped; unreachable URL handled by metadata-only analysis.
* UI: every page rendered in headless Chromium in dark and light themes with zero console errors.

## Honest limitations (good to mention in your report)
* Static heuristics, not a full antivirus: no behavioural sandbox, no signature database, no Authenticode validation. A "Safe" verdict means *nothing known was detected*.
* The extension reads the file by re-requesting the URL. Downloads that need a one-time token/cookie fall back to filename + URL analysis (flagged "Metadata only"). Very small files may finish before the scan; blocked ones are then deleted with `downloads.removeFile`.
* Only the first N MB (default 16) of large files are analysed; the report says so.
* `blob:`/`data:` downloads created by pages are not intercepted.
* Browser extensions cannot read the local disk, so scanning files already downloaded needs the *Scan file* tab.

## Ideas for further work
YARA-style rule packs · VirusTotal hash lookup via API key · Authenticode verification · machine-learning classifier on PE features · native-messaging companion for on-disk scans.
