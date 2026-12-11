// src/engine/urlcheck.js — phishing / malware-delivery heuristics for a URL.
import { makeFinding, combineScore, verdictFor } from "./utils.js";
import { RISKY_EXT, DECOY_EXTS } from "./signatures.js";

const BRANDS = ["paypal", "microsoft", "google", "apple", "amazon", "netflix", "facebook", "instagram", "github", "dropbox", "office365", "binance", "coinbase", "whatsapp", "discord", "steam", "outlook", "linkedin", "telegram", "metamask"];
const SHORTENERS = new Set(["bit.ly", "tinyurl.com", "t.co", "goo.gl", "is.gd", "cutt.ly", "rebrand.ly", "ow.ly", "shorturl.at", "tiny.cc", "rb.gy"]);
const RISKY_TLDS = new Set(["zip", "mov", "top", "xyz", "tk", "ml", "ga", "cf", "gq", "click", "country", "work", "support", "rest", "icu", "cyou", "buzz", "monster", "sbs", "cam"]);
const TWO_PART_SUFFIX = new Set(["co.uk", "org.uk", "com.au", "co.in", "co.jp", "com.br", "co.za", "com.cn", "co.nz"]);
const PHISH_WORDS = /(login|signin|verify|secure|account|update|invoice|wallet|billing|support|recover|unlock|confirm)/i;

function levenshtein(a, b) {
  const dp = Array.from({ length: a.length + 1 }, (_, i) => [i, ...Array(b.length).fill(0)]);
  for (let j = 1; j <= b.length; j++) dp[0][j] = j;
  for (let i = 1; i <= a.length; i++)
    for (let j = 1; j <= b.length; j++)
      dp[i][j] = Math.min(dp[i - 1][j] + 1, dp[i][j - 1] + 1, dp[i - 1][j - 1] + (a[i - 1] === b[j - 1] ? 0 : 1));
  return dp[a.length][b.length];
}

export function registeredDomain(host) {
  const labels = host.split(".");
  if (labels.length <= 2) return host;
  const two = labels.slice(-2).join(".");
  return TWO_PART_SUFFIX.has(two) ? labels.slice(-3).join(".") : two;
}

function isIpHost(host) {
  return /^\d{1,3}(\.\d{1,3}){3}$/.test(host) || /^0x[0-9a-f]+$/i.test(host) || /^\d{8,10}$/.test(host) || host.startsWith("[");
}

/** Returns findings for the URL itself. `fileRules` adds extension checks (used by the URL Audit tab). */
export function urlFindings(urlString, { fileRules = false } = {}) {
  const findings = [];
  let u;
  try { u = new URL(urlString); } catch { return { findings: [makeFinding("url-invalid", "Unparseable URL", 15, "The text is not a valid absolute URL.")], host: "", domain: "" }; }
  const host = u.hostname.toLowerCase();
  const domain = registeredDomain(host);
  const sld = domain.split(".")[0];
  const tld = domain.split(".").pop();

  if (u.protocol === "http:") findings.push(makeFinding("url-http", "Unencrypted HTTP transport", 15, "Content travels in clear text and can be altered in transit (man-in-the-middle).", "T1190"));
  if (isIpHost(host)) findings.push(makeFinding("url-ip", "Raw IP address host", 30, `Served from ${host} instead of a named, accountable domain.`, "T1071.001"));
  if (u.username || u.password) findings.push(makeFinding("url-userinfo", "Credentials / '@' trick in URL", 30, "Text before the '@' is not the real host — a common link-spoofing trick.", "T1566.002"));
  if (host.includes("xn--")) findings.push(makeFinding("url-punycode", "Punycode / look-alike hostname", 25, "Internationalised domain that may imitate a trusted brand using similar-looking characters.", "T1583.001"));
  if (/[^\x00-\x7f]/.test(decodeURIComponent(u.hostname))) findings.push(makeFinding("url-unicode", "Non-ASCII characters in hostname", 20, "Homograph risk.", "T1583.001"));
  if (host.split(".").length > 4) findings.push(makeFinding("url-subdomains", "Excessive subdomain depth", 10, `${host.split(".").length} labels — attackers bury the real domain on the right.`));
  if (RISKY_TLDS.has(tld)) findings.push(makeFinding("url-tld", `High-abuse top-level domain (.${tld})`, 15, "This TLD is disproportionately used for phishing and malware hosting.", "T1583.001"));
  if (SHORTENERS.has(host)) findings.push(makeFinding("url-shortener", "URL shortener", 10, "The final destination is hidden behind a redirect.", "T1566.002"));
  if (u.port && !["80", "443"].includes(u.port)) findings.push(makeFinding("url-port", `Non-standard port :${u.port}`, 10, "Legitimate downloads rarely use unusual ports."));
  if (urlString.length > 150) findings.push(makeFinding("url-long", "Very long URL", 10, `${urlString.length} characters — often used to hide the real target.`));
  if ((urlString.match(/%[0-9a-f]{2}/gi) || []).length > 8) findings.push(makeFinding("url-encoded", "Heavy percent-encoding", 10, "Encoding used to obscure path or query contents."));

  const tokens = [...new Set([sld, ...sld.split(/[-_]/)])].filter(t => t.length >= 4);
  const subLabels = host.split(".").slice(0, -2).join(".");
  outer: for (const brand of BRANDS) {
    if (sld === brand) break; // genuine registered name
    for (const t of tokens) {
      if (t !== brand && t.length >= 5 && Math.abs(t.length - brand.length) <= 1 && levenshtein(t, brand) <= 2) {
        findings.push(makeFinding("url-typosquat", `Possible typosquat of "${brand}"`, 40, `"${t}" is almost identical to "${brand}".`, "T1583.001"));
        break outer;
      }
      if (t === brand) {
        findings.push(makeFinding("url-brand-abuse", `Brand name "${brand}" used on an unrelated domain`, 40, `Real domain is ${domain}, not ${brand}.com.`, "T1566.002"));
        break outer;
      }
    }
    if (subLabels.includes(brand)) {
      findings.push(makeFinding("url-brand-abuse", `Brand name "${brand}" used on an unrelated domain`, 40, `Real domain is ${domain}, not ${brand}.com.`, "T1566.002"));
      break;
    }
  }
  if (PHISH_WORDS.test(host) && findings.length) findings.push(makeFinding("url-keywords", "Credential-lure keywords in hostname", 10, "Words such as login/verify/secure combined with other warning signs."));

  if (fileRules) {
    const file = decodeURIComponent(u.pathname.split("/").pop() || "").toLowerCase();
    const parts = file.split(".");
    const ext = parts.length > 1 ? parts.pop() : "";
    if (ext && RISKY_EXT[ext]) findings.push(makeFinding("url-ext", `Link delivers a .${ext} file`, RISKY_EXT[ext], "The target can run code on your computer if opened."));
    if (ext && RISKY_EXT[ext] && isIpHost(host)) findings.push(makeFinding("url-ip-exec", "Executable served from a raw IP address", 35, "Code-capable file fetched from an IP instead of a named domain — a common malware-delivery pattern.", "T1105"));
    if (parts.length >= 2 && DECOY_EXTS.has(parts[parts.length - 1]) && RISKY_EXT[ext]) findings.push(makeFinding("url-double-ext", "Double extension in link", 45, `"${file}" hides a .${ext} behind .${parts[parts.length - 1]}.`, "T1036.007"));
  }
  return { findings, host, domain };
}

export function analyzeUrl(urlString, settings = {}) {
  const { findings, host, domain } = urlFindings(urlString, { fileRules: true });
  const black = (settings.blockedDomains || []).some(d => host === d || host.endsWith("." + d));
  if (black) findings.push(makeFinding("url-blocklist", "Domain is on your blocklist", 100, `${host} was added to the blocked-domain policy.`));
  const riskScore = combineScore(findings);
  if (!findings.length) findings.push(makeFinding("url-clean", "No URL red flags", 0, "Protocol, host and path look ordinary.", null, "INFO"));
  findings.sort((a, b) => b.weight - a.weight);
  return { id: `${Date.now()}-${Math.random().toString(36).slice(2, 7)}`, timestamp: new Date().toISOString(), kind: "url", url: urlString, host, domain, riskScore, verdict: verdictFor(riskScore), findings };
}
