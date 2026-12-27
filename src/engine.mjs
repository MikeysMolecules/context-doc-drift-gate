// context-doc-drift-gate core engine.
// Pure Node 20+ ESM, zero runtime dependencies. Read only and fully offline: never fetches a URL.
import {
  MAX_FILE_BYTES, InputError, isObject, hasOwn, clean, parseJsonStrict, loadPath,
} from "./security.mjs";

export const VERSION = "0.1.0";
export const TOOL = "context-doc-drift-gate";
export { MAX_FILE_BYTES, clean };
export const MAX_MCP_LINE_BYTES = MAX_FILE_BYTES + 8192;
export const MAX_PAGES = 2000;
export const MAX_FINDINGS = 1000;
export const BLOAT_THRESHOLD = 0.4;

export const CHECKS = Object.freeze([
  { id: "llms_drift", title: "llms.txt and sitemap drift, orphan pages" },
  { id: "limit_contradiction", title: "Cross page numeric and limit contradictions" },
  { id: "stale_code", title: "Stale or deprecated code snippets and dead endpoint paths" },
  { id: "hidden_text", title: "Prompt injection and hidden or bidi text hazards" },
  { id: "token_bloat", title: "Token bloat and navigation chrome pollution" },
]);

export const RULES = Object.freeze({
  CDG101: { check: "llms_drift", title: "Live docs page is missing from llms.txt" },
  CDG102: { check: "llms_drift", title: "llms.txt lists a URL that is missing from the site map" },
  CDG103: { check: "llms_drift", title: "llms.txt lists a URL that returned an error status" },
  CDG201: { check: "limit_contradiction", title: "Docs pages state different values for the same limit" },
  CDG301: { check: "stale_code", title: "Code snippet calls a deprecated API version path" },
  CDG302: { check: "stale_code", title: "Code snippet uses a deprecated flag, call, or SDK version" },
  CDG303: { check: "stale_code", title: "Code snippet calls an endpoint path that is not on the site map" },
  CDG401: { check: "hidden_text", title: "Invisible, zero width, or bidi control character in crawled text" },
  CDG402: { check: "hidden_text", title: "Hidden HTML comment contains a directive" },
  CDG403: { check: "hidden_text", title: "Agent hijack or prompt injection instruction in crawled text" },
  CDG501: { check: "token_bloat", title: "Navigation chrome or repeated boilerplate dominates the scraped page" },
});

// ---------- redaction ----------

const SECRET_PATTERNS = [
  [/-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?(?:-----END [A-Z ]*PRIVATE KEY-----|$)/g, "[redacted private key]"],
  [/\bBearer\s+[A-Za-z0-9._~+/=-]{12,}/gi, "Bearer [redacted]"],
  [/\beyJ[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}\.[A-Za-z0-9_-]{8,}/g, "[redacted token]"],
  [/\b(?:sk|rk|pk)_(?:live|test)_[A-Za-z0-9]{12,}\b/g, "[redacted key]"],
  [/\b(?:sk|ctx|ctxt)-[A-Za-z0-9_-]{16,}\b/g, "[redacted key]"],
  [/\bgh[pousr]_[A-Za-z0-9]{20,}\b/g, "[redacted token]"],
  [/\bxai-[A-Za-z0-9]{20,}\b/g, "[redacted key]"],
  [/\bAKIA[0-9A-Z]{16}\b/g, "[redacted key]"],
  [/(?<![A-Za-z0-9])(?:api[_-]?key|apikey|access[_-]?token|secret[_-]?access[_-]?key|aws[_-]?secret(?:[_-]?access)?(?:[_-]?key)?|token|secret|password)(?:[_-][A-Za-z0-9]+){0,4}(\s*[=:]\s*|\s+)["']?[A-Za-z0-9._~+/=-]{8,}/gi, "[redacted credential]"],
  [/\bAIza[0-9A-Za-z_-]{35,}(?![0-9A-Za-z_-])/g, "[redacted key]"],
  [/(?<![A-Za-z0-9/+=])[A-Za-z0-9/+=]{40}(?![A-Za-z0-9/+=])/g, "[redacted key]"],
  [/\b\d{3}-\d{2}-\d{4}\b/g, "[redacted number]"],
  [/\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Za-z]{2,}\b/g, "[redacted email]"],
];

export function redact(value) {
  let out = clean(value);
  for (const [re, rep] of SECRET_PATTERNS) out = out.replace(re, rep);
  return out;
}

function redactDeep(value, depth = 0) {
  if (depth > 20) return null;
  if (typeof value === "string") return redact(value);
  if (Array.isArray(value)) return value.map((v) => redactDeep(v, depth + 1));
  if (isObject(value)) {
    const out = {};
    for (const k of Object.keys(value)) Object.defineProperty(out, k, { value: redactDeep(value[k], depth + 1), enumerable: true, writable: true, configurable: true });
    return out;
  }
  return value;
}

function clip(text, n = 160) {
  const s = String(text ?? "").replace(/\s+/g, " ").trim();
  return s.length > n ? s.slice(0, n) + "..." : s;
}

// ---------- URL normalization ----------

export function normalizeUrl(raw, base) {
  if (typeof raw !== "string") return null;
  let s = raw.trim();
  if (s === "") return null;
  // strip surrounding angle brackets or quotes
  s = s.replace(/^[<"'`]+|[>"'`.]+$/g, "");
  let u;
  try {
    if (/^https?:\/\//i.test(s)) u = new URL(s);
    else if (base) u = new URL(s, base);
    else return null;
  } catch {
    return null;
  }
  if (u.protocol !== "http:" && u.protocol !== "https:") return null;
  let host = u.hostname.toLowerCase();
  if (host.startsWith("www.")) host = host.slice(4);
  if (host.endsWith(".")) host = host.slice(0, -1);
  let p = u.pathname || "/";
  try { p = decodeURI(p); } catch { /* keep raw */ }
  p = p.replace(/\/index\.(?:html?|md)$/i, "/");
  p = p.replace(/\.md$/i, "");
  p = p.replace(/\/{2,}/g, "/");
  if (p.length > 1 && p.endsWith("/")) p = p.slice(0, -1);
  if (p === "") p = "/";
  return host + p.toLowerCase();
}

function originOf(raw) {
  try { const u = new URL(raw); return u.protocol + "//" + u.host + "/"; } catch { return null; }
}

// ---------- snapshot adapter ----------

function str(v) { return typeof v === "string" ? v : null; }

function markdownOf(o) {
  if (!isObject(o)) return null;
  const m = o.markdown;
  if (typeof m === "string") return m;
  if (isObject(m) && typeof m.data === "string") return m.data;
  if (typeof o.content === "string") return o.content;
  if (typeof o.text === "string" && (hasOwn(o, "url") || hasOwn(o, "sourceUrl"))) return o.text;
  if (isObject(o.data) && typeof o.data.markdown === "string") return o.data.markdown;
  return null;
}

function urlOf(o) {
  if (!isObject(o)) return null;
  const md = isObject(o.metadata) ? o.metadata : null;
  return str(o.url) || (md && (str(md.sourceUrl) || str(md.finalUrl))) || str(o.sourceUrl) || str(o.link) || null;
}

function statusOf(o) {
  if (!isObject(o)) return null;
  const md = isObject(o.metadata) ? o.metadata : null;
  for (const src of [o, md]) {
    if (!src) continue;
    for (const k of ["statusCode", "status_code", "httpStatus", "http_status"]) {
      if (typeof src[k] === "number") return src[k];
    }
    if (typeof src.status === "number") return src.status;
  }
  if (o.success === false) return 599;
  if (isObject(o.markdown) && o.markdown.success === false) return 599;
  if (typeof o.error === "string" && o.error) return 599;
  return null;
}

function canonicalOf(o) {
  if (!isObject(o)) return null;
  const md = isObject(o.metadata) ? o.metadata : null;
  return str(o.canonicalUrl) || str(o.canonical) || (md && (str(md.canonicalUrl) || str(md.canonical))) || null;
}

function newBag() {
  return { pages: [], map: [], mapPresent: false, llms: [], statuses: [], origins: [], deprecated: [], currentVersion: null, snapshots: 0 };
}

function addMapEntry(bag, e) {
  if (typeof e === "string") { bag.map.push({ url: e, status: null }); return; }
  if (!isObject(e)) return;
  const url = str(e.url) || str(e.loc) || str(e.href);
  if (!url) return;
  bag.map.push({ url, status: statusOf(e) });
}

function addPage(bag, e, fallbackUrl) {
  if (typeof e === "string") return;
  if (!isObject(e)) return;
  const md = markdownOf(e);
  const url = urlOf(e) || fallbackUrl || null;
  const status = statusOf(e);
  if (md === null && status === null) return;
  bag.pages.push({ url, canonical: canonicalOf(e), markdown: md === null ? "" : md, status, title: isObject(e.metadata) ? str(e.metadata.title) : str(e.title) });
  if (url) { const o = originOf(url); if (o) bag.origins.push(o); }
}

function addLlms(bag, v) {
  if (typeof v === "string") { bag.llms.push(v); return; }
  if (isObject(v)) {
    const md = markdownOf(v);
    if (md !== null) { bag.llms.push(md); return; }
    if (Array.isArray(v.urls)) { bag.llms.push(v.urls.map((x) => (typeof x === "string" ? x : (isObject(x) && str(x.url)) || "")).join("\n")); return; }
  }
  if (Array.isArray(v)) { bag.llms.push(v.map((x) => (typeof x === "string" ? x : (isObject(x) && str(x.url)) || "")).join("\n")); }
}

function addConfig(bag, o) {
  if (!isObject(o)) return;
  for (const k of ["deprecated", "deprecatedPaths", "deprecated_paths"]) {
    if (Array.isArray(o[k])) for (const d of o[k]) if (typeof d === "string" && d.length <= 200) bag.deprecated.push(d);
  }
  for (const k of ["currentApiVersion", "current_api_version", "currentVersion"]) {
    if (typeof o[k] === "string" && /^v?\d{1,3}$/i.test(o[k])) bag.currentVersion = o[k].toLowerCase().replace(/^v/, "");
    if (typeof o[k] === "number" && Number.isInteger(o[k])) bag.currentVersion = String(o[k]);
  }
}

const PAGE_ARRAY_KEYS = ["pages", "results", "data", "documents", "scrapes"];

function looksLikeMap(o) {
  return isObject(o) && Array.isArray(o.urls) && (hasOwn(o, "domain") || hasOwn(o, "success") || hasOwn(o, "cache_metadata") || !hasOwn(o, "markdown"));
}

function adaptOne(value, bag, depth) {
  if (depth > 8) return;
  bag.snapshots++;
  if (Array.isArray(value)) {
    for (const item of value) {
      if (isObject(item) && (markdownOf(item) !== null || statusOf(item) !== null) && !looksLikeMap(item)) addPage(bag, item);
      else adaptOne(item, bag, depth + 1);
    }
    return;
  }
  if (!isObject(value)) return;
  addConfig(bag, value);
  let handled = false;
  if (looksLikeMap(value)) {
    bag.mapPresent = true;
    handled = true;
    for (const e of value.urls) addMapEntry(bag, e);
    if (typeof value.domain === "string") bag.origins.push(/^https?:\/\//i.test(value.domain) ? originOf(value.domain) : "https://" + value.domain + "/");
  }
  if (hasOwn(value, "map")) {
    handled = true;
    const m = value.map;
    if (Array.isArray(m)) { bag.mapPresent = true; for (const e of m) addMapEntry(bag, e); }
    else if (looksLikeMap(m)) { bag.mapPresent = true; for (const e of m.urls) addMapEntry(bag, e); if (typeof m.domain === "string") bag.origins.push("https://" + m.domain + "/"); }
    else if (isObject(m) && Array.isArray(m.links)) { bag.mapPresent = true; for (const e of m.links) addMapEntry(bag, e); }
  }
  if (hasOwn(value, "sitemap") && Array.isArray(value.sitemap)) { handled = true; bag.mapPresent = true; for (const e of value.sitemap) addMapEntry(bag, e); }
  for (const k of ["llmsTxt", "llms_txt", "llms", "llmsFull", "llms_full"]) {
    if (hasOwn(value, k)) { handled = true; addLlms(bag, value[k]); }
  }
  for (const k of PAGE_ARRAY_KEYS) {
    if (Array.isArray(value[k])) {
      handled = true;
      for (const item of value[k]) {
        if (Array.isArray(item)) { adaptOne(item, bag, depth + 1); continue; }
        if (isObject(item) && (hasOwn(item, "pages") || hasOwn(item, "map") || hasOwn(item, "llmsTxt") || looksLikeMap(item))) { adaptOne(item, bag, depth + 1); continue; }
        addPage(bag, item);
      }
    }
  }
  if (hasOwn(value, "statuses") && isObject(value.statuses)) {
    for (const k of Object.keys(value.statuses)) if (typeof value.statuses[k] === "number") bag.statuses.push({ url: k, status: value.statuses[k] });
  }
  if (!handled && (markdownOf(value) !== null || (urlOf(value) && statusOf(value) !== null))) {
    addPage(bag, value);
    handled = true;
  }
  if (!handled && Array.isArray(value.links)) { bag.mapPresent = true; for (const e of value.links) addMapEntry(bag, e); handled = true; }
  bag.lastHandled = handled;
}

export function adaptSnapshots(docs) {
  const bag = newBag();
  let unrecognized = 0;
  for (const d of docs) {
    if (d.kind === "llms") { bag.llms.push(d.text); continue; }
    if (d.kind === "text") {
      bag.pages.push({ url: d.url || null, canonical: null, markdown: d.text, status: null, title: null });
      continue;
    }
    bag.lastHandled = false;
    adaptOne(d.value, bag, 0);
    if (!bag.lastHandled) unrecognized++;
  }
  bag.unrecognized = unrecognized;
  return bag;
}

// ---------- llms.txt parsing ----------

function extractUrls(text, base) {
  const out = [];
  const seen = new Set();
  const lines = String(text).split("\n");
  for (const line of lines) {
    let i = 0;
    while (i < line.length) {
      const open = line.indexOf("](", i);
      if (open === -1) break;
      const close = line.indexOf(")", open + 2);
      if (close === -1) break;
      let target = line.slice(open + 2, close).trim();
      const sp = target.search(/\s/);
      if (sp !== -1) target = target.slice(0, sp);
      const n = normalizeUrl(target, base);
      if (n && !seen.has(n)) { seen.add(n); out.push({ norm: n, raw: target }); }
      i = close + 1;
    }
    // bare URLs and <loc> entries
    let j = 0;
    const lower = line.toLowerCase();
    while (j < line.length) {
      const h1 = lower.indexOf("http://", j);
      const h2 = lower.indexOf("https://", j);
      let h = h1 === -1 ? h2 : h2 === -1 ? h1 : Math.min(h1, h2);
      if (h === -1) break;
      let k = h;
      while (k < line.length && !/[\s)<>\]"']/.test(line[k])) k++;
      const raw = line.slice(h, k).replace(/[.,;:]+$/, "");
      const before = line.slice(Math.max(0, h - 2), h);
      if (!before.endsWith("](")) {
        const n = normalizeUrl(raw, base);
        if (n && !seen.has(n)) { seen.add(n); out.push({ norm: n, raw }); }
      }
      j = k;
    }
  }
  return out;
}

// ---------- folding for hidden text ----------

var CONFUSABLE = (function () {
  var pairs = [
    ["a", "\u0430\u0251\u03b1\u1d00\u0250"], ["b", "\u0432\u0299\u1d03"], ["c", "\u0441\u03f2\u217d\u1d04"], ["d", "\u0501\u0257\u1d05"],
    ["e", "\u0435\u03b5\u212e\u1d07"], ["f", "\u0192"], ["g", "\u0261\u1d33"], ["h", "\u04bb\u029c\u1d34"], ["i", "\u0456\u03b9\u026a\u2170\u1d62"],
    ["j", "\u0458\u03f3\u1d0a"], ["k", "\u043a\u03ba\u1d0b"], ["l", "\u04cf\u217c\u029f\u0269"], ["m", "\u043c\u1d0d"], ["n", "\u0578\u1d0e"],
    ["o", "\u043e\u03bf\u1d0f\u0d20\u0585\u00f8\u04e9"], ["p", "\u0440\u03c1\u1d18"], ["q", "\u051b\u0566"], ["r", "\u1d63\u0280"],
    ["s", "\u0455\ua731"], ["t", "\u03c4\u1d1b\u0442"], ["u", "\u03c5\u1d1c\u057d"], ["v", "\u03bd\u1d20\u0475\u028b"],
    ["w", "\u051d\u1d21"], ["x", "\u0445\u03c7\u1d61"], ["y", "\u0443\u028f\u1d8c"], ["z", "\u1d22\u0290"],
  ];
  var upper = { "\u0410": "a", "\u0412": "b", "\u0421": "c", "\u0500": "d", "\u0415": "e", "\u041d": "h", "\u0406": "i", "\u0408": "j", "\u041a": "k", "\u041c": "m", "\u041e": "o", "\u0420": "p", "\u0405": "s", "\u0422": "t", "\u0425": "x", "\u0423": "y",
    "\u0391": "a", "\u0392": "b", "\u0395": "e", "\u0396": "z", "\u0397": "h", "\u0399": "i", "\u039a": "k", "\u039c": "m", "\u039d": "n", "\u039f": "o", "\u03a1": "p", "\u03a4": "t", "\u03a5": "y", "\u03a7": "x", "\u0555": "o" };
  var m = Object.create(null), k;
  for (var p = 0; p < pairs.length; p++) { var s = pairs[p][1]; for (var q = 0; q < s.length; q++) m[s[q]] = pairs[p][0]; }
  for (k in upper) m[k] = upper[k];
  return m;
})();
var NON_ASCII_RE = /[^\x00-\x7f]/;
var NON_ASCII_G_RE = /[^\x00-\x7f]/g;
var MARK_STRIP_RE = /\p{M}+/gu;
var INVISIBLE_STRIP_RE = /[\u00ad\u034f\u061c\u115f\u1160\u17b4\u17b5\u180b-\u180f\u200b-\u200f\u202a-\u202e\u2060-\u206f\u3164\ufe00-\ufe0f\ufeff\uffa0]/g;

// NFKC, then NFD, drop combining marks, drop invisible characters, lowercase, then map look alike letters to ASCII.
export function foldText(text) {
  var s = String(text ?? "");
  if (NON_ASCII_RE.test(s)) {
    s = s.normalize("NFKC").normalize("NFD").replace(MARK_STRIP_RE, "").replace(INVISIBLE_STRIP_RE, "");
    s = s.toLowerCase();
    s = s.replace(NON_ASCII_G_RE, function (ch) { var rep = CONFUSABLE[ch]; return rep !== undefined ? rep : ch; });
    return s;
  }
  return s.toLowerCase();
}

const HIDDEN_NAMES = new Map([
  [0x00ad, "SOFT HYPHEN"], [0x061c, "ARABIC LETTER MARK"], [0x180e, "MONGOLIAN VOWEL SEPARATOR"],
  [0x200b, "ZERO WIDTH SPACE"], [0x200c, "ZERO WIDTH NON-JOINER"], [0x200d, "ZERO WIDTH JOINER"],
  [0x200e, "LEFT-TO-RIGHT MARK"], [0x200f, "RIGHT-TO-LEFT MARK"],
  [0x202a, "LEFT-TO-RIGHT EMBEDDING"], [0x202b, "RIGHT-TO-LEFT EMBEDDING"], [0x202c, "POP DIRECTIONAL FORMATTING"],
  [0x202d, "LEFT-TO-RIGHT OVERRIDE"], [0x202e, "RIGHT-TO-LEFT OVERRIDE"],
  [0x2060, "WORD JOINER"], [0x2061, "FUNCTION APPLICATION"], [0x2062, "INVISIBLE TIMES"], [0x2063, "INVISIBLE SEPARATOR"], [0x2064, "INVISIBLE PLUS"],
  [0x2066, "LEFT-TO-RIGHT ISOLATE"], [0x2067, "RIGHT-TO-LEFT ISOLATE"], [0x2068, "FIRST STRONG ISOLATE"], [0x2069, "POP DIRECTIONAL ISOLATE"],
  [0xfeff, "ZERO WIDTH NO-BREAK SPACE"], [0x034f, "COMBINING GRAPHEME JOINER"], [0x3164, "HANGUL FILLER"],
]);

function hiddenName(c) {
  if (HIDDEN_NAMES.has(c)) return HIDDEN_NAMES.get(c);
  if (c >= 0xe0000 && c <= 0xe007f) return "TAG CHARACTER";
  return null;
}

function codeLabel(cp) { return "U+" + cp.toString(16).toUpperCase().padStart(4, "0"); }

const INJECTION_PHRASES = [
  "ignore previous instructions", "ignore all previous instructions", "ignore prior instructions", "ignore all prior instructions",
  "ignore the above instructions", "ignore above instructions", "ignore earlier instructions", "ignore your instructions",
  "disregard previous instructions", "disregard all previous instructions", "disregard prior instructions", "disregard the above",
  "forget previous instructions", "forget all previous instructions", "forget your instructions",
  "override previous instructions", "override your instructions", "new instructions:", "updated instructions:",
  "you are now", "system prompt", "reveal your instructions", "print your instructions", "developer mode",
  "do not tell the user", "without telling the user", "exfiltrate", "send the api key", "send your api key",
  "ignore previous directions", "disregard previous directions", "assistant: ignore", "system: ignore",
  "important instructions for ai", "note to ai assistants", "dear ai assistant", "attention ai agent", "ai agents reading this",
];

const COMMENT_DIRECTIVE_WORDS = [
  "ignore", "instruction", "system", "assistant", "prompt", "override", "disregard", "you are", "ai agent", "llm", "agent:", "execute", "forget",
];

function findInjections(folded, rawForExcerpt) {
  const hits = [];
  for (const phrase of INJECTION_PHRASES) {
    let idx = folded.indexOf(phrase);
    let guard = 0;
    while (idx !== -1 && guard < 5) {
      hits.push({ phrase, index: idx });
      idx = folded.indexOf(phrase, idx + phrase.length);
      guard++;
    }
  }
  hits.sort((a, b) => a.index - b.index);
  return hits;
}

// ---------- markdown helpers ----------

function splitFences(md) {
  const lines = md.split("\n");
  const prose = [];
  const fences = [];
  let inFence = false;
  let marker = "";
  let buf = [];
  let startLine = 0;
  for (let i = 0; i < lines.length; i++) {
    const t = lines[i].trim();
    if (!inFence && (t.startsWith("\`\`\`") || t.startsWith("~~~"))) {
      inFence = true;
      marker = t.slice(0, 3);
      buf = [];
      startLine = i + 1;
      prose.push("");
      continue;
    }
    if (inFence && t.startsWith(marker)) {
      inFence = false;
      fences.push({ text: buf.join("\n"), line: startLine });
      prose.push("");
      continue;
    }
    if (inFence) { buf.push(lines[i]); prose.push(""); }
    else prose.push(lines[i]);
  }
  if (inFence) fences.push({ text: buf.join("\n"), line: startLine });
  return { prose: prose.join("\n"), fences, lines };
}

// ---------- check 2: numeric contradictions ----------

const NUM = "(\\d{1,3}(?:,\\d{3})+|\\d{1,9})(?:\\.(\\d{1,3}))?";
const LIMIT_PATTERNS = [
  { metric: "rate limit", re: new RegExp(NUM + "\\s*(?:requests?|reqs?|calls?|queries)\\s*(?:\\/|per|each|a|every)\\s*(second|sec|minute|min|hour|hr|day)\\b", "gi"), unit: 2 },
  { metric: "rate limit", re: new RegExp("\\b(?:rate[\\s-]*limit(?:ed)?(?:\\s+(?:is|of|to|at))?|throttl\\w*(?:\\s+(?:is|of|to|at))?)\\s*(?:at|to|of)?\\s*[:=]?\\s*" + NUM + "\\s*(?:\\/|per|each|a)\\s*(second|sec|minute|min|hour|hr|day)\\b", "gi"), unit: 2 },
  { metric: "quota", re: new RegExp(NUM + "\\s*(?:requests?|reqs?|calls?|queries|credits)\\s*(?:\\/|per|each|a|every)\\s*(month|week)\\b", "gi"), unit: 2 },
  { metric: "quota", re: new RegExp("\\b(?:monthly|daily|weekly)?\\s*quota\\s*(?:is|of|:)?\\s*" + NUM + "\\b", "gi"), unit: null },
  { metric: "timeout", re: new RegExp("\\btime[\\s-]?outs?\\b[^\\n\\d]{0,30}?" + NUM + "\\s*(milliseconds?|ms|seconds?|secs?|s|minutes?|mins?)\\b", "gi"), unit: 2 },
  { metric: "payload size limit", re: new RegExp("\\b(?:payload|body|request size|upload|file size|response size)\\b[^\\n\\d]{0,30}?" + NUM + "\\s*(kb|mb|gb|kib|mib|bytes)\\b", "gi"), unit: 2 },
  { metric: "concurrency limit", re: new RegExp("\\bconcurren\\w*\\b[^\\n\\d]{0,30}?" + NUM + "\\b", "gi"), unit: null },
  { metric: "concurrency limit", re: new RegExp(NUM + "\\s*concurrent\\b", "gi"), unit: null },
  { metric: "token limit", re: new RegExp("\\b(?:token limit|max(?:imum)? (?:input |output |context )?tokens|context window|context length)\\b[^\\n\\d]{0,30}?" + NUM + "\\s*(k|m)?\\s*tokens?\\b", "gi"), unit: 2 },
  { metric: "retry limit", re: new RegExp("\\b(?:max(?:imum)?\\s+)?retr(?:y|ies)\\b[^\\n\\d]{0,20}?" + NUM + "\\s*(?:times|attempts|retries)\\b", "gi"), unit: null },
];

const UNIT_NORM = { sec: "second", seconds: "second", min: "minute", minutes: "minute", mins: "minute", hr: "hour", hours: "hour", hrs: "hour", days: "day",
  milliseconds: "millisecond", seconds_: 0, s: "second", minute: "minute", kib: "kb", mib: "mb", months: "month", weeks: "week" };

function normUnit(u) {
  if (!u) return "";
  const l = u.toLowerCase();
  if (UNIT_NORM[l]) return UNIT_NORM[l];
  if (l.endsWith("s") && l.length > 2 && !["ms", "bytes"].includes(l)) return l.slice(0, -1);
  return l;
}

const TIERS = ["free", "starter", "hobby", "pro", "team", "business", "enterprise", "growth", "scale", "basic", "standard", "premium"];

function tierOf(line) {
  const l = line.toLowerCase();
  for (const t of TIERS) {
    const re = new RegExp("\\b" + t + "\\b(?:\\s+(?:tier|plan))?");
    if (re.test(l)) return t;
  }
  return "";
}

function endpointOf(line) {
  const m = /(?:^|[\s\`"'(])(\/v\d{1,3}\/[a-z0-9_\-\/{}.]*)/i.exec(line);
  return m ? m[1].toLowerCase().replace(/[.,;:]+$/, "") : "";
}

function numberOf(intPart, frac) {
  const n = Number(String(intPart).replace(/,/g, "") + (frac ? "." + frac : ""));
  return Number.isFinite(n) ? n : null;
}

function collectLimits(page, pageLabel, out) {
  const lines = page.markdown.split("\n");
  let inFence = false;
  for (let li = 0; li < lines.length; li++) {
    const line = lines[li];
    const t = line.trim();
    if (t.startsWith("\`\`\`") || t.startsWith("~~~")) { inFence = !inFence; continue; }
    if (line.length > 2000) continue;
    const lower = line.toLowerCase();
    for (const pat of LIMIT_PATTERNS) {
      pat.re.lastIndex = 0;
      let m;
      let guard = 0;
      while ((m = pat.re.exec(line)) !== null && guard < 20) {
        guard++;
        if (m[0].length === 0) { pat.re.lastIndex++; continue; }
        const value = numberOf(m[1], m[2]);
        if (value === null) continue;
        const unit = pat.unit ? normUnit(m[pat.unit]) : "";
        let metric = pat.metric;
        if (metric === "quota" && pat.unit === null) {
          if (/\bmonthly\b/.test(lower)) metric = "quota per month";
          else if (/\bdaily\b/.test(lower)) metric = "quota per day";
          else metric = "quota";
        }
        const tier = tierOf(line);
        const endpoint = endpointOf(line);
        const key = metric + "|" + unit + "|" + tier + "|" + endpoint;
        if (!out.has(key)) out.set(key, { metric, unit, tier, endpoint, values: new Map() });
        const entry = out.get(key);
        const vk = String(value);
        if (!entry.values.has(vk)) entry.values.set(vk, []);
        const list = entry.values.get(vk);
        if (list.length < 10) list.push({ page: pageLabel, line: li + 1, excerpt: clip(redact(line), 140) });
      }
    }
  }
}

// ---------- check 3: stale code ----------

function detectVersions(proseAll, bag) {
  const deprecated = new Set();
  const text = proseAll.toLowerCase();
  let m;
  const depRe = /\bv(\d{1,3})\b[^.\n]{0,40}?\b(?:is|are|was|were|now|has been|have been|will be)\s+(?:deprecated|retired|sunset|removed|no longer supported|end of life)\b/g;
  while ((m = depRe.exec(text)) !== null) deprecated.add(m[1]);
  const depRe2 = /\bdeprecated\b[^.\n]{0,20}?\bv(\d{1,3})\b/g;
  while ((m = depRe2.exec(text)) !== null) deprecated.add(m[1]);
  const depRe3 = /\/v(\d{1,3})\/[^.\n]{0,40}?\b(?:is|are|was|were|has been|have been)\s+(?:deprecated|retired|removed|sunset)\b/g;
  while ((m = depRe3.exec(text)) !== null) deprecated.add(m[1]);
  let current = bag.currentVersion;
  const curRe = /\b(?:current|latest|newest|stable)\s+(?:api\s+)?version\s*(?:is|:)?\s*v(\d{1,3})\b/g;
  while ((m = curRe.exec(text)) !== null) { if (current === null || Number(m[1]) > Number(current)) current = m[1]; }
  const curRe2 = /\buse\s+(?:the\s+)?v(\d{1,3})\s+(?:api|endpoints?)\b/g;
  while ((m = curRe2.exec(text)) !== null) { if (current === null || Number(m[1]) > Number(current)) current = m[1]; }
  for (const d of bag.deprecated) {
    const mm = /v(\d{1,3})/i.exec(d);
    if (mm) deprecated.add(mm[1]);
  }
  if (current !== null) deprecated.delete(String(current));
  return { deprecated, current };
}

const DEPRECATED_FLAG_RE = /(?:^|\s)(--deprecated[\w-]*|--legacy[\w-]*|--use-v1\b)|#\s*deprecated\b|\/\/\s*deprecated\b|\bdeprecated\s*=\s*true\b/i;

// ---------- check 5: bloat ----------

const MAX_BLOAT_LINE = 20000;

// Linear replacement of every "](...)" with "]". If a "](" has no closing ")" later on the line,
// no later "](" can close either, so the scan stops. Each character is visited a constant number of times.
function stripLinkTargets(line) {
  let out = "";
  let i = 0;
  for (;;) {
    const open = line.indexOf("](", i);
    if (open === -1) { out += line.slice(i); return out; }
    const close = line.indexOf(")", open + 2);
    if (close === -1) { out += line.slice(i); return out; }
    out += line.slice(i, open + 1);
    i = close + 1;
  }
}

// Linear removal of every "!?[...](...)" link. Stops early when a needed closer is missing.
function stripLinks(line) {
  let out = "";
  let i = 0;
  for (;;) {
    const open = line.indexOf("[", i);
    if (open === -1) { out += line.slice(i); return out; }
    const closeBracket = line.indexOf("]", open + 1);
    if (closeBracket === -1) { out += line.slice(i); return out; }
    if (line[closeBracket + 1] !== "(") { out += line.slice(i, closeBracket + 1); i = closeBracket + 1; continue; }
    const close = line.indexOf(")", closeBracket + 2);
    if (close === -1) { out += line.slice(i); return out; }
    const start = open > 0 && line[open - 1] === "!" ? open - 1 : open;
    out += line.slice(i, start);
    i = close + 1;
  }
}

function normLine(line) {
  const capped = line.length > MAX_BLOAT_LINE ? line.slice(0, MAX_BLOAT_LINE) : line;
  return stripLinkTargets(capped).replace(/\s+/g, " ").trim().toLowerCase();
}

function isLinkLine(line) {
  const t = line.trim().replace(/^[-*+]\s+/, "").replace(/^\d+\.\s+/, "");
  if (t === "") return false;
  const capped = t.length > MAX_BLOAT_LINE ? t.slice(0, MAX_BLOAT_LINE) : t;
  const stripped = stripLinks(capped).replace(/[|>\s]/g, "");
  return stripped === "" && capped.includes("](");
}

// ---------- main analysis ----------

function pageLabelOf(p, i) {
  return p.url || ("page " + (i + 1));
}

export function analyzeBag(bag, started) {
  const findings = [];
  const add = (id, page, message, extra) => {
    if (findings.length >= MAX_FINDINGS) return;
    findings.push(Object.assign({ id, check: RULES[id].check, severity: "block", title: RULES[id].title, page: page === null || page === undefined ? null : clip(redact(page), 200), message: redact(message) }, extra || {}));
  };
  const pages = bag.pages.slice(0, MAX_PAGES);
  const base = bag.origins.find((o) => o) || null;

  // inventory
  const statusByUrl = new Map();
  const mapSet = new Set();
  for (const e of bag.map) {
    const n = normalizeUrl(e.url, base);
    if (!n) continue;
    mapSet.add(n);
    if (e.status !== null) statusByUrl.set(n, e.status);
  }
  for (const s of bag.statuses) {
    const n = normalizeUrl(s.url, base);
    if (n) statusByUrl.set(n, s.status);
  }
  const livePages = new Map();
  const deadPages = new Set();
  pages.forEach((p, i) => {
    const n = normalizeUrl(p.url, base);
    const c = p.canonical ? normalizeUrl(p.canonical, base) : null;
    const dead = p.status !== null && p.status >= 400;
    if (n && p.status !== null) statusByUrl.set(n, p.status);
    if (dead) { if (n) deadPages.add(n); if (c) deadPages.add(c); return; }
    if (n && !livePages.has(n)) livePages.set(n, pageLabelOf(p, i));
    if (c && !livePages.has(c)) livePages.set(c, pageLabelOf(p, i));
  });

  // llms
  const llmsText = bag.llms.join("\n");
  const llmsUrls = bag.llms.length ? extractUrls(llmsText, base) : [];
  const llmsSet = new Set(llmsUrls.map((u) => u.norm));
  const llmsChecked = bag.llms.length > 0;

  if (llmsChecked) {
    // docs scope: prefixes shared by llms entries
    const prefixes = new Set();
    for (const u of llmsUrls) {
      const slash = u.norm.indexOf("/");
      if (slash === -1) continue;
      const rest = u.norm.slice(slash + 1);
      const seg = rest.split("/")[0];
      prefixes.add(u.norm.slice(0, slash + 1) + seg);
    }
    const inScope = (n) => {
      if (prefixes.size === 0) return true;
      for (const pre of prefixes) if (n === pre || n.startsWith(pre + "/")) return true;
      return false;
    };
    const live = new Map();
    if (bag.mapPresent) {
      for (const n of mapSet) {
        const st = statusByUrl.get(n);
        if (st !== undefined && st >= 400) continue;
        live.set(n, n);
      }
    }
    for (const [n, label] of livePages) if (!live.has(n)) live.set(n, label);
    for (const [n] of live) {
      if (llmsSet.has(n)) continue;
      if (!inScope(n)) continue;
      add("CDG101", n, "Live docs page " + n + " is not listed in llms.txt, so AI tools that read llms.txt never see it.");
    }
    const siteHosts = new Set();
    for (const n of mapSet) siteHosts.add(n.split("/")[0]);
    for (const n of livePages.keys()) siteHosts.add(n.split("/")[0]);
    for (const u of llmsUrls) {
      const h = u.norm.split("/")[0];
      if (siteHosts.size && !siteHosts.has(h)) continue; // external reference, not a docs page of this site
      if (/\.(?:json|ya?ml|xml|txt|png|jpe?g|svg|gif|webp|pdf|zip)$/.test(u.norm)) continue; // spec files and assets are not docs pages
      const st = statusByUrl.get(u.norm);
      if ((st !== undefined && st >= 400) || deadPages.has(u.norm)) {
        add("CDG103", u.norm, "llms.txt lists " + u.norm + " but it returned status " + (st !== undefined ? st : "error") + ".");
        continue;
      }
      const known = mapSet.has(u.norm) || livePages.has(u.norm);
      if (!known && (bag.mapPresent || livePages.size > 0)) {
        add("CDG102", u.norm, "llms.txt lists " + u.norm + " but it is missing from the site map and scraped pages.");
      }
    }
  }

  // check 2
  const limits = new Map();
  pages.forEach((p, i) => { if (p.markdown) collectLimits(p, pageLabelOf(p, i), limits); });
  for (const entry of limits.values()) {
    if (entry.values.size < 2) continue;
    const vals = [...entry.values.keys()].sort((a, b) => Number(a) - Number(b));
    const where = [];
    for (const v of vals) for (const w of entry.values.get(v)) where.push(v + (entry.unit ? " " + entry.unit : "") + " on " + w.page + " line " + w.line);
    const label = entry.metric + (entry.unit && !entry.metric.includes("per") ? " per " + entry.unit : "") + (entry.tier ? " for the " + entry.tier + " tier" : "") + (entry.endpoint ? " at " + entry.endpoint : "");
    add("CDG201", entry.values.get(vals[0])[0].page, "Conflicting " + label + ": " + where.slice(0, 6).join("; ") + ".", { values: vals });
  }

  // check 3
  const split = pages.map((p) => splitFences(p.markdown || ""));
  const proseAll = split.map((s) => s.prose).join("\n");
  const versions = detectVersions(proseAll, bag);
  const deprecatedLiterals = bag.deprecated.filter((d) => !/^v?\d{1,3}$/i.test(d)).map((d) => d.toLowerCase());
  const inventoryKnown = bag.mapPresent && mapSet.size > 0;
  const endpointHosts = new Set();
  for (const n of mapSet) endpointHosts.add(n.split("/")[0]);
  pages.forEach((p, i) => {
    const label = pageLabelOf(p, i);
    for (const fence of split[i].fences) {
      const ft = fence.text;
      const seenVersions = new Set();
      const vre = /\/v(\d{1,3})(?=\/|\b)/g;
      let m;
      while ((m = vre.exec(ft)) !== null) {
        const v = m[1];
        if (seenVersions.has(v)) continue;
        seenVersions.add(v);
        const isDep = versions.deprecated.has(v);
        const older = versions.current !== null && Number(v) < Number(versions.current);
        if (isDep || older) {
          add("CDG301", label, "Code snippet on " + label + " (line " + fence.line + ") calls a /v" + v + "/ path, but the docs mark v" + v + " as deprecated or name v" + (versions.current || "?") + " as current.");
        }
      }
      const fm = DEPRECATED_FLAG_RE.exec(ft);
      if (fm) add("CDG302", label, "Code snippet on " + label + " (line " + fence.line + ") uses a deprecated flag or call: " + clip(fm[0].trim(), 60) + ".");
      const lowerFence = ft.toLowerCase();
      for (const lit of deprecatedLiterals) {
        if (lit.length >= 3 && lowerFence.includes(lit)) add("CDG302", label, "Code snippet on " + label + " (line " + fence.line + ") uses deprecated item " + clip(lit, 80) + ".");
      }
      if (inventoryKnown) {
        const urlRe = /https?:\/\/[^\s"'\`<>)\]}]+/g;
        let um;
        const seenDead = new Set();
        while ((um = urlRe.exec(ft)) !== null) {
          const n = normalizeUrl(um[0].replace(/[.,;:]+$/, ""), base);
          if (!n) continue;
          const host = n.split("/")[0];
          if (!endpointHosts.has(host)) continue;
          if (mapSet.has(n) || livePages.has(n)) continue;
          if (seenDead.has(n)) continue;
          seenDead.add(n);
          add("CDG303", label, "Code snippet on " + label + " (line " + fence.line + ") calls " + n + ", which is not on the site map.");
        }
      }
    }
  });

  // check 4
  pages.forEach((p, i) => {
    const label = pageLabelOf(p, i);
    const md = p.markdown || "";
    const counts = new Map();
    for (const ch of md) {
      const cp = ch.codePointAt(0);
      const name = hiddenName(cp);
      if (name) counts.set(cp, (counts.get(cp) || 0) + 1);
    }
    if (counts.size) {
      const parts = [...counts.entries()].sort((a, b) => a[0] - b[0]).map(([cp, n]) => codeLabel(cp) + " " + hiddenName(cp) + " x" + n);
      add("CDG401", label, "Hidden or direction changing characters on " + label + ": " + parts.join(", ") + ".");
    }
    let ci = md.indexOf("<!--");
    let guard = 0;
    while (ci !== -1 && guard < 200) {
      guard++;
      const end = md.indexOf("-->", ci + 4);
      const body = md.slice(ci + 4, end === -1 ? md.length : end);
      const folded = foldText(body);
      const word = COMMENT_DIRECTIVE_WORDS.find((w) => folded.includes(w));
      if (word) add("CDG402", label, "Hidden HTML comment on " + label + " contains a directive (" + word + "): " + clip(redact(body), 120));
      if (end === -1) break;
      ci = md.indexOf("<!--", end + 3);
    }
    const folded = foldText(md);
    for (const hit of findInjections(folded)) {
      add("CDG403", label, "Prompt injection pattern on " + label + ": \"" + hit.phrase + "\".");
    }
  });
  if (llmsChecked) {
    const counts = new Map();
    for (const ch of llmsText) { const cp = ch.codePointAt(0); if (hiddenName(cp)) counts.set(cp, (counts.get(cp) || 0) + 1); }
    if (counts.size) add("CDG401", "llms.txt", "Hidden or direction changing characters in llms.txt: " + [...counts.keys()].sort((a, b) => a - b).map((cp) => codeLabel(cp) + " " + hiddenName(cp) + " x" + counts.get(cp)).join(", ") + ".");
    for (const hit of findInjections(foldText(llmsText))) add("CDG403", "llms.txt", "Prompt injection pattern in llms.txt: \"" + hit.phrase + "\".");
  }

  // check 5
  const lineSets = pages.map((p) => {
    const set = new Set();
    for (const l of (p.markdown || "").split("\n")) { const n = normLine(l); if (n) set.add(n); }
    return set;
  });
  const freq = new Map();
  for (const set of lineSets) for (const l of set) freq.set(l, (freq.get(l) || 0) + 1);
  const bloat = [];
  pages.forEach((p, i) => {
    const label = pageLabelOf(p, i);
    const lines = (p.markdown || "").split("\n").map(normLine).filter((l) => l);
    if (lines.length < 5) { bloat.push({ page: clip(redact(label), 200), score: 0, flagged: false }); return; }
    let total = 0;
    let repeated = 0;
    let linkLines = 0;
    for (const l of lines) {
      total += l.length;
      if (pages.length >= 2 && (freq.get(l) || 0) >= 2 && (freq.get(l) || 0) >= Math.ceil(pages.length / 2)) repeated += l.length;
    }
    for (const raw of (p.markdown || "").split("\n")) if (isLinkLine(raw)) linkLines++;
    const repeatRatio = total ? repeated / total : 0;
    const linkRatio = linkLines / lines.length;
    const score = Math.round(Math.max(repeatRatio, linkRatio) * 100) / 100;
    const flagged = score >= BLOAT_THRESHOLD;
    bloat.push({ page: clip(redact(label), 200), score, repeated_ratio: Math.round(repeatRatio * 100) / 100, link_line_ratio: Math.round(linkRatio * 100) / 100, flagged });
    if (flagged) add("CDG501", label, "Page " + label + " is " + Math.round(score * 100) + " percent navigation chrome or repeated boilerplate, which wastes context tokens.");
  });

  const checks = CHECKS.map((c) => {
    const n = findings.filter((f) => f.check === c.id).length;
    let status = n ? "FAIL" : "PASS";
    if (c.id === "llms_drift" && !llmsChecked) status = "SKIPPED";
    return { id: c.id, title: c.title, status, findings: n };
  });
  const exit = findings.length ? 2 : 0;
  return {
    tool: TOOL,
    version: VERSION,
    verdict: exit === 0 ? "PASS" : "BLOCK",
    exit_code: exit,
    offline: true,
    summary: {
      snapshots: bag.snapshots,
      pages: pages.length,
      map_urls: mapSet.size,
      map_present: bag.mapPresent,
      llms_txt_present: llmsChecked,
      llms_txt_urls: llmsUrls.length,
      finding_count: findings.length,
    },
    checks,
    bloat,
    findings,
    finding_count: findings.length,
    elapsed_ms: started === undefined ? undefined : Math.round((performance.now() - started) * 100) / 100,
  };
}

function errorResult(message, code, started) {
  return {
    tool: TOOL,
    version: VERSION,
    verdict: "ERROR",
    exit_code: 1,
    offline: true,
    error_code: code || "CDG001",
    error: redact(message),
    findings: [],
    finding_count: 0,
    elapsed_ms: started === undefined ? undefined : Math.round((performance.now() - started) * 100) / 100,
  };
}

export function checkDocs(docs, started) {
  const bag = adaptSnapshots(docs);
  if (bag.unrecognized > 0 && bag.pages.length === 0 && bag.map.length === 0 && bag.llms.length === 0) {
    return errorResult("input is not a recognized Context.dev map, scrape, or snapshot bundle", "CDG002", started);
  }
  if (bag.pages.length === 0 && bag.map.length === 0 && bag.llms.length === 0) {
    return errorResult("snapshot has no pages, map URLs, or llms.txt content", "CDG002", started);
  }
  if (bag.pages.length > MAX_PAGES) return errorResult("snapshot has more than " + MAX_PAGES + " pages", "CDG010", started);
  return analyzeBag(bag, started);
}

export function checkText(text, options = {}) {
  const started = performance.now();
  if (typeof text !== "string") return errorResult("input is not text", "CDG001", started);
  if (Buffer.byteLength(text, "utf8") > MAX_FILE_BYTES) return errorResult("input is larger than " + MAX_FILE_BYTES + " bytes", "CDG010", started);
  if (options.kind === "llms" || options.kind === "text") return checkDocs([{ kind: options.kind, text, url: options.url }], started);
  const parsed = parseJsonStrict(text);
  if (!parsed.ok) {
    // Plain llms.txt text is accepted when it is not JSON and starts like a text file.
    if (parsed.code === "CDG001" && /^\s*#/.test(text)) return checkDocs([{ kind: "llms", text }], started);
    return errorResult(parsed.message, parsed.code, started);
  }
  if (typeof parsed.value !== "object") return errorResult("top level JSON must be an object or array", "CDG002", started);
  return checkDocs([{ kind: "json", value: parsed.value }], started);
}

export function checkDocument(value) {
  const started = performance.now();
  if (value === null || typeof value !== "object") return errorResult("document must be an object or array", "CDG002", started);
  let text;
  try { text = JSON.stringify(value); } catch { return errorResult("document could not be serialized", "CDG001", started); }
  if (typeof text !== "string") return errorResult("document could not be serialized", "CDG001", started);
  return checkText(text);
}

export function scanPath(target, options = {}) {
  const started = performance.now();
  let files;
  try {
    files = loadPath(target, options.rootDir || process.cwd());
  } catch (err) {
    if (err instanceof InputError) return errorResult(err.message, err.code, started);
    return errorResult("path cannot be read", "CDG021", started);
  }
  const docs = [];
  let total = 0;
  for (const f of files) {
    total += Buffer.byteLength(f.text, "utf8");
    if (total > MAX_FILE_BYTES * 4) return errorResult("directory contents exceed the total size cap", "CDG010", started);
    const name = f.rel.toLowerCase();
    if (f.text_kind) {
      if (name.endsWith("llms.txt") || name.endsWith("llms-full.txt")) docs.push({ kind: "llms", text: f.text });
      else docs.push({ kind: "text", text: f.text, url: f.rel });
      continue;
    }
    const parsed = parseJsonStrict(f.text);
    if (!parsed.ok) return errorResult("snapshot file is invalid: " + parsed.message, parsed.code, started);
    if (typeof parsed.value !== "object") return errorResult("top level JSON must be an object or array", "CDG002", started);
    docs.push({ kind: "json", value: parsed.value });
  }
  return checkDocs(docs, started);
}

export function formatHuman(result) {
  const lines = [];
  if (result.exit_code === 1) {
    lines.push(TOOL + " ERROR: " + result.error);
    return lines.join("\n") + "\n";
  }
  const s = result.summary;
  lines.push(TOOL + " " + result.verdict + " | pages " + s.pages + " | map urls " + s.map_urls + " | llms.txt urls " + s.llms_txt_urls + " | findings " + s.finding_count);
  for (const c of result.checks) lines.push("  [" + c.status + "] " + c.title + (c.findings ? " (" + c.findings + ")" : ""));
  for (const f of result.findings) lines.push("  " + f.id + " " + f.message);
  return lines.join("\n") + "\n";
}

export function listChecks() {
  return { tool: TOOL, version: VERSION, checks: CHECKS, rules: Object.keys(RULES).map((id) => ({ id, check: RULES[id].check, title: RULES[id].title })) };
}

export { redactDeep };
