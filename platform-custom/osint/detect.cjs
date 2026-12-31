"use strict";
// Matches a fetched page against technology fingerprints.
// Runs in a worker thread so a slow pattern cannot block OpenCTI.

const fs = require("node:fs");
const path = require("node:path");
const { parentPort, workerData, isMainThread } = require("node:worker_threads");

const arr = (v) => (v === undefined || v === null ? [] : Array.isArray(v) ? v : [v]);

// Longest literal run that every match must contain, used to skip most patterns cheaply.
function requiredLiteral(src) {
  let best = "", cur = "", depth = 0;
  const flush = () => { if (cur.length > best.length) best = cur; cur = ""; };
  const optional = (c) => c === "?" || c === "*" || c === "{";
  for (let i = 0; i < src.length; i += 1) {
    const c = src[i];
    let lit = null;
    if (c === "\\") {
      const n = src[i + 1] || "";
      i += 1;
      if (/[a-z0-9]/i.test(n)) {
        flush();
        if (/[uxcpPk]/.test(n)) return "";
        continue;
      }
      lit = n;
    } else if (c === "[") {
      flush();
      i += 1;
      if (src[i] === "^") i += 1;
      while (i < src.length && src[i] !== "]") { if (src[i] === "\\") i += 1; i += 1; }
      continue;
    } else if (c === "(") { flush(); depth += 1; continue; }
    else if (c === ")") { flush(); depth -= 1; continue; }
    else if (c === "|") { if (depth === 0) return ""; continue; }
    else if (c === "{") { flush(); const q = /^\{\d+(?:,\d*)?\}/.exec(src.slice(i, i + 20)); if (q) i += q[0].length - 1; continue; }
    else if (".*+?^$}".includes(c)) { flush(); continue; }
    else lit = c;
    if (depth > 0) continue;
    if (optional(src[i + 1])) { flush(); continue; }
    cur += lit;
  }
  flush();
  return best.length >= 3 ? best.toLowerCase() : "";
}

// Caps open-ended wildcards so malformed pages cannot cause runaway backtracking.
function bound(src) {
  let out = "";
  for (let i = 0; i < src.length; i += 1) {
    let atom = src[i], wild = false;
    if (atom === "\\") { atom += src[i + 1] || ""; i += 1; }
    else if (atom === "[") {
      let j = i + 1;
      while (j < src.length && src[j] !== "]") { if (src[j] === "\\") j += 1; j += 1; }
      atom = src.slice(i, j + 1);
      wild = atom[1] === "^";
      i = j;
    } else if (atom === ".") wild = true;
    out += atom;
    const q = src[i + 1];
    if (wild && (q === "*" || q === "+")) { out += q === "*" ? "{0,500}" : "{1,500}"; i += 1; }
  }
  return out;
}

function compile(raw) {
  const [orig, ...attrs] = String(raw).split("\\;");
  // A leading ".*" or ".+" adds nothing to a match test and can backtrack badly.
  const source = orig.replace(/^(?:\.[*+]\??)+/, "");
  let re;
  try { re = new RegExp(bound(source), "i"); } catch {
    try { re = new RegExp(source, "i"); } catch { return null; }
  }
  const p = { re, lit: requiredLiteral(source), empty: orig === "", confidence: 100, version: "" };
  for (const a of attrs) {
    const i = a.indexOf(":");
    const k = a.slice(0, i), v = a.slice(i + 1);
    if (k === "confidence") p.confidence = parseInt(v, 10) || 100;
    if (k === "version") p.version = v;
  }
  return p;
}
const compileAll = (v) => arr(v).map(compile).filter(Boolean);
const compileMap = (m) => Object.entries(m || {}).map(([k, v]) => [k.trim().toLowerCase(), arr(v).length ? compileAll(v) : compileAll("")]);

function versionOf(tpl, m) {
  if (!tpl) return "";
  let out = tpl;
  const tri = tpl.match(/^\\(\d)\?([^:]*):(.*)$/);
  if (tri) out = m[Number(tri[1])] ? tri[2] : tri[3];
  out = out.replace(/\\(\d)/g, (_, i) => m[Number(i)] || "").trim().replace(/^[.\-_]+|[.\-_]+$/g, "");
  return out.length <= 20 ? out : "";
}

// ---------- Minimal HTML parsing ----------
const decode = (s) => s.replace(/&amp;/g, "&").replace(/&quot;/g, '"').replace(/&#0?39;|&apos;/g, "'").replace(/&lt;/g, "<").replace(/&gt;/g, ">");

function parseHtml(html) {
  const els = [], scripts = [], srcs = [], meta = new Map();
  const lower = html.replace(/[A-Z]+/g, (s) => s.toLowerCase());
  let i = 0;
  while (els.length < 20000) {
    i = lower.indexOf("<", i);
    if (i < 0) break;
    if (lower.startsWith("<!--", i)) { const e = lower.indexOf("-->", i + 4); if (e < 0) break; i = e + 3; continue; }
    const tm = /^[a-z][a-z0-9-]*/.exec(lower.slice(i + 1, i + 40));
    if (!tm) { i += 1; continue; }
    const tag = tm[0];
    let j = i + 1 + tag.length;
    const attrs = Object.create(null);
    // Scan attributes up to the closing bracket.
    while (j < html.length && html[j] !== ">") {
      const ch = html[j];
      if (ch === "/" || ch <= " ") { j += 1; continue; }
      let k = j;
      while (k < html.length && html[k] > " " && !"=>/".includes(html[k])) k += 1;
      if (k === j) { j += 1; continue; }
      const name = lower.slice(j, k);
      j = k;
      while (j < html.length && html[j] <= " ") j += 1;
      let val = "";
      if (html[j] === "=") {
        j += 1;
        while (j < html.length && html[j] <= " ") j += 1;
        const q = html[j];
        if (q === '"' || q === "'") {
          let e = html.indexOf(q, j + 1);
          if (e < 0) e = html.length;
          val = html.slice(j + 1, Math.min(e, j + 2001));
          j = e + 1;
        } else {
          k = j;
          while (k < html.length && html[k] > " " && html[k] !== ">") k += 1;
          val = html.slice(j, Math.min(k, j + 2000));
          j = k;
        }
      }
      if (!(name in attrs)) attrs[name] = decode(val);
    }
    i = j + 1;
    els.push({ tag, attrs, at: i, classes: attrs.class ? attrs.class.split(/\s+/) : [] });
    if (tag === "script") {
      if (attrs.src) srcs.push(attrs.src);
      let e = lower.indexOf("</script", i);
      if (e < 0) e = html.length;
      if (e > i) scripts.push(html.slice(i, e));
      i = e;
    } else if (tag === "style") {
      const e = lower.indexOf("</style", i);
      i = e < 0 ? html.length : e;
    } else if (tag === "meta") {
      const key = (attrs.name || attrs.property || attrs["http-equiv"] || "").toLowerCase();
      if (key) { if (!meta.has(key)) meta.set(key, []); meta.get(key).push(attrs.content || ""); }
    }
  }
  return { els, scripts: scripts.join("\n").slice(0, 300000), srcs: [...new Set(srcs)].slice(0, 200), meta };
}

// Supports single-element selectors: tag, #id, .class, [attr op value].
function parseSelector(sel) {
  const out = [];
  for (let part of sel.split(",")) {
    part = part.trim();
    const pieces = part.match(/(?:\[[^\]]*\]|[^\s>+~[])+/g) || [];
    if (pieces.length !== 1) continue;
    let rest = pieces[0];
    const s = { tag: "", id: "", classes: [], attrs: [] };
    const t = /^([a-z][a-z0-9-]*|\*)/i.exec(rest);
    if (t) { s.tag = t[1] === "*" ? "" : t[1].toLowerCase(); rest = rest.slice(t[0].length); }
    let ok = true;
    while (rest) {
      let m;
      if ((m = /^#([\w-]+)/.exec(rest))) s.id = m[1];
      else if ((m = /^\.([\w-]+)/.exec(rest))) s.classes.push(m[1]);
      else if ((m = /^\[\s*([\w:-]+)\s*(?:([*^$~|]?=)\s*(?:"([^"]*)"|'([^']*)'|([^\]\s]*))\s*(i)?)?\s*\]/.exec(rest))) {
        s.attrs.push({ name: m[1].toLowerCase(), op: m[2] || "", val: m[3] ?? m[4] ?? m[5] ?? "", ci: !!m[6] });
      } else { ok = false; break; }
      rest = rest.slice(m[0].length);
    }
    if (!ok) continue;
    const specific = s.id || s.classes.length || s.attrs.some((a) => a.op || a.name.startsWith("data-") || a.name.startsWith("ng-") || a.name.length > 6);
    if (!specific) continue;
    out.push(s);
  }
  return out;
}
function attrOk(a, v) {
  if (v === undefined) return false;
  if (!a.op) return true;
  let x = v, y = a.val;
  if (a.ci || a.name === "href" || a.name === "src" || a.name === "rel") { x = x.toLowerCase(); y = y.toLowerCase(); }
  switch (a.op) {
    case "=": return x === y;
    case "*=": return !!y && x.includes(y);
    case "^=": return !!y && x.startsWith(y);
    case "$=": return !!y && x.endsWith(y);
    case "~=": return x.split(/\s+/).includes(y);
    case "|=": return x === y || x.startsWith(y + "-");
    default: return false;
  }
}
const matches = (s, el) => (!s.tag || s.tag === el.tag) && (!s.id || el.attrs.id === s.id) &&
  s.classes.every((c) => el.classes.includes(c)) && s.attrs.every((a) => attrOk(a, el.attrs[a.name]));

function index(els) {
  const byTag = new Map(), byClass = new Map(), byId = new Map(), byAttr = new Map();
  const add = (m, k, el) => { const l = m.get(k); if (l) l.push(el); else m.set(k, [el]); };
  for (const el of els) {
    add(byTag, el.tag, el);
    if (el.attrs.id) add(byId, el.attrs.id, el);
    for (const c of el.classes) add(byClass, c, el);
    for (const k in el.attrs) add(byAttr, k, el);
  }
  return (s) => (s.id ? byId.get(s.id) : s.classes.length ? byClass.get(s.classes[0]) : s.tag ? byTag.get(s.tag) : byAttr.get(s.attrs[0].name)) || [];
}

// ---------- Rules ----------
// Extra signals for common stacks that the base rules only detect in a live browser.
const EXTRA = {
  "React": { s: ["react-dom"], i: ["__REACT_DEVTOOLS_GLOBAL_HOOK__|self\\.__next_f|window\\.__remixContext"] },
  "Vue.js": { h: ["<[^>]+\\sdata-v-[0-9a-f]{8}", "<[^>]+\\sdata-server-rendered=\"true\""] },
  "Tailwind CSS": { h: ["<link[^>]+tailwind[^>\"]*\\.css", "class=\"[^\"]{0,200}\\b(?:items-center|justify-between)\\b[^\"]{0,200}\\b(?:px|py|gap)-\\d"], s: ["cdn\\.tailwindcss\\.com"] },
  "Bootstrap": { h: ["<link[^>]+bootstrap(?:@|/)(\\d+\\.\\d+(?:\\.\\d+)?)[^>]*\\.css\\;version:\\1", "<link[^>]+bootstrap(?:\\.min)?\\.css"] },
  "Font Awesome": { h: ["<link[^>]+font-?awesome[^>]*\\.css"] },
  "Google Font API": { h: ["fonts\\.googleapis\\.com/css"] },
  "Vite": { h: ["<script[^>]+type=\"module\"[^>]+src=\"/assets/index-[\\w-]{8}\\.js\"\\;confidence:50"] },
};

function loadRules() {
  const data = JSON.parse(fs.readFileSync(path.join(__dirname, "fingerprints.json"), "utf8"));
  const rules = [];
  for (const [name, t] of Object.entries(data.apps)) {
    if (name === "HSTS") continue; // covered by the security checks
    const x = EXTRA[name] || {};
    const r = {
      name, t,
      h: compileAll(arr(t.h).concat(x.h || [])),
      s: compileAll(arr(t.s).concat(x.s || [])),
      i: compileAll(arr(t.i).concat(x.i || [])),
      H: compileMap(t.H), k: compileMap(t.k), m: compileMap(t.m),
      o: Object.entries(t.o || {}).map(([sel, v]) => ({
        sels: parseSelector(sel),
        e: v.e !== undefined ? compile(v.e) : null,
        t: v.t ? compile(v.t) : null,
        // Class rules should match from the start of a class name.
        a: compileMap(v.a).map(([k, pats]) => [k, k !== "class" ? pats : pats.map((p) => (p.empty ? p : { ...p, re: new RegExp(`(?:^|\\s)(?:${p.re.source})`, "i") }))]),
      })).filter((o) => o.sels.length),
    };
    if (r.h.length || r.s.length || r.i.length || r.H.length || r.k.length || r.m.length || r.o.length) rules.push(r);
  }
  return { rules, apps: data.apps, cats: data.categories };
}

function detect({ html = "", headers = {}, cookies = {} }, db = loadRules()) {
  const page = parseHtml(html);
  const lookup = index(page.els);
  const found = new Map();
  const hit = (name, p, m, how) => {
    let f = found.get(name);
    if (!f) found.set(name, (f = { confidence: 0, version: "", how: new Set(), implied: false }));
    f.confidence = Math.min(100, f.confidence + p.confidence);
    f.how.add(how);
    const v = versionOf(p.version, m || []);
    if (v.length > f.version.length) f.version = v;
  };
  const test = (name, pats, value, how, lower) => {
    for (const p of pats) {
      if (p.empty) { hit(name, p, null, how); continue; }
      if (lower !== undefined && p.lit && !lower.includes(p.lit)) continue;
      const m = p.re.exec(value);
      if (m) hit(name, p, m, how);
    }
  };
  const own = (o, k) => Object.prototype.hasOwnProperty.call(o, k);

  const htmlLower = html.toLowerCase(), scriptsLower = page.scripts.toLowerCase(), srcLower = page.srcs.join("\n").toLowerCase();
  for (const r of db.rules) {
    for (const [k, pats] of r.H) if (own(headers, k)) test(r.name, pats, headers[k], "Header");
    for (const [k, pats] of r.k) if (own(cookies, k)) test(r.name, pats, cookies[k], "Cookie");
    for (const [k, pats] of r.m) for (const v of page.meta.get(k) || []) test(r.name, pats, v, "Meta tag");
    if (r.s.length) {
      const pats = r.s.filter((p) => !p.lit || srcLower.includes(p.lit));
      if (pats.length) for (const src of page.srcs) test(r.name, pats, src, "Script");
    }
    if (r.i.length && page.scripts) test(r.name, r.i, page.scripts, "Inline script", scriptsLower);
    if (r.h.length && html) test(r.name, r.h, html, "HTML", htmlLower);
    for (const o of r.o) {
      let n = 0;
      outer: for (const s of o.sels) {
        for (const el of lookup(s)) {
          if (!matches(s, el)) continue;
          if (o.e) hit(r.name, o.e, null, "HTML");
          if (o.t) {
            const body = html.slice(el.at, el.at + 50000);
            const end = body.toLowerCase().indexOf("</" + el.tag);
            test(r.name, [o.t], end < 0 ? body : body.slice(0, end), "HTML");
          }
          for (const [k, pats] of o.a) if (el.attrs[k] !== undefined) test(r.name, pats, el.attrs[k], "HTML");
          if ((!o.a.length && !o.t) || ++n > 20) break outer;
        }
      }
    }
  }

  const queue = [...found.keys()].filter((n) => found.get(n).confidence >= 50);
  while (queue.length) {
    const from = queue.shift();
    for (const imp of arr((db.apps[from] || {}).n)) {
      const [name, ...attrs] = imp.split("\\;");
      const conf = attrs.map((a) => /^confidence:(\d+)/.exec(a)).find(Boolean);
      if ((conf && Number(conf[1]) < 50) || found.has(name) || !own(db.apps, name)) continue;
      found.set(name, { confidence: 100, version: "", how: new Set(["Implied by " + from]), implied: true });
      queue.push(name);
    }
  }

  // The rule set has a few duplicates that differ only in letter case.
  const merged = new Map();
  for (const [name, f] of found) {
    if (f.confidence < 50) continue;
    const key = name.toLowerCase(), prev = merged.get(key);
    if (!prev) { merged.set(key, [name, f]); continue; }
    const keep = (db.apps[name].n && !db.apps[prev[0]].n) ? [name, f] : prev;
    const other = keep === prev ? f : prev[1];
    other.how.forEach((h) => keep[1].how.add(h));
    if (other.version.length > keep[1].version.length) keep[1].version = other.version;
    keep[1].implied = keep[1].implied && other.implied;
    merged.set(key, keep);
  }

  return [...merged.values()].map(([name, f]) => {
    const t = db.apps[name];
    const cats = arr(t.c).map((c) => db.cats[c]).filter(Boolean).sort((a, b) => a[1] - b[1]);
    return {
      name,
      version: f.version,
      category: cats.length ? cats[0][0] : "Other",
      categories: cats.map((c) => c[0]),
      priority: cats.length ? cats[0][1] : 10,
      confidence: f.confidence,
      implied: f.implied,
      evidence: [...f.how].slice(0, 3),
      description: t.d || "",
      website: /^https?:\/\//i.test(t.w || "") ? t.w : "",
    };
  }).sort((a, b) => a.priority - b.priority || a.category.localeCompare(b.category) || a.name.localeCompare(b.name));
}

if (!isMainThread && workerData && workerData.detect) parentPort.postMessage(detect(workerData.detect));
module.exports = { detect, parseHtml, parseSelector, loadRules, requiredLiteral };
