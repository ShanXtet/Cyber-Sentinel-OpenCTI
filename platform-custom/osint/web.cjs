"use strict";
// Website fingerprinting. Unlike the other lookups this contacts the site itself,
// so every connection is pinned to a checked public IPv4 address on port 80 or 443.

const dns = require("node:dns").promises;
const http = require("node:http");
const https = require("node:https");
const net = require("node:net");
const path = require("node:path");
const tls = require("node:tls");
const zlib = require("node:zlib");
const { Worker } = require("node:worker_threads");
const { LookupError, normalizeDomain, shared } = require("./domain.cjs");
const { normalizeIp, RESERVED4 } = require("./ip.cjs");
const { clip, iso, uniq } = shared;

const MAX_BODY = 1024 * 1024;
const MAX_REDIRECTS = 5;
const HOP_MS = 10000;
const TOTAL_MS = 25000;
const UA = "Mozilla/5.0 (compatible; Cyber-Sentinel-OSINT/1.0)";

// Optional extra ranges the server must never contact, e.g. the organisation's own public IPs.
const blocked = new net.BlockList();
for (const item of String(process.env.OSINT_BLOCKED_RANGES || "").split(/[\s,]+/).filter(Boolean)) {
  const [addr, bits] = item.split("/");
  const n = bits === undefined ? 32 : Number(bits);
  if (net.isIPv4(addr) && Number.isInteger(n) && n >= 0 && n <= 32) blocked.addSubnet(addr, n, "ipv4");
  else console.error("[osint] ignoring invalid OSINT_BLOCKED_RANGES entry:", item);
}
const allowedIp = (ip) => net.isIPv4(ip) && !RESERVED4.check(ip, "ipv4") && !blocked.check(ip, "ipv4");

function checkHost(hostname) {
  const host = hostname.replace(/^\[|\]$/g, "");
  if (net.isIPv6(host)) throw new LookupError("IPv6 addresses are not supported here. Enter a domain name.", "invalid");
  return net.isIPv4(host) ? normalizeIp(host) : normalizeDomain(host);
}

function checkUrl(u) {
  if (u.protocol !== "http:" && u.protocol !== "https:") throw new LookupError("Only http and https addresses are supported.", "invalid");
  if (u.port) throw new LookupError("Only the standard web ports 80 and 443 are supported.", "invalid");
  if (u.username || u.password) throw new LookupError("Remove the user name and password from the URL.", "invalid");
  u.hostname = checkHost(u.hostname);
  u.hash = "";
  return u;
}

function normalizeSite(input) {
  let text = String(input || "").trim();
  if (!text || text.length > 2000) throw new LookupError("Enter a website address, for example example.com.", "invalid");
  text = text.replace(/^hxxp/i, "http").replace(/\[\.\]|\(\.\)|\{\.\}/g, ".").replace(/\[:\]/g, ":");
  if (/^[a-z][a-z0-9+.-]*:\/\//i.test(text) === false) text = "https://" + text;
  let u;
  try { u = new URL(text); } catch { throw new LookupError("That is not a valid website address.", "invalid"); }
  return checkUrl(u).href;
}

async function resolve(host) {
  let ips;
  if (net.isIPv4(host)) ips = [host];
  else {
    try {
      ips = (await Promise.race([
        dns.lookup(host, { family: 4, all: true }),
        new Promise((_, rej) => setTimeout(() => rej(new Error("timeout")), 6000).unref()),
      ])).map((a) => a.address);
    } catch (err) {
      const e = new LookupError(err.code === "ENOTFOUND" ? `${host} does not resolve to an IPv4 address.` : `Could not resolve ${host}.`);
      e.dns = true;
      throw e;
    }
  }
  if (!ips.length || !ips.every(allowedIp)) throw new LookupError(`${host} points to a private or blocked address, so it was not contacted.`);
  return ips[0];
}

function certInfo(socket, host) {
  const c = socket.getPeerCertificate();
  if (!c || !c.subject) return null;
  const one = (v) => clip(Array.isArray(v) ? v.join(", ") : v || "", 200);
  const nameError = tls.checkServerIdentity(host, c);
  const problem = socket.authorizationError ? String(socket.authorizationError) : nameError ? "ERR_TLS_CERT_ALTNAME_INVALID" : "";
  const sans = String(c.subjectaltname || "").split(", ").filter((s) => s.startsWith("DNS:")).map((s) => clip(s.slice(4).toLowerCase(), 253));
  return {
    trusted: !problem,
    problem: clip(problem, 80),
    subject: one(c.subject.CN || c.subject.O),
    organization: one(c.subject.O),
    issuer: one([c.issuer && c.issuer.O, c.issuer && c.issuer.CN].filter(Boolean).join(" - ")),
    validFrom: iso(c.valid_from),
    validTo: iso(c.valid_to),
    protocol: socket.getProtocol() || "",
    cipher: (socket.getCipher() || {}).name || "",
    fingerprint: clip(c.fingerprint256, 100),
    sanTotal: sans.length,
    sans: sans.slice(0, 50),
  };
}

function fetchOnce(u, ip, deadline) {
  return new Promise((resolveP, rejectP) => {
    const secure = u.protocol === "https:";
    const chunks = [];
    let size = 0, res = null, cert = null, finished = false, truncated = false;
    const limit = Math.max(1000, Math.min(HOP_MS, deadline - Date.now()));
    const done = (err) => {
      if (finished) return;
      finished = true;
      clearTimeout(timer);
      req.destroy();
      if (err) return rejectP(err);
      resolveP({ status: res.statusCode, headers: res.headers, body: Buffer.concat(chunks), truncated, cert });
    };
    const req = (secure ? https : http).request({
      host: ip,
      port: secure ? 443 : 80,
      path: u.pathname + u.search,
      method: "GET",
      agent: false,
      // Invalid certificates are reported in the result; no credentials are ever sent.
      ...(secure ? { rejectUnauthorized: false, servername: net.isIP(u.hostname) ? undefined : u.hostname } : {}),
      headers: { Host: u.host, "User-Agent": UA, Accept: "text/html,application/xhtml+xml;q=0.9,*/*;q=0.5", "Accept-Encoding": "gzip, deflate, br", "Accept-Language": "en" },
    }, (r) => {
      res = r;
      if (secure && r.socket) cert = certInfo(r.socket, u.hostname);
      const type = String(r.headers["content-type"] || "");
      if ((r.statusCode >= 300 && r.statusCode < 400 && r.headers.location) || (type && !/html|xml|text\/plain/i.test(type))) return done();
      const enc = String(r.headers["content-encoding"] || "").toLowerCase().trim();
      let stream = r;
      if (enc === "gzip" || enc === "x-gzip") stream = r.pipe(zlib.createGunzip());
      else if (enc === "deflate") stream = r.pipe(zlib.createInflate());
      else if (enc === "br") stream = r.pipe(zlib.createBrotliDecompress());
      stream.on("data", (d) => {
        if (finished) return;
        if (size + d.length > MAX_BODY) {
          chunks.push(d.subarray(0, MAX_BODY - size));
          size = MAX_BODY;
          truncated = true;
          if (stream !== r) stream.destroy();
          return done();
        }
        chunks.push(d);
        size += d.length;
      });
      stream.on("end", () => done());
      stream.on("error", () => { truncated = true; done(); });
      r.on("error", () => { truncated = true; done(); });
      r.on("aborted", () => { truncated = true; done(); });
    });
    const timer = setTimeout(() => {
      if (res) { truncated = true; done(); } else { const e = new Error("timeout"); e.code = "ETIMEDOUT"; done(e); }
    }, limit);
    req.on("error", (err) => (res ? ((truncated = true), done()) : done(err)));
    req.end();
  });
}

async function fetchSite(start) {
  const deadline = Date.now() + TOTAL_MS;
  let u = checkUrl(new URL(start));
  const chain = [];
  const cookies = new Map();
  let cert = null;
  let note = "";
  for (let hop = 0; ; hop += 1) {
    let ip, r;
    try {
      ip = await resolve(u.hostname);
      try {
        r = await fetchOnce(u, ip, deadline);
      } catch (err) {
        // Many small sites only answer on plain http.
        if (hop === 0 && u.protocol === "https:" && err.code !== "ETIMEDOUT") {
          u = new URL(u.href.replace(/^https:/, "http:"));
          r = await fetchOnce(u, ip, deadline);
        } else throw err;
      }
    } catch (err) {
      if (err instanceof LookupError) throw err;
      throw new LookupError(err.code === "ETIMEDOUT" ? `${u.hostname} did not answer in time.` : `Could not connect to ${u.hostname}${err.code ? ` (${clip(err.code, 40)})` : ""}.`);
    }
    chain.push({ url: clip(u.href, 500), status: r.status, ip });
    if (r.cert) cert = r.cert;
    for (const line of [].concat(r.headers["set-cookie"] || []).slice(0, 50)) {
      const [pair, ...flags] = line.split(";");
      const eq = pair.indexOf("=");
      if (eq < 1) continue;
      const name = clip(pair.slice(0, eq).trim(), 100);
      const f = flags.map((x) => x.trim().toLowerCase());
      const same = (f.find((x) => x.startsWith("samesite=")) || "").slice(9);
      cookies.set(name, { name, value: clip(pair.slice(eq + 1), 500), secure: f.includes("secure"), httpOnly: f.includes("httponly"), sameSite: clip(same, 10) });
    }
    const loc = r.status >= 300 && r.status < 400 && r.headers.location;
    if (!loc) return { final: u, ip, r, chain, cookies: [...cookies.values()], cert: u.protocol === "https:" ? r.cert || cert : null, note };
    if (hop >= MAX_REDIRECTS || Date.now() > deadline) { note = "Stopped following redirects."; return { final: u, ip, r, chain, cookies: [...cookies.values()], cert, note }; }
    try {
      u = checkUrl(new URL(loc, u));
    } catch (err) {
      note = `Did not follow the redirect to ${clip(loc, 200)}. ${err instanceof LookupError ? err.message : ""}`.trim();
      return { final: u, ip, r, chain, cookies: [...cookies.values()], cert, note };
    }
  }
}

// ---------- Detection in a worker ----------
let active = 0;
function runDetect(input) {
  return new Promise((resolveP, rejectP) => {
    const w = new Worker(path.join(__dirname, "detect.cjs"), {
      workerData: { detect: input },
      env: {},
      execArgv: [],
      resourceLimits: { maxOldGenerationSizeMb: 256 },
    });
    const timer = setTimeout(() => { w.terminate(); rejectP(new Error("timeout")); }, 10000);
    w.once("message", (m) => { clearTimeout(timer); resolveP(m); w.terminate(); });
    w.once("error", (e) => { clearTimeout(timer); rejectP(e); });
    w.once("exit", () => { clearTimeout(timer); rejectP(new Error("exit")); });
  });
}

// ---------- Page facts ----------
const entities = (s) => s.replace(/&amp;/g, "&").replace(/&quot;/g, '"').replace(/&#0?39;|&#x27;|&apos;/g, "'").replace(/&lt;/g, "<").replace(/&gt;/g, ">")
  .replace(/&nbsp;/g, " ").replace(/&#(\d{1,6});/g, (_, n) => { try { return String.fromCodePoint(Number(n)); } catch { return ""; } });
const clean = (s, n) => clip(entities(String(s || "")).replace(/\s+/g, " ").trim(), n);

function attr(tag, name) {
  const m = new RegExp(`\\s${name}\\s*=\\s*(?:"([^"]*)"|'([^']*)'|([^\\s>]+))`, "i").exec(tag);
  return m ? m[1] ?? m[2] ?? m[3] ?? "" : "";
}
function pageFacts(html, base) {
  const head = html.slice(0, 300000);
  const lower = head.replace(/[A-Z]+/g, (s) => s.toLowerCase());
  let title = "";
  const t = lower.indexOf("<title");
  if (t >= 0) {
    const s = lower.indexOf(">", t), e = lower.indexOf("</title", t);
    if (s > 0 && e > s) title = clean(head.slice(s + 1, Math.min(e, s + 1000)), 200);
  }
  const metas = {};
  for (const tag of head.match(/<meta\s[^<>]{0,1500}>/gi) || []) {
    const k = (attr(tag, "name") || attr(tag, "property")).toLowerCase();
    if (k && !metas[k]) metas[k] = attr(tag, "content");
  }
  const htmlTag = (head.match(/<html\s[^<>]{0,1500}>/i) || [""])[0];
  const external = new Map();
  for (const tag of html.match(/<(?:script|iframe)\s[^<>]{0,1500}>/gi) || []) {
    try {
      const src = attr(tag, "src");
      if (!src) continue;
      const h = new URL(src, base).hostname;
      if (h && h !== base.hostname && /^[a-z0-9.-]+\.[a-z]{2,}$/.test(h)) external.set(h, (external.get(h) || 0) + 1);
    } catch { /* ignore malformed */ }
  }
  return {
    title,
    description: clean(metas.description || metas["og:description"], 300),
    language: clean(attr(htmlTag, "lang"), 20),
    generator: clean(metas.generator, 100),
    external: [...external].sort((a, b) => b[1] - a[1]).slice(0, 30).map(([host]) => host),
  };
}

function securityChecks(h, secure) {
  const get = (k) => String(h[k] || "");
  const csp = get("content-security-policy");
  const hsts = get("strict-transport-security");
  const age = Number((hsts.match(/max-age\s*=\s*"?(\d+)/i) || [])[1] || 0);
  const xfo = get("x-frame-options");
  const frameAncestors = /frame-ancestors/i.test(csp);
  const checks = [
    { name: "HTTPS", state: secure ? "pass" : "fail", value: secure ? "Served over HTTPS" : "Served over plain HTTP" },
    { name: "Strict-Transport-Security", state: !hsts ? "fail" : age >= 15552000 ? "pass" : "warn", value: hsts || "Missing" },
    { name: "Content-Security-Policy", state: !csp ? "fail" : /script-src[^;]*'unsafe-inline'/i.test(csp) && !/nonce-|strict-dynamic/i.test(csp) ? "warn" : "pass", value: csp || "Missing" },
    { name: "Clickjacking protection", state: xfo || frameAncestors ? "pass" : "fail", value: xfo ? "X-Frame-Options: " + xfo : frameAncestors ? "CSP frame-ancestors" : "Missing X-Frame-Options or frame-ancestors" },
    { name: "X-Content-Type-Options", state: /nosniff/i.test(get("x-content-type-options")) ? "pass" : "fail", value: get("x-content-type-options") || "Missing" },
    { name: "Referrer-Policy", state: get("referrer-policy") ? "pass" : "warn", value: get("referrer-policy") || "Missing" },
    { name: "Permissions-Policy", state: get("permissions-policy") ? "pass" : "warn", value: get("permissions-policy") || "Missing" },
  ];
  const leaks = ["server", "x-powered-by", "x-aspnet-version", "x-aspnetmvc-version", "x-generator"].filter((k) => /\d/.test(get(k))).map((k) => `${k}: ${get(k)}`);
  checks.push({ name: "Version disclosure", state: leaks.length ? "warn" : "pass", value: leaks.join(", ") || "No software versions in headers" });
  return checks.map((c) => ({ ...c, value: clip(c.value, 300) }));
}

function decodeBody(buf, type) {
  const cs = ((/charset=["']?([\w-]+)/i.exec(type) || /<meta[^<>]{0,200}charset=["']?([\w-]+)/i.exec(buf.subarray(0, 2048).toString("latin1")) || [])[1] || "utf-8");
  try { return new TextDecoder(cs).decode(buf); } catch { return buf.toString("utf8"); }
}

async function lookupSite(site) {
  if (process.env.OSINT_WEB_ENABLED === "false") return { status: "disabled", message: "Website fingerprinting is turned off on the server." };
  if (active >= 3) throw new LookupError("Other website checks are running. Try again in a few seconds.");
  active += 1;
  try {
    const started = Date.now();
    const { final, ip, r, chain, cookies, cert, note } = await fetchSite(site);
    const ms = Date.now() - started;
    const headers = {};
    for (const [k, v] of Object.entries(r.headers)) if (k !== "set-cookie") headers[k] = clip(Array.isArray(v) ? v.join(", ") : v, 4000);
    const type = headers["content-type"] || "";
    const html = decodeBody(r.body, type);
    const jar = {};
    for (const c of cookies) jar[c.name.toLowerCase()] = c.value;
    let technologies = [], detectError = "";
    try {
      technologies = await runDetect({ html, headers, cookies: jar });
    } catch (err) {
      console.error("[osint] fingerprint detection failed:", err && err.message);
      detectError = "Technology detection did not finish for this page.";
    }
    const challenged = headers["cf-mitigated"] === "challenge" || ([403, 429, 503].includes(r.status) && /just a moment|captcha|access denied|attention required/i.test(html.slice(0, 20000)));
    return {
      status: "ok",
      data: {
        host: final.hostname,
        url: clip(final.href, 500),
        ip,
        statusCode: r.status,
        ms,
        bytes: r.body.length,
        truncated: r.truncated,
        note: uniq([note, challenged ? "The site answered with a bot check or access block, so few technologies may be detected."
          : r.status >= 400 ? `The site answered with HTTP ${r.status}, so few technologies may be detected.` : ""]).join(" "),
        chain,
        ...pageFacts(html, final),
        server: clip(headers.server, 100),
        technologies: technologies.slice(0, 150),
        detectError,
        checks: securityChecks(headers, final.protocol === "https:"),
        cert,
        cookies: cookies.slice(0, 40).map(({ value, ...c }) => c),
        headers: Object.entries(headers).slice(0, 60).map(([name, value]) => ({ name, value: clip(value, 500) })),
      },
    };
  } finally {
    active -= 1;
  }
}

module.exports = { SECTIONS: { site: lookupSite }, normalizeSite, allowedIp, securityChecks };
