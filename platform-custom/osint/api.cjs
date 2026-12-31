"use strict";
// Same-origin OSINT API served next to OpenCTI under /cs-osint/api/.

const http = require("node:http");
const crypto = require("node:crypto");
const domainLookup = require("./domain.cjs");
const ipLookup = require("./ip.cjs");
const webLookup = require("./web.cjs");
const iocLookup = require("./ioc.cjs");
const { LookupError } = domainLookup;

const ROUTES = {
  ioc: { field: "ioc", sections: iocLookup.SECTIONS, normalize: iocLookup.normalizeIoc },
  web: { field: "web", sections: webLookup.SECTIONS, normalize: webLookup.normalizeSite },
  domain: { field: "domain", sections: domainLookup.SECTIONS, normalize: domainLookup.normalizeDomain },
  ip: { field: "ip", sections: ipLookup.SECTIONS, normalize: ipLookup.normalizeIp },
};

const PREFIX = "/cs-osint/api/";
const CACHE_MS = Number(process.env.OSINT_CACHE_MINUTES || 60) * 60000;
const CACHE_MAX = 800;
const PER_MINUTE = Number(process.env.OSINT_REQUESTS_PER_MINUTE || 84);
const FORWARD = ["cookie", "authorization", "user-agent", "x-forwarded-for", "x-forwarded-proto", "x-real-ip", "origin", "referer", "host", "opencti-draft-id"];

const cache = new Map();
const inflight = new Map();
const sessions = new Map();
const usage = new Map();

function send(res, code, body) {
  if (res.headersSent || res.destroyed) return;
  const text = JSON.stringify(body);
  res.writeHead(code, {
    "Content-Type": "application/json; charset=utf-8",
    "Cache-Control": "no-store",
    "X-Content-Type-Options": "nosniff",
    "Content-Length": Buffer.byteLength(text),
  });
  res.end(text);
}

function remember(map, key, value, max) {
  map.delete(key);
  map.set(key, value);
  while (map.size > max) map.delete(map.keys().next().value);
}

function askOpenCTI(req) {
  const target = new URL(process.env.OSINT_OPENCTI_URL || `http://127.0.0.1:${req.socket.localPort}`);
  const headers = { "content-type": "application/json", accept: "application/json" };
  for (const h of FORWARD) if (req.headers[h]) headers[h] = req.headers[h];
  const payload = JSON.stringify({ query: "{ me { id capabilities { name } } }" });
  headers["content-length"] = Buffer.byteLength(payload);
  return new Promise((resolve, reject) => {
    const call = http.request({ host: target.hostname, port: target.port || 80, path: "/graphql", method: "POST", headers, timeout: 10000, agent: false }, (r) => {
      let text = "";
      r.setEncoding("utf8");
      r.on("data", (d) => { text += d; });
      r.on("error", reject);
      r.on("end", () => {
        try { resolve(((JSON.parse(text) || {}).data || {}).me || null); } catch { resolve(null); }
      });
    });
    call.on("timeout", () => call.destroy(new Error("timeout")));
    call.on("error", reject);
    call.end(payload);
  });
}

async function currentUser(req) {
  const cred = `${req.headers.cookie || ""}|${req.headers.authorization || ""}`;
  if (cred === "|") return null;
  const key = crypto.createHash("sha256").update(cred).digest("hex");
  const hit = sessions.get(key);
  if (hit && Date.now() - hit.at < 30000) return hit.user;
  const me = await askOpenCTI(req);
  if (!me || !me.id) return null;
  const caps = (me.capabilities || []).map((c) => c.name);
  const user = { id: me.id, allowed: caps.includes("BYPASS") || caps.some((c) => String(c).startsWith("KNOWLEDGE")) };
  remember(sessions, key, { at: Date.now(), user }, 200);
  return user;
}

function overLimit(id) {
  const now = Date.now();
  const recent = (usage.get(id) || []).filter((t) => now - t < 60000);
  if (recent.length >= PER_MINUTE) return true;
  recent.push(now);
  remember(usage, id, recent, 500);
  return false;
}

function readBody(req) {
  return new Promise((resolve, reject) => {
    let text = "";
    req.setEncoding("utf8");
    req.on("data", (d) => {
      text += d;
      if (text.length > 8192) { reject(new LookupError("Request too large.", "invalid")); req.removeAllListeners("data"); req.resume(); }
    });
    req.on("end", () => {
      try { resolve(JSON.parse(text) || {}); } catch { reject(new LookupError("Invalid request.", "invalid")); }
    });
    req.on("error", reject);
  });
}

async function lookup(route, section, value, refresh, user) {
  const key = `${route.field}|${section}|${value}`;
  const hit = cache.get(key);
  // A forced refresh still reuses very recent results to protect API quotas.
  if (hit && Date.now() - hit.at < (refresh ? 60000 : CACHE_MS)) return { ...hit.value, cached: true };
  if (inflight.has(key)) return inflight.get(key);
  if (overLimit(user.id)) return { status: "error", message: "Too many lookups. Wait a minute and try again." };
  const job = (async () => {
    let result;
    try {
      result = await route.sections[section](value);
    } catch (err) {
      if (!(err instanceof LookupError)) console.error(`[osint] ${route.field} ${section} lookup failed:`, err && err.message);
      result = { status: "error", message: err instanceof LookupError ? err.message : "This lookup failed unexpectedly." };
    }
    result = { ...result, [route.field]: value, section, fetchedAt: new Date().toISOString() };
    if (result.status === "ok" || result.status === "empty") remember(cache, key, { at: Date.now(), value: result }, CACHE_MAX);
    return result;
  })().finally(() => inflight.delete(key));
  inflight.set(key, job);
  return job;
}

async function handle(req, res) {
  try {
    const name = req.url.slice(PREFIX.length).split("?")[0];
    if (!Object.hasOwn(ROUTES, name)) return send(res, 404, { error: "Not found." });
    const route = ROUTES[name];
    if (req.method !== "POST") return send(res, 405, { error: "Use POST." });
    // A custom header cannot be sent cross-site without a CORS preflight, which is never granted.
    if (req.headers["x-cs-osint"] !== "1" || !/^application\/json/i.test(req.headers["content-type"] || "")) return send(res, 403, { error: "Forbidden." });
    let user;
    try { user = await currentUser(req); } catch { return send(res, 503, { error: "Could not verify your OpenCTI session." }); }
    if (!user) return send(res, 401, { error: "Your OpenCTI session has expired. Sign in again." });
    if (!user.allowed) return send(res, 403, { error: "Your account does not have access to knowledge." });
    const body = await readBody(req);
    const value = route.normalize(body[route.field]);
    if (!Object.hasOwn(route.sections, String(body.section))) return send(res, 400, { error: "Unknown lookup section." });
    return send(res, 200, await lookup(route, body.section, value, body.refresh === true, user));
  } catch (err) {
    if (err instanceof LookupError) return send(res, 400, { error: err.message });
    console.error("[osint] request failed:", err && err.message);
    return send(res, 500, { error: "The lookup failed." });
  }
}

module.exports = { PREFIX, handle };
