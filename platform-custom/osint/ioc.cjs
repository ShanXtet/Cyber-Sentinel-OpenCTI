"use strict";
// IOC lookups for URLs and file hashes. The URL itself is never requested;
// only VirusTotal and AlienVault OTX are asked about it.

const net = require("node:net");
const { LookupError, normalizeDomain, shared } = require("./domain.cjs");
const { normalizeIp } = require("./ip.cjs");
const { getJson, iso, uniq, clip, vtKey, apiKey } = shared;

const HASH = /^(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})$/;
const HASH_KIND = { 32: "MD5", 40: "SHA-1", 64: "SHA-256" };

function defang(text) {
  return text.replace(/^hxxp/i, "http").replace(/\[\.\]|\(\.\)|\{\.\}/g, ".").replace(/\[:\]/g, ":").replace(/\[(?:\/|\\\.)\]/g, "/");
}

function normalizeIoc(input) {
  let text = String(input || "").trim();
  if (!text || text.length > 2000) throw new LookupError("Enter a URL or a file hash (MD5, SHA-1 or SHA-256).", "invalid");
  text = defang(text);
  const hash = text.replace(/\s+/g, "").toLowerCase();
  if (HASH.test(hash)) return hash;
  if (/^[a-f0-9]+$/i.test(hash) && [32, 40, 64].includes(hash.length) === false && hash.length >= 32) {
    throw new LookupError("That hash length is not MD5, SHA-1 or SHA-256.", "invalid");
  }
  if (!/^[a-z][a-z0-9+.-]*:\/\//i.test(text)) {
    if (!/[/?#]/.test(text) && !/^www\./i.test(text)) throw new LookupError("Enter a URL or a file hash. Domains and IP addresses have their own pages.", "invalid");
    text = "https://" + text;
  }
  let url;
  try { url = new URL(text); } catch { throw new LookupError("That is not a valid URL.", "invalid"); }
  if (url.protocol !== "http:" && url.protocol !== "https:") throw new LookupError("Only http and https URLs can be looked up.", "invalid");
  if (url.username || url.password) throw new LookupError("Remove the user name and password from the URL.", "invalid");
  const host = url.hostname.replace(/^\[|\]$/g, "");
  if (net.isIP(host)) normalizeIp(host);
  else url.hostname = normalizeDomain(host);
  url.hash = "";
  if (url.href.length > 2000) throw new LookupError("That URL is too long.", "invalid");
  return url.href;
}

function kindOf(value) {
  return HASH.test(value) ? "hash" : "url";
}
function hashAlgo(value) {
  return HASH_KIND[value.length] || "";
}
function vtUrlId(url) {
  return Buffer.from(url, "utf8").toString("base64").replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
}

function statsOf(a) {
  const s = a.last_analysis_stats || {};
  const stats = { malicious: s.malicious || 0, suspicious: s.suspicious || 0, harmless: s.harmless || 0, undetected: s.undetected || 0 };
  stats.total = stats.malicious + stats.suspicious + stats.harmless + stats.undetected;
  const detections = Object.values(a.last_analysis_results || {})
    .filter((r) => r.category === "malicious" || r.category === "suspicious")
    .map((r) => ({ engine: clip(r.engine_name, 60), category: r.category, result: clip(r.result, 60) }))
    .sort((x, y) => x.category.localeCompare(y.category) || x.engine.localeCompare(y.engine));
  return {
    stats,
    reputation: a.reputation || 0,
    votes: { harmless: (a.total_votes || {}).harmless || 0, malicious: (a.total_votes || {}).malicious || 0 },
    categories: uniq(Object.values(a.categories || {}).map((c) => clip(c, 80))).slice(0, 10),
    tags: (a.tags || []).map((t) => clip(t, 60)).slice(0, 15),
    detections: detections.slice(0, 100),
    ranks: [],
    analyzed: iso(a.last_analysis_date),
  };
}

async function lookupVirusTotal(value) {
  const key = vtKey();
  if (!key) return { status: "disabled", message: "VirusTotal is not configured. Set VIRUSTOTAL_API_KEY on the server." };
  const hash = kindOf(value) === "hash";
  const id = hash ? value : vtUrlId(value);
  const { status, body } = await getJson(`https://www.virustotal.com/api/v3/${hash ? "files" : "urls"}/${encodeURIComponent(id)}`, { headers: { "x-apikey": key }, name: "VirusTotal" });
  if (status === 404) return { status: "empty", message: hash ? "VirusTotal has no record of this hash." : "VirusTotal has no record of this URL. It has not been submitted for analysis." };
  if (status === 401 || status === 403) throw new LookupError("VirusTotal rejected the API key.");
  if (status !== 200 || !body || !body.data) throw new LookupError(`VirusTotal returned an error (HTTP ${status}).`);
  const a = body.data.attributes || {};
  const base = statsOf(a);
  if (hash) {
    const threat = a.popular_threat_classification || {};
    return {
      status: "ok",
      data: {
        ...base,
        kind: "hash",
        algo: hashAlgo(value),
        md5: clip(a.md5, 32),
        sha1: clip(a.sha1, 40),
        sha256: clip(a.sha256, 64),
        size: Number(a.size) || 0,
        type: clip(a.type_description || a.type_tag, 80),
        names: uniq([a.meaningful_name].concat(a.names || []).map((n) => clip(n, 120))).slice(0, 8),
        firstSeen: iso(a.first_submission_date),
        lastSeen: iso(a.last_submission_date),
        threat: clip(threat.suggested_threat_label, 80),
      },
    };
  }
  return {
    status: "ok",
    data: {
      ...base,
      kind: "url",
      url: clip(a.url || value, 2000),
      finalUrl: clip(a.last_final_url, 2000),
      title: clip(a.title, 200),
      firstSeen: iso(a.first_submission_date),
      lastSeen: iso(a.last_submission_date),
      submitted: Number(a.times_submitted) || 0,
      httpStatus: Number(a.last_http_response_code) || 0,
    },
  };
}

async function lookupOtx(value) {
  const hash = kindOf(value) === "hash";
  const key = apiKey("OSINT_OTX_API_KEY");
  const headers = key ? { "X-OTX-API-KEY": key } : {};
  const path = hash ? value : encodeURIComponent(value);
  const { status, body } = await getJson(`https://otx.alienvault.com/api/v1/indicators/${hash ? "file" : "url"}/${path}/general`, { headers, timeout: 15000, name: "AlienVault OTX" });
  if (status === 404 || status === 400) return { status: "empty", message: `AlienVault OTX has no record of this ${hash ? "hash" : "URL"}.` };
  if (status !== 200 || !body) throw new LookupError(`AlienVault OTX returned an error (HTTP ${status}).`);
  const info = body.pulse_info || {};
  const pulses = (info.pulses || []).map((p) => ({
    id: /^[a-f0-9]{24}$/.test(p.id || "") ? p.id : "",
    name: clip(p.name, 200),
    modified: iso(p.modified || p.created),
    adversary: clip(p.adversary, 80),
    malware: uniq((p.malware_families || []).map((m) => clip(typeof m === "string" ? m : m.display_name, 60))).slice(0, 4),
  })).sort((x, y) => y.modified.localeCompare(x.modified));
  const notes = uniq((body.validation || []).map((v) => clip(v.name || v.message, 80)));
  if (!info.count && !notes.length) return { status: "empty", message: `AlienVault OTX has no threat reports for this ${hash ? "hash" : "URL"}.` };
  const benign = (n) => /whitelist|allowlist|known good|trusted/i.test(n);
  return { status: "ok", data: { count: info.count || 0, allowlisted: notes.filter(benign), notes: notes.filter((n) => !benign(n)), pulses: pulses.slice(0, 15) } };
}

const SECTIONS = { virustotal: lookupVirusTotal, otx: lookupOtx };

module.exports = { SECTIONS, normalizeIoc, kindOf, hashAlgo, vtUrlId };
