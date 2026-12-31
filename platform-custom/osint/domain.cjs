"use strict";
// Domain intelligence lookups. Every request goes to a fixed public provider
// (or the registry it names); the looked-up domain itself is never contacted.

const net = require("node:net");
const { domainToASCII } = require("node:url");

const UA = "Cyber-Sentinel-OSINT/1.0";
const MAX_BYTES = 8 * 1024 * 1024;
const INTERNAL_TLDS = new Set(["local", "localhost", "internal", "lan", "home", "corp", "intranet", "arpa", "onion", "test", "invalid", "example"]);

class LookupError extends Error {
  constructor(message, status = "error") {
    super(message);
    this.status = status;
  }
}

function normalizeDomain(input) {
  let text = String(input || "").trim().toLowerCase();
  if (!text || text.length > 2000) throw new LookupError("Enter a domain name, for example example.com.", "invalid");
  // Accept defanged indicators and pasted URLs.
  text = text.replace(/^hxxp/, "http").replace(/\[\.\]|\(\.\)|\{\.\}/g, ".").replace(/\[:\]/g, ":");
  if (text.includes("@") && !text.includes("/")) text = text.slice(text.lastIndexOf("@") + 1);
  let host;
  try {
    host = new URL(/^[a-z][a-z0-9+.-]*:\/\//.test(text) ? text : "http://" + text).hostname;
  } catch {
    throw new LookupError("That is not a valid domain name.", "invalid");
  }
  host = domainToASCII(host.replace(/^\*\./, "").replace(/\.$/, ""));
  if (net.isIP(host.replace(/^\[|\]$/g, ""))) throw new LookupError("Enter a domain name. IP addresses are not supported here.", "invalid");
  const labels = host.split(".");
  const valid = host.length <= 253 && labels.length >= 2 &&
    labels.every((l) => /^[a-z0-9_]([a-z0-9_-]{0,61}[a-z0-9_])?$/.test(l)) &&
    /^([a-z]{2,63}|xn--[a-z0-9-]{1,59})$/.test(labels[labels.length - 1]);
  if (!valid) throw new LookupError("That is not a valid domain name.", "invalid");
  if (INTERNAL_TLDS.has(labels[labels.length - 1])) throw new LookupError("Only public internet domains can be looked up.", "invalid");
  return host;
}

async function readLimited(res) {
  const chunks = [];
  let size = 0;
  for await (const chunk of res.body) {
    size += chunk.length;
    if (size > MAX_BYTES) throw new LookupError("The source returned too much data.");
    chunks.push(chunk);
  }
  return Buffer.concat(chunks).toString("utf8");
}

async function getText(url, { headers = {}, timeout = 12000, name = "The source" } = {}) {
  let res;
  let text;
  try {
    res = await fetch(url, { headers: { "User-Agent": UA, Accept: "application/json", ...headers }, signal: AbortSignal.timeout(timeout) });
    text = res.body ? await readLimited(res) : "";
  } catch (err) {
    if (err instanceof LookupError) throw err;
    throw new LookupError(err && err.name === "TimeoutError" ? `${name} did not answer in time.` : `${name} could not be reached.`);
  }
  if (res.status === 429) throw new LookupError(`${name} rate limit reached. Try again later.`);
  return { status: res.status, text, url: res.url };
}

async function getJson(url, options) {
  const { status, text, url: finalUrl } = await getText(url, options);
  let body = null;
  try { body = text ? JSON.parse(text) : null; } catch { body = null; }
  return { status, body, url: finalUrl };
}

function iso(value) {
  if (value === undefined || value === null || value === "") return "";
  // Slash dates such as 2027/03/31 would otherwise be read in the server's local time zone.
  const date = typeof value === "number" ? new Date(value * 1000) : new Date(String(value).replace(/^(\d{4})\/(\d\d)\/(\d\d)$/, "$1-$2-$3"));
  return Number.isNaN(date.getTime()) ? "" : date.toISOString();
}
const uniq = (list) => [...new Set(list.filter(Boolean))];
const clip = (value, n = 500) => String(value ?? "").slice(0, n);

// ---------- DNS ----------
const DNS_TYPES = { A: 1, NS: 2, CNAME: 5, SOA: 6, MX: 15, TXT: 16, AAAA: 28, CAA: 257 };
const DNS_NAMES = Object.fromEntries(Object.entries(DNS_TYPES).map(([k, v]) => [v, k]));

async function dnsQuery(name, type) {
  const q = `name=${encodeURIComponent(name)}&type=${type}`;
  for (const base of ["https://dns.google/resolve?", "https://cloudflare-dns.com/dns-query?"]) {
    try {
      const { status, body } = await getJson(base + q, { headers: { Accept: "application/dns-json" }, timeout: 6000, name: "DNS resolver" });
      if (status === 200 && body && typeof body.Status === "number") return body;
    } catch { /* try the next resolver */ }
  }
  throw new LookupError("DNS resolvers could not be reached.");
}

function dnsValue(type, data) {
  let value = String(data || "");
  if (type === "TXT") value = value.replace(/^"|"$/g, "").replace(/"\s*"/g, "");
  else if (type !== "CAA") value = value.replace(/\.(?=\s|$)/g, "");
  return clip(value, 1500);
}

async function lookupDns(domain) {
  const types = Object.keys(DNS_TYPES);
  const [answers, dmarc] = await Promise.all([
    Promise.all(types.map((t) => dnsQuery(domain, t))),
    dnsQuery("_dmarc." + domain, "TXT").catch(() => ({})),
  ]);
  const seen = new Set();
  const records = [];
  for (const answer of answers) {
    for (const r of answer.Answer || []) {
      const type = DNS_NAMES[r.type];
      if (!type) continue;
      const value = dnsValue(type, r.data);
      const key = type + "|" + value;
      if (seen.has(key)) continue;
      seen.add(key);
      records.push({ type, value, ttl: r.TTL });
    }
  }
  const first = answers[0];
  if (first.Status === 3) return { status: "empty", message: "This domain does not exist in DNS (NXDOMAIN)." };
  if (first.Status !== 0 && !records.length) throw new LookupError("DNS lookup failed (SERVFAIL). The domain's name servers may be down.");
  const dmarcValue = (dmarc.Answer || []).filter((r) => r.type === 16).map((r) => dnsValue("TXT", r.data)).find((v) => /^v=DMARC1/i.test(v)) || "";
  const spf = (records.find((r) => r.type === "TXT" && /^v=spf1/i.test(r.value)) || {}).value || "";
  const policy = (dmarcValue.match(/(?:^|;)\s*p=([a-z]+)/i) || [])[1] || "";
  return { status: "ok", data: { records, dnssec: !!first.AD, spf, dmarc: dmarcValue, dmarcPolicy: policy.toLowerCase() } };
}

// ---------- Registration (RDAP, WHOIS fallback) ----------
let bootstrap = { at: 0, map: null };
async function rdapBase(tld) {
  if (!bootstrap.map || Date.now() - bootstrap.at > 24 * 3600 * 1000) {
    const { status, body } = await getJson("https://data.iana.org/rdap/dns.json", { name: "IANA RDAP directory" });
    if (status !== 200 || !body || !Array.isArray(body.services)) throw new LookupError("IANA RDAP directory is unavailable.");
    const map = new Map();
    for (const [tlds, urls] of body.services) {
      const url = (urls || []).find((u) => u.startsWith("https://"));
      if (url) for (const t of tlds) map.set(t.toLowerCase(), url.endsWith("/") ? url : url + "/");
    }
    bootstrap = { at: Date.now(), map };
  }
  return bootstrap.map.get(tld) || "";
}

function vcard(entity, field) {
  const items = (entity && entity.vcardArray && entity.vcardArray[1]) || [];
  const hit = items.find((i) => i[0] === field);
  if (!hit) return "";
  return clip(Array.isArray(hit[3]) ? hit[3].filter(Boolean).join(", ") : hit[3], 200);
}
function findEntity(entities, role) {
  for (const e of entities || []) {
    if ((e.roles || []).includes(role)) return e;
    const nested = findEntity(e.entities, role);
    if (nested) return nested;
  }
  return null;
}

function parseRdap(body, name) {
  const event = (action) => iso(((body.events || []).find((e) => e.eventAction === action) || {}).eventDate);
  const registrar = findEntity(body.entities, "registrar");
  const abuse = registrar ? findEntity(registrar.entities, "abuse") : null;
  const registrant = findEntity(body.entities, "registrant");
  const adr = registrant && (((registrant.vcardArray || [])[1] || []).find((i) => i[0] === "adr"));
  const ianaId = ((registrar && registrar.publicIds) || []).find((p) => /iana/i.test(p.type || ""));
  return {
    source: "RDAP",
    domain: String(body.ldhName || name).toLowerCase(),
    registrar: vcard(registrar, "fn"),
    registrarId: ianaId ? clip(ianaId.identifier, 20) : "",
    abuseEmail: vcard(abuse, "email"),
    organization: vcard(registrant, "org"),
    country: adr ? clip((adr[1] && adr[1].cc) || (Array.isArray(adr[3]) ? adr[3][6] : ""), 60) : "",
    created: event("registration"),
    updated: event("last changed"),
    expires: event("expiration"),
    statuses: (body.status || []).map((s) => clip(s, 80)),
    nameservers: uniq((body.nameservers || []).map((n) => String(n.ldhName || "").toLowerCase().replace(/\.$/, ""))),
    dnssec: body.secureDNS && typeof body.secureDNS.delegationSigned === "boolean" ? body.secureDNS.delegationSigned : null,
  };
}

function whoisQuery(server, query) {
  return new Promise((resolve, reject) => {
    let out = "";
    const socket = net.connect({ host: server, port: 43 });
    const fail = () => { socket.destroy(); reject(new LookupError("The WHOIS server could not be reached.")); };
    socket.setTimeout(8000, fail);
    socket.on("connect", () => socket.write(query + "\r\n"));
    socket.on("data", (d) => { out += d.toString("utf8"); if (out.length > 65536) socket.destroy(); });
    socket.on("error", fail);
    socket.on("close", () => resolve(out));
  });
}

function parseWhois(raw, name) {
  // JPRS writes "g. [Organization]   value"; turn that into "Organization: value".
  const text = String(raw).replace(/^[ \t]*(?:[a-z]\. )?\[([^\]]+)\][ \t]+/gm, "$1: ").replace(/^[ \t]*\[([^\]]+)\][ \t]*$/gm, "");
  const pick = (re) => { const m = text.match(re); return m ? clip(m[1].trim(), 200) : ""; };
  const all = (re) => uniq([...text.matchAll(re)].map((m) => m[1].toLowerCase().replace(/\.$/, "")));
  return {
    source: "WHOIS",
    domain: name,
    registrar: pick(/^\s*(?:sponsoring )?registrar(?: name)?:\s*(.+)$/im),
    registrarId: pick(/^\s*registrar iana id:\s*(\d+)/im),
    abuseEmail: pick(/^\s*registrar abuse contact email:\s*(\S+@\S+)/im),
    organization: pick(/^\s*(?:registrant organi[sz]ation|org(?:ani[sz]ation)?):\s*(.+)$/im),
    country: pick(/^\s*registrant country:\s*(.+)$/im),
    created: iso(pick(/^[ \t]*(?:creation date|created(?: on| date)?|registered(?: on| date)?|registration (?:time|date)|connected date):[ \t]*(\S+)/im)),
    updated: iso(pick(/^[ \t]*(?:updated(?: date)?|last[- ]?(?:updated|modified|update|changed)|changed|modified):[ \t]*(\S+)/im)),
    expires: iso(pick(/^[ \t]*(?:registry expiry date|registrar registration expiration date|expir(?:y|ation|es|e)(?: date| on)?|paid-till|renewal date):[ \t]*(\S+)/im) || pick(/^state:.*\((\d{4}\/\d\d\/\d\d)\)/im)),
    statuses: uniq([...text.matchAll(/^[ \t]*(?:domain )?(?:status|state):[ \t]*([^\r\n(]+)/gim)].map((m) => clip(m[1].trim().split(" http")[0], 80))).slice(0, 12),
    nameservers: all(/^[ \t]*(?:name ?server|nserver):[ \t]*([a-z0-9.-]+\.[a-z]{2,}\.?)/gim),
    dnssec: null,
  };
}

function candidates(domain) {
  const labels = domain.split(".");
  const out = [];
  for (let i = Math.max(0, labels.length - 5); i <= labels.length - 2; i += 1) out.push(labels.slice(i).join("."));
  return out;
}

async function lookupRegistration(domain) {
  const tld = domain.split(".").pop();
  const base = await rdapBase(tld);
  if (base) {
    for (const name of candidates(domain)) {
      const { status, body } = await getJson(`${base}domain/${encodeURIComponent(name)}`, { headers: { Accept: "application/rdap+json, application/json" }, name: "The registry" });
      if (status === 200 && body) return { status: "ok", data: parseRdap(body, name) };
      if (![400, 404, 422].includes(status)) throw new LookupError(`The registry returned an error (HTTP ${status}).`);
    }
    return { status: "empty", message: "The registry has no registration record for this domain." };
  }
  const iana = await whoisQuery("whois.iana.org", tld);
  const server = (iana.match(/^whois:\s*([a-z0-9.-]+)\s*$/im) || [])[1];
  if (!server) return { status: "empty", message: `The .${tld} registry does not publish RDAP or WHOIS data.` };
  // DENIC answers for the parent domain even when asked about a subdomain.
  for (const name of candidates(domain).slice(tld === "de" ? -1 : -2)) {
    const query = tld === "jp" ? name + "/e" : tld === "de" ? "-T dn " + name : name;
    const text = await whoisQuery(server, query);
    if (!text.trim()) throw new LookupError("The WHOIS server returned no answer. Try again later.");
    if (/limit exceeded|quota exceeded|too many (requests|queries)/i.test(text)) throw new LookupError("WHOIS rate limit reached. Try again later.");
    const data = parseWhois(text, name);
    const listed = data.statuses.length && !data.statuses.some((s) => /free|available|no match|not found/i.test(s));
    if (data.registrar || data.created || data.expires || data.nameservers.length || data.organization || listed) return { status: "ok", data };
  }
  return { status: "empty", message: "The registry has no registration record for this domain." };
}

// ---------- VirusTotal ----------
function apiKey(name) {
  const key = String(process.env[name] || "").trim();
  return /^(changeme|your|xxx|<.*>)/i.test(key) ? "" : key;
}
const vtKey = () => apiKey("OSINT_VIRUSTOTAL_API_KEY");

const lookupVirusTotal = (domain) => vtLookup("domains", domain, "domain");

async function vtLookup(collection, value, noun) {
  const key = vtKey();
  if (!key) return { status: "disabled", message: "VirusTotal is not configured. Set VIRUSTOTAL_API_KEY on the server." };
  const { status, body } = await getJson(`https://www.virustotal.com/api/v3/${collection}/${encodeURIComponent(value)}`, { headers: { "x-apikey": key }, name: "VirusTotal" });
  if (status === 404) return { status: "empty", message: `VirusTotal has no record of this ${noun}.` };
  if (status === 401 || status === 403) throw new LookupError("VirusTotal rejected the API key.");
  if (status !== 200 || !body || !body.data) throw new LookupError(`VirusTotal returned an error (HTTP ${status}).`);
  const a = body.data.attributes || {};
  const s = a.last_analysis_stats || {};
  const stats = { malicious: s.malicious || 0, suspicious: s.suspicious || 0, harmless: s.harmless || 0, undetected: s.undetected || 0 };
  stats.total = stats.malicious + stats.suspicious + stats.harmless + stats.undetected;
  const detections = Object.values(a.last_analysis_results || {})
    .filter((r) => r.category === "malicious" || r.category === "suspicious")
    .map((r) => ({ engine: clip(r.engine_name, 60), category: r.category, result: clip(r.result, 60) }))
    .sort((x, y) => x.category.localeCompare(y.category) || x.engine.localeCompare(y.engine));
  const ranks = Object.entries(a.popularity_ranks || {}).map(([source, r]) => ({ source: clip(source, 40), rank: r.rank })).sort((x, y) => x.rank - y.rank);
  const extra = collection === "domains"
    ? { registrar: clip(a.registrar, 200), created: iso(a.creation_date), expires: iso(a.expiration_date) }
    : { asn: a.asn ? "AS" + clip(a.asn, 12) : "", owner: clip(a.as_owner, 200), network: clip(a.network, 60), country: clip(a.country, 10) };
  return {
    status: "ok",
    data: {
      stats,
      reputation: a.reputation || 0,
      votes: { harmless: (a.total_votes || {}).harmless || 0, malicious: (a.total_votes || {}).malicious || 0 },
      categories: uniq(Object.values(a.categories || {}).map((c) => clip(c, 80))).slice(0, 10),
      tags: (a.tags || []).map((t) => clip(t, 60)).slice(0, 15),
      detections: detections.slice(0, 100),
      ranks: ranks.slice(0, 5),
      analyzed: iso(a.last_analysis_date),
      ...extra,
    },
  };
}

// ---------- AlienVault OTX ----------
const lookupOtx = (domain) => otxLookup("domain", domain, "domain");

async function otxLookup(type, value, noun) {
  const key = apiKey("OSINT_OTX_API_KEY");
  const headers = key ? { "X-OTX-API-KEY": key } : {};
  const { status, body } = await getJson(`https://otx.alienvault.com/api/v1/indicators/${type}/${encodeURIComponent(value).replace(/%3A/g, ":")}/general`, { headers, timeout: 15000, name: "AlienVault OTX" });
  if (status === 404 || status === 400) return { status: "empty", message: `AlienVault OTX has no record of this ${noun}.` };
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
  if (!info.count && !notes.length) return { status: "empty", message: `AlienVault OTX has no threat reports for this ${noun}.` };
  // For addresses, OTX also uses this list for neutral notes such as Tor exits and dynamic ranges.
  const benign = (n) => type === "domain" || /whitelist|allowlist|known good|trusted|akamai|cloudflare|google|amazon|microsoft/i.test(n);
  return { status: "ok", data: { count: info.count || 0, allowlisted: notes.filter(benign), notes: notes.filter((n) => !benign(n)), pulses: pulses.slice(0, 15) } };
}

// ---------- Subdomains (certificate transparency) ----------
function collectNames(domain, entries) {
  const map = new Map();
  for (const { names, date } of entries) {
    for (const raw of names) {
      const name = String(raw).trim().toLowerCase().replace(/^\*\./, "");
      if (!name.endsWith("." + domain) || !/^[a-z0-9_.-]+$/.test(name)) continue;
      const prev = map.get(name) || "";
      if (!map.has(name) || date > prev) map.set(name, date);
    }
  }
  return [...map].map(([name, seen]) => ({ name, seen })).sort((x, y) => y.seen.localeCompare(x.seen) || x.name.localeCompare(y.name));
}

async function lookupSubdomains(domain) {
  let source = "Cert Spotter";
  let list = null;
  let partial = false;
  try {
    const { status, body } = await getJson(`https://api.certspotter.com/v1/issuances?domain=${encodeURIComponent(domain)}&include_subdomains=true&expand=dns_names`, { timeout: 12000, name: source });
    if (status === 200 && Array.isArray(body)) {
      partial = body.length >= 100;
      list = collectNames(domain, body.map((c) => ({ names: c.dns_names || [], date: iso(c.not_before) })));
    }
  } catch { /* fall through to crt.sh */ }
  if (!list) {
    source = "crt.sh";
    const { status, body } = await getJson(`https://crt.sh/?q=${encodeURIComponent("%." + domain)}&output=json&exclude=expired`, { timeout: 15000, name: "Certificate transparency" });
    if (status !== 200 || !Array.isArray(body)) throw new LookupError("Certificate transparency sources are unavailable. Try again later.");
    list = collectNames(domain, body.map((c) => ({ names: String(c.name_value || "").split("\n"), date: iso(c.not_before ? c.not_before + "Z" : "") })));
  }
  if (!list.length) return { status: "empty", message: "No subdomains found in current certificate transparency records." };
  return { status: "ok", data: { source, total: list.length, partial: partial || list.length > 500, subdomains: list.slice(0, 500) } };
}

const SECTIONS = { dns: lookupDns, registration: lookupRegistration, virustotal: lookupVirusTotal, otx: lookupOtx, subdomains: lookupSubdomains };

const shared = { getJson, getText, iso, uniq, clip, dnsQuery, dnsValue, vcard, findEntity, apiKey, vtKey, vtLookup, otxLookup };

module.exports = { SECTIONS, LookupError, normalizeDomain, parseRdap, parseWhois, collectNames, shared };
