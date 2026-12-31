"use strict";
// IP intelligence lookups. Every request goes to a fixed public provider
// (or the registry IANA names); the looked-up address itself is never contacted.

const net = require("node:net");
const { LookupError, shared } = require("./domain.cjs");
const { getJson, getText, iso, uniq, clip, dnsQuery, dnsValue, vcard, findEntity, apiKey, vtKey, vtLookup, otxLookup } = shared;

const path = (ip) => encodeURIComponent(ip).replace(/%3A/g, ":");
const num = (v) => (Number.isFinite(Number(v)) ? Number(v) : 0);
const list = (v) => (Array.isArray(v) ? v : []);
const host = (v) => {
  const name = String(v || "").trim().toLowerCase().replace(/\.$/, "");
  return name.length <= 253 && /^[a-z0-9_]([a-z0-9_.-]*[a-z0-9_])?\.[a-z0-9-]{2,}$/.test(name) ? name : "";
};

// ---------- Input ----------
function blockList(type, ranges) {
  const blocks = new net.BlockList();
  for (const r of ranges) {
    const [addr, bits] = r.split("/");
    blocks.addSubnet(addr, Number(bits), type);
  }
  return blocks;
}
const RESERVED4 = blockList("ipv4", ["0.0.0.0/8", "10.0.0.0/8", "100.64.0.0/10", "127.0.0.0/8", "169.254.0.0/16", "172.16.0.0/12",
  "192.0.0.0/24", "192.0.2.0/24", "192.88.99.0/24", "192.168.0.0/16", "198.18.0.0/15", "198.51.100.0/24", "203.0.113.0/24", "224.0.0.0/3"]);
const GLOBAL6 = blockList("ipv6", ["2000::/3"]);
const RESERVED6 = blockList("ipv6", ["2001:db8::/32", "2001::/23", "2002::/16", "3fff::/20"]);

function normalizeIp(input) {
  let text = String(input || "").trim().toLowerCase();
  if (!text || text.length > 2000) throw new LookupError("Enter an IP address, for example 8.8.8.8.", "invalid");
  text = text.replace(/^hxxp/, "http").replace(/\[\.\]|\(\.\)|\{\.\}/g, ".").replace(/\[:\]/g, ":");
  if (/^\d+\.\d+\.\d+\.\d+\/\d{1,2}$/.test(text) || /^[0-9a-f:]+\/\d{1,3}$/.test(text)) {
    throw new LookupError("Enter a single IP address. Ranges are not supported.", "invalid");
  }
  let ip = text;
  if (!net.isIP(ip)) {
    const v4 = ip.match(/^(?:[a-z][a-z0-9+.-]*:\/\/)?(\d{1,3}(?:\.\d{1,3}){3})(?::\d{1,5})?(?:[/?#].*)?$/);
    const v6 = ip.match(/^(?:[a-z][a-z0-9+.-]*:\/\/)?\[([0-9a-f:.]+)\](?::\d{1,5})?(?:[/?#].*)?$/);
    ip = v4 ? v4[1] : v6 ? v6[1] : "";
  }
  const version = ip.includes("%") ? 0 : net.isIP(ip);
  if (!version) throw new LookupError("That is not a valid IP address.", "invalid");
  if (version === 6) {
    ip = new URL(`http://[${ip}]/`).hostname.slice(1, -1);
    const mapped = ip.match(/^::ffff:([0-9a-f]{1,4}):([0-9a-f]{1,4})$/);
    if (mapped) {
      const [hi, lo] = [parseInt(mapped[1], 16), parseInt(mapped[2], 16)];
      ip = [hi >> 8, hi & 255, lo >> 8, lo & 255].join(".");
    }
  }
  const isPublic = net.isIPv4(ip) ? !RESERVED4.check(ip, "ipv4") : GLOBAL6.check(ip, "ipv6") && !RESERVED6.check(ip, "ipv6");
  if (!isPublic) throw new LookupError("Only public internet addresses can be looked up. This one is private or reserved.", "invalid");
  return ip;
}

function expand6(ip) {
  const [head, tail] = ip.split("::");
  const a = head ? head.split(":") : [];
  const b = tail ? tail.split(":") : [];
  const groups = tail === undefined ? a : a.concat(Array(8 - a.length - b.length).fill("0"), b);
  return groups.map((g) => g.padStart(4, "0")).join("");
}
function reverseName(ip) {
  return net.isIPv4(ip)
    ? ip.split(".").reverse().join(".") + ".in-addr.arpa"
    : expand6(ip).split("").reverse().join(".") + ".ip6.arpa";
}

// ---------- Location and network ----------
function countryName(code) {
  if (!/^[A-Z]{2}$/.test(code || "")) return "";
  try { return new Intl.DisplayNames(["en"], { type: "region" }).of(code) || code; } catch { return code; }
}
const ripe = async (call, ip, timeout = 10000) => {
  const { status, body } = await getJson(`https://stat.ripe.net/data/${call}/data.json?resource=${path(ip)}&sourceapp=cyber-sentinel-osint`, { timeout, name: "RIPEstat" });
  if (status !== 200 || !body || !body.data) throw new LookupError(`RIPEstat returned an error (HTTP ${status}).`);
  return body.data;
};

async function geoPrimary(ip) {
  const { status, body: b } = await getJson(`https://ipwho.is/${path(ip)}`, { timeout: 8000, name: "ipwho.is" });
  if (status !== 200 || !b || b.success !== true) throw new LookupError("ipwho.is is unavailable.");
  const c = b.connection || {};
  return {
    source: "ipwho.is",
    country: clip(b.country, 80), countryCode: clip(b.country_code, 4), region: clip(b.region, 80), city: clip(b.city, 80),
    latitude: typeof b.latitude === "number" ? b.latitude : null, longitude: typeof b.longitude === "number" ? b.longitude : null,
    timezone: clip(b.timezone && b.timezone.id, 60),
    asn: c.asn ? "AS" + num(c.asn) : "", isp: clip(c.isp, 200), organization: clip(c.org, 200),
    ownerDomain: host(c.domain), usage: clip(c.type, 40),
  };
}
async function geoFallback(ip) {
  const [geo, route] = await Promise.allSettled([ripe("maxmind-geo-lite", ip, 15000), ripe("prefix-overview", ip)]);
  if (geo.status === "rejected" && route.status === "rejected") throw new LookupError("Location sources could not be reached.");
  const loc = geo.value ? (list((list(geo.value.located_resources)[0] || {}).locations)[0] || {}) : {};
  const as = route.value ? (list(route.value.asns)[0] || {}) : {};
  const code = /^[A-Z]{2}$/.test(loc.country || "") ? loc.country : "";
  return {
    source: "RIPEstat",
    country: countryName(code), countryCode: code, region: "", city: clip(loc.city, 80),
    latitude: typeof loc.latitude === "number" ? loc.latitude : null, longitude: typeof loc.longitude === "number" ? loc.longitude : null,
    timezone: "", asn: as.asn ? "AS" + num(as.asn) : "", isp: clip(as.holder, 200), organization: "", ownerDomain: "", usage: "",
  };
}
async function lookupNetwork(ip) {
  const [geo, ptr] = await Promise.all([
    geoPrimary(ip).catch(() => geoFallback(ip)),
    dnsQuery(reverseName(ip), "PTR").then((r) => uniq(list(r.Answer).filter((a) => a.type === 12).map((a) => host(dnsValue("PTR", a.data))))).catch(() => []),
  ]);
  return { status: "ok", data: { ...geo, reverseDns: ptr.slice(0, 5) } };
}

// ---------- Registration (RDAP) ----------
const bootstraps = {};
async function rdapBase(ip) {
  const v4 = net.isIPv4(ip);
  const file = v4 ? "ipv4" : "ipv6";
  const type = file;
  let boot = bootstraps[file];
  if (!boot || Date.now() - boot.at > 24 * 3600 * 1000) {
    const { status, body } = await getJson(`https://data.iana.org/rdap/${file}.json`, { name: "IANA RDAP directory" });
    if (status !== 200 || !body || !Array.isArray(body.services)) throw new LookupError("IANA RDAP directory is unavailable.");
    const services = [];
    for (const [ranges, urls] of body.services) {
      const url = list(urls).find((u) => u.startsWith("https://"));
      if (url) services.push({ url: url.endsWith("/") ? url : url + "/", blocks: blockList(type, list(ranges)) });
    }
    boot = bootstraps[file] = { at: Date.now(), services };
  }
  const hit = boot.services.find((s) => s.blocks.check(ip, type));
  return hit ? hit.url : "";
}

const REGISTRIES = { arin: "ARIN", ripe: "RIPE NCC", apnic: "APNIC", lacnic: "LACNIC", afrinic: "AFRINIC" };

function parseIpRdap(body, url) {
  const event = (action) => iso((list(body.events).find((e) => e.eventAction === action) || {}).eventDate);
  const entities = list(body.entities);
  const org = entities.find((e) => vcard(e, "kind") === "org");
  const registrant = entities.find((e) => list(e.roles).includes("registrant") && !/-mnt$/i.test(vcard(e, "fn")));
  const abuse = findEntity(entities, "abuse");
  const cidrs = list(body.cidr0_cidrs).map((c) => `${c.v4prefix || c.v6prefix}/${c.length}`);
  const server = String(url || "").toLowerCase();
  const registry = Object.keys(REGISTRIES).find((k) => server.includes(k));
  const remark = list(body.remarks).find((r) => /description/i.test(r.title || "")) || {};
  return {
    name: clip(body.name, 120),
    handle: clip(body.handle, 120),
    range: body.startAddress && body.endAddress ? `${clip(body.startAddress, 45)} - ${clip(body.endAddress, 45)}` : "",
    cidrs: cidrs.slice(0, 6).map((c) => clip(c, 50)),
    type: clip(body.type, 60),
    country: countryName(String(body.country || "").toUpperCase()) || clip(body.country, 60),
    organization: vcard(org || registrant, "fn"),
    description: clip(list(remark.description).join(" "), 300),
    abuseEmail: vcard(abuse, "email"),
    registry: registry ? REGISTRIES[registry] : clip(body.port43, 80),
    created: event("registration"),
    updated: event("last changed"),
  };
}

async function lookupRegistration(ip) {
  const base = await rdapBase(ip);
  if (!base) return { status: "empty", message: "No registry is listed for this address." };
  const { status, body } = await getJson(`${base}ip/${path(ip)}`, { headers: { Accept: "application/rdap+json, application/json" }, name: "The registry" });
  if (status === 404) return { status: "empty", message: "The registry has no record for this address." };
  if (status !== 200 || !body) throw new LookupError(`The registry returned an error (HTTP ${status}).`);
  return { status: "ok", data: parseIpRdap(body, base) };
}

// ---------- AbuseIPDB ----------
const CATEGORIES = {
  1: "DNS compromise", 2: "DNS poisoning", 3: "Fraud orders", 4: "DDoS attack", 5: "FTP brute force", 6: "Ping of death",
  7: "Phishing", 8: "Fraud VoIP", 9: "Open proxy", 10: "Web spam", 11: "Email spam", 12: "Blog spam", 13: "VPN IP",
  14: "Port scan", 15: "Hacking", 16: "SQL injection", 17: "Spoofing", 18: "Brute force", 19: "Bad web bot",
  20: "Exploited host", 21: "Web app attack", 22: "SSH", 23: "IoT targeted",
};
const category = (id) => CATEGORIES[id] || `Category ${num(id)}`;

async function lookupAbuse(ip) {
  const key = apiKey("OSINT_ABUSEIPDB_API_KEY");
  if (!key) return { status: "disabled", message: "AbuseIPDB is not configured. Set ABUSEIPDB_API_KEY on the server." };
  const { status, body } = await getJson(`https://api.abuseipdb.com/api/v2/check?ipAddress=${path(ip)}&maxAgeInDays=90&verbose`, { headers: { Key: key }, name: "AbuseIPDB" });
  if (status === 401 || status === 403) throw new LookupError("AbuseIPDB rejected the API key.");
  if (status !== 200 || !body || !body.data) throw new LookupError(`AbuseIPDB returned an error (HTTP ${status}).`);
  const d = body.data;
  const reports = list(d.reports);
  const counts = new Map();
  for (const r of reports) for (const c of uniq(list(r.categories))) counts.set(c, (counts.get(c) || 0) + 1);
  return {
    status: "ok",
    data: {
      score: Math.max(0, Math.min(100, num(d.abuseConfidenceScore))),
      total: num(d.totalReports),
      reporters: num(d.numDistinctUsers),
      lastReported: iso(d.lastReportedAt),
      whitelisted: d.isWhitelisted === true,
      tor: d.isTor === true,
      usage: clip(d.usageType, 80),
      isp: clip(d.isp, 200),
      country: countryName(d.countryCode),
      categories: [...counts].sort((a, b) => b[1] - a[1]).slice(0, 10).map(([id, count]) => ({ name: category(id), count })),
      reports: reports.slice(0, 15).map((r) => ({
        date: iso(r.reportedAt),
        categories: list(r.categories).slice(0, 6).map(category),
        comment: clip(String(r.comment || "").replace(/\s+/g, " ").trim(), 300),
      })),
    },
  };
}

// ---------- Shodan InternetDB ----------
function cpeName(cpe) {
  // cpe:/a:vendor:product:version
  const parts = String(cpe || "").replace(/^cpe:\/?\/?(2\.3:)?/, "").split(":");
  const [vendor, product, version] = parts.slice(1, 4).map((p) => (p && p !== "*" ? p.replace(/_/g, " ") : ""));
  if (!product) return clip(cpe, 100);
  const name = vendor && !product.toLowerCase().startsWith(vendor.toLowerCase()) ? `${vendor} ${product}` : product;
  return clip(version ? `${name} ${version}` : name, 100);
}
const cveOrder = (c) => { const [, y, n] = c.split("-"); return Number(y) * 1e8 + Number(n); };

async function lookupShodan(ip) {
  const { status, body } = await getJson(`https://internetdb.shodan.io/${path(ip)}`, { name: "Shodan" });
  if (status === 404) return { status: "empty", message: "Shodan has no open ports on record for this address." };
  if (status !== 200 || !body) throw new LookupError(`Shodan returned an error (HTTP ${status}).`);
  const vulns = uniq(list(body.vulns).map((v) => String(v).toUpperCase()).filter((v) => /^CVE-\d{4}-\d{4,8}$/.test(v))).sort((a, b) => cveOrder(b) - cveOrder(a));
  return {
    status: "ok",
    data: {
      ports: list(body.ports).map(num).filter((p) => p > 0 && p < 65536).sort((a, b) => a - b).slice(0, 200),
      tags: list(body.tags).map((t) => clip(t, 40)).slice(0, 20),
      software: uniq(list(body.cpes).map(cpeName)).slice(0, 30),
      hostnames: uniq(list(body.hostnames).map(host)).slice(0, 20),
      vulnTotal: vulns.length,
      vulns: vulns.slice(0, 100),
    },
  };
}

// ---------- Hosted domains ----------
async function hostsHackerTarget(ip) {
  const { status, text } = await getText(`https://api.hackertarget.com/reverseiplookup/?q=${path(ip)}`, { headers: { Accept: "text/plain" }, name: "HackerTarget" });
  const body = text.trim();
  if (status === 200 && /^no (dns a )?records found/i.test(body)) return [];
  if (/api count exceeded/i.test(body)) throw new LookupError("HackerTarget daily limit reached. Try again tomorrow.");
  if (status !== 200 || /^error/i.test(body) || body.startsWith("<")) throw new LookupError("HackerTarget is unavailable.");
  return uniq(body.split(/\r?\n/).map(host)).map((name) => ({ name, seen: "" }));
}
async function hostsVirusTotal(ip) {
  const { status, body } = await getJson(`https://www.virustotal.com/api/v3/ip_addresses/${path(ip)}/resolutions?limit=40`, { headers: { "x-apikey": vtKey() }, name: "VirusTotal" });
  if (status === 404) return [];
  if (status !== 200 || !body) throw new LookupError(`VirusTotal returned an error (HTTP ${status}).`);
  const seen = new Set();
  return list(body.data).map((r) => ({ name: host((r.attributes || {}).host_name), seen: iso((r.attributes || {}).date) }))
    .filter((h) => h.name && !seen.has(h.name) && seen.add(h.name))
    .sort((a, b) => b.seen.localeCompare(a.seen));
}
async function lookupHosts(ip) {
  let source = "HackerTarget";
  let hosts = null;
  let failure = null;
  if (net.isIPv4(ip)) {
    try { hosts = await hostsHackerTarget(ip); } catch (err) { failure = err; }
  }
  if (!hosts && vtKey()) {
    source = "VirusTotal";
    hosts = await hostsVirusTotal(ip);
  }
  if (!hosts) {
    if (failure) throw failure;
    return { status: "disabled", message: "Hosted domains for IPv6 addresses need VIRUSTOTAL_API_KEY on the server." };
  }
  if (!hosts.length) return { status: "empty", message: "No domains found for this address." };
  const limit = source === "HackerTarget" ? 500 : 40;
  return { status: "ok", data: { source, total: hosts.length, partial: hosts.length >= limit, hosts: hosts.slice(0, 500) } };
}

const SECTIONS = {
  abuseipdb: lookupAbuse,
  virustotal: (ip) => vtLookup("ip_addresses", ip, "IP address"),
  network: lookupNetwork,
  registration: lookupRegistration,
  shodan: lookupShodan,
  otx: (ip) => otxLookup(net.isIPv4(ip) ? "IPv4" : "IPv6", ip, "IP address"),
  hosts: lookupHosts,
};

module.exports = { SECTIONS, normalizeIp, parseIpRdap, reverseName, cpeName, geoFallback, RESERVED4 };
