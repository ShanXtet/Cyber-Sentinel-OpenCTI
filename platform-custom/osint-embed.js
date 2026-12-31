(function () {
  if (window.__csOsintEmbed) return;
  window.__csOsintEmbed = true;

  const ROOT = "/dashboard/osint";
  const DOMAIN = {
    id: "domain", path: ROOT + "/domain", title: "Domain Intelligence", label: "Domain",
    sections: ["dns", "registration", "virustotal", "otx", "subdomains"], recentKey: "cs-osint-recent-domains",
    placeholder: "Enter a domain, e.g. example.com", observables: '["Domain-Name","Hostname"]',
    heading: "Look up a domain",
    intro: "Enter a domain to see its reputation, registration, DNS records, subdomains and related OpenCTI records.",
    notice: "Lookups are sent to VirusTotal, AlienVault OTX, public DNS resolvers, the domain registry and certificate transparency logs. The domain itself is not contacted.",
  };
  const IP = {
    id: "ip", path: ROOT + "/ip", title: "IP Intelligence", label: "IP address",
    sections: ["abuseipdb", "virustotal", "network", "registration", "shodan", "otx", "hosts"], recentKey: "cs-osint-recent-ips",
    placeholder: "Enter an IP address, e.g. 8.8.8.8", observables: '["IPv4-Addr","IPv6-Addr"]',
    heading: "Look up an IP address",
    intro: "Enter an IPv4 or IPv6 address to see its reputation, location, network owner, open ports, hosted domains and related OpenCTI records.",
    notice: "Lookups are sent to AbuseIPDB, VirusTotal, Shodan, AlienVault OTX, ipwho.is, HackerTarget, public DNS resolvers and the address registry. The address itself is not contacted.",
  };
  const WEB = {
    id: "web", path: ROOT + "/web", title: "Website Fingerprint", label: "Website",
    sections: ["site"], recentKey: "cs-osint-recent-sites",
    placeholder: "Enter a website, e.g. example.com", observables: DOMAIN.observables,
    heading: "Fingerprint a website",
    intro: "Enter a website to see the CMS and technologies it uses, its security headers, SSL certificate and cookies.",
    notice: "Unlike the other OSINT pages, this one visits the website directly from the OpenCTI server, so the site owner can see the server's IP address.",
  };
  const IOC = {
    id: "ioc", path: ROOT + "/ioc", title: "IOC Intelligence", label: "IOC",
    sections: ["virustotal", "otx"], recentKey: "cs-osint-recent-iocs",
    placeholder: "Enter a URL or a file hash", observables: '["Url"]',
    heading: "Look up a URL or file hash",
    intro: "Enter an http or https URL, or an MD5, SHA-1 or SHA-256 hash, to see its reputation, threat reports and related OpenCTI records.",
    notice: "Lookups are sent to VirusTotal and AlienVault OTX. The URL is not opened and the file is not uploaded.",
  };
  const PAGES = [DOMAIN, IP, WEB, IOC];
  let page = DOMAIN;
  const parentClass =
    "bg-transparent p-0 m-0 box-border no-underline cursor-pointer group relative flex w-full shrink-0 items-center gap-2 h-9 pl-4 pr-2 min-w-0 overflow-hidden [&>*]:min-w-0 [&>*]:truncate transition-colors font-content-base text-content-base leading-normal tracking-content-base text-default-primary border-2 border-transparent hover:bg-elevation-highlight focus-visible:outline-none focus-visible:border-filigran-brand-primary";
  const childClass =
    "no-underline m-0 box-border cursor-pointer group relative flex w-full shrink-0 items-center gap-2 h-9 pl-6 pr-4 min-w-0 overflow-hidden [&>*]:min-w-0 [&>*]:truncate transition-colors font-content-compact text-content-compact leading-normal tracking-content-compact text-default-secondary border-2 border-transparent hover:bg-elevation-highlight focus-visible:outline-none focus-visible:border-filigran-brand-primary aria-[current=page]:border-l-filigran-brand-primary aria-[current=page]:text-filigran-brand-primary";

  function icon(paths, size) {
    const s = size || 16;
    return '<svg xmlns="http://www.w3.org/2000/svg" width="' + s + '" height="' + s + '" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" class="inline-block shrink-0 align-middle" aria-hidden="true">' + paths + "</svg>";
  }
  const globeIcon = icon('<circle cx="12" cy="12" r="10"></circle><path d="M12 2a14.5 14.5 0 0 0 0 20 14.5 14.5 0 0 0 0-20"></path><path d="M2 12h20"></path>');
  const chevronIcon = icon('<path d="m6 9 6 6 6-6"></path>');
  const searchIcon = icon('<circle cx="11" cy="11" r="7"></circle><path d="m20 20-3.5-3.5"></path>');
  const refreshIcon = icon('<path d="M21 12a9 9 0 1 1-3-6.7L21 8"></path><path d="M21 3v5h-5"></path>', 18);
  const downloadIcon = icon('<path d="M21 15v4a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2v-4"></path><path d="m7 10 5 5 5-5"></path><path d="M12 15V3"></path>', 18);
  const externalIcon = icon('<path d="M15 3h6v6"></path><path d="M10 14 21 3"></path><path d="M18 13v6a2 2 0 0 1-2 2H5a2 2 0 0 1-2-2V8a2 2 0 0 1 2-2h6"></path>', 13);

  let menuOpen = false;
  let wasOpen = false;
  let seq = 0;
  let requested = "";
  let domain = "";
  let fatal = "";
  let results = {};
  let subFilter = "";
  let dnsFilter = "";
  let controller = null;

  function esc(value) {
    return String(value === null || value === undefined ? "" : value).replace(/[&<>"']/g, function (ch) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[ch];
    });
  }
  function path() {
    return location.pathname.replace(/\/$/, "") || "/";
  }
  function pageFor(pathname) {
    if (pathname === ROOT) return PAGES[0];
    return PAGES.find(function (p) { return p.path === pathname; }) || null;
  }
  function urlQuery() {
    return (new URLSearchParams(location.search).get("q") || "").trim();
  }
  function navEl() {
    return document.querySelector("nav.app-navbar");
  }
  function $(sel) {
    const panel = document.getElementById("cs-osint-panel");
    return panel ? panel.querySelector(sel) : null;
  }
  function fmtDate(value) {
    if (!value) return "";
    const d = new Date(value);
    if (isNaN(d)) return "";
    return d.toLocaleDateString("en-US", { month: "short", day: "numeric", year: "numeric", timeZone: "UTC" });
  }
  function ageDays(value) {
    const d = new Date(value);
    return value && !isNaN(d) ? Math.floor((Date.now() - d.getTime()) / 86400000) : null;
  }
  function ageText(days) {
    if (days === null || days < 0) return "";
    if (days < 60) return days + (days === 1 ? " day" : " days");
    if (days < 730) return Math.floor(days / 30.44) + " months";
    return Math.floor(days / 365.25) + " years";
  }
  function dash(value) {
    return value === "" || value === null || value === undefined ? '<span class="cs-o-muted">-</span>' : esc(value);
  }
  function chip(text, tone) {
    return '<span class="cs-o-chip' + (tone ? " cs-o-" + tone : "") + '">' + esc(text) + "</span>";
  }
  function chips(list, tone) {
    return list && list.length ? '<span class="cs-o-chips">' + list.map(function (t) { return chip(t, tone); }).join("") + "</span>" : dash("");
  }
  function ext(href, label) {
    return '<a class="cs-o-ext" href="' + esc(href) + '" target="_blank" rel="noopener noreferrer">' + esc(label) + " " + externalIcon + "</a>";
  }
  function hrefFor(target, name) {
    return target.path + (name ? "?q=" + encodeURIComponent(name) : "");
  }
  function linkTo(target, name, cls, label) {
    return '<a ' + (cls ? 'class="' + cls + '" ' : "") + 'href="' + hrefFor(target, name) + '" data-lookup="' + esc(name) + '" data-page="' + target.id + '">' + esc(label || name) + "</a>";
  }
  function domainLink(name) { return linkTo(DOMAIN, name); }
  function ipLink(name) { return linkTo(IP, name); }
  function links(values, make) {
    return values && values.length ? '<span class="cs-o-stack">' + values.map(make).join("") + "</span>" : dash("");
  }
  function count(n) { return Number(n || 0).toLocaleString("en-US"); }
  function looksLikeHash(text) {
    return /^(?:[a-f0-9]{32}|[a-f0-9]{40}|[a-f0-9]{64})$/i.test(String(text || "").replace(/\s+/g, ""));
  }
  function looksLikeUrl(text) {
    const t = String(text || "").trim().replace(/^hxxp/i, "http").replace(/\[\.\]|\(\.\)|\{\.\}/g, ".");
    return /^https?:\/\//i.test(t) || (/[/?#]/.test(t) && t.indexOf(" ") === -1);
  }
  function iocLabel(value) {
    if (looksLikeHash(value)) return value;
    return value.length > 72 ? value.slice(0, 69) + "..." : value;
  }
  function vtUrlId(url) {
    return btoa(unescape(encodeURIComponent(url))).replace(/\+/g, "-").replace(/\//g, "_").replace(/=+$/g, "");
  }
  function looksLikeIp(text) {
    const t = text.toLowerCase().replace(/^hxxp/, "http").replace(/\[\.\]|\(\.\)|\{\.\}/g, ".").replace(/\[:\]/g, ":").replace(/^[a-z][a-z0-9+.-]*:\/\//, "");
    return /^\d{1,3}(\.\d{1,3}){3}([:/?#]|$)/.test(t) || /^\[?[0-9a-f.]*:[0-9a-f.]*:[0-9a-f:.]*(\]|$|\/)/.test(t);
  }
  function facts(pairs) {
    return '<dl class="cs-o-facts">' + pairs.map(function (p) {
      return "<div><dt>" + esc(p[0]) + "</dt><dd>" + p[1] + "</dd></div>";
    }).join("") + "</dl>";
  }
  function data(section) {
    const r = results[section];
    return r && r.status === "ok" ? r.data : null;
  }

  function recent() {
    try {
      const list = JSON.parse(localStorage.getItem(page.recentKey) || "[]");
      return Array.isArray(list) ? list.filter(function (x) { return typeof x === "string"; }) : [];
    } catch (e) { return []; }
  }
  function saveRecent(list) {
    try { localStorage.setItem(page.recentKey, JSON.stringify(list.slice(0, 10))); } catch (e) { /* storage unavailable */ }
  }

  // ---------- data loading ----------
  async function gql(query, variables, signal) {
    const res = await fetch("/graphql", {
      method: "POST", credentials: "include", signal: signal,
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ query: query, variables: variables }),
    });
    const body = await res.json();
    if (!res.ok || body.errors) throw new Error((body.errors && body.errors[0] && body.errors[0].message) || "OpenCTI query failed");
    return body.data || {};
  }
  function eq(key, value) {
    return { mode: "and", filters: [{ key: key, values: [value], operator: "eq", mode: "or" }], filterGroups: [] };
  }
  function nodes(conn) {
    return ((conn && conn.edges) || []).map(function (e) { return e.node; });
  }
  function hostOf(value) {
    try { return new URL(value).hostname; } catch (e) { return value; }
  }
  function shortSite(value) {
    return value.replace(/^https:\/\//, "").replace(/\/$/, "");
  }
  async function loadOpenCTI(name, signal) {
    let kind = page;
    if (page === WEB) {
      name = hostOf(name);
      kind = looksLikeIp(name) ? IP : DOMAIN;
    }
    const hash = page === IOC && looksLikeHash(name);
    const hashKey = name.length === 32 ? "hashes.MD5" : name.length === 40 ? "hashes.SHA-1" : "hashes.SHA-256";
    let match = [name];
    if (hash) match = [name.toLowerCase(), name.toUpperCase()];
    else if (page === IOC) {
      const bare = name.replace(/\/$/, "");
      match = bare === name ? [name, name + "/"] : [name, bare];
    }
    const search = '"' + name + '"';
    const d = await gql(
      "query($v: FilterGroup, $n: FilterGroup, $s: String){" +
      (hash
        ? ' stixCyberObservables(types:["StixFile"], filters:$v, first:5){ edges { node { id observable_value entity_type x_opencti_score objectLabel { value } } } }'
        : ' stixCyberObservables(types:' + (page === IOC ? '["Url"]' : kind.observables) + ', filters:$v, first:5){ edges { node { id observable_value entity_type x_opencti_score objectLabel { value } } } }') +
      " indicators(filters:$n, first:5){ edges { node { id name x_opencti_score objectLabel { value } } } }" +
      (page === IOC ? " indicatorHits: indicators(search:$s, first:5){ edges { node { id name x_opencti_score objectLabel { value } } } }" : "") +
      " incidents(search:$s, first:10){ edges { node { id name description first_seen created } } }" +
      " reports(search:$s, first:10, orderBy: published, orderMode: desc){ edges { node { id name description published } } } }",
      { v: { mode: "and", filters: [{ key: hash ? hashKey : "value", values: match, operator: "eq", mode: "or" }], filterGroups: [] }, n: eq("name", name), s: search }, signal
    );
    const exact = page === IOC
      ? new RegExp(name.replace(/[.*+?^${}()|[\]\\]/g, "\\$&"), "i")
      : kind !== IP
      ? new RegExp("(^|[^a-z0-9-])" + name.replace(/\./g, "\\.") + "($|[^a-z0-9-]|\\.(?![a-z0-9]))", "i")
      : name.indexOf(":") === -1
        ? new RegExp("(^|[^0-9.])" + name.replace(/\./g, "\\.") + "($|[^0-9.]|\\.(?!\\d))")
        : new RegExp("(^|[^a-z0-9:])" + name + "($|[^a-z0-9:])", "i");
    const mentions = function (n) {
      const text = (n.name || "") + " " + (n.description || "");
      if (exact.test(text)) return true;
      return page === IOC && !hash && /\/$/.test(name) && new RegExp(name.slice(0, -1).replace(/[.*+?^${}()|[\]\\]/g, "\\$&"), "i").test(text);
    };
    const labels = function (n) { return (n.objectLabel || []).map(function (l) { return l.value; }); };
    const score = function (n) { return typeof n.x_opencti_score === "number" ? "Score " + n.x_opencti_score : ""; };
    const rows = []
      .concat(nodes(d.stixCyberObservables).map(function (n) { return { type: "Observable", name: n.observable_value, info: score(n), labels: labels(n), href: "/dashboard/observations/observables/" + n.id }; }))
      .concat(nodes(d.indicators).concat(nodes(d.indicatorHits)).filter(function (n, i, all) { return all.findIndex(function (x) { return x.id === n.id; }) === i; }).map(function (n) { return { type: "Indicator", name: n.name, info: score(n), labels: labels(n), href: "/dashboard/observations/indicators/" + n.id }; }))
      .concat(nodes(d.incidents).filter(mentions).map(function (n) { return { type: "Incident", name: n.name, info: fmtDate(n.first_seen || n.created), labels: [], href: "/dashboard/events/incidents/" + n.id }; }))
      .concat(nodes(d.reports).filter(mentions).map(function (n) { return { type: "Report", name: n.name, info: fmtDate(n.published), labels: [], href: "/dashboard/analyses/reports/" + n.id }; }));
    return rows.length ? { status: "ok", data: { rows: rows } } : { status: "empty", message: "No matching records in OpenCTI." };
  }
  async function loadSection(section, name, refresh, signal) {
    let res;
    const payload = { section: section, refresh: !!refresh };
    payload[page.id] = name;
    try {
      res = await fetch("/cs-osint/api/" + page.id, {
        method: "POST", credentials: "include", signal: signal,
        headers: { "Content-Type": "application/json", "X-CS-OSINT": "1" },
        body: JSON.stringify(payload),
      });
    } catch (err) {
      if (err.name === "AbortError") throw err;
      return { status: "error", message: "The OSINT service could not be reached." };
    }
    let body = null;
    try { body = await res.json(); } catch (err) {
      if (err.name === "AbortError") throw err;
    }
    if (!body) return { status: "fatal", message: "The OSINT service is not running. Rebuild and restart the opencti container." };
    if (!res.ok) return { status: "fatal", message: body.error || "The lookup failed." };
    return body;
  }

  function reset() {
    seq += 1;
    if (controller) controller.abort();
    controller = null;
    domain = "";
    fatal = "";
    results = {};
    subFilter = "";
    dnsFilter = "";
  }
  function run(input, refresh) {
    reset();
    requested = input;
    const field = $("#cs-o-q");
    if (field) field.value = input;
    if (!input) { render(); return; }
    const mine = seq;
    controller = new AbortController();
    const signal = controller.signal;
    page.sections.concat("opencti").forEach(function (s) { results[s] = { status: "loading" }; });
    render();
    page.sections.forEach(function (s) {
      loadSection(s, input, refresh, signal).then(function (r) {
        if (mine !== seq) return;
        if (r.status === "fatal") {
          fatal = r.message;
          controller.abort();
          results = {};
          render();
          return;
        }
        results[s] = r;
        if (!domain && r[page.id]) {
          domain = r[page.id];
          if (page !== WEB || r.status === "ok") saveRecent([domain].concat(recent().filter(function (x) { return x !== domain; })));
          if (field && document.activeElement !== field) field.value = domain;
          if (requested !== domain) {
            requested = domain;
            history.replaceState(history.state, "", hrefFor(page, domain));
          }
          loadOpenCTI(domain, signal).catch(function (err) {
            return { status: "error", message: err.message || "OpenCTI query failed." };
          }).then(function (o) {
            if (mine !== seq || fatal) return;
            results.opencti = o;
            render();
          });
        }
        if (!domain && page.sections.every(function (k) { return results[k].status !== "loading"; })) {
          results.opencti = { status: "error", message: "Not checked." };
        }
        render();
      }).catch(function () { /* aborted by a newer lookup */ });
    });
  }
  function retry(section) {
    const mine = seq;
    const signal = controller && controller.signal;
    results[section] = { status: "loading" };
    render();
    const job = section === "opencti"
      ? (domain ? loadOpenCTI(domain, signal).catch(function (err) { return { status: "error", message: err.message }; }) : null)
      : loadSection(section, domain || requested, true, signal);
    if (!job) { run(requested, true); return; }
    job.then(function (r) {
      if (mine !== seq) return;
      if (!domain && r[page.id]) { run(requested, false); return; }
      results[section] = r.status === "fatal" ? { status: "error", message: r.message } : r;
      render();
    }).catch(function () {});
  }
  function go(input, target) {
    const next = hrefFor(target || page, input);
    if (location.pathname + location.search === next) { run(input, false); return; }
    history.pushState({}, "", next);
    sync();
  }

  // ---------- rendering ----------
  function card(section, title, body, extra, wide) {
    const r = results[section] || { status: "loading" };
    let inner;
    if (r.status === "loading") inner = '<div class="cs-o-skeleton" aria-label="Loading"><i></i><i></i><i></i></div>';
    else if (r.status === "ok") inner = body(r.data);
    else inner = '<div class="cs-o-state' + (r.status === "error" ? " cs-o-state-error" : "") + '">' + esc(r.message) +
      (r.status === "error" ? ' <button type="button" class="cs-o-linkbtn" data-retry="' + section + '">Retry</button>' : "") + "</div>";
    return '<section class="cs-o-card' + (wide ? " cs-o-wide" : "") + '" data-section="' + section + '"><header><h3>' + esc(title) + "</h3>" + (extra || "") + "</header>" + inner + "</section>";
  }
  function stat(label, value, tone, hint) {
    return '<div class="cs-o-stat"><span>' + esc(label) + '</span><strong class="' + (tone ? "cs-o-t-" + tone : "") + '">' + esc(value) + "</strong><small>" + esc(hint || "") + "</small></div>";
  }
  function pending(section) {
    return !results[section] || results[section].status === "loading";
  }
  function wait(s, label) {
    return stat(label, pending(s) ? "…" : "-", "", pending(s) ? "Loading" : "No data");
  }
  function vtStat() {
    const vt = data("virustotal");
    if (!vt) return wait("virustotal", "VirusTotal");
    const st = vt.stats;
    const tone = st.malicious >= 3 ? "bad" : st.malicious || st.suspicious ? "warn" : "good";
    const word = st.malicious >= 3 ? "Malicious" : st.malicious || st.suspicious ? "Suspicious" : "No detections";
    return stat("VirusTotal", st.malicious + " / " + st.total, tone, word);
  }
  function ipSummary() {
    const ab = data("abuseipdb"), net = data("network"), vt = data("virustotal"), sh = data("shodan");
    const out = [];
    if (ab) {
      const tone = ab.score >= 75 ? "bad" : ab.score >= 25 ? "warn" : "good";
      out.push(stat("AbuseIPDB", ab.score + "%", tone, ab.total ? count(ab.total) + (ab.total === 1 ? " report" : " reports") + " in 90 days" : "No reports in 90 days"));
    } else out.push(wait("abuseipdb", "AbuseIPDB"));
    out.push(vtStat());
    const country = (net && net.country) || (ab && ab.country) || (vt && vt.country) || "";
    if (country) out.push(stat("Location", country, "text", (net && (net.city || net.isp)) || (ab && ab.isp) || (vt && vt.owner) || ""));
    else out.push(wait("network", "Location"));
    if (sh) out.push(stat("Open ports", String(sh.ports.length), sh.vulnTotal ? "warn" : "", sh.vulnTotal ? count(sh.vulnTotal) + " possible CVEs" : sh.ports.slice(0, 6).join(", ")));
    else if (results.shodan && results.shodan.status === "empty") out.push(stat("Open ports", "0", "", "None seen by Shodan"));
    else out.push(wait("shodan", "Open ports"));
    return '<div class="cs-o-stats">' + out.join("") + "</div>";
  }
  function summary() {
    if (page === IP) return ipSummary();
    if (page === WEB) return webSummary();
    if (page === IOC) return iocSummary();
    const vt = data("virustotal"), reg = data("registration"), dns = data("dns"), otx = data("otx");
    const out = [vtStat()];
    const created = (reg && reg.created) || (vt && vt.created) || "";
    const days = ageDays(created);
    if (days !== null) out.push(stat("Domain age", ageText(days), days < 90 ? "warn" : "", days < 90 ? "Newly registered" : "Since " + fmtDate(created)));
    else out.push(wait("registration", "Domain age"));
    if (dns) {
      const ips = dns.records.filter(function (r) { return r.type === "A" || r.type === "AAAA"; });
      out.push(stat("IP addresses", String(ips.length), "", ips[0] ? ips[0].value : "No A or AAAA record"));
    } else if (results.dns && results.dns.status === "empty") out.push(stat("IP addresses", "0", "", "Domain does not resolve"));
    else out.push(wait("dns", "IP addresses"));
    if (otx) out.push(stat("OTX pulses", String(otx.count), otx.allowlisted.length ? "good" : otx.count ? "warn" : "", otx.allowlisted.length ? "Allowlisted by OTX" : "Community threat reports"));
    else if (results.otx && results.otx.status === "empty") out.push(stat("OTX pulses", "0", "", "No threat reports"));
    else out.push(wait("otx", "OTX pulses"));
    return '<div class="cs-o-stats">' + out.join("") + "</div>";
  }
  function vtBody(v) {
    const st = v.stats;
    const bar = ["malicious", "suspicious", "harmless", "undetected"].map(function (k) {
      return st[k] ? '<i class="cs-o-bar-' + k + '" style="flex:' + Number(st[k]) + '" title="' + k + ": " + Number(st[k]) + '"></i>' : "";
    }).join("");
    const legend = '<div class="cs-o-legend">' + ["malicious", "suspicious", "harmless", "undetected"].map(function (k) {
      return '<span><i class="cs-o-bar-' + k + '"></i>' + Number(st[k]) + " " + k + "</span>";
    }).join("") + "</div>";
    const det = v.detections.length
      ? '<div class="cs-o-scroll"><table><thead><tr><th>Security vendor</th><th>Result</th></tr></thead><tbody>' + v.detections.map(function (d) {
        return "<tr><td>" + esc(d.engine) + "</td><td>" + chip(d.result || d.category, d.category === "malicious" ? "bad" : "warn") + "</td></tr>";
      }).join("") + "</tbody></table></div>"
      : "";
    const extra = page === IP
      ? [["Network", dash(v.network)], ["Owner", dash([v.asn, v.owner].filter(Boolean).join(" "))], ["Tags", chips(v.tags)]]
      : page === IOC
      ? [["Categories", chips(v.categories)], ["Tags", chips(v.tags)]]
      : [
        ["Popularity", v.ranks.length ? esc(v.ranks.map(function (r) { return r.source + " #" + Number(r.rank).toLocaleString("en-US"); }).join(", ")) : dash("")],
        ["Categories", chips(v.categories)],
        ["Tags", chips(v.tags)],
      ];
    return '<div class="cs-o-bar">' + bar + "</div>" + legend + facts([
      ["Community score", dash(v.reputation)],
      ["Community votes", esc(v.votes.harmless + " harmless, " + v.votes.malicious + " malicious")],
      ["Last analysis", dash(fmtDate(v.analyzed))],
    ].concat(extra)) + det;
  }
  function regBody(r) {
    const owner = [];
    if (r.organization) owner.push(["Organization", esc(r.organization)]);
    if (r.country) owner.push(["Country", esc(r.country)]);
    return facts([
      ["Registered domain", r.domain && r.domain !== domain ? domainLink(r.domain) : dash(r.domain)],
      ["Registrar", dash(r.registrar ? r.registrar + (r.registrarId ? " (IANA " + r.registrarId + ")" : "") : "")],
    ].concat(owner, [
      ["Created", dash(fmtDate(r.created))],
      ["Updated", dash(fmtDate(r.updated))],
      ["Expires", dash(fmtDate(r.expires))],
      ["Abuse contact", dash(r.abuseEmail)],
      ["DNSSEC", r.dnssec === null ? dash("") : esc(r.dnssec ? "Signed" : "Unsigned")],
      ["Source", dash(r.source)],
      ["Name servers", chips(r.nameservers)],
      ["Status", chips(r.statuses)],
    ]));
  }
  function dnsBody(d) {
    const types = d.records.map(function (r) { return r.type; }).filter(function (t, i, a) { return a.indexOf(t) === i; });
    const shown = d.records.filter(function (r) { return !dnsFilter || r.type === dnsFilter; });
    const tabs = types.length > 1 ? '<div class="cs-o-tabs">' + [""].concat(types).map(function (t) {
      return '<button type="button" data-dns="' + esc(t) + '" aria-pressed="' + (t === dnsFilter) + '">' + esc(t || "All") + "</button>";
    }).join("") + "</div>" : "";
    const policyTone = d.dmarcPolicy === "reject" || d.dmarcPolicy === "quarantine" ? "good" : "warn";
    const mail = '<div class="cs-o-chips cs-o-gap">' +
      chip(d.dnssec ? "DNSSEC validated" : "DNSSEC not validated", d.dnssec ? "good" : "") +
      '<span title="' + esc(d.spf) + '">' + chip(d.spf ? "SPF present" : "No SPF", d.spf ? "good" : "") + "</span>" +
      '<span title="' + esc(d.dmarc) + '">' + chip(d.dmarc ? "DMARC: " + (d.dmarcPolicy || "present") : "No DMARC", d.dmarc ? policyTone : "") + "</span></div>";
    if (!d.records.length) return mail + '<div class="cs-o-state">No DNS records found.</div>';
    return mail + tabs + '<div class="cs-o-scroll cs-o-tall"><table class="cs-o-wrap"><thead><tr><th class="cs-o-narrow">Type</th><th>Value</th><th class="cs-o-narrow">TTL</th></tr></thead><tbody>' +
      shown.map(function (r) {
        const value = r.type === "CNAME" || r.type === "NS" ? domainLink(r.value) : r.type === "A" || r.type === "AAAA" ? ipLink(r.value) : esc(r.value);
        return "<tr><td>" + chip(r.type) + "</td><td>" + value + '</td><td class="cs-o-muted">' + dash(r.ttl) + "</td></tr>";
      }).join("") + "</tbody></table></div>";
  }
  function otxBody(o) {
    const notes = o.notes || [];
    const head = (o.allowlisted.length ? '<div class="cs-o-gap">' + chips(o.allowlisted, "good") + "</div>" : "") +
      (notes.length ? '<div class="cs-o-gap">' + chips(notes) + "</div>" : "");
    if (!o.pulses.length) return head + '<div class="cs-o-state">No community threat reports.</div>';
    return head + '<div class="cs-o-scroll cs-o-tall"><table><thead><tr><th>Pulse</th><th>Malware / adversary</th><th class="cs-o-date">Modified</th></tr></thead><tbody>' +
      o.pulses.map(function (p) {
        const tags = (p.adversary ? [p.adversary] : []).concat(p.malware).join(", ");
        const name = p.id ? '<a href="https://otx.alienvault.com/pulse/' + esc(p.id) + '" target="_blank" rel="noopener noreferrer">' + esc(p.name) + "</a>" : esc(p.name);
        return '<tr><td title="' + esc(p.name) + '">' + name + '</td><td title="' + esc(tags) + '">' + dash(tags) + "</td><td>" + dash(fmtDate(p.modified)) + "</td></tr>";
      }).join("") + "</tbody></table></div>";
  }
  function hostList() {
    const s = data(page === IP ? "hosts" : "subdomains");
    return s ? s.hosts || s.subdomains : null;
  }
  function hasDates(items) {
    return page !== IP || items.some(function (x) { return x.seen; });
  }
  function subRows(items) {
    const needle = subFilter.trim().toLowerCase();
    const dated = hasDates(items);
    const shown = items.filter(function (x) { return !needle || x.name.indexOf(needle) !== -1; });
    if (!shown.length) return '<tr><td colspan="' + (dated ? 2 : 1) + '" class="cs-o-muted">No results found.</td></tr>';
    return shown.map(function (x) { return '<tr><td title="' + esc(x.name) + '">' + domainLink(x.name) + "</td>" + (dated ? "<td>" + dash(fmtDate(x.seen)) + "</td>" : "") + "</tr>"; }).join("");
  }
  function subBody(s) {
    const items = s.hosts || s.subdomains;
    const noun = page === IP ? "domains" : "subdomains";
    return '<div class="cs-o-subbar"><label class="cs-o-search cs-o-small">' + searchIcon + '<input id="cs-o-subq" placeholder="Filter ' + noun + '..." aria-label="Filter ' + noun + '" autocomplete="off" value="' + esc(subFilter) + '"></label>' +
      '<span class="cs-o-muted">' + Number(s.total) + (s.partial ? "+" : "") + " found via " + esc(s.source) + "</span></div>" +
      '<div class="cs-o-scroll cs-o-tall"><table><thead><tr><th>' + (page === IP ? "Domain" : "Subdomain") + "</th>" +
      (hasDates(items) ? '<th class="cs-o-date">' + (page === IP ? "Last seen" : "Latest certificate") + "</th>" : "") +
      '</tr></thead><tbody id="cs-o-subrows">' + subRows(items) + "</tbody></table></div>";
  }

  // ---------- IP cards ----------
  const PORTS = { 21: "FTP", 22: "SSH", 23: "Telnet", 25: "SMTP", 53: "DNS", 80: "HTTP", 110: "POP3", 123: "NTP", 143: "IMAP", 161: "SNMP", 389: "LDAP", 443: "HTTPS", 445: "SMB", 465: "SMTPS", 587: "SMTP", 993: "IMAPS", 995: "POP3S", 1433: "MSSQL", 1723: "PPTP", 3306: "MySQL", 3389: "RDP", 5432: "PostgreSQL", 5900: "VNC", 6379: "Redis", 8080: "HTTP", 8443: "HTTPS", 9200: "Elasticsearch", 27017: "MongoDB" };
  const RISKY_PORTS = [21, 23, 445, 1433, 3306, 3389, 5432, 5900, 6379, 9200, 27017];
  const RISKY_TAGS = ["compromised", "malware", "c2", "doublepulsar", "tor", "proxy", "scanner"];
  function present(pairs) {
    return pairs.filter(function (p) { return p[1] !== null; });
  }
  function opt(label, value) {
    return [label, value ? esc(value) : null];
  }
  function abuseBody(a) {
    const tone = a.score >= 75 ? "malicious" : a.score >= 25 ? "suspicious" : "harmless";
    const flags = (a.tor ? chip("Tor exit node", "warn") : "") + (a.whitelisted ? chip("Allowlisted by AbuseIPDB", "good") : "");
    const rows = a.reports.length ? '<div class="cs-o-scroll"><table><thead><tr><th class="cs-o-date">Reported</th><th>Category</th><th>Comment</th></tr></thead><tbody>' + a.reports.map(function (r) {
      const cats = r.categories.join(", ");
      return "<tr><td>" + dash(fmtDate(r.date)) + '</td><td title="' + esc(cats) + '">' + dash(cats) + '</td><td title="' + esc(r.comment) + '">' + dash(r.comment) + "</td></tr>";
    }).join("") + "</tbody></table></div>" : "";
    return '<div class="cs-o-bar"><i class="cs-o-bar-' + tone + '" style="width:' + Math.max(2, Number(a.score)) + '%"></i></div>' +
      '<div class="cs-o-legend"><span>' + Number(a.score) + "% confidence of abuse</span></div>" +
      (flags ? '<div class="cs-o-chips cs-o-gap">' + flags + "</div>" : "") + facts(present([
        ["Reports (90 days)", esc(count(a.total))],
        ["Distinct reporters", esc(count(a.reporters))],
        ["Last reported", dash(fmtDate(a.lastReported))],
        ["Usage type", dash(a.usage)],
        ["Top categories", a.categories.length ? chips(a.categories.map(function (c) { return c.name + " (" + count(c.count) + ")"; })) : null],
      ])) + rows;
  }
  function networkBody(n) {
    const coords = n.latitude !== null && n.longitude !== null ? n.latitude.toFixed(3) + ", " + n.longitude.toFixed(3) : "";
    return facts(present([
      ["Country", dash(n.country)],
      ["City / region", dash([n.city, n.region !== n.city ? n.region : ""].filter(Boolean).join(", "))],
      ["ISP", dash(n.isp)],
      ["ASN", n.asn ? ext("https://bgp.he.net/" + encodeURIComponent(n.asn), n.asn) : dash("")],
      opt("Organization", n.organization !== n.isp ? n.organization : ""),
      ["Owner domain", n.ownerDomain ? domainLink(n.ownerDomain) : null],
      opt("Network type", n.usage),
      opt("Time zone", n.timezone),
      ["Reverse DNS", links(n.reverseDns, domainLink)],
      ["Approximate coordinates", coords ? ext("https://www.openstreetmap.org/?mlat=" + Number(n.latitude) + "&mlon=" + Number(n.longitude) + "#map=10/" + Number(n.latitude) + "/" + Number(n.longitude), coords) : dash("")],
      ["Source", dash(n.source)],
    ]));
  }
  function ipRegBody(r) {
    return facts(present([
      ["Network name", dash(r.name || r.handle)],
      opt("Organization", r.organization),
      opt("Description", r.description),
      ["Address range", dash(r.range)],
      ["CIDR", r.cidrs.length ? chips(r.cidrs) : null],
      opt("Allocation type", r.type),
      opt("Registered country", r.country),
      ["Abuse contact", dash(r.abuseEmail)],
      ["Registry", dash(r.registry)],
      ["Created", dash(fmtDate(r.created))],
      ["Updated", dash(fmtDate(r.updated))],
    ]));
  }
  function shodanBody(s) {
    const group = function (label, inner) { return '<div class="cs-o-group"><h4>' + esc(label) + "</h4>" + inner + "</div>"; };
    const wrap = function (items) { return '<span class="cs-o-chips">' + items.join("") + "</span>"; };
    let out = group("Open ports", s.ports.length ? wrap(s.ports.map(function (p) {
      return chip(PORTS[p] ? p + " " + PORTS[p] : String(p), RISKY_PORTS.indexOf(p) !== -1 ? "warn" : "");
    })) : dash(""));
    if (s.tags.length) out += group("Tags", wrap(s.tags.map(function (t) { return chip(t, RISKY_TAGS.indexOf(t) !== -1 ? "warn" : ""); })));
    if (s.software.length) out += group("Software", chips(s.software));
    if (s.hostnames.length) out += group("Hostnames", wrap(s.hostnames.map(function (h) { return linkTo(DOMAIN, h, "cs-o-chip"); })));
    if (s.vulns.length) {
      out += group("Possible vulnerabilities (" + count(s.vulnTotal) + ")", '<p class="cs-o-muted cs-o-note">Inferred by Shodan, often from the software version only.</p><div class="cs-o-scroll">' +
        wrap(s.vulns.map(function (v) { return '<a class="cs-o-chip cs-o-warn" href="https://nvd.nist.gov/vuln/detail/' + encodeURIComponent(v) + '" target="_blank" rel="noopener noreferrer">' + esc(v) + "</a>"; })) + "</div>");
    }
    return out;
  }
  // ---------- Website cards ----------
  function techName(t) { return t.name + (t.version ? " " + t.version : ""); }
  function techIn(w, cats) {
    for (let i = 0; i < cats.length; i += 1) {
      const hits = w.technologies.filter(function (t) { return t.categories.indexOf(cats[i]) !== -1; });
      const best = hits.find(function (t) { return !t.implied; }) || hits[0];
      if (best) return best;
    }
    return null;
  }
  function daysLeft(value) {
    const d = new Date(value);
    return value && !isNaN(d) ? Math.floor((d.getTime() - Date.now()) / 86400000) : null;
  }
  function webSummary() {
    const w = data("site");
    if (!w) {
      return pending("site") ? '<div class="cs-o-stats">' + ["Platform", "Server / hosting", "Security checks", "Certificate"].map(function (l) { return wait("site", l); }).join("") + "</div>" : "";
    }
    const plat = techIn(w, ["CMS", "Ecommerce", "Blogs", "Static site generator", "Page builders", "Web frameworks", "JavaScript frameworks"]);
    const srv = techIn(w, ["Web servers", "Reverse proxies", "CDN", "PaaS", "Hosting"]);
    const passed = w.checks.filter(function (c) { return c.state === "pass"; }).length;
    const left = w.cert ? daysLeft(w.cert.validTo) : null;
    let cert = stat("Certificate", "None", "bad", "No HTTPS");
    if (w.cert) {
      if (!w.cert.trusted) cert = stat("Certificate", "Invalid", "bad", certProblem(w.cert.problem));
      else cert = stat("Certificate", left === null ? "Valid" : left + " days", left !== null && left < 14 ? "warn" : "good", "Until expiry");
    }
    return '<div class="cs-o-stats">' +
      stat("Platform", plat ? plat.name : "-", "text", plat ? (plat.version ? plat.version + " · " : "") + plat.category : "No CMS or framework detected") +
      stat("Server / hosting", srv ? srv.name : w.server || "-", "text", srv ? (srv.version ? srv.version + " · " : "") + srv.category : w.server ? "From Server header" : "Not disclosed") +
      stat("Security checks", passed + " / " + w.checks.length, passed >= 6 ? "good" : passed >= 3 ? "warn" : "bad", "Checks passed") +
      cert + "</div>";
  }
  function certProblem(code) {
    const known = { CERT_HAS_EXPIRED: "Expired", DEPTH_ZERO_SELF_SIGNED_CERT: "Self-signed", SELF_SIGNED_CERT_IN_CHAIN: "Self-signed chain", ERR_TLS_CERT_ALTNAME_INVALID: "Name mismatch", UNABLE_TO_VERIFY_LEAF_SIGNATURE: "Incomplete chain", UNABLE_TO_GET_ISSUER_CERT_LOCALLY: "Unknown issuer" };
    return known[code] || code || "Not trusted";
  }
  function techRows(w) {
    const needle = subFilter.trim().toLowerCase();
    const shown = w.technologies.filter(function (t) {
      return !needle || (t.name + " " + t.categories.join(" ") + " " + t.version).toLowerCase().indexOf(needle) !== -1;
    });
    if (!shown.length) return '<tr><td colspan="4" class="cs-o-muted">No results found.</td></tr>';
    return shown.map(function (t) {
      const name = t.website ? '<a href="' + esc(t.website) + '" target="_blank" rel="noopener noreferrer">' + esc(t.name) + "</a>" : esc(t.name);
      const how = t.evidence.join(", ") + (t.confidence < 100 ? " (" + Number(t.confidence) + "%)" : "");
      return '<tr><td title="' + esc(t.description || t.name) + '">' + name + "</td><td>" + dash(t.version) + '</td><td title="' + esc(t.categories.join(", ")) + '">' + chip(t.category) +
        '</td><td class="cs-o-muted" title="' + esc(how) + '">' + esc(how) + "</td></tr>";
    }).join("");
  }
  function techBody(w) {
    if (w.detectError) return '<div class="cs-o-state cs-o-state-error">' + esc(w.detectError) + "</div>";
    if (!w.technologies.length) return '<div class="cs-o-state">No known technologies detected on this page.</div>';
    return '<div class="cs-o-subbar"><label class="cs-o-search cs-o-small">' + searchIcon + '<input id="cs-o-subq" placeholder="Filter technologies..." aria-label="Filter technologies" autocomplete="off" value="' + esc(subFilter) + '"></label>' +
      '<span class="cs-o-muted">' + w.technologies.length + " detected</span></div>" +
      '<div class="cs-o-scroll cs-o-tall"><table><thead><tr><th>Technology</th><th class="cs-o-date">Version</th><th>Category</th><th>Detected from</th></tr></thead><tbody id="cs-o-subrows">' + techRows(w) + "</tbody></table></div>";
  }
  function statusTone(code) { return code < 300 ? "good" : code < 400 ? "warn" : "bad"; }
  function siteBody(w) {
    const isIp = looksLikeIp(w.host);
    const chain = w.chain.length > 1 ? '<div class="cs-o-group cs-o-top"><h4>Redirects</h4><ol class="cs-o-chain">' + w.chain.map(function (c) {
      return "<li>" + chip(c.status, statusTone(c.status)) + " " + esc(c.url) + "</li>";
    }).join("") + "</ol></div>" : "";
    return facts(present([
      ["Title", dash(w.title)],
      ["Status", chip("HTTP " + w.statusCode, statusTone(w.statusCode))],
      ["Final URL", esc(w.url)],
      ["Host", isIp ? ipLink(w.host) : domainLink(w.host)],
      ["IP address", isIp ? null : ipLink(w.ip)],
      ["Response time", esc(count(w.ms) + " ms")],
      ["Page size", esc(count(Math.round(w.bytes / 1024)) + " KB" + (w.truncated ? " (truncated)" : ""))],
      opt("Language", w.language),
      opt("Generator", w.generator),
      opt("Server header", w.server),
      opt("Description", w.description),
    ])) + chain;
  }
  function checksBody(w) {
    const label = { pass: ["Pass", "good"], warn: ["Review", "warn"], fail: ["Missing", "bad"] };
    return '<table class="cs-o-wrap"><tbody>' + w.checks.map(function (c) {
      const l = c.state === "fail" && c.value !== "Missing" && c.value.indexOf("Missing ") !== 0 ? ["Fail", "bad"] : label[c.state] || label.warn;
      return '<tr><td class="cs-o-narrow">' + chip(l[0], l[1]) + "</td><td><strong>" + esc(c.name) + '</strong><div class="cs-o-muted cs-o-clip" title="' + esc(c.value) + '">' + esc(c.value) + "</div></td></tr>";
    }).join("") + "</tbody></table>";
  }
  function certBody(w) {
    const c = w.cert;
    if (!c) return '<div class="cs-o-state">This page was served without HTTPS.</div>';
    const sans = c.sans.length ? '<div class="cs-o-group cs-o-top"><h4>Covered names (' + count(c.sanTotal) + ')</h4><div class="cs-o-scroll"><span class="cs-o-chips">' + c.sans.map(function (s) {
      return s.indexOf("*") === -1 ? linkTo(DOMAIN, s, "cs-o-chip") : chip(s);
    }).join("") + "</span></div></div>" : "";
    return '<div class="cs-o-chips cs-o-gap">' + (c.trusted ? chip("Trusted", "good") : chip(certProblem(c.problem), "bad")) + (c.protocol ? chip(c.protocol, /1\.[23]$/.test(c.protocol) ? "good" : "warn") : "") + "</div>" +
      facts(present([
        ["Issued to", dash(c.subject)],
        opt("Organization", c.organization),
        ["Issuer", dash(c.issuer)],
        ["Valid from", dash(fmtDate(c.validFrom))],
        ["Valid until", dash(fmtDate(c.validTo))],
        ["Cipher", dash(c.cipher)],
        ["SHA-256 fingerprint", c.fingerprint ? '<span class="cs-o-mono">' + esc(c.fingerprint) + "</span>" : null],
      ])) + sans;
  }
  function cookiesBody(w) {
    if (!w.cookies.length) return '<div class="cs-o-state">The server set no cookies.</div>';
    return '<div class="cs-o-scroll"><table><thead><tr><th>Name</th><th>Flags</th></tr></thead><tbody>' + w.cookies.map(function (c) {
      return '<tr><td title="' + esc(c.name) + '">' + esc(c.name) + '</td><td><span class="cs-o-chips">' + chip(c.secure ? "Secure" : "No Secure", c.secure ? "good" : "warn") +
        chip(c.httpOnly ? "HttpOnly" : "No HttpOnly", c.httpOnly ? "good" : "") + (c.sameSite ? chip("SameSite=" + c.sameSite) : "") + "</span></td></tr>";
    }).join("") + "</tbody></table></div>";
  }
  function externalBody(w) {
    if (!w.external.length) return '<div class="cs-o-state">No scripts or frames loaded from other hosts.</div>';
    return '<div class="cs-o-scroll"><span class="cs-o-chips">' + w.external.map(function (h) { return linkTo(DOMAIN, h, "cs-o-chip"); }).join("") + "</span></div>";
  }
  function headersBody(w) {
    return '<div class="cs-o-scroll cs-o-tall"><table class="cs-o-wrap"><tbody>' + w.headers.map(function (h) {
      return '<tr><td class="cs-o-key">' + esc(h.name) + '</td><td class="cs-o-muted">' + esc(h.value) + "</td></tr>";
    }).join("") + "</tbody></table></div>";
  }
  function webCard(id, title, body, wide) {
    return card("site", title, body, "", wide).replace('data-section="site"', 'data-section="' + id + '"');
  }
  function webCards() {
    const w = data("site");
    if (!w) return card("site", "Website", siteBody, "", true) + (domain || pending("opencti") ? card("opencti", "In OpenCTI", ctiBody, "", true) : "");
    return (w.note ? '<div class="cs-o-alert cs-o-notice cs-o-wide">' + esc(w.note) + "</div>" : "") +
      webCard("tech", "Technologies", techBody, true) +
      webCard("site", "Overview", siteBody) +
      webCard("checks", "Security checks", checksBody) +
      webCard("cert", "SSL certificate", certBody) +
      webCard("cookies", "Cookies", cookiesBody) +
      webCard("external", "Third-party hosts", externalBody) +
      card("opencti", "In OpenCTI", ctiBody) +
      webCard("headers", "Response headers", headersBody, true);
  }

  function iocSummary() {
    const vt = data("virustotal"), otx = data("otx");
    const hash = looksLikeHash(domain || requested);
    const out = [vtStat()];
    if (otx) out.push(stat("OTX pulses", String(otx.count), otx.allowlisted.length ? "good" : otx.count ? "warn" : "", otx.allowlisted.length ? "Allowlisted by OTX" : "Community threat reports"));
    else if (results.otx && results.otx.status === "empty") out.push(stat("OTX pulses", "0", "", "No threat reports"));
    else out.push(wait("otx", "OTX pulses"));
    if (hash) {
      out.push(stat("Hash type", vt && vt.algo ? vt.algo : (domain || requested).length === 32 ? "MD5" : (domain || requested).length === 40 ? "SHA-1" : "SHA-256", "text", vt && vt.type ? vt.type : "File hash"));
      const seen = vt && vt.firstSeen;
      out.push(seen ? stat("First seen", fmtDate(seen), "text", "VirusTotal") : wait("virustotal", "First seen"));
    } else {
      let host = "";
      const raw = domain || requested;
      try { host = new URL(/^[a-z][a-z0-9+.-]*:\/\//i.test(raw) ? raw : "https://" + raw).hostname; } catch (e) { host = ""; }
      out.push(stat("Host", host || "-", "text", "From the URL"));
      const seen = vt && vt.firstSeen;
      out.push(seen ? stat("First seen", fmtDate(seen), "text", vt.submitted ? count(vt.submitted) + " submissions" : "VirusTotal") : wait("virustotal", "First seen"));
    }
    return '<div class="cs-o-stats">' + out.join("") + "</div>";
  }
  function iocDetailBody(v) {
    if (v.kind === "hash") {
      return facts(present([
        ["File type", dash(v.type)],
        ["Threat label", dash(v.threat)],
        ["Size", v.size ? esc(count(v.size) + " bytes") : null],
        ["First submitted", dash(fmtDate(v.firstSeen))],
        ["Last submitted", dash(fmtDate(v.lastSeen))],
        ["MD5", v.md5 ? '<span class="cs-o-mono">' + esc(v.md5) + "</span>" : null],
        ["SHA-1", v.sha1 ? '<span class="cs-o-mono">' + esc(v.sha1) + "</span>" : null],
        ["SHA-256", v.sha256 ? '<span class="cs-o-mono">' + esc(v.sha256) + "</span>" : null],
        ["Names", v.names && v.names.length ? chips(v.names) : null],
      ]));
    }
    let host = "";
    try { host = new URL(v.url || domain).hostname; } catch (e) { host = ""; }
    return facts(present([
      ["URL", esc(v.url || domain)],
      ["Final URL", v.finalUrl && v.finalUrl !== v.url ? esc(v.finalUrl) : null],
      ["Title", dash(v.title)],
      ["Host", host ? (looksLikeIp(host) ? ipLink(host) : domainLink(host)) : null],
      ["HTTP status", v.httpStatus ? esc(String(v.httpStatus)) : null],
      ["First submitted", dash(fmtDate(v.firstSeen))],
      ["Last submitted", dash(fmtDate(v.lastSeen))],
      ["Times submitted", v.submitted ? esc(count(v.submitted)) : null],
    ]));
  }
  function externalLinks(name) {
    if (page === IOC) {
      if (looksLikeHash(name)) {
        return ext("https://www.virustotal.com/gui/file/" + encodeURIComponent(name), "VirusTotal") +
          ext("https://otx.alienvault.com/indicator/file/" + encodeURIComponent(name), "OTX") +
          ext("https://bazaar.abuse.ch/sample/" + encodeURIComponent(name) + "/", "MalwareBazaar");
      }
      let host = "";
      try { host = new URL(name).hostname; } catch (e) { host = ""; }
      return (host ? linkTo(looksLikeIp(host) ? IP : DOMAIN, host, "cs-o-ext", looksLikeIp(host) ? "IP Intelligence" : "Domain Intelligence") : "") +
        ext("https://www.virustotal.com/gui/url/" + vtUrlId(name), "VirusTotal") +
        ext("https://otx.alienvault.com/indicator/url/" + encodeURIComponent(name), "OTX") +
        ext("https://urlscan.io/search/#" + encodeURIComponent(name), "urlscan.io");
    }
    if (page === WEB) {
      const host = hostOf(name);
      const isIp = looksLikeIp(host);
      return linkTo(isIp ? IP : DOMAIN, host, "cs-o-ext", isIp ? "IP Intelligence" : "Domain Intelligence") +
        ext("https://securityheaders.com/?q=" + encodeURIComponent(name) + "&followRedirects=on", "Security Headers") +
        (isIp ? "" : ext("https://www.ssllabs.com/ssltest/analyze.html?d=" + encodeURIComponent(host) + "&hideResults=on", "SSL Labs") +
          ext("https://builtwith.com/" + encodeURIComponent(host), "BuiltWith") +
          ext("https://web.archive.org/web/*/" + encodeURIComponent(host), "Wayback Machine"));
    }
    const enc = encodeURIComponent(name);
    if (page !== IP) {
      return linkTo(WEB, name, "cs-o-ext", "Fingerprint") + ext("https://www.virustotal.com/gui/domain/" + enc, "VirusTotal") + ext("https://otx.alienvault.com/indicator/domain/" + enc, "OTX") +
        ext("https://urlscan.io/domain/" + enc, "urlscan.io") + ext("https://crt.sh/?q=" + enc, "crt.sh") + ext("https://web.archive.org/web/*/" + enc, "Wayback Machine");
    }
    const raw = enc.replace(/%3A/g, ":");
    return ext("https://www.abuseipdb.com/check/" + raw, "AbuseIPDB") + ext("https://www.virustotal.com/gui/ip-address/" + raw, "VirusTotal") +
      ext("https://www.shodan.io/host/" + raw, "Shodan") + (name.indexOf(":") === -1 ? ext("https://viz.greynoise.io/ip/" + raw, "GreyNoise") : "") +
      ext("https://otx.alienvault.com/indicator/ip/" + raw, "OTX") + ext("https://urlscan.io/ip/" + raw, "urlscan.io");
  }
  function cards() {
    if (page === IOC) {
      return card("virustotal", "Reputation (VirusTotal)", vtBody) +
        card("virustotal", looksLikeHash(domain || requested) ? "File details" : "URL details", iocDetailBody) +
        card("otx", "Threat reports (AlienVault OTX)", otxBody) +
        card("opencti", "In OpenCTI", ctiBody);
    }
    if (page === WEB) return webCards();
    if (page === IP) {
      return card("abuseipdb", "Abuse reports (AbuseIPDB)", abuseBody) +
        card("virustotal", "Reputation (VirusTotal)", vtBody) +
        card("network", "Location and network", networkBody) +
        card("registration", "Registration (WHOIS)", ipRegBody) +
        card("shodan", "Exposed services (Shodan)", shodanBody) +
        card("otx", "Threat reports (AlienVault OTX)", otxBody) +
        card("hosts", "Hosted domains", subBody) +
        card("opencti", "In OpenCTI", ctiBody);
    }
    return card("virustotal", "Reputation (VirusTotal)", vtBody) +
      card("registration", "Registration (WHOIS)", regBody) +
      card("dns", "DNS records", dnsBody) +
      card("otx", "Threat reports (AlienVault OTX)", otxBody) +
      card("subdomains", "Subdomains", subBody) +
      card("opencti", "In OpenCTI", ctiBody);
  }
  function ctiBody(c) {
    return '<div class="cs-o-scroll"><table><thead><tr><th class="cs-o-date">Type</th><th>Name</th><th>Details</th></tr></thead><tbody>' + c.rows.map(function (r) {
      return "<tr><td>" + chip(r.type) + '</td><td title="' + esc(r.name) + '"><a href="' + esc(r.href) + '">' + esc(r.name) + "</a></td><td>" +
        (r.labels.length ? esc([r.info].concat(r.labels).filter(Boolean).join(", ")) : dash(r.info)) + "</td></tr>";
    }).join("") + "</tbody></table></div>";
  }
  function emptyState() {
    const list = recent();
    return '<div class="cs-o-empty"><h2>' + esc(page.heading) + "</h2><p>" + esc(page.intro) + "</p>" +
      '<p class="cs-o-muted">' + esc(page.notice) + "</p>" +
      (list.length ? '<div class="cs-o-recent"><div><strong>Recent lookups</strong> <button type="button" class="cs-o-linkbtn" id="cs-o-clear">Clear</button></div><div class="cs-o-chips">' +
        list.map(function (n) { return linkTo(page, n, "cs-o-chip", page === WEB ? shortSite(n) : page === IOC ? iocLabel(n) : ""); }).join("") + "</div></div>" : "") + "</div>";
  }
  function render() {
    const out = $("#cs-o-out");
    if (!out) return;
    const busy = Object.keys(results).some(pending);
    $("#cs-o-refresh").hidden = !requested;
    $("#cs-o-export").hidden = !domain;
    $("#cs-o-refresh").disabled = busy;
    $("#cs-o-export").disabled = busy;
    if (!requested) { out.innerHTML = emptyState(); return; }
    if (fatal) { out.innerHTML = '<div class="cs-o-alert" role="alert">' + esc(fatal) + "</div>"; return; }
    const active = document.activeElement;
    const keepFocus = active && active.id === "cs-o-subq";
    const caret = keepFocus ? active.selectionStart : 0;
    const scrolls = {};
    out.querySelectorAll("[data-section]").forEach(function (c) {
      const sc = c.querySelector(".cs-o-scroll");
      if (sc && sc.scrollTop) scrolls[c.dataset.section] = sc.scrollTop;
    });
    const name = domain || requested;
    const links = domain ? '<div class="cs-o-links">' + externalLinks(name) + "</div>" : "";
    const fetched = Object.keys(results).map(function (k) { return results[k].fetchedAt; }).filter(Boolean).sort()[0];
    out.innerHTML = '<div class="cs-o-head"><div><h2 title="' + esc(name) + '">' + esc(page === WEB ? shortSite(name) : page === IOC ? iocLabel(name) : name) + '</h2><span class="cs-o-muted">' +
      (busy ? "Looking up…" : fetched ? "Checked " + esc(new Date(fetched).toLocaleString("en-US", { month: "short", day: "numeric", hour: "numeric", minute: "2-digit" })) : "") +
      "</span></div>" + links + "</div>" + summary() + '<div class="cs-o-grid">' +
      cards() + "</div>";
    Object.keys(scrolls).forEach(function (k) {
      const sc = out.querySelector('[data-section="' + k + '"] .cs-o-scroll');
      if (sc) sc.scrollTop = scrolls[k];
    });
    if (keepFocus && $("#cs-o-subq")) { $("#cs-o-subq").focus(); $("#cs-o-subq").setSelectionRange(caret, caret); }
  }
  function exportJson() {
    const blob = new Blob([JSON.stringify(Object.assign({ [page.id]: domain }, { exportedAt: new Date().toISOString(), results: results }), null, 2)], { type: "application/json" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = "osint-" + (page === WEB ? "web-" + hostOf(domain) : page === IOC ? "ioc-" + (looksLikeHash(domain) ? domain : hostOf(domain)) : domain.replace(/:/g, "-")) + ".json";
    document.body.appendChild(a);
    a.click();
    a.remove();
    setTimeout(function () { URL.revokeObjectURL(a.href); }, 1000);
  }

  // ---------- shell ----------
  function ensurePanel(main) {
    let panel = document.getElementById("cs-osint-panel");
    if (panel) {
      if (panel.parentElement !== main) main.insertBefore(panel, main.firstChild);
      return panel;
    }
    panel = document.createElement("section");
    panel.id = "cs-osint-panel";
    panel.innerHTML =
      '<nav aria-label="Breadcrumb" class="cs-o-crumb"><span>OSINT</span><span>/</span><strong>' + esc(page.title) + "</strong></nav>" +
      '<form class="cs-o-toolbar" id="cs-o-form" novalidate>' +
      '<label class="cs-o-search">' + searchIcon + '<input id="cs-o-q" placeholder="' + esc(page.placeholder) + '" aria-label="' + esc(page.label) + '" autocomplete="off" spellcheck="false" maxlength="2000"></label>' +
      '<button type="submit" class="cs-o-primary">Look up</button>' +
      '<button type="button" class="cs-o-iconbtn" id="cs-o-refresh" aria-label="Refresh" title="Refresh" hidden>' + refreshIcon + "</button>" +
      '<button type="button" class="cs-o-iconbtn" id="cs-o-export" aria-label="Export JSON" title="Export JSON" hidden>' + downloadIcon + "</button>" +
      '</form><div id="cs-o-out" aria-live="polite"></div>';
    main.insertBefore(panel, main.firstChild);
    $("#cs-o-form").addEventListener("submit", function (ev) {
      ev.preventDefault();
      const value = $("#cs-o-q").value.trim();
      if (!value) { $("#cs-o-q").focus(); return; }
      $("#cs-o-q").blur();
      // An address typed on the domain page, or a domain typed on the IP page, opens the matching page.
      let target = page;
      if (page === IOC) {
        if (!looksLikeHash(value) && !looksLikeUrl(value)) target = looksLikeIp(value) ? IP : DOMAIN;
      } else if (page !== WEB && (looksLikeHash(value) || looksLikeUrl(value))) target = IOC;
      else if (page === DOMAIN && looksLikeIp(value)) target = IP;
      else if (page === IP && !looksLikeIp(value) && /[a-z]{2,}[\])}]?\.?([:/?#]|$)/i.test(value) && value.indexOf(".") !== -1) target = DOMAIN;
      go(value, target);
    });
    $("#cs-o-refresh").addEventListener("click", function () { run(domain || requested, true); });
    $("#cs-o-export").addEventListener("click", exportJson);
    const out = $("#cs-o-out");
    out.addEventListener("click", function (ev) {
      const t = ev.target;
      const link = t.closest("[data-lookup]");
      if (link && !ev.ctrlKey && !ev.metaKey && !ev.shiftKey) { ev.preventDefault(); out.scrollTop = 0; go(link.dataset.lookup, PAGES.find(function (p) { return p.id === link.dataset.page; }) || DOMAIN); return; }
      const again = t.closest("[data-retry]");
      if (again) { retry(again.dataset.retry); return; }
      const tab = t.closest("[data-dns]");
      if (tab) { dnsFilter = tab.dataset.dns; render(); return; }
      if (t.closest("#cs-o-clear")) { saveRecent([]); render(); }
    });
    out.addEventListener("input", function (ev) {
      if (ev.target.id !== "cs-o-subq") return;
      subFilter = ev.target.value;
      if (page === WEB) {
        if (data("site")) $("#cs-o-subrows").innerHTML = techRows(data("site"));
        return;
      }
      const items = hostList();
      if (items) $("#cs-o-subrows").innerHTML = subRows(items);
    });
    requested = null;
    return panel;
  }
  function anchorFor(nav) {
    const knowledge = document.getElementById("cs-knowledge-nav");
    if (knowledge && nav.contains(knowledge)) return knowledge;
    const found = nav.querySelector('a[href="/dashboard/workspaces/dashboards"]') ||
      Array.prototype.find.call(nav.querySelectorAll("button, a"), function (el) { return (el.textContent || "").trim() === "Dashboards"; });
    if (!found) return null;
    const parent = found.parentElement;
    return parent && parent !== nav && !parent.querySelector('a[href="/dashboard"]') ? parent : found;
  }
  function ensureNav(nav, current) {
    const collapsed = nav.getBoundingClientRect().width < 80;
    let group = document.getElementById("cs-osint-nav");
    if (!group) {
      group = document.createElement("div");
      group.id = "cs-osint-nav";
      group.innerHTML = '<button type="button" id="cs-osint-link" title="OSINT" class="' + parentClass + '"><span class="inline-flex shrink-0 text-default-primary mr-0.5" aria-hidden="true">' + globeIcon +
        '</span><span class="cs-o-label flex-1 truncate text-left">OSINT</span><span class="cs-o-chevron inline-flex shrink-0" aria-hidden="true">' + chevronIcon + '</span></button><div id="cs-osint-sub"></div>';
      PAGES.forEach(function (p) {
        const a = document.createElement("a");
        a.href = p.path;
        a.className = childClass;
        a.dataset.page = p.id;
        a.innerHTML = '<span class="flex-1 truncate text-left">' + esc(p.title) + "</span>";
        a.addEventListener("click", function (ev) {
          if (ev.ctrlKey || ev.metaKey) return;
          ev.preventDefault();
          menuOpen = true;
          if (path() !== p.path || urlQuery()) go("", p);
        });
        group.querySelector("#cs-osint-sub").appendChild(a);
      });
      group.querySelector("#cs-osint-link").addEventListener("click", function () {
        if (pageFor(path())) menuOpen = !menuOpen;
        else { menuOpen = true; go("", DOMAIN); }
        sync();
      });
    }
    const anchor = anchorFor(nav);
    if (anchor && group.previousElementSibling !== anchor) anchor.insertAdjacentElement("afterend", group);
    else if (!anchor && !group.parentElement) nav.appendChild(group);
    const button = group.querySelector("#cs-osint-link");
    const sub = group.querySelector("#cs-osint-sub");
    button.setAttribute("aria-expanded", menuOpen && !collapsed ? "true" : "false");
    button.classList.toggle("cs-o-current", !!current);
    group.querySelector(".cs-o-label").hidden = collapsed;
    group.querySelector(".cs-o-chevron").hidden = collapsed;
    sub.hidden = collapsed || !menuOpen;
    sub.querySelectorAll("a").forEach(function (a) {
      if (current && a.dataset.page === current.id) a.setAttribute("aria-current", "page");
      else a.removeAttribute("aria-current");
    });
  }
  function sync() {
    const nav = navEl();
    if (!nav) return;
    if (path() === ROOT) history.replaceState(history.state, "", PAGES[0].path + location.search);
    const current = pageFor(path());
    if (current && !wasOpen) menuOpen = true;
    if (!current) menuOpen = false;
    wasOpen = !!current;
    ensureNav(nav, current);
    const main = document.querySelector("main");
    document.documentElement.classList.toggle("cs-osint-route", !!current);
    if (main) main.classList.toggle("cs-osint-open", !!current);
    if (current && main) {
      if (current !== page) {
        const old = document.getElementById("cs-osint-panel");
        if (old) old.remove();
        reset();
        page = current;
      }
      ensurePanel(main);
      const title = current.title + " | OSINT | OpenCTI";
      if (document.title !== title) document.title = title;
      const q = urlQuery();
      if (q !== requested) {
        run(q, false);
        if (!q) $("#cs-o-q").focus({ preventScroll: true });
      }
    } else if (!current) {
      const panel = document.getElementById("cs-osint-panel");
      if (panel) { reset(); requested = ""; panel.remove(); }
    }
  }

  ["pushState", "replaceState"].forEach(function (fn) {
    const orig = history[fn];
    history[fn] = function () {
      const result = orig.apply(this, arguments);
      queueMicrotask(sync);
      return result;
    };
  });
  window.addEventListener("popstate", sync);
  let timer = 0;
  new MutationObserver(function () {
    if (timer) return;
    timer = setTimeout(function () { timer = 0; sync(); }, 50);
  }).observe(document.documentElement, { childList: true, subtree: true });
  setInterval(sync, 800);
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", sync);
  else sync();
})();
