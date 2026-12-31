(function () {
  if (window.__csOsintEmbed) return;
  window.__csOsintEmbed = true;

  const ROOT = "/dashboard/osint";
  const PAGES = [{ id: "domain", path: ROOT + "/domain", title: "Domain Intelligence" }];
  const SECTIONS = ["dns", "registration", "virustotal", "otx", "subdomains"];
  const RECENT_KEY = "cs-osint-recent-domains";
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
  function domainLink(name) {
    return '<a href="' + PAGES[0].path + "?q=" + encodeURIComponent(name) + '" data-lookup="' + esc(name) + '">' + esc(name) + "</a>";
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
      const list = JSON.parse(localStorage.getItem(RECENT_KEY) || "[]");
      return Array.isArray(list) ? list.filter(function (x) { return typeof x === "string"; }) : [];
    } catch (e) { return []; }
  }
  function saveRecent(list) {
    try { localStorage.setItem(RECENT_KEY, JSON.stringify(list.slice(0, 10))); } catch (e) { /* storage unavailable */ }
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
  async function loadOpenCTI(name, signal) {
    const search = '"' + name + '"';
    const d = await gql(
      "query($v: FilterGroup, $n: FilterGroup, $s: String){" +
      ' stixCyberObservables(types:["Domain-Name","Hostname"], filters:$v, first:5){ edges { node { id observable_value entity_type x_opencti_score objectLabel { value } } } }' +
      " indicators(filters:$n, first:5){ edges { node { id name x_opencti_score objectLabel { value } } } }" +
      " incidents(search:$s, first:10){ edges { node { id name description first_seen created } } }" +
      " reports(search:$s, first:10, orderBy: published, orderMode: desc){ edges { node { id name description published } } } }",
      { v: eq("value", name), n: eq("name", name), s: search }, signal
    );
    const exact = new RegExp("(^|[^a-z0-9-])" + name.replace(/\./g, "\\.") + "($|[^a-z0-9-]|\\.(?![a-z0-9]))", "i");
    const mentions = function (n) { return exact.test((n.name || "") + " " + (n.description || "")); };
    const labels = function (n) { return (n.objectLabel || []).map(function (l) { return l.value; }); };
    const score = function (n) { return typeof n.x_opencti_score === "number" ? "Score " + n.x_opencti_score : ""; };
    const rows = []
      .concat(nodes(d.stixCyberObservables).map(function (n) { return { type: "Observable", name: n.observable_value, info: score(n), labels: labels(n), href: "/dashboard/observations/observables/" + n.id }; }))
      .concat(nodes(d.indicators).map(function (n) { return { type: "Indicator", name: n.name, info: score(n), labels: labels(n), href: "/dashboard/observations/indicators/" + n.id }; }))
      .concat(nodes(d.incidents).filter(mentions).map(function (n) { return { type: "Incident", name: n.name, info: fmtDate(n.first_seen || n.created), labels: [], href: "/dashboard/events/incidents/" + n.id }; }))
      .concat(nodes(d.reports).filter(mentions).map(function (n) { return { type: "Report", name: n.name, info: fmtDate(n.published), labels: [], href: "/dashboard/analyses/reports/" + n.id }; }));
    return rows.length ? { status: "ok", data: { rows: rows } } : { status: "empty", message: "No matching records in OpenCTI." };
  }
  async function loadSection(section, name, refresh, signal) {
    let res;
    try {
      res = await fetch("/cs-osint/api/domain", {
        method: "POST", credentials: "include", signal: signal,
        headers: { "Content-Type": "application/json", "X-CS-OSINT": "1" },
        body: JSON.stringify({ domain: name, section: section, refresh: !!refresh }),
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
    SECTIONS.concat("opencti").forEach(function (s) { results[s] = { status: "loading" }; });
    render();
    SECTIONS.forEach(function (s) {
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
        if (!domain && r.domain) {
          domain = r.domain;
          saveRecent([domain].concat(recent().filter(function (x) { return x !== domain; })));
          if (field && document.activeElement !== field) field.value = domain;
          if (requested !== domain) {
            requested = domain;
            history.replaceState(history.state, "", PAGES[0].path + "?q=" + encodeURIComponent(domain));
          }
          loadOpenCTI(domain, signal).catch(function (err) {
            return { status: "error", message: err.message || "OpenCTI query failed." };
          }).then(function (o) {
            if (mine !== seq || fatal) return;
            results.opencti = o;
            render();
          });
        }
        if (!domain && SECTIONS.every(function (k) { return results[k].status !== "loading"; })) {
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
      if (!domain && r.domain) { run(requested, false); return; }
      results[section] = r.status === "fatal" ? { status: "error", message: r.message } : r;
      render();
    }).catch(function () {});
  }
  function go(input) {
    const next = PAGES[0].path + (input ? "?q=" + encodeURIComponent(input) : "");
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
  function summary() {
    const vt = data("virustotal"), reg = data("registration"), dns = data("dns"), otx = data("otx");
    const wait = function (s, label) { return stat(label, pending(s) ? "…" : "-", "", pending(s) ? "Loading" : "No data"); };
    const out = [];
    if (vt) {
      const st = vt.stats;
      const tone = st.malicious >= 3 ? "bad" : st.malicious || st.suspicious ? "warn" : "good";
      const word = st.malicious >= 3 ? "Malicious" : st.malicious || st.suspicious ? "Suspicious" : "No detections";
      out.push(stat("VirusTotal", st.malicious + " / " + st.total, tone, word));
    } else out.push(wait("virustotal", "VirusTotal"));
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
    return '<div class="cs-o-bar">' + bar + "</div>" + legend + facts([
      ["Community score", dash(v.reputation)],
      ["Community votes", esc(v.votes.harmless + " harmless, " + v.votes.malicious + " malicious")],
      ["Last analysis", dash(fmtDate(v.analyzed))],
      ["Popularity", v.ranks.length ? esc(v.ranks.map(function (r) { return r.source + " #" + Number(r.rank).toLocaleString("en-US"); }).join(", ")) : dash("")],
      ["Categories", chips(v.categories)],
      ["Tags", chips(v.tags)],
    ]) + det;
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
        const value = r.type === "CNAME" || r.type === "NS" ? domainLink(r.value) : esc(r.value);
        return "<tr><td>" + chip(r.type) + "</td><td>" + value + '</td><td class="cs-o-muted">' + dash(r.ttl) + "</td></tr>";
      }).join("") + "</tbody></table></div>";
  }
  function otxBody(o) {
    const head = o.allowlisted.length ? '<div class="cs-o-gap">' + chips(o.allowlisted, "good") + "</div>" : "";
    if (!o.pulses.length) return head + '<div class="cs-o-state">No community threat reports.</div>';
    return head + '<div class="cs-o-scroll cs-o-tall"><table><thead><tr><th>Pulse</th><th>Malware / adversary</th><th class="cs-o-date">Modified</th></tr></thead><tbody>' +
      o.pulses.map(function (p) {
        const tags = (p.adversary ? [p.adversary] : []).concat(p.malware).join(", ");
        const name = p.id ? '<a href="https://otx.alienvault.com/pulse/' + esc(p.id) + '" target="_blank" rel="noopener noreferrer">' + esc(p.name) + "</a>" : esc(p.name);
        return '<tr><td title="' + esc(p.name) + '">' + name + '</td><td title="' + esc(tags) + '">' + dash(tags) + "</td><td>" + dash(fmtDate(p.modified)) + "</td></tr>";
      }).join("") + "</tbody></table></div>";
  }
  function subRows(s) {
    const needle = subFilter.trim().toLowerCase();
    const shown = s.subdomains.filter(function (x) { return !needle || x.name.indexOf(needle) !== -1; });
    if (!shown.length) return '<tr><td colspan="2" class="cs-o-muted">No results found.</td></tr>';
    return shown.map(function (x) { return "<tr><td>" + domainLink(x.name) + "</td><td>" + dash(fmtDate(x.seen)) + "</td></tr>"; }).join("");
  }
  function subBody(s) {
    return '<div class="cs-o-subbar"><label class="cs-o-search cs-o-small">' + searchIcon + '<input id="cs-o-subq" placeholder="Filter subdomains..." aria-label="Filter subdomains" autocomplete="off" value="' + esc(subFilter) + '"></label>' +
      '<span class="cs-o-muted">' + Number(s.total) + (s.partial ? "+" : "") + " found via " + esc(s.source) + "</span></div>" +
      '<div class="cs-o-scroll cs-o-tall"><table><thead><tr><th>Subdomain</th><th class="cs-o-date">Latest certificate</th></tr></thead><tbody id="cs-o-subrows">' + subRows(s) + "</tbody></table></div>";
  }
  function ctiBody(c) {
    return '<div class="cs-o-scroll"><table><thead><tr><th class="cs-o-date">Type</th><th>Name</th><th>Details</th></tr></thead><tbody>' + c.rows.map(function (r) {
      return "<tr><td>" + chip(r.type) + '</td><td title="' + esc(r.name) + '"><a href="' + esc(r.href) + '">' + esc(r.name) + "</a></td><td>" +
        (r.labels.length ? esc([r.info].concat(r.labels).filter(Boolean).join(", ")) : dash(r.info)) + "</td></tr>";
    }).join("") + "</tbody></table></div>";
  }
  function emptyState() {
    const list = recent();
    return '<div class="cs-o-empty"><h2>Look up a domain</h2><p>Enter a domain or paste a URL to see its reputation, registration, DNS records, subdomains and related OpenCTI records.</p>' +
      '<p class="cs-o-muted">Lookups are sent to VirusTotal, AlienVault OTX, public DNS resolvers, the domain registry and certificate transparency logs. The domain itself is not contacted.</p>' +
      (list.length ? '<div class="cs-o-recent"><div><strong>Recent lookups</strong> <button type="button" class="cs-o-linkbtn" id="cs-o-clear">Clear</button></div><div class="cs-o-chips">' +
        list.map(function (n) { return '<a class="cs-o-chip" href="' + PAGES[0].path + "?q=" + encodeURIComponent(n) + '" data-lookup="' + esc(n) + '">' + esc(n) + "</a>"; }).join("") + "</div></div>" : "") + "</div>";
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
    const enc = encodeURIComponent(name);
    const links = domain ? '<div class="cs-o-links">' + ext("https://www.virustotal.com/gui/domain/" + enc, "VirusTotal") + ext("https://otx.alienvault.com/indicator/domain/" + enc, "OTX") +
      ext("https://urlscan.io/domain/" + enc, "urlscan.io") + ext("https://crt.sh/?q=" + enc, "crt.sh") + ext("https://web.archive.org/web/*/" + enc, "Wayback Machine") + "</div>" : "";
    const fetched = Object.keys(results).map(function (k) { return results[k].fetchedAt; }).filter(Boolean).sort()[0];
    out.innerHTML = '<div class="cs-o-head"><div><h2>' + esc(name) + '</h2><span class="cs-o-muted">' +
      (busy ? "Looking up…" : fetched ? "Checked " + esc(new Date(fetched).toLocaleString("en-US", { month: "short", day: "numeric", hour: "numeric", minute: "2-digit" })) : "") +
      "</span></div>" + links + "</div>" + summary() + '<div class="cs-o-grid">' +
      card("virustotal", "Reputation (VirusTotal)", vtBody) +
      card("registration", "Registration (WHOIS)", regBody) +
      card("dns", "DNS records", dnsBody) +
      card("otx", "Threat reports (AlienVault OTX)", otxBody) +
      card("subdomains", "Subdomains", subBody) +
      card("opencti", "In OpenCTI", ctiBody) + "</div>";
    Object.keys(scrolls).forEach(function (k) {
      const sc = out.querySelector('[data-section="' + k + '"] .cs-o-scroll');
      if (sc) sc.scrollTop = scrolls[k];
    });
    if (keepFocus && $("#cs-o-subq")) { $("#cs-o-subq").focus(); $("#cs-o-subq").setSelectionRange(caret, caret); }
  }
  function exportJson() {
    const blob = new Blob([JSON.stringify({ domain: domain, exportedAt: new Date().toISOString(), results: results }, null, 2)], { type: "application/json" });
    const a = document.createElement("a");
    a.href = URL.createObjectURL(blob);
    a.download = "osint-" + domain + ".json";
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
      '<nav aria-label="Breadcrumb" class="cs-o-crumb"><span>OSINT</span><span>/</span><strong>' + esc(PAGES[0].title) + "</strong></nav>" +
      '<form class="cs-o-toolbar" id="cs-o-form" novalidate>' +
      '<label class="cs-o-search">' + searchIcon + '<input id="cs-o-q" placeholder="Enter a domain, e.g. example.com" aria-label="Domain" autocomplete="off" spellcheck="false" maxlength="2000"></label>' +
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
      go(value);
    });
    $("#cs-o-refresh").addEventListener("click", function () { run(domain || requested, true); });
    $("#cs-o-export").addEventListener("click", exportJson);
    const out = $("#cs-o-out");
    out.addEventListener("click", function (ev) {
      const t = ev.target;
      const link = t.closest("[data-lookup]");
      if (link && !ev.ctrlKey && !ev.metaKey && !ev.shiftKey) { ev.preventDefault(); out.scrollTop = 0; go(link.dataset.lookup); return; }
      const again = t.closest("[data-retry]");
      if (again) { retry(again.dataset.retry); return; }
      const tab = t.closest("[data-dns]");
      if (tab) { dnsFilter = tab.dataset.dns; render(); return; }
      if (t.closest("#cs-o-clear")) { saveRecent([]); render(); }
    });
    out.addEventListener("input", function (ev) {
      if (ev.target.id !== "cs-o-subq") return;
      subFilter = ev.target.value;
      const s = data("subdomains");
      if (s) $("#cs-o-subrows").innerHTML = subRows(s);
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
          if (path() !== p.path || urlQuery()) go("");
        });
        group.querySelector("#cs-osint-sub").appendChild(a);
      });
      group.querySelector("#cs-osint-link").addEventListener("click", function () {
        if (pageFor(path())) menuOpen = !menuOpen;
        else { menuOpen = true; go(""); }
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
