(function () {
  if (window.__csKnowledgeEmbed) return;
  window.__csKnowledgeEmbed = true;

  const HOME = "/dashboard";
  const ROUTE = "/dashboard/knowledge";
  const titles = {
    sanctions: ["Listed party", "Source", "Type", "Country", "Listed", "Links"],
    breaches: ["Victim", "Source / actor", "Sector", "Country", "Date", "Links"],
    leaks: ["Victim", "Group", "Industry", "Country", "Discovered", "Links"],
  };
  const notes = {
    sanctions: "Official public sanctions listings. A name match is a lead for review, not a legal decision.",
    breaches: "Public breach events from HIBP and VCDB. Metadata only.",
    leaks: "Unverified ransomware leak-site claims. Not a confirmed breach. Leak-site post links are not shown.",
  };
  const icon =
    '<span class="inline-flex shrink-0 text-default-primary mr-0.5" aria-hidden="true">' +
    '<svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" class="inline-block shrink-0 align-middle size-4">' +
    '<path d="M4 19.5A2.5 2.5 0 0 1 6.5 17H20"></path><path d="M6.5 2H20v20H6.5A2.5 2.5 0 0 1 4 19.5v-15A2.5 2.5 0 0 1 6.5 2z"></path>' +
    "</svg></span>";
  let kind = "leaks";
  let rows = [];
  let loading = false;
  let queued = "";
  const labelCache = {};

  function esc(value) {
    return String(value || "").replace(/[&<>"']/g, function (ch) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[ch];
    });
  }
  function color(name) {
    let hash = 0;
    for (const ch of String(name || "")) hash = (hash * 31 + ch.charCodeAt(0)) >>> 0;
    return "hsl(" + (hash % 360) + " 80% 68%)";
  }
  function path() {
    return location.pathname.replace(/\/$/, "") || "/";
  }
  function onKnowledge() {
    return path() === ROUTE;
  }
  function navEl() {
    return document.querySelector("nav.app-navbar");
  }
  function navWidth() {
    const nav = navEl();
    return nav ? Math.round(nav.getBoundingClientRect().width) : 48;
  }
  function mainEl() {
    return document.querySelector("main");
  }
  function field(text, names) {
    const blob = text || "";
    for (let i = 0; i < names.length; i += 1) {
      const name = names[i].replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
      let match = blob.match(new RegExp("\\*\\*" + name + ":\\*\\*\\s*(.+)"));
      if (!match) match = blob.match(new RegExp("(?:^|\\n)" + name + ":\\s*(.+)"));
      if (match) {
        const value = match[1].trim();
        if (value && ["unknown", "not stated", "n/a", "none"].indexOf(value.toLowerCase()) === -1) return value;
      }
    }
    return "";
  }
  function summaryOf(text) {
    const blob = text || "";
    let match = blob.match(/## What happened\n([\s\S]+?)(?:\n## |\Z)/);
    if (!match) match = blob.match(/## Claim summary\n([\s\S]+?)(?:\n## |\Z)/);
    return (match ? match[1] : blob).replace(/\s+/g, " ").trim();
  }
  async function gql(query, variables) {
    const res = await fetch("/graphql", {
      method: "POST",
      credentials: "include",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ query: query, variables: variables || {} }),
    });
    const body = await res.json();
    if (!res.ok || body.errors) throw new Error((body.errors && body.errors[0] && body.errors[0].message) || "OpenCTI query failed");
    return body.data || {};
  }
  async function labelId(value) {
    if (labelCache[value]) return labelCache[value];
    const data = await gql(
      "query($f: FilterGroup){ labels(filters:$f, first:1){ edges { node { id } } } }",
      { f: { mode: "and", filters: [{ key: "value", values: [value], operator: "eq", mode: "or" }], filterGroups: [] } }
    );
    const edges = (((data.labels || {}).edges) || []);
    const id = edges[0] && edges[0].node && edges[0].node.id;
    if (id) labelCache[value] = id;
    return id || "";
  }
  function labelFilter(id, entityType) {
    return {
      mode: "and",
      filters: [
        { key: "entity_type", values: [entityType], operator: "eq", mode: "or" },
        { key: "objectLabel", values: [id], operator: "eq", mode: "or" },
      ],
      filterGroups: [],
    };
  }
  async function fetchIncidents(label, limit) {
    const id = await labelId(label);
    if (!id) return [];
    const data = await gql(
      "query($f: FilterGroup, $n: Int){ incidents(filters:$f, first:$n, orderBy: first_seen, orderMode: desc){ edges { node { id name description first_seen created } } } }",
      { f: labelFilter(id, "Incident"), n: limit || 200 }
    );
    return ((((data.incidents || {}).edges) || []).map(function (edge) { return edge.node; }));
  }
  async function breachRows() {
    const nodes = await fetchIncidents("data-breach", 200);
    return nodes.map(function (node) {
      const desc = node.description || "";
      const name = node.name || "";
      return {
        title: name.replace(/^(VCDB|HIBP):\s*/, ""),
        subtitle: field(desc, ["Domain", "Organization"]),
        summary: summaryOf(desc),
        group: field(desc, ["Reported actor"]) || (name.indexOf("HIBP:") === 0 ? "HIBP" : "VCDB"),
        industry: field(desc, ["Sector"]) || "Not stated",
        country: field(desc, ["Country"]) || "—",
        discovered: String(node.first_seen || node.created || "").slice(0, 19).replace("T", " "),
        claim_url: "",
        profile_url: "",
        opencti_url: node.id ? "/dashboard/events/incidents/" + node.id : "",
      };
    });
  }
  async function leakRows() {
    const nodes = await fetchIncidents("leak-site-claim", 200);
    return nodes.map(function (node) {
      const desc = node.description || "";
      const claimMatch = desc.match(/\((https:\/\/www\.ransomware\.live\/[^)]+)\)/);
      const group = field(desc, ["Group"]);
      return {
        title: field(desc, ["Victim"]) || node.name || "",
        subtitle: field(desc, ["Domain"]),
        summary: summaryOf(desc),
        group: group || "Unknown",
        industry: field(desc, ["Industry"]) || "Not stated",
        country: field(desc, ["Country"]) || "—",
        discovered: field(desc, ["Discovered"]) || String(node.first_seen || "").slice(0, 19).replace("T", " "),
        claim_url: claimMatch ? claimMatch[1] : "",
        profile_url: group ? "https://www.ransomware.live/group/" + group : "",
        opencti_url: node.id ? "/dashboard/events/incidents/" + node.id : "",
      };
    });
  }
  async function sanctionRows() {
    const id = await labelId("sanctions");
    if (!id) return [];
    const rowsOut = [];
    const types = [["Organization", "organizations"], ["Individual", "individuals"]];
    for (let t = 0; t < types.length; t += 1) {
      const data = await gql(
        "query($f: FilterGroup, $types: [String]){ identities(filters:$f, first:200, types:$types, orderBy: created_at, orderMode: desc){ edges { node { id name entity_type description created x_opencti_aliases objectLabel { value } } } } }",
        {
          types: [types[t][0]],
          f: { mode: "and", filters: [{ key: "objectLabel", values: [id], operator: "eq", mode: "or" }], filterGroups: [] },
        }
      );
      const edges = ((((data.identities || {}).edges) || []));
      for (let i = 0; i < edges.length; i += 1) {
        const node = edges[i].node || {};
        const desc = node.description || "";
        const aliases = (node.x_opencti_aliases || []).slice(0, 4).join(", ");
        const labels = {};
        (node.objectLabel || []).forEach(function (item) { labels[String(item.value || "")] = true; });
        const source = labels["ofac-sdn"] ? "OFAC" : labels["un-sanctions"] ? "UN" : labels["eu-sanctions"] ? "EU" : "Sanctions";
        const programs = field(desc, ["Programs / regimes"]);
        rowsOut.push({
          title: node.name || "",
          subtitle: aliases || node.entity_type || types[t][0],
          summary: programs ? "Programs: " + programs : "Listed on a public sanctions list.",
          group: source,
          industry: field(desc, ["Type"]) || types[t][0],
          country: field(desc, ["Country / nationality"]) || "—",
          discovered: field(desc, ["Listed on"]) || String(node.created || "").slice(0, 10),
          claim_url: "",
          profile_url: "",
          opencti_url: node.id ? "/dashboard/entities/" + types[t][1] + "/" + node.id : "",
        });
      }
    }
    rowsOut.sort(function (a, b) { return String(b.discovered || "").localeCompare(String(a.discovered || "")); });
    return rowsOut;
  }
  async function loadRows(next) {
    if (next === "breaches") return breachRows();
    if (next === "sanctions") return sanctionRows();
    return leakRows();
  }
  function ensurePanel() {
    const main = mainEl();
    if (!main) return null;
    let panel = document.getElementById("cs-knowledge-panel");
    if (!panel) {
      panel = document.createElement("section");
      panel.id = "cs-knowledge-panel";
      panel.innerHTML =
        '<div class="cs-knowledge-head"><h2>Knowledge</h2><div class="note" id="cs-knowledge-note"></div></div>' +
        '<div class="tabs">' +
        '<button type="button" data-kind="sanctions">Sanctions</button>' +
        '<button type="button" data-kind="breaches">Data Breaches</button>' +
        '<button type="button" data-kind="leaks">Leak Site Claims</button>' +
        "</div>" +
        '<div class="toolbar"><input id="cs-knowledge-q" placeholder="Search title, group, country, industry"><div class="count" id="cs-knowledge-count"></div></div>' +
        '<div id="cs-knowledge-table"></div>';
      panel.querySelectorAll(".tabs button").forEach(function (btn) {
        btn.addEventListener("click", function () { load(btn.dataset.kind); });
      });
      panel.querySelector("#cs-knowledge-q").addEventListener("input", render);
    }
    if (panel.parentElement !== main) main.insertBefore(panel, main.firstChild);
    return panel;
  }
  function links(row) {
    const out = [];
    if (row.claim_url) out.push('<a href="' + esc(row.claim_url) + '" target="_blank" rel="noopener">CLAIM</a>');
    if (row.profile_url) out.push('<a href="' + esc(row.profile_url) + '" target="_blank" rel="noopener">PROFILE</a>');
    if (row.opencti_url) out.push('<a href="' + esc(row.opencti_url) + '">OPENCTI</a>');
    return out.join("") || "—";
  }
  function render() {
    const panel = document.getElementById("cs-knowledge-panel");
    if (!panel) return;
    const q = panel.querySelector("#cs-knowledge-q").value.trim().toLowerCase();
    const shown = rows.filter(function (row) {
      return !q || JSON.stringify(row).toLowerCase().indexOf(q) !== -1;
    });
    panel.querySelector("#cs-knowledge-count").textContent = shown.length + " shown";
    if (!shown.length) {
      panel.querySelector("#cs-knowledge-table").innerHTML = '<div class="empty">No records yet for this list.</div>';
      return;
    }
    const head = titles[kind].map(function (h) { return "<th>" + h + "</th>"; }).join("");
    const body = shown.map(function (row) {
      return "<tr><td><div class=\"title\">" + esc(row.title) + "</div><div class=\"sub\">" + esc(row.subtitle) +
        "</div><div class=\"summary\">" + esc(row.summary) + "</div></td><td><span class=\"badge\" style=\"color:" +
        color(row.group || "") + "\">" + esc(row.group) + "</span></td><td>" + esc(row.industry) + "</td><td>" +
        esc(row.country) + "</td><td>" + esc(row.discovered) + "</td><td>" + links(row) + "</td></tr>";
    }).join("");
    panel.querySelector("#cs-knowledge-table").innerHTML = "<table><thead><tr>" + head + "</tr></thead><tbody>" + body + "</tbody></table>";
  }
  async function load(next) {
    kind = titles[next] ? next : "leaks";
    const panel = ensurePanel();
    if (!panel) return;
    panel.querySelectorAll(".tabs button").forEach(function (btn) {
      btn.classList.toggle("active", btn.dataset.kind === kind);
    });
    panel.querySelector("#cs-knowledge-note").textContent = notes[kind];
    if (loading) {
      queued = kind;
      return;
    }
    loading = true;
    panel.dataset.loaded = kind;
    panel.querySelector("#cs-knowledge-count").textContent = "";
    panel.querySelector("#cs-knowledge-table").innerHTML = '<div class="empty">Loading…</div>';
    try {
      rows = await loadRows(kind);
      if (!queued) render();
    } catch (err) {
      if (!queued) {
        panel.querySelector("#cs-knowledge-table").innerHTML =
          '<div class="empty">' + esc(err && err.message ? err.message : "Could not load this list from OpenCTI.") + "</div>";
      }
    } finally {
      loading = false;
      if (queued) {
        const again = queued;
        queued = "";
        load(again);
      }
    }
  }
  function dashboardsControl(nav) {
    const byHref = nav.querySelector('a[href="/dashboard/workspaces/dashboards"]');
    if (byHref) return byHref;
    return Array.prototype.find.call(nav.querySelectorAll("button, a"), function (el) {
      return (el.textContent || "").trim() === "Dashboards";
    }) || null;
  }
  function goKnowledge() {
    if (path() === ROUTE) return;
    history.pushState({}, "", ROUTE);
    sync();
  }
  function setHomeHidden(hidden) {
    const main = mainEl();
    if (!main) return;
    main.classList.toggle("cs-knowledge-open", hidden);
    const home = document.querySelector('nav.app-navbar a[href="/dashboard"]');
    if (!home) return;
    if (hidden) home.removeAttribute("aria-current");
  }
  function ensureLink() {
    const nav = navEl();
    if (!nav) return null;
    const dash = dashboardsControl(nav);
    let link = document.getElementById("cs-knowledge-link");
    if (!link) {
      link = document.createElement("a");
      link.id = "cs-knowledge-link";
      link.href = ROUTE;
      link.title = "Knowledge";
      link.innerHTML = icon + '<span class="cs-knowledge-label">Knowledge</span>';
      link.addEventListener("click", function (ev) {
        ev.preventDefault();
        goKnowledge();
      });
    }
    if (dash && link.previousElementSibling !== dash) dash.insertAdjacentElement("afterend", link);
    else if (!dash && !link.parentElement) nav.appendChild(link);
    if (dash) link.className = dash.className;
    const label = link.querySelector(".cs-knowledge-label");
    if (label) label.hidden = navWidth() < 80;
    if (onKnowledge()) link.setAttribute("aria-current", "page");
    else link.removeAttribute("aria-current");
    return link;
  }
  function sync() {
    if (!navEl()) return;
    ensureLink();
    const panel = document.getElementById("cs-knowledge-panel");
    if (onKnowledge() && mainEl()) {
      const view = ensurePanel();
      if (!view) return;
      setHomeHidden(true);
      view.hidden = false;
      document.title = "Knowledge | OpenCTI";
      if (!view.dataset.loaded && !loading) load(kind);
      else if (view.dataset.loaded && view.parentElement !== mainEl()) ensurePanel();
    } else {
      setHomeHidden(false);
      if (panel) {
        panel.hidden = true;
        if (panel.parentElement) panel.parentElement.removeChild(panel);
      }
    }
  }

  const push = history.pushState;
  const replace = history.replaceState;
  history.pushState = function () {
    const result = push.apply(this, arguments);
    sync();
    return result;
  };
  history.replaceState = function () {
    const result = replace.apply(this, arguments);
    sync();
    return result;
  };
  window.addEventListener("popstate", sync);
  setInterval(sync, 800);
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", sync);
  else sync();
})();
