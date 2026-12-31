(function () {
  if (window.__csKnowledgeEmbed) return;
  window.__csKnowledgeEmbed = true;

  const ROOT = "/dashboard/knowledge";
  const PAGE_SIZE = 25;
  const LISTS = [
    { kind: "sanctions", path: ROOT + "/sanctions", title: "Sanctions" },
    { kind: "breaches", path: ROOT + "/data-breaches", title: "Data Breaches" },
    { kind: "leaks", path: ROOT + "/leak-site-claims", title: "Leak Site Claims" },
  ];
  const columns = {
    sanctions: ["Listed party", "Source", "Type", "Country", "Listed"],
    breaches: ["Victim", "Source / actor", "Sector", "Country", "Date"],
    leaks: ["Victim", "Group", "Industry", "Country", "Discovered"],
  };
  const notes = {
    sanctions: "Official public sanctions listings. A name match is a lead for review, not a legal decision.",
    breaches: "Public breach events from HIBP and VCDB. Metadata only.",
    leaks: "Unverified ransomware leak-site claims. Not a confirmed breach. Leak-site post links are not shown.",
  };
  const filterFields = {
    sanctions: [
      { key: "source", label: "Source", choices: ["OFAC", "UN", "EU"] },
      { key: "type", label: "Type", choices: ["Organization", "Individual"] },
      { key: "country", label: "Country" },
    ],
    breaches: [
      { key: "source", label: "Source", choices: ["HIBP", "VCDB"] },
      { key: "sector", label: "Sector" },
      { key: "country", label: "Country" },
    ],
    leaks: [
      { key: "group", label: "Group" },
      { key: "industry", label: "Industry" },
      { key: "country", label: "Country" },
    ],
  };
  const sourceLabels = { OFAC: "ofac-sdn", UN: "un-sanctions", EU: "eu-sanctions" };
  const parentClass =
    "bg-transparent p-0 m-0 box-border no-underline cursor-pointer group relative flex w-full shrink-0 items-center gap-2 h-9 pl-4 pr-2 min-w-0 overflow-hidden [&>*]:min-w-0 [&>*]:truncate transition-colors font-content-base text-content-base leading-normal tracking-content-base text-default-primary border-2 border-transparent hover:bg-elevation-highlight focus-visible:outline-none focus-visible:border-filigran-brand-primary";
  const childClass =
    "no-underline m-0 box-border cursor-pointer group relative flex w-full shrink-0 items-center gap-2 h-9 pl-6 pr-4 min-w-0 overflow-hidden [&>*]:min-w-0 [&>*]:truncate transition-colors font-content-compact text-content-compact leading-normal tracking-content-compact text-default-secondary border-2 border-transparent hover:bg-elevation-highlight focus-visible:outline-none focus-visible:border-filigran-brand-primary aria-[current=page]:border-l-filigran-brand-primary aria-[current=page]:text-filigran-brand-primary";
  const bookIcon =
    '<span class="inline-flex shrink-0 text-default-primary mr-0.5" aria-hidden="true">' +
    '<svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" class="inline-block shrink-0 align-middle size-4">' +
    '<path d="M4 19.5A2.5 2.5 0 0 1 6.5 17H20"></path><path d="M6.5 2H20v20H6.5A2.5 2.5 0 0 1 4 19.5v-15A2.5 2.5 0 0 1 6.5 2z"></path>' +
    "</svg></span>";
  const chevron =
    '<span class="cs-knowledge-chevron inline-flex shrink-0" aria-hidden="true">' +
    '<svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" class="inline-block shrink-0 align-middle size-4"><path d="m6 9 6 6 6-6"></path></svg></span>';
  const searchIcon =
    '<svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" aria-hidden="true"><circle cx="11" cy="11" r="7"></circle><path d="m20 20-3.5-3.5"></path></svg>';
  const addChevron =
    '<svg xmlns="http://www.w3.org/2000/svg" width="16" height="16" viewBox="0 0 24 24" fill="none" stroke="currentColor" stroke-width="2" stroke-linecap="round" stroke-linejoin="round" aria-hidden="true"><path d="m6 9 6 6 6-6"></path></svg>';
  const clearIcon =
    '<svg viewBox="0 0 24 24" aria-hidden="true"><path d="M19.79 5.61C20.3 4.95 19.83 4 19 4H6.83l7.97 7.97zM2.81 2.81 1.39 4.22 10 13v6c0 .55.45 1 1 1h2c.55 0 1-.45 1-1v-2.17l5.78 5.78 1.41-1.41z"></path></svg>';

  const labelCache = {};
  let kind = "sanctions";
  let page = 0;
  let query = "";
  let filters = {};
  let menuOpen = false;
  let wasKnowledge = false;
  let renderKey = "";
  let loadSeq = 0;
  let searchTimer = 0;
  let rows = [];
  let total = 0;
  let loading = false;
  let error = "";
  let hasNext = false;
  let cursors = [null];
  let loadedKey = "";

  function esc(value) {
    return String(value || "").replace(/[&<>"']/g, function (ch) {
      return { "&": "&amp;", "<": "&lt;", ">": "&gt;", '"': "&quot;", "'": "&#39;" }[ch];
    });
  }
  function path() {
    return location.pathname.replace(/\/$/, "") || "/";
  }
  function listFor(pathname) {
    if (pathname === ROOT) return LISTS[0];
    for (let i = 0; i < LISTS.length; i += 1) {
      if (LISTS[i].path === pathname) return LISTS[i];
    }
    return null;
  }
  function onKnowledge() {
    return !!listFor(path());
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
  function countryOf(desc) {
    const blob = String(desc || "");
    const listed = field(blob, ["Country / nationality", "Country"]);
    if (listed) return listed;
    if (/\*\*Country(?: \/ nationality)?:\*\*\s*Unknown/i.test(blob) || /(?:^|\n)Country(?: \/ nationality)?:\s*Unknown/i.test(blob)) return "Unknown";
    const match = blob.match(/nationality\s+([A-Za-z][A-Za-z .'-]{1,40})/i);
    if (!match) return "Unknown";
    const value = match[1].replace(/[;,.].*$/, "").trim();
    if (!value || value.toLowerCase() === "unknown") return "Unknown";
    return value;
  }
  function formatDate(value) {
    const text = String(value || "").trim();
    if (!text || text === "Unknown") return text || "Unknown";
    const match = text.match(/^(\d{4})-(\d{2})-(\d{2})/);
    if (!match) return text;
    const months = ["Jan", "Feb", "Mar", "Apr", "May", "Jun", "Jul", "Aug", "Sep", "Oct", "Nov", "Dec"];
    const month = months[Number(match[2]) - 1];
    if (!month) return text;
    return month + " " + Number(match[3]) + ", " + match[1];
  }
  function viewKey() {
    return [kind, page, query, JSON.stringify(filters)].join("|");
  }
  async function gql(queryText, variables) {
    const res = await fetch("/graphql", {
      method: "POST",
      credentials: "include",
      headers: { "Content-Type": "application/json" },
      body: JSON.stringify({ query: queryText, variables: variables || {} }),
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
  function andFilters(items) {
    return { mode: "and", filters: items, filterGroups: [] };
  }
  function labelClause(id) {
    return { key: "objectLabel", values: [id], operator: "eq", mode: "or" };
  }
  function searchText() {
    const parts = [];
    if (query.trim()) parts.push(query.trim());
    if (filters.country) parts.push(filters.country);
    if (filters.sector) parts.push(filters.sector);
    if (filters.group) parts.push(filters.group);
    if (filters.industry) parts.push(filters.industry);
    if (kind === "breaches" && filters.source) parts.push(filters.source);
    return parts.join(" ");
  }
  function breachRow(node) {
    const desc = node.description || "";
    const name = node.name || "";
    return {
      title: name.replace(/^(VCDB|HIBP):\s*/, ""),
      subtitle: field(desc, ["Domain", "Organization"]),
      group: field(desc, ["Reported actor"]) || (name.indexOf("HIBP:") === 0 ? "HIBP" : "VCDB"),
      industry: field(desc, ["Sector"]) || "Not stated",
      country: countryOf(desc),
      discovered: formatDate(String(node.first_seen || node.created || "").slice(0, 10)),
      claim_url: "",
      profile_url: "",
      opencti_url: node.id ? "/dashboard/events/incidents/" + node.id : "",
    };
  }
  function leakRow(node) {
    const desc = node.description || "";
    const claimMatch = desc.match(/\((https:\/\/www\.ransomware\.live\/[^)]+)\)/);
    const groupName = field(desc, ["Group"]);
    return {
      title: field(desc, ["Victim"]) || node.name || "",
      subtitle: field(desc, ["Domain"]),
      group: groupName || "Unknown",
      industry: field(desc, ["Industry"]) || "Not stated",
      country: countryOf(desc),
      discovered: formatDate(field(desc, ["Discovered"]) || String(node.first_seen || "").slice(0, 19).replace("T", " ")),
      claim_url: claimMatch ? claimMatch[1] : "",
      profile_url: groupName ? "https://www.ransomware.live/group/" + encodeURIComponent(groupName) : "",
      opencti_url: node.id ? "/dashboard/events/incidents/" + node.id : "",
    };
  }
  function sanctionRow(node) {
    const desc = node.description || "";
    const aliases = (node.x_opencti_aliases || []).filter(function (alias) {
      return alias && String(alias).toLowerCase() !== "none published";
    }).slice(0, 4).join(", ");
    const labels = {};
    (node.objectLabel || []).forEach(function (item) { labels[String(item.value || "")] = true; });
    const sources = [];
    if (labels["ofac-sdn"]) sources.push("OFAC");
    if (labels["un-sanctions"]) sources.push("UN");
    if (labels["eu-sanctions"]) sources.push("EU");
    const source = sources.join(", ") || "Sanctions";
    const typeName = node.entity_type || field(desc, ["Type"]) || "";
    const typePath = typeName === "Individual" ? "individuals" : "organizations";
    return {
      title: node.name || "",
      subtitle: aliases || typeName,
      group: source,
      industry: field(desc, ["Type"]) || typeName,
      country: countryOf(desc),
      discovered: formatDate(field(desc, ["Listed on"]) || "Unknown"),
      claim_url: "",
      profile_url: "",
      opencti_url: node.id ? "/dashboard/entities/" + typePath + "/" + node.id : "",
    };
  }
  function resetList() {
    page = 0;
    cursors = [null];
    rows = [];
    total = 0;
    hasNext = false;
    error = "";
    loadedKey = "";
  }
  async function loadPage() {
    const key = viewKey();
    if (key === loadedKey && (loading || !error)) return;
    const seq = ++loadSeq;
    loading = true;
    error = "";
    loadedKey = key;
    render();
    try {
      const search = searchText();
      const cursor = cursors[page] || null;
      let conn = {};
      if (kind === "sanctions") {
        const id = await labelId("sanctions");
        if (!id) throw new Error("Sanctions label was not found in OpenCTI.");
        const clauses = [labelClause(id)];
        if (filters.source && sourceLabels[filters.source]) {
          const sourceId = await labelId(sourceLabels[filters.source]);
          if (!sourceId) throw new Error("That sanctions source label was not found in OpenCTI.");
          clauses.push(labelClause(sourceId));
        }
        const variables = { f: andFilters(clauses), search: search || null, cursor: cursor, types: filters.type ? [filters.type] : null };
        const data = await gql(
          "query($f: FilterGroup, $search: String, $cursor: ID, $types: [String]){ identities(filters:$f, search:$search, first:25, after:$cursor, types:$types, orderBy: created_at, orderMode: desc){ pageInfo { hasNextPage endCursor globalCount } edges { node { id name entity_type description created x_opencti_aliases objectLabel { value } } } } }",
          variables
        );
        conn = data.identities || {};
        rows = ((conn.edges) || []).map(function (edge) { return sanctionRow(edge.node); });
      } else {
        const label = kind === "breaches" ? "data-breach" : "leak-site-claim";
        const id = await labelId(label);
        if (!id) throw new Error("This list label was not found in OpenCTI.");
        const data = await gql(
          "query($f: FilterGroup, $search: String, $cursor: ID){ incidents(filters:$f, search:$search, first:25, after:$cursor, orderBy: first_seen, orderMode: desc){ pageInfo { hasNextPage endCursor globalCount } edges { node { id name description first_seen created } } } }",
          { f: andFilters([labelClause(id), { key: "entity_type", values: ["Incident"], operator: "eq", mode: "or" }]), search: search || null, cursor: cursor }
        );
        conn = data.incidents || {};
        const mapRow = kind === "breaches" ? breachRow : leakRow;
        rows = ((conn.edges) || []).map(function (edge) { return mapRow(edge.node); });
      }
      if (seq !== loadSeq) return;
      const info = conn.pageInfo || {};
      total = typeof info.globalCount === "number" ? info.globalCount : rows.length;
      hasNext = !!info.hasNextPage;
      if (hasNext && info.endCursor) cursors[page + 1] = info.endCursor;
    } catch (err) {
      if (seq !== loadSeq) return;
      rows = [];
      total = 0;
      hasNext = false;
      error = err && err.message ? err.message : "Could not load this list from OpenCTI.";
    }
    if (seq !== loadSeq) return;
    loading = false;
    render();
  }
  function compactCount(n) {
    if (n < 1000) return String(n);
    const scaled = n / 1000;
    const text = scaled >= 100 ? scaled.toFixed(0) : scaled >= 10 ? scaled.toFixed(1) : scaled.toFixed(2);
    return text.replace(/\.0+$/, "").replace(/(\.\d)0$/, "$1") + "K";
  }
  function activeFilters() {
    return (filterFields[kind] || []).filter(function (fieldDef) { return !!filters[fieldDef.key]; });
  }
  function ensurePanel() {
    const main = mainEl();
    if (!main) return null;
    let panel = document.getElementById("cs-knowledge-panel");
    if (!panel) {
      panel = document.createElement("section");
      panel.id = "cs-knowledge-panel";
      panel.innerHTML =
        '<nav aria-label="Breadcrumb" class="cs-knowledge-crumb"><span>Knowledge</span><span>/</span><strong id="cs-knowledge-crumb"></strong><em class="cs-knowledge-note" id="cs-knowledge-note"></em></nav>' +
        '<div class="cs-knowledge-toolbar">' +
        '<label class="cs-knowledge-search">' + searchIcon + '<input id="cs-knowledge-q" placeholder="Search these results..." autocomplete="off"></label>' +
        '<div class="cs-knowledge-filter">' +
        '<label class="cs-knowledge-addbox"><input id="cs-knowledge-add" placeholder="Add filter" autocomplete="off" role="combobox" aria-haspopup="listbox" aria-expanded="false" aria-label="Add filter">' + addChevron + "</label>" +
        '<div id="cs-knowledge-menu" hidden role="listbox" aria-label="Add filter"></div>' +
        "</div>" +
        '<button type="button" id="cs-knowledge-clear" aria-label="Clear filters" title="Clear filters">' + clearIcon + "</button>" +
        "</div>" +
        '<div class="cs-knowledge-bar">' +
        '<div id="cs-knowledge-chips" class="cs-knowledge-chips"></div>' +
        '<div class="cs-knowledge-pager"><button type="button" id="cs-knowledge-prev" aria-label="Previous page">&lsaquo;</button><span id="cs-knowledge-range"></span><button type="button" id="cs-knowledge-next" aria-label="Next page">&rsaquo;</button></div>' +
        "</div>" +
        '<div id="cs-knowledge-table"></div>';
      panel.querySelector("#cs-knowledge-q").addEventListener("input", function (ev) {
        query = ev.target.value;
        window.clearTimeout(searchTimer);
        searchTimer = window.setTimeout(function () {
          resetList();
          loadPage();
        }, 300);
      });
      const addInput = panel.querySelector("#cs-knowledge-add");
      function openFilterMenu() {
        const menu = panel.querySelector("#cs-knowledge-menu");
        menu.hidden = false;
        addInput.setAttribute("aria-expanded", "true");
        fillFilterMenu(panel);
      }
      panel.querySelector(".cs-knowledge-addbox").addEventListener("click", function (ev) {
        ev.stopPropagation();
        openFilterMenu();
        addInput.focus();
      });
      addInput.addEventListener("focus", openFilterMenu);
      addInput.addEventListener("input", openFilterMenu);
      addInput.addEventListener("keydown", function (ev) {
        if (ev.key === "Escape") closeFilterMenu(panel);
      });
      panel.querySelector("#cs-knowledge-clear").addEventListener("click", function () {
        query = "";
        filters = {};
        panel.querySelector("#cs-knowledge-q").value = "";
        addInput.value = "";
        closeFilterMenu(panel);
        resetList();
        loadPage();
      });
      panel.querySelector("#cs-knowledge-prev").addEventListener("click", function () {
        if (page > 0 && !loading) {
          page -= 1;
          loadPage();
        }
      });
      panel.querySelector("#cs-knowledge-next").addEventListener("click", function () {
        if (hasNext && !loading) {
          page += 1;
          loadPage();
        }
      });
      panel.querySelector("#cs-knowledge-table").addEventListener("click", function (ev) {
        const link = ev.target.closest("a");
        if (link) return;
        const row = ev.target.closest("tr[data-href]");
        if (row && row.dataset.href) location.href = row.dataset.href;
      });
      panel.querySelector("#cs-knowledge-chips").addEventListener("click", function (ev) {
        const button = ev.target.closest("button[data-key]");
        if (!button) return;
        delete filters[button.dataset.key];
        resetList();
        loadPage();
      });
      document.addEventListener("click", function (ev) {
        const current = document.getElementById("cs-knowledge-panel");
        if (!current || current.hidden) return;
        if (!ev.target.closest(".cs-knowledge-filter")) closeFilterMenu(current);
      });
    }
    if (panel.parentElement !== main) main.insertBefore(panel, main.firstChild);
    return panel;
  }
  function closeFilterMenu(panel) {
    const menu = panel.querySelector("#cs-knowledge-menu");
    const add = panel.querySelector("#cs-knowledge-add");
    if (menu) menu.hidden = true;
    if (add) {
      add.setAttribute("aria-expanded", "false");
      add.value = "";
    }
  }
  function applyFilter(panel, key, value) {
    value = String(value || "").trim();
    if (value) filters[key] = value;
    else delete filters[key];
    closeFilterMenu(panel);
    resetList();
    loadPage();
  }
  function fillFilterMenu(panel, fieldKey) {
    const menu = panel.querySelector("#cs-knowledge-menu");
    const add = panel.querySelector("#cs-knowledge-add");
    const fields = filterFields[kind] || [];
    const needle = String((add && add.value) || "").trim().toLowerCase();
    if (!fieldKey) {
      const shown = fields.filter(function (fieldDef) {
        return !needle || fieldDef.label.toLowerCase().indexOf(needle) !== -1;
      });
      menu.innerHTML = shown.map(function (fieldDef) {
        return '<button type="button" role="option" data-field="' + esc(fieldDef.key) + '">' + esc(fieldDef.label) + "</button>";
      }).join("") || '<div class="cs-knowledge-menu-empty">No filters</div>';
      Array.prototype.forEach.call(menu.querySelectorAll("button[data-field]"), function (button) {
        button.addEventListener("click", function (ev) {
          ev.stopPropagation();
          if (add) add.value = "";
          fillFilterMenu(panel, button.getAttribute("data-field"));
        });
      });
      return;
    }
    const fieldDef = fields.filter(function (item) { return item.key === fieldKey; })[0];
    if (!fieldDef) return;
    const back = '<button type="button" class="cs-knowledge-menu-back" data-back="1">' + esc(fieldDef.label) + "</button>";
    if (fieldDef.choices) {
      menu.innerHTML = back + fieldDef.choices.map(function (choice) {
        return '<button type="button" role="option" data-value="' + esc(choice) + '">' + esc(choice) + "</button>";
      }).join("");
    } else {
      menu.innerHTML = back + '<input id="cs-knowledge-value" placeholder="' + esc(fieldDef.label) + '" autocomplete="off">';
    }
    menu.querySelector("[data-back]").addEventListener("click", function (ev) {
      ev.stopPropagation();
      fillFilterMenu(panel);
    });
    if (fieldDef.choices) {
      Array.prototype.forEach.call(menu.querySelectorAll("button[data-value]"), function (button) {
        button.addEventListener("click", function (ev) {
          ev.stopPropagation();
          applyFilter(panel, fieldDef.key, button.getAttribute("data-value"));
        });
      });
      return;
    }
    const input = menu.querySelector("#cs-knowledge-value");
    input.value = filters[fieldDef.key] || "";
    input.addEventListener("keydown", function (ev) {
      if (ev.key !== "Enter") return;
      ev.preventDefault();
      applyFilter(panel, fieldDef.key, input.value);
    });
    window.setTimeout(function () { input.focus(); }, 0);
  }
  function links(row) {
    const out = [];
    if (row.claim_url) out.push('<a href="' + esc(row.claim_url) + '" target="_blank" rel="noopener">Claim</a>');
    if (row.profile_url) out.push('<a href="' + esc(row.profile_url) + '" target="_blank" rel="noopener">Profile</a>');
    return out.join("");
  }
  function render() {
    const panel = document.getElementById("cs-knowledge-panel");
    const list = listFor(path()) || LISTS[0];
    if (!panel || !list) return;
    const nextKey = [viewKey(), rows.length, total, loading, error, hasNext, JSON.stringify(filters)].join("|");
    if (nextKey === renderKey && panel.querySelector("#cs-knowledge-table table, #cs-knowledge-table .cs-knowledge-empty")) return;
    renderKey = nextKey;
    panel.querySelector("#cs-knowledge-crumb").textContent = list.title;
    panel.querySelector("#cs-knowledge-note").textContent = notes[kind];
    const chips = activeFilters().map(function (fieldDef) {
      return '<button type="button" data-key="' + esc(fieldDef.key) + '">' + esc(fieldDef.label) + " = " + esc(filters[fieldDef.key]) + " &times;</button>";
    }).join("");
    panel.querySelector("#cs-knowledge-chips").innerHTML = chips;
    const start = total && rows.length ? page * PAGE_SIZE + 1 : 0;
    const end = rows.length ? page * PAGE_SIZE + rows.length : 0;
    const range = panel.querySelector("#cs-knowledge-range");
    if (error) range.textContent = error;
    else if (loading && !rows.length) range.textContent = "Loading...";
    else range.textContent = start + " - " + end + " / " + compactCount(total);
    panel.querySelector("#cs-knowledge-prev").disabled = page <= 0 || loading;
    panel.querySelector("#cs-knowledge-next").disabled = !hasNext || loading;
    const table = panel.querySelector("#cs-knowledge-table");
    if (error) {
      table.innerHTML = '<div class="cs-knowledge-empty">' + esc(error) + "</div>";
      return;
    }
    if (!rows.length) {
      table.innerHTML = '<div class="cs-knowledge-empty">' + (loading ? "Loading..." : "No results found.") + "</div>";
      return;
    }
    const head = columns[kind].map(function (name) { return "<th>" + name + "</th>"; }).join("") + "<th></th>";
    const body = rows.map(function (row) {
      const hint = row.subtitle && row.subtitle !== row.title ? row.title + " — " + row.subtitle : row.title;
      return '<tr data-href="' + esc(row.opencti_url) + '" title="' + esc(hint) + '"><td title="' + esc(hint) + '"><span class="cs-knowledge-name">' + esc(row.title) +
        "</span></td><td title=\"" + esc(row.group) + "\">" + esc(row.group) +
        '</td><td title="' + esc(row.industry) + '">' + esc(row.industry) + '</td><td title="' + esc(row.country) + '">' + esc(row.country) +
        '</td><td title="' + esc(row.discovered) + '">' + esc(row.discovered) +
        '</td><td class="cs-knowledge-links">' + links(row) + '<span class="cs-knowledge-open">&rsaquo;</span></td></tr>';
    }).join("");
    table.innerHTML = "<table><thead><tr>" + head + "</tr></thead><tbody>" + body + "</tbody></table>";
    if (table.dataset.view !== viewKey()) {
      table.dataset.view = viewKey();
      table.scrollTop = 0;
    }
  }
  function dashboardsControl(nav) {
    const byHref = nav.querySelector('a[href="/dashboard/workspaces/dashboards"]');
    const found = byHref || Array.prototype.find.call(nav.querySelectorAll("button, a"), function (el) {
      return (el.textContent || "").trim() === "Dashboards";
    });
    return found || null;
  }
  function go(nextPath) {
    if (path() === nextPath) return;
    history.pushState({}, "", nextPath);
    sync();
  }
  function setHomeHidden(hidden) {
    const main = mainEl();
    if (!main) return;
    main.classList.toggle("cs-knowledge-open", hidden);
    document.documentElement.classList.toggle("cs-knowledge-route", hidden);
    const home = document.querySelector('nav.app-navbar a[href="/dashboard"]');
    if (home && hidden) home.removeAttribute("aria-current");
  }
  function ensureNav() {
    const nav = navEl();
    if (!nav) return null;
    const collapsed = navWidth() < 80;
    let groupEl = document.getElementById("cs-knowledge-nav");
    if (!groupEl) {
      groupEl = document.createElement("div");
      groupEl.id = "cs-knowledge-nav";
      groupEl.innerHTML =
        '<button type="button" id="cs-knowledge-link" class="' + parentClass + '">' +
        bookIcon + '<span class="cs-knowledge-label flex-1 truncate text-left">Knowledge</span>' + chevron +
        "</button><div id=\"cs-knowledge-sub\"></div>";
      LISTS.forEach(function (list) {
        const link = document.createElement("a");
        link.href = list.path;
        link.className = childClass;
        link.dataset.kind = list.kind;
        link.innerHTML = '<span class="flex-1 truncate text-left">' + list.title + "</span>";
        link.addEventListener("click", function (ev) {
          ev.preventDefault();
          menuOpen = true;
          go(list.path);
        });
        groupEl.querySelector("#cs-knowledge-sub").appendChild(link);
      });
      groupEl.querySelector("#cs-knowledge-link").addEventListener("click", function (ev) {
        ev.preventDefault();
        if (onKnowledge()) menuOpen = !menuOpen;
        else {
          menuOpen = true;
          go(LISTS[0].path);
        }
        sync();
      });
    }
    const found = dashboardsControl(nav);
    // In the collapsed menu the link sits directly in the list that holds every item.
    const parent = found && found.parentElement;
    const anchor = parent && parent !== nav && !parent.querySelector('a[href="/dashboard"]') ? parent : found;
    if (anchor && groupEl.previousElementSibling !== anchor) anchor.insertAdjacentElement("afterend", groupEl);
    else if (!anchor && !groupEl.parentElement) nav.appendChild(groupEl);
    const open = menuOpen;
    const button = groupEl.querySelector("#cs-knowledge-link");
    const sub = groupEl.querySelector("#cs-knowledge-sub");
    button.setAttribute("aria-expanded", open && !collapsed ? "true" : "false");
    button.classList.toggle("cs-knowledge-current", onKnowledge());
    groupEl.querySelector(".cs-knowledge-label").hidden = collapsed;
    groupEl.querySelector(".cs-knowledge-chevron").hidden = collapsed;
    sub.hidden = collapsed || !open;
    Array.prototype.forEach.call(sub.querySelectorAll("a"), function (link) {
      if (onKnowledge() && link.dataset.kind === kind) link.setAttribute("aria-current", "page");
      else link.removeAttribute("aria-current");
    });
    return groupEl;
  }
  let syncing = false;
  function sync() {
    if (syncing || !navEl()) return;
    syncing = true;
    try {
      syncNow();
    } finally {
      syncing = false;
    }
  }
  function syncNow() {
    if (!navEl()) return;
    const current = path();
    if (current === ROOT) {
      history.replaceState({}, "", LISTS[0].path);
    }
    const list = listFor(path());
    if (list && list.kind !== kind) {
      kind = list.kind;
      query = "";
      filters = {};
      resetList();
      const panelNow = document.getElementById("cs-knowledge-panel");
      if (panelNow) {
        panelNow.querySelector("#cs-knowledge-q").value = "";
        const addNow = panelNow.querySelector("#cs-knowledge-add");
        if (addNow) addNow.value = "";
        closeFilterMenu(panelNow);
      }
    }
    if (list && !wasKnowledge) menuOpen = true;
    if (!list) menuOpen = false;
    wasKnowledge = !!list;
    ensureNav();
    const panel = document.getElementById("cs-knowledge-panel");
    if (list && mainEl()) {
      const view = ensurePanel();
      if (!view) return;
      setHomeHidden(true);
      view.hidden = false;
      document.title = list.title + " | Knowledge | OpenCTI";
      render();
      loadPage();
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
  let watchTimer = 0;
  const watch = new MutationObserver(function () {
    if (watchTimer) return;
    watchTimer = window.setTimeout(function () {
      watchTimer = 0;
      sync();
    }, 40);
  });
  watch.observe(document.documentElement, { childList: true, subtree: true });
  setInterval(sync, 800);
  if (document.readyState === "loading") document.addEventListener("DOMContentLoaded", sync);
  else sync();
})();
