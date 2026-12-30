(function () {
  const ROUTE = "/dashboard/knowledge";
  const API = location.protocol + "//" + location.hostname + ":9094";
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
  function onRoute() {
    return location.pathname.replace(/\/$/, "") === ROUTE;
  }
  function navEl() {
    return document.querySelector("nav.app-navbar");
  }
  function navWidth() {
    const nav = navEl();
    return nav ? Math.round(nav.getBoundingClientRect().width) : 48;
  }
  function headerHeight() {
    const header = document.querySelector("header");
    return header ? Math.round(header.getBoundingClientRect().height) : 68;
  }
  function ensurePanel() {
    let panel = document.getElementById("cs-knowledge-panel");
    if (panel) return panel;
    panel = document.createElement("div");
    panel.id = "cs-knowledge-panel";
    panel.innerHTML =
      '<div class="cs-knowledge-head"><h1>Knowledge</h1><div class="note" id="cs-knowledge-note"></div></div>' +
      '<div class="tabs">' +
      '<button type="button" data-kind="sanctions">Sanctions</button>' +
      '<button type="button" data-kind="breaches">Data Breaches</button>' +
      '<button type="button" data-kind="leaks">Leak Site Claims</button>' +
      "</div>" +
      '<div class="toolbar"><input id="cs-knowledge-q" placeholder="Search title, group, country, industry"><div class="count" id="cs-knowledge-count"></div></div>' +
      '<div id="cs-knowledge-table"></div>';
    document.body.appendChild(panel);
    panel.querySelectorAll(".tabs button").forEach(function (btn) {
      btn.addEventListener("click", function () { load(btn.dataset.kind); });
    });
    panel.querySelector("#cs-knowledge-q").addEventListener("input", render);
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
    panel.dataset.loaded = kind;
    panel.querySelectorAll(".tabs button").forEach(function (btn) {
      btn.classList.toggle("active", btn.dataset.kind === kind);
    });
    panel.querySelector("#cs-knowledge-note").textContent = notes[kind];
    panel.querySelector("#cs-knowledge-table").innerHTML = '<div class="empty">Loading…</div>';
    try {
      const res = await fetch(API + "/api/rows?kind=" + encodeURIComponent(kind));
      const data = await res.json();
      rows = data.rows || [];
      if (data.error) {
        panel.querySelector("#cs-knowledge-table").innerHTML = '<div class="empty">' + esc(data.error) + "</div>";
        return;
      }
      if (kind === "leaks" && data.source === "ransomware.live") {
        panel.querySelector("#cs-knowledge-note").textContent +=
          " Showing the live ransomware.live catalog until OpenCTI import finishes.";
      }
      render();
    } catch (err) {
      panel.querySelector("#cs-knowledge-table").innerHTML =
        '<div class="empty">Knowledge board is not reachable on port 9094.</div>';
    }
  }
  function dashboardsControl(nav) {
    const byHref = nav.querySelector('a[href="/dashboard/workspaces/dashboards"]');
    if (byHref) return byHref;
    return Array.prototype.find.call(nav.querySelectorAll("button, a"), function (el) {
      return (el.textContent || "").trim() === "Dashboards";
    }) || null;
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
        history.pushState({}, "", ROUTE);
        sync();
      });
    }
    if (dash && link.previousElementSibling !== dash) dash.insertAdjacentElement("afterend", link);
    else if (!dash && !link.parentElement) nav.appendChild(link);
    if (dash) link.className = dash.className;
    const label = link.querySelector(".cs-knowledge-label");
    if (label) label.hidden = navWidth() < 80;
    if (onRoute()) link.setAttribute("aria-current", "page");
    else link.removeAttribute("aria-current");
    return link;
  }
  function sync() {
    if (!navEl()) return;
    ensureLink();
    const panel = document.getElementById("cs-knowledge-panel");
    if (onRoute()) {
      const view = ensurePanel();
      view.style.left = navWidth() + "px";
      view.style.top = headerHeight() + "px";
      view.hidden = false;
      document.title = "Knowledge | OpenCTI";
      if (view.dataset.loaded !== kind) {
        view.dataset.loaded = kind;
        load(kind);
      }
    } else if (panel) {
      panel.hidden = true;
      panel.dataset.loaded = "";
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
