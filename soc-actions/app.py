"""Cyber Sentinel SOC: threat view + approval-gated response actions.

Flow for every write action:
  request (pending) -> analyst clicks Approve -> execute -> audit row.

SOC_ACTIONS_DRY_RUN=true (default) records what WOULD happen and changes nothing
on FortiGate, Wazuh or OpenCTI.
"""

import hmac
import html
import ipaddress
import json
import os
import secrets
import sqlite3
from datetime import datetime, timezone

import httpx
from fastapi import Depends, FastAPI, Form, HTTPException
from fastapi.responses import HTMLResponse, RedirectResponse
from fastapi.security import HTTPBasic, HTTPBasicCredentials

E = os.environ
DRY_RUN = E.get("SOC_ACTIONS_DRY_RUN", "true").lower() == "true"
ALLOW_PRIVATE = E.get("SOC_ALLOW_PRIVATE_BLOCK", "false").lower() == "true"
AUTH_USER = E.get("SOC_ACTIONS_USER", "soc")
AUTH_PASS = E.get("SOC_ACTIONS_PASSWORD", "")
DB_PATH = E.get("SOC_ACTIONS_DB", "/data/audit.db")

# Elastic (read-only key): FortiGate filebeat-* and OpenCTI TI logs-ti_*
ES_URL = E.get("GRAFANA_ELASTIC_URL", "http://192.168.11.227:9200")
ES_KEY = E.get("GRAFANA_ELASTIC_API_KEY", "")

# Wazuh indexer (read-only user): wazuh-alerts-*
WZ_IDX_URL = E.get("GRAFANA_WAZUH_URL", "https://192.168.100.6:9200")
WZ_IDX_USER = E.get("GRAFANA_WAZUH_USER", "")
WZ_IDX_PASS = E.get("GRAFANA_WAZUH_PASSWORD", "")
WZ_IDX_VERIFY = E.get("WAZUH_OPENSEARCH_VERIFY_TLS", "false").lower() == "true"

# OpenCTI
OCTI_URL = E.get("SOC_OPENCTI_URL", "http://opencti:8080")
OCTI_TOKEN = E.get("OPENCTI_ADMIN_TOKEN", "")

# FortiGate REST API: address object + address group that a DENY policy uses
FORTI_URL = E.get("FORTIGATE_URL", "")
FORTI_TOKEN = E.get("FORTIGATE_API_TOKEN", "")
FORTI_VDOM = E.get("FORTIGATE_VDOM", "root")
FORTI_ADDRGRP = E.get("FORTIGATE_BLOCK_ADDRGRP", "")
FORTI_VERIFY = E.get("FORTIGATE_VERIFY_TLS", "false").lower() == "true"

# Wazuh manager API (port 55000): active response on an agent
MGR_URL = E.get("WAZUH_API_URL", "")
MGR_USER = E.get("WAZUH_API_USER", "")
MGR_PASS = E.get("WAZUH_API_PASSWORD", "")
MGR_VERIFY = E.get("WAZUH_API_VERIFY_TLS", "false").lower() == "true"
MGR_AR_CMD = E.get("WAZUH_AR_COMMAND", "firewall-drop")

ACTIONS = {
    "block_fortigate": "Block IP on FortiGate",
    "wazuh_block": "Block IP on endpoint (Wazuh active response)",
    "opencti_case": "Open OpenCTI incident for this IP",
}

app = FastAPI(title="Cyber Sentinel SOC actions", docs_url=None, redoc_url=None, openapi_url=None)
security = HTTPBasic()


# ---------- auth / helpers ----------

def auth(creds: HTTPBasicCredentials = Depends(security)) -> str:
    # Fail closed: an empty password in env means nobody can log in.
    ok_user = hmac.compare_digest(creds.username, AUTH_USER)
    ok_pass = bool(AUTH_PASS) and hmac.compare_digest(creds.password, AUTH_PASS)
    if not (ok_user and ok_pass):
        raise HTTPException(401, "auth required", headers={"WWW-Authenticate": "Basic"})
    return creds.username


def h(value) -> str:
    return html.escape(str(value if value is not None else ""))


def now() -> str:
    return datetime.now(timezone.utc).isoformat(timespec="seconds")


def valid_ip(ip: str) -> str:
    try:
        return str(ipaddress.ip_address(ip.strip()))
    except ValueError:
        raise HTTPException(400, "invalid IP address")


def is_internal(ip: str) -> bool:
    a = ipaddress.ip_address(ip)
    return a.is_private or a.is_loopback or a.is_link_local or a.is_multicast


def nested(d, *keys):
    for k in keys:
        if not isinstance(d, dict):
            return None
        d = d.get(k)
    return d


def safe(fn, *args):
    try:
        return fn(*args), None
    except Exception as exc:  # show the error on the page instead of crashing
        return None, f"{type(exc).__name__}: {str(exc)[:200]}"


def db() -> sqlite3.Connection:
    os.makedirs(os.path.dirname(DB_PATH) or ".", exist_ok=True)
    c = sqlite3.connect(DB_PATH)
    c.row_factory = sqlite3.Row
    c.execute(
        """CREATE TABLE IF NOT EXISTS actions (
            id TEXT PRIMARY KEY, created TEXT, requested_by TEXT, action TEXT,
            target TEXT, params TEXT, token TEXT, status TEXT, result TEXT, decided TEXT)"""
    )
    return c


# ---------- threat data (read-only) ----------

def es_post(index: str, body: dict) -> dict:
    r = httpx.post(
        f"{ES_URL}/{index}/_search",
        json=body,
        headers={"Authorization": f"ApiKey {ES_KEY}"},
        timeout=20,
    )
    r.raise_for_status()
    return r.json()


def fortigate_summary(ip: str) -> dict:
    body = {
        "size": 0,
        "query": {
            "bool": {
                "filter": [{"range": {"@timestamp": {"gte": "now-24h"}}}],
                "should": [{"term": {"source.ip": ip}}, {"term": {"destination.ip": ip}}],
                "minimum_should_match": 1,
            }
        },
        "aggs": {
            "actions": {"terms": {"field": "event.action", "size": 5}},
            "ports": {"terms": {"field": "destination.port", "size": 5}},
            "last_seen": {"max": {"field": "@timestamp"}},
        },
    }
    d = es_post("filebeat-*", body)
    return {
        "total": d["hits"]["total"]["value"],
        "actions": [(b["key"], b["doc_count"]) for b in d["aggregations"]["actions"]["buckets"]],
        "ports": [(b["key"], b["doc_count"]) for b in d["aggregations"]["ports"]["buckets"]],
        "last_seen": d["aggregations"]["last_seen"].get("value_as_string"),
    }


def ti_info(ip: str) -> list:
    body = {
        "size": 3,
        "query": {"term": {"threat.indicator.ip": ip}},
        "sort": [{"@timestamp": {"order": "desc"}}],
    }
    d = es_post("logs-ti_*", body)
    return [
        {
            "name": nested(hit["_source"], "threat", "indicator", "name"),
            "confidence": nested(hit["_source"], "threat", "indicator", "confidence"),
            "seen": hit["_source"].get("@timestamp"),
        }
        for hit in d["hits"]["hits"]
    ]


def wazuh_summary(ip: str) -> dict:
    body = {
        "size": 5,
        "sort": [{"timestamp": {"order": "desc"}}],
        "_source": ["timestamp", "agent.name", "agent.id", "rule.level", "rule.description"],
        "query": {
            "bool": {
                "filter": [{"range": {"timestamp": {"gte": "now-24h"}}}],
                "should": [{"term": {"data.srcip": ip}}, {"term": {"data.dstip": ip}}],
                "minimum_should_match": 1,
            }
        },
    }
    r = httpx.post(
        f"{WZ_IDX_URL}/wazuh-alerts-*/_search",
        json=body,
        auth=(WZ_IDX_USER, WZ_IDX_PASS),
        verify=WZ_IDX_VERIFY,
        timeout=20,
    )
    r.raise_for_status()
    d = r.json()
    return {
        "total": d["hits"]["total"]["value"],
        "recent": [hit["_source"] for hit in d["hits"]["hits"]],
    }


# ---------- response actions (only run after approval) ----------

def fortigate_block(ip: str) -> str:
    if not (FORTI_URL and FORTI_TOKEN and FORTI_ADDRGRP):
        raise RuntimeError("FortiGate not configured (FORTIGATE_URL / FORTIGATE_API_TOKEN / FORTIGATE_BLOCK_ADDRGRP)")
    name = f"soc-block-{ip}"
    base = f"{FORTI_URL}/api/v2/cmdb/firewall"
    params = {"vdom": FORTI_VDOM}
    with httpx.Client(headers={"Authorization": f"Bearer {FORTI_TOKEN}"}, verify=FORTI_VERIFY, timeout=20) as c:
        if c.get(f"{base}/address/{name}", params=params).status_code != 200:
            r = c.post(
                f"{base}/address",
                params=params,
                json={"name": name, "subnet": f"{ip}/32", "comment": "SOC block (approved in soc-actions)"},
            )
            r.raise_for_status()
        grp = c.get(f"{base}/addrgrp/{FORTI_ADDRGRP}", params=params)
        grp.raise_for_status()
        members = [m["name"] for m in grp.json()["results"][0].get("member", [])]
        if name not in members:
            members.append(name)
            r = c.put(
                f"{base}/addrgrp/{FORTI_ADDRGRP}",
                params=params,
                json={"member": [{"name": m} for m in members]},
            )
            r.raise_for_status()
    return f"FortiGate: {name} is in address group {FORTI_ADDRGRP}"


def wazuh_block(ip: str, agent: str) -> str:
    if not (MGR_URL and MGR_USER and MGR_PASS):
        raise RuntimeError("Wazuh manager API not configured (WAZUH_API_URL / WAZUH_API_USER / WAZUH_API_PASSWORD)")
    if not agent:
        raise RuntimeError("agent id is required for endpoint block")
    with httpx.Client(verify=MGR_VERIFY, timeout=20) as c:
        auth_r = c.post(f"{MGR_URL}/security/user/authenticate", auth=(MGR_USER, MGR_PASS))
        auth_r.raise_for_status()
        token = auth_r.json()["data"]["token"]
        r = c.put(
            f"{MGR_URL}/active-response",
            params={"agents_list": agent},
            json={"command": MGR_AR_CMD, "arguments": [ip], "custom": False, "alert": {"data": {"srcip": ip}}},
            headers={"Authorization": f"Bearer {token}"},
        )
        r.raise_for_status()
    return f"Wazuh active response '{MGR_AR_CMD}' sent to agent {agent} for {ip}"


def octi_case(ip: str, reason: str) -> str:
    if not OCTI_TOKEN:
        raise RuntimeError("OPENCTI_ADMIN_TOKEN not set")
    query = """
    mutation IncidentAdd($input: IncidentAddInput!) {
      incidentAdd(input: $input) { id name }
    }"""
    payload = {
        "query": query,
        "variables": {
            "input": {
                "name": f"SOC response: {ip}",
                "description": f"{reason}\n\nSource: soc-actions (approved). IP: {ip}",
            }
        },
    }
    r = httpx.post(
        f"{OCTI_URL}/graphql",
        json=payload,
        headers={"Authorization": f"Bearer {OCTI_TOKEN}"},
        timeout=20,
    )
    r.raise_for_status()
    data = r.json()
    if data.get("errors"):
        raise RuntimeError(data["errors"][0].get("message", "GraphQL error"))
    return f"OpenCTI incident created: {data['data']['incidentAdd']['id']}"


def run_action(action: str, target: str, params: dict) -> str:
    if DRY_RUN:
        return f"DRY_RUN: no change made. Would run {action} for {target} with {params}"
    if action == "block_fortigate":
        return fortigate_block(target)
    if action == "wazuh_block":
        return wazuh_block(target, str(params.get("agent", "")))
    if action == "opencti_case":
        return octi_case(target, str(params.get("reason", "")))
    raise ValueError(f"unknown action {action}")


# ---------- HTML ----------

CSS = (
    "body{font-family:system-ui,sans-serif;background:#0b1520;color:#d7e3ef;margin:24px}"
    "h1,h2{color:#22d3ee}.card{background:#112232;border:1px solid #1f3b52;border-radius:8px;padding:14px;margin:12px 0}"
    "table{border-collapse:collapse;width:100%}td,th{border-bottom:1px solid #1f3b52;padding:6px;text-align:left;font-size:14px}"
    "button{background:#0e7490;color:#fff;border:0;border-radius:6px;padding:8px 12px;cursor:pointer;margin:4px}"
    "button.danger{background:#9f1239}input{padding:6px;border-radius:6px;border:1px solid #1f3b52;background:#0b1520;color:#d7e3ef}"
    ".warn{color:#fbbf24}.err{color:#f87171}.muted{color:#7d93a8;font-size:13px}"
)


def layout(title: str, body: str) -> HTMLResponse:
    banner = (
        '<p class="warn"><b>DRY RUN:</b> actions are recorded but not executed.</p>'
        if DRY_RUN
        else ""
    )
    doc = (
        "<!doctype html><html><head><meta charset='utf-8'>"
        f"<title>{h(title)}</title><style>{CSS}</style></head><body>"
        f"<h1>Cyber Sentinel - {h(title)}</h1>{banner}{body}"
        "<p class='muted'><a href='/audit'>Audit log</a></p></body></html>"
    )
    return HTMLResponse(doc)


def section_err(err) -> str:
    return f'<p class="err">unavailable: {h(err)}</p>' if err else ""


def render_threat(ip: str) -> str:
    fg, fg_err = safe(fortigate_summary, ip)
    ti, ti_err = safe(ti_info, ip)
    wz, wz_err = safe(wazuh_summary, ip)

    if fg:
        fg_html = (
            f"<p>Sessions (24h): <b>{fg['total']}</b> &middot; last seen: {h(fg['last_seen'])}</p>"
            f"<p>Actions: {h(fg['actions'])}</p><p>Dest ports: {h(fg['ports'])}</p>"
        )
    else:
        fg_html = section_err(fg_err)

    if ti:
        ti_html = "<ul>" + "".join(
            f"<li>{h(t['name'])} &middot; confidence {h(t['confidence'])} &middot; {h(t['seen'])}</li>" for t in ti
        ) + "</ul>"
    elif ti_err:
        ti_html = section_err(ti_err)
    else:
        ti_html = "<p>No OpenCTI indicator matches this IP in logs-ti_*.</p>"

    if wz:
        rows = "".join(
            f"<tr><td>{h(r.get('timestamp'))}</td><td>{h(nested(r, 'agent', 'name'))}</td>"
            f"<td>{h(nested(r, 'agent', 'id'))}</td><td>{h(nested(r, 'rule', 'level'))}</td>"
            f"<td>{h(nested(r, 'rule', 'description'))}</td></tr>"
            for r in wz["recent"]
        )
        wz_html = (
            f"<p>Wazuh alerts (24h): <b>{wz['total']}</b></p>"
            "<table><tr><th>Time</th><th>Agent</th><th>Agent ID</th><th>Level</th><th>Rule</th></tr>"
            f"{rows}</table>"
        )
    else:
        wz_html = section_err(wz_err)

    buttons = []
    for key, label in ACTIONS.items():
        extra = (
            '<input name="agent" placeholder="Wazuh agent ID (e.g. 001)" required> '
            if key == "wazuh_block"
            else ""
        )
        buttons.append(
            f"<form method='post' action='/request/{key}' class='card'>"
            f"<b>{h(label)}</b><br>"
            f"<input type='hidden' name='ip' value='{h(ip)}'>{extra}"
            "<input name='reason' placeholder='Reason (required)' required> "
            "<button>Request</button><div class='muted'>Creates a pending request. A second approval click is required.</div>"
            "</form>"
        )

    rows = db().execute(
        "SELECT created, requested_by, action, status, result FROM actions WHERE target=? ORDER BY created DESC LIMIT 20",
        (ip,),
    ).fetchall()
    hist = "".join(
        f"<tr><td>{h(r['created'])}</td><td>{h(r['requested_by'])}</td><td>{h(r['action'])}</td>"
        f"<td>{h(r['status'])}</td><td>{h(r['result'])}</td></tr>"
        for r in rows
    )

    return (
        f"<h2>Threat: {h(ip)}</h2>"
        f"<div class='card'><h2>FortiGate traffic</h2>{fg_html}</div>"
        f"<div class='card'><h2>OpenCTI threat intel</h2>{ti_html}</div>"
        f"<div class='card'><h2>Wazuh endpoint activity</h2>{wz_html}</div>"
        f"<h2>Response</h2>{''.join(buttons)}"
        f"<div class='card'><h2>Action history</h2>"
        "<table><tr><th>Created</th><th>By</th><th>Action</th><th>Status</th><th>Result</th></tr>"
        f"{hist}</table></div>"
    )


# ---------- routes ----------

@app.get("/", response_class=HTMLResponse)
def index(user: str = Depends(auth)):
    return layout(
        "Threat lookup",
        "<form method='get' action='/lookup'><input name='ip' placeholder='IPv4 address' required> "
        "<button>Open threat view</button></form>",
    )


@app.get("/lookup")
def lookup(ip: str, user: str = Depends(auth)):
    return RedirectResponse(f"/threat/{valid_ip(ip)}", status_code=303)


@app.get("/threat/{ip}", response_class=HTMLResponse)
def threat(ip: str, user: str = Depends(auth)):
    ip = valid_ip(ip)
    return layout(f"Threat {ip}", render_threat(ip))


@app.post("/request/{action}")
def request_action(
    action: str,
    ip: str = Form(...),
    reason: str = Form(...),
    agent: str = Form(""),
    user: str = Depends(auth),
):
    if action not in ACTIONS:
        raise HTTPException(400, "unknown action")
    ip = valid_ip(ip)
    if is_internal(ip) and not ALLOW_PRIVATE:
        raise HTTPException(400, "refusing to block an internal/private IP (set SOC_ALLOW_PRIVATE_BLOCK=true to override)")
    if action == "wazuh_block" and not agent.strip():
        raise HTTPException(400, "agent id required")

    aid = secrets.token_hex(8)
    token = secrets.token_urlsafe(16)
    params = json.dumps({"agent": agent.strip(), "reason": reason.strip()})
    c = db()
    c.execute(
        "INSERT INTO actions VALUES (?,?,?,?,?,?,?,?,?,?)",
        (aid, now(), user, action, ip, params, token, "pending", "", ""),
    )
    c.commit()
    return RedirectResponse(f"/pending/{aid}", status_code=303)


@app.get("/pending/{aid}", response_class=HTMLResponse)
def pending(aid: str, user: str = Depends(auth)):
    row = db().execute("SELECT * FROM actions WHERE id=?", (aid,)).fetchone()
    if not row:
        raise HTTPException(404, "not found")
    body = (
        f"<div class='card'><h2>Pending: {h(ACTIONS.get(row['action'], row['action']))}</h2>"
        f"<p>Target: <b>{h(row['target'])}</b></p>"
        f"<p>Requested by: {h(row['requested_by'])} at {h(row['created'])}</p>"
        f"<p>Params: {h(row['params'])}</p><p>Status: <b>{h(row['status'])}</b></p>"
    )
    if row["status"] == "pending":
        body += (
            f"<form method='post' action='/approve/{aid}' style='display:inline'>"
            f"<input type='hidden' name='token' value='{h(row['token'])}'>"
            "<button>Approve and execute</button></form>"
            f"<form method='post' action='/reject/{aid}' style='display:inline'>"
            f"<input type='hidden' name='token' value='{h(row['token'])}'>"
            "<button class='danger'>Reject</button></form>"
        )
    body += f"<p><a href='/threat/{h(row['target'])}'>Back to threat view</a></p></div>"
    return layout("Approval", body)


def _decide(aid: str, token: str, approve: bool, approver: str):
    c = db()
    row = c.execute("SELECT * FROM actions WHERE id=?", (aid,)).fetchone()
    if not row:
        raise HTTPException(404, "not found")
    if not hmac.compare_digest(row["token"], token):
        raise HTTPException(403, "bad token")
    if row["status"] != "pending":
        return RedirectResponse(f"/pending/{aid}", status_code=303)

    if not approve:
        c.execute(
            "UPDATE actions SET status='rejected', result=?, decided=? WHERE id=? AND status='pending'",
            (f"rejected by {approver}", now(), aid),
        )
        c.commit()
        return RedirectResponse(f"/threat/{row['target']}", status_code=303)

    # Atomic claim so a double click cannot execute twice.
    cur = c.execute(
        "UPDATE actions SET status='executing', decided=? WHERE id=? AND status='pending'",
        (now(), aid),
    )
    c.commit()
    if cur.rowcount != 1:
        return RedirectResponse(f"/pending/{aid}", status_code=303)

    try:
        result = run_action(row["action"], row["target"], json.loads(row["params"]))
        status = "done"
    except Exception as exc:
        result = f"{type(exc).__name__}: {str(exc)[:300]}"
        status = "failed"
    c.execute(
        "UPDATE actions SET status=?, result=? WHERE id=?",
        (status, f"approved by {approver}: {result}", aid),
    )
    c.commit()
    return RedirectResponse(f"/pending/{aid}", status_code=303)


@app.post("/approve/{aid}")
def approve(aid: str, token: str = Form(...), user: str = Depends(auth)):
    return _decide(aid, token, True, user)


@app.post("/reject/{aid}")
def reject(aid: str, token: str = Form(...), user: str = Depends(auth)):
    return _decide(aid, token, False, user)


@app.get("/audit", response_class=HTMLResponse)
def audit(user: str = Depends(auth)):
    rows = db().execute("SELECT * FROM actions ORDER BY created DESC LIMIT 200").fetchall()
    body = "<table><tr><th>Created</th><th>Requested by</th><th>Action</th><th>Target</th><th>Status</th><th>Result</th></tr>"
    body += "".join(
        f"<tr><td>{h(r['created'])}</td><td>{h(r['requested_by'])}</td><td>{h(r['action'])}</td>"
        f"<td>{h(r['target'])}</td><td>{h(r['status'])}</td><td>{h(r['result'])}</td></tr>"
        for r in rows
    )
    body += "</table>"
    return layout("Audit log", body)
