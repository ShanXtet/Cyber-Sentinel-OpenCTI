#!/usr/bin/env python3
"""Knowledge board: Sanctions, Data Breaches, and Leak Site Claims."""

from __future__ import annotations

import json
import os
import re
import time
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any
from urllib.parse import parse_qs, urlparse

import requests

ROOT = Path(__file__).resolve().parent
INDEX = ROOT / "index.html"
PORT = int(os.getenv("KNOWLEDGE_BOARD_PORT", "9094"))
OPENCTI_URL = os.getenv("OPENCTI_URL", "http://opencti:8080").rstrip("/")
OPENCTI_TOKEN = os.getenv("OPENCTI_TOKEN", "")
OPENCTI_PUBLIC = os.getenv("OPENCTI_PUBLIC_URL", "").rstrip("/")
VERIFY = os.getenv("OPENCTI_SSL_VERIFY", "false").lower() in {"1", "true", "yes"}
VICTIMS_URL = os.getenv("RANSOMWARELIVE_VICTIMS_URL", "https://api.ransomware.live/v2/recentvictims")
CACHE_SEC = int(os.getenv("KNOWLEDGE_BOARD_CACHE_SEC", "60"))

_cache: dict[str, tuple[float, Any]] = {}


def cached(key: str, loader):
    now = time.time()
    hit = _cache.get(key)
    if hit and now - hit[0] < CACHE_SEC:
        return hit[1]
    value = loader()
    _cache[key] = (now, value)
    return value


def gql(query: str, variables: dict | None = None) -> dict:
    if not OPENCTI_TOKEN:
        raise RuntimeError("OPENCTI_TOKEN is not set")
    resp = requests.post(
        f"{OPENCTI_URL}/graphql",
        json={"query": query, "variables": variables or {}},
        headers={"Authorization": f"Bearer {OPENCTI_TOKEN}", "Content-Type": "application/json"},
        verify=VERIFY,
        timeout=60,
    )
    resp.raise_for_status()
    body = resp.json()
    if body.get("errors"):
        raise RuntimeError(str(body["errors"])[:500])
    return body.get("data") or {}


def label_id(value: str) -> str | None:
    data = gql(
        """
        query($f: FilterGroup) {
          labels(filters: $f, first: 1) { edges { node { id } } }
        }
        """,
        {"f": {
            "mode": "and",
            "filters": [{"key": "value", "values": [value], "operator": "eq", "mode": "or"}],
            "filterGroups": [],
        }},
    )
    edges = ((data.get("labels") or {}).get("edges") or [])
    return edges[0]["node"]["id"] if edges else None


def label_filter(label: str, entity_type: str) -> dict | None:
    lid = label_id(label)
    if not lid:
        return None
    return {
        "mode": "and",
        "filters": [
            {"key": "entity_type", "values": [entity_type], "operator": "eq", "mode": "or"},
            {"key": "objectLabel", "values": [lid], "operator": "eq", "mode": "or"},
        ],
        "filterGroups": [],
    }


def field(text: str, *names: str) -> str:
    for name in names:
        match = re.search(rf"\*\*{re.escape(name)}:\*\*\s*(.+)", text or "")
        if not match:
            match = re.search(rf"(?:^|\n){re.escape(name)}:\s*(.+)", text or "")
        if match:
            value = match.group(1).strip()
            if value and value.lower() not in {"unknown", "not stated", "n/a", "none"}:
                return value
    return ""


def summary_of(text: str) -> str:
    blob = text or ""
    match = re.search(r"## What happened\n(.+?)(?:\n## |\Z)", blob, re.S)
    if match:
        return re.sub(r"\s+", " ", match.group(1)).strip()
    match = re.search(r"## Claim summary\n(.+?)(?:\n## |\Z)", blob, re.S)
    if match:
        return re.sub(r"\s+", " ", match.group(1)).strip()
    return re.sub(r"\s+", " ", blob).strip()


def opencti_link(entity_id: str | None, kind: str) -> str:
    if not entity_id or not OPENCTI_PUBLIC:
        return ""
    path = {
        "incident": f"/dashboard/events/incidents/{entity_id}",
        "identity": f"/dashboard/entities/organizations/{entity_id}",
    }.get(kind, "")
    return f"{OPENCTI_PUBLIC}{path}" if path else ""


def fetch_incidents(label: str, limit: int = 200) -> list[dict]:
    filters = label_filter(label, "Incident")
    if not filters:
        return []
    data = gql(
        """
        query($f: FilterGroup, $n: Int) {
          incidents(filters: $f, first: $n, orderBy: first_seen, orderMode: desc) {
            edges { node { id name description first_seen created } }
          }
        }
        """,
        {"f": filters, "n": limit},
    )
    return [e["node"] for e in ((data.get("incidents") or {}).get("edges") or [])]


def breach_rows() -> list[dict]:
    rows = []
    for node in fetch_incidents("data-breach"):
        desc = node.get("description") or ""
        name = node.get("name") or ""
        title = re.sub(r"^(VCDB|HIBP):\s*", "", name)
        rows.append({
            "title": title,
            "subtitle": field(desc, "Domain") or field(desc, "Organization"),
            "summary": summary_of(desc),
            "group": field(desc, "Reported actor") or ("HIBP" if name.startswith("HIBP:") else "VCDB"),
            "industry": field(desc, "Sector") or "Not stated",
            "country": field(desc, "Country") or "—",
            "discovered": (node.get("first_seen") or node.get("created") or "")[:19].replace("T", " "),
            "claim_url": "",
            "profile_url": "",
            "opencti_url": opencti_link(node.get("id"), "incident"),
        })
    return rows


def leak_rows_from_opencti() -> list[dict]:
    rows = []
    for node in fetch_incidents("leak-site-claim"):
        desc = node.get("description") or ""
        claim = ""
        match = re.search(r"\((https://www\.ransomware\.live/[^)]+)\)", desc)
        if match:
            claim = match.group(1)
        group = field(desc, "Group")
        rows.append({
            "title": field(desc, "Victim") or node.get("name") or "",
            "subtitle": field(desc, "Domain"),
            "summary": summary_of(desc),
            "group": group or "Unknown",
            "industry": field(desc, "Industry") or "Not stated",
            "country": field(desc, "Country") or "—",
            "discovered": field(desc, "Discovered") or (node.get("first_seen") or "")[:19].replace("T", " "),
            "claim_url": claim,
            "profile_url": f"https://www.ransomware.live/group/{group}" if group else "",
            "opencti_url": opencti_link(node.get("id"), "incident"),
        })
    return rows


def leak_rows_live() -> list[dict]:
    resp = requests.get(
        VICTIMS_URL,
        headers={"User-Agent": "Cyber-Sentinel-knowledge-board/1.0", "Accept": "application/json"},
        timeout=60,
    )
    resp.raise_for_status()
    data = resp.json()
    rows = []
    for item in data if isinstance(data, list) else []:
        group = str(item.get("group") or "").strip()
        victim = str(item.get("victim") or "").strip()
        if not victim or not group:
            continue
        claim = str(item.get("url") or "")
        if not claim.startswith("https://www.ransomware.live/"):
            claim = ""
        discovered = str(item.get("discovered") or item.get("attackdate") or "")
        rows.append({
            "title": victim,
            "subtitle": str(item.get("domain") or "").strip(),
            "summary": re.sub(r"\s+", " ", str(item.get("description") or "")).strip(),
            "group": group,
            "industry": str(item.get("activity") or "Not stated"),
            "country": str(item.get("country") or "—") or "—",
            "discovered": discovered[:19].replace("T", " "),
            "claim_url": claim,
            "profile_url": f"https://www.ransomware.live/group/{group}",
            "opencti_url": "",
        })
    rows.sort(key=lambda r: r.get("discovered") or "", reverse=True)
    return rows


def leak_rows() -> dict:
    try:
        stored = leak_rows_from_opencti()
    except Exception:
        stored = []
    if stored:
        return {"source": "opencti", "rows": stored}
    return {"source": "ransomware.live", "rows": leak_rows_live()}


def sanction_rows() -> list[dict]:
    lid = label_id("sanctions")
    if not lid:
        return []
    rows = []
    for identity_type, path_kind in (("Organization", "organizations"), ("Individual", "individuals")):
        data = gql(
            """
            query($f: FilterGroup, $types: [String]) {
              identities(filters: $f, first: 200, types: $types, orderBy: created_at, orderMode: desc) {
                edges { node { id name entity_type description created x_opencti_aliases objectLabel { value } } }
              }
            }
            """,
            {
                "types": [identity_type],
                "f": {
                    "mode": "and",
                    "filters": [{"key": "objectLabel", "values": [lid], "operator": "eq", "mode": "or"}],
                    "filterGroups": [],
                },
            },
        )
        for edge in ((data.get("identities") or {}).get("edges") or []):
            node = edge.get("node") or {}
            desc = node.get("description") or ""
            aliases = ", ".join((node.get("x_opencti_aliases") or [])[:4])
            labels = {str(x.get("value") or "") for x in (node.get("objectLabel") or [])}
            source = "OFAC" if "ofac-sdn" in labels else "UN" if "un-sanctions" in labels else "EU" if "eu-sanctions" in labels else "Sanctions"
            link = ""
            if OPENCTI_PUBLIC and node.get("id"):
                link = f"{OPENCTI_PUBLIC}/dashboard/entities/{path_kind}/{node['id']}"
            rows.append({
                "title": node.get("name") or "",
                "subtitle": aliases or (node.get("entity_type") or identity_type),
                "summary": (
                    "Programs: " + field(desc, "Programs / regimes")
                    if field(desc, "Programs / regimes")
                    else "Listed on a public sanctions list."
                ),
                "group": source or "Sanctions",
                "industry": field(desc, "Type") or identity_type,
                "country": field(desc, "Country / nationality") or "—",
                "discovered": field(desc, "Listed on") or (node.get("created") or "")[:10],
                "claim_url": "",
                "profile_url": "",
                "opencti_url": link,
            })
    rows.sort(key=lambda r: r.get("discovered") or "", reverse=True)
    return rows


def payload(kind: str) -> dict:
    if kind == "breaches":
        return {"source": "opencti", "rows": cached("breaches", breach_rows)}
    if kind == "sanctions":
        return {"source": "opencti", "rows": cached("sanctions", sanction_rows)}
    if kind == "leaks":
        return cached("leaks", leak_rows)
    raise KeyError(kind)


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt: str, *args) -> None:
        return

    def _send(self, code: int, body: bytes, content_type: str) -> None:
        self.send_response(code)
        self.send_header("Content-Type", content_type)
        self.send_header("Cache-Control", "no-store")
        self.send_header("Access-Control-Allow-Origin", "*")
        self.send_header("Access-Control-Allow-Methods", "GET, OPTIONS")
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_OPTIONS(self) -> None:  # noqa: N802
        self._send(204, b"", "text/plain")

    def do_GET(self) -> None:  # noqa: N802
        parsed = urlparse(self.path)
        if parsed.path in {"/", "/index.html"}:
            self._send(200, INDEX.read_bytes(), "text/html; charset=utf-8")
            return
        if parsed.path == "/api/rows":
            kind = (parse_qs(parsed.query).get("kind") or ["leaks"])[0]
            try:
                body = json.dumps(payload(kind), ensure_ascii=False).encode("utf-8")
                self._send(200, body, "application/json; charset=utf-8")
            except Exception as exc:
                body = json.dumps({"error": str(exc), "rows": []}).encode("utf-8")
                self._send(502, body, "application/json; charset=utf-8")
            return
        self._send(404, b"not found", "text/plain")


def main() -> None:
    server = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    print(f"knowledge board listening on {PORT}", flush=True)
    server.serve_forever()


if __name__ == "__main__":
    main()
