#!/usr/bin/env python3
"""Create / update the 'Sanctions Knowledge' dashboard with starter widgets."""

from __future__ import annotations

import base64
import json
import os
import sys
import uuid
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ENV_PATH = ROOT / ".env"


def _env_map() -> dict[str, str]:
    out: dict[str, str] = {}
    if not ENV_PATH.exists():
        return out
    for line in ENV_PATH.read_text(encoding="utf-8").splitlines():
        if not line or line.lstrip().startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        out[k.strip()] = v.strip().strip('"').strip("'")
    return out


def resolve_api() -> str:
    if os.environ.get("OPENCTI_URL"):
        return os.environ["OPENCTI_URL"].rstrip("/") + "/graphql"
    env = _env_map()
    for key in ("OPENCTI_PUBLIC_URL", "OPENCTI_URL"):
        if env.get(key):
            return env[key].rstrip("/") + "/graphql"
    scheme = env.get("OPENCTI_EXTERNAL_SCHEME", "http")
    host = env.get("OPENCTI_HOST", "127.0.0.1")
    if host not in ("127.0.0.1", "localhost"):
        host = "127.0.0.1"
    port = env.get("OPENCTI_PORT", "9080")
    return f"{scheme}://{host}:{port}/graphql"


API = resolve_api()


def load_token() -> str:
    env = _env_map()
    token = os.environ.get("OPENCTI_ADMIN_TOKEN") or env.get("OPENCTI_ADMIN_TOKEN")
    if not token:
        sys.exit("OPENCTI_ADMIN_TOKEN missing")
    return token


def gql(token: str, query: str, variables: dict | None = None) -> dict:
    body = json.dumps({"query": query, "variables": variables or {}}).encode()
    req = urllib.request.Request(
        API,
        data=body,
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
        },
    )
    with urllib.request.urlopen(req, timeout=60) as resp:
        payload = json.load(resp)
    if payload.get("errors"):
        raise RuntimeError(json.dumps(payload["errors"], indent=2)[:2000])
    return payload["data"]


def find_label_id(token: str, value: str) -> str | None:
    data = gql(
        token,
        """
        query($filters: FilterGroup) {
          labels(filters: $filters, first: 5) {
            edges { node { id value } }
          }
        }
        """,
        {
            "filters": {
                "mode": "and",
                "filters": [
                    {"key": "value", "values": [value], "operator": "eq", "mode": "or"}
                ],
                "filterGroups": [],
            }
        },
    )
    for edge in data["labels"]["edges"]:
        node = edge["node"]
        if node.get("value") == value:
            return node["id"]
    return None


def entity_filters(entity_type: str, label_id: str | None) -> dict:
    filters: list[dict] = [
        {
            "key": "entity_type",
            "values": [entity_type],
            "operator": "eq",
            "mode": "or",
        }
    ]
    if label_id:
        filters.append(
            {
                "key": "objectLabel",
                "values": [label_id],
                "operator": "eq",
                "mode": "or",
            }
        )
    return {"mode": "and", "filters": filters, "filterGroups": []}


def widget(
    wid: str,
    *,
    wtype: str,
    title: str,
    label: str,
    filters: dict,
    layout: dict,
    number: int = 20,
) -> dict:
    empty_dyn = {"mode": "and", "filters": [], "filterGroups": []}
    return {
        "id": wid,
        "type": wtype,
        "perspective": "entities",
        "dataSelection": [
            {
                "label": label,
                "number": number,
                "attribute": "entity_type",
                "date_attribute": "created_at",
                "filters": filters,
                "dynamicFrom": empty_dyn,
                "dynamicTo": empty_dyn,
            }
        ],
        "parameters": {"title": title, "interval": "month"},
        "layout": {**layout, "i": wid, "moved": False, "static": False},
    }


def main() -> None:
    token = load_token()
    print(f"[info] API {API}")
    ws = gql(
        token,
        """
        {
          workspaces(
            first: 50
            filters: {
              mode: and
              filters: [{ key: "type", values: ["dashboard"] }]
              filterGroups: []
            }
          ) {
            edges { node { id name } }
          }
        }
        """,
    )
    existing = {e["node"]["name"]: e["node"]["id"] for e in ws["workspaces"]["edges"]}
    name = "Sanctions Knowledge"
    if name in existing:
        dash_id = existing[name]
        print(f"[skip] dashboard exists: {dash_id}")
    else:
        created = gql(
            token,
            """
            mutation($input: WorkspaceAddInput!) {
              workspaceAdd(input: $input) { id name }
            }
            """,
            {
                "input": {
                    "type": "dashboard",
                    "name": name,
                    "description": (
                        "Public OFAC, UN, and EU sanctions listings as Organizations "
                        "and Individuals for screening and correlation"
                    ),
                    "tags": ["sanctions", "knowledge"],
                }
            },
        )
        dash_id = created["workspaceAdd"]["id"]
        print(f"[ok]   created dashboard: {dash_id}")

    label_id = find_label_id(token, "sanctions")
    print(f"[info] sanctions label_id={label_id}")
    org_filters = entity_filters("Organization", label_id)
    person_filters = entity_filters("Individual", label_id)
    report_filters = entity_filters("Report", label_id)

    w1, w2, w3, w4, w5 = (str(uuid.uuid4()) for _ in range(5))
    manifest = {
        "widgets": {
            w1: widget(
                w1,
                wtype="number",
                title="Sanctioned organizations",
                label="Organizations labeled sanctions",
                filters=org_filters,
                layout={"w": 4, "h": 2, "x": 0, "y": 0},
                number=1000,
            ),
            w2: widget(
                w2,
                wtype="number",
                title="Sanctioned individuals",
                label="Individuals labeled sanctions",
                filters=person_filters,
                layout={"w": 4, "h": 2, "x": 4, "y": 0},
                number=1000,
            ),
            w3: widget(
                w3,
                wtype="list",
                title="Sanctions list reports",
                label="Reports labeled sanctions",
                filters=report_filters,
                layout={"w": 4, "h": 6, "x": 8, "y": 0},
                number=10,
            ),
            w4: widget(
                w4,
                wtype="list",
                title="Sanctioned organizations",
                label="Organizations labeled sanctions",
                filters=org_filters,
                layout={"w": 6, "h": 8, "x": 0, "y": 6},
                number=25,
            ),
            w5: widget(
                w5,
                wtype="list",
                title="Sanctioned individuals",
                label="Individuals labeled sanctions",
                filters=person_filters,
                layout={"w": 6, "h": 8, "x": 6, "y": 6},
                number=25,
            ),
        },
        "config": {},
    }
    encoded = base64.b64encode(json.dumps(manifest).encode()).decode()
    gql(
        token,
        """
        mutation($id: ID!, $input: [EditInput!]!) {
          workspaceFieldPatch(id: $id, input: $input) { id name }
        }
        """,
        {"id": dash_id, "input": [{"key": "manifest", "value": [encoded]}]},
    )
    print("[ok]   widgets applied")
    host = API.replace("/graphql", "")
    print(f"Open: {host}/dashboard/workspaces/dashboards/{dash_id}")
    print("Also browse Entities → Organizations / Individuals, filter label sanctions.")


if __name__ == "__main__":
    main()
