#!/usr/bin/env python3
"""Create OpenCTI Indicator-only live stream for Elastic Security Intel.

After an OpenSearch wipe, streams are gone. This recreates:
  - name: Elastic TI – Indicators (score>=N)
  - filter: entity_type=Indicator AND x_opencti_score >= SCORE
  - stream_live=true

Then updates CONNECTOR_ELASTIC_LIVE_STREAM_ID in .env

Usage (on cyberVM):
  cd /opt/Cyber-Sentinel-OpenCTI
  python3 scripts/create-elastic-live-stream.py
  # optional: SCORE=60 python3 scripts/create-elastic-live-stream.py
"""

from __future__ import annotations

import json
import os
import re
import sys
import time
import urllib.error
import urllib.request
from pathlib import Path

ROOT = Path(__file__).resolve().parents[1]
ENV_PATH = ROOT / ".env"
DEFAULT_SCORE = "70"
STREAM_NAME = "Elastic TI – Indicators"


def load_env() -> dict[str, str]:
    env: dict[str, str] = {}
    if not ENV_PATH.is_file():
        raise SystemExit(f".env not found: {ENV_PATH}")
    for line in ENV_PATH.read_text(encoding="utf-8").splitlines():
        if not line or line.startswith("#") or "=" not in line:
            continue
        k, v = line.split("=", 1)
        env[k.strip()] = v.strip()
    return env


def gql(token: str, api: str, query: str, variables: dict | None = None, retries: int = 20) -> dict:
    body = json.dumps({"query": query, "variables": variables or {}}).encode()
    req = urllib.request.Request(
        api,
        data=body,
        headers={
            "Authorization": f"Bearer {token}",
            "Content-Type": "application/json",
        },
    )
    last: Exception | None = None
    for attempt in range(1, retries + 1):
        try:
            with urllib.request.urlopen(req, timeout=60) as resp:
                raw = resp.read()
            payload = json.loads(raw.decode("utf-8", errors="replace"))
            if payload.get("errors"):
                raise RuntimeError(json.dumps(payload["errors"], indent=2)[:4000])
            return payload["data"]
        except (urllib.error.URLError, TimeoutError, ConnectionError, json.JSONDecodeError) as exc:
            last = exc
            print(f"[wait] GraphQL not ready ({attempt}/{retries}): {exc}")
            time.sleep(3)
    raise RuntimeError(f"GraphQL unreachable: {last}")


def set_env_key(key: str, value: str) -> None:
    text = ENV_PATH.read_text(encoding="utf-8")
    pattern = re.compile(rf"^{re.escape(key)}=.*$", re.M)
    line = f"{key}={value}"
    if pattern.search(text):
        text = pattern.sub(line, text)
    else:
        if not text.endswith("\n"):
            text += "\n"
        text += line + "\n"
    ENV_PATH.write_text(text, encoding="utf-8")
    print(f"[ok]   .env {key}={value}")


def main() -> None:
    env = load_env()
    token = env.get("OPENCTI_ADMIN_TOKEN")
    if not token:
        raise SystemExit("OPENCTI_ADMIN_TOKEN missing in .env")

    port = env.get("OPENCTI_PORT", "9080")
    api = f"http://127.0.0.1:{port}/graphql"
    score = os.getenv("SCORE", env.get("ELASTIC_STREAM_MIN_SCORE", DEFAULT_SCORE))

    filters = {
        "mode": "and",
        "filterGroups": [],
        "filters": [
            {
                "key": ["entity_type"],
                "values": ["Indicator"],
                "operator": "eq",
                "mode": "or",
            },
            {
                "key": ["x_opencti_score"],
                "values": [str(score)],
                "operator": "gte",
                "mode": "or",
            },
        ],
    }
    filters_json = json.dumps(filters, separators=(",", ":"))
    name = f"{STREAM_NAME} (score>={score})"

    print(f"[info] GraphQL: {api}")
    print(f"[info] Creating live stream: {name}")

    existing = gql(
        token,
        api,
        """
        query {
          streamCollections(first: 100) {
            edges { node { id name stream_live filters } }
          }
        }
        """,
    )
    edges = ((existing.get("streamCollections") or {}).get("edges")) or []
    for edge in edges:
        node = edge["node"]
        if node.get("name") == name:
            sid = node["id"]
            print(f"[skip] stream already exists: {sid}")
            set_env_key("CONNECTOR_ELASTIC_LIVE_STREAM_ID", sid)
            set_env_key("ELASTIC_INTEL_NO_DEPENDENCIES", "true")
            print("\nNext:")
            print("  docker compose -f docker-compose.yml --profile elastic up -d --no-deps --force-recreate connector-elastic-security-intel")
            return

    created = gql(
        token,
        api,
        """
        mutation StreamAdd($input: StreamCollectionAddInput!) {
          streamCollectionAdd(input: $input) {
            id
            name
            stream_live
            filters
          }
        }
        """,
        {
            "input": {
                "name": name,
                "description": "OpenCTI Indicators → Elastic logs-ti_* (intel connector)",
                "stream_live": True,
                "stream_public": False,
                "filters": filters_json,
            }
        },
    )
    node = created["streamCollectionAdd"]
    sid = node["id"]
    print(f"[ok]   stream created: {sid}")
    print(f"       live={node.get('stream_live')}")

    set_env_key("CONNECTOR_ELASTIC_LIVE_STREAM_ID", sid)
    set_env_key("ELASTIC_INTEL_NO_DEPENDENCIES", "true")

    print("\nNext (restart intel connector so it picks up the new stream ID):")
    print("  cd /opt/Cyber-Sentinel-OpenCTI")
    print("  docker compose -f docker-compose.yml --profile elastic up -d --no-deps --force-recreate connector-elastic-security-intel")
    print("  # if DNS to opencti fails, attach to OpenCTI network:")
    print("  NET=$(docker inspect xtm-opencti-1 -f '{{range $k,$v := .NetworkSettings.Networks}}{{println $k}}{{end}}' | head -1)")
    print("  docker network connect \"$NET\" xtm-connector-elastic-security-intel-1 2>/dev/null || true")
    print("  docker logs -f --tail=50 xtm-connector-elastic-security-intel-1")


if __name__ == "__main__":
    main()
