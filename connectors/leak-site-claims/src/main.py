#!/usr/bin/env python3
"""Public ransomware leak-site claims → OpenCTI Incidents.

Source: ransomware.live public API (recent victims).

Each claim is stored as an Incident labeled `leak-site-claim`, with victim,
group, country, and industry when the source provides them. This is
unverified public reporting, not a confirmed breach.

Leak-site post URLs and screenshots are not stored.
"""

from __future__ import annotations

import json
import logging
import os
import re
import time
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import requests

LOG = logging.getLogger("leak-site-claims")
STATE_PATH = Path(os.getenv("STATE_FILE", "/var/cache/leak-site-claims/state.json"))
DEFAULT_DURATION_SEC = 3600
USER_AGENT = "Cyber-Sentinel-OpenCTI-leak-site-claims/1.0"
API_URL = os.getenv("RANSOMWARELIVE_VICTIMS_URL", "https://api.ransomware.live/v2/recentvictims")


def env(name: str, default: str | None = None) -> str:
    value = os.getenv(name, default)
    if value is None or value == "":
        raise SystemExit(f"Missing required env: {name}")
    return value


def env_bool(name: str, default: bool = False) -> bool:
    raw = os.getenv(name)
    if raw is None:
        return default
    return raw.strip().lower() in {"1", "true", "yes", "on"}


def env_int(name: str, default: int) -> int:
    raw = os.getenv(name)
    if raw is None or raw.strip() == "":
        return default
    return int(raw)


def parse_duration_seconds(period: str) -> int:
    period = (period or "PT1H").strip().upper()
    if not period.startswith("PT"):
        return DEFAULT_DURATION_SEC
    body = period[2:]
    total = 0
    num = ""
    for ch in body:
        if ch.isdigit():
            num += ch
            continue
        if not num:
            continue
        n = int(num)
        num = ""
        if ch == "H":
            total += n * 3600
        elif ch == "M":
            total += n * 60
        elif ch == "S":
            total += n
    return total or DEFAULT_DURATION_SEC


def load_state() -> dict[str, Any]:
    if not STATE_PATH.exists():
        return {"imported": []}
    try:
        data = json.loads(STATE_PATH.read_text(encoding="utf-8"))
        if not isinstance(data.get("imported"), list):
            data["imported"] = []
        return data
    except Exception:
        return {"imported": []}


def save_state(state: dict[str, Any]) -> None:
    STATE_PATH.parent.mkdir(parents=True, exist_ok=True)
    imported = state.get("imported") or []
    state["imported"] = imported[-20000:]
    STATE_PATH.write_text(json.dumps(state, indent=2), encoding="utf-8")


def clean(value: Any) -> str:
    text = re.sub(r"\s+", " ", str(value or "")).strip()
    if text.lower() in {"", "n/a", "na", "not found", "unknown", "none"}:
        return ""
    return text


def iso_when(value: str | None) -> str:
    raw = clean(value)
    if not raw:
        return datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    raw = raw.replace("+00:00", "Z")
    if raw.endswith("Z"):
        return raw
    if "T" in raw:
        return raw + "Z"
    return f"{raw[:10]}T00:00:00.000Z"


def public_claim_url(value: str | None) -> str | None:
    url = clean(value)
    if url.startswith("https://www.ransomware.live/"):
        return url
    return None


def claim_key(item: dict[str, Any]) -> str:
    claim = public_claim_url(item.get("url"))
    if claim:
        return "rl:" + claim.rsplit("/", 1)[-1]
    victim = clean(item.get("victim")).lower()
    group = clean(item.get("group")).lower()
    discovered = clean(item.get("discovered"))[:19]
    return f"rl:{victim}|{group}|{discovered}"


def normalize(item: dict[str, Any]) -> dict[str, Any] | None:
    victim = clean(item.get("victim"))
    group = clean(item.get("group"))
    if not victim or not group:
        return None
    discovered = iso_when(item.get("discovered") or item.get("attackdate"))
    domain = clean(item.get("domain")).lower().lstrip(".")
    if domain.startswith("www."):
        domain = domain[4:]
    if "*" in domain or " " in domain or "." not in domain:
        domain = ""
    country = clean(item.get("country")).upper()
    if len(country) != 2:
        country = ""
    industry = clean(item.get("activity"))
    description = clean(item.get("description"))[:1500]
    claim_url = public_claim_url(item.get("url"))
    year = discovered[:4]
    return {
        "key": claim_key(item),
        "victim": victim[:256],
        "group": group[:128],
        "domain": domain,
        "country": country,
        "industry": industry,
        "description": description,
        "discovered": discovered,
        "claim_url": claim_url,
        "incident_name": f"Leak claim: {victim} ({group}, {year})"[:256],
    }


def knowledge_markdown(event: dict[str, Any]) -> str:
    lines = [
        "## Leak site claim",
        "This is an unverified public claim by a ransomware group. It is not a confirmed breach.",
        "",
        f"- **Victim:** {event['victim']}",
        f"- **Domain:** {event.get('domain') or 'Not stated'}",
        f"- **Group:** {event['group']}",
        f"- **Industry:** {event.get('industry') or 'Not stated'}",
        f"- **Country:** {event.get('country') or 'Not stated'}",
        f"- **Discovered:** {event['discovered'][:19].replace('T', ' ')} UTC",
        "",
        "## Claim summary",
        event.get("description") or "No public summary was provided.",
        "",
        "## Sources",
    ]
    if event.get("claim_url"):
        lines.append(f"- [Ransomware.live claim]({event['claim_url']})")
    lines.append("- Source: [Ransomware.live](https://www.ransomware.live)")
    return "\n".join(lines)


def exact(**fields: str) -> dict[str, Any]:
    return {
        "mode": "and",
        "filters": [
            {"key": k, "values": [v], "operator": "eq", "mode": "or"} for k, v in fields.items()
        ],
        "filterGroups": [],
    }


class OpenCTI:
    def __init__(self) -> None:
        base = env("OPENCTI_URL").rstrip("/")
        self.url = f"{base}/graphql"
        self.token = env("OPENCTI_TOKEN")
        self.verify = env_bool("OPENCTI_SSL_VERIFY", False)
        self.session = requests.Session()
        self.session.headers.update(
            {
                "Authorization": f"Bearer {self.token}",
                "Content-Type": "application/json",
            }
        )
        self.cache: dict[str, Any] = {}

    def gql(self, query: str, variables: dict | None = None) -> dict:
        resp = self.session.post(
            self.url,
            json={"query": query, "variables": variables or {}},
            verify=self.verify,
            timeout=90,
        )
        resp.raise_for_status()
        body = resp.json()
        if body.get("errors"):
            raise RuntimeError(f"GraphQL errors: {body['errors']}")
        return body.get("data") or {}

    def cached(self, key: str, factory):
        if key not in self.cache:
            self.cache[key] = factory()
        return self.cache[key]

    def nodes(self, field: str, selection: str, filters: dict | None = None,
              first: int = 10, extra: str = "") -> list[dict]:
        query = (
            f"query($filters: FilterGroup, $first: Int) {{ {field}(filters: $filters, "
            f"first: $first{', ' + extra if extra else ''}) {{ edges {{ node {{ {selection} }} }} }} }}"
        )
        data = self.gql(query, {"filters": filters, "first": first})
        return [e["node"] for e in ((data.get(field) or {}).get("edges") or []) if e.get("node")]


def ensure_label(octi: OpenCTI, value: str, color: str) -> str | None:
    def _lookup() -> str | None:
        for node in octi.nodes("labels", "id value", exact(value=value)):
            if (node.get("value") or "").lower() == value.lower():
                return node["id"]
        try:
            data = octi.gql(
                "mutation($input: LabelAddInput!) { labelAdd(input: $input) { id } }",
                {"input": {"value": value, "color": color}},
            )
            return (data.get("labelAdd") or {}).get("id")
        except Exception as exc:
            LOG.warning("label %s unavailable: %s", value, exc)
            return None

    return octi.cached(f"label:{value}", _lookup)


def ensure_organization(octi: OpenCTI, name: str) -> str | None:
    clean_name = name.strip()[:256]
    if not clean_name:
        return None

    def _lookup() -> str:
        for node in octi.nodes("identities", "id name", exact(name=clean_name), extra='types: ["Organization"]'):
            if (node.get("name") or "").lower() == clean_name.lower():
                return node["id"]
        data = octi.gql(
            "mutation($input: IdentityAddInput!) { identityAdd(input: $input) { id } }",
            {"input": {
                "type": "Organization",
                "name": clean_name,
                "description": "Organization named in a public ransomware leak-site claim.",
            }},
        )
        return (data.get("identityAdd") or {}).get("id")

    return octi.cached(f"org:{clean_name.lower()}", _lookup)


def ensure_group(octi: OpenCTI, name: str) -> str | None:
    clean_name = name.strip()[:128]
    if not clean_name:
        return None

    def _lookup() -> str | None:
        for node in octi.nodes("intrusionSets", "id name", exact(name=clean_name), first=5):
            if (node.get("name") or "").lower() == clean_name.lower():
                return node["id"]
        data = octi.gql(
            "mutation($input: IntrusionSetAddInput!) { intrusionSetAdd(input: $input) { id } }",
            {"input": {
                "name": clean_name,
                "description": "Named as the claiming group in public ransomware.live reporting. Not independently verified.",
                "confidence": 40,
            }},
        )
        return (data.get("intrusionSetAdd") or {}).get("id")

    return octi.cached(f"group:{clean_name.lower()}", _lookup)


def find_country(octi: OpenCTI, iso2: str) -> str | None:
    if not iso2:
        return None

    def _load() -> dict[str, str]:
        index: dict[str, str] = {}
        for node in octi.nodes("locations", "id name x_opencti_aliases", first=500, extra='types: ["Country"]'):
            for key in [node.get("name"), *(node.get("x_opencti_aliases") or [])]:
                if key and node.get("id"):
                    index[key.lower()] = node["id"]
        return index

    return octi.cached("countries", _load).get(iso2.lower())


def add_relationship(octi: OpenCTI, from_id: str, to_id: str | None, rel: str) -> None:
    if not from_id or not to_id or from_id == to_id:
        return
    try:
        octi.gql(
            "mutation($input: StixCoreRelationshipAddInput!) { stixCoreRelationshipAdd(input: $input) { id } }",
            {"input": {"fromId": from_id, "toId": to_id, "relationship_type": rel, "update": True}},
        )
    except Exception as exc:
        LOG.warning("relationship %s skipped: %s", rel, exc)


def import_claim(octi: OpenCTI, event: dict[str, Any], label_ids: list[str]) -> None:
    payload = {
        "name": event["incident_name"],
        "description": knowledge_markdown(event),
        "first_seen": event["discovered"],
        "last_seen": event["discovered"],
        "confidence": 40,
        "incident_type": "ransomware",
        "severity": "medium",
        "source": "Ransomware.live",
        "objectLabel": label_ids,
        "update": True,
    }
    data = octi.gql(
        "mutation($input: IncidentAddInput!) { incidentAdd(input: $input) { id } }",
        {"input": payload},
    )
    incident_id = (data.get("incidentAdd") or {}).get("id")
    if not incident_id:
        raise RuntimeError("incidentAdd returned no id")
    add_relationship(octi, incident_id, ensure_organization(octi, event["victim"]), "targets")
    add_relationship(octi, incident_id, find_country(octi, event.get("country") or ""), "targets")
    add_relationship(octi, incident_id, ensure_group(octi, event["group"]), "attributed-to")


def fetch_claims() -> list[dict[str, Any]]:
    LOG.info("Fetching ransomware.live recent victims")
    resp = requests.get(API_URL, headers={"User-Agent": USER_AGENT, "Accept": "application/json"}, timeout=90)
    resp.raise_for_status()
    data = resp.json()
    if not isinstance(data, list):
        raise RuntimeError("ransomware.live did not return a list")
    events = []
    for item in data:
        if not isinstance(item, dict):
            continue
        event = normalize(item)
        if event:
            events.append(event)
    events.sort(key=lambda e: e["discovered"], reverse=True)
    LOG.info("Normalized leak-site claims=%s", len(events))
    return events


def run_once() -> bool:
    dry_run = env_bool("LEAK_CLAIMS_DRY_RUN", False)
    max_per_run = env_int("LEAK_CLAIMS_MAX_PER_RUN", 200)
    events = fetch_claims()
    if dry_run:
        for event in events[:8]:
            LOG.info("DRY %s | %s | %s", event["incident_name"], event.get("country"), event.get("industry"))
        LOG.info("Dry run complete; no OpenCTI writes")
        return False
    if not events:
        raise RuntimeError("No leak-site claims could be loaded")

    octi = OpenCTI()
    labels = [
        ensure_label(octi, "leak-site-claim", "#f97316"),
        ensure_label(octi, "ransomware-live", "#7c3aed"),
    ]
    label_ids = [x for x in labels if x]
    state = load_state()
    imported = set(state.get("imported") or [])
    pending = [e for e in events if e["key"] not in imported]
    created = errors = streak = 0
    paused = float(os.getenv("LEAK_CLAIMS_WRITE_PAUSE_SEC", "0.05"))
    for event in pending:
        if created >= max_per_run:
            break
        try:
            import_claim(octi, event, label_ids)
            imported.add(event["key"])
            created += 1
            streak = 0
            if created % 25 == 0:
                state["imported"] = sorted(imported)
                save_state(state)
                LOG.info("Progress created=%s", created)
        except Exception as exc:
            errors += 1
            streak += 1
            LOG.error("Failed %s: %s", event["key"], exc)
            if streak >= 10:
                LOG.error("Stopping this batch after 10 consecutive failures")
                break
        time.sleep(paused)
    state["imported"] = sorted(imported)
    state["last_run"] = datetime.now(timezone.utc).isoformat()
    save_state(state)
    remaining = len(pending) - created
    LOG.info("Run complete created=%s errors=%s remaining=%s", created, errors, remaining)
    if errors and not created:
        raise RuntimeError("Every claim in this batch failed")
    return created >= max_per_run and remaining > errors


def main() -> None:
    logging.basicConfig(
        level=os.getenv("CONNECTOR_LOG_LEVEL", "info").upper(),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    once = env_bool("LEAK_CLAIMS_RUN_ONCE", False)
    interval = parse_duration_seconds(os.getenv("CONNECTOR_DURATION_PERIOD", "PT1H"))
    while True:
        wait = interval
        try:
            if run_once():
                wait = min(interval, 300)
        except Exception as exc:
            LOG.exception("Run failed: %s", exc)
            wait = min(interval, 900)
        if once:
            break
        LOG.info("Sleeping %s seconds", wait)
        time.sleep(wait)


if __name__ == "__main__":
    main()
