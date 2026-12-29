#!/usr/bin/env python3
"""Public breach-event knowledge → OpenCTI Incidents, Reports, and relations.

Sources (metadata only — no leaked dumps, no email/password lookups):
  - Have I Been Pwned public breach catalog
  - VERIS Community Database (VCDB) public incident JSON

Each event becomes an Incident plus a learning Report, linked to victim
organization, country, domain, and ATT&CK techniques when they can be mapped.
"""

from __future__ import annotations

import html
import io
import json
import logging
import os
import re
import sys
import time
import zipfile
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import requests

sys.path.insert(0, str(Path(__file__).resolve().parent))
from mapping import (  # noqa: E402
    attack_ids_from_text,
    attack_ids_from_veris,
    country_name,
    sector_from_naics,
)

LOG = logging.getLogger("breach-knowledge")
STATE_PATH = Path(os.getenv("STATE_FILE", "/var/cache/breach-knowledge/state.json"))
CACHE_DIR = Path(os.getenv("CACHE_DIR", "/var/cache/breach-knowledge"))
DEFAULT_DURATION_SEC = 12 * 3600
USER_AGENT = "Cyber-Sentinel-OpenCTI-breach-knowledge/1.0"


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
    period = (period or "PT12H").strip().upper()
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


def _first_http_url(value: Any) -> str | None:
    match = re.search(r"https?://[^\s;]+", str(value or ""))
    return match.group(0).rstrip(").,]") if match else None


def strip_html(value: str) -> str:
    text = re.sub(r"<[^>]+>", " ", value or "")
    text = html.unescape(text)
    return re.sub(r"\s+", " ", text).strip()


def iso_date(value: str | None, fallback: str | None = None) -> str:
    raw = (value or fallback or "").strip()
    if not raw:
        return datetime.now(timezone.utc).strftime("%Y-%m-%dT00:00:00.000Z")
    if "T" in raw:
        return raw if raw.endswith("Z") else raw + "Z"
    return f"{raw[:10]}T00:00:00.000Z"


def year_of(iso: str) -> str:
    return (iso or "")[:4] or "unknown"


def severity_from_count(count: int | None) -> str:
    n = count or 0
    if n >= 50_000_000:
        return "critical"
    if n >= 1_000_000:
        return "high"
    if n >= 10_000:
        return "medium"
    return "low"


def score_from_severity(severity: str) -> int:
    return {"critical": 90, "high": 75, "medium": 55, "low": 35}.get(severity, 40)


# ---------- HTTP sources ----------


def http_get(url: str, timeout: int = 60) -> requests.Response:
    resp = requests.get(
        url,
        headers={"User-Agent": USER_AGENT, "Accept": "application/json"},
        timeout=timeout,
    )
    resp.raise_for_status()
    return resp


def fetch_hibp_breaches() -> list[dict[str, Any]]:
    url = os.getenv("HIBP_BREACHES_URL", "https://haveibeenpwned.com/api/v3/breaches")
    LOG.info("Fetching HIBP breach catalog")
    data = http_get(url, timeout=90).json()
    if not isinstance(data, list):
        raise RuntimeError("HIBP catalog did not return a list")
    skip_spam = env_bool("HIBP_SKIP_SPAMLISTS", True)
    skip_unverified = env_bool("HIBP_SKIP_UNVERIFIED", False)
    out: list[dict[str, Any]] = []
    for item in data:
        if item.get("IsFabricated") or item.get("IsRetired") or item.get("IsSensitive"):
            continue
        if skip_spam and item.get("IsSpamList"):
            continue
        if skip_unverified and not item.get("IsVerified"):
            continue
        out.append(item)
    out.sort(key=lambda b: b.get("BreachDate") or "", reverse=True)
    LOG.info("HIBP catalog usable breaches=%s", len(out))
    return out


def fetch_vcdb_incidents() -> list[dict[str, Any]]:
    url = os.getenv(
        "VCDB_JOINED_URL",
        "https://raw.githubusercontent.com/vz-risk/VCDB/master/data/joined/vcdb.json.zip",
    )
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    zip_path = CACHE_DIR / "vcdb.json.zip"
    max_age = env_int("VCDB_CACHE_HOURS", 20) * 3600
    use_cache = (
        zip_path.exists()
        and (time.time() - zip_path.stat().st_mtime) < max_age
        and zip_path.stat().st_size > 1000
    )
    if use_cache:
        LOG.info("Using cached VCDB joined dataset")
        content = zip_path.read_bytes()
    else:
        LOG.info("Fetching VCDB joined dataset")
        resp = requests.get(url, headers={"User-Agent": USER_AGENT}, timeout=180)
        resp.raise_for_status()
        content = resp.content
        zip_path.write_bytes(content)
    incidents: list[dict[str, Any]] = []
    with zipfile.ZipFile(io.BytesIO(content)) as zf:
        json_names = [n for n in zf.namelist() if n.lower().endswith(".json")]
        if not json_names:
            raise RuntimeError("VCDB zip contained no JSON")
        with zf.open(json_names[0]) as fh:
            payload = json.load(fh)
    if isinstance(payload, list):
        incidents = payload
    elif isinstance(payload, dict):
        incidents = list(payload.values()) if payload else []
        if incidents and not isinstance(incidents[0], dict):
            incidents = [payload]
    min_year = env_int("VCDB_MIN_YEAR", 2018)
    filtered: list[dict[str, Any]] = []
    for item in incidents:
        if not isinstance(item, dict):
            continue
        year = ((item.get("timeline") or {}).get("incident") or {}).get("year")
        try:
            year_n = int(year) if year not in (None, "", "Unknown") else 0
        except (TypeError, ValueError):
            year_n = 0
        if year_n and year_n < min_year:
            continue
        victim = (item.get("victim") or {}).get("victim_id")
        summary = item.get("summary")
        if not victim and not summary:
            continue
        if not item.get("incident_id"):
            continue
        filtered.append(item)
    filtered.sort(
        key=lambda i: (
            ((i.get("timeline") or {}).get("incident") or {}).get("year") or 0,
            ((i.get("timeline") or {}).get("incident") or {}).get("month") or 0,
        ),
        reverse=True,
    )
    LOG.info("VCDB usable incidents=%s (min_year=%s)", len(filtered), min_year)
    return filtered


# ---------- OpenCTI GraphQL ----------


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
        self.cache: dict[str, str] = {}

    def gql(self, query: str, variables: dict | None = None) -> dict:
        payload = {"query": query, "variables": variables or {}}
        resp = self.session.post(self.url, json=payload, verify=self.verify, timeout=90)
        resp.raise_for_status()
        body = resp.json()
        if body.get("errors"):
            raise RuntimeError(f"GraphQL errors: {body['errors']}")
        return body.get("data") or {}

    def cached(self, key: str, factory) -> str | None:
        if key in self.cache:
            return self.cache[key]
        value = factory()
        if value:
            self.cache[key] = value
        return value


def first_edge(data: dict, field: str) -> dict | None:
    edges = ((data.get(field) or {}).get("edges") or [])
    if not edges:
        return None
    return edges[0].get("node")


def ensure_label(octi: OpenCTI, value: str, color: str = "#e11d48") -> str | None:
    def _lookup() -> str | None:
        data = octi.gql(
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
        node = first_edge(data, "labels")
        if node and node.get("value") == value:
            return node["id"]
        try:
            created = octi.gql(
                """
                mutation($input: LabelAddInput!) {
                  labelAdd(input: $input) { id value }
                }
                """,
                {"input": {"value": value, "color": color}},
            )
            return (created.get("labelAdd") or {}).get("id")
        except Exception as exc:
            LOG.warning("label %s unavailable: %s", value, exc)
            return None

    return octi.cached(f"label:{value}", _lookup)


def find_by_external_id(octi: OpenCTI, source_name: str, external_id: str) -> str | None:
    data = octi.gql(
        """
        query($filters: FilterGroup) {
          externalReferences(filters: $filters, first: 1) {
            edges { node { id } }
          }
        }
        """,
        {
            "filters": {
                "mode": "and",
                "filters": [
                    {
                        "key": "source_name",
                        "values": [source_name],
                        "operator": "eq",
                        "mode": "or",
                    },
                    {
                        "key": "external_id",
                        "values": [external_id],
                        "operator": "eq",
                        "mode": "or",
                    },
                ],
                "filterGroups": [],
            }
        },
    )
    node = first_edge(data, "externalReferences")
    return node.get("id") if node else None


def add_external_ref(
    octi: OpenCTI,
    *,
    source_name: str,
    external_id: str,
    url: str | None,
    description: str,
) -> str | None:
    existing = find_by_external_id(octi, source_name, external_id)
    if existing:
        return existing
    data = octi.gql(
        """
        mutation($input: ExternalReferenceAddInput!) {
          externalReferenceAdd(input: $input) { id }
        }
        """,
        {
            "input": {
                "source_name": source_name,
                "external_id": external_id,
                "url": url,
                "description": description[:500],
            }
        },
    )
    return (data.get("externalReferenceAdd") or {}).get("id")


def ensure_organization(octi: OpenCTI, name: str, description: str) -> str | None:
    clean = (name or "").strip()
    if not clean or clean.lower() in {"unknown", "undisclosed"}:
        return None

    def _lookup() -> str | None:
        data = octi.gql(
            """
            query($search: String) {
              identities(search: $search, first: 8, types: ["Organization"]) {
                edges { node { id name entity_type } }
              }
            }
            """,
            {"search": clean},
        )
        for edge in ((data.get("identities") or {}).get("edges") or []):
            node = edge.get("node") or {}
            if (node.get("name") or "").lower() == clean.lower():
                return node.get("id")
        created = octi.gql(
            """
            mutation($input: IdentityAddInput!) {
              identityAdd(input: $input) { id name }
            }
            """,
            {
                "input": {
                    "type": "Organization",
                    "name": clean[:256],
                    "description": description[:1000],
                    "update": True,
                }
            },
        )
        return (created.get("identityAdd") or {}).get("id")

    return octi.cached(f"org:{clean.lower()}", _lookup)


def ensure_domain(octi: OpenCTI, domain: str) -> str | None:
    value = (domain or "").strip().lower()
    if not value or "." not in value:
        return None

    def _lookup() -> str | None:
        data = octi.gql(
            """
            query($filters: FilterGroup) {
              stixCyberObservables(filters: $filters, first: 3) {
                edges { node { id observable_value } }
              }
            }
            """,
            {
                "filters": {
                    "mode": "and",
                    "filters": [
                        {"key": "value", "values": [value], "operator": "eq", "mode": "or"},
                        {
                            "key": "entity_type",
                            "values": ["Domain-Name"],
                            "operator": "eq",
                            "mode": "or",
                        },
                    ],
                    "filterGroups": [],
                }
            },
        )
        node = first_edge(data, "stixCyberObservables")
        if node:
            return node.get("id")
        created = octi.gql(
            """
            mutation($type: String!, $DomainName: DomainNameAddInput, $update: Boolean) {
              stixCyberObservableAdd(
                type: $type
                DomainName: $DomainName
                update: $update
              ) { id }
            }
            """,
            {"type": "Domain-Name", "DomainName": {"value": value}, "update": True},
        )
        return (created.get("stixCyberObservableAdd") or {}).get("id")

    return octi.cached(f"domain:{value}", _lookup)


def find_country(octi: OpenCTI, name: str | None) -> str | None:
    if not name:
        return None

    def _lookup() -> str | None:
        data = octi.gql(
            """
            query($search: String) {
              locations(search: $search, first: 8, types: ["Country"]) {
                edges { node { id name entity_type } }
              }
            }
            """,
            {"search": name},
        )
        for edge in ((data.get("locations") or {}).get("edges") or []):
            node = edge.get("node") or {}
            if (node.get("name") or "").lower() == name.lower():
                return node.get("id")
        return None

    return octi.cached(f"country:{name.lower()}", _lookup)


def find_attack_pattern(octi: OpenCTI, mitre_id: str) -> str | None:
    def _lookup() -> str | None:
        data = octi.gql(
            """
            query($filters: FilterGroup) {
              attackPatterns(filters: $filters, first: 3) {
                edges { node { id name x_mitre_id } }
              }
            }
            """,
            {
                "filters": {
                    "mode": "and",
                    "filters": [
                        {
                            "key": "x_mitre_id",
                            "values": [mitre_id],
                            "operator": "eq",
                            "mode": "or",
                        }
                    ],
                    "filterGroups": [],
                }
            },
        )
        node = first_edge(data, "attackPatterns")
        return node.get("id") if node else None

    return octi.cached(f"attack:{mitre_id}", _lookup)


def add_relationship(
    octi: OpenCTI, from_id: str, to_id: str, relationship_type: str
) -> None:
    if not from_id or not to_id or from_id == to_id:
        return
    try:
        octi.gql(
            """
            mutation($input: StixCoreRelationshipAddInput!) {
              stixCoreRelationshipAdd(input: $input) { id }
            }
            """,
            {
                "input": {
                    "fromId": from_id,
                    "toId": to_id,
                    "relationship_type": relationship_type,
                    "update": True,
                }
            },
        )
    except Exception as exc:
        LOG.debug("relationship %s skipped: %s", relationship_type, exc)


def find_incident_by_name(octi: OpenCTI, name: str) -> str | None:
    data = octi.gql(
        """
        query($search: String) {
          incidents(search: $search, first: 8) {
            edges { node { id name } }
          }
        }
        """,
        {"search": name},
    )
    for edge in ((data.get("incidents") or {}).get("edges") or []):
        node = edge.get("node") or {}
        if node.get("name") == name:
            return node.get("id")
    return None


def upsert_incident(octi: OpenCTI, payload: dict[str, Any]) -> str:
    existing = find_incident_by_name(octi, payload["name"])
    body = {**payload, "update": True}
    try:
        data = octi.gql(
            """
            mutation($input: IncidentAddInput!) {
              incidentAdd(input: $input) { id name }
            }
            """,
            {"input": body},
        )
    except Exception:
        body.pop("incident_type", None)
        body.pop("severity", None)
        data = octi.gql(
            """
            mutation($input: IncidentAddInput!) {
              incidentAdd(input: $input) { id name }
            }
            """,
            {"input": body},
        )
    incident_id = (data.get("incidentAdd") or {}).get("id") or existing
    if not incident_id:
        raise RuntimeError(f"incidentAdd failed for {payload['name']}")
    return incident_id


def upsert_report(octi: OpenCTI, payload: dict[str, Any]) -> str:
    data = octi.gql(
        """
        mutation($input: ReportAddInput!) {
          reportAdd(input: $input) { id name }
        }
        """,
        {"input": {**payload, "update": True}},
    )
    report_id = (data.get("reportAdd") or {}).get("id")
    if not report_id:
        raise RuntimeError(f"reportAdd failed for {payload['name']}")
    return report_id


# ---------- Normalize sources ----------


def vcdb_varieties(incident: dict[str, Any]) -> list[str]:
    action = incident.get("action") or {}
    varieties: list[str] = []
    for key in ("hacking", "malware", "social", "misuse", "physical", "error"):
        block = action.get(key) or {}
        for item in block.get("variety") or []:
            if item and item not in varieties:
                varieties.append(str(item))
    return varieties


def vcdb_data_classes(incident: dict[str, Any]) -> list[str]:
    attr = incident.get("attribute") or {}
    classes: list[str] = []
    for group in attr.values():
        if not isinstance(group, dict):
            continue
        data = group.get("data") or group.get("data_disclosure") or {}
        if isinstance(data, dict):
            for item in data.get("variety") or []:
                if item and item not in classes:
                    classes.append(str(item))
    return classes


def vcdb_actor_name(incident: dict[str, Any]) -> str | None:
    actor = incident.get("actor") or {}
    for key in ("external", "internal", "partner"):
        names = (actor.get(key) or {}).get("name") or []
        if isinstance(names, str):
            names = [names]
        for name in names:
            clean = str(name).strip()
            if clean and clean.lower() not in {"unknown", "undeclared"}:
                return clean
    return None


def vcdb_date(incident: dict[str, Any]) -> str:
    timeline = (incident.get("timeline") or {}).get("incident") or {}
    year = timeline.get("year") or 1970
    month = timeline.get("month") or 1
    day = timeline.get("day") or 1
    try:
        return f"{int(year):04d}-{int(month):02d}-{int(day):02d}T00:00:00.000Z"
    except (TypeError, ValueError):
        return "1970-01-01T00:00:00.000Z"


def knowledge_markdown(event: dict[str, Any]) -> str:
    techniques = ", ".join(event.get("attack_ids") or []) or "Not mapped from public coding"
    varieties = ", ".join(event.get("varieties") or []) or "Unknown"
    data_classes = ", ".join(event.get("data_classes") or []) or "Not stated"
    lines = [
        f"# {event['title']}",
        "",
        "## What happened",
        event.get("summary") or "No public narrative was provided.",
        "",
        "## Victim and context",
        f"- Organization: {event.get('victim') or 'Unknown'}",
        f"- Country: {event.get('country') or 'Unknown'}",
        f"- Sector: {event.get('sector') or 'Unknown'}",
        f"- Domain: {event.get('domain') or 'n/a'}",
        f"- Records / people affected: {event.get('records') or 'Unknown'}",
        f"- Date: {event.get('date', '')[:10]}",
        "",
        "## Techniques and methods",
        f"- Public coding: {varieties}",
        f"- ATT&CK mapping: {techniques}",
        f"- Mapping note: {event.get('mapping_note')}",
        "",
        "## Data exposed",
        data_classes,
        "",
        "## How to use this as knowledge",
        "- Open the Incident and follow `uses` links to ATT&CK techniques.",
        "- Compare victims that share the same technique, sector, or data class.",
        "- Use Reports as the narrative record; Incidents are the event objects.",
        "",
        "## Sources",
        f"- Catalog: {event.get('source_name')}",
        f"- Reference: {event.get('source_url') or 'n/a'}",
    ]
    if event.get("actor"):
        lines.insert(12, f"- Reported actor: {event['actor']}")
    return "\n".join(lines)


def normalize_hibp(item: dict[str, Any]) -> dict[str, Any]:
    title = item.get("Title") or item.get("Name") or "Unknown breach"
    date = iso_date(item.get("BreachDate"), item.get("AddedDate"))
    description = strip_html(item.get("Description") or "")
    attack_ids = attack_ids_from_text(description)
    pwn = item.get("PwnCount")
    try:
        records = int(pwn) if pwn is not None else None
    except (TypeError, ValueError):
        records = None
    name = item.get("Name") or title
    domain = (item.get("Domain") or "").strip().lower() or None
    return {
        "key": f"hibp:{name}",
        "source_name": "Have I Been Pwned",
        "external_id": name,
        "source_url": f"https://haveibeenpwned.com/PwnedWebsites#{name}",
        "disclosure_url": item.get("DisclosureUrl"),
        "incident_name": f"HIBP: {title} ({year_of(date)})",
        "report_name": f"Breach knowledge: {title} ({year_of(date)})",
        "title": title,
        "summary": description,
        "date": date,
        "victim": title,
        "domain": domain,
        "country": None,
        "sector": None,
        "records": records,
        "data_classes": item.get("DataClasses") or [],
        "varieties": ["Public breach catalog"],
        "attack_ids": attack_ids,
        "mapping_note": (
            "Inferred from the public HIBP description when keywords matched; "
            "HIBP does not publish VERIS technique coding."
            if attack_ids
            else "HIBP catalog entries rarely name the intrusion method."
        ),
        "actor": item.get("Attribution"),
        "confidence": 80 if item.get("IsVerified") else 55,
        "labels": ["data-breach", "hibp"],
        "verified": bool(item.get("IsVerified")),
    }


def normalize_vcdb(item: dict[str, Any]) -> dict[str, Any]:
    incident_id = str(item.get("incident_id") or item.get("plus", {}).get("master_id") or "")
    victim = ((item.get("victim") or {}).get("victim_id") or "Unknown victim").strip()
    date = vcdb_date(item)
    summary = (item.get("summary") or "").strip()
    varieties = vcdb_varieties(item)
    attack_ids = attack_ids_from_veris(varieties)
    countries = (item.get("victim") or {}).get("country") or []
    if isinstance(countries, str):
        countries = [countries]
    iso = countries[0] if countries else None
    industry = (item.get("victim") or {}).get("industry")
    return {
        "key": f"vcdb:{incident_id}",
        "source_name": "VCDB",
        "external_id": incident_id,
        "source_url": (
            f"https://github.com/vz-risk/VCDB/blob/master/data/json/validated/{incident_id}.json"
            if incident_id
            else "https://github.com/vz-risk/VCDB"
        ),
        "disclosure_url": _first_http_url(item.get("reference")),
        "incident_name": f"VCDB: {victim} ({year_of(date)})",
        "report_name": f"Breach knowledge: {victim} ({year_of(date)}) [VCDB]",
        "title": victim,
        "summary": summary or f"Public VERIS-coded incident involving {victim}.",
        "date": date,
        "victim": victim,
        "domain": None,
        "country": country_name(str(iso) if iso else None),
        "sector": sector_from_naics(str(industry) if industry else None),
        "records": None,
        "data_classes": vcdb_data_classes(item),
        "varieties": varieties,
        "attack_ids": attack_ids,
        "mapping_note": "Mapped from VERIS action varieties to MITRE ATT&CK where a stable mapping exists.",
        "actor": vcdb_actor_name(item),
        "confidence": 70,
        "labels": ["data-breach", "vcdb"],
        "verified": True,
    }


# ---------- Import ----------


def labels_for_event(octi: OpenCTI, event: dict[str, Any]) -> list[str]:
    colors = {
        "data-breach": "#e11d48",
        "hibp": "#7c3aed",
        "vcdb": "#0369a1",
    }
    ids: list[str] = []
    for value in event.get("labels") or ["data-breach"]:
        lid = ensure_label(octi, value, colors.get(value, "#64748b"))
        if lid:
            ids.append(lid)
    if event.get("sector"):
        sid = ensure_label(octi, f"sector:{event['sector']}", "#0ea5e9")
        if sid:
            ids.append(sid)
    return ids


def import_event(octi: OpenCTI, event: dict[str, Any]) -> None:
    label_ids = labels_for_event(octi, event)
    ext_id = add_external_ref(
        octi,
        source_name=event["source_name"],
        external_id=event["external_id"],
        url=event.get("source_url"),
        description=event["incident_name"],
    )
    extra_refs = [ext_id] if ext_id else []
    if event.get("disclosure_url"):
        disc = add_external_ref(
            octi,
            source_name=f"{event['source_name']}-disclosure",
            external_id=event["external_id"],
            url=event.get("disclosure_url"),
            description=f"Public disclosure for {event['title']}",
        )
        if disc:
            extra_refs.append(disc)

    all_labels = [x for x in label_ids if x]

    severity = severity_from_count(event.get("records"))
    incident_id = upsert_incident(
        octi,
        {
            "name": event["incident_name"][:256],
            "description": event.get("summary") or event["title"],
            "first_seen": event["date"],
            "last_seen": event["date"],
            "confidence": event.get("confidence") or 60,
            "incident_type": "compromise",
            "severity": severity,
            "source": event["source_name"],
            "x_opencti_score": score_from_severity(severity),
            "objectLabel": all_labels,
            "externalReferences": extra_refs,
        },
    )

    related_ids = [incident_id]
    org_id = ensure_organization(
        octi,
        event.get("victim") or "",
        f"Organization named in public breach knowledge: {event['title']}",
    )
    if org_id:
        add_relationship(octi, incident_id, org_id, "targets")
        related_ids.append(org_id)

    country_id = find_country(octi, event.get("country"))
    if country_id:
        add_relationship(octi, incident_id, country_id, "targets")
        related_ids.append(country_id)

    domain_id = ensure_domain(octi, event.get("domain") or "")
    if domain_id:
        add_relationship(octi, incident_id, domain_id, "related-to")
        related_ids.append(domain_id)

    if event.get("actor"):
        actor_id = ensure_organization(
            octi,
            event["actor"],
            "Name reported in public breach coverage (treat as unverified attribution).",
        )
        if actor_id:
            add_relationship(octi, incident_id, actor_id, "related-to")
            related_ids.append(actor_id)

    for attack_id in event.get("attack_ids") or []:
        pattern_id = find_attack_pattern(octi, attack_id)
        if pattern_id:
            add_relationship(octi, incident_id, pattern_id, "uses")
            related_ids.append(pattern_id)

    report_id = upsert_report(
        octi,
        {
            "name": event["report_name"][:256],
            "description": (event.get("summary") or event["title"])[:2000],
            "content": knowledge_markdown(event),
            "published": event["date"],
            "report_types": ["threat-report"],
            "confidence": event.get("confidence") or 60,
            "objectLabel": all_labels,
            "externalReferences": extra_refs,
            "objects": related_ids,
        },
    )
    add_relationship(octi, report_id, incident_id, "related-to")


def collect_events() -> list[dict[str, Any]]:
    events: list[dict[str, Any]] = []
    # VCDB first: richer technique coding for correlation and learning.
    if env_bool("BREACH_ENABLE_VCDB", True):
        try:
            events.extend(normalize_vcdb(item) for item in fetch_vcdb_incidents())
        except Exception as exc:
            LOG.error("VCDB fetch failed: %s", exc)
    if env_bool("BREACH_ENABLE_HIBP", True):
        try:
            events.extend(normalize_hibp(item) for item in fetch_hibp_breaches())
        except Exception as exc:
            LOG.error("HIBP fetch failed: %s", exc)
    return events


def run_once() -> None:
    dry_run = env_bool("BREACH_DRY_RUN", False)
    max_per_run = env_int("BREACH_MAX_PER_RUN", 400)
    events = collect_events()
    LOG.info("Normalized events=%s dry_run=%s", len(events), dry_run)
    if dry_run:
        for event in events[:10]:
            LOG.info("DRY %s | techniques=%s", event["incident_name"], event.get("attack_ids"))
        LOG.info("Dry run complete; no OpenCTI writes")
        return

    octi = OpenCTI()
    ensure_label(octi, "data-breach", "#e11d48")
    state = load_state()
    imported = set(state.get("imported") or [])
    created = 0
    skipped = 0
    errors = 0
    for event in events:
        if created >= max_per_run:
            break
        key = event["key"]
        if key in imported:
            skipped += 1
            continue
        if find_incident_by_name(octi, event["incident_name"]):
            imported.add(key)
            skipped += 1
            continue
        try:
            import_event(octi, event)
            imported.add(key)
            created += 1
            if created % 25 == 0:
                state["imported"] = list(imported)
                save_state(state)
                LOG.info("Progress created=%s skipped=%s", created, skipped)
        except Exception as exc:
            errors += 1
            LOG.error("Failed %s: %s", key, exc)
        time.sleep(float(os.getenv("BREACH_WRITE_PAUSE_SEC", "0.05")))
    state["imported"] = list(imported)
    state["last_run"] = datetime.now(timezone.utc).isoformat()
    save_state(state)
    LOG.info(
        "Run complete created=%s skipped=%s errors=%s remaining_cap=%s",
        created,
        skipped,
        errors,
        max(0, len(events) - skipped - created),
    )


def main() -> None:
    logging.basicConfig(
        level=os.getenv("CONNECTOR_LOG_LEVEL", "info").upper(),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    # Allow importing mapping when running as script from src/
    once = env_bool("BREACH_RUN_ONCE", False)
    interval = parse_duration_seconds(os.getenv("CONNECTOR_DURATION_PERIOD", "PT12H"))
    while True:
        try:
            run_once()
        except Exception as exc:
            LOG.exception("Run failed: %s", exc)
        if once:
            break
        LOG.info("Sleeping %s seconds", interval)
        time.sleep(interval)


if __name__ == "__main__":
    main()
