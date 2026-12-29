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
    data_labels,
    country_name,
    sector_from_naics,
)

LOG = logging.getLogger("breach-knowledge")
STATE_PATH = Path(os.getenv("STATE_FILE", "/var/cache/breach-knowledge/state.json"))
CACHE_DIR = Path(os.getenv("CACHE_DIR", "/var/cache/breach-knowledge"))
DEFAULT_DURATION_SEC = 12 * 3600
STATE_VERSION = 2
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

MUTATIONS = {
    "label": "LabelAddInput",
    "externalReference": "ExternalReferenceAddInput",
    "identity": "IdentityAddInput",
    "incident": "IncidentAddInput",
    "report": "ReportAddInput",
    "stixCoreRelationship": "StixCoreRelationshipAddInput",
    "intrusionSet": "IntrusionSetAddInput",
    "vulnerability": "VulnerabilityAddInput",
}


def exact(**fields: str) -> dict[str, Any]:
    """Exact-match filter. Never pass raw names to `search`; long names fail."""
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
        payload = {"query": query, "variables": variables or {}}
        resp = self.session.post(self.url, json=payload, verify=self.verify, timeout=90)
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

    def add(self, kind: str, payload: dict[str, Any]) -> str:
        data = self.gql(
            f"mutation($input: {MUTATIONS[kind]}!) {{ {kind}Add(input: $input) {{ id }} }}",
            {"input": payload},
        )
        node_id = (data.get(f"{kind}Add") or {}).get("id")
        if not node_id:
            raise RuntimeError(f"{kind}Add returned no id")
        return node_id


def ensure_label(octi: OpenCTI, value: str, color: str = "#e11d48") -> str | None:
    def _lookup() -> str | None:
        for node in octi.nodes("labels", "id value", exact(value=value)):
            if (node.get("value") or "").lower() == value.lower():
                return node["id"]
        try:
            return octi.add("label", {"value": value, "color": color})
        except Exception as exc:
            LOG.warning("label %s unavailable: %s", value, exc)
            return None

    return octi.cached(f"label:{value}", _lookup)


def add_external_ref(
    octi: OpenCTI, *, source_name: str, external_id: str, url: str | None, description: str
) -> str:
    found = octi.nodes(
        "externalReferences", "id", exact(source_name=source_name, external_id=external_id), first=1
    )
    if found:
        return found[0]["id"]
    return octi.add(
        "externalReference",
        {
            "source_name": source_name,
            "external_id": external_id,
            "url": url,
            "description": description[:500],
        },
    )


def is_unknown(name: str | None) -> bool:
    return (name or "").strip().lower() in {"", "unknown", "unknown victim", "undisclosed", "undeclared"}


def ensure_organization(octi: OpenCTI, name: str, description: str) -> str | None:
    clean = (name or "").strip()[:256]
    if is_unknown(clean):
        return None

    def _lookup() -> str:
        for node in octi.nodes("identities", "id name", exact(name=clean), extra='types: ["Organization"]'):
            if (node.get("name") or "").lower() == clean.lower():
                return node["id"]
        return octi.add(
            "identity", {"type": "Organization", "name": clean, "description": description[:1000]}
        )

    return octi.cached(f"org:{clean.lower()}", _lookup)


def ensure_domain(octi: OpenCTI, domain: str) -> str | None:
    value = (domain or "").strip().lower()
    if not value or "." not in value:
        return None

    def _lookup() -> str | None:
        found = octi.nodes(
            "stixCyberObservables", "id", exact(value=value, entity_type="Domain-Name"), first=1
        )
        if found:
            return found[0]["id"]
        created = octi.gql(
            """
            mutation($type: String!, $DomainName: DomainNameAddInput) {
              stixCyberObservableAdd(type: $type, DomainName: $DomainName) { id }
            }
            """,
            {"type": "Domain-Name", "DomainName": {"value": value}},
        )
        return (created.get("stixCyberObservableAdd") or {}).get("id")

    return octi.cached(f"domain:{value}", _lookup)


def load_countries(octi: OpenCTI) -> dict[str, dict]:
    """Index OpenCTI countries by ISO code alias and by name."""
    def _load() -> dict[str, dict]:
        index: dict[str, dict] = {}
        for node in octi.nodes("locations", "id name x_opencti_aliases", first=500,
                               extra='types: ["Country"]'):
            for key in [node.get("name"), *(node.get("x_opencti_aliases") or [])]:
                if key:
                    index[key.lower()] = node
        return index

    return octi.cached("countries", _load)


def actor_key(name: str) -> str:
    text = re.sub(r"\s*\(.*?\)", " ", name.lower()).strip()
    text = re.sub(r"\s+(ransomware\s+|hacking\s+|hacker\s+)?(group|gang|team|collective)$", "", text)
    text = re.sub(r"\s+ransomware$", "", text)
    key = re.sub(r"[^a-z0-9]", "", text).replace("0", "o")
    key = re.sub(r"^lockbit\d*$", "lockbit", key)
    return {"handalahack": "handala"}.get(key, key)


def load_groups(octi: OpenCTI) -> dict[str, str]:
    def _load() -> dict[str, str]:
        groups = octi.nodes("intrusionSets", "id name aliases", first=2000)
        index: dict[str, str] = {}
        for g in groups:
            for alias in g.get("aliases") or []:
                index.setdefault(actor_key(alias), g["id"])
        for g in groups:
            index[actor_key(g["name"])] = g["id"]
        index.pop("", None)
        return index

    return octi.cached("groups", _load)


def resolve_actor(octi: OpenCTI, event: dict[str, Any]) -> str | None:
    name = event.get("actor")
    if not name:
        return None
    groups = load_groups(octi)
    key = actor_key(name)
    if key in groups:
        return groups[key]
    if not key or not event.get("actor_is_group"):
        return None
    clean = re.sub(r"\s+(ransomware\s+)?(group|gang)$", "", name, flags=re.I).strip() or name
    if "(" in clean or len(clean) < 3:
        return None
    groups[key] = octi.add(
        "intrusionSet",
        {
            "name": clean[:128],
            "description": "Named as a threat actor in public VCDB breach reporting. Not independently verified.",
            "confidence": 50,
        },
    )
    return groups[key]


def ensure_vulnerability(octi: OpenCTI, cve: str) -> str:
    def _lookup() -> str:
        found = octi.nodes("vulnerabilities", "id name", exact(name=cve), first=1)
        return found[0]["id"] if found else octi.add("vulnerability", {"name": cve})

    return octi.cached(f"cve:{cve}", _lookup)


def find_attack_pattern(octi: OpenCTI, mitre_id: str) -> dict | None:
    def _lookup() -> dict | None:
        found = octi.nodes("attackPatterns", "id name x_mitre_id", exact(x_mitre_id=mitre_id), first=1)
        return found[0] if found else None

    return octi.cached(f"attack:{mitre_id}", _lookup)


def add_relationship(
    octi: OpenCTI, from_id: str, to_id: str | None, relationship_type: str, description: str | None = None
) -> str | None:
    if not from_id or not to_id or from_id == to_id:
        return None
    payload = {"fromId": from_id, "toId": to_id, "relationship_type": relationship_type, "update": True}
    if description:
        payload["description"] = description
    try:
        return octi.add("stixCoreRelationship", payload)
    except requests.RequestException:
        raise
    except Exception as exc:
        LOG.warning("relationship %s skipped: %s", relationship_type, exc)
        return None


def optional(label: str, fn):
    try:
        return fn()
    except requests.RequestException:
        raise
    except Exception as exc:
        LOG.warning("%s skipped: %s", label, exc)
        return None


def upsert_incident(octi: OpenCTI, payload: dict[str, Any]) -> str:
    body = {**payload, "update": True}
    # Reuse `created` of an earlier import so OpenCTI updates it instead of duplicating.
    for node in octi.nodes("incidents", "id name created", exact(name=payload["name"])):
        if node.get("name") == payload["name"] and node.get("created"):
            body["created"] = node["created"]
            break
    try:
        return octi.add("incident", body)
    except RuntimeError:
        body.pop("incident_type", None)
        body.pop("severity", None)
        return octi.add("incident", body)


# ---------- Normalize sources ----------


def as_list(value: Any) -> list:
    if value in (None, ""):
        return []
    return value if isinstance(value, list) else [value]


def known(values: Any) -> list[str]:
    return [str(v) for v in as_list(values) if v and str(v).lower() != "unknown"]


def blocks(section: Any) -> list[tuple[str, dict]]:
    return [(k, v) for k, v in (section or {}).items() if isinstance(v, dict)]


def to_int(value: Any) -> int | None:
    try:
        return int(value) or None
    except (TypeError, ValueError):
        return None


def vcdb_date(incident: dict[str, Any]) -> str:
    t = (incident.get("timeline") or {}).get("incident") or {}
    year = to_int(t.get("year")) or 1970
    month = min(max(to_int(t.get("month")) or 1, 1), 12)
    day = to_int(t.get("day")) or 1
    try:
        d = datetime(year, month, day)
    except ValueError:
        d = datetime(year, month, 1)
    return d.strftime("%Y-%m-%dT00:00:00.000Z")


def titled(title: str, year: str) -> str:
    return title if re.search(rf"\(.*{year}.*\)$", title) else f"{title} ({year})"


def knowledge_markdown(event: dict[str, Any]) -> str:
    def row(label: str, value: Any) -> list[str]:
        if isinstance(value, list):
            value = ", ".join(value)
        return [f"- **{label}:** {value}"] if value else []

    names = event.get("attack_names") or {}
    techniques = [f"{t} {names.get(t, '')}".strip() for t in event.get("attack_ids") or []]
    records = event.get("records")
    lines = ["## What happened", event.get("summary") or "No public narrative was provided.", ""]
    lines += ["## Victim and context"]
    lines += row("Organization", event.get("victim") or "Unknown")
    lines += row("Country", event.get("country") or "Unknown")
    lines += row("Sector", event.get("sector"))
    lines += row("Domain", event.get("domain"))
    lines += row("Date", event.get("date", "")[:10])
    lines += row("Records / people affected", f"{records:,}" if records else "Unknown")
    lines += ["", "## Attack details"]
    lines += row("Reported actor", event.get("actor_text") or event.get("actor") or "Unknown")
    lines += row("Actor type", event.get("actor_types"))
    lines += row("Motive", event.get("motives"))
    lines += row("Methods", event.get("varieties") or "Not disclosed")
    lines += row("Access vector", event.get("vectors"))
    lines += row("Actions taken", event.get("results"))
    lines += row("Affected assets", event.get("assets"))
    lines += row("Vulnerabilities", event.get("cves"))
    lines += row("ATT&CK (approximate mapping)", techniques or "No technique could be mapped")
    lines += row("Discovered by", event.get("discovery"))
    if event.get("details"):
        lines += row("Technical notes", event["details"])
    if len(event.get("chain") or []) > 1:
        lines += ["", "## Attack sequence"]
        lines += [f"{i}. {step}" for i, step in enumerate(event["chain"], 1)]
    lines += ["", "## Data exposed"]
    lines += row("Data types", event.get("data_classes") or "Not stated")
    lines += row("Disclosure confirmed", event.get("disclosure"))
    lines += ["", "## Sources"]
    if event["key"].startswith("hibp:"):
        lines.append(f"- Source: [Have I Been Pwned]({event['source_url']}), CC BY 4.0")
    else:
        lines.append(f"- Source: [VERIS Community Database]({event['source_url']})")
    if event.get("disclosure_url"):
        lines.append(f"- [Public reporting]({event['disclosure_url']})")
    if event.get("credit"):
        lines.append(f"- Data credit listed by HIBP: {event['credit']}")
    return "\n".join(lines)


def normalize_hibp(item: dict[str, Any]) -> dict[str, Any]:
    title = (item.get("Title") or item.get("Name") or "Unknown breach").strip()
    name = item.get("Name") or title
    date = iso_date(item.get("BreachDate"), item.get("AddedDate"))
    description = strip_html(item.get("Description") or "")
    stealer = bool(item.get("IsStealerLog"))
    aggregate = stealer or bool(item.get("IsMalware"))
    attack_ids = attack_ids_from_text(f"{title} {description}")
    if stealer:
        attack_ids = ["T1056.001"] if not attack_ids else attack_ids
    domain = (item.get("Domain") or "").strip().lower() or None
    victim = None if aggregate or not domain else re.sub(r"\s*\([^)]*\d{4}[^)]*\)$", "", title)
    label = titled(title, year_of(date))
    return {
        "key": f"hibp:{name}",
        "source_name": "Have I Been Pwned",
        "external_id": name,
        "source_url": f"https://haveibeenpwned.com/Breach/{name}",
        "disclosure_url": _first_http_url(item.get("DisclosureUrl")),
        "incident_name": f"HIBP: {label}"[:256],
        "report_name": f"Breach knowledge: {label}"[:256],
        "title": title,
        "summary": description,
        "date": date,
        "victim": victim,
        "domain": domain,
        "records": to_int(item.get("PwnCount")),
        "data_classes": item.get("DataClasses") or [],
        "varieties": ["Stealer logs"] if stealer else [],
        "attack_ids": attack_ids,
        "cves": sorted(set(re.findall(r"CVE-\d{4}-\d{4,}", description))),
        "credit": item.get("Attribution"),
        "incident_type": "ransomware" if "T1486" in attack_ids else "data-leak",
        "confidence": 80 if item.get("IsVerified") else 55,
        "labels": ["data-breach", "hibp"],
    }


def _dedupe(values: list[str]) -> list[str]:
    return list(dict.fromkeys(values))


def normalize_vcdb(item: dict[str, Any]) -> dict[str, Any]:
    plus = item.get("plus") or {}
    incident_id = str(item.get("incident_id"))
    vb = item.get("victim") or {}
    victim = (vb.get("victim_id") or "").strip()
    if is_unknown(victim):
        victim = ""
    date = vcdb_date(item)
    summary = (item.get("summary") or "").strip()

    action = item.get("action") or {}
    methods, vectors, results, notes, cves = [], [], [], [], []
    for category, block in blocks(action):
        varieties = known(block.get("variety"))
        methods.append(f"{category} ({'/'.join(varieties)})" if varieties else category)
        vectors += [v for v in known(block.get("vector")) if v != "Other"]
        results += known(block.get("result"))
        notes += known(block.get("notes"))
        cves += re.findall(r"CVE-\d{4}-\d{4,}", " ".join(map(str, as_list(block.get("cve")))).upper())

    actor_types, motives, actor_names = [], [], []
    for category, block in blocks(item.get("actor")):
        actor_types += [f"{category}: {v}" for v in known(block.get("variety"))] or [category]
        motives += known(block.get("motive"))
        actor_names += [n for n in known(block.get("name")) if not is_unknown(n)]
    external = (item.get("actor") or {}).get("external") or {}
    external_names = [n.strip() for n in known(external.get("name")) if not n.strip().isdigit()]
    actor = external_names[0] if external_names else None

    conf = (item.get("attribute") or {}).get("confidentiality") or {}
    data_rows = [d for d in as_list(conf.get("data")) if isinstance(d, dict)]
    records = to_int(conf.get("data_total")) or max(
        [to_int(d.get("amount")) or 0 for d in data_rows] or [0]
    ) or None

    discovery = [
        v for _, b in blocks(item.get("discovery_method")) for v in known(b.get("variety"))
    ]
    assets = [
        re.sub(r"^[A-Z] - ", "", str(a.get("variety")))
        for a in as_list((item.get("asset") or {}).get("assets"))
        if isinstance(a, dict) and a.get("variety") and not str(a.get("variety")).endswith("Unknown")
    ]
    chain = [
        str(s["summary"]).strip() for s in as_list(plus.get("event_chain"))
        if isinstance(s, dict) and s.get("summary")
    ]

    countries = [c for c in known(vb.get("country")) if len(c) == 2]
    iso = countries[0].upper() if countries else None
    issue = str(plus.get("github") or "")
    label = titled(victim, year_of(date)) if victim else f"Unknown victim ({date[:10]}) #{incident_id[:6]}"

    all_varieties = [v for _, b in blocks(action) for v in known(b.get("variety"))]
    if "Ransomware" in all_varieties:
        incident_type = "ransomware"
    elif set(action) <= {"error"}:
        incident_type = "data-leak"
    else:
        incident_type = "compromise"

    return {
        "key": f"vcdb:{incident_id}",
        "source_name": "VCDB",
        "external_id": incident_id,
        "source_url": (
            f"https://github.com/vz-risk/VCDB/issues/{issue}" if issue.isdigit()
            else f"https://github.com/vz-risk/VCDB/blob/master/data/json/validated/{incident_id}.json"
        ),
        "disclosure_url": _first_http_url(item.get("reference")),
        "incident_name": f"VCDB: {label}"[:256],
        "report_name": f"Breach knowledge: {label} [VCDB]"[:256],
        "title": victim or "Unknown victim",
        "summary": summary or f"Public VERIS-coded incident involving {victim or 'an unnamed victim'}.",
        "date": date,
        "victim": victim or None,
        "country_code": iso,
        "country": country_name(iso) or iso,
        "sector": sector_from_naics(str(vb.get("industry") or "")),
        "records": records,
        "data_classes": _dedupe([v for d in data_rows for v in known(d.get("variety"))]),
        "disclosure": conf.get("data_disclosure"),
        "varieties": methods,
        "vectors": _dedupe(vectors),
        "results": _dedupe(results),
        "assets": _dedupe(assets),
        "details": " ".join(_dedupe(notes))[:1500],
        "chain": chain[:10],
        "discovery": _dedupe(discovery),
        "cves": _dedupe(cves),
        "attack_ids": attack_ids_from_veris(action),
        "actor": actor,
        "actor_text": ", ".join(actor_names),
        "actor_is_group": "Organized crime" in as_list(external.get("variety")),
        "actor_types": actor_types,
        "motives": _dedupe(motives),
        "incident_type": incident_type,
        # OpenCTI only updates an existing object at equal or higher confidence;
        # earlier imports used 70.
        "confidence": 80 if item.get("confidence") == "High" else 70,
        "labels": ["data-breach", "vcdb"],
    }


def disambiguate(events: list[dict[str, Any]]) -> None:
    """Give distinct names to different events that share a victim and year."""
    seen: set[str] = set()
    for event in sorted(events, key=lambda e: (e["date"], e["key"])):
        name = event["incident_name"].lower()
        if name in seen:
            tag = f" {event['date'][:10]} #{event['external_id'][:6]}"
            event["incident_name"] += tag
            event["report_name"] += tag
        seen.add(name)


# ---------- Import ----------

LABEL_COLORS = {
    "data-breach": "#e11d48", "hibp": "#7c3aed", "vcdb": "#0369a1",
    "sector": "#0ea5e9", "data": "#d97706",
}


def labels_for_event(octi: OpenCTI, event: dict[str, Any]) -> list[str]:
    values = list(event["labels"])
    if event.get("sector"):
        values.append(f"sector:{event['sector']}")
    values += [f"data:{d}" for d in data_labels(event.get("data_classes") or [])]
    ids = [ensure_label(octi, v, LABEL_COLORS.get(v.split(":")[0], "#64748b")) for v in values]
    return [i for i in ids if i]


def import_event(octi: OpenCTI, event: dict[str, Any]) -> None:
    event = dict(event)
    label_ids = labels_for_event(octi, event)
    refs = [add_external_ref(
        octi, source_name=event["source_name"], external_id=event["external_id"],
        url=event["source_url"], description=event["incident_name"],
    )]
    if event.get("disclosure_url"):
        disc = optional("disclosure link", lambda: add_external_ref(
            octi, source_name=f"{event['source_name']}-disclosure", external_id=event["external_id"],
            url=event["disclosure_url"], description=f"Public disclosure for {event['title']}",
        ))
        if disc:
            refs.append(disc)

    code = (event.get("country_code") or "").lower()
    country = load_countries(octi).get(code) if code else None
    if country:
        event["country"] = country["name"]
    patterns = [p for t in event.get("attack_ids") or [] if (p := find_attack_pattern(octi, t))]
    event["attack_names"] = {p["x_mitre_id"]: p["name"] for p in patterns}

    card = knowledge_markdown(event)
    payload = {
        "name": event["incident_name"],
        "description": card,
        "first_seen": event["date"],
        "last_seen": event["date"],
        "confidence": event["confidence"],
        "incident_type": event["incident_type"],
        "source": event["source_name"],
        "objectLabel": label_ids,
        "externalReferences": refs,
    }
    if event.get("records"):
        payload["severity"] = severity_from_count(event["records"])
        payload["x_opencti_score"] = score_from_severity(payload["severity"])
    incident_id = upsert_incident(octi, payload)

    related = [incident_id]

    def link(target: str | None, rel: str, note: str | None = None) -> None:
        if not target:
            return
        related.append(target)
        rel_id = add_relationship(octi, incident_id, target, rel, note)
        if rel_id:
            related.append(rel_id)

    if event.get("victim"):
        link(optional("organization", lambda: ensure_organization(
            octi, event["victim"], f"Organization named in public breach knowledge: {event['title']}"
        )), "targets")
    if country:
        link(country["id"], "targets")
    if event.get("domain"):
        link(optional("domain", lambda: ensure_domain(octi, event["domain"])), "related-to")
    link(optional("actor", lambda: resolve_actor(octi, event)), "attributed-to",
         "As named in public VCDB reporting.")
    for cve in event.get("cves") or []:
        link(optional("vulnerability", lambda c=cve: ensure_vulnerability(octi, c)), "targets")
    for p in patterns:
        link(p["id"], "uses", f"Approximate mapping from {event['source_name']} public coding.")

    octi.add("report", {
        "name": event["report_name"],
        "description": card,
        "published": event["date"],
        "report_types": ["threat-report"],
        "confidence": event["confidence"],
        "objectLabel": label_ids,
        "externalReferences": refs,
        "objects": _dedupe(related),
        "update": True,
    })


def collect_events() -> list[dict[str, Any]]:
    events: list[dict[str, Any]] = []
    for flag, name, fetch, norm in (
        ("BREACH_ENABLE_VCDB", "VCDB", fetch_vcdb_incidents, normalize_vcdb),
        ("BREACH_ENABLE_HIBP", "HIBP", fetch_hibp_breaches, normalize_hibp),
    ):
        if not env_bool(flag, True):
            continue
        try:
            items = fetch()
        except Exception as exc:
            LOG.error("%s fetch failed: %s", name, exc)
            continue
        batch = []
        for item in items:
            try:
                batch.append(norm(item))
            except Exception as exc:
                LOG.warning("%s record skipped: %s", name, exc)
        disambiguate(batch)
        events += batch
    # Newest first across both sources.
    events.sort(key=lambda e: e["date"], reverse=True)
    return events


def run_once() -> bool:
    """Return True when more events are waiting and the next batch should follow soon."""
    dry_run = env_bool("BREACH_DRY_RUN", False)
    max_per_run = env_int("BREACH_MAX_PER_RUN", 400)
    events = collect_events()
    LOG.info("Normalized events=%s dry_run=%s", len(events), dry_run)
    if dry_run:
        for event in events[:10]:
            LOG.info("DRY %s | techniques=%s", event["incident_name"], event.get("attack_ids"))
        if events:
            print(knowledge_markdown(events[0]))
        LOG.info("Dry run complete; no OpenCTI writes")
        return False
    if not events:
        raise RuntimeError("No breach events could be loaded")

    octi = OpenCTI()
    ensure_label(octi, "data-breach", "#e11d48")
    load_countries(octi)
    state = load_state()
    if state.get("version") != STATE_VERSION:
        # Re-process events from the earlier format so they gain the missing details.
        LOG.info("Refreshing %s previously imported events", len(state["imported"]))
        state = {"imported": [], "version": STATE_VERSION}
    imported = set(state["imported"])
    pending = [e for e in events if e["key"] not in imported]
    skipped = len(events) - len(pending)
    created = errors = streak = 0
    paused = float(os.getenv("BREACH_WRITE_PAUSE_SEC", "0.05"))
    for event in pending:
        if created >= max_per_run:
            break
        try:
            import_event(octi, event)
            imported.add(event["key"])
            created += 1
            streak = 0
            if created % 25 == 0:
                state["imported"] = sorted(imported)
                save_state(state)
                LOG.info("Progress created=%s skipped=%s", created, skipped)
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
    LOG.info("Run complete created=%s skipped=%s errors=%s remaining=%s",
             created, skipped, errors, remaining)
    if errors and not created:
        raise RuntimeError("Every event in this batch failed")
    return created >= max_per_run and remaining > errors


def main() -> None:
    logging.basicConfig(
        level=os.getenv("CONNECTOR_LOG_LEVEL", "info").upper(),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    once = env_bool("BREACH_RUN_ONCE", False)
    interval = parse_duration_seconds(os.getenv("CONNECTOR_DURATION_PERIOD", "PT12H"))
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
