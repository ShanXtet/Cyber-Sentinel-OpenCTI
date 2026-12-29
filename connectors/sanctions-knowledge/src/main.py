#!/usr/bin/env python3
"""Public sanctions lists → OpenCTI identities for screening and correlation.

Sources (official public lists):
  - US OFAC SDN
  - UN Security Council Consolidated List
  - EU Financial Sanctions Files

Listed parties are stored as Organizations or Individuals with aliases,
programs, and source references. This is knowledge/screening data, not a
tool for evading sanctions.
"""

from __future__ import annotations

import csv
import io
import json
import logging
import os
import time
import xml.etree.ElementTree as ET
from datetime import datetime, timezone
from pathlib import Path
from typing import Any

import requests

LOG = logging.getLogger("sanctions-knowledge")
STATE_PATH = Path(os.getenv("STATE_FILE", "/var/cache/sanctions-knowledge/state.json"))
CACHE_DIR = Path(os.getenv("CACHE_DIR", "/var/cache/sanctions-knowledge"))
DEFAULT_DURATION_SEC = 12 * 3600
USER_AGENT = "Cyber-Sentinel-OpenCTI-sanctions-knowledge/1.0"

OFAC_SDN_URL = os.getenv(
    "OFAC_SDN_URL",
    "https://sanctionslistservice.ofac.treas.gov/api/PublicationPreview/exports/SDN.CSV",
)
OFAC_ALT_URL = os.getenv(
    "OFAC_ALT_URL",
    "https://sanctionslistservice.ofac.treas.gov/api/PublicationPreview/exports/ALT.CSV",
)
UN_XML_URL = os.getenv(
    "UN_SANCTIONS_URL",
    "https://scsanctions.un.org/resources/xml/en/consolidated.xml",
)
EU_CSV_URL = os.getenv(
    "EU_SANCTIONS_URL",
    "https://webgate.ec.europa.eu/fsd/fsf/public/files/csvFullSanctionsList_1_1/content?token=dG9rZW4tMjAxNw",
)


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
    state["imported"] = imported[-80000:]
    STATE_PATH.write_text(json.dumps(state, indent=2), encoding="utf-8")


def clean_field(value: str | None) -> str:
    text = (value or "").strip()
    if text in {"-0-", "-0- ", "n/a", "N/A"}:
        return ""
    return text


def http_get(url: str, timeout: int = 120) -> requests.Response:
    resp = requests.get(
        url,
        headers={"User-Agent": USER_AGENT, "Accept": "*/*"},
        timeout=timeout,
        allow_redirects=True,
    )
    resp.raise_for_status()
    return resp


def cached_bytes(name: str, url: str, timeout: int = 180) -> bytes:
    CACHE_DIR.mkdir(parents=True, exist_ok=True)
    path = CACHE_DIR / name
    max_age = env_int("SANCTIONS_CACHE_HOURS", 20) * 3600
    if path.exists() and path.stat().st_size > 100 and (time.time() - path.stat().st_mtime) < max_age:
        LOG.info("Using cached %s", name)
        return path.read_bytes()
    LOG.info("Downloading %s", name)
    content = http_get(url, timeout=timeout).content
    path.write_bytes(content)
    return content


# ---------- Parsers ----------


def parse_ofac() -> list[dict[str, Any]]:
    sdn = cached_bytes("ofac-sdn.csv", OFAC_SDN_URL).decode("utf-8", errors="replace")
    alt_raw = cached_bytes("ofac-alt.csv", OFAC_ALT_URL).decode("utf-8", errors="replace")
    aliases: dict[str, list[str]] = {}
    for row in csv.reader(io.StringIO(alt_raw)):
        if len(row) < 4:
            continue
        ent = clean_field(row[0])
        alias = clean_field(row[3])
        if ent and alias:
            aliases.setdefault(ent, [])
            if alias not in aliases[ent]:
                aliases[ent].append(alias)
    out: list[dict[str, Any]] = []
    for row in csv.reader(io.StringIO(sdn)):
        if len(row) < 4:
            continue
        ent = clean_field(row[0])
        name = clean_field(row[1])
        sdn_type = clean_field(row[2]).lower()
        program = clean_field(row[3])
        remarks = clean_field(row[11]) if len(row) > 11 else ""
        if not ent or not name:
            continue
        identity_type = "Individual" if sdn_type == "individual" else "Organization"
        extra_labels = []
        if sdn_type == "vessel":
            extra_labels.append("vessel")
        elif sdn_type == "aircraft":
            extra_labels.append("aircraft")
        out.append(
            {
                "key": f"ofac:{ent}",
                "source_name": "OFAC SDN",
                "external_id": ent,
                "source_url": "https://sanctionssearch.ofac.treas.gov/",
                "name": name,
                "identity_type": identity_type,
                "aliases": aliases.get(ent, [])[:25],
                "programs": [p.strip() for p in program.replace("] [", "|").split("|") if p.strip()],
                "country": None,
                "listed_on": None,
                "remarks": remarks,
                "labels": ["sanctions", "ofac-sdn", *extra_labels],
            }
        )
    LOG.info("OFAC SDN parties=%s", len(out))
    return out


def _xml_text(el: ET.Element, tag: str) -> str:
    return clean_field(el.findtext(tag))


def parse_un() -> list[dict[str, Any]]:
    xml_bytes = cached_bytes("un-consolidated.xml", UN_XML_URL, timeout=180)
    root = ET.fromstring(xml_bytes)
    out: list[dict[str, Any]] = []
    individuals = root.find("INDIVIDUALS")
    entities = root.find("ENTITIES")
    if individuals is not None:
        for ind in list(individuals):
            data_id = _xml_text(ind, "DATAID")
            parts = [
                _xml_text(ind, "FIRST_NAME"),
                _xml_text(ind, "SECOND_NAME"),
                _xml_text(ind, "THIRD_NAME"),
                _xml_text(ind, "FOURTH_NAME"),
            ]
            name = " ".join(p for p in parts if p)
            if not data_id or not name:
                continue
            aliases = []
            for alias in ind.findall("INDIVIDUAL_ALIAS"):
                alias_name = _xml_text(alias, "ALIAS_NAME")
                if alias_name and alias_name not in aliases:
                    aliases.append(alias_name)
            nationality = ""
            nat = ind.find("NATIONALITY")
            if nat is not None:
                nationality = _xml_text(nat, "VALUE")
            out.append(
                {
                    "key": f"un:{data_id}",
                    "source_name": "UN Consolidated List",
                    "external_id": data_id,
                    "source_url": "https://www.un.org/securitycouncil/content/un-sc-consolidated-list",
                    "name": name,
                    "identity_type": "Individual",
                    "aliases": aliases[:25],
                    "programs": [_xml_text(ind, "UN_LIST_TYPE")] if _xml_text(ind, "UN_LIST_TYPE") else [],
                    "country": nationality or None,
                    "listed_on": _xml_text(ind, "LISTED_ON") or None,
                    "remarks": _xml_text(ind, "COMMENTS1"),
                    "labels": ["sanctions", "un-sanctions"],
                    "reference": _xml_text(ind, "REFERENCE_NUMBER"),
                }
            )
    if entities is not None:
        for ent in list(entities):
            data_id = _xml_text(ent, "DATAID")
            name = _xml_text(ent, "FIRST_NAME") or _xml_text(ent, "NAME")
            if not data_id or not name:
                continue
            aliases = []
            for alias in ent.findall("ENTITY_ALIAS"):
                alias_name = _xml_text(alias, "ALIAS_NAME")
                if alias_name and alias_name not in aliases:
                    aliases.append(alias_name)
            out.append(
                {
                    "key": f"un:{data_id}",
                    "source_name": "UN Consolidated List",
                    "external_id": data_id,
                    "source_url": "https://www.un.org/securitycouncil/content/un-sc-consolidated-list",
                    "name": name,
                    "identity_type": "Organization",
                    "aliases": aliases[:25],
                    "programs": [_xml_text(ent, "UN_LIST_TYPE")] if _xml_text(ent, "UN_LIST_TYPE") else [],
                    "country": None,
                    "listed_on": _xml_text(ent, "LISTED_ON") or None,
                    "remarks": _xml_text(ent, "COMMENTS1"),
                    "labels": ["sanctions", "un-sanctions"],
                    "reference": _xml_text(ent, "REFERENCE_NUMBER"),
                }
            )
    LOG.info("UN listed parties=%s", len(out))
    return out


def parse_eu() -> list[dict[str, Any]]:
    raw = cached_bytes("eu-sanctions.csv", EU_CSV_URL, timeout=240)
    text = raw.decode("utf-8-sig", errors="replace")
    grouped: dict[str, dict[str, Any]] = {}
    reader = csv.DictReader(io.StringIO(text), delimiter=";")
    for row in reader:
        logical_id = clean_field(row.get("Entity_LogicalId") or row.get("Entity_LogicalID"))
        if not logical_id:
            continue
        whole = clean_field(row.get("NameAlias_WholeName"))
        first = clean_field(row.get("NameAlias_FirstName"))
        last = clean_field(row.get("NameAlias_LastName"))
        name = whole or " ".join(p for p in (first, last) if p)
        subject = clean_field(
            row.get("Entity_SubjectType_ClassificationCode")
            or row.get("Entity_SubjectType")
        ).lower()
        program = clean_field(row.get("Entity_Regulation_Programme") or row.get("Programme"))
        country = clean_field(
            row.get("Address_CountryDescription") or row.get("Citizenship_CountryDescription")
        )
        iso = clean_field(row.get("Address_CountryIso2Code") or row.get("Citizenship_CountryIso2Code")).upper()
        if iso == "00" or country.upper() == "UNKNOWN":
            iso, country = "", ""
        remark = clean_field(row.get("Entity_Remark") or row.get("NameAlias_Remark"))
        listed = clean_field(row.get("Entity_DesignationDate"))
        item = grouped.get(logical_id)
        if item is None:
            identity_type = "Individual" if subject in {"person", "p", "individual"} else "Organization"
            grouped[logical_id] = {
                "key": f"eu:{logical_id}",
                "source_name": "EU Financial Sanctions",
                "external_id": logical_id,
                "source_url": "https://data.europa.eu/data/datasets/consolidated-list-of-persons-groups-and-entities-subject-to-eu-financial-sanctions",
                "name": name,
                "identity_type": identity_type,
                "aliases": [],
                "programs": [program] if program else [],
                "country": country or None,
                "country_code": iso or None,
                "listed_on": listed or None,
                "remarks": remark,
                "labels": ["sanctions", "eu-sanctions"],
            }
            item = grouped[logical_id]
        if name and not item.get("name"):
            item["name"] = name
        elif name and name != item.get("name") and name not in item["aliases"]:
            item["aliases"].append(name)
        if program and program not in item["programs"]:
            item["programs"].append(program)
        if country and not item.get("country"):
            item["country"] = country
            item["country_code"] = iso or None
    out = [item for item in grouped.values() if item.get("name")]
    for item in out:
        item["aliases"] = item["aliases"][:25]
    LOG.info("EU listed parties=%s", len(out))
    return out


def collect_entries() -> list[dict[str, Any]]:
    entries: list[dict[str, Any]] = []
    # Smallest list first so every source shows up early in the backfill.
    sources = (
        ("SANCTIONS_ENABLE_UN", True, parse_un, "UN"),
        ("SANCTIONS_ENABLE_EU", True, parse_eu, "EU"),
        ("SANCTIONS_ENABLE_OFAC", True, parse_ofac, "OFAC"),
    )
    for flag, default, parser, label in sources:
        if not env_bool(flag, default):
            continue
        try:
            entries.extend(parser())
        except Exception as exc:
            LOG.error("%s fetch/parse failed: %s", label, exc)
    return entries


# ---------- OpenCTI ----------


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
        self.countries: dict[str, str] | None = None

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


def ensure_label(octi: OpenCTI, value: str, color: str = "#b45309") -> str | None:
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


def add_external_ref(octi: OpenCTI, entry: dict[str, Any]) -> str | None:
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
                        "values": [entry["source_name"]],
                        "operator": "eq",
                        "mode": "or",
                    },
                    {
                        "key": "external_id",
                        "values": [entry["external_id"]],
                        "operator": "eq",
                        "mode": "or",
                    },
                ],
                "filterGroups": [],
            }
        },
    )
    node = first_edge(data, "externalReferences")
    if node:
        return node.get("id")
    created = octi.gql(
        """
        mutation($input: ExternalReferenceAddInput!) {
          externalReferenceAdd(input: $input) { id }
        }
        """,
        {
            "input": {
                "source_name": entry["source_name"],
                "external_id": entry["external_id"],
                "url": entry.get("source_url"),
                "description": f"{entry['source_name']} listing for {entry['name']}"[:500],
            }
        },
    )
    return (created.get("externalReferenceAdd") or {}).get("id")


def name_filter(name: str) -> dict[str, Any]:
    """Exact-match filter. Free-text `search` fails on long names."""
    return {
        "mode": "and",
        "filters": [{"key": "name", "values": [name], "operator": "eq", "mode": "or"}],
        "filterGroups": [],
    }


def find_identity(octi: OpenCTI, name: str, identity_type: str) -> str | None:
    data = octi.gql(
        """
        query($filters: FilterGroup, $types: [String]) {
          identities(filters: $filters, first: 10, types: $types) {
            edges { node { id name entity_type } }
          }
        }
        """,
        {"filters": name_filter(name[:256]), "types": [identity_type]},
    )
    for edge in ((data.get("identities") or {}).get("edges") or []):
        node = edge.get("node") or {}
        if (node.get("name") or "").lower() == name[:256].lower():
            return node.get("id")
    return None


def find_country(octi: OpenCTI, name: str | None) -> str | None:
    """Match a country by ISO code alias or by name."""
    if not name or name.strip().lower() in {"unknown", "00"} or name.strip() == "na":
        return None
    if octi.countries is None:
        data = octi.gql(
            """
            {
              locations(first: 500, types: ["Country"]) {
                edges { node { id name x_opencti_aliases } }
              }
            }
            """
        )
        index: dict[str, str] = {}
        for edge in ((data.get("locations") or {}).get("edges") or []):
            node = edge.get("node") or {}
            for key in [node.get("name"), *(node.get("x_opencti_aliases") or [])]:
                if key and node.get("id"):
                    index[key.lower()] = node["id"]
        octi.countries = index
    key = name.strip().lower()
    fallback = {
        "türkiye": "tr",
        "turkiye": "tr",
        "iran (islamic republic of)": "ir",
        "democratic people's republic of korea": "kp",
        "state of palestine": "ps",
        "united kingdom of great britain and northern ireland": "gb",
    }.get(key)
    return octi.countries.get(key) or (octi.countries.get(fallback) if fallback else None)


def add_relationship(octi: OpenCTI, from_id: str, to_id: str, relationship_type: str) -> None:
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
        LOG.debug("relationship skipped: %s", exc)


def knowledge_text(entry: dict[str, Any]) -> str:
    aliases = ", ".join(entry.get("aliases") or []) or "None published"
    programs = ", ".join(entry.get("programs") or []) or "Not stated"
    lines = [
        f"Listed party from {entry['source_name']}.",
        f"Type: {entry['identity_type']}",
        f"Programs / regimes: {programs}",
        f"Aliases: {aliases}",
        f"Country / nationality: {entry.get('country') or 'Unknown'}",
        f"Listed on: {entry.get('listed_on') or 'Unknown'}",
        f"Source ID: {entry['external_id']}",
    ]
    if entry.get("reference"):
        lines.append(f"Reference: {entry['reference']}")
    if entry.get("remarks"):
        lines.append(f"Remarks: {entry['remarks'][:1500]}")
    lines.extend(
        [
            "",
            "Use this record to screen names seen in breach victims, vendors, and investigations.",
            "A name match is a lead for analyst review, not automatic legal attribution.",
        ]
    )
    return "\n".join(lines)


def upsert_identity(octi: OpenCTI, entry: dict[str, Any], label_ids: list[str], ext_id: str | None) -> str:
    existing = find_identity(octi, entry["name"], entry["identity_type"])
    payload: dict[str, Any] = {
        "type": entry["identity_type"],
        "name": entry["name"][:256],
        "x_opencti_aliases": [a[:256] for a in entry.get("aliases") or [] if len(a.strip()) >= 2],
        "objectLabel": label_ids,
        "update": True,
    }
    # Keep an existing victim/org description; only write the sanctions card for new parties.
    if not existing:
        payload["description"] = knowledge_text(entry)
    if ext_id:
        payload["externalReferences"] = [ext_id]
    data = octi.gql(
        """
        mutation($input: IdentityAddInput!) {
          identityAdd(input: $input) { id name entity_type }
        }
        """,
        {"input": payload},
    )
    identity_id = (data.get("identityAdd") or {}).get("id") or existing
    if not identity_id:
        raise RuntimeError(f"identityAdd failed for {entry['name']}")
    return identity_id


def upsert_list_report(octi: OpenCTI, source_name: str, count: int, label_ids: list[str]) -> None:
    name = f"Sanctions knowledge: {source_name}"
    published = datetime.now(timezone.utc).strftime("%Y-%m-%dT%H:%M:%S.000Z")
    # OpenCTI identifies a report by name + published date, so keep the original date.
    existing = first_edge(
        octi.gql(
            "query($f: FilterGroup) { reports(filters: $f, first: 1) { edges { node { published } } } }",
            {"f": name_filter(name)},
        ),
        "reports",
    )
    if existing and existing.get("published"):
        published = existing["published"]
    content = "\n".join(
        [
            f"# {name}",
            "",
            f"Public {source_name} listings imported as OpenCTI Organizations and Individuals.",
            f"Parties in the latest parsed file: {count}",
            "",
            "## Where to look",
            "- Entities → Organizations / Individuals, filter label `sanctions`",
            "- Search the listed name from a breach victim, vendor, or investigation",
            "- Dashboard: Sanctions Knowledge",
            "",
            "Name matching supports analyst correlation. Confirm against the official list before any decision.",
        ]
    )
    octi.gql(
        """
        mutation($input: ReportAddInput!) {
          reportAdd(input: $input) { id name }
        }
        """,
        {
            "input": {
                "name": name,
                "description": f"Snapshot of imported {source_name} listings",
                "content": content,
                "published": published,
                "report_types": ["threat-report"],
                "objectLabel": label_ids,
                "update": True,
            }
        },
    )


def import_entry(octi: OpenCTI, entry: dict[str, Any]) -> None:
    colors = {
        "sanctions": "#b45309",
        "ofac-sdn": "#1d4ed8",
        "un-sanctions": "#0f766e",
        "eu-sanctions": "#7c3aed",
        "vessel": "#0369a1",
        "aircraft": "#334155",
    }
    label_ids = []
    for value in entry.get("labels") or ["sanctions"]:
        lid = ensure_label(octi, value, colors.get(value, "#64748b"))
        if lid:
            label_ids.append(lid)
    ext_id = add_external_ref(octi, entry)
    identity_id = upsert_identity(octi, entry, label_ids, ext_id)
    country_id = find_country(octi, entry.get("country_code")) or find_country(octi, entry.get("country"))
    if country_id:
        add_relationship(octi, identity_id, country_id, "located-at")


def run_once() -> bool:
    dry_run = env_bool("SANCTIONS_DRY_RUN", False)
    max_per_run = env_int("SANCTIONS_MAX_PER_RUN", 1500)
    entries = collect_entries()
    LOG.info("Parsed sanctions parties=%s dry_run=%s", len(entries), dry_run)
    counts: dict[str, int] = {}
    for entry in entries:
        counts[entry["source_name"]] = counts.get(entry["source_name"], 0) + 1
    if dry_run:
        for entry in entries[:12]:
            LOG.info(
                "DRY %s | %s | %s | programs=%s",
                entry["source_name"],
                entry["identity_type"],
                entry["name"],
                entry.get("programs"),
            )
        LOG.info("Source counts %s", counts)
        LOG.info("Dry run complete; no OpenCTI writes")
        return False
    if not entries:
        raise RuntimeError("No sanctions lists could be loaded")

    octi = OpenCTI()
    ensure_label(octi, "sanctions", "#b45309")
    state = load_state()
    imported = set(state.get("imported") or [])
    created = 0
    skipped = 0
    errors = 0
    streak = 0
    for entry in entries:
        if created >= max_per_run:
            break
        key = entry["key"]
        if key in imported:
            skipped += 1
            continue
        try:
            import_entry(octi, entry)
            imported.add(key)
            created += 1
            streak = 0
            if created % 50 == 0:
                state["imported"] = list(imported)
                save_state(state)
                LOG.info("Progress created=%s skipped=%s", created, skipped)
        except Exception as exc:
            errors += 1
            streak += 1
            LOG.error("Failed %s: %s", key, exc)
            if streak >= 10:
                LOG.error("Stopping this batch after 10 consecutive failures")
                break
        time.sleep(float(os.getenv("SANCTIONS_WRITE_PAUSE_SEC", "0.03")))

    source_labels = {
        "OFAC SDN": "ofac-sdn",
        "UN Consolidated List": "un-sanctions",
        "EU Financial Sanctions": "eu-sanctions",
    }
    sanction_label = ensure_label(octi, "sanctions", "#b45309")
    for source_name, count in counts.items():
        labels = [x for x in (sanction_label, ensure_label(octi, source_labels.get(source_name, "sanctions"))) if x]
        try:
            upsert_list_report(octi, source_name, count, labels)
        except Exception as exc:
            LOG.warning("list report %s failed: %s", source_name, exc)

    state["imported"] = list(imported)
    state["last_run"] = datetime.now(timezone.utc).isoformat()
    save_state(state)
    remaining = sum(1 for e in entries if e["key"] not in imported)
    LOG.info(
        "Run complete created=%s skipped=%s errors=%s remaining=%s",
        created,
        skipped,
        errors,
        remaining,
    )
    if errors and not created:
        raise RuntimeError("Every entry in this batch failed")
    return created >= max_per_run and remaining > errors


def main() -> None:
    logging.basicConfig(
        level=os.getenv("CONNECTOR_LOG_LEVEL", "info").upper(),
        format="%(asctime)s %(levelname)s %(name)s %(message)s",
    )
    once = env_bool("SANCTIONS_RUN_ONCE", False)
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
