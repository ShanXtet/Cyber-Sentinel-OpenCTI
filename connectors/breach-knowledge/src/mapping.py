"""VERIS / public-description mappings used by the breach knowledge connector.

These maps turn public incident coding into MITRE ATT&CK IDs already imported
by the MITRE connector. They describe attacker *methods* for analysis, not
exploit steps.
"""

from __future__ import annotations

import re

# (VERIS action category, variety) → ATT&CK
VERIS_TO_ATTACK: dict[tuple[str, str], list[str]] = {
    ("hacking", "SQLi"): ["T1190"],
    ("hacking", "XSS"): ["T1059.007"],
    ("hacking", "Path traversal"): ["T1190"],
    ("hacking", "Abuse of functionality"): ["T1190"],
    ("hacking", "Forced browsing"): ["T1190"],
    ("hacking", "Brute force"): ["T1110"],
    ("hacking", "Use of stolen creds"): ["T1078"],
    ("hacking", "DoS"): ["T1499"],
    ("malware", "Ransomware"): ["T1486"],
    ("malware", "Backdoor"): ["T1071"],
    ("malware", "C2"): ["T1071"],
    ("malware", "Backdoor or C2"): ["T1071"],
    ("malware", "Trojan"): ["T1204"],
    ("malware", "RAT"): ["T1219"],
    ("malware", "Spyware/Keylogger"): ["T1056.001"],
    ("malware", "Password dumper"): ["T1003"],
    ("malware", "RAM scraper"): ["T1005"],
    ("malware", "Capture stored data"): ["T1005"],
    ("malware", "Downloader"): ["T1105"],
    ("malware", "Worm"): ["T1210"],
    ("malware", "Destroy data"): ["T1485"],
    ("malware", "Modify data"): ["T1565"],
    ("malware", "Packet sniffer"): ["T1040"],
    ("malware", "Client-side attack"): ["T1189"],
    ("misuse", "Privilege abuse"): ["T1078"],
}

VERIS_VECTOR_TO_ATTACK: dict[tuple[str, str], list[str]] = {
    ("hacking", "Partner"): ["T1199"],
    ("hacking", "VPN"): ["T1133"],
    ("malware", "Email attachment"): ["T1566.001"],
    ("malware", "Email link"): ["T1566.002"],
    ("malware", "Software update"): ["T1195"],
}

WEB_VECTORS = {"Web application", "Other network service"}

# Keyword inference for HIBP public descriptions.
DESCRIPTION_KEYWORDS: list[tuple[str, list[str]]] = [
    (r"ransomware", ["T1486"]),
    (r"(?<!v)phish", ["T1566"]),
    (r"\bvishing|voice phishing", ["T1566.004"]),
    (r"sql injection|zero[- ]day|0-day", ["T1190"]),
    (r"credential stuffing", ["T1110.004"]),
    (r"brute[- ]forc", ["T1110"]),
    (r"supply chain", ["T1195"]),
    (r"(compromised|stolen) (employee |staff |support )?(credentials|account)", ["T1078"]),
    (r"extort", ["T1657"]),
]

# Normalise common HIBP and VCDB data classes into shared labels.
DATA_LABELS: dict[str, str] = {
    "credentials": "credentials",
    "api key": "credentials",
    "session key": "credentials",
    "passwords": "credentials",
    "auth tokens": "credentials",
    "medical": "health",
    "health insurance information": "health",
    "personal health data": "health",
    "bank": "financial",
    "payment": "financial",
    "partial credit card data": "financial",
    "credit cards": "financial",
    "bank account numbers": "financial",
    "personal": "personal",
    "sensitive personal": "personal",
    "names": "personal",
    "dates of birth": "personal",
    "physical addresses": "personal",
    "phone numbers": "personal",
    "government issued ids": "government-id",
    "passport numbers": "government-id",
    "social security numbers": "government-id",
    "driver's licenses": "government-id",
    "internal": "internal",
    "private messages": "messages",
    "email messages": "messages",
    "source code": "source-code",
    "secrets": "secrets",
    "classified": "secrets",
}

NAICS_SECTOR: dict[str, str] = {
    "11": "agriculture",
    "21": "mining",
    "22": "utilities",
    "23": "construction",
    "31": "manufacturing",
    "32": "manufacturing",
    "33": "manufacturing",
    "42": "wholesale",
    "44": "retail",
    "45": "retail",
    "48": "transportation",
    "49": "transportation",
    "51": "information",
    "52": "finance",
    "53": "real-estate",
    "54": "professional-services",
    "55": "management",
    "56": "administrative",
    "61": "education",
    "62": "healthcare",
    "71": "arts-entertainment",
    "72": "hospitality",
    "81": "other-services",
    "92": "public-administration",
}

# ISO 3166-1 alpha-2 → English short name used by OpenCTI Datasets countries.
ISO2_COUNTRY: dict[str, str] = {
    "AF": "Afghanistan",
    "AL": "Albania",
    "DZ": "Algeria",
    "AD": "Andorra",
    "AO": "Angola",
    "AR": "Argentina",
    "AM": "Armenia",
    "AU": "Australia",
    "AT": "Austria",
    "AZ": "Azerbaijan",
    "BH": "Bahrain",
    "BD": "Bangladesh",
    "BY": "Belarus",
    "BE": "Belgium",
    "BZ": "Belize",
    "BJ": "Benin",
    "BT": "Bhutan",
    "BO": "Bolivia",
    "BA": "Bosnia and Herzegovina",
    "BW": "Botswana",
    "BR": "Brazil",
    "BN": "Brunei Darussalam",
    "BG": "Bulgaria",
    "KH": "Cambodia",
    "CM": "Cameroon",
    "CA": "Canada",
    "CL": "Chile",
    "CN": "China",
    "CO": "Colombia",
    "CR": "Costa Rica",
    "HR": "Croatia",
    "CU": "Cuba",
    "CY": "Cyprus",
    "CZ": "Czechia",
    "CD": "Democratic Republic of the Congo",
    "DK": "Denmark",
    "DO": "Dominican Republic",
    "EC": "Ecuador",
    "EG": "Egypt",
    "SV": "El Salvador",
    "EE": "Estonia",
    "ET": "Ethiopia",
    "FI": "Finland",
    "FR": "France",
    "GE": "Georgia",
    "DE": "Germany",
    "GH": "Ghana",
    "GR": "Greece",
    "GT": "Guatemala",
    "HN": "Honduras",
    "HK": "Hong Kong",
    "HU": "Hungary",
    "IS": "Iceland",
    "IN": "India",
    "ID": "Indonesia",
    "IR": "Iran",
    "IQ": "Iraq",
    "IE": "Ireland",
    "IL": "Israel",
    "IT": "Italy",
    "JM": "Jamaica",
    "JP": "Japan",
    "JO": "Jordan",
    "KZ": "Kazakhstan",
    "KE": "Kenya",
    "KW": "Kuwait",
    "KG": "Kyrgyzstan",
    "LA": "Laos",
    "LV": "Latvia",
    "LB": "Lebanon",
    "LY": "Libya",
    "LT": "Lithuania",
    "LU": "Luxembourg",
    "MO": "Macao",
    "MY": "Malaysia",
    "MT": "Malta",
    "MX": "Mexico",
    "MD": "Moldova",
    "MN": "Mongolia",
    "ME": "Montenegro",
    "MA": "Morocco",
    "MZ": "Mozambique",
    "MM": "Myanmar",
    "NA": "Namibia",
    "NP": "Nepal",
    "NL": "Netherlands",
    "NZ": "New Zealand",
    "NI": "Nicaragua",
    "NG": "Nigeria",
    "KP": "North Korea",
    "MK": "North Macedonia",
    "NO": "Norway",
    "OM": "Oman",
    "PK": "Pakistan",
    "PS": "Palestine",
    "PA": "Panama",
    "PY": "Paraguay",
    "PE": "Peru",
    "PH": "Philippines",
    "PL": "Poland",
    "PT": "Portugal",
    "PR": "Puerto Rico",
    "QA": "Qatar",
    "RO": "Romania",
    "RU": "Russia",
    "RW": "Rwanda",
    "SA": "Saudi Arabia",
    "SN": "Senegal",
    "RS": "Serbia",
    "SG": "Singapore",
    "SK": "Slovakia",
    "SI": "Slovenia",
    "ZA": "South Africa",
    "KR": "South Korea",
    "ES": "Spain",
    "LK": "Sri Lanka",
    "SD": "Sudan",
    "SE": "Sweden",
    "CH": "Switzerland",
    "SY": "Syria",
    "TW": "Taiwan",
    "TJ": "Tajikistan",
    "TZ": "Tanzania",
    "TH": "Thailand",
    "TN": "Tunisia",
    "TR": "Turkey",
    "TM": "Turkmenistan",
    "UG": "Uganda",
    "UA": "Ukraine",
    "AE": "United Arab Emirates",
    "GB": "United Kingdom",
    "US": "United States",
    "UY": "Uruguay",
    "UZ": "Uzbekistan",
    "VE": "Venezuela",
    "VN": "Vietnam",
    "YE": "Yemen",
    "ZM": "Zambia",
    "ZW": "Zimbabwe",
}


def _as_list(value) -> list[str]:
    if not value:
        return []
    return [str(v) for v in (value if isinstance(value, list) else [value]) if v]


def attack_ids_from_veris(action: dict) -> list[str]:
    found: list[str] = []

    def add(*ids: str) -> None:
        for attack_id in ids:
            if attack_id not in found:
                found.append(attack_id)

    for category, block in (action or {}).items():
        if not isinstance(block, dict):
            continue
        varieties = _as_list(block.get("variety"))
        vectors = _as_list(block.get("vector"))
        results = _as_list(block.get("result"))
        for variety in varieties:
            add(*VERIS_TO_ATTACK.get((category, variety), []))
            if category == "hacking" and variety == "Exploit vuln":
                if "Infiltrate" not in results and "Elevate" in results:
                    add("T1068")
                elif "VPN" in vectors:
                    add("T1133")
                else:
                    add("T1190")
            elif category == "hacking" and variety == "Exploit misconfig" and WEB_VECTORS & set(vectors):
                add("T1190")
            elif (category, variety) == ("social", "Phishing"):
                add("T1566.004" if "Phone" in vectors else "T1566")
            elif (category, variety) == ("social", "Pretexting"):
                add("T1598.004" if "Phone" in vectors else "T1598")
            elif (category, variety) == ("social", "Extortion"):
                add("T1657")
        for vector in vectors:
            add(*VERIS_VECTOR_TO_ATTACK.get((category, vector), []))
    return found


def attack_ids_from_text(text: str) -> list[str]:
    blob = (text or "").lower()
    found: list[str] = []
    for pattern, ids in DESCRIPTION_KEYWORDS:
        if re.search(pattern, blob):
            found.extend(i for i in ids if i not in found)
    return found


def data_labels(classes: list[str]) -> list[str]:
    found: list[str] = []
    for item in classes:
        label = DATA_LABELS.get(str(item).lower())
        if label and label not in found:
            found.append(label)
    return found


def sector_from_naics(industry: str | None) -> str | None:
    if not industry:
        return None
    digits = "".join(ch for ch in str(industry) if ch.isdigit())
    if len(digits) < 2:
        return None
    return NAICS_SECTOR.get(digits[:2])


def country_name(iso2: str | None) -> str | None:
    if not iso2:
        return None
    code = iso2.strip().upper()
    if code in {"", "UNKNOWN", "UN"}:
        return None
    return ISO2_COUNTRY.get(code)
