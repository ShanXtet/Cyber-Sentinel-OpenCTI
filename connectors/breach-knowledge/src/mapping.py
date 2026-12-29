"""VERIS / public-description mappings used by the breach knowledge connector.

These maps turn public incident coding into MITRE ATT&CK IDs already imported
by the MITRE connector. They describe attacker *methods* for analysis, not
exploit steps.
"""

from __future__ import annotations

# VERIS action.variety / malware.variety / social.variety → ATT&CK
VERIS_TO_ATTACK: dict[str, list[str]] = {
    # Hacking
    "SQLi": ["T1190"],
    "XSS": ["T1059.007"],
    "CSRF": ["T1190"],
    "Path traversal": ["T1190"],
    "Abuse of functionality": ["T1190"],
    "Brute force": ["T1110"],
    "Use of stolen creds": ["T1078"],
    "Buffer overflow": ["T1203"],
    "HTTP request smuggling": ["T1190"],
    "Forced browsing": ["T1190"],
    "Format string": ["T1203"],
    "Fuzzing": ["T1190"],
    "XML injection": ["T1190"],
    "LDAP injection": ["T1190"],
    "Command injection": ["T1059"],
    "OS commanding": ["T1059"],
    "Session fixation": ["T1539"],
    "Session prediction": ["T1539"],
    "Cryptanalysis": ["T1600"],
    "DoS": ["T1498"],
    "Exploit misconfig": ["T1190"],
    "Misconfiguration": ["T1190"],
    "HTTP request splitting": ["T1190"],
    "RCE": ["T1190"],
    # Malware
    "Ransomware": ["T1486"],
    "Backdoor": ["T1543"],
    "Trojan": ["T1204"],
    "RAT": ["T1219"],
    "Spyware/Keylogger": ["T1056.001"],
    "Password dumper": ["T1003"],
    "RAM scraper": ["T1005"],
    "Capture app data": ["T1005"],
    "Adminware": ["T1072"],
    "Downloader": ["T1105"],
    "Exploit kit": ["T1190"],
    "Worm": ["T1210"],
    "Rootkit": ["T1014"],
    "C2": ["T1071"],
    "Scaner": ["T1046"],
    "Spyware": ["T1056"],
    "Client-side attack": ["T1189"],
    # Social
    "Phishing": ["T1566"],
    "Pretexting": ["T1598"],
    "Bribery": ["T1657"],
    "Extortion": ["T1657"],
    "Scam": ["T1566"],
    "Spam": ["T1566.002"],
    "Propaganda": ["T1585"],
    # Error / misuse (kept as learning context; few ATT&CK IDs)
    "Privilege abuse": ["T1078"],
    "Knowledge abuse": ["T1078"],
}

# Light keyword inference for HIBP public descriptions (no dump content).
DESCRIPTION_KEYWORDS: list[tuple[str, list[str]]] = [
    ("ransomware", ["T1486"]),
    ("phishing", ["T1566"]),
    ("sql injection", ["T1190"]),
    ("credential stuffing", ["T1110.004"]),
    ("brute force", ["T1110"]),
    ("malware", ["T1204"]),
    ("zero-day", ["T1190"]),
    ("zero day", ["T1190"]),
    ("supply chain", ["T1195"]),
    ("third-party", ["T1199"]),
]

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


def attack_ids_from_veris(varieties: list[str]) -> list[str]:
    found: list[str] = []
    for variety in varieties:
        for attack_id in VERIS_TO_ATTACK.get(variety, []):
            if attack_id not in found:
                found.append(attack_id)
    return found


def attack_ids_from_text(text: str) -> list[str]:
    blob = (text or "").lower()
    found: list[str] = []
    for keyword, ids in DESCRIPTION_KEYWORDS:
        if keyword in blob:
            for attack_id in ids:
                if attack_id not in found:
                    found.append(attack_id)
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
