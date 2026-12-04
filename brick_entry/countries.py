"""Brand-free country metadata for HTTPS entry-hop remarks.

The exit country of every node comes from the verified Cloudflare ``trace``
payload (``loc=<ISO2>``), never from an upstream remark.  This module only maps
that ISO-2 code to the flag emoji and English name used in the published
remark, matching ``brick-vpn``'s ``ServerLocationParser`` conventions
(``<flag> <Country Name> · Brick <NN>``).
"""

from __future__ import annotations

from typing import Dict, List, Tuple

# Countries preferred before anything else, in this exact order.  US is
# appended last by the selector so it can never crowd out European/Asian picks.
COUNTRY_PRIORITY: Tuple[str, ...] = (
    "DE",
    "NL",
    "FR",
    "GB",
    "FI",
    "SE",
    "IT",
    "PL",
    "CH",
    "AT",
    "SG",
    "CA",
)

UNKNOWN_COUNTRY = "ZZ"
UNKNOWN_FLAG = "\U0001F310"
UNKNOWN_NAME = "Other Locations"

# English names for the codes Brick exposes; mirrors brick-vpn's parser table so
# the published remark and the app's country grouping never disagree.
COUNTRY_NAMES: Dict[str, str] = {
    "AE": "United Arab Emirates",
    "AL": "Albania",
    "AM": "Armenia",
    "AR": "Argentina",
    "AT": "Austria",
    "AU": "Australia",
    "BE": "Belgium",
    "BG": "Bulgaria",
    "BR": "Brazil",
    "CA": "Canada",
    "CH": "Switzerland",
    "CL": "Chile",
    "CO": "Colombia",
    "CY": "Cyprus",
    "CZ": "Czech Republic",
    "DE": "Germany",
    "DK": "Denmark",
    "EE": "Estonia",
    "ES": "Spain",
    "FI": "Finland",
    "FR": "France",
    "GB": "United Kingdom",
    "GE": "Georgia",
    "GR": "Greece",
    "HK": "Hong Kong",
    "HR": "Croatia",
    "HU": "Hungary",
    "IE": "Ireland",
    "IL": "Israel",
    "IN": "India",
    "IS": "Iceland",
    "IT": "Italy",
    "JP": "Japan",
    "KZ": "Kazakhstan",
    "KR": "South Korea",
    "LT": "Lithuania",
    "LU": "Luxembourg",
    "LV": "Latvia",
    "MD": "Moldova",
    "MT": "Malta",
    "MX": "Mexico",
    "MY": "Malaysia",
    "NL": "Netherlands",
    "NO": "Norway",
    "NZ": "New Zealand",
    "PA": "Panama",
    "PH": "Philippines",
    "PL": "Poland",
    "PT": "Portugal",
    "QA": "Qatar",
    "RO": "Romania",
    "RS": "Serbia",
    "RU": "Russia",
    "SA": "Saudi Arabia",
    "SE": "Sweden",
    "SG": "Singapore",
    "SI": "Slovenia",
    "SK": "Slovakia",
    "TH": "Thailand",
    "TR": "Turkey",
    "TW": "Taiwan",
    "UA": "Ukraine",
    "US": "United States",
    "VN": "Vietnam",
    "ZA": "South Africa",
}

_COUNTRY_NAMES_UPPER = {code.upper(): name for code, name in COUNTRY_NAMES.items()}


def normalize_country(code: str) -> str:
    """Return an upper-case ISO-2 code, or ``ZZ`` for anything unverifiable."""
    text = (code or "").strip().upper()
    if len(text) != 2 or not text.isalpha() or text == "IR":
        return UNKNOWN_COUNTRY
    return text


def country_name(code: str) -> str:
    """English country name for *code* (the code itself when unmapped)."""
    key = normalize_country(code)
    if key == UNKNOWN_COUNTRY:
        return UNKNOWN_NAME
    return _COUNTRY_NAMES_UPPER.get(key, key)


def country_flag(code: str) -> str:
    """Regional-indicator flag emoji for a two-letter country code."""
    key = normalize_country(code)
    if key == UNKNOWN_COUNTRY:
        return UNKNOWN_FLAG
    return "".join(chr(0x1F1E6 + (ord(ch) - ord("A"))) for ch in key)


def country_label(code: str) -> str:
    """``<flag> <Country Name>`` prefix used by every Brick remark."""
    return f"{country_flag(code)} {country_name(code)}"


def country_order(codes: List[str]) -> List[str]:
    """Priority-first ordering; US last, unknown codes between them."""
    present = {normalize_country(code) for code in codes}
    ordered: List[str] = [code for code in COUNTRY_PRIORITY if code in present]
    others = sorted(
        code for code in present if code not in COUNTRY_PRIORITY and code != "US"
        and code != UNKNOWN_COUNTRY
    )
    ordered.extend(others)
    if "US" in present:
        ordered.append("US")
    return ordered
