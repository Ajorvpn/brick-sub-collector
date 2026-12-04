"""Brand-free remark + LOCKED Phase-2 URI contract.

Every published line is exactly::

    https://<ip>:443?allowInsecure=1#<url_encoded_clean_remark>

The remark is ``<flag> <Country Name> · Brick <NN>`` built from the *verified*
exit country, so no upstream fragment or brand can survive.
"""

from __future__ import annotations

from typing import Iterable, List, Sequence
from urllib.parse import quote

from .countries import country_label, normalize_country
from .entry_parser import ENTRY_PORT, Entry
from .select import Selected

URI_QUERY = "allowInsecure=1"
REMARK_BRAND = "Brick"


def clean_remark(country: str, index: int) -> str:
    """``<flag> <Country Name> · Brick <NN>`` (e.g. ``🇩🇪 Germany · Brick 01``)."""
    return f"{country_label(country)} · {REMARK_BRAND} {index:02d}"


def build_uri(entry: Entry, country: str, index: int) -> str:
    """Render the locked Phase-2 URI for one selected hop."""
    remark = clean_remark(country, index)
    return (
        f"https://{entry.uri_host}:{ENTRY_PORT}"
        f"?{URI_QUERY}#{quote(remark, safe='')}"
    )


def render_subscription(selected: Sequence[Selected]) -> List[str]:
    """Render selected hops in order, numbered independently per country."""
    counters: dict = {}
    lines: List[str] = []
    for item in selected:
        code = normalize_country(item.country)
        counters[code] = counters.get(code, 0) + 1
        lines.append(build_uri(item.entry, code, counters[code]))
    return lines


def encode_subscription(lines: Iterable[str]) -> str:
    """Plain-text subscription body (newline terminated) used for Base64 output."""
    text = "\n".join(lines)
    if text:
        text += "\n"
    return text
