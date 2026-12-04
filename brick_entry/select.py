"""Country-quota diversity selection with the anti-US-flood ordering.

Rules (all env-tunable):
  * ``BRICK_MAX_PER_COUNTRY`` per country (default 5);
  * ``US`` is strictly capped at ``BRICK_MAX_US`` (default 2) and ordered last;
  * ``BRICK_MAX_TOTAL`` overall (default 30);
  * at most ``BRICK_MAX_COUNTRIES`` distinct countries (default 10), targeted
    at 3..10 where enough verified hops exist;
  * within a country, fastest (highest measured kbps) first.
"""

from __future__ import annotations

from dataclasses import dataclass
from typing import Dict, List, Sequence

from .countries import (
    COUNTRY_PRIORITY,
    UNKNOWN_COUNTRY,
    country_order,
    normalize_country,
)
from .verify import VerifiedEntry

DEFAULT_MAX_PER_COUNTRY = 5
DEFAULT_MAX_US = 2
DEFAULT_MAX_TOTAL = 30
DEFAULT_MAX_COUNTRIES = 10
MIN_TARGET_COUNTRIES = 3


@dataclass
class Selected:
    """One hop chosen for publication, with its per-country remark index."""

    country: str
    verified: VerifiedEntry
    index: int

    @property
    def entry(self):
        return self.verified.entry


def _speed_key(item: VerifiedEntry):
    return (-item.kbps, item.trace_ms)


def select_diverse(
    verified: Sequence[VerifiedEntry],
    max_per_country: int = DEFAULT_MAX_PER_COUNTRY,
    max_us: int = DEFAULT_MAX_US,
    max_total: int = DEFAULT_MAX_TOTAL,
    max_countries: int = DEFAULT_MAX_COUNTRIES,
) -> List[Selected]:
    """Pick a balanced, non-US-flooded final set."""
    groups: Dict[str, List[VerifiedEntry]] = {}
    for item in verified:
        code = normalize_country(item.country)
        groups.setdefault(code, []).append(item)
    for code in groups:
        groups[code].sort(key=_speed_key)

    known = [code for code in groups if code != UNKNOWN_COUNTRY]
    if not known:
        order = [UNKNOWN_COUNTRY] if UNKNOWN_COUNTRY in groups else []
    else:
        order = country_order(known)
    order = order[: max(0, max_countries)]

    selected: List[Selected] = []
    for code in order:
        cap = max_us if code == "US" else max_per_country
        if cap <= 0:
            continue
        index = 0
        for item in groups[code]:
            if len(selected) >= max_total or index >= cap:
                break
            index += 1
            selected.append(Selected(country=code, verified=item, index=index))
        if len(selected) >= max_total:
            break
    return selected


def selection_summary(selected: Sequence[Selected]) -> Dict[str, int]:
    """Ordered per-country counts for logging/summaries (no hosts)."""
    counts: Dict[str, int] = {}
    for item in selected:
        counts[item.country] = counts.get(item.country, 0) + 1
    return counts


__all__ = [
    "COUNTRY_PRIORITY",
    "Selected",
    "select_diverse",
    "selection_summary",
]
