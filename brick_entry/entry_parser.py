"""Secret-only upstream ingestion: decode, sanitize and filter entry hops.

Upstream payloads arrive exclusively through ``BRICK_ENTRY_SOURCE_URLS``.  They
may be plain text or Base64 (standard or URL-safe).  Everything upstream --
fragments, remarks, query strings, provenance -- is discarded here; only the
public IP literal and the (always 443) port survive.
"""

from __future__ import annotations

import base64
import binascii
import ipaddress
import re
from dataclasses import dataclass
from typing import Dict, Iterable, List, Optional, Tuple
from urllib.parse import urlsplit

ENTRY_PORT = 443

# Inert, never-routed documentation networks (RFC 5737 / RFC 3849).  Offline
# tests and CI fixtures must not contain real third-party addresses, so these
# ranges are accepted as parseable placeholders.  They can never carry traffic
# and are rejected by the live verification gates at runtime.
DOCUMENTATION_NETWORKS = tuple(
    ipaddress.ip_network(net)
    for net in ("192.0.2.0/24", "198.51.100.0/24", "203.0.113.0/24", "2001:db8::/32")
)

CGNAT_NETWORK = ipaddress.ip_network("100.64.0.0/10")

_SPLIT_RE = re.compile(r"[,\n\r]+")
_B64_RE = re.compile(r"^[A-Za-z0-9+/\-_=\s]+$")


@dataclass(frozen=True)
class Entry:
    """One sanitized HTTPS entry hop: a public IP literal on port 443."""

    host: str
    port: int = ENTRY_PORT

    @property
    def key(self) -> Tuple[str, int]:
        return (self.host, self.port)

    @property
    def ip(self) -> ipaddress._BaseAddress:
        return ipaddress.ip_address(self.host)

    @property
    def uri_host(self) -> str:
        """Host as it must appear inside a URI authority (IPv6 bracketed)."""
        return f"[{self.host}]" if self.ip.version == 6 else self.host

    @property
    def server_name(self) -> str:
        """TLS ``server_name`` for the sing-box outbound (bare IP, no brackets)."""
        return self.host


@dataclass
class ParseStats:
    """Brand-free counters describing what the sanitizer discarded."""

    lines: int = 0
    https_lines: int = 0
    malformed: int = 0
    non_443_port: int = 0
    rejected_host: int = 0
    duplicates: int = 0

    def as_dict(self) -> Dict[str, int]:
        return {
            "lines": self.lines,
            "https_lines": self.https_lines,
            "malformed": self.malformed,
            "non_443_port": self.non_443_port,
            "rejected_host": self.rejected_host,
            "duplicates": self.duplicates,
        }


def split_source_urls(raw: str) -> List[str]:
    """Split a comma/newline separated secret value into individual URLs."""
    urls: List[str] = []
    for part in _SPLIT_RE.split(raw or ""):
        candidate = part.strip()
        if not candidate:
            continue
        if not candidate.lower().startswith(("http://", "https://")):
            continue
        urls.append(candidate)
    return urls


def decode_payload(text: str) -> str:
    """Return plain text, transparently decoding Base64/Base64URL payloads."""
    raw = (text or "").strip()
    if not raw:
        return ""
    if "://" in raw or "\n" in raw and not _B64_RE.match(raw):
        return raw
    compact = "".join(raw.split())
    if not compact or not _B64_RE.match(compact):
        return raw
    padded = compact + "=" * (-len(compact) % 4)
    for decoder in (base64.b64decode, base64.urlsafe_b64decode):
        try:
            decoded = decoder(padded.encode("ascii")).decode("utf-8")
        except (binascii.Error, UnicodeDecodeError, ValueError):
            continue
        if "://" in decoded:
            return decoded
    return raw


def is_public_ip(value: "ipaddress._BaseAddress", allow_documentation: bool = False) -> bool:
    """True only for globally routable unicast literals.

    RFC 5737 / RFC 3849 documentation networks are inert placeholders used by
    offline tests/CI fixtures.  They are accepted ONLY when *allow_documentation*
    is explicitly True; production (the default) rejects them.
    """
    if any(value in network for network in DOCUMENTATION_NETWORKS):
        return bool(allow_documentation)
    if value.is_multicast:
        return False
    if isinstance(value, ipaddress.IPv4Address) and value in CGNAT_NETWORK:
        return False
    return bool(value.is_global)


def parse_entry(line: str, allow_documentation: bool = False) -> Tuple[Optional[Entry], str]:
    """Parse one upstream line into an :class:`Entry`.

    Returns ``(entry, "")`` on success or ``(None, reason)`` where *reason* is
    one of ``malformed``, ``non_https``, ``non_443_port``, ``rejected_host``.
    """
    text = (line or "").strip()
    if not text:
        return None, "malformed"
    if not text.lower().startswith("https://"):
        return None, "non_https"
    try:
        parts = urlsplit(text)
    except ValueError:
        return None, "malformed"
    if parts.path not in ("", "/"):
        return None, "malformed"
    if parts.scheme.lower() != "https":
        return None, "non_https"
    if "@" in parts.netloc:
        # Upstream credentials are never carried into a Brick entry.
        return None, "malformed"
    try:
        port = parts.port
    except ValueError:
        return None, "malformed"
    if port is None:
        port = ENTRY_PORT
    if port != ENTRY_PORT:
        return None, "non_443_port"
    host = (parts.hostname or "").strip()
    if not host:
        return None, "malformed"
    try:
        value = ipaddress.ip_address(host)
    except ValueError:
        # Hostnames are rejected: the Phase-2 contract carries IP literals only.
        return None, "rejected_host"
    if not is_public_ip(value, allow_documentation=allow_documentation):
        return None, "rejected_host"
    return Entry(host=value.compressed, port=port), ""


def parse_entries(
    payloads: Iterable[str],
    allow_documentation: bool = False,
) -> Tuple[List[Entry], ParseStats]:
    """Decode, parse and de-duplicate every upstream payload by ``(host, port)``."""
    stats = ParseStats()
    entries: List[Entry] = []
    seen: Dict[Tuple[str, int], Entry] = {}
    for payload in payloads:
        for line in decode_payload(payload).splitlines():
            line = line.strip()
            if not line:
                continue
            stats.lines += 1
            if line.lower().startswith("https://"):
                stats.https_lines += 1
            entry, reason = parse_entry(line, allow_documentation=allow_documentation)
            if entry is None:
                if reason == "non_443_port":
                    stats.non_443_port += 1
                elif reason == "rejected_host":
                    stats.rejected_host += 1
                elif reason == "non_https":
                    stats.malformed += 1
                else:
                    stats.malformed += 1
                continue
            if entry.key in seen:
                stats.duplicates += 1
                continue
            seen[entry.key] = entry
            entries.append(entry)
    return entries, stats


def dedupe_entries(entries: Iterable[Entry]) -> List[Entry]:
    """Preserve first-seen order while dropping repeated ``(host, port)`` pairs."""
    seen: Dict[Tuple[str, int], Entry] = {}
    for entry in entries:
        seen.setdefault(entry.key, entry)
    return list(seen.values())
