"""Shared constants, protocol classification and Iran-readiness scoring.

Everything here is read-only with respect to the existing Brick VPN codebase:
the collector module is imported, never modified.
"""

from __future__ import annotations

import sys
from pathlib import Path
from typing import Any, Dict, Iterable

_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

import collector  # noqa: E402  (repo-root import after sys.path bootstrap)

MEHDI_REPO_URL = "https://github.com/mehdirzfx/v2ray-sub.git"
USABLE_README_SECTIONS = (
    "Mixed Subscription Links",
    "VLESS Subscription Links",
    "VMess Subscription Links",
    "Trojan Subscription Links",
    "Shadowsocks Subscription Links",
)

TRACE_URL = "https://1.1.1.1/cdn-cgi/trace"
TRACE_TIMEOUT = 4.5
WARMUP_30KB_URL = "https://www.gstatic.com/webp/gallery/1.webp"
WARMUP_30KB_TIMEOUT = 5.5
MIN_30KB_BYTES = 25_000
SPEED_304KB_URL = "https://www.gstatic.com/webp/gallery/3.jpg"
SPEED_304KB_TIMEOUT = 8.0
MIN_304KB_BYTES = 300_000
ZOMBIE_10KB_URL = "https://www.gstatic.com/webp/gallery/1.sm.webp"
ZOMBIE_10KB_TIMEOUT = 6.0
MIN_10KB_BYTES = 10_000
ZOMBIE_HOLD_SEC = 10.0
IPIFY_URL = "https://api.ipify.org"
IPIFY_TIMEOUT = 3.0

BLOCKED_EXIT_COUNTRIES = {"IR", "RU", "CN", "XX"}
IRAN_FRIENDLY_PORTS = {443, 8443, 2053, 2083, 2087, 2096}

# Deterministic Iran survivability table (derived from our inside-Iran wlan0 logs).
_TRANSPORT_BONUS: Dict[str, float] = {
    "vless+reality+tcp": 35.0,
    "vless+tls+ws": 30.0,
    "vmess+tls+ws": 30.0,
    "trojan+tls+ws": 30.0,
    "vless+reality+grpc": 25.0,
    "vless+tls+grpc": 25.0,
    "trojan+tls+grpc": 25.0,
    "vless+tls+tcp": 18.0,
    "trojan+tls+tcp": 18.0,
    "vmess+tls+tcp": 18.0,
    "ss+none+tcp": 10.0,
    "ss+tcp": 10.0,
    "vmess+none+ws": 5.0,
    "vmess+none+tcp": -15.0,
}


def classify_proto_sec_net(node: Any) -> str:
    """Exact ``"{proto}+{sec}+{net}"`` label for a parsed node.

    ``sec`` is ``reality`` only when the node really carries REALITY (VLESS);
    a plain ``security=tls`` node can never be mislabelled as REALITY.
    """
    proto = str(getattr(node, "protocol", "") or "").strip().lower()
    net = str(getattr(node, "network", "") or "tcp").strip().lower()
    if net in ("", "raw"):
        net = "tcp"
    raw_sec = str(getattr(node, "security", "") or "").strip().lower()
    if proto == "ss":
        sec = "none"
    elif proto == "vless" and raw_sec == "reality":
        sec = "reality"
    elif raw_sec == "tls" or bool(getattr(node, "tls_enabled", False)):
        sec = "tls"
    else:
        sec = "none"
    return f"{proto}+{sec}+{net}"


def iran_transport_bonus(proto_sec_net: str, port: int) -> float:
    """Iran-resilience bonus for a transport label plus a friendly-port bonus."""
    key = str(proto_sec_net or "").strip().lower()
    bonus = _TRANSPORT_BONUS.get(key, 0.0)
    try:
        port_int = int(port)
    except (TypeError, ValueError):
        port_int = 0
    if port_int in IRAN_FRIENDLY_PORTS:
        bonus += 10.0
    return bonus


def iran_rarity_bonus(appearance_count: int, in_openray: bool) -> float:
    """Reward genuinely fresh nodes and penalise scraped-to-death ones."""
    try:
        count = int(appearance_count)
    except (TypeError, ValueError):
        count = 0
    if count <= 1:
        bonus = 35.0
    elif count == 2:
        bonus = 25.0
    elif count <= 4:
        bonus = 12.0
    elif count <= 9:
        bonus = 0.0
    else:
        bonus = -20.0
    if in_openray:
        bonus -= 15.0
    return bonus


def compute_pre_score(
    proto_sec_net: str,
    port: int,
    appearance_count: int,
    in_openray: bool,
    tcp_rtt_ms: float,
) -> float:
    """Cheap pre-`sing-box` score used to pick which nodes enter the shards."""
    try:
        rtt = float(tcp_rtt_ms)
    except (TypeError, ValueError):
        rtt = 0.0
    value = (
        iran_transport_bonus(proto_sec_net, port)
        + iran_rarity_bonus(appearance_count, in_openray)
        - min(30.0, max(0.0, rtt) / 100.0)
    )
    return round(value, 2)


def compute_iran_readiness_score(record: Dict[str, Any]) -> float:
    """Iran survivability + measured YouTube-throughput score of a survivor."""
    score = min(120.0, float(record.get("speed_kbps") or 0.0) * 0.25)
    score += iran_transport_bonus(
        str(record.get("proto_sec_net") or ""), int(record.get("port") or 0)
    )
    score += iran_rarity_bonus(
        int(record.get("appearance_count") or 0), bool(record.get("in_openray"))
    )
    score += 15.0 if record.get("exit_ip_consistent", True) else -20.0
    if str(record.get("exit_country") or "").upper() in collector.ALLOWED_COUNTRIES:
        score += 10.0
    score += 15.0 if record.get("zombie_passed", False) else -25.0
    score -= min(20.0, float(record.get("warmup_30kb_ms") or 5000.0) / 300.0)
    return round(score, 2)


def top_counter(counter: Iterable[str], limit: int = 3) -> list:
    """Small helper: most common labels, deterministic tie-break."""
    counts: Dict[str, int] = {}
    for item in counter:
        counts[item] = counts.get(item, 0) + 1
    return [
        name
        for name, _count in sorted(counts.items(), key=lambda kv: (-kv[1], kv[0]))[
            :limit
        ]
    ]
