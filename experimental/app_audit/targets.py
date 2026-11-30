"""Verified Iran-demand targets, strict classifiers and 30s stream metrics.

Every URL/constant here was verified live from a normal outside-Iran route
during Phase 0 (no ``wlan0`` probing, no proxy involved). Parsers and metrics
are pure and deterministic so they can be unit-tested fully offline.
"""

from __future__ import annotations

import html as html_lib
import re
from typing import Any, Dict, List, Sequence, Tuple

# Realistic desktop Chrome headers: WhatsApp/Instagram answer 400/403 without
# a believable browser fingerprint, which would masquerade as a proxy failure.
BROWSER_HEADERS: Dict[str, str] = {
    "User-Agent": (
        "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 "
        "(KHTML, like Gecko) Chrome/131.0.0.0 Safari/537.36"
    ),
    "Accept": (
        "text/html,application/xhtml+xml,application/xml;q=0.9,"
        "image/avif,image/webp,*/*;q=0.8"
    ),
    "Accept-Language": "en-US,en;q=0.9",
    "Upgrade-Insecure-Requests": "1",
    "Sec-Fetch-Dest": "document",
    "Sec-Fetch-Mode": "navigate",
    "Sec-Fetch-Site": "none",
    "Sec-Fetch-User": "?1",
}

TG_CHANNEL_URL = "https://t.me/s/wbnet"
TG_API_URL = "https://api.telegram.org/"
TG_DC_HOST = "149.154.167.50"
TG_DC_PORT = 443
TG_MEDIA_MAX_BYTES = 1_500_000
# ``t.me/s/wbnet`` currently serves ~25 KB ``.jpg`` photos on cdn4.telesco.pe,
# so a single-file floor rejects healthy nodes. The probe aggregates up to
# ``TG_MEDIA_MAX_FILES`` distinct channel files instead.
TG_MEDIA_MIN_BYTES = 50_000
TG_MEDIA_MAX_FILES = 6

YT_204_URL = "https://www.youtube.com/generate_204"
YT_WATCH_URL = "https://m.youtube.com/watch?v=jNQXAC9IVRw"
YT_THUMB_URL = "https://i.ytimg.com/vi/jNQXAC9IVRw/hqdefault.jpg"
YT_WATCH_VIDEO_ID = "jNQXAC9IVRw"

# Verified 2026-11-29: HTTP/2 200, content-length 66,660,837, accept-ranges.
GOOGLE_STREAM_URL = "https://dl.google.com/go/go1.21.13.linux-amd64.tar.gz"
GOOGLE_STREAM_MIN_BYTES = 15_000_000

IG_PROFILE_URL = "https://www.instagram.com/nasa/"
# Verified 2026-11-29: HTTP 200, 308,793 bytes, static.cdninstagram.com.
IG_CDN_ASSET_URL = "https://static.cdninstagram.com/rsrc.php/v4/ym/r/vO5wV-aroEg.js"
IG_CDN_MIN_BYTES = 5_000

WA_WEB_URL = "https://web.whatsapp.com/"
TRACE_URL = "https://1.1.1.1/cdn-cgi/trace"
IPDATA_URL = "https://ipdata.co/me"
WHATISMYIP_URL = "https://whatismyipaddress.com/"

BLOCKED_EXIT_COUNTRIES = {"IR", "RU", "CN", "XX"}

TIER_RANK: Dict[str, int] = {"PLATINUM": 3, "GOLD": 2, "PARTIAL": 1, "FAIL": 0}

# Only real Telegram media CDN hosts: telegram.org emoji/static assets are
# deliberately not CDN media and must never be picked for the download test.
_TG_MEDIA_URL_RE = re.compile(
    r"https?://(?:cdn[0-9]*\.telesco\.pe|cdn[0-9]*\.cdn-telegram\.org|"
    r"cdn-telegram\.org)/[^\s\"'<>\\]+",
    re.IGNORECASE,
)

_YT_BOT_MARKERS = (
    "confirm you're not a bot",
    "confirm you\u0027re not a bot",
    "sign in to confirm",
    "login_required",
    "www.youtube.com/signin",
    "accounts.google.com/signin",
    "consent.youtube.com",
)

_IG_LOGIN_MARKERS = (
    "accounts/login",
    "loginform",
    "login_and_signup_page",
    "you must log in",
)
_IG_RATE_MARKERS = ("please wait a few minutes", "rate limit", "too many requests")

_CF_MARKERS = (
    "just a moment...",
    "cf-challenge",
    "challenge-platform",
    "attention required",
)


def _decode_html(raw: str) -> str:
    """Unescape entities and JSON-style ``\\/`` before URL mining."""
    return html_lib.unescape(raw or "").replace("\\/", "/")


def extract_telegram_media_urls(html: str) -> List[str]:
    """Real ``cdn*.telesco.pe`` / ``cdn-telegram.org`` media URLs, videos first."""
    text = _decode_html(html)
    ordered: List[str] = []
    seen: set[str] = set()
    for match in _TG_MEDIA_URL_RE.finditer(text):
        url = match.group(0).rstrip(").,;'\"")
        if url and url not in seen:
            seen.add(url)
            ordered.append(url)
    videos = [
        url
        for url in ordered
        if ".mp4" in url.lower() or "/video/" in url.lower()
    ]
    photos = [url for url in ordered if url not in videos]
    return videos + photos


def classify_youtube_watch(status: int, html: str) -> str:
    """``CLEAN`` / ``BOT_WALL`` / ``BLOCKED`` for a mobile watch page."""
    body = html or ""
    low = body.lower()
    bot_marked = any(marker in low for marker in _YT_BOT_MARKERS)
    if status == 200 and bot_marked:
        return "BOT_WALL"
    if status == 200 and ("videodetails" in low or YT_WATCH_VIDEO_ID in body):
        return "CLEAN"
    return "BLOCKED"


def classify_instagram_profile(status: int, location: str, html: str) -> str:
    """``CLEAN`` / ``LOGIN_WALL`` / ``BLOCKED`` for an unauthenticated profile."""
    loc = (location or "").lower()
    low = (html or "").lower()
    if status in (403, 429):
        return "BLOCKED"
    if status in (301, 302, 303, 307, 308):
        return "LOGIN_WALL" if "login" in loc else "BLOCKED"
    if status != 200:
        return "BLOCKED"
    if any(marker in low for marker in _IG_RATE_MARKERS):
        return "BLOCKED"
    if any(marker in low for marker in _IG_LOGIN_MARKERS):
        return "LOGIN_WALL"
    return "CLEAN"


def classify_whatismyip(status: int, headers: Dict[str, str], html: str) -> str:
    """``CLEAN`` / ``CF_CHALLENGE`` / ``FAIL`` for whatismyipaddress.com."""
    lowered = {
        str(key).lower(): str(value).lower() for key, value in (headers or {}).items()
    }
    low = (html or "").lower()
    if "challenge" in lowered.get("cf-mitigated", ""):
        return "CF_CHALLENGE"
    if any(marker in low for marker in _CF_MARKERS):
        return "CF_CHALLENGE"
    if status == 200:
        return "CLEAN"
    return "FAIL"


def _cum_at(points: Sequence[Tuple[float, int]], moment: float) -> float:
    """Linearly interpolated cumulative byte count at *moment*."""
    if not points:
        return 0.0
    if moment <= points[0][0]:
        return float(points[0][1])
    if moment >= points[-1][0]:
        return float(points[-1][1])
    for (t1, b1), (t2, b2) in zip(points, points[1:]):
        if t1 <= moment <= t2:
            if t2 <= t1:
                return float(b2)
            frac = (moment - t1) / (t2 - t1)
            return float(b1) + float(b2 - b1) * frac
    return float(points[-1][1])


def _window_kbps(
    points: Sequence[Tuple[float, int]], start: float, end: float
) -> float:
    span = float(end) - float(start)
    if span <= 0.0:
        return 0.0
    delta = _cum_at(points, end) - _cum_at(points, start)
    if delta <= 0.0:
        return 0.0
    return delta / 1024.0 / span


def compute_stream_stability(
    samples: List[Tuple[float, int]],
    min_sustained_kbps: float = 200.0,
    max_stall_limit_s: float = 3.0,
    min_decay_ratio: float = 0.40,
    min_total_bytes: int = 3_000_000,
) -> Dict[str, Any]:
    """Strict 30-second stream verdict from ``(elapsed_s, cumulative_bytes)``."""
    clean: List[Tuple[float, int]] = []
    for item in samples or []:
        try:
            elapsed = float(item[0])
            cumulative = int(item[1])
        except (TypeError, ValueError, IndexError):
            continue
        if elapsed < 0.0 or cumulative < 0:
            continue
        if clean and elapsed < clean[-1][0]:
            continue
        if clean and elapsed == clean[-1][0]:
            clean[-1] = (elapsed, max(clean[-1][1], cumulative))
            continue
        clean.append((elapsed, cumulative))

    if len(clean) < 2:
        return {
            "total_bytes": 0,
            "duration_s": 0.0,
            "sustained_kbps": 0.0,
            "first_10s_kbps": 0.0,
            "last_10s_kbps": 0.0,
            "decay_ratio": 0.0,
            "max_stall_sec": 0.0,
            "samples": len(clean),
            "stable_pass": False,
        }

    t0, b0 = clean[0]
    t1, b1 = clean[-1]
    duration = max(0.0, t1 - t0)
    total_bytes = max(0, b1 - b0)
    sustained = total_bytes / 1024.0 / duration if duration > 0.0 else 0.0

    first_end = min(t1, t0 + 10.0)
    first_kbps = _window_kbps(clean, t0, first_end)
    last_start = max(t0, t1 - 10.0)
    last_kbps = _window_kbps(clean, last_start, t1)
    decay = round(last_kbps / first_kbps, 2) if first_kbps > 0.0 else 0.0

    max_stall = 0.0
    run_span = 0.0
    previous_t, previous_b = clean[0]
    for current_t, current_b in clean[1:]:
        delta_t = max(0.0, current_t - previous_t)
        if current_b <= previous_b:
            run_span += delta_t
            if run_span > max_stall:
                max_stall = run_span
        else:
            run_span = 0.0
        previous_t, previous_b = current_t, current_b

    stable = bool(
        total_bytes >= int(min_total_bytes)
        and sustained >= float(min_sustained_kbps)
        and max_stall <= float(max_stall_limit_s)
        and decay >= float(min_decay_ratio)
    )

    return {
        "total_bytes": int(total_bytes),
        "duration_s": round(duration, 2),
        "sustained_kbps": round(sustained, 1),
        "first_10s_kbps": round(first_kbps, 1),
        "last_10s_kbps": round(last_kbps, 1),
        "decay_ratio": decay,
        "max_stall_sec": round(max_stall, 2),
        "samples": len(clean),
        "stable_pass": stable,
    }


def assign_tier(result: Dict[str, Any]) -> Tuple[str, List[str]]:
    """Strict ``(tier, fail_reasons)`` verdict for one audited node."""
    reasons: List[str] = []
    if not result.get("trace_ok"):
        reasons.append("trace_blocked_exit")
    if not result.get("tg_ok"):
        reasons.append("tg_channel_fail")
    if not result.get("tg_media_ok"):
        reasons.append("tg_media_fail")
    if not result.get("tg_api_ok"):
        reasons.append("tg_api_fail")
    if not result.get("tg_dc_tcp_ok"):
        reasons.append("tg_dc_tcp_fail")
    yt_watch = str(result.get("yt_watch") or "BLOCKED").upper()
    if yt_watch == "BOT_WALL":
        reasons.append("yt_bot_wall")
    elif yt_watch != "CLEAN":
        reasons.append("yt_blocked")
    if not result.get("yt_thumb_ok"):
        reasons.append("yt_thumb_fail")
    if not result.get("stream_stable_pass"):
        reasons.append("stream_not_stable")
    ig_profile = str(result.get("ig_profile") or "BLOCKED").upper()
    if ig_profile not in ("CLEAN", "LOGIN_WALL"):
        reasons.append("ig_profile_blocked")
    if not result.get("ig_cdn_ok"):
        reasons.append("ig_cdn_fail")
    if not result.get("wa_ok"):
        reasons.append("wa_fail")
    if not result.get("ipdata_ok"):
        reasons.append("ipdata_fail")

    # Only core reachability/transport failures disqualify a node outright:
    # a dead or blocked exit, an unstable 30-second stream, or no raw
    # Telegram DC tunnel. Every remaining failure is a degraded-but-usable
    # app check, so it lands in PARTIAL (Tier B) instead of FAIL.
    if (
        not result.get("trace_ok")
        or not result.get("stream_stable_pass")
        or not result.get("tg_dc_tcp_ok")
    ):
        return "FAIL", reasons
    if not reasons:
        return "PLATINUM", []
    if reasons == ["yt_bot_wall"]:
        return "GOLD", reasons
    return "PARTIAL", reasons


def compute_audit_score(result: Dict[str, Any]) -> float:
    """Composite 0-100 score: hard app gates weigh more than soft signals."""
    score = 0.0
    if result.get("trace_ok"):
        score += 12.0
    if result.get("tg_ok"):
        score += 8.0
    if result.get("tg_media_ok"):
        score += 8.0
    if result.get("tg_api_ok"):
        score += 4.0
    if result.get("tg_dc_tcp_ok"):
        score += 12.0
    yt_watch = str(result.get("yt_watch") or "").upper()
    if yt_watch == "CLEAN":
        score += 10.0
    elif yt_watch == "BOT_WALL":
        score += 4.0
    if result.get("yt_thumb_ok"):
        score += 4.0
    if result.get("stream_stable_pass"):
        score += 14.0
    else:
        score += min(8.0, float(result.get("stream_kbps") or 0.0) / 50.0)
    ig_profile = str(result.get("ig_profile") or "").upper()
    if ig_profile == "CLEAN":
        score += 6.0
    elif ig_profile == "LOGIN_WALL":
        score += 3.0
    if result.get("ig_cdn_ok"):
        score += 6.0
    if result.get("wa_ok"):
        score += 6.0
    if result.get("ipdata_ok"):
        score += 5.0
    wim = str(result.get("whatismyip") or "").upper()
    if wim == "CLEAN":
        score += 5.0
    elif wim == "CF_CHALLENGE":
        score += 2.0
    return round(min(100.0, score), 2)
