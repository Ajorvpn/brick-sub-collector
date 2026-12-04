"""Three sequential live gates for each entry hop, with strict target TLS.

Gate 1 (6s): ``https://www.cloudflare.com/cdn-cgi/trace`` -> 200 + ``loc=<ISO2>``
Gate 2 (15s): ``https://www.gstatic.com/webp/gallery/3.jpg`` -> 304176 bytes and
             ``KB/s (KiB/s) >= BRICK_MIN_KBPS`` (BRICK_MIN_KBPS=40.0 means
             40.0 KB/s = 320 kbps)
Gate 3 (5s each): TG / YT / IG / WA reachability, redirects NOT followed,
             HTTP 200/204/301/302 required on all four.

TLS verification is never disabled: every probe uses :data:`STRICT_TLS`.
"""

from __future__ import annotations

import asyncio
import ssl
import time
from dataclasses import dataclass, field
from typing import Dict, List, Optional, Sequence, Set, Tuple

import aiohttp

from .entry_parser import Entry
from .singbox import allocate_free_ports, build_config, check_config, run_batch

TRACE_URL = "https://www.cloudflare.com/cdn-cgi/trace"
THROUGHPUT_URL = "https://www.gstatic.com/webp/gallery/3.jpg"
THROUGHPUT_BYTES = 304_176

APP_GATES: Tuple[Tuple[str, str], ...] = (
    ("TG", "https://t.me/s/wbnet"),
    ("YT", "https://www.youtube.com/generate_204"),
    ("IG", "https://www.instagram.com/"),
    ("WA", "https://web.whatsapp.com/"),
)

TRACE_TIMEOUT = 6.0
THROUGHPUT_TIMEOUT = 15.0
APP_TIMEOUT = 5.0

APP_PASS_STATUS = frozenset({200, 204, 301, 302})
DEFAULT_MIN_KBPS = 40.0
DEFAULT_CONCURRENCY = 8
DEFAULT_BATCH_SIZE = 64

# Strict target TLS: certificate and hostname verification always on.
STRICT_TLS: ssl.SSLContext = ssl.create_default_context()


@dataclass
class GateResult:
    """Outcome of the three-gate verification for one hop."""

    passed: bool
    reason: str = ""
    loc: str = ""
    exit_ip: str = ""
    kbps: float = 0.0
    trace_ms: float = 0.0
    apps: Set[str] = field(default_factory=set)


@dataclass
class VerifiedEntry:
    """A hop that cleared all gates, with the data needed for selection."""

    entry: Entry
    country: str
    kbps: float
    trace_ms: float


def _proxy_url(port: int) -> str:
    return f"http://127.0.0.1:{port}"


async def _gate_trace(
    session: aiohttp.ClientSession, port: int, timeout: float = TRACE_TIMEOUT
) -> Tuple[Optional[str], str, float]:
    """Gate 1: return ``(loc, exit_ip, elapsed_ms)`` or ``(None, "", 0)``."""
    started = time.monotonic()
    try:
        async with session.get(
            TRACE_URL,
            proxy=_proxy_url(port),
            ssl=STRICT_TLS,
            timeout=aiohttp.ClientTimeout(total=timeout),
            allow_redirects=False,
        ) as response:
            if response.status != 200:
                return None, "", 0.0
            text = await response.text(errors="replace")
    except Exception:
        return None, "", 0.0
    elapsed_ms = max(0.0, (time.monotonic() - started) * 1000.0)
    exit_ip = ""
    loc = ""
    for line in text.splitlines():
        key, _, value = line.strip().partition("=")
        if key == "ip":
            exit_ip = value.strip()
        elif key == "loc":
            loc = value.strip().upper()
    if loc == "IR":
        return None, "", 0.0
    return loc, exit_ip, elapsed_ms


async def _gate_throughput(
    session: aiohttp.ClientSession, port: int, timeout: float = THROUGHPUT_TIMEOUT
) -> Tuple[int, float]:
    """Gate 2: return ``(bytes_received, KB/s)``.

    Throughput is reported in KB/s (KiB/s): ``received / 1024 / elapsed``.
    BRICK_MIN_KBPS=40.0 therefore means 40.0 KB/s (= 320 kbps).
    """
    started = time.monotonic()
    received = 0
    try:
        async with session.get(
            THROUGHPUT_URL,
            proxy=_proxy_url(port),
            ssl=STRICT_TLS,
            timeout=aiohttp.ClientTimeout(total=timeout),
            allow_redirects=False,
        ) as response:
            if response.status != 200:
                return 0, 0.0
            async for chunk in response.content.iter_chunked(16_384):
                received += len(chunk)
                if received >= THROUGHPUT_BYTES:
                    break
    except Exception:
        return received, 0.0
    elapsed = max(0.001, time.monotonic() - started)
    return received, (received / 1024.0) / elapsed


async def _gate_app(
    session: aiohttp.ClientSession,
    port: int,
    url: str,
    timeout: float = APP_TIMEOUT,
) -> bool:
    """Gate 3: one app endpoint; redirects are not followed."""
    try:
        async with session.get(
            url,
            proxy=_proxy_url(port),
            ssl=STRICT_TLS,
            timeout=aiohttp.ClientTimeout(total=timeout),
            allow_redirects=False,
        ) as response:
            return response.status in APP_PASS_STATUS
    except Exception:
        return False


async def run_gates(
    session: aiohttp.ClientSession,
    port: int,
    min_kbps: float = DEFAULT_MIN_KBPS,
) -> GateResult:
    """Run the three sequential gates over one hop's local HTTP inbound."""
    loc, exit_ip, trace_ms = await _gate_trace(session, port)
    if loc is None:
        return GateResult(passed=False, reason="trace_failed")

    received, kbps = await _gate_throughput(session, port)
    if received < THROUGHPUT_BYTES:
        return GateResult(
            passed=False, reason="payload_short", loc=loc, exit_ip=exit_ip
        )
    if kbps < min_kbps:
        return GateResult(
            passed=False, reason="speed_floor", loc=loc, exit_ip=exit_ip, kbps=kbps
        )

    apps: Set[str] = set()
    app_results = await asyncio.gather(
        *(_gate_app(session, port, url) for _, url in APP_GATES)
    )
    for (code, _), ok in zip(APP_GATES, app_results):
        if ok:
            apps.add(code)
    missing = {code for code, _ in APP_GATES} - apps
    if missing:
        return GateResult(
            passed=False,
            reason="apps:" + ",".join(sorted(missing)),
            loc=loc,
            exit_ip=exit_ip,
            kbps=kbps,
            apps=apps,
        )
    return GateResult(
        passed=True,
        reason="ok",
        loc=loc,
        exit_ip=exit_ip,
        kbps=kbps,
        trace_ms=trace_ms,
        apps=apps,
    )


async def verify_entries(
    binary: str,
    entries: Sequence[Entry],
    bind_interface: Optional[str] = None,
    concurrency: int = DEFAULT_CONCURRENCY,
    min_kbps: float = DEFAULT_MIN_KBPS,
    batch_size: int = DEFAULT_BATCH_SIZE,
    session: Optional[aiohttp.ClientSession] = None,
) -> List[VerifiedEntry]:
    """Verify *entries* in bounded, batched sing-box runs."""
    if not entries:
        return []

    from .countries import normalize_country

    verified: List[VerifiedEntry] = []
    semaphore = asyncio.Semaphore(max(1, concurrency))
    own_session = session is None
    if session is None:
        session = aiohttp.ClientSession(
            connector=aiohttp.TCPConnector(limit=max(1, concurrency) * 6)
        )
    try:
        for start in range(0, len(entries), max(1, batch_size)):
            batch = list(entries[start : start + max(1, batch_size)])
            ports = allocate_free_ports(len(batch))
            if len(ports) != len(batch):
                continue
            config = build_config(batch, ports, bind_interface)
            if not await check_config(binary, config):
                print("[entry] sing-box rejected a batch config; skipping it")
                continue
            async with run_batch(binary, config, ports[0]) as running:
                if not running:
                    print("[entry] sing-box batch did not start; skipping it")
                    continue
                async def _one(entry: Entry, port: int) -> None:
                    async with semaphore:
                        result = await run_gates(session, port, min_kbps)
                    if result.passed:
                        verified.append(
                            VerifiedEntry(
                                entry=entry,
                                country=normalize_country(result.loc),
                                kbps=result.kbps,
                                trace_ms=result.trace_ms,
                            )
                        )

                await asyncio.gather(
                    *(_one(batch[idx], port) for idx, port in running)
                )
    finally:
        if own_session:
            await session.close()
    return verified
