"""https_entry orchestration: secret sources -> gates -> quota -> output.

Upstream URLs are read *only* from ``BRICK_ENTRY_SOURCE_URLS`` and are never
logged, written or echoed.  A missing/empty value fails fast (non-zero) with no
fallback to the legacy public sources and no output overwrite.
"""

from __future__ import annotations

import asyncio
import os
import sys
from typing import List, Optional, Sequence, Tuple

import aiohttp

from .entry_parser import parse_entries, split_source_urls
from .feed_meta import (
    StaleFeedMetaError,
    source_revision_from_env,
    write_feed_meta,
)
from .output import DEFAULT_OUTPUT_DIR, output_dir_from_env, write_subscription
from .remark import render_subscription
from .select import (
    DEFAULT_MAX_COUNTRIES,
    DEFAULT_MAX_PER_COUNTRY,
    DEFAULT_MAX_TOTAL,
    DEFAULT_MAX_US,
    select_diverse,
    selection_summary,
)
from .singbox import bind_interface_from_env, find_singbox_binary
from .verify import (
    DEFAULT_BATCH_SIZE,
    DEFAULT_CONCURRENCY,
    DEFAULT_MIN_KBPS,
    verify_entries,
)

MODE_ENV = "BRICK_COLLECTOR_MODE"
MODE_HTTPS_ENTRY = "https_entry"
MODE_LEGACY = "legacy"
DEFAULT_MODE = MODE_HTTPS_ENTRY
VALID_MODES = (MODE_HTTPS_ENTRY, MODE_LEGACY)

SOURCE_URLS_ENV = "BRICK_ENTRY_SOURCE_URLS"

FETCH_TIMEOUT = 20.0

EXIT_MISSING_SOURCES = 2
EXIT_NO_ENTRIES = 3
EXIT_NO_SINGBOX = 4
EXIT_NO_VERIFIED = 5
# A stale sidecar could not be removed: publishing the directory would mix
# metadata for the previous feed with the new one. Nothing is published.
EXIT_STALE_FEED_META = 6

_MODE_ALIASES = {
    "": MODE_HTTPS_ENTRY,
    "https_entry": MODE_HTTPS_ENTRY,
    "https-entry": MODE_HTTPS_ENTRY,
    "entry": MODE_HTTPS_ENTRY,
    "https": MODE_HTTPS_ENTRY,
    "legacy": MODE_LEGACY,
    "reserve": MODE_LEGACY,
}

_MISSING_SOURCE_HELP = (
    "[entry] BRICK_ENTRY_SOURCE_URLS is not set (or is empty).\n"
    "[entry] https_entry mode reads upstream HTTPS subscription URLs ONLY from\n"
    "[entry] that variable / GitHub Actions secret; nothing is hardcoded.\n"
    "[entry] Fix one of:\n"
    "[entry]   * set the repository secret BRICK_ENTRY_SOURCE_URLS, or\n"
    "[entry]   * export BRICK_ENTRY_SOURCE_URLS='https://host/a.txt,https://host/b.txt'\n"
    "[entry]     (comma or newline separated), or\n"
    "[entry]   * run the parked legacy pipeline with BRICK_COLLECTOR_MODE=legacy."
)


def resolve_mode(raw: Optional[str] = None) -> str:
    """Map ``BRICK_COLLECTOR_MODE`` to ``https_entry`` or ``legacy``."""
    value = (raw if raw is not None else os.environ.get(MODE_ENV, "")).strip().lower()
    if value in _MODE_ALIASES:
        return _MODE_ALIASES[value]
    raise ValueError(
        f"Unknown BRICK_COLLECTOR_MODE={value!r}; "
        f"expected one of {', '.join(VALID_MODES)}."
    )


def _env_int(name: str, default: int) -> int:
    raw = (os.environ.get(name) or "").strip()
    if not raw:
        return default
    try:
        return int(raw)
    except ValueError:
        print(f"[entry] Ignoring non-numeric {name}={raw!r}; using {default}.")
        return default


def _env_float(name: str, default: float) -> float:
    raw = (os.environ.get(name) or "").strip()
    if not raw:
        return default
    try:
        return float(raw)
    except ValueError:
        print(f"[entry] Ignoring non-numeric {name}={raw!r}; using {default}.")
        return default


def parse_cli_args(argv: Optional[Sequence[str]] = None) -> Tuple[Optional[int], bool]:
    """Minimal CLI: ``--limit N`` and ``--dry-run`` (both optional)."""
    args = list(sys.argv[1:] if argv is None else argv)
    limit: Optional[int] = None
    dry_run = False
    index = 0
    while index < len(args):
        arg = args[index]
        if arg == "--dry-run":
            dry_run = True
        elif arg == "--limit":
            index += 1
            if index >= len(args):
                raise SystemExit("--limit requires a value")
            try:
                limit = int(args[index])
            except ValueError:
                raise SystemExit(f"--limit expects an integer, got {args[index]!r}")
            if limit <= 0:
                raise SystemExit("--limit must be a positive integer")
        elif arg.startswith("--limit="):
            try:
                limit = int(arg.split("=", 1)[1])
            except ValueError:
                raise SystemExit(f"--limit expects an integer, got {arg!r}")
            if limit <= 0:
                raise SystemExit("--limit must be a positive integer")
        else:
            raise SystemExit(f"Unknown argument: {arg}")
        index += 1
    return limit, dry_run


async def fetch_source_payloads(urls: Sequence[str]) -> List[str]:
    """Fetch every secret source URL; only 200 responses are used.

    URLs are referenced by index in logs so no secret material is printed.
    """
    payloads: List[str] = []
    connector = aiohttp.TCPConnector(limit=8)
    async with aiohttp.ClientSession(connector=connector) as session:
        for index, url in enumerate(urls, start=1):
            try:
                async with session.get(
                    url,
                    timeout=aiohttp.ClientTimeout(total=FETCH_TIMEOUT),
                    allow_redirects=True,
                ) as response:
                    if response.status != 200:
                        print(f"[entry] source #{index}: HTTP {response.status}")
                        continue
                    payloads.append(await response.text(errors="replace"))
            except Exception as exc:  # network failure: report type only
                print(f"[entry] source #{index}: fetch failed ({type(exc).__name__})")
    return payloads


def _print_selection(selected: Sequence) -> None:
    counts = selection_summary(selected)
    print(f"[entry] distinct countries: {len(counts)}")
    for code, count in sorted(counts.items()):
        print(f"[entry]   {code}: {count}")
    if len(counts) < 3:
        print("[entry] warning: fewer than 3 distinct countries verified")


async def run_entry_pipeline(
    limit: Optional[int] = None,
    dry_run: bool = False,
    output_dir: Optional[str] = None,
) -> int:
    """Run the https_entry pipeline; returns a process exit code.

    *output_dir* defaults to ``BRICK_OUTPUT_DIR`` (the workflow's per-run
    directory) and falls back to ``output`` for local runs.
    """
    output_dir = output_dir or output_dir_from_env()

    urls = split_source_urls(os.environ.get(SOURCE_URLS_ENV, ""))
    if not urls:
        print(_MISSING_SOURCE_HELP, file=sys.stderr)
        return EXIT_MISSING_SOURCES

    print(f"[entry] secret sources configured: {len(urls)}")
    payloads = await fetch_source_payloads(urls)
    if not payloads:
        print("[entry] no source returned a payload; nothing to verify.", file=sys.stderr)
        return EXIT_MISSING_SOURCES

    entries, stats = parse_entries(payloads)
    print(
        "[entry] parsed lines={lines} https={https_lines} malformed={malformed} "
        "non_443={non_443_port} rejected_host={rejected_host} "
        "duplicates={duplicates}".format(**stats.as_dict())
    )
    print(f"[entry] sanitized entries: {len(entries)}")
    if limit is not None:
        entries = entries[:limit]
        print(f"[entry] --limit applied: {len(entries)} entr(ies) will be verified")
    if not entries:
        print("[entry] no valid https:// port-443 public entries found.", file=sys.stderr)
        return EXIT_NO_ENTRIES

    binary = find_singbox_binary()
    if not binary:
        print(
            "[entry] sing-box binary not found (set SINGBOX_BIN or install it on PATH).",
            file=sys.stderr,
        )
        return EXIT_NO_SINGBOX

    bind_interface = bind_interface_from_env()
    print(
        "[entry] verifying with sing-box "
        f"(bind_interface={'set' if bind_interface else 'unset'})"
    )
    verified = await verify_entries(
        binary,
        entries,
        bind_interface=bind_interface,
        concurrency=_env_int("BRICK_ENTRY_CONCURRENCY", DEFAULT_CONCURRENCY),
        min_kbps=_env_float("BRICK_MIN_KBPS", DEFAULT_MIN_KBPS),
        batch_size=_env_int("BRICK_ENTRY_BATCH_SIZE", DEFAULT_BATCH_SIZE),
    )
    print(f"[entry] verified (all 3 gates): {len(verified)}")
    if not verified:
        print("[entry] no entry hop passed the live gates.", file=sys.stderr)
        return EXIT_NO_VERIFIED

    selected = select_diverse(
        verified,
        max_per_country=_env_int("BRICK_MAX_PER_COUNTRY", DEFAULT_MAX_PER_COUNTRY),
        max_us=_env_int("BRICK_MAX_US", DEFAULT_MAX_US),
        max_total=_env_int("BRICK_MAX_TOTAL", DEFAULT_MAX_TOTAL),
        max_countries=_env_int("BRICK_MAX_COUNTRIES", DEFAULT_MAX_COUNTRIES),
    )
    if not selected:
        print("[entry] quota selection produced no nodes.", file=sys.stderr)
        return EXIT_NO_VERIFIED

    lines = render_subscription(selected)
    _print_selection(selected)

    if dry_run:
        print(f"[entry] --dry-run: {len(lines)} URI(s) ready (nothing written)")
        return 0

    report = write_subscription(lines, selected, output_dir=output_dir)
    print(
        f"[entry] wrote {report['main_sub_count']} node(s) to "
        f"{output_dir}/servers.txt and {output_dir}/sub.txt (Base64)"
    )

    # Optional sidecar, written after the feed so its digest covers the exact
    # bytes on disk. It reuses the publish timestamp already captured for
    # status.json, so one publish carries one clock reading. A failure here is
    # logged by the writer and never turns a good publish into a bad exit code.
    try:
        meta_path = write_feed_meta(
            output_dir,
            generated_at=report["updated_at"],
            entry_count=len(lines),
            country_counts=selection_summary(selected),
            source_revision=source_revision_from_env(),
        )
    except StaleFeedMetaError as exc:
        # The new feed is valid on disk, but the output directory still holds
        # metadata for the previous feed. Exit 6 is metadata-only: the publish
        # step stages the feed without feed.meta.json and never copies the
        # stale file.
        print(
            f"[entry] stale feed metadata cannot be removed ({exc}); "
            "publishing feed without metadata",
            file=sys.stderr,
        )
        return EXIT_STALE_FEED_META
    if meta_path is None:
        print("[entry] feed published without optional metadata")
    return 0


async def _amain(limit: Optional[int], dry_run: bool) -> int:
    try:
        return await run_entry_pipeline(limit=limit, dry_run=dry_run)
    except Exception as exc:
        print(f"[entry] fatal: {type(exc).__name__}: {exc}", file=sys.stderr)
        return 1


def main(argv: Optional[Sequence[str]] = None) -> int:
    """Synchronous entry point used by ``collector.py`` and local dry runs."""
    limit, dry_run = parse_cli_args(argv)
    return asyncio.run(_amain(limit, dry_run))


__all__ = [
    "DEFAULT_MODE",
    "MODE_ENV",
    "MODE_HTTPS_ENTRY",
    "MODE_LEGACY",
    "SOURCE_URLS_ENV",
    "fetch_source_payloads",
    "main",
    "parse_cli_args",
    "resolve_mode",
    "run_entry_pipeline",
]
