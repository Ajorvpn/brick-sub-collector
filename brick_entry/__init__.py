"""Secret-backed HTTPS entry-hop pipeline (Phase 1) for the Brick collector.

Default collector mode is ``https_entry`` (see ``BRICK_COLLECTOR_MODE``); the
legacy public-source pipeline stays parked and selectable with
``BRICK_COLLECTOR_MODE=legacy``.
"""

from .pipeline import (
    DEFAULT_MODE,
    MODE_ENV,
    MODE_HTTPS_ENTRY,
    MODE_LEGACY,
    SOURCE_URLS_ENV,
    fetch_source_payloads,
    parse_cli_args,
    resolve_mode,
    run_entry_pipeline,
)

__all__ = [
    "DEFAULT_MODE",
    "MODE_ENV",
    "MODE_HTTPS_ENTRY",
    "MODE_LEGACY",
    "SOURCE_URLS_ENV",
    "fetch_source_payloads",
    "parse_cli_args",
    "resolve_mode",
    "run_entry_pipeline",
]
