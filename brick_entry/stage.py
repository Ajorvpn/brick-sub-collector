"""Stage published artifacts into a fresh directory, by explicit allowlist.

The publish step used to copy the whole ``output/`` directory, so any file
that happened to be there (a stale ``feed.meta.json`` that could not be
removed, a leftover ``.feed.meta.*.tmp``) reached the ``sub`` branch. A
directory copy cannot skip one bad file, so the fix is to copy only the
artifacts a mode is known to produce, into an empty directory.

``feed.meta.json`` is staged only when it describes the feed that is staged
now. Run identity comes from the directory, not from file timestamps: the
workflow gives every run its own empty output directory, so any sidecar in it
was written by this run. A sidecar from an earlier run lives in a different
directory and is never read. Staging still validates the document shape, the
SHA-256 of the raw staged ``sub.txt`` bytes, and that ``generated_at`` equals
this run's ``status.json`` ``updated_at``. File mtime is deliberately NOT used:
copy and checkout operations rewrite it, so it cannot prove freshness.

Usage:
    python3 -m brick_entry.stage check-exit CODE
    python3 -m brick_entry.stage stage OUTPUT_DIR PUBLISH_DIR
"""

from __future__ import annotations

import argparse
import json
import os
import re
import shutil
import sys
from typing import List, Optional

from .feed_meta import META_SCHEMA_VERSION, sha256_file
from .output import FEED_META_NAME, SERVERS_NAME, STATUS_NAME, SUB_NAME

# Exit code the https_entry pipeline returns when the feed is valid but a
# stale sidecar could not be removed. The feed stays publishable without it.
METADATA_ONLY_EXIT = 6

# Every mode that shares this workflow writes these three files. Their absence
# means collection or the primary output write failed; nothing may publish.
REQUIRED_FILES = (SERVERS_NAME, SUB_NAME, STATUS_NAME)

# Produced by the legacy mode (and, for sub_enc.txt, by either mode when a key
# is configured). Staged when present; their absence is normal.
OPTIONAL_FILES = (
    "candidates.txt",
    "candidates_meta.json",
    "sub_enc.txt",
    "servers_xray_frag.txt",
    "sub_xray_frag.txt",
)
OPTIONAL_DIRS = ("countries", "protocols", "operators")

_TIMESTAMP_RE = re.compile(r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$")
_SHA256_RE = re.compile(r"^[0-9a-f]{64}$")


class StagingError(RuntimeError):
    """The publication directory cannot be filled safely."""


def collector_exit_allows_publication(code: int) -> bool:
    """True when *code* still leaves a valid feed to publish.

    Only exit 0 and the metadata-only exit qualify. Any other non-zero code is
    a real collection, verification or primary-output failure.
    """
    return code in (0, METADATA_ONLY_EXIT)


def _is_plain_file(path: str) -> bool:
    """A regular file we wrote ourselves, not a directory or a symlink."""
    return os.path.isfile(path) and not os.path.islink(path)


def _staged_path(publish_dir: str, rel: str) -> str:
    return os.path.join(publish_dir, rel)


def _copy_file(output_dir: str, publish_dir: str, rel: str) -> None:
    os.makedirs(os.path.dirname(_staged_path(publish_dir, rel)) or publish_dir, exist_ok=True)
    shutil.copy2(os.path.join(output_dir, rel), _staged_path(publish_dir, rel))


def _metadata_problem(output_dir: str, publish_dir: str) -> Optional[str]:
    """Return why ``feed.meta.json`` must not be staged, or ``None`` if safe.

    Checks document shape, then proof that the sidecar belongs to the feed and
    the run being staged. "Fresh" cannot be inferred from the digest alone.
    """
    meta_path = os.path.join(output_dir, FEED_META_NAME)
    if not _is_plain_file(meta_path):
        return "not a regular file"

    try:
        with open(meta_path, "r", encoding="utf-8") as handle:
            meta = json.load(handle)
    except (OSError, ValueError):
        return "not valid JSON"
    if not isinstance(meta, dict):
        return "not a JSON object"

    version = meta.get("schema_version")
    if not isinstance(version, int) or isinstance(version, bool) or version != META_SCHEMA_VERSION:
        return "unsupported schema_version"

    generated_at = meta.get("generated_at")
    if not isinstance(generated_at, str) or not _TIMESTAMP_RE.match(generated_at):
        return "missing or invalid generated_at"

    digest = meta.get("feed_sha256")
    if not isinstance(digest, str) or not _SHA256_RE.match(digest):
        return "missing or invalid feed_sha256"

    entry_count = meta.get("entry_count")
    if not isinstance(entry_count, int) or isinstance(entry_count, bool) or entry_count < 0:
        return "missing or invalid entry_count"

    countries = meta.get("country_counts")
    if not isinstance(countries, dict):
        return "missing or invalid country_counts"
    for code, count in countries.items():
        if not isinstance(code, str) or not isinstance(count, int) or isinstance(count, bool):
            return "invalid country_counts entry"

    staged_sub = _staged_path(publish_dir, SUB_NAME)
    if digest != sha256_file(staged_sub):
        return "feed_sha256 does not match the staged sub.txt"

    # The raw bytes match. The sidecar also has to describe THIS run, so its
    # timestamp must be the one status.json records for the same publish.
    # File mtime is not consulted: a copy can set it to anything.
    status_path = os.path.join(output_dir, STATUS_NAME)
    try:
        with open(status_path, "r", encoding="utf-8") as handle:
            status = json.load(handle)
    except (OSError, ValueError):
        return "status.json is not readable JSON"
    if not isinstance(status, dict) or status.get("updated_at") != generated_at:
        return "generated_at does not match this run's status.json"
    return None


def stage_publication(output_dir: str, publish_dir: str) -> List[str]:
    """Fill empty *publish_dir* with the publishable artifacts of *output_dir*.

    Returns the staged paths relative to *publish_dir*, sorted. Raises
    ``StagingError`` when a required artifact is missing, when the feed is not
    readable, or when *publish_dir* is not empty (a fresh directory keeps
    files from an earlier publish out by construction).
    """
    if not os.path.isdir(output_dir):
        raise StagingError(f"no output directory: {output_dir}")

    if os.path.exists(publish_dir):
        if not os.path.isdir(publish_dir):
            raise StagingError(f"publication path is not a directory: {publish_dir}")
        if os.listdir(publish_dir):
            raise StagingError(f"publication directory is not empty: {publish_dir}")
    else:
        os.makedirs(publish_dir)

    missing = [
        name for name in REQUIRED_FILES
        if not _is_plain_file(os.path.join(output_dir, name))
    ]
    if missing:
        raise StagingError("required artifact missing: " + ", ".join(missing))

    for name in REQUIRED_FILES:
        if os.path.getsize(os.path.join(output_dir, name)) == 0:
            raise StagingError(f"required artifact is empty: {name}")

    try:
        with open(os.path.join(output_dir, STATUS_NAME), "r", encoding="utf-8") as handle:
            json.load(handle)
    except (OSError, ValueError) as exc:
        raise StagingError(f"status.json is not valid JSON ({type(exc).__name__})") from exc

    staged: List[str] = []
    for name in REQUIRED_FILES:
        _copy_file(output_dir, publish_dir, name)
        staged.append(name)

    for name in OPTIONAL_FILES:
        if _is_plain_file(os.path.join(output_dir, name)):
            _copy_file(output_dir, publish_dir, name)
            staged.append(name)

    for dirname in OPTIONAL_DIRS:
        root_dir = os.path.join(output_dir, dirname)
        if not os.path.isdir(root_dir):
            continue
        for root, dirnames, filenames in os.walk(root_dir):
            dirnames[:] = sorted(
                name for name in dirnames if not name.startswith(".")
            )
            for filename in sorted(filenames):
                if filename.startswith(".") or not filename.endswith(".txt"):
                    continue
                source = os.path.join(root, filename)
                if not _is_plain_file(source):
                    continue
                rel = os.path.relpath(source, output_dir)
                _copy_file(output_dir, publish_dir, rel)
                staged.append(rel)

    meta_path = os.path.join(output_dir, FEED_META_NAME)
    if os.path.exists(meta_path) or os.path.islink(meta_path):
        problem = _metadata_problem(output_dir, publish_dir)
        if problem is None:
            _copy_file(output_dir, publish_dir, FEED_META_NAME)
            staged.append(FEED_META_NAME)
        else:
            print(
                f"[stage] feed metadata not staged ({problem})",
                file=sys.stderr,
            )

    return sorted(staged)


def main(argv: Optional[List[str]] = None) -> int:
    """Command-line entry point used by the workflow and the tests."""
    parser = argparse.ArgumentParser(prog="python3 -m brick_entry.stage")
    subparsers = parser.add_subparsers(dest="command", required=True)

    check = subparsers.add_parser(
        "check-exit", help="fail unless the collector exit allows publication"
    )
    check.add_argument("code", type=int)

    stage = subparsers.add_parser(
        "stage", help="stage publishable artifacts into an empty directory"
    )
    stage.add_argument("output_dir")
    stage.add_argument("publish_dir")

    args = parser.parse_args(argv)

    if args.command == "check-exit":
        if args.code == 0:
            return 0
        if args.code == METADATA_ONLY_EXIT:
            print(
                "[stage] warning: stale feed metadata could not be removed; "
                "the feed will publish without feed.meta.json",
                file=sys.stderr,
            )
            return 0
        return args.code if 0 < args.code < 256 else 1

    try:
        staged = stage_publication(args.output_dir, args.publish_dir)
    except StagingError as exc:
        print(f"[stage] error: {exc}", file=sys.stderr)
        return 2

    for rel in staged:
        print(f"[stage] staged {rel}")
    return 0


if __name__ == "__main__":
    sys.exit(main())
