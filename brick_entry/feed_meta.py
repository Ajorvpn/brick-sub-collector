"""Optional feed metadata sidecar: ``output/feed.meta.json``.

The file describes the ``sub.txt`` bytes that were just published so a client
can show *when* the feed was produced. It is advisory only: the feed URL,
the feed bytes and the acceptance rules are identical with or without it. A
metadata failure must therefore never truncate or delete an otherwise valid
feed; a plain write failure is reported, not raised, so the feed still ships.

The one exception is a stale sidecar that cannot be removed. It cannot be
repaired from this module, so ``write_feed_meta`` raises
``StaleFeedMetaError``. The caller exits 6 and the publish step stages the
feed without that file, so no metadata for the previous feed is published.

``feed_sha256`` is the SHA-256 of the exact bytes on disk in ``sub.txt``
(Base64 ASCII, no trailing newline, no trimming), read back from the written
file. It is never rebuilt from parsed entries or from the decoded text.

SPDX-License-Identifier: GPL-3.0-or-later
"""

from __future__ import annotations

import hashlib
import json
import os
import re
import tempfile
from typing import Any, Dict, Mapping, Optional

from .output import FEED_META_NAME, SUB_NAME

# Only document shape 1 exists. A client that sees another value ignores the
# whole document instead of guessing which fields changed.
META_SCHEMA_VERSION = 1

# The collector SOURCE commit, never the throwaway publish-branch commit that
# the workflow creates with ``git init``. Absence is normal outside CI.
SOURCE_REVISION_ENV = "GITHUB_SHA"

_SOURCE_REVISION_RE = re.compile(r"^[0-9a-f]{40}$")


def sha256_file(path: str) -> str:
    """Return the lowercase hex SHA-256 of a file's exact bytes."""
    digest = hashlib.sha256()
    with open(path, "rb") as handle:
        for chunk in iter(lambda: handle.read(65536), b""):
            digest.update(chunk)
    return digest.hexdigest()


def source_revision_from_env(env: Optional[Mapping[str, str]] = None) -> Optional[str]:
    """Return the collector source commit, or ``None`` when no valid value exists.

    A missing, empty or non-40-hex value yields ``None`` so the caller omits
    the field. A fabricated, truncated or ``"unknown"`` value would be worse
    than no value: it reads like evidence and is not.
    """
    source = os.environ if env is None else env
    value = (source.get(SOURCE_REVISION_ENV) or "").strip()
    return value if _SOURCE_REVISION_RE.fullmatch(value) else None


def build_feed_meta(
    sub_path: str,
    generated_at: str,
    entry_count: int,
    country_counts: Mapping[str, int],
    source_revision: Optional[str] = None,
) -> Dict[str, Any]:
    """Build the metadata document for the feed already written at *sub_path*."""
    meta: Dict[str, Any] = {
        "schema_version": META_SCHEMA_VERSION,
        "generated_at": generated_at,
        "feed_sha256": sha256_file(sub_path),
        "entry_count": int(entry_count),
        "country_counts": {
            code: int(count) for code, count in sorted(country_counts.items())
        },
    }
    if source_revision is not None:
        meta["source_revision"] = source_revision
    return meta


def serialize_feed_meta(meta: Mapping[str, Any]) -> bytes:
    """Serialise canonically: sorted keys, no whitespace, one trailing newline.

    Canonical bytes keep the file diff-free when nothing changed, so a publish
    that produced an identical feed does not churn the subscription branch.
    """
    text = json.dumps(meta, sort_keys=True, separators=(",", ":"), ensure_ascii=True)
    return (text + "\n").encode("utf-8")


def _write_atomic(path: str, data: bytes) -> None:
    """Write *data* to *path* via a temporary file in the same directory.

    Same-directory temp file plus ``os.replace`` means a reader (and the
    publish step) sees either the previous file or the complete new one, never
    a half-written sidecar.
    """
    directory = os.path.dirname(path) or "."
    handle_fd, tmp_path = tempfile.mkstemp(
        dir=directory, prefix=".feed.meta.", suffix=".tmp"
    )
    try:
        with os.fdopen(handle_fd, "wb") as handle:
            handle.write(data)
            handle.flush()
            os.fsync(handle.fileno())
        os.replace(tmp_path, path)
    except BaseException:
        try:
            os.unlink(tmp_path)
        except OSError:
            pass
        raise


class StaleFeedMetaError(RuntimeError):
    """The old sidecar survives, so publishing would mix two feeds."""


def _discard(path: str) -> bool:
    """Remove *path*; return ``True`` only when it is really gone."""
    try:
        os.unlink(path)
    except FileNotFoundError:
        return True
    except OSError:
        return False
    return True


def _stray_temp_paths(directory: str) -> list:
    """Leftover ``.feed.meta.*.tmp`` files that the publish copy would take."""
    try:
        names = os.listdir(directory)
    except OSError:
        return []
    return [name for name in names
            if name.startswith(".feed.meta.") and name.endswith(".tmp")]


def write_feed_meta(
    output_dir: str,
    generated_at: str,
    entry_count: int,
    country_counts: Mapping[str, int],
    source_revision: Optional[str] = None,
) -> Optional[str]:
    """Write ``feed.meta.json`` beside the feed; return its path or ``None``.

    The caller has already written ``sub.txt`` successfully. A write failure
    is logged and swallowed so the publish keeps its valid feed. An older
    sidecar is removed first: a reused output directory must never leave
    metadata that describes a previous feed for the publish step to copy.

    Raises ``StaleFeedMetaError`` when the old sidecar (or a leftover temp
    file) cannot be removed. Publishing then would ship metadata for the
    previous feed, so the caller must stop instead of copying ``output/``.
    """
    sub_path = os.path.join(output_dir, SUB_NAME)
    meta_path = os.path.join(output_dir, FEED_META_NAME)
    if not _discard(meta_path):
        raise StaleFeedMetaError(f"cannot remove stale {FEED_META_NAME}")
    try:
        meta = build_feed_meta(
            sub_path,
            generated_at=generated_at,
            entry_count=entry_count,
            country_counts=country_counts,
            source_revision=source_revision,
        )
        _write_atomic(meta_path, serialize_feed_meta(meta))
        return meta_path
    except Exception as exc:
        fresh = _discard(meta_path)
        stray = _stray_temp_paths(output_dir)
        if not fresh or stray:
            raise StaleFeedMetaError(
                f"cannot clear feed metadata after {type(exc).__name__}"
            ) from exc
        print(f"[entry] warning: feed metadata not written ({type(exc).__name__})")
        return None


__all__ = [
    "META_SCHEMA_VERSION",
    "SOURCE_REVISION_ENV",
    "StaleFeedMetaError",
    "build_feed_meta",
    "serialize_feed_meta",
    "sha256_file",
    "source_revision_from_env",
    "write_feed_meta",
]
