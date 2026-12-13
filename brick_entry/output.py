"""Drop-in subscription writer compatible with the existing publish pipeline.

Path and encoding are unchanged from the legacy collector so the app's
subscription URL keeps working:

  output/servers.txt   plain text, one URI per line
  output/sub.txt       Base64 of the same plain text (the file the app fetches)
  output/status.json   brand-free health summary

``feed.meta.json`` is an optional sidecar written after these three files (see
``feed_meta``); its absence never changes the files above.
"""

from __future__ import annotations

import base64
import json
import os
import time
from typing import Any, Dict, List, Sequence

from .remark import encode_subscription
from .select import Selected, selection_summary

# Local runs keep writing to ./output. The workflow overrides the directory so
# each run collects into its own empty directory instead of the checkout.
OUTPUT_DIR_ENV = "BRICK_OUTPUT_DIR"
DEFAULT_OUTPUT_DIR = "output"
SERVERS_NAME = "servers.txt"
SUB_NAME = "sub.txt"
STATUS_NAME = "status.json"
FEED_META_NAME = "feed.meta.json"


def output_dir_from_env() -> str:
    """The run's output directory: ``BRICK_OUTPUT_DIR``, else ``output``."""
    value = (os.environ.get(OUTPUT_DIR_ENV) or "").strip()
    return value or DEFAULT_OUTPUT_DIR


def write_plain(path: str, lines: Sequence[str]) -> None:
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(encode_subscription(lines))


def write_base64(path: str, lines: Sequence[str]) -> None:
    payload = encode_subscription(lines)
    encoded = base64.b64encode(payload.encode("utf-8")).decode("ascii")
    with open(path, "w", encoding="ascii") as handle:
        handle.write(encoded)


def write_subscription(
    lines: Sequence[str],
    selected: Sequence[Selected],
    output_dir: str = DEFAULT_OUTPUT_DIR,
) -> Dict[str, Any]:
    """Write servers.txt, sub.txt and status.json in place (same paths)."""
    os.makedirs(output_dir, exist_ok=True)
    servers_path = os.path.join(output_dir, SERVERS_NAME)
    sub_path = os.path.join(output_dir, SUB_NAME)
    status_path = os.path.join(output_dir, STATUS_NAME)

    write_plain(servers_path, lines)
    write_base64(sub_path, lines)

    counts = selection_summary(selected)
    report: Dict[str, Any] = {
        "updated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "mode": "https_entry",
        "main_sub_count": len(lines),
        "distinct_countries": len(counts),
        "countries": {
            code: {"count": count} for code, count in sorted(counts.items())
        },
        "alerts": [code for code, count in counts.items() if count == 0],
    }
    with open(status_path, "w", encoding="utf-8") as handle:
        json.dump(report, handle, indent=2, ensure_ascii=False)
        handle.write("\n")
    return report


def written_paths(output_dir: str = DEFAULT_OUTPUT_DIR) -> List[str]:
    """Every artifact a successful publish may contain, in write order.

    The optional metadata file may be absent when its own write failed; the
    list stays complete so a consumer cannot silently miss it.
    """
    return [
        os.path.join(output_dir, SERVERS_NAME),
        os.path.join(output_dir, SUB_NAME),
        os.path.join(output_dir, STATUS_NAME),
        os.path.join(output_dir, FEED_META_NAME),
    ]
