"""Prepare 8 audit shards from an existing harvest artifact or a fresh harvest.

Read-only with respect to the existing Brick VPN codebase: nodes are parsed by
``collector.parse_node_info`` and admitted only when a Brick-parity sing-box
outbound can be built for them.
"""

from __future__ import annotations

import argparse
import glob
import json
import os
import sys
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

import collector  # noqa: E402
from experimental.harvest.common import classify_proto_sec_net  # noqa: E402


def iter_candidate_links(path: str) -> List[str]:
    """Non-empty candidate share links from ``harvest_candidates.txt``."""
    try:
        text = Path(path).read_text(encoding="utf-8")
    except OSError:
        return []
    links: List[str] = []
    for raw in text.splitlines():
        line = raw.strip()
        if not line or line.startswith("#"):
            continue
        links.append(line)
    return links


def build_candidates(links: List[str]) -> Tuple[List[Dict[str, Any]], int]:
    """Deduplicate Brick-usable candidates; returns (records, total_links)."""
    records: List[Dict[str, Any]] = []
    seen: set[Tuple[str, int, str]] = set()
    for link in links:
        node = collector.parse_node_info(link)
        if node is None:
            continue
        node.iran_verified = True
        if collector.build_singbox_outbound_for_node(node, tag="chk") is None:
            continue
        key = (str(node.host).lower(), int(node.port), str(node.protocol))
        if key in seen:
            continue
        seen.add(key)
        records.append(
            {
                "link": link,
                "proto_sec_net": classify_proto_sec_net(node),
                "port": int(node.port),
            }
        )
    return records, len(links)


def shard_candidates(
    records: List[Dict[str, Any]], shards: int
) -> List[List[Dict[str, Any]]]:
    count = max(1, int(shards))
    buckets: List[List[Dict[str, Any]]] = [[] for _ in range(count)]
    for index, record in enumerate(records):
        buckets[index % count].append(record)
    return buckets


def _baseline_stats(baseline_dir: Optional[str]) -> Dict[str, Any]:
    """Compact, hostname-free baseline stats for the drift report."""
    if not baseline_dir:
        return {}
    candidates_path = os.path.join(baseline_dir, "harvest_candidates.txt")
    leaderboard_path = os.path.join(baseline_dir, "source_leaderboard.json")
    links = iter_candidate_links(candidates_path) if os.path.isfile(candidates_path) else []
    stats: Dict[str, Any] = {
        "candidates": len(links),
        "sources": 0,
        "countries": {},
        "transports": {},
    }
    if os.path.isfile(leaderboard_path):
        try:
            payload = json.loads(Path(leaderboard_path).read_text(encoding="utf-8"))
        except (OSError, ValueError):
            payload = {}
        if isinstance(payload, dict):
            stats["sources"] = len(payload.get("sources") or [])
            for row in payload.get("countries") or []:
                if isinstance(row, dict) and row.get("country"):
                    stats["countries"][str(row["country"])] = int(
                        row.get("survivors") or 0
                    )
            for row in payload.get("transports") or []:
                if isinstance(row, dict) and row.get("transport"):
                    stats["transports"][str(row["transport"])] = int(
                        row.get("survivors") or 0
                    )
    return stats


def run_prepare(
    input_file: str,
    out_dir: str,
    shards: int = 8,
    mode: str = "artifact",
    source_run_id: str = "",
    baseline_dir: Optional[str] = None,
) -> Dict[str, Any]:
    links = iter_candidate_links(input_file)
    records, input_links_total = build_candidates(links)
    buckets = shard_candidates(records, shards)

    out = Path(out_dir)
    os.makedirs(out, exist_ok=True)
    for index, bucket in enumerate(buckets):
        payload = {"shard": index, "nodes": bucket}
        (out / f"audit_shard_{index}.json").write_text(
            json.dumps(payload, ensure_ascii=False), encoding="utf-8"
        )

    baseline = _baseline_stats(baseline_dir)
    meta: Dict[str, Any] = {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "mode": mode,
        "source_run_id": str(source_run_id or ""),
        "input_links_total": int(input_links_total),
        "valid_candidates": len(records),
        "shards": len(buckets),
        "per_shard": [{"shard": i, "nodes": len(b)} for i, b in enumerate(buckets)],
        "baseline": baseline,
    }
    (out / "audit_prep_meta.json").write_text(
        json.dumps(meta, ensure_ascii=False, indent=1), encoding="utf-8"
    )
    return meta


def find_input_candidates(input_dir: str) -> Optional[str]:
    """Best-effort locate ``harvest_candidates.txt`` below *input_dir*."""
    direct = os.path.join(input_dir, "harvest_candidates.txt")
    if os.path.isfile(direct):
        return direct
    for match in sorted(glob.glob(os.path.join(input_dir, "**", "harvest_candidates.txt"), recursive=True)):
        return match
    return None


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Prepare deep app-audit shards.")
    parser.add_argument("--input-file", required=True)
    parser.add_argument("--out-dir", required=True)
    parser.add_argument("--shards", type=int, default=8)
    parser.add_argument("--mode", choices=("artifact", "fresh"), default="artifact")
    parser.add_argument("--source-run-id", default="")
    parser.add_argument("--baseline-dir", default=None)
    args = parser.parse_args(argv)

    if not os.path.isfile(args.input_file):
        print(f"prepare_audit: missing input file: {os.path.basename(args.input_file)}")
        return 2

    meta = run_prepare(
        input_file=args.input_file,
        out_dir=args.out_dir,
        shards=args.shards,
        mode=args.mode,
        source_run_id=args.source_run_id,
        baseline_dir=args.baseline_dir,
    )
    print(
        "prepare_audit: mode={mode} links={input_links_total} "
        "valid={valid_candidates} shards={shards}".format(**meta)
    )
    for row in meta["per_shard"]:
        print(f"prepare_audit: shard_{row['shard']} nodes={row['nodes']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
