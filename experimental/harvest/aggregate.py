"""Stage 3: merge shard results, dedupe by exit IP, build the leaderboard.

Outputs contain NO raw proxy URIs, server IPs or exit IPs; the only file with
share links is ``harvest_candidates.txt`` inside the downloadable artifact.
"""

from __future__ import annotations

import argparse
import glob
import json
import os
import statistics
import sys
import time
from collections import Counter, defaultdict
from pathlib import Path
from typing import Any, Dict, List, Optional, Tuple

_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

import collector  # noqa: E402
from experimental.harvest.common import (  # noqa: E402
    compute_iran_readiness_score,
    top_counter,
)

MAX_PER_SUBNET = 2
MIN_ZOMBIE_WINNERS = 20
FUNNEL_KEYS = (
    "tested",
    "singbox_valid",
    "trace_pass",
    "kb30_pass",
    "kb304_pass",
    "ge80_pass",
    "ge150_pass",
    "zombie_pass",
)


def _read_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def merge_shard_results(shard_results_dir: str) -> Tuple[Dict[str, int], List[Dict[str, Any]]]:
    funnel = {key: 0 for key in FUNNEL_KEYS}
    survivors: List[Dict[str, Any]] = []
    paths = sorted(glob.glob(os.path.join(shard_results_dir, "shard_result_*.json")))
    if not paths:
        paths = sorted(glob.glob(os.path.join(shard_results_dir, "*.json")))
    for path in paths:
        try:
            payload = _read_json(Path(path))
        except (OSError, ValueError):
            continue
        if not isinstance(payload, dict) or "survivors" not in payload:
            continue
        for key, value in (payload.get("funnel") or {}).items():
            if key in funnel:
                funnel[key] += int(value)
        survivors.extend(payload.get("survivors") or [])
    return funnel, survivors


def apply_zombie_filter(
    survivors: List[Dict[str, Any]], min_zombie_winners: int = MIN_ZOMBIE_WINNERS
) -> Tuple[List[Dict[str, Any]], bool]:
    """Keep zombie survivors; fall back to all winners when too few remain."""
    zombie_winners = [s for s in survivors if s.get("zombie_passed")]
    if len(zombie_winners) >= min_zombie_winners:
        return zombie_winners, False
    return list(survivors), True


def dedupe_by_exit_ip(survivors: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """One node per unique exit IP: keep the highest Iran readiness score."""
    best: Dict[str, Dict[str, Any]] = {}
    for record in survivors:
        exit_ip = str(record.get("exit_ip") or "").strip()
        if not exit_ip:
            continue
        current = best.get(exit_ip)
        if current is None or float(record.get("iran_score") or 0.0) > float(
            current.get("iran_score") or 0.0
        ):
            best[exit_ip] = record
    return sorted(best.values(), key=lambda r: float(r.get("iran_score") or 0.0), reverse=True)


def select_candidates(
    survivors: List[Dict[str, Any]], max_candidates: int
) -> List[Dict[str, Any]]:
    """Country round-robin pick with max 2 nodes per entry and per exit /24."""
    ranked = sorted(survivors, key=lambda r: float(r.get("iran_score") or 0.0), reverse=True)
    preferred: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    leftovers: List[Dict[str, Any]] = []
    for record in ranked:
        country = str(record.get("exit_country") or "").upper()
        if country in collector.ALLOWED_COUNTRIES:
            preferred[country].append(record)
        else:
            leftovers.append(record)

    queues: List[List[Dict[str, Any]]] = [
        preferred[code]
        for code in sorted(preferred, key=lambda c: (-len(preferred[c]), c))
    ]
    if leftovers:
        queues.append(leftovers)

    chosen: List[Dict[str, Any]] = []
    entry_counts: Counter = Counter()
    exit_counts: Counter = Counter()
    while len(chosen) < max_candidates:
        progressed = False
        for queue in queues:
            if len(chosen) >= max_candidates:
                break
            while queue:
                record = queue.pop(0)
                entry_key = record.get("entry_subnet") or ""
                exit_key = record.get("exit_subnet") or ""
                if (
                    entry_counts[entry_key] >= MAX_PER_SUBNET
                    or exit_counts[exit_key] >= MAX_PER_SUBNET
                ):
                    continue
                entry_counts[entry_key] += 1
                exit_counts[exit_key] += 1
                chosen.append(record)
                progressed = True
                break
        if not progressed:
            break
    return chosen


def _annotate_subnets(survivors: List[Dict[str, Any]]) -> None:
    for record in survivors:
        node = collector.parse_node_info(record.get("link") or "")
        host = node.host if node is not None else ""
        record["entry_subnet"] = collector.subnet24_key(host)
        record["exit_subnet"] = collector.subnet24_key(str(record.get("exit_ip") or ""))


def _rename(record: Dict[str, Any], index: int) -> str:
    node = collector.parse_node_info(record.get("link") or "")
    if node is None:
        return str(record.get("link") or "")
    country = str(record.get("exit_country") or "").upper() or "DE"
    node.country_code = country
    node.avg_latency_ms = int(round(float(record.get("warmup_30kb_ms") or 0.0)))
    return collector.rename_node(node, country, index)


def _verdict(unique_exit_ips: int, median_kbps: float) -> str:
    if unique_exit_ips >= 3 and median_kbps >= 150.0:
        return "RECOMMENDED"
    if unique_exit_ips >= 1:
        return "WATCH"
    return "NO-GO"


def build_leaderboard(
    catalog: List[Dict[str, Any]], survivors: List[Dict[str, Any]]
) -> List[Dict[str, Any]]:
    """Per-source aggregation across every subscription in the catalog."""
    stats: Dict[str, Dict[str, Any]] = {}
    labels: Dict[str, str] = {}
    for entry in catalog or []:
        sid = str(entry.get("source_id") or "")
        if not sid:
            continue
        labels[sid] = str(entry.get("label") or sid)
        stats[sid] = {
            "fast_survivors": 0,
            "unique_exit_ips": set(),
            "zombie_passed": 0,
            "rare_survivors": 0,
            "speeds": [],
            "transports": [],
        }
    for record in survivors:
        for sid in record.get("sources") or []:
            sid = str(sid)
            if sid not in stats:
                labels[sid] = sid
                stats[sid] = {
                    "fast_survivors": 0,
                    "unique_exit_ips": set(),
                    "zombie_passed": 0,
                    "rare_survivors": 0,
                    "speeds": [],
                    "transports": [],
                }
            bucket = stats[sid]
            bucket["fast_survivors"] += 1
            if record.get("exit_ip"):
                bucket["unique_exit_ips"].add(str(record["exit_ip"]))
            if record.get("zombie_passed"):
                bucket["zombie_passed"] += 1
            if int(record.get("appearance_count") or 0) <= 2:
                bucket["rare_survivors"] += 1
            bucket["speeds"].append(float(record.get("speed_kbps") or 0.0))
            bucket["transports"].append(str(record.get("proto_sec_net") or "unknown"))

    rows: List[Dict[str, Any]] = []
    for sid, bucket in stats.items():
        speeds = bucket["speeds"]
        median_kbps = round(statistics.median(speeds), 1) if speeds else 0.0
        max_kbps = round(max(speeds), 1) if speeds else 0.0
        unique_exits = len(bucket["unique_exit_ips"])
        rows.append(
            {
                "source_id": sid,
                "label": labels.get(sid, sid),
                "fast_survivors": bucket["fast_survivors"],
                "unique_exit_ips": unique_exits,
                "zombie_passed": bucket["zombie_passed"],
                "rare_survivors": bucket["rare_survivors"],
                "median_kbps": median_kbps,
                "max_kbps": max_kbps,
                "top_transports": top_counter(bucket["transports"]),
                "verdict": _verdict(unique_exits, median_kbps),
            }
        )
    rows.sort(
        key=lambda r: (-r["unique_exit_ips"], -r["rare_survivors"], -r["median_kbps"], r["label"])
    )
    return rows


def _funnel_table(funnel: Dict[str, int]) -> List[str]:
    lines = ["| Stage | Nodes |", "| --- | --- |"]
    for key in FUNNEL_KEYS:
        lines.append(f"| {key} | {int(funnel.get(key, 0))} |")
    return lines


def build_markdown(
    summary: Dict[str, Any],
    leaderboard: List[Dict[str, Any]],
    per_transport: List[Dict[str, Any]],
    per_country: List[Dict[str, Any]],
) -> str:
    lines: List[str] = []
    lines.append("## Experimental Harvest Benchmark — Iran Survivability")
    lines.append("")
    lines.append(
        "All 730+ `mehdirzfx/v2ray-sub` subscriptions were fetched, deduplicated, "
        "TCP pre-filtered and benchmarked through live `sing-box v1.14.4` batches. "
        "Scores blend Iran transport survivability, node rarity and measured "
        "304 KB throughput (target >= 150 KB/s)."
    )
    lines.append("")
    lines.append("### Funnel")
    lines.append("")
    lines.extend(_funnel_table(summary.get("funnel") or {}))
    lines.append("")
    lines.append(
        f"- Subscriptions: `{summary.get('subs_total', 0)}` "
        f"(fetched OK `{summary.get('subs_fetched_ok', 0)}`)"
    )
    lines.append(f"- Unique exit IPs after dedupe: `{summary.get('deduped_exit_ips', 0)}`")
    lines.append(f"- Candidates written: `{summary.get('selected_candidates', 0)}`")
    lines.append(f"- Zombie fallback used: `{summary.get('zombie_fallback', False)}`")
    lines.append("")
    lines.append("### Top 30 sources")
    lines.append("")
    lines.append(
        "| # | Source | Survivors | Unique exits | Zombie | Rare | Median KB/s | Max KB/s | Transports | Verdict |"
    )
    lines.append("| --- | --- | --- | --- | --- | --- | --- | --- | --- | --- |")
    for index, row in enumerate(leaderboard[:30], start=1):
        transports = ", ".join(row["top_transports"]) or "-"
        lines.append(
            f"| {index} | {row['label']} | {row['fast_survivors']} | "
            f"{row['unique_exit_ips']} | {row['zombie_passed']} | "
            f"{row['rare_survivors']} | {row['median_kbps']} | {row['max_kbps']} | "
            f"{transports} | {row['verdict']} |"
        )
    lines.append("")
    lines.append("### Per-transport survivors")
    lines.append("")
    lines.append("| Transport | Survivors | Median KB/s | Max KB/s | Zombie passed |")
    lines.append("| --- | --- | --- | --- | --- |")
    for row in per_transport:
        lines.append(
            f"| {row['transport']} | {row['survivors']} | {row['median_kbps']} | "
            f"{row['max_kbps']} | {row['zombie_passed']} |"
        )
    lines.append("")
    lines.append("### Per exit country")
    lines.append("")
    lines.append("| Country | Survivors | Median KB/s | Max KB/s |")
    lines.append("| --- | --- | --- | --- |")
    for row in per_country:
        lines.append(
            f"| {row['country']} | {row['survivors']} | {row['median_kbps']} | "
            f"{row['max_kbps']} |"
        )
    lines.append("")
    lines.append(
        "Raw share links are only inside the `harvest-final-report` artifact "
        "(`harvest_candidates.txt`) and are never written to this summary."
    )
    lines.append("")
    return "\n".join(lines)


def _per_transport(survivors: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    grouped: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for record in survivors:
        grouped[str(record.get("proto_sec_net") or "unknown")].append(record)
    rows = []
    for transport, records in grouped.items():
        speeds = [float(r.get("speed_kbps") or 0.0) for r in records]
        rows.append(
            {
                "transport": transport,
                "survivors": len(records),
                "median_kbps": round(statistics.median(speeds), 1),
                "max_kbps": round(max(speeds), 1),
                "zombie_passed": sum(1 for r in records if r.get("zombie_passed")),
            }
        )
    rows.sort(key=lambda r: (-r["survivors"], -r["median_kbps"]))
    return rows


def _per_country(survivors: List[Dict[str, Any]]) -> List[Dict[str, Any]]:
    grouped: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for record in survivors:
        grouped[str(record.get("exit_country") or "??")].append(record)
    rows = []
    for country, records in grouped.items():
        speeds = [float(r.get("speed_kbps") or 0.0) for r in records]
        rows.append(
            {
                "country": country,
                "survivors": len(records),
                "median_kbps": round(statistics.median(speeds), 1),
                "max_kbps": round(max(speeds), 1),
            }
        )
    rows.sort(key=lambda r: (-r["survivors"], r["country"]))
    return rows


def run_aggregate(
    prep_meta_path: str,
    shard_results_dir: str,
    out_dir: str,
    max_candidates: int = 200,
    write_step_summary: bool = False,
) -> Dict[str, Any]:
    meta = _read_json(Path(prep_meta_path))
    funnel, survivors = merge_shard_results(shard_results_dir)
    for record in survivors:
        record["iran_score"] = compute_iran_readiness_score(record)

    filtered, zombie_fallback = apply_zombie_filter(survivors)
    deduped = dedupe_by_exit_ip(filtered)
    _annotate_subnets(deduped)
    selected = select_candidates(deduped, max_candidates)

    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    links = [_rename(record, index) for index, record in enumerate(selected, start=1)]
    (out / "harvest_candidates.txt").write_text(
        "\n".join(links) + ("\n" if links else ""), encoding="utf-8"
    )

    catalog = meta.get("source_catalog") or []
    leaderboard = build_leaderboard(catalog, survivors)
    per_transport = _per_transport(survivors)
    per_country = _per_country(survivors)

    verdicts = Counter(row["verdict"] for row in leaderboard)
    summary = {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "funnel": funnel,
        "subs_total": int(meta.get("readme_urls_total") or 0),
        "subs_fetched_ok": int(meta.get("subs_fetched_ok") or 0),
        "unique_valid_nodes": int(meta.get("unique_valid_nodes") or 0),
        "sharded_nodes": int(meta.get("sharded_nodes") or 0),
        "winners_total": len(survivors),
        "zombie_fallback": zombie_fallback,
        "deduped_exit_ips": len(deduped),
        "selected_candidates": len(selected),
        "countries": {row["country"]: row["survivors"] for row in per_country},
        "transports": {row["transport"]: row["survivors"] for row in per_transport},
        "sources": {
            "total": len(leaderboard),
            "recommended": verdicts.get("RECOMMENDED", 0),
            "watch": verdicts.get("WATCH", 0),
            "no_go": verdicts.get("NO-GO", 0),
        },
    }

    (out / "source_leaderboard.json").write_text(
        json.dumps(
            {
                "generated_at": summary["generated_at"],
                "sources": leaderboard,
                "transports": per_transport,
                "countries": per_country,
                "funnel": funnel,
            },
            ensure_ascii=False,
            indent=1,
        ),
        encoding="utf-8",
    )
    (out / "harvest_summary.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=1), encoding="utf-8"
    )
    markdown = build_markdown(summary, leaderboard, per_transport, per_country)
    (out / "source_leaderboard.md").write_text(markdown, encoding="utf-8")

    if write_step_summary:
        target = os.environ.get("GITHUB_STEP_SUMMARY")
        if target:
            with open(target, "a", encoding="utf-8") as handle:
                handle.write(markdown + "\n")
    return summary


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Aggregate harvest shard results.")
    parser.add_argument("--prep-meta", required=True)
    parser.add_argument("--shard-results-dir", required=True)
    parser.add_argument("--out-dir", required=True)
    parser.add_argument("--max-candidates", type=int, default=200)
    parser.add_argument("--write-step-summary", action="store_true")
    args = parser.parse_args(argv)
    summary = run_aggregate(
        prep_meta_path=args.prep_meta,
        shard_results_dir=args.shard_results_dir,
        out_dir=args.out_dir,
        max_candidates=args.max_candidates,
        write_step_summary=args.write_step_summary,
    )
    print(f"aggregate: funnel={json.dumps(summary['funnel'])}")
    print(
        "aggregate: candidates={selected_candidates} deduped_exit_ips={deduped_exit_ips} "
        "sources={sources}".format(**summary)
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
