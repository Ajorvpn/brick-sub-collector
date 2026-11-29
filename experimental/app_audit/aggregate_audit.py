"""Merge audit shards, build tiered outputs and the run-to-run drift report.

``app_audit_summary.json`` and ``app_audit_report.md`` never contain raw proxy
URIs, server IPs, exit IPs, hostnames, UUIDs or passwords. Raw share links are
written ONLY to ``app_audit_platinum.txt`` / ``app_audit_gold.txt``, which live
exclusively inside the 7-day downloadable artifact.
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
from typing import Any, Dict, List, Optional, Sequence, Set, Tuple

_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

import collector  # noqa: E402
from experimental.app_audit.targets import TIER_RANK  # noqa: E402

MAX_PER_SUBNET = 2
TIER_LABELS = ("PLATINUM", "GOLD", "PARTIAL", "FAIL")
APP_LABELS = (
    "Telegram Channel",
    "Telegram Media CDN",
    "Telegram API",
    "Telegram DC TCP",
    "YouTube Clean",
    "YouTube Thumbnail",
    "30s Stream Stable",
    "Instagram Profile",
    "Instagram CDN",
    "WhatsApp Web",
    "ipdata.co/me",
)


def _read_json(path: Path) -> Any:
    return json.loads(path.read_text(encoding="utf-8"))


def merge_audit_results(
    shard_results_dir: str,
) -> Tuple[Dict[str, int], List[Dict[str, Any]]]:
    """Merge every readable ``audit_result_*.json``; corrupt files are skipped."""
    totals = {"tested": 0, "singbox_valid": 0}
    records: List[Dict[str, Any]] = []
    paths = sorted(glob.glob(os.path.join(shard_results_dir, "audit_result_*.json")))
    if not paths:
        paths = sorted(glob.glob(os.path.join(shard_results_dir, "*.json")))
    for path in paths:
        try:
            payload = _read_json(Path(path))
        except (OSError, ValueError):
            continue
        if not isinstance(payload, dict):
            continue
        if not isinstance(payload.get("records"), list):
            continue
        totals["tested"] += int(payload.get("tested") or 0)
        totals["singbox_valid"] += int(payload.get("singbox_valid") or 0)
        for record in payload.get("records") or []:
            if isinstance(record, dict):
                records.append(record)
    return totals, records


def _rank(record: Dict[str, Any]) -> Tuple[int, float]:
    return (
        TIER_RANK.get(str(record.get("tier") or "FAIL"), 0),
        float(record.get("audit_score") or 0.0),
    )


def dedupe_by_exit_ip(records: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    """One node per unique exit IP, keeping the best tier then highest score."""
    best: Dict[str, Dict[str, Any]] = {}
    for record in records:
        exit_ip = str(record.get("exit_ip") or "").strip()
        if not exit_ip:
            continue
        current = best.get(exit_ip)
        if current is None or _rank(record) > _rank(current):
            best[exit_ip] = record
    return sorted(best.values(), key=_rank, reverse=True)


def select_diverse(
    records: Sequence[Dict[str, Any]], max_per_subnet: int = MAX_PER_SUBNET
) -> List[Dict[str, Any]]:
    """Enforce ``<= 2`` per entry /24 and ``<= 2`` per exit /24."""
    entry_counts: Counter = Counter()
    exit_counts: Counter = Counter()
    chosen: List[Dict[str, Any]] = []
    for record in records:
        node = collector.parse_node_info(str(record.get("link") or ""))
        entry_key = collector.subnet24_key(node.host) if node is not None else ""
        exit_key = collector.subnet24_key(str(record.get("exit_ip") or ""))
        if entry_key and entry_counts[entry_key] >= max_per_subnet:
            continue
        if exit_key and exit_counts[exit_key] >= max_per_subnet:
            continue
        if entry_key:
            entry_counts[entry_key] += 1
        if exit_key:
            exit_counts[exit_key] += 1
        chosen.append(record)
    return chosen


def _rename(record: Dict[str, Any], index: int) -> Optional[str]:
    node = collector.parse_node_info(str(record.get("link") or ""))
    if node is None:
        return None
    country = str(record.get("exit_country") or "").upper() or "DE"
    node.country_code = country
    node.avg_latency_ms = int(round(float(record.get("trace_ms") or 0.0)))
    return collector.rename_node(node, country, index)


def _pct(part: int, total: int) -> float:
    return round(100.0 * part / total, 1) if total else 0.0


def _median(values: Sequence[float]) -> float:
    return round(float(statistics.median(values)), 1) if values else 0.0


def _app_matrix(records: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    total = len(records)
    rows: List[Dict[str, Any]] = []
    for label in APP_LABELS:
        passed = 0
        for record in records:
            if label == "Telegram Channel":
                passed += 1 if record.get("tg_ok") else 0
            elif label == "Telegram Media CDN":
                passed += 1 if record.get("tg_media_ok") else 0
            elif label == "Telegram API":
                passed += 1 if record.get("tg_api_ok") else 0
            elif label == "Telegram DC TCP":
                passed += 1 if record.get("tg_dc_tcp_ok") else 0
            elif label == "YouTube Clean":
                passed += 1 if str(record.get("yt_watch")).upper() == "CLEAN" else 0
            elif label == "YouTube Thumbnail":
                passed += 1 if record.get("yt_thumb_ok") else 0
            elif label == "30s Stream Stable":
                passed += 1 if record.get("stream_stable_pass") else 0
            elif label == "Instagram Profile":
                passed += (
                    1
                    if str(record.get("ig_profile")).upper() in ("CLEAN", "LOGIN_WALL")
                    else 0
                )
            elif label == "Instagram CDN":
                passed += 1 if record.get("ig_cdn_ok") else 0
            elif label == "WhatsApp Web":
                passed += 1 if record.get("wa_ok") else 0
            elif label == "ipdata.co/me":
                passed += 1 if record.get("ipdata_ok") else 0
        rows.append({"check": label, "passed": passed, "total": total, "rate_pct": _pct(passed, total)})
    return rows


def _group_rows(
    records: Sequence[Dict[str, Any]], key_name: str
) -> List[Dict[str, Any]]:
    grouped: Dict[str, List[Dict[str, Any]]] = defaultdict(list)
    for record in records:
        grouped[str(record.get(key_name) or "unknown")].append(record)
    rows: List[Dict[str, Any]] = []
    for name, bucket in grouped.items():
        counts = Counter(str(r.get("tier") or "FAIL") for r in bucket)
        rows.append(
            {
                key_name: name,
                "tested": len(bucket),
                "platinum": counts.get("PLATINUM", 0),
                "gold": counts.get("GOLD", 0),
                "partial": counts.get("PARTIAL", 0),
                "fail": counts.get("FAIL", 0),
            }
        )
    rows.sort(
        key=lambda r: (-(r["platinum"] + r["gold"]), -r["tested"], str(r[key_name]))
    )
    return rows


def _failure_reasons(records: Sequence[Dict[str, Any]]) -> List[Dict[str, Any]]:
    counter: Counter = Counter()
    for record in records:
        for reason in record.get("fail_reasons") or []:
            counter[str(reason)] += 1
    return [
        {"reason": reason, "count": count}
        for reason, count in sorted(counter.items(), key=lambda kv: (-kv[1], kv[0]))
    ]


def _candidate_keys(links: Sequence[str]) -> Set[Tuple[str, int]]:
    keys: Set[Tuple[str, int]] = set()
    for link in links:
        node = collector.parse_node_info(link)
        if node is not None:
            keys.add((str(node.host).lower(), int(node.port)))
    return keys


def compute_drift(
    records: Sequence[Dict[str, Any]],
    baseline_candidates_path: str,
    baseline_leaderboard_path: Optional[str],
    fresh_leaderboard_path: Optional[str],
) -> Dict[str, Any]:
    """Run-to-run candidate/exit/country/source drift versus a baseline harvest."""
    fresh_links = [str(r.get("link") or "") for r in records]
    fresh_keys = _candidate_keys(fresh_links)
    baseline_links: List[str] = []
    try:
        baseline_links = [
            line.strip()
            for line in Path(baseline_candidates_path)
            .read_text(encoding="utf-8")
            .splitlines()
            if line.strip()
        ]
    except OSError:
        baseline_links = []
    baseline_keys = _candidate_keys(baseline_links)
    overlap = len(fresh_keys & baseline_keys)
    overlap_pct = _pct(overlap, len(fresh_keys))

    fresh_exit_ips = {
        str(r.get("exit_ip")) for r in records if str(r.get("exit_ip") or "").strip()
    }
    baseline_summary = {}
    if baseline_leaderboard_path and os.path.isfile(baseline_leaderboard_path):
        try:
            baseline_summary = _read_json(Path(baseline_leaderboard_path))
        except (OSError, ValueError):
            baseline_summary = {}
    fresh_summary = {}
    if fresh_leaderboard_path and os.path.isfile(fresh_leaderboard_path):
        try:
            fresh_summary = _read_json(Path(fresh_leaderboard_path))
        except (OSError, ValueError):
            fresh_summary = {}

    fresh_countries = Counter(
        str(r.get("exit_country") or "??").upper() for r in records
    )
    baseline_countries: Dict[str, int] = {}
    if isinstance(baseline_summary, dict):
        for row in baseline_summary.get("countries") or []:
            if isinstance(row, dict) and row.get("country"):
                baseline_countries[str(row["country"]).upper()] = int(
                    row.get("survivors") or 0
                )
    country_rows = []
    for code in sorted(set(fresh_countries) | set(baseline_countries)):
        fresh_value = int(fresh_countries.get(code, 0))
        baseline_value = int(baseline_countries.get(code, 0))
        country_rows.append(
            {
                "country": code,
                "baseline": baseline_value,
                "fresh": fresh_value,
                "delta": fresh_value - baseline_value,
            }
        )

    baseline_sources: Dict[str, Dict[str, Any]] = {}
    if isinstance(baseline_summary, dict):
        for row in baseline_summary.get("sources") or []:
            if isinstance(row, dict) and row.get("source_id"):
                baseline_sources[str(row["source_id"])] = row
    fresh_sources = []
    if isinstance(fresh_summary, dict):
        fresh_sources = [row for row in (fresh_summary.get("sources") or []) if isinstance(row, dict)]
    fresh_sources.sort(
        key=lambda r: (-int(r.get("unique_exit_ips") or 0), str(r.get("label") or ""))
    )
    top_sources = []
    for row in fresh_sources[:10]:
        source_id = str(row.get("source_id") or "")
        baseline_row = baseline_sources.get(source_id) or {}
        baseline_value = int(baseline_row.get("fast_survivors") or 0)
        fresh_value = int(row.get("fast_survivors") or 0)
        top_sources.append(
            {
                "label": str(row.get("label") or source_id),
                "baseline_survivors": baseline_value,
                "fresh_survivors": fresh_value,
                "delta": fresh_value - baseline_value,
            }
        )

    return {
        "baseline_candidates": len(baseline_keys),
        "fresh_candidates": len(fresh_keys),
        "candidate_overlap": overlap,
        "candidate_overlap_pct": overlap_pct,
        "fresh_exit_ips": len(fresh_exit_ips),
        "exit_ip_overlap_pct": None,
        "countries": country_rows,
        "top_sources": top_sources,
    }


def _funnel_rows(
    records: Sequence[Dict[str, Any]], selected_platinum: int, selected_gold: int
) -> Dict[str, Any]:
    counts = Counter(str(r.get("tier") or "FAIL") for r in records)
    return {
        "tested": len(records),
        "unique_exit_ips": len(
            {str(r.get("exit_ip")) for r in records if str(r.get("exit_ip") or "")}
        ),
        "platinum": counts.get("PLATINUM", 0),
        "gold": counts.get("GOLD", 0),
        "partial": counts.get("PARTIAL", 0),
        "fail": counts.get("FAIL", 0),
        "selected_platinum": selected_platinum,
        "selected_gold": selected_gold,
    }


def _markdown(
    summary: Dict[str, Any], drift: Optional[Dict[str, Any]]
) -> str:
    funnel = summary["funnel"]
    lines: List[str] = []
    lines.append("## Experimental App & 30s Stability Audit")
    lines.append("")
    lines.append(
        "Live `sing-box v1.14.4` audit of Tehran-demand destinations "
        "(Telegram channel + media CDN + mobile DC, YouTube, a 30-second "
        "sustained Google CDN stream, Instagram, WhatsApp, ipdata and "
        "whatismyipaddress) from GitHub Actions. Raw share links are only "
        "inside `app_audit_platinum.txt` / `app_audit_gold.txt`."
    )
    lines.append("")
    lines.append(f"- Mode: `{summary.get('mode', 'artifact')}`")
    lines.append(f"- Candidate nodes tested: `{funnel['tested']}`")
    lines.append(f"- Unique exit IPs: `{funnel['unique_exit_ips']}`")
    lines.append("")
    lines.append("### Tier funnel")
    lines.append("")
    lines.append("| Tier | Nodes | Selected |")
    lines.append("| --- | --- | --- |")
    lines.append(
        f"| PLATINUM (S) | {funnel['platinum']} | {funnel['selected_platinum']} |"
    )
    lines.append(f"| GOLD (A) | {funnel['gold']} | {funnel['selected_gold']} |")
    lines.append(f"| PARTIAL (B) | {funnel['partial']} | - |")
    lines.append(f"| FAIL (F) | {funnel['fail']} | - |")
    lines.append("")
    lines.append("### Per-app pass-rate matrix")
    lines.append("")
    lines.append("| App check | Passed | Tested | Pass rate | Median |")
    lines.append("| --- | --- | --- | --- | --- |")
    medians = summary.get("medians") or {}
    for row in summary["apps"]:
        median = ""
        if row["check"] == "Telegram Media CDN":
            median = f"{medians.get('tg_media_kbps', 0.0)} KB/s"
        elif row["check"] == "30s Stream Stable":
            median = (
                f"{medians.get('stream_kbps', 0.0)} KB/s, "
                f"decay {medians.get('decay_ratio', 0.0)}, "
                f"stall {medians.get('max_stall_sec', 0.0)}s"
            )
        lines.append(
            f"| {row['check']} | {row['passed']} | {row['total']} | "
            f"{row['rate_pct']}% | {median} |"
        )
    lines.append("")
    lines.append("### YouTube watch classification")
    lines.append("")
    lines.append("| Verdict | Nodes |")
    lines.append("| --- | --- |")
    for verdict, count in (summary.get("yt_watch") or {}).items():
        lines.append(f"| {verdict} | {count} |")
    lines.append("")
    lines.append("### whatismyipaddress.com classification")
    lines.append("")
    lines.append("| Verdict | Nodes |")
    lines.append("| --- | --- |")
    for verdict, count in (summary.get("whatismyip") or {}).items():
        lines.append(f"| {verdict} | {count} |")
    lines.append("")
    lines.append("### Per-transport Tier S/A breakdown")
    lines.append("")
    lines.append("| Transport | Tested | PLATINUM | GOLD | PARTIAL | FAIL |")
    lines.append("| --- | --- | --- | --- | --- | --- |")
    for row in summary["transports"]:
        lines.append(
            f"| {row['proto_sec_net']} | {row['tested']} | {row['platinum']} | "
            f"{row['gold']} | {row['partial']} | {row['fail']} |"
        )
    lines.append("")
    lines.append("### Per-country Tier S/A breakdown")
    lines.append("")
    lines.append("| Country | Tested | PLATINUM | GOLD | PARTIAL | FAIL |")
    lines.append("| --- | --- | --- | --- | --- | --- |")
    for row in summary["countries"]:
        lines.append(
            f"| {row['exit_country']} | {row['tested']} | {row['platinum']} | "
            f"{row['gold']} | {row['partial']} | {row['fail']} |"
        )
    lines.append("")
    lines.append("### Top failure reasons")
    lines.append("")
    lines.append("| Reason | Nodes |")
    lines.append("| --- | --- |")
    for row in summary["failure_reasons"][:20]:
        lines.append(f"| {row['reason']} | {row['count']} |")
    lines.append("")
    if drift is not None:
        lines.append("### Run-to-Run Drift Comparison")
        lines.append("")
        lines.append(
            f"- Candidate `(host, port)` overlap: "
            f"`{drift['candidate_overlap']}/{drift['fresh_candidates']}` "
            f"(`{drift['candidate_overlap_pct']}%`)"
        )
        lines.append(
            f"- Baseline candidates: `{drift['baseline_candidates']}`; "
            f"fresh unique exit IPs: `{drift['fresh_exit_ips']}`"
        )
        if drift.get("exit_ip_overlap_pct") is None:
            lines.append(
                "- Exit IP overlap: `n/a` (baseline harvest candidates carry no "
                "exit IPs; only fresh live audits do)"
            )
        else:
            lines.append(f"- Exit IP overlap: `{drift['exit_ip_overlap_pct']}%`")
        lines.append("")
        lines.append("| Country | Baseline | Fresh | Delta |")
        lines.append("| --- | --- | --- | --- |")
        for row in drift["countries"][:20]:
            lines.append(
                f"| {row['country']} | {row['baseline']} | {row['fresh']} | "
                f"{row['delta']:+d} |"
            )
        lines.append("")
        lines.append("#### Top-10 source stability vs baseline run")
        lines.append("")
        lines.append("| Source | Baseline survivors | Fresh survivors | Delta |")
        lines.append("| --- | --- | --- | --- |")
        for row in drift["top_sources"]:
            lines.append(
                f"| {row['label']} | {row['baseline_survivors']} | "
                f"{row['fresh_survivors']} | {row['delta']:+d} |"
            )
        lines.append("")
    lines.append(
        "This report contains no raw proxy URIs, server IPs, exit IPs, "
        "hostnames, UUIDs or passwords."
    )
    lines.append("")
    return "\n".join(lines)


def run_aggregate(
    prep_meta_path: str,
    shard_results_dir: str,
    out_dir: str,
    baseline_candidates: Optional[str] = None,
    baseline_leaderboard: Optional[str] = None,
    fresh_leaderboard: Optional[str] = None,
    write_step_summary: bool = False,
) -> Dict[str, Any]:
    meta = _read_json(Path(prep_meta_path))
    totals, records = merge_audit_results(shard_results_dir)
    deduped = dedupe_by_exit_ip(records)

    platinum_records = [r for r in deduped if r.get("tier") == "PLATINUM"]
    gold_pool = [r for r in deduped if r.get("tier") in ("PLATINUM", "GOLD")]
    selected_platinum = select_diverse(platinum_records)
    selected_gold = select_diverse(gold_pool)

    out = Path(out_dir)
    os.makedirs(out, exist_ok=True)

    def _write_links(path: Path, rows: Sequence[Dict[str, Any]]) -> None:
        links: List[str] = []
        for index, row in enumerate(rows, start=1):
            renamed = _rename(row, index)
            if renamed:
                links.append(renamed)
        path.write_text("\n".join(links) + ("\n" if links else ""), encoding="utf-8")

    _write_links(out / "app_audit_platinum.txt", selected_platinum)
    _write_links(out / "app_audit_gold.txt", selected_gold)

    funnel = _funnel_rows(records, len(selected_platinum), len(selected_gold))
    apps = _app_matrix(records)
    medians = {
        "tg_media_kbps": _median(
            [float(r.get("tg_media_kbps") or 0.0) for r in records if r.get("tg_media_ok")]
        ),
        "stream_kbps": _median(
            [float(r.get("stream_kbps") or 0.0) for r in records]
        ),
        "decay_ratio": _median(
            [float((r.get("stream") or {}).get("decay_ratio") or 0.0) for r in records]
        ),
        "max_stall_sec": _median(
            [float((r.get("stream") or {}).get("max_stall_sec") or 0.0) for r in records]
        ),
    }
    yt_watch = Counter(str(r.get("yt_watch") or "BLOCKED") for r in records)
    wim = Counter(str(r.get("whatismyip") or "FAIL") for r in records)
    transports = _group_rows(records, "proto_sec_net")
    countries = _group_rows(records, "exit_country")

    drift = None
    if baseline_candidates and os.path.isfile(baseline_candidates):
        drift = compute_drift(
            records, baseline_candidates, baseline_leaderboard, fresh_leaderboard
        )

    summary: Dict[str, Any] = {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "mode": str(meta.get("mode") or "artifact"),
        "source_run_id": str(meta.get("source_run_id") or ""),
        "funnel": funnel,
        "shard_totals": totals,
        "apps": apps,
        "medians": medians,
        "yt_watch": dict(sorted(yt_watch.items())),
        "whatismyip": dict(sorted(wim.items())),
        "transports": transports,
        "countries": countries,
        "failure_reasons": _failure_reasons(records),
        "drift": drift,
    }

    (out / "app_audit_summary.json").write_text(
        json.dumps(summary, ensure_ascii=False, indent=1), encoding="utf-8"
    )
    markdown = _markdown(summary, drift)
    (out / "app_audit_report.md").write_text(markdown, encoding="utf-8")

    if write_step_summary:
        target = os.environ.get("GITHUB_STEP_SUMMARY")
        if target:
            with open(target, "a", encoding="utf-8") as handle:
                handle.write(markdown + "\n")
    return summary


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Aggregate deep app-audit shards.")
    parser.add_argument("--prep-meta", required=True)
    parser.add_argument("--shard-results-dir", required=True)
    parser.add_argument("--out-dir", required=True)
    parser.add_argument("--baseline-candidates", default=None)
    parser.add_argument("--baseline-leaderboard", default=None)
    parser.add_argument("--fresh-leaderboard", default=None)
    parser.add_argument("--write-step-summary", action="store_true")
    args = parser.parse_args(argv)

    summary = run_aggregate(
        prep_meta_path=args.prep_meta,
        shard_results_dir=args.shard_results_dir,
        out_dir=args.out_dir,
        baseline_candidates=args.baseline_candidates,
        baseline_leaderboard=args.baseline_leaderboard,
        fresh_leaderboard=args.fresh_leaderboard,
        write_step_summary=args.write_step_summary,
    )
    print(
        "aggregate_audit: tested={tested} platinum={platinum} gold={gold} "
        "partial={partial} fail={fail} unique_exit_ips={unique_exit_ips}".format(
            **summary["funnel"]
        )
    )
    print(
        "aggregate_audit: platinum_links={} gold_links={}".format(
            summary["funnel"]["selected_platinum"],
            summary["funnel"]["selected_gold"],
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
