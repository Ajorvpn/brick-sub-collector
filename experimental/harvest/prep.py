"""Stage 1: fetch all `mehdirzfx/v2ray-sub` subscriptions, parse, rank, shard.

Read-only with respect to the existing Brick VPN codebase: every node is parsed
by ``collector.parse_node_info`` and admitted only when
``collector.build_singbox_outbound_for_node`` can build a Brick-parity outbound.
"""

from __future__ import annotations

import argparse
import asyncio
import hashlib
import json
import re
import sys
import time
from collections import Counter
from pathlib import Path
from typing import Any, Dict, List, Optional, Set, Tuple
from urllib.parse import urlsplit

_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

import aiohttp  # noqa: E402

import collector  # noqa: E402
from experimental.harvest.common import (  # noqa: E402
    USABLE_README_SECTIONS,
    classify_proto_sec_net,
    compute_pre_score,
)

README_URL_RE = re.compile(r"https?://[^\s<>()\[\]`\"']+")
FETCH_CONCURRENCY = 40
FETCH_TIMEOUT = 10.0
READ_CAP = 2_000_000
OPENRAY_TIMEOUT = 8.0
TCP_TIMEOUT = 2.5
TCP_CONCURRENCY = 300


def _digest(value: str) -> str:
    return hashlib.sha1(value.encode("utf-8", "replace")).hexdigest()[:10]


def source_id(url: str) -> str:
    """Opaque, stable, hostname-free identity for one subscription URL."""
    return "src_" + _digest(url.strip())


def source_label(url: str) -> str:
    """Hostname-free human label: ``owner/repo/file`` when derivable."""
    try:
        parts = urlsplit(url.strip())
    except ValueError:
        return source_id(url)
    segs = [s for s in parts.path.split("/") if s]
    host = (parts.hostname or "").lower()
    if host in ("raw.githubusercontent.com", "github.com", "gist.githubusercontent.com"):
        if len(segs) >= 3:
            return "/".join(segs[:2] + [segs[-1]])
    return source_id(url)


def extract_subscription_urls(readme_text: str) -> List[str]:
    """Unique HTTP(S) URLs inside ONLY the five Brick-usable README sections."""
    urls: List[str] = []
    seen: Set[str] = set()
    section: Optional[str] = None
    for raw_line in (readme_text or "").splitlines():
        line = raw_line.strip()
        if line.startswith("## "):
            section = line[3:].strip()
            continue
        if section not in USABLE_README_SECTIONS:
            continue
        if line.startswith("```"):
            continue
        for match in README_URL_RE.finditer(line):
            url = match.group(0).rstrip(".,;:)>\"'")
            if url.lower().startswith(("http://", "https://")) and url not in seen:
                seen.add(url)
                urls.append(url)
    return urls


async def fetch_text(
    session: aiohttp.ClientSession,
    url: str,
    timeout: float = FETCH_TIMEOUT,
    cap: int = READ_CAP,
) -> Optional[str]:
    """Fetch one URL, capped, strict TLS for https; ``None`` on any failure."""
    ssl_ctx = collector._STRICT_TLS_CTX if url.lower().startswith("https://") else None
    try:
        async with session.get(
            url,
            ssl=ssl_ctx,
            timeout=aiohttp.ClientTimeout(total=timeout),
            allow_redirects=True,
        ) as resp:
            if resp.status != 200:
                return None
            body = await resp.content.read(cap)
    except Exception:
        return None
    return body.decode("utf-8", errors="replace")


async def fetch_all_texts(
    urls: List[str],
    concurrency: int = FETCH_CONCURRENCY,
    timeout: float = FETCH_TIMEOUT,
    cap: int = READ_CAP,
) -> Dict[str, Optional[str]]:
    """Fetch many URLs concurrently; failures become ``None`` (never raised)."""
    if not urls:
        return {}
    sem = asyncio.Semaphore(max(1, concurrency))
    connector = aiohttp.TCPConnector(limit=max(4, concurrency * 2))
    results: Dict[str, Optional[str]] = {}
    async with aiohttp.ClientSession(connector=connector) as session:
        async def _one(url: str) -> Tuple[str, Optional[str]]:
            async with sem:
                return url, await fetch_text(session, url, timeout=timeout, cap=cap)

        for url, text in await asyncio.gather(*(_one(u) for u in urls)):
            results[url] = text
    return results


def load_openray_source_urls(path: Optional[str] = None) -> List[str]:
    """Best-effort read of the repo's own OpenRay feeds (never fatal)."""
    target = Path(path or collector.SOURCES_FILE)
    if not target.is_absolute():
        target = _REPO_ROOT / target
    try:
        text = target.read_text(encoding="utf-8")
    except OSError:
        return []
    return [line.strip() for line in text.splitlines() if line.strip().startswith("http")]


async def load_openray_keys(source_urls: List[str]) -> Set[Tuple[str, int]]:
    """``(host, port)`` pairs already carried by our inside-Iran OpenRay feeds."""
    keys: Set[Tuple[str, int]] = set()
    texts = await fetch_all_texts(
        source_urls, concurrency=4, timeout=OPENRAY_TIMEOUT, cap=READ_CAP
    )
    for text in texts.values():
        if not text:
            continue
        for link in collector.extract_links(text):
            node = collector.parse_node_info(link)
            if node is not None:
                keys.add((node.host.lower(), int(node.port)))
    return keys


def collect_nodes(
    texts: Dict[str, Optional[str]],
) -> Tuple[Dict[Tuple[str, int, str], Dict[str, Any]], Dict[str, int]]:
    """Parse every fetched sub into globally deduplicated Brick-usable nodes."""
    nodes: Dict[Tuple[str, int, str], Dict[str, Any]] = {}
    per_source_links: Dict[str, int] = {}
    for url, text in texts.items():
        sid = source_id(url)
        per_source_links[sid] = 0
        if not text:
            continue
        for link in collector.extract_links(text):
            per_source_links[sid] += 1
            node = collector.parse_node_info(link)
            if node is None:
                continue
            node.iran_verified = True
            if collector.build_singbox_outbound_for_node(node, tag="chk") is None:
                continue
            key = (node.host.lower(), int(node.port), node.protocol)
            record = nodes.get(key)
            if record is None:
                nodes[key] = {
                    "link": link,
                    "sources": {sid},
                    "proto_sec_net": classify_proto_sec_net(node),
                    "host_key": key[0],
                    "port": key[1],
                }
            else:
                record["sources"].add(sid)
    return nodes, per_source_links


async def _tcp_rtt(host: str, port: int) -> Optional[float]:
    started = time.monotonic()
    try:
        _reader, writer = await asyncio.wait_for(
            asyncio.open_connection(host, port), timeout=TCP_TIMEOUT
        )
    except Exception:
        return None
    try:
        writer.close()
        try:
            await writer.wait_closed()
        except Exception:
            pass
    except Exception:
        pass
    return max(0.1, (time.monotonic() - started) * 1000.0)


async def tcp_prefilter(
    nodes: Dict[Tuple[str, int, str], Dict[str, Any]],
    concurrency: int = TCP_CONCURRENCY,
) -> Dict[Tuple[str, int], Optional[float]]:
    """One raw TCP handshake per unique host:port; ``None`` means dead."""
    targets = sorted({(rec["host_key"], int(rec["port"])) for rec in nodes.values()})
    sem = asyncio.Semaphore(max(1, concurrency))
    rtts: Dict[Tuple[str, int], Optional[float]] = {}

    async def _one(target: Tuple[str, int]) -> None:
        async with sem:
            rtts[target] = await _tcp_rtt(*target)

    await asyncio.gather(*(_one(t) for t in targets))
    return rtts


def build_records(
    nodes: Dict[Tuple[str, int, str], Dict[str, Any]],
    openray_keys: Set[Tuple[str, int]],
    rtts: Optional[Dict[Tuple[str, int], Optional[float]]] = None,
) -> List[Dict[str, Any]]:
    """Finalise ranked candidate records (dead TCP targets dropped by *rtts*)."""
    records: List[Dict[str, Any]] = []
    for rec in nodes.values():
        key = (rec["host_key"], int(rec["port"]))
        if rtts is not None:
            if key not in rtts or rtts[key] is None:
                continue
            rtt = float(rtts[key])
        else:
            rtt = 0.0
        sources = sorted(rec["sources"])
        in_openray = key in openray_keys
        record = {
            "link": rec["link"],
            "sources": sources,
            "appearance_count": len(sources),
            "in_openray": in_openray,
            "proto_sec_net": rec["proto_sec_net"],
            "port": int(rec["port"]),
            "tcp_rtt_ms": round(rtt, 1),
        }
        record["pre_score"] = compute_pre_score(
            record["proto_sec_net"],
            record["port"],
            record["appearance_count"],
            in_openray,
            rtt,
        )
        records.append(record)
    return records


def select_balanced(
    records: List[Dict[str, Any]], max_total_nodes: int, max_per_sub: int
) -> List[Dict[str, Any]]:
    """Rank by pre-score, cap per primary source, then backfill unused slots."""
    ranked = sorted(
        records,
        key=lambda r: (-float(r["pre_score"]), int(r["appearance_count"]), int(r["port"])),
    )
    selected: List[Dict[str, Any]] = []
    taken: Set[str] = set()
    credits: Counter = Counter()
    for rec in ranked:
        if len(selected) >= max_total_nodes:
            break
        primary = rec["sources"][0] if rec["sources"] else ""
        if credits[primary] >= max_per_sub:
            continue
        credits[primary] += 1
        selected.append(rec)
        taken.add(rec["link"])
    if len(selected) < max_total_nodes:
        for rec in ranked:
            if len(selected) >= max_total_nodes:
                break
            if rec["link"] in taken:
                continue
            selected.append(rec)
            taken.add(rec["link"])
    return selected


def shard_records(
    records: List[Dict[str, Any]], shards: int
) -> List[List[Dict[str, Any]]]:
    buckets: List[List[Dict[str, Any]]] = [[] for _ in range(max(1, shards))]
    for index, rec in enumerate(records):
        buckets[index % len(buckets)].append(rec)
    return buckets


async def run_prep(
    readme_path: str,
    out_dir: str,
    shards: int = 8,
    max_total_nodes: int = 6000,
    max_per_sub: int = 40,
    skip_tcp_check: bool = False,
    openray_source_path: Optional[str] = None,
) -> Dict[str, Any]:
    readme_text = Path(readme_path).read_text(encoding="utf-8")
    urls = extract_subscription_urls(readme_text)
    catalog = {source_id(u): source_label(u) for u in urls}

    openray_urls = load_openray_source_urls(openray_source_path)
    openray_keys, texts = await asyncio.gather(
        load_openray_keys(openray_urls), fetch_all_texts(urls)
    )

    nodes, per_source_links = collect_nodes(texts)
    valid_records = build_records(nodes, openray_keys)
    records = valid_records

    rtts: Dict[Tuple[str, int], Optional[float]] = {}
    if not skip_tcp_check:
        rtts = await tcp_prefilter(nodes)
        records = build_records(nodes, openray_keys, rtts)

    selected = select_balanced(records, max_total_nodes, max_per_sub)
    buckets = shard_records(selected, shards)

    url_by_id = {source_id(u): u for u in urls}
    out = Path(out_dir)
    out.mkdir(parents=True, exist_ok=True)
    for index, bucket in enumerate(buckets):
        (out / f"shard_{index}.json").write_text(
            json.dumps({"shard": index, "nodes": bucket}, ensure_ascii=False),
            encoding="utf-8",
        )

    credited = Counter()
    for rec in selected:
        if rec["sources"]:
            credited[rec["sources"][0]] += 1
    tcp_alive_hosts = len(
        {k for k, v in rtts.items() if v is not None}
    ) if rtts else len({(r["host_key"], r["port"]) for r in nodes.values()})

    meta_sources = []
    for sid, label in sorted(catalog.items(), key=lambda kv: kv[1]):
        text = texts.get(url_by_id.get(sid, ""))
        meta_sources.append(
            {
                "source_id": sid,
                "label": label,
                "status": "ok" if text else "failed",
                "links": int(per_source_links.get(sid, 0)),
                "valid": sum(1 for r in valid_records if sid in r["sources"]),
                "tcp_alive": sum(1 for r in records if sid in r["sources"]),
                "credited": int(credited.get(sid, 0)),
            }
        )

    meta = {
        "generated_at": time.strftime("%Y-%m-%dT%H:%M:%SZ", time.gmtime()),
        "readme_urls_total": len(urls),
        "subs_fetched_ok": sum(1 for t in texts.values() if t),
        "subs_failed": sum(1 for t in texts.values() if not t),
        "raw_links": sum(per_source_links.values()),
        "unique_valid_nodes": len(nodes),
        "tcp_alive_nodes": tcp_alive_hosts,
        "openray_keys": len(openray_keys),
        "shards": len(buckets),
        "sharded_nodes": len(selected),
        "max_total_nodes": max_total_nodes,
        "max_per_sub": max_per_sub,
        "tcp_check": not skip_tcp_check,
        "per_shard": [{"shard": i, "nodes": len(b)} for i, b in enumerate(buckets)],
        "source_catalog": meta_sources,
    }
    (out / "prep_meta.json").write_text(
        json.dumps(meta, ensure_ascii=False, indent=1), encoding="utf-8"
    )
    meta["texts_ok"] = meta["subs_fetched_ok"]
    return meta


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Prepare harvest shards.")
    parser.add_argument("--readme", required=True)
    parser.add_argument("--out-dir", required=True)
    parser.add_argument("--shards", type=int, default=8)
    parser.add_argument("--max-total-nodes", type=int, default=6000)
    parser.add_argument("--max-per-sub", type=int, default=40)
    parser.add_argument("--skip-tcp-check", action="store_true")
    parser.add_argument("--openray-sources", default=None)
    args = parser.parse_args(argv)
    meta = asyncio.run(
        run_prep(
            readme_path=args.readme,
            out_dir=args.out_dir,
            shards=args.shards,
            max_total_nodes=args.max_total_nodes,
            max_per_sub=args.max_per_sub,
            skip_tcp_check=args.skip_tcp_check,
            openray_source_path=args.openray_sources,
        )
    )
    print(
        "prep: urls={readme_urls_total} ok={subs_fetched_ok} "
        "failed={subs_failed} valid={unique_valid_nodes} "
        "tcp_alive={tcp_alive_nodes} sharded={sharded_nodes}".format(**meta)
    )
    for row in meta["per_shard"]:
        print(f"prep: shard_{row['shard']} nodes={row['nodes']}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
