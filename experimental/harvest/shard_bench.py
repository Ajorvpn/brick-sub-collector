"""Stage 2: 4-gate Iran-parity benchmark through a live `sing-box` batch.

Every outbound is produced by ``collector.build_singbox_outbound_for_node`` so
REALITY, ``fragment``/``record_fragment``, the SS-2022 key guard and the
xhttp/kcp/quic rejection stay at 100% Brick VPN parity.
"""

from __future__ import annotations

import argparse
import asyncio
import json
import os
import sys
import tempfile
import time
from pathlib import Path
from typing import Any, Dict, List, Optional, Sequence, Tuple

_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

import aiohttp  # noqa: E402

import collector  # noqa: E402
from experimental.harvest.common import (  # noqa: E402
    BLOCKED_EXIT_COUNTRIES,
    IPIFY_TIMEOUT,
    IPIFY_URL,
    MIN_10KB_BYTES,
    MIN_304KB_BYTES,
    MIN_30KB_BYTES,
    SPEED_304KB_TIMEOUT,
    SPEED_304KB_URL,
    TRACE_TIMEOUT,
    TRACE_URL,
    WARMUP_30KB_TIMEOUT,
    WARMUP_30KB_URL,
    ZOMBIE_10KB_TIMEOUT,
    ZOMBIE_10KB_URL,
    compute_iran_readiness_score,
)


def build_outbound_for_link(link: str, tag: str):
    """Parse *link* and build its Brick-parity outbound (``None`` if unusable)."""
    node = collector.parse_node_info(link)
    if node is None:
        return None, None
    node.iran_verified = True
    outbound = collector.build_singbox_outbound_for_node(
        node, tag=tag, bind_interface="", connect_timeout="3s"
    )
    if outbound is None:
        return None, None
    return node, outbound


async def _get_body(
    session: aiohttp.ClientSession, url: str, proxy: str, timeout: float
) -> Optional[bytes]:
    """Strict-TLS GET through the proxy port; ``None`` on any failure."""
    try:
        async with session.get(
            url,
            proxy=proxy,
            ssl=collector._STRICT_TLS_CTX,
            timeout=aiohttp.ClientTimeout(total=timeout),
            allow_redirects=False,
        ) as resp:
            if resp.status != 200:
                return None
            return await resp.read()
    except Exception:
        return None


def _parse_trace(text: str) -> Tuple[str, str]:
    exit_ip = ""
    exit_country = ""
    for line in (text or "").splitlines():
        key, _, value = line.strip().partition("=")
        if key == "ip":
            exit_ip = value.strip()
        elif key == "loc":
            exit_country = value.strip().upper()
    return exit_ip, exit_country


def _valid_ip(value: str) -> bool:
    try:
        import ipaddress

        ipaddress.ip_address((value or "").strip())
        return True
    except ValueError:
        return False


async def probe_gates(
    session: aiohttp.ClientSession, port: int, min_speed_kbps: float = 150.0
) -> Dict[str, Any]:
    """Gates 1-3: exit trace, 30 KB warm-up and measured 304 KB throughput."""
    proxy = f"http://127.0.0.1:{int(port)}"
    result: Dict[str, Any] = {
        "trace_pass": False,
        "exit_ip": "",
        "exit_country": "",
        "warmup_30kb_ms": 0.0,
        "kb30_pass": False,
        "kb304_pass": False,
        "speed_kbps": 0.0,
        "ge80_pass": False,
        "ge150_pass": False,
    }

    trace_body = await _get_body(session, TRACE_URL, proxy, TRACE_TIMEOUT)
    if not trace_body:
        return result
    exit_ip, exit_country = _parse_trace(trace_body.decode("utf-8", "replace"))
    if (
        not _valid_ip(exit_ip)
        or len(exit_country) != 2
        or not exit_country.isalpha()
        or exit_country in BLOCKED_EXIT_COUNTRIES
    ):
        return result
    result["trace_pass"] = True
    result["exit_ip"] = exit_ip
    result["exit_country"] = exit_country

    warmup_started = time.monotonic()
    warmup_body = await _get_body(session, WARMUP_30KB_URL, proxy, WARMUP_30KB_TIMEOUT)
    if warmup_body is None or len(warmup_body) < MIN_30KB_BYTES:
        return result
    result["warmup_30kb_ms"] = round((time.monotonic() - warmup_started) * 1000.0, 1)
    result["kb30_pass"] = True

    speed_started = time.monotonic()
    payload = await _get_body(session, SPEED_304KB_URL, proxy, SPEED_304KB_TIMEOUT)
    elapsed = max(0.001, time.monotonic() - speed_started)
    if payload is None or len(payload) < MIN_304KB_BYTES:
        return result
    speed_kbps = round((len(payload) / 1024.0) / elapsed, 1)
    result["kb304_pass"] = True
    result["speed_kbps"] = speed_kbps
    result["ge80_pass"] = speed_kbps >= 80.0
    result["ge150_pass"] = speed_kbps >= float(min_speed_kbps)
    return result


async def probe_ipify(session: aiohttp.ClientSession, port: int) -> Optional[str]:
    """Gate 4a: fail-open secondary exit-IP observation."""
    body = await _get_body(
        session, IPIFY_URL, f"http://127.0.0.1:{int(port)}", IPIFY_TIMEOUT
    )
    if not body:
        return None
    return body.decode("utf-8", "replace").strip()


async def probe_zombie(session: aiohttp.ClientSession, port: int) -> bool:
    """Gate 4b: the tunnel must still deliver 10 KB after the 10 s hold."""
    body = await _get_body(
        session, ZOMBIE_10KB_URL, f"http://127.0.0.1:{int(port)}", ZOMBIE_10KB_TIMEOUT
    )
    return bool(body) and len(body) >= MIN_10KB_BYTES


def _empty_funnel() -> Dict[str, int]:
    return {
        "tested": 0,
        "singbox_valid": 0,
        "trace_pass": 0,
        "kb30_pass": 0,
        "kb304_pass": 0,
        "ge80_pass": 0,
        "ge150_pass": 0,
        "zombie_pass": 0,
    }


async def benchmark_batch(
    binary: str,
    records: Sequence[Dict[str, Any]],
    min_speed_kbps: float = 150.0,
    concurrency: int = 16,
    zombie_hold_sec: float = 10.0,
) -> Tuple[Dict[str, int], List[Dict[str, Any]]]:
    """Run one live `sing-box` batch and return (funnel, survivors)."""
    funnel = _empty_funnel()
    funnel["tested"] = len(records)
    if not records:
        return funnel, []

    parsed: List[Tuple[Dict[str, Any], Any, Dict[str, Any]]] = []
    for idx, rec in enumerate(records):
        node, outbound = build_outbound_for_link(rec["link"], f"hb_{idx}")
        if outbound is not None:
            parsed.append((rec, node, outbound))
    if not parsed:
        return funnel, []

    ports = collector._allocate_free_ports(len(parsed))
    entries = [
        (node, port, outbound)
        for (_rec, node, outbound), port in zip(parsed, ports)
    ]
    valid = await collector._bisect_valid_singbox_entries(
        binary, entries, bind_interface=""
    )
    funnel["singbox_valid"] = len(valid)
    if not valid:
        return funnel, []

    record_by_port: Dict[int, Dict[str, Any]] = {}
    for (rec, _node, _outbound), port in zip(parsed, ports):
        record_by_port[int(port)] = rec

    cfg = collector._build_singbox_batch_config(valid, bind_interface="")
    fd, cfg_path = tempfile.mkstemp(prefix="brick_gh_cfg_", suffix=".json")
    proc = None
    probes: Dict[int, Dict[str, Any]] = {}
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(cfg, handle)
        proc = await asyncio.create_subprocess_exec(
            binary,
            "run",
            "-c",
            cfg_path,
            stdout=asyncio.subprocess.DEVNULL,
            stderr=asyncio.subprocess.DEVNULL,
        )
        if not await collector._wait_for_tcp_port(valid[0][1]):
            return funnel, []

        sem = asyncio.Semaphore(max(1, concurrency))
        connector = aiohttp.TCPConnector(limit=max(4, concurrency * 2))
        async with aiohttp.ClientSession(connector=connector) as session:
            async def _one(port: int) -> None:
                async with sem:
                    probes[int(port)] = await probe_gates(
                        session, int(port), min_speed_kbps
                    )

            await asyncio.gather(*(_one(entry[1]) for entry in valid))

            for result in probes.values():
                funnel["trace_pass"] += 1 if result["trace_pass"] else 0
                funnel["kb30_pass"] += 1 if result["kb30_pass"] else 0
                funnel["kb304_pass"] += 1 if result["kb304_pass"] else 0
                funnel["ge80_pass"] += 1 if result["ge80_pass"] else 0
                funnel["ge150_pass"] += 1 if result["ge150_pass"] else 0

            winners = [
                int(port)
                for port, result in probes.items()
                if result["exit_ip"]
                and result["kb30_pass"]
                and result["kb304_pass"]
                and result["ge150_pass"]
            ]

            consistent: Dict[int, bool] = {}
            for port in winners:
                ipify_ip = await probe_ipify(session, port)
                consistent[port] = (
                    True if not ipify_ip else ipify_ip == probes[port]["exit_ip"]
                )

            zombie: Dict[int, bool] = {}
            if winners and zombie_hold_sec > 0:
                await asyncio.sleep(float(zombie_hold_sec))
            if winners:
                zombie_results = await asyncio.gather(
                    *(probe_zombie(session, port) for port in winners)
                )
                for port, passed in zip(winners, zombie_results):
                    zombie[int(port)] = bool(passed)

        survivors: List[Dict[str, Any]] = []
        for port in winners:
            rec = record_by_port[port]
            result = probes[port]
            survivor = {
                "link": rec["link"],
                "sources": list(rec.get("sources") or []),
                "appearance_count": int(rec.get("appearance_count") or 0),
                "in_openray": bool(rec.get("in_openray")),
                "proto_sec_net": rec.get("proto_sec_net") or "",
                "port": int(rec.get("port") or 0),
                "exit_ip": result["exit_ip"],
                "exit_country": result["exit_country"],
                "exit_ip_consistent": bool(consistent.get(port, True)),
                "warmup_30kb_ms": float(result["warmup_30kb_ms"]),
                "speed_kbps": float(result["speed_kbps"]),
                "zombie_passed": bool(zombie.get(port, False)),
            }
            survivor["iran_score"] = compute_iran_readiness_score(survivor)
            survivors.append(survivor)
        funnel["zombie_pass"] = sum(1 for s in survivors if s["zombie_passed"])
        survivors.sort(key=lambda s: float(s["iran_score"]), reverse=True)
        return funnel, survivors
    finally:
        if proc is not None and proc.returncode is None:
            try:
                proc.terminate()
                await asyncio.wait_for(proc.wait(), timeout=3.0)
            except Exception:
                try:
                    proc.kill()
                    await proc.wait()
                except Exception:
                    pass
        try:
            os.remove(cfg_path)
        except OSError:
            pass


async def run_shard(
    shard_file: str,
    out_file: str,
    singbox_bin: str,
    min_speed_kbps: float = 150.0,
    batch_size: int = 32,
    concurrency: int = 16,
    zombie_hold_sec: float = 10.0,
) -> Dict[str, Any]:
    data = json.loads(Path(shard_file).read_text(encoding="utf-8"))
    records = data.get("nodes", data) if isinstance(data, dict) else data
    shard_index = int(data.get("shard", 0)) if isinstance(data, dict) else 0

    funnel = _empty_funnel()
    survivors: List[Dict[str, Any]] = []
    for start in range(0, len(records), max(1, batch_size)):
        chunk = records[start:start + max(1, batch_size)]
        part_funnel, part_survivors = await benchmark_batch(
            singbox_bin,
            chunk,
            min_speed_kbps=min_speed_kbps,
            concurrency=concurrency,
            zombie_hold_sec=zombie_hold_sec,
        )
        for key, value in part_funnel.items():
            funnel[key] += int(value)
        survivors.extend(part_survivors)

    survivors.sort(key=lambda s: float(s["iran_score"]), reverse=True)
    report = {
        "shard": shard_index,
        "min_speed_kbps": float(min_speed_kbps),
        "funnel": funnel,
        "survivors": survivors,
    }
    Path(out_file).parent.mkdir(parents=True, exist_ok=True)
    Path(out_file).write_text(
        json.dumps(report, ensure_ascii=False, indent=1), encoding="utf-8"
    )
    return report


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Benchmark one harvest shard.")
    parser.add_argument("--shard-file", required=True)
    parser.add_argument("--out-file", required=True)
    parser.add_argument("--singbox-bin", required=True)
    parser.add_argument("--min-speed-kbps", type=float, default=150.0)
    parser.add_argument("--batch-size", type=int, default=32)
    parser.add_argument("--concurrency", type=int, default=16)
    parser.add_argument("--zombie-hold-sec", type=float, default=10.0)
    args = parser.parse_args(argv)
    report = asyncio.run(
        run_shard(
            shard_file=args.shard_file,
            out_file=args.out_file,
            singbox_bin=args.singbox_bin,
            min_speed_kbps=args.min_speed_kbps,
            batch_size=args.batch_size,
            concurrency=args.concurrency,
            zombie_hold_sec=args.zombie_hold_sec,
        )
    )
    print(f"shard_bench: shard={report['shard']} funnel={json.dumps(report['funnel'])}")
    print(f"shard_bench: survivors={len(report['survivors'])}")
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
