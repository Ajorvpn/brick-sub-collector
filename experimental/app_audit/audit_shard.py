"""Strict multi-app + 30s sustained-stream audit worker for one shard.

Every node goes through live ``sing-box v1.14.4`` HTTP inbounds built by
``collector._build_singbox_batch_config`` (the exact Brick VPN parity config:
``fragment``/``record_fragment``/``500ms``, SS-2022 guard, no
``xhttp``/``kcp``/``quic``). All HTTPS requests use
``collector._STRICT_TLS_CTX``; certificate verification is never disabled.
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
from experimental.app_audit.targets import (  # noqa: E402
    BLOCKED_EXIT_COUNTRIES,
    BROWSER_HEADERS,
    GOOGLE_STREAM_URL,
    IG_CDN_ASSET_URL,
    IG_CDN_MIN_BYTES,
    IG_PROFILE_URL,
    IPDATA_URL,
    TG_API_URL,
    TG_CHANNEL_URL,
    TG_DC_HOST,
    TG_DC_PORT,
    TG_MEDIA_MAX_BYTES,
    TG_MEDIA_MAX_FILES,
    TG_MEDIA_MIN_BYTES,
    TRACE_URL,
    WA_WEB_URL,
    WHATISMYIP_URL,
    YT_204_URL,
    YT_THUMB_URL,
    YT_WATCH_URL,
    assign_tier,
    classify_instagram_profile,
    classify_whatismyip,
    classify_youtube_watch,
    compute_audit_score,
    compute_stream_stability,
    extract_telegram_media_urls,
)

STALL_LIMIT_S = 6.0


def proxy_url(port: int) -> str:
    return f"http://127.0.0.1:{int(port)}"


def parse_cdn_trace(text: str) -> Dict[str, str]:
    """``key=value`` lines from ``https://1.1.1.1/cdn-cgi/trace``."""
    data: Dict[str, str] = {}
    for line in (text or "").splitlines():
        if "=" in line:
            key, value = line.split("=", 1)
            key = key.strip()
            if key:
                data[key] = value.strip()
    return data


def _header(headers: Dict[str, str], name: str) -> str:
    wanted = name.lower()
    for key, value in (headers or {}).items():
        if str(key).lower() == wanted:
            return str(value)
    return ""


async def fetch_text(
    session: aiohttp.ClientSession,
    url: str,
    port: int,
    timeout: float,
    headers: Optional[Dict[str, str]] = None,
    limit: int = 400_000,
    allow_redirects: bool = True,
) -> Tuple[int, str, Dict[str, str], float]:
    """GET capped text through *port* strictly; ``(0, "", {}, 0.0)`` on error."""
    started = time.monotonic()
    try:
        async with session.get(
            url,
            proxy=proxy_url(port),
            ssl=collector._STRICT_TLS_CTX,
            headers=dict(headers or {}),
            timeout=aiohttp.ClientTimeout(total=timeout),
            allow_redirects=allow_redirects,
        ) as response:
            body = await response.content.read(limit)
            return (
                int(response.status),
                body.decode("utf-8", errors="replace"),
                dict(response.headers),
                time.monotonic() - started,
            )
    except Exception:
        return 0, "", {}, time.monotonic() - started


async def fetch_limited_bytes(
    session: aiohttp.ClientSession,
    url: str,
    port: int,
    timeout: float,
    cap: int,
    headers: Optional[Dict[str, str]] = None,
) -> Tuple[int, int, float]:
    """Read at most *cap* bytes; returns ``(status, bytes, duration_s)``."""
    started = time.monotonic()
    status = 0
    total = 0
    try:
        async with session.get(
            url,
            proxy=proxy_url(port),
            ssl=collector._STRICT_TLS_CTX,
            headers=dict(headers or {}),
            timeout=aiohttp.ClientTimeout(total=timeout),
            allow_redirects=True,
        ) as response:
            status = int(response.status)
            if status not in (200, 206):
                return status, 0, time.monotonic() - started
            async for chunk in response.content.iter_chunked(64 * 1024):
                if not chunk:
                    continue
                total += len(chunk)
                if total >= cap:
                    break
    except Exception:
        return 0, total, time.monotonic() - started
    return status, total, time.monotonic() - started


async def fetch_telegram_channel_media(
    session: aiohttp.ClientSession,
    media_urls: Sequence[str],
    port: int,
    budget_s: float = 12.0,
    max_bytes: int = TG_MEDIA_MAX_BYTES,
    max_files: int = TG_MEDIA_MAX_FILES,
) -> Tuple[int, int, float]:
    """Aggregate real Telegram CDN downloads; ``(ok_files, bytes, seconds)``.

    ``t.me/s/wbnet`` often serves small (~25 KB) ``.jpg`` photos, so a single
    URL can never reach the minimum on its own. Distinct files are fetched
    until ``max_bytes`` or ``budget_s`` is exhausted, which keeps a large
    ``.mp4`` first entry a single-request path (it fills ``max_bytes`` at once)
    while a photo-heavy channel still accumulates a real aggregate transfer.
    """
    started = time.monotonic()
    ok_files = 0
    total_bytes = 0
    elapsed_dl = 0.0
    for url in list(media_urls or [])[: max(1, int(max_files))]:
        if total_bytes >= int(max_bytes):
            break
        remaining = float(budget_s) - (time.monotonic() - started)
        if remaining <= 0.0:
            break
        status, nbytes, seconds = await fetch_limited_bytes(
            session,
            url,
            port,
            timeout=remaining,
            cap=int(max_bytes) - total_bytes,
            headers=BROWSER_HEADERS,
        )
        if status in (200, 206) and nbytes > 0:
            ok_files += 1
            total_bytes += int(nbytes)
            elapsed_dl += float(seconds)
    return ok_files, total_bytes, elapsed_dl


async def probe_http_connect_tcp(
    local_port: int,
    target_host: str = TG_DC_HOST,
    target_port: int = TG_DC_PORT,
    timeout: float = 5.0,
) -> bool:
    """Raw ``CONNECT`` tunnel to the Telegram DC through the local HTTP inbound."""
    writer = None
    try:
        reader, writer = await asyncio.wait_for(
            asyncio.open_connection("127.0.0.1", int(local_port)), timeout=timeout
        )
        request = (
            f"CONNECT {target_host}:{target_port} HTTP/1.1\r\n"
            f"Host: {target_host}:{target_port}\r\n\r\n"
        )
        writer.write(request.encode("ascii"))
        await asyncio.wait_for(writer.drain(), timeout=timeout)
        line = await asyncio.wait_for(reader.readline(), timeout=timeout)
        parts = line.decode("latin-1", errors="replace").split()
        if len(parts) < 2 or not parts[0].startswith("HTTP/"):
            return False
        return parts[1] == "200"
    except Exception:
        return False
    finally:
        if writer is not None:
            try:
                writer.close()
                await writer.wait_closed()
            except Exception:
                pass


async def measure_sustained_stream(
    session: aiohttp.ClientSession,
    port: int,
    url: str,
    seconds: float,
    min_sustained_kbps: float,
) -> Dict[str, Any]:
    """Continuous ranged reads for *seconds*, snapshotting every ~1s."""
    snapshots: List[Tuple[float, int]] = [(0.0, 0)]
    started = time.monotonic()
    total = 0
    offset = 0
    last_progress = started
    last_snapshot = started
    try:
        while time.monotonic() - started < seconds:
            headers = dict(BROWSER_HEADERS)
            headers["Range"] = f"bytes={offset}-"
            timeout = aiohttp.ClientTimeout(
                total=float(seconds) + 20.0, sock_read=STALL_LIMIT_S
            )
            async with session.get(
                url,
                proxy=proxy_url(port),
                ssl=collector._STRICT_TLS_CTX,
                headers=headers,
                timeout=timeout,
                allow_redirects=True,
            ) as response:
                if int(response.status) not in (200, 206):
                    offset = 0
                    await asyncio.sleep(0.05)
                    continue
                async for chunk in response.content.iter_chunked(32 * 1024):
                    now = time.monotonic()
                    if chunk:
                        total += len(chunk)
                        offset += len(chunk)
                        last_progress = now
                    if now - started >= seconds:
                        break
                    if now - last_snapshot >= 1.0:
                        snapshots.append((round(now - started, 2), total))
                        last_snapshot = now
                    if now - last_progress > STALL_LIMIT_S:
                        break
            if time.monotonic() - started >= seconds:
                break
            if time.monotonic() - last_progress > STALL_LIMIT_S:
                break
            await asyncio.sleep(0)
    except Exception:
        pass

    if snapshots[-1][0] < seconds:
        snapshots.append(
            (round(min(time.monotonic() - started, float(seconds)), 2), total)
        )
    return compute_stream_stability(
        snapshots, min_sustained_kbps=min_sustained_kbps
    )


def _base_record(source: Dict[str, Any]) -> Dict[str, Any]:
    record: Dict[str, Any] = {
        "link": str(source.get("link") or ""),
        "proto_sec_net": str(source.get("proto_sec_net") or "unknown"),
        "port": int(source.get("port") or 0),
        "singbox_valid": False,
        "aborted": False,
        "trace_ok": False,
        "exit_ip": "",
        "exit_country": "??",
        "trace_ms": 0.0,
        "tg_ok": False,
        "tg_media_ok": False,
        "tg_media_bytes": 0,
        "tg_media_kbps": 0.0,
        "tg_api_ok": False,
        "tg_api_status": 0,
        "tg_dc_tcp_ok": False,
        "yt_204_ok": False,
        "yt_watch": "BLOCKED",
        "yt_thumb_ok": False,
        "yt_thumb_bytes": 0,
        "stream_stable_pass": False,
        "stream_kbps": 0.0,
        "stream": {},
        "ig_profile": "BLOCKED",
        "ig_cdn_ok": False,
        "wa_ok": False,
        "ipdata_ok": False,
        "ipdata_ip_match": False,
        "whatismyip": "FAIL",
    }
    return record


async def probe_node(
    session: aiohttp.ClientSession,
    port: int,
    seconds: float,
    min_sustained_kbps: float,
) -> Dict[str, Any]:
    """Run all six audit steps through one local HTTP inbound port."""
    record: Dict[str, Any] = {}
    status, text, _headers, elapsed = await fetch_text(
        session, TRACE_URL, port, 5.0, limit=8_192
    )
    trace = parse_cdn_trace(text) if status == 200 else {}
    exit_ip = trace.get("ip", "")
    exit_country = (trace.get("loc", "") or "").upper()
    record["exit_ip"] = exit_ip
    record["exit_country"] = exit_country or "??"
    record["trace_ms"] = round(elapsed * 1000.0, 1)
    record["trace_ok"] = bool(
        status == 200
        and exit_ip
        and exit_country
        and exit_country not in BLOCKED_EXIT_COUNTRIES
    )

    # Step 2 - Telegram full stack.
    status, html, _h, _e = await fetch_text(
        session, TG_CHANNEL_URL, port, 8.0, headers=BROWSER_HEADERS, limit=900_000
    )
    record["tg_ok"] = bool(status == 200 and "tgme_widget_message" in html)
    media_urls = extract_telegram_media_urls(html) if status == 200 else []
    if media_urls:
        ok_files, total_bytes, elapsed_dl = await fetch_telegram_channel_media(
            session, media_urls, port
        )
        record["tg_media_bytes"] = int(total_bytes)
        if elapsed_dl > 0.0:
            record["tg_media_kbps"] = round(total_bytes / 1024.0 / elapsed_dl, 1)
        record["tg_media_ok"] = bool(
            ok_files > 0 and total_bytes >= TG_MEDIA_MIN_BYTES
        )

    api_status, _api_text, _ah, _ae = await fetch_text(
        session, TG_API_URL, port, 6.0, limit=4_096, allow_redirects=False
    )
    record["tg_api_status"] = int(api_status)
    record["tg_api_ok"] = api_status in (200, 301, 302, 404)
    record["tg_dc_tcp_ok"] = await probe_http_connect_tcp(port)

    # Step 3 - YouTube cleanliness plus the sustained Google CDN stream.
    yt204_status, _yt204, _yh, _ye = await fetch_text(
        session, YT_204_URL, port, 5.0, limit=1_024, allow_redirects=False
    )
    record["yt_204_ok"] = 200 <= yt204_status < 300
    watch_status, watch_html, _wh, _we = await fetch_text(
        session, YT_WATCH_URL, port, 8.0, headers=BROWSER_HEADERS, limit=500_000
    )
    record["yt_watch"] = classify_youtube_watch(watch_status, watch_html)
    thumb_status, thumb_bytes, _td = await fetch_limited_bytes(
        session, YT_THUMB_URL, port, 6.0, 64_000
    )
    record["yt_thumb_bytes"] = int(thumb_bytes)
    record["yt_thumb_ok"] = bool(thumb_status == 200 and thumb_bytes >= 5_000)

    stream = await measure_sustained_stream(
        session, port, GOOGLE_STREAM_URL, seconds, min_sustained_kbps
    )
    record["stream"] = stream
    record["stream_stable_pass"] = bool(stream.get("stable_pass"))
    record["stream_kbps"] = float(stream.get("sustained_kbps") or 0.0)

    # Step 4 - Instagram public profile plus real CDN asset.
    ig_status, ig_html, ig_headers, _ie = await fetch_text(
        session,
        IG_PROFILE_URL,
        port,
        8.0,
        headers=BROWSER_HEADERS,
        limit=300_000,
        allow_redirects=False,
    )
    record["ig_profile"] = classify_instagram_profile(
        ig_status, _header(ig_headers, "location"), ig_html
    )
    ig_cdn_status, ig_cdn_bytes, _id = await fetch_limited_bytes(
        session, IG_CDN_ASSET_URL, port, 8.0, 200_000, headers=BROWSER_HEADERS
    )
    record["ig_cdn_ok"] = bool(
        ig_cdn_status in (200, 206) and ig_cdn_bytes >= IG_CDN_MIN_BYTES
    )

    # Step 5 - WhatsApp Web.
    wa_status, wa_bytes, _wd = await fetch_limited_bytes(
        session, WA_WEB_URL, port, 8.0, 200_000, headers=BROWSER_HEADERS
    )
    record["wa_ok"] = bool(wa_status == 200 and wa_bytes >= 5_000)

    # Step 6 - ipdata.co/me and whatismyipaddress.com.
    ipdata_status, ipdata_text, _ih, _ie2 = await fetch_text(
        session, IPDATA_URL, port, 8.0, headers=BROWSER_HEADERS, limit=64_000
    )
    record["ipdata_ok"] = bool(ipdata_status == 200 and ipdata_text.strip())
    record["ipdata_ip_match"] = bool(exit_ip and exit_ip in ipdata_text)
    wim_status, wim_html, wim_headers, _we2 = await fetch_text(
        session, WHATISMYIP_URL, port, 8.0, headers=BROWSER_HEADERS, limit=200_000
    )
    record["whatismyip"] = classify_whatismyip(wim_status, wim_headers, wim_html)

    return record


def build_preview_batch_config(
    records: Sequence[Dict[str, Any]], base_port: int = 31_000
) -> Dict[str, Any]:
    """Brick-parity batch config for a sample of candidate records (offline)."""
    entries: List[Tuple[Any, int, Dict[str, Any]]] = []
    for index, record in enumerate(records):
        node = collector.parse_node_info(str(record.get("link") or ""))
        if node is None:
            continue
        node.iran_verified = True
        outbound = collector.build_singbox_outbound_for_node(
            node,
            tag=f"aa_{index}",
            bind_interface="",
            connect_timeout="4s",
        )
        if outbound is None:
            continue
        entries.append((node, base_port + index, outbound))
    return collector._build_singbox_batch_config(entries, bind_interface="")


def _failed_records(
    records: Sequence[Dict[str, Any]], reason: str
) -> List[Dict[str, Any]]:
    out: List[Dict[str, Any]] = []
    for record in records:
        base = _base_record(record)
        base["fail_reasons"] = [reason]
        base["tier"] = "FAIL"
        base["audit_score"] = 0.0
        out.append(base)
    return out


async def audit_batch(
    binary: str,
    records: Sequence[Dict[str, Any]],
    stream_seconds: float = 30.0,
    min_sustained_kbps: float = 200.0,
    concurrency: int = 8,
) -> List[Dict[str, Any]]:
    """Audit one batch inside a temporary sing-box process (strictly killed)."""
    parsed: List[Tuple[Dict[str, Any], Any, Dict[str, Any]]] = []
    invalid: List[Dict[str, Any]] = []
    for index, record in enumerate(records):
        node = collector.parse_node_info(str(record.get("link") or ""))
        if node is None:
            invalid.append(record)
            continue
        node.iran_verified = True
        outbound = collector.build_singbox_outbound_for_node(
            node,
            tag=f"aa_{index}",
            bind_interface="",
            connect_timeout="4s",
        )
        if outbound is None:
            invalid.append(record)
            continue
        parsed.append((record, node, outbound))

    results: List[Dict[str, Any]] = _failed_records(invalid, "invalid_node")
    if not parsed:
        return results

    ports = collector._allocate_free_ports(len(parsed))
    entries = [
        (node, port, outbound)
        for (_record, node, outbound), port in zip(parsed, ports)
    ]
    record_by_port: Dict[int, Dict[str, Any]] = {
        int(port): record for (record, _node, _outbound), port in zip(parsed, ports)
    }
    valid = await collector._bisect_valid_singbox_entries(
        binary, entries, bind_interface=""
    )
    valid_ports = {int(port) for (_node, port, _outbound) in valid}
    for (record, _node, _outbound), port in zip(parsed, ports):
        if int(port) not in valid_ports:
            results.append(_failed_records([record], "singbox_invalid")[0])
    if not valid:
        return results

    cfg = collector._build_singbox_batch_config(valid, bind_interface="")
    fd, cfg_path = tempfile.mkstemp(prefix="brick_aa_cfg_", suffix=".json")
    proc = None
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
            results.extend(
                _failed_records(
                    [record_by_port[int(entry[1])] for entry in valid],
                    "singbox_not_ready",
                )
            )
            return results

        connector = aiohttp.TCPConnector(limit=max(8, concurrency * 4))
        sem = asyncio.Semaphore(max(1, int(concurrency)))
        async with aiohttp.ClientSession(connector=connector) as session:
            async def _one(port: int) -> Tuple[int, Dict[str, Any]]:
                async with sem:
                    return port, await probe_node(
                        session, port, stream_seconds, min_sustained_kbps
                    )

            probed = await asyncio.gather(
                *(_one(int(entry[1])) for entry in valid)
            )

        for port, probe in probed:
            base = _base_record(record_by_port[int(port)])
            base.update(probe)
            base["singbox_valid"] = True
            tier, reasons = assign_tier(base)
            base["tier"] = tier
            base["fail_reasons"] = reasons
            base["audit_score"] = compute_audit_score(base)
            results.append(base)
    finally:
        if proc is not None and proc.returncode is None:
            try:
                proc.terminate()
                await asyncio.wait_for(proc.wait(), timeout=5.0)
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
    return results


async def run_shard(
    shard_file: str,
    out_file: str,
    singbox_bin: str,
    batch_size: int = 16,
    concurrency: int = 8,
    stream_seconds: float = 30.0,
    min_sustained_kbps: float = 200.0,
) -> Dict[str, Any]:
    payload = json.loads(Path(shard_file).read_text(encoding="utf-8"))
    nodes = payload.get("nodes") or []
    shard_index = int(payload.get("shard") or 0)

    records: List[Dict[str, Any]] = []
    for start in range(0, len(nodes), max(1, int(batch_size))):
        batch = nodes[start : start + max(1, int(batch_size))]
        records.extend(
            await audit_batch(
                singbox_bin,
                batch,
                stream_seconds=stream_seconds,
                min_sustained_kbps=min_sustained_kbps,
                concurrency=concurrency,
            )
        )

    tiers = {"PLATINUM": 0, "GOLD": 0, "PARTIAL": 0, "FAIL": 0}
    for record in records:
        tiers[str(record.get("tier") or "FAIL")] = (
            tiers.get(str(record.get("tier") or "FAIL"), 0) + 1
        )
    result = {
        "shard": shard_index,
        "tested": len(records),
        "singbox_valid": sum(1 for r in records if r.get("singbox_valid")),
        "tiers": tiers,
        "records": records,
    }
    parent = os.path.dirname(out_file) or "."
    os.makedirs(parent, exist_ok=True)
    Path(out_file).write_text(
        json.dumps(result, ensure_ascii=False), encoding="utf-8"
    )
    return result


def main(argv: Optional[List[str]] = None) -> int:
    parser = argparse.ArgumentParser(description="Deep app-audit one shard.")
    parser.add_argument("--shard-file", required=True)
    parser.add_argument("--out-file", required=True)
    parser.add_argument("--singbox-bin", required=True)
    parser.add_argument("--batch-size", type=int, default=16)
    parser.add_argument("--concurrency", type=int, default=8)
    parser.add_argument("--stream-seconds", type=float, default=30.0)
    parser.add_argument("--min-sustained-kbps", type=float, default=200.0)
    args = parser.parse_args(argv)

    result = asyncio.run(
        run_shard(
            shard_file=args.shard_file,
            out_file=args.out_file,
            singbox_bin=args.singbox_bin,
            batch_size=args.batch_size,
            concurrency=args.concurrency,
            stream_seconds=args.stream_seconds,
            min_sustained_kbps=args.min_sustained_kbps,
        )
    )
    print(
        "audit_shard: shard={shard} tested={tested} valid={singbox_valid} "
        "platinum={p} gold={g} partial={b} fail={f}".format(
            shard=result["shard"],
            tested=result["tested"],
            singbox_valid=result["singbox_valid"],
            p=result["tiers"]["PLATINUM"],
            g=result["tiers"]["GOLD"],
            b=result["tiers"]["PARTIAL"],
            f=result["tiers"]["FAIL"],
        )
    )
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
