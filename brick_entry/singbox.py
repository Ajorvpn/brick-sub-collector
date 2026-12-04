"""sing-box v1.14.x configuration + process helpers for entry-hop verification.

Every entry hop is exactly one outbound of the proven schema::

    {"type": "http", "tag": "entry-<idx>", "server": "<ip>", "server_port": 443,
     "connect_timeout": "4s",
     "tls": {"enabled": true, "server_name": "<ip>", "insecure": true}}

``bind_interface`` is attached only when ``BRICK_BIND_INTERFACE`` is set (local
Iran-side testing).  On GitHub Actions it stays unset and is omitted.
"""

from __future__ import annotations

import asyncio
import json
import os
import shutil
import socket
import tempfile
from contextlib import asynccontextmanager
from typing import Any, AsyncIterator, Dict, List, Optional, Sequence, Tuple

from .entry_parser import ENTRY_PORT, Entry

CONNECT_TIMEOUT = "4s"
DIRECT_TAG = "direct"


def find_singbox_binary(explicit: Optional[str] = None) -> Optional[str]:
    """Locate a sing-box binary: arg -> ``SINGBOX_BIN`` -> PATH -> known builds."""
    candidates = [
        explicit,
        os.environ.get("SINGBOX_BIN"),
        shutil.which("sing-box"),
        os.path.expanduser("~/.local/bin/sing-box-direct"),
        os.path.expanduser("~/.cache/brick-sing-box-build/sing-box/sing-box"),
    ]
    for path in candidates:
        if path and os.path.isfile(path) and os.access(path, os.X_OK):
            return path
    return None


def build_entry_outbound(
    entry: Entry, index: int, bind_interface: Optional[str] = None
) -> Dict[str, Any]:
    """Build the exact ``http`` + ``tls`` entry outbound for one hop."""
    outbound: Dict[str, Any] = {
        "type": "http",
        "tag": f"entry-{index}",
        "server": entry.server_name,
        "server_port": ENTRY_PORT,
        "connect_timeout": CONNECT_TIMEOUT,
        "tls": {
            "enabled": True,
            "server_name": entry.server_name,
            "insecure": True,
        },
    }
    iface = (bind_interface or "").strip()
    if iface:
        outbound["bind_interface"] = iface
    return outbound


def build_config(
    entries: Sequence[Entry],
    ports: Sequence[int],
    bind_interface: Optional[str] = None,
) -> Dict[str, Any]:
    """Build the batch config: one HTTP inbound per entry, routed to its hop."""
    iface = (bind_interface or "").strip()
    inbounds: List[Dict[str, Any]] = []
    outbounds: List[Dict[str, Any]] = []
    rules: List[Dict[str, Any]] = []
    for idx, (entry, port) in enumerate(zip(entries, ports)):
        in_tag = f"in_{idx}"
        outbound = build_entry_outbound(entry, idx, bind_interface)
        inbounds.append(
            {
                "type": "http",
                "tag": in_tag,
                "listen": "127.0.0.1",
                "listen_port": port,
            }
        )
        outbounds.append(outbound)
        rules.append({"inbound": [in_tag], "outbound": outbound["tag"]})

    direct: Dict[str, Any] = {"type": "direct", "tag": DIRECT_TAG}
    if iface:
        direct["bind_interface"] = iface
    outbounds.append(direct)

    config: Dict[str, Any] = {"log": {"level": "error"}}
    if iface:
        # The direct DNS resolver egresses on the same interface as the entries;
        # every hop is an IP literal, so no resolver address is hardcoded here.
        config["dns"] = {
            "servers": [
                {
                    "tag": "dns-direct",
                    "type": "local",
                    "detour": DIRECT_TAG,
                }
            ]
        }
    config["inbounds"] = inbounds
    config["outbounds"] = outbounds
    route: Dict[str, Any] = {"rules": rules + [{"action": "reject"}], "final": DIRECT_TAG}
    if iface:
        route["auto_detect_interface"] = False
    config["route"] = route
    return config


async def check_config(binary: str, config: Dict[str, Any]) -> bool:
    """Run ``sing-box check -c <tmp.json>`` on a generated config."""
    fd, path = tempfile.mkstemp(prefix="brick_entry_cfg_", suffix=".json")
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(config, handle)
        proc = await asyncio.create_subprocess_exec(
            binary,
            "check",
            "-c",
            path,
            stdout=asyncio.subprocess.PIPE,
            stderr=asyncio.subprocess.PIPE,
        )
        try:
            await asyncio.wait_for(proc.communicate(), timeout=10.0)
        except asyncio.TimeoutError:
            proc.kill()
            await proc.wait()
            return False
        return proc.returncode == 0
    finally:
        try:
            os.remove(path)
        except OSError:
            pass


def allocate_free_ports(count: int) -> List[int]:
    """Allocate *count* distinct loopback ports."""
    socks: List[socket.socket] = []
    ports: List[int] = []
    try:
        for _ in range(max(0, count)):
            sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            sock.bind(("127.0.0.1", 0))
            ports.append(sock.getsockname()[1])
            socks.append(sock)
    finally:
        for sock in socks:
            try:
                sock.close()
            except OSError:
                pass
    return ports


async def wait_for_port(
    port: int, timeout: float = 5.0, proc: Optional[asyncio.subprocess.Process] = None
) -> bool:
    """Poll until the local HTTP inbound accepts TCP connections.

    Returns False immediately if *proc* has already exited (crashed).
    """
    deadline = asyncio.get_running_loop().time() + timeout
    while asyncio.get_running_loop().time() < deadline:
        if proc is not None and proc.returncode is not None:
            return False
        try:
            _reader, writer = await asyncio.wait_for(
                asyncio.open_connection("127.0.0.1", port), timeout=0.3
            )
            writer.close()
            await writer.wait_closed()
            return True
        except Exception:
            await asyncio.sleep(0.05)
    return False


@asynccontextmanager
async def run_batch(
    binary: str, config: Dict[str, Any], first_port: int
) -> AsyncIterator[List[Tuple[int, int]]]:
    """Start ``sing-box run`` for one batch and yield ``(index, port)`` pairs.

    stdout/stderr are never attached as unread pipes: stdout goes to DEVNULL and
    stderr goes to a temporary log file that is always unlinked on exit, so a
    chatty sing-box can never deadlock the collector on a full pipe buffer.
    """
    fd, path = tempfile.mkstemp(prefix="brick_entry_run_", suffix=".json")
    err_fd, err_path = tempfile.mkstemp(prefix="brick_entry_err_", suffix=".log")
    proc: Optional[asyncio.subprocess.Process] = None
    ports = [
        (idx, inbound["listen_port"])
        for idx, inbound in enumerate(config.get("inbounds", []))
    ]
    try:
        with os.fdopen(fd, "w", encoding="utf-8") as handle:
            json.dump(config, handle)
        fd = -1
        proc = await asyncio.create_subprocess_exec(
            binary,
            "run",
            "-c",
            path,
            stdout=asyncio.subprocess.DEVNULL,
            stderr=err_fd,
        )
        try:
            os.close(err_fd)
        except OSError:
            pass
        err_fd = -1
        if not await wait_for_port(first_port, proc=proc):
            yield []
        else:
            yield ports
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
        if err_fd >= 0:
            try:
                os.close(err_fd)
            except OSError:
                pass
        try:
            os.remove(err_path)
        except OSError:
            pass
        try:
            os.remove(path)
        except OSError:
            pass


def bind_interface_from_env() -> Optional[str]:
    """Read ``BRICK_BIND_INTERFACE`` (unset/empty means no binding)."""
    iface = (os.environ.get("BRICK_BIND_INTERFACE") or "").strip()
    return iface or None
