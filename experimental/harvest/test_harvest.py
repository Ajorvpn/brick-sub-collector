"""Offline unit + end-to-end tests for the removable harvest benchmark.

No network is touched: every fetch/probe dependency is mocked or faked.
"""

from __future__ import annotations

import asyncio
import base64
import json
import re
import sys
import tempfile
import unittest
from pathlib import Path
from typing import Any, Dict, List, Optional
from unittest import mock

_REPO_ROOT = Path(__file__).resolve().parents[2]
if str(_REPO_ROOT) not in sys.path:
    sys.path.insert(0, str(_REPO_ROOT))

try:
    import yaml
except ImportError:  # pragma: no cover - PyYAML is optional locally
    yaml = None

import collector  # noqa: E402
from experimental.harvest import aggregate, common, prep, shard_bench  # noqa: E402

REALITY_PBK = "ribQDOlZ69PzvZ1EDF0EcmMvbq_T5RQrVRBSGUU2riU"
REALITY_SID = "a0030945"

LINK_REALITY = (
    "vless://uuid-a@2.2.2.2:443?security=reality&sni=www.example.com"
    f"&pbk={REALITY_PBK}&sid={REALITY_SID}&type=tcp#A"
)
LINK_VLESS_TLS_WS = (
    "vless://uuid-b@3.3.3.3:2053?security=tls&sni=cdn.example.com&type=ws&path=%2Fws#B"
)
LINK_TROJAN = "trojan://pass-c@4.4.4.4:8443?sni=edge.example.com&type=tcp#C"


def _vmess_link(**overrides: Any) -> str:
    cfg = {
        "add": "5.5.5.5",
        "port": 2053,
        "id": "uuid-d",
        "aid": 0,
        "net": "ws",
        "tls": "tls",
        "sni": "vm.example.com",
        "path": "/vm",
    }
    cfg.update(overrides)
    payload = base64.b64encode(json.dumps(cfg).encode()).decode()
    return "vmess://" + payload


class TestReadmeSections(unittest.TestCase):
    def test_only_five_usable_sections_are_parsed(self):
        readme = "\n".join(
            [
                "# Title",
                "https://ignored.example.org/toc",
                "## Mixed Subscription Links",
                "```",
                "https://raw.githubusercontent.com/a/b/main/sub.txt",
                "```",
                "## VLESS Subscription Links",
                "https://raw.githubusercontent.com/c/d/main/vless.txt",
                "## VMess Subscription Links",
                "https://raw.githubusercontent.com/e/f/main/vmess.txt",
                "## Trojan Subscription Links",
                "https://raw.githubusercontent.com/g/h/main/trojan.txt",
                "## Shadowsocks Subscription Links",
                "https://raw.githubusercontent.com/i/j/main/ss.txt",
                "## Hysteria2 and TUIC Subscription Links",
                "https://raw.githubusercontent.com/k/l/main/hy2.txt",
                "## Clash and Mihomo YAML Links",
                "https://raw.githubusercontent.com/m/n/main/clash.yaml",
                "## Sing-box and JSON Links",
                "https://raw.githubusercontent.com/o/p/main/box.json",
                "## Sources and Credits",
                "https://github.com/someone",
            ]
        )
        urls = prep.extract_subscription_urls(readme)
        self.assertEqual(len(urls), 5)
        joined = "\n".join(urls)
        for unwanted in ("hy2.txt", "clash.yaml", "box.json", "toc", "github.com/someone"):
            self.assertNotIn(unwanted, joined)
        for wanted in ("sub.txt", "vless.txt", "vmess.txt", "trojan.txt", "ss.txt"):
            self.assertIn(wanted, joined)

    def test_duplicates_collapse_and_labels_hide_hostnames(self):
        readme = "\n".join(
            [
                "## Mixed Subscription Links",
                "https://raw.githubusercontent.com/owner/repo/main/sub.txt",
                "https://raw.githubusercontent.com/owner/repo/main/sub.txt",
            ]
        )
        urls = prep.extract_subscription_urls(readme)
        self.assertEqual(len(urls), 1)
        label = prep.source_label(urls[0])
        self.assertEqual(label, "owner/repo/sub.txt")
        self.assertNotIn("raw.githubusercontent", label)
        self.assertNotIn("://", label)


class TestIranScoring(unittest.TestCase):
    def test_classify_proto_sec_net_never_mislabels_tls_as_reality(self):
        cases = {
            LINK_REALITY: "vless+reality+tcp",
            LINK_VLESS_TLS_WS: "vless+tls+ws",
            "vless://u@1.1.1.1:443?security=tls&sni=a.example.com&type=tcp#t": "vless+tls+tcp",
            "ss://aes-256-gcm:pw@1.1.1.1:8388#s": "ss+none+tcp",
            _vmess_link(): "vmess+tls+ws",
        }
        for link, expected in cases.items():
            node = collector.parse_node_info(link)
            self.assertIsNotNone(node, link)
            self.assertEqual(common.classify_proto_sec_net(node), expected, link)

    def test_rare_reality_node_beats_crowded_plain_node(self):
        winner = {
            "speed_kbps": 200.0,
            "proto_sec_net": "vless+reality+tcp",
            "port": 443,
            "appearance_count": 1,
            "in_openray": False,
            "exit_ip_consistent": True,
            "exit_country": "DE",
            "zombie_passed": True,
            "warmup_30kb_ms": 300.0,
        }
        burned = {
            "speed_kbps": 200.0,
            "proto_sec_net": "vmess+none+tcp",
            "port": 2096,
            "appearance_count": 20,
            "in_openray": True,
            "exit_ip_consistent": False,
            "exit_country": "IR",
            "zombie_passed": False,
            "warmup_30kb_ms": 9000.0,
        }
        self.assertGreater(
            common.compute_iran_readiness_score(winner),
            common.compute_iran_readiness_score(burned),
        )

    def test_transport_and_rarity_tables(self):
        self.assertEqual(common.iran_transport_bonus("vless+reality+tcp", 443), 45.0)
        self.assertEqual(common.iran_transport_bonus("vmess+none+tcp", 2096), -5.0)
        self.assertEqual(common.iran_transport_bonus("unknown+none+tcp", 1234), 0.0)
        self.assertEqual(common.iran_rarity_bonus(1, False), 35.0)
        self.assertEqual(common.iran_rarity_bonus(2, False), 25.0)
        self.assertEqual(common.iran_rarity_bonus(4, False), 12.0)
        self.assertEqual(common.iran_rarity_bonus(9, False), 0.0)
        self.assertEqual(common.iran_rarity_bonus(20, False), -20.0)
        self.assertEqual(common.iran_rarity_bonus(1, True), 20.0)

    def test_pre_score_prefers_fresh_fast_reality(self):
        fresh = common.compute_pre_score("vless+reality+tcp", 443, 1, False, 120.0)
        stale = common.compute_pre_score("vmess+none+tcp", 2096, 12, True, 900.0)
        self.assertGreater(fresh, stale)


class TestBuilderParity(unittest.TestCase):
    def test_reality_outbound_keeps_fragment_parity(self):
        node, outbound = shard_bench.build_outbound_for_link(LINK_REALITY, "hb_0")
        self.assertIsNotNone(node)
        self.assertIsNotNone(outbound)
        self.assertEqual(outbound["type"], "vless")
        self.assertTrue(outbound["tls"]["reality"]["enabled"])
        self.assertTrue(outbound["tls"]["fragment"])
        self.assertTrue(outbound["tls"]["record_fragment"])
        self.assertEqual(outbound["tls"]["fragment_fallback_delay"], "500ms")

    def test_vless_tls_ws_outbound_has_transport(self):
        _node, outbound = shard_bench.build_outbound_for_link(LINK_VLESS_TLS_WS, "hb_1")
        self.assertIsNotNone(outbound)
        self.assertEqual(outbound["transport"]["type"], "ws")
        self.assertNotIn("reality", outbound["tls"])

    def test_invalid_ss2022_key_rejected(self):
        link = "ss://2022-blake3-aes-256-gcm:not-base64-key@6.6.6.6:9443#bad"
        node, outbound = shard_bench.build_outbound_for_link(link, "hb_2")
        self.assertIsNone(node)
        self.assertIsNone(outbound)

    def test_xhttp_transport_rejected(self):
        link = (
            "vless://uuid-e@7.7.7.7:443?security=tls&sni=x.example.com&type=xhttp#bad"
        )
        node, outbound = shard_bench.build_outbound_for_link(link, "hb_3")
        self.assertIsNone(node)
        self.assertIsNone(outbound)

    def test_plaintext_vless_rejected(self):
        link = "vless://uuid-f@8.8.8.8:9443?security=none&type=tcp#plain"
        node, outbound = shard_bench.build_outbound_for_link(link, "hb_4")
        self.assertIsNone(node)
        self.assertIsNone(outbound)


class _FakeResponse:
    def __init__(self, status: int, body: bytes, delay: float = 0.0):
        self.status = status
        self._body = body
        self._delay = delay

    async def read(self) -> bytes:
        if self._delay:
            await asyncio.sleep(self._delay)
        return self._body

    async def __aenter__(self) -> "_FakeResponse":
        return self

    async def __aexit__(self, *_exc: Any) -> bool:
        return False


class _FakeSession:
    """Minimal aiohttp-like session keyed by URL."""

    def __init__(self, mapping: Dict[str, Any]):
        self.mapping = mapping
        self.requested: List[str] = []

    def get(self, url: str, **_kwargs: Any) -> _FakeResponse:
        self.requested.append(url)
        entry = self.mapping.get(url)
        if entry is None:
            raise RuntimeError("unexpected url")
        if callable(entry):
            entry = entry()
        status, body, *rest = entry
        delay = rest[0] if rest else 0.0
        return _FakeResponse(status, body, delay)


def _trace(ip: str = "203.0.113.9", loc: str = "DE") -> bytes:
    return f"fl=1\nip={ip}\nts=1\nloc={loc}\n".encode()


class TestFourGateProbe(unittest.IsolatedAsyncioTestCase):
    async def test_healthy_250_kbps_node_passes_all_gates(self):
        session = _FakeSession(
            {
                common.TRACE_URL: (200, _trace()),
                common.WARMUP_30KB_URL: (200, b"a" * 30_320),
                common.SPEED_304KB_URL: (200, b"b" * 304_176, 0.35),
                common.IPIFY_URL: (200, b"203.0.113.9"),
                common.ZOMBIE_10KB_URL: (200, b"c" * 10_474),
            }
        )
        result = await shard_bench.probe_gates(session, 12345, 150.0)
        self.assertTrue(result["trace_pass"])
        self.assertTrue(result["kb30_pass"])
        self.assertTrue(result["kb304_pass"])
        self.assertGreaterEqual(result["speed_kbps"], 150.0)
        self.assertTrue(result["ge150_pass"])
        self.assertEqual(await shard_bench.probe_ipify(session, 12345), "203.0.113.9")
        self.assertTrue(await shard_bench.probe_zombie(session, 12345))

    async def test_iran_exit_is_rejected_at_gate_one(self):
        session = _FakeSession({common.TRACE_URL: (200, _trace(loc="IR"))})
        result = await shard_bench.probe_gates(session, 12346, 150.0)
        self.assertFalse(result["trace_pass"])
        self.assertFalse(result["ge150_pass"])
        # Gate 2 must never run once Gate 1 fails.
        self.assertNotIn(common.WARMUP_30KB_URL, session.requested)

    async def test_partial_freeze_under_25kb_is_rejected(self):
        session = _FakeSession(
            {
                common.TRACE_URL: (200, _trace()),
                common.WARMUP_30KB_URL: (200, b"a" * 20_000),
            }
        )
        result = await shard_bench.probe_gates(session, 12347, 150.0)
        self.assertTrue(result["trace_pass"])
        self.assertFalse(result["kb30_pass"])
        self.assertFalse(result["ge150_pass"])

    async def test_slow_node_below_150_kbps_is_rejected(self):
        session = _FakeSession(
            {
                common.TRACE_URL: (200, _trace()),
                common.WARMUP_30KB_URL: (200, b"a" * 30_320),
                common.SPEED_304KB_URL: (200, b"b" * 304_176, 2.6),
            }
        )
        result = await shard_bench.probe_gates(session, 12348, 150.0)
        self.assertTrue(result["kb304_pass"])
        self.assertTrue(result["ge80_pass"])
        self.assertFalse(result["ge150_pass"])

    async def test_zombie_failure_is_detected(self):
        session = _FakeSession({common.ZOMBIE_10KB_URL: (200, b"c" * 500)})
        self.assertFalse(await shard_bench.probe_zombie(session, 12349))

    async def test_ipify_failure_is_fail_open(self):
        session = _FakeSession({})
        self.assertIsNone(await shard_bench.probe_ipify(session, 12350))


README_FIXTURE = "\n".join(
    [
        "# mehdi catalog",
        "## Mixed Subscription Links",
        "```",
        "https://raw.githubusercontent.com/subs/mixed/refs/heads/main/mixed.txt",
        "```",
        "## VLESS Subscription Links",
        "```",
        "https://raw.githubusercontent.com/subs/vless/refs/heads/main/vless.txt",
        "```",
        "## Hysteria2 and TUIC Subscription Links",
        "```",
        "https://raw.githubusercontent.com/subs/hy2/refs/heads/main/hy2.txt",
        "```",
        "## Clash and Mihomo YAML Links",
        "```",
        "https://raw.githubusercontent.com/subs/clash/refs/heads/main/clash.yaml",
        "```",
        "## Sing-box and JSON Links",
        "```",
        "https://raw.githubusercontent.com/subs/box/refs/heads/main/box.json",
        "```",
    ]
)

MIXED_URL = "https://raw.githubusercontent.com/subs/mixed/refs/heads/main/mixed.txt"
VLESS_URL = "https://raw.githubusercontent.com/subs/vless/refs/heads/main/vless.txt"
OPENRAY_URL = "https://openray.example.net/top.txt"


def _survivor(
    exit_ip: str,
    country: str,
    speed: float,
    sources: List[str],
    zombie: bool = True,
) -> Dict[str, Any]:
    return {
        "link": LINK_REALITY,
        "sources": sources,
        "appearance_count": len(sources),
        "in_openray": False,
        "proto_sec_net": "vless+reality+tcp",
        "port": 443,
        "exit_ip": exit_ip,
        "exit_country": country,
        "exit_ip_consistent": True,
        "warmup_30kb_ms": 400.0,
        "speed_kbps": speed,
        "zombie_passed": zombie,
    }


class TestEndToEndPipeline(unittest.IsolatedAsyncioTestCase):
    async def test_prep_then_aggregate_is_clean_and_diverse(self):
        tmp = Path(tempfile.mkdtemp())
        readme_path = tmp / "README.md"
        readme_path.write_text(README_FIXTURE, encoding="utf-8")
        openray_path = tmp / "openray.txt"
        openray_path.write_text(OPENRAY_URL + "\n", encoding="utf-8")

        mixed_text = "\n".join([LINK_REALITY, LINK_VLESS_TLS_WS, _vmess_link()])
        vless_text = "\n".join([LINK_REALITY, LINK_TROJAN])
        mapping = {
            MIXED_URL: mixed_text,
            VLESS_URL: vless_text,
            OPENRAY_URL: LINK_REALITY,
        }
        fetched: List[str] = []

        async def fake_fetch(urls, **_kwargs):
            fetched.extend(urls)
            return {url: mapping.get(url) for url in urls}

        out_dir = tmp / "prep"
        with mock.patch.object(prep, "fetch_all_texts", side_effect=fake_fetch):
            meta = await prep.run_prep(
                readme_path=str(readme_path),
                out_dir=str(out_dir),
                shards=2,
                max_total_nodes=100,
                max_per_sub=40,
                skip_tcp_check=True,
                openray_source_path=str(openray_path),
            )

        self.assertEqual(meta["readme_urls_total"], 2)
        self.assertNotIn(
            "https://raw.githubusercontent.com/subs/hy2/refs/heads/main/hy2.txt", fetched
        )
        self.assertNotIn(
            "https://raw.githubusercontent.com/subs/clash/refs/heads/main/clash.yaml",
            fetched,
        )
        self.assertNotIn(
            "https://raw.githubusercontent.com/subs/box/refs/heads/main/box.json", fetched
        )
        self.assertEqual(meta["unique_valid_nodes"], 4)

        shard_files = sorted(out_dir.glob("shard_*.json"))
        self.assertEqual(len(shard_files), 2)
        all_nodes = []
        for path in shard_files:
            all_nodes.extend(json.loads(path.read_text(encoding="utf-8"))["nodes"])
        self.assertEqual(len(all_nodes), 4)
        reality = [n for n in all_nodes if n["proto_sec_net"] == "vless+reality+tcp"][0]
        self.assertEqual(reality["appearance_count"], 2)
        self.assertTrue(reality["in_openray"])

        prep_meta = json.loads((out_dir / "prep_meta.json").read_text(encoding="utf-8"))
        self.assertNotIn("://", json.dumps(prep_meta))
        catalog = prep_meta["source_catalog"]
        labels = {row["label"] for row in catalog}
        self.assertIn("mixed.txt", " ".join(labels))
        sid_mixed = next(
            row["source_id"] for row in catalog if row["label"].endswith("mixed.txt")
        )
        sid_vless = next(
            row["source_id"] for row in catalog if row["label"].endswith("vless.txt")
        )
        sid_empty = "src_unused0000"
        catalog.append(
            {
                "source_id": sid_empty,
                "label": "nobody/empty/last.txt",
                "status": "ok",
                "links": 0,
                "valid": 0,
                "tcp_alive": 0,
                "credited": 0,
            }
        )
        (out_dir / "prep_meta.json").write_text(
            json.dumps(prep_meta, ensure_ascii=False), encoding="utf-8"
        )

        results = tmp / "results"
        results.mkdir()
        shard_zero = {
            "shard": 0,
            "funnel": {key: 0 for key in aggregate.FUNNEL_KEYS},
            "survivors": [
                _survivor("198.51.100.10", "DE", 250.0, [sid_mixed]),
                _survivor("198.51.100.10", "DE", 180.0, [sid_mixed], zombie=False),
                _survivor("198.51.100.11", "DE", 250.0, [sid_mixed]),
                _survivor("198.51.100.12", "DE", 250.0, [sid_mixed]),
            ],
        }
        shard_zero["funnel"].update({"tested": 4, "ge150_pass": 4, "zombie_pass": 3})
        shard_one = {
            "shard": 1,
            "funnel": {key: 0 for key in aggregate.FUNNEL_KEYS},
            "survivors": [
                _survivor("203.0.113.20", "US", 260.0, [sid_vless]),
                _survivor("192.0.2.5", "TR", 200.0, []),
            ],
        }
        shard_one["funnel"].update({"tested": 2, "ge150_pass": 2, "zombie_pass": 2})
        (results / "shard_result_0.json").write_text(json.dumps(shard_zero), encoding="utf-8")
        (results / "shard_result_1.json").write_text(json.dumps(shard_one), encoding="utf-8")

        final = tmp / "final"
        summary = aggregate.run_aggregate(
            prep_meta_path=str(out_dir / "prep_meta.json"),
            shard_results_dir=str(results),
            out_dir=str(final),
            max_candidates=10,
            write_step_summary=False,
        )

        # Exit-IP dedupe: 198.51.100.10 appears twice, only the better one stays.
        self.assertEqual(summary["winners_total"], 6)
        self.assertEqual(summary["deduped_exit_ips"], 5)

        # /24 diversity: at most 2 nodes per entry and exit subnet.
        candidates = [
            line for line in (final / "harvest_candidates.txt").read_text().splitlines()
            if line.strip()
        ]
        self.assertLessEqual(len(candidates), 10)
        for line in candidates:
            self.assertIn("BrickVPN", line)
        picked = aggregate.select_candidates(
            [
                {**_survivor("198.51.100.10", "DE", 250.0, [sid_mixed]),
                 "entry_subnet": "2.2.2.0/24", "exit_subnet": "198.51.100.0/24"},
                {**_survivor("198.51.100.11", "DE", 249.0, [sid_mixed]),
                 "entry_subnet": "2.2.2.0/24", "exit_subnet": "198.51.100.0/24"},
                {**_survivor("198.51.100.12", "DE", 248.0, [sid_mixed]),
                 "entry_subnet": "2.2.2.0/24", "exit_subnet": "198.51.100.0/24"},
            ],
            max_candidates=10,
        )
        self.assertEqual(len(picked), 2)

        # Leaderboard verdict accuracy.
        leaderboard = json.loads(
            (final / "source_leaderboard.json").read_text(encoding="utf-8")
        )["sources"]
        by_id = {row["source_id"]: row for row in leaderboard}
        self.assertEqual(by_id[sid_mixed]["verdict"], "RECOMMENDED")
        self.assertEqual(by_id[sid_mixed]["unique_exit_ips"], 3)
        self.assertEqual(by_id[sid_vless]["verdict"], "WATCH")
        self.assertEqual(by_id[sid_empty]["verdict"], "NO-GO")

        # Zero raw URIs / IPs anywhere in the shareable reports.
        ipv4 = re.compile(r"\b(?:\d{1,3}\.){3}\d{1,3}\b")
        for name in (
            "source_leaderboard.md",
            "source_leaderboard.json",
            "harvest_summary.json",
        ):
            text = (final / name).read_text(encoding="utf-8")
            self.assertNotIn("://", text, name)
            self.assertIsNone(ipv4.search(text), name)
            for uri_scheme in ("vless://", "vmess://", "trojan://", "ss://"):
                self.assertNotIn(uri_scheme, text, name)

        workflow_path = _REPO_ROOT / ".github/workflows/experimental_harvest.yml"
        self.assertTrue(workflow_path.is_file())
        if yaml is None:  # pragma: no cover
            self.skipTest("PyYAML not installed")
        workflow = yaml.safe_load(workflow_path.read_text(encoding="utf-8"))
        triggers = workflow.get("on", workflow.get(True))
        self.assertEqual(list(triggers.keys()), ["workflow_dispatch"])
        self.assertNotIn("schedule", triggers)
        self.assertNotIn("push", triggers)
        self.assertEqual(workflow["permissions"]["contents"], "read")
        self.assertEqual(
            workflow["jobs"]["benchmark"]["strategy"]["matrix"]["shard"],
            [0, 1, 2, 3, 4, 5, 6, 7],
        )
        self.assertIs(
            workflow["jobs"]["benchmark"]["strategy"]["fail-fast"], False
        )
        self.assertEqual(workflow["jobs"]["aggregate"]["needs"], "benchmark")


if __name__ == "__main__":
    unittest.main()
