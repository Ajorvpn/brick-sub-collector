"""Offline unit + end-to-end tests for the removable deep app audit.

No network is touched: every classifier, metric, tier rule and aggregation
path is exercised deterministically. ``tempfile.TemporaryDirectory()`` is used
everywhere so no scratch directory is ever leaked.
"""

from __future__ import annotations

import asyncio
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

from experimental.app_audit import (  # noqa: E402
    aggregate_audit,
    audit_shard,
    prepare_audit,
    targets,
)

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

LINK_RE = re.compile(r"(?:vless|vmess|trojan|ss)://")
IPV4_RE = re.compile(r"(?<![\w.])(?:\d{1,3}\.){3}\d{1,3}(?![\w.])")

TG_HTML_FIXTURE = """
<div class="tgme_widget_message_wrap">
  <a class="tgme_widget_message_photo_wrap" href="https://t.me/wbnet/107896"
     style="background-image:url('https://cdn4.telesco.pe/file/AAAA-first-photo.jpg')"></a>
  <a class="tgme_widget_message_video_player" href="https://t.me/wbnet/107913">
    <i class="tgme_widget_message_video_thumb"
       style="background-image:url('https://cdn4.telesco.pe/file/thumb-shot.jpg')"></i>
    <video src="https://cdn4.telesco.pe/file/clip-one.MP4?token=abc"></video>
  </a>
  <img src="https://telegram.org/img/emoji/40/F09F9B91.png">
  <a href="https://example.com/not-media.jpg">x</a>
</div>
"""


def _pass_record(link: str, exit_ip: str, country: str = "DE") -> Dict[str, Any]:
    return {
        "link": link,
        "proto_sec_net": "vless+reality+tcp",
        "port": 443,
        "singbox_valid": True,
        "aborted": False,
        "trace_ok": True,
        "exit_ip": exit_ip,
        "exit_country": country,
        "trace_ms": 120.0,
        "tg_ok": True,
        "tg_media_ok": True,
        "tg_media_bytes": 420_000,
        "tg_media_kbps": 820.0,
        "tg_api_ok": True,
        "tg_api_status": 302,
        "tg_dc_tcp_ok": True,
        "yt_204_ok": True,
        "yt_watch": "CLEAN",
        "yt_thumb_ok": True,
        "yt_thumb_bytes": 15_921,
        "stream_stable_pass": True,
        "stream_kbps": 910.0,
        "stream": {
            "total_bytes": 12_000_000,
            "duration_s": 30.0,
            "sustained_kbps": 910.0,
            "first_10s_kbps": 950.0,
            "last_10s_kbps": 900.0,
            "decay_ratio": 0.95,
            "max_stall_sec": 0.0,
            "samples": 31,
            "stable_pass": True,
        },
        "ig_profile": "CLEAN",
        "ig_cdn_ok": True,
        "wa_ok": True,
        "ipdata_ok": True,
        "ipdata_ip_match": True,
        "whatismyip": "CLEAN",
        "tier": "PLATINUM",
        "fail_reasons": [],
        "audit_score": 100.0,
    }


class TestTelegramMediaExtraction(unittest.TestCase):
    def test_extracts_mp4_first_then_cdn_photos(self) -> None:
        urls = targets.extract_telegram_media_urls(TG_HTML_FIXTURE)
        self.assertTrue(urls)
        self.assertIn(".MP4", urls[0])
        self.assertIn("cdn4.telesco.pe", urls[0])
        self.assertEqual(urls[1], "https://cdn4.telesco.pe/file/AAAA-first-photo.jpg")
        self.assertIn("https://cdn4.telesco.pe/file/thumb-shot.jpg", urls)
        self.assertTrue(all("telegram.org/img/emoji" not in url for url in urls))
        self.assertTrue(all("example.com" not in url for url in urls))

    def test_deduplicates_and_handles_escaped_slashes(self) -> None:
        html = (
            '<div style="background-image:url(\'https:\\/\\/cdn-telegram.org\\/file\\/x.jpg\')"></div>'
            '<img src="https://cdn-telegram.org/file/x.jpg">'
        )
        urls = targets.extract_telegram_media_urls(html)
        self.assertEqual(urls, ["https://cdn-telegram.org/file/x.jpg"])

    def test_empty_and_non_cdn_html(self) -> None:
        self.assertEqual(targets.extract_telegram_media_urls(""), [])
        self.assertEqual(
            targets.extract_telegram_media_urls('<img src="https://telegram.org/a.png">'),
            [],
        )


class TestClassifiers(unittest.TestCase):
    def test_youtube_watch(self) -> None:
        clean = '<script>var videoDetails={"videoId":"jNQXAC9IVRw"};</script>'
        self.assertEqual(targets.classify_youtube_watch(200, clean), "CLEAN")
        bot = "<html>Sign in to confirm you're not a bot</html>"
        self.assertEqual(targets.classify_youtube_watch(200, bot), "BOT_WALL")
        bot_unicode = "<html>confirm you\u0027re not a bot</html>"
        self.assertEqual(targets.classify_youtube_watch(200, bot_unicode), "BOT_WALL")
        self.assertEqual(targets.classify_youtube_watch(429, clean), "BLOCKED")

    def test_instagram_profile(self) -> None:
        self.assertEqual(
            targets.classify_instagram_profile(
                302, "https://www.instagram.com/accounts/login/?next=/nasa/", ""
            ),
            "LOGIN_WALL",
        )
        self.assertEqual(
            targets.classify_instagram_profile(200, "", "<html>nasa profile</html>"),
            "CLEAN",
        )
        self.assertEqual(
            targets.classify_instagram_profile(200, "", "LoginForm accounts/login"),
            "LOGIN_WALL",
        )
        self.assertEqual(targets.classify_instagram_profile(429, "", ""), "BLOCKED")
        self.assertEqual(targets.classify_instagram_profile(403, "", ""), "BLOCKED")

    def test_whatismyip(self) -> None:
        self.assertEqual(
            targets.classify_whatismyip(200, {}, "<html>Your public address</html>"),
            "CLEAN",
        )
        self.assertEqual(
            targets.classify_whatismyip(
                403, {"cf-mitigated": "challenge"}, "<title>Just a moment...</title>"
            ),
            "CF_CHALLENGE",
        )
        self.assertEqual(
            targets.classify_whatismyip(200, {}, "<title>Just a moment...</title>"),
            "CF_CHALLENGE",
        )
        self.assertEqual(targets.classify_whatismyip(503, {}, ""), "FAIL")


class TestStreamStability(unittest.TestCase):
    def test_healthy_30s_stream_passes(self) -> None:
        samples = [(float(i), int(400 * 1024 * i)) for i in range(31)]
        metrics = targets.compute_stream_stability(samples)
        self.assertTrue(metrics["stable_pass"])
        self.assertGreaterEqual(metrics["sustained_kbps"], 200.0)
        self.assertEqual(metrics["decay_ratio"], 1.0)
        self.assertEqual(metrics["max_stall_sec"], 0.0)
        self.assertGreaterEqual(metrics["total_bytes"], 3_000_000)

    def test_mid_stream_freeze_rejected(self) -> None:
        samples: List[tuple] = []
        cumulative = 0
        for i in range(31):
            if not (10 <= i < 15):
                cumulative += 400 * 1024
            samples.append((float(i), cumulative))
        metrics = targets.compute_stream_stability(samples)
        self.assertGreater(metrics["max_stall_sec"], 3.0)
        self.assertFalse(metrics["stable_pass"])

    def test_throttled_decay_rejected(self) -> None:
        samples = []
        cumulative = 0
        for i in range(31):
            cumulative += (500 if i < 15 else 50) * 1024
            samples.append((float(i), cumulative))
        metrics = targets.compute_stream_stability(samples)
        self.assertLess(metrics["decay_ratio"], 0.40)
        self.assertGreaterEqual(metrics["sustained_kbps"], 200.0)
        self.assertFalse(metrics["stable_pass"])

    def test_slow_stream_rejected(self) -> None:
        samples = [(float(i), int(100 * 1024 * i)) for i in range(31)]
        metrics = targets.compute_stream_stability(samples)
        self.assertLess(metrics["sustained_kbps"], 200.0)
        self.assertFalse(metrics["stable_pass"])

    def test_degenerate_samples_rejected(self) -> None:
        self.assertFalse(targets.compute_stream_stability([])["stable_pass"])
        self.assertFalse(
            targets.compute_stream_stability([(0.0, 0), (0.0, 0)])["stable_pass"]
        )


class TestTierAssignment(unittest.TestCase):
    def test_platinum(self) -> None:
        rec = _pass_record(LINK_REALITY, "203.0.113.10")
        tier, reasons = targets.assign_tier(rec)
        self.assertEqual(tier, "PLATINUM")
        self.assertEqual(reasons, [])
        self.assertGreaterEqual(targets.compute_audit_score(rec), 90.0)

    def test_gold_when_youtube_bot_wall_only(self) -> None:
        rec = _pass_record(LINK_REALITY, "203.0.113.11")
        rec["yt_watch"] = "BOT_WALL"
        tier, reasons = targets.assign_tier(rec)
        self.assertEqual(tier, "GOLD")
        self.assertEqual(reasons, ["yt_bot_wall"])

    def test_partial_when_non_telegram_app_fails(self) -> None:
        rec = _pass_record(LINK_REALITY, "203.0.113.12")
        rec["wa_ok"] = False
        tier, reasons = targets.assign_tier(rec)
        self.assertEqual(tier, "PARTIAL")
        self.assertIn("wa_fail", reasons)

    def test_partial_when_only_tg_media_fails(self) -> None:
        """Run 46326513560: 164 nodes passed transport but got ``FAIL``."""
        rec = _pass_record(LINK_REALITY, "fixture-exit-host-a")
        rec["tg_media_ok"] = False
        rec["tg_media_bytes"] = 25_098
        tier, reasons = targets.assign_tier(rec)
        self.assertEqual(tier, "PARTIAL")
        self.assertEqual(reasons, ["tg_media_fail"])

    def test_fail_when_telegram_dc_tcp_fails(self) -> None:
        rec = _pass_record(LINK_REALITY, "203.0.113.13")
        rec["tg_dc_tcp_ok"] = False
        tier, reasons = targets.assign_tier(rec)
        self.assertEqual(tier, "FAIL")
        self.assertIn("tg_dc_tcp_fail", reasons)

    def test_fail_when_stream_stalls(self) -> None:
        rec = _pass_record(LINK_REALITY, "203.0.113.14")
        rec["stream_stable_pass"] = False
        tier, reasons = targets.assign_tier(rec)
        self.assertEqual(tier, "FAIL")
        self.assertIn("stream_not_stable", reasons)

    def test_fail_when_exit_country_blocked(self) -> None:
        rec = _pass_record(LINK_REALITY, "203.0.113.15")
        rec["trace_ok"] = False
        rec["exit_country"] = "IR"
        tier, reasons = targets.assign_tier(rec)
        self.assertEqual(tier, "FAIL")
        self.assertIn("trace_blocked_exit", reasons)


class TestTelegramChannelMedia(unittest.IsolatedAsyncioTestCase):
    """Pin the aggregate multi-file Telegram CDN probe (run 46326513560).

    ``t.me/s/wbnet`` served ~25 KB ``.jpg`` photos on cdn4.telesco.pe, so the
    old single-URL 80 KB floor failed the whole Telegram stack on healthy
    nodes. No host is ever resolved here: the byte fetcher is patched out.
    """

    @staticmethod
    def _photo_urls(count: int) -> List[str]:
        return [
            f"cdn4.telesco.pe/file/wbnet-photo-{index}.jpg"
            for index in range(1, count + 1)
        ]

    async def test_telegram_media_aggregates_multiple_small_photos(self) -> None:
        urls = self._photo_urls(4)
        requested: List[str] = []

        async def fake_fetch(
            session: Any,
            url: str,
            port: int,
            timeout: float,
            cap: int,
            headers: Any = None,
        ) -> Any:
            requested.append(url)
            return 200, 25_098, 0.5

        with mock.patch.object(
            audit_shard, "fetch_limited_bytes", new=fake_fetch
        ):
            ok_files, total_bytes, elapsed = await (
                audit_shard.fetch_telegram_channel_media(None, urls, 31_000)
            )

        self.assertEqual(len(requested), 4)
        self.assertEqual(ok_files, 4)
        self.assertEqual(total_bytes, 100_392)
        self.assertAlmostEqual(elapsed, 2.0)
        self.assertGreaterEqual(total_bytes, targets.TG_MEDIA_MIN_BYTES)
        self.assertLess(total_bytes, targets.TG_MEDIA_MAX_BYTES)
        self.assertEqual(round(total_bytes / 1024.0 / elapsed, 1), 49.0)

    async def test_telegram_media_stops_early_on_large_video(self) -> None:
        urls = ["cdn4.telesco.pe/file/wbnet-clip.mp4"] + self._photo_urls(3)
        requested: List[str] = []

        async def fake_fetch(
            session: Any,
            url: str,
            port: int,
            timeout: float,
            cap: int,
            headers: Any = None,
        ) -> Any:
            requested.append(url)
            return 200, targets.TG_MEDIA_MAX_BYTES, 1.0

        with mock.patch.object(
            audit_shard, "fetch_limited_bytes", new=fake_fetch
        ):
            ok_files, total_bytes, elapsed = await (
                audit_shard.fetch_telegram_channel_media(None, urls, 31_000)
            )

        self.assertEqual(requested, [urls[0]])
        self.assertEqual(ok_files, 1)
        self.assertEqual(total_bytes, targets.TG_MEDIA_MAX_BYTES)
        self.assertAlmostEqual(elapsed, 1.0)


class TestConnectTunnel(unittest.TestCase):
    @staticmethod
    async def _serve(status_line: bytes):
        async def handler(reader: "asyncio.StreamReader", writer: "asyncio.StreamWriter"):
            try:
                await asyncio.wait_for(reader.readuntil(b"\r\n\r\n"), timeout=2.0)
            except Exception:
                pass
            writer.write(status_line)
            try:
                await writer.drain()
            except Exception:
                pass
            writer.close()

        server = await asyncio.start_server(handler, "127.0.0.1", 0)
        port = int(server.sockets[0].getsockname()[1])
        return server, port

    def test_accepts_connection_established(self) -> None:
        async def runner() -> bool:
            server, port = await self._serve(
                b"HTTP/1.1 200 Connection Established\r\n\r\n"
            )
            try:
                return await audit_shard.probe_http_connect_tcp(port, timeout=2.0)
            finally:
                server.close()
                await server.wait_closed()

        self.assertTrue(asyncio.run(runner()))

    def test_rejects_forbidden(self) -> None:
        async def runner() -> bool:
            server, port = await self._serve(b"HTTP/1.1 403 Forbidden\r\n\r\n")
            try:
                return await audit_shard.probe_http_connect_tcp(port, timeout=2.0)
            finally:
                server.close()
                await server.wait_closed()

        self.assertFalse(asyncio.run(runner()))

    def test_handles_closed_port(self) -> None:
        self.assertFalse(
            asyncio.run(audit_shard.probe_http_connect_tcp(9, timeout=0.3))
        )


class TestPrepareAudit(unittest.TestCase):
    def test_prepare_dedupes_and_shards(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            candidates = Path(tmp) / "harvest_candidates.txt"
            candidates.write_text(
                "\n".join([LINK_REALITY, LINK_VLESS_TLS_WS, LINK_TROJAN, LINK_REALITY])
                + "\n",
                encoding="utf-8",
            )
            meta = prepare_audit.run_prepare(
                input_file=str(candidates),
                out_dir=str(Path(tmp) / "shards"),
                shards=2,
                mode="artifact",
                source_run_id="46281036883",
            )
            self.assertEqual(meta["input_links_total"], 4)
            self.assertEqual(meta["valid_candidates"], 3)
            self.assertEqual(meta["shards"], 2)
            self.assertEqual(
                meta["per_shard"],
                [{"shard": 0, "nodes": 2}, {"shard": 1, "nodes": 1}],
            )
            shard0 = json.loads(
                (Path(tmp) / "shards" / "audit_shard_0.json").read_text(encoding="utf-8")
            )
            self.assertEqual(len(shard0["nodes"]), 2)
            self.assertIn("proto_sec_net", shard0["nodes"][0])
            blob = json.dumps(meta)
            self.assertNotIn("vless://", blob)
            self.assertIsNone(IPV4_RE.search(blob))

    def test_prepare_missing_input_returns_error(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            missing = Path(tmp) / "nope.txt"
            self.assertEqual(
                prepare_audit.main(["--input-file", str(missing), "--out-dir", tmp]),
                2,
            )

    def test_prepare_baseline_stats_are_redacted(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            candidates = Path(tmp) / "harvest_candidates.txt"
            candidates.write_text(LINK_REALITY + "\n", encoding="utf-8")
            baseline = Path(tmp) / "baseline"
            baseline.mkdir()
            (baseline / "harvest_candidates.txt").write_text(
                LINK_REALITY + "\n" + LINK_TROJAN + "\n", encoding="utf-8"
            )
            (baseline / "source_leaderboard.json").write_text(
                json.dumps(
                    {
                        "sources": [{"source_id": "src_a", "label": "owner/repo/a.txt"}],
                        "countries": [{"country": "DE", "survivors": 3}],
                        "transports": [
                            {"transport": "vless+reality+tcp", "survivors": 3}
                        ],
                    }
                ),
                encoding="utf-8",
            )
            meta = prepare_audit.run_prepare(
                input_file=str(candidates),
                out_dir=str(Path(tmp) / "shards"),
                shards=8,
                mode="fresh",
                source_run_id="111",
                baseline_dir=str(baseline),
            )
            self.assertEqual(meta["baseline"]["candidates"], 2)
            self.assertEqual(meta["baseline"]["sources"], 1)
            self.assertEqual(meta["baseline"]["countries"], {"DE": 3})
            self.assertIsNone(IPV4_RE.search(json.dumps(meta)))


class TestEndToEndAggregate(unittest.TestCase):
    def _run(self, tmp: str) -> Dict[str, Any]:
        candidates = Path(tmp) / "harvest_candidates.txt"
        candidates.write_text(
            "\n".join([LINK_REALITY, LINK_VLESS_TLS_WS, LINK_TROJAN]) + "\n",
            encoding="utf-8",
        )
        shard_dir = Path(tmp) / "shards"
        prepare_audit.run_prepare(
            input_file=str(candidates),
            out_dir=str(shard_dir),
            shards=8,
            mode="fresh",
            source_run_id="222",
        )
        results = Path(tmp) / "results"
        results.mkdir()
        records = [
            _pass_record(LINK_REALITY, "203.0.113.10"),
            _pass_record(LINK_VLESS_TLS_WS, "198.51.100.20"),
        ]
        gold = _pass_record(LINK_TROJAN, "192.0.2.30")
        gold["yt_watch"] = "BOT_WALL"
        gold["tier"] = "GOLD"
        gold["fail_reasons"] = ["yt_bot_wall"]
        (results / "audit_result_0.json").write_text(
            json.dumps(
                {"shard": 0, "tested": 2, "singbox_valid": 2, "records": records}
            ),
            encoding="utf-8",
        )
        (results / "audit_result_1.json").write_text(
            json.dumps(
                {"shard": 1, "tested": 1, "singbox_valid": 1, "records": [gold]}
            ),
            encoding="utf-8",
        )
        (results / "audit_result_7.json").write_text("{not valid json", encoding="utf-8")

        baseline = Path(tmp) / "baseline"
        baseline.mkdir()
        (baseline / "harvest_candidates.txt").write_text(
            LINK_REALITY + "\n" + LINK_VLESS_TLS_WS + "\n", encoding="utf-8"
        )
        (baseline / "source_leaderboard.json").write_text(
            json.dumps(
                {
                    "sources": [
                        {
                            "source_id": "src_a",
                            "label": "owner/repo/a.txt",
                            "fast_survivors": 5,
                            "unique_exit_ips": 2,
                        }
                    ],
                    "countries": [{"country": "DE", "survivors": 2}],
                }
            ),
            encoding="utf-8",
        )
        fresh_leaderboard = Path(tmp) / "fresh_leaderboard.json"
        fresh_leaderboard.write_text(
            json.dumps(
                {
                    "sources": [
                        {
                            "source_id": "src_a",
                            "label": "owner/repo/a.txt",
                            "fast_survivors": 7,
                            "unique_exit_ips": 3,
                        }
                    ]
                }
            ),
            encoding="utf-8",
        )

        out = Path(tmp) / "out"
        summary = aggregate_audit.run_aggregate(
            prep_meta_path=str(shard_dir / "audit_prep_meta.json"),
            shard_results_dir=str(results),
            out_dir=str(out),
            baseline_candidates=str(baseline / "harvest_candidates.txt"),
            baseline_leaderboard=str(baseline / "source_leaderboard.json"),
            fresh_leaderboard=str(fresh_leaderboard),
            write_step_summary=False,
        )
        self.assertTrue((out / "app_audit_platinum.txt").is_file())
        self.assertTrue((out / "app_audit_gold.txt").is_file())
        self.assertTrue((out / "app_audit_summary.json").is_file())
        self.assertTrue((out / "app_audit_report.md").is_file())

        report = (out / "app_audit_report.md").read_text(encoding="utf-8")
        summary_text = (out / "app_audit_summary.json").read_text(encoding="utf-8")
        for text in (report, summary_text):
            self.assertIsNone(LINK_RE.search(text))
            self.assertIsNone(IPV4_RE.search(text))
            self.assertNotIn("203.0.113", text)
        self.assertIn("Run-to-Run Drift Comparison", report)
        self.assertIn("PLATINUM (S)", report)
        self.assertIn("30s Stream Stable", report)
        self.assertEqual(summary["funnel"]["tested"], 3)
        self.assertEqual(summary["funnel"]["platinum"], 2)
        self.assertEqual(summary["funnel"]["gold"], 1)
        self.assertEqual(summary["funnel"]["selected_platinum"], 2)
        self.assertEqual(summary["funnel"]["selected_gold"], 3)
        self.assertEqual(summary["drift"]["candidate_overlap_pct"], 66.7)
        self.assertEqual(summary["drift"]["top_sources"][0]["delta"], 2)
        joined = (out / "app_audit_gold.txt").read_text(encoding="utf-8")
        self.assertIn("vless://", joined)
        return summary

    def test_end_to_end_with_drift_and_redaction(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            self._run(tmp)

    def test_missing_results_dir_is_tolerated(self) -> None:
        with tempfile.TemporaryDirectory() as tmp:
            candidates = Path(tmp) / "harvest_candidates.txt"
            candidates.write_text(LINK_REALITY + "\n", encoding="utf-8")
            shard_dir = Path(tmp) / "shards"
            prepare_audit.run_prepare(
                input_file=str(candidates), out_dir=str(shard_dir), shards=8
            )
            empty = Path(tmp) / "empty"
            empty.mkdir()
            summary = aggregate_audit.run_aggregate(
                prep_meta_path=str(shard_dir / "audit_prep_meta.json"),
                shard_results_dir=str(empty),
                out_dir=str(Path(tmp) / "out"),
            )
            self.assertEqual(summary["funnel"]["tested"], 0)
            self.assertIsNone(summary["drift"])

    def test_batch_config_is_brick_parity(self) -> None:
        cfg = audit_shard.build_preview_batch_config(
            [
                {"link": LINK_REALITY},
                {"link": "ss://aes-256-gcm:password@6.6.6.6:8388#S"},
            ]
        )
        self.assertEqual(cfg["inbounds"][0]["type"], "http")
        self.assertTrue(all(ib["listen"] == "127.0.0.1" for ib in cfg["inbounds"]))
        vless = cfg["outbounds"][0]
        self.assertEqual(vless["type"], "vless")
        self.assertTrue(vless["tls"]["fragment"])
        self.assertTrue(vless["tls"]["record_fragment"])
        self.assertEqual(vless["tls"]["fragment_fallback_delay"], "500ms")
        self.assertEqual(cfg["outbounds"][1]["type"], "shadowsocks")


class TestAuditBatch(unittest.IsolatedAsyncioTestCase):
    """Pin the port -> original record mapping inside ``audit_batch``.

    Run 46324125360 crashed all 8 shards with ``KeyError`` because
    ``record_by_port`` was rebuilt from the ``(node, port, outbound)`` entries
    with a leaked loop variable, and ``_failed_records`` received
    ``NodeInfo`` objects instead of the original candidate dicts. These tests
    advance no network traffic and never launch a real sing-box process.
    """

    @staticmethod
    def _candidates(links: List[str]) -> List[Dict[str, Any]]:
        return [
            {"link": link, "proto_sec_net": "vless+reality+tcp", "port": 443}
            for link in links
        ]

    @staticmethod
    def _fake_proc() -> Any:
        class _Proc:
            returncode: Optional[int] = None

            def terminate(self) -> None:
                self.returncode = 0

            async def wait(self) -> int:
                return 0

        return _Proc()

    async def test_audit_batch_maps_multiple_ports_to_original_records(self) -> None:
        links = [LINK_REALITY, LINK_VLESS_TLS_WS, LINK_TROJAN]
        records = self._candidates(links)
        allocated: List[int] = []
        real_alloc = audit_shard.collector._allocate_free_ports

        def fake_alloc(count: int) -> List[int]:
            ports = real_alloc(count)
            allocated.extend(ports)
            return ports

        async def fake_bisect(binary: str, entries: List[Any], bind_interface: Any = None) -> List[Any]:
            return list(entries)

        async def fake_wait(*args: Any, **kwargs: Any) -> bool:
            return True

        async def fake_probe(
            session: Any, port: int, seconds: float, min_sustained_kbps: float
        ) -> Dict[str, Any]:
            payload = _pass_record("", "fixture-exit-host")
            payload.pop("link", None)
            payload["exit_country"] = f"Z{port}"
            payload["stream_kbps"] = float(port % 997)
            return payload

        async def fake_exec(*args: Any, **kwargs: Any) -> Any:
            return self._fake_proc()

        with mock.patch.object(
            audit_shard.collector, "_allocate_free_ports", new=fake_alloc
        ), mock.patch.object(
            audit_shard.collector, "_bisect_valid_singbox_entries", new=fake_bisect
        ), mock.patch.object(
            audit_shard.collector, "_wait_for_tcp_port", new=fake_wait
        ), mock.patch.object(
            audit_shard.asyncio, "create_subprocess_exec", new=fake_exec
        ), mock.patch.object(
            audit_shard, "probe_node", new=fake_probe
        ):
            results = await audit_shard.audit_batch("sing-box", records)

        self.assertEqual(len(allocated), 3)
        self.assertEqual(len(set(allocated)), 3)
        self.assertEqual(len(results), 3)
        by_link = {record["link"]: record for record in results}
        self.assertEqual(set(by_link), set(links))
        for candidate, port in zip(records, allocated):
            result = by_link[candidate["link"]]
            self.assertTrue(result["singbox_valid"])
            self.assertEqual(result["link"], candidate["link"])
            self.assertEqual(result["exit_country"], f"Z{port}")

    async def test_audit_batch_singbox_not_ready_returns_failed_record_dicts(
        self,
    ) -> None:
        links = [LINK_REALITY, LINK_TROJAN]
        records = self._candidates(links)

        async def fake_bisect(binary: str, entries: List[Any], bind_interface: Any = None) -> List[Any]:
            return list(entries)

        async def fake_wait(*args: Any, **kwargs: Any) -> bool:
            return False

        async def fake_probe(*args: Any, **kwargs: Any) -> Dict[str, Any]:
            raise AssertionError("probe_node must not run when the port never opens")

        async def fake_exec(*args: Any, **kwargs: Any) -> Any:
            return self._fake_proc()

        with mock.patch.object(
            audit_shard.collector, "_bisect_valid_singbox_entries", new=fake_bisect
        ), mock.patch.object(
            audit_shard.collector, "_wait_for_tcp_port", new=fake_wait
        ), mock.patch.object(
            audit_shard.asyncio, "create_subprocess_exec", new=fake_exec
        ), mock.patch.object(
            audit_shard, "probe_node", new=fake_probe
        ):
            results = await audit_shard.audit_batch("sing-box", records)

        self.assertEqual(len(results), 2)
        self.assertEqual({record["link"] for record in results}, set(links))
        for result in results:
            self.assertEqual(result["tier"], "FAIL")
            self.assertIn("singbox_not_ready", result["fail_reasons"])


@unittest.skipIf(yaml is None, "PyYAML not installed")
class TestWorkflowYaml(unittest.TestCase):
    def setUp(self) -> None:
        self.path = _REPO_ROOT / ".github" / "workflows" / "experimental_app_audit.yml"
        self.text = self.path.read_text(encoding="utf-8")
        self.doc = yaml.safe_load(self.text)

    def test_manual_trigger_only(self) -> None:
        on_block = self.doc.get("on")
        if on_block is None:
            on_block = self.doc.get(True)
        self.assertIn("workflow_dispatch", on_block)
        self.assertNotIn("push", on_block)
        self.assertNotIn("schedule", on_block)
        self.assertNotIn("pull_request", on_block)

    def test_modes_and_inputs(self) -> None:
        on_block = self.doc.get("on") or self.doc.get(True)
        inputs = on_block["workflow_dispatch"]["inputs"]
        self.assertEqual(inputs["mode"]["options"], ["artifact", "fresh"])
        self.assertEqual(inputs["mode"]["default"], "artifact")
        self.assertEqual(inputs["source_run_id"]["default"], "46281036883")
        self.assertEqual(inputs["compare_run_id"]["default"], "46281036883")
        self.assertEqual(inputs["stream_seconds"]["default"], "30")
        self.assertEqual(inputs["min_sustained_kbps"]["default"], "200")
        self.assertEqual(inputs["max_candidates"]["required"], False)
        self.assertEqual(str(inputs["max_candidates"]["default"]), "200")

    def _step_run(self, job: str, step_name: str) -> str:
        for step in self.doc["jobs"][job]["steps"]:
            if step.get("name") == step_name:
                return step["run"]
        raise AssertionError(f"step not found: {job}/{step_name}")

    def test_fresh_aggregate_uses_max_candidates_not_max_total_nodes(self) -> None:
        run = self._step_run("fresh_aggregate", "Aggregate fresh candidates")
        self.assertIn('--max-candidates "${{ inputs.max_candidates }}"', run)
        self.assertNotIn("inputs.max_total_nodes", run)

    def test_prepare_audit_guards_source_run_id_by_mode(self) -> None:
        run = self._step_run("prepare_audit", "Prepare audit shards")
        self.assertIn('if [ "${{ inputs.mode }}" = "artifact" ]; then', run)
        self.assertIn('args+=(--source-run-id "${{ inputs.source_run_id }}")', run)
        self.assertIn('args+=(--source-run-id "")', run)
        self.assertNotIn(
            '--mode "${{ inputs.mode }}"\n            --source-run-id', run
        )

    def test_permissions_are_read_only(self) -> None:
        self.assertEqual(
            self.doc["permissions"], {"contents": "read", "actions": "read"}
        )
        for job in self.doc["jobs"].values():
            perms = job.get("permissions") or {}
            self.assertNotIn("write", json.dumps(perms))

    def test_eight_shard_matrix_and_no_git_writes(self) -> None:
        jobs = self.doc["jobs"]
        for name in ("fresh_harvest", "app_audit"):
            self.assertEqual(
                jobs[name]["strategy"]["matrix"]["shard"],
                [0, 1, 2, 3, 4, 5, 6, 7],
            )
            self.assertFalse(jobs[name]["strategy"]["fail-fast"])
        self.assertNotIn("git push", self.text)
        self.assertNotIn("git commit", self.text)
        self.assertNotIn("wlan0", self.text)
        for name in (
            "fresh_prep",
            "fresh_harvest",
            "fresh_aggregate",
            "prepare_audit",
            "app_audit",
            "aggregate_audit",
        ):
            self.assertIn(name, jobs)
            self.assertTrue(jobs[name]["runs-on"])

    def test_app_audit_does_not_skip_in_artifact_mode(self) -> None:
        job = self.doc["jobs"]["app_audit"]
        self.assertEqual(job["needs"], "prepare_audit")
        guard = job.get("if") or ""
        self.assertIn("always()", guard)
        self.assertIn("needs.prepare_audit.result == 'success'", guard)


if __name__ == "__main__":
    unittest.main()
