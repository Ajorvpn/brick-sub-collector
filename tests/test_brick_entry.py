"""Offline, deterministic tests for the https_entry pipeline (Phase 1).

No network access is performed: source fetching, sing-box runs and HTTP probes
are replaced by local fakes.  The only external process used is the local
``sing-box`` binary for config validation, and that check is skipped when the
binary is absent.
"""

import asyncio
import base64
import contextlib
import hashlib
import json
import os
import ssl
import subprocess
import tempfile
import unittest
from unittest import mock
from urllib.parse import quote, unquote, urlsplit

import collector

import brick_entry
from brick_entry import (
    entry_parser,
    feed_meta,
    output,
    pipeline,
    remark,
    select,
    singbox,
    verify,
)
from brick_entry.entry_parser import Entry, parse_entries, parse_entry

# RFC 5737 / RFC 3849 placeholders only: no real third-party address appears in
# this file.
PUBLIC_A = "203.0.113.10"
PUBLIC_B = "198.51.100.7"
PUBLIC_C = "203.0.113.20"
PUBLIC_V6 = "2001:db8::1"

BRAND = "UpstreamBrandName"


def _verified(host, country, kbps=500.0, trace_ms=50.0):
    return verify.VerifiedEntry(
        entry=Entry(host=host, port=443),
        country=country,
        kbps=kbps,
        trace_ms=trace_ms,
    )


class TestSourceIngestion(unittest.TestCase):
    def test_split_source_urls_comma_and_newline(self):
        raw = (
            "https://feed.invalid/a.txt,\n"
            " https://feed.invalid/b.txt \r\n"
            "\n"
            ",https://feed.invalid/c.txt"
        )
        self.assertEqual(
            entry_parser.split_source_urls(raw),
            [
                "https://feed.invalid/a.txt",
                "https://feed.invalid/b.txt",
                "https://feed.invalid/c.txt",
            ],
        )

    def test_split_source_urls_empty_and_non_url_noise(self):
        self.assertEqual(entry_parser.split_source_urls(""), [])
        self.assertEqual(entry_parser.split_source_urls(" , \n "), [])
        self.assertEqual(entry_parser.split_source_urls("not-a-url"), [])

    def test_decode_payload_plain_text_passthrough(self):
        payload = f"https://{PUBLIC_A}:443#remark\nhttps://{PUBLIC_B}:443"
        self.assertEqual(entry_parser.decode_payload(payload), payload)

    def test_decode_payload_base64_standard_and_urlsafe(self):
        plain = f"https://{PUBLIC_A}:443?x=1#a\n"
        standard = base64.b64encode(plain.encode()).decode()
        self.assertEqual(entry_parser.decode_payload(standard), plain)
        urlsafe = base64.urlsafe_b64encode(plain.encode()).decode()
        self.assertEqual(entry_parser.decode_payload(urlsafe), plain)

    def test_decode_payload_invalid_base64_returns_original(self):
        raw = "!!!not base64!!!"
        self.assertEqual(entry_parser.decode_payload(raw), raw)

    def test_parse_entries_accepts_base64_and_plain_and_dedupes(self):
        plain = (
            f"https://{PUBLIC_A}:443#{BRAND}-01\n"
            f"https://{PUBLIC_B}:443\n"
            f"https://{PUBLIC_A}:443#duplicate\n"
        )
        encoded = base64.b64encode(plain.encode()).decode()
        entries, stats = parse_entries([encoded, f"https://{PUBLIC_C}:443\n"], allow_documentation=True)
        self.assertEqual([e.host for e in entries], [PUBLIC_A, PUBLIC_B, PUBLIC_C])
        self.assertEqual(stats.duplicates, 1)


class TestEntryParser(unittest.TestCase):
    def test_accepts_https_on_443_with_public_ip(self):
        entry, reason = parse_entry(f"https://{PUBLIC_A}:443#any#{BRAND}", allow_documentation=True)
        self.assertEqual(reason, "")
        self.assertIsNotNone(entry)
        self.assertEqual(entry.host, PUBLIC_A)
        self.assertEqual(entry.port, 443)

    def test_accepts_implicit_443_port(self):
        entry, reason = parse_entry(f"https://{PUBLIC_A}", allow_documentation=True)
        self.assertEqual(reason, "")
        self.assertEqual(entry.port, 443)

    def test_rejects_non_443_ports(self):
        for port in (8443, 2053, 80, 8080, 4443):
            entry, reason = parse_entry(f"https://{PUBLIC_A}:{port}", allow_documentation=True)
            self.assertIsNone(entry, port)
            self.assertEqual(reason, "non_443_port", port)

    def test_rejects_non_https_schemes(self):
        for line in (
            f"http://{PUBLIC_A}:443",
            f"ss://{PUBLIC_A}:443",
            f"vmess://{PUBLIC_A}:443",
            f"trojan://{PUBLIC_A}:443",
            "relay",
        ):
            entry, reason = parse_entry(line, allow_documentation=True)
            self.assertIsNone(entry, line)
            self.assertIn(reason, ("non_https", "malformed"))

    def test_rejects_private_loopback_cgnat_and_bogon_hosts(self):
        for host in (
            "127.0.0.1",
            "10.0.0.1",
            "192.168.1.1",
            "100.64.0.1",
            "169.254.1.1",
            "172.16.0.9",
            "224.0.0.1",
            "0.0.0.0",
            "240.0.0.1",
            "::1",
            "fe80::1",
            "fc00::1",
            "ff02::1",
        ):
            entry, reason = parse_entry(f"https://[{host}]:443" if ":" in host else f"https://{host}:443", allow_documentation=True)
            self.assertIsNone(entry, host)
            self.assertEqual(reason, "rejected_host", host)

    def test_rejects_hostnames_and_userinfo(self):
        entry, reason = parse_entry("https://node.example.com:443", allow_documentation=True)
        self.assertIsNone(entry)
        self.assertEqual(reason, "rejected_host")

        entry, reason = parse_entry(f"https://user:pass@{PUBLIC_A}:443", allow_documentation=True)
        self.assertIsNone(entry)
        self.assertEqual(reason, "malformed")

    def test_rejects_non_root_path(self):
        entry, reason = parse_entry(
            f"https://{PUBLIC_A}:443/some/path", allow_documentation=True
        )
        self.assertIsNone(entry)
        self.assertEqual(reason, "malformed")

    def test_rejects_ipv4_mapped_loopback_and_private(self):
        for host in ("::ffff:127.0.0.1", "::ffff:10.0.0.1"):
            entry, reason = parse_entry(f"https://[{host}]:443", allow_documentation=True)
            self.assertIsNone(entry, host)
            self.assertEqual(reason, "rejected_host", host)

    def test_documentation_ips_rejected_by_default(self):
        entry, reason = parse_entry(f"https://{PUBLIC_A}:443")
        self.assertIsNone(entry)
        self.assertEqual(reason, "rejected_host")

    def test_ipv6_entry_uri_host_brackets(self):
        entry, _ = parse_entry(f"https://[{PUBLIC_V6}]:443", allow_documentation=True)
        self.assertIsNotNone(entry)
        self.assertEqual(entry.host, PUBLIC_V6)
        self.assertEqual(entry.uri_host, f"[{PUBLIC_V6}]")

    def test_parse_entries_counts_rejections(self):
        payload = "\n".join(
            [
                f"https://{PUBLIC_A}:443",
                f"https://{PUBLIC_A}:443",
                f"https://{PUBLIC_A}:8443",
                f"https://127.0.0.1:443",
                f"http://{PUBLIC_B}:443",
            ]
        )
        entries, stats = parse_entries([payload], allow_documentation=True)
        self.assertEqual(len(entries), 1)
        self.assertEqual(stats.duplicates, 1)
        self.assertEqual(stats.non_443_port, 1)
        self.assertEqual(stats.rejected_host, 1)
        self.assertEqual(stats.malformed, 1)


class TestRemarkAndUriContract(unittest.TestCase):
    def test_locked_uri_contract_and_encoding(self):
        entry = Entry(host=PUBLIC_A, port=443)
        uri = remark.build_uri(entry, "DE", 1)
        prefix, fragment = uri.split("#", 1)
        self.assertEqual(prefix, f"https://{PUBLIC_A}:443?allowInsecure=1")
        self.assertEqual(unquote(fragment), "🇩🇪 Germany · Brick 01")
        self.assertEqual(quote("🇩🇪 Germany · Brick 01", safe=""), fragment)
        self.assertRegex(
            uri,
            r"^https://203\.0\.113\.10:443\?allowInsecure=1#[%A-Za-z0-9.\-_]+$",
        )

    def test_upstream_brand_and_fragment_never_survive(self):
        line = f"https://{PUBLIC_A}:443?security=tls&sni={BRAND}.example#{BRAND}|NL|premium"
        entry, _ = parse_entry(line, allow_documentation=True)
        self.assertIsNotNone(entry)
        uri = remark.build_uri(entry, "NL", 3)
        lowered = uri.lower()
        self.assertNotIn(BRAND.lower(), lowered)
        self.assertNotIn("premium", lowered)
        self.assertNotIn("sni", lowered)
        self.assertEqual(unquote(uri.split("#", 1)[1]), "🇳🇱 Netherlands · Brick 03")

    def test_unknown_country_uses_clean_zz_remark(self):
        entry = Entry(host=PUBLIC_A, port=443)
        uri = remark.build_uri(entry, "ZZ", 1)
        self.assertEqual(unquote(uri.split("#", 1)[1]), "🌐 Other Locations · Brick 01")

    def test_render_subscription_numbers_per_country(self):
        selected = [
            select.Selected(country="DE", verified=_verified(PUBLIC_A, "DE"), index=1),
            select.Selected(country="DE", verified=_verified(PUBLIC_B, "DE"), index=2),
            select.Selected(country="FR", verified=_verified(PUBLIC_C, "FR"), index=1),
        ]
        lines = remark.render_subscription(selected)
        self.assertEqual(len(lines), 3)
        self.assertEqual(unquote(lines[0].split("#", 1)[1]), "🇩🇪 Germany · Brick 01")
        self.assertEqual(unquote(lines[1].split("#", 1)[1]), "🇩🇪 Germany · Brick 02")
        self.assertEqual(unquote(lines[2].split("#", 1)[1]), "🇫🇷 France · Brick 01")
        for line in lines:
            self.assertTrue(line.startswith("https://"))


class TestSingboxConfig(unittest.IsolatedAsyncioTestCase):
    def _binary(self):
        return singbox.find_singbox_binary()

    def test_entry_outbound_matches_proven_schema(self):
        entry = Entry(host=PUBLIC_A, port=443)
        outbound = singbox.build_entry_outbound(entry, 0)
        self.assertEqual(outbound["type"], "http")
        self.assertEqual(outbound["tag"], "entry-0")
        self.assertEqual(outbound["server"], PUBLIC_A)
        self.assertEqual(outbound["server_port"], 443)
        self.assertEqual(outbound["connect_timeout"], "4s")
        self.assertEqual(
            outbound["tls"],
            {"enabled": True, "server_name": PUBLIC_A, "insecure": True},
        )
        self.assertNotIn("bind_interface", outbound)

    def test_bind_interface_applied_to_entries_and_direct_dns(self):
        entries = [Entry(host=PUBLIC_A, port=443), Entry(host=PUBLIC_B, port=443)]
        config = singbox.build_config(entries, [20001, 20002], bind_interface="wlan0")
        for outbound in config["outbounds"][:-1]:
            self.assertEqual(outbound["bind_interface"], "wlan0")
        direct = config["outbounds"][-1]
        self.assertEqual(direct["tag"], "direct")
        self.assertEqual(direct["bind_interface"], "wlan0")
        self.assertEqual(config["dns"]["servers"][0]["detour"], "direct")
        self.assertEqual(
            config["route"]["rules"],
            [
                {"inbound": ["in_0"], "outbound": "entry-0"},
                {"inbound": ["in_1"], "outbound": "entry-1"},
                {"action": "reject"},
            ],
        )
        self.assertEqual(config["route"]["final"], "direct")
        self.assertEqual(config["route"]["auto_detect_interface"], False)

    def test_config_without_bind_interface_has_no_interface_keys(self):
        config = singbox.build_config(
            [Entry(host=PUBLIC_A, port=443)], [20005], bind_interface=None
        )
        self.assertNotIn("dns", config)
        for outbound in config["outbounds"]:
            self.assertNotIn("bind_interface", outbound)

    def test_generated_configs_pass_real_singbox_check(self):
        binary = self._binary()
        if binary is None:
            self.skipTest("sing-box binary not available")

        entries = [
            Entry(host=PUBLIC_A, port=443),
            Entry(host=PUBLIC_V6, port=443),
        ]
        variants = [(None, "no-interface"), ("wlan0", "wlan0")]
        for iface, label in variants:
            with self.subTest(variant=label):
                config = singbox.build_config(entries, [20011, 20012], bind_interface=iface)
                fd, path = tempfile.mkstemp(prefix="brick_entry_test_", suffix=".json")
                try:
                    with os.fdopen(fd, "w", encoding="utf-8") as handle:
                        json.dump(config, handle)
                    result = subprocess.run(
                        [binary, "check", "-c", path],
                        capture_output=True,
                        text=True,
                        timeout=20,
                    )
                    self.assertEqual(
                        result.returncode, 0, f"{result.stdout}\n{result.stderr}"
                    )
                finally:
                    os.remove(path)

    async def test_wait_for_port_false_when_proc_exited(self):
        import time as _time

        proc = mock.Mock()
        proc.returncode = 1
        start = _time.monotonic()
        result = await singbox.wait_for_port(12345, timeout=5.0, proc=proc)
        elapsed = _time.monotonic() - start
        self.assertFalse(result)
        self.assertLess(elapsed, 0.3)

    async def test_run_batch_uses_devnull_and_fd_and_cleans_temp_files(self):
        import asyncio as _asyncio

        created_paths = []
        real_mkstemp = tempfile.mkstemp

        def _mkstemp(*args, **kwargs):
            fd, path = real_mkstemp(*args, **kwargs)
            created_paths.append(path)
            return fd, path

        class _FakeProc:
            returncode = None

            async def wait(self):
                self.returncode = 0
                return 0

            def terminate(self):
                pass

            def kill(self):
                pass

        fake_proc = _FakeProc()

        async def _fake_create_subprocess_exec(*args, **kwargs):
            self._captured_args = args
            self._captured_kwargs = kwargs
            return fake_proc

        with mock.patch.object(tempfile, "mkstemp", side_effect=_mkstemp), \
             mock.patch.object(
                 _asyncio, "create_subprocess_exec", new=_fake_create_subprocess_exec
             ), mock.patch.object(
                 singbox, "wait_for_port", new=mock.AsyncMock(return_value=False)
             ):
            async with singbox.run_batch(
                "/bin/true", {"inbounds": []}, 20001
            ) as running:
                self.assertEqual(running, [])

        kwargs = self._captured_kwargs
        self.assertEqual(kwargs.get("stdout"), _asyncio.subprocess.DEVNULL)
        stderr = kwargs.get("stderr")
        self.assertIsInstance(stderr, int)
        self.assertNotEqual(stderr, _asyncio.subprocess.PIPE)
        self.assertGreaterEqual(stderr, 0)
        for path in created_paths:
            self.assertFalse(os.path.exists(path), path)


class _FakeContent:
    def __init__(self, body):
        self._body = body

    async def iter_chunked(self, size):
        for start in range(0, len(self._body), size or 16384):
            yield self._body[start : start + (size or 16384)]


class _FakeResponse:
    def __init__(self, status=200, text="", body=b"", error=None):
        self.status = status
        self._text = text
        self._body = body
        self._error = error

    async def __aenter__(self):
        if self._error is not None:
            raise self._error
        return self

    async def __aexit__(self, *exc_info):
        return False

    async def text(self, errors="replace"):
        return self._text

    @property
    def content(self):
        return _FakeContent(self._body)


class _FakeSession:
    def __init__(self, responses):
        self._responses = responses
        self.calls = []

    def get(self, url, **kwargs):
        self.calls.append((url, kwargs))
        value = self._responses.get(url)
        if value is None:
            return _FakeResponse(status=500)
        if isinstance(value, Exception):
            raise value
        return value


TRACE_OK = _FakeResponse(
    status=200, text=f"fl=abc\nip={PUBLIC_A}\nloc=DE\nts=1\n"
)
BODY_FULL = b"x" * verify.THROUGHPUT_BYTES


def _happy_responses(loc="DE"):
    trace = _FakeResponse(status=200, text=f"fl=abc\nip={PUBLIC_A}\nloc={loc}\n")
    responses = {
        verify.TRACE_URL: trace,
        verify.THROUGHPUT_URL: _FakeResponse(status=200, body=BODY_FULL),
    }
    for _code, url in verify.APP_GATES:
        responses[url] = _FakeResponse(status=200)
    return responses


class TestVerificationGates(unittest.IsolatedAsyncioTestCase):
    async def test_all_gates_pass_with_strict_tls(self):
        session = _FakeSession(_happy_responses())
        result = await verify.run_gates(session, 21001)
        self.assertTrue(result.passed, result.reason)
        self.assertEqual(result.loc, "DE")
        self.assertEqual(result.exit_ip, PUBLIC_A)
        self.assertGreater(result.kbps, verify.DEFAULT_MIN_KBPS)
        self.assertEqual(result.apps, {"TG", "YT", "IG", "WA"})
        self.assertEqual(len(session.calls), 6)
        for url, kwargs in session.calls:
            self.assertIs(kwargs["ssl"], verify.STRICT_TLS, url)
            self.assertFalse(kwargs["allow_redirects"], url)
            self.assertEqual(kwargs["proxy"], "http://127.0.0.1:21001")

    def test_strict_tls_context_never_disables_verification(self):
        self.assertEqual(verify.STRICT_TLS.verify_mode, ssl.CERT_REQUIRED)
        self.assertTrue(verify.STRICT_TLS.check_hostname)
        with open(verify.__file__, "r", encoding="utf-8") as handle:
            source = handle.read()
        self.assertNotIn("CERT_NONE", source)
        self.assertNotIn("check_hostname = False", source)
        self.assertNotIn("ssl=False", source)

    async def test_trace_rejects_iran_exit(self):
        session = _FakeSession(_happy_responses(loc="IR"))
        result = await verify.run_gates(session, 21002)
        self.assertFalse(result.passed)
        self.assertEqual(result.reason, "trace_failed")

    async def test_trace_missing_loc_maps_to_zz_after_gates(self):
        responses = _happy_responses()
        responses[verify.TRACE_URL] = _FakeResponse(status=200, text="fl=abc\nip=\n")
        session = _FakeSession(responses)
        result = await verify.run_gates(session, 21003)
        self.assertTrue(result.passed, result.reason)
        self.assertEqual(result.loc, "")
        from brick_entry.countries import normalize_country

        self.assertEqual(normalize_country(result.loc), "ZZ")

    async def test_short_payload_fails(self):
        responses = _happy_responses()
        responses[verify.THROUGHPUT_URL] = _FakeResponse(status=200, body=b"x" * 1000)
        session = _FakeSession(responses)
        result = await verify.run_gates(session, 21004)
        self.assertFalse(result.passed)
        self.assertEqual(result.reason, "payload_short")

    async def test_speed_floor_enforced(self):
        responses = _happy_responses()
        session = _FakeSession(responses)
        with mock.patch.object(verify.time, "monotonic", side_effect=[0.0, 0.5, 1.0, 11.0]):
            result = await verify.run_gates(session, 21005)
        self.assertFalse(result.passed)
        self.assertEqual(result.reason, "speed_floor")
        self.assertLess(result.kbps, verify.DEFAULT_MIN_KBPS)
        self.assertGreater(result.kbps, 29.0)
        self.assertLess(result.kbps, 30.5)

    async def test_speed_floor_passes_above_40_kbs(self):
        responses = _happy_responses()
        session = _FakeSession(responses)
        _real_monotonic = verify.time.monotonic
        _verify_values = iter([0.0, 0.5, 1.0, 6.0])

        def _fake_monotonic():
            st = __import__("inspect").stack()
            if any("verify.py" in (f.filename or "") for f in st):
                return next(_verify_values)
            return _real_monotonic()

        with mock.patch.object(verify.time, "monotonic", side_effect=_fake_monotonic):
            result = await verify.run_gates(session, 21005)
        self.assertTrue(result.passed)
        self.assertGreater(result.kbps, 59.0)
        self.assertLess(result.kbps, 60.0)

    async def test_all_four_apps_required(self):
        for failing in ("TG", "YT", "IG", "WA"):
            responses = _happy_responses()
            failing_url = dict(verify.APP_GATES)[failing]
            responses[failing_url] = _FakeResponse(status=403)
            session = _FakeSession(responses)
            result = await verify.run_gates(session, 21006)
            self.assertFalse(result.passed, failing)
            self.assertEqual(result.reason, f"apps:{failing}", failing)

    async def test_redirect_status_passes_and_connection_error_fails(self):
        responses = _happy_responses()
        responses[dict(verify.APP_GATES)["TG"]] = _FakeResponse(status=302)
        result = await verify.run_gates(_FakeSession(responses), 21007)
        self.assertTrue(result.passed, result.reason)

        responses = _happy_responses()
        responses[dict(verify.APP_GATES)["YT"]] = OSError("connection reset")
        result = await verify.run_gates(_FakeSession(responses), 21008)
        self.assertFalse(result.passed)
        self.assertEqual(result.reason, "apps:YT")

        responses = _happy_responses()
        responses[dict(verify.APP_GATES)["WA"]] = _FakeResponse(status=204)
        responses[dict(verify.APP_GATES)["IG"]] = _FakeResponse(status=301)
        result = await verify.run_gates(_FakeSession(responses), 21009)
        self.assertTrue(result.passed, result.reason)


class _FakeBatchCM:
    def __init__(self, running):
        self._running = running

    async def __aenter__(self):
        return self._running

    async def __aexit__(self, *exc_info):
        return False


class TestVerifyEntriesDirect(unittest.IsolatedAsyncioTestCase):
    async def test_batches_normalize_and_assembles_verified(self):
        entries = [
            Entry(host=PUBLIC_A, port=443),
            Entry(host=PUBLIC_B, port=443),
        ]

        async def _fake_run_gates(session, port, min_kbps):
            return verify.GateResult(
                passed=True, reason="ok", loc="DE", exit_ip=PUBLIC_A,
                kbps=50.0, trace_ms=10.0, apps={"TG", "YT", "IG", "WA"},
            )

        running = [(0, 20001), (1, 20002)]
        with mock.patch.object(
            verify, "allocate_free_ports", return_value=[20001, 20002]
        ), mock.patch.object(
            verify, "check_config", new=mock.AsyncMock(return_value=True)
        ) as check_mock, mock.patch.object(
            verify, "run_batch", side_effect=lambda *a, **k: _FakeBatchCM(running)
        ) as batch_mock, mock.patch.object(
            verify, "run_gates", new=mock.AsyncMock(side_effect=_fake_run_gates)
        ):
            result = await verify.verify_entries(
                "/bin/true", entries, bind_interface=None, concurrency=2
            )

        self.assertEqual(len(result), 2)
        self.assertEqual([v.country for v in result], ["DE", "DE"])
        self.assertEqual([v.kbps for v in result], [50.0, 50.0])
        check_mock.assert_awaited_once()
        batch_mock.assert_called_once()

    async def test_skip_when_check_config_false(self):
        entries = [Entry(host=PUBLIC_A, port=443)]
        with mock.patch.object(
            verify, "allocate_free_ports", return_value=[20001]
        ), mock.patch.object(
            verify, "check_config", new=mock.AsyncMock(return_value=False)
        ), mock.patch.object(
            verify, "run_batch", side_effect=lambda *a, **k: _FakeBatchCM([(0, 20001)])
        ) as batch_mock, mock.patch.object(
            verify, "run_gates", new=mock.AsyncMock()
        ) as gates_mock:
            result = await verify.verify_entries("/bin/true", entries)
        self.assertEqual(result, [])
        batch_mock.assert_not_called()
        gates_mock.assert_not_awaited()

    async def test_skip_when_run_batch_yields_empty(self):
        entries = [Entry(host=PUBLIC_A, port=443)]
        with mock.patch.object(
            verify, "allocate_free_ports", return_value=[20001]
        ), mock.patch.object(
            verify, "check_config", new=mock.AsyncMock(return_value=True)
        ), mock.patch.object(
            verify, "run_batch", side_effect=lambda *a, **k: _FakeBatchCM([])
        ), mock.patch.object(
            verify, "run_gates", new=mock.AsyncMock()
        ) as gates_mock:
            result = await verify.verify_entries("/bin/true", entries)
        self.assertEqual(result, [])
        gates_mock.assert_not_awaited()


class TestCountryQuotaSelection(unittest.TestCase):
    def test_anti_us_flood_eu_prioritised_us_capped(self):
        verified = []
        for idx in range(15):
            verified.append(_verified(f"203.0.113.{idx + 1}", "US", kbps=9000.0 - idx))
        eu_plan = [("DE", 5), ("NL", 5), ("FR", 5), ("GB", 5), ("FI", 4), ("SE", 4)]
        host = 1
        for code, count in eu_plan:
            for _ in range(count):
                verified.append(
                    _verified("198.51.100.%d" % host, code, kbps=800.0)
                )
                host += 1

        selected = select.select_diverse(
            verified, max_per_country=5, max_us=2, max_total=30, max_countries=10
        )
        counts = select.selection_summary(selected)
        self.assertEqual(counts.get("US"), 2)
        self.assertLessEqual(len(counts), 10)
        self.assertGreaterEqual(len(counts), 3)
        self.assertEqual(len(selected), 30)
        self.assertEqual(sum(counts.values()), 30)

        countries_in_order = []
        for item in selected:
            if not countries_in_order or countries_in_order[-1] != item.country:
                countries_in_order.append(item.country)
        self.assertEqual(countries_in_order, ["DE", "NL", "FR", "GB", "FI", "SE", "US"])
        us_speeds = [item.verified.kbps for item in selected if item.country == "US"]
        self.assertEqual(us_speeds, [9000.0, 8999.0])

    def test_us_cannot_crowd_out_when_eu_fills_the_quota(self):
        verified = [
            _verified(f"203.0.113.{i + 1}", "US", kbps=9000.0) for i in range(15)
        ]
        host = 1
        for code in ["DE", "NL", "FR", "GB", "FI", "SE"]:
            for _ in range(5):
                verified.append(_verified("198.51.100.%d" % host, code, kbps=700.0))
                host += 1
        selected = select.select_diverse(verified)
        self.assertEqual(len(selected), 30)
        self.assertNotIn("US", select.selection_summary(selected))

    def test_per_country_cap_and_fastest_first(self):
        verified = [
            _verified("203.0.113.%d" % (i + 1), "DE", kbps=100.0 * (i + 1))
            for i in range(9)
        ]
        selected = select.select_diverse(verified, max_per_country=5, max_us=2)
        self.assertEqual(len(selected), 5)
        speeds = [item.verified.kbps for item in selected]
        self.assertEqual(speeds, sorted(speeds, reverse=True))
        self.assertEqual([item.index for item in selected], [1, 2, 3, 4, 5])

    def test_total_cap(self):
        verified = []
        for c_idx, code in enumerate(["DE", "NL", "FR", "GB", "FI", "SE", "IT", "PL"]):
            for idx in range(6):
                verified.append(
                    _verified("198.51.100.%d" % (c_idx * 6 + idx + 1), code, kbps=500.0)
                )
        selected = select.select_diverse(verified, max_total=30)
        self.assertEqual(len(selected), 30)
        self.assertLessEqual(max(select.selection_summary(selected).values()), 5)

    def test_us_only_is_capped_at_two(self):
        verified = [
            _verified("203.0.113.%d" % (i + 1), "US", kbps=1000.0) for i in range(9)
        ]
        selected = select.select_diverse(verified)
        self.assertEqual(len(selected), 2)

    def test_unknown_country_dropped_when_known_exist(self):
        verified = [
            _verified(PUBLIC_A, "DE"),
            _verified(PUBLIC_B, "ZZ"),
        ]
        selected = select.select_diverse(verified)
        self.assertEqual([item.country for item in selected], ["DE"])

        selected = select.select_diverse([_verified(PUBLIC_B, "ZZ")])
        self.assertEqual([item.country for item in selected], ["ZZ"])


class TestMissingSourcesFailsFast(unittest.IsolatedAsyncioTestCase):
    async def test_missing_env_fails_non_zero_without_writes(self):
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = os.path.join(tmp, "output")
            with mock.patch.dict(
                os.environ, {"BRICK_ENTRY_SOURCE_URLS": ""}, clear=False
            ):
                code = await pipeline.run_entry_pipeline(output_dir=out_dir)
            self.assertEqual(code, pipeline.EXIT_MISSING_SOURCES)
            self.assertNotEqual(code, 0)
            self.assertFalse(os.path.exists(out_dir))

    async def test_unset_env_fails_non_zero_without_writes(self):
        env = {k: v for k, v in os.environ.items() if k != "BRICK_ENTRY_SOURCE_URLS"}
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = os.path.join(tmp, "output")
            with mock.patch.dict(os.environ, env, clear=True):
                code = await pipeline.run_entry_pipeline(output_dir=out_dir)
            self.assertEqual(code, pipeline.EXIT_MISSING_SOURCES)
            self.assertFalse(os.path.exists(out_dir))

    async def test_missing_env_never_calls_legacy_pipeline(self):
        with mock.patch.dict(
            os.environ,
            {"BRICK_ENTRY_SOURCE_URLS": "", "BRICK_COLLECTOR_MODE": "https_entry"},
            clear=False,
        ), mock.patch.object(collector, "_main_impl", new=mock.AsyncMock()) as legacy:
            code = await collector.main()
        self.assertEqual(code, pipeline.EXIT_MISSING_SOURCES)
        legacy.assert_not_awaited()


class TestPipelineDropInOutput(unittest.IsolatedAsyncioTestCase):
    def _payloads(self):
        plain = "\n".join(
            [
                f"https://{PUBLIC_A}:443#{BRAND}-de-01",
                f"https://{PUBLIC_B}:443?security=tls#{BRAND}-nl-01",
                f"https://{PUBLIC_A}:8443#wrong-port",
                f"https://10.0.0.5:443#private",
            ]
        )
        return [base64.b64encode(plain.encode()).decode()]

    def _verified(self):
        return [
            _verified(PUBLIC_A, "DE", kbps=900.0),
            _verified(PUBLIC_B, "NL", kbps=800.0),
        ]

    async def test_writes_same_paths_and_base64_encoding(self):
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = os.path.join(tmp, "output")
            with mock.patch.dict(
                os.environ,
                {"BRICK_ENTRY_SOURCE_URLS": "https://feed.invalid/list.txt"},
                clear=False,
            ), mock.patch.object(
                pipeline, "fetch_source_payloads", new=mock.AsyncMock(return_value=self._payloads())
            ), mock.patch.object(
                pipeline, "verify_entries", new=mock.AsyncMock(return_value=self._verified())
            ), mock.patch.object(
                pipeline, "find_singbox_binary", return_value="/bin/true"
            ), mock.patch.object(
                pipeline, "parse_entries",
                side_effect=lambda payloads: entry_parser.parse_entries(
                    payloads, allow_documentation=True
                ),
            ):
                code = await pipeline.run_entry_pipeline(output_dir=out_dir)
            self.assertEqual(code, 0)

            servers_path = os.path.join(out_dir, output.SERVERS_NAME)
            sub_path = os.path.join(out_dir, output.SUB_NAME)
            status_path = os.path.join(out_dir, output.STATUS_NAME)
            for path in (servers_path, sub_path, status_path):
                self.assertTrue(os.path.isfile(path), path)

            with open(servers_path, "r", encoding="utf-8") as handle:
                plain = handle.read()
            with open(sub_path, "r", encoding="ascii") as handle:
                encoded = handle.read()

            self.assertEqual(base64.b64decode(encoded).decode("utf-8"), plain)
            lines = [line for line in plain.splitlines() if line]
            self.assertEqual(len(lines), 2)
            for line in lines:
                parts = urlsplit(line)
                self.assertEqual(parts.scheme, "https")
                self.assertEqual(parts.port, 443)
                self.assertEqual(parts.query, "allowInsecure=1")
                self.assertNotIn(BRAND.lower(), line.lower())
            self.assertTrue(lines[0].startswith(f"https://{PUBLIC_A}:443?allowInsecure=1#"))
            self.assertEqual(
                unquote(lines[0].split("#", 1)[1]), "🇩🇪 Germany · Brick 01"
            )
            self.assertEqual(
                unquote(lines[1].split("#", 1)[1]), "🇳🇱 Netherlands · Brick 01"
            )

            with open(status_path, "r", encoding="utf-8") as handle:
                report = json.load(handle)
            self.assertEqual(report["mode"], "https_entry")
            self.assertEqual(report["main_sub_count"], 2)
            self.assertEqual(report["distinct_countries"], 2)

    async def test_dry_run_writes_nothing(self):
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = os.path.join(tmp, "output")
            with mock.patch.dict(
                os.environ,
                {"BRICK_ENTRY_SOURCE_URLS": "https://feed.invalid/list.txt"},
                clear=False,
            ), mock.patch.object(
                pipeline, "fetch_source_payloads", new=mock.AsyncMock(return_value=self._payloads())
            ), mock.patch.object(
                pipeline, "verify_entries", new=mock.AsyncMock(return_value=self._verified())
            ), mock.patch.object(
                pipeline, "find_singbox_binary", return_value="/bin/true"
            ), mock.patch.object(
                pipeline, "parse_entries",
                side_effect=lambda payloads: entry_parser.parse_entries(
                    payloads, allow_documentation=True
                ),
            ):
                code = await pipeline.run_entry_pipeline(
                    output_dir=out_dir, dry_run=True
                )
            self.assertEqual(code, 0)
            self.assertFalse(os.path.exists(out_dir))

    async def test_limit_caps_verified_entries(self):
        captured = {}

        async def _fake_verify(binary, entries, **kwargs):
            captured["count"] = len(entries)
            return self._verified()

        with tempfile.TemporaryDirectory() as tmp, mock.patch.dict(
            os.environ,
            {"BRICK_ENTRY_SOURCE_URLS": "https://feed.invalid/list.txt"},
            clear=False,
        ), mock.patch.object(
            pipeline, "fetch_source_payloads", new=mock.AsyncMock(return_value=self._payloads())
        ), mock.patch.object(
            pipeline, "verify_entries", new=_fake_verify
        ), mock.patch.object(
            pipeline, "find_singbox_binary", return_value="/bin/true"
        ), mock.patch.object(
            pipeline, "parse_entries",
            side_effect=lambda payloads: entry_parser.parse_entries(
                payloads, allow_documentation=True
            ),
        ):
            code = await pipeline.run_entry_pipeline(
                output_dir=os.path.join(tmp, "output"), limit=1, dry_run=True
            )
        self.assertEqual(code, 0)
        self.assertEqual(captured["count"], 1)


class TestFeedMetadata(unittest.IsolatedAsyncioTestCase):
    """The optional ``feed.meta.json`` sidecar (offline, fixed clock)."""

    FIXED_TIME = "2026-12-12T04:47:33Z"

    def _payloads(self):
        plain = "\n".join(
            [
                f"https://{PUBLIC_A}:443#de-01",
                f"https://{PUBLIC_B}:443?security=tls#nl-01",
            ]
        )
        return [base64.b64encode(plain.encode()).decode()]

    def _verified(self):
        return [
            _verified(PUBLIC_A, "DE", kbps=900.0),
            _verified(PUBLIC_B, "NL", kbps=800.0),
        ]

    def _patchers(self, extra_env=None):
        env = {"BRICK_ENTRY_SOURCE_URLS": "https://feed.invalid/list.txt"}
        env.update(extra_env or {})
        return [
            mock.patch.dict(os.environ, env, clear=False),
            mock.patch.object(
                pipeline,
                "fetch_source_payloads",
                new=mock.AsyncMock(return_value=self._payloads()),
            ),
            mock.patch.object(
                pipeline,
                "verify_entries",
                new=mock.AsyncMock(return_value=self._verified()),
            ),
            mock.patch.object(
                pipeline, "find_singbox_binary", return_value="/bin/true"
            ),
            mock.patch.object(
                pipeline,
                "parse_entries",
                side_effect=lambda payloads: entry_parser.parse_entries(
                    payloads, allow_documentation=True
                ),
            ),
        ]

    async def _run(self, out_dir, extra_env=None, extra_patchers=None):
        """Run the pipeline once at a frozen wall clock.

        ``output.time`` is the module the writer reads, so patching ``strftime``
        there freezes ``status.json`` and the sidecar together.
        """
        with contextlib.ExitStack() as stack:
            stack.enter_context(
                mock.patch.object(
                    output.time, "strftime", return_value=self.FIXED_TIME
                )
            )
            for patcher in self._patchers(extra_env) + list(extra_patchers or []):
                stack.enter_context(patcher)
            return await pipeline.run_entry_pipeline(output_dir=out_dir)

    def _meta_path(self, out_dir):
        return os.path.join(out_dir, output.FEED_META_NAME)

    def _read_meta(self, out_dir):
        with open(self._meta_path(out_dir), "r", encoding="utf-8") as handle:
            return json.load(handle)

    async def test_meta_written_beside_feed_with_required_fields(self):
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = os.path.join(tmp, "output")
            code = await self._run(out_dir, {"GITHUB_SHA": ""})
            self.assertEqual(code, 0)
            self.assertTrue(os.path.isfile(self._meta_path(out_dir)))

            meta = self._read_meta(out_dir)
            self.assertEqual(meta["schema_version"], 1)
            self.assertIsInstance(meta["schema_version"], int)
            self.assertRegex(
                meta["generated_at"], r"^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}Z$"
            )
            self.assertEqual(meta["generated_at"], self.FIXED_TIME)
            self.assertRegex(meta["feed_sha256"], r"^[0-9a-f]{64}$")
            self.assertIsInstance(meta["entry_count"], int)
            self.assertIsInstance(meta["country_counts"], dict)
            self.assertNotIn("feed_version", meta)
            self.assertNotIn("source_revision", meta)

            # Counts come from this fixture (2 entries, one per country).
            self.assertEqual(meta["entry_count"], 2)
            self.assertEqual(meta["country_counts"], {"DE": 1, "NL": 1})

            with open(
                os.path.join(out_dir, output.STATUS_NAME), "r", encoding="utf-8"
            ) as handle:
                report = json.load(handle)
            self.assertEqual(meta["generated_at"], report["updated_at"])

    async def test_feed_sha256_covers_raw_base64_payload(self):
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = os.path.join(tmp, "output")
            self.assertEqual(await self._run(out_dir, {"GITHUB_SHA": ""}), 0)

            with open(os.path.join(out_dir, output.SUB_NAME), "rb") as handle:
                raw = handle.read()
            decoded = base64.b64decode(raw).decode("utf-8")
            raw_digest = hashlib.sha256(raw).hexdigest()
            decoded_digest = hashlib.sha256(decoded.encode("utf-8")).hexdigest()

            # The fixture must be able to tell the two byte domains apart.
            self.assertNotEqual(raw_digest, decoded_digest)
            self.assertEqual(self._read_meta(out_dir)["feed_sha256"], raw_digest)
            self.assertNotEqual(
                self._read_meta(out_dir)["feed_sha256"], decoded_digest
            )

    async def test_feed_files_byte_identical_with_meta_writer_disabled(self):
        names = (output.SERVERS_NAME, output.SUB_NAME, output.STATUS_NAME)
        with tempfile.TemporaryDirectory() as tmp:
            enabled_dir = os.path.join(tmp, "output")
            disabled_dir = os.path.join(tmp, "output-disabled")
            self.assertEqual(await self._run(enabled_dir, {"GITHUB_SHA": ""}), 0)
            self.assertEqual(
                await self._run(
                    disabled_dir,
                    {"GITHUB_SHA": ""},
                    [mock.patch.object(pipeline, "write_feed_meta", return_value=None)],
                ),
                0,
            )
            self.assertFalse(os.path.exists(self._meta_path(disabled_dir)))
            for name in names:
                with open(os.path.join(enabled_dir, name), "rb") as handle:
                    left = handle.read()
                with open(os.path.join(disabled_dir, name), "rb") as handle:
                    right = handle.read()
                self.assertEqual(left, right, name)

    async def test_source_revision_used_when_valid(self):
        revision = "b171b12c1439d98ff638d36ab672be3b38822dff"
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = os.path.join(tmp, "output")
            self.assertEqual(await self._run(out_dir, {"GITHUB_SHA": revision}), 0)
            self.assertEqual(self._read_meta(out_dir)["source_revision"], revision)

    async def test_source_revision_omitted_when_invalid(self):
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = os.path.join(tmp, "output")
            self.assertEqual(
                await self._run(out_dir, {"GITHUB_SHA": "not-a-commit"}), 0
            )
            self.assertNotIn("source_revision", self._read_meta(out_dir))

    def test_serialisation_is_canonical(self):
        with tempfile.TemporaryDirectory() as tmp:
            sub_path = os.path.join(tmp, output.SUB_NAME)
            with open(sub_path, "wb") as handle:
                handle.write(b"aHR0cHM6Ly8xOTguNTEuMTAwLjc6NDQzL25vbmUK")
            meta = feed_meta.build_feed_meta(
                sub_path,
                generated_at=self.FIXED_TIME,
                entry_count=1,
                country_counts={"NL": 1},
            )
            first = feed_meta.serialize_feed_meta(meta)
            second = feed_meta.serialize_feed_meta(meta)
            self.assertEqual(first, second)
            self.assertTrue(first.endswith(b"\n"))
            self.assertNotIn(b": ", first)
            self.assertNotIn(b"\n  ", first)
            self.assertNotIn(b"feed_version", first)

    async def test_written_paths_includes_feed_meta(self):
        paths = output.written_paths("out")
        self.assertIn(os.path.join("out", output.FEED_META_NAME), paths)
        self.assertEqual(len(paths), 4)

    async def test_metadata_write_failure_keeps_feed_and_drops_stale_sidecar(self):
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = os.path.join(tmp, "output")
            os.makedirs(out_dir)
            with open(self._meta_path(out_dir), "w", encoding="utf-8") as handle:
                handle.write('{"schema_version":1,"generated_at":"2026-01-01T00:00:00Z"}\n')

            code = await self._run(
                out_dir,
                {"GITHUB_SHA": ""},
                [
                    mock.patch.object(
                        feed_meta, "_write_atomic", side_effect=OSError("disk full")
                    )
                ],
            )
            self.assertEqual(code, 0)

            with open(os.path.join(out_dir, output.SUB_NAME), "rb") as handle:
                encoded = handle.read()
            with open(
                os.path.join(out_dir, output.SERVERS_NAME), "r", encoding="utf-8"
            ) as handle:
                plain = handle.read()
            self.assertEqual(base64.b64decode(encoded).decode("utf-8"), plain)
            self.assertTrue(os.path.isfile(os.path.join(out_dir, output.STATUS_NAME)))
            # The stale sidecar must not be left for the publish step to copy.
            self.assertFalse(os.path.exists(self._meta_path(out_dir)))

    async def test_unremovable_stale_sidecar_withholds_publication(self):
        """Old sidecar + failed unlink + failed new write must not publish.

        The publish step must never stage a stale sidecar beside the new feed.
        The run exits 6 (metadata-only); the workflow maps that code to
        "publish the feed without feed.meta.json". The new feed must stay
        valid on disk.
        """
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = os.path.join(tmp, "output")
            os.makedirs(out_dir)
            meta_path = self._meta_path(out_dir)
            stale = (
                '{"schema_version":1,"generated_at":"2026-11-28T00:10:32Z",'
                '"feed_sha256":"' + "0" * 64 + '"}\n'
            )
            with open(meta_path, "w", encoding="utf-8") as handle:
                handle.write(stale)

            real_unlink = os.unlink

            def unlink(target, *args, **kwargs):
                if os.path.abspath(target) == os.path.abspath(meta_path):
                    raise PermissionError(13, "simulated unlink failure", target)
                return real_unlink(target, *args, **kwargs)

            with mock.patch("os.unlink", side_effect=unlink):
                code = await self._run(
                    out_dir,
                    {"GITHUB_SHA": ""},
                    [
                        mock.patch.object(
                            feed_meta, "_write_atomic", side_effect=OSError("disk full")
                        )
                    ],
                )

            # Exit 6 tells the workflow to stage the feed without metadata.
            self.assertEqual(code, pipeline.EXIT_STALE_FEED_META)
            self.assertNotEqual(code, 0)
            # The stale sidecar is still there and unchanged; only the exit
            # code keeps it out of the publication directory.
            with open(meta_path, "r", encoding="utf-8") as handle:
                self.assertEqual(handle.read(), stale)

            # The new feed itself was written and is valid.
            with open(os.path.join(out_dir, output.SUB_NAME), "rb") as handle:
                encoded = handle.read()
            with open(
                os.path.join(out_dir, output.SERVERS_NAME), "r", encoding="utf-8"
            ) as handle:
                plain = handle.read()
            self.assertEqual(base64.b64decode(encoded).decode("utf-8"), plain)
            self.assertTrue(os.path.isfile(os.path.join(out_dir, output.STATUS_NAME)))

    def test_stale_sidecar_that_cannot_be_removed_raises(self):
        with tempfile.TemporaryDirectory() as tmp:
            meta_path = os.path.join(tmp, output.FEED_META_NAME)
            with open(meta_path, "w", encoding="utf-8") as handle:
                handle.write('{"schema_version":1}\n')
            with open(os.path.join(tmp, output.SUB_NAME), "wb") as handle:
                handle.write(b"YQ==")

            real_unlink = os.unlink

            def unlink(target, *args, **kwargs):
                if os.path.abspath(target) == os.path.abspath(meta_path):
                    raise PermissionError(13, "simulated unlink failure", target)
                return real_unlink(target, *args, **kwargs)

            with mock.patch("os.unlink", side_effect=unlink):
                with self.assertRaises(feed_meta.StaleFeedMetaError):
                    feed_meta.write_feed_meta(
                        tmp,
                        generated_at=self.FIXED_TIME,
                        entry_count=1,
                        country_counts={"DE": 1},
                    )

    async def test_primary_feed_write_failure_is_not_reported_as_success(self):
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = os.path.join(tmp, "output")
            with self.assertRaises(OSError):
                await self._run(
                    out_dir,
                    {"GITHUB_SHA": ""},
                    [
                        mock.patch.object(
                            pipeline, "write_subscription", side_effect=OSError("boom")
                        )
                    ],
                )
            self.assertFalse(os.path.exists(self._meta_path(out_dir)))


class TestCliParsing(unittest.TestCase):
    def test_parse_cli_args(self):
        self.assertEqual(pipeline.parse_cli_args([]), (None, False))
        self.assertEqual(pipeline.parse_cli_args(["--limit", "5"]), (5, False))
        self.assertEqual(pipeline.parse_cli_args(["--limit=7", "--dry-run"]), (7, True))
        with self.assertRaises(SystemExit):
            pipeline.parse_cli_args(["--limit", "0"])
        with self.assertRaises(SystemExit):
            pipeline.parse_cli_args(["--nope"])


class TestModeRouting(unittest.IsolatedAsyncioTestCase):
    def test_resolve_mode_defaults_to_https_entry(self):
        self.assertEqual(pipeline.resolve_mode(""), "https_entry")
        self.assertEqual(pipeline.resolve_mode(None), "https_entry")
        with mock.patch.dict(os.environ, {}, clear=True):
            self.assertEqual(collector.collector_mode(), "https_entry")

    def test_resolve_mode_legacy_and_aliases(self):
        self.assertEqual(pipeline.resolve_mode("legacy"), "legacy")
        self.assertEqual(pipeline.resolve_mode(" LEGACY "), "legacy")
        self.assertEqual(pipeline.resolve_mode("https_entry"), "https_entry")
        with self.assertRaises(ValueError):
            pipeline.resolve_mode("bogus")

    def test_unknown_mode_returns_non_zero(self):
        with mock.patch.dict(
            os.environ, {"BRICK_COLLECTOR_MODE": "bogus"}, clear=False
        ):
            code = asyncio.run(collector.main())
        self.assertEqual(code, 2)

    async def test_legacy_mode_routes_to_parked_pipeline(self):
        with mock.patch.dict(
            os.environ, {"BRICK_COLLECTOR_MODE": "legacy"}, clear=False
        ), mock.patch.object(
            collector, "_legacy_main", new=mock.AsyncMock(return_value=7)
        ) as legacy, mock.patch(
            "brick_entry.run_entry_pipeline", new=mock.AsyncMock(return_value=5)
        ) as entry:
            code = await collector.main()
        self.assertEqual(code, 7)
        legacy.assert_awaited_once()
        entry.assert_not_awaited()

    async def test_https_entry_mode_routes_to_entry_pipeline(self):
        with mock.patch.dict(
            os.environ, {"BRICK_COLLECTOR_MODE": "https_entry"}, clear=False
        ), mock.patch.object(
            collector, "_legacy_main", new=mock.AsyncMock(return_value=7)
        ) as legacy, mock.patch(
            "brick_entry.run_entry_pipeline", new=mock.AsyncMock(return_value=5)
        ) as entry:
            code = await collector.main(limit=3, dry_run=True)
        self.assertEqual(code, 5)
        entry.assert_awaited_once_with(limit=3, dry_run=True)
        legacy.assert_not_awaited()

    def test_legacy_code_is_parked_not_deleted(self):
        for name in (
            "_main_impl",
            "_legacy_main",
            "write_all_outputs",
            "load_sources",
            "verify_nodes_with_singbox",
            "ALLOWED_COUNTRIES",
        ):
            self.assertTrue(hasattr(collector, name), name)
        self.assertTrue(os.path.isfile(os.path.join(os.getcwd(), "sources.txt")))


if __name__ == "__main__":
    unittest.main()
