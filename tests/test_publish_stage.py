"""Offline tests for the publication staging used by update.yml.

Every test uses temporary directories and synthetic fixtures and calls
``brick_entry.stage`` directly, the same module the workflow runs with
``python3 -m brick_entry.stage``. Each simulated run writes into its own empty
directory, as the workflow does. No network, no git write, no real publish.
"""

import asyncio
import base64
import contextlib
import hashlib
import io
import json
import os
import tempfile
import unittest
from unittest import mock

import brick_entry
from brick_entry import entry_parser, feed_meta, output, pipeline, stage, verify

FIXED_TIME = "2026-12-12T04:47:33Z"
OLD_TIME = "2026-11-28T00:10:32Z"
PUBLIC_A = "203.0.113.10"
PUBLIC_B = "198.51.100.7"


def _write(path, data, mtime=None):
    os.makedirs(os.path.dirname(path) or ".", exist_ok=True)
    mode = "wb" if isinstance(data, bytes) else "w"
    kwargs = {} if isinstance(data, bytes) else {"encoding": "utf-8"}
    with open(path, mode, **kwargs) as handle:
        handle.write(data)
    if mtime is not None:
        os.utime(path, (mtime, mtime))


def _feed(out_dir, updated_at=FIXED_TIME):
    """Write the three required artifacts a successful run always produces."""
    servers = f"https://{PUBLIC_A}:443?allowInsecure=1#de-01\n"
    sub = base64.b64encode(servers.encode("utf-8")).decode("ascii")
    _write(os.path.join(out_dir, output.SERVERS_NAME), servers, 1000)
    _write(os.path.join(out_dir, output.SUB_NAME), sub, 1000)
    _write(
        os.path.join(out_dir, output.STATUS_NAME),
        json.dumps({"updated_at": updated_at, "mode": "https_entry"}) + "\n",
        1000,
    )
    return servers, sub


def _meta(out_dir, generated_at=FIXED_TIME, digest=None, mtime=1002, **overrides):
    if digest is None:
        with open(os.path.join(out_dir, output.SUB_NAME), "rb") as handle:
            digest = hashlib.sha256(handle.read()).hexdigest()
    document = {
        "schema_version": 1,
        "generated_at": generated_at,
        "feed_sha256": digest,
        "entry_count": 1,
        "country_counts": {"DE": 1},
    }
    document.update(overrides)
    _write(
        os.path.join(out_dir, output.FEED_META_NAME),
        json.dumps(document, sort_keys=True) + "\n",
        mtime,
    )
    return document


def _staged(publish_dir):
    found = []
    for root, dirnames, filenames in os.walk(publish_dir):
        dirnames.sort()
        for name in sorted(filenames):
            found.append(os.path.relpath(os.path.join(root, name), publish_dir))
    return sorted(found)


def _payloads():
    plain = "\n".join([f"https://{PUBLIC_A}:443#de-01", f"https://{PUBLIC_B}:443#nl-01"])
    return [base64.b64encode(plain.encode("utf-8")).decode("ascii")]


def _verified():
    return [
        verify.VerifiedEntry(entry_parser.Entry(host=PUBLIC_A, port=443), "DE", 900.0, 10.0),
        verify.VerifiedEntry(entry_parser.Entry(host=PUBLIC_B, port=443), "NL", 800.0, 12.0),
    ]


async def _run_pipeline(out_dir, unlink_block=None, write_atomic_fails=False):
    """Run the real https_entry pipeline with offline fakes at a frozen clock."""
    patchers = [
        mock.patch.dict(
            os.environ,
            {"BRICK_ENTRY_SOURCE_URLS": "https://feed.invalid/list.txt", "GITHUB_SHA": ""},
            clear=False,
        ),
        mock.patch.object(output.time, "strftime", return_value=FIXED_TIME),
        mock.patch.object(
            pipeline, "fetch_source_payloads", new=mock.AsyncMock(return_value=_payloads())
        ),
        mock.patch.object(
            pipeline, "verify_entries", new=mock.AsyncMock(return_value=_verified())
        ),
        mock.patch.object(pipeline, "find_singbox_binary", return_value="/bin/true"),
        mock.patch.object(
            pipeline,
            "parse_entries",
            side_effect=lambda payloads: entry_parser.parse_entries(
                payloads, allow_documentation=True
            ),
        ),
    ]
    if unlink_block is not None:
        real_unlink = os.unlink
        target = os.path.abspath(unlink_block)

        def unlink(path, *args, **kwargs):
            if os.path.abspath(path) == target:
                raise PermissionError(13, "simulated unlink failure", path)
            return real_unlink(path, *args, **kwargs)

        patchers.append(mock.patch("os.unlink", side_effect=unlink))
    if write_atomic_fails:
        patchers.append(
            mock.patch.object(feed_meta, "_write_atomic", side_effect=OSError("disk full"))
        )
    with contextlib.ExitStack() as stack:
        for patcher in patchers:
            stack.enter_context(patcher)
        return await pipeline.run_entry_pipeline(output_dir=out_dir)


class TestFreshMetadata(unittest.TestCase):
    """A: fresh valid metadata is staged with the feed."""

    def test_feed_and_matching_metadata_are_both_staged(self):
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = os.path.join(tmp, "output")
            publish_dir = os.path.join(tmp, "publish")
            _feed(out_dir)
            _meta(out_dir)

            staged = stage.stage_publication(out_dir, publish_dir)

            self.assertEqual(
                staged,
                ["feed.meta.json", "servers.txt", "status.json", "sub.txt"],
            )
            self.assertEqual(_staged(publish_dir), staged)
            with open(os.path.join(publish_dir, "feed.meta.json"), encoding="utf-8") as handle:
                self.assertEqual(json.load(handle)["generated_at"], FIXED_TIME)


class TestOptionalMetadataRejected(unittest.TestCase):
    """B: metadata absent, malformed, mismatched or stale never ships."""

    CORE = ["servers.txt", "status.json", "sub.txt"]

    def _stage_with(self, prepare):
        tmp = tempfile.mkdtemp()
        self.addCleanup(lambda: __import__("shutil").rmtree(tmp, ignore_errors=True))
        out_dir = os.path.join(tmp, "output")
        publish_dir = os.path.join(tmp, "publish")
        _feed(out_dir)
        prepare(out_dir)
        staged = stage.stage_publication(out_dir, publish_dir)
        return staged, publish_dir

    def test_metadata_absent(self):
        staged, _ = self._stage_with(lambda out: None)
        self.assertEqual(staged, self.CORE)

    def test_metadata_malformed_json(self):
        staged, _ = self._stage_with(
            lambda out: _write(os.path.join(out, "feed.meta.json"), "{not json", 1002)
        )
        self.assertEqual(staged, self.CORE)

    def test_metadata_hash_mismatch(self):
        staged, _ = self._stage_with(lambda out: _meta(out, digest="0" * 64))
        self.assertEqual(staged, self.CORE)

    def test_metadata_wrong_schema_version(self):
        staged, _ = self._stage_with(lambda out: _meta(out, schema_version=2))
        self.assertEqual(staged, self.CORE)

    def test_metadata_old_generated_at_with_matching_bytes(self):
        # Identical feed bytes and a correct digest are not proof of freshness.
        staged, _ = self._stage_with(lambda out: _meta(out, generated_at=OLD_TIME))
        self.assertEqual(staged, self.CORE)

    def test_metadata_generated_at_mismatches_status(self):
        staged, _ = self._stage_with(lambda out: _meta(out, generated_at="2026-12-12T04:47:34Z"))
        self.assertEqual(staged, self.CORE)


class TestRunDirectoryIsTheProof(unittest.TestCase):
    """Freshness comes from the run directory, never from a file timestamp."""

    def test_old_mtime_does_not_reject_valid_current_metadata(self):
        # The collector wrote both files in this run's directory; an old mtime
        # (an rsync, a copy, a checkout) must not discard valid metadata.
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = os.path.join(tmp, "output")
            publish_dir = os.path.join(tmp, "publish")
            _feed(out_dir)
            _meta(out_dir, mtime=1)

            staged = stage.stage_publication(out_dir, publish_dir)

            self.assertEqual(
                staged,
                ["feed.meta.json", "servers.txt", "status.json", "sub.txt"],
            )


class TestPreviousRunNotStaged(unittest.TestCase):
    """C: a previous run can never add a file to this run's publication."""

    def test_previous_run_sidecar_is_never_staged(self):
        with tempfile.TemporaryDirectory() as tmp:
            run1 = os.path.join(tmp, "run-1", "output")
            _feed(run1)
            _meta(run1)
            old_mtime = os.stat(os.path.join(run1, output.SUB_NAME)).st_mtime

            # The next run gets its own empty directory and produces the same
            # feed bytes, with no sidecar. The timestamps are identical too.
            run2 = os.path.join(tmp, "run-2", "output")
            _feed(run2)
            for name in (output.SERVERS_NAME, output.SUB_NAME, output.STATUS_NAME):
                os.utime(os.path.join(run2, name), (old_mtime, old_mtime))
            _write(os.path.join(run2, ".feed.meta.leftover.tmp"), "partial\n", old_mtime)

            publish_dir = os.path.join(tmp, "publish")
            staged = stage.stage_publication(run2, publish_dir)

            self.assertEqual(staged, ["servers.txt", "status.json", "sub.txt"])
            self.assertEqual(_staged(publish_dir), staged)
            with open(os.path.join(run1, output.SUB_NAME), "rb") as old_handle:
                with open(os.path.join(publish_dir, output.SUB_NAME), "rb") as new_handle:
                    # Same bytes and same mtime as the previous feed, and the
                    # previous sidecar still describes them. It stays behind.
                    self.assertEqual(old_handle.read(), new_handle.read())

    def test_previous_sidecar_copied_into_the_run_directory_is_rejected(self):
        # Worst case: the old sidecar sits in this run's directory with the
        # same digest and the same mtime. generated_at is the remaining proof.
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = os.path.join(tmp, "output")
            publish_dir = os.path.join(tmp, "publish")
            _feed(out_dir)
            same_mtime = os.stat(os.path.join(out_dir, output.SUB_NAME)).st_mtime
            _meta(out_dir, generated_at=OLD_TIME, mtime=same_mtime)

            staged = stage.stage_publication(out_dir, publish_dir)

            self.assertEqual(staged, ["servers.txt", "status.json", "sub.txt"])
            self.assertFalse(os.path.exists(os.path.join(publish_dir, "feed.meta.json")))


class TestUnremovableStaleSidecar(unittest.IsolatedAsyncioTestCase):
    """C: exit 6 must still publish the valid feed, without any metadata."""

    async def test_feed_publishes_without_metadata_when_sidecar_cannot_be_removed(self):
        with tempfile.TemporaryDirectory() as tmp:
            # Learn the exact feed bytes this fixture produces (frozen clock).
            probe_dir = os.path.join(tmp, "probe")
            self.assertEqual(await _run_pipeline(probe_dir), 0)
            with open(os.path.join(probe_dir, output.SUB_NAME), "rb") as handle:
                new_bytes = handle.read()

            out_dir = os.path.join(tmp, "output")
            os.makedirs(out_dir)
            # Hard case: the old sidecar's digest already matches the new feed.
            stale_digest = hashlib.sha256(new_bytes).hexdigest()
            _meta(out_dir, generated_at=OLD_TIME, digest=stale_digest, mtime=500)
            tmp_fixture = os.path.join(out_dir, ".feed.meta.leftover.tmp")
            _write(tmp_fixture, "partial write\n", 500)

            code = await _run_pipeline(
                out_dir, unlink_block=os.path.join(out_dir, output.FEED_META_NAME),
                write_atomic_fails=True,
            )

            self.assertEqual(code, pipeline.EXIT_STALE_FEED_META)
            # The workflow maps this code to "publish the feed without metadata".
            self.assertTrue(stage.collector_exit_allows_publication(code))
            self.assertEqual(stage.main(["check-exit", str(code)]), 0)

            publish_dir = os.path.join(tmp, "publish")
            staged = stage.stage_publication(out_dir, publish_dir)

            self.assertEqual(staged, ["servers.txt", "status.json", "sub.txt"])
            self.assertEqual(_staged(publish_dir), staged)
            self.assertFalse(os.path.exists(os.path.join(publish_dir, "feed.meta.json")))
            self.assertFalse(
                any(name.startswith(".feed.meta.") for name in _staged(publish_dir))
            )
            with open(os.path.join(publish_dir, output.SUB_NAME), "rb") as handle:
                self.assertEqual(hashlib.sha256(handle.read()).hexdigest(), stale_digest)


class TestPrimaryFailure(unittest.IsolatedAsyncioTestCase):
    """D: a real failure never becomes a publishable result."""

    async def test_collection_failure_blocks_publication(self):
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = os.path.join(tmp, "output")
            with mock.patch.dict(
                os.environ,
                {"BRICK_ENTRY_SOURCE_URLS": "https://feed.invalid/list.txt", "GITHUB_SHA": ""},
                clear=False,
            ), mock.patch.object(
                pipeline, "fetch_source_payloads", new=mock.AsyncMock(return_value=_payloads())
            ), mock.patch.object(
                pipeline, "verify_entries", new=mock.AsyncMock(return_value=[])
            ), mock.patch.object(
                pipeline, "find_singbox_binary", return_value="/bin/true"
            ), mock.patch.object(
                pipeline,
                "parse_entries",
                side_effect=lambda payloads: entry_parser.parse_entries(
                    payloads, allow_documentation=True
                ),
            ):
                code = await pipeline.run_entry_pipeline(output_dir=out_dir)

            self.assertEqual(code, pipeline.EXIT_NO_VERIFIED)
            self.assertFalse(stage.collector_exit_allows_publication(code))
            self.assertEqual(stage.main(["check-exit", str(code)]), code)

    def test_missing_primary_output_is_a_staging_error(self):
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = os.path.join(tmp, "output")
            publish_dir = os.path.join(tmp, "publish")
            # Artifacts from an earlier successful run, but no servers.txt now.
            _feed(out_dir)
            _meta(out_dir)
            os.remove(os.path.join(out_dir, output.SERVERS_NAME))

            with self.assertRaises(stage.StagingError):
                stage.stage_publication(out_dir, publish_dir)
            self.assertEqual(_staged(publish_dir), [])

    def test_previous_output_with_valid_feed_is_only_blocked_by_the_gate(self):
        # The workflow stops at the gate; staging is never reached. This test
        # pins that the gate, not the directory content, is the guard.
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = os.path.join(tmp, "output")
            _feed(out_dir)
            _meta(out_dir)
            self.assertFalse(stage.collector_exit_allows_publication(1))
            self.assertEqual(stage.main(["check-exit", "1"]), 1)

    def test_exit_six_with_missing_required_artifact_blocks_publication(self):
        # Exit 6 relaxes the metadata failure only. A missing required artifact
        # is a staging failure, so nothing publishes.
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = os.path.join(tmp, "output")
            publish_dir = os.path.join(tmp, "publish")
            _feed(out_dir)
            _meta(out_dir, generated_at=OLD_TIME)
            os.remove(os.path.join(out_dir, output.SERVERS_NAME))

            with contextlib.redirect_stderr(io.StringIO()):
                self.assertEqual(stage.main(["check-exit", "6"]), 0)
            with self.assertRaises(stage.StagingError):
                stage.stage_publication(out_dir, publish_dir)
            self.assertEqual(_staged(publish_dir), [])

    def test_non_empty_publish_directory_is_refused(self):
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = os.path.join(tmp, "output")
            publish_dir = os.path.join(tmp, "publish")
            _feed(out_dir)
            _write(os.path.join(publish_dir, "old.txt"), "left over\n")
            with self.assertRaises(stage.StagingError):
                stage.stage_publication(out_dir, publish_dir)


class TestOtherModes(unittest.TestCase):
    """E: legacy-mode artifacts survive; unrelated files never ship."""

    def test_legacy_artifacts_staged_and_unrelated_files_excluded(self):
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = os.path.join(tmp, "output")
            publish_dir = os.path.join(tmp, "publish")
            _feed(out_dir)
            for name in (
                "candidates.txt",
                "candidates_meta.json",
                "sub_enc.txt",
                "servers_xray_frag.txt",
                "sub_xray_frag.txt",
            ):
                _write(os.path.join(out_dir, name), "content\n")
            _write(os.path.join(out_dir, "countries", "DE.txt"), "line\n")
            _write(os.path.join(out_dir, "countries", "DE_base64.txt"), "bGluZQ==\n")
            _write(os.path.join(out_dir, "protocols", "vless.txt"), "line\n")
            _write(os.path.join(out_dir, "operators", "mci_base64.txt"), "bGluZQ==\n")
            # None of these may be staged.
            _write(os.path.join(out_dir, "notes.md"), "internal\n")
            _write(os.path.join(out_dir, "secret.env"), "KEY=value\n")
            _write(os.path.join(out_dir, ".feed.meta.leftover.tmp"), "partial\n")
            _write(os.path.join(out_dir, "countries", "debug.log"), "noise\n")
            _write(os.path.join(out_dir, "countries", ".hidden.txt"), "noise\n")

            staged = stage.stage_publication(out_dir, publish_dir)

            self.assertEqual(
                staged,
                [
                    "candidates.txt",
                    "candidates_meta.json",
                    "countries/DE.txt",
                    "countries/DE_base64.txt",
                    "operators/mci_base64.txt",
                    "protocols/vless.txt",
                    "servers.txt",
                    "servers_xray_frag.txt",
                    "status.json",
                    "sub.txt",
                    "sub_enc.txt",
                    "sub_xray_frag.txt",
                ],
            )
            self.assertEqual(_staged(publish_dir), staged)

    def test_cli_stage_returns_zero_on_success(self):
        with tempfile.TemporaryDirectory() as tmp:
            out_dir = os.path.join(tmp, "output")
            publish_dir = os.path.join(tmp, "publish")
            _feed(out_dir)
            self.assertEqual(
                stage.main(["stage", out_dir, publish_dir]),
                0,
            )
            self.assertEqual(_staged(publish_dir), ["servers.txt", "status.json", "sub.txt"])


if __name__ == "__main__":
    unittest.main()
