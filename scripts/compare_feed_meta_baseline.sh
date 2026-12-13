#!/usr/bin/env bash
# LS1_26 byte-compatibility proof for the optional feed.meta.json sidecar.
#
# Compares the writer at a PINNED baseline commit with the working-tree writer.
# The baseline is a fixed commit (never HEAD) so a moved checkout cannot weaken
# the comparison. Offline, fixed clock, temporary directories, no writes to
# output/, no git write command.
#
# Exit 0 only when every compared feed file is byte-identical AND, on the new
# side, the sidecar exists with a feed_sha256 that matches the raw sub.txt
# bytes. A missing sidecar or a wrong hash is a non-zero exit.
set -euo pipefail

BASELINE="b171b12c1439d98ff638d36ab672be3b38822dff"
REPO="${BRICK_COLLECTOR_REPO:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
FIXED_TIME="2026-12-12T04:47:33Z"
WORK="$(mktemp -d /tmp/ls1_26_proof.XXXXXX)"
trap 'rm -rf "$WORK"' EXIT

# 1. Prove the pinned baseline exists, then extract it (read-only commands).
if ! git -C "$REPO" cat-file -e "${BASELINE}^{commit}" 2>/dev/null; then
    echo "FAIL: pinned baseline $BASELINE is not in $REPO" >&2
    exit 1
fi
mkdir -p "$WORK/baseline"
git -C "$REPO" archive "$BASELINE" | tar -x -C "$WORK/baseline"

# 2. One fixture, one writer call, one frozen clock. Run once per tree.
cat > "$WORK/write_once.py" <<'PY'
import sys
from unittest import mock

from brick_entry import output
from brick_entry.entry_parser import Entry
from brick_entry.select import Selected
from brick_entry.verify import VerifiedEntry

out_dir = sys.argv[1]
lines = [
    "https://198.51.100.7:443#de-01",
    "https://203.0.113.9:443?security=tls#nl-01",
    "https://198.51.100.8:443#de-02",
]
selected = [
    Selected(country="DE", verified=VerifiedEntry(Entry("198.51.100.7"), "DE", 900.0, 10.0), index=1),
    Selected(country="NL", verified=VerifiedEntry(Entry("203.0.113.9"), "NL", 800.0, 12.0), index=1),
    Selected(country="DE", verified=VerifiedEntry(Entry("198.51.100.8"), "DE", 700.0, 14.0), index=2),
]

with mock.patch("brick_entry.output.time.strftime", return_value="2026-12-12T04:47:33Z"):
    report = output.write_subscription(lines, selected, output_dir=out_dir)

try:
    from brick_entry import feed_meta
except ImportError:
    feed_meta = None
if feed_meta is not None:
    path = feed_meta.write_feed_meta(
        out_dir,
        generated_at=report["updated_at"],
        entry_count=len(lines),
        country_counts={"DE": 2, "NL": 1},
        source_revision=None,
    )
    print("sidecar:", path)
PY

# 3. Baseline writer and new writer, same fixture, same clock, no GITHUB_SHA.
env -u GITHUB_SHA PYTHONPATH="$WORK/baseline" python3 "$WORK/write_once.py" "$WORK/old"
env -u GITHUB_SHA PYTHONPATH="$REPO" python3 "$WORK/write_once.py" "$WORK/new"

# 4. Compare the three tracked-output files byte for byte.
echo "--- comparison (pinned baseline $BASELINE, fixed clock $FIXED_TIME) ---"
fail=0
for name in sub.txt servers.txt status.json; do
    old_hash="$(sha256sum "$WORK/old/$name" | cut -d' ' -f1)"
    new_hash="$(sha256sum "$WORK/new/$name" | cut -d' ' -f1)"
    if cmp -s "$WORK/old/$name" "$WORK/new/$name"; then
        echo "$name SAME old=$old_hash new=$new_hash"
    else
        echo "$name DIFFER old=$old_hash new=$new_hash"
        fail=1
    fi
done

# 5. Success-path gate: the new sidecar must exist and must hash sub.txt.
echo "baseline has feed_meta.py: $(test -f "$WORK/baseline/brick_entry/feed_meta.py" && echo yes || echo no)"
echo "new has feed_meta.py:      $(test -f "$REPO/brick_entry/feed_meta.py" && echo yes || echo no)"
if [ ! -f "$WORK/new/feed.meta.json" ]; then
    echo "FAIL: new sidecar feed.meta.json is missing"
    fail=1
elif ! python3 - "$WORK/new" <<'PY'
import hashlib
import json
import pathlib
import sys

out = pathlib.Path(sys.argv[1])
meta = json.loads((out / "feed.meta.json").read_text(encoding="utf-8"))
raw = (out / "sub.txt").read_bytes()
actual = hashlib.sha256(raw).hexdigest()
expected = meta.get("feed_sha256")
print("feeds_sha256 stored:", expected)
print("sha256(raw sub.txt):", actual)
if expected != actual:
    print("FAIL: feed_sha256 does not match the raw sub.txt bytes")
    raise SystemExit(1)
if meta.get("generated_at") != "2026-12-12T04:47:33Z":
    print("FAIL: generated_at does not match the frozen clock")
    raise SystemExit(1)
print("sidecar hash and clock: OK")
PY
then
    fail=1
fi

if [ "$fail" -ne 0 ]; then
    echo "RESULT: FAIL"
    exit 1
fi
echo "RESULT: PASS"
exit 0
