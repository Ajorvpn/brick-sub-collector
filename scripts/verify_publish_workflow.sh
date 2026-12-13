#!/usr/bin/env bash
# LS1_28 offline proof of the publication workflow shell control flow.
#
# The two run blocks of .github/workflows/update.yml are EXTRACTED from the
# workflow file and executed by bash with the same flags, so the branch logic,
# errexit behavior and exit-code handling under test are the production ones,
# not a re-implementation. The collector is a stub that writes synthetic
# fixtures into $BRICK_OUTPUT_DIR; git push is the only git command replaced.
#
# Offline. Temporary directories only. No network, no git write, no publish.
set -euo pipefail

REPO="${BRICK_COLLECTOR_REPO:-$(cd "$(dirname "${BASH_SOURCE[0]}")/.." && pwd)}"
WORKFLOW="$REPO/.github/workflows/update.yml"
GIT_BIN="$(command -v git)"
WORK="$(mktemp -d /tmp/ls1_28_workflow.XXXXXX)"
trap 'rm -rf "$WORK"' EXIT

failures=0

pass() { echo "PASS  $*"; }
fail() { echo "FAIL  $*"; failures=$((failures + 1)); }

# --- 1. Extract the real run blocks from the workflow ----------------------
extract_block() {
    awk -v step="      - name: $1" '
        $0 == step { found = 1; next }
        found && $0 == "        run: |" { collect = 1; next }
        collect {
            if ($0 == "") { print ""; next }
            if (substr($0, 1, 10) == "          ") { print substr($0, 11); next }
            exit
        }
    ' "$WORKFLOW"
}

COLLECT_BLOCK="$(extract_block "Collect and test subscriptions")"
PUBLISH_BLOCK="$(extract_block "Publish generated files to the subscription branch")"

if [ -z "$COLLECT_BLOCK" ] || [ -z "$PUBLISH_BLOCK" ]; then
    echo "FAIL  could not extract a run block from $WORKFLOW"
    exit 1
fi
echo "collect block lines: $(printf '%s\n' "$COLLECT_BLOCK" | wc -l)"
echo "publish block lines: $(printf '%s\n' "$PUBLISH_BLOCK" | wc -l)"

printf '%s\n' "$COLLECT_BLOCK" | grep -q 'export BRICK_OUTPUT_DIR=' \
    || fail "collect block does not export BRICK_OUTPUT_DIR"
printf '%s\n' "$PUBLISH_BLOCK" | grep -q 'stage stage "$OUTPUT_DIR"' \
    || fail "publish block does not stage the run directory"
printf '%s\n' "$COLLECT_BLOCK" | grep -q 'BRICK_COLLECTOR_EXIT=' \
    || fail "collect block does not record the accepted exit code"
printf '%s\n' "$PUBLISH_BLOCK" | grep -q 'BRICK_COLLECTOR_EXIT:?' \
    || fail "publish block does not require the accepted exit code"

# The blocks must be valid shell on their own.
printf '%s\n' "$COLLECT_BLOCK" > "$WORK/collect.sh"
printf '%s\n' "$PUBLISH_BLOCK" > "$WORK/publish.sh"
bash -n "$WORK/collect.sh" && bash -n "$WORK/publish.sh" \
    || { echo "FAIL  extracted block is not valid shell"; exit 1; }

# --- 2. Stub collector and git push ---------------------------------------
mkdir -p "$WORK/bin"

cat > "$WORK/bin/python" <<'STUB'
#!/usr/bin/env python3
"""Stub collector: writes this run's fixtures into $BRICK_OUTPUT_DIR."""
import base64
import hashlib
import json
import os
import sys

if sys.argv[1:] != ["collector.py"]:
    print("stub collector: unexpected arguments %r" % (sys.argv[1:],), file=sys.stderr)
    sys.exit(99)

out = os.environ["BRICK_OUTPUT_DIR"]
scenario = os.environ["STUB_SCENARIO"]
mode = os.environ.get("STUB_MODE", "https_entry")
stamp = os.environ.get("STUB_STAMP", "2026-12-13T01:02:03Z")
old_stamp = "2026-11-28T00:10:32Z"

os.makedirs(out, exist_ok=True)

servers = "https://198.51.100.7:443?allowInsecure=1#de-01\n"
sub = base64.b64encode(servers.encode("utf-8")).decode("ascii")


def write(name, text):
    path = os.path.join(out, name)
    os.makedirs(os.path.dirname(path) or out, exist_ok=True)
    with open(path, "w", encoding="utf-8") as handle:
        handle.write(text)


write("servers.txt", servers)
write("sub.txt", sub)
write("status.json", json.dumps({"updated_at": stamp, "mode": mode}) + "\n")


def write_meta(generated_at, digest=None):
    if digest is None:
        with open(os.path.join(out, "sub.txt"), "rb") as handle:
            digest = hashlib.sha256(handle.read()).hexdigest()
    meta = {
        "schema_version": 1,
        "generated_at": generated_at,
        "feed_sha256": digest,
        "entry_count": 1,
        "country_counts": {"DE": 1},
    }
    write("feed.meta.json", json.dumps(meta, sort_keys=True) + "\n")


if mode == "legacy":
    for name in (
        "candidates.txt",
        "candidates_meta.json",
        "sub_enc.txt",
        "servers_xray_frag.txt",
        "sub_xray_frag.txt",
    ):
        write(name, "artifact\n")
    write("countries/DE.txt", "line\n")
    write("countries/DE_base64.txt", "bGluZQ==\n")
    write("protocols/vless.txt", "line\n")
    write("operators/mci_base64.txt", "bGluZQ==\n")
    write("notes.md", "internal\n")
    write(".feed.meta.leftover.tmp", "partial\n")

if scenario == "valid_meta":
    write_meta(stamp)
elif scenario == "prev_meta":
    # Same bytes, same digest, previous run's timestamp: not this run's file.
    write_meta(old_stamp)
elif scenario == "bad_meta":
    write_meta(stamp, digest="0" * 64)
elif scenario == "exit6_meta":
    write_meta(old_stamp)
elif scenario == "exit6_missing":
    os.remove(os.path.join(out, "servers.txt"))

codes = {
    "valid_meta": 0,
    "no_meta": 0,
    "prev_meta": 0,
    "bad_meta": 0,
    "exit6_meta": 6,
    "exit6_missing": 6,
    "exit5": 5,
    "legacy": 0,
}
sys.exit(int(os.environ.get("STUB_EXIT") or codes[scenario]))
STUB
chmod +x "$WORK/bin/python"

cat > "$WORK/bin/git" <<STUB
#!/usr/bin/env bash
# Only the push is suppressed so the check stays offline and read-only.
set -euo pipefail
if [ "\${1:-}" = "push" ]; then
    echo "stub git: push suppressed" >> "\${STUB_GIT_LOG:?}"
    exit 0
fi
exec "$GIT_BIN" "\$@"
STUB
chmod +x "$WORK/bin/git"

# --- 3. Run harness -------------------------------------------------------
REPO_OUTPUT_BEFORE="$(cd "$REPO" && find output -type f -exec sha256sum {} + 2>/dev/null | sort | sha256sum)"

reset_run() {  # $1 = run id, so each case gets its own directories
    RUN_ID="$1"
    RUN_ROOT="$WORK/run-$RUN_ID"
    RUN_TMP="$RUN_ROOT/runner"
    RUN_ENV="$RUN_ROOT/github_env"
    RUN_GIT_LOG="$RUN_ROOT/git.log"
    mkdir -p "$RUN_TMP"
    : > "$RUN_ENV"
    : > "$RUN_GIT_LOG"
    RUN_OUT="$RUN_TMP/brick-output-$RUN_ID-1"
    RUN_PUB="$RUN_TMP/brick-publish-$RUN_ID-1"
}

collect() {  # $1 = scenario; $2 = mode; $3 = stamp; $4 = forced exit code
    ( cd "$REPO" && env \
        PATH="$WORK/bin:$PATH" \
        GITHUB_ENV="$RUN_ENV" \
        RUNNER_TEMP="$RUN_TMP" \
        GITHUB_RUN_ID="$RUN_ID" \
        GITHUB_RUN_ATTEMPT=1 \
        PYTHONPATH="$REPO" \
        STUB_SCENARIO="$1" \
        STUB_MODE="${2:-https_entry}" \
        STUB_STAMP="${3:-2026-12-13T01:02:03Z}" \
        STUB_EXIT="${4:-}" \
        bash -c "$COLLECT_BLOCK" )
}

publish() {
    # Read the two values the collect step exported through $GITHUB_ENV, as
    # the runner would. An unset value must stop this step.
    local run_output collector_exit
    run_output="$(sed -n 's/^BRICK_OUTPUT_DIR=//p' "$RUN_ENV")"
    collector_exit="$(sed -n 's/^BRICK_COLLECTOR_EXIT=//p' "$RUN_ENV")"
    ( cd "$REPO" && env \
        PATH="$WORK/bin:$PATH" \
        GITHUB_RUN_ID="$RUN_ID" \
        GITHUB_RUN_ATTEMPT=1 \
        RUNNER_TEMP="$RUN_TMP" \
        PYTHONPATH="$REPO" \
        GITHUB_TOKEN="stub-token" \
        GITHUB_REPOSITORY="example/repo" \
        BRICK_OUTPUT_DIR="$run_output" \
        BRICK_COLLECTOR_EXIT="$collector_exit" \
        STUB_GIT_LOG="$RUN_GIT_LOG" \
        bash -c "$PUBLISH_BLOCK" )
}

staged_files() {
    if [ ! -d "$1" ]; then
        echo "<missing>"
        return
    fi
    ( cd "$1" && find . -name .git -prune -o -type f -print | sed 's|^\./||' | sort )
}

expect_files() {  # $1 label, $2 publish dir, $3... expected names
    local label="$1" dir="$2"
    shift 2
    local expected actual
    expected="$(printf '%s\n' "$@" | sort)"
    actual="$(staged_files "$dir")"
    if [ "$expected" = "$actual" ]; then
        pass "$label staged: $(echo "$actual" | tr '\n' ' ')"
    else
        fail "$label staged: $(echo "$actual" | tr '\n' ' ')"
        echo "      expected: $(echo "$expected" | tr '\n' ' ')"
    fi
}

CORE=(feed.meta.json servers.txt status.json sub.txt)
FEED=(servers.txt status.json sub.txt)

echo "--- case A: exit 0 with valid current metadata ---"
reset_run 101
collect valid_meta
echo "      run output: $RUN_OUT"
[ "$RUN_OUT" != "$REPO/output" ] && pass "A output dir is the run directory" \
    || fail "A output dir is the checkout output/"
[ -f "$RUN_OUT/feed.meta.json" ] && pass "A collector wrote metadata in the run dir" \
    || fail "A collector metadata missing"
publish > "$RUN_ROOT/publish.log" 2>&1 || fail "A publish block failed"
expect_files "A" "$RUN_PUB" "${CORE[@]}"

echo "--- case B: exit 0 without usable metadata ---"
reset_run 102
collect bad_meta
publish > "$RUN_ROOT/publish.log" 2>&1 || fail "B publish block failed"
expect_files "B (mismatched)" "$RUN_PUB" "${FEED[@]}"

reset_run 103
collect no_meta
publish > "$RUN_ROOT/publish.log" 2>&1 || fail "B publish block failed"
expect_files "B (absent)" "$RUN_PUB" "${FEED[@]}"

echo "--- case C: previous run's sidecar, same digest and same mtime ---"
reset_run 104
collect valid_meta "https_entry" "2026-12-13T01:02:03Z" > /dev/null
# The next run produces the same bytes and gets the previous run's mtimes.
reset_run 105
collect no_meta "https_entry" "2026-12-13T01:02:03Z" > /dev/null
touch -r "$WORK/run-104/runner/brick-output-104-1/sub.txt" \
    "$RUN_OUT"/servers.txt "$RUN_OUT"/sub.txt "$RUN_OUT"/status.json
touch -r "$RUN_OUT/sub.txt" "$RUN_OUT/.feed.meta.leftover.tmp" 2>/dev/null || \
    printf 'partial\n' > "$RUN_OUT/.feed.meta.leftover.tmp"
echo "      run-104 sidecar: $(ls "$WORK/run-104/runner/brick-output-104-1")"
echo "      run-105 digest == run-104 digest: $(cmp -s \
    "$WORK/run-104/runner/brick-output-104-1/sub.txt" "$RUN_OUT/sub.txt" \
    && echo yes || echo no)"
publish > "$RUN_ROOT/publish.log" 2>&1 || fail "C publish block failed"
expect_files "C" "$RUN_PUB" "${FEED[@]}"

# The same sidecar inside the current directory is still rejected.
reset_run 106
collect prev_meta "https_entry" "2026-12-13T01:02:03Z" > /dev/null
touch -r "$RUN_OUT/sub.txt" "$RUN_OUT/feed.meta.json"
publish > "$RUN_ROOT/publish.log" 2>&1 || fail "C publish block failed"
expect_files "C (sidecar in run dir, same digest+mtime)" "$RUN_PUB" "${FEED[@]}"

echo "--- case D: exit 6 (metadata-only failure) ---"
reset_run 107
collect exit6_meta
publish > "$RUN_ROOT/publish.log" 2>&1 || fail "D publish block failed"
expect_files "D (valid artifacts)" "$RUN_PUB" "${FEED[@]}"

reset_run 108
collect exit6_missing
if publish > "$RUN_ROOT/publish.log" 2>&1; then
    fail "D publish succeeded with a missing required artifact"
else
    pass "D missing required artifact failed the publish step"
fi
D_STAGED="$(staged_files "$RUN_PUB")"
if [ -z "$D_STAGED" ] || [ "$D_STAGED" = "<missing>" ]; then
    pass "D nothing staged without servers.txt"
else
    fail "D staged: $(echo "$D_STAGED" | tr '\n' ' ')"
fi

echo "--- case E: other failures and other modes ---"
reset_run 109
collect valid_meta > /dev/null
publish > "$RUN_ROOT/publish.log" 2>&1 || fail "E setup publish failed"
PREVIOUS_PUB="$RUN_PUB"
BEFORE_E="$(staged_files "$PREVIOUS_PUB")"

reset_run 110
if collect exit5; then
    fail "E collect step passed for exit 5"
else
    pass "E collect step failed for exit 5"
fi
# The collect step failed, so $GITHUB_ENV has no accepted exit code and the
# publish step must refuse even when it is run anyway.
if publish > "$RUN_ROOT/publish.log" 2>&1; then
    fail "E publish step ran after a collector failure"
else
    pass "E publish step refused after a collector failure"
fi
[ ! -e "$RUN_PUB" ] \
    && pass "E no publication directory for the failed run" \
    || fail "E created $(staged_files "$RUN_PUB" | tr '\n' ' ')"
[ "$(staged_files "$PREVIOUS_PUB")" = "$BEFORE_E" ] \
    && pass "E previous publication untouched ($(echo "$BEFORE_E" | tr '\n' ' '))" \
    || fail "E previous publication changed"

reset_run 111
collect legacy legacy > /dev/null
publish > "$RUN_ROOT/publish.log" 2>&1 || fail "E legacy publish block failed"
expect_files "E (legacy mode)" "$RUN_PUB" \
    candidates.txt candidates_meta.json countries/DE.txt countries/DE_base64.txt \
    operators/mci_base64.txt protocols/vless.txt servers.txt servers_xray_frag.txt \
    status.json sub.txt sub_enc.txt sub_xray_frag.txt

reset_run 112
if collect legacy "legacy" "2026-12-13T01:02:03Z" 5; then
    fail "E legacy mode passed for exit 5"
else
    pass "E legacy mode failed for exit 5"
fi

# --- 4. The checkout output/ was never used ------------------------------
REPO_OUTPUT_AFTER="$(cd "$REPO" && find output -type f -exec sha256sum {} + 2>/dev/null | sort | sha256sum)"
[ "$REPO_OUTPUT_BEFORE" = "$REPO_OUTPUT_AFTER" ] \
    && pass "checkout output/ is unchanged" \
    || fail "checkout output/ changed"

echo "--- git commands issued by the publish step ---"
cat "$WORK"/run-*/git.log 2>/dev/null | sed 's/^/      /' || true

echo "---"
if [ "$failures" -ne 0 ]; then
    echo "RESULT: FAIL ($failures check(s))"
    exit 1
fi
echo "RESULT: PASS"
exit 0
