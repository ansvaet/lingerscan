#!/usr/bin/env bash
# End-to-end check: run the victim, scan it with the real CLI, check counts.
# Usage: tests/ci/smoke.sh <build-dir>
set -euo pipefail

build=${1:?usage: smoke.sh <build-dir>}
lingerscan="$build/lingerscan"
victim="$build/tests/victim"
marker='Tr4ce-Me-7391-Qx9vZk2Wp'   # random chars: must not occur in paths or env

work=$(mktemp -d)
victim_pid=
cleanup() {
    exec 3>&- 2>/dev/null || true
    [[ -n $victim_pid ]] && kill "$victim_pid" 2>/dev/null || true
    rm -rf "$work"
}
trap cleanup EXIT

mkfifo "$work/in"
"$victim" < "$work/in" > "$work/out" &
victim_pid=$!
exec 3> "$work/in"

send() { printf '%s\n' "$1" >&3; sleep 0.5; }

expect() {  # expect <description> <pattern> <scan args...>
    local what=$1 pattern=$2; shift 2
    local out
    out=$("$lingerscan" scan "$victim_pid" --needle "$marker" "$@")
    echo "--- $what"
    echo "$out"
    if ! grep -q -- "$pattern" <<<"$out"; then
        echo "FAIL: $what: expected '$pattern'" >&2
        exit 1
    fi
}

send "$marker"
grep -q "victim pid $victim_pid" "$work/out" || { echo "FAIL: victim did not start" >&2; cat "$work/out"; exit 1; }

expect "after input" "3 complete copies, 0 fragments" --partial 6
"$lingerscan" scan "$victim_pid" --needle "$marker" --json "$work/scan.json" > /dev/null
grep -q '"complete": 3' "$work/scan.json" || { echo "FAIL: JSON summary" >&2; cat "$work/scan.json"; exit 1; }

# The same process as a core dump: same copies at the same addresses, same region names.
if command -v gcore > /dev/null; then
    gcore -o "$work/victim" "$victim_pid" > "$work/gcore.txt" 2>&1 || { cat "$work/gcore.txt" >&2; exit 1; }
    hits() { grep -E '^  \[' | sort; }
    "$lingerscan" scan "$victim_pid" --needle "$marker" | hits > "$work/live.txt"
    "$lingerscan" core "$work/victim.$victim_pid" --needle "$marker" | hits > "$work/core.txt"
    echo "--- gcore + core"
    cat "$work/core.txt"
    [[ $(wc -l < "$work/core.txt") == 3 ]] || { echo "FAIL: 3 copies expected in the core" >&2; exit 1; }
    # No diff(1) in minimal containers: compare in bash.
    [[ $(< "$work/live.txt") == "$(< "$work/core.txt")" ]] || {
        echo "FAIL: core and live scan differ; live:" >&2; cat "$work/live.txt" >&2; exit 1; }
else
    echo "gcore not found: core smoke test skipped"
fi

# A raw image: one marker in the middle, the address is the offset.
truncate -s 5M "$work/disk.img"
printf '%s' "$marker" | dd of="$work/disk.img" bs=1 seek=3000000 conv=notrunc status=none
"$lingerscan" raw "$work/disk.img" --needle "$marker" > "$work/raw.txt"
echo "--- raw"
cat "$work/raw.txt"
grep -q "0x0000002dc6c0" "$work/raw.txt" || { echo "FAIL: marker not found at offset 3000000" >&2; exit 1; }

send clear
expect "after clear, full matches only" "0 complete copies, 0 fragments"
expect "after clear, --partial 6" "0 complete copies, [1-9][0-9]* fragments" --partial 6

send quit
wait "$victim_pid" || true
victim_pid=
exec 3>&-

# --- watch: time series with events, auto-stop when copies are gone ----------
rm -f "$work/in" "$work/events"; mkfifo "$work/in" "$work/events"
"$victim" < "$work/in" > "$work/out" &
victim_pid=$!
exec 3> "$work/in"
sleep 0.3
timeout 30 "$lingerscan" watch "$victim_pid" --needle "$marker" --interval 200ms --zero-for 1s \
    --json "$work/watch.json" < "$work/events" > "$work/watch.txt" &
watch_pid=$!
exec 4> "$work/events"
sleep 0.6
# label right after the action: the event time is when the label is typed
printf '%s\n' "$marker" >&3; echo typed >&4
sleep 0.6
echo clear >&3; echo clear >&4
wait "$watch_pid" || { echo "FAIL: watch exited with $?" >&2; cat "$work/watch.txt"; exit 1; }
exec 4>&-
echo "--- watch"
cat "$work/watch.txt"
grep -q "stopped: no copies for 1s" "$work/watch.txt" || { echo "FAIL: watch did not auto-stop" >&2; exit 1; }
grep -q '"label": "clear"' "$work/watch.json" || { echo "FAIL: event missing in JSON" >&2; exit 1; }
grep -q '"copies_at": 3' "$work/watch.json" || { echo "FAIL: 3 copies at 'typed' expected" >&2; exit 1; }
send quit
wait "$victim_pid" || true
victim_pid=
exec 3>&-

# --- AES: find OpenSSL's key schedule without knowing the key -----------------
victim_aes="$build/tests/victim_aes"
if [[ -x $victim_aes ]]; then
    for cipher in aes-256-gcm aes-128-cbc; do
        rm -f "$work/in"; mkfifo "$work/in"
        "$victim_aes" "$cipher" < "$work/in" > "$work/out" &
        victim_pid=$!
        exec 3> "$work/in"
        sleep 0.5
        key=$(awk '/^key /{print $2}' "$work/out")
        [[ -n $key ]] || { echo "FAIL: victim_aes did not print a key" >&2; cat "$work/out"; exit 1; }

        out=$("$lingerscan" scan "$victim_pid" --detectors aes --no-mask)
        echo "--- $cipher: key schedule while the context is alive"
        echo "${out//$key/<KEY>}"
        grep -q "key $key " <<<"$out" || { echo "FAIL: $cipher key not found" >&2; exit 1; }

        send free
        out=$("$lingerscan" scan "$victim_pid" --detectors aes --no-mask)
        echo "--- $cipher: after EVP_CIPHER_CTX_free"
        # An observation about OpenSSL, not a property of lingerscan: report, don't fail.
        if grep -q "key $key " <<<"$out"; then
            echo "NOTE: $cipher key schedule survived EVP_CIPHER_CTX_free ($(openssl version 2>/dev/null || echo 'openssl ?'))"
        else
            echo "key schedule wiped by EVP_CIPHER_CTX_free"
        fi

        send quit
        wait "$victim_pid" || true
        victim_pid=
        exec 3>&-
    done
else
    echo "victim_aes not built (no OpenSSL): AES smoke test skipped"
fi

echo "smoke test passed"
