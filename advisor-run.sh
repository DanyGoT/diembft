#!/usr/bin/env bash
# Requires Go 1.27.3, Git, jq, SSH and idle bb1–bb8.
# Sweep clears previous benchmark processes.
# Staging replaces this user's benchmark keys and state in /tmp on each host.
set -euo pipefail
if (( $# )); then
    echo "Usage: $0" >&2
    exit 2
fi

# DAT620 evaluation snapshot, 13 December 2026
readonly diem=53e4278f7f0ece261c71cd5398395d98b5693613
readonly gorums=a4472733a8cb4f715008a46ee2a153bc451ca0e6
repo=$(cd "$(dirname "$0")" && pwd)
readonly archive="$repo/diem-hardware.tar.gz"
if [[ -e "$archive" || -L "$archive" ]]; then
    echo "Move the previous archive before running again: $archive" >&2
    exit 1
fi
command -v jq >/dev/null
mkdir -p "$repo/out"
run=$(mktemp -d "$repo/out/advisor.XXXXXXXX")
echo "Run directory: $run"
cd "$run"
# Build the measured revision without changing the caller's checkout.
git clone -q --no-checkout "$repo" diem
git -C diem checkout -q --detach "$diem"
git clone -q --no-checkout https://github.com/relab/gorums.git gorums
git -C gorums checkout -q --detach "$gorums"
export GORUMS="$PWD/gorums" HOSTS="bb1 bb2 bb3 bb4 bb5 bb6 bb7 bb8"
cd diem
export OUT="$PWD/out/diem-hardware"
mkdir -p "$OUT"

record_builds() {
    go version -m bin/diem-linux-amd64 > "$OUT/diem-build.txt"
    go version -m bin/sweep > "$OUT/sweep-build.txt"
    grep -Fxq $'\tbuild\tvcs.revision='"$diem" "$OUT/diem-build.txt"
    grep -Fxq $'\tbuild\tvcs.revision='"$gorums" "$OUT/sweep-build.txt"
    for file in "$OUT/diem-build.txt" "$OUT/sweep-build.txt"; do
        grep -q 'go1\.27\.3$' "$file"
        grep -q 'vcs\.modified=false$' "$file"
    done
    for mod in gorums gorums/benchkit; do
        grep -Fq "github.com/relab/$mod"$'\tv0.14.1-0.20261117141100-a4472733a8cb' "$OUT/diem-build.txt"
    done
    if command -v sha256sum >/dev/null; then
        sha256sum bin/diem-linux-amd64 bin/sweep > "$OUT/binaries.sha256"
    elif command -v shasum >/dev/null; then
        shasum -a 256 bin/diem-linux-amd64 bin/sweep > "$OUT/binaries.sha256"
    fi
}
scripts/uis.sh check 2>&1 | tee "$OUT/check.txt"
record_builds
for h in bb1 bb2 bb3 bb4 bb5 bb6 bb7 bb8; do
    echo "$h"
    ssh "$h" 'uname -sr; lscpu; free -g'
done > "$OUT/hw.txt"
# Repeat the Pitter pacing comparison with the same TLS and acknowledgement
# settings. Keep the 1 KiB reference workload in a separate results directory.
scripts/uis.sh net pace-n4 4 4 -benchmarks diem -workers 128 -payload 0 -rate 5000,0 \
    -reps 10 -duration 62s -trim 2s -interval 100ms 2>&1 | tee "$OUT/pace-n4.console"
jq -es 'length == 20 and
    all(.[]; .status == "succeeded" and .collected_files == 8 and
        .benchmark == "diem" and .payload == 0 and .workers == 128 and .duration == "1m2s") and
    ([.[] | [.rate,.rep]] | sort) ==
        [ (0,5000) as $rate | range(1;11) | [$rate,.] ]' \
    "$OUT"/pace-n4/*.manifest.json >/dev/null
scripts/uis.sh net hw-n4 4 4 -benchmarks diem -workers 16,128 -payload 1024 \
    -reps 10 -duration 22s -trim 2s -interval 100ms 2>&1 | tee "$OUT/hw-n4.console"
# Require ten complete results at each of the two client counts.
jq -es 'length == 20 and
    all(.[]; .status == "succeeded" and .collected_files == 8 and
        .benchmark == "diem" and .payload == 1024 and .rate == 0 and .duration == "22s") and
    ([.[] | [.workers,.rep]] | sort) ==
        [ (16,128) as $w | range(1;11) | [$w,.] ]' \
    "$OUT"/hw-n4/*.manifest.json >/dev/null
record_builds
tar -czf "$archive" -C out diem-hardware
echo "Send back $archive"
