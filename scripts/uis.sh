#!/usr/bin/env bash
# uis.sh — run DiemBFT on the UiS VMs (pitter1-15) through Gorums' benchkit
# sweep, one process per VM. sweep hands each node -self/-remotes.
#
# The in-process commands (smoke, scale, load, rate, long) run a replica per VM
# with its clients inside it. With -insecure-seeded-keys and no -keys the
# replicas derive the same seeded key set, so nothing but the binary is shipped.
#
# The network-client commands (net-smoke, net-scale, tls, state, crash) are
# the report's: with -clients K the last K VMs run network clients against the
# replicas on the others. The clients time the commands; each replica reports
# the commands it commits, which sweep uses to check the replicas. A fresh key
# set is staged on every VM for each, and TLS and safety-counter persistence
# are -benchmarks variants, so sweep interleaves them. Each n is its own sweep,
# as the clients and their workers change with n. They run attached from here,
# which leaves all 15 VMs to them, and check afterwards that the replicas
# agree.
#
# Usage: scripts/uis.sh <command>
#   ssh-config  print the ~/.ssh/config block sweep needs (needs UIS_USER)
#   check       sweep's own diagnostics: ssh, jump host, clocks, ports
#   smoke       n=4, 10s — does it commit at all
#   scale       n=4,7,10,13 x payload 0/1024, 64 clients per replica
#   load        n=4, payload 128/1024/4096 x 1/16/256 clients per replica
#   rate        n=4, 1 KiB commands, 256 clients, at 500/2000/8000/unthrottled per second
#               scale, load and rate run 20s per point, 3 repetitions
#   long        n=4 for 10 minutes, detached on a driver VM
#   net-smoke   n=4 and 4 client VMs, 64 in flight, TLS, 10s
#   net-scale   n=4,7,10,13 x payload 0/1024, 64n in flight
#   tls         n=4, 512 in flight, payload 128/1024, TLS on and off
#   state       n=4, 512 in flight, payload 128/1024, counters persisted or not
#               net-scale, tls and state: 22s, 2s trimmed, 5 repetitions
#   crash       n=4,7, 16n in flight, replica 1 crashed 10s in, 30s, 3 repetitions
#               the network-client commands: 1 KiB commands unless swept,
#               batch 64, -ack clients, 4 client VMs at n=4 and 2 above
#   net LABEL N K ARGS...
#               one sweep of N replicas and K client VMs, staged and checked
#               like the commands above; ARGS go to sweep, e.g.
#               -collect-profiles for every node's CPU and heap profiles
#   collect     fetch the results of the last detached run
#   plot DIR    render the report for one collected run directory under $OUT
#   agree DIR R check that the R replicas of every run in DIR committed the
#               same chain, from the height=id pairs each prints
#   all         check, smoke, scale, load and rate, back to back and attached
#
# The relab/hotstuff comparison keeps its own runner (e5.sh on the
# docs/v1.2-experiments branch); it is not a diem binary sweep can drive.
#
# Environment:
#   HOSTS    the VMs, space-separated (default pitter1 ... pitter15); scale
#            needs 14 and long 5, because their driver sits out of the pool,
#            and net-scale needs 15
#   GORUMS   Gorums tree holding benchkit, at the version go.mod pins
#            (required by every command but ssh-config and agree)
#   OUT      where results land (default <repo>/out/uis)
#   UIS_USER your UiS username, for ssh-config only
set -euo pipefail

# sweep copies itself to the VMs, so every Go build here must be static.
export CGO_ENABLED=0

repo=$(git -C "$(dirname "$0")" rev-parse --show-toplevel)
gorums=${GORUMS:-}
read -ra hosts <<<"${HOSTS:-$(echo pitter{1..15})}"
hostlist=$(IFS=,; echo "${hosts[*]}")
out=${OUT:-$repo/out/uis}
bin=$repo/bin/diem-linux-amd64
sweepbin=$repo/bin/sweep

# sweep is built with the command behind Gorums' "make sweep", minus that
# target's protobuf regeneration, which needs protoc.
build() {
    : "${GORUMS:?point it at a Gorums checkout that holds benchkit/}"
    GOOS=linux GOARCH=amd64 go build -C "$repo" -o "$bin" ./cmd/diem &&
        go build -C "$gorums/benchkit/cmd/sweep" -o "$sweepbin" .
}

# sweep refuses to run outside the benchkit module root.
sweep() {
    (cd "$gorums/benchkit" && "$sweepbin" "$@")
}

run() {
    local label=$1
    shift
    sweep -hosts "$hostlist" -binary "$bin" -benchmarks diem -outdir "$out" -sweep "$label" \
        -extra-args -insecure-seeded-keys "$@"
}

# -workers is diem's clients per replica, each with one command in flight; a
# block carries at most diem's default -batch of 64. Payload 0 sends empty
# commands; only -workers 0 proposes empty blocks.
scale() { run scale -n 4,7,10,13 -payload 0,1024 -workers 64 -reps 3 -duration 20s "$@"; }
load() { run load -n 4 -payload 128,1024,4096 -workers 1,16,256 -reps 3 -duration 20s; }
rate() { run rate -n 4 -payload 1024 -workers 256 -rate 500,2000,8000,0 -reps 3 -duration 20s; }

# Where the network-client commands keep the key set and the safety counters
# on each VM. The VMs are shared, so the paths carry the name ssh logs in
# with, as sweep's own /tmp/sweep-$USER does.
user=$(ssh -G "${hosts[0]}" 2>/dev/null | awk '$1 == "user" {print $2}')
keys=/tmp/diem-keys-$user
state=/tmp/diem-state-$user

# staged CMD...: run CMD with a fresh key set for ${#hosts[@]} replicas on
# every VM. The VMs are staged one at a time, since a jump host refuses many
# new connections at once. The keys and the counters stay on the VMs, as
# sweep's own files do, until the next staging replaces them. CMD runs under
# set -e, so its first failing point ends the suite.
staged() {
    local h
    stage=$(mktemp -d)
    trap 'rm -rf "$stage"' EXIT
    go run -C "$repo" ./cmd/diem -gen-keys -keys "$stage/keys" -local "${#hosts[@]}"
    tar -cf "$stage/keys.tar" -C "$stage/keys" .
    for h in "${hosts[@]}"; do
        ssh "$h" "rm -rf $keys $state && mkdir -p $keys && tar -xf - -C $keys" <"$stage/keys.tar"
    done
    "$@"
}

# netrun LABEL N K ARGS...: N replicas and K network-client VMs, one sweep,
# then sweep's own verification and the agreement check. sweep exits 0 after
# failed or degraded runs; -verify fails on them. $extra goes to every node,
# and $down is how many replicas it crashes.
netrun() {
    local label=$1 n=$2 k=$3
    shift 3
    sweep -hosts "$hostlist" -binary "$bin" -outdir "$out" -sweep "$label" -n $((n + k)) \
        -extra-args "-clients $k -ack -keys $keys -state-fresh $state ${extra:-}" "$@" &&
        sweep -verify "$out/$label" -binary "$bin" -sweep "$label" -n $((n + k)) "$@" &&
        complete "$out/$label" "${down:-0}" &&
        agree "$out/$label" $((n - ${down:-0}))
}

# sweep -verify can accept a partial aggregate. Only a deliberately killed
# replica (replica 1 in crash) may leave a result file missing.
complete() {
    local manifest
    for manifest in "$1"/*.manifest.json; do
        jq -e --argjson down "$2" '
            .collected_files == (.nodes - $down) and
            (.missing_files // []) == .files[:$down]
        ' "$manifest" >/dev/null || {
            echo "$manifest: incomplete result set" >&2
            return 1
        }
    done
}

# kfor N: client VMs for n replicas, as in the v1.5 runs.
kfor() { if [ "$1" = 4 ]; then echo 4; else echo 2; fi; }

points=(-reps 5 -duration 22s -trim 2s -interval 100ms)
netsmoke() { netrun net-smoke 4 4 -benchmarks diem -workers 16 -payload 1024 -duration 10s; }
netscale() {
    local n k
    for n in 4 7 10 13; do
        k=$(kfor $n)
        netrun net-scale-n$n $n $k -benchmarks diem -workers $((64 * n / k)) -payload 0,1024 "${points[@]}"
    done
}
tls() { netrun tls 4 4 -benchmarks diem,diem-notls -workers 128 -payload 128,1024 "${points[@]}"; }
state() { netrun state 4 4 -benchmarks diem,diem-state -workers 128 -payload 128,1024 "${points[@]}"; }
crash() {
    local n k extra="-fault-kill-after=10s -fault-replica=1" down=1
    for n in 4 7; do
        k=$(kfor $n)
        netrun crash-n$n $n $k -benchmarks diem -workers $((16 * n / k)) -payload 1024 \
            -reps 3 -duration 30s -trim 2s -interval 100ms
    done
}

# agree DIR R: in every run log under DIR/logs, R replicas must print their
# chain, and replicas that printed the same height must print the same block
# id there. Replicas print every 64th height and their last 64, so when they
# all end within 64 heights of each other, any two share the shorter one's
# last height. A block id hashes its parent's, so that is agreement on every
# chain up to the shorter one's end.
agree() {
    local f bad=0
    : "${2:?pass the number of replicas that should print a chain}"
    for f in "${1:?pass a run directory}"/logs/*.log; do
        awk -v run="$(basename "$f" .log)" -v want="$2" '
            /replica [0-9]+ chain:/ {
                n++
                sub(/.*chain:/, "")
                split($NF, last, "=")
                if (n == 1 || last[1] + 0 < low) low = last[1] + 0
                if (n == 1 || last[1] + 0 > high) high = last[1] + 0
                for (i = 1; i <= NF; i++) {
                    split($i, p, "=")
                    if (!(p[1] in id)) id[p[1]] = p[2]
                    else if (id[p[1]] != p[2] && (!fork || p[1] + 0 < fork)) fork = p[1] + 0
                }
            }
            END {
                if (n != want) {
                    printf "%s: %d replicas printed a chain, want %d\n", run, n, want
                    exit 1
                }
                if (fork) {
                    printf "%s: replicas disagree from height %d\n", run, fork
                    exit 1
                }
                if (low < 1 || high - low >= 64) {
                    printf "%s: replicas end at heights %d to %d, which their chain lines cannot compare\n", run, low, high
                    exit 1
                }
                printf "%s: %d replicas agree up to height %d\n", run, n, low
            }' "$f" || bad=1
    done
    return $bad
}

case ${1:-} in
ssh-config)
    : "${UIS_USER:?set UIS_USER to your UiS username}"
    cat <<EOF
Host uis
  HostName ssh4.ux.uis.no
  User $UIS_USER

Host pitter*
  User $UIS_USER
  ProxyJump uis
EOF
    ;;
check) build && sweep -hosts "$hostlist" -check ;;
smoke) build && run smoke -n 4 -duration 10s ;;
scale) build && scale -detach ;;
load) build && load ;;
rate) build && rate ;;
long) build && run long -n 4 -duration 10m -detach ;;
net-smoke) build && staged netsmoke ;;
net-scale) build && staged netscale ;;
tls) build && staged tls ;;
state) build && staged state ;;
crash) build && staged crash ;;
net)
    [ $# -ge 4 ] || { echo "usage: $0 net LABEL N K SWEEP-ARGS..." >&2; exit 2; }
    for a in "${@:5}"; do
        case $a in -extra-args* | --extra-args*)
            echo "net sets -extra-args itself, and sweep would keep only the last" >&2
            exit 2
            ;;
        esac
    done
    build && staged netrun "${@:2}"
    ;;
collect) build && sweep -outdir "$out" -collect ;;
plot) build && sweep -plot "${2:?pass a run directory under $out}" ;;
agree) agree "${2:-}" "${3:-}" ;;
all)
    build
    sweep -hosts "$hostlist" -check
    run smoke -n 4 -duration 10s
    # attached, as a detached sweep would still run when load starts
    scale
    load
    rate
    ls "$out"
    ;;
*)
    sed -n '2,/^set -e/p' "$0" | sed '$d; s/^# \{0,1\}//'
    exit 2
    ;;
esac
