#!/usr/bin/env bash
# Multi-collector full-table feed (issue #101 "Benchmark Based on Real
# Data"): one source daemon per RIPE RIS collector dump, each speaking
# from its own ASN, all advertising into a single target daemon. The
# target then holds the multi-peer table a real transit router sees -
# the same prefixes from several vantage points, with per-AS paths -
# at dual-stack full-table scale. This is the shape the single-feed
# comparison leg (real_data.sh) cannot cover: there every target sees
# exactly one peer's view.
set -euo pipefail
cd "$(dirname "$0")/../.."

BIN_DIR=${LR_BENCH_BIN_DIR:-target/release}
if [ -z "${LR_BENCH_BIN_DIR:-}" ] && [ ! -x "$BIN_DIR/lr" ]; then
    BIN_DIR=target/debug
fi
for binary in lr lr-daemon lrctl; do
    if [ ! -x "$BIN_DIR/$binary" ]; then
        echo "FAIL: $BIN_DIR/$binary is missing; build the lr-cli binaries"
        exit 1
    fi
done
BIN_DIR=$(cd -- "$BIN_DIR" && pwd)
BIN="$BIN_DIR/lr"
DAEMON="$BIN_DIR/lr-daemon"
LRCTL="$BIN_DIR/lrctl"
export PATH="$BIN_DIR:$PATH"

OUT_ROOT=${LR_MULTI_FEED_OUT:-/tmp/lr_multi_feed}
mkdir -p -- "$OUT_ROOT"
OUT_ROOT=$(cd -- "$OUT_ROOT" && pwd -P)
OUT=$(mktemp -d "$OUT_ROOT/run.XXXXXX")
echo "Report directory: $OUT"

# Three collectors on three continents - Stockholm, New York and
# Singapore - each sees the DFZ through a different peer set, so the
# target's Adj-RIB-In carries distinct paths per feed. The sizes stay
# inside a nightly job's download and disk budget.
URLS=${LR_MULTI_FEED_URLS:-"https://data.ris.ripe.net/rrc07/latest-bview.gz \
https://data.ris.ripe.net/rrc11/latest-bview.gz \
https://data.ris.ripe.net/rrc23/latest-bview.gz"}
# Local dumps override the fetch (space-separated .mrt paths); the
# smoke run and local verification feed fixtures through this knob.
MRTS=${LR_MULTI_FEED_MRTS:-}
# Each feed keeps this many prefixes per family - the whole IPv6
# table of a public dump is ~270k prefixes, so the cap bounds the
# IPv4 half while the IPv6 half rides whole; a few hundred thousand
# prefixes per feed keeps the three-feed run inside a nightly
# runner's memory and download budget.
CAP=${LR_MULTI_FEED_CAP:-400000}
DEADLINE=${LR_MULTI_FEED_DEADLINE:-1800}
READY=${LR_MULTI_FEED_READY:-600}
PORT_BASE=${LR_MULTI_FEED_PORT:-18190}
TARGET_AS=64512
SOURCE_AS_BASE=64520

# shellcheck disable=SC2206  # word splitting is the interface here
if [ -z "$MRTS" ]; then
    URLS=($URLS)
    MRTS=()
    for i in "${!URLS[@]}"; do
        url=${URLS[$i]}
        echo "== fetching dump $((i + 1))/${#URLS[@]}: $url =="
        if ! GZ=$(LR_BENCH_MRT_URL="$url" "$BIN" bench fetch --to "$OUT" 2>"$OUT/fetch_$i.err") ||
                [ ! -s "$GZ" ]; then
            echo "FAIL: could not fetch $url" >&2
            cat "$OUT/fetch_$i.err" >&2
            exit 1
        fi
        mrt="$OUT/collector_$i.mrt"
        if ! gzip -dc -- "$GZ" >"$mrt" 2>"$OUT/gunzip_$i.err"; then
            echo "FAIL: could not decompress $GZ"
            cat "$OUT/gunzip_$i.err"
            exit 1
        fi
        MRTS+=("$mrt")
    done
else
    # shellcheck disable=SC2206
    MRTS=($MRTS)
fi
for mrt in "${MRTS[@]}"; do
    if [ ! -s "$mrt" ]; then
        echo "FAIL: MRT dump $mrt is empty or missing"
        exit 1
    fi
done
FEEDS=${#MRTS[@]}

pids=()
cleanup() {
    for pid in "${pids[@]:-}"; do
        kill "$pid" 2>/dev/null || true
        wait "$pid" 2>/dev/null || true
    done
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

wait_ready() {
    local pid=$1 api=$2 log=$3
    local ready_by=$((SECONDS + READY))
    while ! "$LRCTL" --socket "$api" status >/dev/null 2>&1; do
        if ! kill -0 "$pid" 2>/dev/null || [ "$SECONDS" -ge "$ready_by" ]; then
            echo "FAIL: source daemon (pid $pid) did not come up"
            tail -n 30 "$log"
            exit 1
        fi
        sleep 1
    done
}

bgp_count() {
    # proto=bgp routes=N out of `show routes count` - the Loc-RIB's
    # BGP-originated prefix count.
    "$LRCTL" --socket "$1" show routes count |
        awk '/^  proto=bgp routes=/ { sub("routes=", "", $2); print $2 }'
}

echo "== starting $FEEDS source daemons (cap $CAP per family) =="
source_apis=()
for i in "${!MRTS[@]}"; do
    asn=$((SOURCE_AS_BASE + i))
    port=$((PORT_BASE + i))
    api="$OUT/source_$i.api"
    # --mp-family ipv6-unicast puts both stacks in the session's
    # OPEN (IPv4 rides the RFC 4271 default), so the dual-stack feed
    # is announced whole. The dump's own next-hops are preserved -
    # next-hop-self is off, the shape a collector's peers see.
    "$DAEMON" --local-as "$asn" --peer-as "$TARGET_AS" \
        --router-id "10.0.0.$((11 + i))" \
        --ebgp-policy accept-all \
        --listen "127.0.0.1:$port" --local-address "192.0.2.$((11 + i))" \
        --mp-family ipv6-unicast \
        --mrt-feed "${MRTS[$i]}" --mrt-feed-cap "$CAP" \
        --api-socket "$api" >"$OUT/source_$i.log" 2>&1 &
    pids+=($!)
    source_apis+=("$api")
done

for i in "${!MRTS[@]}"; do
    wait_ready "${pids[$i]}" "${source_apis[$i]}" "$OUT/source_$i.log"
done

echo "== source Loc-RIB counts =="
source_counts=()
for i in "${!MRTS[@]}"; do
    count=$(bgp_count "${source_apis[$i]}")
    if [ -z "$count" ] || [ "$count" -le 0 ]; then
        echo "FAIL: source $i has no BGP routes (got '${count:-none}')"
        tail -n 30 "$OUT/source_$i.log"
        exit 1
    fi
    source_counts+=("$count")
    echo "  source $i (AS $((SOURCE_AS_BASE + i))): $count prefix(es)"
done

echo "== starting the target daemon =="
TARGET_API="$OUT/target.api"
: >"$OUT/target.conf"
{
    # The target imports every feed but exports nothing: a transit
    # router does not re-advertise learned prefixes back toward the
    # sessions it learned them from, and with three sources an
    # accept-all export would build a reflection loop - source A's
    # prefixes re-exported to sources B and C, re-learned by them,
    # and re-advertised back - silently rewriting every source's own
    # Loc-RIB. RFC 8212's default-deny export gives the "exports
    # nothing" half; the per-peer import map restores accept-all
    # inbound.
    echo 'route-map "import-all" {'
    echo '    entry 10;'
    echo '    permit true;'
    echo '}'
    echo 'safety {'
    # The reference admission posture: BIRD and FRR apply no
    # AS-path length ceiling and no martian-prefix import
    # rejection by default, so a target that drops the few
    # prefixes a public dump carries those shapes in never
    # settles on the feeds' count.
    echo '    reject_oversized_as_path false;'
    echo '    reject_martian_prefix false;'
    echo '}'
    echo 'bgp {'
    echo "    local_as $TARGET_AS;"
    echo '    router_id "10.0.0.2";'
    echo '    local_address "192.0.2.2";'
    echo '    ebgp_policy "rfc8212";'
    echo '    mp_families ["ipv4-unicast", "ipv6-unicast"];'
    echo '}'
    for i in "${!MRTS[@]}"; do
        echo "peer \"collector-$i\" {"
        echo "    remote \"127.0.0.1:$((PORT_BASE + i))\";"
        echo "    peer_as $((SOURCE_AS_BASE + i));"
        echo '    import "import-all";'
        echo '}'
    done
    echo "api_socket \"$TARGET_API\";"
} >>"$OUT/target.conf"
"$DAEMON" --config "$OUT/target.conf" >"$OUT/target.log" 2>&1 &
pids+=($!)
target_pid=${pids[$((FEEDS - 1))]}

wait_ready "$target_pid" "$TARGET_API" "$OUT/target.log"

echo "== sampling the target until settled =="
source_pids="${pids[*]:0:FEEDS}"
source_ases=$(seq -s ' ' "$SOURCE_AS_BASE" "$((SOURCE_AS_BASE + FEEDS - 1))")
if ! python3 tests/bench/multi_feed_report.py \
        "$TARGET_API" "$OUT/report.json" \
        --deadline "$DEADLINE" \
        --source-apis ${source_apis[*]} \
        --source-ases $source_ases \
        --source-pids $source_pids \
        --target-pid "$target_pid" >"$OUT/sampler.log" 2>&1; then
    echo "FAIL: the target did not settle on the multi-feed table"
    cat "$OUT/sampler.log"
    tail -n 30 "$OUT/target.log"
    exit 1
fi
cat "$OUT/report.json"
echo "Report directory: $OUT"
