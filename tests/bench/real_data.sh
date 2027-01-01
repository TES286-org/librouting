#!/usr/bin/env bash
# Replay an MRT dump over BGP and compare target route counts and RSS.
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

OUT_ROOT=${LR_BENCH_OUT:-/tmp/lr_bench}
mkdir -p -- "$OUT_ROOT"
OUT_ROOT=$(cd -- "$OUT_ROOT" && pwd -P)
OUT=$(mktemp -d "$OUT_ROOT/run.XXXXXX")
echo "Report directory: $OUT"

CAP=${LR_BENCH_CAP:-1000}
DEADLINE=${LR_BENCH_DEADLINE:-120}
# How long the source's "runtime API on" may take: the MRT feed
# loads during startup before the API socket binds, and an uncapped
# full-table dump takes minutes to parse and install on a slow
# runner - a fixed 30 s window times out exactly there.
READY=${LR_BENCH_READY:-30}
SOURCE_PORT=${LR_BENCH_PORT:-18080}
BIRD_PORT=${LR_BENCH_BIRD_PORT:-18082}
SOURCE_AS=64520
TARGET_AS=64512
BIRD=${BIRD:-bird}
BIRDC=${BIRDC:-birdc}
FRR_BGPD=${FRR_BGPD:-bgpd}
if [ "$FRR_BGPD" = bgpd ] && ! command -v "$FRR_BGPD" >/dev/null && [ -x /usr/lib/frr/bgpd ]; then
    FRR_BGPD=/usr/lib/frr/bgpd
fi
export BIRDC LC_ALL=C

MRT=${LR_BENCH_MRT:-}
if [ -z "$MRT" ]; then
    echo "== fetching a public MRT RIB dump =="
    if ! GZ=$("$BIN" bench fetch --to "$OUT" 2>"$OUT/fetch.err") || [ ! -s "$GZ" ]; then
        echo "FAIL: could not fetch the public RIB dump" >&2
        cat "$OUT/fetch.err" >&2
        exit 1
    fi
    MRT="$OUT/bview.mrt"
    if ! gzip -dc -- "$GZ" >"$MRT" 2>"$OUT/gunzip.err"; then
        echo "FAIL: could not decompress $GZ"
        cat "$OUT/gunzip.err"
        exit 1
    fi
fi
if [ ! -s "$MRT" ]; then
    echo "FAIL: MRT dump $MRT is empty or missing"
    exit 1
fi
# The resolved dump path, for the step after this one in the nightly
# job: the criterion replay bench re-reads the same file so the
# library-level numbers measure the real table instead of the
# synthetic fallback.
printf '%s\n' "$MRT" >"$OUT_ROOT/real_dump_path"

# The route count every target must reach. The comparison leg's
# targets negotiate IPv4-unicast only, so the expected count is the
# dump's IPv4 prefixes under the cap - the same count the
# `--mrt-feed-cap` loader keeps (both cap per address family).
# The sampler settles only on this number: FRR's bgpd throttles
# input while its route-install work queue drains into zebra, and
# its accepted-route counter can sit at a partial value for minutes
# with the import still in flight - a time-window-only settle read
# that pause as done and handed the refresh measurement a
# half-imported target. The converter's count line names the
# families' sizes (POSIX grep: CI images do not guarantee `rg`).
expected_v4=0
if "$BIN" mrt to-bird "$MRT" --cap "$CAP" >/dev/null 2>"$OUT/count.err"; then
    expected_v4=$(grep -oE 'wrote [0-9]+ ipv4 and [0-9]+ ipv6' "$OUT/count.err" |
        awk '{ print $2 + 0 }')
fi
if [ "$expected_v4" -le 0 ]; then
    echo "FAIL: could not count the dump's IPv4 prefixes"
    cat "$OUT/count.err"
    exit 1
fi
echo "== the feed advertises $expected_v4 IPv4 route(s) =="

source_pid=
target_pid=
stop_process() {
    local pid=$1
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
}
cleanup() {
    if [ -n "$target_pid" ]; then stop_process "$target_pid"; fi
    if [ -n "$source_pid" ]; then stop_process "$source_pid"; fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

SOURCE_API="$OUT/source.api"
echo "== starting lr-daemon with $MRT (prefix cap $CAP) =="
"$DAEMON" --local-as "$SOURCE_AS" --peer-as "$TARGET_AS" --router-id 10.0.0.1 \
    --ebgp-policy accept-all --listen "127.0.0.1:$SOURCE_PORT" \
    --local-address 192.0.2.1 --mrt-feed "$MRT" --mrt-feed-cap "$CAP" \
    --api-socket "$SOURCE_API" >"$OUT/source.log" 2>&1 &
source_pid=$!

ready_by=$((SECONDS + READY))
while ! "$LRCTL" --socket "$SOURCE_API" status >/dev/null 2>&1; do
    if ! kill -0 "$source_pid" 2>/dev/null || [ "$SECONDS" -ge "$ready_by" ]; then
        echo "FAIL: source daemon did not start"
        tail -n 30 "$OUT/source.log"
        exit 1
    fi
    sleep 0.1
done

# The source has one passive peer slot. Wait for it to leave Established
# after reaping a target before starting the next connector.
finish_target() {
    local reply release_by
    stop_process "$target_pid"
    target_pid=
    release_by=$((SECONDS + 10))
    while [ "$SECONDS" -lt "$release_by" ]; do
        if reply=$("$LRCTL" --socket "$SOURCE_API" sessions 2>/dev/null) &&
                [[ "$reply" != *"established=true"* ]]; then
            return
        fi
        sleep 0.1
    done
    echo "FAIL: source did not release the peer slot"
    tail -n 30 "$OUT/source.log"
    exit 1
}

targets=()
sample_target() {
    local kind=$1 endpoint=$2 series="$OUT/${1}_target.jsonl"
    echo "== sampling $kind =="
    if ! python3 tests/bench/sample_metrics.py "$kind" "$target_pid" "$series" "$endpoint" \
            --deadline "$DEADLINE" --expected "$expected_v4" \
            >"$OUT/${kind}_sampler.log" 2>&1; then
        echo "FAIL: $kind did not produce a settled BGP route count and RSS"
        cat "$OUT/${kind}_sampler.log"
        tail -n 30 "$OUT/${kind}_target.log" "$OUT/source.log"
        exit 1
    fi
    targets+=("$kind:$series")
}

measure_reload() {
    local kind=$1 endpoint=$2
    echo "== measuring $kind inbound soft reload =="
    if ! python3 tests/bench/measure_reload.py "$kind" "$target_pid" "$endpoint" "$SOURCE_API" \
            --deadline "$DEADLINE" >"$OUT/${kind}_reload.json" 2>"$OUT/${kind}_reload.log"; then
        echo "FAIL: $kind did not settle after an inbound soft reload"
        cat "$OUT/${kind}_reload.log"
        tail -n 30 "$OUT/${kind}_target.log" "$OUT/source.log"
        exit 1
    fi
}

have_bird=0
if [ -z "${LR_BENCH_NO_BIRD:-}" ] && command -v "$BIRD" >/dev/null; then
    command -v "$BIRDC" >/dev/null || { echo "FAIL: birdc is missing"; exit 1; }
    have_bird=1
fi
have_frr=0
if [ -z "${LR_BENCH_NO_FRR:-}" ] && command -v "$FRR_BGPD" >/dev/null; then
    have_frr=1
fi

LR_API="$OUT/lr_target.api"
# The lr target runs at the reference admission posture. BIRD and
# FRR apply no AS-path length ceiling and no martian-prefix import
# rejection by default, so the lr target must not either - a
# collector dump carries the occasional 250-AS path-prepending
# experiment, and a target that silently drops those prefixes never
# settles on the feed's count while the reference targets do. The
# harness comparison is route-for-route; the gates stay on for any
# real deployment (the daemon's defaults are unchanged).
cat >"$OUT/lr_target.lr" <<'EOF'
safety {
    reject_oversized_as_path false;
    reject_martian_prefix false;
}
EOF
"$DAEMON" --local-as "$TARGET_AS" --peer-as "$SOURCE_AS" --router-id 10.0.0.2 \
    --ebgp-policy accept-all --peer "127.0.0.1:$SOURCE_PORT" --local-address 192.0.2.2 \
    --config "$OUT/lr_target.lr" --config-dialect lr \
    --api-socket "$LR_API" >"$OUT/lr_target.log" 2>&1 &
target_pid=$!
sample_target lr "$LR_API"
measure_reload lr "$LR_API"
LR_MRT="$OUT/lr_target.mrt"
if [ "$have_bird" -eq 1 ] || [ "$have_frr" -eq 1 ]; then
    if ! "$LRCTL" --socket "$LR_API" routes dump "$LR_MRT" >"$OUT/lr_target.dump.log" 2>&1 ||
            [ ! -s "$LR_MRT" ]; then
        echo "FAIL: lr target MRT dump is missing"
        cat "$OUT/lr_target.dump.log"
        exit 1
    fi
fi
finish_target

if [ "$have_bird" -eq 1 ]; then
    BIRD_CTL="$OUT/bird.ctl"
    cat >"$OUT/bird.conf" <<EOF
log stderr all;
router id 10.0.0.3;
protocol device {}
protocol bgp lrfeed {
    local as $TARGET_AS;
    neighbor 127.0.0.1 port $SOURCE_PORT as $SOURCE_AS;
    local port $BIRD_PORT;
    multihop 1;
    # A public table carries aggregated paths (AS_SET segments -
    # RFC 4271 section 5.1.2 aggregates still announce them). BIRD refuses
    # them by default ("Malformed AS_PATH attribute - AS_SET
    # segment"), while FRR and lr accept them; the comparison needs
    # every target holding the same table, so the BIRD target opts
    # in with the protocol's own knob.
    allow as sets on;
    ipv4 { import all; export none; };
}
EOF
    "$BIRD" -f -c "$OUT/bird.conf" -s "$BIRD_CTL" -P "$OUT/bird.pid" \
        >"$OUT/bird_target.log" 2>&1 &
    target_pid=$!
    sample_target bird "$BIRD_CTL"
    measure_reload bird "$BIRD_CTL"
    BIRD_MRT="$OUT/bird_target.mrt"
    if ! "$BIRDC" -s "$BIRD_CTL" mrt dump table \"master4\" to \"$BIRD_MRT\" \
            >"$OUT/bird_dump.log" 2>&1 || [ ! -s "$BIRD_MRT" ]; then
        echo "FAIL: BIRD MRT dump is missing"
        cat "$OUT/bird_dump.log"
        exit 1
    fi
    finish_target
else
    echo "== BIRD target skipped =="
fi

if [ "$have_frr" -eq 1 ]; then
    FRR_CTL="$OUT/frr"
    mkdir -- "$FRR_CTL"
    cat >"$FRR_CTL/bgpd.conf" <<EOF
hostname bgpd-bench
route-map export-none deny 10
router bgp $TARGET_AS
 bgp router-id 10.0.0.4
 no bgp ebgp-requires-policy
 no bgp reject-as-sets
 neighbor 127.0.0.1 remote-as $SOURCE_AS
 neighbor 127.0.0.1 port $SOURCE_PORT
 neighbor 127.0.0.1 ebgp-multihop 2
 neighbor 127.0.0.1 timers connect 1
 address-family ipv4 unicast
  neighbor 127.0.0.1 activate
  neighbor 127.0.0.1 route-map export-none out
 exit-address-family
EOF
    "$FRR_BGPD" -f "$FRR_CTL/bgpd.conf" -i "$FRR_CTL/bgpd.pid" \
        -S -Z -n -p 0 -P 0 -z "$FRR_CTL/zserv.api" --vty_socket "$FRR_CTL" --log stdout \
        >"$OUT/frr_target.log" 2>&1 &
    target_pid=$!
    sample_target frr "$FRR_CTL/bgpd.vty"
    measure_reload frr "$FRR_CTL/bgpd.vty"
    FRR_JSON="$OUT/frr_target.json"
    if ! python3 tests/bench/frr_vty.py "$FRR_CTL/bgpd.vty" "$FRR_JSON" --deadline "$DEADLINE"; then
        echo "FAIL: FRR selected-path snapshot failed"
        tail -n 30 "$OUT/frr_target.log"
        exit 1
    fi
    finish_target
else
    echo "== FRR target skipped =="
fi
stop_process "$source_pid"
source_pid=

echo "== comparison report =="
python3 tests/bench/compare_report.py --reload-dir "$OUT" "${targets[@]}" | tee "$OUT/comparison.txt"

echo "== regression gate =="
# The runner-relative ceilings compare lr against BIRD on the same
# run, and the soft-reload peak against lr's own settled RSS, so a
# memory/convergence regression is machine-visible without depending
# on the runner generation. A breach fails the leg here, with the
# ratios and the series in the artifact for triage.
if [ "$have_bird" -eq 1 ]; then
    if ! python3 tests/bench/regression_gate.py --reload-dir "$OUT" \
            lr:"$OUT/lr_target.jsonl" bird:"$OUT/bird_target.jsonl" \
            | tee "$OUT/regression_gate.txt"; then
        echo "FAIL: the nightly bench regressed beyond its ceilings"
        exit 1
    fi
else
    echo "gate skipped: no BIRD reference on this run"
fi

references=("$LR_MRT")
comparison_failed=0
if [ "$have_bird" -eq 1 ]; then
    references+=("$BIRD_MRT")
    if ! "$BIN" mrt diff "$LR_MRT" "$BIRD_MRT" >"$OUT/mrt_diff.log" 2>&1; then
        echo "FAIL: lr and BIRD route dumps did not match (see $OUT/mrt_diff.log)"
        head -n 20 "$OUT/mrt_diff.log"
        comparison_failed=1
    else
        echo "PASS: lr and BIRD route dumps match"
    fi
fi
if [ "$have_frr" -eq 1 ]; then
    if ! "$BIN" mrt diff-frr "$FRR_JSON" "${references[@]}" >"$OUT/frr_mrt_diff.log" 2>&1; then
        echo "FAIL: FRR selected paths did not match the MRT dumps (see $OUT/frr_mrt_diff.log)"
        head -n 20 "$OUT/frr_mrt_diff.log"
        comparison_failed=1
    else
        echo "PASS: FRR selected paths match the MRT dumps"
    fi
fi
if [ "$comparison_failed" -ne 0 ]; then
    exit 1
fi

echo "== Loc-RIB storage benchmark =="
if ! "$BIN" bench replay --mrt "$MRT" --cap "$CAP" --no-soft-reload --json \
        >"$OUT/storage.json" 2>"$OUT/storage.err"; then
    echo "FAIL: Loc-RIB storage benchmark failed"
    cat "$OUT/storage.err"
    exit 1
fi
cat "$OUT/storage.json"
echo "Report directory: $OUT"
