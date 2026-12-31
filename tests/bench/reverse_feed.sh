#!/usr/bin/env bash
# Reverse bench leg (issue #101 "Benchmark Based on Real Data"): BIRD
# as the source, lr-daemon as the target. Every other leg of the
# real-data bench feeds its targets from an lr source - a source-side
# defect (an attribute-bag shortchange, a silent withhold) hits every
# target symmetrically, so the comparison legs agree and the defect
# is invisible. This leg originates the table on the reference side:
# the dump's prefixes become BIRD static routes, BIRD exports its own
# table over eBGP, and the lr target's received set is compared
# against what the source holds. A source-side shortchange in lr
# cannot touch this direction; a receive-side gap shows up as a
# prefix the target never received.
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

BIRD=${BIRD:-bird}
BIRDC=${BIRDC:-birdc}
if command -v "$BIRD" >/dev/null 2>&1; then
    command -v "$BIRDC" >/dev/null 2>&1 || { echo "FAIL: birdc is missing"; exit 1; }
else
    echo "SKIP: bird/birdc not found"
    exit 0
fi
export BIRDC LC_ALL=C

OUT_ROOT=${LR_REVERSE_OUT:-/tmp/lr_reverse_feed}
mkdir -p -- "$OUT_ROOT"
OUT_ROOT=$(cd -- "$OUT_ROOT" && pwd -P)
OUT=$(mktemp -d "$OUT_ROOT/run.XXXXXX")
echo "Report directory: $OUT"

# The whole dual-stack table by default, like the nightly comparison
# leg; a smaller cap keeps a local run inside a dev box's budget.
CAP=${LR_BENCH_CAP:-0}
# How long the target may take to receive the source's whole table.
DEADLINE=${LR_REVERSE_DEADLINE:-3600}
# How long the BIRD source may take to parse the generated config.
BIRD_READY=${LR_REVERSE_BIRD_READY:-1800}
BIRD_PORT=${LR_REVERSE_PORT:-18200}
TARGET_PORT=$((BIRD_PORT + 1))
SOURCE_AS=64520
TARGET_AS=64512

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

bird_pid=
target_pid=
stop_process() {
    local pid=$1
    kill "$pid" 2>/dev/null || true
    wait "$pid" 2>/dev/null || true
}
cleanup() {
    if [ -n "$target_pid" ]; then stop_process "$target_pid"; fi
    if [ -n "$bird_pid" ]; then stop_process "$bird_pid"; fi
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

echo "== materializing the dump as BIRD static routes (prefix cap $CAP) =="
if ! "$BIN" mrt to-bird "$MRT" --cap "$CAP" >"$OUT/bird-static.conf" 2>"$OUT/to-bird.err"; then
    echo "FAIL: the to-bird converter refused the dump"
    cat "$OUT/to-bird.err"
    exit 1
fi
cat "$OUT/to-bird.err"
# The converter's own count line names what the source will hold; the
# target must receive exactly that many routes. The count match uses
# POSIX `grep -oE`, not ripgrep - CI images do not guarantee `rg` on
# PATH (the same posture the interop labs take).
expected=$(grep -oE 'wrote [0-9]+ ipv4 and [0-9]+ ipv6' "$OUT/to-bird.err" |
    awk '{ s += $2 + $5 } END { print s + 0 }')
if [ "$expected" -le 0 ]; then
    echo "FAIL: the converter wrote no routes"
    exit 1
fi
echo "  source will originate $expected route(s)"

# BIRD holds no kernel-learned routes (device only, no direct), so
# its table is exactly the converted static set and every route the
# target holds beyond it is the target's own connected set.
cat >"$OUT/bird.conf" <<EOF
log "$OUT/bird.log" all;
router id 10.0.0.9;

protocol device {}

$(cat "$OUT/bird-static.conf")

protocol bgp feed {
    local port $BIRD_PORT as $SOURCE_AS;
    neighbor 127.0.0.1 port $TARGET_PORT as $TARGET_AS;
    multihop 2;
    ipv4 { import none; export all; next hop address 192.0.2.9; };
    ipv6 { import none; export all; next hop address 2001:db8::9; };
}
EOF

echo "== starting the BIRD source =="
"$BIRD" -f -c "$OUT/bird.conf" -s "$OUT/bird.ctl" -P "$OUT/bird.pid" \
    >"$OUT/bird.out" 2>&1 &
bird_pid=$!
bird_ready_by=$((SECONDS + BIRD_READY))
while ! "$BIRDC" -s "$OUT/bird.ctl" show status >/dev/null 2>&1; do
    if ! kill -0 "$bird_pid" 2>/dev/null || [ "$SECONDS" -ge "$bird_ready_by" ]; then
        echo "FAIL: the BIRD source did not come up"
        tail -n 20 "$OUT/bird.out"
        exit 1
    fi
    sleep 2
done
# The static table the source now holds - the ground truth the
# target's received set is compared against.
source_count=$("$BIRDC" -s "$OUT/bird.ctl" 'show route count' |
    awk '/in table master4/ { v4 = $1 } /in table master6/ { v6 = $1 }
         END { print (v4 + v6) + 0 }')
echo "  BIRD source holds $source_count route(s)"

TARGET_API="$OUT/target.api"
echo "== starting the lr target =="
# --mp-family ipv6-unicast puts both stacks in the session's OPEN
# (IPv4 rides the RFC 4271 default), so the target receives the
# dual-stack table the source exports. The safety block runs the
# target at the reference admission posture - BIRD applies no
# AS-path length ceiling and no martian-prefix import rejection by
# default, and a target that silently drops the few prefixes a
# public dump carries those shapes in never settles on the source's
# count.
cat >"$OUT/target-safety.lr" <<'EOF'
safety {
    reject_oversized_as_path false;
    reject_martian_prefix false;
}
EOF
"$DAEMON" --local-as "$TARGET_AS" --peer-as "$SOURCE_AS" --router-id 10.0.0.8 \
    --ebgp-policy accept-all \
    --listen "127.0.0.1:$TARGET_PORT" --peer "127.0.0.1:$BIRD_PORT" \
    --local-address 127.0.0.1 --mp-family ipv6-unicast \
    --config "$OUT/target-safety.lr" --config-dialect lr \
    --api-socket "$TARGET_API" >"$OUT/target.log" 2>&1 &
target_pid=$!
target_ready_by=$((SECONDS + 60))
while ! "$LRCTL" --socket "$TARGET_API" status >/dev/null 2>&1; do
    if ! kill -0 "$target_pid" 2>/dev/null || [ "$SECONDS" -ge "$target_ready_by" ]; then
        echo "FAIL: the lr target did not come up"
        tail -n 30 "$OUT/target.log"
        exit 1
    fi
    sleep 1
done

adj_rib_in() {
    "$LRCTL" --socket "$TARGET_API" --json sessions |
        python3 -c '
import json, sys
sessions = json.load(sys.stdin)
bgp = [s for s in sessions if s["kind"] == "bgp" and s["established"]]
print(bgp[0]["adj_rib_in"] if len(bgp) == 1 else -1)
'
}

echo "== waiting for the target to receive the table (deadline ${DEADLINE}s) =="
received=-1
deadline=$((SECONDS + DEADLINE))
last_report=0
while :; do
    received=$(adj_rib_in)
    if [ "$received" -eq "$expected" ]; then
        break
    fi
    if ! kill -0 "$target_pid" 2>/dev/null || [ "$SECONDS" -ge "$deadline" ]; then
        echo "FAIL: the target received $received of $expected route(s) before the deadline"
        tail -n 30 "$OUT/target.log" "$OUT/bird.log"
        exit 1
    fi
    if [ $((SECONDS - last_report)) -ge 60 ]; then
        echo "  $received / $expected route(s)"
        last_report=$SECONDS
    fi
    sleep 2
done
echo "  target received all $received route(s)"

echo "== comparing the prefix sets =="
BIRD_MRT="$OUT/bird_source.mrt"
"$BIRDC" -s "$OUT/bird.ctl" 'mrt dump table master4 to "'"$OUT/bird4.mrt"'"' >/dev/null
# An empty family is skipped: a capped dump may carry one stack only,
# and BIRD refuses to dump a table with no routes.
if "$BIRDC" -s "$OUT/bird.ctl" 'mrt dump table master6 to "'"$OUT/bird6.mrt"'"' >/dev/null 2>&1 &&
        [ -s "$OUT/bird6.mrt" ]; then
    cat "$OUT/bird4.mrt" "$OUT/bird6.mrt" >"$BIRD_MRT"
else
    cp "$OUT/bird4.mrt" "$BIRD_MRT"
fi
if [ ! -s "$BIRD_MRT" ]; then
    echo "FAIL: BIRD MRT dump is missing"
    exit 1
fi
TARGET_MRT="$OUT/lr_target.mrt"
if ! "$LRCTL" --socket "$TARGET_API" routes dump "$TARGET_MRT" >"$OUT/dump.log" 2>&1 ||
        [ ! -s "$TARGET_MRT" ]; then
    echo "FAIL: lr target MRT dump is missing"
    cat "$OUT/dump.log"
    exit 1
fi
# The honest claim of the reverse leg: every prefix the source holds,
# the target received. The prefix-diff output names anything else:
# `only in <source>` is a route the source advertised (or held) that
# the target never saw - the receive-side gap this leg exists to
# catch - while `only in <target>` entries are the target's own
# connected prefixes (the source deliberately holds no kernel
# routes), bounded by the host's interface count.
# A differing pair exits 1 - the report is the output, the exit code
# is not the verdict here (the counts below are).
diff_out=$("$BIN" mrt diff --prefixes "$BIRD_MRT" "$TARGET_MRT" || true)
only_source=$(printf '%s\n' "$diff_out" | grep -c '^  only in '"$BIRD_MRT"':' || true)
only_target=$(printf '%s\n' "$diff_out" | grep -c '^  only in '"$TARGET_MRT"':' || true)
echo "$diff_out"
if [ "$only_source" -ne 0 ]; then
    echo "FAIL: the target is missing prefixes the source holds"
    exit 1
fi
if [ "$only_target" -gt 64 ]; then
    echo "FAIL: $only_target target-only prefixes exceed a host's connected set"
    exit 1
fi

bird_status=$(grep -E '^(VmRSS|VmHWM):' "/proc/$bird_pid/status" | tr '\n' ' ')
target_status=$(grep -E '^(VmRSS|VmHWM):' "/proc/$target_pid/status" | tr '\n' ' ')
cat >"$OUT/report.json" <<EOF
{
  "leg": "reverse",
  "source": "bird",
  "source_routes": $source_count,
  "expected_routes": $expected,
  "target_adj_rib_in": $received,
  "bird_pid": $bird_pid,
  "target_pid": $target_pid,
  "bird_vm": "$(printf '%s' "$bird_status" | sed 's/[[:space:]]\+/ /g')",
  "target_vm": "$(printf '%s' "$target_status" | sed 's/[[:space:]]\+/ /g')",
  "prefix_diff": "clean on the source side"
}
EOF
cat "$OUT/report.json"
echo "PASS: the lr target received the BIRD source's whole table ($received route(s))"
echo "Report directory: $OUT"
