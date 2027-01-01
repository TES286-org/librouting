#!/usr/bin/env bash
# OSPFv2 RFC 2328 section 10.5 Hello parameter agreement e2e: two lr-daemon
# speakers over OSPF multicast inside one rootless user/network
# namespace, exercising:
#
#   phase 1 - mismatched HelloInterval/RouterDeadInterval (r1 at 1 s /
#             4 s, r2 at 2 s / 8 s): each side drops the other's
#             Hellos at the receive boundary with an operator-visible
#             warning naming the mismatch, and no adjacency forms -
#             the asymmetric-liveness case section 10.5 exists to prevent
#             (without the check the two sides form a one-sided
#             adjacency where r1 declares r2 dead while r2 keeps it);
#   phase 2 - r2 restarts with matching timers: the same wire, the
#             same keys, only the timers change - the adjacency forms,
#             proving the drop was parameter-specific.
#
# The lab runs inside `unshare -Urn` (user + network namespace):
# rootless, exactly what CI does. Environments without unprivileged
# user namespaces (or without iproute2) SKIP gracefully.
set -euo pipefail
cd "$(dirname "$0")/../.."

source tests/interop/_lib.sh

# --- prerequisites ---
BIN=$(lr_resolve_daemon) || exit 0
command -v ip >/dev/null 2>&1 || { echo "SKIP: iproute2 not installed"; exit 0; }
command -v nsenter >/dev/null 2>&1 || { echo "SKIP: nsenter not installed"; exit 0; }
unshare -Urn true 2>/dev/null || { echo "SKIP: unprivileged user namespaces unavailable"; exit 0; }

REPO=$(pwd)
export REPO BIN

exec unshare -Urn bash -euo pipefail <<'INNER'
cd "$REPO"
source tests/interop/_lib.sh
OUT=/tmp/lr_ospf_hello_mismatch
rm -rf "$OUT"; mkdir -p "$OUT"

wait_log() { # <file> <pattern> [timeout-seconds]
    local file=$1 pat=$2 tmo=${3:-25} i
    for ((i = 0; i < tmo * 10; i++)); do
        grep -qF -- "$pat" "$file" 2>/dev/null && return 0
        sleep 0.1
    done
    echo "-- $file --"
    cat "$file"
    return 1
}

# Assert a pattern does NOT appear in a fresh log file within a window
# long enough that the adjacency machinery (hello 1 s, dead 4 s) would
# have produced it.
refuse_log() { # <file> <pattern> <seconds>
    local file=$1 pat=$2 secs=$3
    sleep "$secs"
    if grep -qF -- "$pat" "$file" 2>/dev/null; then
        echo "FAIL: '$pat' unexpectedly present in $file"
        cat "$file"
        return 1
    fi
    return 0
}

# --- build the lab ---
echo "== building the two-router lab =="
lr_create_lab 2
lr_set_addr "$R1" "$VETH_R1" 10.99.1.1/24
lr_set_addr "$R1" "$VETH_R1" 10.99.2.1/24
lr_set_addr "$R2" "$VETH_R2" 10.99.1.2/24
lr_set_addr "$R2" "$VETH_R2" 10.99.3.1/24

ospf_conf() { # <iface> <hello> <dead>
    cat <<EOF
ospf {
    interface $1 {
        hello_interval $2;
        dead_interval $3;
    }
}
EOF
}

echo "== phase 1: mismatched hello timers (r1 1s/4s vs r2 2s/8s) =="
ospf_conf "$VETH_R1" 1 4 >"$OUT/r1.lr"
ospf_conf "$VETH_R2" 2 8 >"$OUT/r2.lr"

DAEMON_A=$(lr_start_daemon "$R1" "$OUT/r1.log" \
    --protocol ospf --router-id 1.1.1.1 \
    --config "$OUT/r1.lr" \
    --api-socket "$OUT/r1.ctl")
DAEMON_B=$(lr_start_daemon "$R2" "$OUT/r2.log" \
    --protocol ospf --router-id 2.2.2.2 \
    --config "$OUT/r2.lr" \
    --api-socket "$OUT/r2.ctl")

# Each side names the other's mismatched Hello in its log (section 10.5's
# operator-visible drop - the alternative is a silently stuck Init).
echo "== waiting for the section 10.5 drop warnings =="
lr_wait_log "$OUT/r1.log" "ospf hello: dropping packet from 2.2.2.2 on" 30
lr_wait_log "$OUT/r1.log" "hello interval mismatch" 30
lr_wait_log "$OUT/r2.log" "ospf hello: dropping packet from 1.1.1.1 on" 30
lr_wait_log "$OUT/r2.log" "hello interval mismatch" 30
echo "   PASS: both sides name the mismatched Hello"

# Neither side may reach an adjacency: the drops happen before the
# neighbor table or the session FSM sees the packet. The window is
# several hello/dead cycles of both sides (r1 dead 4 s, r2 dead 8 s).
refuse_log "$OUT/r1.log" "Full (area" 10
refuse_log "$OUT/r2.log" "Full (area" 10
echo "   PASS: no adjacency through mismatched timers"

echo "== phase 2: r2 restarts with matching timers =="
kill "$DAEMON_B" 2>/dev/null || true
wait "$DAEMON_B" 2>/dev/null || true
LR_DAEMON_PIDS="${LR_DAEMON_PIDS/$DAEMON_B/}"
ospf_conf "$VETH_R2" 1 4 >"$OUT/r2.lr"
DAEMON_B=$(lr_start_daemon "$R2" "$OUT/r2b.log" \
    --protocol ospf --router-id 2.2.2.2 \
    --config "$OUT/r2.lr" \
    --api-socket "$OUT/r2b.ctl")

# The same wire with matched timers must converge - the phase-1 drops
# were parameter-specific, not a broken link.
lr_wait_log "$OUT/r2b.log" "ospf neighbor 1.1.1.1 Full (area" 30
lr_wait_log "$OUT/r1.log" "ospf neighbor 2.2.2.2 Full (area" 30
echo "   PASS: matched timers converge to Full"

echo
echo "OSPF hello-agreement interop: PASS"
INNER
