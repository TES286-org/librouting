#!/usr/bin/env bash
# OSPFv2 crypto-authenticated transport e2e: two lr-daemon speakers
# over OSPF multicast inside one rootless user/network namespace, both
# configured with `[ospf.auth] type = "crypto"` (HMAC-SHA-256,
# RFC 2328 section D.3 / RFC 5709), exercising:
#
#   phase 1 - same key on both sides: authenticated Hello/DBD/LSR
#             exchange to Full adjacency, stub-net routes propagated
#             through the authenticated session in both directions,
#             sustained across further exchanges;
#   phase 2 - r2 restarts with a different secret: every packet fails
#             the RFC 5709 section 3.3 MAC check, the re-formed adjacency
#             never reaches Full and the dead timer tears r1's stale
#             session down (fail closed), with the kernel route
#             withdrawn.
#
# The lab pins the receive boundary end to end: the RFC 5709 trailer is
# verified and stripped before the session codec decodes, so the
# adjacency survives a sustained exchange (the streaming decoder never
# sees a trailer as the next frame's header).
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
OUT=/tmp/lr_ospf_auth_interop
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

auth_conf() { # <iface> <secret>
    cat <<EOF
ospf {
    interface $1 {
        hello_interval 1;
        dead_interval 4;
    }
}
ospf_auth {
    type "crypto";
    key "$2";
    key_id 1;
    algorithm "hmac-sha256";
}
EOF
}

echo "== phase 1: same key on both sides =="
auth_conf "$VETH_R1" "link-secret" >"$OUT/r1.lr"
auth_conf "$VETH_R2" "link-secret" >"$OUT/r2.lr"

DAEMON_A=$(lr_start_daemon "$R1" "$OUT/r1.log" \
    --protocol ospf --router-id 1.1.1.1 \
    --config "$OUT/r1.lr" \
    --install-kernel-routes \
    --api-socket "$OUT/r1.ctl")
DAEMON_B=$(lr_start_daemon "$R2" "$OUT/r2.log" \
    --protocol ospf --router-id 2.2.2.2 \
    --config "$OUT/r2.lr" \
    --install-kernel-routes \
    --api-socket "$OUT/r2.ctl")

echo "== waiting for authenticated Full adjacency =="
lr_wait_log "$OUT/r1.log" "ospf neighbor 2.2.2.2 Full (area" 30
lr_wait_log "$OUT/r2.log" "ospf neighbor 1.1.1.1 Full (area" 30
echo "   PASS: adjacency through the authenticated exchange"

echo "== waiting for route propagation through the authenticated session =="
lr_wait_log "$OUT/r1.log" "route installed 10.99.3.0/24" 30
lr_wait_log "$OUT/r2.log" "route installed 10.99.2.0/24" 30
echo "   PASS: stub nets propagated both ways"

# Sustain the adjacency across several hello/dead cycles: every packet
# arrives with a fresh trailer, and the session must keep decoding
# them (a desynchronized stream would stall the exchange).
sleep 6
lr_wait_log "$OUT/r1.log" "ospf neighbor 2.2.2.2 Full (area" 5
lr_wait_log "$OUT/r2.log" "ospf neighbor 1.1.1.1 Full (area" 5
echo "   PASS: adjacency sustained across further authenticated exchanges"

echo "== phase 2: r2 restarts with a different secret (fail closed) =="
kill "$DAEMON_B" 2>/dev/null || true
wait "$DAEMON_B" 2>/dev/null || true
LR_DAEMON_PIDS="${LR_DAEMON_PIDS/$DAEMON_B/}"
auth_conf "$VETH_R2" "WRONG-secret" >"$OUT/r2.lr"
DAEMON_B=$(lr_start_daemon "$R2" "$OUT/r2b.log" \
    --protocol ospf --router-id 2.2.2.2 \
    --config "$OUT/r2.lr" \
    --install-kernel-routes \
    --api-socket "$OUT/r2b.ctl")

# r1 keeps the old key: r2's restarted packets fail the MAC check.
lr_wait_log "$OUT/r1.log" "ospf auth: dropping packet" 30
echo "   PASS: r1 drops the re-keyed peer's packets at the auth gate"

# r2's fresh log must show no adjacency and its own auth drops (r1's
# packets fail r2's new key).
refuse_log "$OUT/r2b.log" "Full (area" 8
lr_wait_log "$OUT/r2b.log" "ospf auth: dropping packet" 30
echo "   PASS: r2 drops r1's packets too - no adjacency forms"

# The dead timer (4 s at hello 1 s) tears r1's stale adjacency down and
# the kernel route goes with it.
lr_wait_log "$OUT/r1.log" "ospf neighbor 2.2.2.2 dead (area" 30
echo "   PASS: dead timer fired on the silent adjacency"
lr_wait_kernel_route "$R1" "10.99.3.0/24" absent 10 || {
    echo "FAIL: OSPF kernel route survived the auth teardown"
    lr_ns_exec "$R1" ip route show
    exit 1
}
echo "   PASS: kernel route withdrawn"

echo
echo "OSPF auth interop: PASS"
INNER
