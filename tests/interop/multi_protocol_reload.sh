#!/usr/bin/env bash
# Multi-protocol SIGHUP reload coverage: the daemon-level surfaces the
# embedded BGP engine owns - the `[damping]` tuning, the inline `roa`
# tables - apply on a multi-protocol daemon's reload.
#
# The supervisor's daemon-wide reload passes the handles it owns to the
# shared `reload_config` and leaves the BGP-engine-owned ones to the
# engine's registered reload closure (the same re-syncs the standalone
# BGP daemon gets from `reload_config`'s arguments). This lab pins the
# operator-visible outcome end to end:
#
#   netns: one lr-daemon --protocol bgp,ospf (router-id 1.1.1.1,
#         AS64512; BGP listener on lo; OSPF on lo, area 0)
#
#   1. The daemon starts with `[damping]` enabled and one `roa`
#      block; both engines report up ("2 engine(s) running").
#   2. A SIGHUP over an edited config (a re-tuned suppress threshold,
#      a second `roa` block, a moved `metrics_addr`) reports the
#      applied changes: "reload: damping re-tuned ..." and
#      "reload: roa table: ...", and the moved endpoint as a
#      restart-required line (the listener a reload does not re-spawn).
#   3. A steady-state SIGHUP over the unedited file stays quiet for
#      the applied surfaces (the ROA report is a before/after diff,
#      not an unconditional line); the restart-required surface keeps
#      the startup file as its base, so a SIGHUP that still carries
#      the edit reports the line again (one per SIGHUP).
#   4. SIGTERM: the supervisor exits cleanly.
#
# Raw OSPF sockets + BGP :179 need the user namespace's capabilities:
# the lab runs inside `unshare -Urn` (rootless), exactly what CI does.
# Environments without unprivileged user namespaces or iproute2 SKIP
# gracefully.
set -euo pipefail
cd "$(dirname "$0")/../.."

BIN=$(./tests/interop/_lr_daemon.sh) || {
    echo "SKIP: lr-daemon not built (cargo build -p lr-cli)"
    exit 0
}
command -v ip >/dev/null 2>&1 || {
    echo "SKIP: iproute2 (ip) not installed"
    exit 0
}
unshare -Urn true 2>/dev/null || {
    echo "SKIP: unprivileged user namespaces unavailable - no CAP_NET_RAW for OSPF"
    exit 0
}

REPO=$(pwd)
export REPO BIN

exec unshare -Urn bash -euo pipefail <<'INNER'
cd "$REPO"
OUT=/tmp/lr_multi_reload
rm -rf "$OUT"; mkdir -p "$OUT"

echo "== building the single-node lab (bgp + ospf on lo) =="
ip link set lo up

# The startup config: damping enabled with the default tuning, one
# inline ROA block and a metrics endpoint. The BGP listener binds the
# loopback (no peer ever connects; the engine still owns the
# daemon-level reload surfaces).
cat >"$OUT/daemon.lr" <<EOF
bgp {
    local_as 64512;
    peer_as 64513;
    router_id "1.1.1.1";
    listen_addr "127.0.0.1:179";
}
ospf {
    interface "lo" {
        area 0;
    }
}
roa {
    prefix "203.0.113.0/24";
    asn 64512;
}
damping {
    enabled true;
    suppress_threshold 2000;
}
metrics_addr "127.0.0.1:9119";
EOF

wait_log() { # <file> <pattern> [timeout-seconds]
    local file=$1 pat=$2 tmo=${3:-30} i
    for ((i = 0; i < tmo * 10; i++)); do
        grep -qF -- "$pat" "$file" 2>/dev/null && return 0
        sleep 0.1
    done
    echo "-- $file --"
    cat "$file"
    return 1
}

echo "== starting lr-daemon --protocol bgp,ospf from the config file =="
"$BIN" --protocol bgp,ospf --config "$OUT/daemon.lr" >"$OUT/daemon.log" 2>&1 &
LR_PID=$!
cleanup() {
    [ -n "${LR_PID:-}" ] && kill "$LR_PID" 2>/dev/null || true
}
trap cleanup EXIT

wait_log "$OUT/daemon.log" "2 engine(s) running" || {
    echo "FAIL: the supervisor never reported both engines"
    exit 1
}
echo "   both engines running (bgp + ospf)"

echo "== SIGHUP with an edited config: damping re-tune, a second roa block, a moved metrics endpoint =="
# The re-tune changes the suppress threshold (2000 -> 4000), adds a
# second ROA block and moves the metrics endpoint; the two owned
# surfaces must reach the reload report as applied changes, the
# moved endpoint as a restart-required line (the listener the reload
# does not re-spawn).
cat >"$OUT/daemon.lr" <<EOF
bgp {
    local_as 64512;
    peer_as 64513;
    router_id "1.1.1.1";
    listen_addr "127.0.0.1:179";
}
ospf {
    interface "lo" {
        area 0;
    }
}
roa {
    prefix "203.0.113.0/24";
    asn 64512;
}
roa {
    prefix "198.51.100.0/24";
    asn 64512;
    max_length 24;
}
damping {
    enabled true;
    suppress_threshold 4000;
}
metrics_addr "127.0.0.1:9120";
EOF
kill -HUP "$LR_PID"
wait_log "$OUT/daemon.log" "reload: damping re-tuned" || {
    echo "FAIL: the edited [damping] block never reached the report"
    grep -F "reload:" "$OUT/daemon.log" || true
    exit 1
}
echo "   damping re-tune applied and reported"
wait_log "$OUT/daemon.log" "reload: roa table: 2 inline entries" || {
    echo "FAIL: the edited [[roa]] blocks never reached the report"
    grep -F "reload:" "$OUT/daemon.log" || true
    exit 1
}
echo "   the second roa block applied and reported"
wait_log "$OUT/daemon.log" "daemon: metrics_addr changes require a restart" || {
    echo "FAIL: the moved metrics endpoint never reached the report"
    grep -F "restart" "$OUT/daemon.log" || true
    exit 1
}
echo "   the moved metrics_addr reported as restart-required"

echo "== steady-state SIGHUP stays quiet for every surface =="
BEFORE=$(grep -c "reload: roa table" "$OUT/daemon.log" || true)
kill -HUP "$LR_PID"
sleep 2
AFTER=$(grep -c "reload: roa table" "$OUT/daemon.log" || true)
[ "$BEFORE" = "$AFTER" ] || {
    echo "FAIL: an unchanged roa table re-reported on a steady-state reload"
    grep -F "reload:" "$OUT/daemon.log" || true
    exit 1
}
if grep -q "reload: damping re-tuned.*reload: damping re-tuned" "$OUT/daemon.log"; then
    : # not expected - per-line grep below covers it
fi
RETUNES=$(grep -c "reload: damping re-tuned" "$OUT/daemon.log" || true)
[ "$RETUNES" = "1" ] || {
    echo "FAIL: an unchanged [damping] block re-reported on a steady-state reload"
    grep -F "reload:" "$OUT/daemon.log" || true
    exit 1
}
echo "   steady-state reload stays quiet"
# The restart-required surface keeps the startup file as its base (the
# daemon never applies the moved endpoint), so a SIGHUP that still
# carries the edit reports the line again - the operator who keeps
# HUPing is reminded the endpoint is still unapplied. One line per
# SIGHUP, none extra: exactly two after the two SIGHUPs that carried
# the edit.
SURFACE=$(grep -c "metrics_addr changes require a restart" "$OUT/daemon.log" || true)
[ "$SURFACE" = "2" ] || {
    echo "FAIL: the restart-required surface reported $SURFACE times (expected 2: one per SIGHUP carrying the edit)"
    grep -F "daemon:" "$OUT/daemon.log" || true
    exit 1
}
echo "   the restart-required line re-reports while the edit is unapplied"

echo "== graceful shutdown =="
kill -TERM "$LR_PID"
wait "$LR_PID"
echo "   supervisor exited cleanly"

echo
echo "multi-protocol reload interop: PASS"
echo "  - a multi-protocol daemon's SIGHUP applies the [damping] re-tune"
echo "  - an edited inline [[roa]] layer reaches the live store"
echo "  - a moved metrics_addr is reported as requiring a restart"
echo "  - a steady-state reload over an unedited file stays quiet"
INNER
