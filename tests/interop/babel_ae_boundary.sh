#!/usr/bin/env bash
# Babel end-to-end: an Update of an AE the receiver does not apply -
# AE 3 (link-local IPv6) or an unknown AE - cannot seed the v6
# prefix-compression state, so a compressed AE 2 Update that follows
# installs nothing (RFC 8966 section 4.5.2 / section 4.1.4).
#
# Root cause: the receiver parsed and silently dropped the skipped-AE
# Update, but not before its Prefix flag had saved the Update's octets
# into the v6 default-prefix slot. A packet pairing [skipped AE,
# Prefix flag, prefix X] with [AE 2, Omitted > 0] then expanded the
# second Update against X and installed a route for a prefix the peer
# never announced - X's leading octets glued onto the compressed
# Update's in-band octets. BIRD answers PARSE_IGNORE for both shapes
# and babeld's default-prefix switch has no AE 3 case, so neither
# reference lets one encoding's state leak into another's.
#
# Topology (one lr-daemon, one crafted neighbour on the loopback):
#   - the daemon listens on fd00:286:11e:6::1 (v6, the family the
#     compressed AE 2 Update names);
#   - the neighbour (fd00:286:11e:6::2) sends the poison frame:
#     [Hello, wildcard IHU, Router-Id, Update(AE 3 or unknown, Prefix
#     flag, fd10:127:286:6::/64 octets), Update(AE 2, /64, Omitted 2)].
#
# Success criteria:
#   1. No route installs for the poisoned expansion fd10:2:8601:1e00::/64
#      (the seed's leading octets + the compressed Update's octets),
#      nor for any other prefix, from the poison frame.
#   2. The control - a genuine AE 2 Update for fd00:286:11e:6::/64 in
#      full in-band form - installs, proving the daemon's v6 path
#      works and criterion 1 was the same-encoding gate, not a broken
#      setup.
#
# Loopback + user namespace - no reference daemon.
set -euo pipefail
cd "$(dirname "$0")/../.."

source tests/interop/_lib.sh

BIN=$(lr_resolve_daemon) || exit 0
OS=$(lr_os)

case "$OS" in
linux)
    command -v ip >/dev/null 2>&1 || { echo "SKIP: iproute2 not installed"; exit 0; }
    unshare -Urn true 2>/dev/null || { echo "SKIP: unprivileged user namespaces unavailable"; exit 0; }
    command -v python3 >/dev/null 2>&1 || { echo "SKIP: python3 not installed"; exit 0; }
    ;;
*)
    echo "SKIP: babel_ae_boundary.sh is Linux-only (netns + iproute2 + python3)"
    exit 0
    ;;
esac

REPO=$(pwd)
export REPO BIN

exec unshare -Urn bash -euo pipefail <<'INNER'
set -euo pipefail
cd "$REPO"

OUT=/tmp/lr_babel_ae_boundary
rm -rf "$OUT"; mkdir -p "$OUT"

ip link set lo up
ip addr add fd00:286:11e:6::1/128 dev lo 2>/dev/null || true
ip addr add fd00:286:11e:6::2/128 dev lo 2>/dev/null || true

DAEMON_ADDR=fd00:286:11e:6::1
NEIGHBOUR=fd00:286:11e:6::2
PORT=16696
RID_HEX="00000000ac170a61"  # 172.23.10.97 as a router-id

"$BIN" --log-target rib=debug --log-target osroute=debug --protocol babel \
    --router-id 172.23.10.102 \
    --local-address "$DAEMON_ADDR" \
    --babel-port "$PORT" \
    >"$OUT/daemon.log" 2>&1 &
DAEMON=$!
echo "daemon pid: $DAEMON"

cleanup() {
    kill "$DAEMON" 2>/dev/null || true
    wait 2>/dev/null || true
}
trap cleanup EXIT

# Wait for the daemon to bind its sockets before firing the frames.
deadline=$(( $(date +%s) + 20 ))
while [ "$(date +%s)" -lt "$deadline" ]; do
    grep -q 'babel listening' "$OUT/daemon.log" 2>/dev/null && break
    kill -0 "$DAEMON" 2>/dev/null || {
        echo "FAIL: daemon exited during startup"; tail -n 20 "$OUT/daemon.log"; exit 1; }
    sleep 0.25
done
grep -q 'babel listening' "$OUT/daemon.log" || {
    echo "FAIL: daemon did not log its babel bind"; tail -n 20 "$OUT/daemon.log"; exit 1; }

send_frame() {
    local file=$1 label=$2
    python3 - "$file" "$label" "$NEIGHBOUR" "$DAEMON_ADDR" "$PORT" <<'PY'
import socket, sys
file, label, neigh, daemon, port = sys.argv[1:6]
with open(file, "rb") as f:
    data = f.read()
sock = socket.socket(socket.AF_INET6, socket.SOCK_DGRAM)
sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
sock.bind((neigh, int(port)))
sock.sendto(data, (daemon, int(port)))
print(f"sent {len(data)} bytes ({label})")
PY
}

# --- 1. The poison frames: one per skipped AE (3 = link-local, 5 = unknown) ---
for SEED_AE in 3 5; do
    python3 tests/interop/babel_send.py compression-poison "$RID_HEX" "$SEED_AE" \
        >"$OUT/poison_$SEED_AE.bin"
    send_frame "$OUT/poison_$SEED_AE.bin" "poison seed AE $SEED_AE"
    sleep 1
done

# No route may install from either poison frame: not the poisoned
# expansion (fd10:2:8601:1e00::/64), not the compressed Update's own
# spelling against a legitimate seed (fd00:286:11e:6::/64), not the
# seed's own prefix (fd10:127:286:6::/64).
if grep -q "route installed" "$OUT/daemon.log"; then
    echo "FAIL: a route installed from a poison frame (the AE boundary is leaking)"
    grep "route installed" "$OUT/daemon.log" || true
    exit 1
fi

# --- 2. The control: a genuine AE 2 Update in full in-band form ---
python3 tests/interop/babel_send.py teach \
    "$RID_HEX" 2 64 fd000286011e0006 100 192 \
    >"$OUT/control.bin"
send_frame "$OUT/control.bin" "control teach fd00:286:11e:6::/64"

for _ in $(seq 1 100); do
    if grep -q "route installed fd00:286:11e:6::/64" "$OUT/daemon.log" 2>/dev/null; then
        break
    fi
    sleep 0.1
done
if ! grep -q "route installed fd00:286:11e:6::/64" "$OUT/daemon.log"; then
    echo "FAIL: the control AE 2 Update did not install - the setup is broken"
    echo "--- daemon log ---"; tail -n 30 "$OUT/daemon.log" || true
    exit 1
fi

echo "PASS: skipped-AE Updates seeded no compression state; the compressed"
echo "      AE 2 Update installed nothing, and the genuine control installed"
echo "      (RFC 8966 section 4.5.2: omitted octets come from the same address encoding)"
INNER
