#!/usr/bin/env bash
# Babel end-to-end: an infeasible update generates a unicast Seqno
# Request toward the origin (RFC 8966 section 3.8.2.2 / section 4.6.11).
#
# Root cause: the router dropped infeasible updates with no follow-up
# at all - an origin that re-announced the same claim at the same seqno
# with a worse metric could only return once it bumped its seqno on
# its own. The reference implementations ask the origin for a fresh
# seqno through the neighbour that delivered the claim: babeld's
# send_unfeasible_request, BIRD's one-off babel_generate_seqno_request.
#
# Topology (one lr-daemon, one crafted neighbour on the loopback):
#   - the neighbour (127.10.0.2) teaches the daemon a route to
#     10.99.4.0/24 with router-id 172.23.10.97, seqno 100, metric 192;
#   - the same neighbour then re-announces the SAME claim (router-id,
#     seqno 100) with metric 640 - infeasible against the feasibility
#     distance (seqno 100, metric 192) the first claim left.
#
# Success criteria: the neighbour receives a unicast datagram whose
# body carries a Seqno-Request TLV naming the same router-id and
# prefix, seqno 101 (the record's seqno + 1), hop count 127.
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
    echo "SKIP: babel_seqno_request.sh is Linux-only (netns + iproute2 + python3)"
    exit 0
    ;;
esac

REPO=$(pwd)
export REPO BIN

exec unshare -Urn bash -euo pipefail <<'INNER'
set -euo pipefail
cd "$REPO"

OUT=/tmp/lr_babel_seqno_request
rm -rf "$OUT"; mkdir -p "$OUT"

ip link set lo up
ip addr add 127.10.0.1/32 dev lo 2>/dev/null || true
ip addr add 127.10.0.2/32 dev lo 2>/dev/null || true
ip route add 224.0.0.0/4 dev lo 2>/dev/null || true

DAEMON_ADDR=127.10.0.1
NEIGHBOUR=127.10.0.2
GROUP=224.0.0.111
PORT=16697
RID_HEX="00000000ac170a61"  # 172.23.10.97 as a router-id

"$BIN" --protocol babel \
    --router-id 172.23.10.102 \
    --local-address "$DAEMON_ADDR" \
    --babel-group "$GROUP" --babel-port "$PORT" \
    >"$OUT/daemon.log" 2>&1 &
DAEMON=$!
echo "daemon pid: $DAEMON"

cleanup() {
    kill "$DAEMON" 2>/dev/null || true
    wait 2>/dev/null || true
}
trap cleanup EXIT

# Wait for the daemon to bind its sockets before firing the stimulus.
deadline=$(( $(date +%s) + 20 ))
while [ "$(date +%s)" -lt "$deadline" ]; do
    grep -q 'babel listening' "$OUT/daemon.log" 2>/dev/null && break
    kill -0 "$DAEMON" 2>/dev/null || {
        echo "FAIL: daemon exited during startup"; tail -n 20 "$OUT/daemon.log"; exit 1; }
    sleep 0.25
done

# Craft the stimuli.
# 1. The neighbour teaches 10.99.4.0/24 (router-id 172.23.10.97,
#    seqno 100, metric 192) - the claim the daemon's fd remembers.
python3 tests/interop/babel_send.py teach "$RID_HEX" 1 24 0a630400 100 192 \
    >"$OUT/teach.bin"
# 2. The same claim re-announced at the SAME seqno with a worse
#    metric: infeasible, and the sender is the incumbent - the
#    section 3.8.2.2 request follows.
python3 tests/interop/babel_send.py teach "$RID_HEX" 1 24 0a630400 100 640 \
    >"$OUT/worse.bin"

python3 - <<'PY'
import socket
import sys

PORT = 16697
DAEMON = "127.10.0.1"
NEIGHBOUR = "127.10.0.2"

out = "/tmp/lr_babel_seqno_request"

nb = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
# Several Babel speakers on one host share the port (RFC 8966 section 4).
nb.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
nb.bind((NEIGHBOUR, PORT))
nb.settimeout(10)

# Teach the claim, then deliver the infeasible re-announcement.
with open(f"{out}/teach.bin", "rb") as f:
    nb.sendto(f.read(), (DAEMON, PORT))
# Let the teach settle (the route must land before the re-announcement
# is judged - the fd is what the claim is infeasible against).
import time
time.sleep(1.0)
with open(f"{out}/worse.bin", "rb") as f:
    nb.sendto(f.read(), (DAEMON, PORT))

# The daemon's periodic announcements go to the multicast group; a
# unicast datagram to the neighbour carrying the generated Seqno
# Request is the response under test.
request = None
try:
    while True:
        data, src = nb.recvfrom(2048)
        if src[0] != DAEMON or len(data) < 4:
            continue
        if data[0] != 0x2A or data[1] != 0x02:
            continue
        body_len = int.from_bytes(data[2:4], "big")
        body = data[4:4 + body_len]
        i = 0
        while i < len(body):
            kind = body[i]
            if kind == 0:
                i += 1
                continue
            length = body[i + 1]
            if kind == 10:
                request = body[i + 2:i + 2 + length]
            i += 2 + length
        if request is not None:
            break
except socket.timeout:
    print("FAIL: no generated Seqno Request reached the neighbour")
    sys.exit(1)

# Seqno-Request body: AE(1) Plen(1) Seqno(2) Hop(1) Reserved(1)
# Router-Id(8) Prefix(ceil(Plen/8)).
ae = request[0]
plen = request[1]
seqno = int.from_bytes(request[2:4], "big")
hop = request[4]
rid = request[6:14].hex()
prefix = request[14:].hex()

ok = True
if seqno != 101:
    print(f"FAIL: requested seqno {seqno}, expected 101 (fd.seqno + 1)")
    ok = False
if hop != 127:
    print(f"FAIL: hop count {hop}, expected 127 (a multihop request)")
    ok = False
if rid != "00000000ac170a61":
    print(f"FAIL: requested router-id {rid}, expected 00000000ac170a61")
    ok = False
if ae != 1 or plen != 24 or prefix != "0a6304":
    print(f"FAIL: requested destination {ae}/{plen}/{prefix}, expected 1/24/0a6304")
    ok = False
if not ok:
    sys.exit(1)
print("PASS: the infeasible update generated a unicast Seqno Request for seqno 101")
PY
INNER
