#!/usr/bin/env bash
# Babel end-to-end: an unsatisfiable Seqno Request is forwarded along a
# route the daemon holds, unicast to the route's neighbour with the hop
# count decremented (RFC 8966 section 3.8.1.2 / section 4.6.11).
#
# Root cause: the router's Babel TLV dispatch only handled Seqno
# Requests naming its own router-id - a request naming a foreign
# origin was dropped with no answer and no forwarding, so a restarted
# peer could never recover its feasibility for the stale claim: the
# request has to travel toward the origin through us.
#
# Topology (one lr-daemon, two crafted neighbours on the loopback):
#   - the upstream neighbour (127.10.0.2) teaches the daemon a route
#     to 10.99.4.0/24 with router-id 172.23.10.97 and seqno 100;
#   - the requester (127.10.0.3) sends a Seqno Request for the same
#     claim naming that router-id with seqno 200 - unsatisfiable from
#     the route the daemon holds (same router-id, seqno 100 < 200),
#     and the only route toward the destination was learned from the
#     upstream, not from the requester.
#
# Success criteria: the upstream neighbour receives a datagram whose
# body carries a Seqno-Request TLV naming the same router-id, seqno
# 200 and prefix, with the hop count decremented from 3 to 2.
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
    echo "SKIP: babel_seqno_forward.sh is Linux-only (netns + iproute2 + python3)"
    exit 0
    ;;
esac

REPO=$(pwd)
export REPO BIN

exec unshare -Urn bash -euo pipefail <<'INNER'
set -euo pipefail
cd "$REPO"

OUT=/tmp/lr_babel_seqno_forward
rm -rf "$OUT"; mkdir -p "$OUT"

ip link set lo up
ip addr add 127.10.0.1/32 dev lo 2>/dev/null || true
ip addr add 127.10.0.2/32 dev lo 2>/dev/null || true
ip addr add 127.10.0.3/32 dev lo 2>/dev/null || true
ip route add 224.0.0.0/4 dev lo 2>/dev/null || true

DAEMON_ADDR=127.10.0.1
UPSTREAM=127.10.0.2
REQUESTER=127.10.0.3
GROUP=224.0.0.111
PORT=16696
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

# Wait for the daemon to bind its sockets before firing the request.
deadline=$(( $(date +%s) + 20 ))
while [ "$(date +%s)" -lt "$deadline" ]; do
    grep -q 'babel listening' "$OUT/daemon.log" 2>/dev/null && break
    kill -0 "$DAEMON" 2>/dev/null || {
        echo "FAIL: daemon exited during startup"; tail -n 20 "$OUT/daemon.log"; exit 1; }
    sleep 0.25
done

# Craft the stimuli.
# 1. The upstream teaches 10.99.4.0/24 (router-id 172.23.10.97,
#    seqno 100, metric 192).
python3 tests/interop/babel_send.py teach "$RID_HEX" 1 24 0a630400 100 192 \
    >"$OUT/teach.bin"
# 2. The requester asks for the same claim with seqno 200 - higher
#    than anything the daemon holds for that router-id.
python3 tests/interop/babel_send.py seqno-request "$RID_HEX" 1 24 0a630400 200 3 \
    >"$OUT/request.bin"

# Send both from the right source addresses and assert the forward.
python3 - <<'PY'
import socket
import sys

PORT = 16696
DAEMON = "127.10.0.1"
UPSTREAM = "127.10.0.2"
REQUESTER = "127.10.0.3"

out = "/tmp/lr_babel_seqno_forward"

up = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
# Several Babel speakers on one host share the port (RFC 8966 section 4).
up.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
up.bind((UPSTREAM, PORT))
up.settimeout(10)
req = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
req.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
req.bind((REQUESTER, PORT))

# Teach the route from the upstream neighbour.
with open(f"{out}/teach.bin", "rb") as f:
    up.sendto(f.read(), (DAEMON, PORT))

# The daemon's periodic announcements go to the multicast group; a
# unicast datagram to the upstream is the forwarded request. Drain
# until one arrives (the teach must settle first).
up.sendto(b"", (DAEMON, PORT))  # no-op wake; the socket is ready
req.sendto(open(f"{out}/request.bin", "rb").read(), (DAEMON, PORT))

forwarded = None
try:
    while True:
        data, src = up.recvfrom(2048)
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
                forwarded = body[i + 2:i + 2 + length]
            i += 2 + length
        if forwarded is not None:
            break
except socket.timeout:
    print("FAIL: no forwarded Seqno Request reached the upstream neighbour")
    sys.exit(1)

# Seqno-Request body: AE(1) Plen(1) Seqno(2) Hop(1) Reserved(1)
# Router-Id(8) Prefix(ceil(Plen/8)).
ae = forwarded[0]
plen = forwarded[1]
seqno = int.from_bytes(forwarded[2:4], "big")
hop = forwarded[4]
rid = forwarded[6:14].hex()
prefix = forwarded[14:].hex()

ok = True
if seqno != 200:
    print(f"FAIL: forwarded seqno {seqno}, expected 200")
    ok = False
if hop != 2:
    print(f"FAIL: forwarded hop count {hop}, expected 2 (decremented)")
    ok = False
if rid != "00000000ac170a61":
    print(f"FAIL: forwarded router-id {rid}, expected 00000000ac170a61")
    ok = False
if ae != 1 or plen != 24 or prefix != "0a6304":
    print(f"FAIL: forwarded destination {ae}/{plen}/{prefix}, expected 1/24/0a630400")
    ok = False
if not ok:
    sys.exit(1)
print("PASS: the unsatisfiable Seqno Request was forwarded unicast with hop 3 -> 2")
PY
INNER
