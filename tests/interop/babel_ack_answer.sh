#!/usr/bin/env bash
# Babel end-to-end: an Acknowledgment Request is answered (RFC 8966
# section 3.3 / section 4.6.3).
#
# Root cause: the router's Babel TLV dispatch had no arm for the
# AckReq TLV, so a peer that asked for an acknowledgment never got
# one - RFC 8966 section 3.3 makes answering a MUST ("every Babel speaker
# MUST be able to reply to such a request"), and the peer assumes the
# packet was lost once its interval elapses.
#
# Stimulus: one lr-daemon on the loopback; a neighbour socket bound
# to a second loopback address (same port - acknowledgments go to the
# peer's unicast address, section 4.6.4) sends Hello + wildcard IHU + an
# AckReq with opaque 0xBEEF.
#
# Success criteria: the neighbour socket receives a datagram whose
# body carries an Acknowledgment TLV (type 3) echoing the opaque
# value 0xBEEF, unicast from the daemon's address.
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
    echo "SKIP: babel_ack_answer.sh is Linux-only (netns + iproute2 + python3)"
    exit 0
    ;;
esac

REPO=$(pwd)
export REPO BIN

exec unshare -Urn bash -euo pipefail <<'INNER'
set -euo pipefail
cd "$REPO"

OUT=/tmp/lr_babel_ack_answer
rm -rf "$OUT"; mkdir -p "$OUT"

ip link set lo up
ip addr add 127.10.0.1/32 dev lo 2>/dev/null || true
ip addr add 127.10.0.2/32 dev lo 2>/dev/null || true
ip route add 224.0.0.0/4 dev lo 2>/dev/null || true

DAEMON_ADDR=127.10.0.1
PEER_ADDR=127.10.0.2
GROUP=224.0.0.111
PORT=16696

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

# Craft the stimulus: Hello + wildcard IHU + AckReq (opaque 0xBEEF,
# interval 100 cs).
python3 tests/interop/babel_send.py ackreq 48879 100 >"$OUT/ackreq.bin"

# Send the AckReq from the neighbour socket and assert the answer.
python3 - <<'PY'
import socket
import sys

PORT = 16696
PEER = "127.10.0.2"
DAEMON = "127.10.0.1"

# The neighbour binds the same port on its own address: the
# Acknowledgment TLV is unicast to the peer's address + port
# (RFC 8966 section 4.6.4), which for a Babel peer is the protocol port.
sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
# Several Babel speakers on one host share the port (RFC 8966 section 4);
# the daemon binds with SO_REUSEADDR for the same reason.
sock.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
sock.bind((PEER, PORT))
sock.settimeout(10)

with open("/tmp/lr_babel_ack_answer/ackreq.bin", "rb") as f:
    frame = f.read()
sock.sendto(frame, (DAEMON, PORT))

payload = None
try:
    while True:
        data, src = sock.recvfrom(2048)
        if src[0] != DAEMON:
            continue  # not the daemon
        if len(data) < 4 or data[0] != 0x2A or data[1] != 0x02:
            continue
        payload = data
        break
except socket.timeout:
    print("FAIL: no Babel datagram from the daemon within 10 s")
    sys.exit(1)

# Walk the TLVs: an Acknowledgment (type 3) whose Opaque echoes 0xBEEF.
body_len = int.from_bytes(payload[2:4], "big")
body = payload[4:4 + body_len]
i = 0
acks = []
while i < len(body):
    kind = body[i]
    if kind == 0:  # Pad1
        i += 1
        continue
    length = body[i + 1]
    value = body[i + 2:i + 2 + length]
    if kind == 3 and length >= 2:
        acks.append(int.from_bytes(value[:2], "big"))
    i += 2 + length

if 0xBEEF not in acks:
    print(f"FAIL: no Acknowledgment TLV echoing opaque 0xBEEF (acks: {acks:#x})")
    sys.exit(1)
print("PASS: the daemon answered the AckReq with an Ack TLV echoing 0xBEEF")
PY

# The receiving side only asserts the unicast answer; the log must not
# record a parse error for the AckReq TLV.
if grep -q 'malformed packet' "$OUT/daemon.log"; then
    echo "FAIL: the daemon logged a malformed packet for the AckReq frame"
    tail -n 20 "$OUT/daemon.log"
    exit 1
fi
INNER
