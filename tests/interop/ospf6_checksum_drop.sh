#!/usr/bin/env bash
# OSPFv3 receive-side checksum gate (RFC 5340 section A.4.3.3) e2e: one
# lr-daemon speaker plus a packet injector over a veth pair inside one
# rootless user/network namespace, exercising:
#
#   phase 1 - a Hello whose IPv6 upper-layer checksum does not
#             verify is dropped at the receive boundary with the
#             operator-visible warning naming the peer, and no
#             neighbor session is created: the corrupted packet never
#             reaches the Hello tracking (DR/BDR election bookkeeping)
#             or the router session FSM;
#   phase 2 - the byte-identical Hello with a correct checksum (the
#             same pseudo-header: same source, same ff02::5
#             destination) is processed and the neighbor session is
#             discovered, proving the phase-1 drop was checksum-
#             specific, not a broken link or a mismatched parameter.
#
# The stimulus cannot come from the daemon itself (its egress always
# finalizes a correct checksum), so the injector crafts the wire bytes
# directly - the same approach babel_send.py takes for the Babel labs.
#
# Rootless: runs inside `unshare -Urn` (CAP_NET_RAW for the v6 raw
# sockets); skips gracefully without user namespaces or iproute2.
set -euo pipefail
cd "$(dirname "$0")/../.."

source tests/interop/_lib.sh

BIN=$(lr_resolve_daemon) || exit 0
OS=$(lr_os)
case "$OS" in
linux) ;;
*)
    echo "SKIP: ospf6_checksum_drop.sh is Linux-only (raw IPv6 sockets)"
    exit 0
    ;;
esac
command -v ip >/dev/null 2>&1 || { echo "SKIP: iproute2 not installed"; exit 0; }
command -v nsenter >/dev/null 2>&1 || { echo "SKIP: nsenter not installed"; exit 0; }
command -v python3 >/dev/null 2>&1 || { echo "SKIP: python3 not installed"; exit 0; }
unshare -Urn true 2>/dev/null || {
    echo "SKIP: unprivileged user namespaces unavailable - no CAP_NET_RAW for OSPF"
    exit 0
}

REPO=$(pwd)
export REPO BIN

exec unshare -Urn bash -euo pipefail <<'INNER'
cd "$REPO"
source tests/interop/_lib.sh
OUT=/tmp/lr_ospf6_checksum_drop
rm -rf "$OUT"; mkdir -p "$OUT"

echo "== building the lab (one daemon netns + one injector netns) =="
lr_create_lab 2
# Deterministic injector source: a manual link-local on the injector
# side. The raw socket binds it so the kernel cannot pick a different
# source (the checksum covers the source, and a mismatched source
# would fail the gate for the wrong reason).
# Bring both veth endpoints up; the injector's link-local rides its
# endpoint (deterministic source for the checksum pseudo-header).
nsenter -t "$R1" -n ip link set veth0a up
nsenter -t "$R2" -n ip addr add fe80::42/64 dev veth0b nodad
nsenter -t "$R2" -n ip link set veth0b up

cat >"$OUT/r1.lr" <<'EOF'
ospf {
    version v3;
    interface veth0a {
        hello_interval 1;
        dead_interval 4;
    }
}
EOF

DAEMON_A=$(lr_start_daemon "$R1" "$OUT/r1.log" \
    --protocol ospf --ospf-version 3 --router-id 1.1.1.1 \
    --config "$OUT/r1.lr" --api-socket "$OUT/r1.ctl")
cleanup() {
    kill "${DAEMON_A:-}" $LR_NAMESPACES 2>/dev/null || true
}
trap cleanup EXIT

# The injector: an OSPFv3 Hello from router 9.9.9.9, area 0, hello 1s
# / dead 4s - parameter-matched to the daemon so the checksum is the
# only difference between the two phases. `corrupt` sends it with a
# garbage checksum field; `valid` computes the RFC 5340 section A.4.3.3
# checksum over the observed pseudo-header (fe80::42 -> ff02::5).
inject() { # <corrupt|valid> <count>
    nsenter -t "$R2" -n python3 - "$1" "$2" <<'PY'
import socket
import sys

mode, count = sys.argv[1], int(sys.argv[2])
SRC = socket.inet_pton(socket.AF_INET6, "fe80::42")
DST = socket.inet_pton(socket.AF_INET6, "ff02::5")

# RFC 5340 A.3.2.1 Hello body: Interface ID(4) | Rtr Pri(1) |
# Options(3) | HelloInterval(2) | RouterDeadInterval(2) | DR(4) |
# BDR(4) - DR/BDR are mandatory fields, and a Hello without them is
# malformed: the receive boundary's Hello tracking (which feeds the
# neighbor-table gate) parses the body, so a truncated body never
# introduces the speaker.
body = (
    (1).to_bytes(4, "big")          # Interface ID
    + bytes([1, 0x00, 0x00, 0x13])  # priority 1, options V6|R|E (normal area)
    + (1).to_bytes(2, "big")        # HelloInterval 1 s
    + (4).to_bytes(2, "big")        # RouterDeadInterval 4 s
    + (0).to_bytes(4, "big")        # Designated Router (none)
    + (0).to_bytes(4, "big")        # Backup Designated Router (none)
)
pkt = bytearray()
pkt += bytes([3, 1])                        # version 3, type Hello
pkt += (16 + len(body)).to_bytes(2, "big")  # length
pkt += (0x09090909).to_bytes(4, "big")      # router id 9.9.9.9
pkt += (0).to_bytes(4, "big")                # area 0.0.0.0
pkt += (0).to_bytes(2, "big")                # checksum (filled below)
pkt += bytes([0, 0])                        # instance id, reserved
pkt += body

if mode == "corrupt":
    pkt[12:14] = b"\xde\xad"  # a garbage checksum field
else:
    # RFC 5340 A.4.3.3 / RFC 1071: one's-complement sum over the
    # pseudo-header (src, dst, upper-layer length, next header 89)
    # plus the packet with the checksum field zeroed; the sender
    # stores the complement.
    data = SRC + DST + len(pkt).to_bytes(4, "big") + bytes([0, 0, 0, 89])
    data += bytes(pkt)
    if len(data) % 2:
        data += b"\x00"
    s = 0
    for i in range(0, len(data), 2):
        s += (data[i] << 8) | data[i + 1]
    while s >> 16:
        s = (s & 0xFFFF) + (s >> 16)
    pkt[12:14] = ((~s) & 0xFFFF).to_bytes(2, "big")

ifindex = socket.if_nametoindex("veth0b")
sock = socket.socket(socket.AF_INET6, socket.SOCK_RAW, 89)
# Bind the source so the kernel cannot choose a different address
# than the checksum covered.
sock.bind(("fe80::42", 0, 0, ifindex))
for _ in range(count):
    sock.sendto(bytes(pkt), ("ff02::5", 0, 0, ifindex))
print(f"injected {count} {mode} Hello(s) ({len(pkt)} bytes) from fe80::42")
PY
}

echo "== phase 1: a checksum-corrupted Hello must not create a neighbor =="
inject corrupt 3

lr_wait_log "$OUT/r1.log" "ospf3 checksum: dropping packet from fe80::42" 20
echo "   PASS: the drop is named in the operator log"
sleep 4
if grep -qF "neighbor 9.9.9.9 discovered" "$OUT/r1.log"; then
    echo "FAIL: a corrupted-checksum Hello created a neighbor session"
    cat "$OUT/r1.log"
    exit 1
fi
echo "   PASS: no neighbor session through a corrupted checksum"

echo "== phase 2: the same Hello with a correct checksum is processed =="
inject valid 3

lr_wait_log "$OUT/r1.log" "ospf3 neighbor 9.9.9.9 discovered" 20
echo "   PASS: the parameter-matched Hello forms the neighbor"

echo
echo "OSPFv3 checksum-gate interop: PASS"
INNER
