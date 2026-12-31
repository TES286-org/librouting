#!/usr/bin/env bash
# FRR interop test for the compat surface (W5.4): lr-daemon runs an
# FRR configuration file NATIVELY (`lr-daemon --config frr.conf`) and
# exchanges real BGP with FRR's bgpd.
#
#   lr-daemon from frr.conf (AS64512, connector, network 203.0.113.0/24)
#        <-> TCP on 127.0.0.1
#   FRR bgpd (AS64514, listener, network 198.51.100.0/24)
#
# bgpd runs standalone (no zebra, no kernel) on unprivileged ports, so
# the test works as any user. The routing table is read back over the
# vty TCP interface (same harness as frr.sh).
#
# Address notes (as in frr.sh): FRR rejects loopback next hops as
# martian, so lr's config pins its egress next hop via
# `neighbor ... update-source 192.0.2.1` and FRR pins its export next
# hop to 192.0.2.20 via a route-map. Neither needs to be assigned to
# an interface.
#
# Success criteria:
#   1. The session reaches Established (lr log).
#   2. FRR's BGP table contains 203.0.113.0/24 learned from lr-daemon.
#   3. lr-daemon's log shows 198.51.100.0/24 installed from FRR.
#   4. The frr-dialect-defaults warning proves the compat path ran and
#      the `lr: api-socket` directive created the runtime API socket.
#
# Env overrides:
#   BGPD      path to the bgpd binary (default: from $PATH or extracted tree)
#   PORT      bgpd listen port (probed free when unset)
#   VTY_PORT  bgpd vty port (probed free when unset)
set -euo pipefail
cd "$(dirname "$0")/../.."

BIN=target/debug/lr-daemon
if [ ! -x "$BIN" ]; then
    BIN=target/release/lr-daemon
fi
BGPD=${BGPD:-bgpd}
if ! command -v "$BGPD" >/dev/null 2>&1; then
    for cand in $HOME/opt/frr/root/usr/lib/frr/bgpd /usr/lib/frr/bgpd; do
        if [ -x "$cand" ]; then BGPD="$cand"; break; fi
    done
fi
command -v "$BGPD" >/dev/null 2>&1 || { echo "SKIP: bgpd not found"; exit 0; }

# Resolve the shared-library path for an extracted (non-installed) bgpd.
case "$BGPD" in
    $HOME/opt/*) FRRROOT=${BGPD%/usr/lib/frr/bgpd}
        export LD_LIBRARY_PATH="$FRRROOT/usr/lib/x86_64-linux-gnu/frr:$FRRROOT/usr/lib/x86_64-linux-gnu:$FRRROOT/usr/lib${LD_LIBRARY_PATH:+:$LD_LIBRARY_PATH}"
        ;;
esac

# Two probed ports in one picker call: bgpd's BGP listen port and its
# vty port stay distinct while neither has bound yet.
picked=($(bash tests/interop/_pick_port.sh 127.0.0.1 2))
PORT=${PORT:-${picked[0]}}
# Never default the vty port into FRR's well-known range (2600-2620);
# the probed window (16384..32767) sits outside it.
VTY_PORT=${VTY_PORT:-${picked[1]}}
OUT=/tmp/lr_compat_frr_interop
rm -rf "$OUT"; mkdir -p "$OUT" "$OUT/vty"

cat >"$OUT/bgpd.conf" <<EOF
frr version 10
frr defaults traditional
hostname bgpd-lr
password zebra
!
route-map lr-out permit 10
 set ip next-hop 192.0.2.20
!
router bgp 64514
 bgp router-id 10.0.0.2
 no bgp ebgp-requires-policy
 no bgp network import-check
 neighbor 127.0.0.1 remote-as 64512
 neighbor 127.0.0.1 route-map lr-out out
 !
 address-family ipv4 unicast
  network 198.51.100.0/24
 exit-address-family
 !
!
line vty
!
EOF

# The subject: lr-daemon runs the FRR-shaped config DIRECTLY - no
# conversion step. FRR's own defaults (enforce-first-as on) carry over
# through the compat surface; `no bgp ebgp-requires-policy` mirrors the
# bgpd side's opt-out (the traditional profile's default-deny would
# otherwise keep the policy-less session from exchanging anything,
# exactly as on a real FRR box); `lr: api-socket` is the lr extension.
cat >"$OUT/lr.frr.conf" <<EOF
frr version 10
frr defaults traditional
!
router bgp 64512
 bgp router-id 10.0.0.1
 no bgp ebgp-requires-policy
 neighbor 127.0.0.1 port $PORT remote-as 64514
 neighbor 127.0.0.1 update-source 192.0.2.1
 network 203.0.113.0/24
!
! lr: api-socket $OUT/api.sock
!
EOF

echo "== starting FRR bgpd (AS64514, listener :$PORT) =="
"$BGPD" -f "$OUT/bgpd.conf" -i "$OUT/bgpd.pid" \
    -Z -n -S \
    -p $PORT -A 127.0.0.1 -P $VTY_PORT --vty_socket "$OUT/vty" \
    --log "file:$OUT/bgpd.log" \
    >"$OUT/bgpd.stdout" 2>&1 &
BGPD_PID=$!
trap 'kill ${BGPD_PID:-} ${LR_PID:-} 2>/dev/null || true' EXIT

# Query a command over the vty TCP interface; output goes to stdout.
vty_cmd() {
    python3 - "$VTY_PORT" "$1" <<'PYEOF'
import socket, sys, time
port, cmd = int(sys.argv[1]), sys.argv[2]
try:
    s = socket.create_connection(("127.0.0.1", port), timeout=5)
except OSError:
    sys.exit(1)
s.settimeout(0.5)

def drain(idle_rounds=2):
    out = b""
    idle = 0
    while idle < idle_rounds:
        try:
            d = s.recv(4096)
            if not d:
                break
            out += d
            idle = 0
        except socket.timeout:
            idle += 1
        except OSError:
            break
    return out

def send(line):
    try:
        s.sendall(line)
    except OSError:
        pass

banner = drain()
if b"Password:" in banner:
    send(b"zebra\r\n")
    time.sleep(0.2)
    drain(1)
send(cmd.encode() + b"\r\n")
time.sleep(0.8)
out = drain()
send(b"quit\r\n")
s.close()
sys.stdout.write(out.decode("utf-8", "replace"))
PYEOF
}

# Wait for the vty and verify it answers as OUR bgpd.
vty_ok=1
for i in $(seq 1 40); do
    sleep 0.25
    if vty_cmd "show version" 2>/dev/null | grep -q "bgpd-lr"; then
        vty_ok=0
        break
    fi
    if ! kill -0 $BGPD_PID 2>/dev/null; then
        echo "FAIL: bgpd died during startup"
        cat "$OUT/bgpd.stdout" || true
        cat "$OUT/bgpd.log" 2>/dev/null || true
        exit 1
    fi
done
if [ $vty_ok -ne 0 ]; then
    echo "FAIL: bgpd vty did not answer as our instance (bgpd-lr) on port $VTY_PORT"
    cat "$OUT/bgpd.stdout" 2>/dev/null || true
    tail -15 "$OUT/bgpd.log" 2>/dev/null || true
    kill $BGPD_PID 2>/dev/null || true
    wait 2>/dev/null || true
    exit 1
fi

echo "== starting lr-daemon from the FRR dialect config (AS64512, connector) =="
"$BIN" --log-target rib=debug --log-target osroute=debug --config "$OUT/lr.frr.conf" >"$OUT/lr.log" 2>&1 &
LR_PID=$!
trap 'kill ${BGPD_PID:-} ${LR_PID:-} 2>/dev/null || true' EXIT

ok_frr=1
ok_lr=1
ok_compat=1
for i in $(seq 1 180); do
    sleep 0.25
    if [ $ok_lr -ne 0 ] && grep -qF "route installed 198.51.100.0/24" "$OUT/lr.log" 2>/dev/null; then
        ok_lr=0
    fi
    if [ $ok_compat -ne 0 ] && [ -S "$OUT/api.sock" ] \
        && grep -qF "frr dialect defaults applied" "$OUT/lr.log" 2>/dev/null; then
        ok_compat=0
    fi
    if [ $ok_frr -ne 0 ] && [ $((i % 8)) -eq 0 ]; then
        if vty_cmd "show ip bgp" >"$OUT/vty_table.txt" 2>/dev/null \
            && grep -q "203.0.113.0/24" "$OUT/vty_table.txt"; then
            ok_frr=0
        fi
    fi
    if [ $ok_frr -eq 0 ] && [ $ok_lr -eq 0 ] && [ $ok_compat -eq 0 ]; then
        break
    fi
done

echo "== FRR BGP table =="
vty_cmd "show ip bgp" || true
echo "== FRR BGP summary =="
vty_cmd "show bgp summary" || true
echo "== lr-daemon log (tail) =="
tail -20 "$OUT/lr.log" || true
echo "== bgpd log (tail) =="
tail -15 "$OUT/bgpd.log" 2>/dev/null || true

kill $LR_PID 2>/dev/null || true
kill $BGPD_PID 2>/dev/null || true
wait 2>/dev/null || true

fail=0
if [ $ok_frr -ne 0 ]; then
    echo "FAIL: FRR did not learn 203.0.113.0/24 from the compat-mode lr-daemon"
    fail=1
fi
if [ $ok_lr -ne 0 ]; then
    echo "FAIL: lr-daemon did not learn 198.51.100.0/24 from FRR"
    fail=1
fi
if [ $ok_compat -ne 0 ]; then
    echo "FAIL: compat-mode markers missing (dialect-defaults warning / api socket)"
    fail=1
fi
if [ "$fail" -eq 0 ]; then
    echo "PASS: FRR compat interop - lr-daemon ran the FRR config natively and exchanged routes with bgpd"
fi
exit $fail
