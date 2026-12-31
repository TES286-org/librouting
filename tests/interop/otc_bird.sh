#!/usr/bin/env bash
# OTC (RFC 9234) interop - the section 5 procedures against BIRD 2.
#
#   lr-daemon (AS64512, role provider, originates 203.0.113.0/24, connector)
#        <-> TCP on 127.0.0.1, complementary role pair over the OPEN
#   BIRD 2     (AS64513, role customer, exports static 198.51.100.0/24, listener)
#
# Success criteria:
#   1. The session establishes with the role pair negotiated (the
#      BGP Role capability, code 9) - a mismatched pair would be
#      rejected with OPEN 2/11 on either side.
#   2. BIRD's table carries 203.0.113.0/24 with otc 64512: egress
#      rule 1 stamps the local AS on a route advertised to a
#      customer (section 5, "Only To Customer").
#   3. lr-daemon installs 198.51.100.0/24 - BIRD, a customer, sends
#      no OTC (an OTC-carrying route from a customer is a rule-1
#      leak on receipt), so the route passes the ingress checks.
#
# Env overrides:
#   BIRD / BIRDC   paths to the bird / birdc binaries (default: from $PATH)
#   PORT           BIRD listen port (probed free when unset)
#   LRPORT         lr-daemon listen port (probed free when unset)
set -euo pipefail
cd "$(dirname "$0")/../.."

BIN=target/debug/lr-daemon
if [ ! -x "$BIN" ]; then
    BIN=target/release/lr-daemon
fi
BIRD=${BIRD:-bird}
BIRDC=${BIRDC:-birdc}
if ! command -v "$BIRD" >/dev/null 2>&1; then
    if [ -x $HOME/opt/bird/root/usr/sbin/bird ]; then
        BIRD=$HOME/opt/bird/root/usr/sbin/bird
        BIRDC=$HOME/opt/bird/root/usr/sbin/birdc
    else
        echo "SKIP: bird/birdc not found"
        exit 0
    fi
fi
command -v "$BIRD" >/dev/null 2>&1 || { echo "SKIP: bird not found"; exit 0; }

# Two probed ports in one picker call: BIRD's listener and the
# lr-daemon's stay distinct while neither has bound yet.
picked=($(bash tests/interop/_pick_port.sh 127.0.0.1 2))
PORT=${PORT:-${picked[0]}}
LRPORT=${LRPORT:-${picked[1]}}
OUT=/tmp/lr_otc_bird_interop
rm -rf "$OUT"; mkdir -p "$OUT"

cat >"$OUT/bird.conf" <<BIRD_EOF
# BIRD 2 as the customer (RFC 9234: local role), passive listener.
log "$OUT/bird.log" all;
router id 10.0.0.2;

protocol device {}

protocol static static_routes {
    ipv4;
    route 198.51.100.0/24 blackhole;
}

filter export_to_lr {
    if proto = "static_routes" then accept;
    reject;
}

protocol bgp lr {
    local port $PORT as 64513;
    local role customer;
    neighbor 127.0.0.1 port $LRPORT as 64512;
    multihop 2;
    ipv4 {
        import all;
        export filter export_to_lr;
        next hop address 192.0.2.10;
    };
}
BIRD_EOF

echo "== starting BIRD (AS64513, role customer, listens :$PORT) =="
"$BIRD" -c "$OUT/bird.conf" -s "$OUT/bird.ctl" -P "$OUT/bird.pid"
BIRD_PID=$(cat "$OUT/bird.pid" 2>/dev/null || echo "")
trap 'kill $BIRD_PID 2>/dev/null || true' EXIT
sleep 1

cat >"$OUT/lr.conf" <<LR_EOF
# lr as the provider (RFC 9234: bgp_role drives both the capability
# and the OTC attribute path). The egress rule-1 stamp is the subject.
bgp {
local_as 64512;
router_id "10.0.0.1";
listen_addr "127.0.0.1:$LRPORT";
local_address "127.0.0.1";
networks ["203.0.113.0/24"];
ebgp_policy "accept-all";
}
peer {
remote "127.0.0.1:$PORT";
peer_as 64513;
bgp_role "provider";
}
LR_EOF

echo "== starting lr-daemon (AS64512, role provider) =="
"$BIN" --log-target rib=debug --log-target osroute=debug --config "$OUT/lr.conf" >"$OUT/lr.log" 2>&1 &
LR_PID=$!
trap 'kill $LR_PID $BIRD_PID 2>/dev/null || true' EXIT

# Wait for both directions to converge (up to 30 s on slow runners).
ok_otc=1
ok_lr=1
for i in $(seq 1 120); do
    sleep 0.25
    if [ $ok_otc -ne 0 ] && "$BIRDC" -s "$OUT/bird.ctl" show route all 2>/dev/null \
        | grep -A 8 "203.0.113.0/24" | grep -qi "otc: *64512"; then
        ok_otc=0
    fi
    if [ $ok_lr -ne 0 ] && grep -qF "route installed 198.51.100.0/24" "$OUT/lr.log" 2>/dev/null; then
        ok_lr=0
    fi
    if [ $ok_otc -eq 0 ] && [ $ok_lr -eq 0 ]; then
        break
    fi
done

echo "== BIRD routing table (the OTC-annotated route) =="
"$BIRDC" -s "$OUT/bird.ctl" show route all 2>/dev/null | grep -A 8 "203.0.113.0/24" || true
echo "== BIRD protocol state =="
"$BIRDC" -s "$OUT/bird.ctl" show protocols all lr 2>/dev/null | head -25 || true
echo "== lr-daemon log =="
grep -E "Established|installed|role" "$OUT/lr.log" | head -10 || true
echo "== BIRD log (tail) =="
tail -25 "$OUT/bird.log" 2>/dev/null || true

kill $LR_PID 2>/dev/null || true
"$BIRDC" -s "$OUT/bird.ctl" down 2>/dev/null || kill $BIRD_PID 2>/dev/null || true
wait 2>/dev/null || true

fail=0
if [ $ok_otc -ne 0 ]; then
    echo "FAIL: BIRD's 203.0.113.0/24 does not carry otc 64512 (RFC 9234 section 5 egress rule 1)"
    fail=1
fi
if [ $ok_lr -ne 0 ]; then
    echo "FAIL: lr-daemon did not install 198.51.100.0/24 from BIRD"
    fail=1
fi

if [ $fail -ne 0 ]; then
    echo "OTC interop: FAIL"
    exit 1
fi
echo "OTC interop: PASS"
echo "  1. ROLES   - complementary pair (provider/customer) established"
echo "  2. EGRESS  - customer-visible route carries otc 64512 (section 5 rule 1)"
echo "  3. INGRESS - customer export installs clean (no rule-1 leak)"
exit 0
