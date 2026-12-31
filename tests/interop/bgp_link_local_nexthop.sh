#!/usr/bin/env bash
# BGP link-local next-hop scope interop - a route learned over a
# link-local IPv6 session must egress the session's own link in the
# kernel FIB, not whichever other connected link-local route the
# kernel's scope-less lookup would pick.
#
# The mirror's kernel-side resolution of a link-local gateway is a
# scope-less RTM_GETROUTE: on a host with more than one connected
# fe80::/64 route the kernel returns the first one in the table, which
# is by interface index - the smallest one. The reactor therefore pins
# the peer's link-local address to the session socket's egress
# interface (NEXTHOP_OIFS) when the session registers, exactly like
# the Babel and OSPFv3 runtimes do, and the FIB row carries the
# session's link. Without the pin, the route below would egress the
# decoy link: the pre-fix behaviour this lab guards against.
#
# Topology (Linux netns form; the lab needs IPv6 scope-id semantics,
# so it runs only on Linux):
#
#   netns r1 (learner, AS64512):
#     decoy0  - a dummy interface with its own auto link-local, created
#               BEFORE the session veth so its ifindex is SMALLER: the
#               scope-less kernel lookup for fe80:: lands on decoy0
#     veth0a  - the session link, fe80::A
#   netns r2 (originator, AS64513):
#     veth0b  - fe80::B, originates 2001:db8:99::/48 over IPv6 NLRI
#
# The session is a full explicit link-local bring-up: r2 dials
# [fe80::A%<veth0b ifindex>]:179 (the zone is the egress interface
# index, the only spelling std's resolver accepts), both sides carry
# their link-local as the local address, and r1 listens on its own
# scoped address. r2's NEXT_HOP for the originated route is its
# link-local (RFC 2545 section 3 names the sender itself on the shared
# link); r1's accepted-socket scope names the interface the SYN
# arrived on, which is what the pin keys on.
#
# Prefixes are RFC 3849 documentation space.
set -euo pipefail
cd "$(dirname "$0")/../.."

source tests/interop/_lib.sh

BIN=$(lr_resolve_daemon) || exit 0
PORT=${PORT:-$(lr_pick_port)}
OS=$(lr_os)
export PORT

case "$OS" in
linux)
    command -v ip >/dev/null 2>&1 || { echo "SKIP: iproute2 not installed"; exit 0; }
    command -v nsenter >/dev/null 2>&1 || { echo "SKIP: nsenter not installed"; exit 0; }
    unshare -Urn true 2>/dev/null || { echo "SKIP: unprivileged user namespaces unavailable"; exit 0; }

    REPO=$(pwd)
    export REPO

exec unshare -Urn bash -euo pipefail <<'INNER'
cd "$REPO"
source tests/interop/_lib.sh
OUT=/tmp/lr_bgp_link_local_nexthop
rm -rf "$OUT"; mkdir -p "$OUT"

echo "== building the two-router lab (decoy link + session veth) =="
# The decoy comes FIRST so its ifindex is smaller than the session
# veth's: the kernel's scope-less fe80:: lookup then lands on it, the
# exact condition the egress pin exists to override.
ip link add decoy0 type dummy
lr_create_lab 2
DECOY_IFACE=decoy0
ip link set "$DECOY_IFACE" netns "$R1"
lr_ns_exec "$R1" ip link set "$DECOY_IFACE" up

# Explicit link-local addresses on the session link (nodad keeps the
# wait deterministic); the decoy's auto link-local appears on its own.
lr_ns_exec "$R1" ip link set "$VETH_R1" up
lr_ns_exec "$R2" ip link set "$VETH_R2" up
lr_ns_exec "$R1" ip -6 addr add fe80::aa/64 dev "$VETH_R1" nodad
lr_ns_exec "$R2" ip -6 addr add fe80::bb/64 dev "$VETH_R2" nodad

# Wait for the decoy's auto link-local (its connected route is the
# wrong-answer candidate the lab must not take).
for i in $(seq 1 20); do
    if lr_ns_exec "$R1" ip -6 route show | grep -q "fe80::/64 dev $DECOY_IFACE"; then
        break
    fi
    sleep 0.25
done
echo "== r1 interfaces (name ifindex) =="
lr_ns_exec "$R1" ip -o link show | awk -F': ' '{print $2}'
echo "== r1 connected link-local routes =="
lr_ns_exec "$R1" ip -6 route show | grep fe80 || true

# The zone a dialer must spell: the egress interface index in the
# dialer's own namespace. std's resolver accepts only the numeric
# form (interface names are not resolved).
IDX_R2=$(lr_ns_exec "$R2" ip link show "$VETH_R2" | head -1 | awk -F': ' '{print $1}')
IDX_R1=$(lr_ns_exec "$R1" ip link show "$VETH_R1" | head -1 | awk -F': ' '{print $1}')
echo "== session link ifindexes: r1 veth=$IDX_R1, r2 veth=$IDX_R2 =="

echo "== starting r1 (AS64512, learner; listens on its scoped fe80::aa) =="
DAEMON_A=$(lr_start_daemon "$R1" "$OUT/r1.log" \
    --local-as 64512 --peer-as 64513 --router-id 1.1.1.1 \
    --ebgp-policy accept-all \
    --listen "[fe80::aa%$IDX_R1]:$PORT" \
    --local-address-v6 fe80::aa \
    --mp-family ipv6-unicast \
    --install-kernel-routes)

echo "== starting r2 (AS64513, originates 2001:db8:99::/48 over the link-local session) =="
DAEMON_B=$(lr_start_daemon "$R2" "$OUT/r2.log" \
    --local-as 64513 --peer-as 64512 --router-id 2.2.2.2 \
    --ebgp-policy accept-all \
    --peer "[fe80::aa%$IDX_R2]:$PORT" \
    --local-address-v6 fe80::bb \
    --mp-family ipv6-unicast \
    --network "2001:db8:99::/48" \
    --install-kernel-routes)

echo "== 1. LEARNED: waiting for Established + route propagation =="
lr_wait_log "$OUT/r1.log" "session #1 -> Established" 25
lr_wait_log "$OUT/r2.log" "session #1 -> Established" 25
lr_wait_log "$OUT/r1.log" "route installed 2001:db8:99::/48" 25
echo "   PASS: link-local session established + route exchanged (Loc-RIB)"

echo "== 2. The decoy really is the scope-less answer =="
# The kernel's own scope-less lookup for the peer's link-local lands on
# the decoy (smaller ifindex) - this is what the mirror WOULD resolve
# to without the egress pin.
SCOPELESS=$(lr_ns_exec "$R1" ip -6 route get fe80::bb | grep -o "dev $DECOY_IFACE" || true)
if [ -n "$SCOPELESS" ]; then
    echo "   PASS: scope-less fe80:: lookup lands on $DECOY_IFACE (the wrong link)"
else
    echo "   NOTE: scope-less fe80:: lookup did not land on $DECOY_IFACE:"
    lr_ns_exec "$R1" ip -6 route get fe80::bb || true
fi

echo "== 3. INSTALLED: kernel FIB carries the route on the SESSION link =="
lr_wait_kernel_route6 "$R1" "2001:db8:99::/48" present 15 || {
    echo "FAIL: BGP route 2001:db8:99::/48 not in r1's kernel FIB"
    lr_ns_exec "$R1" ip -6 route show; cat "$OUT/r1.log"; exit 1
}
ROUTE=$(lr_ns_exec "$R1" ip -6 route show 2001:db8:99::/48)
echo "   r1 FIB: $ROUTE"
echo "$ROUTE" | grep -q "via fe80::bb" || {
    echo "FAIL: the route does not carry the peer's link-local as gateway"
    exit 1
}
echo "$ROUTE" | grep -q "dev $VETH_R1" || {
    echo "FAIL: the route does not egress the session link $VETH_R1"
    echo "      (the mirror resolved the gateway scope-less onto another link)"
    exit 1
}
echo "$ROUTE" | grep -q "dev $DECOY_IFACE" && {
    echo "FAIL: the route egresses the decoy link $DECOY_IFACE"
    exit 1
}
echo "   PASS: kernel FIB row: via fe80::bb dev $VETH_R1 (the session link)"

echo "== 4. DECISION: ip -6 route get rides the session link =="
GET=$(lr_ns_exec "$R1" ip -6 route get 2001:db8:99::1)
echo "   $GET"
echo "$GET" | grep -q "via fe80::bb" || { echo "FAIL: decision does not use the BGP gateway"; exit 1; }
echo "$GET" | grep -q "dev $VETH_R1" || { echo "FAIL: decision does not egress the session link"; exit 1; }
echo "   PASS: OS forwarding decision uses the BGP route on the session link"

echo "== 5. FORWARD: real packet delivery via the link-local route =="
# Serve the advertised prefix on r2's loopback; the reply traffic to
# r1's link-local source rides the same link both ways.
lr_ns_exec "$R2" ip -6 addr add 2001:db8:99::1/64 dev lo nodad 2>/dev/null || true
lr_disable_rp_filter "$R1" all
lr_disable_rp_filter "$R1" "$VETH_R1"
lr_disable_rp_filter "$R1" "$DECOY_IFACE"
lr_disable_rp_filter "$R2" all
lr_disable_rp_filter "$R2" "$VETH_R2"
sleep 0.5
if lr_verify_ping "$R1" 2001:db8:99::1 1 3; then
    echo "   PASS: r1 -> 2001:db8:99::1 delivered via the link-local BGP route"
else
    echo "FAIL: r1 -> 2001:db8:99::1 ping did not get a reply"
    lr_ns_exec "$R1" ip -6 route show
    exit 1
fi

echo "== 6. TEARDOWN: peer loss withdraws the kernel route =="
kill -9 "$DAEMON_B" 2>/dev/null || true
LR_DAEMON_PIDS="${LR_DAEMON_PIDS/$DAEMON_B/}"
lr_wait_log "$OUT/r1.log" "route withdrawn 2001:db8:99::/48" 25
echo "   PASS: Loc-RIB route withdrawn after peer loss"
lr_wait_kernel_route6 "$R1" "2001:db8:99::/48" absent 15 || {
    echo "FAIL: BGP kernel route survived peer teardown"
    lr_ns_exec "$R1" ip -6 route show; exit 1
}
echo "   PASS: kernel route withdrawn"

echo
echo "BGP link-local next-hop scope interop: PASS (Linux netns)"
echo "  1. LEARNED   - link-local eBGP session + route exchange (Loc-RIB)"
echo "  2. DECOY     - the scope-less kernel lookup alone would pick the wrong link"
echo "  3. INSTALLED - kernel FIB row egresses the session's link (NEXTHOP_OIFS pin)"
echo "  4. DECISION  - ip -6 route get uses the link-local gateway on the session link"
echo "  5. FORWARD   - real ICMP delivery via the route"
echo "  6. TEARDOWN  - peer loss withdraws the kernel route"
INNER
    ;;

*)
    echo "SKIP: link-local scope semantics are Linux netns territory in this lab"
    ;;
esac
