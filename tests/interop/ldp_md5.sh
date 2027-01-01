#!/usr/bin/env bash
# RFC 5036 section 2.9.2 / RFC 2385 session-authentication interop for LDP:
#
#   phase 1: two lr-daemons, the same `md5_key` - session MUST
#            establish and the FEC-label bindings MUST exchange
#   phase 2: the same pair, a wrong key on the dialing side - the
#            adjacency (UDP discovery) stays up, but the session MUST
#            NOT establish and the dial MUST keep failing
#   phase 3: FRR ldpd with `neighbor <lsr-id> password` - the
#            authenticated binding exchange
#
# Phase 3 skips when the FRR LDP stack is not installed. LDP uses port
# 646, which is privileged: the whole lab runs inside `unshare -Urn -m`
# (user + network + mount namespace) where binding is allowed -
# rootless, exactly what CI does; the mount namespace carries the FRR
# phase's /etc/group, /etc/passwd and /run binds (the `ldp_frr.sh`
# harness shape). Environments without unprivileged user namespaces
# (or without iproute2) SKIP gracefully.
#
# Env overrides:
#   LDPD / ZEBRA    paths to the FRR ldpd / zebra binaries
#   VTY_PORT        ldpd's vty port (probed free when unset)
set -euo pipefail
cd "$(dirname "$0")/../.."

BIN=target/debug/lr-daemon
if [ ! -x "$BIN" ]; then
    BIN=target/release/lr-daemon
fi
if [ ! -x "$BIN" ]; then
    echo "SKIP: lr-daemon not built (cargo build -p lr-cli)"
    exit 0
fi
command -v ip >/dev/null 2>&1 || {
    echo "SKIP: iproute2 (ip) not installed"
    exit 0
}
command -v nsenter >/dev/null 2>&1 || {
    echo "SKIP: nsenter (util-linux) not installed"
    exit 0
}
unshare -Urn true 2>/dev/null || {
    echo "SKIP: unprivileged user namespaces unavailable - no LDP port 646 bind"
    exit 0
}

# Locate the FRR binaries: system install first, extracted tree second.
FRRDIR=""
for cand in /usr/lib/frr $HOME/opt/frr/root/usr/lib/frr; do
    if [ -x "$cand/ldpd" ] && [ -x "$cand/zebra" ]; then
        FRRDIR="$cand"
        break
    fi
done
[ -n "$FRRDIR" ] || FRRDIR=""

REPO=$(pwd)
export REPO BIN FRRDIR

exec unshare -Urn -m bash -euo pipefail <<'INNER'
cd "$REPO"
OUT=/tmp/lr_ldp_md5_interop
rm -rf "$OUT"; mkdir -p "$OUT/vty"

wait_log() { # <file> <pattern> [timeout-seconds]
    local file=$1 pat=$2 tmo=${3:-20} i
    for ((i = 0; i < tmo * 10; i++)); do
        grep -qF -- "$pat" "$file" && return 0
        sleep 0.1
    done
    echo "-- $file --"
    cat "$file"
    return 1
}

# Negative wait: <seconds> must pass without <pattern> appearing in
# <file>. A wrong-key dial retries every Hello, so a generous window
# makes the negative a real one - the session had every chance.
wait_no_log() { # <seconds> <file> <pattern>
    local tmo=$1 file=$2 pat=$3
    local i
    for ((i = 0; i < tmo * 10; i++)); do
        grep -qF -- "$pat" "$file" && return 1
        sleep 0.1
    done
    return 0
}

# Builds one router pair: two network namespaces joined by a veth
# pair (vethr1 / vethr2). Prints "<r1-holder-pid> <r2-holder-pid>" on
# stdout for the caller to capture; the holder processes keep the
# namespaces alive and the EXIT trap reaps them.
build_pair() {
    ip link add vethr1 type veth peer name vethr2
    unshare -n sleep 300 &
    local r1=$!
    unshare -n sleep 300 &
    local r2=$!
    sleep 0.3
    ip link set vethr1 netns "$r1"
    ip link set vethr2 netns "$r2"
    nsenter -t "$r1" -n ip link set lo up
    nsenter -t "$r2" -n ip link set lo up
    nsenter -t "$r1" -n ip addr add 10.99.1.1/24 dev vethr1
    nsenter -t "$r1" -n ip link set vethr1 up
    nsenter -t "$r2" -n ip addr add 10.99.1.2/24 dev vethr2
    nsenter -t "$r2" -n ip link set vethr2 up
    echo "$r1 $r2"
}

HOLDERS=""
cleanup() {
    for pid in $HOLDERS; do
        kill "$pid" 2>/dev/null || true
    done
    for f in "$OUT"/*.pid; do
        [ -f "$f" ] && kill "$(cat "$f")" 2>/dev/null || true
    done
}
trap cleanup EXIT

# ---------------------------------------------------------------------------
# Phase 1: the same key on both daemons - session + bindings.
# ---------------------------------------------------------------------------
echo "== phase 1: two lr-daemons, the same md5_key =="
read -r R1 R2 < <(build_pair)
HOLDERS="$R1 $R2 $HOLDERS"

nsenter -t "$R1" -n "$BIN" --protocol ldp --router-id 1.1.1.1 \
    --ldp-interface vethr1 --ldp-link-hold 9 --ldp-keepalive 3 \
    --ldp-md5-key alpha \
    --ldp-bind 203.0.113.0/24=24000 \
    --api-socket "$OUT/p1.r1.ctl" >"$OUT/p1.r1.log" 2>&1 &
echo $! >"$OUT/p1.r1.pid"
nsenter -t "$R2" -n "$BIN" --protocol ldp --router-id 2.2.2.2 \
    --ldp-interface vethr2 --ldp-link-hold 9 --ldp-keepalive 3 \
    --ldp-md5-key alpha \
    --ldp-bind 198.51.100.0/24=16 \
    --api-socket "$OUT/p1.r2.ctl" >"$OUT/p1.r2.log" 2>&1 &
echo $! >"$OUT/p1.r2.pid"

wait_log "$OUT/p1.r1.log" "session up peer 2.2.2.2:0" 30
wait_log "$OUT/p1.r2.log" "session up peer 1.1.1.1:0" 30
echo "PASS: the authenticated session established in both directions"

wait_log "$OUT/p1.r1.log" "mapping learned 198.51.100.0/24 label 16" 15
wait_log "$OUT/p1.r2.log" "mapping learned 203.0.113.0/24 label 24000" 15
echo "PASS: the authenticated binding exchange ran in both directions"

kill "$(cat "$OUT/p1.r1.pid")" "$(cat "$OUT/p1.r2.pid")" 2>/dev/null || true

# ---------------------------------------------------------------------------
# Phase 2: a wrong key on the dialing side - the section 2.9.2 refusal.
# The transport-address comparison (RFC 5036 section 2.5.2) makes 10.99.1.2
# the active opener, so r2's dials carry the wrong MAC and r1's armed
# listener drops them with no response. Discovery rides unauthenticated
# UDP, so the adjacency itself stays up - only the TCP gate refuses.
# ---------------------------------------------------------------------------
echo "== phase 2: a wrong key on the dialing side =="
read -r R1 R2 < <(build_pair)
HOLDERS="$R1 $R2 $HOLDERS"

nsenter -t "$R1" -n "$BIN" --protocol ldp --router-id 1.1.1.1 \
    --ldp-interface vethr1 --ldp-link-hold 9 --ldp-keepalive 3 \
    --ldp-md5-key alpha \
    --ldp-bind 203.0.113.0/24=24000 \
    --api-socket "$OUT/p2.r1.ctl" >"$OUT/p2.r1.log" 2>&1 &
echo $! >"$OUT/p2.r1.pid"
nsenter -t "$R2" -n "$BIN" --protocol ldp --router-id 2.2.2.2 \
    --ldp-interface vethr2 --ldp-link-hold 9 --ldp-keepalive 3 \
    --ldp-md5-key beta \
    --ldp-bind 198.51.100.0/24=16 \
    --api-socket "$OUT/p2.r2.ctl" >"$OUT/p2.r2.log" 2>&1 &
echo $! >"$OUT/p2.r2.pid"

# Discovery must still work: the adjacency forms over the plain-UDP
# Hellos (the key protects the session, not the discovery).
wait_log "$OUT/p2.r1.log" "adjacency up peer 2.2.2.2:0" 30
wait_log "$OUT/p2.r2.log" "adjacency up peer 1.1.1.1:0" 30
echo "PASS: the adjacency forms (UDP discovery carries no key)"

if ! wait_no_log 15 "$OUT/p2.r1.log" "session up peer 2.2.2.2:0"; then
    echo "FAIL: a session established against a mismatched key"
    exit 1
fi
if ! wait_no_log 15 "$OUT/p2.r2.log" "session up peer 1.1.1.1:0"; then
    echo "FAIL: a session established against a mismatched key"
    exit 1
fi
# The dialing side sees its dials refused: the armed listener drops the
# MAC-less/wrong-MAC SYN with no response, so the connect times out and
# the retry loop names it. Both daemons stay up the whole window.
wait_log "$OUT/p2.r2.log" "connect to 10.99.1.1 failed" 30
kill -0 "$(cat "$OUT/p2.r1.pid")" 2>/dev/null || {
    echo "FAIL: r1 died during the wrong-key phase"
    exit 1
}
kill -0 "$(cat "$OUT/p2.r2.pid")" 2>/dev/null || {
    echo "FAIL: r2 died during the wrong-key phase"
    exit 1
}
echo "PASS: the mismatched key never establishes a session and both daemons stay up"

kill "$(cat "$OUT/p2.r1.pid")" "$(cat "$OUT/p2.r2.pid")" 2>/dev/null || true

# ---------------------------------------------------------------------------
# Phase 3: FRR ldpd with `neighbor <lsr-id> password`.
# ---------------------------------------------------------------------------
if [ -z "$FRRDIR" ]; then
    echo "SKIP: phase 3 - FRR (ldpd/zebra) not found"
else
    echo "== phase 3: lr-daemon (md5_key) x FRR ldpd (neighbor password) =="

    # The FRR daemons resolve the "frrvty" group when started as root and
    # want a writable /run/frr. Inside the user namespace a mount
    # namespace provides both: bind-mounted /etc/group,/etc/passwd and a
    # tmpfs /run (the ldp_frr.sh harness).
    GROUPFILE=/tmp/lr_ldp_md5_etc_group
    PASSWDFILE=/tmp/lr_ldp_md5_etc_passwd
    cat >"$GROUPFILE" <<'EOF'
frrvty:x:501:root
frr:x:502:root
root:x:0:
EOF
    cat >"$PASSWDFILE" <<'EOF'
root:x:0:0:root:/root:/bin/bash
frr:x:1001:502:frr:/nonexistent:/usr/sbin/nologin
nogroup:x:65534:
EOF
    mount --bind "$GROUPFILE" /etc/group
    mount --bind "$PASSWDFILE" /etc/passwd
    mount -t tmpfs -o size=8m tmpfs /run
    mkdir -p /run/frr

    LDP="$FRRDIR/ldpd"
    ZEBRA="$FRRDIR/zebra"
    LD_LIBRARY_PATH=""
    for libdir in "$FRRDIR/../x86_64-linux-gnu/frr" "$FRRDIR/../x86_64-linux-gnu" "$FRRDIR"; do
        if [ -d "$libdir" ]; then
            LD_LIBRARY_PATH="${LD_LIBRARY_PATH:+$LD_LIBRARY_PATH:}$libdir"
        fi
    done
    export LD_LIBRARY_PATH

    # Never default the vty port into FRR's well-known range
    # (2600-2620): every FRR daemon owns one and `apt-get install frr`
    # starts a system zebra+staticd pair. A squatted port makes ldpd
    # silently skip its own listener.
    VTY_PORT=${VTY_PORT:-26217}

    read -r R1 R2 < <(build_pair)
    HOLDERS="$R1 $R2 $HOLDERS"

    cat >"$OUT/zebra.conf" <<'EOF'
frr version 10
frr defaults traditional
hostname zebra-md5
password zebra
!
line vty
!
EOF
    # FRR's password is keyed by the peer's LSR-id (the `neighbor
    # A.B.C.D password WORD` form, ldp_vty_cmds.c): lr's router-id.
    cat >"$OUT/ldpd.conf" <<EOF
frr version 10
frr defaults traditional
hostname ldpd-md5
password zebra
!
mpls ldp
 router id 10.99.1.2
 neighbor 1.1.1.1 password alpha
 !
 address-family ipv4
  discovery transport-address 10.99.1.2
  !
  interface vethr2
  exit
 !
!
line vty
!
EOF

    nsenter -t "$R2" -n "$ZEBRA" -i "$OUT/zebra.pid" \
        -f "$OUT/zebra.conf" -P 26101 -A 127.0.0.1 -u root -g root \
        --vty_socket "$OUT/vty" --log file:"$OUT/zebra.log" &
    ZEBRA_PID=$!
    sleep 1.5
    nsenter -t "$R2" -n "$LDP" -i "$OUT/ldpd.pid" \
        -f "$OUT/ldpd.conf" -P "$VTY_PORT" -A 127.0.0.1 -u root -g root \
        --vty_socket "$OUT/vty" --log file:"$OUT/ldpd.log" &
    LDPD_PID=$!

    vty_cmd() { # <command>
        nsenter -t "$R2" -n python3 - "$VTY_PORT" "$1" <<'PYEOF'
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

    # The vty must answer as OUR ldpd before the session is expected.
    vty_ok=1
    for i in $(seq 1 40); do
        sleep 0.25
        if vty_cmd "show version" 2>/dev/null | grep -q "ldpd-md5"; then
            vty_ok=0
            break
        fi
        kill -0 "$LDPD_PID" 2>/dev/null || break
    done
    if [ $vty_ok -ne 0 ]; then
        echo "FAIL: ldpd vty did not answer as our instance (ldp-md5 phase 3)"
        tail -15 "$OUT/ldpd.log" 2>/dev/null || true
        exit 1
    fi

    nsenter -t "$R1" -n "$BIN" --protocol ldp --router-id 1.1.1.1 \
        --ldp-interface vethr1 --ldp-link-hold 15 --ldp-keepalive 10 \
        --ldp-md5-key alpha \
        --ldp-bind 203.0.113.0/24=24000 \
        --api-socket "$OUT/p3.r1.ctl" >"$OUT/p3.r1.log" 2>&1 &
    echo $! >"$OUT/p3.r1.pid"

    ok_lr=1
    if wait_log "$OUT/p3.r1.log" "session up peer 10.99.1.2:0" 45; then
        echo "PASS: authenticated session between lr-daemon and FRR ldpd"
        if ! wait_log "$OUT/p3.r1.log" "mapping learned 10.99.1.0/24 label 3" 30; then
            echo "FAIL: lr did not learn FRR's connected-FEC binding"
            ok_lr=0
        fi
    else
        echo "FAIL: lr-daemon did not establish the authenticated session with FRR ldpd"
        ok_lr=0
    fi

    ok_frr=1
    vty_out=""
    for i in $(seq 1 40); do
        vty_out=$(vty_cmd "show mpls ldp binding" 2>/dev/null || true)
        if printf '%s' "$vty_out" | grep -q "203.0.113.0/24"; then
            break
        fi
        sleep 0.5
    done
    if printf '%s' "$vty_out" | grep -q "203.0.113.0/24" \
        && printf '%s' "$vty_out" | grep -q "24000"; then
        echo "PASS: FRR ldpd learned lr's binding (203.0.113.0/24, remote label 24000)"
    else
        echo "FAIL: FRR ldpd did not learn lr's binding"
        ok_frr=0
    fi

    echo "== lr-daemon log (tail) =="
    tail -12 "$OUT/p3.r1.log" || true
    echo "== ldpd log (tail) =="
    tail -8 "$OUT/ldpd.log" 2>/dev/null || true

    kill "$LDPD_PID" "$ZEBRA_PID" 2>/dev/null || true
    [ $ok_lr -eq 1 ] && [ $ok_frr -eq 1 ] || exit 1
fi

echo "PASS: LDP MD5 session auth - right key establishes, wrong key refuses, FRR interoperates"
INNER
