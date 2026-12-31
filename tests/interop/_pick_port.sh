#!/usr/bin/env bash
# Probe the host for a free TCP port and print it - one port per
# line, count ports for a lab that needs several.
#
# Usage: _pick_port.sh [address] [count]
#        (default 127.0.0.1, count 1)
#
# The interop labs used to pin one fixed port each (PORT=17993 and
# kin). A lab whose daemons bind on the host network namespace holds
# that port only while it runs, but a leftover daemon, BIRD or bgpd
# from a crashed run holds it past its cleanup, and every later lab
# on the same host then fails at its first bind with EADDRINUSE -
# the classic flake a fixed port buys. The picker replaces the fixed
# default: a candidate is free when nothing answers a TCP connect on
# it, so the port the lab binds is free the moment it is chosen.
#
# A loopback connect to a closed port answers with RST immediately
# on every platform the interop suite runs on (Linux, macOS, Windows
# Git-Bash), so the probe cannot hang. A connect that answers marks
# the candidate busy and the walk moves on. When the shell carries no
# /dev/tcp support the probe degrades to the first candidate - an
# unverified pick is still a different port per run, which beats a
# fixed one for the leftover-listener failure mode.
#
# The candidates sit in 16384..32767 - above the privileged range and
# below the ephemeral range Linux (32768..60999), macOS (49152..) and
# Windows (49152..) hand outbound connections, so the probe's own
# connection never competes with the port it tests. $RANDOM seeds the
# start so concurrent runs converge on different candidates; the
# walk steps by 7 (coprime with the window) so two labs that happened
# to seed the same start still fan out.
#
# Several ports in one invocation never repeat: the probe skips the
# candidates it already printed. Ports from separate invocations can
# collide while neither lab has bound yet - the labs pick all their
# ports in one call (or back to back before the first daemon starts),
# and CI runs the labs serially, which keeps that window empty.
set -u

ADDR=${1:-127.0.0.1}
COUNT=${2:-1}

# 16384..32767: 16384 candidates, random start, stride 7.
WINDOW=16384
start=$(( 16384 + ( (RANDOM * 32768 + RANDOM) % WINDOW ) ))
picked=""
printed=0
for (( i = 0; i < WINDOW && printed < COUNT; i++ )); do
    p=$(( 16384 + ( (start - 16384) + i * 7 ) % WINDOW ))
    if (exec 3<>"/dev/tcp/$ADDR/$p") 2>/dev/null; then
        continue # something answers - the port is busy
    fi
    # Space-separated on one line, so both `picked=(...)` (array
    # word-splitting) and `read -r A B C <<<"$(...)"` consume the
    # whole set.
    picked="${picked:+$picked }$p"
    printed=$(( printed + 1 ))
done
if [ "$printed" -lt "$COUNT" ]; then
    echo "_pick_port.sh: no free TCP port on $ADDR (asked for $COUNT, found $printed)" >&2
    exit 1
fi
echo "$picked"
