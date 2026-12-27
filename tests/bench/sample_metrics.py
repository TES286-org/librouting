#!/usr/bin/env python3
"""Sample accepted BGP routes and resident memory until the count settles."""

import argparse
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

from frr_vty import summary

SETTLE_SECONDS = 5


def route_count(kind: str, output: str | bytes) -> int | None:
    if kind == "bird":
        count = re.search(r"^[ \t]+Routes:[ \t]+(\d+) imported,", output, re.M)
        return int(count[1]) if count else None

    reply = json.loads(output)
    if kind == "lr":
        if not isinstance(reply, list):
            return None
        peers = [s for s in reply if s["kind"] == "bgp" and s["established"]]
        count = peers[0]["adj_rib_in"] if len(peers) == 1 else None
        return count if type(count) is int and count >= 0 else None

    family = reply.get("ipv4Unicast", reply)
    peer = family.get("peers", {}).get("127.0.0.1", {})
    count = peer.get("pfxRcd")
    return count if peer.get("state") == "Established" and type(count) is int and count >= 0 else None


def read_routes(kind: str, endpoint: str, timeout: float) -> int | None:
    if kind == "frr":
        return route_count(kind, summary(endpoint, timeout))
    if kind == "lr":
        # Read the established feed peer's count without cloning the Loc-RIB.
        command = ["lrctl", "--socket", endpoint, "--json", "sessions"]
    else:
        command = [
            os.environ.get("BIRDC", "birdc"), "-s", endpoint,
            "show", "protocols", "all", "lrfeed",
        ]
    reply = subprocess.check_output(command, text=True, stderr=subprocess.PIPE, timeout=timeout)
    return route_count(kind, reply)


def resident_kb(pid: int) -> int | None:
    try:
        status = Path(f"/proc/{pid}/status").read_text(encoding="utf-8", errors="replace")
    except FileNotFoundError:
        if Path("/proc").is_dir():
            return None
        return int(subprocess.check_output(["ps", "-o", "rss=", "-p", str(pid)], timeout=2))
    match = re.search(r"^VmRSS:\s*(\d+) kB$", status, re.M)
    return int(match[1]) if match else None


class Settlement:
    def __init__(self, seconds: float, expected: int = 0):
        self.seconds = seconds
        self.expected = expected
        self.routes = None
        self.since = 0.0

    def observe(self, elapsed: float, routes: int | None, rss_kb: int | None) -> bool:
        observed = routes if routes and rss_kb else None
        if observed != self.routes:
            self.routes = observed
            self.since = elapsed
        if observed is None or elapsed - self.since < self.seconds:
            return False
        if self.expected:
            # A mid-import stall must not read as settled: FRR's
            # bgpd throttles input while the route-install work queue
            # drains into zebra, and the accepted-route counter can
            # sit at a partial value for minutes with the import
            # still in flight. Only the expected route count settles.
            return observed == self.expected
        return True


def sample(
    kind: str, pid: int, endpoint: str, series: Path, deadline: float, expected: int = 0
) -> bool:
    start = time.monotonic()
    end = start + deadline
    settlement = Settlement(seconds=SETTLE_SECONDS, expected=expected)
    last_error = "no stable nonzero learned-route count"
    with series.open("w", encoding="utf-8") as samples:
        while (poll_start := time.monotonic()) < end:
            routes = rss = None
            try:
                rss = resident_kb(pid)
                if rss is None:
                    print(f"{kind}: PID {pid} has no resident-memory sample", file=sys.stderr)
                    return False
                routes = read_routes(kind, endpoint, min(5, end - poll_start))
                last_error = "no stable nonzero learned-route count"
            except (
                subprocess.SubprocessError, OSError, ValueError, KeyError, TypeError, AttributeError
            ) as error:
                last_error = str(error)
            elapsed = time.monotonic() - start
            samples.write(json.dumps({"t": elapsed, "routes": routes, "rss_kb": rss}) + "\n")
            samples.flush()
            if elapsed <= deadline and settlement.observe(elapsed, routes, rss):
                return True
            delay = min(poll_start + 1, end) - time.monotonic()
            if delay > 0:
                time.sleep(delay)
    print(
        f"{kind}: deadline expired: {last_error}"
        + (f" (expected {expected} routes, last seen {settlement.routes})" if expected else ""),
        file=sys.stderr,
    )
    return False


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("kind", choices=("lr", "bird", "frr"))
    parser.add_argument("pid", type=int)
    parser.add_argument("series", type=Path)
    parser.add_argument("endpoint")
    parser.add_argument("--deadline", type=int, required=True)
    parser.add_argument(
        "--expected", type=int, default=0,
        help="the route count the feed advertises; settle only on it",
    )
    args = parser.parse_args()
    if args.deadline <= 0:
        parser.error("--deadline must be positive")
    if args.expected < 0:
        parser.error("--expected must not be negative")
    ok = sample(args.kind, args.pid, args.endpoint, args.series, args.deadline, args.expected)
    return 0 if ok else 1


if __name__ == "__main__":
    sys.exit(main())
