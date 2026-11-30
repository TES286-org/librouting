#!/usr/bin/env python3
"""Sample accepted BGP routes and resident memory until the count settles."""

import argparse
import json
import os
import re
import socket
import subprocess
import sys
import time
from pathlib import Path


def route_count(kind: str, output: str | bytes) -> int | None:
    if kind == "bird":
        count = re.search(r"^[ \t]+Routes:[ \t]+(\d+) imported,", output, re.M)
        return int(count[1]) if count else None

    reply = json.loads(output)
    if kind == "lr":
        if "total" not in reply:
            return None
        learned = [
            entry["routes"]
            for entry in reply.get("by_protocol", [])
            if entry["protocol"] == "bgp"
        ]
        return sum(learned) if all(type(count) is int and count >= 0 for count in learned) else None

    family = reply.get("ipv4Unicast", reply)
    peer = family.get("peers", {}).get("127.0.0.1", {})
    count = peer.get("pfxRcd")
    return count if peer.get("state") == "Established" and type(count) is int and count >= 0 else None


def read_routes(kind: str, endpoint: str, timeout: float) -> int | None:
    if kind == "frr":
        return route_count(kind, frr_summary(endpoint, timeout))
    if kind == "lr":
        command = ["lrctl", "--socket", endpoint, "--json", "routes", "count"]
    else:
        command = [
            os.environ.get("BIRDC", "birdc"), "-s", endpoint,
            "show", "protocols", "all", "lrfeed",
        ]
    reply = subprocess.check_output(command, text=True, stderr=subprocess.PIPE, timeout=timeout)
    return route_count(kind, reply)


def frr_summary(endpoint: str, timeout: float) -> bytes:
    deadline = time.monotonic() + timeout
    with socket.socket(socket.AF_UNIX, socket.SOCK_STREAM) as stream:
        stream.settimeout(timeout)
        stream.connect(endpoint)
        stream.settimeout(max(0, deadline - time.monotonic()))
        stream.sendall(b"show bgp ipv4 unicast summary json\0")
        return read_vty_reply(stream, deadline)


def read_vty_reply(stream: socket.socket, deadline: float) -> bytes:
    # FRR's lib/vty.c vtysh_read appends three NUL bytes and a status
    # byte. Read the whole trailer even when it spans socket reads.
    reply = bytearray()
    while (remaining := deadline - time.monotonic()) > 0:
        stream.settimeout(remaining)
        chunk = stream.recv(4096)
        if not chunk:
            raise OSError("FRR closed the VTY socket before the reply ended")
        reply.extend(chunk)
        end = reply.find(b"\0")
        if end >= 0 and len(reply) - end >= 4:
            if reply[end:] != b"\0\0\0\0":
                raise OSError(f"FRR summary failed: {bytes(reply[:end])!r}")
            return bytes(reply[:end])
    raise TimeoutError("FRR summary reply timed out")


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
    def __init__(self, seconds: float):
        self.seconds = seconds
        self.routes = None
        self.since = 0.0

    def observe(self, elapsed: float, routes: int | None, rss_kb: int | None) -> bool:
        observed = routes if routes and rss_kb else None
        if observed != self.routes:
            self.routes = observed
            self.since = elapsed
        return observed is not None and elapsed - self.since >= self.seconds


def sample(kind: str, pid: int, endpoint: str, series: Path, deadline: float) -> bool:
    start = time.monotonic()
    end = start + deadline
    settlement = Settlement(seconds=5)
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
    print(f"{kind}: deadline expired: {last_error}", file=sys.stderr)
    return False


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("kind", choices=("lr", "bird", "frr"))
    parser.add_argument("pid", type=int)
    parser.add_argument("series", type=Path)
    parser.add_argument("endpoint")
    parser.add_argument("--deadline", type=int, required=True)
    args = parser.parse_args()
    if args.deadline <= 0:
        parser.error("--deadline must be positive")
    return 0 if sample(args.kind, args.pid, args.endpoint, args.series, args.deadline) else 1


if __name__ == "__main__":
    sys.exit(main())
