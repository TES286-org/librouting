#!/usr/bin/env python3
"""Measure a live IPv4 inbound BGP refresh on a running benchmark target."""

import argparse
from dataclasses import dataclass
from io import BytesIO
import json
import os
from pathlib import Path
import re
import subprocess
import sys
import time

from frr_vty import query
from sample_metrics import SETTLE_SECONDS, route_count


def lr_reply(endpoint: str, timeout: float, *command: str) -> str:
    return subprocess.check_output(
        ["lrctl", "--socket", endpoint, *command], text=True, timeout=timeout
    )


def lr_handle(endpoint: str, timeout: float) -> str:
    sessions = json.loads(lr_reply(endpoint, timeout, "--json", "sessions"))
    handles = [s["handle"] for s in sessions if s["kind"] == "bgp" and s["established"]]
    if len(handles) != 1:
        raise ValueError(f"expected one established BGP session at {endpoint}")
    return handles[0]


def bird_reply(endpoint: str, timeout: float, *command: str) -> str:
    return subprocess.check_output(
        [os.environ.get("BIRDC", "birdc"), "-s", endpoint, *command],
        text=True, timeout=timeout,
    )


def frr_reply(endpoint: str, timeout: float, command: bytes, *, enable: bool = False) -> bytes:
    response = BytesIO()
    try:
        query(endpoint, command, timeout, response, enable=enable)
    except OSError as error:
        body = response.getvalue().decode(errors="replace").strip()
        raise OSError(f"{error}: {body}" if body else str(error)) from error
    return response.getvalue()


@dataclass(frozen=True)
class LrSession:
    opens: tuple[int, int]
    updates_rx: int
    updates_tx: int
    refresh_rx: int
    refresh_tx: int
    adj_rib_in: int


def lr_session(endpoint: str, handle: str, timeout: float) -> LrSession:
    return parse_lr_session(lr_reply(endpoint, timeout, "show", "session", handle))


def parse_lr_session(reply: str) -> LrSession:
    if not re.search(r"^state Established$", reply, re.M):
        raise ValueError("librouting BGP session left Established")
    routes = re.search(r"^adj-rib-in (\d+)$", reply, re.M)
    if routes is None:
        raise ValueError("librouting reply has no Adj-RIB-In count")
    counters = {
        name: (int(rx), int(tx))
        for name, rx, tx in re.findall(r"([\w-]+) rx=(\d+) tx=(\d+)", reply)
    }
    return LrSession(
        counters["open"], *counters["update"], *counters["route-refresh"], int(routes[1])
    )


@dataclass(frozen=True)
class Target:
    routes: int
    updates: int
    withdrawals: int = 0
    refreshes: int = 0


def bird_target(reply: str) -> Target:
    if not re.search(r"^[ \t]+BGP state:[ \t]+Established[ \t]*$", reply, re.M):
        raise ValueError("BIRD benchmark peer left Established")
    routes = route_count("bird", reply)
    updates = re.search(r"^[ \t]+Import updates:[ \t]+(\d+)", reply, re.M)
    withdrawals = re.search(r"^[ \t]+Import withdraws:[ \t]+(\d+)", reply, re.M)
    if routes is None or updates is None or withdrawals is None:
        raise ValueError("BIRD reply has no IPv4 import counters")
    return Target(routes, int(updates[1]), int(withdrawals[1]))


def frr_target(reply: bytes) -> Target:
    peer = json.loads(reply)["127.0.0.1"]
    if peer["bgpState"] != "Established":
        raise ValueError("FRR benchmark peer left Established")
    routes = peer["addressFamilyInfo"]["ipv4Unicast"]["acceptedPrefixCounter"]
    messages = peer["messageStats"]
    return Target(routes, messages["updatesRecv"], refreshes=messages["routeRefreshRecv"])


def target_status(kind: str, endpoint: str, handle: str, timeout: float) -> Target:
    if kind == "lr":
        session = lr_session(endpoint, handle, timeout)
        return Target(session.adj_rib_in, session.updates_rx, refreshes=session.refresh_rx)
    if kind == "bird":
        return bird_target(bird_reply(endpoint, timeout, "show", "protocols", "all", "lrfeed"))
    return frr_target(frr_reply(endpoint, timeout, b"show bgp neighbors 127.0.0.1 json"))


def request_refresh(kind: str, endpoint: str, handle: str, timeout: float) -> None:
    if kind == "lr":
        reply = lr_reply(endpoint, timeout, "session", handle, "refresh-in", "ipv4-unicast")
        if not reply.startswith(f"session {handle} refresh-in ok "):
            raise ValueError(f"librouting rejected refresh: {reply.strip()}")
    elif kind == "bird":
        reply = bird_reply(endpoint, timeout, "-v", "reload", "in", "lrfeed")
        if not re.search(r"^0015[- ]lrfeed:", reply, re.M):
            raise ValueError(f"BIRD rejected reload: {reply.strip()}")
    else:
        frr_reply(endpoint, timeout, b"clear bgp ipv4 unicast 127.0.0.1 soft in", enable=True)


def memory_kb(proc: Path) -> tuple[int, int]:
    status = (proc / "status").read_text(encoding="utf-8", errors="replace")
    fields = {
        name: int(value)
        for name, value in re.findall(r"^(VmRSS|VmHWM):[ \t]+(\d+) kB$", status, re.M)
    }
    rss, peak = fields.get("VmRSS", 0), fields.get("VmHWM", 0)
    if not 0 < rss <= peak:
        raise ValueError(f"{proc}/status must contain valid VmRSS and VmHWM")
    return rss, peak


def replay_delivered(
    kind: str, source_before: LrSession, source: LrSession, before: Target, after: Target
) -> bool:
    # OPEN counts also detect a reconnect entirely between polls.
    if source.opens != source_before.opens:
        raise ValueError("source BGP session reconnected during refresh")
    requests = source.refresh_rx - source_before.refresh_rx
    if requests not in (0, 1):
        raise ValueError(f"unexpected source Route Refresh request delta: {requests}")
    sent = source.updates_tx - source_before.updates_tx
    if requests != 1 or sent <= 0 or after.routes != before.routes:
        return False
    if kind == "bird":
        # BIRD reports received NLRIs rather than BGP UPDATE messages.
        return (
            after.updates - before.updates >= before.routes
            and after.withdrawals - before.withdrawals >= before.routes
        )
    return (
        after.updates - before.updates == sent
        and after.refreshes - before.refreshes == source.refresh_tx - source_before.refresh_tx
    )


def stable_target(
    status: "callable[[], Target]",
    deadline: float,
    sleep: "callable[[float], None]",
    now: "callable[[], float]",
    settle: float = SETTLE_SECONDS,
) -> Target:
    """The first target status that held unchanged for `settle` seconds.

    `status()` yields one observation per call; `now()` is the clock and
    `sleep(seconds)` waits between polls (the measurement loop below
    injects `time.monotonic` and `time.sleep`; the tests inject fakes).
    Raises ValueError past `deadline`, or when a `status()` call raises
    past its own per-call timeout.
    """
    stable_since = None
    previous = None
    while (poll := now()) < deadline:
        current = status()
        observed = now()
        if current.routes > 0 and current == previous:
            if stable_since is not None and observed - stable_since >= settle:
                return current
        else:
            stable_since = observed  # the value moved (or the first look)
        previous = current
        delay = max(0, min(poll + 1, deadline) - now())
        if delay > 0:
            sleep(delay)
    raise ValueError(
        f"target counters did not stabilize before the refresh; last seen {previous}"
    )


def measure(kind: str, pid: int, endpoint: str, source_api: str, deadline: float) -> dict:
    proc = Path(f"/proc/{pid}")
    end = time.monotonic() + deadline

    def timeout() -> float:
        remaining = end - time.monotonic()
        if remaining <= 0:
            raise TimeoutError("refresh measurement exceeded its deadline")
        return min(5, remaining)

    source_handle = lr_handle(source_api, timeout())
    handle = lr_handle(endpoint, timeout()) if kind == "lr" else ""
    # The before-snapshot waits for the target's own counters to stop
    # moving: the sampler's settle criterion for FRR is the summary's
    # pfxRcd, a different counter from the accepted-prefix counter
    # this measurement polls, and that second counter can still be
    # climbing when the sampler has settled (bgpd throttles input
    # while its route-install queue drains into zebra). A snapshot
    # taken mid-climb can never equal the post-refresh count, so the
    # measurement would time out on a healthy target.
    before = stable_target(
        lambda: target_status(kind, endpoint, handle, timeout()),
        end,
        time.sleep,
        time.monotonic,
    )
    source_before = lr_session(source_api, source_handle, timeout())
    rss_before, _ = memory_kb(proc)
    # Linux procfs resets the process's RSS high-water mark to its current RSS.
    (proc / "clear_refs").write_text("5\n", encoding="ascii")
    start = time.monotonic()
    request_refresh(kind, endpoint, handle, timeout())

    stable_since = None
    source, after = source_before, before
    while (poll := time.monotonic()) < end:
        try:
            source = lr_session(source_api, source_handle, timeout())
            after = target_status(kind, endpoint, handle, timeout())
        except (TimeoutError, subprocess.TimeoutExpired):
            if time.monotonic() < end:
                raise
            break
        observed = time.monotonic()
        if replay_delivered(kind, source_before, source, before, after):
            if stable_since is None:
                stable_since = observed
            if observed - stable_since >= SETTLE_SECONDS and observed < end:
                rss, peak = memory_kb(proc)
                return {
                    "routes_final": after.routes,
                    "rss_before_kb": rss_before,
                    "rss_peak_kb": peak,
                    "rss_final_kb": rss,
                    "settled_s": observed - start,
                    "source_refresh_requests": source.refresh_rx - source_before.refresh_rx,
                    "source_updates_sent": source.updates_tx - source_before.updates_tx,
                }
        else:
            stable_since = None
        time.sleep(max(0, min(poll + 1, end) - time.monotonic()))

    raise TimeoutError(
        f"routes did not settle after a live refresh; source requests "
        f"{source.refresh_rx - source_before.refresh_rx}, source UPDATEs "
        f"{source.updates_tx - source_before.updates_tx}, target before {before}, after {after}"
    )


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("kind", choices=("lr", "bird", "frr"))
    parser.add_argument("pid", type=int)
    parser.add_argument("endpoint")
    parser.add_argument("source_api")
    parser.add_argument("--deadline", type=int, required=True)
    args = parser.parse_args()
    if args.pid <= 0 or args.deadline <= 0:
        parser.error("PID and deadline must be positive")
    try:
        print(json.dumps(measure(args.kind, args.pid, args.endpoint, args.source_api, args.deadline)))
    except (OSError, subprocess.SubprocessError, ValueError, KeyError, TypeError) as error:
        print(f"{args.kind} soft reload: {error}", file=sys.stderr)
        return 1
    return 0


if __name__ == "__main__":
    sys.exit(main())
