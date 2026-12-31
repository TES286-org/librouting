#!/usr/bin/env python3
"""Sample a multi-feed target daemon until its table settles.

The target (see multi_feed.sh) learns one feed per configured peer and
runs best-path selection across them. "Settled" means: every session
Established, every session's Adj-RIB-In count and the Loc-RIB's BGP
prefix count unchanged for SETTLE_SECONDS, and the counts inside the
shape the accept-all import policy guarantees - every announced
prefix lands, so the target must hold at least what the largest
source holds, and no more than every source combined.
"""

import argparse
import json
import os
import re
import subprocess
import sys
import time
from pathlib import Path

SETTLE_SECONDS = 5
LOOP_DROP_TOLERANCE = 0.01  # 1% of a feed's prefixes may be AS-loop drops


def lrctl(socket: str, *command: str, timeout: float = 30.0) -> str:
    return subprocess.check_output(
        ["lrctl", "--socket", socket, *command], text=True, timeout=timeout
    )


def sessions(api: str) -> list[dict]:
    return json.loads(lrctl(api, "--json", "sessions"))


def bgp_count(api: str) -> int | None:
    reply = lrctl(api, "show", "routes", "count")
    match = re.search(r"^  proto=bgp routes=(\d+)$", reply, re.M)
    return int(match[1]) if match else None


def memory_kb(pid: int) -> dict | None:
    try:
        status = Path(f"/proc/{pid}/status").read_text(encoding="utf-8", errors="replace")
    except FileNotFoundError:
        return None
    fields = {
        name: int(value)
        for name, value in re.findall(r"^(VmRSS|VmHWM):[ \t]+(\d+) kB$", status, re.M)
    }
    if not fields.get("VmRSS"):
        return None
    return {"rss_kb": fields["VmRSS"], "peak_kb": fields.get("VmHWM", 0)}


def sample(api: str) -> tuple[list[dict], int | None]:
    """One observation: per-session Adj-RIB-In plus the Loc-RIB BGP total."""
    rows = [
        {
            "handle": s["handle"],
            "peer_as": s["peer_as"],
            "established": s["established"],
            "adj_rib_in": s["adj_rib_in"],
            "updates_rx": s["updates_rx"],
        }
        for s in sessions(api)
        if s["kind"] == "bgp"
    ]
    return rows, bgp_count(api)


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("target_api")
    parser.add_argument("report", type=Path)
    parser.add_argument("--deadline", type=int, required=True)
    parser.add_argument("--source-apis", nargs="+", required=True)
    parser.add_argument("--source-ases", nargs="+", type=int, required=True)
    parser.add_argument("--source-pids", nargs="+", type=int, required=True)
    parser.add_argument("--target-pid", type=int, required=True)
    args = parser.parse_args()
    if args.deadline <= 0:
        parser.error("--deadline must be positive")

    feeds = len(args.source_apis)
    source_counts = {}
    for api in args.source_apis:
        count = bgp_count(api)
        if not count or count <= 0:
            if os.environ.get("LR_MULTI_FEED_DEBUG"):
                print(
                    f"raw reply from {api}:\n{lrctl(api, 'show', 'routes', 'count')}",
                    file=sys.stderr,
                )
            print(f"source {api} carries no BGP prefixes", file=sys.stderr)
            return 1
        source_counts[api] = count

    start = time.monotonic()
    end = start + args.deadline
    series = []
    # A state is settled only while the observation itself stops
    # moving: any change to a session count or the Loc-RIB total
    # restarts the window, so a table still filling never settles.
    last_state = None
    stable_since = None
    observation = (None, None)
    while (poll := time.monotonic()) < end:
        try:
            observation = sample(args.target_api)
        except (subprocess.SubprocessError, OSError, ValueError, KeyError) as error:
            print(f"poll failed: {error}", file=sys.stderr)
            observation = (None, None)
        rows, total = observation
        established = sum(1 for r in rows or [] if r["established"])
        series.append(
            {
                "t": poll - start,
                "established": established,
                "adj_rib_in_total": sum(r["adj_rib_in"] for r in rows or []),
                "loc_rib_bgp": total,
            }
        )
        state = (
            tuple(sorted((r["handle"], r["adj_rib_in"]) for r in rows or [])),
            total,
        )
        if state != last_state:
            last_state = state
            stable_since = None
        stable = (
            rows is not None
            and total is not None
            and total > 0
            and len(rows) == feeds
            and all(r["established"] for r in rows)
        )
        if stable:
            if stable_since is None:
                stable_since = poll
            if poll - stable_since >= SETTLE_SECONDS:
                break
        else:
            stable_since = None
        time.sleep(max(0, min(poll + 2, end) - time.monotonic()))
    else:
        print(
            f"deadline expired: {len(series)} samples, last state {observation}",
            file=sys.stderr,
        )
        return 1

    rows, total = observation
    per_session = {r["peer_as"]: r["adj_rib_in"] for r in rows}
    counts = list(source_counts.values())

    failures = []
    if len(rows) != feeds:
        failures.append(f"target reports {len(rows)} BGP sessions, expected {feeds}")
    for api, peer_as, count in zip(
        args.source_apis, args.source_ases, source_counts.values(), strict=True
    ):
        received = per_session.get(peer_as)
        if received is None:
            failures.append(f"no session for AS {peer_as} ({api})")
            continue
        floor = count * (1 - LOOP_DROP_TOLERANCE)
        if received < floor:
            failures.append(
                f"session AS {peer_as} holds {received} of {count} announced prefixes"
            )
    if total < max(counts) * (1 - LOOP_DROP_TOLERANCE):
        failures.append(
            f"target Loc-RIB holds {total} path(s); the largest feed alone carries {max(counts)}"
        )
    if total > sum(counts):
        failures.append(
            f"target Loc-RIB holds {total} path(s), above every feed combined ({sum(counts)})"
        )

    target_mem = memory_kb(args.target_pid)
    source_mems = {}
    for api, pid in zip(args.source_apis, args.source_pids, strict=True):
        memory = memory_kb(pid)
        if memory is None:
            failures.append(f"source pid {pid} has no resident-memory sample")
        source_mems[api] = memory

    # The target exports nothing; a source whose Loc-RIB moved is the
    # reflection loop come back - fail loudly instead of benching a
    # rewritten table.
    for api, count in source_counts.items():
        if bgp_count(api) != count:
            failures.append(
                f"source {api} Loc-RIB changed during the run "
                f"({count} -> {bgp_count(api)})"
            )

    report = {
        "feeds": feeds,
        "source_prefix_counts": {
            api.rsplit("/", 1)[-1]: c for api, c in source_counts.items()
        },
        "target_loc_rib_bgp_paths": total,
        "target_adj_rib_in_total": sum(per_session.values()),
        "target_adj_rib_in_per_session": {str(k): v for k, v in per_session.items()},
        "convergence_s": series[-1]["t"],
        "target_memory": target_mem,
        "source_memory": {
            api.rsplit("/", 1)[-1]: m for api, m in source_mems.items()
        },
        "series_samples": len(series),
        "failures": failures,
    }
    args.report.write_text(json.dumps(report, indent=2) + "\n", encoding="utf-8")
    for failure in failures:
        print(f"FAIL: {failure}", file=sys.stderr)
    return 1 if failures else 0


if __name__ == "__main__":
    sys.exit(main())
