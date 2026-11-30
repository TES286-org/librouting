#!/usr/bin/env python3
"""Compare route counts, convergence and resident memory for BGP speakers.

Reads one time-series file per BGP speaker and prints a comparison
table. Each input file is the JSONL output of `sample_metrics.py`:

    {"t": <seconds>, "routes": <n>, "rss_kb": <n>}
    ...

The report computes, per speaker:

- **routes_final** — the last non-null route count.
- **convergence_s** — elapsed time of the last observed route-count
  change, including the transition from no routes to the first count.
- **routes_per_sec** — `routes_final / convergence_s` when
  `convergence_s > 0`, else `null`.
- **rss_peak_kb** — the maximum non-null `rss_kb` across the series.
- **rss_final_kb** — the last non-null `rss_kb`.

The report also reads online soft-reload measurements when given
`--reload-dir` and includes them in the table and JSON.

Usage:
    compare_report.py <label1>:<file1> [<label2>:<file2> ...]

Example:
    compare_report.py lr:/tmp/lr_bench/lr.jsonl \\
        bird:/tmp/lr_bench/bird.jsonl \\
        frr:/tmp/lr_bench/frr.jsonl
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path


def load_series(path: str) -> list[dict]:
    """Load a JSONL time-series file. Malformed lines are skipped."""
    out: list[dict] = []
    p = Path(path)
    if not p.is_file():
        return out
    for line in p.read_text(encoding="utf-8").splitlines():
        line = line.strip()
        if not line:
            continue
        try:
            out.append(json.loads(line))
        except json.JSONDecodeError:
            continue
    return out


def metrics(series: list[dict]) -> dict:
    """Compute the comparison metrics from a time-series."""
    if not series:
        return {
            "routes_final": None,
            "convergence_s": None,
            "routes_per_sec": None,
            "rss_peak_kb": None,
            "rss_final_kb": None,
            "samples": 0,
        }

    # Filter to samples with a non-null route count.
    route_samples = [s for s in series if s.get("routes") is not None]
    rss_samples = [s for s in series if s.get("rss_kb") is not None]

    routes_final = route_samples[-1]["routes"] if route_samples else None

    # A target starts with no learned routes. The first positive
    # sample is a change even when it arrives before the first poll.
    convergence_s = None
    previous = 0
    for sample in route_samples:
        if sample["routes"] != previous:
            convergence_s = sample["t"]
            previous = sample["routes"]

    routes_per_sec = None
    if routes_final and convergence_s is not None and convergence_s > 0:
        routes_per_sec = routes_final / convergence_s

    rss_peak_kb = max(
        (s["rss_kb"] for s in rss_samples if s.get("rss_kb") is not None),
        default=None,
    )
    rss_final_kb = rss_samples[-1]["rss_kb"] if rss_samples else None

    return {
        "routes_final": routes_final,
        "convergence_s": convergence_s,
        "routes_per_sec": routes_per_sec,
        "rss_peak_kb": rss_peak_kb,
        "rss_final_kb": rss_final_kb,
        "samples": len(series),
    }


def fmt(v, suffix: str = "") -> str:
    """Format a metric value for the table."""
    if v is None:
        return "-"
    if isinstance(v, float):
        return f"{v:.1f}{suffix}"
    return f"{v}{suffix}"


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument("--reload-dir", type=Path, help="directory with per-target reload JSON")
    parser.add_argument("targets", nargs="+", metavar="label:file")
    args = parser.parse_args(argv[1:])

    targets: list[tuple[str, dict]] = []
    for arg in args.targets:
        if ":" not in arg:
            print(f"error: bad target spec '{arg}' (want label:file)", file=sys.stderr)
            return 2
        label, _, path = arg.partition(":")
        series = load_series(path)
        summary = metrics(series)
        if args.reload_dir is not None:
            reload_path = args.reload_dir / f"{label}_reload.json"
            try:
                reload = json.loads(reload_path.read_text(encoding="utf-8"))
                if reload["routes_final"] != summary["routes_final"]:
                    raise ValueError("the settled counts before and after reload differ")
                before, peak, final = (
                    reload[f"rss_{phase}_kb"] for phase in ("before", "peak", "final")
                )
                if before <= 0 or not 0 < final <= peak:
                    raise ValueError("invalid reload RSS measurements")
                summary["soft_reload"] = reload
            except (OSError, ValueError, KeyError, TypeError) as error:
                print(f"error: {reload_path}: {error}", file=sys.stderr)
                return 1
        targets.append((label, summary))

    # ---- table ----
    headers = ["target", "routes", "convergence", "routes/sec", "rss peak", "rss final", "samples"]
    rows = []
    for label, m in targets:
        rows.append([
            label,
            fmt(m["routes_final"]),
            fmt(m["convergence_s"], "s"),
            fmt(m["routes_per_sec"]),
            fmt(m["rss_peak_kb"], " KB"),
            fmt(m["rss_final_kb"], " KB"),
            str(m["samples"]),
        ])

    # Column widths.
    widths = [max(len(h), max((len(r[i]) for r in rows), default=0))
              for i, h in enumerate(headers)]

    def print_row(cells: list[str]) -> None:
        print("  ".join(c.ljust(widths[i]) for i, c in enumerate(cells)))

    print_row(headers)
    print_row(["-" * w for w in widths])
    for row in rows:
        print_row(row)

    if args.reload_dir is not None:
        print("\nInbound soft reload")
        print("target  RSS before (KiB)  RSS peak (KiB)  RSS settled (KiB)")
        for label, summary in targets:
            reload = summary["soft_reload"]
            print(
                f"{label:<6}  {reload['rss_before_kb']:>16}  "
                f"{reload['rss_peak_kb']:>14}  {reload['rss_final_kb']:>17}"
            )

    # ---- summary ----
    print()
    print("summary:")
    converged = [(label, m) for label, m in targets if m["convergence_s"] is not None and m["routes_final"]]
    if converged:
        fastest = min(converged, key=lambda lm: lm[1]["convergence_s"])
        print(f"  fastest convergence: {fastest[0]} ({fmt(fastest[1]['convergence_s'], 's')})")
        highest_throughput = max(
            (lm for lm in converged if lm[1]["routes_per_sec"] is not None),
            key=lambda lm: lm[1]["routes_per_sec"],
            default=None,
        )
        if highest_throughput:
            print(f"  highest throughput:  {highest_throughput[0]} ({fmt(highest_throughput[1]['routes_per_sec'])} routes/sec)")
    else:
        print("  no target converged (all route counts stayed at 0 or null)")

    # ---- JSON output for the harness to upload ----
    print()
    print("json:")
    print(json.dumps({
        "targets": [
            {"label": label, **m} for label, m in targets
        ]
    }))

    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
