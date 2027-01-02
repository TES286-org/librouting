#!/usr/bin/env python3
"""Runner-relative regression gate for the full-table bench.

The nightly's `bench-real-data` legs run on a shared GitHub runner
whose absolute speed and memory change between host generations, so
an absolute threshold ("converge in under 300 s") cannot tell a
regression from a slower machine. This gate compares lr against
BIRD on the *same* run - same runner, same table, same minute - and
fails when lr's ratio exceeds a generous ceiling:

- **convergence** - lr's convergence time stays within
  `--convergence-ceiling` of BIRD's.
- **memory** - lr's peak and settled RSS stay within
  `--rss-ceiling` of BIRD's.
- **route count** - lr's settled route count equals BIRD's. The
  `mrt diff` leg already compares selected paths; this is the
  sampler-level sanity check.
- **soft reload** - lr's reload-time RSS peak stays within
  `--reload-ceiling` of its own settled RSS: the reload re-dumps
  the table once, so a peak far beyond the converged size means the
  re-dump stopped deduplicating.

The lr/BIRD ratio checks need a table big enough that the table,
not each process's fixed overhead, dominates the numbers: on a
small fixture (the smoke leg's two routes) both sides sit near
their start-up footprint and the RSS ratio measures the runner, not
the code. Runs whose settled route count sits below
`RATIO_TABLE_FLOOR` keep the route-count and soft-reload checks and
skip the convergence and memory ratios with a printed note.

The ceilings default to values with headroom for same-run noise.
The ratios compare two processes on one machine, so the noise is a
few percent rather than multiples. Each ceiling can be overridden per
run with `--convergence-ceiling`, `--rss-ceiling` and
`--reload-ceiling`; the nightly exports the same values it prints. A
breach names the ceiling, both sides of the ratio and the factor it
exceeded.

Usage:
    regression_gate.py --reload-dir <dir> lr:<series> bird:<series>

Exits 0 when every ratio holds, including a run without the BIRD
reference because the ratios need numbers to compare against, 1 on a
breach, 2 on usage errors.
"""

from __future__ import annotations

import argparse
import json
import sys
from pathlib import Path

from compare_report import load_series, metrics

# Default ceilings. Chosen with an order of magnitude of headroom
# over the observed ratios (lr converges faster than BIRD on the
# full table and settles in the same memory class): the gate exists
# to catch "an order worse", not to race the reference.
DEFAULT_CONVERGENCE_CEILING = 3.0
DEFAULT_RSS_CEILING = 3.0
DEFAULT_RELOAD_CEILING = 3.0

# Settled route count below which the lr/BIRD ratios compare fixed
# process overhead instead of table behaviour: the smoke fixture
# (two routes) and local replays sit here, where both processes are
# within a few MB of their start-up footprint and the ratio moves
# with the runner. Full-table legs carry six or seven digits of
# routes. The route-count equality and soft-reload checks still
# apply below the floor.
RATIO_TABLE_FLOOR = 1_000


def reload_summary(reload_dir: Path, label: str) -> dict | None:
    """Read one target's `<label>_reload.json`, `None` when absent."""
    path = reload_dir / f"{label}_reload.json"
    try:
        return json.loads(path.read_text(encoding="utf-8"))
    except (OSError, json.JSONDecodeError):
        return None


def check_ratio(
    name: str,
    subject: float | None,
    reference: float | None,
    ceiling: float,
) -> list[str]:
    """One ceiling check. Returns the failure lines (empty = pass)."""
    if subject is None or reference is None:
        # A missing measurement is not a regression: the sampler's
        # own settlement gate already fails a target that produced
        # no numbers, and a null here means "nothing to compare".
        print(f"  {name}: no measurement (skipped)")
        return []
    ratio = subject / reference if reference > 0 else 0.0
    if ratio > ceiling:
        return [
            f"REGRESSION: {name} = {subject:.0f} vs reference {reference:.0f} "
            f"(ratio {ratio:.2f} exceeds the ceiling {ceiling:.2f})"
        ]
    print(f"  {name}: {subject:.0f} vs reference {reference:.0f} (ratio {ratio:.2f}, ceiling {ceiling:.2f}) - ok")
    return []


def gate(
    subjects: list[tuple[str, dict]],
    reload_dir: Path | None,
    convergence_ceiling: float,
    rss_ceiling: float,
    reload_ceiling: float,
) -> list[str]:
    """Run every check; returns the failure lines (empty = pass)."""
    by_label = {label: summary for label, summary in subjects}
    failures: list[str] = []

    lr = by_label.get("lr")
    bird = by_label.get("bird")
    if lr is None or bird is None:
        # Without the reference the ratios say nothing. A run without
        # BIRD, such as the smoke legs or a local replay, reports the
        # skip and stays green.
        print("gate skipped: needs both an lr and a bird series")
        return []

    lr_routes = lr["routes_final"]
    bird_routes = bird["routes_final"]
    counted = [n for n in (lr_routes, bird_routes) if n is not None]
    small_table = bool(counted) and min(counted) < RATIO_TABLE_FLOOR
    if small_table:
        print(f"small table (fewest settled routes {min(counted)} < {RATIO_TABLE_FLOOR}):")
    else:
        print("full table, same runner:")
    if lr_routes is None or bird_routes is None:
        print("  routes: no measurement (skipped)")
    elif lr_routes != bird_routes:
        failures.append(
            f"REGRESSION: settled route count {lr_routes} != BIRD's {bird_routes}"
        )
    else:
        print(f"  routes: {lr_routes} = BIRD's {bird_routes} - ok")
    if small_table:
        # Both processes sit near their start-up footprint: the
        # ratios below would compare fixed overhead, not the code.
        print("  convergence_s / rss_peak_kb / rss_final_kb: skipped (fixed overhead dominates)")
    else:
        failures += check_ratio(
            "convergence_s", lr["convergence_s"], bird["convergence_s"], convergence_ceiling
        )
        failures += check_ratio(
            "rss_peak_kb", lr["rss_peak_kb"], bird["rss_peak_kb"], rss_ceiling
        )
        failures += check_ratio(
            "rss_final_kb", lr["rss_final_kb"], bird["rss_final_kb"], rss_ceiling
        )

    if reload_dir is not None:
        reload = reload_summary(reload_dir, "lr")
        settled = lr["rss_final_kb"]
        if reload is None or settled is None:
            print("soft reload: no measurement (skipped)")
        else:
            peak = reload["rss_peak_kb"]
            failures += check_ratio("reload_rss_peak_kb", peak, settled, reload_ceiling)

    return failures


def main(argv: list[str]) -> int:
    parser = argparse.ArgumentParser(description=__doc__.splitlines()[0])
    parser.add_argument(
        "--reload-dir",
        type=Path,
        help="directory with per-target reload JSON (the bench report dir)",
    )
    parser.add_argument(
        "--convergence-ceiling",
        type=float,
        default=DEFAULT_CONVERGENCE_CEILING,
        help=f"lr/BIRD convergence ceiling (default {DEFAULT_CONVERGENCE_CEILING})",
    )
    parser.add_argument(
        "--rss-ceiling",
        type=float,
        default=DEFAULT_RSS_CEILING,
        help=f"lr/BIRD RSS ceiling (default {DEFAULT_RSS_CEILING})",
    )
    parser.add_argument(
        "--reload-ceiling",
        type=float,
        default=DEFAULT_RELOAD_CEILING,
        help=f"lr reload-peak/settled-RSS ceiling (default {DEFAULT_RELOAD_CEILING})",
    )
    parser.add_argument("targets", nargs="+", metavar="label:file")
    args = parser.parse_args(argv[1:])

    subjects: list[tuple[str, dict]] = []
    for arg in args.targets:
        if ":" not in arg:
            print(f"error: bad target spec '{arg}' (want label:file)", file=sys.stderr)
            return 2
        label, _, path = arg.partition(":")
        subjects.append((label, metrics(load_series(path))))

    failures = gate(
        subjects,
        args.reload_dir,
        args.convergence_ceiling,
        args.rss_ceiling,
        args.reload_ceiling,
    )
    if failures:
        print()
        for line in failures:
            print(line)
        print(
            "the nightly bench regressed beyond its ceilings - see "
            "comparison.txt and the series files in this artifact"
        )
        return 1
    print("\ngate: every ratio inside its ceiling")
    return 0


if __name__ == "__main__":
    sys.exit(main(sys.argv))
