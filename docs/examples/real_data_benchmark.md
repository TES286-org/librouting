# Real-data benchmark

Use this guide to replay a public Multi-Threaded Routing Toolkit (MRT)
routing information base (RIB) dump and compare how BGP speakers learn
the same IPv4 routes.

## Run the benchmark

Build the command-line tools on Linux and start the harness.

```sh
cargo build --release -p lr-cli --bin lr --bin lr-daemon --bin lrctl
bash tests/bench/real_data.sh
```

Install BIRD and FRR to include both reference speakers. The harness
runs the BIRD and FRR daemons as foreground children and uses private
control sockets. Each target uses the source daemon's passive peer
slot in turn. The harness waits for the old session to close before
starting the next target.

The harness writes each run to a new directory under `LR_BENCH_OUT`.
It keeps per-target logs and JSON Lines samples, the comparison report,
and the Loc-RIB storage result. A failed public download skips the
replay. A missing explicit input file, a failed enabled target or a
route dump difference fails the run.

| Environment variable | Purpose |
| --- | --- |
| `LR_BENCH_MRT` | Use a local uncompressed MRT dump |
| `LR_BENCH_MRT_URL` | Override the RIPE RIS RRC26 gzip download URL |
| `LR_BENCH_CAP` | Limit the prefixes read. Use `0` for no cap |
| `LR_BENCH_OUT` | Parent for run directories. Defaults to `/tmp/lr_bench` |
| `LR_BENCH_BIN_DIR` | Directory containing `lr`, `lr-daemon`, and `lrctl` |
| `LR_BENCH_PORT` | Source BGP port. Set a free port for parallel runs |
| `LR_BENCH_BIRD_PORT` | BIRD's local BGP port |
| `LR_BENCH_DEADLINE` | Per-target sampling deadline in seconds |
| `LR_BENCH_NO_BIRD` | Skip BIRD when nonempty |
| `LR_BENCH_NO_FRR` | Skip FRR when nonempty |
| `BIRD`, `BIRDC`, `FRR_BGPD` | Override the reference binary paths |

If a reference daemon is absent, the harness runs the available
targets. The nightly benchmark installs both reference daemons. It runs
[the smoke test](../../tests/bench/smoke.sh) before the public replay.
The smoke test sends a local MRT fixture to each speaker and checks that
an enabled FRR process that exits early fails the run.

## Read the comparison

The sampler queries the lr-daemon Loc-RIB's BGP route count, BIRD's
imported routes for the benchmark protocol, and FRR's received-prefix
count for the established benchmark peer. Each enabled target must
report a positive, stable count and resident set size (RSS) before the
deadline. The sampler resets the stability window when the count
changes or a measurement is missing.

| Metric | Definition |
| --- | --- |
| `routes_final` | Final observed count of learned routes |
| `convergence_s` | Time from the start of sampling to the last observed count change |
| `routes_per_sec` | Final route count divided by convergence time |
| `rss_peak_kb` | Highest sampled RSS in KiB |
| `rss_final_kb` | RSS at the final sample in KiB |

The time is an estimate at the sampler's resolution. It includes the
wait for the first routes and excludes the subsequent stability window.
The reported peak uses sampled values.

When BIRD runs, the harness dumps the lr-daemon Loc-RIB and BIRD's
`master4` table while each target is up. `lr mrt diff` compares the
prefixes and path attributes in those dumps. The comparison uses
AS_PATH, next hop, the multi-exit discriminator (MED), and communities.
It skips entries with empty attributes, such as connected routes. See
`mrt_diff.log` in the run directory for the differing prefixes and paths.

## Run the storage benchmark directly

`lr-daemon --mrt-feed` loads the dump with `lr-cli::mrt_feed`. The
loader groups candidates by prefix and ranks them with `BestPath::rank`.
The source advertises the best path over BGP.

`lr bench replay` runs the same loader against an in-process Loc-RIB.
The harness stores its JSON result as `storage.json` using the feed's
prefix limit. Its correctness counters compare the paths in the table
with the ranked sets. The live BIRD comparison checks path attributes
across implementations.

```sh
target/release/lr bench replay --mrt /tmp/bview.mrt --cap 1000
cargo bench -p lr-mrt --bench mrt_replay
```

The Criterion benchmark accepts an uncompressed dump through
`LR_BENCH_MRT` and uses a generated fixture when the variable is unset.
