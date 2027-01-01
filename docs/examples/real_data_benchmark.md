# Real-data benchmark

Use this guide to replay a public Multi-Threaded Routing Toolkit (MRT)
routing information base (RIB) dump and compare how BGP speakers learn
and refresh the same IPv4 routes.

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
It keeps per-target logs, JSON Lines samples, soft-reload measurements,
the comparison report, the regression gate's verdict, and the Loc-RIB
storage result. A failed download, missing input file, failed enabled
target, route dump difference, or a breached regression gate fails
the run. The harness saves download errors in `fetch.err`. Set
`LR_BENCH_MRT` to replay a local dump offline.

The regression gate is runner-relative: it compares lr's convergence
time and resident memory against BIRD's on the *same* run, so host
generation differences cancel out, and checks that the soft reload's
RSS peak stays within a multiple of the settled table. The ceilings
live in `tests/bench/regression_gate.py` and carry an order of
magnitude of headroom: the gate catches a regression of that size,
not a race against the reference. A run without a BIRD reference
reports the skip and stays green - the ratios need numbers to compare
against.

| Environment variable | Purpose |
| --- | --- |
| `LR_BENCH_MRT` | Use a local uncompressed MRT dump |
| `LR_BENCH_MRT_URL` | Override the RIPE RIS RRC26 gzip download URL |
| `LR_BENCH_CAP` | Prefix limit per address family. Use `0` for no cap - the nightly job replays the whole dual-stack table |
| `LR_BENCH_OUT` | Parent for run directories. Defaults to `/tmp/lr_bench` |
| `LR_BENCH_BIN_DIR` | Directory containing `lr`, `lr-daemon`, and `lrctl` |
| `LR_BENCH_PORT` | Source BGP port. Set a free port for parallel runs |
| `LR_BENCH_BIRD_PORT` | BIRD's local BGP port |
| `LR_BENCH_DEADLINE` | Per-phase deadline in seconds for sampling, soft reload, and FRR snapshot capture |
| `LR_BENCH_READY` | Seconds the source daemon may take to come up. The MRT feed loads before the runtime API binds, so an uncapped full-table dump needs minutes |
| `LR_BENCH_NO_BIRD` | Skip BIRD when nonempty |
| `LR_BENCH_NO_FRR` | Skip FRR when nonempty |
| `BIRD`, `BIRDC`, `FRR_BGPD` | Override the reference binary paths |

If a reference daemon is absent, the harness runs the available
targets. The pull-request and nightly jobs install both reference
daemons and run [the smoke test](../../tests/bench/smoke.sh) with a
local MRT fixture. The nightly job runs the public replay with no
cap - the whole dual-stack table - the Criterion replay bench against
the same resolved dump, and the multi-collector scenario below.
The smoke test checks the memory report and rejects a failed
download, a reload acknowledgment without a BGP request, a changed
FRR path, an enabled FRR process that exits early, and a
multi-collector run that loses a feed.

## Read the comparison

The sampler reads the librouting peer's Adj-RIB-In count, BIRD's imported
routes for the benchmark protocol, and FRR's received-prefix count for
the established benchmark peer. The librouting target accepts the feed
and reads the count without copying its selected paths. Each enabled
target must report a positive, stable count and resident set size (RSS)
before the deadline. The sampler resets the stability window when the
count changes or a measurement is missing.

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

## Measure a live inbound soft reload

After initial convergence, the harness requests an IPv4 BGP Route
Refresh on the established session (RFC 2918 section 4). It uses
`lrctl session <handle> refresh-in ipv4-unicast` for librouting,
`reload in lrfeed` for BIRD, and
`clear bgp ipv4 unicast 127.0.0.1 soft in` for FRR. The targets use
their active import policy. The same source daemon withdraws and
re-advertises routes from the loaded MRT table for each target.

The harness checks the source's Route Refresh and OPEN counters to
verify a request on the same session. It then checks the target's
received BGP UPDATE and refresh counters for librouting and FRR.
BIRD reports received route advertisements and withdrawals instead.
After delivery, the learned route count must match the baseline
through the sampler's stability window. The harness captures the
selected paths after that window.

The sampler records the target's process-wide resident set size (RSS) and resets
its Linux `VmHWM` through `/proc/<pid>/clear_refs` immediately before requesting
the refresh. That sets the start of the peak window. The sampler reads the
high-water mark and RSS when the routes settle. This requires writable Linux
`clear_refs` for each target process. See the
[kernel's procfs documentation](https://docs.kernel.org/6.12/filesystems/proc.html).

Read `<target>_reload.json` or the target's `soft_reload` object in
`comparison.txt`.

| Metric | Definition |
| --- | --- |
| `rss_before_kb` | Target RSS just before resetting the high-water mark, in KiB |
| `rss_peak_kb` | Kernel RSS high-water mark from the reset through settlement, in KiB |
| `rss_final_kb` | Target RSS at settlement, in KiB |
| `routes_final` | Learned routes at settlement |
| `settled_s` | Seconds from the refresh command through the stability window |
| `source_refresh_requests` | Route Refresh requests the source received during the reload |
| `source_updates_sent` | BGP UPDATE messages the source sent during the reload |

## Compare selected paths

The source advertises one ranked path per prefix from the input dump.
Each target receives the same advertisements. The comparison checks
the selected routes on that feed.

The harness dumps the lr-daemon Loc-RIB and BIRD's `master4` table
while each target is up. `lr mrt diff` compares these MRT dumps and
records the result in `mrt_diff.log`.

The harness captures FRR's `show bgp ipv4 unicast detail json` reply
as `frr_target.json`. `lr mrt diff-frr` selects the path marked
`bestpath.overall` for each prefix and compares it separately with
each available MRT dump. Read `frr_mrt_diff.log` for missing prefixes
and different paths. A snapshot error or any difference fails the run.

Both comparisons use AS_PATH, next hop, the multi-exit discriminator
(MED), and standard BGP communities. They ignore MRT entries with
empty attributes, such as connected routes. They compare AS sets as
unordered sets (RFC 4271 section 4.3) and use the same community values for
FRR's display names and the numeric MRT attributes.
Import-time attribute changes appear in the report. For example,
FRR can add `NO_EXPORT` when it receives `BLACKHOLE` (RFC 7999 section 3.2).

## Run the storage benchmark directly

`lr-daemon --mrt-feed` loads the dump with `lr-cli::mrt_feed`. The
loader groups candidates by prefix and ranks them with `BestPath::rank`.
The source advertises the best path over BGP.

`lr bench replay` runs the same loader against an in-process Loc-RIB.
If the loader reads to the end of the file, a partial record fails the
load. A prefix cap stops keeping prefixes once every family present
has reached it, so a capped dual-stack dump still fills both stacks.
The harness stores its JSON result as `storage.json` using the feed's
prefix limit. Its correctness counters compare the paths in the table
with the ranked sets. The live comparisons check path attributes
across implementations.

```sh
target/release/lr bench replay --mrt /tmp/bview.mrt --cap 1000
cargo bench -p lr-mrt --bench mrt_replay
```

The Criterion benchmark accepts an uncompressed dump through
`LR_BENCH_MRT` and uses a generated fixture when the variable is
unset. It measures the library-level storage hot path - parse plus
Loc-RIB install, with no reactor, locks, or API socket - so its
numbers are not comparable with the daemon-pipeline measurements
above; the nightly job points it at the dump the replay resolved to
keep the two on one table.

## Replay several collectors into one target

The single-feed comparison above gives every target one peer's view
of the table.
[`tests/bench/multi_feed.sh`](../../tests/bench/multi_feed.sh) builds
the multi-peer shape a transit router sees: one source daemon per
collector dump, each speaking from its own ASN, all advertising into
a single target daemon that runs best-path selection across the
feeds.

```sh
LR_MULTI_FEED_URLS="<bview url> <bview url> <bview url>" \
    bash tests/bench/multi_feed.sh
```

The default collectors are RIPE RIS Stockholm, New York and
Singapore; `LR_MULTI_FEED_MRTS` feeds local dumps instead. Each
source keeps `LR_MULTI_FEED_CAP` prefixes per family (400 000 by
default - a whole public IPv6 table is around 270 000 prefixes, so
the cap bounds the IPv4 half and the IPv6 half rides whole). The
target imports every feed and exports nothing: a transit router
does not re-advertise learned prefixes back toward the sessions it
learned them from, and with several sources an accept-all export
would build a reflection loop that silently rewrites the sources'
own tables. The run settles when every session is Established and
both the per-session Adj-RIB-In counts and the Loc-RIB total stop
moving, then writes `report.json` with the per-feed counts, the
target's combined Adj-RIB-In and Loc-RIB path totals, convergence
time and per-daemon memory, and fails if a feed lands short of what
its source advertised.

## Feed the table out of BIRD (the reverse leg)

Every leg above feeds its targets from an `lr` source, so a
source-side defect - an attribute set the exporter drops, a route it
silently withholds - short-changes every target symmetrically and
the comparison legs stay clean while routes go missing. The reverse
leg turns the direction around:
[`tests/bench/reverse_feed.sh`](../../tests/bench/reverse_feed.sh)
materializes the dump's prefixes as BIRD static routes through
`lr mrt to-bird`, starts BIRD as the eBGP source, and receives the
table into an `lr-daemon` target.

```sh
BIRD=bird BIRDC=birdc LR_BENCH_MRT=<bview.mrt> \
    bash tests/bench/reverse_feed.sh
```

The run fails if the target's Adj-RIB-In count never reaches the
route count the converter wrote, or if the prefix-set comparison
(`lr mrt diff --prefixes`) finds a prefix in the source's dump the
target's dump lacks - the receive-side gap this leg exists to catch.
Prefixes the target holds beyond the source's are the target's own
connected routes (the source's config carries no kernel routes) and
stay within a host's interface count. `LR_BENCH_CAP` bounds the
per-family prefixes (`0`, the default, keeps the whole dual-stack
table); `LR_REVERSE_DEADLINE` and `LR_REVERSE_BIRD_READY` scale the
target's receive window and BIRD's config-parse window. The report
carries both daemons' route counts and resident-memory readings.
