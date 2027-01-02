# Operations runbook

Day-2 operations for `lr-daemon`: lifecycle, the runtime API and its
exact replies, the Prometheus endpoint, containers, and the failures
operators hit. Read it when a session will not come up, when a
script needs to branch on a daemon reply, or when a route is in the RIB
but not in the kernel.

| Task | Authoritative source |
| --- | --- |
| Every flag and config key | [lr-daemon-reference.md](lr-daemon-reference.md) |
| Getting a daemon running | [lr-daemon.md](lr-daemon.md) |
| BIRD / FRR config mapping | [COMPAT.md](COMPAT.md) |
| Interop lab | [INTEROP.md](INTEROP.md) |
| Embedding the library | [tutorial.md](tutorial.md), [ARCHITECTURE.md](ARCHITECTURE.md) |

## Lifecycle

```sh
cargo build --release -p lr-cli
./target/release/lr-daemon --protocol bgp --config /etc/lr/daemon.lr

# Migrating from BIRD 2 or FRR: the daemon reads those files too.
./target/release/lr-daemon --config /etc/bird/bird.conf
./target/release/lr-daemon --config /etc/frr/frr.conf
```

There is no `-c`; the flag is `--config PATH`.

The daemon recognises the dialect from the file's content, and a compat-loaded
config keeps its dialect across reloads. Unmapped constructs and unsupported
protocol stanzas become `config warning: ...` lines at startup (BGP, OSPFv2,
OSPFv3, Babel and BFD stanzas translate to lr's own stanzas);
[COMPAT.md](COMPAT.md) has the surface and the `lr:` comment directives. A TOML
config does not load - see
[lr-daemon-reference.md](lr-daemon-reference.md#configuration-dialects) for the
removal error and the one-line migration.

| Signal (Unix) / event (Windows) | Effect |
| --- | --- |
| `SIGTERM`, `SIGINT` | Graceful: Cease NOTIFICATION per session, RIB torn down, exit 0 |
| `SIGHUP` | Reload - the surfaces below |
| Ctrl-C, console close/logoff/shutdown (Windows) | Graceful shutdown |

Every log record renders as
`<timestamp> <severity> [<component>] <message>` - severity and
component gate per `[logging]` block - so the excerpts below quote the
`<message>` half and name the component it appears under. The shutdown
logs `signal 15 received - shutting down` under `daemon` (the number is
the signal), gives session threads a bounded window to flush their
close NOTIFICATIONs, and the engines end with their `... shutdown
complete` line.

`SIGHUP` logs `SIGHUP received - reloading configuration` under
`daemon`, followed by every reload line logged at info under `daemon`
as `reload: ...`. The reload runs on its own short-lived thread, so the
protocol engines keep their cadence while the configuration file is
read and re-applied; a second `SIGHUP` that arrives before the running
one finishes is coalesced into it (logged under `daemon` as `a reload
is already running - SIGHUP coalesced into it`). Reload re-applies
more than the network list:

```text
reload: originating 203.0.113.0/24
reload: unoriginating 198.51.100.0/24
reload: static 10.0.0.0/8 installed
reload: roa table: 3 inline entries (merged total: 3)
reload: rpki re-sync requested from rpki.example.net:8282
reload: log destination re-opened (SIGHUP)
reload: config warning: line 12: unknown key 'bgp.typo' (ignored)
reload: no network changes
reload: note: peer, auth, BFD and policy changes applied per unit; the router-global posture (RFC 8212, enforce-first-as, bestpath knobs, graceful shutdown, the safety net, the ROA validation) applies live and re-evaluates as routes change; a local AS or router-id change restarts every session with the fresh identity
```

The reload re-applies the networks and static routes, replaces the
`[[roa]]` layer, re-points `[bgp.rpki]`, replays `[logging]` (with the
destination reopen above), and re-applies the LDP `[[ldp.bind]]` table
and the OSPF/Babel interface sets. Peer, policy, auth and BFD changes
apply per unit. The startup-only surfaces - management endpoints, the
protocol set, redistribute/aggregate, `labeled_networks`, Babel
`import_kernel_routes`, `ospf_version` - report restart-required.

The `reload: log destination re-opened (SIGHUP)` line is the standard
`logrotate` postrotate contract: the daemon replays the fresh
`[logging]` block, drops the old fd and opens the fresh `file` path (or,
when the block names no file, re-opens the live `[logging] file` /
startup `--log-file` path), so the next record lands in the new file
the rotation tool left in place. The OSPF / OSPFv3 / LDP / BMP
daemons replay the same block; the BMP collector still reports its full
reload as unsupported, and any daemon whose reload cannot parse the
fresh config falls back to re-opening the live destination.

The last two lines: `reload: no network changes` appears only when
nothing else changed, and the note is always printed. A parse or
validation failure keeps the running configuration and reports
`<subsystem>: <error> (keeping current config)` - the failing
subsystem's name prefixes the line (`ldp: ...`, `ospf: ...`). Damping
follows the `[damping]` block across reloads: removing `enabled = true`
passes the import hook through, re-imports the routes it was holding and
stops the decay thread.

`--user` / `--group` drop privileges after the listening sockets are
bound and the auth is armed. A failed drop is fatal. `--api-socket PATH`
creation failure is fatal too: an operator who asked for a management
socket must not get a daemon running silently without one.

## The runtime API

`--api-socket PATH` serves a line-oriented protocol. On Unix the
daemon binds a stream socket at `PATH` with mode 0600. Connect with
`lrctl`, `socat - UNIX-CONNECT:/run/lr-daemon.api` or `nc -U`.
On Windows, connect with `lrctl` using a named pipe. The daemon
accepts a full pipe name (`\\.\pipe\<name>`) or uses the last
component of `PATH` as the pipe name. On Unix the daemon removes the
socket file before binding and again on `shutdown`.

The default socket path used by `lrctl` is `/run/lr-daemon.api`. The
daemon announces its own path at startup:

```text
<ts> INFO  [api] runtime API on /run/lr-daemon.api
```

### Commands and replies

| Command | Reply |
| --- | --- |
| `status` | Key/value lines (below) |
| `sessions` | One line per neighbour (a bidirectional peer's directions merge) |
| `sessions directions` | One line per session direction |
| `routes` | One line per Loc-RIB path |
| `routes <prefix>` | The paths of exactly that prefix (point read) |
| `mrt PATH` | `mrt-dump <path> records=<n>` |
| `show status` | Extended summary (per-protocol session counts, memory) |
| `show sessions [directions] [detail]` | Per-neighbour stats (name, direction, transitions, uptime, last error) |
| `show session <name>` | Deep dive for one session (name or numeric handle) |
| `show routes count` | Loc-RIB grouped by protocol |
| `show route [prefix] [all] [protocol <name>]` | Best path per prefix (all paths with `all`) |
| `show protocols [name]` | BGP sessions plus OSPF/Babel engines |
| `show ospf [name]` | OSPF summary; `neighbors`, `interface`, `topology`, `state`, `lsadb` subcommands |
| `show babel [name]` | Babel summary; `interfaces`, `neighbors`, `entries`, `routes` subcommands |
| `show memory` | Process RSS and virtual size |
| `show roa` | ROA table dump (BIRD `show roa` parity) |
| `show roa count` | ROA table size |
| `show peer-health` | Per-session peer-health state (rollout tier, flap counters) |
| `session <name> soft-in` | `session <name> soft-in ok re-evaluated=<n>` |
| `session <name> refresh-in [family]` | `session <name> refresh-in ok family=<f>` |
| `reload` | The reload lines above |
| `shutdown` | `shutting down` |
| `shutdown drain` | `drain started (state=draining); use 'shutdown status' to poll` |
| `shutdown status` | `state=<running or draining or drained> remaining=<n>` |
| `shutdown abort` | `drain aborted (was <s>, now running); <n> routes still queued` |
| `help` | The command list |
| `quit` | Closes the connection, no reply |

A real transcript:

```text
> status
version <version>
local-as 64512
peer-as 64513
router-id 10.0.0.1
config /etc/lr/daemon.lr
config-dialect lr
uptime-secs 42
sessions 1
rib-entries 1
> sessions
#1 name=transit-a direction=in kind=bgp local-as=64512 peer-as=64513 state=Established established=true peer-id=10.0.0.2 hold-time=90 adj-rib-in=1 updates-rx=2 updates-tx=2
> routes
203.0.113.0/24 via 192.0.2.1 proto=Bgp metric=0 path-id=0 as-path=64513 origin=igp
> mrt /tmp/rib.mrt
mrt-dump /tmp/rib.mrt records=1
> reload
reload: no network changes
reload: note: peer, auth, BFD and policy changes applied per unit; a local AS or router-id change restarts every session with the fresh identity
> shutdown
shutting down
```

`status` always prints `version`, `local-as`, `peer-as`, `router-id`,
`config` (`(none)` when no file was loaded), `config-dialect` (the
dialect the loaded file was written in), `uptime-secs`, `sessions` and
`rib-entries`, then any protocol-specific lines the running engines
registered.

`sessions` renders one row per neighbour: a peer that both dials out
and accepts inbound connections carries two sessions for as long as
RFC 4271 section 6.8 takes to resolve the collision, and the losing direction
stays registered forever after - the merged row reports the live
direction only, so the permanent `Idle` / `Active` of the loser is not
mistaken for a down peer. `sessions directions` splits every pair
apart, one row per direction, for the deep-dive case.

Every row uses one fixed shape:
`#<handle> name=<name> direction=<out|in> kind=<kind> local-as=<as>
peer-as=<as> state=<state> established=<bool> peer-id=<id>
hold-time=<n> adj-rib-in=<n> updates-rx=<n> updates-tx=<n>`. `<handle>`
is the live session's numeric handle - the target the `session <target>`
write ops and `show session <target>` act on; `<name>` is the
configured peer name (explicit `name`, else `remote`, else the expected
inbound `address`) and is the stable identifier across reconnects and
reloads - BIRD's `show protocols <name>` selector. Sessions the daemon
did not pair (OSPF, Babel, or a peer added outside the registry) carry
a `kind<handle>` fallback name and no `direction` field. A session
without a peer identifier prints `peer-id=-`. With the
`exchange-plane` feature enabled, a session carrying records gets one
extra indented line.

Every command that takes a session accepts the name or the numeric
handle: `show session transit-a`, `session transit-a soft-in`. A name
matching two neighbours refuses with `error: ambiguous session name
'<name>' (matches #a, #b)`; an unknown target answers
`error: no session with handle or name '<target>'`.

`routes` prints `<prefix> via <next-hop> proto=<Protocol> metric=<n>
path-id=<n>`, using `(none)` when the route has no next hop. A labelled
route - RFC 8277 BGP-LU, RFC 8665 OSPF prefix-SID - appends
`label=<top>`: the MPLS label the kernel mirror installs. `path-id` is
the RFC 7911 Add-Path identifier and is 0 without Add-Path. A BGP row
carrying the well-known path attributes appends them -
`as-path=<list>` (comma-joined, a set braced), `origin=`, `local-pref=`,
`med=`, `communities=` and `large-communities=` (comma-joined) - each
present only when the route carries it, so an operator reads what a
peer advertised straight off the line; rows from OSPF, Babel and
static carry none of them. `routes <prefix>` prints the same line
shape for exactly the named prefix: the Loc-RIB answers through its
exact-prefix point read, so the query costs one seek whatever the
table size, and a prefix the table does not hold replies empty. A
prefix that does not parse replies `error: cannot parse prefix
'<arg>'`.

`mrt PATH` writes the current Loc-RIB as an RFC 6396 `TABLE_DUMP_V2`
file and answers `mrt-dump <path> records=<n>`; a write failure answers
`mrt-dump failed: <error>`. A bare `mrt` (or a path that is only
whitespace) answers `usage: mrt <path>`.

The `show ...` family is the BIRD-style operational surface:
`show status` extends the legacy `status` reply with per-protocol
session breakdown (`kind=<proto> total=<n> established=<n>`) and a
`memory rss-bytes=... vsize-bytes=...` line. `show sessions
[directions] [detail]` renders the same neighbour rows `sessions`
does and extends each row with `transitions=`, `uptime-ms=`,
`last-error=`, `last-error-at-ms=` and
`last-keepalive-rx-ms=`; `uptime-ms` is the age since the most recent
establishment and grows with the daemon's clock, the
`directions` keyword splits the pairs before the extension applies,
and the optional `detail` keyword appends a multi-line block per row,
mirroring BIRD `show protocols all` (the establishment timestamp
itself appears there as `established-at-ms=`). `show session <name>`
(resolving the name or the numeric handle, as every session command
does) is the single-session deep dive;
`show routes count` groups the Loc-RIB by `Route::protocol` (BIRD
`show route count` / FRR `show ip route summary` parity); `show memory`
prints `uptime-secs`, `rss-bytes` and `vsize-bytes`. `show route
[prefix] [all] [protocol <name>]` prints one line per best path
(`all` adds the ranked path set and a `best=` marker); a BGP row ends
with its live path attributes (the same `as-path=` / `origin=` /
`local-pref=` / `med=` / `communities=` tail `routes` carries); `show
protocols [name]` lists BGP sessions and the OSPF/Babel engines. `show
ospf [name]` prints the area table, and its `neighbors`, `interface`,
`topology`, `state` and `lsadb` subcommands expose the adjacency FSM,
interface timers, SPF tree, computed routes and LSA headers. `show
babel [name]` prints interface/neighbour/route counts, and its
`interfaces`, `neighbors`, `entries` and `routes` subcommands expose
the Babel tables. `lrctl` proxies each sub-command verbatim -
`lrctl show` (no sub) maps to `show status`, matching BIRD's shortcut.

The `session <target> <op>` family is the write-side complement to
`show session <target>` - `<target>` is the configured peer name or
the numeric handle, on either platform:

- `session <target> soft-in` - re-run the inbound import pipeline
  against the pre-policy Adj-RIB-In for this session (FRR `clear ip bgp
  * soft in`): the RFC 8212 check, the safety net, then the import
  policy. Returns `session <handle> soft-in ok re-evaluated=<n>` - the
  reply names the resolved handle - where `<n>` is the number of routes
  re-evaluated. Requires `soft_reconfig_inbound` to have been enabled
  on the session before it started; otherwise returns
  `re-evaluated=0` (a no-op rather than an error, matching FRR's
  behaviour).
- `session <target> refresh-in [family]` - send an RFC 2918
  ROUTE-REFRESH request to the peer for the given family (default
  `ipv4-unicast`). Returns
  `session <handle> refresh-in ok family=<f>` on success, or an error
  when the session is not Established, RFC 2918 was not negotiated, or
  the session is not BGP. Recognised family names: `ipv4-unicast`,
  `ipv6-unicast`, `ipv4-multicast`, `ipv4-mpls-vpn`, `ipv6-mpls-vpn`,
  `ipv4-labeled-unicast`, `ipv6-labeled-unicast`.

An unknown command answers `error: unknown command '<x>' (try 'help')`, and a
command line longer than 4096 bytes answers `error: command too long`. The API
thread closes a connection that sends nothing after roughly ten seconds.

### Clients

[`lrctl`](lr-cli.md) is the supported client. It proxies the same
commands - `lrctl status`, `lrctl sessions`, `lrctl routes show
[prefix]`, `lrctl routes dump <path>`, `lrctl show status`, `lrctl show
sessions [detail]`, `lrctl show session <handle>`, `lrctl show routes
count`, `lrctl show route [prefix] [all] [protocol <name>]`, `lrctl show
protocols [name]`, `lrctl show ospf ...`, `lrctl show babel ...`, `lrctl
show memory`, `lrctl show roa [count]`, `lrctl roa list`,
`lrctl roa count`,
`lrctl session <handle> soft-in`, `lrctl session <handle> refresh-in
[family]`, `lrctl neighbor [name]`, `lrctl reload`, `lrctl shutdown`,
`lrctl shutdown drain` / `status` / `abort` - and adds the client-side
`lrctl filter compile <body>`, which needs no daemon. `lrctl` exits 1
when the reply carries an `error:` line, so a script can branch on the
daemon's own verdict.

`lrctl roa list` dumps the merged ROA table (the static `[[roa]]` layer
plus the live RTR cache, deduplicated) with one line per entry:

```text
roa-total 2 static 2 rtr 0
198.51.100.0/24 max-length 26 as 64513 source static
203.0.113.0/24 max-length 24 as 64512 source static
```

The summary line (`roa-total N static S rtr R`) is always present, even
when the daemon has no ROA store (OSPF/Babel/BMP report
`roa-total 0 static 0 rtr 0`). `lrctl roa count` prints the
summary line - the one line a poll script greps.

### Who can connect

On Unix the socket file is created mode 0600 (`bind_owner_only` in
`crates/lr-cli/src/api.rs`, which also checks the connecting peer's
credentials with `SO_PEERCRED`), so only its owner can connect. On
Windows the daemon creates the named pipe with a DACL that grants
connect rights -
generic read/write, the access a client's `CreateFileW` asks for, and
nothing more - to the daemon's own account, `SYSTEM` and the local
Administrators group
(`PipeSecurity` in `crates/lr-cli/src/api_windows.rs`) - not the
Windows default pipe ACL, which grants read access to Everyone and the
anonymous logon. Either way there
is no authentication beyond that and no per-command authorization:
anyone who can open the channel can read the Loc-RIB, write an MRT dump
anywhere the daemon user can write, trigger a reload and stop the
daemon. When `--user` is set, the daemon drops privileges *before*
creating the socket, so the file is owned by the reduced user. Protect
the containing directory accordingly - a world-writable `/run`
subdirectory would let anyone replace the socket before the daemon binds
it.

## Prometheus `/metrics` endpoint

`--metrics-addr ADDR` (or a top-level `metrics_addr`) starts an opt-in
HTTP endpoint serving the Prometheus text exposition format. It is a
hand-rolled HTTP/1.0 responder with no `hyper` or `tokio` dependency.
Bind it to a loopback address: there is no basic-auth and no mTLS, so
scrape security is a reverse proxy's job. Creation failure is fatal.

```sh
./target/release/lr-daemon \
    --local-as 64512 --peer-as 64513 --router-id 10.0.0.1 \
    --listen 127.0.0.1:1179 --network 203.0.113.0/24 \
    --metrics-addr 127.0.0.1:9119
```

```sh
$ curl -s http://127.0.0.1:9119/metrics
# HELP lr_info librouting daemon identity (always 1).
# TYPE lr_info gauge
lr_info{version="<version>",local_as="64512",peer_as="64513",router_id="10.0.0.1",config_path="(none)",config_dialect="lr"} 1
# HELP lr_uptime_seconds Daemon uptime in seconds.
# TYPE lr_uptime_seconds gauge
lr_uptime_seconds 42
# HELP lr_sessions_total Number of configured sessions, by protocol kind and state.
# TYPE lr_sessions_total gauge
lr_sessions_total{kind="bgp",state="Idle"} 1
# HELP lr_established_sessions Number of sessions in the established / Full / Up state, by protocol kind.
# TYPE lr_established_sessions gauge
lr_established_sessions{kind="bgp"} 0
# HELP lr_adj_rib_in_entries Total routes held in Adj-RIB-In across all sessions of each protocol kind.
# TYPE lr_adj_rib_in_entries gauge
lr_adj_rib_in_entries{kind="bgp"} 0
# HELP lr_bgp_updates_total BGP UPDATE messages exchanged per session, by direction. Monotonic across session re-establishment. Deprecated: prefer lr_bgp_messages_total{type="update"}.
# TYPE lr_bgp_updates_total counter
lr_bgp_updates_total{session="1",peer="192.0.2.2",direction="received"} 7
lr_bgp_updates_total{session="1",peer="192.0.2.2",direction="sent"} 5
# HELP lr_rib_entries Number of routes in the Loc-RIB (best-path selection output).
# TYPE lr_rib_entries gauge
lr_rib_entries 1
# HELP lr_roa_entries Number of ROA entries in the live ROA store (static + RTR cache).
# TYPE lr_roa_entries gauge
lr_roa_entries 0
# HELP lr_filter_eval_duration_seconds Filter DSL evaluation latency, by direction and filter name.
# TYPE lr_filter_eval_duration_seconds histogram
lr_filter_eval_duration_seconds_bucket{direction="import",filter="in",le="0.000000100"} 2
...
lr_filter_eval_duration_seconds_sum{direction="import",filter="in"} 0.000003540
lr_filter_eval_duration_seconds_count{direction="import",filter="in"} 7
```

| Metric | Type | Labels |
| --- | --- | --- |
| `lr_info` | gauge, always 1 | `version`, `local_as`, `peer_as`, `router_id`, `config_path`, `config_dialect` |
| `lr_uptime_seconds` | gauge | - |
| `lr_sessions_total` | gauge | `kind`, `state` |
| `lr_established_sessions` | gauge | `kind` |
| `lr_session_up` | gauge, 0/1 | `kind`, `session`, `peer` |
| `lr_session_state_transitions_total` | counter | `kind`, `session`, `peer` |
| `lr_session_adj_rib_in_entries` | gauge | `kind`, `session`, `peer` |
| `lr_session_negotiated_hold_time_seconds` | gauge | `kind`, `session`, `peer` |
| `lr_session_last_keepalive_received_ms` | gauge | `kind`, `session`, `peer` |
| `lr_session_last_error` | gauge, 0/1 | `kind`, `session`, `peer`, `error_kind` |
| `lr_adj_rib_in_entries` | gauge | `kind` |
| `lr_bgp_updates_total` | counter | `session`, `peer`, `direction` |
| `lr_bgp_messages_total` | counter | `session`, `peer`, `type`, `direction` |
| `lr_rib_entries` | gauge | - |
| `lr_rib_entries_by_protocol` | gauge | `protocol` |
| `lr_aggregates_count` | gauge | - |
| `lr_static_routes_count` | gauge | - |
| `lr_originated_routes_count` | gauge | - |
| `lr_roa_entries` | gauge | - |
| `lr_event_bus_published_total` | counter | - |
| `lr_event_bus_dropped_total` | counter | - |
| `lr_process_resident_bytes` | gauge | - (Linux only) |
| `lr_process_virtual_bytes` | gauge | - (Linux only) |
| `lr_filter_eval_duration_seconds` | histogram | `direction`, `filter` |
| `lr_filter_rejects_total` | counter | `direction`, `filter` |

Three blocks are conditional, and a missing series is deliberate:

- `lr_roa_entries` is omitted when the daemon has no ROA store - an
  OSPF-only or Babel-only daemon, or a BGP daemon without
  `roa_validate` and without `[[roa]]` tables.
- `lr_filter_eval_duration_seconds` and `lr_filter_rejects_total` are omitted
  when no filter hooks were registered, which is also what happens without
  `--metrics-addr`. The reject counter is the only scrapeable view of what a
  filter dropped: a `Drop` verdict is silent everywhere else, and the one
  warn line a series emits (the first rejection, with the reason a
  `reject "..."` statement carried) names one sample prefix.
- `lr_bgp_updates_total` is emitted only when at least one BGP session
  exists. Its `peer` label is the configured peer name, remote or
  address, with an `(inbound)` suffix on the RFC 4271 section 6.8 challenger
  session; the `session` label keeps the series unique.

`lr_established_sessions` does emit an explicit `0` for every kind that
has sessions but none established, so an alert joining on `kind` does
not see a missing series.

The histogram counts filter DSL evaluation latency as nanoseconds across
fixed buckets from 100 ns to 10 ms plus `+Inf`, recorded per (direction,
filter) only while the endpoint is configured. The internal
`__roa_validate` filter registers like any user filter.

Everything except `/metrics` is minimal: `GET /` and `GET /metrics/`
return a two-line pointer to `/metrics`, and every other request gets
`404 Not Found`.

## Container deployment

A multi-stage `Dockerfile` at the repo root builds `lr-daemon`, `lr`,
`lrctl` and `liblr_ffi.so` into a `debian:bookworm-slim` runtime image
running as a non-root `lr` user. [docker/README.md](../docker/README.md)
is the deployment guide: image layout, exposed ports, volumes, the size
target, and what the image deliberately omits. Two things it will tell
you that bite in `docker run` lines:

- The image `ENTRYPOINT` is `lr-daemon`, so a sidecar needs
  `--entrypoint lrctl` before the command.
- The daemon's socket lives in a volume so a sidecar can reach it:
  `/run/lr-daemon/api.sock`.

```sh
docker build -t librouting:latest .

# Quick start - single-peer BGP on loopback.
docker run --rm --network host \
    librouting:latest \
    --local-as 64512 --peer-as 64513 --router-id 10.0.0.1 \
    --listen 127.0.0.1:1179 --network 203.0.113.0/24 \
    --api-socket /run/lr-daemon/api.sock \
    --metrics-addr 127.0.0.1:9119

# Production - config file mount. Use the native .lr DSL.
docker run --rm -d \
    --name lr-daemon \
    -p 179:179 -p 9119:9119 \
    -v /etc/lr-daemon/daemon.lr:/etc/lr-daemon/daemon.lr:ro \
    -v lr-daemon-run:/run/lr-daemon \
    librouting:latest \
    --config /etc/lr-daemon/daemon.lr

# Sidecar lrctl - same image, entrypoint overridden.
docker run --rm --volumes-from lr-daemon \
    --entrypoint lrctl \
    librouting:latest \
    --socket /run/lr-daemon/api.sock status
```

## Troubleshooting

**A session establishes but no routes flow in either direction.**
The default eBGP posture is RFC 8212: an external peer with no explicit
import or export policy exchanges nothing. The daemon warns per peer at
startup under `bgp` - `peer <name>: no import route-map or filter;
discarding received routes (RFC 8212)` - and the matching
`announcing nothing` line. Attach route-maps or DSL filters, or run the
explicit `--ebgp-policy accept-all` deviation. iBGP and
confederation-internal sessions are exempt.

**`config warning: line N: unknown key '...' (ignored)` at startup.** Only the
root and `[bgp]` schemas, plus `[[peer]]`, tolerate unknown keys - and they
surface each one as a line-numbered warning so a newer config does not brick an
older daemon. Inside `[ospf]`, `[ldp]`, `[babel]`, `[damping]`, `[bgp.rpki]` and
every policy table an unknown key is a hard error and the daemon exits 2. See
[lr-daemon-reference.md](lr-daemon-reference.md#unknown-keys-warnings-versus-errors).
If the warning names a key you meant to use, it is misspelled.

**`error: the TOML configuration dialect is no longer loadable ...`.**
The TOML spelling does not load. Migrate once with
`lr-daemon config to-dsl daemon.toml > daemon.lr` and switch `--config`
to the `.lr` file. `config to-dsl` refuses a config that produced parse
warnings, because the emitted file would mean less than the input -
fix the warnings first.

**A session is stuck in Connect or Active.**
For outbound peers the daemon retries with backoff. Check the peer
address and port first, then GTSM (`--gtsm` needs the peer to send TTL
255; one extra hop silently kills it), then auth: an MD5 or TCP-AO
mismatch logs `session auth arming failed: ...` under `daemon` before the TCP
handshake completes. The daemon also diagnoses a configured
`local_address` that is not on the kernel's chosen egress interface -
the Windows Strong Host Model symptom, where the session bounces with
Cease / Connection Collision Resolution forever.

**A BGP session flaps between Established and Idle.**
Almost always a hold-timer mismatch or an auth failure. The daemon logs
every session state transition as `session #<n> -> <state>` under `bgp`
(`RouterEvent::PeerStateChange`, printed in
`crates/lr-cli/src/daemon.rs`). A peer that keeps sending
NOTIFICATIONs shows `peer sent NOTIFICATION code=<c> sub=<s> - closing
session` under `router` (emitted by `crates/lr-bgp/src/fsm.rs`);
compare the subcode against RFC 4486. An auth failure instead shows
`session auth arming failed: <error>` under `daemon` before any session
exists. Check the peer's KEEPALIVE cadence against the negotiated hold
time, and `--gtsm` needs TTL 255 from the peer.

**`Protocol not available` when arming TCP-AO.**
The kernel lacks TCP-AO support. There is no workaround on an old
kernel; use MD5 (RFC 2385) or plain TCP with BFD. Inbound connections
with a mismatched auth configuration are rejected fail-closed.

**OSPF or Babel fails to bind raw or multicast sockets.**
OSPF needs raw `IPPROTO_OSPF` sockets (`CAP_NET_RAW`). In CI and in
containers the pattern is a rootless network namespace: `unshare -Urn`
grants the capability inside the new namespace without host root. A
failed multicast join logs `ldp multicast join <group> on <iface>: ...
(link discovery may not receive Hellos on this interface)` under
`ldp`.

**LDP interop scripts print `SKIP: phase 3 (dataplane)`.**
Kernel MPLS is not loaded. `modprobe mpls_router mpls_iptunnel` as host
root, then let the scripts set the per-namespace `platform_labels` and
the per-interface `input` switches.

**Routes are learned but absent from the kernel FIB.**
Kernel installation is opt-in: `--install-kernel-routes` or
`install_kernel = true`. For BGP-LU routes and OSPF prefix-SIDs the
mirror needs the `AF_MPLS` stack; without it only the plain IP routes
install. Linux and BSD need root or the route capability, Windows needs
an elevated console. A failed install logs
`mirror: route install failed for <prefix> via <nh> oif <i>: <err>`
under `osroute` at error severity; the per-route success lines
`route installed <prefix> via <nh>` sit at debug under `rib`
(`--log-target rib=debug` lifts them). Then verify
independently with `lr routes list`. `--user` together with
`--install-kernel-routes` warns under `daemon` - `--user with
--install-kernel-routes: kernel installs may be denied after the
privilege drop` - that warning is usually the answer.

**`event bus dropped N publish(es) ... a subscriber is not keeping up`
under `daemon`.**
The kernel-mirror thread's event queue filled: the Loc-RIB converged
faster than the mirror's per-event kernel I/O could drain, most often
during a full-table reconvergence. The dropped installs and
withdrawals would leave the kernel FIB diverged from the RIB, so the
daemon does not just log: the same counter rise asks the mirror for a
full reconciliation. That pass re-applies every best path, a no-op
where the kernel row already matches, and withdraws what the Loc-RIB
no longer holds. Expect one
`mirror: event bus drops detected - reconciling the kernel FIB
against the Loc-RIB` line under `osroute` and a burst of debug-level
installs. The warning repeats at most once every 30 s while
drops continue; `lr_event_bus_dropped_total` on `/metrics` carries the
cumulative count. Frequent reconciliations mean the mirror cannot keep
up with the churn - filter exports, raise the table's capacity
budget, or move heavier consumers off the bus.

**Reload ignored a peer edit.**
Reload re-applies `networks`, `[[static.route]]`, `[[roa]]` and
`[bgp.rpki]`, and the BGP engine re-applies the peer table per unit:
added, removed and reconfigured `[[peer]]` blocks cost exactly that
peer's sessions (RFC 4486 section 4.1 Cease with the matching subcode),
policy swaps in place (soft reconfiguration / RFC 2918 refresh), and
a `local_as` / `router_id` change is one daemon-wide unit - every
session restarts with the fresh identity. The reload output ends
with a `reload: note:` line naming the per-unit behaviour. When a
peer edit seems ignored, check for a preceding
`reload: ... (keeping current config)` line - a validation failure
(an unknown route-map reference, a bad auth key) keeps the running
configuration unchanged.

**`daemon: peer <name>: bidirectional (remote + listener); collision
resolution per RFC 4271 section 6.8 on sessions #1 / #2`.**
This is normal, not an error: the listener matched an inbound connection
to a peer the daemon also dials, so the router runs two sessions in one
collision group and lets the higher BGP Identifier win. It appears once
per startup. If the peer keeps flapping instead of converging, check the
underlying TCP reachability - a session that keeps losing the collision
has a transport that keeps coming back.

**Route flap damping is suppressing legitimate routes.**
RFC 2439's defaults over-damp (RFC 7196 documents the harm), which is
why damping is off by default. The keys are `[damping]
suppress_threshold` (a figure of merit, not a second count),
`reuse_threshold` and `decay_interval_s`; `additive_incr`,
`upper_limit` and the two decay factors tune the curve. The daemon logs
reactivation as `prefix <prefix> reactivated (FoM decayed below reuse
threshold)` under `damping` once the figure of merit falls back under
the reuse threshold. A reload that drops `enabled = true` turns damping
off: the import hook passes through, the routes it was holding are
re-imported and the decay thread stops.

**Memory grows without bound on a full-table peer.**
Adj-RIB-In dominates for a peer carrying a full table. Turn off
`--soft-reconfig-inbound` if it is on: it retains the pre-policy
Adj-RIB-In per peer, doubling the per-peer cost, and a soft reconfig
then costs a route-refresh instead of a local re-evaluation. Add an
import route-map that rejects unwanted prefixes early - the safety net
and import hooks run before the RIB entry exists - or cap the peer with
`--max-prefixes N`.

**The CPU spikes during a full-table reconvergence.**
A session reset without GR drops every learned prefix at once.
`--graceful-restart SEC` (RFC 4724) keeps the peer's forwarding state
across the restart, `--llgr SEC` (RFC 9494) adds the long-lived stale
variant, and `--bfd` detects the failure before the hold timer lets the
peer start retaining.

**`--max-prefixes` did not tear the session down.**
The default action is `warn`, which only logs. Use
`--max-prefix-action teardown` (or `restart`). An unknown action word
is rejected at parse time - the flag errors out instead of silently
running the `warn` action.

**The MRT dump grows the disk.**
The runtime API `mrt PATH` writes a `TABLE_DUMP_V2` file of the whole
Loc-RIB, so its size tracks the RIB. Rotate it with `logrotate`, write
it to a tmpfs, or dump on demand rather than on a timer.

## Where the verification lives

Session lifecycle and hardening are pinned by
`crates/lr-cli/tests/daemon_*.rs`; the API protocol, the metrics
exposition and the config frontends have unit tests beside their
modules. Cross-vendor behaviour lives in `tests/interop/*.sh` - see
[INTEROP.md](INTEROP.md) for the matrix. When this page and a test
disagree, the test wins and this page gets fixed.
