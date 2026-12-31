# Running the `lr-daemon` reference daemon

`lr-daemon` is the reference daemon built from `crates/lr-cli`. It runs
real BGP, OSPFv2/v3, Babel, LDP and BMP engines over the `lr-router`
pipeline. This page is the narrative guide: getting one peer up,
scaling to many, importing a BIRD or FRR file, combining protocols,
redistributing and aggregating, lifecycle, privilege drop, and the
runtime API socket.

Every flag and every configuration key, with defaults, is in
[lr-daemon-reference.md](lr-daemon-reference.md). Day-2 operations -
the API reply strings, the metrics endpoint, containers - are in
[RUNBOOK.md](RUNBOOK.md). The inspection and operational CLIs are in
[lr-cli.md](lr-cli.md).

`lr-daemon` hand-parses its own `argv` in
`daemon_config::parse_args`, so a stripped container needs no argument
library. It is not a production NOS: BIRD, FRR and OpenBGPD are. Every
library feature reaches the daemon's surface so it can be exercised
end to end.

## Quick start - one BGP peer

```sh
cargo build --release -p lr-cli

# Local AS 64512 (router-id 10.0.0.1) peers with AS 64513 at
# 192.0.2.2:179, originates 203.0.113.0/24, and installs the best
# routes into the kernel FIB.
./target/release/lr-daemon \
    --local-as 64512 --peer-as 64513 --router-id 10.0.0.1 \
    --peer 192.0.2.2:179 --local-address 192.0.2.1 \
    --network 203.0.113.0/24 \
    --install-kernel-routes
```

`--local-as` and `--router-id` are required; without them the daemon
prints `error: --local-as is required` or `error: --router-id is
required`, prints the usage banner and exits 2. RFC 6286 section 2.2
reserves `0.0.0.0` as a BGP Identifier, so the value is rejected with
`router_id 0.0.0.0 is reserved` at the same gate - every FRR or BIRD
peer would refuse the resulting OPEN with Bad BGP Identifier (2/3),
leaving a session that can never come up.

The same shape as a native `.lr` file:

```lr
bgp {
    local_as       64512;
    peer_as        64513;
    router_id      10.0.0.1;
    peer_addr      192.0.2.2:179;
    local_address  192.0.2.1;
    hold_time      90s;
    install_kernel true;
    networks       [203.0.113.0/24];
}
```

```sh
./target/release/lr-daemon --config daemon.lr
```

[`templates/daemon.lr`](../templates/daemon.lr) is the commented
reference config in the native `.lr` DSL. The `.lr` grammar is
specified in [config_dsl_grammar.md](config_dsl_grammar.md). The TOML
subset (`templates/daemon.toml`) does not load - startup, reload and
`config check` refuse it with a one-line error naming the converter;
`lr-daemon config to-dsl daemon.toml > daemon.lr` migrates a file
once. There is no `--config-dump`: `lr-daemon config check <file>`
prints a summary of what a config resolves to without starting the
daemon, and `lr-daemon config to-dsl <file>` prints the equivalent
`.lr` program.

The default eBGP posture is RFC 8212: an external peer with no import or
export policy exchanges nothing, and the daemon says so at startup:

```text
daemon: peer upstream: warning: no import route-map or filter; discarding received routes (RFC 8212)
daemon: peer upstream: warning: no export route-map or filter; announcing nothing (RFC 8212)
```

Attach `import` / `export` route-maps, `import_filter` /
`export_filter`, or run the explicit deviation `--ebgp-policy
accept-all`.

## Multi-peer configuration

Command-line peers are uniform: `--peer ADDR:PORT` is repeatable and
every other per-peer knob comes from `--peer-as` / the `[bgp]` globals.
Per-peer settings need a config file. One `peer` block per remote; every
key inherits the `bgp` block when omitted.

```lr
bgp {
    local_as  64512;
    router_id 10.0.0.1;
}

peer "upstream" {
    remote 192.0.2.2:179;        # outbound: dial this peer
    peer_as 64513;
    import "from-upstream";
    export "to-upstream";
}

peer "customer" {
    address 192.0.2.3;           # listen-only, expected source IP
    peer_as 64514;
    bfd true;
}
```

Things worth knowing before you write one:

- An **inbound** peer (`address`, or an inbound connection matched to an
  outbound peer) needs `--listen ADDR:PORT`; without it startup fails
  with `daemon: peer <name>: inbound peers require --listen` and exit 2.
- A peer with neither `remote` nor `address` is an error:
  `daemon: peer <name>: 'remote' or 'address' is required`.
- A peer without its own `peer_as` inherits the global one. An
  explicit `peer_as = 0` is a parse error - RFC 7607 reserves AS 0,
  and the file loads neither with the value written into it nor with
  the global silently substituted for it. If neither is set:
  `daemon: peer <name>: no peer AS configured (set peer_as or the
  global --peer-as)`.
- For an eBGP outbound peer with no source address the daemon warns that
  egress will keep the received NEXT_HOP, which peers usually reject.
- A peer template (`[peer-template.<name>]` in TOML, `peer-template
  "<name>" { ... }` in the DSL) holds reusable defaults; a peer extends
  one with `extends = "<name>"` / `extends <name>;`. Templates chain,
  per-peer keys win, and an unknown name or a cycle is a startup error.

A peer that can end up with two parallel transports to the same
neighbour - its own dial plus an inbound connection - gets two sessions
sharing one collision group. The router resolves the collision per RFC
4271 section 6.8: the speaker with the higher BGP Identifier keeps its
connection and the loser receives a Cease / Connection Collision
Resolution NOTIFICATION. The daemon announces this at startup:

```text
daemon: peer upstream: bidirectional (remote + listener); collision resolution per RFC 4271 section 6.8 on sessions #1 / #2
```

Any outbound peer counts as bidirectional while a listener is up, not
only a peer that also sets `address`.

## Running BIRD or FRR configuration files

The dialect is recognised from the file's content, so these run
directly:

```sh
./target/release/lr-daemon --config /etc/bird/bird.conf
./target/release/lr-daemon --config /etc/frr/frr.conf

# Force one when auto-detection is ambiguous.
./target/release/lr-daemon --config bird.conf --config-dialect bird
```

`--config-dialect` accepts `bird`, `frr`, `toml` and `lr`. The resolved
dialect is remembered and reused on `SIGHUP` and on the API `reload`
command, so a compat-mode daemon does not break on reload. Unmapped
constructs become startup warnings, in the `config warning: ...` voice;
BGP, OSPFv2, OSPFv3, Babel and BFD stanzas translate to lr's own
stanzas; see [COMPAT.md](COMPAT.md) for the mapping
surface, the `lr:` comment directives and the documented deviations.

`lr-daemon translate bird|frr FILE` performs a best-effort conversion of
such a file into the native `.lr` DSL instead of loading it - the same
rendering compat mode runs, through the one shared emitter. Anything it
cannot map stays behind as an explicit `# UNMAPPED:` comment rather than
being dropped silently.

## Running several protocols in one process

`--protocol PROTO` selects the protocol set. It is repeatable and each
value may carry a comma-separated list, so `--protocol bgp --protocol
ospf` and `--protocol bgp,ospf` are the same request. The accepted names
are `bgp` (the default), `ospf`, `babel`, `bmp` and `ldp`. The config
equivalents are the top-level `protocol = "bgp,ospf"` string and the
`protocols = ["bgp", "ospf"]` array.

Spelling the key - on the command line or in the file - pins the set
exactly. A config that spells nothing gets its protocol set from the
engine content it wires: BGP peers, a listen address, originated
networks or a spelled local AS activate `bgp`; `[[ospf.area]]` /
`[[ospf.interface]]` tables activate `ospf`; `[[babel.interface]]`
tables activate `babel`; `[[ldp.*]]` tables activate `ldp`. A
Babel-only file runs the Babel engine without demanding the router-id
Babel does not need (RFC 8966 section 3.3 derives it from the local address),
and a file wiring both BGP peers and Babel interfaces runs the
multi-protocol supervisor. A config with no engine content keeps the
historical default: a bare `lr-daemon` is a BGP daemon.
`DaemonConfig::protocol_set` in `crates/lr-cli/src/daemon_config.rs`
owns the inference and its marker list.

- A single name takes the classic dedicated-daemon path.
- `bgp`, `ospf` and `babel` combine in one process. The others do not:
  a combination containing `bmp` or `ldp` fails closed with
  `error: --protocol <name> cannot run in a combination (only bgp,
  ospf and babel combine)`, exit 2.
- One process runs one engine thread per protocol against **one**
  `DefaultRouter`, so they share the Loc-RIB. A route learned by any
  engine is visible to all, ordered by administrative distance -
  FRR's defaults: eBGP 20, iBGP and locally originated BGP 200, OSPF
  110, Babel 100 - with withdrawal falling back to the next
  contribution.
- There is one running flag, one ticker and one runtime API socket. The
  API's `status`, `sessions` and `routes` cover every engine.
- Cross-protocol advertisement into BGP is opt-in only. OSPF and Babel
  routes never leak into BGP advertisements without a redistribution
  pipe.
- OSPFv2 and OSPFv3 are separate protocols with separate LSDBs; one
  process runs one of them, chosen by `[ospf] version`.

Startup is gated. Each engine binds its sockets - OSPF raw sockets, the
BGP listener, the Babel UDP pair - and reports readiness. The supervisor
then drops privileges, creates the API socket as the reduced user,
starts the metrics endpoint, and only then releases the engines. If any
engine fails to start, the whole combination aborts with that engine's
exit code and the daemon prints `daemon: multi-protocol startup
aborted`. An engine dying at runtime stops the others gracefully.

The banner names the set:

```text
librouting daemon (lr-daemon)
  protocols:   bgp,ospf (one shared Loc-RIB)
  router-id:   10.0.0.1
  install:     false
  platform:    linux
```

## Redistribution and aggregation

Two cross-protocol tables attach the router-level engines. Both validate
fail closed at startup.

A `redistribute` block installs a redistribution pipe - the BIRD `pipe`
/ FRR `redistribute` equivalent. Routes from `source` that enter the
Loc-RIB are re-originated into `target`:

```lr
redistribute {
    source "ospf";                       # bgp | ospf | ospf3 | babel | static | connected
    target "bgp";                        # bgp | ospf | ospf3
    metric 100;                          # fixed metric override
    tag    65000;                        # OSPF external route tag
    allow  ["10.0.0.0/8"];               # prefix allow-list
}
```

Without `metric` the re-originated route keeps the source metric.
Without `allow` every source route crosses the pipe. `static` (the
operator's `[[static.route]]` table - BIRD `protocol static`, FRR
`ip route`) and `connected` (kernel interface network prefixes the
daemon enumerates via `getifaddrs` - BIRD `protocol direct`, FRR
`redistribute connected`) are both supported as sources: the daemon
installs them into the Loc-RIB via `install_static` / `install_connected`
at startup (and on SIGHUP reload; there is no interface-address watch,
so a hot-plugged address needs a SIGHUP), and the install path pushes
them through any matching pipe. A pipe whose target engine is not in
the protocol set is a startup error naming the missing engine.

An `aggregate` block registers a BGP route aggregate (RFC 4271
section 9.2.2.2). While at least one more-specific route is in the Loc-RIB the
aggregate is originated with a zeroed AS_PATH, ATOMIC_AGGREGATE and
AGGREGATOR; when the last specific disappears it is withdrawn. This is
the BIRD `aggregate` / FRR `aggregate-address` equivalent:

```lr
aggregate {
    prefix "203.0.113.0/24";
}
```

Two optional keys mirror the FRR qualifiers: `summary_only` suppresses
the more-specific routes from the Adj-RIB-Out, and `as_set` builds an
AS_SET segment from the contributing ASes instead of ATOMIC_AGGREGATE.
Any other key is a hard error rather than a silently ignored one. Both
surfaces print one startup line each:

```text
  redistribute: ospf -> bgp metric=100
  aggregate:    203.0.113.0/24 (rfc4271 section 9.2.2.2)
```

Static routes (`[[static.route]]`, or `static { route "..." { ... } }` in
the DSL) are installed into the Loc-RIB at startup with admin distance
1, winning over every dynamic protocol except connected, and print
`  static:      <prefix> via <next-hop> metric=<n>` - without the `via`
part for a blackhole.

## Lifecycle and signals

| Event (Unix) | Windows equivalent | Effect |
| --- | --- | --- |
| `SIGTERM`, `SIGINT` | Ctrl-C / console close, logoff, shutdown | Graceful stop; exit 0 |
| `SIGHUP` | none | Reload the config file |

A graceful stop closes every session with a Cease NOTIFICATION (RFC 4271
section 6.4), gives live session threads a bounded window to flush it, prints
`daemon: shutdown complete` and returns 0. On Unix the daemon logs the
signal number: `daemon: signal 15 received - shutting down`.

`SIGHUP` prints `daemon: SIGHUP received - reloading configuration` and
then each reload line with a `daemon: ` prefix. A parse or validation
error keeps the running configuration and reports it:
`reload: <error> (keeping current config)`. Reload never crashes. A
validation failure applies nothing; the one apply-phase failure (a
BFD bind) leaves that peer down with the reason in the reload report
while the rest of the file is applied.

The reload is atomic per engine and per unit: the fresh file parses,
finalizes and validates against the live state (per-peer auth, every
referenced route-map and filter name, BFD prerequisites, the fresh
router-id parses) before anything is applied. A validation failure keeps
the running configuration entirely unchanged. What reload then re-applies,
per unit:

| Unit | Config | Reload behaviour |
| --- | --- | --- |
| peer | `[[peer]]` added | Sessions created, BFD started when `bfd = true`, connector spawned - other peers' sessions keep running |
| peer | `[[peer]]` removed | Live transports closed with the RFC 4486 section 4.1 Peer De-configured Cease (subcode 3), sessions removed, connector retired, BFD session stopped |
| peer | `[[peer]]` reconfigured | Session-affecting fields (AS, auth, timers, capability set, `bfd`) restart exactly that peer with the Administrative Reset Cease (subcode 4) |
| peer | `shutdown` flag | `true` closes the live sessions with the Administrative Shutdown Cease (subcode 2) and parks the connector; `false` re-arms the same sessions and starts the connector (FRR `neighbor X shutdown`) |
| policy | `[[route-map]]`, `[[prefix-list]]`, `[[as-path-list]]`, `[[community-list]]`, `[[filter]]`, per-peer `import` / `export` / `import_filter` / `export_filter` | Recompiled and swapped in place; sessions re-apply without a bounce - see below |
| origination | `networks` | Added prefixes are originated, removed ones unoriginated |
| origination | `[[bgp.network_route_map]]` | A network whose route-map binding or route-map content changed is re-originated through the fresh route-map |
| data plane | `[[static.route]]` | Added and changed routes installed, removed ones withdrawn |
| data plane | `[[roa]]` | The static ROA layer is replaced wholesale - see below |
| data plane | `[bgp.rpki]` | Cache change re-points, re-syncs or tears down the RTR thread - see below |
| listener | `listen_addr`, inbound session auth, inbound GTSM | One unit per listen address - see below |
| BFD | `[bgp]` BFD timers (`bfd_min_tx_ms` / `bfd_min_rx_ms` / `bfd_multiplier`) | Every session re-points via `BfdSession::update_timers` - both intervals (RFC 5880 section 6.8.3 poll sequences) and the detect multiplier, which rides the next packet each session transmits (section 6.8.4) |
| posture | `ebgp_policy`, `enforce_first_as`, `bestpath_compare_routerid`, `always_compare_med`, `missing_med_as_infinity`, `count_confed_in_path_len`, `prefer_externals`, `compare_igp_metric`, `prefer_next_hop_self`, `graceful_shutdown`, `add_path_max_paths`, `[safety]`, `roa_validate` / `roa_invalid_action` | Re-apply live, one report line per knob that moved - see below |
| BFD | per-peer `bfd` / `bfd_multihop` / `local_address` | A peer restart re-points its session: a session whose supervision key (peer address, local address, mode) is unchanged survives the BGP restart in place; `bfd` turned off, a `bfd_multihop` flip or a re-pointed local address tears the old session down and builds its replacement with the fresh key |
| logging | `[logging]` (and `--log-file`) | The fresh block replays with the `logrotate` contract - see below |
| LDP | `[[ldp.bind]]` (LDP daemon only) | Added / changed FEC-label bindings are advertised to every operational peer via Label Mapping messages; removed ones are withdrawn via Label Withdraw messages (RFC 5036 section 3.5.7 / section 3.5.10). A label change for an existing FEC reaches peers as a withdraw of the old label followed by an advertise of the new one. The kernel MPLS mirror (`[ldp] install_kernel`, Linux only) is updated in lockstep: pop routes for new tail labels are installed, pop routes for removed labels are deleted. |
| LDP restart-required | `[ldp]` keys outside the bind table (timers, `port`, loop detection, label range / `transit_allocation`, graceful restart, transport addresses, `prefer_ipv6`, `install_kernel`), the `[[ldp.interface]]` / `[[ldp.targeted]]` discovery scope, `router_id` | Reported as requiring a restart, one line per changed group: the session timers, the loop-detection limits, the label space, the graceful-restart knobs, the transport addresses, the kernel-install toggle, the discovery scope and the speaker identity all live in engine state the reload cannot re-derive in place. The report compares the fresh file against a snapshot of the file the daemon booted with, so a steady-state SIGHUP over an unedited file stays quiet. |
| OSPF interface | `[[ospf.interface]]` (OSPF daemon, v2 and v3) | One configured interface is one unit. A removal closes its adjacencies, flushes its LSAs (the v2 Network-LSA and Extended-Link LSA; the v3 Link-LSA, Network-LSA and network-referenced Intra-Area-Prefix-LSA) and re-originates the area's Router-LSA without its links - when it was the area's last interface, the area's LSAs flush (MaxAge) and the anchor session closes. An add resolves against the kernel and starts from interface-down. A re-tune updates cost / timers / priority (and the v2 `adj_sid`, the v3 `srv6_end_x*`) in place with the adjacencies kept; a cost change re-originates the Router-LSA. Every other interface's adjacencies keep running |
| OSPF identity | `area` or `network_type` on a kept interface | Unit restart - a Remove + Add pair (the FRR behaviour: nothing about the adjacency survives an area move or a type change) |
| OSPF policy | `[ospf.auth]`, `[ospf] gr_helper` / `helper_grace_cap` | The RFC 2328 section D auth strategy (v3: the RFC 7166 trailer) and the RFC 3623 section 3 / RFC 5187 section 3 helper policy swap in place - new packets carry the fresh strategy, exactly as after a restart |
| OSPF posture | `[ospf] spf_delay_ms` / `spf_hold_ms` / `spf_max_hold_ms` | SPF-run pacing re-arms on the router in place (FRR `timers throttle spf` applies mid-run the same way): a run already pending keeps its due time, the fresh intervals govern every schedule decision after the swap, and the report names both triples. `lrctl status` answers the armed triple (`spf-throttle delay=... hold=... max-hold=...`) |
| OSPF restart-required | `router_id`, `[ospf] srgb / prefix_sids / mapping_server` (v3: `srv6_locator`, `extended_lsas`), `[[ospf.area]]` types, `[ospf] graceful_restart` / `grace_period`, `ospf_version`, `[ospf] sr_receive` (v2) / `srv6_receive` (v3), `gr_state_file` | Reported as requiring a restart - daemon-wide identity or origination surfaces; `ospf_version` selects the v2/v3 engine at dispatch. The reception switches are armed at startup against the full LSDB (a mid-flight flip would miss what the LSDB already holds), and the graceful-restart state file is read at boot |
| Babel interface | `[[babel.interface]]` (Babel daemon) | One resolved interface is one unit. A removal flushes its session (the learned routes leave the Loc-RIB and the other interfaces' re-advertisements) and closes it; an add resolves against the kernel and starts announcing from a fresh source identity (RFC 8966 section 3.3 - a bind failure skips the unit and is retried on the next SIGHUP). A re-tune updates hello / update / rxcost / RTT bounds / `check_link` / `extended_next_hop` / next hops in place with the session kept; the RTT cost parameters and the nominal receive cost re-point the session's link-cost model. Every other interface keeps running |
| Babel identity | `port` or `group` on a kept interface | Unit restart - a Remove + Add pair (the transports reshape) |
| Babel auth | `[[babel.key]]` sets, `[babel]` auth globals | The interface's RFC 8967 auth state rebuilds in place (a fresh outbound Index, RFC 8967 section 3.1 - the same surface a restart produces); peers must be reconfigured in lockstep either way |
| Babel restart-required | interface mode (manual <-> `[[babel.interface]]`), `[babel]` port / group / keys on the manual path, `router_id`, `[babel] import_kernel_routes` | Reported as requiring a restart. A `[babel]` port / group change also restarts every kept interface that inherits it (the identity row above); `import_kernel_routes` is read once by the startup connected-route import |
| daemon | `local_as`, `router_id` | Speaker identity - one daemon-wide unit: every session is closed with the Administrative Reset Cease (subcode 4, the FRR `router bgp <as>` behaviour) and re-added with the fresh identity; the safety net's local AS re-points, the BGP-LS driver is rebuilt when it derives its AS from `local_as`, and the runtime API / metrics identity follows so `lrctl status` and the `lr_info` labels never serve the pre-reload values (BGP daemon) |
| BGP-LS | `[bgp_ls]` | Any edit to the block - the master toggle, the pinned `as_number`, the BGP-LS ID / Instance-ID, the area list - rebuilds the projection driver in place (a `local_as` move rebuilds it too when it derives its AS there): the per-area caches reset, so the next ticker pass republishes the full NLRI set. A disable empties the driver slot; the family leaves the sessions at their next restart (a disable alone does not renegotiate an OPEN) |
| damping | `[damping]` | The import hook's enabled flag flips live; a kept-enabled reload re-points the live table to the fresh tuning (`DampingTable::update_config`) with the figure-of-merit history preserved, and respawns the decay ticker at the reloaded `decay_interval_s`. On a multi-protocol daemon the embedded BGP engine's reload closure applies the same re-sync (the damping controller, the ROA layers, the RTR client and the peer-health table live in the engine, so the supervisor's daemon-wide reload delegates them there) |
| peer health | `[bgp.peer_health] rollout` | Flips the live mode with session state preserved. The BGP engine owns the table in both shapes - standalone and embedded in a multi-protocol daemon (the engine's reload closure re-syncs it) |
| peer health tuning | `[bgp.peer_health]` windows, multipliers, budgets, the EWMA / baseline / dwell knobs | Reported as requiring a restart: the tuning shapes the window state a session entered the table with, so a live re-tune would leave every held window measuring against numbers it was not built with (the rollout flip above is the only live knob) |
| management and startup-only protocol config | `api_socket`, `metrics_addr`, `install_kernel` (the `bgp` block), `kernel { export_filter }`, the `local_address` / `local_address_v6` preferred source, `bmp_target` (where a BGP engine runs - it spawns the sender), `user` / `group`, `protocol` / `protocols`, `[[redistribute]]` / `[[aggregate]]`, `labeled_networks`, `mrt_feed` / `mrt_feed_cap`, `[shutdown]` (mode, drain rate, max wait) | Reported as requiring a restart, one line per changed group: the runtime API listener, the metrics endpoint, the kernel mirror, the BMP sender and the privilege drop are spawned at boot and a reload re-spawns none of them; the protocol set, redistribution pipes, aggregates and locally originated labelled networks are installed once at startup (gated to the engines that consume them: `labeled_networks` only on a BGP engine, pipes/aggregates on BGP, Babel and OSPF). Each daemon diffs the fresh file against a snapshot of the file it booted with (a file-only parse seeded with the running identity, so a CLI flag that set a key never raises a false line), and the diff base stays the startup snapshot - a SIGHUP that still carries the edit reports the line again (the key is still unapplied) |
| everything else | | Reported as needing a restart |

### Reload units in detail

**Policy.** The policy bank recompiles and swaps in place. Sessions
re-apply the inbound policy without a bounce: a peer with
`soft_reconfig_inbound` re-imports from its pre-policy snapshot
through the full import pipeline (RFC 8212 check, safety net, import
hooks), every other peer gets an RFC 2918 ROUTE-REFRESH. The egress
side re-runs for every online session
(`DefaultRouter::soft_reconfig_outbound`, FRR `clear soft out`
semantics): each Adj-RIB-Out is re-derived from the Loc-RIB through
the fresh export pipeline - prior advertisements the new policy no
longer permits are withdrawn, locally originated routes included -
with no session bounce. A session that can do neither inbound
re-application (no refresh capability, no retained pre-policy slice)
is named in the reload report.

**ROA and RPKI.** The static `[[roa]]` layer is replaced wholesale
(on a multi-protocol daemon the BGP engine's reload applies the same
re-sync through the shared store - an unchanged layer stays quiet).
A `[bgp.rpki]` cache address change re-points the RTR client; the
same address re-syncs; removing the `[bgp.rpki] cache` block tears
the live RTR thread down (transport closed, RTR-sourced ROAs
withdrawn, thread exits) - restart the daemon to re-enable RPKI
from a re-added block. Adding a cache to a daemon started without
one reports the same restart requirement: the RTR thread spawns at
startup only, so the reload answers with a receipt instead of
looking applied.

**Listeners.** One unit per listen address (the statement is
repeatable - several addresses serve simultaneously). An added
address binds and arms its fresh socket while the serving sockets
keep running, then attaches it: an add never opens a window without
a listener. A removed address detaches only after every fresh
socket the plan built is serving - when no fresh address serves (a
foreign process holds the fresh port), the removals are skipped and
the previous table keeps serving. A kept address whose armed
identity changed (an auth or GTSM change - the RFC 5082 min-TTL
filter is a socket option on the listener, so a peer restart alone
would leave it stale; or an inbound-gate strictness change - the
gate's source-matching rule is baked into the attach, so a reload
that reshapes the peer set must rebuild it or the accept-any posture
a bare `--listen` startup armed keeps serving) takes the
detach-first path: the old socket closes, the fresh one binds the
same address, and a failure in that window restores the recorded
identity. A fresh address that overlaps a kernel bind slot the same
reload frees (a wildcard-to-specific move reusing the port) closes
the old socket before the retry and restores it on failure. A fresh
table whose inbound peers configure different session auth or
different GTSM hop counts, or whose addresses overlap an address
that keeps serving, refuses the reload before anything is applied -
the same rules startup fails closed over.

**Posture.** The router-global knobs startup sets once re-apply
live, one report line per knob that moved: the setters govern every
import, selection and Add-Path dump after the swap (installed best
paths re-evaluate as routes change), `graceful_shutdown` flips the
RFC 8326 section 3.1/section 4.1 hooks' shared flag in place, the safety net
re-arms from the fresh block (a fresh config with no safety block
removes it), and the RFC 6811 validation hook is replaced in place
-- behind the route-map dispatch - when validation arms, disarms or
changes its invalid action. A bad safety block refuses the reload
before anything is touched.

**Logging.** Every daemon mode replays the fresh `[logging]` block
-- the standard `logrotate` postrotate contract plus level, format,
colour and target changes. A fresh `file = ...` calls `init_logger`,
drops the old fd and opens the new path so the next record lands in
the new file (no in-place rename tracking, no inode games); a fresh
block with no `file` re-opens the live/startup `--log-file` path.
The OSPF / OSPFv3 / LDP / BMP daemons follow the same path on
SIGHUP; when their reload cannot parse or support the fresh config
they still re-open the live destination and report it.

If nothing changed, reload prints `reload: no network changes`. The
reload ends with a per-daemon posture note: the BGP daemon's says peer,
auth, BFD and policy changes are applied per unit, the router-global
posture (RFC 8212, `enforce_first_as`, the bestpath knobs, graceful
shutdown, the safety net, the ROA validation) applies live and
re-evaluates as routes change, and a local AS or router-id change
restarts every session with the fresh identity; the
Babel daemon's says interface-set changes apply per unit and mode,
manual-path and router-id changes require a restart; the multi-protocol
supervisor's covers every registered engine. The OSPF / OSPFv3 / LDP
engines report their own unit diffs in the same stream.

Windows has no `SIGHUP`. Send the runtime API `reload` command over
the pipe with [`lrctl`](lr-cli.md), whose transport is a named-pipe
client on Windows.

## Dropping privileges

`--user NAME` and `--group NAME` (names or numeric ids) drop privileges
after the privileged work is done: bind the listener, arm TCP-MD5,
TCP-AO and GTSM, bind OSPF raw sockets, bind the Babel unicast and
multicast sockets. The daemon then clears
supplementary groups, calls `setgid` and calls `setuid`, and logs
`daemon: privileges dropped (uid=... gid=...)`. A failed drop is fatal - the
process never keeps running as root by accident. This is why port 179
can be held and then released.

`--user` with `--install-kernel-routes` warns at startup that kernel
installs may be denied after the drop. Either grant the reduced user the
route capability or drop `--install-kernel-routes`.

The API socket and the metrics listener are created after the drop, so
their files belong to the reduced user.

## The runtime API socket

`--api-socket PATH` starts a line-oriented management server. On Unix
that is a stream socket at `PATH`; the daemon logs `daemon: runtime API
on <path>` and the file is chmod 0600, so access is limited to the
owning user and to whoever can reach the directory. On Windows `PATH` is
the full pipe name (`\\.\pipe\<name>`) and the pipe's security
descriptor scopes access instead. Creation failure is fatal either way:
an operator who asked for a management socket must not get a daemon
running silently without one.

Connect with `socat - UNIX-CONNECT:/run/lr-daemon.api` or use
[`lrctl`](lr-cli.md), and send one command per line. On Unix the socket
file is unlinked before binding, so a stale file from an unclean
shutdown never blocks startup, and it is unlinked again on `shutdown`
and on thread exit. `lrctl` speaks the same line protocol over the
Windows named pipe: `\\.\pipe\<name>` is a full transport, not a
fallback, so the same commands drive a daemon on either platform.

The command surface is small: `status`, `sessions`,
`sessions directions`, `routes`, `mrt PATH`, `reload`, `shutdown`,
`help` and `quit`. The `sessions` rows are one per neighbour, named by
the configured peer name: a peer that both dials out and accepts
inbound connections carries two sessions (RFC 4271 section 6.8 collision
resolution) and the merged row reports the live one -
`sessions directions` is the per-direction split. The `show ...` family
mirrors the BIRD console: `show status` (extended summary with per-protocol
session counts and memory), `show sessions [directions] [detail]`
(per-neighbour stats - name, direction, transitions, uptime, last
error), `show session <name>` (deep dive for one session, addressed by
the configured name or the numeric handle), `show routes count` (Loc-RIB
grouped by protocol),
`show memory` (process RSS and virtual size), `show roa` (ROA table
dump, BIRD `show roa` parity), `show roa count` (the `show roa` summary
line alone), `show peer-health` (per-session peer-health state),
`show route [prefix] [all] [protocol <name>]` (BIRD `show route`
shape), `show protocols [name]` (one row per BGP neighbour plus the
OSPF/Babel engines), `show ospf [name]` with `neighbors`, `interface`,
`topology`, `state` and `lsadb` subcommands, and `show babel [name]`
with `interfaces`, `neighbors`, `entries` and `routes`. The
`session <target> <op>` family is the write-side complement, taking
the configured name or the numeric handle like every session command:
`session <target> soft-in` re-evaluates the import policy (FRR
`clear ip bgp * soft in`) and `session <target> refresh-in [family]`
sends an RFC 2918 route-refresh request. [RUNBOOK.md](RUNBOOK.md)
documents each command's exact reply string.

`show roa` dumps the merged ROA table (the static `[[roa]]` layer plus
the live RTR cache, deduplicated) with one line per entry. The BGP
daemon populates the store at startup from `[[roa]]` config tables and
keeps it current via the RPKI-RTR client (RFC 8210); other daemon modes
(OSPF/Babel/BMP/LDP) report `roa-total 0` since they have no ROA store.

`--metrics-addr ADDR` starts the Prometheus endpoint, which has its own
exposure story; see [RUNBOOK.md](RUNBOOK.md#prometheus-metrics-endpoint).

## Where to go next

| Goal | Start here |
| --- | --- |
| Every flag and config key | [lr-daemon-reference.md](lr-daemon-reference.md) |
| The API, metrics, containers, failures | [RUNBOOK.md](RUNBOOK.md) |
| BIRD / FRR config mapping | [COMPAT.md](COMPAT.md) |
| `.lr` and filter syntax | [config_dsl_grammar.md](config_dsl_grammar.md) |
| Worked configurations | [examples/](examples/) |
| Verifying against BIRD and FRR | [INTEROP.md](INTEROP.md) |
| Module layout | [lr-cli-internals.md](lr-cli-internals.md) |
| The exchange-plane surface | [research/EXCHANGE-PLANE.md](research/EXCHANGE-PLANE.md) |
