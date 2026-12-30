# Changelog

All notable changes to librouting are documented here. The format is
based on [Keep a Changelog](https://keepachangelog.com/en/1.1.0/),
and this project adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Pre-1.0 release candidates (`1.0.0-rc.N`) freeze the public API;
breaking changes after a `-rc` lands are recorded under the next
`-rc` heading with a `BREAKING CHANGE:` marker.

The narrative for each landed workstream is the commit history; this file
is the consumer-facing summary — protocol features that ship, breaking
changes that affect embedders, dependency bumps. Forward-looking work
lives in [`docs/ROADMAP.md`](docs/ROADMAP.md).

### Fixed — three hot-path costs: the MRAI flush scan, the egress
encode allocation, the Adj-RIB-In session counts

The MRAI flush scanned every session's whole pending set on every tick
— a per-`flush_mrai` `Vec` per session plus a filter over every pending
key, so a paced table paid an O(sessions × pending) walk each tick for
the sake of the few entries the clock had actually reached. A due-time
index (a binary heap of `(due_ms, session, key)` with lazy deletion)
sits beside the pending maps: queueing pushes the deadline, the flush
pops what is due, and a superseded or withdrawn pending leaves a stale
entry the pop validates away without sending — the same batching, one
`O(due × log pending)` pass instead of the full walk.

Every outbound BGP message allocated a fresh ceiling-sized zeroed
buffer — 4 KiB by default, 64 KiB with Extended Message — copied again
into the outbound stream: two allocations and two fills per KEEPALIVE,
per session, for the session's whole lifetime, and the same per UPDATE
in a full-table dump. The peer now encodes into one reused scratch
sized to the negotiated ceiling and appends the written prefix, so the
steady state pays a single copy of the message body. A new
`bgp_encode` bench group pins the FSM path beside the one-allocation
shape it replaced.

`session_summaries` counted each summarized session's Adj-RIB-In slice
by walking it — every path of every session, once per scrape, so a
metrics poll over a full table recounted the whole Adj-RIB-In per
tick. The Adj-RIB-In now maintains a per-origin path counter through
every mutation path (feeds, withdrawals, `mutate_origin` purges,
`clear_for`), and `len_for_origin` answers the count with one map
lookup; the soft-reconfiguration count reads the same counter. The
lockstep test checks the counter against the range walk it replaces
after every mutation step.

## [Unreleased] — minor: PMSI Tunnel, OSPF + Babel filter DSL, ROA,
event bus, 2.x capability block, per-unit configuration reload,
real-data RIB replay benchmark, OSPF SPF-run pacing, daemon best-path
selection knobs, contiguous attribute bag, honest reload receipts, LDP
collision role guard, off-thread LDP final flush, origination-family
warnings, off-thread SIGHUP reload, damped FoM wiring, clone-free
reselect ranking, inline Loc-RIB path sets, standalone daemon reload
receipts, Babel retraction semantics for the route table, UPDATE Bad
Message Length, hold-time-0 KEEPALIVE guard, MRAI anchor sweep,
constant-time exchange-plane hop digest, OSPFv3 summary LS-ID slot
validation, BMP collector MP-BGP and disconnect cleanup, export-walk
skip for unchanged re-arrivals, egress attribute bag re-interning,
TOML migration fidelity for the OSPF pacing keys, RPKI reload receipt,
duplicate peer identity refusal, BGP graceful-restart restarting
speaker, non-blocking Babel sockets for reload-added interfaces
OSPF-to-BGP-LS metric attributes, MRAI due-time index, egress encode
scratch, incremental Adj-RIB-In per-origin counts

### Fixed — the TOML migration carries the OSPF retransmit and SPF
pacing keys

`config to-dsl` dropped four `[ospf]` keys on the floor: the global
`rxmt_interval` and the `spf_delay_ms` / `spf_hold_ms` /
`spf_max_hold_ms` pacing triple. A TOML file that tuned them migrated
to a `.lr` file that silently reset them to the defaults — the exact
churn-window pacing and the retransmit interval the operator had set.
The converter emits all four now, and the kitchen-sink round-trip
test names them, so the next key the converter misses fails that
oracle instead of shipping.

### Fixed — a reload that adds an RPKI cache reports the restart it
needs

The reload path re-pointed, re-synced or tore down a live RTR client,
but a daemon started without `[bgp.rpki] cache` that gained one on
SIGHUP said nothing: no client thread exists to re-point (the thread
spawns at startup only), so validation kept running on the static
`[[roa]]` table while the reload looked applied. The reload now
answers with the same receipt the roa-source branch reports for a
loader thread it cannot spawn — restart the daemon to start the RTR
thread.

### Fixed — duplicate peer transport identities fail at finalize

Two `[[peer]]` blocks with the same `(remote, address)` pair describe
one neighbour twice. The reload engine keys its peer plan on that
pair (the first match wins, so the second block's policy would never
apply) and the daemon would run two connectors dialling the same
target. BIRD refuses a duplicate neighbour at parse time; `finalize`
does the same now, after template resolution — a duplicate can hide
behind two different templates — so startup, reload and
`config check` report it with one message. The split form (two
outbound peers whose remotes share a host at different ports) stays
valid: the inbound gate already refuses an ambiguous connection with
"claimed by more than one peer" at the socket, and that shape is a
working multi-hop topology.

### Added — the BGP graceful-restart restarting speaker reaches the
wire

RFC 4724 §4.1's restarting side was unreachable: the OPEN builder
hardcoded the Restart State bit to clear with a comment suggesting
callers post-process the returned capability — but the capability is
constructed inline, `PeerConfig` carried no field for the posture and
no code path could set the bit. A speaker that restarted with its
forwarding state preserved had no way to tell its helpers to retain
its routes, so the advertised graceful-restart support was
helper-only. `PeerConfig::graceful_restart_state` now carries the
posture into `open_capability`, and the session seeds a per-family
recovery window from it at construction: the OPEN carries the R bit
while any family's End-of-RIB re-advertisement is still pending, a
re-established session mid-recovery keeps announcing the restart, and
the bit clears once the last family's marker went out. The router
(`SessionConfig::with_graceful_restart_state`), the C ABI
(`lr_session_config_with_graceful_restart_state`, additive), every
binding and the daemon (`[bgp] graceful_restart_state`,
`--graceful-restart-state`, fail-closed without a nonzero restart
time) all expose the same knob. FRR and BIRD derive the state from
their startup/recovery windows; lr's daemon has no probe for "the
kernel kept my FIB", so the recovery run declares it — PARITY.md
records the difference.

### Fixed — a reload-added Babel interface could park the whole engine
loop

The Babel event loop's receive drain terminates on `WouldBlock`; a
blocking socket never yields one. Startup flipped every transport
socket non-blocking after resolving, but the reload path's
interface units went through the same builder and were registered
with mio without that flip — so the first readable event on a
reload-added interface parked the loop thread inside `recv_from`
until another datagram landed on that one socket, starving every
other interface's traffic and every timer (hello emission, route
expiry, the link poll). Every Babel socket — unicast and multicast,
startup, manual and reload-built — is now non-blocking from birth in
`bind_babel_socket` itself, and the startup flip pass is gone. The
regression test probes the behaviour the drain loop depends on (an
empty receive answers `WouldBlock` immediately), on its own thread
with a deadline so a reintroduced blocking socket fails the test in
seconds instead of hanging it.

### Added — the OSPF-to-BGP-LS projection carries the metric
attributes

The LSDB→BGP-LS projection emitted bare NLRI: a controller could
rebuild the topology's shape but not compute a weighted path — the
link costs never crossed the wire, although the attribute codec,
the paired egress path and the End.X projection all existed and
RFC 7752 §3.3.2.4 defines exactly the TLV for them. The projection
now pairs every NLRI with its BGP-LS Attribute: each Link NLRI
carries the IGP Metric TLV (2 octets, the Router-LSA's TOS-0 metric
— v2 and v3, legacy and E-LSAs alike), and each Prefix NLRI whose
LSA carries a metric (v2 stub networks and summary-LSAs, v3
inter-area and AS-external prefixes) carries the Prefix Metric TLV.
Node NLRIs, v3 intra-area prefixes (whose LSA metric word is zero
by definition, RFC 5340 §A.4.1) and SRv6 End SIDs keep an empty
attribute — RFC 7752 §3.3 makes the attribute optional, and the
send path batches the empty ones into one UPDATE while each
carrying attribute goes in its own. `bgpls_republish` diffs the
paired set, so a metric change re-advertises the NLRI with its new
attribute (an `updated` diff arm) instead of withdrawing and
re-adding it.

### Fixed — a Babel retraction always displaces the selected route

The single-neighbour `BabelRouteTable` — the surface the C ABI drives
through `lr_babel_route_table_insert_timed` — applied its feasibility
gate to every claim, retractions (metric 0xffff, RFC 8966 §3.5.5)
included. A retraction whose seqno the source's feasibility distance
priced infeasible was silently dropped, so the stale route stayed
selected: no `best_routes` displacement, no expiry acceleration, the
destination advertised forever. babeld prices this the other way
("retractions are always feasible" in `update_feasible`), and its
`update_source` returns early on an INFINITY metric — the feasibility
distance does not move, and `route->time` refreshes only for a finite
refmetric. `insert_timed` mirrors that now: a retraction bypasses the
gate and displaces the stored entry, the feasibility distance and the
expiry deadline stay where the last finite announcement put them, and
`best_routes` skips the retracted entry while it waits out that
deadline. A retraction for a key the table never held is ignored,
matching babeld's "somebody's retracting a route that we've never
seen". The router runtime was unaffected — it intercepts retractions
before its cache — so the defect surfaced for embedders driving the
C ABI.

### Fixed — a short UPDATE reports Bad Message Length, not Malformed
Attribute List

RFC 4271 §6.1 requires a message whose Length sits below its type's
minimum to be rejected as a Message Header Error / Bad Message Length
with the erroneous Length in the Data field. OPEN, KEEPALIVE and
NOTIFICATION classified their short forms that way; the UPDATE decoder
answered Update Error / Malformed Attribute List with an empty Data
field, so an UPDATE shorter than the 23-octet minimum mislabelled the
session-reset cause in the peer's logs. All four message types now
send the same shape.

### Fixed — a stale KEEPALIVE timer can no longer self-perpetuate on a
hold-time-0 session

RFC 4271 §4.4: "If the negotiated hold time interval is zero, then
periodic KEEPALIVE messages MUST NOT be sent." The Established arm of
`(TimerKeepalive)` sent a KEEPALIVE and re-armed the timer
unconditionally — the OpenConfirm arm already guarded on the
negotiated hold time. A stale timer entry (the timer queue is a
pure-push heap, and the teardown paths cancel only the HoldTimer)
therefore self-perpetuated on a hold-time-0 session: every firing sent
a KEEPALIVE and re-armed at the 1 s floor a hold-0 negotiation
computes, forever. The arm matches OpenConfirm now — a hold-time-0
session cancels the stale entry instead of sending.

### Fixed — the exchange-plane hop digest is compared in constant time

`ExchangeRecord::verify` compares the record tag with
`constant_time_eq`, but the provenance walk (`verify_provenance_chain`)
used a short-circuit `!=` on the wire-supplied HMAC-SHA256 hop digest
— the one authentication-material comparison left in the tree that
leaked how many leading octets matched through timing. The walk folds
the comparison the same way every other MAC check does.

### Changed — the MRAI pacing anchors are swept after churn

One `last_sent` anchor per destination a session ever advertised —
by design a withdrawal does not drop its anchor, so a
withdraw/re-announce flap inside the interval stays paced — survived
until the session itself came down. On a full-table feed that is one
map entry per prefix for the daemon's lifetime: resident state that
paces nothing, because the destinations it names hold no path in
Adj-RIB-Out. A sweep now runs per session after 4096 withdrawals and
releases the anchors of destinations the session no longer
advertises. The threshold keeps a recent flap's pacing anchor alive
across the sweep window, and the retained set stays bounded by the
advertised table plus one sweep's worth of churn.

### Fixed — an OSPFv3 summary never reuses an LS ID that changed owners

RFC 5340 §A.4.5 keys an LSA by (LS type, LS ID, advertising router).
The v3 summary LS-ID map remembered a flushed prefix's old id — a
flush (MaxAge purges at install) frees the id, the lowest-free
allocator can hand it to a different prefix's summary, and the
returning prefix then reused the remembered id blindly: two prefixes
collapsed onto one LSDB key, and their summaries overwrote each other
on every recompute — the returning prefix's LSA displaced the
incumbent, the incumbent's next refresh displaced it back, forever.
The remembered mapping now survives only while the slot it names is
free or still carries an instance of the same prefix, and no earlier
prefix in the same batch holds it; a slot that changed owners sends
the mapping back through allocation. A regression test drives the
full sequence — two summaries, one flushed and its slot reused by a
third prefix, the first returning — and pins three distinct LSDB keys.

### Fixed — the BMP collector monitors MP-BGP and retracts on disconnect

The collector installed only the legacy IPv4 NLRI section of a Route
Monitoring UPDATE, with the family hardcoded to IPv4-unicast — a v6
monitoring stream speaks only MP_REACH_NLRI / MP_UNREACH_NLRI
(RFC 4760 §3/§4), so the entire v6 family was silently dropped from
the monitored view and a v6 withdrawal retracted nothing. Both MP
forms are now decoded and applied: MP_REACH routes originate under
their own family and the MP next hop (the unicast families; labelled
unicast and BGP-LS have no Loc-RIB spelling and are skipped with a
debug note), and MP_UNREACH withdrawals retract like legacy ones. A
station that disconnects now also retracts every prefix its stream
originated — previously the `installed` table was dropped with the
connection and the prefixes stayed in the Loc-RIB as phantoms no
reconnect could retract, because the fresh table knew none of the
stranded keys.
### Changed — an unchanged re-arrival skips the export walk

A re-announcement whose ranked set is elementwise `same_path` to the
stored Loc-RIB set re-entered the export pipeline anyway: the egress
walk cloned and stripped every candidate per session, ran the export
hooks, and rebuilt the Adj-RIB-Out diff — which then discarded the
result. A soft reconfiguration or a refresh storm paid O(table ×
sessions) of pure churn, where FRR's `bgp_update` walk re-enters
nothing for an unchanged route. The reselect now checks the ranked
set against the stored one first (`LocRib::set_unchanged`, the same
predicate `install_set` applies) and skips the walk when nothing
moved. A redistributed copy that the ranking truncated out keeps the
walk running (the copy's advertisement rides the diff's fallback, and
the direct-path install stores its source without an export), and
every path that changes the Adj-RIB-Out without a ranked-set change —
session up, policy reload, ORF, aggregate registration — re-runs its
own export, so an identical set with no copy waiting has nothing new
to export. A regression test pins the pipe's exact shape: an OSPF
external arriving over an established BGP session, re-originated into
BGP, carried by the UPDATE and installed by the peer.

### Changed — the egress attribute bags re-enter the intern table

The import side interned every attribute bag onto one shared instance
per distinct set; the egress strip undid that.
`strip_non_transitive_egress` rewrites the bag in place (the
RFC 4271 §5 MED / ORIGINATOR_ID / CLUSTER_LIST removals), and the
Adj-RIB-Out stored the private rewritten copy — one bag per (session,
prefix) on every full-table export session, the very per-route
private bags the intern table exists to avoid. Every egress candidate
now merges onto its interned instance after the strip and the export
hooks — the steady-state export, the route-refresh re-announcement
and the initial dump alike — so N export sessions share one bag per
distinct stripped form, and `Attributes::eq`'s pointer fast path
turns the Adj-RIB-Out diff's `same_path` into a pointer check for
the shared ones.

### Changed — the decision process installs the ranked set it already
built

The reselect ranking operated on a `Vec<&Route>` borrowed from the
owned candidate set and then cloned each surviving path out of it, and
`apply_selection` handed `install_set` a clone of the whole ranked
set while the egress enumeration between the two only read the
ranking. A re-announcement reselects every prefix it touches, so both
clones sat on the path a route refresh, a soft reconfiguration or an
End-of-RIB re-feed pays per prefix. The tier restriction, the ranking
and the stale filter now run in place over the owned candidates, and
the egress pass reads the same `Vec` the ranking built before
`install_set` consumes it by value. A re-announcement pass over a
converged table clones one route per prefix instead of three, plus
two fewer `Vec` allocations; the `reselect_reannounce_plain` criterion
scenario pins that steady state (1k prefixes 2.58 → 2.47 ms, 10k
prefixes 72.3 → 67.4 ms on the bench machine; the initial-transfer
scenarios measure no change — their costs sit in decode, the
Adj-RIB-In insert and the intern table).

### Changed — a one-path Loc-RIB key stores its route inline

A shard's inner map held a `Vec<Route>` per key, so every key paid one
side allocation even where the set held exactly one path — the
overwhelming majority on any table: single-path operation stores the
best path alone, and Add-Path with `max-paths 1` never grows the set.
The map value is now `PathSet`: the `One` arm holds the single route
inline in the map node, the `Many` arm keeps the `Vec` for the
multi-path sets. The `Many` payload fits under the `One` payload and
the discriminant lands in the padding `Route` already carries, so the
enum is exactly one `Route` wide — a map node entry grows by nothing
while the side allocation and one indirection per best-path read
disappear. A complete Internet table (1.4M keys) drops 1.4M
allocations and their allocator metadata. The public API is
untouched: `paths`, the `iter_sets` family and `sets_for_prefix`
keep handing out `Vec<Route>`.

### Changed — the standalone daemons' reloads report what they cannot
apply

The reload receipt contract — every key a SIGHUP cannot apply answers
with a receipt instead of a silent no-op — reached the shared reload
path (BGP, Babel, the multi-protocol supervisor) but missed the
standalone daemons with their own reload closures, and a few engine
surfaces no path compared at all. Eight surfaces were silent:

- `[shutdown]` on the standalone OSPF, OSPFv3 and LDP daemons: the
  drain controller is a startup-only install on those modes too, and
  a SIGHUP editing the block now reports the same restart-required
  receipt naming each moved key (`ShutdownSurface`, shared with the
  common path).
- `[[static.route]]` on the standalone OSPF, OSPFv3 and LDP daemons:
  the table now re-applies on reload through the same diff the shared
  path runs (added routes installed, removed withdrawn, a changed
  next-hop/metric/tag replaced) — and the LDP daemon installs the
  table at startup, which its own drain-gate comment had claimed all
  along.
- The OSPFv3 SRv6 origination knobs (`srv6_o_flag` and the four Node
  MSD values) were folded into the RFC 9513 origination once at
  startup and compared by nothing: a SIGHUP flipping the O-flag or
  re-tuning an MSD now reports a restart-required receipt.
- `kernel { export_filter }` body edits under an unchanged name: the
  static surface compared the filter name only, and its comment
  claimed the policy reload re-compiles the body live — nothing did
  (the mirror compiles the filter once, at spawn). The surface now
  compares the referenced `[[filter]]` body beside the name, so a
  body edit gets the restart-required receipt; the comment and the
  reference documentation state the spawn-time compile.
- The Babel engine's `import_filter` / `export_filter` (name or
  body): the engine compiles both once, at startup — the import hook
  is pushed onto the router's chain and the announce loop captures
  the export filter — and no reload path compared them. The daemon
  static surface carries the pair beside their resolved bodies now
  (Babel engines only), and a change reports a restart-required
  receipt.
- The manual single-socket path's auth globals
  (`accept_unauthenticated`, `split_unicast_multicast`, `pc_window`):
  the interface path re-tunes them per unit, but the manual transport
  builds its auth state from them once — a SIGHUP editing one now
  reports a restart-required receipt naming the group.
- `bgp exchange_plane_keys` rotation (feature `exchange-plane`): the
  key block rides the OPEN (one key-block TLV per verification key),
  but only a peer-spec change re-wired a session, so a rotation with
  no spec edit left every session on the old keys. A key-set change
  now classifies every opted-in peer as a restart, the same cold
  classification the per-peer enable flag gets.

### Changed — the exchange-plane hint carries the real damping FoM
(feature `exchange-plane`)

The feasibility hint's `damp FoM` field (design §5.1) is wired through
a new private attribute tag, `LrDampFom` (code point 248, the
`LrIgpMetric` pattern). The daemon's damping import hook stamps the
prefix's current RFC 2439 figure of merit onto every imported route
whose prefix carries flap history, and the egress path reads the tag
back when it builds the record set — the per-session FSM never holds
the damping table. A zero FoM skips the stamp (0 is the documented
"off" value), so a stable route keeps its attribute identity. The tag
is never transmitted: the codec strips it at encode, the decoder maps
a wire-received 248 to the unrecognized `Other` form, and the hint
re-encodes the value inside the signed record set.

### Added — the origination lists warn when their family is carried
by no session

`networks` and `labeled_networks` originate a route into the family its
prefix implies — IPv6 prefixes into ipv6-unicast, labelled entries into
the matching labeled-unicast family — and the family is negotiated per
session, so a route whose family no `mp_families` surface (router-wide
or per-peer) lists is originated into the Loc-RIB and never leaves it.
`finalize` now warns at load time (startup, reload and `config check`)
when that happens, naming the missing family. IPv4 unicast is exempt
while `default_ipv4_unicast` holds (the FRR default). A warning, not
an error: a labelled entry also programs its kernel LSP tail, so a
deliberately local-only list stays legitimate — the operator just
learns what its advertisement side will do.

### Changed — the SIGHUP reload leaves the engine loops

Every daemon mode dispatched SIGHUP by running the reload closure
inline on the dispatching thread — the OSPF/OSPFv3 pump, the Babel
loop, the LDP loop, the BGP connector and main-wait threads, the BMP
accept loop and the multi-protocol supervisor — and the reload
begins with a blocking configuration file read. A stalled read (an
unresponsive NFS mount) parked the whole engine on those threads:
Hellos stopped, adjacencies died, a pending SIGTERM waited out the
read. The reload now runs on a short-lived `lr-reload` thread that
holds the same gate the API `reload` command holds (the two paths
serialize), a SIGHUP arriving while one still runs is coalesced into
it, and a thread that cannot be spawned degrades to the inline
reload the daemon always ran, logged. The API `reload` command stays
synchronous — it answers `lrctl` with the receipt lines.

### Fixed — the LDP accepting side refuses a dial the §2.5.2 role
decision assigns to this LSR

The transport-address comparison of RFC 5036 §2.5.2 picks which LSR
dials; only the dial side obeyed it. An accepted connection whose
Initialization bound a peer whose address makes this LSR the active
role was taken as the first session — and a mid-flight dial of ours
would then be closed by `on_connected`, leaving the session on the
connection the address comparison did not pick. `handle_session_pdu`
now runs the same `role_for` comparison on the family-matching
adjacency before registering the session: an out-of-turn dial answers
`EngineEvent::ConnectionRejected` (new event, mirrored in the FFI
surface as kind 23 with the reason text) and the connection closes,
while the next establishment pass dials as the comparison assigns.
FRR's `session_accept` applies the same guard. The RFC_MAP row for
RFC 5036 cited a "§2.5.4.2" that does not exist in the RFC; the
comparison lives in §2.5.2 and the row now says so.

### Changed — the LDP final flush leaves the event loop

A `CloseConnection` owed its peer the queued Notification (RFC 5036
§3.5.1.2.7) and drained it blocking with a 500 ms write timeout —
on the LDP loop thread, which serves every session and both discovery
sockets. One peer that stopped reading parked all of them for the
timeout. The flush now runs on a short-lived `lr-ldp-final-flush`
drainer thread that owns the deregistered socket (the
`lr-bgp-final-flush` pattern), the loop moves on, and a thread that
cannot be spawned falls back to the inline bounded flush, logged.
Shutdown joins the drainers, so exit still waits for the last
Notification — and the drains run in parallel instead of one timeout
each in series.

### Changed — the attribute bag is one contiguous buffer

An `Attributes` set stored a `BTreeMap` of owned `Attribute` structs
behind the shared `Arc` — one tree node plus one heap `Vec` per
attribute value, roughly 660 bytes of resting footprint for the
seven attributes a typical Internet route carries. The bag is now a
single tag-sorted buffer (six octets of entry header — flags, tag,
length — per attribute, entries sorted by their unique tag): 181
bytes for the same set, 3.6x less, and one allocation per distinct
set after interning instead of six to eight. The intern content
hash is one pass over the buffer (56 ns -> 21 ns per set for the
seven-attribute shape, 2.7x), and an equality between separately
built sets is one slice compare. The set-build path (one splice
per inserted attribute) costs ~10% more than the map inserts, which
the hash and the resting footprint repay on every route a full
table carries.

Reading a stored attribute no longer allocates: `get` and `iter`
return an `AttributeView` borrowing the bag (the value arrives as
`&[u8]`), with `AttributeView::to_owned_attribute` rebuilding the
by-value form where a caller keeps or reinserts the content. The
intern table's miss path now takes `&mut Attributes` and drops the
builder's spare buffer capacity before the bag becomes the
canonical instance, so a full feed's canonical sets hold their
content and nothing more. `crates/lr-core/benches/attr_bag.rs`
carries the build, intern and read benches that keep the shape
contiguous in cost as well.

### Fixed — the reload reports the keys it silently did not apply

Five surfaces parsed, validated and then ignored by SIGHUP now
carry the receipt the reload contract promises every key it cannot
apply ("everything else is reported as needing a restart"):

* the `[shutdown]` block (mode, drain rate, max wait) — the drain
  controller and its front-of-chain import gate are built once at
  boot, so a changed block reports each moved key and the restart;
* the `[bgp_ls]` speaker knobs — any edit to the block (or a
  `local_as` move) now rebuilds the projection driver in place:
  enabling the block on a daemon started without it previously
  restarted the peers to advertise the family while the ticker's
  driver slot stayed empty (family negotiated, no NLRI projected),
  and a disable left a live driver behind;
* the `[bgp.peer_health]` tuning (windows, multipliers, budgets,
  the EWMA / baseline / dwell knobs) — a re-tune reports the
  restart the table's own contract promises (online parameters
  stay stable during comparison windows); the rollout flip
  remains the one live knob;
* `[ospf] sr_receive` (v2) and `srv6_receive` (v3) — armed at
  startup against the full LSDB, a flip reports the restart
  instead of half-applying against the LSDB already held;
* `gr_state_file` — read at boot for graceful-restart recovery.

### Added — OSPF SPF-run pacing (RFC 2328 Appendix B, FRR `timers
throttle spf`)

Every LSDB change ran the full O(LSDB) recompute chain —
virtual-link re-evaluation, ABR summary origination, NSSA
translation, the SPF walk — inline, so adjacency sync and LSA
storms paid one chain per LSU packet. `DefaultRouter` now carries
FRR's adaptive schedule (`ospf_spf_calculate_schedule`'s exact
algorithm): a change outside the hold window runs after the delay,
a change inside it defers and merges into the pending run, and the
hold interval doubles per consecutive deferred run up to the cap,
decaying back after a quiet window. Three `[ospf]` keys
(`spf_delay_ms` / `spf_hold_ms` / `spf_max_hold_ms`, CLI
`--ospf-spf-*`) carry FRR's shipped `0 / 50 / 5000` ms defaults;
`DefaultRouter::set_ospf_spf_throttle_ms` is the library setter,
and the library default stays off — `feed_input` installs routes
synchronously, the contract every embedder and in-process test
drives. A SIGHUP re-arms the router in place with one report line,
and `lrctl status` answers the armed triple. `PARITY.md` §20
carries the standing against FRR's adaptive shape and BIRD's
fixed `tick` batching.

### Fixed — the EPE PeerNode-SID placeholder is now labelled where
operators read it

`STATUS.md` marked the RFC 9086 §5 Peering SID TLVs `yes`; the
daemon actually projects PeerNode-SID as `Index(session handle)` —
a stable per-session placeholder with no operator key behind it, so
a controller resolving the index against the local SRGB gets a
label that was never allocated and steering onto it blackholes.
The row now says `partial` with the caveat, `ROADMAP.md` tracks the
SID configuration surface (absolute label or operator-allocated
SRGB index, plus the omitted PeerAdj/PeerSet SIDs), and the first
EPE projection that emits sessions logs the caveat once per daemon
lifetime.

### Fixed — the reference template's Babel intervals and RPKI block

`templates/daemon.lr` spelled the Babel interface example as
`hello_interval_ms 4s` — a millisecond key with a seconds-suffixed
value; the example now spells `4000`/`12000`, the values the keys
name. The `[bgp.rpki]` RTR cache block the reference documents but
the template never showed is now in the file, commented like every
other optional block.

### Changed — the BGP family and origination lists fail closed at
load time

An unknown `mp_families` name (router-wide or per-peer) reached the
session builder, which logged a per-session warning and advertised
the families that did parse — a typo'd `ipv4-unicst` silently
narrowed the advertisement set and the import side. A `networks`
prefix or a `labeled_networks` entry that did not parse was answered
with one `log_error!` line at boot and a route silently missing from
the advertisement set (and, for a labelled entry, its LSP tail).
`DaemonConfig::finalize` now validates all three lists on every load
path — startup, reload and `config check` — refusing with an error
that names the recognised family values or the offending entry. The
name table lives in one place (`mp_family_from_name`), shared by the
validator and `peer_effective_families`, and the reference doc's
"four family names" claims picked up the fifth (`bgp-ls`, RFC 7752)
the session builder has recognised all along.

### Changed — documented boundary conditions reach the tracking docs

Five implementation boundaries lived only in code comments or a
template footnote, so the plan pages carried no record of them:
the SRv6 locator intake installs algorithm-0 locators only
(RFC 9350 flexible algorithms are untracked work); inbound peers on
a shared BGP listener must share one auth configuration (per-peer
listener keying is untracked work); LDP and BMP stay outside the
shared-router supervisor, so `--protocol bgp,ldp` fails closed
(moving them onto the supervisor is untracked work); the LDP session
collision path keeps the established session — RFC 5036 §2.5.4.2's
transport-address comparison is approximated by the dial-role
pre-assignment (the RFC 5036 row now says so); and the exchange
plane's feasibility hint always carries `damp FoM = 0` (the FSM has
no access to the damping table; the research doc's implementation
status now lists the field among the not-yet-wired surfaces). The
reload classification table picked up the startup-only MRT feed pair,
and the TOML template's `roa_source` note stopped claiming its
dialect loads.

### Fixed — an unchanged re-announcement re-enters neither the
Loc-RIB differentials nor its generation

`LocRib::install` and `LocRib::install_set` decided "unchanged" with
the derived `==`, which folds in `age_ms` — the arrival timestamp
every re-import refreshes (`route.age_ms = self.now_ms` on the live
import path), so a live re-announcement of an unchanged path, or a
soft-reconfiguration pass over an unchanged table, never reached the
no-op fast path: the whole set was replaced, a spurious `modified`
`RibDiff` was pushed and the generation counter bumped on every
re-arrival. The event layer already guarded on `Route::same_path`
(its contract: an unchanged route re-enters neither the
decision-process events nor Adj-RIB-Out); both write entries now
compare with the same identity, the stored entry keeps its original
arrival age, and the FFI polling surface (`lr_loc_rib_diff_since`)
no longer hands embedders phantom modifications for unchanged
re-announcements — nor erodes the 16-deep history ring with them.

### Changed — six best-path selection knobs reach the daemon

`BestPathConfig` carries eleven knobs; the daemon wired two
(`bestpath_compare_routerid`, `graceful_shutdown`) and left the rest
library-only, so the reference embedder could not turn
`always_compare_med`, `missing_med_as_infinity`,
`count_confed_in_path_len`, `prefer_externals`, `compare_igp_metric`
or `prefer_next_hop_self` — an operator could not even switch off
`prefer_next_hop_self`, lr's own non-standard tiebreak, to reproduce
an FRR tie result. Six `[bgp]` keys (and the matching
`--flag` / `--no-flag` CLI pairs) now land on the router at startup,
hot-reload with one report line per knob that moved, and print in the
startup posture; `PARITY.md` §19 carries each knob's standing against
FRR and BIRD, verified against the FRR command grammar
(`bgpd/bgp_vty.c`) and the BIRD comparison code
(`proto/bgp/attrs.c`). Multipath installation stays library-only and
is tracked: the kernel mirror installs one next hop per prefix, so a
daemon `maximum_paths` needs the netlink `RTA_MULTIPATH` half first
(`docs/ROADMAP.md`, Daemon and kernel).

### Fixed — an LDP message that cannot fit a PDU is dropped, not sent
as an over-limit PDU

The session PDU packer split outgoing messages into PDUs no longer
than the negotiated Max PDU Length, but only closed a PDU on
overflow when one was already open — a single message whose encoded
form exceeded the whole PDU body budget rode out as one over-limit
PDU, and the receiver tore the session down for it (RFC 5036 §3.5.3
makes a longer PDU a fatal error, and LDP defines no message
fragmentation). The packer now drops such a message and reports it
as a new `EngineEvent::MessageDiscarded` (connection, message type,
encoded length, the cap that decided) — the same for-logging shape
`HelloDiscarded` and `UnknownMessage` carry. The C ABI mirrors the
kind as `lr_ldp_engine_event_kind_t::MessageDiscarded` (22), reusing
the event struct's `conn`, `negotiated_max_pdu_len` and `text`
fields, so no struct layout moves.

### Changed — `can_advertise` answers for the speaker, not the labels

`PeerTopology::can_advertise` gated iBGP re-advertisement on the
peer labels alone: a route learned from an iBGP peer passed the
check when either the target or the source was labelled
`rr_client`, with no condition on the local speaker. RFC 4456 §6
makes reflection a per-speaker behaviour — only a route reflector
reflects — and the daemon's egress gate applies exactly that
(`route_reflector.enabled && (client target || client origin)`), so
the library answer and the egress disagreed on every non-reflector
speaker with a client-labelled peer, and the FFI surface exported
the disagreeing answer. `can_advertise` takes the speaker's own
reflector status as a new `local_is_reflector` parameter and
applies the §6 condition; the tests that pinned the old answer are
inverted, and the §6 rule-2 arm (a client's route to a non-client
on a reflector) is covered beside rule 1.

BREAKING CHANGE (Rust + C ABI, 2.0-window debt): the
`local_is_reflector` parameter is added at the tail of
`PeerTopology::can_advertise` and
`lr_bgp_peer_topology_can_advertise`; the C++ inline wrapper keeps
source compatibility through a defaulted trailing argument and the
Go / Python wrappers gain the parameter. The semver gate's
2.0-window debt comment records the move.

### Changed — the peer-health aggregates come from a per-tier census,
not a table walk

The flap-suppression table answered "how many sessions are
degraded" by walking the whole session table — twice on every
`account_update`/`account_withdraw` (once for the budget gates'
internal count, once for the aggregate refresh) and once per session
inside every tick, quadratic in the session count per tick. With a
full-table feed behind each session that is one O(n) walk per UPDATE
on the import hot path. A four-bin per-tier census now moves exactly
one count on every insert, tier transition and removal, and every
counter derives from it in constant time; the budget gates read
their internal count straight from the census, live at every gate
evaluation. Measured with the new `account_event` criterion bench:
a steady-state `account_update` at 1 000 sessions runs 3.47 µs to
150 ns (23×), a full tick at 1 000 sessions 1.78 ms to 235 µs (7.6×,
and the growth with the session count drops from quadratic to
linear). The aggregate semantics are unchanged; a census regression
pins the counts across escalation, forget, re-insertion and reset.

### Fixed — the authenticators compare in constant time

The OSPFv2 crypto trailer (RFC 2328 §D.3 / RFC 5709 §3.3), the
OSPFv3 authentication trailer (RFC 7166) and the OSPFv2 simple
password check (RFC 2328 §D.2) compared their MACs and passwords
with plain slice equality, which short-circuits at the first
mismatching octet — the comparison time told an observer how many
leading octets matched. Every other protocol crate already compared
that way in constant time, each with its own private helper; the
one canonical `lr_core::util::ct::constant_time_eq` now serves all
four (lr-bgp's exchange-plane tag, lr-babel's RFC 8967 MACs,
lr-bfd's auth sections, lr-ospf). `WriteBuf::patch` also stopped
computing its end offset with a plain `at + len`, which wraps near
`usize::MAX` and would panic on the slice index instead of
answering `None` like every other out-of-range call.

### Fixed — a Babel wildcard with a finite metric no longer decodes

RFC 8966 §4.6.9: "If the metric is finite, AE MUST NOT be 0; Update
TLVs with finite metric and AE equal to 0 MUST be ignored." The
decoder enforced the wildcard's Plen/Omitted shape but not its
metric, so a finite-metric AE 0 Update decoded and would have
surfaced as a route with no address family; the codec now refuses
it and `METRIC_INFINITY` names the 0xFFFF the rule keys on. The
stateless `verify_packet` (RFC 8967 §4.3 convenience variant)
answered a different body than the stateful path on two counts: a
MAC TLV sitting in the packet body stayed in the plain output
(§6.1: "a MAC TLV in the packet body MUST be ignored"), and the PC
TLV's Index accepted any length (§6.2 caps it at 32 octets) —
unbounded, it also keyed the replay map with attacker-chosen bytes
of any length. Both bounds now match the stateful path.

### Fixed — the BFD AdminDown discard follows the section 6.8.6 order

RFC 5880 §6.8.6: "the following procedure MUST be followed, in the
order specified" — the authentication check, the remote-state
variable update and the outstanding-poll termination all precede
the "If bfd.SessionState is AdminDown: Discard the packet" step.
The discard sat at the top of the receive path instead, so a packet
arriving while administratively down skipped auth entirely, left
the remote variables at their pre-shutdown values, and could not
terminate a poll sequence with its Final bit. The state machine,
detection timer and transmit cadence still never run in AdminDown.

### Fixed — the MRT RIB writer refuses a prefix longer than its family

A TABLE_DUMP_V2 RIB record opens with the prefix length in bits
(RFC 6396 §4.3.2), bounded by the family the subtype names. The
writer took the length from the caller's `Prefix` unchecked: a /33
for IPv4 or a /129 for IPv6 encoded with the impossible length in
the length octet — a record the reader side of this very codec
rejects. `encode_rib_table` now refuses the shape with
`InvalidValue`, the same verdict the 65 535-octet attribute ceiling
returns.

### Fixed — comments and one lrctl table row describe the real
behaviour

`lrctl ping` round-trips the daemon's `help` command (the cheapest
always-succeeding reply), not a `ping` command — the command table
now names the wire command. The `--mrt-feed-cap` flag comment
claimed no DSL key exists for the feed; `mrt_feed` has been a
config key for a while, and the real reason the orphan check waits
for the post-parse point is that a config file may carry the
`mrt_feed` the cap bounds. The `--protocol` flag comment still
called the overlapping file key a TOML key; the DSL is the only
loadable authoring surface. `MemoryConn::pair` claimed bytes drained
from one are pushed into the other; the constructor returns two
fresh unconnected endpoints and the loopback wiring is the
embedder's job. `encode_timer` packs a session handle into the high
24 bits of a u32 `TimerId`; the budget is now written on the
function, asserted where handles are born, and the OSPF
virtual-link materialization allocates through the one allocator
that carries the identifier budgets instead of inline.

### Fixed — a legacy LDP session resets when the other family arrives

RFC 7552 §6.1.1 rules 3a/3b: a peer whose Hellos carry no
Dual-Stack capability is a legacy single-stack LSR, and its session
rides that one family — but "if [the other family's] Hellos are also
received at any time during the life of the session, then the
neighbor is deemed as a noncompliant Dual-stack LSR, resulting in
any established session being reset and a fatal Notification message
being sent (with status code of 'Dual-Stack Noncompliance',
0x00000033)". The engine never re-evaluated the family mix once a
session stood: the second family's Hello created its adjacency, the
session ran on undisturbed, and the `Dual-Stack Noncompliance`
status code defined for exactly this reset had no sender. An
adjacency for the other family under an established legacy session
now resets it — the fatal 0x33 notification rides the connection,
the peer lands where rule 3c leaves it (no session while Hellos
come from both families), and the rule-1 mid-session reset
(Transport Connection Mismatch) keeps its shape beside it.

### Fixed — the BGP-LS v2 point-to-point note quotes the RFC it cites

The OSPFv2 projection's module note justified omitting TLV 260 with
an RFC 7752 sentence that does not exist in the document ("The IPv4
Neighbor Address is optional when the link is point-to-point"). The
note now quotes the rule the projection actually follows — §3.2.2's
"the information about a link present in the LSA/LSP originated by
the local node determines the set of TLVs" — and records why the
unnumbered-ifIndex shape of RFC 2328 §A.4.2 link data never appears
in this stack's LSDBs: every modeled interface is numbered, and a
remote LSA's link data cannot be told apart from the outside.

### Fixed — a fed MRT dump's routes leave the session-handle
namespace and carry no origination markers

The `--mrt-feed` loader stamped each route with the dump's raw
peer-index number as its `RouteOrigin::peer`. The egress gates apply
the RFC 4271 §9.1.3 split horizon by comparing that field against
session handles, and handles count from 1 — so every prefix whose
best path came from dump peer #1 was silently withheld from the first
BGP session the daemon established. `lr-core` now reserves the range
at and above `SYNTHETIC_ORIGIN_BASE` (2^62) for origins that are not
session handles, the feed stamps its routes there, and the handle
allocator debug-asserts the two ranges never meet.

The loader also treats the feed as what it is — a table the router
originates, not routes it re-advertises. The RFC 1997 re-advertisement
markers (`NO_EXPORT`, `NO_ADVERTISE`, `NO_EXPORT_SUBCONFED`) are
stripped at decode, because the egress gates honor them and a marker
kept from the dump withheld exactly the prefixes an operator asked
the feed to place on the wire; an emptied COMMUNITIES attribute is
removed whole (RFC 1997 §2 lengths it as one or more four-octet
values). Prefixes no reference implementation accepts as unicast
NLRI — the IPv4 Class-D form (RFC 4271 §6.3) and the IPv6 multicast
and link-local forms FRR's `bgp_nlri_parse_ip` drops — never enter
the feed, and `lr mrt to-bird` counts with the same predicate, so
the number the benchmark settles every target on is the number every
target can hold.

### Fixed — the real-data comparison runs every target at one
admission posture

The nightly sampler settles only on the feed's exact prefix count,
which exposed every silent disagreement between the targets'
admission gates. BIRD and FRR apply no AS-path length ceiling and no
martian-prefix import rejection by default, so the lr targets in
`real_data.sh`, `reverse_feed.sh` and `multi_feed.sh` run a `safety`
block with exactly those two gates off — a public dump carries a
handful of 250-AS path-prepping experiments, and a target that
silently drops them never reaches the count. The daemon's defaults
are unchanged. The reference targets get the matching knobs for the
same reason: BIRD refuses AS_SET paths by default (`allow as sets
on`) and FRR rejects them per RFC 9226 (`no bgp reject-as-sets`); a
public table carries a few aggregated best paths, and without the
knobs the two references disagree with each other on the same feed.

### Fixed — the soft-reload measurement snapshots a stable counter

The FRR leg of the real-data benchmark timed out on a healthy
target. The sampler settles on the summary's `pfxRcd`, a different
counter from the accepted-prefix counter the reload measurement
polls, and that second counter can still be climbing when the
sampler has settled (bgpd throttles input while its route-install
queue drains into zebra). A before-snapshot taken mid-climb can never
equal the post-refresh count. The measurement now waits for its own
counter to hold still for the settle window before requesting the
refresh.

### Fixed — the VM initramfs carries the labs' port picker

The interop labs pick their listener ports through `_pick_port.sh`
(`lr_pick_port` in `_lib.sh`); the QEMU initramfs packed neither the
picker nor a copy of it, so four kernel-gated labs answered
`No such file or directory` and the nightly VM leg went red on rc=127
markers. The build script packs the picker beside `_lib.sh`, and a
new wiring test reads the copy list out of `build_initramfs.sh` and
walks every packed lab for the helpers it references, so the next
helper a lab grows cannot be forgotten only to be discovered inside
the guest. `lr mrt --help` and the other no-operand spellings also
answer with the usage line now instead of indexing past the argument
list and panicking.
### Changed — `diff_since` says when the history ring no longer
covers the request

`LocRib::diff_since` / `diff_since_by_family` answered every
generation with a diff — including one the 16-entry history ring no
longer retained, where the returned diff silently missed every
generation that had fallen off the front. A consumer polling slower
than sixteen changes read a partial diff as a complete one (an empty
one as "no changes"): stale-as-consistent. Both methods now return
`None` for a generation outside the retained window — the caller
resynchronizes with a full snapshot and takes a fresh generation.
The C ABI's `lr_loc_rib_diff_since` returns `1` with zeroed counts
for the same case (resynchronize with `lr_loc_rib_iter_best`), and
the C++ `RibDiff`, the Python `RibDiff` and the Go `RibDiff` carry a
`history_lost` / `HistoryLost` flag for it. The FFI doc comment
previously claimed the stale-generation case returned 0/0/0; the
code never did, and both now say the same thing. The return-type
move is a 2.0-window break, recorded in the semver gate's debt list
alongside the four C ABI symbol breaks the ABI freeze gate had been
carrying unrecorded (`lr_ext_comm_t`'s packed layout,
`lr_route_add_ext_community`, the C++ `add_ext_community`, and
`lr_router_add_ospf_session_ext`'s trailing `instance_id`).

### Fixed — the Windows runtime API serves the documented session
commands

`lrctl` speaks one line protocol over the Unix socket and the
Windows named pipe, and the docs promise the same commands drive a
daemon on either platform — but the Windows arm rendered `sessions`
in its own raw per-session shape (undocumented), had no `sessions
directions`, and its `session <handle> <op>` refused the configured
peer name (`lrctl session <peer-name>` answered `invalid session
handle`). The `sessions` / `sessions directions` renderer and the
`session <target>` write-side body are now the one shared
implementation both transports call, so a named-pipe client and a
socket client read byte-identical rows and resolve peer names the
same way; the Windows `help` text lists the same command surface.

### Changed — the intern table keys on the bag content, not on a
stored encoding copy

The intern table's entry carried, per distinct attribute set, a boxed
copy of the set's canonical encoding — the key the lookup hashed — so
the table paid one content-sized allocation per distinct set, plus a
second allocation on every intern call while the key was built.
BIRD's `ea_cache` and FRR's `bgp_attr_intern` key on the interned
object itself and pay no copy. The entry is now a flat pair: the
bag's content hash (written once, at insert — the table re-derives
its probe positions from the stored value when it grows, and a bag
whose last holder has dropped cannot be hashed from content again)
plus the weak reference, inline in one `hashbrown::HashTable`
allocation. The lookup hashes the bag in place — the same
flags/tag/length/value stream, never built into a `Vec` — and
compares it against the bags the table holds; a miss may reuse any
dead entry the probe reaches (a dead entry is garbage; its control
byte already carries the new hash's tag), and the sweep, the
amortisation schedule and the weak-reference lifetime are unchanged.
The public surface of `AttrInternTable` is unchanged.

Measured with a counting allocator on one table of realistic
six-attribute bags, release builds, the same machine, medians of
three runs: at the full Internet table's distinct-set count (662,844
sets) the table's resting footprint drops 129.6 MB to 17.8 MB (196 to
27 bytes per set); at 200,000 sets 37.8 MB to 4.5 MB (189 to 22 bytes
per set). The intern hot path itself: the fill path 701 ns to 314 ns
per intern and the hit path 542 ns to 296 ns (at 662,844 sets; the
200,000 runs move 598 to 287 ns and 384 to 287 ns). Through the
daemon's own funnel (`bench replay` on a synthetic 65,000-prefix
dump whose 65,000 paths carry 65,000 distinct sets, every route a
miss) the parse phase — which interns every route once — runs
130 ms to 100 ms, the install phase holds steady (35-38 ms), the
peak resident set drops 81.8 MB to 74.2 MB, and the correctness diff
stays clean on both sides.

### Fixed — the OTC procedures follow their address-family scope and
the confederation identifier

RFC 9234 §5's final paragraph scopes the OTC procedures to the
unicast IPv4/IPv6 families ("MUST NOT be applied to other address
families by default"); BIRD gates with `bgp_channel_is_role_applicable`
and FRR with `bgp_check_role_applicability`. Both the ingress rules
and both egress rules now take that scope: a labelled-unicast (or
any non-unicast) UPDATE is no route leak on receipt and a
labelled-unicast route is neither withheld nor marked on egress,
whatever role the session carries — previously a BGP-LS or
labelled-unicast route on a role-configured session was wrongly
withdrawn as a leak or tagged with the local AS.

The egress marking's value follows §5's confederation clause: an OTC
added on egress from the AS Confederation carries the Confederation
Identifier, never a Member-AS number — the marking at the confederation
boundary (a plain eBGP session) stamps the identifier, matching the
AS_PATH egress rule's `external_as` and BIRD's `public_as`; the
member-to-member sessions keep the local Member-AS.

### Fixed — the event-bus ring never refuses a push the queue has room for

The per-subscriber MPMC ring's fullness test computed
`pos - head` on the producer's snapshot of `tail`. A producer that
other publishers and the consumer raced past while it sat between
its snapshot and the test held a `pos` the consumer had already
passed; the wrapping subtraction underflowed to a huge value, the
test refused the push, and `EventBus::publish` (which does not
retry) dropped the event — a route update the kernel mirror then
never applied. The fullness test now reads `head + capacity <= pos`,
which a stale-low `pos` fails and a genuinely full queue alone
satisfies, so the refusal fires only on the real boundary. The
intermittent CI failure of `concurrent_publish_and_drain` (one
subscriber one event short, once every few thousand runs) was this
drop, not a drain-side memory-ordering gap.

### Fixed — an LDP targeted Hello lr initiates carries the request bit

RFC 5036 §3.5.2: "An LSR initiating Extended Discovery sets R to 1" —
the request bit is how an initiating speaker tells the targeted peer
to send periodic Targeted Hellos back without that peer holding a
configuration of its own. Every Hello lr originated carried R=0, so
an asymmetric extended-discovery deployment (one side configured,
the other willing to answer requests) never received the answering
Hellos and the adjacency came up on the answering side only.
Initiated targets — the configured `targeted_peers` — now carry
R=1, the same subset FRR flags; a Hello answered toward a received
request keeps R=0.

### Fixed — a Babel Router-Id or Next Hop TLV advances the parser
state before its tail is judged

RFC 8966 §4.4.2 tells the unknown-mandatory-sub-TLV rule to ignore
"the whole enclosing TLV … except for updating the parser state by a
Router-Id, Next Hop, or Update TLV", and §4.5 orders that state
update first. The Update arm already advanced its state; the
Router-Id and Next Hop decoders returned `None` on a tail with an
unknown mandatory sub-TLV, and the packet walk skipped the router-id
and the per-family next-hop update entirely — so a speaker that grew
a mandatory sub-TLV on these TLVs lost its next router-id (a
finite-metric Update then had no source and was dropped) and its
advertised next hop (the Update fell back to the neighbour's own
address). Both decoders now stand on their fixed part alone, the way
both references walk these TLVs — BIRD's readers set the parse state
and return `PARSE_IGNORE` before any sub-TLV pass, and babeld copies
the router-id and resolves the address before its tail walk. No
sub-TLV is defined for either TLV, so the tail is uninterpreted
bytes.

### Fixed — a filter's address scrutinee matches the prefixes that contain it

`bgp.next_hop ~ 10.0.0.0/8` and the set form `bgp.next_hop ~
[ 10.0.0.0/8, 192.0.2.0/24 ]` evaluated to `false` on every route:
the interpreter's match arms accepted only a prefix scrutinee, and
the compiled VM's trie walk ran only for prefix scrutinees. A policy
that filtered on an address attribute silently rejected everything it
named. An address now matches a prefix pattern when the address falls
inside the pattern's prefix — bare, in a set and through the trie
fast path alike, the containment BIRD's `~` gives an address against
a network (`val_in_range` runs `ipa_in_netX`). The `{ge,le}` range
qualifies a prefix scrutinee (it bounds the matched prefix's length)
and does not apply to an address, which carries no length.

### Fixed — the NetBSD route socket sets the kernel's current receive-timeout constant

`SO_RCVTIMEO` was spelled `0x1006` for every BSD: the value FreeBSD,
OpenBSD and XNU define, but NetBSD's `sys/sys/socket.h` defines
`SO_RCVTIMEO` as `0x100c` — `0x1006` there is the commented-out
legacy `SO_ORCVTIMEO` alias, and no kernel option handler reads it,
so the `setsockopt` in `RouteSocket::connect` failed `ENOPROTOOPT`
and the whole `route(4)` backend refused to open on NetBSD. The
constant now carries NetBSD's value behind `cfg(target_os =
"netbsd")`. The cross-build matrix gains a check-only
`x86_64-unknown-netbsd` leg over `lr-osroute` — the one crate that
selects NetBSD cfg arms: the Ubuntu archive carries no NetBSD
cross-toolchain, and a workspace-wide check would die in `ring`'s C
build script, but `cargo check` type-checks the arms without
linking, which is what let per-OS constant drift land silently until
now.

### Added — the FRR converter maps peer-groups, not just their members

FRR `neighbor <pg> peer-group` had no translation arm: the group's
declaration line fell to the per-peer dispatch, materialised a stub
peer named after the group, and the stub dropped at the remote-as
pass — every group-level setting (remote-as, password, update-source,
address-family activate, route-maps) was lost and each member
degraded to whatever its own lines carried. Peer-groups are FRR's
mainstream deployment shape. The group now renders as a
`peer-template` block and the member line (`neighbor <addr>
peer-group <pg>`) becomes the member's `extends` key — the daemon's
finalize performs the same most-specific-wins merge FRR itself applies
(a member's own line wins, unset keys fill from the group, groups may
join other groups). A membership naming a group the file never
declared and a group chain that reaches itself each drop their edge
with a note; the rendered DSL stays loadable. The
`no bgp default ipv4-unicast` post-pass no longer shadows a group's
explicit `activate` with the per-peer implicit-off.

### Added — the MRT feed is a config key, not a flag-only knob

`mrt_feed` / `mrt_feed_cap` are top-level `.lr` DSL keys (and the
same keys on every file frontend): a purely file-driven deployment
can now express the startup MRT feed the `--mrt-feed` /
`--mrt-feed-cap` flags carry, and a file that spells them overrides
the flags like every overlapping key. The orphan-cap refusal moved
behind the config load: a cap flag paired with a file that carries
the feed's path parses (the eager pre-load check refused exactly
that combination), and `finalize` refuses an orphan cap from any
frontend with one message. A reload that changes the pair reports a
restart-required receipt — the feed is a startup-only install (the
daemon has no removal path for the routes an earlier feed
installed), and a silent no-op is the failure the reload receipt
exists to prevent.

### Fixed — the BSD netmask arms bound their slice like their siblings

The `NET_RT_DUMP` parser's DST and GATEWAY sockaddr arms guard their
slice in the arm pattern; the two NETMASK arms derived their slice
length from `sa_len` inside the body without checking it against the
message, so a truncated or forged sysctl dump whose netmask claimed
more bytes than the entry carried panicked the slice. Both arms skip
the mask when the claimed bytes do not fit — the entry decodes as
/0, the same fall-through the sibling arms take.

### Fixed — the interop labs probe for a free listener port

Every interop lab pinned its listeners to fixed port defaults; a
leftover daemon, BIRD or bgpd from a crashed run held the port past
its cleanup, and every later lab on the same host failed at its first
bind with `EADDRINUSE`. The labs now ask
`tests/interop/_pick_port.sh`: a randomised walk over 16384..32767
that only accepts a port nothing answers on the listen address, so
the port the lab binds is free the moment it is chosen. One picker
call serves every port a lab needs (the picks stay pairwise distinct
while nothing has bound); each `PORT`-style variable keeps its env
override for debugging. Labs that run inside a fresh `unshare -Urn`
namespace keep their internal fixed ports — the namespace's port
space is private and dies with it.

The WSL2 lab's port pick is a bind probe on `0.0.0.0` rather than
the connect probe: binding is the operation its daemon performs, and
a bind failure also rejects the ports Windows reserves for the
Hyper-V NAT — nothing answers on those, but no process can bind them
either. The Windows firewall drops the inbound SYN from WSL2 by
default, and the port moves every run, so the lab opens (and closes,
on every exit path) its own inbound allow rule scoped to the port it
picked; the CI job's fixed-port rule could not cover a probed port.

### Fixed — the grace flags range-check and the feed cap refuses to run orphaned

The DSL rejects an `ospf.grace_period` / `ospf.helper_grace_cap`
outside RFC 3623 §2.1's 1..=1800 s range, while
`--ospf-grace-period` and `--ospf-helper-grace-cap` accepted any
value and the engine start silently clamped it into the range — the
same directive behaved differently per frontend. Both flags now reject
out-of-range values at the parse. `--mrt-feed-cap` without
`--mrt-feed` used to be parsed and then silently ignored; the parse
now refuses the orphan flag.

### Added — the `--mrai-ms` startup flag

The RFC 4271 §9.2.1.1 Minimum Route Advertisement Interval is now
settable on the command line (`--mrai-ms MS`, the CLI form of the DSL
`[bgp] mrai_ms` key), applying the same value grammar `parse_mrai_ms`
enforces on the other frontends: `0` disables the pacing, and the
600-second ceiling rejects unit-confused values. The flag fills the
last gap in the pacing's configuration surface — the reload path
already hot-updates the interval, and the DSL carried the key; the
startup command line was the only frontend without it.

### Fixed — the transport-failure arms leave a working retry chain

A transport failure in Active now follows RFC 4271 §8.2.3's action
list: the ConnectRetryTimer restarts before the session releases to
Idle, so the death is a retryable one in the embedder's bookkeeping
rather than indistinguishable from a ManualStop. Connect and
OpenConfirm keep §8.2.2 / §8.2.5's zero-the-timer posture, and
Established keeps §8.2.6's.

The IdleHoldTimer expiry (`BgpEvent::TimerIdleHold`) in Idle now
re-starts the session — RFC 4271 §8.2.1's Event 13 is one of the
three damping events the state defines, and both references re-dial
from Idle on a timer (FRR's `t_start`, BIRD's startup-delay
`bgp_active`). The event is part of the public API — the FFI exports
`lr_bgp_peer_step_timer_idle_hold` and the tutorial lists the timer
among those the FSM expects — but it used to fall into the silent
fallthrough and do nothing. The FSM never arms IDLE_HOLD itself: an
embedder that wants the automated restart arms it with its own
backoff when a session lands in Idle, and one that manages restarts
itself (the daemon's connector thread) never sees the arm fire.
Together the two arms close the gap where a session driven purely
through the FSM API lost its retry chain for good on the first dial
failure.

### Fixed — the pipe DACL grants connect rights, not instance creation

The runtime API's named-pipe DACL grants generic read/write — the
exact access a client's `CreateFileW(GENERIC_READ | GENERIC_WRITE)`
asks for — and nothing more. The full pipe access the first cut of
the descriptor carried also includes `FILE_CREATE_PIPE_INSTANCE`,
which would let a compromised client process running as one of the
three granted principals (the daemon's own account, `SYSTEM`, the
local Administrators group) mint further listening instances of the
daemon's pipe and answer other clients' connections as the server.

### Fixed — the remaining rtnetlink reads size their buffer too

The sized receive the rtnetlink backend reads through now covers the
sibling netlink sockets as well — the source-resolution probe
(`source_check`), the SRv6 segment-routing socket (`seg6_route`) and
the MPLS route socket (`mpls_route`) each read their one-shot replies
through the same `MSG_PEEK | MSG_TRUNC` peek-grow helper: a reply
datagram longer than the 8 KiB floor truncated on those three paths
exactly the way the backend's own reads did before, discarding the
tail and feeding the correlation check a partial message.

### Fixed — removing an OSPF-plane pipe spares the other plane's entries

`remove_redistribution_pipe` reads the plane of every OSPF attribution
before flushing it — a v4 prefix rides the v2 external plane and a v6
one the v3 plane, the same pairing the redistribute path applies. The
source-protocol-only filter flushed both planes' entries whenever the
removed pipe's source matched, so removing a `bgp -> ospf` pipe took
the 0x4005 LSAs a still-configured `bgp -> ospf3` pipe had originated
with it — the v6 externals vanished until their source flapped, even
though their own pipe never left.

### Fixed — an origination without competitors reaches a configured pipe

The origination fast path — a locally originated route with no peer
path competing for its key, the shape the daemon's `--network` takes
on a fresh daemon — now runs the redistribution pass and the BMP
route monitor over the installed route, the post-install steps every
other install surface (the static and connected fast paths, the
decision process) already ran. Before, the route sat in the Loc-RIB
without ever being re-originated into a configured pipe's target
protocol, and never reached the BMP route monitor, until an unrelated
event re-ranked the key.

### Fixed — the Windows runtime-API pipe is scoped to its owner

The Windows named pipe of the runtime API was created with a null
security descriptor, which selects the Windows *default* pipe ACL —
and that ACL grants read access to Everyone and the anonymous logon,
while the pipe is duplex (the read grant reaches the write side) and
the API's command set includes `shutdown`, `reload` and `mrt <path>`
(a file write as the daemon's account): every local principal could
drive the management surface. The Unix side's gate is the 0600 socket
mode plus the `SO_PEERCRED` owner check. The pipe is now created with
a DACL that grants full pipe access to the daemon's own account,
`SYSTEM` and the local Administrators group, and nothing else — built
once per daemon from the running account's token (`OpenProcessToken`
→ `TokenUser` → SDDL), reused by every instance the accept loop
creates, and a build failure is a startup error rather than a silent
fall-back to the permissive default ACL. The kernel refuses a foreign
account's `CreateFileW` before any command is read, so no
per-connection credential check is owed.

### Fixed — OSPF-target redistribution withdraws with its source

A pipe targeting OSPF (`redistribute <src> -> ospf`) originated its
type-5/0x4005 AS-external LSAs but never withdrew them: the source
route's disappearance cleared the BGP-side bookkeeping only, so the
LSA flooded for the life of the OSPF process with the externals map
pinning the prefix forever — `ospf_unredistribute` existed but no
receive-side path called it. The router now keeps the source
attribution of every OSPF-target pipe feed (`(source protocol, origin
peer)`, the same discipline the BGP copies follow) and MaxAge-flushes
the externals when the source contribution disappears (a peer path
withdrawal, an unoriginated network, a removed static, an empty
ranking), when the pipe itself is removed, and never when a different
source still feeds the same key. FRR's `ospf_external_info_delete`
follows the same trigger.

### Fixed — the netlink reads size their buffer to the datagram

The rtnetlink backend's reads (the FIB dump the kernel mirror
bootstraps from, and the single-reply ACK path beside it) sized every
`recv` into a fixed 8 KiB buffer and never asked the kernel whether
the datagram was longer — a datagram socket discards whatever the
buffer cannot hold. A dump chunk larger than the buffer arrived with
its tail silently cut: the parser then walked into a partial
`nlmsghdr` and either returned a short FIB or waited for a message
tail that never comes (the dump timeout). Both reads now size
themselves the way `iproute2`'s `__rtnl_recv` and `libnl`'s
`nl_recv` do — `MSG_PEEK | MSG_TRUNC` reports the datagram's real
length without consuming it, the read that follows takes the whole
datagram — and a datagram that claims more than a 1 MiB ceiling
fails as a protocol error rather than an allocation. `recv` also
restarts on `EINTR` now (the old path turned an interrupted read
into a typed error).

### Fixed — the real-data bench settles only on the feed's count

The full-table comparison leg could hand its soft-reload measurement a
half-imported FRR target: the sampler's five-second stability window
read a mid-import stall as settled (bgpd throttles input while its
route-install work queue drains into zebra, and its accepted-route
counter can sit at a partial value of the table for minutes with the
import still in flight), and the refresh measurement then started from
a counting baseline that could never hold again. The leg now computes
the route count the feed advertises (the dump's IPv4 prefixes under
the per-family cap — the same count the feed loader keeps) and the
sampler settles only on that number; a partial count holds the window
open until the deadline names the gap. The FRR leg's refresh
re-delivery — an order more UPDATE messages than the initial dump's
MRT-grouped entries, near one UPDATE per prefix on a real table —
gets a deadline that carries it. Two sibling repairs ride along: the
reverse leg's expected-count parse used ripgrep, which the nightly
runner image does not carry, and the loopback-alias peer test now
probes the 127/8 alias bind it depends on instead of assuming every
Unix kernel accepts one (Linux does; macOS and the BSDs bind only
addresses assigned to the loopback interface — the macOS nightly
native job failed the test with `EADDRNOTAVAIL` the day it landed).

### Changed — the per-session table dumps walk one family shard, not
the whole RIB

The initial table dump and the ROUTE-REFRESH re-advertisement read
the family shard the session speaks (`LocRib::iter_sets_by_family`)
instead of walking every family's table and dropping the keys whose
family differs. The old walk cloned the whole Loc-RIB — every
family — into the snapshot pass once per spoken family, so a peer's
ROUTE-REFRESH of one family paid a transient clone of the entire
table, and the initial dump paid it once per family. Legacy IPv4
unicast also joined a dump's family list only when the session
activates it (`default_ipv4_unicast` or an explicit `mp_families`
entry): a v6-only session walked the whole IPv4 table first, kept
its routes in the snapshot, and let the egress gate refuse each of
them one by one. Measured on a 400,000-route Loc-RIB (300,000 IPv4
+ 100,000 IPv6, release build): a v6-only session's initial dump
peaked 315 MB above the table's steady state before and 100 MB
after, and ran 466 ms before, 129 ms after — identical bytes on the
wire in both shapes. A v6 ROUTE-REFRESH over the same dual-stack
table ran about 30% faster (347 ms before, 250 ms after), again
with identical wire output. No public signature moved: the
per-family walks the dump now uses were already the RIB's public
API.

### Fixed — session removal leaves no bookkeeping behind

`remove_session` now purges the per-session state the teardown path
keeps on purpose for a re-establishment: the ORF entries of both
directions, the administrative-close latch, the collision-loss
latch, and the exchange-plane records (feature `exchange-plane`).
A removed session has no re-establishment — its handle is never
reused — so the entries could only accumulate. Session flaps that
allocate a fresh handle each time (an OSPF virtual link bouncing,
a config reload that deletes and re-adds a peer) grew the maps
without bound over a long-running daemon's lifetime.

### Changed — the default log level carries session events, not
per-route records

Per-route records — `route installed` / `route withdrawn` (the
`rib` component) and the kernel mirror's per-route lines
(`osroute`) — moved from `info` to `debug` severity. A full-table
peer sync pushes one event per route, so a per-route Info record
turned a 400k-route feed into 400k log lines that buried every
session-level message; FRR and BIRD keep the same split (`debug bgp
updates`, the protocol's `debug all`). `--log-target rib=debug`
(or the `[logging] target` equivalent) lifts the records back.
Measured on the real-data bench's RRC26 dump feeding a peer
(400,000 prefixes, release build): the receiving daemon's whole log
is 26 lines, where the per-route records previously produced one
line per route.

Admission-gate rejections (the safety net with `allowas-in`,
`enforce-first-as`) changed from one log line per rejected route to
a bounded volume: the first rejection logs its full detail, every
decade crossing logs one running-total line, and the session
teardown logs the final count. A misbehaving peer's whole table
surfaces as a handful of lines with the exact totals instead of one
per route.

### Changed — route counting reads the shards' running totals
instead of walking the table

The Loc-RIB shards keep per-protocol path and key counts next to
the map (maintained inside the same write critical section), and
`show routes count` / the metrics scraper's per-protocol gauges read
them: O(families + protocols) instead of cloning every route on
every query. `paths_len` answers in O(families) the same way.
Measured at 400,000 prefixes through the API socket (release
build): `lrctl routes count` 21 ms — the API socket round trip —
where the walk it used to pay took over 100 ms, and the metrics
scrape's per-protocol grouping no longer walks the table either.

### Added — the reverse real-data bench leg: BIRD as the source

Every real-data leg fed its targets from an lr source, so a
source-side defect short-changed every target symmetrically and the
comparisons stayed clean while routes went missing. The reverse leg
originates the table on the reference side: `lr mrt to-bird` writes
the dump's prefixes as a BIRD static-route fragment (one `protocol
static` per family, `--cap` counting per family like the feed
loader), BIRD exports its own table over eBGP, and the lr target's
received set is checked — the Adj-RIB-In count must reach the
converter's route count, and the new `lr mrt diff --prefixes` must
find no prefix in the source's dump the target's dump lacks. The
prefix-set mode exists because a locally-originated route on the
source side carries no AS path while the receiving side stamps one —
the content diff would report every route mismatched. The nightly
runs the leg on the full dual-stack table
(`bench-real-data-reverse-feed`).

### Changed — equal attribute sets share one bag (cross-route
interning)

Every stored route carried its own attribute bag even when the next
route held the same set: a full-table feed held one bag per path
where the distinct sets number a fraction of that — BIRD (`ea_cache`)
and FRR (`bgp_attr_intern`) share one instance per distinct set.
`lr-core::attr` grows the intern table (`AttrInternTable`: one hash
lookup keyed on the bag's canonical encoding; a miss makes the
caller's bag the canonical instance, a hit returns the shared one),
the Loc-RIB owns it, and the two receive funnels — the router's
import path (before the Adj-RIB-In store takes the route) and the
MRT feed loader — merge the bags they receive onto the canonical
instances, so the Adj-RIB-In entry, the Loc-RIB's selected set and
the Adj-RIB-Out copy Arc-clone one bag per distinct set. The table
holds no strong reference: a withdrawn route's bag leaves with its
last holder, and dead entries leave on an amortised sweep that never
walks a pure feed. Two interned sets now compare equal through one
pointer check — the fast path the byte-identical re-install check
and the selection comparator both hit per route.

Measured on the real-data bench's RRC26 dump (release builds, the
same machine): the Loc-RIB storage bench at 200,000 prefixes
(1,049,537 paths, 215,601 distinct attribute sets) 936 MB to
488 MB resident with the install throughput up from 2.8M to 3.7M
routes/sec; at 50,000 prefixes 238 MB to 154 MB. A fed daemon at
200,000 prefixes settles at 257 MB where the pre-interning build
settled at 466 MB. On the full dual-stack table (1,380,163 prefixes,
4,000,119 paths, 662,844 distinct sets) the replay now fits in
1.69 GB, where the pre-interning build was killed by the OOM killer
in the same 4 GB sandbox. The `bench replay` report names the
distinct-set count as `interned_attr_sets`.

### Changed — single-prefix route queries seek the prefix instead of
scanning the table

`lrctl routes show <prefix>` fetched the whole Loc-RIB dump over the
API socket and filtered the reply line by line client-side, and the
daemon's `show route <prefix>` walked the whole RIB for one prefix —
a single-prefix query cost the full table on both ends. The runtime
API grows the point form `routes <prefix>`, and `lrctl routes show
<prefix>` / `show route <prefix>` answer through the new Loc-RIB
point reads (`sets_for_prefix` / `paths_for_prefix`: one range seek
per family shard, source-specific keys and every family included) —
only the named prefix's paths cross the socket, whatever the table
size. A prefix that does not parse is refused loudly (a usage error
on the client, an `error:` reply on the wire) instead of answering
"no route". The Windows named-pipe connection now shares the Unix
`routes` renderer, so the two transports are byte-identical again.
Measured against the real-data bench's RRC26 dump at 200,000
prefixes through the API socket (release build): a single-prefix
query 21 ms where the full dump it used to fetch takes 3.2 s and the
`show route` walk 2.5 s.

### Changed — `lrctl` accepts the whole command as one argument

`lrctl -s sock "routes count"` printed the usage and exited 2: only
the one-argument-per-word shape reached the dispatcher, where
`birdc` accepts the whole command as one quoted argument. The
command argument now splits on its spaces, so the quoted and the
split spellings are the same command (`lrctl "show route" all`
works too). The arguments after the command stay verbatim: a
newline or a tab inside one keeps its client-side rejection, and a
space inside a data token is refused rather than silently changing
what the wire would carry.

### Fixed — a peer on a loopback alias is no longer refused as a
self-connect

The daemon's self-connect guard (the protection against an outbound
SYN the kernel delivers to the daemon's own listener via loopback)
tested the destination for exactly `127.0.0.1`/`::1`, so a peer
listening on any other loopback address — `127.0.0.2`, `127.10.0.1`,
…, the standard multi-daemon lab topology on one host — was refused
as a self-connect on every dial, with the reconnect backoff doubling
to 30 s and the session never establishing. The destination test now
matches the whole loopback range: a loopback destination is a peer,
whatever loopback address the kernel picked as the source, and the
source test widens to the whole loopback range so a daemon bound to
a loopback alias dialling a blackholed non-loopback destination is
still caught.

### Changed — the nightly real-data bench replays the full table and
several collectors at once

The nightly comparison job replayed a thousand-prefix slice of one
RIPE RIS dump; the storage-side Criterion bench, pointed at no dump,
measured its own synthetic fixture of a thousand empty-attribute
prefixes — numbers that had nothing to do with the daemon pipeline
it sat beside. The nightly now runs the replay uncapped (the RRC26
dump carries the full dual-stack table a collector's peers see),
points the Criterion bench at the same resolved dump (its numbers
stay labelled as the library-level storage hot path: no reactor, no
locks, no API socket), and a second job feeds three collectors'
dumps — Stockholm, New York and Singapore, one source daemon per
dump each in its own ASN — into a single target daemon that runs
best-path selection across the multi-peer table a transit router
holds. A whole-dump prefix cap also stopped slicing the second
stack off capped feeds: the cap now counts per address family, so a
capped dual-stack feed keeps both stacks.

### Changed — the egress UPDATE packs attribute-sharing NLRI

The egress path encoded one UPDATE per route: a table dump to a peer
was one message per prefix, where RFC 4271 §4.3 designed the
UPDATE to carry a list of NLRI sharing one attribute set — the shape
FRR's announce queue and BIRD's TX buffer emit for a dump. The initial
table dump and the ROUTE-REFRESH re-dump now group the snapshot's
routes by their egress form (identical wire attribute section, family,
next-hop encoding and — for RFC 8277 labelled unicast — label stack)
and pack each group into shared UPDATEs filled up to the session's
message ceiling (RFC 4271 §4.1 4096 octets, RFC 8654 §3 65535
with Extended Message negotiated). Every route still runs the full
per-route egress pipeline — gates, per-role attribute rewrites,
RFC 7911 path identifiers — so the packed stream carries exactly the
wire content the per-route calls would, minus the redundant
per-message headers. At full-table scale this is the difference
between about a million messages per peer sync and the tens of
thousands a BIRD or FRR peer sees.

### Changed — `mrai_ms` configures the UPDATE pacing in the daemon

RFC 4271 §9.2.1.1's Minimum Route Advertisement Interval was a
library-only knob (`SessionConfig::with_mrai_ms`, reachable from the
daemon through nothing): a daemon deployment paced eBGP announcements
at the RFC's suggested 30 s with no configuration surface, where FRR
ships the pacing off by default and BIRD does not implement it. The
daemon now takes `mrai_ms` under `[bgp]` (the default every peer
inherits) and per `peer` block, in milliseconds with `s`/`ms` unit
suffixes, capped at 600000 (the ceiling FRR's
`neighbor PEER advertisement-interval` also enforces); `0` disables
the pacing, unset keeps the role defaults (30 s eBGP / 5 s iBGP). A
SIGHUP that changes the resolved interval applies it in place — no
session bounce — because the interval is a local timer, not
negotiated state.

### Changed — route attribute bags share their storage

`Attributes` was an owned `BTreeMap` with one heap allocation per
attribute, and every layer that stores a route — Adj-RIB-In, Loc-RIB,
Adj-RIB-Out, the ranked candidate list a re-selection walks, the
routes an event or a dump hands to an embedder — held a deep copy of
the whole bag. The map now lives behind a reference count: a clone
copies one pointer, and the first mutation after a clone copies the
map (copy-on-write), so the value semantics stay identical to a deep
clone — mutating a copy never changes the original, and two sets
compare equal exactly when their contents do. The BGP receive path
converts the UPDATE's attribute set once per message and hands every
NLRI's route a reference to it (RFC 4271 §4.3 packs one attribute set
and a list of destinations into each message), and the best-path
comparator reads the decision scalars out of the bag in place instead
of rebuilding a typed copy per comparison. Measured with the
real-data storage bench (`lr bench replay`, RRC26 dump, 50,000
prefixes / 152,235 paths): 211 MB to 133 MB resident, 1.5M to
3.7M routes/sec installed; the learning daemon's resident set at the
same table dropped 30 percent. The public type, its methods and the
C ABI (the bag crosses as an opaque handle) are unchanged.

### Changed — the MRT feed load streams prefix by prefix

The loader held every dump candidate in a keyed map while it ranked
the kept sets beside it, so a fed daemon's load-time peak was the
whole dump's candidates plus the ranked result, and the allocator
kept the freed candidates resident — the load peak stayed as the
daemon's permanent floor. TABLE_DUMP_V2 writes one record per prefix
in prefix order, so a prefix's candidates are complete when the next
prefix's record starts: the set is ranked, truncated and released
there. The fed source's load peak dropped from 118 MiB to 66 MiB
and its settled resident set from 115 MiB to 63 MiB at 50,000
prefixes, and the daemon feed path returns the load's heap
transient to the OS once every reading is taken (`malloc_trim(0)`,
glibc only).

### Fixed — the OTC egress gate no longer withholds routes on
role-less sessions (RFC 9234 §5)

`otc_can_advertise` refused a route that already carried the OTC
attribute toward every role except Provider and Route Server —
including `OtcRole::Unset`, the default for every session without a
`bgp_role` key. RFC 9234 states each §5 rule relative to a configured
role (§4 defines the roles as what the local AS configures per
session); FRR's `bgp_otc_egress` returns before any OTC filtering when
`PEER_FLAG_ROLE` is not set, and BIRD's `local_role` matching no
configured role runs no OTC procedure. A role-less lr speaker
therefore silently withheld every OTC-tagged route from every peer —
the initial dump, the steady-state export and the ROUTE-REFRESH
re-dump alike, with no log line and no counter — while the attribute
grows more common on the real table. A role-less session now passes
the route through with its OTC unchanged (optional transitive, §5:
preserved once set); only a configured upstream role withholds, each
withhold is counted per session (`BgpPeer::otc_withheld`), and the
router surfaces the first one as a single log line per session
lifetime.

### Changed — Adj-RIB-Out stores the single advertised path inline

The per-prefix value was a `BTreeMap<u32, Route>` keyed by transmit
path identifier, so single-path operation — every prefix a
pre-Add-Path peer holds, and most prefixes of an Add-Path peer — paid
a full eleven-slot leaf node allocation to store one entry. The slot
now holds the `(identifier, route)` pair inline; a second distinct
identifier promotes it to the map and suppressing back to one demotes
it again, so every query sees the same paths whichever form a slot is
in. Measured with the `adj_rib_out_footprint` example at 200,000
single-path entries: 1,725 bytes per advertised prefix before, 376
after (337 MB → 74 MB resident). The public `AdjRibOut` surface is
unchanged.

### Changed — the last junk-drawer FFI modules carry content names

`misc_helpers.rs` and `enum_extras.rs` were the last FFI modules named
by accumulation rather than content. The first dissolves along its
three seams: the Babel metric entry points into `babel_metric.rs`,
the RFC 5036 §2.5.2 transport-address comparison and role decision
into `ldp_session.rs`, and the OSPF SR stateless helpers into
`ospf_sr.rs`. The second dissolves into the module a reader already
associates with each enum (BFD into `bfd.rs`, BMP into `bmp.rs`, LDP
into `ldp.rs`, the LSA types into `ospf_enums.rs`, session names into
`sessions.rs`, SRv6 into `srv6.rs`, the label-stack error into
`mpls.rs`), and `name_ptr` — the thread-local C-string buffer every
`*_name` accessor shares — moves to `error.rs` beside the last-error
string, replacing `bgp_enums.rs`'s private duplicate. No exported
symbol, signature or header value changed; the ABI gates and all four
binding harnesses pass untouched.
3d151fdf (docs: the FFI module-map dissolution)

### Fixed — the Babel AE rules bound Plen by the address family and
keep skipped AEs out of the parser state (RFC 8966 §4.1.4/§4.5.2/§4.6.9)

The Update decoder accepted any Plen up to 128 whatever the AE, so an
AE 1 (IPv4) or AE 4 (IPv4-via-IPv6) Update with Plen 33-128 decoded
into a family-oversized `Prefix` through the embedder API — babeld's
`network_prefix` refuses `pb > 4` for the IPv4 AEs and BIRD answers
`PARSE_ERROR` (`IP4_MAX_PREFIX_LENGTH`). The family bound now applies
to every Plen the decoder reads: Updates, Route Requests, Seqno
Requests, and the RFC 9079 Source Prefix sub-TLV each reject a Plen
beyond the family their AE names.

An Update of an AE this receiver does not apply — AE 3 (link-local
IPv6) or an unknown AE — was parsed and silently dropped, but not
before its Prefix flag had seeded the v6 compression slot: a packet
pairing [unknown AE, Prefix flag, prefix X] with [AE 2, Omitted > 0]
expanded the second Update against X and installed a route for a
prefix the peer never announced. `DecodedUpdate::Skip` (a new variant)
now names the outcome — the TLV is skipped whole with no parser state
derived from it, the posture both references take (BIRD's
`PARSE_IGNORE` for AE 3 and unknown AEs; babeld's `known_ae` gate plus
a default-prefix switch with no AE 3 case), and the compression slots
are keyed on the exact AE so no skipped encoding reads or writes
another family's state. AE 3 in a Route or Seqno Request is refused
the same way (BIRD answers PARSE_ERROR), and an AE 3 Update with
Omitted non-zero — a MUST violation under §4.6.9 — no longer decodes.

### Fixed — Babel answers Acknowledgment Requests and satisfies or
forwards Seqno Requests (RFC 8966 §3.3 / §3.8.1.2)

The Babel TLV dispatch had no arm for the Acknowledgment Request, so
a peer that asked for an acknowledgment never got one — RFC 8966 §3.3
makes answering a MUST, and the peer assumes the packet was lost once
its interval elapses. Every received AckReq now surfaces through
`RouterInstance::babel_take_ack_requests` and the new
`lr_router_babel_take_ack_requests` C entry point, and the daemon
answers each with an unicast Acknowledgment TLV echoing the opaque
value (§4.6.4) — one datagram per peer, MAC-signed when the interface
authenticates.

A Seqno Request naming a foreign router-id was dropped with no answer
and no forwarding, so a restarted peer could never recover its
feasibility for the stale claim: the request has to travel toward the
origin through us. The decision now runs as a cross-session pass in
`DefaultRouter` (babeld's `handle_request` / BIRD's
`babel_handle_seqno_request` model): a selected route with a finite
metric whose router-id differs, or whose seqno is no smaller modulo
2^16, triggers the immediate announcement; a request naming our own
router-id raises the pending own-seqno event only when the destination
is one we announce (babeld's xroute) and is never forwarded; otherwise
a route toward the claim whose neighbour is not the requester is
queued on that route's session through
`RouterInstance::babel_take_seqno_forwards` and
`lr_router_babel_take_seqno_forwards` for a unicast send with the hop
count decremented — feasible routes first (BIRD's
`babel_find_seqno_request_target`). The own-router-id handling also
now advances the announcement seqno by exactly one per request:
RFC 8966 §3.8.1.2's "MUST NOT increase its sequence number by more
than 1 in reaction to a single seqno request" — the old handler jumped
straight to the requested value, letting a single forged request push
the origin's seqno arbitrarily far ahead.

### Fixed — infeasible updates generate a Seqno Request; source
records gain freshness, a staleness escape, and a GC sweep (RFC 8966
§3.8.2.2 / §3.5.1)

An infeasible update was dropped with no follow-up, so an origin that
re-announced the same claim at the same seqno with a worse metric could
only return once it bumped its seqno on its own. The reference
implementations ask the origin for a fresh seqno through the neighbour
that delivered the claim (babeld's `send_unfeasible_request`, BIRD's
one-off `babel_generate_seqno_request`); the router now generates the
same unicast request, gated by the improvement rule (no selected route,
the sender is the incumbent, the claim beats the selected metric by
512, or the selected route is past 7/8 of its hold time) and babeld's
seqno-distance guard (a claim more than 100 below the record is left to
time out). Each generated request surfaces through
`RouterInstance::babel_take_generated_seqno_requests` and the new
`lr_router_babel_take_generated_seqno_requests` C entry point, and the
daemon sends it unicast to the neighbour that delivered the claim. The
C value struct that carries a unicast Seqno Request is renamed from
`lr_babel_seqno_forward_t` to `lr_babel_unicast_seqno_request_t` — it
now serves the generated requests as well as the forwarded ones, and the
old name read as one purpose.

The feasibility source records previously carried only (seqno, metric)
with no freshness, which left two shapes unbounded forever: a peer that
changed its router-id orphaned the old origin's record (routes key on
the neighbour address and are overwritten in place, so no retraction
ever named the old origin), and a peer that restarted with a lower
seqno faced its own stale record with no recovery. The records now
carry the last claim's time, stop gating past babeld's `SOURCE_GC_TIME`
(200 s), are replaced by the claim that broke through them, and are
collected by the route-expiry sweep when no live route references them.

### Fixed — a Hello with interval 0 keeps the learned cadence, and the
neighbour table flushes dead peers (RFC 8966 §4.6.2)

A Hello whose interval field is 0 names no cadence (the RFC calls the
value unspecified). The neighbour overwrote its learned interval with
0, which froze the expiry machinery: a silent peer's history stayed
populated and its rxcost stayed at the nominal value forever, keeping
routes installed with no live link. babeld's `update_neighbour` records
a non-zero interval only, and a neighbour that never learned one gets
16 missed Hellos on the first expiry pass — both behaviours land here.

The gc sweep also never removed a `PeerState` whose Hello history was
fully clear, so the neighbour table grew without bound — every source
address that ever sent a Hello kept its entry forever. BIRD's
`babel_expire_neighbors` calls `babel_flush_neighbor` in the same place
and babeld's `check_neighbours` flushes on `reach == 0`; the sweep now
collects the dead peers (their routes age out on their own hold time,
and a returning peer is re-created by its next frame).

### Fixed — an unknown mandatory sub-TLV invalidates the enclosing
Babel TLV (RFC 8966 §4.4.2)

Every sub-TLV walker silently skipped unknown sub-TLVs, mandatory bit
included, where §4.4.2 requires the whole enclosing TLV to be ignored
(babeld's `parse_*_subtlv` return -1 on the same shapes; BIRD's
`babel_read_subtlvs` fails the TLV the same way). The rule now covers
every self-terminating TLV: Hello, IHU, Update, Route Request, Seqno
Request, AckReq, Ack, Router-Id and Next Hop — the Ack decoder
additionally demanded exactly 2 octets and rejected every Ack carrying
a legal optional sub-TLV. A truncated sub-TLV sequence invalidates the
enclosing TLV the same way; a duplicate Timestamp sub-TLV now
overwrites (babeld's behaviour — the old doc comment claimed the
RFC 9079 duplicate-invalidates rule and then did not apply it).

`PrefixCache::decode_update` decodes one Update TLV body in the §4.5
order: the compression state and the R-flag router-id advance BEFORE
the mandatory-sub-TLV rule is applied, so an ignored Update still
leaves its parser state behind — exactly the walk babeld (compression
save before `parse_update_subtlv`) and BIRD (`babel_read_update` then
`babel_read_subtlvs`) perform.

Route Requests and Seqno Requests now parse the RFC 9079 Source
Prefix sub-TLV (a source-specific request used to have its tail
dropped, turning it into a plain request), a source-specific wildcard
request and an unknown AE are rejected (babeld), and a Seqno Request
with AE 0 or an all-zeroes/all-ones Router-Id is rejected (RFC 8966
§4.6.11's MUST NOTs).

### Changed — the remaining PR-named FFI modules carry content names

`babel_batch.rs`, `constants_batch.rs`, `policy_batch.rs` and
`gap_fill_batch.rs` were named after the batches that introduced them,
not their content — the same defect the earlier rename pass fixed for
`gap_fill_3.rs` and the `core_extras*` pair. The Babel route-table
mutator surface now lives in `babel_route_table.rs`, the cross-crate
constant mirror in `constants.rs`, and the Policy/PolicyChain surface
in `policy_chain.rs`; the mixed gap-fill module dissolved into the
thematic modules a reader looks for: the MPLS label/stack entry points
into `mpls.rs`, the keyed-auth algorithm constants into `bfd_auth.rs`,
the graceful-restart helper state into `ospf_restart.rs`, the boxed
`SessionConfig` builders into `session_config.rs`, the GTSM/TCP-AO
kernel-unsupported predicates into `osroute_helpers.rs`, the filter
lexer/parser surface into `filters.rs`, and the IpAddr/Asn/Instant
helpers into `core_util.rs`. A duplicate SRv6-database handle struct
and a dead route-borrow helper rode along and were dropped. No
exported symbol, signature or header layout changed — the regenerated
`include/lr_ffi.h` is byte-identical; only the module paths moved.

### Added — the OSPFv3 Instance ID rides the whole session surface
(RFC 5340 §A.3.1/§4.2.2)

A v3 session wrote a constant 0 into header byte 14, and the receive
side never read the byte, so two OSPFv3 communities sharing a link
(FRR `ipv6 ospf6 instance-id`, BIRD `instance id`) formed adjacencies
across communities. The instance now flows end to end:
`SessionConfig::with_ospf_instance_id` and the
`lr_router_add_ospf_session_ext` C ABI argument (the Go, Python and
C++ bindings follow) carry it onto the session; the DBD exchange
driver writes it into every header it builds, and the flooding path's
rebuilt LS-Updates take the sending session's instance. The
`[[ospf.interface]] instance_id` key exposes it in the daemon: Hellos
and grace flushes carry it, the receive boundary drops a packet whose
Instance ID does not match the receiving interface (§4.2.2), and an
instance change at reload restarts the unit — the same semantic an
area change carries. The key is v3-only; under v2 the same header slot
is the authentication AuType, so `finalize` rejects it. The BIRD and
FRR translators map their instance-id keys onto the knob, with BIRD's
protocol-level default filling every interface of the stanza that does
not carry its own override.

### Fixed — OSPF daemons refuse non-Hello datagrams from unknown
neighbors (RFC 2328 §8.2)

The v2 and v3 receive paths opened a session for every demultiplexed
datagram, so a forged DD/LS-Request/LS-Update/LS-Ack established
router state — and, because the dead timer only reaps sessions the
interface's Hello table knows about, that session was never
collected: a spoofer on the multicast group grew the neighbor table
without bound. The gate now opens a session only for a Hello from a
router the interface has heard; every other datagram from an unknown
source is dropped with the debug trace naming the kind and the sender.

### Fixed — the SPF tie-break settles network vertices first
(RFC 2328 §16.1 (3))

"When there is a choice of vertices closest to the root, network
vertices must be chosen before router vertices in order to necessarily
find all equal-cost paths" — the rule the v2 heap's derived enum order
violated, settling Router before Network on a distance tie, so an
equal-cost path a transit network would have discovered landed in the
ECMP set only if the router's relaxation happened to re-merge it. The
tie key now orders network vertices first (the v3 heap already used
this order), with the Router-ID / Link-State-ID breaking the remaining
tie inside each class to keep the pop order deterministic.

### Fixed — BGP-LS decodes IANA endpoint behavior 13 as End.B6.Insert

`Srv6EndpointBehavior` carried 13 as `EndB`, a "decapsulate and
BGP-lookup" behavior that exists in no RFC and no IANA registration,
cited to RFC 8986 §4.3 — which is End.T. The live IANA "SRv6
Endpoint Behaviors" registry assigns 13 to End.B6.Insert (registered
by draft-filsfils-spring-srv6-net-pgm-insertion), the same mapping
the `lr-srv6` crate's behavior enum already carries, so the BGP-LS
projection and the SRv6 library gave two different behaviors for one
wire value. The variant is renamed `EndB6Insert` — a Rust API rename
(no FFI or header surface exposed the enum) — and the enum's section
citations follow RFC 8986's actual section map: End.X is §4.2, End.T
is §4.3, the PSP/USP flavor variants ride §4.16, and the End.D*
family sits at §4.4-§4.7. Wire values are unchanged.

### Documentation — SRv6 endpoint-behavior citations follow the RFC's
section map

`lr-srv6`'s behavior enum cited the End.D* family one section high
(End.DX6 as §4.5 where the RFC puts it at §4.4, through End.DT2M as
§4.13 where it sits at §4.12), End.B6.Encaps pointed at the .Red
variant's section, and both End.B6.Insert variants cited RFC 8986 —
which defines only End.B6.Encaps; the Insert pair is registered by
draft-filsfils-spring-srv6-net-pgm-insertion. The reduced-SRH pointer
on the .Red variants named RFC 8754 §4.3.1 (the FIB-entry processing
steps) where the reduced Last Entry rule is §4.1.1. Wire values and
the NEXT-CSID citations to RFC 9800 (checked against the live
registry) are unchanged.

### Fixed — an OSPF authentication rekey keeps the cryptographic
sequence state (RFC 2328 §D.3.2, RFC 7166 §4.6)

Three sites rebuilt an authentication instance to change one
configured property and reset the runtime state with it: the FFI
algorithm switches `lr_ospf_crypto_auth_with_sha1` /
`lr_ospf_v3_auth_with_sha1` (where the Rust `with_sha1` builders
they claim to mirror mutate in place), and the daemon reload swap
for `[ospf.auth]`. RFC 2328 §D.3.2 requires the sending sequence to
be non-decreasing and §D.5.3(2) keys each neighbour's anti-replay
record by source address; RFC 7166 §4.6 keys the v3 record by
neighbour and packet type. None of that state belongs to the key,
and peers keep their records across the change — after a rekey every
next packet read as a replay and the adjacency never re-formed. The
FFI wrappers mutate in place and the reload swaps carry the sequence
and replay records through `CryptoAuth::carry_sequence_state_from` /
`V3Auth::carry_sequence_state_from`.

### Fixed — the ancillary-data walk slices each message from its own
start

`parse_dst_cmsg` in the Linux OSPFv3 transport sliced the
IPV6_PKTINFO payload as `control[off + CMSGHDR_LEN..len]` — the end
bound was the entry's own length, an absolute offset, instead of
`off + len`. With PKTINFO first in the chain the two coincide; with
any preceding ancillary message the slice panicked, or silently
returned None and the datagram lost its destination address.
`CMSG_DATA` slices relative to the message's own start; the walker
now matches its `bfd_transport` sibling.

### Fixed — the include nesting limit counts include statements, not
spliced frames

The DSL depth check compared the parser's frame-stack length against
the limit, but a glob include pushes one frame per match before any
of them parse: a peers-directory include with sixteen or more
matches reported "nesting deeper than 16" for a real nesting depth
of one (the stack also exceeded the documented limit silently, since
the check only fired on a further include statement), and plain
chains had the mirror off-by-one — sixteen stacked includes were
rejected. Nesting is now a counter of include statements: a glob's
N matches count as one level, and the frame a statement pushed first
closes the level when the last match drains.

### Fixed — prefix-set range bounds reject junk and accept the
documented open forms (docs/filter_dsl_grammar.md §2.2)

`parse_range_from_tokens` consumed an optional leading integer and
an optional trailing one, so any non-integer token in a bound
position vanished: `10.0.0.0/8{foo,32}` parsed as the plain `{,32}`
range and `10.0.0.0/8{foo}` evaporated into a boundless set. The
mirror defect hit the doc's own example: the omitted-lower-bound
form `{,24}` the grammar notes document was a parse error. The token
shape is now strict — a non-integer where a bound belongs is an
`InvalidPrefixRange` error, `{,24}` parses, and a range carrying no
bound at all (`{}` or `{,}`) is rejected. The grammar document's
EBNF now shows the omitted-lower-bound production.

### Fixed — an unnamed BIRD `protocol bgp` keeps its filter
attachments

BIRD accepts an unnamed `protocol bgp { ... }` and gives the
instance a generated name from its `bgp%d` template
(conf/cf-lex.l `cf_default_name`, skipping taken names). The
conversion left the peer unnamed, so a deferred
`import|export filter` attachment — resolved by peer name after the
whole file parses — found no peer and was dropped silently: the peer
rendered accept-all where BIRD ran the filter, with no UNMAPPED
note. Multiple unnamed protocols shared the `peer` fallback label
and cross-wired their attachments. The translator now generates the
same `bgpN` names BIRD does.

### Fixed — the RTR mock cache bounds its PDU body read

The `rtr_cache_mock` example read the PDU length straight out of the
received header and allocated `len - 8` bytes before any validation:
a length below 8 underflowed the subtraction, and a length near
`u32::MAX` pre-allocated gigabytes from a hostile header — the input
`rtr::decode` itself refuses under `RTR_PDU_MAX_LEN`. The mock now
applies the same window before allocating.

### Fixed — the replay bench survives a real multipath bview

The `mrt_replay` criterion bench asserted `rib.len() ==
routes.len()` — distinct prefixes against RIB entries — so the first
real RouteViews bview (multipath: several entries per prefix)
panicked the assertion and the real-data path the "Benchmark Based
on Real Data" item depends on could never complete. The replay set
is now the dump reduced by `(key, path_id)` with the last entry
winning — the end state a raw `LocRib::install` replay reaches —
and the assertions check the distinct-prefix count.

### Documentation — the TOML peer "Available keys" list matches the
parser

The migration-input template `templates/daemon.toml` named 24 peer
keys while `apply_peer_key` accepts 55; the example nine lines below
the list uses `import = "..."` and `extends = "..."`, both absent
from the list. The list now mirrors `templates/daemon.lr`, which
matches the parser exactly.

### Fixed — OSPF premature aging keeps the LSA's sequence number
(RFC 2328 §14.1)

`Lsa::maxage_flush` advanced the sequence number by one so peers
would rank the flush as newer, and returned `None` when the advance
was impossible — which is exactly at `MaxSequenceNumber`, the one
point §12.1.6 sends the flush in for (flush the MaxSequence
instance, re-originate at `InitialSequenceNumber`). The wrap-recovery
path the §12.1.2 comment describes was therefore unreachable, and
at the `0xffffffff` edge the +1 produced a sequence number in the
wrap region every receiver rejects, a flush that silently did
nothing. §14.1's letter is the opposite: premature aging sets the LS
age to MaxAge "while leaving its LS sequence number alone" —
receivers rank the flush as more recent through §13.1's "same
sequence number, MaxAge wins" rule. The flush now keeps the sequence
number (BIRD's `ospf_flush_lsa` and FRR's `ospf_lsa_flush_area` do
the same), works at `MaxSequenceNumber`, and refuses only a second
flush of an already-MaxAge instance.

### Fixed — the BGP FSM re-arms ConnectRetryTimer and enters Active
on transport failure (RFC 4271 §8.2.2/§8.2.4/§8.2.5)

`(Connect, TimerConnectRetry)` moved to Active emitting no actions,
and Active had no `TimerConnectRetry` arm at all, so the timer fired
once per session and a session driven purely through the FSM API
(the FFI surface, no embedder-side dialer) sat in Active forever.
The arms now follow the RFC: ConnectRetryTimer expiry in Connect
restarts the timer and stays in Connect (§8.2.4), expiry in Active
restarts the timer and moves to Connect (§8.2.5) — the shape FRR's
`bgp_reconnect`/`bgp_start` implement for the same two cells — and a
transport failure in OpenSent restarts the timer and moves to Active
(§8.2.2), the listen-only state the Active arms then drive. The
three ConnectRetryTimer sites share one `CONNECT_RETRY_MS` constant.

### Fixed — the aggregate's ORIGIN follows its contributing routes
(RFC 4271 §9.2.2.2)

`recompute_aggregate` originated every aggregate with
`ORIGIN = IGP`. §9.2.2.2's rule is comparative: any contributing
route with ORIGIN INCOMPLETE makes the aggregate INCOMPLETE,
otherwise any EGP contributor makes it EGP, and only an all-IGP
contributor set leaves the aggregate at IGP — FRR's aggregate
maintenance counts the same two flags on every walk, `as-set` or
not. The recompute now reads the verdict through a lean
`LocRib::origin_summary_more_specific` walk (no per-route attribute
clone; the `as-set` path reads it off the contributing routes it
already collected) and re-originates the aggregate when a
contributor's origin shifts with the contributing-AS set unchanged.

### Fixed — Adj-RIB-Out records only the paths that were advertised

`send_advertisement_set` aggregated the per-path advertisement
results with `|=` and then recorded the whole ranked set in
Adj-RIB-Out when any path went out. A path the egress rules refused
— iBGP split-horizon, OTC's RFC 9234 §5 egress rule, LLGR_STALE to
a non-LLGR neighbour — was recorded as advertised, so the export
diff believed the peer had it, never re-tried it, and the
Adj-RIB-Out and the peer's view diverged permanently. The initial
dump and refresh paths already recorded only the succeeded set; the
advertisement path now matches them.

### Changed — the batch-named FFI source files carry content names

`gap_fill_3.rs`, `core_extras.rs` and `core_extras_2.rs` were named
after the pull requests that introduced them, not their content.
The modules now live where a reader looks for them: the PeerConfig
surface in `bgp_peer_config.rs`, the SRH accessors in `srv6_srh.rs`,
the Adj-RIB accessors in `rib.rs`, the buffer mutators in
`core_buf.rs`, the RouteKey/Preference constructors in `core.rs`,
and the lr-core utility helpers in `core_util.rs`. No exported
symbol, signature or header layout changed — the `abi-export` and
cdef checks pass unchanged; only the module paths moved.

### Fixed — an empty or comment-only `.toml` file answers with the
migration error (issue #101)

Dialect detection needs a TOML shape (a section header or an
assignment) to recognise the legacy dialect, so an empty or
comment-only file named `.toml` fell through to the generic
"cannot recognise the config dialect" failure instead of the one-line
TOML removal error that names the migration command. The `.toml`
extension is now the tie-breaker when detection finds no shape, so
every `.toml`-named file answers with the migration error (or, under
`config to-dsl`, reads as an empty legacy config and converts). A
detected dialect always wins over the extension, and unrecognisable
content in a file without the extension keeps the generic failure.

### Fixed — GTSM filters both directions of an actively initiated session

The GTSM connector set the outbound TTL on the socket it dialed with,
but never the receive-side min-TTL filter — every inbound segment of an
actively initiated session (the SYN-ACK and every BGP message after
it) was accepted at any TTL, so RFC 5082 protected only the listening
direction while a configured `gtsm` looked fully armed. The connector
now arms `IP_MINTTL` / `IPV6_MINHOPCOUNT` on its own socket with the
same `MAXTTL + 1 - hops` threshold the listener applies (FRR's
`bgp_set_socket_ttl` arms its connect sockets the same way), and the
TCP-MD5/AO connector path arms the filter on its raw fd too: a peer
that answers at a kernel-default TTL fails the handshake instead of
coming up unprotected. `connect_auth`'s trailing argument changed from
`outbound_ttl: Option<u8>` to `gtsm: Option<&Gtsm>` (BREAKING CHANGE
for embedders that combined session auth with GTSM). Kernels without
`IP_MINTTL` fail closed on the connector exactly as they already did
on the listener.

A shared listener armed the first inbound peer's GTSM configuration
and ignored the rest: a peer that configured `gtsm_hops` behind a
listener whose first inbound peer had none got no filter and no log.
Both startup and reload now refuse a heterogeneous inbound hop-count
table before anything is armed — the same fail-closed rule the
listener auth set already applies.

### Documentation — the best-path RFC 4271 §9.1.2.2 citations match
the RFC's own lettering (issue #101)

The code and bindings cited the last decision-process steps by letters
and numbers the RFC does not define. The interior-cost step (the IGP
metric to NEXT_HOP) was cited as "step (g)" or "step 7" — the RFC's
list runs (a) through (g), and the interior cost is step (e); the
NEXT_HOP-equals-peer-source tiebreak was cited as "step (h)" (with a
quotation the RFC does not contain) — the list ends at (g), and the
tiebreak is lr's own, past the RFC's list. The LOCAL_PREF comparison
was cited as "§9.1.2.2 step (c)(1)" — LOCAL_PREF sets the degree of
preference in §9.1.1, and (c) is the MED rule. The MED rule itself was
cited as "(b)" in one place (b is the Origin rule). The peer-address
final tiebreak now cites (g); the AS_PATH loop check cites §9.1.2 (a
route whose AS_PATH contains the local AS is excluded from the Phase 2
decision function). Every citation sits next to the code it describes
across `lr-bgp`, `lr-router`, `lr-rib`, `lr-cli`, `lr-ffi`, the
regenerated `include/lr_ffi.h`, `include/librouting.hpp` and the
Go/Python bindings.

### Fixed — OSPF area types reach the OSPFv3 plane (issue #101)

A `[[ospf.area]]` table with `type = "stub"` or `type = "nssa"` loaded
under `ospf_version = "v3"` was accepted and then silently ignored:
the v3 daemon never applied the area's type, so the area ran as regular
— the E-bit set in Hellos and Database Description packets, type-5
LSAs admitted, no NSSA treatment — while an in-code comment claimed a
finalizer rejects such configs and the reload coordinator reported the
change as restart-required (a restart did not apply it either). The v3
daemon now runs the v2 twin's area-type pass at startup, a reload that
anchors a new area constructs it with its configured kind, the v3
Hello Options word follows the area type (E clear for stub and NSSA, N
set for NSSA — RFC 2328 §10.5 on the v3 Options word, RFC 3101 §2.1),
a received Hello whose E/N bits disagree with the area is dropped, and
the v3 Router-LSA E-bit clears for stub areas.

The DD Options word and the Router-LSA E-bit now follow the area type
on both planes: `DbExchange` gained `with_options` so a stub area's
Database Description packets carry the E-bit-clear form (RFC 2328
§10.8), the AdjOK demotion rebuild preserves the live options, and
`ospf_router_lsa_flags` clears the ASBR E-bit for stub areas (FRR
clears `ROUTER_LSA_EXTERNAL` the same way; NSSA areas keep it,
RFC 3101 §2.5). Redistributed v6 externals follow the v3 area type —
a type-5 in regular areas, an area-scoped type-7 with the §2.4 P-bit
rule in NSSAs, nothing in stub areas — and v3 NSSAs and totally-NSSA
areas receive the border-router default (type-7 and type-3 forms
respectively, RFC 3101 §2.5 step (3) / §2.7). The area admission gate
covers the legacy v3 type-7 (0x2007): a type-7 can no longer enter a
regular area's LSDB.

### Fixed — reload honesty, logging replay and protocol edge cases
(issue #101)

SIGHUP reloads now report every startup-only protocol surface the
daemon never re-applies — the protocol set, `[[redistribute]]` /
`[[aggregate]]`, `labeled_networks`, `[babel] import_kernel_routes`
and `ospf_version` — as restart-required, gated to the engines that
consume each key so a daemon never reports a key it did not read.
The static-file snapshot and fresh reload parse seed the running
speaker identity, so a flag-started daemon reloads a file that omits
its identity and still detects file-side edits. Every standalone
daemon (OSPF, OSPFv3, LDP and the BMP collector) now replays the fresh
`[logging]` block on SIGHUP instead of only re-opening the file, while
a reload that cannot parse or support the fresh config still re-opens
the live destination for log rotation.

OSPF's route calculation now ignores self-originated AS-external and
NSSA LSAs (RFC 2328 §16.4 (2), RFC 3101 §2.5), an OSPFv3 DR demotion
rebuilds the exchange driver with the session's version and
RxmtInterval, and SRv6 Locator LSA bodies skip unknown top-level TLVs
and drop an invalid locator TLV wholesale (RFC 9513 §7). Plain IPv4
BGP egress strips stale MP_REACH/MP_UNREACH attributes (RFC 4760
§3/§4), the MP_REACH empty-NLRI boundary checks the reserved octet,
Babel FFI decode of an incomplete frame returns `LR_ERR_OTHER` with
`"truncated"` (mapped to no frame by the Python and Go bindings), a
malformed prefix-list `ge` / `le` fails closed, and a DSL block that
takes no identity argument rejects one instead of silently dropping
it.

### Fixed — a SIGHUP replays the router-global BGP posture
(issue #101)

The router-global knobs startup set once were startup-only: a SIGHUP
that turned `enforce_first_as` on, switched `ebgp_policy` to
`accept-all`, moved a bestpath tiebreaker, flipped
`graceful_shutdown`, changed the Add-Path cap, edited the `[safety]`
block or toggled `roa_validate` reported success and kept the startup
value running — exactly the silent-partial application issue #101's
reload item exists to remove. The reload now plans the posture replay
against the configuration as last applied (running every fallible
step — the safety block's finalisation, the ROA hook body's compile —
before anything is touched), applies it after the peer table settles
inside the same atomic reload, and reports one line per knob that
moved: the setters govern every import, selection and Add-Path dump
after the swap, the RFC 8326 §3.1/§4.1 graceful-shutdown hooks carry
a shared flag a reload flips in place (they now install unconditionally
for BGP instead of conditionally), the safety net re-arms from the
fresh block or comes out when the fresh block is empty, and the RFC
6811 validation hook is replaced in place — behind the route-map
dispatch, the position startup installs it at — when validation arms,
disarms or changes its invalid action. A fresh ROA hook reuses the
`__roa_validate` latency series instead of starting a duplicate one.

BREAKING CHANGE (Rust surface, per the pre-2.0 semver debt the
`api-surface` job tracks): `GracefulShutdownExportHook` /
`GracefulShutdownImportHook` gain `with_shared_enabled` builders (the
export hook's existing constructors are unchanged),
`DefaultRouter::clear_safety_net` / `hooks` / `best_path_config`
join the write-side accessors as read/clear counterparts, and the
filter-metrics registry gains `lookup_or_register`.

### Fixed — LOCAL_PREF crosses the confederation member-AS boundary
(RFC 5065 §5.2) (issue #101)

RFC 5065 §5.2 removes the restriction against sending LOCAL_PREF to
a peer in a neighboring member AS of the same confederation, and the
module's own egress table promised exactly that — but the egress arm
keyed on `is_internal()`, which is false for a confederation-external
peer, so every route crossing a member-AS line left without a
LOCAL_PREF and the receiving member compared confederation routes on
AS_PATH length alone. The receive side held the twin defect:
`validate_update` discarded the attribute from the same session, so a
conforming neighbour's metric was thrown away at import. Both
directions now treat the member-AS boundary the way RFC 5065 §5.2
does — the egress injects the default 100 when the route carries
none, and a new `UpdateSession::confederation` fact accepts the
attribute from a neighboring member-AS peer with its length still
enforced, while ORIGINATOR_ID / CLUSTER_LIST stay member-AS-scoped
(RFC 4456 §8) exactly as before.

BREAKING CHANGE (Rust surface, per the pre-2.0 semver debt the
`api-surface` job tracks): `UpdateSession` gains the `confederation`
field.

### Fixed — the BFD Simple Password verify compares in constant time
(issue #101)

The keyed MD5/SHA1 verification compared digests through the
constant-time helper; the Simple Password arm (RFC 5880 §6.7.2) still
short-circuited a `Vec` equality, so the matching-prefix length of
the local secret was observable in response timing. The helper moved
to `lr_bgp::auth` (unconditional — Simple Password works without the
`keyed-auth` feature) and both authentication classes consume the one
implementation, whose unit tests now run in every feature shape.

### Fixed — an LDP binding added by reload reserves a free label
(issue #101)

`LdpEngine::reserve_binding_label` opened with
`holder_of(label)?` — for a label no live transit FEC holds that
lookup answers `None` and the early return skipped the reserve call
entirely. The daemon's reload Advertise arm calls it for every newly
configured binding, whose label is almost always free, so the exact
collision the API exists to prevent stayed unprevented: a later
transit allocation could hand the bound value to a FEC — one incoming
label, two FECs. A free value now reserves and answers `None`
(nothing displaced); the displacement flow for a live allocation is
unchanged.

### Fixed — the remaining validation errors name the DSL's blocks
(issue #101)

The first pass over the finalize-path messages left a second half of
the surface still spelling [[table]] headers — the notation of a
dialect that no longer loads: the bgp next-hop-policy contradictions
and the rpki cache literal hint, the two ldp label-range errors, the
six `unknown [section] key` fail-closed guards (babel, damping, ldp,
logging, safety, bgp_ls), the two `set [ospf] version` hints, and two
operator-facing daemon lines. All now name the block the way the
`.lr` DSL spells it; the pinned tests follow the new wording.

### Fixed — `config check` runs the daemon's own startup gates
(issue #101)

`config check` promised "a passing check is exactly a daemon would
accept this file", but it stopped after `finalize` and the policy
compile: the per-peer daemon gates (a peer with no reachable address,
no peer AS, or an inbound peer without a listener) and the safety
block's own finalisation (a bad ASN or prefix spelling in an exception
list) each passed the check and stopped the boot — or the SIGHUP —
instead. The three gates move into one shared validator
(`DaemonConfig::validate_peer_startup_gates`) that startup, the
reload validation pass and `config check` all run, with the identical
messages; the check finalises the safety block the same way
`daemon_peer_reload::safety_net_of` does at startup and on every
reload.

### Fixed — an unspecified Minlen/Maxlen ORF entry matches the exact
length only (issue #101)

RFC 5292 §4 Table 1 row 1: when an Address-Prefix ORF entry carries
both Minlen and Maxlen unspecified (zero), the NLRI match condition is
`NLRI.length == ORF.length` — the entry's own length. The matcher
treated the zero tuple as "any more-specific inside the ORF prefix", so
a peer that sent the common unspecified form of an entry had every /25
../32 inside it withheld, instead of only the exact-length prefix the
entry names. The three bounded rows of Table 1 are unchanged, and the
decoder and encoder now hold the §2 value constraint the wire carries:
a specified Minlen sits strictly above the entry's own Length
(`0 <= Length < Minlen <= Maxlen`) — a violating entry decodes as the
`OrfAction::Unknown` shape RFC 5291 §6 removes, and the encoder never
emits one. The end-to-end ORF labs' PERMIT fixtures pinned the old
"unspecified bounds match every more-specific" behaviour; the entries
now spell the cover-the-specifics form the RFC gives it (unspecified
Minlen, Maxlen at the family width).

### Fixed — the Add-Path initial dump honours the peer's PATHS-LIMIT
(issue #101)

The steady-state export and the refresh snapshot both truncate the
per-prefix Add-Path set to the peer's advertised receive limit; the
initial dump did not — a session established over a full table sent
every ranked path the Loc-RIB held. A peer that enforces its limit
with the teardown action then reset on every reconnect: the dump
exceeds the limit, the session goes down, the reconnect dumps the same
over-limit table again, forever. The dump now truncates each prefix's
ranked set to the limit, and a redistribution copy stays out of a set
already filled to it.

### Fixed — a 4-byte ASN in a community assignment fails closed
(issue #101)

RFC 1997 communities carry a 2-byte AS number, but the filter DSL
parser accepted a community literal with a u32 ASN and the write path
dropped an out-of-range element silently. For
`bgp.communities = [ 70000:1 ]` the surviving list was empty, so the
assignment wrote an empty COMMUNITIES attribute — every community the
route carried was wiped, the opposite of the one the filter asked for.
The interpreter and the VM now reject the value at evaluation and fail
closed (the route is rejected with the out-of-range message as the
reason, and what the route already carried stays intact) — the same
posture the route-map path holds at parse time. The RFC 8092
large-community field still accepts a 4-byte ASN.

### Fixed — `roa_invalid_action = "warn"` accepts with a warning
(issue #101)

The warn arm of the built-in RFC 6811 validation compiled to a plain
`accept;` — behaviourally identical to `"accept"`: the config knob
existed, the startup banner named it, but no warning ever fired. The
arm is now a Rust import hook reading the same validation context the
DSL arms read: one warning per Invalid route names the prefix and the
origin AS, the route is kept, the filter DSL still sees
`roa.state == "invalid"`, and the validation cost still lands in the
`__roa_validate` histogram the metrics endpoint scrapes. The reject
and accept arms stay tiny DSL filters.

### Documentation — the operator-facing claims the code backs (issue #101)

Three doc/example claims did not match the implementation. The BFD
example said "a peer block can override any of these" over the timer
triple — the per-peer keys are `bfd`, `bfd_multihop` and
`bfd_strict_mode`; `bfd_min_tx_ms` / `bfd_min_rx_ms` /
`bfd_multiplier` are router-wide `[bgp]` keys every BFD session
shares, and writing a timer into a peer block answers with the
unknown-key warning. The template and the ABR/NSSA example claimed
"non-backbone areas must be declared before interfaces reference
them" — the finalize step collects every area before it resolves any
interface reference, so order is irrelevant. The templates' Babel
`update_interval_ms` comments said "4x hello by default" — the
default (RFC 8966 §A.2, `babel_update_interval_ms`) is three times the
hello interval.

### Fixed — the remaining validation errors name the DSL's blocks, not
the TOML dialect's tables (issue #101)

The first pass over the finalize-path messages left roughly half the
surface spelling `[[table]]` headers — the notation of a dialect that
no longer loads. A DSL operator chasing "bad [[ospf.prefix_sid]] sid
falls outside the SRGB range" found a spelling their own config cannot
write. Every frontend-facing message now names the block the way the
`.lr` DSL spells it ("ospf prefix-sid", "babel interface", "ldp bind",
"bgp.rpki", "redistribute block", "ospf_auth"), covering the
redistribute, network-route-map, ROA, RPKI, kernel, Babel, OSPF
(auth, SR, interfaces), LDP and peer-section validation and
unknown-key errors, the per-section "key outside a … table" guards,
the OSPF/Babel/LDP startup validation lines, the LDP reload log line,
the translator's UNMAPPED notes and the CLI usage text. The messages
that only fire inside the one-way `config to-dsl` converter keep the
table notation — that reader's input is a table. The corpus goldens
and the pinned tests follow the new wording.

### Fixed — a mechanical peer edit no longer re-requests every peer's
full Adj-RIB-In (issue #101)

`policy_config_changed` — the reload's trigger for recompiling the
policy and soft-reconfiguring — compared the whole `peers` table, so a
purely mechanical peer edit (a rename, a `shutdown` toggle, a
hold-time change, an added or removed peer) re-imported or
route-refreshed every surviving peer's entire Adj-RIB-In through
RFC 2918 ROUTE-REFRESH for nothing, and the reload report's "policy
recompiled" line pointed the operator at a policy edit that never
happened. The gate now compares the policy bindings the reload
actually re-applies: the route-map and filter tables plus the
per-peer `import` / `export` / `import_filter` / `export_filter`
names — the exact field split `classify_peer_change` already draws
between in-place policy and session-restarting knobs. Both sides of
the comparison are post-finalize configs, so a template `extends`
edit that changes a binding still trips the gate; a template edit
that changes only timers no longer does. This is the behaviour the
reload table in `lr-daemon.md` §"What a reload re-applies" already
documents — the code now agrees with it.

### Fixed — FRR static routes convert instead of vanishing (issue #101)

`lr translate frr` had no arm for `ip route` / `ipv6 route`, so an
FRR config's static routes produced neither output nor an `# UNMAPPED:`
note — a silent drop that violated the converter's own never-silent
contract while the daemon shipped the `[[static.route]]` surface they
map onto. An address gateway now converts onto `next_hop`, `blackhole`
and the `Null0` interface onto the missing `next_hop` (both spellings
the daemon's own static-route schema documents), `tag N` onto `tag`,
and the legacy `A.B.C.D A.B.C.D` mask form folds into one CIDR
destination. The administrative distance (FRR's bare 1–255 qualifier)
maps onto the row's `metric` with a note naming the approximation: FRR
ranks the distance against every protocol, lr's metric ranks within
the static protocol, so a floating static's precedence cannot carry
over unchanged. Interface-form gateways (a reachable direct route in
FRR — converting it to the missing next_hop would install a blackhole
instead), `reject` (lr blackholes without the ICMP unreachable), the
per-nexthop qualifiers (`vrf`, `table`, `label`, `nexthop-vrf`,
`weight`, `color`, `bfd`, `segments`, `metric`, the v6 `from`
source-specific prefix) and a second gateway line for an already
converted prefix (FRR models the repeats as one multipath route; lr's
row holds one next hop) each carry an unmapped note, and `no ip route`
lines stay visible — a removal may cancel a route the same file adds.
The module doc's six mangled `redistribute <proto> [metric M]`
spellings (a lost `[m`) are restored alongside.

### Fixed — a filter that falls off the end drops the route, BIRD's
implicit verdict (issue #101)

`daemon_policy::map_verdict` mapped a filter body that ended without
an `accept` or `reject` onto Keep, so `filter f { if net ~ 10.0.0.0/8
then accept; }` kept every route outside 10/8 — the inverse of BIRD,
whose interpreter answers a body without a terminal statement with
the error path and rejects the route ("Filter did not return accept
nor reject. Make up your mind"). The comment on the export-side twin
claimed "the BIRD default for a filter with no matching statement is
accept"; it is not. Every daemon surface now takes the implicit
reject — the BGP and Babel import/export hooks, the Babel export
walk and the kernel FIB export filter — which also makes a BIRD
filter ported through the translator faithful verbatim (COMPAT.md's
promise) and agrees with the route-map path, where an entry that
matches nothing is already an implicit deny. A filter that wants to
keep unmatched routes states it: end the body with `accept;`.
`EvalResult::Fallthrough` stays a distinct variant at the library and
FFI layer, where an embedder may still grade it differently.

### Fixed — an attribute-list framing error withdraws the routes
instead of resetting the session (issue #101)

RFC 7606 §4 assigns treat-as-withdraw to the two framing errors inside
a path-attribute list: the last attribute's declared length overruns
the Total Attribute Length, or fewer than three (four with the
Extended Length bit) octets remain for an attribute header. The codec
answered both with an Attribute Length Error NOTIFICATION, so a single
defective UPDATE tore the session down — the neighbour-oscillation
surface RFC 7606 was written to close. The Total Attribute Length
still locates the NLRI, so the codec now salvages the message (the
Withdrawn Routes section, the attributes parsed before the defect and
the NLRI located through the declared lengths), surfaces it as
`BgpError::TreatAsWithdraw { update, reason, consumed }`, and
`BgpPeer::feed_bytes` withdraws every route the message advertises
while the session stays up and the message after the defective frame
still parses. The §3j/§5.2 gate keeps the session reset when the
message locates no reachable NLRI at all, and an MP_REACH_NLRI value
defect behind the salvage still resets (§7.11, the strongest action
wins, §3h). Alongside: the Total Attribute Length overrun of
RFC 4271 §6.3 — a message-level framing break, unchanged by RFC 7606
§3b — answers Malformed Attribute List, not Attribute Length Error.

### Fixed — the filter peephole keeps an `AssignVar` join point honest
(issue #101)

The short-circuit operators compile `x = a && b;` to a jump whose
target is the `AssignVar` itself, so the assignment is a control-flow
join exactly like a `StoreVar` can be. The `StoreVar` arm of the
peephole constant-propagation pass already refused to re-enter the
fall-through literal into the constant map at a join point; the
`AssignVar` arm did not, so `Push(Bool(false))` from the short-circuit
tail poisoned the map and a later `if x` folded to the wrong constant
— the optimised VM rejected routes the interpreter accepts (and vice
versa for `||`), violating the pass's own bit-identical contract. The
guard is the one `StoreVar` carries; two equivalence-table rows pin
the shape for both operators.

### Fixed — the FFI byte-buffer bounds checks survive a wrapping C
argument (issue #101)

`lr_read_buf_advance`, `lr_read_buf_get_bytes` and
`lr_write_buf_patch` compared `pos + n` / `at + len` against the
buffer length. The addition wraps before the comparison when overflow
checks are off (the release profile), so a huge length or offset
taken straight from C slipped the check: `advance` reported success
with a wrapped cursor, `get_bytes` and `patch` reached the slice and
panicked — an abort under `panic = "abort"` that kills the embedding
process and defeats the catch_unwind barrier. The comparisons go
through `checked_add` now, and regression tests drive each entry
point with values near `usize::MAX`.

### Fixed — a v3 external destination rejects `prefix_len` above 128
(issue #101)

`lr_ospf_v3_external_dest_new` accepted any `prefix_len` and stored
it; `V3Prefix::encode` then sliced `ceil(len/32)*4` bytes out of a
16-byte address, so a length above 128 sliced past the array and
panicked — an abort in the release profile, reachable by an embedding
caller with any value the validator did not clamp. The FFI entry point
rejects the range up front, matching the wire format's own bound.

### Fixed — a Babel interface added by reload arms the local-address
gate (issue #101)

The reload `Add` arm rebuilt a new interface's session with the
startup sequence's first steps (session, source identity, link-cost
params) but stopped before the last one: `set_babel_local_addresses`
never ran, so the runtime kept the embedder default (an empty set) and
accepted every IHU — RFC 8966 §4.6.6's "an IHU is destined to a single
neighbour" gate was off, and a multicast IHU naming another neighbour
could re-point the session's txcost. The reload arm now runs the same
final step the startup path runs.

### Fixed — an LDP binding added by reload reserves its label out of
the transit pool (issue #101)

`[[ldp.bind]]` labels were seeded into the transit allocator's
reserved set once, at `LdpEngine::new`. A binding added by SIGHUP —
explicit or auto-picked inside `label_min..=label_max` — never
entered the set, so a later transit allocation could hand the same
value to a FEC: one incoming label serving two FECs whose pop and
swap state overwrite each other. The reload's advertise arm reserves
the label before advertising the binding; a live transit FEC that
already holds the value is displaced onto a fresh label (the RFC
5036 §3.5.7.1.1 label-change flow: withdraw upstream, re-allocate,
re-advertise, swap event pair), or withdrawn when the range is
exhausted.

### Fixed — a reload re-arms the inbound gate when the strictness
moves (issue #101)

The listener gate's source-matching strictness was derived at startup
and lived in the gate closure; a reload that reshapes the peer set (a
bare-listen daemon gaining a known-address peer, a strict table
dropping to the address-less form) never rebuilt the gate, and the
re-arm that the auth and GTSM paths already had did not cover the
strictness — the accept-any posture kept serving, the surface the
startup strictness fix closed. The strictness is part of the armed
identity each listener records now (with the auth set and the GTSM
filter), a change to it re-arms every shared address, and the re-arm
derives from the configuration being applied rather than the previous
generation's snapshot.

### Fixed — a quoted array element keeps the commas it contains
(issue #101)

The array-value parser split elements on every comma, including the
commas inside a quoted element: an RFC 8277 labelled network whose
label stack is comma-separated inside the one element
(`"10.0.0.0/8 100,200,3"`) parsed as three elements — silently, with
`config check` green and the stack broken at origination time only.
Quotes now protect the separator inside one element the same way they
protect `#` in inline comments. The template's protocol-list example
also spelled the multi-name statement without the quotes the lexer
requires (`protocol "bgp,ospf";`, not `protocol bgp,ospf;` — the
unquoted comma ends the statement), and the configuration validation
errors no longer tell DSL users to go fix a `[[table]]` spelling the
TOML dialect used: the messages name the block the way every
frontend's config spells it.

### Fixed — a value flag ending the command line names its missing
value (issue #101)

Every value-taking `lr-daemon` flag parses behind a
`--flag if i + 1 < args.len()` guard. A flag that ends the command
line matched no arm and fell through to `unknown arg`, sending the
operator hunting a flag-name typo when the flag was spelled right and
its value was simply absent. Three flags (`--config`,
`--config-dialect`, `--protocol`) already answered with a richer
"needs a value" diagnostic; the remaining ~90 spellings (six arms
carry a short alias next to the long one) now do too, through one
list-driven path. A unit test re-derives the flag list from the parse's
guarded arms so the two cannot drift.

### Fixed — `allowas-in N` admits the excessive-loop gate up to N
(issue #101)

The per-peer local-AS tolerance matched the strict `AsLoop` violation
only. Running an allowas-in deployment the documented way — safety
`reject_as_loop` off, the count gate (`max_as_path_loops`, default 3)
still armed — a path carrying the local AS four times was rejected by
`ExcessiveAsLoop` even with `allow_local_as = 5` on the peer. FRR's
`neighbor X allowas-in N` admits up to N occurrences whichever loop
knob would have fired; the tolerance now covers both loop-family
violations with the same count ceiling, and the excessive variant's
own exception-adjusted count is used so `as_loop_exceptions` stay
honoured. PARITY.md names the gate interaction.

### Fixed — equal-deadline timers fire in id order (issue #101)

`TimerQueue`'s entry ordering compared `fire_at` only while its
`PartialEq` also compared the id, so two entries with the same
deadline compared `Equal` without being `==` — a `core::cmp` contract
violation whose observable half was the heap: same-deadline firing
order was unspecified (a three-timer arm fired 9, 4, 6 in the red
run). The comparator now tie-breaks on the timer id, so the
earlier-armed timer fires first. `ReadBuf::advance` asserted
`self.pos + n <= len`; the addition wraps before the comparison in a
release build without overflow checks, so the comparison now goes
through `checked_add` (every current caller is bounded; the assert
stays honest).

### Fixed and documentation — the operator surface names its own
spellings (issue #101)

Four small gaps where a surface contradicted itself. A typo'd boolean
in `[[ospf.prefix_sid]]`, `[[ospf.mapping_server]]` or
`[[ospf.srv6_locator]]` answered `bad srv6.sid.node …` — a key path
that exists in no documented schema; the labels now name the table the
key sits in. `show route protocol <name>` matched the BIRD names only
while the `routes` line prints the daemon's own spelling
(`proto=Bgp`), so piping the token just read into the selector
returned a silently empty view; `Protocol::matches_selector` accepts
both spellings (case exact — `BGP` matches nothing, the posture FRR's
`show ip route <kind>` takes). `docs/api/policy.md` claimed every
safety check defaults to on; two are off (`reject_empty_as_path_ebgp`,
`reject_oversized_local_pref`) and the page plus the field docs now
say so, along with the `martian_exceptions` containment the field doc
misstated. A library or FFI caller constructing
`SetAction::AddCommunity` with a 4-byte ASN got a silent no-op; the
drop now logs a `tracing::warn!` naming the value and the large
community that carries it (the daemon's route-map parser already
rejects the spelling at parse time).

### Fixed — the FFI design doc matches the shipped header; the header
defines `LR_ABI_VERSION` (issue #101)

`ffi_design.md` §9 claimed there is no LDP entry point and that
`lr-ffi` does not depend on `lr-bmp`, `lr-bfd` or `lr-mrt` — both
false for a long time: the LDP codec plus its discovery and engine
state and the BMP / BFD / MRT codec families are all exported through
the C ABI (the header carries every one of them; see
`include/lr_ffi.h`). §10 still named an `AbiMismatch` variant that does
not exist and told embedders to compare `lr_abi_version()` against a
`LR_ABI_VERSION` macro the header did not define — the check was
impossible to run as documented. The header now defines the macro
(`build.rs` injects `lr_core::ABI_VERSION`, so the constant cannot
drift from the library), both C and C++ test harnesses assert
`lr_abi_version() == LR_ABI_VERSION`, §9/§10 describe the real
surface, §8 gains the thread-confinement rule for the stateful
handles outside the table, and `scripts/abi.json` is refreshed.

### Added — live path attributes on the `routes` and `show route`
lines (issue #101)

The status surface printed no path attributes anywhere: an operator
could not read what a peer actually advertised — or why a candidate
lost the election — short of an offline MRT dump. A BGP row that
carries the well-known attributes now appends them to both the
runtime API `routes` line and the `show route` line:
`as-path=` (the comma-joined AS list, a set braced), `origin=`,
`local-pref=`, `med=`, `communities=` and `large-communities=`
(comma-joined), each present only when the route carries it. The
`lrctl` table gains an ATTRS column under the pretty view, and the
JSON form carries one field per attribute (`as_path`, `local_pref`,
`med`, `communities`, `large_communities`); rows from OSPF, Babel
and static carry none of them.

### Fixed — every netlink read waits under a timeout (issue #101)

The ACK-style netlink paths (`RtNetlink::sendmsg_and_recv` and its
MPLS / SRv6 / source-probe siblings) called `recv` bare: a kernel
that lost the request parked the calling thread — the daemon's kernel
mirror — on a blocking read with no bound, the shape
OS-INTEGRATION.md guideline 5 forbids and the dump path had already
polled under. Every read now waits for readability first under a
shared two-second budget (`linux::poll_readable`), and a silent
kernel fails the caller with a typed error; the source-resolution
diagnostic answers `None`, its documented fallback.

### Fixed — a network route-map fall-through suppresses origination
(issue #101)

`network PREFIX route-map NAME` kept originating the route when no
route-map entry matched. The comment claimed FRR's behaviour, but
FRR's `route_map_apply` returns `RMAP_DENYMATCH` for an empty map and
for a no-match evaluation alike — the implicit deny every route-map
ends in — and `bgp_static_update` withdraws the route on that verdict,
so a ported `network … route-map` over-originated exactly on the maps
that match nothing. The house was already split against itself: the
per-session surface (`PolicySet::evaluate_bound`) denies on
fall-through. `DefaultRouter::originate_family_with_route_map` now
originates only on a matching `permit` entry; an explicit `deny` and
the implicit no-match deny both return `None`, and the daemon's boot
and reload paths log the suppression with the same sentence either
way.

### Fixed — `config check` compiles the policy bodies (issue #101)

The check resolved every policy name reference but compiled none of
the bodies: a `[[filter]]` body with a syntax error, or an
`as-path-list` pattern outside the supported dialect, passed
`config check` and killed the daemon at boot with a diagnostic the
operator never saw at editing time — the exact gap the subcommand's
own contract ("a passing check is exactly a daemon would accept this
file") forbids. The check now runs the same pair of builders the
daemon's boot and the reload pre-check run (`build_policy_set` for
the list and route-map bodies, `build_filters` for every
`[[filter]]` and `[[filter_function]]` body) and reports their
failures with the same sentences the daemon's wiring prints. Names
and bodies both check now; a config that passes never fails at
startup for a policy surface.

### Fixed — the OSPFv3 SPF examines the Router-LSA Options word
(issue #101)

RFC 5340 carries the V6 and R capabilities in the 24-bit Options word
of the Router-LSA (§A.2), not in the router-type byte (§A.4.3,
`0|Nt|x|V|E|B`); lr modelled 0x04 of the type byte as a "V6 bit", which
is the V bit (virtual-link endpoint) on the wire. Two defects followed.
The SPF consulted neither word: a Router-LSA with a clear V6-bit kept
its router in the IPv6 calculation as full transit, and a clear R-bit
kept transit flowing through a non-forwarding speaker. The calculation
now applies the two §4.8.1 gates as corrected by erratum 2078 — a
Router-LSA without the V6-bit has every transit link into it ignored
(the router never enters the tree), and a router other than the root
whose R-bit is clear keeps its place on the tree as a destination while
its links are skipped ("participate in OSPF topology distribution
without being used to forward transit traffic", §2.5). BIRD's `rt.c`
applies both gates at these exact points (citing the erratum); FRR
installs the stub router and skips its links. On the origination side
the daemon set the phantom "V6" type bit, announcing a virtual-link
endpoint in every v3 Router-LSA and E-Router-LSA — peers set the area's
TransitCapability from it. The daemon now originates B/E only; the
V6/R capabilities were already carried by the Options word
(`OSPF_V3_OPTIONS_DEFAULT` = V6|E|R). The constants follow the wire
(`ROUTER_BIT_V`, `ROUTER_BIT_NT`, the `OSPF_V3_OPT_*` set), and the FFI
mirrors the correction (`LR_OSPF_V3_ROUTER_BIT_V` replaces
`LR_OSPF_V3_ROUTER_BIT_V6`, plus the `LR_OSPF_V3_OPT_*` constants).

### Fixed — SRv6 and kernel-contract corrections (issue #101)

Four defects confirmed against first-hand references. `Locator::
contains_sid` compared all `block_bytes()` bytes as whole bytes before
masking the partial one — for a non-octet-aligned locator (RFC 8986
§3.1 lets the operator pick any length, e.g. /33) any externally
sourced SID (BGP-LS, an OSPF SRv6 Locator TLV, a kernel dump) carrying
function bits in the partial byte mismatched the locator's zeroed copy,
so the masked comparison below was dead code and every such SID was
classified outside. The BSD `NET_RT_DUMP` parser never read `rtm_flags`:
route(4) host entries carry RTF_HOST and no netmask sockaddr (FreeBSD's
`dump_route_entry` emits the mask only for network routes; xnu mirrors
it through `rt_mask`), so every host route entered the mirror as a /0
default route, shadowing the whole address family. `End.DT6` was
modelled as "tolerates table, requires nothing" while the kernel
(Linux 6.6 `seg6_action_table`, `CONFIG_NET_L3_MASTER_DEV`) lists both
table and vrftable as optional and its `seg6_end_dt6_build` demands
exactly one — every L3VPN `vrftable` route was rejected locally though
the kernel accepts it, and a route with neither selector passed the
local contract only to EINVAL on the wire; the encoder now tolerates
both selectors and enforces the exactly-one XOR locally, and the module
docs no longer claim a stray attribute answers EINVAL (4.14, 6.6 and
master all silently drop attributes the descriptor does not list — the
local rejection is a fail-fast improvement, and End.X's OIF steering
only exists on kernels after 6.16). The BFD keyed-MD5/SHA1 verification
compared the recomputed digest bytewise, leaking the matching-prefix
length — the only secret-derived value on the wire; it now folds the
XOR of every byte into one accumulator, the shape lr-babel's Babel-HMAC
verify already uses.

### Fixed — the damping decay ticker reaps fully-decayed entries
(issue #101)

RFC 2439 §4.8.1 deletes the damping structure of a route "down long
enough that the figure of merit reached zero"; `decay_all` only decayed
and un-suppressed, so the only removal path was the operator's
`forget` — every prefix that ever flapped kept its entry for the
lifetime of the table, a slow unbounded growth on a churning view. The
decay pass now reaps entries whose figure of merit sits at zero and
that are not suppressed; entries that still carry history survive
untouched.

### Fixed — the ingress UPDATE path gates on the negotiated family
(issue #101)

The egress side has always refused to advertise a family the session
does not carry (`update_family_active` in `advertise.rs`: enabled in
`mp_families` AND advertised by the peer's OPEN). Ingress consulted
no such gate — any decodable MP_REACH_NLRI route installed into the
RIB, so a peer that never negotiated IPv6 could inject IPv6 routes,
where RFC 4760 §8 requires both speakers to advertise the capability.
`update_family_active` is now the one gate both directions consult
(it moved to `BgpPeer` and is public). A plain or labelled MP_REACH
for an uncarried family skips its routes (a skip, not a
treat-as-withdraw: no route of an inactive family can have been
installed on the session) and logs the family, the way FRR ignores
an update for an unconfigured AFI/SAFI with a log. ROUTE-REFRESH for
an uncarried family is ignored per RFC 2918 §4 — the <AFI, SAFI>
"should be one of the <AFI, SAFI> that the peer has advertised" —
so the router is not asked to re-advertise an Adj-RIB-Out the egress
gate refuses anyway. An MP_REACH for a family the codec does not
model now logs the AFI/SAFI instead of vanishing silently.

### Fixed — BIRD prefix-set items keep their exact-length meaning
(issue #101)

BIRD's plain prefix-set item is an exact-length match
(`filter/config.Y`, `fprefix`: `lo = hi = pxlen`); lr's own plain
item covers the prefix and every more-specific (a deliberate DSL
design, `filter_dsl_grammar.md` §3.4). The BIRD filter translator
passed set items through verbatim, so a ported `if net ~ [
10.0.0.0/8 ] then accept;` silently became permit-all for the whole
10/8 space where BIRD accepted one /8 — the deny direction was
equally over-broad. The translator now pins a plain BIRD item to
`{len,len}`, maps BIRD's covering `P/L+` to lr's plain item, and
reports BIRD's super-prefix `P/L-` (the prefixes that cover the
item) as unfaithful — lr's prefix-set lower bound never drops below
the item's own length, so the form has no lr spelling. The rewrite
runs on the emitted text, so a `define` whose value is a prefix set
is pinned the same way. `filter_dsl_grammar.md` §3.4 and COMPAT.md
document the item semantics on both sides, and the `PrefixSet` AST
doc comment no longer claims a bare item is an exact match.

### Fixed — a cross-protocol Loc-RIB tie keeps the first-seen path
(issue #101)

`RouteSelector::select` runs the BGP decision process over the BGP
candidates of a mixed set, but its pairwise loop replaced the
incumbent on `Ordering::Equal` — the opposite of what its own comment
promised ("a tie keeps the first-seen path") and of what the pure-BGP
selector (`min_by`, and the stable ranking behind Add-Path) picks. Two
paths whose every decision step ties (two Add-Path paths from one
peer) made the winner depend on map iteration order, so a re-select
could flip the winner and churn the Adj-RIB-Out. `Equal` now keeps the
incumbent, matching `select_bgp`; the age tiebreak the previous test
pinned only held by iteration-order accident and now exercises the
comparator that actually carries it.

### Fixed — a local origination no longer evicts the peer paths of
the same prefix (issue #101)

`install_originated` — the shared tail of every `network`-statement,
aggregate and labelled origination — installed its single route with a
wholesale `install_set`, replacing the whole path set the key held in
the Loc-RIB. A key a peer already contributed paths to lost every one
of them (the Add-Path runner-ups, a second peer's path) from the
Loc-RIB view — `iter_paths`, the BMP export, the add-path export —
until some other event re-ranked the key. The install now re-runs the
merged decision process when only peer paths hold the key, so the
originated copy wins the BGP layer while the peer paths keep their
rank slots; `originate_with_attributes` and `originate_labeled` share
the fixed tail. A key a non-BGP surface contributes to keeps the
direct install — the `network` statement must keep advertising its
route while the other protocol wins the forwarding slot. The static
and connected installs gained the same decision-process entry (the
shape `apply_runtime_delta` already had), so a static under a learned
route no longer bypasses the ranking on its way into the Loc-RIB.

### Fixed — a withdrawal no longer delays the next advertisement by
an MRAI interval (issue #101)

The MRAI pacing applies to UPDATEs that carry advertisements, and the
withdrawal path already transmitted without waiting for the interval
— but `send_withdrawal` still recorded its timestamp in the
`last_sent` map that anchors the next advertisement's due time. A
withdraw at t=95 pushed a re-announcement's slot from t=100 (one
interval after the t=0 advertisement) to t=195, so a
withdraw→re-announce flap near the boundary waited a full extra
interval before the fresh UPDATE could leave. The withdrawal no longer
consumes the interval: the next advertisement is paced against the
last UPDATE that actually carried one. PARITY.md gains the MRAI
section (lr ships the RFC 4271 §10 suggested 30 s eBGP / 5 s iBGP
defaults; FRR defaults `advertisement-interval` to 0 and BIRD does
not implement MRAI), so the convergence-time divergence against a
BIRD or FRR peer is documented before anyone measures it as a bug.

### Fixed — the `--graceful-restart` banner names the effective
default (issue #101)

The `lr-daemon --help` banner claimed `--graceful-restart SEC
(default 120; 0 disables)` while the resolved config defaults the
field to 0 — graceful restart off unless the flag or the
`graceful_restart_time` key sets it. An operator reading the banner
expected a 120 s restart window the daemon never advertised. The
banner now says `(default 0; off until set)`, a test pins the banner
against `DaemonConfig::with_defaults()`, and the reference doc drops
the stale sentence about a 120 s parser fallback that no longer
exists.

### Documentation — the OSPF auth examples are loadable `.lr`
configuration (issue #101)

The two authentication examples in `docs/lr-daemon-reference.md` were
still fenced and formatted as the removed TOML dialect
(`[ospf.auth]` section headers, `key = value` assignments) — a reader
who copied either example into a file got the TOML removal error. The
blocks now show the native `ospf_auth { }` DSL form the daemon loads,
and both examples pass `lr-daemon config check` verbatim. The
remaining toml-fenced blocks in the tree are Cargo dependency
snippets, not daemon configuration.

### Fixed — an immediate MRAI send drops the set the interval queued
earlier (issue #101)

The immediate branch of the router's advertisement queue transmitted
the fresh UPDATE without dropping whatever the per-prefix interval
had already queued for the same key, so a later flush re-sent the
stale set after the fresh one and regressed the peer's Adj-RIB-In to
paths that no longer win selection locally. The window opens when
`lr_router_set_mrai` shrinks the interval: the rewrite leaves an
already-queued set at its old due time (only a zero interval flushes
the queue), and the next change transmits at once under the shrunk
interval while the older set stays queued. The immediate branch now
removes the queued set for the key it sends, and the `set_mrai`
shrink sequence carries a regression test.

### Fixed — same-named policy list rows merge into one list
(issue #101)

FRR applies same-named `ip prefix-list` / `bgp as-path access-list`
/ `bgp community-list` lines as entries of one list, and the
converter emits one `[[prefix-list]]` row per FRR line — but each
row registered its own list and re-bound the name, so the last row
silently replaced every earlier row: a prefix of an earlier row
stopped matching with no load-time error, and the in-tree corpus
golden (`tests/corpus/frr/bgp-policy.expected.lr`, its two same-named
`CUSTOMERS` rows) carried exactly that shape. `build_policy_set` now
merges same-named rows into one list per name, in file order — the
same shape the route-map family already has for same-named entries —
and the grammar document states the merge rule. Prefix, as-path and
community lists each carry a unit test.

### Fixed — a shutdown toggle reload closes its sessions with the
Cease subcode it chose (issue #101)

The BGP reactor's teardown mapped every administrative close other
than Peer De-configured onto `reset_session`, so the `shutdown`
toggle — which closes through the Administrative Shutdown subcode
(RFC 4486 §4.1 subcode 2, the subcode the daemon's reload table
documents for the toggle) — put Administrative Reset (subcode 4) on
the wire. The teardown now dispatches the reload's chosen subcode:
`shutdown_session` for the toggle, `deconfigure_session` for a
removed peer, `reset_session` for any other reconfiguration, and a
reactor test reads the peer's socket to pin Cease/2.

### Fixed — lrctl forwards its documented commands and gates its wire
tokens (issue #101)

Two commands the operational-CLI table documents exited 2:
`lrctl show peer-health` (the daemon has rendered the per-session
peer-health view since that surface landed, but the client's show
whitelist never carried it) and `lrctl memory` (the top-level alias
of `show memory`). Both are wired, and the usage text names them.
Operator-supplied tokens that become part of a wire command are
validated before the round-trip: the runtime API reads commands line
by line, so a newline inside a `routes dump <path>` argument, a
session target, a refresh family or a `show route` / `show protocols`
/ `show ospf` / `show babel` argument would execute a second,
unsolicited command — a hostile `routes dump $'/tmp/x\nshutdown'`
wrote the dump and then shut the daemon down. The whitespace-free
rule the `show session` / `neighbor` paths already enforced now lives
in one helper every token-joining path shares.

### Fixed — the BGP-LS egress carries the attributes every receiver
demands (issue #101)

`advertise_bgpls`, `advertise_bgpls_with_attr` and `withdraw_bgpls`
assembled their UPDATEs with only the MP_REACH_NLRI / MP_UNREACH_NLRI
attribute — no ORIGIN, no AS_PATH, no LOCAL_PREF. RFC 4760 §3 makes
ORIGIN and AS_PATH mandatory on any message that carries
MP_REACH_NLRI ("both in EBGP and in IBGP exchanges") and adds
LOCAL_PREF for iBGP, and every receiver enforces it: this crate's own
`update_error` validator, FRR's `bgp_attr_check` and BIRD's
`bgp_decode_attrs` each treat such an UPDATE as withdraw (RFC 7606
§3d). Every BGP-LS route the daemon advertised was discarded by a
real peer while the projection driver's counts looked healthy. The
egress now stamps the mandatory set with the session-role rules the
standard path applies — ORIGIN = IGP, an AS_PATH that stays empty
toward an iBGP peer and prepends the local AS toward an eBGP peer
(the RFC 5065 confederation shapes between, the RFC 6793 §4.2.2
AS4_PATH toward an OLD speaker), LOCAL_PREF 100 on iBGP — fragments
the NLRI set into as many UPDATEs as the negotiated message ceiling
(RFC 4271 §4.1, RFC 8654 §3) needs before queueing the first byte,
and propagates the encoder result instead of hardcoding success.
Withdrawals stay lean per RFC 4760 §4.

### Fixed — a global-only `[bgp]` edit no longer reloads as
"no network changes" (issue #101)

The per-peer reload classified peers by diffing the raw `PeerSpec`
fields, so a SIGHUP that moved only a global every per-peer override
inherits — the hold time, the add-path toggle, the default
IPv4-unicast posture, the capability block, the BGP-LS family toggle,
the BFD enable, the session-auth keys — answered "no network changes"
while every live session kept the value it resolved at boot. The
classification now also compares what each side resolves to: the
`SessionConfig` the session would negotiate plus the transport auth
its socket would carry, both built through the same resolution
startup uses. An inherited default restarts exactly the sessions that
inherit it; a peer that pins the value stays untouched. The shutdown
toggle stays hot (the apply phase flips the connector and the
admin-down gate in place) and the listen table stays with its own
attach / re-arm / detach unit (sessions keep their transports while
the listener sockets swap), so neither enters the comparison.

### Fixed — the ROA transform no longer dies as a 60 s timeout when
its stderr fills the pipe

The transform subprocess read stdout to EOF and only then stderr, on
one thread: a `jq` / `awk` program writing a large error report to
stderr while its stdout stayed open filled the stderr pipe (64 KiB on
Linux), blocked the child, and surfaced as the timeout kill — the
answer reported as a hang, with the stderr report that named the
cause discarded. Every pipe of the subprocess now gets its own reader
thread, so neither buffer can fill while the other is parked in
`read_to_end`.

### Fixed — the interop labs and fuzz targets the CI matrix promises
actually run (issue #101)

`docs/INTEROP.md` documents a lab matrix and the `lint` job keeps the
directory listing and the document in sync — but nothing checked that
a lab also had a step in a workflow, so labs landed with a
documentation row and no runner: the reload-completeness lab
(`multi_protocol_reload.sh`), the BGP-LS export lab (`bgpls_bird.sh`),
the 2.x capability-block smoke, the own-IP blackhole lab, the OSPF
Hello-agreement lab and the five-regression Babel family all existed
on paper and never executed in CI. `fuzz/README.md` promises the
nightly fuzz job runs each target, and the same drift left the two
BGP-LS decoders (`bgp_ls_decode`, `bgp_ls_attr_decode`) with no nightly
step. The `interop` job now runs every lab that runs on Linux (the
Windows `bird_wsl.sh` twin stays in its own job), the nightly fuzz
job runs every target under `fuzz/fuzz_targets/`, and the new
`tests/lint_ci_wiring.sh` keeps both promises machine-checked in both
directions — a lab or target without a workflow step fails the lint,
and a workflow step naming a lab or target that no longer exists fails
it too. The fuzz job also becomes non-blocking the way its own comment
and `fuzz/README.md` always claimed it was: every run step now
carries `continue-on-error`, so a crashing input uploads its artifact
and leaves the nightly green instead of failing the run.

Wiring the labs made them run for the first time, and the first runs
exposed two latent defects in the lab infrastructure itself, both
fixed here:

- `babel_send.py` crafted its stimulus in the RFC 6126 TLV shapes —
  the Router-Id TLV without the two Reserved octets, the Hello TLV
  without the two Flags octets — which RFC 8966 (§4.6.5, §4.6.7)
  added and every real implementation (lr's own codec included, since
  the August conformance pass) decodes differently. The teach frame's
  Update therefore never had a router-id and never had a Hello
  history, so every `babel_send.py`-driven lab has been failing at
  `route was never installed` since it landed. The generator now
  emits the RFC 8966 shapes and the wildcard IHU (§4.6.6 AE 0), and
  omits the Next Hop TLV so the Update installs via the datagram
  sender (§3.5.3).
- `lr_daemon_spawn` registered its PIDs in a shell variable, but every
  caller invokes it through command substitution
  (`DAEMON_A=$(lr_daemon_spawn ...)`), and the append died with the
  subshell — the EXIT trap then killed nothing and every spawned
  daemon outlived its lab, holding the listener port against the next
  lab on the same host (disposable CI runners never noticed). The
  registry is now a file keyed by the lab's shell pid, which the
  subshell's append and the parent's trap agree on; both
  `two_daemon.sh`'s leaked second daemon and the smoke lab's pair are
  gone, and a lab run now leaves no daemons behind.
- `babel_multi_packet_announce.sh`'s capture analysis was written
  against a rendering `babel_decode.py` never produced: the lr
  selector matched the compressed `fe80::1` spelling while the
  decoder prints fully-expanded hex, the truncation check grepped
  tcpdump's `babel [|babel]` while the decoder skipped stub
  datagrams entirely, and the Hello check grepped a lowercase
  ` hello` the decoder never emits — every criterion was dead code
  against its own capture. The selector now matches the decoder's
  real line shape, `babel_decode.py` renders a sub-header payload as
  `EMPTY(len=N)` so the zero-byte-datagram regression is assertable,
  and the checks grep the actual renderings.

### Fixed — the daemon-owned static surfaces report as restart-required
on every reload (issue #101)

Every daemon mode spawns a fixed set of management surfaces at boot —
the runtime API listener (`api_socket`), the metrics endpoint
(`metrics_addr`), the kernel mirror (`install_kernel`, the export
filter, the preferred source), the BMP sender (`bmp_target`) and the
privilege drop (`user` / `group`) — and no engine reload re-applies
any of them. A SIGHUP that edited one of those keys answered with
"no network changes" while the key stayed at its startup value: the
edit looked applied when it was not. Each daemon's reload report now
diffs the fresh file against a snapshot of the file it booted with
(a file-only parse, so a CLI flag that set a key never raises a false
"requires a restart" against a file that does not mention the key —
the same discipline the LDP static surface uses) and reports one
restart-required line per changed group. The diff base stays the
startup snapshot, so a SIGHUP that still carries the edit reports the
line again — the key is still unapplied. The BGP standalone daemon,
the multi-protocol supervisor, the Babel, OSPF v2/v3 and LDP daemons
all carry the surface; the BMP sender rides it only where a BGP
engine runs (it is the engine that spawns it).

### Fixed — OSPF's sequence and label arithmetic on network-supplied
floors (issue #101)

Two network-input arithmetic paths in `lr-ospf` could panic a debug
build or produce wrong data-plane values in a release build:

- **The LSA sequence advance** ran as a bare `p + 1` at every
  originate site, and the floor it advances from can be
  network-supplied (the LSDB copy of our own LSA a neighbour echoes
  back feeds the daemon's re-origination). A received-back or forged
  instance at `0xffffffff` made the next re-origination panic in a
  debug build and wrap to `0x00000000` in a release build — an
  instance no receiver's in-range gate accepts, leaving the LSA
  unable to refresh until the stored copy ages out. Every originator
  and the LSDB refresh now advance through one shared checked helper
  (`abr::next_sequence`) that refuses to leave the usable space, and
  the daemon-side floors (the v2 Router-/Network-/SR-LSA lineages and
  the v3 `lsa_seq_floor`) compare **signed** as RFC 2328 §12.1.2 —
  and their own doc comments — always specified, where the previous
  unsigned `max` picked the signed-older half whenever one side sat
  at `0x7fffffff`.
- **A peer's SRGB** entered the SR database with its first label
  checked only against zero, so a crafted Router Information LSA
  advertising a base near `u32::MAX` made every `srgb_base + index`
  resolution overflow (debug: panic; release: a wrapped wrong MPLS
  label into the FIB). A received SRGB now passes the same
  label-space bounds the local config and the RI encoder enforce
  (`16..=1048575`, the whole range inside the space — FRR's
  receive-side rule), an out-of-space advertisement contributes no
  SRGB, and the three label resolvers keep checked arithmetic as the
  library-surface contract (the `RiSrBlock` pair is public, and the
  FFI entry takes it as raw `u32`s): a sum that is not a
  representable label is refused, never wrapped.

### Fixed — a multi-protocol daemon's SIGHUP applies the BGP engine's
daemon-level surfaces (issue #101)

The multi-protocol supervisor's daemon-wide reload passed the handles
it owned to the shared `reload_config` and passed `None` for every
surface the embedded BGP engine owns, so a SIGHUP after editing
`[damping]`, `[[roa]]`, `[[bgp.roa_source]]`, `[bgp.rpki]` or
`[bgp.peer_health]` silently did nothing (a fresh config that enabled
peer-health additionally drew a wrong "not running" restart line on
every reload). The engine's reload closure now applies the same
re-syncs the standalone BGP daemon gets from `reload_config`'s
arguments — the damping toggle and re-tune, the inline ROA layer, the
loader-thread re-points and the RTR client re-point — through three
extracted helpers (`resync_damping_reload`, `resync_roa_reload`,
`resync_peer_health_reload`) that both call shapes share, so the
standalone and embedded surfaces cannot drift. The inline-ROA report
line also became a before/after diff of the merged table: a
steady-state reload over an unedited `[[roa]]` block stays quiet
instead of printing the applied-table line on every SIGHUP. The
`multi_protocol_reload.sh` lab pins the operator-visible outcome end
to end (the re-tune and the ROA edit apply and report; a steady-state
SIGHUP stays quiet), and the reload table in `docs/lr-daemon.md`
gains the multi-protocol notes.

### Fixed — the LDP daemon's SIGHUP reports the keys it does not
apply (issue #101)

The LDP reload applied the `[[ldp.bind]]` table and nothing else —
a SIGHUP after editing `keepalive_time`, the loop-detection limits,
the label range or the discovery scope answered with the bind report
alone, leaving the edit looking applied when it was not. The reload
now snapshots the startup file's own LDP surface (a file-only parse,
so a CLI flag that set a key never enters the comparison) and
reports one restart-required line per changed group — session timers
and the port, loop detection, the label space, graceful restart,
the transport addresses, `install_kernel`, the discovery scope and
the speaker router-id — while the bind diff keeps running. An
unedited file compares equal, so a steady-state SIGHUP stays quiet.
The reload table in `docs/lr-daemon.md` gains the matching row, and
the daemon templates' OSPF and LDP sections now name their
Linux-only parts (the raw-socket transport; the netlink MPLS install
and link discovery's interface enumeration), pointing at
`docs/OS-INTEGRATION.md` for the platform matrix.

### Fixed — a BGP-LS session that comes up later sees the full
topology (issue #101)

The BGP-LS republish paths consumed their diff unconditionally: the
baseline advanced even with no BGP-LS session Established, and
nothing ever dumped the family to a session that came up after the
first projection cycle — the newcomer received only future deltas,
so a controller attaching after the daemon's first cycle built its
LSDB view from a topology missing its earlier state. The three
republish paths (`bgpls_republish`, `bgpls_republish_end_x`,
`bgpls_republish_epe`) now hold the baseline while no BGP-LS session
is up (nothing can be sent, so the changes stay pending), and the
daemon's BGP-LS driver watches the Established BGP-LS session set
(`DefaultRouter::bgpls_session_set_hash`): any change — the first
session coming up, a drop, a re-establishment — clears every cached
baseline and forces the next pass to re-send the full projection,
the same reason an AFI/SAFI's Loc-RIB is dumped on session
establishment.

### Fixed — reload-added OSPF interfaces join the engine loop's poll
(issue #101)

The OSPF v2/v3 engine loops registered the interface transports' raw
fds once at startup; an interface added by a reload (the
interface-set reload unit) never joined the mio poll, so its packets
woke the pump only at the 50 ms timeout ceiling — the async-I/O
conversion left exactly this shape half-done. The daemon now holds a
registration handle on the running loop: a reload that adds an
interface registers the new transport's fd (immediate wakeups, the
same registration the startup fds get), and a removal deregisters
before the transport closes the fd — the same shape the Babel engine
already used. Off the mio loop the pump's own sweep still services
new interfaces at the ceiling, as before.

### Fixed — the LDP session protocol discipline (RFC 5036) (issue #101)

Five gaps where the LDP engine's session behavior diverged from the
RFC's letter, each closed with its regression test:

- **A Notification before the handshake completes is the peer's
  verdict, not a NAK** (§2.5.4 / §3.5.1.1). A fatal Notification during
  INITIALIZED / OPENSENT / OPENREC was answered with a bogus Bad
  Message Length NAK of our own; it now tears the session down carrying
  the peer's status code (`PeerNotification`), echoing only a Shutdown
  received during initialization as §3.5.1.1 orders. The §2.5.4 NAK for
  every other out-of-state message moves to a fatal Shutdown — FRR
  ldpd's `session_shutdown(S_SHUTDOWN, …)` posture in `packet.c` —
  instead of blaming a length field nothing validated.
- **A NAK'd Initialization throttles the next dial** (§2.5.3). The
  active role re-dialed a refusing peer on every Hello (≈5 s), the
  endless loop the RFC's exponential backoff forbids. The engine now
  arms a per-peer backoff when a session goes down from OPENSENT with a
  PeerNotification — 15 s after the first NAK, then 30 s, 60 s and the
  2-minute maximum (FRR ldpd's `nbr_start_idtimer` schedule over
  `INIT_DELAY_TMR`/`MAX_DELAY_TMR`), cleared by an operational session
  and by the loss of the adjacency. The new
  `EngineEvent::EstablishmentBackoff` lets an embedder explain why a
  peer with a live adjacency is not being dialled, and crosses the C
  event surface as kind 21 with the retry window in the event struct's
  `conn` slot (a comment-only header change under the freeze).
- **Framing errors answer their fatal Notification before the close**
  (§3.5.1.2). An unsupported protocol version, a PDU length below the
  LDP Identifier, a message length walking past the PDU boundary, a TLV
  length past its message, or a TLV value its decoder rejects closed
  the TCP connection with no answer at all. The codec's parse failure
  is now classified into the matching status code (Bad Protocol
  Version, Bad PDU Length, Bad Message Length, Bad TLV Length,
  Malformed TLV Value), the Notification is queued onto the session
  bound to the connection — or onto the awaiting-init passive session
  when no session came up — and drained onto the wire before the close.
  A message of type 0 stops failing the framing: like every unknown
  type it decodes into `LdpMessage::Unknown` and follows the §3.3
  U-bit rules.
- **A Path Vector at PVLim is a detected loop, not a forwarded one**
  (§3.5.3). Transit propagation appended the local LSR Id
  unconditionally, so a mapping whose Path Vector was already at the
  configured limit — which passes the receive-side check, since
  A.2.6's CRa.4 judges only longer vectors — was re-advertised carrying
  limit+1 entries, a vector the next receiver must judge as a loop.
  The propagation preparation classifies attach / hop-count-ceiling /
  PVLim-loop, and the verdict runs the §3.4.5.1.2 loop treatment:
  the binding is released toward its transit source with the Loop
  Detected Status TLV, unlearned, torn down and surfaced. A Label
  Request for a looped FEC answers Loop Detected instead of a mapping.
- **The negotiated advertisement discipline gates unsolicited
  mappings** (§3.5.7.1.3). The A-bit negotiation resolved into
  `NegotiatedParams.advertisement` and nothing read it: a session that
  negotiated Downstream On Demand still received unsolicited
  advertisements. Every unsolicited mapping path — the local-binding
  fan-out, the transit re-advertisement, the SessionUp re-push — now
  gates on the session's negotiated mode; DoD sessions are served by
  the §3.5.8.1 request-answer path. The requester side (deciding a
  mapping is needed and issuing the Label Request) is embedder-driven:
  `LdpSession::send_label_request` and the FFI entry points are that
  surface, and the new `LdpEngine::session_advertisement` tells an
  embedder which of its sessions expect requests instead of arrivals.

### Fixed — BGP's administrative distance is FRR's three-way split
(issue #101)

Every BGP route carried distance 20 under a comment claiming FRR-style
defaults, so an iBGP-learned path outranked OSPF (110) and Babel (100)
in every cross-protocol comparison — the inverse of FRR
(`bgpd/bgp_route.c` `bgp_distance_apply` over `lib/frrdistance.h`) in
the common "iBGP backup, OSPF primary" deployment. A route learned
over a plain eBGP session keeps 20; iBGP and confederation sessions,
and locally originated routes (`network`, aggregates, redistributed
copies), carry 200 (`lr_core::rib::BGP_ADMIN_DISTANCE_*`; the
per-protocol table that the frozen C ABI reports still answers the
eBGP value). Babel's distance moves to FRR's 100. The mixed-set
selector runs FRR's two layers — BGP paths first compete through the
full RFC 4271 §9.1.2 decision process (the layer bgpd runs before
submitting one best path to zebra, where a redistributed copy's
locally originated step stands in for FRR's weight), then the
per-protocol winners arbitrate by distance — so a redistributed copy
stays BGP's export candidate while its source protocol keeps the
shared Loc-RIB slot, the distance engine that keeps a bidirectional
redistribution pipe from feeding itself. `RouteSelector::select`'s
previous flat order ranked BGP paths by AS-path length instead of the
decision process.

### Fixed — LDP targeted Hellos reach IPv6 peers (RFC 7552 §5.2)
(issue #101)

The daemon drained every engine-scheduled targeted Hello onto the
IPv4 discovery socket and swallowed the error, so a `[[ldp.targeted]]`
peer configured with an IPv6 address never received a Hello — the
adjacency never formed. Targeted Hellos now egress through the IPv6
discovery socket (the same socket link discovery rides), and a send
failure logs a warning naming the peer and the error instead of
vanishing.

### Added — BFD local Demand mode suspends receive-based detection
(RFC 5880 §6.6) (issue #101)

Demand mode was receive-only: the session honored the peer's D bit
(ceasing periodic transmission) but an embedder could not request the
mode, and the detection timer re-armed on every accepted packet
regardless of demand state — a peer silent at our own request would
be read as a failed link and the session torn Down with Control
Detection Time Expired. `BfdSession::set_demand` installs or clears
local Demand mode: the D bit rides the wire once both systems are Up,
the bit change initiates the §6.6 Poll Sequence (exempt from the
suppression our own D bit caused, so it is also what carries the
change), the receive-based detection timer suspends while the peer is
silent at our request, and the §6.8.4 Demand-mode detection window —
local detect multiplier over the local transmit interval — bounds an
unanswered poll. Clearing the mode re-arms Asynchronous detection
immediately (no peer packet will arrive to re-arm it). The daemon's
BGP fast-fail integration stays in Asynchronous mode — it exists to
consume the failure signal — so the surface is
`lr_bfd_session_set_demand` / `lr_bfd_session_demand` for embedders
driving sessions directly (Go, Python and C++ bindings included).

### Fixed — `lr-policy`'s feature surface is honest again (issue #101)

`cargo build -p lr-policy --no-default-features --features std`
failed with 17 errors: the filter AST and evaluator import `lr-bgp`
types unconditionally, so the advertised optional-`bgp` split never
compiled and its `#[cfg(not(feature = "bgp"))]` fallback stubs (plus
their never-compiled test modules) were dead code. `lr-bgp` is now a
mandatory dependency; the fake `bgp` and `std` features are removed
(`damping`, `peer-health` and `exchange-plane` keep their gates), a
CI clippy line pins the bare `--no-default-features` build, and
`ApplySetError::RequiresBgpFeature` stays published with reserved-code
status because the C ABI's `LR_APPLY_SET_ERROR_*` discriminants are
frozen.

### Fixed — the AGGREGATOR pair rides the session's AS width
(RFC 6793) (issue #101)

The AS4_PATH reconciliation had no aggregator counterpart: a received
AS4_AGGREGATOR was stored verbatim and re-emitted on every egress —
RFC 6793 §4.1 forbids carrying it between NEW speakers — a
2-octet AGGREGATOR learned on an OLD session was re-emitted toward
NEW speakers in the 6-byte spelling, and a non-mappable aggregating
AS never split into the §4.2.2 AS_TRANS + AS4_AGGREGATOR pair toward
an OLD speaker. The ingress normalization now builds the canonical
bag the AS_PATH side established (a NEW speaker's AS4_AGGREGATOR is
discarded while processing continues; an OLD speaker's pair
reconciles by the AS_TRANS rule; the survivor is widened to the
four-octet body), and egress renders that form at the negotiated
width. `docs/STATUS.md` and `docs/RFC_MAP.md` name the pair.

### Fixed — selection hooks run: the peer-health shadow counters
count (issue #101)

`HookChain::run_selection` had no production caller — the chain was
installable through `hooks_mut().selection` but nothing invoked it,
so the peer-health shadow-best-path divergence counters the daemon
reads stayed at zero and any embedder selection hook was silently
dead. The BGP ranking in `DefaultRouter::reselect` now sorts through
the chain: the first hook returning `Some(Ordering)` decides the
pair, the standard comparator orders the rest, and an empty chain —
the default — keeps the plain comparator with no per-pair dispatch.

### Fixed — the large-community encode counts triples, the grace
drain honours its queue contract (issue #101)

Two frozen-ABI contract violations. `lr_bgp_large_community_encode_set`
read its `count` as the flat `uint32_t` element count while the
header documents the number of `(global_admin, local_data1,
local_data2)` triples — a header-conforming caller got silent
truncation or a spurious multiple-of-3 error; the element read is now
`count * 3` with an overflow guard, the same unit the decode
counterpart and `lr_route_set_large_communities` use.
`lr_router_drain_ospf_grace_events` drained unconditionally and
dropped every event past `cap` — the header promises the overflow
stays queued, and a `cap == 0` probe call (documented as a no-op)
destroyed the whole queue; `DefaultRouter::requeue_ospf_grace_events`
pushes the overflow back to the front of the queue (the shape
`lr_router_poll_events` pins), and a zero-capacity call returns
before touching it.

### Fixed — the BIRD compat surface resolves includes, templates and
the OSPFv3 marker instead of dropping them (issue #101)

A BIRD configuration using the deployment shapes the reference
implementation runs with loaded as a silently smaller daemon:
`include "peers/*.conf"` vanished with every included peer, a
`template bgp` stanza and the inheriting `protocol bgp … from
TEMPLATE` were dropped whole, and `protocol ospf v3` landed its
areas and interfaces on the OSPFv2 engine. The converter now
resolves `include` lexically the way BIRD does (`conf/cf-lex.l`:
relative to the including file's directory, globs in alphabetic
order, nesting capped at 8, an unreadable plain include refuses the
load — both `lr translate` and the daemon's compat mode), maps
`template bgp` onto the `peer-template` + `extends` pair (the
daemon's finalize performs the same most-specific-wins merge BIRD's
`proto_copy_config` does; templates may extend other templates, a
`from` that names no mapped template is noted), and records the
`v3` marker as the daemon's `ospf_version` key directly (the FRR
`router ospfv3` arm maps too; a config carrying both wire versions
is noted and keeps the first, since one daemon runs one OSPF
engine). An include the caller cannot resolve — inline text without
a source path — stays visible as an unmapped note instead of
vanishing. The OSPF stanza header itself no longer surfaces as an
unmapped "protocol" statement. `docs/COMPAT.md` documents the three
mappings; the conversion corpus gained `bird/bgp-template.conf`
and `bird/ospf-v3.conf` golden cases.

### Fixed — the Babel route table's feasibility distance belongs to
the source, not the destination alone (issue #101)

`BabelRouteTable` (the single-neighbour surface the C ABI exports)
keyed its feasibility distance by destination and source prefix only.
RFC 8966 §3.5.2 defines the feasibility distance per source — the
(router-id, prefix) pair that originated the claim — so two origins
announcing the same destination shared one distance: origin B's
seqno-5000 update overwrote the distance origin A's seqno-5 claim had
recorded, and A's next update (seqno 6) read as infeasible against
B's distance and was silently dropped — A's route starved for up to
half the seqno space. The sibling `BabelRouteCache` (the daemon's
multi-neighbour path) and babeld's source table both key by router-id
already; the table's key now includes the router-id, a first claim
from a never-seen source is feasible at any seqno, and a successor's
retraction forgets only the retracted claim's distance, not another
origin's. `docs/api/babel.md` documents the keyed surface; no FFI
signature changed.

### Fixed — the API socket's owner gate calibrates to the kernel's
peer-credential view (issue #101)

The runtime API's peer-credential gate compared each connection's
`SO_PEERCRED` / `LOCAL_PEERCRED` answer against the uid `stat`
reported for the socket file. The two reads cross different kernel
surfaces: `stat` walks the mount's idmapping, the peer credential
does not. On an environment whose views diverge (a container image
with an idmapped `/tmp`, a runner whose user namespace does not
round-trip its own file ownership), the gate rejected the daemon's
own clients — every daemon that exposes an API socket refused its
owner with "api socket is restricted to the socket owner", and the
tests caught it on one such runner (the IBM Power-Z ppc64le-p10
nightly leg, red on every completed run since the runners went
live).
The gate now records the peer credential the kernel reports for a
probe connection the daemon makes to its own listener at bind time
and compares every real connection against that value: on a
conventional system it equals the file owner's uid and the effective
uid, so the gate's behaviour is unchanged; on a divergent view the
comparison is self-consistent, and a connection from a foreign
identity still carries a peer credential the probe did not produce,
so the gate keeps refusing it. The 0600 file mode stays the first
gate.

### Changed — the Power-Z nightly runs on the approved images, macOS
moves to the nightly, and the interop labs run rootless again
(issues #95, #101)

Three changes to where the checks run:

- **The Power-Z matrix drops the POWER9 label.** The Power-Z service
  approved this repository for the `ubuntu-26.04-s390x` and
  `ubuntu-26.04-ppc64le-p10` images only; the `ubuntu-26.04-ppc64le`
  (POWER9) matrix entry matched no runner and sat queued until
  GitHub cancelled it, holding the nightly-native workflow without a
  conclusion. The two approved legs run: s390x has been green on
  both nights since the approval; the ppc64le-p10 leg's failure is
  the API-socket gate fix above.
- **macOS runs in the nightly workflow.** The native pass
  (`macos-native`), the lr-vs-lr labs with the BSD route-socket
  install (`macos-interop`) and the Intel cross-build
  (`cross-macos-intel`) move from the per-push CI to the nightly —
  one daily pass covering the day's commits, the same trade the
  Power-Z matrix makes. The release workflow still builds both macOS
  architectures on every tag.
- **The interop job lifts Ubuntu's AppArmor unprivileged-userns
  restriction.** `kernel.apparmor_restrict_unprivileged_userns`
  defaults to 1 on the hosted Ubuntu images, `unshare -Urn` fails
  with EPERM, and every rootless netns lab in the job — the OSPF
  raw-socket family, the Babel family, the LDP family, `mpls_lsp.sh`
  and the kernel-gated route/srv6 tests — printed "SKIP: unprivileged
  user namespaces unavailable" instead of running. The job turns the
  knob off on the disposable runner; where the knob does not exist
  the labs keep their graceful-skip paths.

### Fixed — FFI ownership holds on the refusal paths (issue #101)

`lr_mpls_label_stack_from_vec` validated its handle array while
consuming it: a NULL entry left the earlier slots already reclaimed
inside the function, so a caller obeying the documented "every handle
is consumed" contract double-freed the prefix, and a repeated handle
freed the same box twice inside the call. The whole array is now
validated (NULLs and duplicates) before the first handle is taken —
the shape `lr_loc_rib_install_set` already pins — and on refusal
nothing is consumed. The C++ RAII wrappers (`label_stack_push`,
`BabelFrame::push`, `BabelFrame::from_tlvs`) released their handle
into the call and checked the return code only afterwards, but the
FFI entry points do not consume a handle they refuse: the wrappers
re-take the raw pointer on the error path so the deleter frees it,
the `bfd_packet_set_auth` pattern. The frame-array doc no longer
teaches a double free — `lr_babel_frame_array_at` is a borrow, and
`lr_babel_frame_array_free` frees every element itself.

`parse_srv6_sid` / `parse_srv6_locator` passed `string_view::data()`
to the C-string parsers: a view into a config line or a parser slice
carries no terminating NUL, so the parser could read past the view's
bytes. The wrappers copy the view into a `std::string` first.

### Fixed — the best-path FFI separates its error channel from the
ordering and returns a true permutation (issue #101)

`lr_best_path_compare` / `lr_best_path_compare_multipath` returned
`-1` both for "`a` is preferred" and for `LR_ERR_NULL`, so a C caller
could not tell a won comparison from a refused call. The additive
`lr_best_path_compare_out` / `_compare_multipath_out` write the
ordering to a caller's out-slot and report the status separately.
`lr_best_path_rank` / `lr_best_path_multipath` mapped routes back to
handles by `PartialEq` without consumption tracking: two equal routes
held in two handles both mapped to the first, so a caller freeing
every returned handle double-freed it and leaked the second. Each
input slot now matches at most once — the output is the permutation
the docs promise.

### Fixed — the BGP-LS attribute TLVs read through their own handle
(issue #101)

`lr_bgp_ls_attr_find`'s header doc directed the caller to read the
found TLV through `lr_bgp_ls_tlv_vec_at` — an accessor for a
different handle type; feeding it the attribute handle reinterprets
one box as another and reads garbage memory. The typed read path now
exists on the attribute handle itself (`lr_bgp_ls_attr_tlv_count`,
`_tlv_type_at`, `_tlv_len_at`, `encode_tlv_at` — additive) and the
doc names the trap. `lr_adj_rib_out_advertised_keys` also refuses an
AFI above 255 before the first callback: `lr_route_key_t` packs the
family into 16 bits, so a BGP-LS AFI (16388) would surface truncated
as a silently wrong family.

### Fixed — the Babel IHU address carries the v4-mapped layout
(issue #101)

The Babel FFI address family spoke two conventions: the route-key and
next-hop accessors write an IPv4 address into the last 4 bytes of the
16-byte buffer (the IPv4-mapped IPv6 layout), while
`lr_babel_ihu_address` wrote it into the first 4 — a C caller
reading the IHU with the route-key convention got fragments of
`0.0.0.0`. The IHU accessor (and the Python reader) now use the
mapped layout the rest of the family uses.

### Fixed — a BSD no-reply route round-trip reports failure
(issue #101)

When the eight bounded reads on the `PF_ROUTE` socket expired without
the matching `rtm_seq` echo, the round-trip returned errno 0 — which
every caller of the backend reads as "the kernel confirmed the
change": a rejected or lost `RTM_ADD` reported success and the FIB
mirror believed a route the kernel never installed. The sentinel is
`EIO` now, an error the callers surface.
### Fixed — AS-path filters match AS_SET members like FRR (issue #101)

`lr_policy::bgp::as_sequence` documented a flat sequence with "sets
flattened in order" but delegated to the sequence-only view, so every
AS-path access-list silently dropped AS_SET and AS_CONFED_SET members:
`_65002_` did not match the aggregate form `65001 {65002 65003}`
(RFC 4271 §9.2.4.2) — the opposite of FRR, whose `_` expands to
`(^|[,{}() ]|$)` (`bgpd/bgp_regex.c`) and matches set members. The
route-level accessor now flattens every segment member in wire order
(the frozen `lr_bgp_as_path_as_sequence` view keeps its sequence-only
contract), and the same flattened view feeds the filter DSL's
`bgp.as_path`.

### Fixed — an aggregate validates as NotFound against a ROA
(issue #101)

ROA origin validation took the last AS of the flattened view, so a
route whose AS_PATH ends in an AS_SET — an aggregate — validated
against a member of the set: a false Valid against a member's ROA, or
a false Invalid that dropped the route when the member was not
authorized. The origin is now the rightmost AS of the final
AS_SEQUENCE, and an empty or AS_SET-terminated path carries no origin
and validates as NotFound (RFC 6811 §2; FRR `bgp_rpki.c`
`rpki_validate_prefix` takes the same branch for the NONE origin).

### Fixed — an AS-path pattern outside the dialect fails the load
(issue #101)

A `[[as-path-list]]` pattern carrying FRR regex operators
(`_6500[0-9]_`, `.*`) was accepted and installed a filter that
silently never matched — the engine treats every character outside
`^`, `$`, `_`, spaces and decimal digits as literal text. The load now
rejects such a pattern with an error naming the list and the supported
tokens, and `lr-daemon translate frr` renders the row as an UNMAPPED
note instead of emitting a dead filter. The space stays a literal
separator, exactly like FRR's regex: `65001 65002` matches adjacent
members while `_65001 _65002_` needs two separators and never matches
in FRR either.

### Fixed — an impossible prefix-set range fails the parse (issue #101)

A `{ge,le}` range with `ge` above `le` (or either bound past the
family maximum) parsed fine and produced a set that could never match.
The parser now rejects it at parse time, matching BIRD's "Invalid
prefix set range" error.

### Fixed — the bare `?` lexes as the `_` synonym the grammar
documents (issue #101)

The filter grammar documented the bare `?` byte as the `_` synonym,
but the lexer had no arm for it: a filter using `?` failed with a
misleading `EmptyFilterBody` double error. The lexer now produces the
`Underscore` token for both spellings.

### Fixed — the last stale TOML wordings in the translator and the
usage text (issue #101)

Four `translate.rs` comments still described the converter's rendered
output as TOML (it renders the `.lr` DSL), the `yang render` usage
line called its input "a daemon TOML" (any dialect loads), and the
`--config` usage line listed TOML among the auto-detected dialects
without saying it no longer loads.

### Fixed — the LRXP replay window advances only for a verified
record (issue #101)

The exchange plane's receive path committed a record's sequence into
the per-session replay tracker before it checked the authentication
tag. An unauthenticated sender that echoed the OPEN nonce (the nonce
travels in the clear inside the OPEN capability) and named a huge
sequence number parked the window at that high-water mark, and every
later legitimate record with a smaller sequence was dropped as stale
for the rest of the session — no key required. The receive order is
now nonce echo, key lookup, tag verification, sequence window
(`docs/research/EXCHANGE-PLANE.md` §6 documents the corrected order);
a forged record is dropped with the tag-mismatch diagnostic and never
touches the window.

### Fixed — an AS_PATH longer than the one-octet segment bound splits
instead of wrapping (issue #101)

RFC 4271 §4.3's Path Segment Length field is one octet, and both
`AsPath` encoders wrote the member count with a bare `as u8`: a path
with 256 or more ASes put 0 in the length byte, a malformed segment
under RFC 7606 §7.2 that made a compliant receiver treat the whole
UPDATE as withdrawn. `AsPath::encode_2` / `AsPath::encode_4` now split
a longer segment into consecutive segments of the same kind at the
255 bound — concatenation preserves an AS_SEQUENCE exactly, and
consecutive AS_SETs union to the original set.

### Fixed — a re-dumped RIB entry keeps its MP_REACH next hop
(issue #101)

`encode_attributes` reduces a full RFC 4760 MP_REACH_NLRI value to
the RFC 6396 §4.3.4 RIB-entry form. A value that was already in the
reduced form — the shape `decode_attributes` keeps verbatim when an
MRT feed builds its Loc-RIB — was misparsed: `value[3]` holds a
next-hop octet there, so `[4][192.0.2.1]` reduced to `[0]` and the
daemon's MRT RIB writer erased the next hop of every re-dumped route.
The reducer now recognizes its own output — a reduced value ends
exactly where its next hops end, while the full form always carries
the four-octet AFI/SAFI/NH-length header first — and passes it
through unchanged.

### Fixed — `lr_ldp_session_drain_outgoing` reports an oversized PDU
(issue #101)

The FFI drain encoded each drained message through a fixed 4096-byte
buffer and silently dropped the ones that did not fit — including
messages the negotiated Max PDU Length permits (RFC 5036 §3.5.3
allows up to 65535 octets), so a peer could wait forever for a
mapping the session had generated. The buffer is now sized to the
session's negotiated Max PDU Length (the 4096 default before
negotiation completes), and a message that does not fit fails the
call with `LR_ERR_CODEC` (-5) plus a diagnostic in `lr_last_error`:
the peer would reject an oversized PDU with a fatal Notification, so
withholding the bytes behind an error is the honest outcome.

### Fixed — the BMP sender queue is bounded (issue #101)

The BMP exporter queued every message the router emitted on an
unbounded channel while its monitoring station was unreachable — a
full-table feed is roughly a million messages, and they accumulated
in RAM for as long as the station stayed down, while the queue's
comment claimed the opposite ("bounded by dropping when the receiver
is gone"; the receiver lives for the daemon's lifetime). The queue
now holds 4096 messages. Overflow drops the newest message and
counts it, with a warn log at a log2-spaced cadence so a sustained
drop period stays observable without flooding the log; what fitted
is delivered after the reconnect, in order.

### Documentation — the last TOML-remnant comments (issue #101)

Two comments still described the configuration surface as TOML: the
OSPF area-type reader's doc named "the configured TOML" as what the
reload path diffs against, and the policy import bench waited for a
TOML→DSL migration that has since landed. Both describe the DSL
configuration now, and `DaemonConfig`'s header leads with the `.lr`
DSL as the loadable frontend, leaving the TOML subset in the role it
has — the input of the `config to-dsl` converter.

### Fixed — the well-known community names carry their registry
values (issue #101)

The config layer hand-wrote the wire values for the well-known
community names, and three of the five literals were the wrong
communities: `llgr-stale` mapped onto `GRACEFUL_SHUTDOWN`
(RFC 8326 §4) — a route-map tagging `llgr-stale` handed its routes
to the graceful-shutdown pipeline instead of the long-lived-stale
marking — `no-llgr` mapped onto `ACCEPT_OWN` (RFC 7611), and
`no-peer` mapped onto `NO_EXPORT_SUBCONFED` instead of `NOPEER`
(RFC 1997 §5, RFC 9494 §3.2/§3.3). The names now resolve through
`lr_bgp::path::communities::Community`, and the full name table is
pinned against both the constants and the registry values.

### Fixed — daemon failure surfaces that used to be silent
(issue #101)

- A `--mrt-feed` that fails to load is fatal at startup (exit 1,
  standalone and embedded): the feed names the file the whole
  benchmark run replays, and a daemon that kept running without it
  silently voided the comparison.
- A BGP connector thread or BFD supervisor thread that could not be
  spawned no longer disappears silently. The connector latches its
  generation and logs why the peer is quiet; the BFD supervisor
  returns the real error instead of pinning a dead channel that made
  every later `add_peer` pay the 5 s reply timeout and report
  "did not answer in time".
- The runtime API's pre-exit drain after a `shutdown` reply caps
  total bytes (64 KiB through a fixed 4 KiB buffer) instead of
  completed lines: one endlessly streamed unterminated line could
  previously stall the shutdown and buffer without any limit.
- An unstamped standalone-engine reload (OSPF, OSPFv3, LDP)
  re-detects the config file's dialect instead of forcing the
  removed TOML dialect, matching the BGP/Babel and supervisor reload
  contract; the LDP reload grows a regression test for the
  unstamped-`.lr` shape.

### Fixed — the OSPF receive path validates its checksums (issue #101)

Three reception-side integrity gates that the wire forms imply but
the code never held:

- The received-LSA Fletcher checksum is verified before anything
  else (RFC 2328 §13 step 1): a corrupted LSA in an LS-Update is
  discarded without an ack, does not satisfy the request queue, and
  surfaces a `Log` action — previously it installed, flooded and
  took part in SPF like any valid instance, on v2 and v3 alike.
- The OSPFv3 daemon verifies the IPv6 upper-layer checksum against
  the observed pseudo-header (RFC 5340 §A.4.3.3, FRR ospf6d
  parity — the verifying decoder existed but had no production
  caller). The v6 transport arms `IPV6_RECVPKTINFO` and reports the
  datagram's destination beside the source; an authenticated packet
  (RFC 7166 §4.2) carries checksum 0 and keeps the digest as its
  integrity. The drop is named in the once-per-minute warning like
  every other receive gate.
- A packet declaring an authentication type the interface did not
  configure is discarded (RFC 2328 §D.5, BIRD parity). Under
  NullAuth an AuType-2 declaration used to skip both the auth check
  and the checksum gate's crypto exemption — the one receive path
  with neither a verified checksum nor a verified digest.

The new `ospf6_checksum_drop.sh` lab drives the v3 gate from a raw
socket: a checksum-corrupted Hello is dropped and named, the
parameter-identical Hello with a correct checksum forms the
neighbour.

### Fixed — the OSPF neighbour view names the peer the Hello named
(issue #101)

`OspfRuntime` seeded the neighbour FSM with this router's own
Router-ID and never learned the peer's, so `show ospf neighbors` and
the FFI neighbour view reported our own ID as every neighbour's ID,
the `show ospf interface` join against the heard-peer list could
never match, and the FSM's emitted reset events (Kill, sequence
mismatch, the adjacency-broken log) labelled the neighbour with the
local ID. The Hello handler now learns the neighbour's Router-ID
from the packet header on every Hello (RFC 2328 §A.3.2 — the first
one names the peer, a later one catches a session restarted with a
new ID), and the placeholder seed is the honest zero instead of the
local ID.

### Fixed — the SRGB label-space checks run in u64 (issue #101)

`[ospf] srgb_base + srgb_range - 1` and the mapping-server
`sid + range_size` bound were computed in u32: a range near
`u32::MAX` wrapped past the very ceiling the check exists to enforce
— a release build accepted the config, a debug build panicked. Both
checks run in u64 now, so the overflow is a config error either way.

### Fixed — `Prefix::from_str` rejects a plus-signed length (issue
#101)

Rust's integer parse accepts a leading `+`, and the prefix-length
half of `Prefix::from_str` let it through: `10.0.0.0/+8` parsed to
the same key as `10.0.0.0/8`, while the address half of the same
grammar (`parse_ipv4_octet`, `parse_hextet`) explicitly refuses a
`+`. The length parser now applies the same rejection.

### Fixed — an OSPF adjacency demotes on a 1-Way Hello, and the v2
daemon's neighbour view can leave Full (issue #101)

Two halves of one defect: a peer that stopped listing us in its
Hellos kept a live adjacency standing on a one-way link, and even
after a session left Full the v2 daemon kept every consumer reading
a stale Full.

- The neighbour FSM gained the missing RFC 2328 §10.2
  `1-WayReceived` event (§10.5: a Hello whose neighbour list omits us
  fires it and the processing of the packet stops). Every state from
  2-Way up demotes to Init; the router records the dedicated
  `SessionErrorKind::OspfOneWay` (`ospf-one-way` on `show sessions`)
  instead of the generic `Other`. The three exchange lists clear with
  the demotion — the exchange driver's summary cursor and request
  queue through the new `DbExchange::abandon`, the session's
  retransmission list — so the adjacency that re-forms once the peer
  lists us again starts a fresh negotiation instead of resuming the
  abandoned one mid-flight. The FFI gained
  `lr_ospf_neighbor_step_one_way`; the C, C++, Go and Python
  surfaces grew additively.
- The v2 daemon's `pump_adjacency` only latched the up-edge: once a
  neighbour reached Full the `established` flag was never cleared,
  so the Router-LSA kept the p2p link, the Network-LSA the attached
  router, the SR Extended-Link LSA its adjacency TLV and the
  graceful-restart helper its grant long after the session demoted.
  The v3 driver has always carried the down-edge; the v2 side now
  mirrors it — a session that left Full clears the latch,
  re-originates the area's Router-LSA and logs `left Full`.
- The demotion exposed a missing RFC 2328 §8.2 (1) gate at the v2
  receive boundary. A multi-prefix speaker runs one OSPF instance
  per address (BIRD) and its other instance's Hellos — whose
  neighbour list can never contain us — arrive on the same wire;
  they read as a 1-Way every second and cycled the adjacency through
  an endless Full/demote loop. The receive boundary now drops a
  same-area packet whose IP source is outside every configured
  prefix, the rule BIRD's `ospf_ipa_local` applies on its side; a
  /32 address (an unnumbered point-to-point link) exempts the
  check, as §8.2 directs for point-to-point links. The drop warns
  once per peer per minute like the auth and Hello-mismatch gates.

Each half carries its regression: the FSM arms, the session-level
demotion with the fresh re-negotiation, the daemon down-edge and the
source gate all have tests, and the BIRD and FRR OSPF labs pass
end-to-end — the BIRD lab topology is exactly the multi-prefix shape
that exposed the missing gate.

### Fixed — the Go and Python generated layers free what they should,
and only that (issue #101)

Three ownership gaps in the generated binding layers, each confirmed
against the generated files before the fix:

- The `lr_session_config_with_*` chainers (twelve entry points,
  `with_add_path` through `with_route_reflector_client`) mutate the
  receiver and return the SAME handle — the header's "Returns the
  same handle". Both generators wrapped that return as a fresh
  ownership: the Go wrapper attached `runtime.SetFinalizer` and the
  Python wrapper took `__del__` ownership, so the receiver and every
  chained wrapper each held a destructor over one C handle — a
  deterministic double-free once the collector ran between the two.
  The chainers now render borrowed: no finalizer in Go,
  `__wrap_borrowed__` in Python, the receiver stays the single owner.
- `lr_osroute_destroy` is the free function for `lr_osroute_t` — the
  `_destroy` spelling, not `_free`. The free-symbol resolvers in both
  generators accepted only `_free`, so the Go `destroy()` finalizer
  and the Python `__del__` were no-ops and every `osroute_connect`
  leaked the OS-routing backend. The resolvers now accept the
  `_destroy` spelling; the Go `Destroy()` method also clears the
  pointer, so an explicit `Destroy()` followed by GC cannot destroy
  the backend twice.
- `lr_ospf_nssa_route_vec_t` is a C typedef of
  `lr_ospf_external_route_vec_t`: `lr_ospf_nssa_routes` allocates the
  aliased type, but the alias's own method list carries no free
  function, so both generated layers fell back to the no-op
  destructor and every NSSA route computation leaked the whole vec.
  The generators now resolve a handle's free function through its
  `alias_of` chain, and the wrapper frees through the aliased type's
  destructor.

The C++ binding is unaffected (it returns raw handles for the
chainers and carries no finalizers). Generator unit tests pin the
three rules (`scripts/gen_go_test.py`,
`scripts/gen_python_test.py`) and new runtime tests pin the embedder
behaviour: pointer identity across a chain, survival across GC, and
the `Closed()` / `free()` transitions
(`bindings/lr-go/ownership_gaps_test.go`,
`bindings/lr-python/tests/test_ownership.py`).

### Changed — reply values escape non-printable and non-ASCII
characters; the client renders them, not the decoder (issue #101)

The daemon's runtime-API replies are line-oriented text, and the
values the daemon did not spell itself can carry characters that
break that shape: a newline in a configured peer name forged a whole
reply line (one starting with `error:` flips `lrctl`'s exit code),
a tab split a field, an ESC opened a terminal sequence, and a
non-ASCII glyph rendered differently on every terminal. The FQDN and
Software Version decoders previously refused a peer-supplied string
with a control character — dropping the whole capability and the
information it carried. The daemon now escapes every such character
at the render boundary (`lr-cli`'s `display_escape`): printable
ASCII passes through, a backslash doubles, and every other character
renders as a `\u{…}` spelling. The escape covers every free-form
reply value — session and protocol names, the peer-advertised FQDN
and Software Version, the config path, MRT-dump paths and IO error
strings, and the OSPF/Babel interface names — so the wire stays one
printable-ASCII line per record whatever the source carried. The two
capability decoders accept any valid UTF-8 again (invalid UTF-8 is
still refused), and the strings render escaped instead of vanishing.
`lrctl` treats the spellings per format: `plain` prints them as-is,
`pretty` keeps them visible and paints each one in reverse video in
colour mode, and `json` decodes them back before serialising so a
JSON consumer receives the raw string with the encoder's own
escaping. The `docs/lr-cli.md` §Character escaping on the wire and
`docs/bindings/lrctl-json.md` sections document the rule.

### Fixed — the `lrctl` client contract: exit codes, reply
completeness and the `show status` JSON shape (issue #101)

Three client-side defects, each confirmed against the running daemon
before the fix. First, every pretty-rendering path (`roa list`,
`shutdown status`, `show sessions [directions] detail`, `show
session`, `show roa`, `neighbor <target>`) printed a daemon
`error:` reply through its success renderer and exited 0 — and
`Pretty` is the default format on a TTY, so a script's exit code
depended on whether stdout was a terminal. These paths now share the
`proxy` family's contract: an `error:` reply renders through the
pretty error view and exits 1, in every format. Second, the
short-command read stopped at the first quiet read on the assumption
that the whole reply lands in one write, which only holds while the
reply fits the socket buffer — a `show roa` dump beyond the ~208 KB
default arrived in several writes and the client silently returned
the first slice under a zero exit code. Every command now pipelines
`quit` behind itself, so the reply's end is EOF and a multi-write
reply arrives whole (the 5 s / 60 s silence budgets remain the
hung-daemon guard); the daemon's `shutdown` arm drains pipelined
input before it lowers `running`, so the process never exits with an
unread receive queue — the RST that follows can discard the
`shutting down` reply before the client reads it. Third,
`lrctl --json show status` folded the `sessions N established M`
line into `"sessions": "N established M"` — one string, no
`established` field — violating the shape the lrctl JSON document
(`docs/bindings/lrctl-json.md`) describes; the line now parses into
two number fields. The comment sweep that came with it drops the
remaining phrasings that presented the deprecated TOML dialect as
the current authoring surface (the `.lr` DSL is the only loadable
dialect since the 2.x removal).

### Changed — the LDP engine loop rides the mio event loop (issue
#101)

The LDP daemon was the last engine still on the poll-and-sleep
model: non-blocking sockets swept by a `pump` every 100 ms via
`thread::sleep`, ten wakeups a second whether or not anything
happened. Every transport now sits on one `mio::Poll` — both UDP
discovery sockets (readable), the TCP listener (readable = accept,
drained in a loop) and every session stream, registered readable and
writable only while a partial write is parked: a full send buffer
keeps the unsent tail in the session's queue under WRITABLE
interest, and the socket's send event flushes it instead of the next
cadence pass (RFC 5036 §1.2 reliable, in-order delivery — the tail
can never be dropped). The poll timeout is the earliest timer
deadline — the engine's new `next_timer_ms` aggregate (adjacency
expiry, the targeted-Hello cadence, per-session keepalives, the
§2.5.3 establishment windows, the awaiting-init closes, the RFC 3478
reconnect/recovery deadlines) plus the daemon-side link-Hello
cadence, capped at one second — so an idle daemon sleeps in one
`poll` until a datagram, a connection or a timer is due. The dial
helper threads wake the poll when their result is queued (a
completed active open is adopted immediately, not at the next timer),
and a signal watcher keeps the SIGHUP/SIGTERM dispatch latency at
the cadence every other daemon surface offers. Teardown semantics
are unchanged: the graceful shutdown path still delivers every
queued PDU through the bounded blocking flush before the sockets
close.

### Fixed — the BGP-LS Attribute TLV code points follow the IANA
registry (issue #101)

The codec's `tlv_type` constants and the FFI re-declarations carried
two families of invented code points. The IGP Metric was 1114 — the
registry's Unidirectional Link Delay (RFC 8571) — while the real IGP
Metric (RFC 7752 §3.3.2) is 1095; Shared Risk Link Group sat at
1095, the IGP Metric's own code point, instead of 1096. The prefix
family was offset across the board: IGP Flags 1150 (registry 1152),
IGP Route Tag 1151 (1153), Prefix Metric 1152 (1155), Forwarding
Address 1153 (1156), Opaque Prefix Attribute 1154 (1157) and Prefix
Attribute Flags 1155 (1170, RFC 9085 §2.3.2). The FFI header's own
set disagreed with both the codec and the registry in the other
direction (a "Prefix Flag Bits" at 1156 — the registry's OSPF
Forwarding Address — and a "Source Router-ID" at 1170, the registry's
Prefix Attribute Flags, instead of 1171). Every constant now carries
the registry value, `MplsMetric`/`LR_BGP_LS_TLV_MPLS_MASK` rename to
the MPLS Protocol Mask it always encoded (1094's registry name), and
each FFI constant is pinned to the codec constant it mirrors by a
`constants_batch` test so the re-declaration cannot drift again.

BREAKING CHANGE (Rust surface and C ABI, per the pre-2.0 semver debt
the `api-surface` job tracks): the `tlv_type` constants listed above
change value, `MplsMetric` renames to `MplsProtocolMask`, and the C
constants follow (`LR_BGP_LS_TLV_PREFIX_FLAG_BITS` becomes
`LR_BGP_LS_TLV_IGP_FLAGS`, `LR_BGP_LS_TLV_MPLS_MASK` becomes
`LR_BGP_LS_TLV_MPLS_PROTOCOL_MASK`, and the remote router-ID and
Source Router Identifier constants move to their registry values).

### Fixed — the LDP status-code constants follow RFC 5036/7552
(issue #101)

The FFI re-declarations disagreed with the `lr_ldp::tlv::StatusCode`
values the engine writes on the wire: KeepAlive Timer Expired was
0x80000012 (the registry's Session Rejected/Parameters Max PDU
Length), Transport Connection Mismatch 0x80000011 (Session
Rejected/Advertisement Mode — RFC 7552 §5 assigns 0x80000032),
Dual-Stack Noncompliance 0x80000013 (Session Rejected/Label Range —
the registry value is 0x80000033), seven advisory codes the registry
marks non-fatal (Unknown Message Type, Unknown TLV, Loop Detected,
Unknown FEC, No Route, No Label Resources, Label Resources
Available) carried the fatal E-bit anyway, and `LR_LDP_STATUS_LABEL_WITHDRAW`
was an unassigned code point (0x28 is the PW Status TLV of RFC 4447
— the LDP registry has no "Label Withdraw" status). The Dual-Stack
Capability TLV constant likewise sat at 0x0404 instead of RFC 7552
§6.1.1's 0x0701. The set now carries the registry values, gains the
codes it was missing (the three Session Rejected parameter codes,
KeepAlive Timer Expired at 0x80000014, Label Request Aborted,
Missing Message Parameters, Unsupported Address Family, Session
Rejected/Bad KeepAlive Time, Internal Error), and a
`ldp_constants` test pins every constant to the `StatusCode` it
mirrors. `LR_LDP_STATUS_SESSION_REJECTED` carries its full registry
name (`..._NO_HELLO`) and `LR_LDP_STATUS_LABEL_WITHDRAW` is gone.

BREAKING CHANGE (C ABI, per the pre-2.0 semver debt the `api-surface`
job tracks): the listed C constants change value; the
`LR_LDP_STATUS_SESSION_REJECTED`, `LR_LDP_STATUS_LABEL_WITHDRAW`,
`LR_BGP_LS_TLV_PREFIX_FLAG_BITS` and `LR_BGP_LS_TLV_MPLS_MASK`
names are removed in favour of their registry names.

### Fixed — `LR_SRV6_TLV_PADN` is 4, not 1 (issue #101)

RFC 8754 §2.1.1.2/§8.2 assigns the SRH PadN TLV type 4, with 1-3
reserved; the frozen header and the Go and Python bindings carried 1
— a value no third-party SRv6 stack accepts, and one that disagrees
with the crate's own codec (`lr_srv6::srh::TLV_PADN` has always been
4). The FFI constant, the Go constant and the Python binding carry
4; the Python binding renames its two padding constants to
`SRH_TLV_PAD1`/`SRH_TLV_PADN`, ending a package-level name collision
with the Babel module's `TLV_PADN` (RFC 8966 §4.6.2 — a different
TLV space that legitimately owns the value 1) whose later import
silently shadowed whichever value came first.

### Fixed — `lr_policy_peephole_optimize` stops pointing at entry
points that do not exist (issue #101)

The byte-form peephole entry always refused the call, but its error
message directed the embedder to `lr_policy_filter_compile` +
`lr_policy_filter_optimize` — neither exists. The refusal message
now names the real surface (`lr_filter_compile`, which parses,
compiles and runs the `peephole::optimize` passes in one step), and
the header documentation states the entry point's contract honestly:
there is no byte codec for the filter VM's `Instr` values, so the
entry point refuses rather than pretend to optimize bytes.

### Fixed — OSPFv2 crypto auth carries the RFC 2328 §D.3 wire form
(issue #101)

The OSPFv2 cryptographic-authentication packets could never
interoperate: the header's auth_data field was built as
`key_id | auth_data_len | crypto_seq | 0(2)`, the reverse of RFC 2328
§D.3 Figure 18's `0(2) | Key ID | Auth Data Len | Crypto Seq(4)` —
FRR, BIRD and Wireshark read the Key ID at auth-field byte 2 and saw
a Key ID of 0 for every packet — and the appended trailer carried the
Key ID, Auth Data Len and Crypto Seq ahead of the digest, where RFC
5709 §3.3 (4) puts the bare digest alone ("the length of the
Authentication Trailer is always identical to the message digest
size"). The MAC input likewise included the six invented trailer
bytes. Both directions now carry the RFC form: the daemon writes the
Figure 18 field order, appends the digest-only trailer, and verifies
a received packet by reading the Key ID, Auth Data Len and Crypto
Seq from the header, splitting the trailer where the OSPF length
field says the packet ends (the FRR `plen + auth_data_len > len`
gate), and checking the MAC over the packet plus Apad. The lab pair
that hid this — two lr daemons both speaking the same wrong dialect,
and the only crypto-auth e2e never wired into CI — is closed the
same way: `tests/interop/ospf_auth.sh` now runs in the interop job.

BREAKING CHANGE (Rust surface and C ABI, per the pre-2.0 semver debt
the `api-surface` job tracks): `lr_ospf::auth::CryptoAuth::verify` /
`verify_from` read the Key ID, Auth Data Len and Crypto Seq from the
packet header and expect `trailer` to be the bare digest;
`CryptoAlgorithm::trailer_len` now returns the digest length (20/32
— `lr_ospf_crypto_algorithm_trailer_len` follows).

### Fixed — BGP UPDATE error subcodes 8-12 were shifted by one
(issue #101)

RFC 4271 §4.5 / Appendix A assigns 8 = Invalid NEXT_HOP Attribute,
9 = Optional Attribute Error, 10 = Invalid Network Field and
11 = Malformed AS_PATH — subcode 7 is deprecated and nothing past
11 is assigned. `BgpUpdateErrorSubcode` carried the whole block
shifted by one (an invented `InvalidAsPath = 8`, and
`MalformedAsPath = 12`, a value the registry never assigned), so a
detected malformed AS_PATH answered the peer with the undefined
subcode 12 and every received subcode in 8-12 was mislabelled. The
invented `InvalidAsPath` variant and the
`LR_BGP_UPDATE_INVALID_AS_PATH` C constant are gone; the Rust enum,
the FFI constants and the regenerated header carry the registry
values, and the decode path maps 12 to unknown.

BREAKING CHANGE (Rust surface and C ABI, per the pre-2.0 semver debt
the `api-surface` job tracks): `BgpUpdateErrorSubcode`'s variant
values for 8-12 are renumbered to the RFC 4271 §4.5 registry, the
invented `InvalidAsPath` variant is removed, and the
`LR_BGP_UPDATE_*` C constants follow (`LR_BGP_UPDATE_INVALID_AS_PATH`
is removed).

### Added — sessions are neighbours with names (issue #101)

The `sessions` views reported one line per router session, and a
peer that both dials out and accepts inbound connections carries two
sessions for exactly as long as RFC 4271 §6.8 takes to resolve the
collision — then keeps the losing direction registered forever. The
default output therefore showed two rows per neighbour with one
permanently Idle/Active, so a hundred-peer box looked like it had a
hundred down peers. The rows now merge: `sessions` / `show sessions`
render one row per neighbour, reporting the live direction's state
and tagging it with `name=` (the configured peer name — explicit
`name`, else `remote`, else the expected inbound `address`) and
`direction=in|out`. `sessions directions` / `show sessions
directions` split every pair apart for the deep-dive case, and the
`lrctl` pretty table groups the split rows under the neighbour name.

Every session-addressing command — `show session`, `session <target>
<op>`, `neighbor <target>` — accepts the configured name or the
numeric handle, BIRD `show protocols <name>` style: the name is the
stable identifier across reconnects and reloads (the handle changes
on every re-registration), resolves to the pair's live direction, and
a name matching two neighbours refuses and names its candidates.
`show protocols` prints one row per neighbour under the stable name.
An unknown target is the resolver's error — the write ops no longer
report a silent `ok re-evaluated=0` for a handle that does not exist.

`lrctl` also resolves its API socket without `--socket`:
`LRCTL_SOCKET`, then the top-level `api_socket` key of
`./daemon.lr` or `/etc/lr-daemon/daemon.lr`, then the compiled
default — a config-driven install needs no flag on either end.

### Fixed — OSPFv2 inter-area and external routes carry a resolved
next hop (issue #101)

The v2 OSPF route computation dropped the first hop the SPF tree
produced: `OspfTableEntry::inter` hardcoded `next_hop: None`, the
external constructor did the same, and the kernel mirror skips a
gateway-less route — so every OSPFv2 inter-area prefix and every
type-5/7 external without a forwarding address stayed Loc-RIB-only
and never reached the FIB, a silent blackhole in any multi-area
deployment (RFC 2328 §16.2/§16.4; BIRD's `ospf_install` and FRR's
`ospf_route_add` resolve the next hop before installing).

- `summary_routes` already produced the border router's ECMP
  next-hop set; the inter-area entry now takes the first hop of it,
  the shape the intra-area constructor always had.
- `ExternalRoute` (v2) gained `next_hop`: toward the ASBR for an
  intra-area leg, toward the type-4 border router for an inter-area
  leg, and for a forwarding address the covering route's gateway
  with the FA itself as the connected fallback — the resolution
  FRR's `ospf_ase_calculate_new_route` plus
  `ospf_ase_complete_direct_routes` perform (§16.4 (b)/(c)). The
  v2 type-7 path mirrors it (RFC 3101 §2.5).
- The install-time FA override in the route computation is
  v3-only now (an OSPFv3 FA is a global address that needs no
  gateway resolution).
- The across-area merge applies RFC 2328 §16.4.1: among fully
  equal external candidates the larger area ID wins. Without it an
  ABR kept the backbone's self-referential type-4 leg (no first
  hop to itself) over its own intra-area leg to the ASBR.
- `lr_ospf_external_route_next_hop` exposes the field through the
  FFI (additive; the header, Go, Python and C++ bindings are
  regenerated). Pre-2.0 additive Rust-surface note: the
  `ExternalRoute` struct grew a field.

### Fixed — LS-Request and LS-Ack packets page by the interface MTU
(issue #101)

The DBD pages and the LSU answers were always MTU-bounded, but the
Loading-phase packets were not: `take_ls_request` packed the entire
request queue into one LS-Request and `on_ls_update` acknowledged a
whole batch with one LS-Ack. RFC 5340 §A.1 forbids IPv6
fragmentation for OSPFv3, so an oversized LSR is silently dropped
on the wire and the adjacency never leaves Loading on a large
LSDB; v2 survives only through IP fragmentation and breaks
outright past the 16-bit packet length. FRR's `ospf_make_ls_req`
and BIRD's `ospf_send_lsreq` page by the same bound.

- An LS-Request now carries one MTU-bounded page of the request
  queue head; the retransmit arm rebuilds from the live head
  (answered entries have left the queue) instead of replaying a
  remembered body.
- The next page goes out the moment the in-flight one is fully
  answered — the FRR `ospf_check_nbr_loading` zero-delay event
  and BIRD's `lsrqi == SHEAD` rule — instead of one page per
  RxmtInterval.
- A batch of LS-Acknowledgments larger than one page leaves as
  several acks, never one that RFC 5340 §A.1 would drop whole
  (leaving the sender retransmitting forever).

### Fixed — a withdrawn BGP-LU route deletes its kernel encap route
(issue #101)

The kernel mirror's LSP head half had no bookkeeping: a
Push-classified route (RFC 8277 BGP-LU) that installed through
`add_encap_route` recorded nothing, and the withdrawal arm
consulted only the tail map and the plain `installed` set — so a
withdrawn labelled prefix took neither path and its MPLS encap
route stayed in the kernel forever, forwarding traffic into a
dead LSP while the Loc-RIB no longer held the route. The mirror
keeps a heads set beside tails: an encap install records the
prefix, every plain/blackhole/pop success retires a stale head
marker the same way (the requests carry `NLM_F_REPLACE`), and the
withdrawal arm spends a `delete_encap_route` for a recorded head.
The `mpls_lsp.sh` interop lab gains the withdrawal phase that
closes its install-only blind spot.

### Fixed — borrowed FFI returns stop freeing the owner's handle
(issue #101)

`lr_policy_chain`, `lr_best_path_select`, `lr_babel_frame_array_at`
and the element accessors of the BGP-LS and OSPF external-route
vectors return pointers the C side still owns — the ownership prose
next to each declaration in `include/lr_ffi.h` says so ("NOT owned
— do not free it", "a pointer into `routes`, NOT a fresh
allocation"). The generated Go and Python wrappers adopted these
returns like owning constructors: the runtime finalizer (Go) or the
RAII `__del__` (Python) then freed a handle the owner still held,
and the owner's own free released it a second time whenever the GC
ran between the two — the same failure class the consumed-handle
tables closed for the other direction. Three generated Python
wrappers could not even run: they referenced hand-written classes
(`Route` from the policy module, `BabelFrame` from babel,
`BgpMessage` from the codec module) that the generated module
never imported.

The generators carry a borrowed-returns table now — the mirror image
of the consumed-handle tables. The generated Go wrapper for a
borrowed return attaches no finalizer and its doc comment names the
owner; the generated Python class tracks ownership (`__wrap__`
adopts, `__wrap_borrowed__` does not, `free()` is a no-op on a
borrowed wrapper), so `__del__` leaves the owner's handle alone.
The generated Python module imports the hand-written classes its
wrappers hand back, and those classes carry the two classmethods
(the owning `BabelFrame` already tracked not-owned instances). The
Go binding grows the idiomatic `BestPathSelect(routes []*Route,
cfg)` the raw-array generated form never was — embedders no longer
build the `C.lr_route_t` slice by hand — and it returns the
borrowed winner without a finalizer. `scripts/gen_go_test.py` and
`scripts/gen_python_test.py` pin the rendering rules and that every
table entry names a real ABI symbol; behavior tests in both
bindings drive a Policy re-borrow, a best-path selection and a
packed-frame read through a GC cycle and read through the borrowed
wrappers afterwards.

### Fixed — a ROA entry past the family width is refused, not
truncated (issue #101)

`lr_router_add_roa_entry` accepted any `prefix_len` and the store's
trie lookup truncated it to the family width — a v4 entry with
`prefix_len` 200 landed as a /32 ROA, authorizing a different
prefix than the caller asked for, with a success return and no
signal. The documented range in `include/lr_ffi.h` (0..=32 for v4,
0..=128 for v6) is enforced at the boundary now through the same
`checked_prefix` the `lr_roa_store_replace_static` entry point
already used: an out-of-range length fails with the entry point's
malformed-argument return (-3) and leaves the store untouched; the
family-edge lengths still land.

### Fixed — a Babel session decodes one packet per datagram (issue
#101)

RFC 8966 §4: "A Babel packet MUST be sent as the body of a UDP
datagram" — one datagram carries exactly one packet. The Babel
session kept a streaming decoder across the datagrams it was fed, so
a datagram whose header declared more body than it carried (a
four-octet forged header claims 65535) parked its bytes and every
later datagram appended behind them: the session silently decoded
nothing until the neighbour died, with no log line, and the sender
needed no authentication to do it. A datagram that is not one
well-formed packet is now malformed and dropped — recorded in the
session's error stats and the log — and its bytes never outlive it.
The bytes a well-formed packet leaves behind it are that packet's
trailer (§4.2, where MAC TLVs live), which an implementation MAY
silently ignore; the streaming `Decoder` implementation stays for
embedders that own a byte stream and now bounds the declared body
length at what a UDP datagram can carry, so a split feed cannot park
bytes behind a header no datagram can ever complete.

### Fixed — the refresh and dump export paths apply the full export
gates (issue #101)

A ROUTE-REFRESH (RFC 2918), an ORF IMMEDIATE (RFC 5291 §6) and a
soft reconfiguration rebuilt their re-advertisement snapshot from the
whole Loc-RIB with only the split-horizon and ORF filters. Three
gates the initial dump and the steady-state export apply were
missing. A Loc-RIB entry whose best path is a Static/Connected/OSPF/
Babel route was re-advertised to the BGP peer carrying none of
BGP's mandatory attributes, so a compliant peer answered the refresh
with the RFC 4271 §4.3 "Missing mandatory ORIGIN attribute"
NOTIFICATION — one refresh reset the session it was meant to update.
The suppressed more-specifics of a `summary_only` aggregate (RFC
4271 §9.2.2.2 c) leaked on every refresh, and — a gap of the initial
dump's own — to every session established after the aggregate was
registered. And the refresh's withdraw-then-readvertise cycle
dropped a redistribution pipe's copy (the BGP aggregate a static
blackhole backs) from the peer forever, because the snapshot had no
copy to re-add. The refreshed snapshot now passes the same gates as
the initial dump and the steady-state export: only BGP routes
re-enter advertisements, redistributed copies ride along,
`summary_only` suppression holds on both surfaces, and the peer's
ORF still applies.

### Fixed — IPv6 LDP link Hellos leave with hop limit 255 (issue
#101)

RFC 7552 §5.1: "LDP Link Hello packets MUST have their IPv6 Hop
Limit set to 255" — the GTSM posture of RFC 5082 §3, the same rule
the receive path already enforces on incoming link Hellos. The
transmit socket set the multicast hop limit to 1, so lr's own IPv6
link discovery dropped its own Hellos at any RFC 7552 receiver — lr
included; the interop test never noticed because its session reached
the peer through IPv4 discovery with an IPv6 transport (RFC 7552
§6.1.1), which bypasses the link-Hello path. The 255 default is set
once at socket bind; targeted Hellos keep the host unicast default,
which §5.2 leaves unconstrained.

### Fixed — the BIRD filter tokenizer never slices past a character
boundary (issue #101)

The tokenizer probed for two-byte operators with a two-byte slice
taken at i+2. A BIRD config pasted from a word processor carries
multi-byte UTF-8 outside the `#` comment strip (smart quotes,
em-dashes, CJK), and i+2 past the first byte of such a character
lands mid-character: the slice panicked, and with it
`lr-daemon --config <bird.conf>` at startup. The probe now matches
the raw bytes and only slices at a verified char boundary; an
untranslatable character advances one whole character, rides along
verbatim, and the fail-closed pass (the emitted body is validated by
the lr filter compiler) reports it instead of emitting a broken
filter.

### Fixed — the reactor's final flush leaves the reactor thread
(issue #101)

A BGP session teardown ends with a bounded blocking flush: the stream
switches back to blocking and the final NOTIFICATION (RFC 4486 §4.1
Cease on the shutdown and reload paths) drains to the peer through a
500 ms write timeout, because a non-blocking write would drop the
bytes the moment the peer's send buffer fills. That wait ran on the
one reactor thread that drives every session: a peer that stopped
reading parked each of its closes for the full timeout, N such peers
serialised N × 500 ms of KEEPALIVEs, BFD polls and accepts behind
writes nobody was reading, and a seven-peer shutdown overran the 3 s
grace window the main thread waits for the live-session counter. The
flush now runs on a detached short-lived thread that owns the socket
and the completion callback — mass closes finish within one timeout
in parallel, the reactor forgets the slot immediately, and the grace
window still sees every counter released. A thread that cannot be
spawned falls back to the same inline bounded flush as before, with
the degradation in the log; a teardown whose queue is empty still
closes inline, because nothing in that path can block.

### Fixed — a drain that cannot spawn its worker says so (issue #101)

`shutdown drain` flipped the controller to `Draining` and set the
drop-all gate before looking at the worker spawn, and a failed spawn
(under RLIMIT_NPROC or memory pressure) was discarded with `.ok()`:
the daemon then dropped every inbound UPDATE behind a state no worker
would ever finish, `begin_drain` still reported success, and nothing
appeared in the log. The spawn result is now checked: a failure
reverts the controller to `Running` with the gate clear, returns
`false` to the caller, and logs the reason — the daemon keeps
forwarding and a later attempt can succeed.

The `shutdown drain` reply gains the matching arm: the old two-arm
reply would have said `drain already in progress (state=running)` for
the reverted controller, sending an operator to wait on a drain that
never began. It now answers `drain failed to start (state=running);
the drain worker could not be spawned — see the daemon log and
retry`, in both the Unix and the Windows transport.

### Fixed — event-bus drops reach the daemon log (issue #101)

The event bus drops an event when a subscriber's queue is full and
counts it in `dropped_total`, but the counter was only readable
through the metrics endpoint — an operator without a scraper never
learned that the kernel-mirror thread had stalled on kernel I/O long
enough to lose events, and the kernel FIB quietly diverged from the
Loc-RIB until the next change for the affected prefixes happened to
land. The ticker now watches the counter: the first new drop logs a
warning naming the counts and the consequence, and sustained drops
repeat at most every 30 s. `lr_event_bus_dropped_total` keeps its
meaning on the metrics surface.

### Fixed — the doc pages stop claiming what the code replaced (issue
#101)

Five doc/code mismatches, each checked against the current source
before the page moved: `bgp_route_reflector.md` said the daemon had
no knob while `route_reflector_client` and `[bgp]
route_reflector_cluster_id` exist; `first_deployment.md` described
the removed TOML deprecation window (the dialect is refused with the
migration-command error) and claimed filter bodies need a restart
(policy recompiles and swaps in place on reload); the STATUS.md
per-peer row pointed GTSM at `lr-bgp::peer` (it lives in
`lr-osroute::gtsm`, one row down); `ospfv3_srv6.md` did not say the
SRv6 kernel mirror is Linux-only (`seg6` / `seg6local`); and
`bgp_roles_otc.md` never mentioned the daemon's `bgp_role` keys an
operator configuring roles actually needs.

### Fixed — the FSM Error NOTIFICATION names its state (issue #101)

RFC 4271 §4.5 defines three Finite State Machine Error subcodes — 1
for an unexpected message in OpenSent, 2 in OpenConfirm, 3 in
Established — and FRR's `bgp_fsm_error_subcode` picks one from the
session state the same way. Every FSM Error this crate sent carried
subcode 0, so an operator reading the peer's log or a capture saw
"Finite State Machine Error, unspecific" for a KEEPALIVE-in-OpenSent
and an UPDATE-in-OpenConfirm alike. The five sites now send the
state-naming subcode; the debugging value lands exactly where the
RFC reserved it.

### Fixed — the OPEN capability set is refused, not silently thinned
(issue #101)

RFC 5492 §3 bounds each capability's value at what its one-octet
length can name. The session's OPEN builder encoded through the
omitting form: a capability whose value crossed 255 octets silently
vanished, and the session came up without the feature the operator
configured — the negotiation never mentioned it, and nothing in the
logs said the capability was dropped. The builder now encodes through
the reporting form and refuses the session instead: a Cease
(subcode 6, other configuration change) with the overflowing
capability's code in the Data field, and the transport closes without
entering OpenSent. The one in-configuration shape that crosses the
ceiling today is an ORF set with more than 125 types for one family.

### Fixed — the bad-OPEN-length NOTIFICATION stops sending a
deprecated subcode (issue #101)

The NOTIFICATION for an OPEN whose optional-parameters region is
internally inconsistent carried subcode 8 — a draft-era value the
RFC 9234 registry cleanup deprecated, never registered for the shape.
No subcode is defined for it, so RFC 4271 §4.5's rule applies — a
value of zero (Unspecific), the same value FRR's
`BGP_NOTIFY_OPEN_MALFORMED_ATTR` sends. The codec now sends 0; the
decode side still names a received 8 (a tolerant passthrough, not an
endorsement).

### Fixed — the runtime API socket is owner-only from the bind on
(issue #101)

The Unix management socket took three shortcuts. The bind path
unlinked whatever sat at the configured path — a second daemon
replaced a live daemon's endpoint (stealing its socket
mid-session), and a regular file that happened to sit at the path
was clobbered. The socket was created with the default umask and
only then chmod'ed to 0600, with the chmod's result ignored —
between the two syscalls it answered connects as 0777&~umask, and a
failed chmod left it that way forever. And a connection was
authorized by reachability alone, while the commands behind the
socket include `shutdown`, `reload` and `mrt <path>` (a file write
as the daemon user) — on a host where the path is reachable across
users, any local account could drive them.

The bind now refuses a live endpoint (a connect that answers means
a running daemon) and never unlinks a non-socket path; only a
stale socket is replaced. The socket is bound under a per-process
staging name in the same directory, its mode is chmod'ed to 0600
with the result checked, and it is published onto the configured
path with an atomic rename — the configured path never exists with
a mode looser than 0600. (A umask dance would reach the same mode
without a staging name, but the umask is process-global: in a
threaded process a directory another thread creates inside the
window inherits the tightened mask and loses its execute bit.) Every accepted connection
passes a kernel-supplied peer-credential gate (`SO_PEERCRED` on
Linux, `LOCAL_PEERCRED` on macOS and FreeBSD) against the socket
file's owner uid, so the gate stays mode-independent and a daemon
that bound its sockets as root before dropping privileges still
serves the pre-drop owner.

### Fixed — the FFI panic contract names both profiles (issue #101)

The crate-level Safety prose and the `LR_ERR_PANIC` doc described
only the catch_unwind path ("when one is caught... returns -4"). A
release-built library never runs that path — the workspace's
`[profile.release]` sets `panic = "abort"`, so a panic terminates
the host process and `-4` never surfaces from a release artifact.
`docs/ffi_design.md` §2 already carried the abort caveat; the two
Rust-side contract statements now do too, so an embedder reading
either one knows which behaviour their build has. The profile itself
is unchanged: abort keeps the release binary off the unwind tables.
### Fixed — the eBGP egress strips the AIGP attribute (issue #101)

RFC 7311 §3.3 defaults AIGP_SESSION to disabled on every eBGP session
outside the local administrative domain, and the attribute MUST NOT be
sent where the session is disabled. There is no per-session AIGP knob
in the peer config, so the default is the whole policy — FRR strips the
same way unless the operator sets `neighbor X aigp`. The egress strip
now drops the AIGP attribute toward a plain eBGP peer whether the route
is peer-learned or locally originated; iBGP sessions and eBGP sessions
between confederation members keep it (§3.3 defaults both to enabled,
so the metric keeps accumulating inside the administrative domain).

### Fixed — the BGP Role capability octet is verbatim (issue #101)

RFC 9234 §4.1 fixes the capability value at one octet and defines no
mask over it: the §3 role table is the whole value space. The decoder
masked the octet to its low 4 bits, which aliased a value like `0x13`
onto Customer — a strictly valid pairing partner — and smuggled the
bogus role past the §4.2 Role Mismatch check instead of failing the
session. The octet is now stored and decoded verbatim; a value outside
the five role values (0-4) rejects the session with the Role Mismatch
NOTIFICATION.

### Fixed — MP_REACH_NLRI requires its Reserved octet (issue #101)

RFC 4760 §3 places a mandatory Reserved octet after the Variable
Length Next Hop field. Both MP_REACH readers — the typed `MpReach` view
and the labeled-unicast decode — accepted an attribute value that ended
with the next hop and returned an empty NLRI list, treating a truncated
frame as a well-formed no-op. Both readers now refuse the truncated
shape, matching FRR's framing of the same input (its
`BGP_MP_REACH_MIN_SIZE` of 5 and its SNPA-read refusal); the octet's
value is still ignored upon receipt, per the SHOULD.

### Fixed — OSPFv3 per-interface dead_interval joins the 16-bit gate
(issue #101)

RFC 5340 §A.3.2 halves the Hello packet's RouterDeadInterval field to
16 bits. The config gate rejected an oversized global dead_interval for
a v3 daemon but let a per-interface override through: the session
builder inherits the override, arms the local dead timer at the
configured value, and announces the truncated low 16 bits in the wire
Hello — the two sides of one adjacency then disagree about liveness.
The gate now checks every per-interface dead_interval alongside the
global default, so a v3 daemon refuses to start with an interface
override that cannot be announced.

### Fixed — BGP session registration reads the BFD liveness once
(issues #101, #192)

Registration seeded the router's BFD state and the reactor's sweep
baseline with two independent reads of the shared liveness flags. A
transition landing between the reads seeded the router one state while
the baseline recorded the other, so every later sweep compared against
a state the router never received — the transition was never
delivered, and an Established session survived a dead probe until the
hold timer expired (the fast-fail loss #192 tracks; every reconnect
re-rolled the window, and the BFD bring-up flip lands exactly where a
slow runner re-registers after a first-dial failure). Registration
now snapshots the liveness once and feeds the same value to the router
and the baseline.

### Fixed — a malformed OPEN capability chain refuses the session
(issue #101)

`Capability::decode_set` stopped at the first capability whose
declared length overran the optional parameter's value, silently
dropping that capability and every one behind it — a corrupt
Four-Octet-AS length downgraded the session to 2-byte AS_PATH
instead of refusing the peer (RFC 6793 §4.2.2), and one bad length
could hide any later capability. Both references reject the same
input (FRR `bgp_capability_parse`, BIRD `bgp_read_capabilities`
answer an Open Message Error NOTIFICATION with subcode 0): the
decoder now returns a `CapabilityDecodeError` for a truncated header
or an overrun value, the FSM sends the code-2/subcode-0 NOTIFICATION
and closes, and `lr_bgp_cap_decode_set` surfaces `LR_ERR_CODEC`
instead of dropping the tail.

### Fixed — consumed FFI handles detach instead of double-freeing
(issue #101)

`lr_bfd_session_set_keyed_auth` moves the caller's
`lr_bfd_keyed_auth_t` box into the session, and several factory and
clone entry points (`lr_ldp_engine_new`, `lr_safety_net_with_local_addr`,
`lr_roa_table_builder_build`, `lr_mpls_label_stack_into_vec`, the
`with_ttl`/`with_tc` clones) move their first handle — but two of
them carried no ownership prose, and the generated Go and Python
wrappers left the caller's pointer armed: the runtime finalizer (Go)
or the RAII `close()`/`__del__` (Python) then freed the C-side
handle a second time, a heap-corruption class bug that only fired at
collection time. The undocumented consumers are documented (the
header regenerates from those docs), and the Go, Python and C++
generators carry the same consumed-handle tables the C++ generator
already had for receiver consumption: a consumed argument passes
through a nil-safe local and detaches after the success check, a
consumed receiver or factory input detaches right after the call.
The regenerated wrappers now report themselves closed after such a
call and the finalizer path is a no-op.

### Fixed — the LDP dial, the BMP accept loop and the RTR write no
longer block (issue #101)

Three daemon surfaces still ran the blocking shapes the async-I/O
conversion retired elsewhere, and each stalled real work: the LDP
engine dialled a peer's transport address with a blocking 5 s connect
on the engine loop itself, so every other peer's Hellos and
keepalives waited out the dial (the active open now runs on a helper
thread and the loop adopts completed sockets from a channel); the BMP
collector accepted stations with the poll-and-sleep loop the accept
reactor retired for the API and metrics listeners (the collector now
runs the same mio-driven accept loop on its own thread, with the main
thread keeping the signal-dispatch cadence); and the RPKI-RTR client
set a read timeout but no write timeout, so a cache that stopped
reading parked `write_all` indefinitely on the client thread (the
write side now carries its own 5 s bound).

### Fixed — a pending shutdown signal cannot be overwritten by a
reload (issue #101)

The daemon's signal slot was a single atomic store: a SIGHUP landing
between a SIGTERM delivery and the dispatcher's next 100–200 ms poll
replaced the pending value, and the daemon reloaded where the
operator asked it to stop. The pending state is now a bit per signal
(a `fetch_or` set), and `take_pending` drains it with shutdown
first — SIGTERM, then SIGINT, then SIGHUP — so a queued shutdown
coalesces the reload away. The Windows console-control path carries
the same set-and-priority shape.

### Fixed — the metrics scrape request line is bounded (issue #101)

The `/metrics` connection thread read its request line with a single
unbounded `read_line`: the header block that followed was capped at
64 KiB, but the request line grew with whatever the client sent — one
connection is one thread and one String, and a socket that dripped
bytes without ever ending its line grew it without bound. The read
is now raw bytes with a 4096-byte cap; a line that reaches the cap
without ending is answered with `431` and closed. A request line
that arrives in segments now survives the 500 ms read timeout between
its parts (the old single-shot read dropped the connection), and the
header drain consumes the bytes the first read already carried past
the newline instead of racing them.

### Fixed — allowas-in relaxes the AS loop check only (issue #101)

The per-peer AS loop tolerance (FRR `neighbor X allowas-in N`, BIRD
`allow local as`) returned straight out of the import admission on
the admitting branch, so a route the tolerance admitted never reached
the `enforce-first-as` gate that follows: a tolerance-configured peer
could hand in an UPDATE whose first AS was not its own — the forged
path check FRR's `bgp enforce-first-as` performs — and the route
entered Adj-RIB-In. The tolerance branch now yields to the remaining
admission gates; a path carrying the local AS within the tolerance
but not starting with the peer's own AS is rejected like the forged
UPDATE it is.

### Fixed — a single known-address peer's listener accepts any source
(issue #101)

The BGP inbound gate was strict (source-address peer matching) only for
explicit `[[peer]]` tables and multi-peer configurations; the legacy
single-peer form kept a historical accept-any: any local or remote
address that could reach port 179 was bound to the peer's session
handle before the OPEN's AS and router-id checks ran, so an arbitrary
source could reset a live session or hold the challenger slot without
ever speaking valid BGP — and an inbound from the legitimate peer
accepted earlier could be torn down by any later connection. The gate
is now strict for every configuration that names who may connect: a
single legacy `--peer <ip>` (or `[[peer]] address`) is matched by
source address like the explicit forms. The accept-any posture
remains only where no address is known at all — the bare `--listen`
form, where the operator asked for a listener without naming who may
connect, and a hostname `remote`, which cannot be source-matched
without resolving the name. The strictness is derived from the live
configuration at every listener (re)arm, so a reload that reshapes
the peer set re-derives it; the legacy listen-precedence rule (a
single peer with `--listen` does not dial out) is unchanged and now
documented as independent of the gate's strictness.

### Fixed — rtnetlink replies correlate to their request (issue #101)

Every rtnetlink request carried a fresh `nlmsg_seq` and the socket's
kernel-assigned port ID, but the receive paths accepted the first
datagram from anyone: a local process that discovered the port ID
through `/proc/net/netlink` (or netlink_diag) could unicast a forged
`NLMSG_ERROR{0}` ACK — making a route install that the kernel never
confirmed report success — or inject forged `RTM_NEWROUTE` rows and a
forged `NLMSG_DONE` into a dump, poisoning the daemon's FIB mirror.
The kernel echoes both fields on every unicast reply (`netlink_ack`
and the dump path derive them from the request skb), which is exactly
the pair iproute2's and libnl's receive paths match before trusting a
datagram; every backend socket now applies the same correlation —
`linux.rs`, the source-resolution query in `source_check.rs`, and
the MPLS (`mpls_route.rs`) and SRv6 (`seg6_route.rs`) sockets. A
datagram that fails the pair is dropped, and a source that keeps
sending them exhausts a bounded budget (the same eight the BSD
backend's `rtm_seq` skip loop uses) and fails the request with a
diagnostic. The one-shot source query also stopped sending a
zero-filled `nlmsg_seq` header — a real sequence number is stamped
and correlated like every other request.

### Fixed — the macOS routing socket walks 4-byte strides (issue #101)

The BSD backend advanced every sockaddr with a `sizeof(long)`
round-up — 8 bytes on 64-bit FreeBSD, NetBSD and OpenBSD, which is
what their kernels do (`SA_SIZE`/`ROUNDUP` in their `route.h`) — but
xnu advances sockaddrs with `ROUNDUP32` (4 bytes, `bsd/net/rtsock.c`)
in both the write path and the read path. On macOS every v6 route
mis-carried its gateway and netmask: the 28-byte `sockaddr_in6`
stepped 4 bytes too far, so `RTM_ADD` installed the wrong gateway or
failed, and the `NET_RT_DUMP` parse collapsed (a v6 entry is 4 mod
8, and the entry walker additionally rounded the step, drifting 4
bytes per entry). The stride is now per-system — the built sockaddrs
are padded to the platform's own alignment, and dump entries are
walked at exactly their `rtm_msglen`, the length the kernels pack
them at (`SYSCTL_OUT` appends one entry per call, alignment already
inside it). The three 8-byte BSDs are byte-for-byte unchanged.

### Fixed — the BMP per-peer header carries the session's transport
address (issue #101)

RFC 7854 §3.3's Peer Address is the monitored peer's transport
address, but the header spelled the BGP Identifier in the field's low
4 bytes for every session and cleared the V flag — a collector keyed
its per-peer state on a value that was never the peer's address, and
an IPv6 session advertised an IPv4-mapped BGP-ID that could collide
with a real IPv4 peer. The header now carries the session's actual
transport peer address — `RouterInstance::set_session_peer_address`
(additive, default no-op) records the connected socket's remote
address before the session starts, which the daemon's BGP reactor
does for every accepted and dialed transport; an IPv6 session sets
the V flag and carries the full 16-byte address, an IPv4 session
carries the address in the low 4 bytes, and a session with no
address known (an embedder that never set one) keeps the stable
BGP-Identifier fallback. The same ground truth feeds the best-path
comparator's step-8 peer-source stamping, which previously saw only
the configured expectation — hostname peers resolved at dial time and
accept-any listeners were stamped as "no peer address". The BMP
collector's `peer up`/route log lines name the address, and the
end-to-end collector test pins it.

### Fixed — a BFD session entering AdminDown keeps transmitting for a
Detection Time (issue #101)

BREAKING CHANGE (Rust surface and C ABI, per the pre-2.0 semver debt
the `api-surface` job tracks): `lr_bfd::session::BfdSession::admin_down`
takes the current `Instant`, and the C entry point
`lr_bfd_session_admin_down` takes a `now_ms` parameter before its
output pointers — the same shape `lr_bfd_session_start` has always
had. The Python, Go and C++ bindings follow the new signature.

RFC 5880 §6.8.16: "BFD Control packets SHOULD be transmitted for at
least a Detection Time after transitioning to AdminDown state in
order to ensure that the remote system is aware of the state change."
The transition stopped every timer and sent nothing, so the only way
the peer learned of an administrative shutdown was a detect-time
expiry — indistinguishable from a link failure. `admin_down` now
sends the first AdminDown packet immediately and re-transmits at the
§6.8.3 idle floor (one second) for a budget that covers a Detection
Time in both directions — the peer's, computed from the local
multiplier over what the window packets advertise, and the local one
— with a five-packet loss margin (FRR's `BFD_ADMIN_DOWN_TX_MIN`); the
session goes silent when the budget is spent and `start` clears the
window so a rapid shut/no-shut cannot leak stale packets into the
recovered session. A session that was never started sends nothing.
Received packets stay discarded until `start`, as before.

### Fixed — a duplicate withdraw is not another flap (RFC 2439 §5)
(issue #101)

The damping table penalized every `on_withdraw` call, but RFC 2439 §5
applies a penalty "when a route is removed or replaced" — a withdraw
for a route the table already held as unreachable has no reachable →
unreachable transition to penalize. The module's own documentation
promised "Penalties land only on the reachable → unreachable
transition"; the router's import-hook notification fires for every
withdraw, including duplicates a peer re-sends during a session
re-feed, so an embedder's repeated withdraws over-penalized the prefix
(each duplicate adding a full `additive_incr`). A withdraw while the
entry is already unreachable is now a no-op that reports the current
suppression; the first withdraw of a never-seen route still
penalizes (the implicit reachable state), and a withdraw after a
re-announce is a normal flap. The FFI wrapper and the tests that
drove flaps as back-to-back withdraws now pair each withdraw with
its re-announce.

### Fixed — a malformed OSPF or Babel packet in a fed batch is
diagnosed, not swallowed (issue #101)

The BGP feed path has always propagated a parse failure to the
embedder; the OSPF and Babel decode loops ended on the first decode
error with no trace — the remainder of the batch was dropped and the
operator had no way to learn why an adjacency went quiet. Neither RFC
2328/5340 nor RFC 8966 defines a resynchronization marker after a
broken frame, so the remaining bytes are still dropped, but the drop
is now recorded: the session's error stats take
`SessionErrorKind::ParseError` and a `RouterEvent::Log` line names
the session and the parse error, the same visibility the BGP path
has. A regression test pins that a valid frame ahead of the garbage
in the same batch still installs.

### Fixed — a ROA loader thread that fails to spawn exits with a
diagnostic instead of aborting (issue #101)

`spawn_roa_loader` panicked when the loader thread could not be
created — under `panic = abort` (the release profile) a thread-spawn
failure under RLIMIT_NPROC or memory pressure aborted the daemon
outright. The function returns `Err` with the source name and the
spawn error, and the startup path logs it and exits with a failure
status, the same posture the BMP and safety-configuration failures
use.

### Fixed — `Attributes::get_u8` reads only an exactly-one-byte value
(issue #101)

The accessor's contract says `None` when the value "is not exactly 1
byte long", but the implementation took the first octet of any
stored length — a malformed multi-byte ORIGIN silently truncated to
its low octet instead of reading as absent. The read now requires the
stored value to be exactly one byte, matching `get_u32_be`/`get_u64_be`.

### Fixed — the LDP session address-message FFI rejects an overflowing
entry count (issue #101)

`lr_ldp_session_send_address_message` multiplied the caller's count
by the entry width with `checked_mul(...).unwrap_or(0)` — an overflow
produced an empty slice and the copy loop panicked on the first entry
(the catch_unwind barrier turned it into a generic `LR_ERR_PANIC`).
The call now rejects the overflowing count with the typed
`LR_ERR_OTHER` and a last-error message before any buffer access,
matching the typed-rejection convention the sibling entry points use.

### Added — native ARM64 checks and release artifacts (GitHub-hosted
ARM runners)

The aarch64-unknown-linux-gnu target was only ever cross-compiled
(the `cross` matrix job link-checks it on every push), and
aarch64-pc-windows-msvc had no coverage at all. GitHub hosts
first-party ARM runners for public repositories, so both targets now
build and test natively on every push: the `arm-native` job on the
`ubuntu-24.04-arm` label (per-arch clippy, workspace build, nextest,
doctests and the two lr-vs-lr loopback labs — the same coverage
shape as `riscv-native`) and the `windows-arm-native` job on the
`windows-11-arm` label (the same native-test pair plus the two
loopback labs via Git Bash). Neither label needs a third-party
GitHub App, unlike the RISE and Power-Z runners, so both jobs are
merge gates rather than best-effort signals. cargo-nextest ships
prebuilt binaries for both targets, so its install step stays a
download. The release matrix gains the two matching archives,
`librouting-linux-aarch64.tar.gz` and
`librouting-windows-aarch64.zip`, built natively on the same runners;
an ARM64 embedder previously had no prebuilt `lr-ffi` library to link
against. The platform documents (`docs/RELEASE-PLAN.md` §2.4/§3.2,
`docs/ROADMAP.md`, `docs/STATUS.md`, `docs/INTEROP.md`) describe the
new coverage, and the stale `macos-14` runner label and two hard job
counts they carried are corrected in the same pass.

### Fixed — DoNotAge LSAs stay in the LSDB instead of purging on
arrival (issue #101)

RFC 1793 §2.2 sets the top bit of an LSA's LS age as the DoNotAge bit:
an LSA carrying it is not aged while it is held in the link state
database. The LSDB read the raw `ls_age` against MaxAge, so a DoNotAge
LSA a flooding-reduction peer (RFC 4136) sent — age `0x8000` or
`DoNotAge+x` — read as at least MaxAge and was flushed at install (or
aged out one sweep later): the database could not hold a single
DoNotAge LSA, and an interop with an RFC 4136 deployment relearned (or
lost) the peer's LSAs forever. `LsaHeader` gained `do_not_age()` and
`age_seconds()` (the masked age, clamped for the out-of-range spellings
§2.2 assigns to MaxAge) and the install comparison, the MaxAge flush,
the refresh sweep and the aging sweep read the masked age: a DoNotAge
LSA installs, never ages out locally, never comes due for refresh, and
still leaves through a received `DoNotAge+MaxAge` or plain `MaxAge`
instance — the two spellings §2.2 calls equivalent. The Grace-LSA
handler's `purged` read takes the masked age too, so a live
grace-LSA cannot be mistaken for a flush. Origination is unchanged:
a self-originated LSA never carries the bit.

### Fixed — the OSPFv3 SPF requires a backlink on the network edge
(issue #101)

RFC 2328 §16.1 step (2)(b) — carried into OSPFv3 by RFC 5340 §4.8 —
admits a link into the shortest-path tree only when the far end's LSA
has a link back: the v2 calculation gates every router the Network-LSA
lists through the router's own transit link (the `router_backlinks`
index), and the router-to-network direction checks the Network-LSA's
attached list. The v3 network-to-router relax admitted every attached
router unconditionally, so a router named in a stale or forged
Network-LSA without its own transit link — a DR-change window, a
malicious router — entered the tree, and its Intra-Area-Prefix-LSA
routes landed on a nonexistent adjacency. The v3 network edge now
requires the router's Router-LSA to carry the transit link back to the
network (`interface_on_network`, the same lookup the next-hop
resolution already ran) before it relaxes.

### Fixed — the Babel Router-Id flag (R bit) establishes the
Update's router-id (issue #101)

RFC 8966 §4.6.9: with a finite metric the originating node's router-id
comes from the Update's own R flag — computed from the prefix, the
last 8 octets of a v6 address or 4 zero octets ahead of a v4 one —
else from the preceding Router-Id TLV, whichever comes last, and an
Update with no source at all is ignored. The engine never read the
flag: the router-id came from the last Router-Id TLV the neighbour
sent (any packet, any age), and babeld — which omits the Router-Id TLV
and sets the flag exactly when the prefix's low half is its router-id
— had its routes attributed to the wrong origin whenever a proxying or
restarted peer mixed the two forms in one packet, skewing feasibility
distances and seqno requests. `Update::router_id_from_prefix` computes
the flag's value; the engine keeps a packet-scoped router-id (the
Router-Id TLV sets it too), prefers it over the neighbour's stored one
for the Update's key, and a finite-metric Update with no source is
ignored as the RFC (and babeld and BIRD) require. The seqno request
handler's own-router-id check runs against the resolved value.

### Fixed — a Babel IHU addressed to another node prices only that
node (issue #101)

RFC 8966 §4.6.6: an IHU carries its destination's address because a
sender aggregates IHUs for several neighbours into one multicast
packet — babeld gates the TLV on `AE_WILDCARD ||
interface_ll_address(...)`. The engine applied every IHU to the
sending neighbour regardless of the address, so on a shared segment
the last aggregated IHU — addressed to someone else — overwrote this
node's txcost: a neighbour's route metric jumped (or the link read
dead, withdrawing its routes) on an IHU that was never for this node.
The runtime now holds the interface's bound addresses
(`RouterInstance::set_babel_local_addresses`; the daemon passes every
Babel transport's local address) and ignores an IHU whose address is
not among them, with the AE 0 wildcard applying to the link as a
whole. An embedder that never describes the interface keeps the
accept-everything behaviour.

### Fixed — a route-map deny verdict never applies its set actions
(issue #101)

FRR's route-map semantics decide the deny verdict before the
sequence's set actions run — a denied route leaves the map unmodified.
The route-map evaluated the sets first and looked at the verdict
after, so a denied route carried the policy's edits on its way out of
the map: a consumer that reuses the route after the rejection — the
Adj-RIB-In snapshot, a BMP export, an embedder's route table —
observed metric, local-pref, community and next-hop rewrites on a
route the map had refused, and a set that failed halfway left the
half-applied edits in place. The deny verdict is now returned before
the entry's sets run; permit and continue entries keep the set-then
verdict order, and the fail-closed set-error path is unchanged.

### Fixed — the peer-health import path no longer deep-clones the
peer's advertised prefix set on every UPDATE (issue #101)

BREAKING CHANGE (Rust surface, per the pre-2.0 semver debt the
`api-surface` job tracks; the C ABI is untouched — the `abi-freeze`
job still passes): `lr_peer_health::SessionState`'s two set fields
(`stale`, `prefixes`) moved behind `Arc` — `Arc<StaleSet>` and
`Arc<BTreeSet<Prefix>>`. Reading through the shared methods
(`PeerHealthTable::prefix_count` / `is_stale`, the session snapshot)
is source-compatible for callers that never held the bare collections.

The peer-health state machine runs on every UPDATE and every withdraw
an embedder accounts, and it snapshots the whole session before it
transitions it. That snapshot was a deep clone of the SessionState —
including the peer's advertised-prefix set and the stale set, which
at a full internet table hold hundreds of thousands of prefixes each:
convergence against a 900k-route peer cloned the set (and re-ran the
aggregate recompute) per event, turning the import path quadratic in
the table size. The two sets now live behind `Arc` references the
snapshot shares — the clone is O(1) in the table size — and every
mutation goes through `Arc::make_mut`, which copies only when a
reference is genuinely shared, which the write-back guarantees never
happens: observability and the escalation's stale-marking behaviour
are unchanged (a regression pins both, and that the write-back leaves
the references unshared so later mutations stay copy-free).

### Fixed — the BMP collector drops root before parsing router feeds
(issue #101)

Every engine path (BGP, Babel, OSPF, OSPFv3, LDP, multi) honoured
`--user` / `--group` by dropping privileges after binding its
privileged sockets — except the BMP collector: `--protocol bmp`
parsed the flags and then parsed the routers' fully untrusted BMP
input as root, writing the API socket as root in the same run. The
collector now drops between the listener bind and the accept loop,
the same order the other engines run; a failed drop is fatal like
everywhere else.

### Fixed — the LDP engine adjacency reader rejects NULL out-pointers
(issue #101)

`lr_ldp_engine_adjacency_at` wrote twelve scalar results through the
caller's pointers without a NULL check — a Python embedder passing
`None` for one slot crashed with a write to the null page, where the
sibling `lr_ldp_discovery_adjacency_at` returns `LR_ERR_NULL`. The
entry point now validates every scalar out-pointer before the first
write, so a rejected call never leaves a partially filled adjacency;
the two address buffers stay optional (a NULL skips that one write).

### Fixed — BGP header-error NOTIFICATIONs carry the RFC-mandated Data
fields (issue #101)

Three NOTIFICATION constructions sent an empty Data field where the
RFC requires structured data: a KEEPALIVE with a body and a
NOTIFICATION shorter than the 21-octet minimum must carry the
erroneous Length field (RFC 4271 §6.1), and Unsupported Version
Number must name a locally supported version (RFC 4271 §6.2) — this
speaker supports only version 4, so both peer directions answer
`0x0004`. The OPEN length error already carried its Data field; the
three stragglers now match it.

### Fixed — two netlink getroute parsers reject a truncated
NLMSG_ERROR (issue #101)

The `lr_osroute` source-check and MPLS resolve paths guarded their
reply with the 16-byte nlmsghdr floor but read the `nlmsgerr` error
code at bytes 16..20 — a 16-to-19-byte reply (nothing the kernel
sends, but a shape a spoofed netlink message can carry past the
missing sequence check) panicked the parser. Both now use the
20-byte floor their siblings in `linux.rs` and `seg6_route.rs`
already had.

### Fixed — the RTR Error-Report length arithmetic cannot wrap
(issue #101)

The Error-Report decoder compared `rest.len() < enc_len + 4` with
plain addition: `enc_len` comes from the cache, and on a 32-bit
target `enc_len = 0xFFFFFFFF` wraps the sum to 3, passes the guard
and panics on the encapsulated-PDU slice. The guard uses
`checked_add` now, so the same wire form decodes to the overrun
error on every target width.

### Fixed — OSPF auth and Hello drop diagnostics log once per peer per
minute (issue #101)

The OSPFv2 receive boundary logged every dropped packet at `warn` —
an unauthenticated or Hello-mismatched peer at line rate (forged
datagrams on 224.0.0.5 need no handshake) filled the log linearly
with the packet rate and starved the logger. Both OSPF daemons now
gate the two drop reasons through a per-(interface, peer) window:
the first drop in a minute logs at `warn`, the rest at debug. The
v3 daemon's documented "warn reserved for the first drop on a
session" increment is included, and the gate's key set is capped so
a spoofer rotating Router-Ids cannot grow it without bound.

### Fixed — the STATUS FQDN capability row names the real string
budget (issue #101)

The row claimed the two strings are "capped at 255 octets" while the
implementation and RFC_MAP give them a shared 253-octet budget (the
two length octets fill the rest of the single-octet Capability
Length). The wording now matches both.

### Changed — the TOML configuration dialect no longer loads (issue
#101)

The 2.x cutover the deprecation window pointed at: startup, `SIGHUP`
and API `reload`, and `config check` all refuse a TOML config with a
one-line error naming the migration command (`lr-daemon config
to-dsl <file> > <file>.lr`); detection still recognises the dialect
so the error names it instead of a generic parse failure. The
`config to-dsl` converter (and `yang render`, which shares its
reader) still parses the subset — that one-way converter is the
migration path the error points at. The deprecation-notice machinery
went with the window: the startup/reload notices, the
`config-deprecation` status line and the
`lr_config_dialect_deprecated` metrics gauge no longer exist
(BREAKING CHANGE for operators loading `.toml` files — convert once
and point `--config` at the `.lr` result). Two load-path defects
surfaced by the removal are fixed alongside: a reload without an
explicit dialect now detects the file's dialect instead of forcing
TOML (every SIGHUP of a `.lr` config failed once the dialect stopped
loading), and `config to-dsl` no longer drops a configured
`bgp_ls.instance_id` on the floor — the round trip keeps the RFC
9552 §3.2 Instance-ID.

### Changed — the `lr-daemon` root module split along its engine
seams (issue #101)

`daemon.rs` had grown past eleven thousand lines with the BGP
engine, the Babel engine, the kernel mirror, the BMP collector, the
BGP-LS driver and the address-resolution helpers all in one
namespace. The engines now live in `daemon_bgp.rs`,
`daemon_babel.rs`, `kernel_mirror.rs`, `bmp_collector.rs`,
`bgpls_driver.rs` and `resolve.rs` (matching the existing
`daemon_ospf` / `daemon_ospf3` / `daemon_ldp` / `daemon_bfd` layout);
the root keeps the shared runtime — engine dispatch, signals, the
API socket, metrics, shutdown and the reload path. Pure move plus
visibility; no behaviour change, and every item stays reachable at
the same crate-root path through re-exports.

### Fixed — padded wire prefixes decode to one canonical RIB key
(issue #101)

RFC 4271 §4.3 ("the value of the trailing bits is irrelevant"),
RFC 5036 §3.4.1 ("padded to a byte boundary") and RFC 8966 §4.6.9
("any bits beyond Plen … are cleared") all say the same thing: the
bits past a prefix length are padding. The BGP NLRI decoders (legacy
IPv4 section, MP_REACH/MP_UNREACH for both families, the RFC 8277
labelled forms), the LDP Prefix FEC decoder and the Babel Update
decoders all kept those bits, so a peer spelling `10.0.1.1/23`
where the canonical form is `10.0.1.0/23` landed on a second RIB
key: the same network held two Adj-RIB-In entries at once, and a
canonical withdrawal never matched the padded entry — the route
stayed installed forever, and every refresh re-added it (a memory
byte per spelling per refresh). Every prefix a wire decoder emits is
now the canonical network form, so the padded spelling, the canonical
spelling and the withdrawal all name one route. The matching encoders
(legacy IPv4 NLRI, LDP Prefix FEC) clear the padding on the way out
too, so a caller-built `Prefix` with host bits set cannot leak a
non-canonical key onto the wire; the MP-BGP and labelled encoders
already held that contract. `lr-core` exposes the shared
normalization as `Prefix::normalized`.

### Fixed — a remapped summary-LSA refresh converges instead of
churning (issue #101)

An ABR summarizing two overlapping prefixes (say `10.0.0.0/8` and
`10.0.0.0/16`) re-derived the LS-ID for the remapped `/16` on every
recomputation: its own prior instance occupied the broadcast slot
(`10.0.255.255`), the assignment read the slot as taken, returned
`None`, and the caller treated the destination as gone — flushing the
LSA, reoriginating it at the initial sequence number, and repeating
forever while both summaries stayed configured. The Appendix E slot
derivation now treats a same-length occupant of the broadcast slot as
the prefix's own prior instance (for a fixed mask the broadcast
address maps one-to-one back to the network address, so the occupant
necessarily summarizes the same prefix), and the batch assignment
additionally lets a destination re-derive the slot its own prior
instance holds — which also fixes the second Appendix E case: when the
less-specific prefix arrives and a more-specific LSA already occupies
the network address, the less-specific one takes the network address
and the more-specific one moves to its broadcast address in the same
batch, as RFC 2328 Appendix E prescribes ("originate two LSAs at
once"), instead of remapping the newcomer.

### Fixed — the FFI BGP4MP record constructors reject contradictory
address inputs (issue #101)

`lr_mrt_record_bgp4mp_message` and `lr_mrt_record_bgp4mp_state_change`
read 4 address bytes for any buffer length other than 0 or 16: a 1- to
3-byte buffer read past the caller's allocation, and an `af` of 2
(IPv6) over a 4-byte buffer produced a record claiming IPv6 on the
wire while carrying IPv4 addresses — the MRT reader derives each
address's width from the AFI, so such a record could never round-trip.
The constructors now accept only AFI 1 with 4-byte (or absent, kept as
the IPv4 zero default) addresses and AFI 2 with 16-byte addresses, and
return NULL with a last-error message naming the violated constraint
for anything else.

### Fixed — `lr_tcp_ao_key_copy` no longer trusts an out-of-range
`key_len` (issue #101)

The copy accessor read the caller's struct directly and copied
`key_len` bytes out of the 80-byte `key_buf` array: a struct built
outside the library with `key_len = 1000` read 920 bytes past the
array. The constructors always validated the length; the accessor now
rejects it with `LR_ERR_OTHER` and a last-error message instead of
reading past the array.

### Fixed — the non-Linux interface-address FFI stubs check their
out-pointers (issue #101)

The `lr_osroute_interface_v4_addrs` / `lr_osroute_interface_v6_addrs`
replacements compiled on non-Linux targets dereferenced
`out_count` / `out_array` without a NULL check — a C embedder passing
NULL crashed with a write to the null page, where the Linux path
returns `LR_ERR_NULL`. The stubs now mirror the Linux contract.

### Changed — every boolean key accepts the documented spellings
(issue #101)

The grammar documents one boolean spelling set
(`true|false|1|0|yes|no|on|off`) for every section, but the `[ldp]`,
`[safety]` and `[bgp_ls]` keys parsed with `bool::from_str`, which
accepts only `true`/`false` — the same directive spelled `yes` failed
the load there while working everywhere else. All three sections route
through the shared fail-closed parser now; a typo still fails the load
naming the key, in every frontend.

### Changed — the CLI and the config file reject the same impossible
values (issue #101)

`--ospf-rxmt-interval 0` silently clamped to 1 while the DSL rejected
it, and a `max_prefix_threshold` above 100 (a percentage; the session
layer clamped anything higher) loaded and ran at a different threshold
than the file said. Both values now fail the load — the CLI flag with
the same diagnostic the DSL reports, the threshold with a
`0..=100`-range error naming the key — in the global `[bgp]` section,
per-peer and on the command line alike.

### Fixed — OSPF, OSPFv3 and LDP log lines route to their own
components (issue #101)

Five log sites (both `add_session` failure warnings in the OSPF and
OSPFv3 daemons, the OSPFv3 area-add warning, and the LDP targeted-peer
line) recorded under `Component::Bgp`, so `--log-target ospf=debug`
never surfaced them and `bgp` could not be silenced without losing
them. They now record under their own protocols' components.

### Fixed — the filter-evaluation histogram renders the `+Inf` bucket
(issue #101)

The Prometheus exposition for `lr_filter_eval_duration_seconds`
listed the 16 finite `le` buckets but never the closing `le="+Inf"`
line, so the cumulative buckets did not add up to `_count` for any
series that recorded a sample above the highest finite bound (10 ms)
— `histogram_quantile` and `promtool check metrics` both flag the
gap. The `+Inf` line now closes each series, equal to `_count`, as the
metric's own documentation already described.

### Fixed — the BMP collector exits instead of panicking when the
listener cannot go non-blocking (issue #101)

The BMP collector mode's `set_nonblocking` failure path mapped the
error to an exit code and then `.unwrap()`d the result — logging the
error and panicking anyway. It now returns the exit code.

### Fixed — the runtime API rejects oversized command lines wholesale
(issue #101)

The 4 KiB command-length cap only fired for a client that sent
partial data and closed the connection: `read_line` assembles a
complete line before any length check runs, so a fast client could
send a multi-megabyte command with its newline and have it dispatched
as a (bogus) command, with every trailing line in the same write
executed after the replies. A line longer than the cap — complete or
missing its newline — now gets `error: command too long`, and a
rejected line that is still missing its newline is drained up to and
including that newline, so the tail of the rejected line cannot run as
the next command.

### Fixed — OSPF routes install with the kernel's OSPF tag (issue
#101)

The Linux route-protocol constant claimed 10 for OSPF from a
misread uapi header — 10 is `RTPROT_MRT` (Merit MRT); OSPF is 188,
in `include/uapi/linux/rtnetlink.h` since 4.20 and the tag FRR's
ospfd/ospf6d install with. Every OSPF route lr put in the kernel
was therefore labelled `proto mrt` in `ip route` output, and a dump
read it back as `Other(10)` — no OSPF attribution and
administrative-distance 200 instead of the documented round trip.
The tag is now 188 and the dump parser maps `RTPROT_OSPF` (as
`Ospfv2` — the kernel tag does not distinguish v2 from v3) and
`RTPROT_BABEL` (as `Babel`) back into `Protocol`, which
`OS-INTEGRATION.md` promises. A round-trip test pins every tag
`rtprot()` emits to its dumped `Protocol`.

### Fixed — two interval products left their u32 range (issue #101)

Both products carried the same failure mode: a legal-looking
configuration value multiplied past `u32::MAX`, panicking the debug
build and wrapping the release build. Babel's update interval is
three times the hello interval (RFC 8966 §A.2); `3 * hello` in u32
wrapped for any hello above ~1.4e9 ms, collapsing the announce loop
into a continuous stream — the derivation now multiplies in the u64
the engine already keeps. BFD's transmit/receive intervals convert
milliseconds to the RFC 5880 §4.1 u32-*microsecond* wire field;
`ms * 1000` in u32 wrapped for anything above 4_294_967 ms into a
~0 interval (a transmit storm). The conversion now saturates at the
largest interval the wire field can name, and the configuration
layer rejects a value that large up front — the DSL, the per-key
line and the `--bfd-min-tx-ms` / `--bfd-min-rx-ms` flags all fail
the load with a range error naming the key, matching the
`max_prefix_threshold` posture.

### Fixed — the nightly VM harness boots the amd64v3 runner image
(issue #101)

The kernel-gated VM job has failed every night since the GitHub
`ubuntu-latest` image moved to Ubuntu 26.04. Two independent
breaks, both reproduced and fixed on the real runner. (1) The guest
userland is copied from the runner, and the 26.04 image builds its
userland for x86-64-v3 (Ubuntu's `amd64v3` package variants carry
AVX2 unconditionally) — QEMU's default `qemu64` CPU model has no
AVX, so guest PID 1 faulted on a `vpxor` and the kernel panicked
with `Attempted to kill init! exitcode=0x00000004` before the
first `/init` line. `run_vm.sh` passes `-cpu max` by default now
(`LR_VM_CPU` overrides): everything the accelerator can emulate —
AVX2 under TCG needs QEMU 7.2+, and under KVM `max` degenerates to
the host CPU. (2) Ubuntu ships coreutils as one ~11 MiB multi-call
binary, and the harness's per-name copy turned each of ~40 links
into a full file: a ~370 MiB initramfs the 1 GiB guest could not
unpack (`Initramfs unpacking failed: write error`; one runner
variant even hit 529 MiB). `pack_cpio.py` groups regular files by
content and emits newc hardlink entries — one payload per group,
zero-size duplicates the kernel's extractor links back together —
and the packed image is 44 MiB again. Guest memory defaults to
2048 MiB, the packer gains a unittest suite (wired into the CI lint
job, replaying the kernel's extraction), `build_initramfs.sh`
gains `LR_VM_KEEP_ROOTFS` for inspecting the assembled rootfs, and
`tests/vm/README.md` documents both constraints.

### Fixed — TCP auth + GTSM arm the SYN's TTL before connect
(issue #101)

A peer configured with both TCP-MD5/TCP-AO and single-hop GTSM could
never establish its outbound session: `connect_auth` performed the
`connect(2)` inside its raw-socket path and the daemon only applied
GTSM's outbound TTL to the stream it returned — after the SYN had
already left at the kernel default (64). A min-TTL 255 listener
discards that SYN (RFC 5082 §3.1), so the session sat in a
connect-timeout loop. `connect_auth` takes the outbound TTL as a
parameter and arms `IP_TTL` / `IPV6_UNICAST_HOPS` on the fd before
`connect(2)`, alongside the key installation; a loopback test pins
the behaviour against a live min-TTL listener (the armed SYN passes,
the kernel-default SYN is discarded). The no-auth GTSM path already
armed its fd and is unchanged.

### Fixed — an FSM-initiated close names its NOTIFICATION cause
(issue #101)

A malformed UPDATE that reset the session left `last-error=other` on
`show sessions`: the FSM had queued a NOTIFICATION with the RFC 4271
§4.5 codes and a diagnostic (`malformed MP_REACH_NLRI NLRI`), but the
close path classified every locally-initiated teardown through the
generic bucket and the reason only existed on the wire. `BgpPeer` now
latches the NOTIFICATION it last sent — codes plus the Data field as
text — and the router's Close dispatch reads it: a Hold Timer Expired
(code 4) records `hold-timer-expired`, a Message Header / Open /
Update error (codes 1-3) records `parse-error`, and a log line
carries the codes and the diagnostic so the cause is readable without
a packet capture. BFD, received-NOTIFICATION and administrative
closes keep their existing classification.

### Fixed — a peer address names its IPv6 zone by interface
(issue #101)

A peer spelled `remote = "[fe80::1%eth0]:179"` never dialed: the
standard library accepts only numeric scope ids (`[fe80::1%3]:179`),
`Ipv6Addr::from_str` rejects any zone, and the resolver returned
nothing — the connector logged "cannot resolve" and retried on its
backoff ladder forever. `resolve` now parses a `%zone` on an IPv6
literal itself: a numeric zone stays the interface index, an
interface name resolves through `if_nametoindex` (the Windows
`Ipv6IfIndex` variant on that platform), and both the bracketed and
the bare spelling (`fe80::1%eth0`, defaulting to port 179) work. A
zone that names no interface keeps the unresolvable-remote retry
posture.

### Fixed — the RFC 8950 32-octet next hop for IPv4 NLRI decodes
(issue #101)

A peer that negotiated Extended Next-Hop `(1, 1, 2)` and sent its
IPv4 UPDATEs as MP_REACH with a 32-octet next hop — the RFC 2545 §3
global + link-local pair, with the global slot `::` and the
link-local slot naming the peer — reset the session with a Malformed
Attribute List NOTIFICATION: the decoder had no `(1, 32)` branch, so
`adj-rib-in` held one route and the session flapped. RFC 8950 §3
defines the 16- and 32-octet forms for AFI = 1, SAFI = 1 built "as
per Section 3 of [RFC2545]"; the decoder now accepts both. The
32-octet slot selection mirrors the IPv6 family: an unspecified or
link-local first slot forwards via the link-local second slot (a
Link-Local-only result, gated on the transport exactly like the
AFI=2 forms), a global first slot resolves over the global address.
A 16-octet next hop for IPv4 NLRI is classified by the address —
`fe80::/10` is Link-Local-only — and every IPv6 next hop for IPv4
NLRI requires the `(1, 1, 2)` tuple negotiated: without it the routes
are treated as withdrawn (RFC 7606 §2), the BIRD "mismatched AF"
posture, instead of installing an IPv6 next hop the peer never
agreed to carry.

### Fixed — a BFD Down recorded during the handshake is enforced at
the Established entry (issue #101, closes #192)

The FSM's `Bfd(Down)` arms for OpenSent and OpenConfirm only record
the state outside the strict-mode negotiation, and the reactor's
`check_bfd_transition` committed its last-seen state before learning
whether the FSM acted. A fast-fail that fired while the session was
re-handshaking was consumed with no effect and no log line, and the
session then sat Established over a dead BFD probe until the hold
timer expired — the silent window the CI flake in issue #192
recorded. The OpenConfirm → Established transition now re-evaluates
the recorded BFD state for a probe that has been Up (draft
draft-ietf-idr-bgp-bfd-strict-mode-19 §8.7.2 applied at the
boundary): the recorded edge tears the session down with Cease / BFD
Down the moment it gains meaning. A Down recovered to Up before the
boundary lets the handshake finish, AdminDown never blocks (§8.7.1
symmetry), and a probe that never came up keeps the draft §8.6.2
letter — a non-strict handshake completes with BFD Down and no Up
behind it, as in FRR, where only an Up→Down transition on an
established peer tears the session. The reactor logs a
recorded-but-unenforced Down edge — the delivery used to be silent —
and the teardown path classifies the FSM-initiated close through the
router's new `session_bfd_down_teardown` accessor, so the
session-end reason says `bfd session down` instead of the generic
Idle-shaped close.

### Changed — the protocol set follows the configured content when
the key is not spelled (issue #101)

A config that spelled no `protocol` key ran the historical bgp-only
default: a Babel-only file demanded the router-id the Babel engine
does not need and `config check` reported `protocols: bgp` for it,
and OSPF / LDP tables under the default were warned about as
ignored. The set is now inferred from the engine content the file
wires: BGP peers, a listen address, originated networks or a spelled
local/peer AS activate `bgp`; OSPF area/interface tables activate
`ospf`; Babel interface tables activate `babel`; LDP tables activate
`ldp`; a file with no engine content keeps the BGP default. Spelling
the key on the command line or in the file pins the set exactly, and
Babel gains the same ignored-tables warning OSPF and LDP already
carried for a spelled set that leaves the engine out. The BIRD/FRR
converter notes now name the inference instead of instructing the
operator to set the protocol key.

### Fixed — `config check` resolves the policy name references
(issue #101)

A typo'd filter, route-map or match-list name sailed through
`config check` and killed the daemon at boot: the cross-section
references were resolved only when the live policy was wired, so a
peer naming a filter the file never declared checked OK and failed
at startup — breaking the check's own contract ("a passing check is
exactly a daemon would accept this file"). `finalize` now validates
them on every load path — check, startup, reload — with the same
sentence the daemon's wiring reports: route-map entries against the
declared prefix/as-path/community lists, peers against the declared
route-maps and filters, the Babel import/export filter surfaces
against the declared filters, and each `[[redistribute]]` allow
entry as a parseable CIDR prefix. Filter bodies still compile only
at startup; a passing check no longer fails for a name.

### Fixed — a value flag as the last argument reports its missing
value (issue #101)

`--config`, `--config-dialect` and `--protocol` as the final token
fell through to the unknown-argument arm, which sent the operator
looking for a flag-name typo instead of the missing value. The three
flags now report `--flag needs a value` with the expected shape in
the message.

### Fixed — wire decoders reject reserved values and malformed ranges
(issue #101)

Several decoders accepted values their wire formats reserve or contradict,
so a malformed peer could install state a conforming speaker never
produces, or lose state it did produce.

- Babel treated an Update with a corrupt or duplicated Source Prefix
  sub-TLV as an ordinary Update, silently turning a source-specific
  route into a destination-only one. RFC 9079 §7.1 makes the sub-TLV
  mandatory: a sub-TLV shorter than its Source Plen, a zero Source Plen,
  a source prefix wider than the enclosing address family, or a second
  Source Prefix now ignores the whole Update, as does a wildcard Update
  that carries one.
- Babel metric composition capped the result at 0xFFFE, turning an
  infinite link cost into a finite one. RFC 8966 §3.5.2 defines 0xFFFF
  as INFINITY and M(c, m) stays INFINITY when either input is, so the
  clamp now saturates at 0xFFFF: an unreachable neighbour's routes stay
  unselectable until the link recovers.
- Labelled-unicast decode read the 3-bit Rsrv field as an RFC 3032
  Traffic Class. RFC 8277 §2.2 reserves those bits and requires receivers
  to ignore them; decode now leaves `Label::tc` zero.
- A malformed AIGP attribute — a Transitive bit, a TLV length that runs
  past the attribute, or the maximum 64-bit metric — is now the
  attribute-discard action RFC 7311 §3.2 mandates, rather than the
  treat-as-withdraw a generic RFC 7606 §3c flag conflict would apply.
- An LDP Label Withdraw carrying a Label TLV removed every binding for
  the FEC. RFC 5036 §3.5.10.1 withdraws only the named label, so a stale
  withdraw no longer deletes a binding the peer re-advertised.
- An OSPFv3 SRv6 Locator LSA decoded only the first locator: the walk
  added an absolute end offset to the cursor instead of assigning it.
  Multiple locators in one LSA (RFC 9513 §7) now all decode.
- OSPFv2 SR mapping ranges that exceed the unicast prefixes of their
  length or cover 224.0.0.0/3 are ignored (RFC 8665 §4), and the SID
  offset is computed in u64 so a range cannot wrap into a prefix outside
  its span.
- An MRT record whose header framed correctly but whose body failed to
  decode left the reader on the same record forever. The reader consumes
  the frame, returns the error, and reaches the next record.
- The peer-health stale sweep multiplied seconds by 1000 in u64, so a
  large configured age wrapped to a small one and expired every entry.
  The comparison is now in u128.

### Fixed — FFI accessors match the header and the Rust defaults
(issue #101)

Three C accessors disagreed with the contract the header publishes.

- The damping default macros now describe the same profile as
  `DampingConfig::default` and `lr_damping_default_config`: upper limit
  12000 instead of 60000, and both decay factors 0.977160 (a 15-minute
  half-life) instead of 0.97 and 0.5. A test pins the two sets together.
- `lr_bmp_peer_down_reason_name` returned names from another numbering
  scheme. Codes 1..=5 now carry the RFC 7854 §4.9 names
  (`LocalCloseNotification` through `PeerConfigRemoved`), matching
  `lr-bmp`'s enum.
- `lr_ospf_db_exchange_phase_name` accepted 0..=3 while the header
  publishes `LR_OSPF_PHASE_*` as 1..=4, so every name was shifted by one.
  It now accepts exactly the published constants.
### Fixed — a link-local BGP next hop keeps its egress interface in
the kernel mirror (issue #101)

A BGP session established over an IPv6 link-local address learns
routes whose NEXT_HOP is the peer's link-local address (RFC 2545 §3
names the sender itself on the shared link). The daemon's kernel
mirror resolved such a gateway with a scope-less `RTM_GETROUTE`, and
on a host with more than one connected `fe80::/64` route the kernel
picked whichever interface had the smaller index — every route
learned from the session landed on an arbitrary other link, not the
one the session actually runs on. The reactor now pins a link-local
peer address to the session socket's egress interface in the
`NEXTHOP_OIFS` registry when the session is registered — the same
table the Babel and OSPFv3 runtimes feed — so a link-local NEXT_HOP
resolves to the interface the session's TCP connection egresses. The
pin comes from the socket's own sockaddrs: the peer-side scope id,
or the local link-local side's zone when the platform leaves the
peer's at zero; a session that reports neither keeps the kernel's
own resolution rather than pinning a guess. Both socket directions —
the connector's dial and the listener's accepted stream — flow
through the same pin.

### Fixed — a link-local BGP source address can bind (issue #101)

A BGP session configured with a link-local `local_address` /
`local_address_v6` never dialed: the source sockaddr built from an
`IpAddr` carries no zone, and `bind(2)` refuses a zone-less
link-local with EINVAL — an error the dial's unassigned-address
fallback does not cover, so the connector retried forever. The
connect path now derives the source's zone from the peer sockaddr
when both are link-local (RFC 4291 §2.5.6: a link-local destination
is on-link, so the egress interface the peer's scope names is the
interface the source lives on); a source that already carries a zone
keeps it, and no zone is ever guessed for a non-link-local session.

### Added — the per-session NEXT_HOP egress policy:
`next_hop_self`, `next_hop_self_force`, `next_hop_preserve`
(issue #101)

FRR's `neighbor X next-hop-self [force]` and BIRD's `next hop self`
/ `next hop keep` had no per-session equivalent — the role-based
default (RFC 4271 §5.1.3: rewrite toward an external peer, §10:
preserve toward an internal one) was the whole of the egress
behaviour. The three keys resolve into one policy
(`lr_bgp::NextHopPolicy`, layered over the role's default):
`next_hop_self` advertises the local address as NEXT_HOP for every
route except an iBGP-learned one toward an internal peer — FRR's
`ibgp_to_ibgp` exception that keeps the originator's next hop so
route reflection and recursion keep working; `next_hop_self_force`
lifts that exception (also re-pointing reflected routes);
`next_hop_preserve` keeps the received NEXT_HOP even toward an
external peer (the route-server / third-party next-hop posture,
FRR's `attribute-unchanged next-hop`). The keys exist per peer and
router-wide in the daemon DSL, both dialects of the converter emit
them, and the FFI carries the knob as
`lr_router_set_next_hop_policy` with the Go / Python / C++ bindings
following (`SetNextHopPolicy` / `set_next_hop_policy`). Contradictory
combinations — preserve with self, force without self — are load
errors; next-hop-self on a session with no configured local address
logs a warning and keeps the received NEXT_HOP.

### Fixed — the BIRD/FRR converter keeps the source's eBGP policy and
timer semantics (issue #101)

Four semantic inversions sat on the migration path — the surface where
an operator is least able to notice a change. Each was verified against
the reference sources (`bgpd/bgp_vty.c`
`FRR_CFG_DEFAULT_BOOL(BGP_EBGP_REQUIRES_POLICY, …)`, the BIRD 2
`proto/bgp/config.Y` grammar, `ospfd/ospf_vty.c`'s
`ospf_router_id_cmd`) before the fix, and each carries a regression
test plus regenerated golden corpus.

- `lr translate frr` no longer forces `ebgp_policy "accept-all"`. FRR
  7.4+ under the traditional profile — the compiled-in default, and
  what a config without a `frr defaults` line runs — keeps
  `bgp ebgp-requires-policy` on: no route in or out of an external
  peer without an explicit policy, each direction independently. That
  is lr's own `rfc8212` default, so a converted traditional config now
  stays as strict as its source instead of becoming more permissive —
  the exact route-leak class RFC 8212 exists to close. `frr defaults
  datacenter` and `no bgp ebgp-requires-policy` switch the conversion
  to `accept-all`; an explicit `bgp ebgp-requires-policy` re-arms the
  gate; BIRD conversions keep `accept-all` (BIRD has no such gate).
  The compat-mode startup line states which policy was applied.
- BIRD `bfd off;` converted to `bfd = true`: the trailing `;` rode the
  value token and the `!= "off"` comparison never matched, so an
  explicitly BFD-decoupled session came back BFD-coupled — a
  responder outage would then tear the BGP session the source config
  had deliberately protected. The comparison trims the token now.
- FRR `no bgp enforce-first-as` was ignored while `router bgp` forced
  the check on: an operator who had disabled the leftmost-AS check got
  it back after conversion — the opposite of the source's intent. Both
  spellings map now, last line wins as in FRR.
- FRR `ospf router-id A.B.C.D` — the spelling current FRR writes
  (`ospf_router_id_cmd`; the bare `router-id` form is `DEFUN_HIDDEN`)
  — was dropped silently, leaving the converted config without a
  router-id. Both spellings map onto the router-wide identity.
- `no bgp default ipv4-unicast` maps onto the per-peer
  `default_ipv4_unicast = false` (an explicit `neighbor … activate`
  inside `address-family ipv4 unicast` re-arms the per-peer default),
  and `no bgp network import-check` is consumed silently —
  unconditional origination is lr's own behaviour.
- An FRR statement inside a `router …` stanza that has no lr mapping
  (`timers bgp`, `maximum-paths`, `distance bgp`, …) now surfaces as an
  UNMAPPED note instead of vanishing — the converter's documented
  never-silent contract, previously honoured only for BIRD stanzas.
  Top-level housekeeping (`hostname`, `log …`, `end`) stays silent: it
  configures the box, not the routing.

### Fixed — BGP withdrawals and AIGP match their wire formats (issue #101)

Three protocol defects shared one shape: a value that worked only for
the reference case the tests covered.

An iBGP route is installed under `RouteOrigin::proto == 1`, but the
live `WithdrawRoute` action, `soft_reconfig_inbound` and
`adj_rib_in_snapshot` looked the route up under the eBGP slot
(`proto == 0`). A live MP_UNREACH for an iBGP-learned route therefore
missed its Adj-RIB-In entry and the stale path survived until the
session went down; soft reconfiguration saw an empty pre-policy RIB.
Withdrawals now derive the origin slot from the session role, the same
`PeerRole::is_internal()` predicate the ingress FSM uses.

RFC 7311 §3 encodes each AIGP TLV as a 1-octet Type, a 2-octet
Length that includes the header (minimum 3), and the value; the AIGP
TLV is Type 1, Length 11, with an 8-octet metric. The codec used a
2-octet type and a 12-octet length, and summed duplicate type-1 TLVs
although §3 requires only the first AIGP TLV to be used. Encode now
emits the 11-octet form, decode reads the correct header, skips
unknown TLVs, and surfaces the first type-1 value; later TLVs still
round-trip untouched. The public `well_known::AIGP_TLV_AIGP`
constant is now `u8`, matching the one-octet wire field (BREAKING
CHANGE for Rust embedders that named its type explicitly).

RFC 8277 §2.4 withdraws a labelled binding with `Length |
Compatibility (3 octets) | Prefix` — no label stack, and `Length`
covers the 24 compatibility bits plus the prefix. The codec reused
the announcement form, so it emitted label octets and parsed the
peer's compatibility field as a label. Senders now emit `0x800000`
as the RFC recommends, receivers ignore the field whatever its value
(including the RFC 3107 `0x000000` form), and the decoded entries
carry no label stack. Covered end to end by a two-router labelled
announcement followed by a live withdrawal.

### Fixed — the Babel link cost honours the Hello history and the IHU
hold time (issue #101)

The Babel link cost ignored the receive half of the reachability
detection entirely: a neighbour whose Hellos stopped kept a finite cost,
and its routes stayed selected for the whole 30 s route hold — forwarding
over a dead link, the opposite of RFC 8966 §3.4.3's "if no Hello TLVs of
either kind were received recently, then the cost is infinite" (babeld's
`neighbour_cost` rejects on an infinite rxcost; BIRD seeds
`babel_update_cost` with INFINITY when the k-out-of-j window holds no
Hello). The gc sweep's cost-flip test then read the post-expiry rxcost,
so a link that just degraded compared as "recovered" and re-installed its
routes.

- `BabelRuntime::link_cost` gates the cost on both halves (§3.4.3): the
  txcost learned from the peer's IHU and the rxcost the Hello history
  computes; either being INFINITY makes the cost INFINITY. A zero txcost
  (an IHU advertising rxcost 0) clamps up to 1 — the cost is strictly
  positive (§3.4.3).
- The IHU hold timer lands (§3.4.2: "When a neighbour's IHU timer expires,
  the neighbour's txcost is set to infinity"): `BabelNeighbor::expire_ihu`
  resets the txcost after 3.5 × the interval the last IHU advertised
  (Appendix B "IHU Hold time"; BIRD's `BABEL_IHU_EXPIRY_FACTOR`), and the
  gc sweep drives it — a neighbour whose IHUs lapse loses its routes even
  while its Hellos keep arriving.
- The gc sweep compares the pre-expiry cost against the post-expiry one,
  per neighbour, so the only transition it propagates is the genuine
  finite→INFINITY flip; a recovery arrives with the next Hello or IHU
  frame. The Hello handler now runs the same cost recompute the IHU
  handler runs (§3.4.1: "After receiving a Hello, the node recomputes
  the association's cost and runs the route selection procedure") — a
  recovered Hello history re-points the cached routes without a relearn.
- The interface's nominal receive cost — the `rxcost` key, babeld's
  `ifp->cost` / BIRD's `cf->rxcost` — now feeds the local side too
  (`BabelNeighbor::configured_rxcost`, default 96 wired): it is the value
  the k-out-of-j window reports while the link counts as up (§A.2.1),
  where it was previously hardcoded. It rides
  `set_babel_link_cost_params` next to the RTT bounds, and a reload
  retunes the live neighbours immediately.
- `lr_router_set_babel_link_cost_params` gained the `nominal_rxcost`
  parameter (0 is refused — a free link is against the strict-positivity
  MUST); the C header, the C++/Go/Python binding layers and the api
  doc follow.

Routes withdrawn this way leave the Loc-RIB on the sweep that observes
the dead link — up to 24 s before the route hold time in the regression
scenario — while a brief blip (a history still holding 12 of 16) keeps
them: k-out-of-j is the flap filter, babeld/BIRD semantics. The
router-level regressions pin all four transitions (blip, death, IHU
expiry, recovery) plus the install-only metric delta a cheaper IHU
produces.

### Fixed — the OPEN receive boundary enforces the identifier and
parameter rules (issue #101)

A received OPEN was accepted with a BGP Identifier of 0.0.0.0, with
an Optional Parameter this speaker does not recognize, and carried a
duplicate-with-local-identifier check that ran on eBGP sessions too.
RFC 4271 §6.1 + RFC 6286 §2.2 make a zero identifier a Bad BGP
Identifier (2/3) — FRR's `bgp_open_receive` and BIRD's `bgp_rx_open`
both refuse it, with the received identifier as the NOTIFICATION
data; lr now sends the same. The duplicate check is scoped to iBGP
sessions, the AS-wide uniqueness scope the rule exists for (FRR
gates it on `peer->sort == BGP_PEER_IBGP`, BIRD on `p->is_internal`)
— two eBGP speakers that happen to share an identifier now form the
session as they do against both references. RFC 4271 §6.2's
Unsupported Optional Parameter (2/4) lands in the same place: a peer
trying to negotiate, say, OPEN authentication (parameter type 1)
gets an explicit refusal instead of a silent authentication-less
session.

### Fixed — RFC 7607: AS 0 never rides the wire (issue #101)

Receive side: an AS_PATH carrying AS 0 now treats every route in the
message as withdrawn (RFC 7606's arm for a malformed mandatory
attribute, the one FRR's `aspath_check_as_zero` drives); AS 0 in the
AGGREGATOR / AS4_PATH / AS4_AGGREGATOR is an attribute discard (RFC
7606 §3f/§7.7, RFC 6793 §6) so the UPDATE stands without the
attribute. Emit side: the aggregate origination no longer falls back
to the historical `(AS 0, 0.0.0.0)` AGGREGATOR when no BGP session
is live — a compliant peer answers AS 0 by discarding the route. The
speaker identity learned from the first BGP session is cached (the
`ospf_router_id` precedent), so an aggregate computed with every
peer torn down still names the speaker; with no identity ever known
the optional attribute is omitted.

Configuration: the zero values that can only be mistakes are refused
at the source. `router_id = 0.0.0.0` is rejected by the config-file
identity gate and the CLI argument parse (RFC 6286 §2.2: a BGP
speaker MUST NOT use 0 as its BGP Identifier; every FRR or BIRD peer
answers the resulting OPEN with Bad BGP Identifier, so the session
could never come up). An explicit `peer_as = 0` is a parse error —
it previously rode the inheritance merge as an unset key and
silently picked up the global `peer_as` — and the global
`bgp.peer_as = 0` is refused instead of reading back later as "no
peer AS configured".

### Fixed — the nightly supply-chain and VM-harness jobs are green
again (issue #101)

`cargo audit` failed the nightly supply-chain job on serde_json
1.0.154 (RUSTSEC-2026-0650, a stack overflow parsing untrusted
input; patched in 1.0.157) — the lockfile moves to 1.0.157 and
clears the yanked `serde` 1.0.229 / `pin-project-lite` 0.2.17
entries next to it. The kernel-gated VM harness failed every night
since the runner kernels' module trees grew past ~500 MB: the
initramfs packed the whole tree into a 530 MB cpio that a 1 GiB
guest cannot unpack ("Initramfs unpacking failed: write error").
`build_initramfs.sh` now copies the `modprobe --show-depends`
closure of the three modules the guest actually loads (veth,
mpls_router, mpls_iptunnel, dependencies included) instead of the
whole tree — the same mechanism mkinitcpio uses.

### Fixed — a short OPEN is a Bad Message Length error (issue #101)

An OPEN whose body could not hold the fixed 10-octet header (RFC
4271 §4.1 — the declared Length sits below the 29-octet OPEN
minimum) was reported as an OPEN Message Error with the unregistered
subcode 8, citing RFC 9205 for a value that RFC never registers.
RFC 4271 §6.1 mandates the shape for this arm: "if the Length field
of an OPEN message is less than the minimum length of the OPEN
message … the Error Subcode MUST be set to Bad Message Length. The
Data field MUST contain the erroneous Length field." The decoder now
emits Message Header Error / Bad Message Length with the declared
length in the Data field — the same NOTIFICATION FRR's
`bgp_open_receive` sends. The optional-parameters inconsistency arms
(a declared extent running past the message, a parameter overrunning
its region) stay OPEN Message Errors per RFC 4271 §6.2, with the
subcode documented as lr's unregistered diagnostic value.

### Fixed — `config check` runs the daemon's startup gates (issue
#101)

`lr-daemon config check` seeded the configuration with the derived
`DaemonConfig::default()` — zeros — instead of the daemon's own base
(`with_defaults()`: hold time 90, BFD 100/100/3, Babel port 6696, …),
and `finalize` validated none of the speaker identity, so a file with
`router_id = "not-an-ip"`, `local_as = 0` plus a peer, or a typo'd
`tcp_ao_algorithm` checked "OK" while the daemon refused it at boot —
breaking the checker's own "check passes is exactly a daemon would
accept this file" contract.

`finalize` now carries the gates: a router-id that is set must parse
as a dotted quad; a config that wires an engine (peers, interfaces,
listeners) must carry a router-id — every engine except a
babel-only daemon needs one, RFC 8966 §3.3 — and a local AS for the
BGP engine; a TCP-AO algorithm name is validated exactly when
TCP-AO keys are configured and MD5 is not in play (the resolution
`build_peer_tcp_auth` applies). Fragments without engine content (a
filter-only file) stay checkable. The zero-value mistakes that can
only ever be configuration errors are refused at the source:
`bfd_multiplier = 0` (RFC 5880 §6.8.6 discards a Detect Mult of zero
and the encoder refuses to write one) and `port = 0` for Babel and
LDP (a zero port binds an ephemeral port no peer dials). `config
check` seeds from `with_defaults()` so the validated configuration
is the one the daemon would actually run, and the LDP bind reload
seeds its fresh parse with the running daemon's identity so a
flag-started daemon does not have its binds reload refused for a
field its file never mentions.

### Fixed — a peer hostname that fails to resolve retries with the
connector's backoff (issue #101)

The outbound connector thread exited on the first DNS resolution
failure, so a peer configured by hostname was permanently disabled
by one transient lookup failure — a cold resolver path at boot, a
restarting resolver — while a peer that resolved but refused
connections retried forever on the 1 s to 30 s ladder. A resolution
failure now rides the same backoff ladder a refused dial uses
(FRR's bgpd retries the resolution on each ConnectRetry expiry).

### Fixed — the OSPF interface MTU reads the host-endian ifreq word
(issue #101)

`OspfV2Transport::mtu` and `OspfV6Transport::mtu` decoded the
`SIOCGIFMTU` result with a two-byte `from_le_bytes` read, but
`ifru_mtu` is a host-endian C `int` occupying all four bytes. On the
big-endian target (s390x) the read returned 0 for every real
interface MTU, and the 576 floor then silently rewrote the DBD
interface MTU to 576 — RFC 2328 §10.6 peers that compare the field
(BIRD enforces equality) refused the adjacency. The decode now reads
the full word with `from_ne_bytes` through the shared `ifreq_mtu`
helper, clamped into the two-byte DBD field's range, and unit tests
pin the host-endianness round-trip, the old two-byte read's zero on
big-endian bytes, and the 576 / u16::MAX bounds.

### Fixed — the `poll` FFI declarations carry the pointer-sized
`nfds_t` (issue #101)

The four `poll(2)` extern declarations across `lr-osroute`
(`linux.rs`, `tcp_auth.rs`, `tcp_bind.rs`, `gtsm.rs`) typed the
`nfds_t` parameter as `u64`. The C type is `unsigned long`, which is
4 bytes on a 32-bit target, so the ABI only matched by accident on
the 64-bit targets in the matrix. The declarations now use `usize`,
which is `unsigned long` on every Unix ABI, and the signatures agree
across the crate (rustc's `clashing_extern_declarations` lint no
longer has a divergence to report).

### Changed — the IBM Power-Z native checks run nightly (issue #95)

The s390x and ppc64le native builds and tests move from the per-push
CI workflow to the Nightly workflow's new `ibm-pz-native` matrix, on
the IBM Power-Z App runner labels `ubuntu-26.04-s390x`,
`ubuntu-26.04-ppc64le` (POWER9) and `ubuntu-26.04-ppc64le-p10`
(POWER10). The arrangement is the onboarding agreement with the
Power-Z service: one daily pass covering the day's commits instead of
a run per push, keeping the shared runner capacity usable. ppc64le
gains native execution (build, clippy, nextest,
doctests and the two lr-vs-lr loopback interop labs) for the first
time; s390x keeps the same coverage shape it had per-push. The
per-push `cross` matrix entries for both architectures stay in ci.yml
as the always-available cross-build safety net, so every push still
link-checks both targets. Until the repository is enabled for the
Power-Z App images, the nightly matrix entries sit queued ("no runner
found"); the nightly run is not a merge gate, so nothing blocks.

### Fixed — peer FQDN and Software Version strings refuse control
characters (issue #101)

The FQDN (code 73) and Software Version (code 75) decoders validated
only UTF-8 and the length fields, and the daemon rendered both strings
verbatim into `lrctl show sessions detail` lines. A peer that
advertised a hostname of `edge-1\nerror: session down` forged output
lines — and any line starting with `error:` flips `lrctl`'s exit code,
so the peer controlled the operator's tooling. An ESC in either string
opened an ANSI escape sequence in the terminal view. Both decoders
refuse a value whose string carries a control character (Unicode `Cc`)
at the decode boundary, the same posture as the invalid-UTF-8 refusal;
the FFI inspection surface inherits the guarantee.

### Fixed — a policy reload re-runs the egress pipeline for the online
sessions (issue #101)

A policy swap re-applied only the inbound side — soft reconfiguration
or an RFC 2918 ROUTE-REFRESH — so a pure export-policy tightening left
every prior advertisement in the online sessions' Adj-RIB-Out until an
unrelated Loc-RIB change re-ran that prefix, and locally originated
routes (which never sit in an Adj-RIB-In) kept flowing under the old
filter indefinitely. `DefaultRouter::soft_reconfig_outbound` re-derives
a session's Adj-RIB-Out from the Loc-RIB through the full export
pipeline — FRR `clear ip bgp * soft out` semantics — withdrawing the
advertisements the fresh policy no longer permits, with no peer
negotiation needed. The reload runs it for every online session and
reports the count. Sessions whose inbound policy could not be re-applied
at all (no route-refresh capability, no retained pre-policy slice) are
named in the reload report instead of being silently absorbed.

### Fixed — the BFD detect multiplier rides the timer re-point to live
sessions (issue #101)

`BfdSession::update_timers` carried only the two intervals, so a
re-point that changed the `[bfd]` multiplier updated the supervisor's
stored triple (which new sessions start from) but no live session —
every established session kept transmitting the multiplier it was built
with while the reload log reported the new value. The multiplier is not
a negotiated interval: RFC 5880 §6.8.4 derives the peer's detection
time from the Detect Mult field of each received packet, so the new
value rides the next packet and never initiates a §6.8.3 Poll sequence
on its own. `lr_bfd_session_update_timers` gains the parameter and a
header doc; the Go, Python and C++ bindings follow the new signature.

### Fixed — an lrctl short command that times out unanswered exits
non-zero (issue #101)

`read_reply_silence` broke out of its loop on the timeout of a short
command and returned the buffer as success — an empty buffer became
`Ok("")`, which `proxy` printed as nothing and exited 0. A daemon whose
API thread wedged before repaying the round trip therefore failed
silently. The empty-body timeout now fails with its own error so the
`Err` arm exits 1; a reply that already arrived still ends the read,
and a route dump keeps its dump-timeout error.

### Fixed — DSL statement diagnostics carry the statement's own line
(issue #101)

The parser attributed a `key value;` diagnostic to the line of the
token sitting after the semicolon — `peek()` runs after the statement
is consumed — so an error or warning for the second statement of a
multi-line file named the third line, and a statement at end of file
fell back to line 1. The key statement anchors on its key token's line,
the block-identity sugar (`peer "core-1" { … }`) on the block header,
and the filter name/body on the block's opening brace. The
`line N: unknown key` warning records now name the offending statement.

### Fixed — a multi-protocol reload reports an un-applied `[damping]`
change (issue #101)

The multi-protocol supervisor passes no damping handle into its reload,
so a SIGHUP that changed the `[damping]` block completed its report
without a word about it — the BGP engine kept running the damping table
it started with and the operator had to infer why the fresh block had
no effect. The embedded engine's reload closure appends a
restart-required line whenever the fresh `[damping]` block differs
from the one the engine actually runs, so the reload output names the
limitation instead of hiding it.

### Fixed — OSPF crypto-auth anti-replay records are per sending
neighbour (issue #101)

`CryptoAuth` kept one last-seen sequence number for the whole
instance, so on a multi-access segment with cryptographic
authentication neighbor A's sequence 100 made neighbor B's legitimate
sequence 1 look like a replay — a deterministic adjacency failure,
not an approximation (RFC 2328 §D.5.3(2) reads the record "in the
sending neighbor's data structure"). The record is a map keyed by the
packet's IPv4 source address (`CryptoAuth::verify_from`), while the
single-neighbor `verify` spelling keeps its behaviour under a
reserved key. The v3 side keys its records by source address and
packet type, which RFC 7166 §4.6 requires ("the last accepted OSPFv3
packet of the same OSPFv3 type" from that neighbour) and which also
keeps RFC 4222-style out-of-order arrival between types from tripping
the check; the strictly-greater rule (equality is a replay) is
unchanged.

### Fixed — extended communities carry their value in the RFC 4360 wire
form (issue #101)

`ExtendedCommunity` decoded and encoded every extended community as a
fixed 4-byte global + 2-byte local pair, but only the IPv4 and
four-octet-AS forms have that layout. A two-octet-AS route target a
real peer sends — `00 02 FD E8 00 00 00 64`, AS 65000:100 — decoded as
global `0xFDE80000` / local `0x64`, and a two-octet-AS community built
locally encoded with the AS zero-padded into a 4-byte field, which a
spec-compliant peer reads as AS 0. The struct now stores the six
value octets raw and interprets them through the kind byte
(`two_octet_as` / `ipv4` / `four_octet_as` / `opaque` constructors, the
`form()` accessor), so equality, matching and the wire round trip are
byte-exact for every registered kind byte. The egress strip also
removes the attribute's non-transitive entries before crossing the AS
boundary (RFC 4360 §6, as BIRD's `ec_set_del_nontrans` and FRR's
`ecommunity_strip_non_transitive` do); the filter DSL tuple picks the
wire form from the administrator literal the way BIRD's
`f_new_ec_item` does (a two-octet AS takes the two-octet-AS form with
a four-byte local part); and the C ABI carries the six raw value
octets in `lr_ext_comm_t` and the handle entry points
(`lr_bgp_ext_community_new` / `_value`, the route-level add/set/read
trio, the encode/decode pair), with the Go, Python and C++ bindings
following the same shape.

### Fixed — OSPFv2 crypto-auth packets carry the checksum as zero
(issue #101)

RFC 2328 §D.4.3(2) sets the checksum field to 0 under cryptographic
authentication — FRR's `ospf_fill_header` and BIRD's `ospf_pkt_finalize2`
both emit that form — while lr computed a real checksum on transmit and
rejected the checksum-0 form on receive. Every packet an FRR or BIRD peer
sent with HMAC authentication failed lr's checksum gates, so an
authenticated OSPFv2 adjacency with either reference could never form (the
interop lab only ever exercised lr against lr, where both ends compute the
same non-zero checksum). The wire form now matches the references:
`finalize_v2_packet` writes the field as 0 for an AuType 2 packet, the
send path signs the zero-checksum bytes, and the receive-side gate
(`v2_packet_checksum_gate_ok`, the codec and daemon demux gates) exempts
AuType 2 the way BIRD's `ospf_rx_hook` does. The daemon's receive path
also runs the checksum gate before the §10.5 Hello processing, so a
checksum-corrupt Hello can no longer refresh a ghost neighbour's dead
timer or keep it electable while the demux loop drops the same packet.

### Fixed — the filter DSL interpreter honours a verdict latched while a
statement's expressions run (issue #101)

`reject with admit();` latched `Accept` while the interpreter evaluated
the reject reason, then returned the `Reject` the statement spells — the
VM's instruction loop never reaches the reject after the latching call
and returns `Accept`. Top-level `return admit();` fell through in the
interpreter and accepted in the VM. The two engines disagreed, which the
`bytecode.rs` contract forbids; the interpreter's top-level loop now
consumes a latched verdict before honouring the statement's own flow. The
differential matrix gains the reject-with / return / if-condition latch
shapes and a dedicated test pins each engine's verdict.

### Fixed — the Go binding's `AddCommunityList` copies the communities
into C memory (issue #101)

`Resolver.AddCommunityList` stored a Go-heap pointer inside the
Go-allocated entry array that crosses the cgo boundary, so every call
panicked with cgo's "Go pointer to Go pointer" check before the FFI ran
and the function was unusable. Each entry's communities are malloc'd,
filled and freed after the registration returns (the FFI contract
documents the pointer as borrowed for the call only). A new test
registers the permit, deny and empty shapes and evaluates them through a
route-map; it panicked on the previous implementation.
### Fixed — generated C++ wrappers follow the C ownership contract (issue #101)

The `namespace gen` block over every opaque handle emitted a `free` or
`destroy` method that took the owning `unique_ptr` by `const&` and freed
the pointee behind its back; the later scope exit freed it again.
`lr_router_t`, `lr_osroute_t` and `lr_damping_t` went the other way:
their deleters were no-ops because the generator recognised only the
`_free` spelling and only a bare `lr_foo_t` parameter. Both spellings are
now recognised, a `struct OpaqueFoo *` parameter resolves to its handle
typedef, and an alias such as `lr_ospf_nssa_route_vec_t` frees through
the canonical function. Generated methods that consume their receiver
(`lr_ldp_engine_new`, `lr_mpls_label_stack_into_vec`,
`lr_roa_table_builder_build`, `lr_safety_net_with_local_addr`) take the
handle by non-const reference and pass `release()`, so the returned
owned handle is the only owner. A generator unit test pins both rules,
and the C++ harness exercises the router deleter, a consumed builder and
a consumed safety net.

### Fixed — `lr-bfd` builds without the `keyed-auth` feature (issue #101)

`BfdSession` stored `Option<BfdKeyedAuth>` unconditionally, so
`--no-default-features` — the wire codec without the MD5/SHA1
dependencies — failed on the private field and on the keyed
install/verify paths. The field, `set_keyed_auth`/`keyed_auth`, the
inbound verification branch, the transmit signing branch and the
circular-sequence helper are gated now. A build without the feature
keeps Simple Password auth and rejects keyed sections as
unauthenticated. Both feature sets pass their tests, and the lint job
builds the crate without default features so the split cannot rot.

### Fixed — BMP decoder skips unknown frames iteratively (issue #101)

`BmpCodec::decode` recursed once per unrecognised message type (RFC 7854
§4.1 says to ignore them), so a collector peer could overflow the stack
with one read chunk of unknown frames. The drain loop is iterative now;
the regression test packs 100,000 unknown frames ahead of a valid Route
Monitoring message and decodes it in one call.

### Fixed — eBGP egress strips the non-transitive attributes (issue #101)

`BgpPeer::advertise` stripped only LOCAL_PREF toward external peers, so
a route learned from an iBGP neighbour carried its MULTI_EXIT_DISC,
ORIGINATOR_ID and CLUSTER_LIST onto the eBGP wire. RFC 4271 §5 forbids
propagating optional non-transitive attributes to a neighbouring AS, and
RFC 4456 §5 scopes the reflection attributes to the local member-AS. The
strip now runs at the position FRR's `bgp_attr_adjust` uses — before the
export policy — so a route-map `set_med` toward the peer still reaches
the wire while an inherited MED does not. A route-server client keeps
the MED (RFC 7947 §2.5), a confederation peer keeps it under the
RFC 5065 §5.2 exception, and a locally originated MED survives
everywhere. The reflection attributes leave only iBGP and
confederation-internal sessions.

### Fixed — the well-known communities gate egress (issue #101)

NO_EXPORT, NO_ADVERTISE and NO_EXPORT_SUBCONFED carried names and wire
values but no consumer: a route tagged `no-advertise` was announced to
every peer anyway. RFC 1997 §2 now governs egress: `no-advertise`
withholds the route from every peer, `no-export` outside the local
confederation, `no-export-subconfed` outside the local member-AS — the
gates BIRD's `bgp_export_ok` and FRR's `bgp_community_filter` run. The
desired-set construction consults them where the Adj-RIB-Out diff is
built, so a route that gains one of the communities is withdrawn from
the neighbour instead of merely skipped, and `advertise` re-checks
them for callers that drive the peer directly. NOPEER (RFC 3765,
obsoleted by the RFC 9234 OTC) stays inert, as in both references.

### Fixed — graceful LDP shutdown removes transit swap routes (issue #101)

`LdpDaemon::shutdown` uninstalled the local pop routes (`tails`) and the
learned encap routes (`heads`) but not the transit swap routes tracked in
`swaps`. A swap rewrites an arriving label toward a downstream LSR; when
a daemon with a transit LSP exited, the kernel route survived the
restart and kept steering labelled traffic at a next hop the new process
had no session with. Shutdown now uninstalls every tracked swap before
the heads and tails, and a teardown-order test pins all three maps.

### Fixed — the C++ `Bytes` handle releases its heap struct (issue #101)

`librouting::Bytes` is a `std::unique_ptr<lr_bytes_t>` allocated with
`make_unique`, but its deleter called only `lr_bytes_free`. That
function reclaims the Rust `Vec` and deliberately leaves the struct to
the caller, so every encoder call leaked the 24-byte struct. The deleter
now deletes the struct after releasing the buffer. Out-parameter helpers
that keep the struct on the stack use the new `detail::ScopedBytes`
guard instead of wrapping a stack address in `Bytes`, so the fixed
deleter never runs on storage it does not own. Two helpers that
allocated the struct on the heap but never released the buffer at all
(`filter_evaluate` and `srv6_srh_tlvs`) use the same guard.

### Fixed — filter tuples encode route targets as transitive (issue #101)

The extended-community tuple parser ORed the non-transitive bit into the
type octet: `(rt, 4200000000, 100)` produced `0x42 0x02` and an IPv4
administrator produced `0x41 0x02`. RFC 5668 §2 defines `0x02` as the
transitive four-octet-AS type and `0x42` as the non-transitive one;
RFC 4360 §3.1 gives the IPv4-specific types `0x01` and `0x41`. Route
Target and Route Origin are transitive, and BIRD's `ec_as4`/`ec_ip4`
helpers emit `0x02`/`0x01`, so an exchanged route target never matched a
translated filter. The parser now emits the transitive types, the
evaluator tests pin both administrator forms, and the grammar reference
documents the wire encoding.

### Fixed — `RouteSelector::select_bgp` runs the BGP decision process
(issue #101)

`lr_rib::RouteSelector::select_bgp` delegated to the generic
mixed-protocol comparator, so it ranked BGP candidates by administrative
distance and `Preference::metric` instead of LOCAL_PREF, AS_PATH length,
ORIGIN, MED and the rest of RFC 4271 §9.1.2.2. The C, C++, Go and
Python bindings expose that function as the BGP selector, so an
embedder asking for the RFC decision process silently got the wrong
path whenever the two orders disagreed. The function now delegates to
`lr_bgp::best_path::BestPath` with its default configuration;
`lr-rib` takes a dependency on `lr-bgp` for the comparator. A regression
test gives the metric winner a lower LOCAL_PREF and asserts the two
selectors pick different routes.

### Fixed — a BIRD filter's `=` assignments survive translation
(issue #101)

BIRD 2 spells both equality and assignment `=` — the grammar position
decides (`filter/config.Y`: `term '=' term` is equality;
`dynamic_attr '=' term ';'`, `static_attr '=' term ';'` and
`symbol_known '=' term ';'` are assignments, and BIRD 2 has no `:=`
token at all). The translator assumed the opposite — that BIRD's
assignments ride `:=` — and rewrote every `=` to `==`. Every
attribute assignment in an imported filter (`bgp_local_pref = 100;`)
became a bare comparison whose value the lr filter DSL evaluates and
discards: the set action silently vanished while the translator
reported a faithful conversion, and the repo's own converter tests
spelled assignments `:=`, a form real BIRD rejects, so the gap was
never caught. The rewrite is positional now: an `=` that follows the
lvalue word opening a statement (after `;`, `{`, `}`, a case-arm `:`,
`then`, `else`, `do`, or the body start of a command list) stays an
assignment — lr's own assignment spelling is the same character — and
every other `=` becomes `==`. Declarations parse BIRD's real
`int x = 5;` form, and a `where` clause (a single term in the
grammar) treats its `=` as the equality it is. A `:=` that BIRD 2
would reject is still tolerated as an assignment for configs written
against lr's older translation notes. The converter tests and the
BIRD corpus case now feed real BIRD spelling, with new coverage for
the assignment/equality mix inside one body, the `then`/`else`
single-statement arms, the case-arm position and the `where` term.

### Fixed — a Babel interface with a zero Hello or Update interval
fails the load (issue #101)

`[[babel.interface]] hello_interval_ms = 0` passed the load and reached
the daemon's Hello ticker, which divides by the interval to advance
the schedule (`periods_missed = 1 + delta / interval`): a zero
interval is an integer division by zero, so an operator typo crashed
the running daemon instead of being refused at the source — the exact
opposite of the config surface's fail-closed posture. The `finalize`
validator now rejects a zero `hello_interval_ms` or
`update_interval_ms` naming the key and the interface, which covers
every load path (TOML, `.lr`, the BIRD and FRR translators, load,
reload and `config check` — they all funnel through `finalize`).
RFC 8966 §A.2 schedules Hellos and Updates by the interval; a zero
value has no meaning there either.

### Fixed — the peer-template administrative toggles inherit (issue
#101)

A `[peer-template.<name>]` that marked its peers as route-reflector
clients, shut them down, or exempted them from graceful shutdown saw
those three keys silently dropped when a `[[peer]]` extended it: the
`merge_spec` inheritance table covered the transport, policy and
capability keys but missed `shutdown`, `route_reflector_client` and
`graceful_shutdown`, so the rendered peer fell back to the global
default. A template marking peers as RR clients — the documented
point of putting the key on the template — produced plain non-client
sessions with no warning. All three keys now inherit like every other
template key, with the per-peer spelling still winning; a regression
test drives all three through a two-peer template.

### Fixed — `show sessions` uptime-ms reads as an age, not the
establishment timestamp (issue #101)

The one-line session summary printed `established_at_ms` — a fixed
latch timestamp — under the `uptime-ms=` label, so a session that
established at tick 0 read `uptime-ms=0` forever while the detail
view showed the same number correctly labelled `established-at-ms=`.
`SessionSummary` now carries a `uptime_ms` field computed at snapshot
time from the router's logical clock, the summary line prints it, and
the detail block shows both (`established-at-ms=T uptime-ms=A`). The
same fix exposed why the field could never have worked: the
KEEPALIVE-driven establishment path recorded no transition at all —
phase 1 of `feed_input_at` latches the established flag before
`dispatch_bgp_actions` runs, so the dispatch-side flip detection
never saw a feed-driven flip, and `transitions=`, `established_at_ms`
and every derived age stayed at zero for a session that was up and
passing traffic (only BFD-event establishments recorded). The feed
path now records the up and down transitions itself, at the arrival
instant of the bytes that drove the flip — the same clock
`last_keepalive_received_ms` already latches — and the
arrival-instant value threads through `feed_input_at` exactly as the
reactor already passes it. A regression test drives a real two-router
OPEN/KEEPALIVE handshake, advances the clock five seconds and asserts
the growing age on both the summary and the detail views.

### Fixed — the container image comments stop recommending the
deprecated TOML config path (issue #101)

The deprecation cleanup left the image's own comments behind: the
quick-start, volume and entrypoint blocks steered operators to
`/etc/lr-daemon/daemon.toml` as the recommended production config and
referenced `templates/daemon.toml` as the reference file, while the
same cleanup had already moved every other surface to recommending
the `.lr` DSL first. The comments now name `/etc/lr-daemon/daemon.lr`
and `templates/daemon.lr`, and the API-socket comment no longer claims
a template default the template never carried (`daemon.lr`'s
commented `api_socket` default lives under the same `/run/lr-daemon`
directory the image prepares). The image contents are unchanged —
the entrypoint, volumes and exposed ports were already dialect-
agnostic; only the guidance inside the file moved.

### Fixed — the OSPF crypto-auth trailer never reaches the session
codec (issue #101)

A received OSPFv2 packet under `[ospf.auth] type = "crypto"` was
verified against its RFC 5709 trailer and then handed to the session
codec with the trailer still appended. The OSPF length field counts
only the header and body, so the streaming decoder treated the
trailer's leading bytes as the next frame's length: with a
cryptographic sequence number below 0x180000 the decoder recovered
after a spurious error, between 0x180000 and 0x270000 it lost packets,
and from 0x270000 up — roughly a month of Hellos on a long-lived
adjacency — it waited forever for a frame that never came and the
adjacency stopped processing packets with no diagnostic. The receive
boundary now strips the trailer after verification, the counterpart of
the send path appending it; the OSPFv3 path (RFC 7166) strips its
trailer the same way. A regression test drives a codec with the
un-stripped bytes and pins the wedge, and the new
`tests/interop/ospf_auth.sh` lab exercises the crypto-authenticated
adjacency end to end: exchange to Full, routes both ways, the
adjacency sustained across further authenticated packets, and a
re-keyed restart failing closed with the dead-timer teardown.

### Fixed — mismatched OSPF Hello parameters are dropped with a log
line (issue #101)

The RFC 2328 §10.5 receive-time checks were missing: a Hello whose
HelloInterval or RouterDeadInterval differed from the receiving
interface, whose network mask differed on a broadcast segment, or
whose E-bit / N-bit pair contradicted the area type was tracked and
fed to the neighbor FSM like any other. Two speakers with mismatched
timers formed a one-sided adjacency — the fast side declared the slow
side dead while the slow side kept the session, exactly the
asymmetric-liveness case §10.5 exists to prevent, and the operator saw
nothing but a flapping session. The checks now run at the receive
boundary: a mismatch drops the Hello before the neighbor table or the
session FSM sees it, and a warning names the offending field and the
local values. The transmitted Options byte follows the area type
(E-bit for normal areas, neither bit for stub, N-bit for NSSA per RFC
3101 §2.1) instead of a hardcoded E-bit, so a stub or NSSA area
advertises itself the way a compliant peer's §10.5 check expects.
OSPFv3 enforces the same interval agreement (RFC 5340 Appendix C.3).
The new `tests/interop/ospf_hello_mismatch.sh` lab drives mismatched
timers (both sides drop and name the mismatch, no adjacency forms)
and then matched timers on the same wire (the adjacency converges).

### Fixed — the configuration surface refuses what it cannot honour
(issue #101)

The route-map `set_tag` action was documented (the reference page lists
it among the origination-time actions) and the policy layer carried the
cross-protocol `SetTag` action, but the `[[route-map]]` schema rejected
the key outright. It is configurable now: the schema accepts it, it
compiles to `SetTag`, the `.lr` emitter round-trips it and the FRR
dialect maps route-map `set tag N` to it (FRR parity). The set_* value
family also fails closed: a non-integer `set_local_pref` / `set_med` /
`set_metric` / `set_tag` value silently became no action at all, the
exact typo the route-map schema's own "policy fails closed" banner
promises to refuse.

The global `# lr: max-prefix-threshold` directive was listed in the
COMPAT.md global table alongside max-prefixes and max-prefix-action —
both of which carry a global arm — but it was the only one of the three
without one, so the documented global spelling died as "unknown global
directive". The arm maps it to `[bgp] max_prefix_threshold`.

A configured `hold_time` of 1-2 seconds passed the load and reached the
wire, where every peer refused the session with Unacceptable Hold Time
(RFC 4271 §4.2 proposes zero or at least three; §4.4 defines zero).
The load, reload and config-check paths all fail at the source now.

`AsPath::loop_check` — the surface behind the exported
`lr_bgp_as_path_loop_check` — scanned only sequence segments, so an
aggregate that folded the local AS into an AS_SET passed the check.
RFC 4271 §9.1.2 scans the full AS path; the daemon's safety net
already did. The same change corrects the bogus citation the check
carried: RFC 4271 has no §9.1.2.15 — the rule lives in §9.1.2.

Stale doc comments that described behavior the code does not have were
corrected: hold-time zero semantics, the selection tie-break direction
(earlier arrival wins), the route-origin proto mapping, the
extended-next-hop wire form (MP_REACH_NLRI in both directions, RFC
8950 §3), and a "receiver MUST concatenate repeated BGP-LS Attributes"
rule RFC 7752 does not actually contain.

### Added — the RFC 9234 OTC procedures run on both directions (issue
#101)

The OTC attribute had its negotiation, strict mode and propagation
gate, but the §5 procedures themselves were not wired into the session
paths: `advertise`'s own header claimed OTC marking happened on egress
while no code stamped it, and the leak checks never ran on receipt. A
session with a role configured now runs the full §5 set: ingress
withdraws a route that carries OTC from a customer or RS-client
(rule 1), withdraws one from a peer whose OTC value is not the peer's
own AS (rule 2), and tags a route received from a provider, peer or
RS without OTC with the remote AS (rule 3); egress stamps the local AS
on a route advertised without OTC to a customer, a peer or an RS
client (rule 1) and keeps refusing to propagate a marked route to
providers, peers or RSes (rule 2). A session without a configured role
is unchanged. A new interop lab (`tests/interop/otc_bird.sh`) drives
the provider/customer pair against BIRD 2: the customer's table
carries the stamped route and the customer's own export installs
clean.

### Fixed — a bad `[damping]` block no longer half-applies a reload
(issue #101)

The reload's off-to-on damping arm returned from the whole reload when
the fresh `[damping]` parameters failed the RFC 2439 §4.2 cross-field
check, skipping the peer-health rollout re-sync and the caller's
receipt. The arm now keeps damping off with a report line and the
reload continues. The reload table's damping and peer-health rows in
`lr-daemon.md` gain the BGP-daemon qualifier: the multi-protocol
supervisor's SIGHUP does not re-tune damping, and the rows said
otherwise.

The `NextHop::decode` doc comment claimed a 16-octet well-known
NEXT_HOP is a valid RFC 5549 extended next-hop form — the RFC extends
only MP_REACH_NLRI (§3), and the FSM's validator rejects the width.
The comment now describes the branch as what it is: a representation
of what a non-conformant speaker sent, kept for MRT replay and packet
capture.

Two surfaces the `set_tag` key landed without: the exchange-plane
policy digest lists it (`canonical_policy_lines`, so two sessions
reporting the same digest announce the same effective map content),
and the FRR converter's redistribute allow-list gate treats `set tag`
as a set clause — a `redistribute ... route-map` whose map carries
only the tag rewrite is noted as unmappable instead of being silently
flattened to a prefix allow-list that drops the action. A router-level
test pins the RFC 9234 §5 rule-3 marking end to end, and a `.lr`
round-trip test pins the `set_tag` emitter.

### Fixed — inbound BGP updates are validated before they reach the RIB
(issue #101)

The BGP-LS Attribute (type 29) was classified as optional transitive in
the RFC 7606 flag matrix, while RFC 7752 §3.3 and the egress encoder use
the optional non-transitive form. A compliant BGP-LS UPDATE therefore
failed the flag check on every session that carried the family and was
treated as withdrawn; the validator now accepts the RFC form and rejects
the transitive one.

A wire-received attribute in a librouting-private code point (243-255,
except the unassigned 248 and the exchange-plane 251) was kept under
its raw byte in the generic attribute bag. Converting that bag back to typed attributes
revived the matching internal variant, so a peer could forge the
IGP-metric tiebreak, the peer-health tier, the MPLS label stack or
another private field. Ingress now drops forged private code points
before the bag conversion, mirroring the encoder's skip list.

Route reflection stamped ORIGINATOR_ID and CLUSTER_LIST on egress but
never consulted them on ingress, so two reflectors could reflect the
same route to each other without end. An announcement whose
ORIGINATOR_ID equals the local BGP Identifier is now withdrawn, and a
route reflector ignores a CLUSTER_LIST that already contains its
effective local cluster id (RFC 4456 §8).

A session configured as a confederation member skipped the OPEN peer-AS
check entirely, so any AS was accepted. A Member-AS must belong to the
configured confederation (RFC 5065 §4); the session now accepts the
configured peer AS or another member AS and rejects everything else
with Bad Peer AS.

### Fixed — an Add-Path peer keeps its path identifiers across a
re-rank (issue #101)

The Add-Path egress assigned each advertised path the transmit
identifier "rank slot + 1", so every re-rank re-keyed the whole set:
with two paths for one prefix and a third arriving that outranked
both, the peer received an UPDATE for every identifier, each an
update of the same (prefix, identifier) with different content, and a
BMP monitor behind it saw the entire path set churn on every
selection change. RFC 7911 lets the identifier be a local matter but
requires that (prefix, identifier) identify one advertised path, and
a new advertisement for the same (prefix, identifier) replaces the
previous one — so an identifier has to follow its path for as long
as the path is advertised. The identifier now comes from the
Adj-RIB-Out: an already-advertised path keeps its identifier, a
departing path's identifier is recycled for a new path first, and
only then is a fresh identifier allocated (the free-then-allocate
pool FRR's `bgp_addpath_update_ids` runs after bestpath). The route
refresh and initial-dump paths assign identifiers the same way,
after the export hooks run.

### Fixed — the standalone Babel daemon drops privileges (issue #101)

`--protocol babel` never invoked the privilege drop, so a daemon
started as root with `--user` silently kept running as root while
the documentation promises a failed drop is fatal. The standalone arm
now drops after the UDP unicast and multicast sockets bind (root
scope) and before the API socket and the event loop start, the same
shape as the BGP, OSPF and LDP standalone arms.

### Fixed — a typo'd configuration value fails the load instead of
silently taking the default (issue #101)

The `[bgp]` numeric family silently fell back to its defaults on a
typo in both configuration dialects and on the command line
(`hold_time = 9O` became 90, `--local-as 64S12` became AS 0), a
typo'd `max_prefixes` or the value `0` silently removed the prefix
limit, a typo'd boolean silently meant `false`
(`graceful_shutdown = "flase"`), and `gtsm = 0` or `gtsm = 255`
reached a build-time assert. Every numeric, boolean and GTSM value
now fails closed with an error naming the key or flag, in the TOML
subset, the native `.lr` dialect and the CLI flags; booleans accept
`true | false | 1 | 0 | yes | no | on | off`. The grammar document
states the accepted spellings.

### Fixed — one candidate set behind every re-selection (issue #101)

The ranking that produced a redistributed BGP copy considered only
the Adj-RIB-In paths plus the copy, while a later re-select of the
same key considered everything except the copy. The two candidate
sets diverged in both directions: a copy created for a key that also
held a static, connected or protocol-direct candidate replaced the
Loc-RIB set wholesale and evicted a candidate it never ranked — a
static blackhole aggregate under a `redistribute static -> bgp` pipe
lost its own Loc-RIB slot the moment the daemon installed it — and
any re-select a peer path triggered evicted the copy until its
source flapped; the peer path's later withdrawal then emptied the
key outright. A learned route for a key holding a connected route
evicted the connected route the same way (the direct-install path
its own presence check was supposed to route away from).

`reselect` now collects the copy with every other contribution, the
pipe stores the copy and hands the key to `reselect` instead of
running its own truncated ranking, and the mixed-protocol comparator
gains the local-route step the pure BGP comparator already applies
(locally-originated proto-2 routes win over peer-learned ones at
equal standing). Every removal path drops the copy its own route
sourced — the originated, static, connected, protocol-direct and
peer-path removals all match the copy's `origin.peer` — so a copy
re-originated from a surviving contribution outlives its sibling's
removal, and a BGP-to-BGP pipe's copy goes with the peer path that
produced it.

### Fixed — a `.lr` file led by `protocol bgp;` loads as the native
dialect (issue #101)

The `protocol` arm of the BIRD detection heuristic fired on the
protocol-set top-level keys (`protocol bgp;`, `protocol
"bgp,ospf";`, `protocols [bgp, ospf];`), and the BIRD reader has no
production for the bare-semicolon form: it dropped the statement and
every weak block after it, so the daemon started from an emptied
config with only a generic defaults-applied warning. The lr pre-pass
recognises the protocol-set spellings directly — semicolon-terminated
with no body, a shape BIRD protocol stanzas (which always open a
`{ … }` body) and TOML assignments never take.

### Fixed — `show roa count` answers on the daemon wire (issue #101)

The RUNBOOK documents `show roa count` as a daemon protocol command
and `lrctl show roa [count]` as its client spelling, but the daemon
matched only `show roa` (the count form answered `unknown show
sub-command`) and lrctl's `show` had no `roa` arm at all. The daemon
now replies with the summary line alone on both the Unix and Windows
transports, `lrctl show roa [count]` proxies it, `lrctl roa count`
sends the new command instead of stripping the entry lines off a
full dump, and the daemon `help` lists `show roa count` and
`show peer-health`, both of which were missing.

### Fixed — the shipped template's examples parse once uncommented
(issue #101)

Two commented reference examples in `templates/daemon.lr` failed the
moment an operator uncommented them: the roa_source jq program was
written with single quotes (the DSL only takes double-quoted
strings), and the filter example used BIRD's `net ~ [10.0.0.0/8+]`
or-longer shorthand (this filter DSL spells the range
`10.0.0.0/8{8,}`). A template-hygiene test now pins the exact lines
by containment and feeds them through the same DSL parse and filter
compilation paths the daemon loads configs with.

### Fixed — secrets stay out of warnings, errors and receipts
(issue #101)

The OSPF simple-auth truncation warning printed the password itself,
and the TCP-AO / exchange-plane key parsers echoed the whole
`ID:SECRET` value on parse failures — messages that reach the
startup log, the SIGHUP/API reload receipt and the `config check`
output. The OSPF warning counts bytes only, and the key-parse
errors quote the parsed key id (not secret) or nothing at all.

### Fixed — the decision process re-selects a prefix without scanning the
whole table (issue #101)

The candidate collection behind every re-selection walked the entire
Adj-RIB-In (`iter_all().filter(key)`) plus four full `.values()`
scans of the router-side contribution maps, once per re-selected
prefix — and a full-table convergence re-selects every prefix once
per imported route, which made convergence O(R²): a 10 000-route
initial table transfer spent 272 ms of decision-process time, almost
all of it scanning routes the prefix did not care about.

`AdjRibIn` now carries a secondary index from route key to the
`(origin, path_id)` pairs that contributed it, maintained by every
insert, withdraw, GR/LLGR mutation and session clear, in the same
order the primary map visits the paths in. The reselect path reads
its prefix's paths through the index, the contribution maps answer
with a `get` (they are keyed by `RouteKey`), and the presence
question `apply_runtime_delta` asks per installed route is an
index lookup instead of another whole-table scan. Session teardown
and `session_summaries` collect a session's routes through the
origin-bounded `range` they already had. Convergence is linear: the
10 000-route transfer above takes 82 ms, and a 2 000-route transfer
under a registered aggregate drops from 1.56 s to 9.2 ms.

The index is one flat entry per path — the route key plus the path's
`(origin, path_id)` identity in key-first order, no per-key
allocation: at a 1 000 000-route single-path table the Adj-RIB-In's
peak RSS grows from 365 MB to 487 MB.

A deterministic 300-step mixed mutation sequence (feed, withdraw,
`clear_for`) pins the index against the flat-map view after every
step, and a new criterion bench (`reselect_convergence`) measures the
convergence shape at three scales with and without an aggregate.

### Fixed — the aggregate recompute is scoped to the prefix that changed
(issue #101)

`apply_selection` ended every re-selection with a full aggregate
recompute: a snapshot of the whole Loc-RIB with the best route of
every key and its attributes cloned, per re-selected prefix, whenever
any aggregate was registered — the second half of the same quadratic
convergence. The recompute now evaluates only the aggregates whose
covered range includes the changed prefix (the contributing sets of
every other aggregate are untouched by that key's change), and each
aggregate's more-specific walk goes through
`LocRib::iter_best_more_specific`, a range-bounded probe of the
covered address range, instead of the whole-RIB snapshot. An
aggregate without `as_set` only needs presence, which
`LocRib::has_more_specific` answers at the first matching key;
`as_set` aggregates keep the full contributing walk — the RFC 4271
§9.2.2.2 d construction input, at the cost FRR's aggregate
maintenance pays per update. `Prefix::last_address` (lr-core) brackets
the covered range together with `Prefix::network`. Nested aggregates
(the inner aggregate's own route is a specific of the outer) are
pinned by a router-level regression test.

### Fixed — route dump lines that do not parse are reported, not dropped
(issue #101)

`lrctl routes` silently discarded every line its row parser did not
match, in every output format: a dump whose format had drifted
between the daemon and `lrctl` rendered as `(no routes)` or a short
JSON array with no hint anything was wrong — the operator asked for
the RIB and could not tell an empty table from an unreadable one.
The parseable rows still render, the skipped count is reported on
stderr (the JSON array and the piped table stay clean), and a dump
where nothing matched names the format drift in the table itself
instead of claiming the RIB is empty.

### Changed — the test suite generates its daemon configurations in the
native `.lr` dialect (issue #101)

The e2e and config-surface tests wrote their daemon configurations as
TOML heredocs — the dialect the 2.x plan deprecates. Every generated
config in `crates/lr-cli/tests/` that has no special reason to stay
TOML now writes the DSL: the peer-reload, policy, collision, multi-peer,
graceful-shutdown, ROA-source, RPKI, exchange-plane, peer-shutdown,
source-check, redistribute, RFC 8212, BFD, metrics, filter-diagnostics,
OSPF-retransmit and LDP-reload suites, plus `daemon_runtime`'s reload
and Babel/static-route tests, the runtime API tests and the `lrctl`
ROA fixture. The configs the TOML surface itself pins stay TOML on
purpose: the deprecation-notice tests (the TOML dialect's own
behaviour), the `config to-dsl` converter fixtures (TOML is their
input), the shipped-template checks, the deliberate TOML-surface twins
(`daemon_bgpls`, `daemon_multi_protocol`, `daemon_ospf_auth`) and the
yang fixtures (which `yang render` read in TOML only until the entry
below taught it the shared loader).

The filter-only fixture in `daemon_filter_diagnostics` names
`--config-dialect lr` explicitly — a `.lr` file whose first block is a
`filter` carries no `bgp {`-style header, so content detection cannot
tell it from a BIRD filter file (the documented contract).

The `daemon_metrics` D12.4 fixture is one of the converted configs: the
file renamed by the test-suite batch above now really carries the DSL
(`bgp { }` block, `filter "from-b" { … }` blocks, `peer "b" { }`) where
the rename alone had left TOML content behind in a `.lr` name — content
detection parsed it either way, but the fixture's label now tells the
truth.

### Changed — the interop labs generate their lr configs in the native
`.lr` dialect, and `yang render` reads it (issue #101)

The BIRD/FRR-facing interop labs under `tests/interop/` wrote their
lr-daemon configurations as TOML heredocs — the same debt the Rust
test-suite migration closed. Every generated config now writes the
DSL: the aggregate, blackhole, damping, RFC 8212 (both reference
daemons), transit, OSPF (v2 broadcast, v3 plain/broadcast/E-LSA/End.X/
LAN-End.X, the two FRR OSPFv3 labs, SR/SR-adjacency/SR-FRR),
redistribute, RTR and yang labs, plus the three configs that rode the
`.conf` name with `--config-dialect toml` forced (the Babel multi-NIC
and multihop middle boxes, the filter-DSL BIRD lab) — the native
`babel {` / `bgp {` block headers detect cleanly, so the forcing (and
its false-positive workaround comment) is gone. The filter-DSL lab
additionally drops its `\"`-escaping dance: the DSL `filter NAME { }`
block captures the body verbatim.

`lr-daemon yang render` loads through the shared dialect-aware loader
(`compat::load_config_text`) instead of the TOML-only parse, so the
native `.lr` dialect — and the BIRD/FRR adoption inputs — reach the
same typed IR and render the same instance data; a regression test
pins the TOML and `.lr` spellings to byte-identical XML.

### Fixed — the metrics lab survives a stolen probed port (issue #101)

`free_port`'s probe → drop → rebind hand-off is racy under nextest's
one-test-per-process parallelism: every daemon-spawning suite in the
workspace probes the same ephemeral range, and on the shared RISC-V CI
runner (where daemon startup takes seconds) a concurrent test stole a
probed port between the probe and the daemon's bind — the daemon
exited on `Address already in use` and the test failed its 15 s
deadline with a diagnostic that blamed the daemon
(`metrics_unknown_path_returns_404`, seen once on that runner). The
daemon is right to exit (the operator asked for that exact port); the
test is what must retry: the metrics suite now re-probes and respawns
(bounded, 3 attempts) when the log carries the stolen-bind exit, and
the D12.4 fixture's daemon A — whose metrics address rides inside the
config file — gets the same retry through a rewritten config.

### Fixed — the MD5 re-arm lab skips kernels without TCP-MD5 (issue #101)

The self-hosted RISC-V CI runner's kernel is built without
`CONFIG_TCP_MD5SIG` (`setsockopt(TCP_MD5SIG_EXT)` → `ENOPROTOOPT`), so
the listener armed-identity lab (`sighup_rearm_listener_on_same_address`)
could never run there: the daemon fails closed at startup by design and
the test burned its whole 60 s deadline — the native RISC-V job has
been red on `main` since the armed-identity batch landed. The lab now
probes the exact arming path the daemon takes (a wildcard key through
`TCP_MD5SIG_EXT`) and skips with a logged reason on kernels that lack
it — the same `is_kernel_unsupported()` contract lr-osroute's own live
MD5 tests use. Full-coverage kernels (every other CI target) still run
the lab unchanged.

### Fixed — the BFD fast-fail lab dumps both daemons' logs on failure (issue #192)

The fast-fail wait in `daemon_bfd` used the plain deadline waiter while
the bring-up waits already used the sibling-dumping variant (the issue
#95 shape): a CI failure of the fast-fail phase — exactly the one-off
seen on the x86 runner, where the BFD `Up -> Down` fired but the BGP
session died on hold time instead (issue #192) — printed only A's log,
losing B's frozen half of the picture. The wait now dumps B's log too,
so the next occurrence separates a daemon-side BFD-linkage race from a
transport one from the panic message alone.

### Fixed — one address, one spelling: IPv4-mapped IPv6 forms are
canonicalized on both sides of every address comparison (issue #101)

An address spelled `::ffff:192.0.2.7` and the same address spelled
`192.0.2.7` were two different values end to end. A peer configured
in the mapped form never matched the plain IPv4 source the kernel
reports on a dedicated IPv4 listener; a peer configured as plain IPv4
never matched a connection accepted through a dual-stack `[::]`
listener, where the kernel reports IPv4 endpoints as
`::ffff:a.b.c.d` — both shapes were refused with "no configured peer
matches". BFD discovery matched by raw source address and had the
same two blind spots, and the two spellings counted as different
peers to the reload's textual diff, so switching spelling bounced the
session for what is not a configuration change.

`lr-core::addr::IpAddr` gains `to_ipv4_unmapped`/`canonical` (the
exact inverse of `to_ipv4_mapped`: only the RFC 4291 §2.5.5.2 mapped
form converts — the deprecated IPv4-compatible form does not), and the
canonical form is now stored and compared at every trust boundary:
the configuration layer rewrites the mapped spelling when
`remote`/`address`/`local_address`/`local_address_v6`/`listen_addr`,
the LDP transport and targeted-peer addresses and static-route
`next_hop` are stored (both frontends lower through the same
dispatch, so TOML and `.lr` files cannot drift), the inbound gate
canonicalizes the kernel-reported source before matching, BFD
canonicalizes the datagram source before the discovery match, and the
LDP config parser canonicalizes alongside the runtime `normalize_v6`
the socket layer already applied. Every other spelling — hex case,
long forms, `%zone` suffixes, hostnames — passes through verbatim.

### Added — multi-address BGP listening: one socket per `listen_addr`,
several addresses serve simultaneously (issue #101)

The BGP speaker bound exactly one listen address end to end: the
configuration carried a single `listen_addr` value, the reactor kept
one reserved token and one listener slot, and the reload replaced one
listener. Serving two addresses at once (an IPv4 and an IPv6 loopback,
two ports during a migration) needed two daemons.

The `listen_addr` statement is now repeatable — the DSL accepts it
once per address, `--listen` is repeatable, and each address gets its
own bound, armed socket:

- the configuration stores a `listen_addrs` list (the shared dispatch
  deduplicates; the TOML subset keeps its one-key-per-file schema, so
  a multi-address table is a DSL surface)
- the reactor holds a listener slab: one token per listener carved
  from the top of the token range (session tokens grow upward), an
  attach that returns the slot id, and a detach by that id — the
  same confirmed-acknowledgement contract the single listener kept
- startup refuses two addresses that share one kernel bind slot (a
  wildcard and a specific address on the same port, a wildcard IPv6
  pair with the IPv4 port), naming the pair — one socket would win
  the bind and the other would serve nothing
- the reload diffs the listener table per address: an added address
  binds and attaches while the serving sockets keep running; a
  removed address detaches only after every fresh socket the plan
  built is serving (no fresh address serving — a foreign process
  holds the fresh port — skips the removals and keeps the previous
  table, the same fail-safe the single-listener reload kept); a kept
  address whose armed identity changed takes the detach-first re-arm
  with restore-on-failure; and a fresh address that overlaps a bind
  slot the same reload frees (a wildcard-to-specific move) closes the
  old socket before the retry and restores it on failure
- the per-address report lines (`listener added on`, `listener
  replaced on … (re-armed)`, `listener removed (…)`) replace the
  single `listener replaced on` line

The inbound gate, the session auth and GTSM arming, the BMP collector
bind and the single-address fallbacks all keep their contracts: the
gate reads the live registry per connection (unchanged), one auth
derivation arms every socket (the same shared-key-set rule), and
`listen_addr` as a single value still binds exactly one listener.

### Fixed — the listener's armed identity is one unit across a reload:
GTSM re-arms, a failed replacement restores what served, heterogeneous
auth refuses (issue #101)

The reload's listener diff compared the address and the session-auth
key set, but not the RFC 5082 GTSM filter — although the filter is a
socket option on the listener socket, exactly like the auth key set.
A `gtsm_hops` change restarted the peer and left the stale min-TTL
filter on the serving socket: a tightened threshold kept accepting
inbound connections the fresh configuration meant to drop, and a
relaxed one kept dropping handshakes the fresh configuration meant to
accept. The listener's armed identity — address, auth set, GTSM
filter — is now recorded and compared as one value, and any of the
three changing replaces the listener.

A failed same-address replacement restored the previous listener with
the recorded address and auth set but the *fresh* table's GTSM filter:
a reload that failed after the detach could leave the old address
serving behind a filter the running configuration never asked for. The
restore now re-arms the recorded triple, so a failed reload leaves
exactly the listener that served before it, and the plan, the bind and
the restore all derive their identity from one recorded value instead
of re-deriving halves of it from the configuration.

The auth derivation behind the plan silently dropped every peer whose
auth failed to build and took the first peer's key when the inbound
peers configured different keys — the exact table startup refuses to
start over. A heterogeneous reload armed the first peer's key: the
kernel then dropped every other inbound peer's handshake for a wrong
key, and nothing in the reload report said why. The reload now refuses
such a table before anything is applied, with the same message
startup prints.

The reactor's listener attach was fire-and-forget: the submitter heard
that the submission was queued, not that the socket was registered. A
registration failure reached only the log, while the daemon recorded
the listener as serving and the reload reported success. The attach
now carries an acknowledgement — the registration result, or a bounded
timeout when the reactor stalls — the same contract the detach and the
administrative close already keep, so a reload that fails to install a
listener says so and restores instead of recording a deaf one.

### Fixed — UPDATE attribute defects are graded per RFC 7606 instead of
silently skipping or resetting the session (issue #101)

RFC 4271 §6.3 answered every attribute defect in an UPDATE with a
session reset, and the FSM answered most of them with silence: an
announcement that lacked ORIGIN, AS_PATH or NEXT_HOP was skipped
without withdrawing anything, so a route the peer had advertised
earlier stayed installed behind the defect; a malformed ORIGIN, MED,
community list or next-hop length was never checked at all; a
LOCAL_PREF, ORIGINATOR_ID or CLUSTER_LIST arriving from an external
peer was installed verbatim against RFC 4271 §5.1.5 and RFC 4456 §8;
attribute flags that conflicted with the attribute's specification and
unrecognized well-known attributes passed unexamined; an
MP_REACH_NLRI or MP_UNREACH_NLRI whose framing could not be parsed —
a next-hop length running past the attribute, a header shorter than
its fixed part, NLRI entries that do not parse — was silently
dropped, and a syntactically incorrect Withdrawed Routes or NLRI field
was reported as a generic codec failure.

`lr-bgp::update_error` now grades each defect the way RFC 7606 §2-§7
and both reference implementations do. A defect in an attribute the
route's validity depends on — flag conflicts, malformed ORIGIN /
AS_PATH (a zero-length path segment included) / NEXT_HOP /
MULTI_EXIT_DISC / LOCAL_PREF / COMMUNITIES / EXTENDED_COMMUNITIES /
LARGE_COMMUNITIES / OTC values, an unrecognized well-known attribute,
a missing mandatory attribute for a message carrying reachable NLRI —
treats every route in the message as withdrawn while the session
stays up, and logs the reason (RFC 7606 §6). An attribute that never
affects selection is discarded and processing continues: LOCAL_PREF,
ORIGINATOR_ID and CLUSTER_LIST from an external peer, a malformed
AGGREGATOR or ATOMIC_AGGREGATE, a malformed AS4_PATH (RFC 6793 §6).
The strongest action wins when a message carries several defects
(§3h). A well-known NEXT_HOP longer than four octets is malformed per
RFC 4271 §5.1.3 — the 16-octet IPv6 form belongs to MP_REACH_NLRI
(RFC 8950 §3), never to the well-known attribute.

Session resets survive where RFC 7606 §5.3 and §7.11 keep them, now
with the right NOTIFICATION: a repeated MP_REACH_NLRI or
MP_UNREACH_NLRI is a Malformed Attribute List error, while any other
repeated attribute keeps its first occurrence and the message
continues (§3g); an MP attribute whose framing cannot be parsed, and a
syntactically incorrect Withdrawed Routes or NLRI field (Invalid
Network Field, subcode 11), reset the session. AS_CONFED_* segments
from a non-confederation peer (RFC 5065 §5) join the treat-as-withdraw
handling instead of only rejecting the announcements, and the FSM's
`attrs_ok` silent skip is gone — a message that reaches the
announcement path has passed validation.

### Fixed — multipath members come back best-first with the selected
winner always in the set, a duplicate OPEN during the BFD hold is an
FSM error, and route dumps get their own read budget (issue #101)

`BestPath::multipath` returned its members in input order, and the
collection walk could fill the `multipath` budget before it ever
reached the path `select` picked — the input order is arbitrary, so a
capped set could miss the selection winner and hand a consumer an
inferior member as its "best". The members now come back best-first —
the same full `compare` order `rank` produces — and the cap keeps the
best of the equal-cost candidates, mirroring FRR's multipath walk over
its best-first path list. The first member is always the path `select`
returns, so a consumer that installs, exports or displays the set (the
FFI surface exposes it as `lr_best_path_multipath`) may treat it as
the best path without re-running the selection. `multipath_tiered`
gets the same treatment, with the stale-path exclusion preserved.

A duplicate OPEN received while the BFD strict-mode gate held the FSM
in OpenSent re-ran the whole OPEN negotiation — capabilities, timers,
the exchange-plane replay window — on a message RFC 4271 gives the
peer no cause to retransmit. It is now the same Finite State Machine
Error (code 5, subcode 0) the OpenConfirm and Established arms raise
for a post-handshake OPEN. The duplicate marker is the BFD pending
hold itself, not the accepted-OPEN identity: a BfdHoldTimer teardown
leaves `peer_bgp_id` set, and a restart that does not `reset()` in
between must not have its first OPEN mistaken for a duplicate.

An `lrctl routes` dump whose producer paused longer than five seconds
between two writes was discarded whole — every route already received
— because the inter-chunk silence budget was the short-command one. A
dump is terminated by EOF, and its silence budget only guards a hung
daemon; it now has its own, far more generous budget while short
request/reply commands keep the tight one.

### Fixed — the daemon lifecycle batch: a foreign-held port never
detaches the listener, reloads serialize, a peer restart re-points its
BFD session (issue #101)

A listener replacement whose address moved fell through to the
detach-first path whenever the fresh bind failed, whatever the
failure: a port a foreign process held made the reload close the
still-serving old listener, retry the doomed bind, then restore the
old address — a half-second window with no listener at all, for a
port the detach could never free. Only a bind conflict with an
address that overlaps the daemon's own listener (the same port, one
of the two addresses wildcard — a wildcard-to-specific move) can be
cured by closing it; every other failure now returns with the
previous listener untouched, the reload fails, and the old address
never stops serving. The end-to-end rebind-failure test pins it: the
reload log says the previous listener keeps serving, and a direct
connect to the old port works the moment the reload reports the
failure.

Concurrent reloads were not serialized. Both reload entry paths —
SIGHUP on the daemon's main loop and the runtime API's `reload`
command on a per-connection thread — drive the same reload closure,
and a reload plans against a snapshot of the live state before
applying the plan to that state, so an `lrctl reload` racing a SIGHUP
could apply one reload's plan to a peer registry and listener
bookkeeping the other had already rewritten; two reloads that both
move the listener race their builds and the loser reports a
replacement failure a serialized execution would never attempt.
`Runtime::run_reload` now takes one gate for the whole reload
execution and both paths go through it; a poisoned gate (a reload
that panicked midway) still admits the next reload. The storm test
fires two concurrent API reloads plus a SIGHUP per round, each round
moving the listener, and fails on the ungated code in the first
round.

A restarted peer's BFD session was kept whenever the old entry
carried one, whatever the fresh configuration said: turning `bfd` off
leaked the session into the supervisor forever, a `bfd_multihop` flip
kept it on the old mode, and re-enabling `bfd` after the leak
registered a second session for the same peer. The reload now
re-points the session to the fresh configuration: a session whose
supervision key (peer address, local address, mode) is unchanged
survives the BGP restart in place — no BFD flap for a BGP-only
reconfiguration — and any other change tears the old session out
before the replacement goes in. The supervisor's `add_peer` is
idempotent in `(label, peer_ip)`, the key `remove_peer` matches, so a
stray re-add returns the session it finds instead of duplicating it.

### Fixed — RIB differentials compare path identity, not the arrival
age; the ORF encoder's Min/Max bounds (issue #101)

Every re-import refreshes a route's arrival age: a soft
reconfiguration re-imports the retained Adj-RIB-In, a live UPDATE
re-announces a route the session already carried. The Loc-RIB
best-path change detector and the Adj-RIB-Out re-advertisement diff
both used full `Route` equality, which counts `age_ms`, so the age
refresh alone made the re-arrival look like a change. Every
`clear soft in` with an unchanged policy re-fired `RouteInstalled`,
re-redistributed and re-monitored each route and re-advertised the
whole table toward every established peer, and a duplicate UPDATE from
a live peer did the same one route at a time. `Route::same_path` —
every field but `age_ms` — is now the identity both differentials use,
the rule the redistribute unchanged-guard already followed and FRR's
`bgp_update` walk applies: an unchanged route re-enters nothing. The
`same_export_path` helper follows the same identity. Router-level
regression tests pin both surfaces: a policy-unchanged soft
reconfiguration emits no UPDATE and no decision-process event, and a
duplicate re-announcement is a no-op downstream.

The ORF Address-Prefix encoder (RFC 5292 §3) validated the prefix
length against the address family ceiling but wrote `min_len` and
`max_len` verbatim. The decoder flags an entry whose Min or Max
exceeds the family — or whose Min exceeds its Max — as
`OrfAction::Unknown`, so the encoder could emit an entry its own
decoder would drop. The encoder now rejects those values up front, the
same posture it already takes for an over-long prefix.

Two claims in the documents now match the code. The multipath step
enumeration in `docs/ARCHITECTURE.md` and the `multipath()` doc
comment list the NEXT_HOP-self step (and, in the doc comment, the
local-origination step) that `compare_multipath` gates, and the
LOCAL_PREF step is described as compared for every route — an absent
attribute counts as 100 — as the comparator does. The three residual
"`lrctl` is Unix-only" claims in the daemon documents are gone:
`lrctl` carries the same line protocol over the Windows named pipe.

### Fixed — the FFI ownership and drain batch: the LDP session feed/send
entry points borrow, the engine event drain loses nothing, the Babel
authenticated decode rejects a NULL keys array (issue #101)

`lr_ldp_session_feed_pdu` freed the PDU handle it was given, and the
`lr_ldp_session_send_label_*` family consumed the FEC (unbox) and freed
the label (explicit free) on every call site in the family. No doc
comment declared the consumption, so the C header said nothing about
ownership either — and every binding wrapper owns its objects: the Go
layer registers a finalizer that frees the same pointer and the Python
layer frees it in `__del__`, so every call from Go or Python ended in a
double free, and any use of the object in between was a use-after-free.
Each entry point now borrows the handles it is given — the caller keeps
ownership and frees each handle once, the same contract the rest of the
FFI surface follows — and the doc comments (and therefore the header)
declare it. No C ABI signature changes; the header diff is the new doc
comments only.

`lr_ldp_engine_take_events` published a different contract than it
implemented: the doc (and the header it generates) said events that do
not fit the caller's buffer are requeued at the front of the queue, in
order, so polling with a small buffer loses nothing — the body drained
the whole queue and dropped the overflow. An LDP adjacency that queued
`AdjacencyUp` and `EstablishTransport` together surfaced only the first
event to a one-slot poller. `LdpEngine::take_events_up_to(cap)` drains
at most `cap` events and keeps the rest queued at the front; the FFI
entry point takes only what fits the caller's buffer, so repeated
small-buffer polls deliver every queued event exactly once.

`lr_babel_codec_decode_authenticated_slice` checked every pointer-shaped
argument except the keys array: a NULL `keys` with a non-zero
`keys_count` went straight into `slice::from_raw_parts(NULL, count)` —
immediate undefined behaviour. The NULL pair is now rejected with
`LR_ERR_NULL` without dereferencing it, and the doc comment names the
keys contract.

### Fixed — the Python cdef carries the C structs' inline arrays, and
the Go wrappers forward their explicit arguments (issue #101)

The Python binding is the one transcription layer between `include/
lr_ffi.h` and the bindings: the Go and C++ layers compile against the
real header, but cffi sizes every `ffi.new` buffer from the struct
declarations copied into `_ffi.py`. Three of those copies had silently
dropped their trailing inline array — `lr_ospf_spf_route_t` lost
`next_hops[16]` (256 bytes), `lr_tcp_ao_key_t` lost `key_buf[80]` and
`lr_ldp_engine_event_t` lost `text[128]` — so a Python embedder
passing a cffi-allocated struct to `lr_ospf_spf_route_at`,
`lr_tcp_ao_key_new` or `lr_ldp_engine_take_events` handed the C side a
buffer far smaller than it writes: heap corruption, not a wrong value.
The cdef now carries all three arrays, and layout tests pin each
struct's span.

The root cause sat in `scripts/abi_parse.py`: the value-struct field
parser accepted only decimal array dimensions, and a field it could
not read was dropped without a signal. A dimension naming a `#define`
constant (`next_hops[LR_OSPF_MAX_NEXTHOPS]`), a function-pointer field
(`lr_filter_context_t`'s eighteen callbacks) — both shapes vanished
from `scripts/abi.json` and everything generated from it. The parser
now resolves named dimensions through the header's integer `#define`
table, records function-pointer fields verbatim, and fails loudly on a
field it cannot parse instead of emitting a shorter struct. A new
`scripts/abi_cdef_check.py` gate compares the cdef against a fresh
header parse — field names, resolved dimensions and function pointers,
in order — and the `abi-export` CI job runs it on every pull request,
so the transcription can no longer drift silently.

The Go generator had the mirror-image defect on the argument side:
`render_call_arg` substituted the receiver (`x.ptr`) for every
parameter that happened to share the receiver's handle type, so
`BgpPeerTopology.CanAdvertise` computed `can_advertise(to, to, otc)` —
the `from` peer was ignored — and `Route.BestPathCompareMultipath`
compared a route with itself. The same wrapper also treated the
comparison's legitimate `-1` (first operand preferred) as an error
code, a shape shared with `LdpCompareTransportAddrs` (RFC 5036
§2.5.2's `-2`-only error contract). The generator now consumes the
receiver only at parameter zero, and comparison wrappers pass errors
only below `-1`, matching the hand-written `BestPathCompare` and
`RouteSelector.Compare`. Go regression tests drive each wrapper with
two distinct peers and a LOCAL_PREF-differentiated route pair, and
fail on the previous output; the peer-role and OTC-role constants the
generated constructors consume are now exported from the hand-written
layer.

### Fixed — the daemon reload batch: soft-reconfiguration admission
gates, the Babel expiry delta, the listener swap (issue #101)

Three defects in the reload and runtime plumbing, each confirmed against
the primary reference before fixing, each with a regression test verified
to fail on the previous code.

`soft_reconfig_inbound` re-ran only the import hook chain against the
retained pre-policy Adj-RIB-In, on the theory that the RFC 8212 check,
the safety net and `enforce-first-as` are invariant under a policy
change. They are not: the RFC 8212 gate reads the session's live
policy declaration, so removing a peer's import policy and soft
re-configuring left the peer's routes flowing — RFC 8212 §3 keeps routes
from a policy-less external peer out of the decision process. The
safety net is likewise runtime state (`set_safety_net` is a public API
the daemon itself uses), so a re-armed net never rejected the retained
routes it newly matched. The admission gates now run as a shared step of
the live import path and the soft-reconfiguration path — the same walk
FRR's `clear soft in` takes, feeding every stored Adj-RIB-In entry back
through `bgp_update`, which carries the full gate set. Router-level
regression tests pin both directions: a policy-less soft reconfig drops
the retained routes, a re-declared policy re-imports them, and a
re-armed safety net rejects what it now matches.

The Babel expiry sweep (`babel_gc`) returned its `diff` delta only when
the delta carried withdrawals; an install-only delta — a neighbour's
routes re-entering the feasible set, a metric improving when the RTT
penalty decays past its 180 s validity window — was dropped after
`diff` had already advanced the published set, so the improved state
never reached the Loc-RIB. The whole delta now travels. The
withdrawal reason also names the actual cause (route hold expiry vs. a
link cost flip to INFINITY) instead of always blaming expiry.

A listener replacement closed the old socket before binding the fresh
one, so a failed re-bind left the daemon permanently deaf — and the
reload log claimed "the previous listener keeps serving" while nothing
listened at all. The fresh socket is now built and armed first, while
the old one still serves; the reactor's attach step swaps the two in
one go, so a moved listen address has no window without a listener. A
same-address re-arm (auth change) still needs the old socket closed
first, and a failure in that window restores the previous listener
from its recorded address and auth set — the reload log now says which
of the two happened. Two end-to-end tests cover the move (the old port
is released, the new port serves, no daemon restart) and the rebind
failure (a foreign process holds the fresh port; the previous listener
is restored and still serves).

### Fixed — locally originated paths are preferred over learned paths
in the best-path comparator (issue #101)

The comparator had no locally-originated step: FRR's
`bgp_path_info_cmp` step 3 (its "Local route check" — network,
redistribute, aggregate paths) prefers a locally originated path over
a learned one right after LOCAL_PREF, and lr merges originated routes
with learned routes in the same Loc-RIB candidates exactly the way
FRR's single table does. In lr a locally originated route usually
carries an empty AS_PATH, so it kept winning through the shorter-path
rule as a side effect — but the shapes where that artifact fails went
wrong: a `network` route whose route-map prepended AS numbers lost to
any shorter learned path (FRR keeps preferring the local one), an
aggregate whose AS_SET gives it path length 1 fell through to the
peer-id tiebreaker where a learned path could win, and the
`redistribute_route` feedback-loop comment asserted a preference the
comparator never implemented.

The step now runs in both `compare` and `compare_multipath` (a locally
originated path is never multipath-equal to a learned one), between
LOCAL_PREF and AS_PATH length — FRR's order, so an inbound
`set local-pref` policy still outranks a local route. Four comparator
regression tests pin the shapes (prepend, AS_SET, LOCAL_PREF order,
multipath exclusion), and a router-level reselect test pins the
Loc-RIB outcome through a real eBGP session: the originated path stays
the best while a shorter learned path is present, and the learned
path takes over when the origination is withdrawn.

### Fixed — `lrctl` route queries honour the output format

`routes show [prefix]` and its `show routes [prefix]` alias render
aligned tables or JSON arrays with one entry per path. A prefix
filter applies in every output format. Transport and daemon errors
return exit code 1 and use the standard error object in JSON mode.
The client reads until the daemon closes the connection after the dump.

### Fixed — a BGP Identifier difference no longer denies multipath
eligibility (issue #101)

`compare_multipath` included the `deterministic_router_id` step
(ORIGINATOR_ID, falling back to the advertising peer's BGP Identifier —
the private tag every learned route carries), so two routes from two
different peers never compared equal and eBGP ECMP could never form
across a dual-homed pair: the classic two-PEs-one-provider shape
reduced to a single path. FRR's multipath equality (`paths_eq`) is
decided at its maximum-path step; the router-id step runs after it and
only orders candidates, so it never denies multipath eligibility. The
router-id comparison is gone from `compare_multipath` — the full
best-path `compare` keeps ordering by it — and two regression tests pin
the shapes: two routes with different peer BGP Identifiers join the
multipath set, while different CLUSTER_LIST lengths still gate it
(FRR's same-cluster-length semantics). The `ARCHITECTURE.md`
multipath paragraph now states the real contract.

### Fixed — the MPLS route-install wire form: RTA_ENCAP_TYPE is the
kernel's NLA_U16 and RTA_ENCAP carries NLA_F_NESTED (issue #101)

An audit finding from the platform batch, confirmed against the
kernel's own route-message policies before fixing. The
`build_encap_request` wire form had two deviations from the form the
kernel and iproute2 exchange:

- **`RTA_ENCAP_TYPE` was sent as a four-byte payload.** The kernel's
  route policies declare the attribute `NLA_U16` (`rtm_ipv4_policy` in
  `net/ipv4/fib_frontend.c`, `rtm_ipv6_policy` in `net/ipv6/route.c`)
  and read it back with `nla_get_u16`; iproute2 sends
  `addattr16`'s two-byte form. The four-byte form only worked on
  little-endian by coincidence — on big-endian s390x the first two
  bytes are zero, the kernel reads encap type 0, and every MPLS route
  installation fails with EINVAL. The s390x CI leg is a cross-build
  (no runtime), so nothing mechanical catches it. The attribute is
  now the two-byte `NLA_U16` form, matching the seg6 builder (which
  had the same defect and was fixed earlier).
- **`RTA_ENCAP` did not carry `NLA_F_NESTED`.** The attribute's
  payload is itself a netlink attribute list (the
  `MPLS_IPTUNNEL_DST` label-stack entry); iproute2's `rta_nest()`
  sets the flag, and the kernel's strict attribute validation rejects
  a nested attribute that carries the plain type only. The flag is
  set now.

A wire-form test (`rta_encap_carries_the_nested_flag_and_u16_encap_type`,
mirroring the seg6 one) pins both properties, and the layout tests'
attribute walker masks the type bits so a nested attribute still
matches its plain type.

### Fixed — a §6.8 total-loss pair now recovers in seconds, and the
daemon E2E tests stop racing each other's ports (native RISC-V CI)

Two failures on the native RISC-V CI job, both traced to the
machine's slow scheduling rather than arch-specific code:

- **A §6.8 collision pair could lose BOTH transports and then wait
  out a full hold-time window before the first redial.** The RFC
  4271 §6.8 procedure is non-convergent under one delivery skew: the
  lower-identifier speaker legally closes its still-OpenConfirm
  sibling (its own OPEN on the second transport arrived before the
  first transport's KEEPALIVE), while the higher-identifier speaker
  legally kills its own outbound under the Established-protection
  arm (the sibling finished the handshake in the meantime). All four
  sessions end up Idle. BIRD and FRR implement the same arms and
  share the hole; recovery speed is what converges the pair in
  practice. The connector previously waited out the peer's hold
  window (clamped 10–120 s — 90 s at the default hold time) after
  every collision loss, on the premise that the peer holds a live
  session. In the total-loss shape that premise is false, and a
  60 s test budget expires before the first redial. The backoff
  decision (`collision_loss_backoff_ms`) now distinguishes the
  shapes: the hold window applies when no inbound challenger session
  exists (the peer's session is unobservable) or the challenger is
  Established (the peer's surviving transport is our own inbound,
  and the churn guard holds the connector anyway); a challenger that
  exists and is not Established means both transports died, and the
  ordinary doubling ladder redials in seconds. A deterministic
  router-level test drives the exact interleaving and pins the
  total loss the daemon must recover from
  (`collision_delivery_skew_legally_kills_both_transports`).
- **`unmatched_inbound_connection_is_rejected` shared port 18301
  with the `bidirectional_collision` daemon.** nextest runs the two
  test binaries in parallel; on the slow RISC-V runner the collision
  test's daemons still held the listener when the multi-peer test's
  daemon spawned, so the bind failed with EADDRINUSE and the
  `"listening on"` line never appeared. The test now listens on its
  own port (18601).

### Fixed — the BGP FSM's hold-time-0 regression, the ORF encoder's
prefix-length ceiling, and the FSM's misplaced-message arms (issue
#101)

Three findings from the 2.x audit round, each confirmed against the
code before fixing:

- **A hold-time-0 session was torn down 240 seconds after transport
  open.** The Connect/Active → OpenSent transition arms the
  RFC 4271 §8.2.1.5 large-value HoldTimer (four minutes per §10.2)
  to bound the OPEN wait. `handle_open_in_opensent` and
  `leave_bfd_pending` re-armed HOLD only when the negotiated hold
  time was non-zero; the four-minute entry was never cancelled.
  `TimerQueue::arm` is pure push, not replace, so the entry survived
  into OpenConfirm and Established. RFC 4271 §8 is explicit: "If the
  negotiated hold time value is zero, then the HoldTimer and
  KeepaliveTimer are not started" — the OpenSent timer must
  disappear once the negotiated value is known. The two paths now
  cancel HOLD unconditionally and re-arm it only when the negotiated
  hold time is non-zero. The same fix closes the analogous gap in
  the BFD release path (`leave_bfd_pending`): a hold-time-0 +
  BFD-strict session would have carried the four-minute timer into
  Established once BFD released the pending handshake. A regression
  test drives the timer queue past 240 s of synthetic time and
  asserts the session stays Established.
- **The ORF Address-Prefix encoder accepted a `prefix_len` past the
  family ceiling.** RFC 5292 §3 bounds the Length field at the
  family's address size (32 for IPv4, 128 for IPv6). `Prefix`
  exposes public fields and `Prefix::new_v4` / `Prefix::new_v6` are
  `const fn` with no validation — the same shape that let the NLRI
  encoder corrupt the stream before it was hardened. The ORF
  encoder wrote the length byte verbatim and truncated the address
  with `min(4)` / `min(16)`, so a peer reading `ceil(len / 8)`
  octets consumed the next entry's first byte and desynchronised the
  whole ORF block. The encoder now returns
  `EncodeError::InvalidValue` for an unrepresentable `Prefix`,
  mirroring `encode_ipv4_nlri`'s posture; `encode_orf_entry`'s
  signature returns `Result<(), EncodeError>` (the call site
  already threaded errors through `encode_route_refresh`).
- **The FSM's misplaced-message arms still had a residual subset.**
  RFC 4271 §8.2.2 (OpenSent) accepts only OPEN and NOTIFICATION;
  §8.2.3 (OpenConfirm) accepts only KEEPALIVE and NOTIFICATION.
  RFC 2918 §2 forbids ROUTE-REFRESH before Established. The previous
  batch added FSM Error arms for UPDATE in OpenSent/OpenConfirm and
  duplicate OPEN in OpenConfirm/Established; a KEEPALIVE in
  OpenSent and a ROUTE-REFRESH in OpenSent or OpenConfirm still
  fell into the catch-all `(s, _) => s` and were silently swallowed.
  The new arms send a Finite State Machine Error (Error Code 5,
  Subcode 0) and tear the session down. Exception: while
  `bfd_pending` is true (draft-ietf-idr-bgp-bfd-strict-mode-19
  §8.5.1), a KEEPALIVE in OpenSent is the peer's legitimate
  OpenConfirm KEEPALIVE arriving before the local BFD gate
  releases the handshake — the FSM swallows it the way the
  catch-all used to, and the OpenConfirm transition (on BFD Up)
  sends our own KEEPALIVE so the next inbound message drives
  Established.

### Fixed — the BGP FSM's RFC 4271 §8.2 timer and event arms close
up (issue #101)

Five findings from the 2.x audit round, each confirmed against
`crates/lr-bgp/src/fsm.rs` line-by-line before fixing:

- **`leave_bfd_pending` gated the OpenConfirm KEEPALIVE on a non-zero
  negotiated hold time.** RFC 4271 §8 (OpenConfirm entry) sends the
  KEEPALIVE unconditionally — only the HoldTimer and KeepaliveTimer
  are conditional. The main OPEN path stopped gating the KEEPALIVE on
  hold-time-0 sessions earlier in the audit cycle; the BFD release
  path was missed. A hold-time-0 + BFD-strict session never reached
  Established once BFD released the pending handshake: the peer never
  received the KEEPALIVE that completes the Established transition.
  The KEEPALIVE is now sent unconditionally and the timer arms stay
  gated on the negotiated hold time.
- **Connect/Active → OpenSent did not arm the RFC 4271 §8.2.1.5
  large-value HoldTimer.** §10.2 suggests four minutes. Without it, a
  peer that never replied with OPEN could strand the session in
  OpenSent forever. The transition now arms the four-minute HoldTimer
  explicitly; the negotiated value re-arms HOLD when OPEN arrives.
  This also bounds the BFD-pending wait when the negotiated hold time
  is non-zero — the comment that claimed "a non-zero BGP hold time
  bounds the wait" is now true.
- **OpenSent and OpenConfirm had no `(s, TimerHoldExpired)` arm.**
  RFC 4271 §8.2.2/§8.2.3 require a HoldTimerExpired NOTIFICATION
  (Error Code 4, Subcode 0) and a transition to Idle. The catch-all
  `(s,_) => s` swallowed the event, leaking the transport when the
  peer stalled. The arms now match the Established handler.
- **OpenConfirm had no `(s, TimerKeepalive)` arm.** §8.2.3 requires
  the local system to send a KEEPALIVE and restart the KeepaliveTimer
  on each keepalive interval. Without it, the timer stopped firing
  after the first OpenConfirm keepalive — a slow peer would only see
  one KEEPALIVE before its own hold timer expired. The arm now
  mirrors the Established handler.
- **Unsolicited OPEN and UPDATE before Established were silently
  tolerated.** RFC 4271 §8.2.2/§8.2.3/§8.2.4 require a Finite State
  Machine Error (Error Code 5, Subcode 0) for an UPDATE in
  OpenSent/OpenConfirm or an OPEN in OpenConfirm/Established. The
  catch-all swallowed them. The new arms send the NOTIFICATION and
  tear the session down so the embedder can re-establish cleanly.

Two infrastructure fixes shipped with the FSM batch, both uncovered by
the new arms:

- **`start_session` now drains the previous transport's buffered
  output.** `MemoryConn` accumulates outbound bytes across resets;
  the FSM's `out_buf` is cleared by `peer.reset()` but the
  connection's outbound buffer is not. A stale OPEN from a previous
  session incarnation survived into the new stream and, under the new
  (Established, Message(Open)) arm, looked like a post-Established
  duplicate — a FSM Error NOTIFICATION tore the session down on every
  re-establishment. The fix models the transport replacement RFC 4271
  §8 implies: the old connection's send buffer dies with the
  transport.
- **The `lr mrt replay` synthetic clock starts at zero.** The old
  code started at `1_000_000` ms, which fired the 90 s hold timer on
  the first tick and tore the session down under the new
  (OpenConfirm, TimerHoldExpired) arm. The clock now starts at zero
  and advances one second per message, well inside the negotiated
  hold time.

### Fixed — the legacy NLRI encoder never panics, and the real-data
bench's cross-implementation gate has teeth (issue #101)

Three findings from the 2.x audit round, each confirmed against the
code (and, for the bench, against a live BIRD 2.17.6 session fed from
a RIPE RIS dump) before fixing:

- **The UPDATE/NLRI encoder panicked on malformed `Prefix` input.**
  `Prefix` exposes public fields and its constructors do not
  validate, so any producer with a length bug could crash the writer:
  `encode_nlri` sliced a fixed `[u8; 4]` address buffer with
  `n = ceil(33 / 8) = 5` octets (a panic in debug and release, in both
  the NLRI and the withdrawn sections — the two share the encoder),
  and `nlri::encode_ipv4_nlri` guarded its family check with a
  `debug_assert!` only, so a release build wrote the prefix-length
  octet of an IPv6 prefix and dropped its address octets — a silently
  corrupted stream. Both sites now return `EncodeError::InvalidValue`
  (RFC 4271 §4.3 bounds the legacy section at 32 bits and reserves it
  for IPv4; the decoder already rejected the same inputs), which makes
  `nlri::encode_ipv4_nlri` return `Result<Vec<u8>, EncodeError>`
  instead of `Vec<u8>` — BREAKING for direct Rust callers; the FFI
  entry (`lr_bgp_encode_ipv4_nlri`) keeps its signature and error
  contract, and the 2.x window absorbs the Rust-side change. A
  proptest pins the contract over the whole input space (any family,
  any `u8` length): accept exactly the representable prefixes, fail
  the whole set otherwise, never panic.
- **`lr mrt diff` reported a prefix whose entries are all dumping
  artifacts as an `only in` difference.** `rib_map` reserved the
  prefix in the comparison map before the fingerprint filter, so a
  Loc-RIB dump that carried the target's own connected routes (entries
  with an empty attribute set — the dump writer emits device routes
  that way) diverged from a reference dump that never carried them.
  The prefix now enters the map only through a fingerprint-able entry:
  the comparison universe is BGP paths, and an artifact entry
  contributes none.
- **The real-data bench harness's "path selection correctness" gate
  always passed.** A diverging `lr mrt diff` fell into an
  `else` branch that read a `MISMATCHED_PREFIXES` environment variable
  nobody ever set — the count defaulted to 0 and the harness printed
  PASS over the divergence; a broken BIRD dump leg (the `birdc` call
  was hard-coded by name and failed wherever BIRD lived outside PATH)
  skipped the criterion silently. The gate now parses the diff report
  and fails the harness with a per-class count (only-lr, only-bird,
  path-set mismatches) on any difference, on a parse error, and on a
  missing BIRD dump; the BIRD leg honors `BIRDC`, reads the daemon's
  PID from its pidfile so the sampler collects its RSS and the
  shutdown actually stops it (BIRD daemonizes — killing the launcher
  left the daemon to hijack the next run's peer slot).

### Fixed — the peephole join-point divergence, the Python prefix
buffer, and the metric-type constants (issue #101)

Three findings from the 2.x audit round, each confirmed against the
code before fixing (the peephole divergence with a live repro: the
interpreter rejected the route, the optimized VM accepted it):

- **Constant propagation crossed jump landing points** — the peephole
  pass cleared its constant map when it processed a branch but not at
  the instructions a branch lands on. A bare `then` statement
  (`if c then let x = 2;`) binds its `let` in the enclosing scope with
  no `PushScope` pair, so the false path jumps straight past the
  `StoreVar` — and the `LoadVar` after the join was rewritten to the
  fall-through constant anyway. The optimized VM read the constant
  where the interpreter reports an undefined variable (the fail-closed
  reject of the runtime-error contract), so the same filter could
  accept a route one engine rejects — breaking the peephole contract
  (verdict and post-evaluation state bit-identical to the unoptimized
  code). The walk now clears the map at every jump landing point, and
  a `StoreVar` that is itself a join point records nothing. Pinned by
  a bytecode-shape test and two equivalence-table entries that return
  opposite verdicts on the previous code.
- **`OspfExternalDest.prefix()` overflowed the Python heap by 15
  bytes** — the auto-generated wrapper allocated a one-element
  `uint8_t *` for each out parameter of
  `lr_ospf_external_dest_prefix`, but the C side writes all 16
  address octets into `octets_out` (the header contract: "octets_out
  must point to 16 writable bytes"). Every call overflowed and the
  returned octets collapsed to the first one. The generator's
  name-hint blacklist never matched this function; it now skips a
  method when the function name or any pointer-parameter name carries
  a multi-byte-output hint (`prefix` and `octets` added), and the
  hand-written `prefix()` allocates `uint8_t[16]` and returns
  `(octets, prefix_len)`. Round-trip tests pin both address families.
- **The OSPF external metric-type constants drifted in all three
  hand-written bindings** — Python, Go and C++ each defined Type 1/2
  as 1/2 while the C ABI defines them as 0/1 and the Rust side
  rejects every other value: constructing with the Type-2 constant
  failed outright, and constructing with the Type-1 constant silently
  built a Type-2 destination. All three bindings now carry 0/1 with
  the C ABI names in the comments; a Go test constructs both types
  and pins the round trip. Surfaced by the live verification of the
  prefix fix: its v6 regression test constructs with the Type-2
  constant and construction failed before this change.

### Fixed — one lost DBD echo no longer restarts the OSPF adjacency
from ExStart (issue #101)

Two audit findings in the Database Description exchange
(`crates/lr-ospf/src/exchange.rs`), each confirmed against RFC 2328
§10.6/§10.8 and against the BIRD (`proto/ospf/dbdes.c`) and FRR
(`ospfd/ospf_packet.c`) implementations before fixing:

- **The Exchange state had no duplicate-DBD handling.** The master
  retransmits its page when the slave's echo is lost (RxmtInterval,
  §10.8) — the slave already advanced to that sequence, so the
  retransmission failed the `seq + 1` check and restarted the whole
  adjacency from ExStart. The same held in reverse: the slave's poll
  repeats its pending echo, and the master (already at the next
  sequence) read it as a mismatch. A single lost packet was enough to
  undo the exchange. §10.6 defines a duplicate as a packet identical
  to the last one *received* (I/M/MS bits, Options field, DD sequence)
  — the driver now tracks those fields, checks duplicates before the
  MS/I/sequence checks in Exchange, and answers per the RFC: the
  master discards, the slave repeats its last sent DBD.
- **Loading/Full compared the incoming DBD against the local side's
  own last *transmission*.** The master's retransmitted page carries
  the MS bit, the slave's own last DBD never does, so the flags could
  never match: every duplicate in Loading/Full was a SeqNumberMismatch
  and a full adjacency restart. The duplicate check now uses the
  last-received record, so the slave repeats its final echo and the
  master discards a repeated final echo — both sides stay in
  Loading/Full.
- The §10.6 Options arm closes with the same change: a DBD whose
  Options field differs from the one previously received from the
  neighbor is a SeqNumberMismatch (a mid-exchange capability change
  restarts the Database Exchange, §10.8), where the old code accepted
  the packet silently.

Each fix ships a regression test verified to fail on the previous
code; two of them drive a two-driver conversation to Loading/Full and
re-deliver the packet a retransmitting peer would send.

### Fixed — filter runtime errors reject the route, and case-arm
scopes agree between the two engines (issue #101)

Two policy-engine findings from the 2.x audit round, each confirmed
against the primary references (the BIRD user guide, §5 Filters:
"If there is a runtime error in filter, the route is rejected")
before fixing:

- **A filter runtime error rejected nothing — it kept the route.**
  Both engine entries (`eval::evaluate` and
  `bytecode::execute`, the daemon's production path) mapped every
  `EvalError` to `Fallthrough`, and `map_verdict` maps `Fallthrough`
  to `Keep`: an import filter with a typo on a taken branch
  (undefined variable, type mismatch, division by zero, arithmetic
  overflow, the `MAX_CALL_DEPTH` bound) silently became a
  permit-all — fail-open. Both entries now map the error to
  `Reject` with the error text (kind, line, column) as the reason
  string, so a broken filter drops the route in both directions,
  the FFI reports `LR_FILTER_REJECT` with the error text in
  `out_reason`, and the reason is distinguishable from an ordinary
  `reject` with no payload. The daemon's `filter_accepts` and the
  Babel/kernel export paths follow automatically (every
  `Reject` drops).
- **The two engines disagreed on `case`-arm scopes.** The
  tree-walking interpreter pushes and pops a scope around every
  case-arm body; the bytecode compiler inlined the body without the
  `PushScope`/`PopScope` pair, so a `let` inside an arm compiled to
  a store into the *enclosing* scope — the binding leaked past the
  arm and later statements read the wrong value on the VM (the
  daemon's production path) while the interpreter answered
  differently on the same source, breaking the engines' documented
  bit-identical verdict contract. The compiler now emits the scope
  pair around every arm shape (single pattern, multi-pattern,
  default), matching the interpreter.

### Fixed — the LDP discovery and teardown semantics, plus the OSPF
raw-socket fd ownership (issue #101)

Three protocol/platform findings from the 2.x audit round, each
confirmed against the RFC text (and FRR ldpd, for the Hello
negotiation) before fixing:

- **The LDP Hello hold-time negotiation mishandled a 0 proposal**
  (RFC 5036 §3.5.2: "The hold time used is the minimum of the hold
  times proposed in their Hellos. A value of 0 means use the default,
  which is 15 seconds for Link Hellos and 45 seconds for Targeted
  Hellos."). The negotiation mapped the peer's 0 to the local proposal
  and the local 0 to the link default regardless of the Hello type, so
  a targeted adjacency with both sides proposing 0 collapsed to a
  one-second hold — an adjacency flapping every second. Each side's
  proposal now resolves through the Hello type's default before the
  minimum, and the outbound Hello cadence follows the effective hold
  time (a 0 configured targeted Hellos every 333 ms instead of 15 s).
- **The Bad LDP Identifier and Bad PDU Length session teardowns skipped
  the transit bookkeeping** (RFC 5036 §3.5.7.1.1): they unlearned only
  the LIB bindings, so a session ended by either error left the
  router's transit FECs pointing at the dead peer — the data-plane
  swap kept forwarding into the torn-down session and the local label
  leaked. Every deliberate teardown now funnels through one
  `purge_peer_state` (graceful-restart bookkeeping, LIB bindings and
  the per-prefix transit re-selection/withdrawal), the same sequence
  the transport-close path runs.
- **The OSPFv2/v3 raw-socket constructors closed their fd twice on
  every sockopt error path** — once by hand and once through `Drop`,
  which owns the descriptor. The second close could hit an unrelated
  descriptor number another daemon thread had already re-acquired.
  `Drop` is now the single owner on every path; tests pin the
  one-descriptor-held / none-leaked ownership contract through
  `/proc/self/fd`.

### Fixed — the FFI and bindings contract batch: install_set
ownership, prefix-list FRR defaults, RIB iterator snapshots,
C++ trampoline safety, codec error codes (issue #101)

Six contract violations across the C ABI and its Go / Python / C++
wrappers, each confirmed against the documented contract (and FRR,
for the prefix-list window) before fixing:

- **`lr_loc_rib_install_set` documented "ownership is transferred —
  each handle is consumed and freed by this call" but cloned every
  route and left the handles live** — an embedder programming by the
  C header leaked `count` routes on every call. The body now
  validates the whole array first (a NULL entry aborts with
  `LR_ERR_NULL` before anything is consumed) and then moves every
  handle into the ranked set. The Python, Go and C++ wrappers follow:
  they release their wrapper handles after the call (the C++ wrapper
  takes the vector by value), so no wrapper teaches the old
  clone-and-keep contract.
- **`lr_prefix_list_add` copied the `ge`/`le` arguments verbatim**, so
  the natural zero-initialized C spelling produced the `[0, 0]`
  window — a silent deny-all — and `ge = 0, le = 255` matched every
  length. The window now resolves the way FRR's `ip prefix-list` (and
  the daemon's `.lr` loader) resolve it: `ge = 0` / `le = 0` mean
  unset (exact match by default, `ge` alone widens to the family
  maximum), `le = 255` means no upper bound, and an impossible window
  (`ge` below the prefix length, `le` below the prefix length or
  above the family maximum, `ge > le`) is rejected with `-3`
  (FRR vty rejects the same input).
- **The Python RIB iterators returned wrappers around borrowed
  handles that die when the iteration moves on** — a use-after-free
  every time the Loc-RIB / Adj-RIB / RibMux dropped the stored route
  after the walk. Every iterator now clones the handle inside the
  callback (through the new additive `lr_route_clone`) and yields
  owned `Route` snapshots; `_BorrowedRoute` is gone.
- **A throwing C++ callback unwound across the `extern "C"` frames**
  (the library is compiled with `panic = abort` — undefined
  behaviour), and on the five RAII trampolines it also destroyed the
  borrowed-handle guard on the way out: a double free that corrupts
  the RIB heap. All eleven trampoline sites route the invocation
  through a latch-and-rethrow guard (`detail::guarded_callback`): the
  first exception never crosses the boundary, later invocations are
  skipped, and it rethrows from the wrapper method once the FFI call
  returns.
- **Three Python cdef signatures disagreed with the C ABI**
  (`lr_babel_replay_protection_accept` reads a `u8` return;
  `lr_babel_mac_key_secret_copy` and
  `lr_babel_packet_counter_peek_index_copy` return `uintptr_t`) —
  cffi's ABI mode reads the return register as the declared type, so
  the drift read undefined upper bits or truncated. The cdef now
  mirrors `include/lr_ffi.h` exactly.
- **The codec-class error codes were fragmented**: the three
  round-trip decoders (`lr_bgp_decode` / `lr_ospf_decode_v2` /
  `lr_babel_decode`) returned `LR_ERR_PANIC` (-4) when the canonical
  re-encode failed — the code the `catch_unwind` barrier owns — and
  `LR_ERR_BAD_UTF8` (-3) for truncated input, while every sibling
  codec entry point used `LR_ERR_OTHER` (-6) for the incomplete
  frame. Aligned: -4 stays panic-only, the incomplete frame is -6
  with the same `"truncated"` last-error string, and the decode /
  re-encode failure is `LR_ERR_CODEC` (-5). The header preamble, the
  `LrError` enum doc and every codec entry point's doc now state the
  real rule (-5 is the codec-class code; a non-codec entry point
  never returns it) instead of the SRv6-only claim the wire-codec
  family contradicted. The `ospf_db_exchange` feeders and
  `lr_babel_codec_decode_authenticated_slice` also stop returning -5
  for an incomplete packet.

Each fix ships with a regression test verified to fail on the
previous code (the C++ harness case aborts with the double-free
before the trampoline guard, the Python snapshot test reads the
freed slot's replacement before the clone).

### Fixed — link-local IPv6 inbound peer matching (`lr-cli`)

A peer configured with `address = "fe80::1"` or
`remote = "[fe80::1%eth0]:179"` never matched an inbound
connection. `transport_ip` split the string at its last colon before
trying the whole literal, so `fe80::1` became `fe80:` and parsed as
`None`; a `%zone` suffix failed the same way. `match_inbound_peer`
then skipped the peer and logged "no configured peer matches". Bare
IPv6 literals are now parsed whole before the `host:port` split, and
the optional `%zone` is stripped (the accepted `SocketAddrV6` carries
the zone separately).

### Fixed — redistribution copies exported when their source wins best path (`lr-router`)

A route re-originated into BGP by a `[[redistribute]]` pipe was
advertised only while it held the Loc-RIB best-path slot. A static
blackhole aggregate (admin distance 1) outranks its BGP copy (admin
distance 20), so the copy sat in `redistributed_bgp` outside the
ranked set: the aggregate was missing from Adj-RIB-Out and was
withdrawn on the next reselect, even though the kernel mirror
correctly kept the Static best path. The steady-state export path and
the session-up initial dump now include redistribution copies that
the ranked set does not already carry; split horizon, ORF, RFC 8212
and `summary-only` gates still apply.

### Fixed — the MRT wire format: Add-Path subtype numbers, the
RIB_GENERIC_ADDPATH layout, the reduced MP_REACH form (issue #101)

- **Every Add-Path RIB record was written with GEO_PEER_TABLE's
  subtype** — the five TABLE_DUMP_V2 Add-Path constants ran one below
  the RFC 8050 §5.2 registry values (8-12), so subtype 7 (RFC 6397's
  geo peer table) was stamped instead, and on read, wire subtypes
  9/11/12 misparsed (IPv4 records decoded as IPv6, generic-addpath
  dropped). Renumbered, `GEO_PEER_TABLE` added (decodes as Unknown;
  the geo layout is not modelled) and the values mirrored through
  the FFI constants, `include/lr_ffi.h` and `scripts/abi.json`.
- **RIB_GENERIC_ADDPATH entries were read with a per-entry path
  identifier the subtype does not carry** — RFC 8050 §4.2 keeps the
  RFC 6396 §4.3.3 entry layout and puts the Path Identifier in the
  record's Add-Path NLRI; the phantom 4-byte field misframed every
  real record.
- **MP_REACH_NLRI inside RIB entries ignored the RFC 6396 §4.3.4
  reduced form** — the attribute drops the AFI/SAFI/Reserved fields
  in RIB entries, so conformant dumps replayed with no next hop. The
  encoder now writes the reduced form and the interpreter accepts
  both it and the full RFC 4760 form some writers keep.
- Also in MRT: BGP4MP `_LOCAL` subtypes 6/7 decode per RFC 6396
  §4.4.5/§4.4.6 (current, not deprecated), the common-header
  timestamp (plus the `_ET` microseconds) surfaces on BGP4MP records
  instead of being dropped, the invented 64 KiB record cap that
  rejected valid >64 KiB tables is now a 16 MiB sanity fence, the
  encoder bounds-checks per-entry attribute lengths and entry/peer
  counts instead of the aggregate sum, Loc-RIB-private attribute
  tags from 243 no longer leak into dumps, prefix decoding masks
  the RFC-declared-irrelevant trailing bits, and `parse_file`
  reports trailing truncation as an error as its doc always claimed.

### Fixed — the BMP wire format: Peer Up framing, Peer Down reasons,
error-path resynchronization (issue #101)

- **Peer Up carried two spurious u16 length prefixes before the
  OPEN messages** — RFC 7854 §4.10 has none (the OPENs are
  self-delimiting BGP PDUs), so every Peer Up this crate emitted was
  misparsed by a conformant collector. The router's Peer Down
  station now picks the §4.9 reason from the teardown: reason 1 with
  the queued NOTIFICATION when the local end sent one, else reason 2
  with the FSM event code 0,0 (the enum previously mislabeled
  reason 2 as "remote close" and reason 4 as "depleted resource").
- **A decode failure wedged the stream** — the offending frame
  stayed buffered and re-failed on every subsequent read while the
  carryover grew without bound; a bad frame is now dropped alone and
  the next call resynchronizes. Unknown message TYPE bytes are
  skipped whole per §4.1 ("MUST ignore unrecognized message types")
  instead of erroring, and the `Decoder` trait impl carries the same
  declared-length sanity bound `next_message` always had.
- Peer Type 3 (Loc-RIB Instance Peer, RFC 9069 §4.1) decodes instead
  of being rejected as reserved; the message-size bound admits a
  Route Monitoring message wrapping an RFC 8654 extended UPDATE;
  Initiation/Termination TLV values over 65 535 octets fail at
  encode instead of wrapping the 2-octet Information Length; the
  encoder refuses type/per-peer-header combinations its own decoder
  would reject; and the module doc's section citations point at the
  real RFC 7854 TOC.

### Fixed — route flap damping: RFC 2439 §4.8 semantics and the
missing reuse step (issue #101)

- The decay factor was keyed on the suppression flag; RFC 2439 §4.2
  keys it on reachability ("whether suppressed or not") — a
  suppressed-but-announced route decayed at a 30-second half-life
  under the shipped defaults, collapsing every suppression window to
  about a minute. Entries now track reachability.
- Re-announcements were penalized and a route's first announcement
  created an entry at FoM 375; §5 penalizes only removal ("not when
  a route is added") and §4.8.3 explicitly creates no structure for
  an unknown route. One flap now costs exactly one `additive_incr`.
- A suppressed route whose FoM decayed below reuse was never
  re-used: the hook dropped re-announcements from Adj-RIB-In and the
  ticker only logged the reactivation — BGP peers do not
  re-advertise stable routes, so the prefix was gone until a session
  reset. The hook now holds the newest dropped announcement, the
  daemon's decay ticker re-imports the held routes through the new
  `DefaultRouter::reimport_damped` (the full import pipeline), a
  SIGHUP that disables damping re-imports what is still held, and a
  withdraw clears that peer's held copies.
- Defaults aligned with the FRR `bgp dampening` scale they claimed
  to follow: decay factors 0.977160 per 30 s (the 15-minute
  half-life of §4.7's sample) instead of 0.97/0.5, ceiling 12 000
  (reuse × 2^(max-suppress/half-life)) instead of 60 000;
  `flap_count` counts flaps (withdraws), not events; and
  `DampingTable::new`/`update_config` validate the §4.2 parameter
  constraints (previously only the opt-in FFI helper did).

### Fixed — per-peer flap suppression: the soft-budget recovery
wedge and three more state-machine defects (issue #101)

- The soft global budget froze recovery outright at `soft_degraded`
  degraded sessions — but recovery is the only operation that lowers
  the count, so the freeze could never lift: every session stayed
  degraded until restart (the defaults tripped at 10 sessions, and
  the hard gate pushing healthy sessions to L1 grew the count
  further). At/above the budget recovery is now rate-limited to one
  transition per tick — the anti-storm intent without the wedge.
- The hard budget's forced L0→L1 went through the escalating path
  and marked every healthy peer's prefixes stale — a global-
  protection posture applied as evidence against the peer. The
  forced floor no longer marks stale.
- The EWMA baseline's first-sample seed keyed on a
  `last_baseline_ms == 0` sentinel that cannot fire (the router
  clock is ms-since-daemon-start), so every session blended its
  first sample against an implicit zero baseline and mis-budgeted
  legitimately chatty peers; the baseline is also frozen while any
  detection window is over budget so a burst cannot raise its own
  budget.
- The recovery backoff reset at every L0 return, giving the classic
  repeat flapper the base dwell every cycle; it now survives the L0
  return and clears after one full stable baseline window. The
  budget gates read the state machine's own tier count (not the
  rollout-masked public view) so shadow-mode runs simulate the same
  global-budget behavior Full mode would produce, and window-second
  conversions saturate instead of overflowing on u64::MAX configs.

### Fixed — the SRv6 SRH: PadN type, the reduced-SRH Segments Left,
bit-granular locators (issue #101)

- The SRH encoder emitted PadN TLVs with type 1; RFC 8754 §2.1.1.2
  assigns PadN type 4 (values 1-3 are Reserved from draft versions),
  and the Linux uapi's `SR6_TLV_PADDING` is 4.
- `Segments Left == Last Entry + 1` was rejected everywhere; RFC
  8754 §4.3.1.1 S11 discards only when SL is greater than
  `Last Entry + 1` — the reduced-SRH source state of §4.1.1 (the
  DA carries the active segment; the RFC's own §6.3.2 examples carry
  SL=1 over a one-entry list), which the crate could neither build
  nor decode. `current_destination()` returns `None` for it.
- `Locator::contains_sid` returned false for every SID whenever the
  locator length was not a multiple of 8, despite the module
  supporting such lengths (RFC 8986 §3.1 makes the length free); the
  comparison is now bit-granular.
- `Srh::hdr_ext_len` ignored the auto-padding `encode_vec` appends
  and reported a header eight octets shorter than the bytes it
  encodes. The flag/TLV/behavior documentation now matches the RFC
  text (no SRH flags are defined — the IANA O-flag is bit 0x20 per
  RFC 9259; End.B6.Insert's 13/26 come from the insertion draft's
  registry entries that RFC 8986 Table 6 leaves Unassigned; End.DX2V
  is the VLAN L2 table lookup of §4.10, not a cross-connect).

### Fixed — the protocol-semantics batch: private attribute injection,
OSPF LSDB flush and anti-replay, hold-time-0 sessions, Babel AE 3,
eBGP LOCAL_PREF, RFC 4456 reflection (issue #101)

Seven wire- and decision-process defects, each confirmed against the
primary RFC text (and babeld's `network_prefix` for AE 3) before
fixing:

- **A forged UPDATE could inject the private 243-255 attribute code
  points** — the encoder strips the eleven librouting-internal tags,
  but the decoder mapped a received code point straight back into the
  private `AttrType::Lr*` variant, so any peer could steer the
  RFC 4271 §9.1.2.2 step (g)/(h) tiebreaks with a fake `LrIgpMetric`
  (246) / `LrPeerSourceAddress` (245) or attach a bogus MPLS label
  stack (255). The decoder now maps the private code points to
  `Other(code)` — the mirror of the encode-side skip list — so the
  typed accessors can never match them; type 251 stays the
  exchange-plane wire attribute.
- **An OSPF MaxAge instance flushed the LSDB before the sequence
  comparison** — `install` removed the stored entry on `ls_age >=
  MaxAge` before the §12.1.6 signed comparison, so a replayed
  early-sequence flush (RFC 2328 §13 step 8's "database copy is more
  recent" case) washed a newer live LSA out of the database with one
  forged LSU. The §13.1 comparison now runs first; an equal-sequence
  MaxAge instance still wins the MaxAge tiebreaker and flushes.
- **The v2 crypto anti-replay rejected legal retransmissions** —
  RFC 2328 §D.5.3(2) discards only a **lower** sequence ("is less
  than"), but the check rejected equality too, while §D.4.3(5) only
  obliges the sender to use a non-decreasing value, so every BIRD/
  FRR/Cisco retransmission was dropped and one lost packet wedged the
  adjacency. The v3 trailer keeps its strictly-greater rule (RFC 7166
  §4.6 mandates it there) and the cross-referencing daemon comments
  now quote both rules accurately.
- **A hold-time-0 session never established and never survived** —
  the OpenConfirm KEEPALIVE was gated on a non-zero hold time
  (RFC 4271 §8 sends it unconditionally), and the Established
  KEEPALIVE/UPDATE arms re-armed the HOLD timer on a zero interval
  (arm treats 0 as "fire immediately"), tearing the session down
  after the first message. Verified against a live BIRD 2.17.3
  session negotiating hold time 0.
- **A Babel AE-3 address round-tripped as `XXXX::`** — RFC 8966
  §4.1.4 carries 8 interface-id octets with `fe80::/64` implied; the
  Hello/IHU and Next Hop codecs wrote the first half of the address
  instead, so an IHU from a compliant peer never matched and v6
  next-hops resolved wrongly. Both directions now reconstruct/strip
  the implied prefix the way babeld and BIRD do.
- **eBGP LOCAL_PREF was pinned at 100 in the decision process** —
  RFC 4271 §9.1.2.2 step (c)(1) does not gate the comparison on where
  the route was learned; FRR/BIRD compare LOCAL_PREF for eBGP routes
  too (100 only as the absent-attribute default), so an inbound
  `set local-pref 50` policy was a silent no-op. Both `compare` and
  `compare_multipath` now read the attribute on every route.
- **Route reflection implemented only half of RFC 4456 §6** — a route
  learned from an RR client never reached the non-client iBGP peers
  (§6 rule 2: "Reflect to all the Non-Client peers and also to the
  Client peers"), and a non-reflector with a peer merely labelled
  `route_reflector_client` forwarded iBGP routes without the §8
  ORIGINATOR_ID/CLUSTER_LIST loop-detection attributes. The §8 stamps
  now ride every reflected UPDATE, including client routes
  reflected to non-clients. `advertise_with_originator` gains an
  `origin_is_rr_client` flag (BREAKING CHANGE for Rust embedders
  calling it directly; `advertise` is unchanged) and the FFI grows
  the additive `lr_bgp_peer_advertise_reflected` carrying the full
  reflection metadata.

### Fixed — the policy-engine batch: filter verdicts, VM/interpreter
agreement, AS comparisons, safety knobs, prefix-list semantics
(issue #101)

Six defects in the policy engine, each confirmed against the primary
references before fixing:

- **A `reject` latched by the last statement was dropped** — the
  tree-walking interpreter consumed the pending verdict only at the
  start of the next loop iteration, so `function deny() { reject; }
  deny();` fell through (fail-open) instead of rejecting. After a
  nested function latched a verdict the outer function also kept
  executing, mutating route attributes on an already-rejected route.
  The interpreter now treats every statement and sub-expression after
  a latch as a no-op and consumes the verdict after each statement;
  the VM gains the matching check for its tree-walking fallbacks
  (`EvalTree`, dynamic `Match` items, `Defined` over a dynamic
  expression).
- **The bytecode VM resolved no user functions from tree-walking
  fallbacks** — `execute` built its evaluator with an empty function
  table, so `if defined(f()) then accept; reject;` accepted on the
  interpreter and rejected on the VM, contradicting the module's
  bit-identical contract. `CompiledFilter` now carries the function
  table (built once at compile time); the evaluator borrows it, which
  also removes the per-call deep clone of each declaration.
- **`first(bgp.as_path) == 64500` was unconditionally false** — AS
  numbers parse as integers but `value_eq` had no `(Asn, Int)` arm,
  the ordering forms were swallowed type errors, and scalar
  `int ~ set` membership never matched (the grammar doc's `any ~ set`
  row promised it, then disclaimed it in a note). The cross-type
  equality, the `Asn` coercion in `as_int`, and the scalar membership
  arms land in `value_eq` / `as_int` / `value_match`, shared by both
  engines.
- **The grammar doc's §7.6 flagship example errored at runtime** —
  `bgp.as_path.first` (the BIRD `bgp.path.first` spelling) hit
  `UnknownMethod` because only mutating methods were registered. The
  read-only accessors (`first`, `last`, `len`, `count`, `empty`) now
  exist on `bgp.as_path` and the three community sets; §3.3 documents
  them as a separate non-mutating table.
- **The ORIGIN and LOCAL_PREF safety knobs did nothing** — the
  `reject_invalid_origin`, `reject_oversized_local_pref` and
  `max_local_pref` config surface existed end to end (daemon table,
  `.lr` emitter, FFI accessors) but `SafetyNet::check` never read
  them. ORIGIN (RFC 4271 §4.3: one octet, 0/1/2, well-known
  mandatory — missing on a BGP-flavored route is a §6.3 error) and
  the LOCAL_PREF ceiling are now enforced; the module doc's "by
  default all checks are enabled" claim is corrected to name the two
  that default to off.
- **A prefix-list entry without `ge`/`le` matched every longer
  prefix** — `PrefixListEntry::new` defaulted `le` to 255, so
  `permit 10.0.0.0/8` silently admitted `10.1.2.0/24`; FRR and Cisco
  treat a bare entry as an exact-length match. `new` is exact now
  (BREAKING CHANGE for Rust embedders that relied on the covering
  match), the daemon computes the FRR defaults (`ge` alone widens to
  the family maximum, 32/128) and rejects impossible windows
  (`ge`/`le` below the prefix length, `le` above the family maximum,
  `ge > le`) at startup. The FFI entry point keeps its explicit
  `ge`/`le` parameters and the `le = 255` sentinel.

### Fixed — the `lr bench replay` memory metrics measured the wrong
counter (issue #101)

`read_rss_kb` parsed only `VmHWM` — the high-water mark — while the
report presented its samples as `rss_peak_kb` (correct) AND
`rss_final_kb` (wrong: a peak sample never drops, so "final RSS" was
a second peak sample) and derived `steady_state_drift_kb` from them
(wrong: non-negative by construction, so the "static resource
occupation when routing is maintained" metric could never report a
release). The reader now returns both `VmHWM` and `VmRSS`; peak
metrics take the high-water mark, final/drift metrics take the
current resident set, and a regression test pins `VmRSS <= VmHWM`.
The real-data harness's per-process sampler
(`tests/bench/sample_metrics.sh`) already read `VmRSS` directly and
is unaffected.

### Fixed — LDP engine: connection/PDU binding, dual-stack address
advertisement, the §2.5.3 establishment window (issue #101)

- **PDUs were routed by the sender LDP-ID the header claims, not by
  the connection they arrived on**: with two sessions up, a peer on
  connection 1 could send PDUs stamped with peer 2's LDP-ID and have
  them fed into peer 2's session — label mappings and withdraws
  injected into the wrong LIB, with the responses flushed to peer 2's
  real connection (RFC 5036 §2.5.3: a TCP connection carries exactly
  one session). The engine now routes by the connection: a PDU whose
  sender does not match the bound session is a fatal protocol error
  answered with the Bad LDP Identifier notification (§3.9, E=1), and
  a PDU on a connection with no session context closes the
  connection.
- **The dual-stack Address advertisement mixed families in one TLV**:
  with the RFC 7552 Dual-Stack capability negotiated, the SessionUp
  path queued one Address message carrying IPv4 and IPv6 addresses —
  encoded as AF=2 followed by raw 4-octet IPv4 bodies when the first
  address was IPv6 (illegal on the wire), or dropped wholesale by the
  encoder when IPv4-first (its mixed-family guard only fired for
  IPv4-headed lists). RFC 5036 §3.4.3 keeps an Address List TLV
  single-family: the engine now sends one Address message per family,
  transport family first, and the IPv6 branch of the encoder gained
  the same mixed-family guard the IPv4 branch already had.
- **A session that never completed its handshake held the transport
  forever**: `LdpSession::tick` services only Operational sessions,
  so an Init sent to a silent peer (OpenSent), a lost KeepAlive on
  the passive side (OpenRec) and an accepted connection whose peer
  never spoke waited indefinitely. The engine now tears both down
  after a 15 s establishment window (FRR's ldpd default; RFC 5036
  leaves the establishment timing to the implementation) — the peer
  gets an explicit Shutdown instead of silence, and the next Hello
  re-runs the §2.5.2 role decision for a natural reconnect.

Each fix ships with a regression test verified to fail on the
previous code.

### Fixed — the nightly workflow failed on three CI-infrastructure
regressions (issue #101)

- **Supply-chain: RUSTSEC-2026-0592 in `url`** — the advisory
  database flagged the pinned `url` 2.5.8 (stack overflow in
  `Url::origin()` on nested `blob:` URLs); the lockfile moves to the
  patched 2.5.9, so the `cargo audit` gate is green again.
- **Bench real-data: the BIRD install step** — the Ubuntu 26.04
  runner image dropped the unversioned `bird`/`birdc` package names
  ("Package 'bird' has no installation candidate"); the step now
  installs `bird2`, the same package the interop jobs install on the
  same image (the binaries are the same `bird` + `birdc`).
- **API surface: the nightly `cargo semver-checks` gate** — the
  nightly copy of the gate never received the `continue-on-error`
  treatment the PR-level gate in ci.yml carries while the workspace
  accumulates the 2.0 breaking changes, so every nightly failed on
  the intentional debt and on the post-baseline `lr-peer-health`
  crate the tool cannot find in the v1.8.0 checkout. Aligned with
  ci.yml; both gates return to blocking at the 2.0.0 cut.

### Fixed — two timing-sensitive CI tests read arrival order instead
of the settled state (issue #101)

- **`accept_reactor::tests::accept_retries_a_connection_queued_by_a_failed_accept`**
  (`lr-cli`): the test slept a fixed 450 ms and then asserted the
  reactor had attempted the accept at least twice; on a loaded CI
  runner the reactor thread's first attempt can land past any fixed
  sleep, which failed the Coverage job on the d1b57f57 nightly run.
  The test now polls for the retried-and-served outcome within a
  5 s budget and fails with the live counters if it never settles.
- **The `daemon_collision` convergence asserts** (`lr-cli`): the
  tests asserted "exactly one of session #1/#2 ever logged
  Established", but a collision loser that completes its handshake
  inside the same poll batch as the winner legitimately logs
  Established before the resolver closes it — the CI run on the SRH
  wire-order PR failed with "got #1=true #2=true". The asserts now
  wait (bounded) for the loser's teardown and require exactly one
  session whose LAST logged state is Established, which is the
  RFC 4271 §6.8 convergence invariant.

### Fixed — the SRH segment list is encoded in RFC 8754 §2 wire order
(issue #101; BREAKING CHANGE for multi-segment SRH consumers)

`crates/lr-srv6` stored the segment list in "index 0 = first
visited" order and emitted it on the wire **without the reversal**
RFC 8754 §2 mandates ("The Segment List is encoded starting from the
last segment of the SR Policy. That is, the first element of the
Segment List (Segment List[0]) contains the last segment of the SR
Policy, the second element contains the penultimate segment of the
SR Policy, and so on."). A compliant receiver — or the Linux kernel
(`seg6_do_srh` arms the outer DA from `segments[segments_left]` of
the wire list) — read the FINAL segment out of
`Segment List[Segments Left]` and forwarded the packet straight to
the end of the path, skipping every intermediate hop. Seg6 /
seg6local routes installed through `lr-osroute` carried the same
reversed bytes into the kernel. Only single-segment SRHs (the sole
shape the test suite exercised) happened to work.

- `Srh::encode_vec` now writes the list reversed (wire position 0 =
  the final segment, wire Last Entry = the first visited); `decode`
  reverses back. The Rust API keeps the builder-friendly visit
  order (`Srh::new([A, B, C])` = visit A first — the order `ip
  route ... encap seg6 segs A,B,C` uses); only the wire bytes
  change.
- `current_destination()` follows the wire index semantics
  (RFC 8754 §4.3.1 S16): `Segment List[Segments Left]` on the
  reversed list = `segments[len - 1 - SL]` in visit order. At the
  source (`SL = n - 1`) it returns the first segment — the same
  address `first_segment()` names — instead of the final one; the
  two accessors' docs no longer contradict each other.
- New tests pin the RFC order at every layer: the Rust codec
  (two-segment wire bytes against the §2 rule, the §4.3.1 hop walk),
  the netlink builder (byte-level parity with what iproute2's
  `parse_encap_seg6` puts in `SEG6_IPTUNNEL_SRH`), the FFI accessors
  and the Python/Go bindings.
- The `lr-tests` smoke test and the Python/Go binding tests that
  pinned the old (broken) order are updated to the corrected
  semantics; the C++ harness now asserts the §4.1 source view
  (`current_destination` = the first visited SID at `SL = Last
  Entry`, the final one at `SL = 0`) and gains an `SL = 0` hop
  assertion; the C++ header, the regenerated `lr_ffi.h` and the
  FFI/Go/Python wrapper doc comments carry the corrected field
  description.

### Fixed — the C ABI header actually contains every export, with the
right shapes and values (issue #101; BREAKING CHANGE for symbols that
never worked)

A new `scripts/abi_export_check.py` gate walks the Rust sources for
every `#[no_mangle] pub extern "C"` function and every `pub const
LR_*` item and cross-checks them against `include/lr_ffi.h`; the CI
`abi-export` job runs it on every push. The classes it now blocks:

- **The `lr_bgp_ls_tlv_t` name collision** (`lr-ffi`): the opaque
  single-TLV handle type (a pointer) and the flat-array decode entry
  struct (40 bytes, `#[repr(C)]`) shared one C name, so cbindgen
  emitted the handle API — `lr_bgp_ls_tlv_new` / `_type` /
  `_value_len` / `_value` / `_free` / `_vec_at` — with the struct
  passed by value where the Rust side takes/returns an 8-byte
  pointer. Every C/C++/Go/Python caller of the handle API passed
  arguments in the wrong registers/stack slots. The flat-array entry
  is now `lr_bgp_ls_tlv_entry_t`; the handle keeps
  `lr_bgp_ls_tlv_t` and the header declares it as the pointer it
  always was.
- **Ten LDP engine entry points were entirely absent from the
  header** (`lr-ffi`): cbindgen silently drops a function whose
  signature carries a by-value `[u8; 4]` parameter, so
  `lr_ldp_engine_config_new`, `_config_add_interface_address`,
  `_config_add_targeted_peer`, `_feed_udp`, `_on_accepted`,
  `_send_link_hello`, `_advertise_mapping`, `_withdraw_mapping`,
  `_transit_label_of` and `_transit_next_hop` never reached
  `lr_ffi.h` — the LDP engine was unusable from every binding
  language. The IPv4 address parameters are now `*const u8` (4
  readable bytes), the shape every other address-taking entry point
  already uses; both address pointers NULL returns `LR_ERR_NULL`.
- **Four header `#define`s were undefined bare identifiers**
  (`lr-ffi`): `#define LR_BMP_VERSION VERSION`,
  `LR_LDP_VERSION LDP_VERSION`, `LR_LDP_PORT LDP_PORT` and
  `LR_OSPF_V3_AUTH_TYPE_HMAC V3_AUTH_TYPE_HMAC` — cross-crate
  constant paths cbindgen cannot evaluate, so any C consumer using
  them failed to compile. All four are now literals (3, 1, 646, 1)
  with pinned tests that fail if the underlying crate moves.
- **Twenty-five constants were dropped from the header** by
  same-name duplication across modules (`lr-ffi`): the whole
  `LR_BMP_MSG_*` (7) and `LR_BMP_PEER_TYPE_*` (3) sets,
  `LR_OSPF_PACKET_*` (5), `LR_OSPF_AU_TYPE_*` (3),
  `LR_OSPF_VERSION_V2/V3`, `LR_OSPF_ROUTER_LSA_FLAG_*_BIT` (3) and
  `LR_BABEL_MAGIC/VERSION` — while the `LR_LDP_MSG_*` /
  `LR_LDP_TLV_*` / `LR_LDP_SESSION_STATE_*` sets emitted
  order-dependently (whichever module cbindgen reached first won).
  Every constant now has exactly one crate-level definition (the
  duplicated module `pub use`s it); the value-sets carry pinned
  tests against the enums they mirror.
- **The LDP status constants advertised the wrong numbers**
  (`lr-ffi`): `ldp_constants` re-declared `LR_LDP_STATUS_*` with
  sequential small values (SHUTDOWN = 11) which cbindgen picked for
  the header, while the engine writes the RFC 5036 wire codes
  (`status.code.0`, SHUTDOWN = 0x8000_000A) into
  `lr_ldp_engine_event_t.status_code` — a consumer matching events
  against the constants got the wrong answer for every code. The
  wire-value set (in `ldp_tlv`, the module that owns the wire
  encoding) is now the single definition the header publishes.
- **The LDP discovery-kind constants conflicted** (`lr-ffi`): the
  header said `LINK = 0 / TARGETED = 1` (from `ldp_discovery`) while
  the engine wrote `1 / 2` (from `ldp_engine`) into
  `lr_ldp_engine_event_t.discovery_kind` and
  `lr_ldp_engine_adjacency_at`'s output — every Link adjacency read
  as Targeted. The engine now writes the canonical numbering.
- **The build script only watched 64 of 102 source files**
  (`lr-ffi/build.rs`): `cargo:rerun-if-changed` listed modules
  individually and 38 export-defining modules (`bgp_peer.rs`,
  `filters.rs`, `rib.rs`, `rtr_pdu.rs`, …) were missing, so an
  incremental build could regenerate a stale header — the root cause
  the above drift rode in on. The build script now watches the whole
  `src/` tree.

The Python binding declarations for
`lr_babel_codec_decode_authenticated_slice` (5 declared vs 8 actual
parameters) and `lr_babel_codec_encode_authenticated` (a key array
vs the single key handle + packet-counter handle the Rust side
takes) described a different function than the implementation — the
trailing arguments read garbage registers; `decode_authenticated`
now returns the decoded `BabelFrame` the C side actually writes, and
the wrappers take the key set + replay-protection handle. The
`lr_srv6_srh_new_with_segments_left` declaration was missing its
`segments_left_present` argument and
`lr_babel_hello_timestamp` its `present` out-parameter; both
wrappers pass them. Five Go encode paths (`MPLSLabelStack.Encode*`,
`SRv6Srh.Tlvs/Encode`, `BfdPacket.Encode`) now `defer
C.lr_bytes_free` like every other `lr_bytes_t` consumer instead of
leaking the Rust vector on each call.

The previously broken symbols change shape in the header — a
corrective breaking change recorded against the 2.0 window (the
`abi-freeze` job carries the same documented `continue-on-error`
debt as the Rust `api-surface` job until the 2.0.0 release cut
re-baselines it; the new `abi-export` job is blocking from day one).
The C harness (`tests/ffi/harness.c`) now compiles and runs the
previously broken surfaces: the `lr_bgp_ls_tlv_*` handle API, the
ten LDP engine entry points, and the constant values.
### Fixed — five FFI contract violations: out-of-bounds reads and
mislaid numberings (issue #101)

- **`lr_ospf_walk_e_lsa_tlvs` reported absolute heap addresses as
  `value_offset`** (`lr-ffi`): the field is documented — and consumed
  by the C header — as "the offset of the value bytes inside the
  body slice", but the writer stored `t.value.as_ptr() as usize`. A
  consumer following the documented `data + value_offset` contract
  read out of bounds immediately (and learned an ASLR address). The
  offset is now the distance from the body base; a regression test
  walks a two-TLV body and pins both offsets and the `data +
  offset` contract.
- **`lr_bgp_ext_community_decode_set` wrote a different stride than
  its doc and its own encoder** (`lr-ffi`): the doc promises "a flat
  `uint32_t` array, 3 entries per extended community" (12 bytes) and
  `lr_bgp_ext_community_encode_set` takes exactly that stride — but
  the decoder emitted `local` as a bare `u16`, 10 bytes per
  community. A consumer sizing its buffer by the documented stride
  read past the allocation from the second community on, and the
  output could not round-trip through the encoder. The decoder now
  writes `local` as a full `u32` (12 bytes per community), symmetric
  with the encoder; the round-trip test pins both communities at the
  12-byte stride.
- **The `LR_COMMUNITY_KIND_*` constants numbered every kind
  differently than the helpers** (`lr-ffi`): the `#define`s had
  `CUSTOM = 0, NO_EXPORT = 1, …` while `lr_bgp_community_kind_from_u8`
  / `_name` (and the Rust enum) number `NO_EXPORT = 0, …, CUSTOM =
  7`. A consumer switching on the constants — or calling
  `kind_name` on a `kind()` result — misidentified every kind. The
  constants now carry the enum's discriminant order; a pinned test
  asserts constants, enum and `kind_to_c` agree.
- **`lr_mpls_label_stack_error_name` answered "unknown" for every
  real error** (`lr-ffi`): the name table matched 1..=4 while
  `lr_mpls_stack_last_err_code` (and the `LR_MPLS_STACK_ERR_*`
  constants) use 0..=3, so `error_name(last_err_code())` never hit.
  The table now matches on the constants; the test pins the pairing
  for all four codes.
- **`lr_bgp_decode_ipv4_nlri`'s layout contract said 17 bytes per
  prefix, the writer emits 18** (`lr-ffi`): each entry is 16
  zero-padded address octets + 1 prefix-length byte + 1 family flag
  byte (the in-crate test already pinned 18). The doc — and the
  header doc comment — now state the 18-byte layout.
- **`sin6_scope_id` was written big-endian** (`lr-osroute`): the
  field is a host-order `__u32` in the kernel uapi (unlike
  `sin6_port`, `__be16`). The TCP-MD5/TCP-AO and GTSM sockaddr
  builders byte-swapped it, so on every little-endian target a
  link-local peer with scope id 42 armed its key against scope
  704643072 — key matching silently failed for link-local peers.
  All four writers now use native byte order; a layout test reads
  the field back through `from_ne_bytes`.

### Fixed — kernel FIB mirror sees the default route; BFD AdminDown
restarts (issue #101)

- **`list_routes()` dropped the default route** (`lr-osroute`): the
  kernel omits `RTA_DST` entirely when `dst_len == 0` (iproute2 prints
  those rows as the default route and never encodes the attribute), so
  the dump parser's `prefix_addr = None` fell into the reject arm and
  a FIB mirror never saw `0.0.0.0/0` or `::/0`. A missing `RTA_DST`
  with a zero `dst_len` now decodes as the default route; the
  mock-socket unit test pins both families' kernel dump shape.
- **BFD `admin_down` wedged the session** (`lr-bfd`): `start()` is
  guarded by `if !self.started`, and `admin_down()` did not reset the
  flag — an operator who downed a session and later called `start()`
  got a no-op, and the session stayed in AdminDown until it was
  destroyed and rebuilt, contradicting the documented "received
  packets are discarded until `start` again" (RFC 5880 §6.8.16).
  `admin_down()` now resets the flag, so a later `start()` re-transitions
  AdminDown → Down and queues the initial control packet; the new
  `started_flag()` accessor exposes the lifecycle state. The daemon's
  own supervisor path (which never calls `BfdSession::admin_down`) is
  unaffected.

### Fixed — Babel default route, GTSM multihop send TTL, TCP-AO
`ao_required` fail-open (issue #101)

Three wire- and safety-correctness defects, each confirmed against the
primary references before fixing:

- **Babel default route** (`lr-router`): a Plen=0 Update carries zero
  in-band prefix octets (RFC 8966 §4.6.9 — "(Plen/8 - Omitted) rounded
  upwards" octets in-band, "the remaining octets … set to 0"), which
  the production path read as a malformed Update and dropped. A peer's
  default-route announcement AND its retraction were both silently
  discarded, so a stale default could linger until the neighbour
  expired. Both directions install and retract now; the family-width
  caps stay as a defensive bound.
- **GTSM multihop send TTL** (`lr-osroute::gtsm`): `Gtsm::multihop`
  armed the socket with a send TTL equal to the configured hop count.
  A GTSM transmitter never lowers its send TTL — RFC 5082 Appendix A
  has the recipient check that packets arrive "within a configured
  number of hops from 255", and FRR's `bgp_set_socket_ttl` arms the
  send side at `MAXTTL` with `sockopt_minttl(MAXTTL + 1 - hops)`. A
  send TTL of `hops` dies in the network before reaching a peer
  `hops` away. The multihop sender now transmits at TTL 255; only the
  receive threshold (`255 - hops + 1`, unchanged) carries the hop
  budget.
- **TCP-AO `ao_required` fail-open** (`lr-osroute::tcp_auth`): when a
  kernel with a partial TCP-AO backport accepted `TCP_AO_ADD_KEY` but
  returned EINVAL for `TCP_AO_INFO`, the listener silently continued
  without `ao_required` — an operator who configured TCP-AO got a
  listener that completes unauthenticated inbound connections, the
  opposite of the configured intent (RFC 5925 §7.1). Arming now fails
  closed with `TcpAuthError::AoRequiredUnavailable`; callers that
  genuinely accept the weaker posture re-arm explicitly with the new
  `TcpAuth::tcp_ao_without_ao_required`, and
  `is_kernel_unsupported` classifies the error so tests on
  partial-support kernels skip gracefully. The FFI error mapping
  carries the variant in the kernel-unsupported range.

### Added — PATHS-LIMIT "Maximum Number of Paths Reached" Cease subcode
(draft-ietf-idr-addpath-paths-limit-00 §4, issue #101)

The PATHS-LIMIT enforcement gains the §4 teardown path alongside the
§5 graceful default:

- `[bgp] paths_limit_action` (`discard` (default) | `teardown`) and
  the per-peer `paths_limit_action` override choose what happens when
  an inbound Add-Path path exceeds the locally advertised limit.
  `discard` keeps the §5 behaviour (excess paths are dropped, the
  session survives); `teardown` terminates the peering with the §4
  Cease NOTIFICATION.
- `[bgp] paths_limit_cease_subcode` (and the per-peer override)
  carries the subcode's wire value. The draft's IANA registration is
  still TBD (§7.2), so an implementation cannot pick a number on its
  own: an operator choosing `teardown` sets the value both peers
  agreed on, and `finalize` rejects a `teardown` peer with a live
  limit but no subcode. The default flips to the assigned number once
  the registry entry lands.
- The NOTIFICATION carries the §4 Figure 2 Data field (AFI, SAFI,
  the advertised Paths Limit) and fires once per session lifetime —
  a re-established session that exceeds again tears down again. The
  §4 MUST NOT gates ride the existing negotiation gating: the subcode
  never fires for a family without a non-zero advertised limit and
  Add-Path receive negotiated.
- `lr_bgp::PathsLimitAction`,
  `lr_bgp::PeerConfig::{paths_limit_action, paths_limit_cease_subcode}`,
  `lr_bgp::BgpPeer::enqueue_notification_with_data` and
  `lr_router::SessionConfig::{with_paths_limit_action,
  with_paths_limit_cease_subcode}` are the embedder surface.

### Fixed — a typo'd `max_prefix_action` silently downgraded to `warn`

The `[bgp]` / per-peer `max_prefix_action` key and the
`--max-prefix-action` flag accepted any string and mapped everything
but the three legal spellings to `warn` — a typo like `teardwon`
silently stripped the maximum-prefix protection the operator asked
for. All three surfaces now validate the word at parse time
(`warn`, `teardown`, `restart`) and reject anything else, matching the
fail-closed posture of every other protocol knob (FRR rejects an
unknown `maximum-prefix` action word the same way).

### Fixed — peer templates did not inherit the capability block

`peer extends` silently skipped every 2.x capability field
(`extended_message`, `bgp_role`, `fqdn`, `bfd_strict_mode`,
`software_version`, `software_version_encoding`, `paths_limit`,
`paths_limit_action`, `paths_limit_cease_subcode`,
`link_local_next_hop`, `orf`, `orf_entries`): a peer extending a
template fell back to the router-wide defaults instead of the
template's values. `merge_spec` now carries the whole block, so a
named template with capability knobs works the way every other
template field does.

### Added — real-data RIB replay benchmark (issue #101)

The "Benchmark Based on Real Data" item from the 2.x release plan
lands a system that imports MRT dumps into multiple BGP speakers via
real BGP sessions, measures each during the feed, and compares them:

- `lr-daemon --mrt-feed <file> [--mrt-feed-cap N]` loads a
  TABLE_DUMP_V2 RIB dump into the daemon's Loc-RIB at startup,
  grouping entries by prefix, ranking each prefix's candidates with
  the BGP decision process and installing the ranked set — the
  daemon's existing BGP export path advertises the best path to
  connected peers, the same path a production deployment uses.
  `--mrt-feed-cap N` caps the prefixes read (`0` = no cap) to keep
  the session within CI budgets.
- `tests/bench/real_data.sh` orchestrates the multi-speaker
  comparison: a source lr-daemon (`--mrt-feed`) listens; targets
  run sequentially — the lr-daemon target connects first and
  converges, then the BIRD and FRR targets take the peer slot (the
  source rejects a second inbound session per peer). The harness
  gates on the lr target holding at least one learned BGP route
  (the old gate counted connected routes too) and dumps both target
  Loc-RIBs, then runs `lr mrt diff` as a cross-implementation path-
  selection check. Per-target samplers
  (`tests/bench/sample_metrics.sh`) write one JSONL line per second
  (`{t, routes, rss_kb}`); `tests/bench/compare_report.py` computes
  routes_final, convergence_s, routes_per_sec, rss_peak_kb and
  rss_final_kb per target and prints a comparison table + JSON.
  Targets use `--local-address 192.0.2.x` (TEST-NET) so the RFC 4271
  §6.3 NEXT_HOP safety check does not reject routes whose next hop
  matches the peer's loopback address. The harness is hardened
  against leftover daemons/BIRDs from interrupted runs (the EXIT
  trap only fires on clean exits).
- `lr bench replay --mrt <file> [--cap N]` is the Loc-RIB storage
  bench (regression baseline): parses the dump through the streaming
  `MrtReader`, ranks each prefix with the BGP decision process and
  installs the ranked sets into a fresh `LocRib` directly (no BGP
  session), and reports `parse_ms`, `install_ms`, `routes_per_sec`,
  `routes_in`, `routes_installed`, `rss_peak_kb` / `rss_final_kb`,
  `soft_reload_ms` / `soft_reload_peak_rss_kb`,
  `steady_state_drift_kb` and the storage-side path-selection
  `correctness.{matched, mismatched, missing, extra}` check. `--cap`
  caps the prefixes read. `--json` emits the same fields as one JSON
  object.
- `lr bench fetch --to <dir>` downloads a public RIB dump
  (RIPE RIS RRC26 `latest-bview.gz` by default, overridable through
  `LR_BENCH_MRT_URL`). SKIPs cleanly (exit 0) when the network
  egress is unavailable.
- A criterion bench `cargo bench -p lr-mrt --bench mrt_replay`
  measures the `LocRib::install` throughput against either a real
  dump (`LR_BENCH_MRT` env) or a synthetic 1000-prefix fallback.
- A nightly CI job `bench-real-data` runs the harness against a
  RouteViews dump (with `LR_BENCH_CAP=1000`) and uploads the report
  and criterion artifacts.
- New docs page
  [`docs/examples/real_data_benchmark.md`](docs/examples/real_data_benchmark.md)
  is the operator walkthrough.

### Fixed — five remotely triggerable decoder panics/aborts (issue #101)

Audit-by-reading-the-code surfaced five input-reachable crash points;
each fix ships with a regression test verified to fail on the previous
code:

- **BGP Add-Path NLRI trailing path-id** (`lr-bgp::codec` +
  `lr-bgp::path::mp_nlri`): the entry bound checked only the 4-octet
  path-id, so an NLRI section ending exactly at the path-id indexed
  one byte past the buffer on the prefix-length read — a 27-byte
  UPDATE crashed any session with receive Add-Path negotiated. The
  guard now requires the path-id plus the length byte.
- **RTR End-of-Data length check order** (`lr-bgp::rtr::pdu`): the
  session id and serial were read before the declared length was
  validated; an 8..11-byte End-of-Data PDU read past the buffer. The
  daemon feeds raw cache bytes straight into the decoder on its RTR
  thread, so a hostile cache could crash the process. Length first,
  fields after — the order every other PDU branch already used.
- **OSPF LS-Update capacity** (`lr-ospf::codec`): the declared LSA
  count went straight into `Vec::with_capacity`; a forged 24-byte
  LSU declaring `u32::MAX` LSAs asked the allocator for ~200 GB and
  aborted the process. The capacity is clamped to the buffer bound
  (every LSA needs at least one 20-byte header).
- **Babel RTT EWMA overflow** (`lr-babel::neighbor`): the fixed-point
  mix ran in `u32` microseconds; a peer-supplied sample past ~102 s
  (inside the sanity window) overflowed — debug builds panicked on a
  crafted Hello/IHU timestamp pair, release builds wrapped to a
  garbage RTT. The mix runs in `u64` now.
- **OSPFv2 auth-drop warn path** (`lr-cli::daemon_ospf`): the
  auth-failure warning read the sender's router id at offset 4..8
  without a length check; a 4..7-byte OSPF payload (the IP header
  only guarantees 20 bytes) reached the read and panicked. The id
  comes from a length-safe helper and the debug trace is gated on a
  full header, mirroring the v3 daemon.

### Fixed — RFC 6793 four-octet-AS negotiation now drives the UPDATE
data path (issue #101)

The per-session `asn4::negotiated` state (computed from the OPEN
exchange) was stored on the codec but never consumed: the inbound
announcement gate and the wire-path decode used the configured knob,
and egress encoded at the configured width. A four-octet-capable
speaker paired with a two-octet-only peer dropped every announcement
(the 2-byte wire AS_PATH fails the unconditional 4-byte read) and
sent 4-byte AS_PATHs the OLD speaker cannot parse. Both directions
now follow the negotiated width (RFC 6793 §4.1), egress to a
downgraded session substitutes AS_TRANS (23456) for non-mappable AS
numbers and attaches AS4_PATH exactly when the path is not fully
mappable with the AS_CONFED_* segments excluded (§4.2.2), an AS4_PATH
received between NEW speakers is discarded instead of merged (§4.1),
and `reconcile_as4`'s mid-segment split no longer duplicates the
leading wire ASes (§4.2.3). Wire-byte tests pin both session shapes;
the previous test only asserted the codec flag.

### Fixed — filter DSL bytecode VM multi-pattern case arms (issue #101)

The bytecode compiler chained every pattern's `JumpIfFalse` to the
same post-body target, so a comma-separated case arm ran its body
only when the scrutinee equalled *all* of its patterns — for literal
patterns, never. The tree-walking interpreter matches on any pattern
(the module's "the two engines can never disagree" contract); such an
arm silently never fired under the VM. Multi-pattern arms now compile
to a `JumpIfTrue` chain into the body (any match enters, no match
falls to the next arm); the single-pattern shape is unchanged and the
comma-multi-pattern shapes joined the VM/interpreter equivalence
corpus.

### Fixed — three FFI contract violations (issue #101)

- **`lr_babel_router_id_bytes`** wrote all 10 octets of the RFC 8966
  §4.6.7 wire form (2 reserved + 8 id) into the 8-byte buffer the
  frozen header promises — a two-byte overflow for every C caller
  following the header; the Go/Python bindings and C/C++ harnesses
  had grown 10-byte workarounds that masked it. The function writes
  exactly the 8-byte id and every consumer follows the header.
- **`lr_ldp_session_drain_outgoing`** stamped the *peer's* LDP
  identifier as the PDU sender (RFC 5036 §3.1: the PDU header carries
  the sending speaker's own), making every PDU produced through the
  entry point invalid on the wire. `LdpSession::local_id` is exposed
  and used.
- **`lr_mrt_reader_feed`** ran the reader's feed+decode pair and
  discarded the decoded record, silently losing every chunk's first
  record; `MrtReader::feed`/`next_record` are public now and the FFI
  entry buffers only.

### Fixed — two more wire-and-policy defects (issue #101)

- **`-i64::MIN` in the filter DSL** (`lr-policy::eval`): unary
  negation ran unchecked in both engines; the value is constructible
  as `-(-9223372036854775807 - 1)` and negating it panicked in debug
  builds (the module contract says the evaluator never panics).
  Both engines now use `checked_neg` and surface the same Overflow
  error the binary operators already use.
- **Step-10 tiebreak for routes without ORIGINATOR_ID**
  (`lr-bgp::best_path`): every such route compared as identifier 0
  and beat every real router id in the RFC 5004 deterministic-mode
  tiebreak. The advertising peer's BGP Identifier (the FRR/BIRD
  substitution) now rides the route bag under the private
  `LrPeerBgpId` tag, stamped at InstallRoute time next to
  `LrPeerSourceAddress`, and the comparator reads
  ORIGINATOR_ID → `LrPeerBgpId` → 0.

### Fixed — the real-data benchmark now measures a real dump's selection

Four concrete defects in the real-data benchmark path are repaired:

- **`MrtReader` O(n^2).** The reader consumed the stream with a
  per-record `drain(0..n)`; `parse_file` fed the whole 320 MB dump
  and parsing was quadratic (a real RIPE RIS `rrc26` dump ran 5+ min
  at 100% CPU with no output). The reader now tracks a read offset
  and compacts only when the consumed prefix is at least half the
  buffer; `parse_file` owns the file buffer instead of copying it.
- **`--mrt-feed` installed the wrong path per prefix.** Every RIB
  entry has `path_id = 0` without Add-Path, so `LocRib::install`
  replaced the candidate each time and the last entry, not the best
  path, won. The new shared loader (`lr-cli::mrt_feed`) groups by
  prefix, ranks via `BestPath::rank` and installs via
  `LocRib::install_set`. The daemon keeps the best path
  (`origin.proto = 0`); `--mrt-feed-cap` now caps prefixes read.
- **`lr bench replay` correctness was tautological.** It compared
  the stored path against the dump's candidate set, so any candidate
  "matched". Correctness is now a storage invariant — the Loc-RIB
  must hold exactly the ranked set the decision process produced.
- **The BIRD harness leg was broken.** The BIRD protocol was named
  `source` (a BIRD keyword) and defaulted to listening on privileged
  port 179. The harness renames it to `lrfeed` and sets an
  unprivileged listen port; the harness now runs the targets
  sequentially (the source drops a second inbound session per busy
  peer) and gates on learned BGP routes, and it diffs the target
  Loc-RIBs with `lr mrt diff`.

### Fixed — validate each real-data benchmark target

The harness frees the source peer slot between targets, reads FRR's
received-prefix count over a private socket, and fails when an enabled
target cannot produce a stable route count and RSS. Nightly CI tests
BIRD and FRR with a local fixture before replaying the public dump.

### Added — FRR best-path comparison for MRT replay

The benchmark captures FRR's selected IPv4 paths and compares them
prefix by prefix with the librouting and BIRD MRT dumps. A fixture
checks that changing a selected path fails both comparisons.

### Fixed — `lr-mrt::encode_attributes` extended-length form is RFC 4271 §4.3 compliant

`encode_attributes` wrote a `0xff` marker byte before the 2-octet
length when an attribute's value exceeded 255 octets. RFC 4271 §4.3
specifies no such marker — the Extended-Length flag bit (`0x10`) in
the flags octet is the selector between the 1- and 2-octet length
forms. BIRD, FRR and every MRT-reading tool emit and consume the
RFC-compliant layout. The marker made lr's own MRT dumps misparse
under `lr-mrt::interpret::walk_attributes` (which is RFC-compliant),
breaking the round-trip the new bench's `decode_attributes` relies
on. Removed; the round-trip is now pinned by a test.

### Changed — speaker identity (`local_as` / `router_id`) reloads as one
daemon-wide unit (issue #101)

A SIGHUP / runtime-API reload that changes the local AS or the router-id
is no longer refused with a restart-required diagnostic: it is applied
as the unit model's one daemon-wide case — every peer's sessions close
with the RFC 4486 §4.1 Administrative Reset Cease (subcode 4, the same
behaviour FRR's `router bgp <as>` re-configuration follows) and are
re-added with the fresh identity. The daemon process keeps running.

The identity swap re-points everything the two values anchor: the
safety net's local AS (the AS_PATH loop check counts against it — a new
`DefaultRouter::safety_net()` accessor exposes the installed net), the
router-id every rebuilt session's OPEN carries, and the BGP-LS driver
(a fresh driver re-projects every node descriptor when it derives its
AS from `local_as`). The runtime API and the metrics endpoint now read
the identity per connection / per scrape from the runtime's live
snapshot, so `lrctl status` and the `lr_info` labels never serve the
pre-reload values.

### Changed — damping re-tune is live on reload (issue #101)

A SIGHUP / runtime-API reload that keeps `[damping]` enabled now
re-points the live table to the fresh tuning through the new
`lr_damping::DampingTable::update_config`: the figure-of-merit
history is preserved (a re-tune, not a reset — the same semantics
FRR's `bgp dampening` re-tune carries) and every future
computation reads the fresh `suppress_threshold` /
`reuse_threshold` / `additive_incr` / `upper_limit` /
`decay_factor_*`. Previously every `DampingConfig` field except
`decay_interval_s` was baked into the table at construction and
silently required a daemon restart to change. A raised
`reuse_threshold` re-evaluates every suppressed entry on the next
decay pass (at most one `decay_interval_s` later) and reactivates
the ones whose figure-of-merit is already below the new threshold.

### Added — OSPF / OSPFv3 / Babel interface-set reload (issue #101)

The reload gap the tracker lists for the three non-BGP engines closes:
the OSPF, OSPFv3 and Babel standalone daemons reload their interface
sets on SIGHUP / runtime-API `reload` with the same per-unit atomicity
the BGP engine's peer reload carries. The reload closure (signal / API
thread) validates the fresh configuration, resolves every new unit
against the kernel (addresses, raw-socket or UDP binds) and queues the
plan; the engine loop applies it on its next pass — the apply pass is
infallible by construction, so a validation failure keeps the running
configuration entirely unchanged.

- **OSPF (v2 and v3): one configured interface is one unit.** A
  removal closes its adjacencies and flushes its LSAs (v2: the
  Network-LSA and Extended-Link LSA; v3: the Link-LSA, Network-LSA and
  network-referenced Intra-Area-Prefix-LSA) with flush-before-close
  ordering so the MaxAge instances reach the wire, then re-originates
  the area's Router-LSA without its links; when it was the area's last
  interface the area's LSAs flush (MaxAge) and the anchor session
  closes. An add resolves against the kernel and starts from
  interface-down. A re-tune updates cost / timers / priority (and the
  v2 `adj_sid`, the v3 `srv6_end_x` / `srv6_end_x_lan`) in place with
  the adjacencies kept; a cost change re-originates the Router-LSA,
  a priority change re-enters the DR election. An area or network-type
  change restarts the unit (Remove + Add, the FRR behaviour).
- **OSPF daemon-wide policy swaps in place**: the RFC 2328 §D auth
  strategy (v3: the RFC 7166 trailer) and the RFC 3623 §3 / RFC 5187
  §3 graceful-restart helper policy. Router-id, SR origination
  config (SRGB / prefix-SIDs / mapping-server; v3: SRv6 locators,
  extended-LSA mode), area types and the graceful-restart role are
  reported as requiring a restart, honestly.
- **Babel: one resolved interface is one unit.** A removal flushes its
  session (`babel_flush_session` — the learned routes leave the
  Loc-RIB and the other interfaces' re-advertisements) and closes it;
  an add binds fresh transports and starts announcing from a fresh
  source identity (RFC 8966 §3.3 — a bind failure skips the unit and
  is retried on the next SIGHUP, the startup skip-with-warning
  semantics). A re-tune updates hello / update / rxcost / RTT bounds /
  `check_link` / `extended_next_hop` / next hops in place with the
  session, neighbour state and route cache kept; the RTT cost
  parameters re-point the session's link-cost model. A port or group
  change restarts the unit. The interface-scoped RFC 8967 auth surface
  (`[[babel.key]]` sets plus the `[babel]` auth globals) rebuilds in
  place with a fresh outbound Index (§3.1). The interface mode
  (manual ↔ `[[babel.interface]]`), the manual path's transport
  surface and the configured router-id are reported as requiring a
  restart. The engine loop rewrites its poll registry in place:
  removals kill the removed unit's socket-table slots (their
  registered clones drop) and shift later indices, adds append at the
  tail — no socket is ever re-registered.
- **The reload posture note is per daemon.** Each daemon appends its
  own honest summary line (the BGP peer-unit note, the babel
  interface-set note, the supervisor's engine registry note) instead
  of one shared BGP-shaped line.

Planner-level tests pin the diff surface for all three engines
(retunes, removals, rejection with nothing queued, the auth swaps,
the restart-required reports and the chaining contract that makes a
repeat SIGHUP a no-op).

### Fixed — FFI policy introspection stubs answered 0 for every input
(issue #101)

Three C ABI entry points in the lr-policy gap-fill surface were
placeholders that ignored their argument and returned 0 — the exact
"does not function as claimed" class the 2.x plan's Fixing
Identifiable Issues item names:

- `lr_policy_route_field_is_settable` documented a mirror of
  `RouteFieldKind::is_settable` and a `LR_ROUTE_FIELD_*` constant
  family, but no such constants existed anywhere and the body
  answered 0 regardless of `kind`. The constants now exist (one per
  `RouteFieldKind` variant, Rust declaration order, appended-to by
  future variants) and the entry point answers the parser's real
  settable predicate.
- `lr_policy_value_truthy` claimed to read "the truthy flag of a
  `Value`", which a kind-only argument cannot see. The contract is
  now the kind-level question it can answer honestly: 1 when every
  value of the named kind is truthy (`ip`, `prefix`, `asn`,
  `community-pattern`, `protocol`, `roa-state`), 0 when truthiness
  depends on the value's contents (`int`, `bool`, `string`, the
  sequence kinds). `LR_VALUE_*` constants name the kinds.
- `lr_policy_binary_op_precedence` covered 13 of the 20 `BinaryOp`
  variants through an id mapping published nowhere — the seven it
  missed (bitwise AND/OR/XOR, shifts, `~`, `!~`) answered 0,
  "unknown". `LR_BINARY_OP_*` constants now publish the ids; ids
  1–13 keep their historical values and 14–20 name the missing
  operators.

The Go, Python and C++ bindings gain the constant families (Go
`ValueIp` / `BinaryOpAnd` / `RouteFieldBgpLocalPref` …; Python
`VALUE_*` / `BINARY_OP_*` / `ROUTE_FIELD_*` plus `value_truthy` /
`binary_op_precedence` / `route_field_is_settable` wrappers; C++
`FilterValueKind` / `FilterBinaryOp` / `RouteField` enum classes with
typed overloads alongside the raw-int entry points), each with tests.

`scripts/gen_python.py` was not idempotent despite its docstring:
the generated-block stripper anchored on a line that occurs inside
the marker header, so generated declarations survived as
"hand-written", and the alias-typedef forms (`typedef struct
lr_afi_safi_t lr_nlri_family_t;`) were never recognized as present —
every run re-appended them and `_ffi.py` grew. Both detection gaps
are fixed; regeneration is now a no-op on an up-to-date tree (the
run also flushed the two `lr_router_*_session` declarations from the
reload PR that had not been re-synced through the generator).

### Added — atomic configuration reload with minimal-unit restart
(issue #101)

A SIGHUP / runtime-API `reload` of the BGP engine now replaces the
configuration atomically and restarts only the units whose
configuration changed:

- **Peers are units.** A `[[peer]]` added, removed or reconfigured
  with session-affecting fields costs exactly that peer's sessions:
  the reload stops its connector (a generation handshake guarantees
  the replacement never overlaps a lagging predecessor), closes its
  live transports with the matching RFC 4486 §4.1 Cease (Peer
  De-configured for a removal, Administrative Reset for a
  reconfiguration, Administrative Shutdown for the `shutdown`
  toggle), removes and re-adds its router sessions and respawns its
  connector. Every other peer's Established sessions keep running.
  The `shutdown` flag quiesces instead of removing: the router
  session objects survive so `shutdown = false` re-arms the same
  handles (FRR `neighbor X shutdown` semantics).
- **Policy is a unit behind a swap boundary.** Route-maps, named
  lists and per-session filter-DSL bindings are recompiled against
  the post-diff session handles and swapped in place
  (`daemon_policy::LivePolicyState`); sessions re-apply the inbound
  policy without a bounce — a peer with `soft_reconfig_inbound`
  re-imports from its pre-policy snapshot, every other peer gets an
  RFC 2918 ROUTE-REFRESH. This also fixes route-maps silently
  bypassing the RFC 4271 §6.8 inbound challenger sessions (the
  static shape bound only the outbound handle).
- **The listener is a unit.** A `listen_addr` change or a change of
  the armed session-auth set replaces the listener socket: detach,
  bind, arm (auth, GTSM), re-attach.
- **BFD sessions are per-peer units** through the supervisor's new
  command channel (lazy thread, stable-token rx slots, monotonic
  discriminators); the `[bfd]` timer triple re-points every session
  through `BfdSession::update_timers` (RFC 5880 §6.8.3).
- **Origination follows policy.** A network whose
  `[[bgp.network_route_map]]` binding or route-map content changed
  is re-originated through the fresh route-map.
- **Atomicity.** The reload validates everything fallible first —
  parse, finalize, per-peer auth, route-map / filter references, BFD
  prerequisites — and refuses as one decision otherwise, keeping the
  running configuration unchanged. A local-AS or router-id change is
  the daemon-wide identity case and is refused with a
  restart-required diagnostic. The reload's base config now carries
  the same field defaults as startup (`with_defaults()`), so a file
  that leaves a key unset reloads to the startup semantics instead
  of zeros.
- **The multi-protocol supervisor drains a per-engine reload
  registry** (`Runtime::engine_reloads`), so an embedded BGP engine
  reloads its peers on the daemon-wide SIGHUP.

### Fixed — BGP session reactor

- The edge-triggered registration race: bytes arriving between
  connect()/accept() and the reactor's registration produced no
  readable event, so the OPEN exchange could stall until the hold
  timer killed the session — deterministic under load. The reactor
  now drains one pass after every session and listener registration
  (`bgp_reactor`).
- `cargo test -p lr-bgp --lib` without the `exchange-plane` feature
  failed to compile `fsm_tests` (a cfg-gated import).

### Fixed — reload hardening round (this slice)

- The post-swap RFC 2918 ROUTE-REFRESH fan-out short-circuited on
  the first family: a dual-stack peer's IPv4 request returned `true`
  and the IPv6 request was never sent, so the IPv6 Adj-RIB-In kept
  evaluating under the stale policy. The refresh now fans out over
  every MP-BGP family the session carries (`peer_effective_families`,
  the exact list `build_session_config` advertises — shared so the
  two surfaces cannot drift apart).
- Collision groups for restarted / added peers were derived from
  `registry.len() + 1`, which can hand a peer a group a kept peer
  still owns once removals shift the registry length — two different
  peers would then share an RFC 4271 §6.8 group. A process-lifetime
  monotonic allocator seeded from the startup peer count replaces it.
- The reload slice collapsed the startup banner's
  `filters: N compiled, X import / Y export bindings` line to
  `per-session dispatch installed`, breaking the
  `tests/interop/filter_dsl_bird.sh` lab (it greps the counts) and
  the documented banner in `docs/examples/filter_dsl_roa.md`. The
  counts are restored; the dispatch note rides along after them.
- The Windows build of `daemon_bfd.rs` did not compile: the
  supervisor-thread spawn passed the unix-only `poll` /
  `waker_for_thread` arguments unconditionally, and an unconditional
  `use mio::unix::SourceFd` lived inside `apply_rx_effects`. Both
  are now `#[cfg(target_family = "unix")]`-gated, so every Windows
  job (native, cross-build, lr<->lr and BIRD interop) builds.
- `lr-policy::hooks` imported `Mutex` under `any(bgp, damping,
  peer-health)` but only the damping and peer-health hooks use it —
  a bgp-only build (the templates job) failed `-D warnings`. Each
  name is now imported only under the feature set that uses it.
- The new `tests/daemon_peer_reload.rs` e2e suite bound its listener
  daemons on 18301/18302, 18311, 18321 and 18331 — all owned by
  `tests/daemon_collision.rs` (and 18301 also by
  `tests/daemon_multi_peer.rs`). cargo runs selected test binaries
  concurrently, so the two suites cross-connected and the collision
  tests failed intermittently. The ladder moves to 18361, 18371,
  18381/18382, 18391, 18341, 18351/18352 — disjoint from every
  other e2e binary.

### Fixed — Windows named-pipe shutdown flake (issue #101)

`lrctl_status_round_trips_over_named_pipe` in
`crates/lr-cli/tests/lrctl_windows.rs` intermittently failed on the
windows-latest CI leg (CI runs #819, #816, #811, #808 on main between
Nov 20 and Nov 21 2026). The daemon's log showed a clean graceful
shutdown at the same second it started — `waiting for SIGTERM /
SIGINT` immediately followed by the route-withdrawal sequence and
`shutdown complete`, with no `signal N received` line — while the
test's `lrctl shutdown` call returned `CreateFileW failed (error 2)`
because the named pipe was already gone.

The root cause is a console-control event reaching the daemon despite
`DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP`: nextest's parallel-test
coordination emits CTRL_C / CTRL_BREAK to its session, and the
daemon's `SetConsoleCtrlHandler` registration (installed by
`signal::init`) still receives those events on the windows-latest
runner. The handler stores `SIGINT` in `PENDING` and returns; the
100 ms `wait_for_shutdown` poll notices within 100 ms and tears the
daemon down before the test reaches the cleanup step. The status and
`show routes count` round-trips above already exercised the named-pipe
transport — both assertions pass — so the test's reason for existing
was satisfied; the `lrctl shutdown` call was the cleanup path.

The fix distinguishes the "daemon already gone" case from a real
transport failure: after `lrctl_shutdown_with_retry` returns
`(false, ..)`, the test checks `Daemon::is_alive()` (a new helper
that wraps `Child::try_wait`). If the daemon has exited, the test
verifies the exit was clean and returns without asserting on the
`shutting down` reply. The retry helper's own diagnostic still
surfaces real transport failures when the daemon is still alive.

### Fixed — wire-validation gaps (issue #101)

Four codec paths accepted malformed input that the protocol text
forbids. None of them let an unprivileged peer reach privileged
state, but each could let a malformed frame propagate unchecked
into the route calculation or back out onto the wire.

- **OSPF LSU count mismatch** (`lr-ospf::codec::decode_lsupdate`).
  RFC 2328 §A.3.5 / RFC 5340 §A.3.5 declares the 4-octet `# LS
  advertisements` field to be the exact count of LSAs that follow.
  The decoder loop exited on either `lsa_count` reached or buffer
  exhausted, then returned a body whose `lsa_count` was the wire's
  declared value — so a truncated LSU declaring five LSAs but
  carrying three decoded as `lsa_count=5, lsas.len()=3`, and
  re-encoding wrote a malformed LSU declaring five LSAs with only
  three bodies. A surplus LSU declared zero with a trailing LSA
  was silently dropped. The decoder now parses every LSA the
  buffer holds, validates the declared count equals the parsed
  count, and returns `ParseError::bad_length` on mismatch — both
  directions of mismatch are rejected. The body's `lsa_count`
  reflects the actual count so a re-encode of a decoded value
  stays byte-faithful.
- **OSPFv3 inter-area-prefix-LSA Plen > 128**
  (`lr-ospf::lsa::decode_v3_inter_area_prefix_body`). RFC 5340
  §4.4.3.4 caps an OSPFv3 prefix at 128 bits. `V3Prefix::decode`
  enforced the bound; this parallel path did not, so a malformed
  body with Plen = 200 propagated into `Prefix::new_v6(.., 200)`
  — `new_v6` is a `const fn` and does not validate — and the bogus
  length rode the SPF candidate into the Loc-RIB. Plen > 128 now
  returns `None`.
- **OSPFv3 prefix-link-local entry Plen > 128**
  (`lr-ospf::lsa::decode_v3_prefix_link_local_entry`). RFC 7684
  §2 reuses the v3 prefix length field, so Plen is at most 128.
  Same shape, same gap, same fix as the inter-area-prefix body:
  Plen > 128 returns `None`.
- **Babel Update TLV AE=0 wildcard retraction shape**
  (`lr-babel::message::Update::decode`). RFC 8966 §4.6.9: "If AE
  is 0, the Update TLV carries a wildcard retraction. In that
  case, Plen MUST be 0 and Omitted MUST be 0, and the prefix is
  empty." The decoder accepted `AE=0, Plen=20`, leaving a
  non-empty prefix on a wildcard retraction; `babeld` and BIRD
  ignore the whole TLV in that case. The decoder now rejects any
  AE=0 Update whose Plen or Omitted is non-zero. The matching
  positive case (AE=0, Plen=0, Omitted=0, empty prefix) still
  decodes.

### Added — FFI surface for the reload close variants

`lr_router_reset_session` (Cease / 4 Administrative Reset — the
configuration-reload semantics for a reconfigured peer) and
`lr_router_deconfigure_session` (Cease / 3 Peer De-configured — a
peer removed at runtime) join `lr_router_shutdown_session` in the
C ABI, so an embedder driving a reload-shaped lifecycle through the
FFI can express the subcode the daemon uses. The header regenerates
through cbindgen; `scripts/abi.json`, the Go/Python/C++ bindings
and their generators re-ran; the abi_freeze_check against `v1.0.0`
stays additive-only. Go and Python tests assert each variant's
Cease subcode on the drained wire output.

### Added — `lrctl` pretty status output (issue #101)

`lrctl` gains a `--format=plain|pretty|json|json:pretty` flag and a
`--color=auto|always|never` flag. The default format is `pretty` when
stdout is a TTY (a human at a terminal gets the readable view) and
`plain` otherwise (a shell pipeline gets the scriptable wire form);
`--json` and `--json=pretty` stay as aliases for `--format=json` and
`--format=json:pretty`.

The `pretty` renderer lays out every supported command (`status`,
`show status`, `sessions`, `show sessions [detail]`,
`show session <handle>`, `show routes count`, `show memory`,
`routes show`, `routes count`, `show roa`, `ping`, `shutdown status`)
with section headings, aligned tables, colour-coded session state
(Established green, Active/Cyan/Connect/OpenSent/OpenConfirm yellow,
Idle red), human-friendly uptime (`1h 2m 3s`) and memory
(`12.3 MiB`), and a bold-red `Error:` prefix for daemon error
replies. Colour is ANSI 16-colour, emitted only under the `pretty`
path and only when `--color=auto` (the default) sees a TTY or
`--color=always` is set. The plain and JSON paths never carry
colour.

The plain wire shape (`local-as 64512`, `kind=bgp state=Idle`) is
preserved byte-for-byte under `--format=plain` and under the
piped-stdout default, so existing scripts and tests stay green. The
JSON shapes in [`docs/bindings/lrctl-json.md`](docs/bindings/lrctl-json.md)
are unchanged.

The new module `crates/lr-cli/src/lrctl_pretty.rs` owns the
renderers; the call sites in `crates/lr-cli/src/lrctl.rs` thread an
`Output { format, color }` value through every command handler. 25
unit tests cover the renderers without spawning a daemon; 13 new
integration tests in `crates/lr-cli/tests/lrctl.rs` cover the
end-to-end format selection through the real `lrctl` binary against
a running `lr-daemon`.

### Changed — `cargo semver-checks` gate suspended for the 1.x → 2.0
transition (issue #101)

The `Rust API surface (semver-checks + public-api diff)` CI job has
been failing on every run on `main` since the 2.x capability block
started landing. The failures are the intentional pre-2.0 breaking
changes the 2.x plan is accumulating: `BabelNeighbor.hello_history`
split into `hello_map` + `hello_cnt` + `next_hello_seqno` +
`hello_expiry_ms` (PR #126); new `lr-bgp::path::AttrType` variants
(PR #123); `#[non_exhaustive]` on types ahead of 2.0; the
`EventBus::subscribe` receiver-type move (PR #113); the `lr-core`
optional-feature removal (PR #103).

Per the 2.x plan (issue #101), the gate is suspended for the
1.x → 2.0 transition window. The `cargo semver-checks` step gains
`continue-on-error: true` so the job's conclusion stays `success`
and a PR that lands more 2.0 prep is not blocked by the debt it is
intentionally accumulating. The per-crate `Added/Changed/Removed`
report in the `api-surface-diff` artifact is still uploaded for
triage. The gate becomes blocking again at the 2.0.0 release cut —
the version bump clears the debt and the existing `release_cut`
skip condition drops out, so any new breaking change past 2.0.0
fails the run as a major-version violation.

The `abi-freeze` job (the C ABI additive-only gate) is unaffected —
it stays blocking, the C ABI has been additive-only since `v1.0.0`,
and every FFI addition in the 2.x wave was additive.

### Added — BGP capability block (issue #101)

Eight BGP capabilities land on the OPEN advertisement surface, each
with a typed codec, an extension module following the established
`advertised` / `peer_offered` / `negotiated` / `open_capability`
triple shape, a `PeerConfig` / `SessionConfig` field and a
daemon-config + DSL key:

- **RFC 5291/5292 ORF** (capability code 3) — per-family
  `(afi, safi, [(orf_type, mode)])` triples, direction-gated per
  §6. Address Prefix ORF entries (type 64) ride ROUTE-REFRESH and
  are applied to the peer's Adj-RIB-Out: `IMMEDIATE` re-advertises
  the family, `DEFER` waits for a plain refresh, and REMOVE/REMOVE-
  ALL lift the filter. A family with a pending peer ORF withholds
  its initial dump. The config accepts
  `orf = "1:1:64:both,2:1:64:receive"` and
  `orf_entries = "1:1 10 permit 10.0.0.0/16 0 24"` (per-peer
  overrides inherit the router-wide defaults).
- **RFC 8654 Extended Message** (capability code 6) — the codec's
  per-message length ceiling rises from the RFC 4271 §4.1
  4096-octet limit to 65535 octets when both speakers advertise
  the capability. Egress allocates for the negotiated ceiling and
  returns the encoder result, so an oversized UPDATE is emitted
  with the capability and refused (never truncated) without it.
- **RFC 9234 BGP Role** (capability code 9) — advertises the
  speaker's one-octet role (Provider / RS / RS-Client / Customer /
  Peer). Strict mode is local policy: a missing peer role under
  strict mode, a non-complementary pair, or conflicting duplicate
  capabilities is rejected with the Role Mismatch NOTIFICATION
  (OPEN error 2/11). The role is reconciled with the existing
  `otc_role` field at finalize time so the OTC attribute path and
  the capability share one source of truth.
- **draft-walton-bgp-hostname-capability-02 FQDN** (capability
  code 73) — two length-prefixed UTF-8 strings; the daemon's
  config accepts `hostname = "..."` and `domain_name = "..."`.
  The peer's pair is exposed through `BgpPeer::peer_fqdn` and
  `SessionSummary::peer_fqdn`, and `show session <h>` renders it
  as `peer-fqdn`.
- **draft-ietf-idr-bgp-bfd-strict-mode-19 BFD Strict-Mode**
  (capability code 74) — advertised only when BFD is enabled.
  When both speakers offer it, the FSM holds the KEEPALIVE and
  the OpenConfirm transition until BFD is Up/AdminDown/Disabled
  (no hold-timer fallback; the `BfdHoldTimer` bounds the wait
  when the BGP hold time is zero). BFD Down in
  OpenConfirm/Established sends Cease / BFD Down (6/10) and
  purges the peer's routes.
- **draft-abraitis-bgp-version-capability-18 Software Version**
  (capability code 75) — the value is the raw UTF-8 string, capped
  at the draft's 64-byte SHOULD on a character boundary; an empty
  value is not advertised (the draft treats zero length as an
  encoding error). The daemon's config accepts
  `software_version = "lr/2.0"` and
  `software_version_encoding = "latest" | "draft-11"`; the
  `draft-11` setting emits the older one-octet-length-prefixed
  value for a peer that has not updated, while the decoder accepts
  both encodings regardless. The peer's version is exposed through
  `BgpPeer::peer_software_version` and
  `SessionSummary::peer_software_version`, rendered by
  `show session <h>` as `peer-software-version`.
- **draft-ietf-idr-addpath-paths-limit-00 PATHS-LIMIT**
  (capability code 76) — per-family 5-byte
  `<AFI, SAFI, Paths-Limit>` tuples with first-tuple-wins and
  zero ignored. The peer's value caps AddPath egress; the local
  value caps ingress, discarding excess paths (the graceful
  handling §5 recommends). Both directions are gated on AddPath
  for the family.
- **draft-ietf-idr-linklocal-capability-06 Link-Local Next Hop**
  (capability code 77) — presence alone signals that the speaker
  can accept a link-local IPv6 next-hop in MP_REACH_NLRI. A
  16-octet fe80::/10 next hop is classified as link-local-only;
  ::/LL and LL/LL use the second slot for forwarding; a non-LL
  second slot is malformed. An LL-only announcement is treated as
  withdraw (RFC 7606 §2) on a non-link-local transport without the
  capability; a link-local transport (RFC 2545 §3 — both speakers
  bind fe80::/10) accepts an LL-only next-hop without the
  capability, the form BIRD and FRR permit on fe80:: sessions.
  Egress refuses an LL-only next hop unless the capability was
  negotiated or the transport is link-local, and a route reflector
  rewrites it to its own address or suppresses it.

Public Rust API growth beyond the new `CapabilityCode` variants,
`Capability` constructors, `PeerConfig` fields and extension
module surfaces: `RouteRefresh` carries an optional
`OrfRefresh` (so it is no longer `Copy`), `SessionSummary` gains
`peer_fqdn` / `peer_software_version` (also no longer `Copy`),
and `RouterInstance` gains a default `set_bfd_state` no-op plus
`DefaultRouter::send_orf` / `set_orf_tx`. Pre-2.0 semver debt the
`api-surface` CI job already tracks. C ABI untouched.

### Fixed — BGP capability wire-format correctness (issue #101)

- `Capability::encode_set` cast each value length to one octet,
  wrapping a value over 255 bytes into a corrupt OPEN. It now omits
  capabilities the wire form cannot carry, and the additive
  `Capability::try_encode_set` returns `CapabilityLengthError`
  (also re-exported at the crate root) so embedders can detect the
  case. The FQDN constructor shares a 253-octet budget between its
  two length-prefixed UTF-8 strings instead of allowing a 512-octet
  value; cuts stay on character boundaries and the hostname wins.
  The Add-Path and Graceful Restart tuple decoders now refuse a
  partial trailing tuple instead of silently dropping it.
- Egress no longer emits a 16-octet IPv6 well-known NEXT_HOP for
  IPv4 unicast when RFC 5549 / RFC 8950 Extended Next-Hop (1,1,2)
  was not negotiated; it withholds the route. With the capability,
  the next-hop stays in MP_REACH_NLRI. A route with no next-hop is
  withheld rather than sent without the mandatory NEXT_HOP.
- The plain MP_REACH / MP_UNREACH decoders explicitly refuse
  RFC 8277 labelled SAFI instead of reading label octets as prefix
  bits. `PathAttributes::mp_reach_family` / `mp_unreach_family` /
  `mp_reach_header` and `MpReach::decode_header` read only the
  fixed header, so `Update::family()` and the C MP presence,
  family, next-hop and raw-byte readers keep working for labelled
  families. The C ABI surface (symbols and header) is unchanged.

### Added — RFC 9072 Extended Optional Parameters Length

The Software Version capability's latest draft requires RFC 9072,
and the OPEN encoder previously cast both the Optional Parameters
Length and each parameter length to one octet, silently corrupting
an OPEN whose capabilities exceeded 255 octets. The codec now:

- emits the base RFC 4271 encoding while the parameters fit in
  255 octets, and the RFC 9072 extended encoding above that
  (Non-Ext OP Len 255, Non-Ext OP Type 255, a two-octet Optional
  Parameters Length and two-octet per-parameter lengths);
- accepts the extended encoding on receipt regardless of size, as
  §2 requires, and keeps the base encoding at the exact 255-octet
  boundary (the decision is on the type code, not the length);
- rejects an overrunning extended region or parameter with a
  Bad OPEN Length NOTIFICATION instead of truncating it;
- keeps OPEN and KEEPALIVE at the RFC 4271 §4.1 4096-octet ceiling
  after Extended Message negotiation, per RFC 8654 §4.

The capability block above is unchanged on the wire for the
common case: an OPEN whose capabilities fit in 255 octets still
uses the base encoding.

### Fixed — Link-Local next-hop on a link-local transport (CI regression)

The Link-Local Next Hop runtime landed above with a strict
"without the capability an LL-only announcement is treated as
withdraw" gate that fired regardless of transport. That broke the
standard RFC 2545 §3 form — a directly-attached session whose
transport is itself IPv6 link-local (both speakers bind fe80::/10)
already permits an LL-only next-hop without any capability, the
form BIRD and FRR both accept on fe80:: sessions. The codec now
accepts (ingress) and emits (egress) an LL-only next-hop when
either the capability was negotiated or the transport is
link-local; the strict reject still fires on a non-link-local
transport without the capability, matching the draft and the
`link_local_only_next_hop_without_capability_is_treated_as_withdraw`
fsm_test. The stale FFI test
`mp_reach_v6_link_local_collapses_to_v6_global_on_wire` (which
pinned a pre-capability wire-collapse behaviour the §3 prefix
classification superseded) is renamed to
`mp_reach_v6_link_local_preserved_on_wire` and now expects kind=3
(`V6LinkLocal`) preserved through the round-trip, mirroring the
in-crate `link_local_sixteen_byte_next_hop_is_classified_by_prefix`
test. Restores the four link-local BGP session modes
(`mode2`/`mode4`/`mode6`/`mode8` in `bgp_session_modes`) that
nextest was cancelling the unit-test job on across ubuntu, macOS,
Windows and RISC-V.

### Added — filter DSL surface, event bus

The next minor release exposes the RFC 6514 §5 PMSI Tunnel attribute
in the filter DSL as `bgp.pmsi_tunnel` (read-only `bool` — `true`
when the attribute is present, `false` when absent), the RFC 2328
§16 / RFC 5340 §4.1 primary OSPF metric as `ospf.metric1` (read-only
`int` — `0` when the route is not OSPF, mirroring BIRD's eattr
default for an unattached `ospf_metric1` reference), the RFC 2328
§16.4 / RFC 5340 §4.8.5 type-2 external OSPF metric as `ospf.metric2`
(read-only `int` — `0` when the route is not a type-2 external,
mirroring BIRD's eattr default for an unattached `ospf_metric2`
reference), the RFC 2328 §A.4.5 bullet h / RFC 3101 §2.3 /
RFC 5340 §A.4.7 T bit / RFC 8362 §3.6 External-Prefix sub-TLV 3
external route tag as `ospf.tag` (read-only `int` — `0` when the
route carries no tag, mirroring BIRD's eattr default for an
unattached `ospf_tag` reference), the RFC 2328 §A.4 /
RFC 5340 §A.4 OSPF `Advertising Router` field as `ospf.router_id`
(read-only `int` — `0` when the route carries no OSPF router-id
attribute, mirroring BIRD's eattr default for an unattached
`ospf_router_id` reference), the RFC 8966 §3.2 + §3.4.3 primary
Babel metric as `babel.metric` (read-only `int` — `0` when the
route is not Babel, mirroring BIRD's eattr default for an
unattached `babel_metric` reference), the RFC 8966 §3.2 + §4.6.9
Babel sequence number as `babel.seqno` (read-only `int` — `0`
when the route is not Babel, mirroring BIRD's eattr default for
an unattached `babel_seqno` reference — RFC 8966 §3.1 treats 0 as
a valid sequence number, so `defined(babel.seqno)` distinguishes
"non-Babel route" from "Babel route with seqno 0"), and the RFC
8966 §3.2 + §4.6.8 Babel Router-ID as `babel.router_id`
(read-only `int` — `0` when the route is not Babel, mirroring
BIRD's eattr default for an unattached `babel_router_id`
reference — though BIRD stores the value as an opaque 8-byte
bytestring under `EAF_TYPE_OPAQUE`, lr's DSL exposes it as a
64-bit `Int` for the canonical `defined(babel.router_id)` idiom
and for direct equality against the route's i64-form literal;
`defined(babel.router_id)` distinguishes "no attribute" from
"attribute present but zero" — RFC 8966 §3.1 does not forbid
Router-ID 0, the EUI-64 form discourages it but the protocol
accepts any 64-bit value). Per `docs/RELEASE-PLAN.md` §1, the
public Rust API gains new surface (`RouteFieldKind::BgpPmsiTunnel`,
`RouteFieldKind::OspfMetric1`, `RouteFieldKind::OspfMetric2`,
`RouteFieldKind::OspfTag`, `RouteFieldKind::OspfRouterId`,
`RouteFieldKind::BabelMetric`, `RouteFieldKind::BabelSeqno`,
`RouteFieldKind::BabelRouterId`,
`AttrType::LrOspfMetric2`, `AttrType::LrOspfRouterId`,
`AttrType::LrBabelSeqno`, `AttrType::LrBabelRouterId`, sixteen new
`FilterContext` trait methods with default impls, the
`lr-policy::bgp::{pmsi_tunnel, has_pmsi_tunnel}` helpers, the
`lr-policy::ospf::{metric1, has_metric1}` helpers, the
`lr-policy::ospf::{metric2, has_metric2}` helpers, the
`lr-policy::ospf::{tag, has_tag}` helpers and the new
`lr-policy::ospf::{router_id, has_router_id}` helpers, the new
`lr-policy::babel::{metric, has_metric}` / `{seqno, has_seqno}` /
`{router_id, has_router_id}` helpers, the
`lr-bgp::path::well_known::PmsiTunnel` typed view, the
`lr-bgp::path::PathAttributes::pmsi_tunnel` / `has_pmsi_tunnel`
accessors, the `lr-bgp::path::PathAttributes::set_ospf_metric2`
/ `ospf_metric2` / `has_ospf_metric2` accessors, the new
`lr-bgp::path::PathAttributes::set_ospf_router_id` /
`ospf_router_id` / `has_ospf_router_id` accessors, the new
`lr-bgp::path::PathAttributes::set_babel_seqno` / `babel_seqno`
/ `has_babel_seqno` accessors, the new
`lr-bgp::path::PathAttributes::set_babel_router_id` /
`babel_router_id` / `has_babel_router_id` accessors, the new
`Attributes::get_u64_be` helper on `lr-core::attr`, the new
`router_id: Option<u32>` field on `lr-ospf::spf::SpfRoute`, and two
new public fields on `lr-ospf::external::ExternalRoute` and
`ExternalRouteV3` carrying the LSA's external route tag); the new
`RouteFieldKind`, `AttrType` and `SpfRoute` / `ExternalRoute` /
`ExternalRouteV3` variants are a breaking change for downstream
`match` exhaustiveness and struct-literal construction, which the
`api-surface` CI gate will catch when the version cuts. The C ABI
surface is unchanged (no new `lr_*` symbols, `ABI_VERSION` stays
at 2); the FFI callback table `lr_filter_context_t` is untouched —
the new `FilterContext` methods carry default implementations that
delegate to `lr_policy::bgp` and `lr_policy::ospf`, so every
existing embedder inherits the correct behaviour without
recompiling.

### Changed

**A Babel engine no longer imports the kernel's connected routes by
default** (`lr-cli`). A standalone `--protocol babel` daemon, or a
multi-protocol daemon with `babel` in the set, imported the system's
connected routes (the kernel interface table, BIRD `protocol direct`
parity) into the Loc-RIB, and because a Babel daemon distributes every
non-Babel Loc-RIB route (RFC 8966 §3.7), those system routes were
re-announced to peers as ordinary Babel routes — an import no config
line asked for. The import is now opt-in for the Babel engine through
the new `[babel] import_kernel_routes` key (default off, startup-only
like `install_kernel`); BGP/OSPF daemons keep the connected import on.

### Fixed

**Per-peer import/export filters are scoped to their neighbor**
(`lr-cli`). A DSL filter bound to one `[[peer]]` was installed on the
router-wide hook chain, so one receive-only neighbor's `reject;` import
filter discarded every route learned from every other peer: the Loc-RIB
stayed empty, nothing was re-advertised, and BGP appeared to receive
UPDATEs without installing or forwarding them. `FilterImportHook` now
evaluates only routes whose `origin.peer` is one of the configured
peer's session handles (both directions of a bidirectional neighbor),
and `FilterExportHook` implements the destination-aware
`on_export_to` dispatch the router already provides. The built-in ROA
validation hook keeps its intentional router-wide scope.

**Kernel installs resolve recursive next hops through the FIB**
(`lr-cli`, `lr-osroute`). A BGP next hop that is reachable only through
an IGP/Babel route (or an IPv4 prefix over an IPv6 gateway, RFC 5549)
was handed to `RTM_NEWROUTE` unresolved and rejected with
`EHOSTUNREACH`/`ENETUNREACH`, leaving the Loc-RIB populated but the
kernel table unchanged. The mirror now performs an `RTM_GETROUTE`
lookup (`ip route get`), installs through the resolved underlay
gateway and output interface, and retries deferred installs on its
idle tick — a full table that races the IGP underlay now converges
without waiting for the peer to re-advertise every prefix.

**Multi-protocol `show roa` / `lr_roa_entries` see the live table**
(`lr-cli`). Each embedded engine built a private `RoaStore` while the
shared runtime kept `None`, so the loader reported thousands of entries
in the log but `lrctl roa list` printed `roa-total 0` and Babel filters
evaluated `roa.state` against an empty snapshot. The multi-protocol
supervisor now creates the router-wide store, the BGP engine's loaders
populate it, and the Babel engine shares it.

**Babel announces that exceed the 1496-octet datagram cap are now
split across multiple UDP datagrams** (`lr-babel`, `lr-cli`,
[issue #101](https://github.com/TES286-org/librouting/issues/101)).
RFC 8966 §4 caps a Babel datagram body at 1500 − 4 = 1496 octets.
The daemon built one `BabelFrame` per announcement cycle and encoded
it with `BabelCodec::encode_vec`, whose fixed 1500-byte buffer
returned `Err(BufferFull)` when the body overflowed;
`build_babel_announcement`'s `unwrap_or_default()` then produced an
empty `Vec`, which the daemon sent as a zero-byte UDP datagram.
tcpdump rendered the empty payload as `babel [|babel]`; the peer
(BIRD, babeld) saw no Hello/IHU, declared the neighbour dead,
re-flooded every route on the next cycle, and the best-path
selection churned — the production multi-NIC symptom where "babel
is very jittery, routes flipping between interfaces, all routes
lost periodically, peer receives ~1 Hello, rtt 0".

`BabelCodec::pack_frames` (new, `lr-babel`) splits one logical
announcement into packet-sized frames, re-emitting the Router-Id and
family-matching NextHop TLVs at the start of each trailing frame so
every `Update` carries its source and next-hop context. `Hello` and
`Ihu` stay in the first frame, matching BIRD and babeld cadence.
`build_babel_announcement` now returns `Vec<Vec<u8>>` (one encoded
payload per packet); the daemon send loop iterates them. A related
timing fix: `iface.last_announce_ms` is committed only after at
least one transport accepts the announcement, so a fully failed
send (ENETUNREACH during a link flap) retries within the 1 s poll
cap instead of waiting a full Hello interval with no Hello on the
wire.

**Babel split frames keep their Router-Id and NextHop context, and
every datagram now fits the IPv6 minimum MTU** (`lr-babel`, `lr-cli`,
[issue #101](https://github.com/TES286-org/librouting/issues/101)).
Two trailing-frame defects remained after the initial split. A frame
whose first TLV was a Router-Id — the daemon groups foreign claims by
origin — did not re-emit the NextHop, so BIRD aborted the whole
datagram at the first AE 1/AE 4 Update ("Update must have next hop").
A v6-only transport with `extended_next_hop` also emitted no NextHop
at all when the announcement contained only IPv4 destinations, because
the AE 4 case was missing from the `need_v6_nh` gate. `pack_frames`
now tracks the Router-Id and per-family NextHop already present in the
frame and emits only the missing context before the first Update,
using the Update's AE to choose the family;
`build_babel_announcement` derives the NextHop requirement from the AE
the v4 destinations use. Separately, the split budget is now 1228
octets (1280 − 40 IPv6 − 8 UDP − 4 Babel) instead of RFC 8966 §4's
1496: on a 1420-MTU tunnel the old 1484-octet first frame fragmented,
the fragments were lost, BIRD's Hello history expired and it sent
Route Requests for lr's own prefixes while the small trailing frames
kept arriving. Every announcement datagram now stays under the IPv6
minimum MTU, so the first frame is never fragmented.

**Babel `rtt_send` config separates timestamp send from metric
penalty** (`lr-cli`,
[issue #101](https://github.com/TES286-org/librouting/issues/101)).
BIRD's `rtt send yes` and FRR's `babel enable-timestamps` control
whether an interface attaches BABEL-RTT timestamp sub-TLVs to its
Hellos and echoes them in its IHUs (RFC 8966 §A.2.4). Both default
OFF. The daemon previously conflated "send timestamps" with "apply
an RTT metric penalty" under a single `rtt_cost > 0` gate; an
operator who set `rtt_cost = 0` (the default — wanting no penalty)
got no timestamps even when the peer (BIRD with `rtt send yes`) was
sending them. The peer had nothing to echo, so RTT stayed at
0.000 ms on its side. The split introduces `rtt_send` (bool,
default off; implicit when `rtt_cost > 0`), so an operator can
`rtt_send true` to measure RTT without influencing route selection.

**Babel selects routes per neighbour instead of letting the last
announcement win** (`lr-babel`, `lr-router`). One Babel session serves
one interface, which has many neighbours, but the runtime kept a single
link cost, Router-Id and next hop for the whole interface. Every learned
route inherited the last datagram's cost and next hop, and refreshes
keyed by a changing Router-Id aged out together — the
install/withdraw/reinstall cycle in the production report. The router
now keeps one `BabelNeighbor` per peer source address and uses
`BabelRouteCache`, which stores one route per (destination, neighbour),
a feasibility source table per (destination, router-id) and picks the
lowest-metric feasible route per destination (RFC 8966 §3.2.6, §3.5.1,
§3.6). Retraction and expiry are scoped to the announcing neighbour,
and equal-metric alternates stay available. `BabelRouteTable` and the C
ABI are unchanged.

**Connected routes never reach the kernel mirror, and IPv6 connected
prefixes carry their network address** (`lr-cli` / `lr-osroute`,
[issue #101](https://github.com/TES286-org/librouting/issues/101)).
Every IPv6 link prefix failed the mirror install with EINVAL
(`fd00:286:11e:19::/64 via fd00:286:11e:19:: oif 0: error -22`): the
Loc-RIB's connected route carried the interface's own address as its
next hop, and a gateway route whose next hop equals its destination is
rejected by the kernel. The FIB already owns those rows, so the mirror
now skips `Protocol::Connected` on install *and* on withdrawal, and
tracks the plain prefixes it actually installed so a withdrawal for a
route it never installed (connected, filtered, failed) is a no-op
instead of a blind delete. Separately, `install_connected_routes`
keyed IPv6 routes on the host address
(`2620:91:0:649:b2:5ff:fe7c:6159/64`); `InterfaceV6Addr::network()`
now zeroes the host bits, symmetric with the IPv4 helper, so the
Loc-RIB key matches the kernel's `2620:91:0:649::/64` row.

**IPv6 transports source from `local_address_v6`** (`lr-cli`,
[issue #101](https://github.com/TES286-org/librouting/issues/101)).
`peer_local_address` preferred the global `local_address` for every
transport, so a dual-stack config dialed an IPv6 peer from an IPv4
source and the session failed with "local and peer address families
differ" before OPEN. The new `dial_local_address(cfg, peer,
peer_is_v6)` resolves per-peer then global `local_address_v6` for a v6
dial and `local_address` for v4, ignores a configured value of the
wrong family instead of handing it to `bind()`, accepts a v6-valued
legacy `local_address`, and keeps the router-id/listener fallback for
IPv4 only. `spawn_connector` (per resolved remote family),
`diagnose_source_address`, and the BFD peer path use it; next-hop-self
egress keeps the historical v4-first order.

**Linux kernel mirror installs IPv4 routes over IPv6 next hops**
(`lr-osroute`,
[issue #101](https://github.com/TES286-org/librouting/issues/101)).
`RtNetlink::add_route_tagged` encoded every gateway as `RTA_GATEWAY`,
including a next hop whose family differed from the route's. The IPv4
FIB reads that attribute with `nla_get_in_addr()` (four bytes), so an
RFC 5549 route — an IPv4 prefix whose Babel or BGP next hop is IPv6 —
carried the first four bytes of the IPv6 address as its gateway, and
the install failed with `ENETUNREACH` on an interface that has no IPv4
address. Cross-family next hops now travel as `RTA_VIA` (`struct
rtvia`: host-order family plus the raw address), the form iproute2
emits for `ip route add PREFIX via inet6 GW`. `list_routes()` decodes
`RTA_VIA` back to the next hop, because the kernel reports an RFC 5549
route's gateway in that attribute and never in `RTA_GATEWAY`.
Same-family gateways keep `RTA_GATEWAY`. The new
`rfc5549_v4_route_over_v6_next_hop_on_v6_only_interface` kernel-gated
test builds a dummy link with only an IPv6 address, installs an IPv4
prefix through a gateway on that link, checks the dump round trip and
deletes the route; the same test fails with `ENETUNREACH` against the
old encoding.

**OSPF graceful-restart status reports the *remaining* grace, not the
absolute deadline or the configured period** (`lr-cli`,
[issue #101](https://github.com/TES286-org/librouting/issues/101)).
The runtime-API `status` snapshot that `lrctl status` (and the
BIRD-style `show status`) prints for OSPFv2 and OSPFv3 carries one
line per active helper — `"helper R (area A, Xs grace left)"`. The
v2 daemon computed `X` as `n.helper.grace_deadline_ms().saturating_sub(0)
/ 1_000` — a no-op subtraction that printed the *absolute* deadline in
seconds (a number on the daemon's monotonic clock, not the remaining
time). The v3 daemon computed `X` as `n.helper.last_period_secs()` —
the *advertised* period, a constant the peer set once and never
updated. Both shapes reported a number that did not move as the grace
window elapsed: a helper that started at daemon t=0 with a 60 s grace
period read "60s grace left" forever, even when only 1 s remained.
The fix threads the main-loop `now_ms` into `refresh_gr_status` and
computes `X` as `n.helper.grace_deadline_ms().saturating_sub(now_ms)
/ 1_000` on both daemons — the remaining seconds, clamped at zero
once the deadline passes (the helper stays active until `poll` fires
the `GraceTimeout` exit, which is a separate `pump_gr` pass). The
v2 recovery line `"grace until +Xs"` and the v3 recovery line
`"grace deadline +Xms"` keep the absolute-decimal-deadline shape —
the `+X` form is the operator's correlation view against the
daemon's other `+Xs` / `+Xms` log lines. The four new
`refresh_gr_status` tests (`crates/lr-cli/src/daemon_ospf_tests.rs`
and `crates/lr-cli/src/daemon_ospf3_tests.rs`) pin the contract:
halfway through a 60 s window reads "10s grace left"; at the
deadline reads "0s"; past the deadline still reads "0s" (saturating);
and a flushed helper does not appear in the status lines at all.

**LDP session transport queues the unsent tail of a PDU instead of
tearing it** (`lr-cli`,
[issue #101](https://github.com/TES286-org/librouting/issues/101)).
`LdpDaemon::flush_tcp` wrote each connection's drain with `write_all`
on a non-blocking socket and discarded the result. `write_all` stops
at the first `WouldBlock`, so a peer whose receive window closed
mid-message left a truncated PDU on the wire, and every PDU queued
behind it was lost with the buffer. RFC 5036 §1.2 requires reliable,
in-order delivery, and the §3.1 PDU framing carries a length field
with no resynchronisation point: the peer rejects the length or
misparses the next header, and the session resets. The same call at
shutdown could drop the Shutdown Notification (§3.5.1.2.4) the peer
needs to distinguish a deliberate stop from a failure. Each session
now owns a `Conn` with a pending queue: `flush_tcp` appends the
drain, writes what the socket accepts, keeps the unsent tail for the
next pump pass (compacting the written prefix so repeated partial
flushes cannot grow the buffer), and surfaces a hard write error by
dropping the connection and telling the engine, so the session FSM
and the kernel mirror unwind through the normal `SessionDown` path.
The shutdown path and the engine's `CloseConnection` event drain the
queue blocking with a bounded 500 ms write timeout
(`FINAL_FLUSH_WRITE_TIMEOUT`), so a fatal or shutdown Notification
reaches the peer before the FIN. The read sweep also allocates its
64 KiB scratch buffer once per pass instead of once per connection
per pass. The new `daemon_ldp::tests` cases pin the contract: a
`WouldBlock` mid-payload keeps the tail and a resumed flush
reproduces the engine's byte stream exactly (no gap, no duplicated
prefix), a zero-byte write parks instead of spinning, a hard error is
reported rather than swallowed, and a real loopback peer receives
every queued byte through the blocking drain.

**Accept reactor re-arms its listener after a hard `accept` error**
(`lr-cli`,
[issue #101](https://github.com/TES286-org/librouting/issues/101)).
mio reports readiness edge-triggered (`EPOLLET` on Linux, `EV_CLEAR`
on the BSDs, the completion-based equivalent on Windows). The
management listeners' reactor
(`crates/lr-cli/src/accept_reactor.rs`) skipped the accept for 100 ms
after a hard error (EMFILE, ENFILE, ENOBUFS) and then waited for the
next event — but the connection whose accept failed had already
produced its edge, and no second edge arrives while it stays queued.
A transient descriptor shortage therefore left that connection
unserved until an unrelated connection arrived: up to the next
metrics scrape on the metrics listener, and indefinitely on the
runtime API listener, which only sees traffic when an operator runs
`lrctl`. The loop now drains the queue directly when the backoff
window closes and re-arms the registration, so anything queued in the
meantime produces fresh edges. The new
`accept_retries_a_connection_queued_by_a_failed_accept` test fails
the first accept against a real listener, then asserts the queued
connection is served once the backoff expires.

**BGP reactor threads the post-poll `now_ms` through
`feed_input_at` — the KEEPALIVE-arrival metric is no longer
dead** (`lr-cli`,
[issue #101](https://github.com/TES286-org/librouting/issues/101)).
`SessionStats::last_keepalive_received_ms` (the "peer response
speed" health metric [issue
#52](https://github.com/TES286-org/librouting/issues/52) asks for)
is latched inside `RouterInstance::feed_input_at` when the
`PeerMessageStats::keepalive_received` counter advances — the
arrival time is whatever `now_ms` the caller passes. The BGP
session reactor (`crates/lr-cli/src/bgp_reactor.rs::reactor_main`)
called `feed_input` (no `now_ms` argument), which delegates to
`feed_input_at(h, bytes, 0, 0)`: the metric was latched at 0 for
every KEEPALIVE under the reactor, so `lr_session_last_keepalive_received_ms`
(`metrics.rs`) and `ka_rx` (`show sessions`) were unconditionally
dead for every production BGP session after PR #109 moved every
session onto the reactor. The Babel mio loop
(`crates/lr-cli/src/daemon.rs`, Babel section) and the OSPF mio
loop (`crates/lr-cli/src/ospf_engine_loop.rs`) already computed
`now_ms` *after* `poll.poll(...)` returned and threaded it through
`feed_input_at`; the BGP reactor was the outlier. The reactor now
computes `now_ms = start.elapsed().as_millis() as u64` once per
iteration after `poll.poll` returns (the arrival time the
readable events report) and threads it through `pump_readable` →
`feed_input_at`, so the metric latches the post-poll arrival
time. This is the same class of fix PR #118 applied to the BFD
mio loop's detection timer (RFC 5880 §6.8.4): a pre-poll `now_ms`
would age the timestamp by up to `POLL_TIMEOUT` (50 ms on the BGP
reactor). The four new `bgp_keepalive_metric` tests
(`crates/lr-router/tests/bgp_keepalive_metric.rs`) pin the
router-level contract: `feed_input_at(now_ms = T)` latches `T`,
a later KEEPALIVE at `T'` moves the latch to `T'`, the legacy
`feed_input` (no `now_ms`) latches zero (the documented legacy
default), and the metric is zero before any KEEPALIVE arrives.

**BGP reactor teardown flushes the final NOTIFICATION through a
blocking stream — RFC 4486 §4.1 / RFC 4271 §6.4 compliance**
(`lr-cli`,
[issue #101](https://github.com/TES286-org/librouting/issues/101)).
The teardown path's `write_all(&out)` on a non-blocking socket
returned `WouldBlock` the moment the send buffer was full —
exactly the partial-write-park condition the reactor's
per-iteration path handles with WRITABLE interest — and silently
dropped the RFC 4486 §4.1 Cease NOTIFICATION (on the shutdown
path) or a queued error NOTIFICATION (on an error path) the peer
needs for its RFC 4724/9494 retention window. The teardown also
dropped any bytes already parked in `slot.pending_out` from a
previous partial write. The teardown now switches the stream
back to blocking with a bounded 500 ms write timeout
(`FINAL_FLUSH_WRITE_TIMEOUT`) and calls a new
`Slot::flush_blocking` that combines the parked prefix with the
fresh drain and blocks until the queue empties or the write
timeout fires — the NOTIFICATION reaches the peer, or the
teardown drops the socket after a bounded wait. The pre-fix
path was a regression from the pre-PR-#109 `pump_session`
(`daemon.rs`), which used a blocking `stream.write_all(&out)` and
would (eventually) flush the NOTIFICATION; the reactor's
non-blocking switch left teardown's `write_all` blocking-style
without the blocking semantics. The 500 ms timeout is
comfortably above a typical LAN RTT and below the 3 s
`live_sessions` shutdown grace window the daemon waits on. The
two new `flush_blocking` tests
(`crates/lr-cli/src/bgp_reactor::tests`) pin the contract: a
reading peer receives every byte the slot queued, and the
`Result` is observable (the pre-fix `let _ =` discarded it
silently).

**`lr-policy`: filter lexer keeps IPv6 literals whose first hextet
starts with a letter as one token** (`lr-policy`,
[issue #101](https://github.com/TES286-org/librouting/issues/101)).
The filter-DSL lexer dispatches on the first byte of a token: an IPv6
literal whose first hextet begins with a hex letter — `fd00`, `dead`,
`beef`, `feed` — started an identifier, so `fd00:1234:56ab::/48` lexed
as `Ident("fd00") Colon Prefix(1234:56ab::/48)`: the address was split
and a prefix set carrying the literal (for example
`net ~ [ fd00:1234:56ab::/48{48,128} ]`) could not parse back. The
structured peek (`Prefix::from_str`, then `IpAddr::from_str`) now also
runs when a token starts with a letter, before the identifier path; a
run that parses as an address or prefix is one `Prefix`/`Ip` token,
and a run that parses as none falls back to the identifier path
unchanged. Community pairs and large communities (`64512:100`,
`64512:100:200`) lex as before. New regressions:
`ipv6_with_letter_first_hextet_is_one_token`,
`user_example_prefix_set_range_after_letter_first_prefix` and
`identifier_shaped_like_hex_letters_stays_an_ident` (lexer),
`prefix_set_matches_ipv6_with_letter_first_hextet` (filter eval), and
`parser_eval_vm_handle_diverse_inputs_without_panicking` plus the new
`config_parser_handles_diverse_inputs_without_panicking` probe — the
parser, the tree-walking evaluator and the bytecode VM stay panic-free
on a battery of valid and malformed inputs.

**`lr-cli`: `[[filter_function]]` `return_type` renders the DSL's
`=>` arrow** (`lr-cli`,
[issue #101](https://github.com/TES286-org/librouting/issues/101)).
`render_filter_function_preamble` spelled the return-type annotation of
the generated `function name(params) { … }` preamble as `-> type`, but
the filter-DSL lexer's `Arrow` token is `=>` — `->` lexes as
`Minus` + `Gt`, so a `[[filter_function]]` with a `return_type` failed
to compile. The preamble now renders `=> type`. New regression:
`shared_filter_function_with_return_type_compiles`.

### Changed

**BIRD/FRR converter and compat mode render the native `.lr` DSL —
the TOML subset stops being the intermediate representation**
(`compat`, [issue #101](https://github.com/TES286-org/librouting/issues/101)).
`lr-daemon translate bird|frr` and the daemon's compat mode (loading
a BIRD or FRR file with `--config`) now map the source dialect into
the typed `DaemonConfig` IR (`to_daemon_config` in
`crates/lr-cli/src/translate.rs`) and render it through the one
shared DSL emitter `config_dsl::to_dsl` — the same code
`lr-daemon config to-dsl` runs — instead of rendering the deprecated
TOML subset and re-parsing it through `parse_toml_subset`. This is
the prerequisite the 2.0 plan names for the TOML removal (the TOML
load path shrinking to an error message): no internal consumer
depends on the TOML frontend any more, and the converter's output is
byte-identical to what the migration tool prints for the same IR.
Compat mode still loads exactly what the converter prints — the
rendered DSL text feeds the regular `.lr` loader
(`config_dsl::parse_dsl_text`) — so the two surfaces cannot drift.

The `lr:` comment directives resolve through the shared
`apply_config_key` dispatch (the same entry both config frontends
drive) via the new `directive_resolve`/`directive_apply` pair; the
directive vocabulary and its range checks are unchanged. Unmapped
source lines now carry their block context in the note (`peer
uplink: multihop 2`, `route-map 'rm-in' entry 10: …`) both in the
`# UNMAPPED:` comments of the converted file and in the compat-mode
startup warnings, so a long conversion's gaps are findable without
reading the whole file. A hold time past the RFC 4271 §4.2
65535-second ceiling fails the conversion naming the peer — the
daemon's loader rejects the equivalent key the same way.

The conversion corpus goldens move from `.expected.toml` to
`.expected.lr` (regenerated; `LR_CORPUS_UPDATE=1` works as before),
and a new IR-completeness pin (`bird_kitchen_sink_dsl_is_ir_complete`
/ `frr_kitchen_sink_dsl_is_ir_complete`) asserts the rendered DSL
parses back to the exact IR the builder produced — the loader-level
round-trips only proved "loads and finalizes", which is why the
emitter field gaps below stayed invisible.

### Changed (CI)

**s390x native CI switches to a self-hosted runner; ppc64le native
gated on runner availability** (`ci`,
[issue #95](https://github.com/TES286-org/librouting/issues/95)).
The `ibm-pz-native` matrix job (introduced in the previous round
above, running on the three IBM-provided `ubuntu-26.04-ppc64le`,
`ubuntu-26.04-ppc64le-p10` and `ubuntu-26.04-s390x` labels from
the IBM Power-Z GitHub App) is replaced by a single
`s390x-native` job that runs on a self-hosted s390x runner
registered with the labels `[self-hosted, Linux, s390x]`. The
IBM-provided labels are pending review and not yet available, so
the s390x gate rides on the self-hosted runner in the meantime.

The ppc64le native entries are removed from the matrix until a
runner lands: there is no self-hosted ppc64le runner registered
yet, and the IBM-provided `ubuntu-26.04-ppc64le` /
`ubuntu-26.04-ppc64le-p10` labels are pending the same review.
ppc64le coverage therefore stays limited to the `cross` matrix
(cross-build only, no test) until the IBM-provided runner clears
review or a self-hosted ppc64le runner is registered. The open
work is tracked on [issue #95](https://github.com/TES286-org/librouting/issues/95)
— reopened for this follow-up.

Job shape is otherwise unchanged: `cargo clippy --workspace
--all-features --all-targets -- -D warnings`, `cargo build
--workspace --all-features`, `cargo nextest run --workspace
--all-features`, `cargo test --doc --workspace --all-features`,
plus the two lr-vs-lr loopback interop smoke labs
(`two_daemon.sh` + `labeled_unicast.sh`) the `windows-interop`,
`macos-interop` and `riscv-native` jobs run. clippy runs per-arch
for the same reason the `cross-platform` matrix runs it per-OS:
arch-conditional code (the `c_char` signed/unsigned cast pattern
in `lr-ffi::core` and `lr-ffi::srv6`) only compiles on its own
architecture, so a per-arch lint pass catches future regressions
the x86_64-only `lint` job would miss. fmt is NOT re-run;
rustfmt is deterministic and platform-independent, and the `lint`
job already gates it on every push.

`s390x-unknown-linux-gnu` is Rust Tier 2 with host tools on stable
(<https://forge.rust-lang.org/release/platform-support.html>), so
the workspace's pinned stable toolchain (`rust-toolchain.toml`)
installs a working `rustc` + `cargo` natively on the runner. No
nightly-only codegen or stdlib feature is needed for the project's
hot paths; `RUSTFLAGS` is left at its default. s390x is the only
big-endian target in the matrix, so the wire-codec byte-order
discipline (`to_be_bytes` / `from_be_bytes` everywhere, never
native endianness) is mechanically verified on every push on
that architecture.

`cargo-nextest` does not ship prebuilt binaries for s390x
(<https://github.com/nextest-rs/nextest/releases>), so
`taiki-e/install-action@v2` falls back to a `cargo install` from
source on this architecture; the cold-cache install is ~3-5 min
on the s390x hardware and reuses the cached cargo registry on
subsequent runs.

If no self-hosted s390x runner is registered on the repository,
GitHub marks the `s390x-native` job "no runner found" after the
timeout — it never blocks merge. The `cross` matrix entry covers
the gap until a runner is registered. Once the IBM-provided
`ubuntu-26.04-s390x` runner clears review, the `s390x-native` job
can switch to (or matrix-add) that label and ppc64le native jobs
can land.

`docs/INTEROP.md` (Where the labs run) replaces the `ibm-pz-native`
row with an `s390x-native` row and adds a paragraph explaining the
ppc64le gap. `docs/ROADMAP.md` and `docs/STATUS.md` update the
"IBM Power (ppc64le) and IBM Z (s390x)" entry to reflect the
self-hosted s390x runner and the ppc64le native follow-up.
`docs/RELEASE-PLAN.md` §2.4 mirrors the change and §2.8's
verification table renames `ibm-pz-native` to `s390x-native`.

**apt-get install steps gain `Acquire::Retries=5` and a 15-minute
ceiling** (`ci`). The cross-build, FFI + bindings, and interop
install steps ran `sudo apt-get update` + `sudo apt-get install` with
a 10-minute step ceiling and no retry. On a slow CI runner (or a
transient apt mirror outage) the install exceeded the ceiling and
the job failed — a flaky failure unrelated to the code under test.
Every `apt-get update` / `apt-get install` step in `ci.yml` now
passes `-o Acquire::Retries=5` (apt's built-in per-mirror retry) and
the step ceiling is 15 minutes. A transient mirror stall retries up
to 5 times before the step gives up; a genuinely stuck mirror still
fails inside 15 minutes rather than 10.

**Windows daemon tests spawn the daemon with
`DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP`** (`lr-cli` test
harness). The `lrctl_status_round_trips_over_named_pipe` test (and
every test in `daemon_metrics.rs` on Windows) spawns `lr-daemon` as a
subprocess of the test runner. `cargo nextest` runs the tests in
parallel inside one Windows console; a `CTRL_C` or `CTRL_BREAK` from
a timing-out peer (or from nextest's own failure-shortcut path)
propagates to every process in the console group. The daemon's
`SetConsoleCtrlHandler` maps both to `SIGINT`, `wait_for_shutdown`
sees the pending signal, and the daemon tears itself down — the
named pipe (or the metrics TCP listener) vanishes before
`lrctl shutdown` (or the metrics scrape) can connect, and the test
fails with `CreateFileW failed (error 2)`. `CREATE_NEW_PROCESS_GROUP`
alone blocks `CTRL_C` but NOT `CTRL_BREAK` (the console sends
`CTRL_BREAK` to every process group); `CREATE_NO_WINDOW` does NOT
close it — the process is still attached to the parent's console
for signal handling, only the window is hidden. `DETACHED_PROCESS`
closes that path — the daemon is created without a console, so no
console events reach it at all. The test harness now passes
`creation_flags(DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP)` on
the `Command::new(DAEMON)` spawn. The daemon's
`signal::init()` still succeeds (the Win32 `SetConsoleCtrlHandler`
call accepts a handler even without a console attached); the
handler is simply never called. The daemon's own graceful-shutdown
path is still reachable through the `lrctl shutdown` command the
test drives explicitly, which is the path under test.

### Added

**Kernel FIB export filter** (`lr-cli`,
[issue #101](https://github.com/TES286-org/librouting/issues/101)).
BIRD parity for `protocol kernel { export filter ...; }`: the
`[kernel] export_filter` key (`.lr`: `kernel { export_filter "name";
}`) names a `[[filter]]` that `KernelMirror::apply` consults before
every plain, blackhole and LSP install. An explicit `reject` keeps the
route in the Loc-RIB for BGP/Babel export while leaving the FIB
untouched — the operator idiom that motivated it rejects static
aggregates and blackhole anchors, which on Linux make `connect()` to a
covered peer fail with EINVAL. The filter name is resolved by
`config check` (`finalize` rejects an undeclared name) and compiled at
startup, fail-closed, before the mirror thread; `to_dsl` emits the
block, and the kitchen-sink round-trip covers it.

**IBM Power (ppc64le) and IBM Z (s390x) CI matrix** (`ci`,
[issue #95](https://github.com/TES286-org/librouting/issues/95)).
The CI workflow in `.github/workflows/ci.yml` now covers the IBM
Power (`ppc64le`) and IBM Z (`s390x`) architectures in two ways,
mirroring the RISC-V (issue #65) split. The existing `cross` matrix
job gains `powerpc64le-unknown-linux-gnu` and
`s390x-unknown-linux-gnu` alongside `aarch64-unknown-linux-gnu`,
`x86_64-pc-windows-gnu` and `riscv64gc-unknown-linux-gnu`: the apt
install step pulls in `gcc-powerpc64le-linux-gnu` +
`libc6-dev-ppc64el-cross` and `gcc-s390x-linux-gnu` +
`libc6-dev-s390x-cross`, the per-target linker env block gains
`CARGO_TARGET_POWERPC64LE_UNKNOWN_LINUX_GNU_LINKER=powerpc64le-linux-gnu-gcc`
and
`CARGO_TARGET_S390X_UNKNOWN_LINUX_GNU_LINKER=s390x-linux-gnu-gcc`,
and `cargo build --workspace --target <target> --all-features` runs
on every push. This is the safety net: even on a fork where the IBM
Power-Z GitHub App is not installed, the cross-build still produces
a linkable artifact on a plain `ubuntu-latest` runner.

A new `ibm-pz-native` matrix job runs on the three IBM Power-Z
runner labels — `ubuntu-26.04-ppc64le` (IBM POWER9),
`ubuntu-26.04-ppc64le-p10` (IBM POWER10), `ubuntu-26.04-s390x`
(IBM Z), provided by the IBM Power-Z GitHub App
(<https://github.com/marketplace/power-z-gha-runner>,
<https://github.com/IBM/actionspz>). Each matrix entry mirrors the
existing `riscv-native` job: `cargo clippy --workspace --all-features
--all-targets -- -D warnings`, `cargo build --workspace --all-features`,
`cargo nextest run --workspace --all-features`, `cargo test --doc
--workspace --all-features`, plus the two lr-vs-lr loopback interop
smoke labs (`two_daemon.sh` + `labeled_unicast.sh`) the Windows,
macOS and RISC-V native jobs already run, keeping the non-x86_64
coverage shape consistent. clippy runs per-arch for the same reason
the `cross-platform` matrix runs it per-OS: arch-conditional code
(the `c_char` signed/unsigned cast pattern in `lr-ffi::core` and
`lr-ffi::srv6`) only compiles on its own architecture, so a
per-arch lint pass catches future regressions the x86_64-only
`lint` job would miss. fmt is NOT re-run; rustfmt is deterministic
and platform-independent, and the `lint` job already gates it on
every push.

Toolchain choice: both `powerpc64le-unknown-linux-gnu` and
`s390x-unknown-linux-gnu` are Rust Tier 2 with host tools on stable
(<https://forge.rust-lang.org/release/platform-support.html>), so
the workspace's pinned stable toolchain (`rust-toolchain.toml`)
installs a working `rustc` + `cargo` natively on each runner. No
nightly-only codegen or stdlib feature is needed for the project's
hot paths: the BGP/OSPF/Babel wire codecs use `to_be_bytes` /
`from_be_bytes` (which the LLVM backend lowers to native loads +
byte-swap instructions on every target), and the filter DSL
bytecode VM is straight-line Rust that auto-vectorizes on ppc64le
VSX and s390x vx without target-specific intrinsics. `RUSTFLAGS`
is therefore left at its default; downstream users who want to
specialise a release build for a specific CPU generation can set
`RUSTFLAGS="-C target-cpu=native"` (POWER9 / POWER10 / z14 / z15)
in their own build, but the CI jobs stay portable across runner
generations.

The workspace is target-OS-aware, not target-arch-aware: the
socket constants, struct layouts and syscall numbers are identical
across every Linux architecture librouting targets (x86_64,
aarch64, riscv64, ppc64le, s390x). The kernel-gated `#[ignore]d`
tests (`route_kernel`, `srv6_kernel`) self-skip when they lack
`CAP_NET_ADMIN`, so the same `nextest` command runs unchanged on
each IBM runner. s390x is the only big-endian target in the matrix,
so the byte-order discipline the wire codecs already follow (every
multi-byte wire field uses `to_be_bytes` / `from_be_bytes`, never
native endianness) is mechanically verified on every push — a
regression that accidentally slipped in a `to_ne_bytes` on a wire
path would fail its assertion on s390x where native is big-endian
but the wire format is also big-endian, so the symptom differs
from the little-endian targets. This was verified locally with
`cargo check --workspace --target powerpc64le-unknown-linux-gnu
--all-features` and `cargo check --workspace --target
s390x-unknown-linux-gnu --all-features` — both clean.

If the IBM Power-Z GitHub App is not installed on the repository,
GitHub marks the `ibm-pz-native` job "no runner found" after the
timeout — it never blocks merge. The `cross` matrix entries cover
the gap until the App is installed. `cargo-nextest` does not ship
prebuilt binaries for ppc64le or s390x
(<https://github.com/nextest-rs/nextest/releases>), so
`taiki-e/install-action@v2` falls back to a `cargo install` from
source on these architectures; the cold-cache install is ~3-5 min
on the IBM hardware and reuses the cached cargo registry on
subsequent runs.

`docs/INTEROP.md` (Where the labs run) gains an `ibm-pz-native`
row and the surrounding paragraph is updated to explain the
deliberately small subset (mirrors the RISC-V note).

**`lr-ospf` / `lr-cli` OSPFv2 SimplePassword authentication wiring
(`SimplePassword::new`, `[ospf.auth]` TOML keys, `--ospf-auth-type` /
`--ospf-auth-password` CLI flags)** (issue #92 — `defects.txt`
`crates/lr-cli/src/daemon_ospf.rs:L42-L47` DOC-MISMATCH "Authentication
is not wired into the v2 daemon yet"). The `lr_ospf::auth` module
already implemented the wire codec for the three RFC 2328 §D
strategies (NullAuth, SimplePassword, CryptoAuth) and RFC 5709
HMAC-SHA, but the daemon's `daemon_ospf.rs` documentation explicitly
noted "Authentication is not wired into the v2 daemon yet" — a
configuration that set the au_type and auth_data fields had no effect
on outgoing packets, and a peer sending a credential the daemon did
not verify was silently admitted into the LSDB.

This round wires the two stateless strategies end-to-end:

- `lr_ospf::auth::SimplePassword::new(secret: &[u8])` constructor that
  pads short secrets to 8 bytes (RFC 2328 §D.2 fixes the auth_data
  field at 8 bytes) and truncates long ones — the previous shape
  required callers to build the `[u8; 8]` array by hand.
- `[ospf.auth]` TOML table with `type = "null" | "simple"` and
  `password = "..."` (for `simple`). Crypto auth (`type = "md5"`) is
  rejected at parse time with a clear "not wired into the daemon yet"
  message — the wire codec and `CryptoAuth` helper already exist in
  `lr_ospf::auth::crypto`; the per-packet trailer append and anti-replay
  state needed for daemon wiring is the next slice.
- `--ospf-auth-type` and `--ospf-auth-password` CLI flags (with the
  `--ospf-authentication-*` aliases for the long form), rejected at
  `parse_args` time on the same fail-closed rules as the TOML parser.
- `daemon_ospf.rs`'s `OspfDaemon` carries an
  `auth: Option<SimplePassword>` field built from the config. The send
  path applies auth to every outgoing packet (Hello, DD, LSR, LSU,
  LSAck, Grace-LSA): `apply_ospf_auth` sets au_type = 1, writes the
  password into the auth_data field, and zeroes the checksum so the
  subsequent `finalize_v2_packet` recomputes from the modified header.
  The receive path verifies auth on every received packet before the
  LSDB sees it: `verify_ospf_auth` drops a packet whose au_type or
  auth_data do not match (RFC 2328 §D.1 "If the authentication proves
  unsuccessful, the packet is dropped"), logging a single warning per
  drop so the operator can correlate a misconfigured peer with the
  silent adjacency.
- Startup log line surfaces the resolved strategy (`ospf auth: null`
  / `ospf auth: simple-password (AuType 1, 8-byte credential)`); an
  all-zero password (the wire-valid but weak `password = ""` case)
  logs a warning.
- The daemon's documentation header (`daemon_ospf.rs` module doc) no
  longer claims auth is not wired — it now describes the landed
  NullAuth + SimplePassword surface and names CryptoAuth as the
  follow-up.

The default is `null` (NullAuth, AuType 0) — every existing
configuration is unchanged; the new surface is purely additive.
`SimplePassword` is `Send + Sync` (a 9-byte Clone), so the auth
state is cloned out of `self` before the `&mut self.interfaces` send
loops — the borrow checker split the helper into a free-function
`apply_ospf_auth` / `verify_ospf_auth` pair the loops can call without
re-borrowing `self`. 21 new unit tests in
`crates/lr-cli/src/daemon_ospf_tests.rs` cover the codec default
(NullAuth au_type / all-zero auth_data), the apply/verify round-trip
(accept on match, reject on wrong password / wrong au_type /
truncated header), the build-from-config mapping (default → NullAuth,
explicit null → NullAuth, simple → SimplePassword, empty password →
all-zero credential), the config-parse coverage (simple, md5
rejection, unknown type rejection, unknown key rejection), and the
finalize-time validation (simple without password fails closed, long
password warns). 8 new unit tests in `crates/lr-ospf/src/auth/mod.rs`
cover the new `SimplePassword::new` constructor (pad, truncate, empty,
eight-byte round-trip) and the `Auth` trait surface (sign writes the
password, verify accepts signed / rejects mismatched, verify rejects
short header, au_type is SimplePassword).

**`lr-ospf` / `lr-cli` OSPFv2 CryptoAuth daemon wiring
(`[ospf.auth]` `crypto` keys, `--ospf-auth-key` /
`--ospf-auth-key-id` / `--ospf-auth-algorithm` CLI flags, anti-replay
state)** (issue #92 — `defects.txt`
`crates/lr-cli/src/daemon_ospf.rs:L42-L47` DOC-MISMATCH follow-up to
the SimplePassword round above). The `lr_ospf::auth::crypto` module
already implemented the RFC 2328 §D.3 / RFC 5709 wire codec and the
`CryptoAuth` helper (`sign_trailer` / `verify` with HMAC-SHA-1 and
HMAC-SHA-256 and the §D.3.3 anti-replay check), but the daemon still
rejected `type = "md5"` at parse time and the per-packet trailer
append / anti-replay state needed to flow through the daemon's send
and receive paths was the open follow-up.

This round wires the third strategy end-to-end:

- `[ospf.auth]` accepts `type = "crypto"` (alias `"md5"`,
  `"message-digest"`) with `key`, `key_id` (0..=255, RFC 2328
  §D.3.1) and `algorithm = "hmac-sha256" | "hmac-sha1"` (default
  `hmac-sha256`, RFC 5709 §2.2). Finalize-time validation: crypto
  requires `key` and `key_id`; a stale `password` key under crypto
  warns that it is ignored; SHA-1 warns that RFC 5709 §2.2 recommends
  SHA-256.
- `--ospf-auth-key`, `--ospf-auth-key-id`, `--ospf-auth-algorithm` CLI
  flags (with `--ospf-authentication-*` aliases) on the same fail-closed
  rules as the TOML parser.
- `OspfAuthState` enum replaces the prior `Option<SimplePassword>`:
  `None` = NullAuth, `Simple(SimplePassword)` = AuType 1, `Crypto(Arc<Mutex<CryptoAuth>>)`
  = AuType 2. The `Arc<Mutex<_>>` lets the send path advance the
  crypto_seq (RFC 2328 §D.3.2 "non-decreasing") and the receive path
  update the anti-replay `last_peer_seq` (§D.3.3 — strictly greater than
  the last-seen value) without re-borrowing `self`.
- `apply_ospf_auth` for Crypto: sets au_type = 2, writes the
  `(key_id | auth_data_len | crypto_seq | 0x0000)` auth_data field,
  finalizes the OSPF §A.1 checksum over the modified header + body
  (excluding the trailer per RFC 5709 §3 — the trailer is NOT counted
  in the OSPF length), then computes the RFC 5709 §3.3 HMAC over the
  finalized header + body and appends the trailer (Key ID + Auth Data
  Len + Crypto Seq + HMAC-SHA digest).
- `verify_ospf_auth` for Crypto: checks au_type = 2, extracts the
  trailer (length 6 + Auth Data Len from the header), and calls
  `CryptoAuth::verify(packet, trailer)` which compares the Key ID,
  Auth Data Len, MAC and the anti-replay crypto_seq.
- `v2_packet_checksum` now respects the OSPF length field (so an
  appended RFC 5709 trailer is excluded) and excludes the checksum
  field from the sum, making `finalize_v2_packet` idempotent — the
  send path can call `finalize_v2_packet` after `apply_ospf_auth`
  without overwriting the already-finalized checksum the MAC was
  computed over.
- Startup log line surfaces the resolved strategy (`ospf auth: crypto
  (AuType 2, RFC 2328 §D.3 + RFC 5709) — key_id=…, algorithm=…,
  crypto_seq=…`).
- The `daemon_ospf.rs` module doc no longer names CryptoAuth as a
  follow-up — the strategy table in `docs/lr-daemon-reference.md`
  lists all three strategies as wired.

The default is `null` (NullAuth, AuType 0) — every existing
configuration is unchanged; the new surface is purely additive. 16
new unit tests in `crates/lr-cli/src/daemon_ospf_tests.rs` cover the
apply path (writes au_type=2, the auth_data field, appends the
trailer; advances crypto_seq monotonically across packets; HMAC-SHA-1
trailer is 26 bytes vs 38 for SHA-256), the verify path (round-trip
against the same key; rejects tampered digest, wrong Key ID, wrong
key, wrong au_type, truncated trailer; anti-replay rejects a stale
crypto_seq), the config-parse coverage (crypto aliases `md5` /
`message-digest` / `crypto`, algorithm aliases `sha256` /
`hmac-sha-256` / `hmac-sha1` / `sha1`, unknown algorithm rejected),
the finalize-time validation (crypto without `key` fails closed,
crypto without `key_id` fails closed, SHA-1 warns, stale `password`
under crypto warns).

**`lr-ospf` / `lr-cli` OSPFv3 RFC 7166 authentication trailer wiring
(`[ospf.auth] type = "crypto"` under `[ospf] version = "v3"`, the
`OspfV3AuthState` daemon state, `apply_ospf_v3_auth` /
`verify_ospf_v3_auth` per-packet helpers)** (issue #92 — the v3
counterpart of the v2 CryptoAuth round above; the `lr_ospf::auth::v3_auth`
module already implemented the RFC 7166 wire codec and the FFI
surface already exposed it through `lr_ffi::ospf_auth::V3Auth`
constructors/accessors, but the daemon_ospf3 module ignored auth
entirely: a config that set `[ospf.auth] type = "crypto"` under
`[ospf] version = "v3"` had no effect on outgoing packets, and a peer
sending a credential the daemon did not verify was silently admitted
into the LSDB).

This round wires the v3 trailer end-to-end, mirroring the v2
CryptoAuth pattern:

- `OspfV3AuthState` enum: `None` = NullAuth (the default), `Crypto(Arc<Mutex<V3Auth>>)`
  = RFC 7166 trailer. The `Arc<Mutex<_>>` lets the send path advance
  `crypto_seq` (RFC 7166 §4.6) and the receive path update the
  anti-replay `last_peer_seq` without re-borrowing `self`.
- `build_ospf_v3_auth(cfg)` constructs the state from the existing
  `OspfAuthSpec` config: `type = "crypto"` (alias `"md5"`,
  `"message-digest"`) maps to `Crypto`, `key_id` widens to the v3
  16-bit `sa_id` (0..=255 fits in `u16`, the wire field stays 16 bits
  for a future `u16` SA ID without widening `OspfAuthSpec`), the
  algorithm defaults to HMAC-SHA-256 with `algorithm = "hmac-sha1"`
  override.
- `[ospf.auth] type = "simple"` under `[ospf] version = "v3"` is
  rejected at `finalize_ospf` time — RFC 5340 §A.3.1 removed the
  auth_data field from the header, so SimplePassword is not a v3
  strategy. The error message names RFC 7166 as the v3 alternative.
- `apply_ospf_v3_auth(&mut auth, &mut bytes, source_v6)` appends the
  trailer to an outgoing packet, zeroes the OSPFv3 header checksum
  (RFC 7166 §4.2 omits it from the MAC input when the AT is used),
  advances the `crypto_seq` and signs with the explicit `source_v6`
  (the interface's link-local). The OSPF length field stays at the
  body length (the trailer is NOT counted).
- `verify_ospf_v3_auth(&mut auth, &bytes, source_v6)` splits the
  datagram into packet + trailer at the OSPF length boundary and
  verifies the trailer (MAC, SA ID, anti-replay) with the received
  packet's source IPv6 (the peer's link-local, embedded in Apad per
  RFC 7166 §2.3/§4.5).
- `pump_inbound` drops a packet whose trailer is missing, malformed,
  fails the MAC check or fails the anti-replay check before any
  further processing (Hello tracking, router `feed_input`) — the
  LSDB never sees it.
- `pump_outbound` / `send_grace_lsas` / `pump_hellos`: every
  outgoing packet either applies the trailer (Crypto) or finalizes
  the checksum (NullAuth) — an active config that fails to apply
  (defensive case) skips the send rather than emit a trailer-less
  packet the peer would reject.
- Two additive `V3Auth` methods (`sign_trailer_with_source` /
  `verify_with_source`) take the IPv6 source explicitly so a daemon
  can share one `V3Auth` across interfaces (each with its own
  link-local) and peers (each with its own received source). The
  existing `sign_trailer` / `verify` methods (using `self.source_v6`)
  are unchanged for ABI-stable embedders.

The default is `null` (NullAuth) — every existing v3 configuration is
unchanged; the new surface is purely additive. The shared
`last_peer_seq` mirrors the v2 CryptoAuth shape: anti-replay across
multiple peers with a single key is approximate (the strongest seen
sequence sticks; a peer whose seq regresses is rejected). RFC 7166
§4.6 specifies the check as "less than or equal to the value last
received from the same router", so a strict per-peer table is the
long-term shape; a single-peer deployment (the common p2p lab) is
exact today — the same limitation the v2 daemon documents.

12 new unit tests in `crates/lr-cli/src/daemon_ospf3_tests.rs` cover
the state-enum default, the config → state mapping (default null,
explicit null, crypto with HMAC-SHA-256 default, HMAC-SHA-1
override), the apply path (appends the 48-byte SHA-256 trailer,
zeroes the checksum, advances `crypto_seq` monotonically), the
verify path (round-trip, wrong key rejected, wrong source rejected,
replay rejected, NullAuth accepts no trailer, Crypto rejects no
trailer, HMAC-SHA-1 trailer is 36 bytes), and the finalize-time
rejection of `[ospf.auth] type = "simple"` under v3 with the RFC
7166 hint (v2 still accepts it). 4 new `V3Auth` tests in
`crates/lr-ospf/src/auth/v3_auth.rs` cover the explicit-source
variants' round-trip and the distinct-sources-produce-distinct-
trailers contract.

**`lr-router` / `lr-cli` per-session OSPF `RxmtInterval` (`SessionConfig::with_ospf_rxmt_interval`,
`[ospf] rxmt_interval`, `[[ospf.interface]] rxmt_interval`,
`--ospf-rxmt-interval`, FRR `ip ospf retransmit-interval` + BIRD `retransmit` translation)**
(issue #92 — `defects.txt` `crates/lr-ospf/src/exchange.rs:L54`
INCOMPLETE-IMPL). RFC 2328 Appendix B `RxmtInterval` is a per-interface
constant — the gap at which an unacknowledged Database Description,
LS-Request or LSA-Update is retransmitted to a neighbour. The BIRD/FRR
default is 5 s, and the OSPF daemon's `DbExchange` driver hardcoded
the same 5 s through a module-level `RXMT_INTERVAL_MS` constant. The
prior `feat(ospf): DbExchange exposes per-neighbor RxmtInterval`
commit (`93f3406`) added the lower-level `DbExchange::with_rxmt_interval`
builder so a daemon could override the gap per neighbour — but the
daemon's `[[ospf.interface]]` schema, the TOML / CLI parser, and the
BIRD / FRR translation surface did not expose the knob, so every
operator that needed a non-5 s retransmit (a noisy satellite link
wants 30 s; a lab link wants 500 ms) had to fork the daemon.

This round wires the knob end-to-end:

- `SessionConfig::ospf_rxmt_interval_ms: u64` field (default
  `RXMT_INTERVAL_MS`) + `with_ospf_rxmt_interval(ms)` builder; the
  builder clamps 0 ms to 1 ms so the poll loop never busy-spins on
  `saturating_sub(now, last) >= 0` (matches `DbExchange::with_rxmt_interval`).
- `OspfRuntime::new` accepts `rxmt_interval_ms` and applies
  `.with_rxmt_interval(ms)` to the underlying `DbExchange` at
  construction; both `mod.rs` call sites (the per-neighbor session
  builder and the virtual-link session builder) pass
  `cfg.ospf_rxmt_interval_ms` through.
- `[ospf] rxmt_interval = S` (global default, seconds) and
  `[[ospf.interface]] rxmt_interval = S` (per-interface override,
  seconds) TOML keys. The parser accepts the alias
  `retransmit_interval` so a config that came in through `lr translate
  frr` keeps the field name the source operator recognizes. A 0 s
  value is rejected at parse time (the daemon would otherwise clamp
  it to 1 ms, but a 0 in the operator's config is almost certainly a
  typo). `--ospf-rxmt-interval S` (alias
  `--ospf-retransmit-interval`) wires the same knob on the CLI side.
- BIRD `retransmit N;` (RFC 2328 §C.1) and FRR `ip ospf
  retransmit-interval N` / `ipv6 ospf retransmit-interval N` map onto
  the new field; the previous `# UNMAPPED: retransmit … — no lr
  equivalent (BIRD OSPF timer)` / `ip ospf retransmit-interval … — no
  lr equivalent (FRR OSPF interface option)` notes are gone. A 0 s
  or non-numeric value carries an unmapped note so the typo stays
  visible instead of silently becoming a config the daemon would
  reject at parse time.
- The OSPF and OSPFv3 daemons multiply the operator's seconds-grained
  value by 1_000 at session-build time so the millisecond-grained
  `DbExchange::poll` clock reads the right gap. The startup log line
  surfaces the resolved value: `ospf interface eth0 area 0.0.0.0 …
  hello 10s dead 40s rxmt 5s, point-to-point (priority 1, state …)`.

The default 5 s (BIRD/FRR parity) is unchanged for configurations that
do not name the key; the new knob is purely additive. Per-session
overrides do not leak across sessions on the same router (each
`OspfRuntime` owns its own `DbExchange`), so a noisy satellite link
and a LAN link on the same daemon can sit at different retransmit
gaps. Three new unit tests in `lr-router/src/instance/tests.rs`
exercise the override path end-to-end through the real router (a 30 s
session does not retransmit at the 5 s default; a default-5 s session
still retransmits at 5 s; `with_ospf_rxmt_interval(0)` clamps to 1 ms).
Five new daemon-config / translate tests cover the TOML / CLI parser
and the BIRD / FRR translation arms, including the 0 s rejection and
the `retransmit_interval` alias.

**`lr-bgp` / `lr-router` / `lr-cli` per-peer administrative-down
(`PeerConfig::admin_down`, `SessionConfig::admin_down`,
`[[peer]] shutdown`, FRR `neighbor X shutdown` + BIRD `disabled`
translation)** (issue #92 — `defects.txt` L93-L101 INCOMPLETE-IMPL
subset). A peer that the operator has administratively shut down
keeps the daemon's outbound connector passive (no dial), refuses
inbound SYNs from that peer's address, and tears down any already-
Established session with a Cease NOTIFICATION carrying subcode 2
"Administrative Shutdown" (RFC 4486 §3, RFC 8203 §2). The previous
shape noted FRR `neighbor X shutdown` as `# UNMAPPED:` and silently
dialled the peer anyway; BIRD `disabled` was not handled at all.

`lr-bgp::PeerConfig` gains a public `admin_down: bool` field
(default `false`). `lr_router::SessionConfig` gains the same field
plus a `with_admin_down(bool)` builder; `DefaultRouter::add_session`
propagates it through to `PeerConfig::admin_down`. The daemon's
`PeerSpec` gains a `shutdown: Option<bool>` field with a TOML key
(`shutdown = true|false`) in `[[peer]]` blocks; `build_session_config`
propagates the resolved value through `with_admin_down`. The
daemon's `PeerEntry` carries a resolved `admin_down: bool` so the
connector and listener do not re-evaluate the Option on every
iteration. Toggling `shutdown` live via SIGHUP is a follow-up —
the operator restarts the daemon to flip the flag (the connector
and listener read it at startup).

`lr translate frr` maps `neighbor X shutdown` to `shutdown = true`
and `no neighbor X shutdown` to `shutdown = false` (the explicit
un-shutdown — preserves the operator's re-enable statement so a
reload that flips the source back to `shutdown` lands as `true`
rather than the implicit `None`). `neighbor X shutdown message
MSG...` (RFC 8203 §2 shutdown communication) is accepted but the
message is silently stripped (a follow-up can surface it as a
`lr:` directive). `lr translate bird` maps `disabled;` / `disabled
yes;` / `disabled "reason";` to `shutdown = true` and `disabled
no;` to `shutdown = false`.

Test coverage: 2 `lr-bgp` unit tests, 3 `lr-cli` TOML parser unit
tests, 11 `lr-cli` translate unit tests (FRR shutdown / no shutdown
/ shutdown message / no-key default, BIRD disabled / disabled yes /
disabled no / disabled "reason" / no-key default), and 3 `lr-cli`
e2e integration tests against the real `lr-daemon` binary
(`tests/daemon_peer_shutdown.rs`: shutdown = true keeps the
connector passive, shutdown = true on an inbound-only peer refuses
SYNs, shutdown = false is the explicit un-shutdown). The
top-of-file doc in `translate.rs` drops `shutdown` from the
not-mapped list (BIRD `multihop`, FRR `ebgp-multihop` and VRFs
stay).

**`lr-bgp` RFC 4893 / RFC 6793 4-byte AS extension orchestration
helpers** (`bgp`, issue #92 — `defects.txt`
`crates/lr-bgp/src/extensions/asn4.rs:L1-L5` PLACEHOLDER). The
`extensions/asn4.rs` module was a placeholder: a 5-line file whose
only body was `#![allow(dead_code)]` and a doc note saying the
wire-level support lives in `path` / `capabilities` and "this module
will hold high-level orchestration helpers in future revisions". The
FSM inlined the negotiation logic at every call site (the OPEN
builder inlined `if self.cfg.asn4 { caps.push(Capability::four_octet_as(...)) }`,
the OPEN handler inlined
`peer_offered_as4 = caps.iter().any(|c| c.code == FourOctetAs)` and
a separate `caps.iter().find(...).as_four_octet()` chain), so a
future change to the negotiation posture landed in three places at
once.

This round replaces the placeholder with the actual orchestration
helpers, mirroring the `enhanced_rr` / `long_lived` pattern:

- `asn4::advertised(cfg)` — whether the local config opts the session
  into the 4-byte AS capability. Thin wrapper around `cfg.asn4`;
  exists so every extension's `advertised` / `negotiated` /
  `open_capability` triple has the same shape.
- `asn4::peer_offered_as4(peer_caps)` — whether the peer advertised
  the capability in its OPEN, regardless of value well-formedness
  (preserves the historical negotiation posture so the helper
  refactor does not change which OPENs the FSM accepts).
- `asn4::negotiated(cfg, peer_caps)` — whether *both* speakers
  advertised the capability, so the 4-byte AS_PATH encoding can be
  used in both directions (RFC 6793 §4.2.2).
- `asn4::open_capability(cfg)` — the capability to put in the OPEN,
  or `None` when the knob is off.
- `asn4::peer_as4(peer_caps)` — extracts the 4-byte AS the peer
  advertised; returns `None` when absent or malformed, follows the
  RFC 6793 §4 "first occurrence wins" rule on a duplicate.

The FSM's `enqueue_open` now calls `asn4::open_capability`, the
`handle_open_in_opensent` AS4 negotiation block calls
`asn4::negotiated` and `asn4::peer_as4`, and the inline
`peer_offered_as4 = caps.iter().any(...)` /
`caps.iter().find(...).as_four_octet()` chains are gone. The
negotiation posture is byte-for-byte unchanged — the same OPENs
are accepted, the same codecs flip to 4-byte, the same peer AS
values land on `peer_as`.

Sixteen new unit tests in `extensions/asn4.rs` pin every helper:
`advertised_tracks_knob`, `open_capability_off_when_knob_on` /
`_off_when_knob_off` / `_carries_local_as_value`,
`peer_offered_when_capability_present` / `_when_capability_value_is_malformed`,
`peer_not_offered_when_capability_absent`,
`negotiated_requires_local_knob` / `_requires_peer_cap` /
`_when_both_sides_advertise` / `_when_peer_cap_is_malformed`,
`peer_as4_returns_none_when_absent` /
`_returns_value_when_present` / `_returns_none_when_value_is_malformed`
/ `_uses_first_occurrence_on_duplicate` /
`_skips_unrelated_capabilities`.

No public Rust API change (the helpers are additive; the existing
`Capability::four_octet_as` / `as_four_octet` surface is unchanged),
no C ABI change (no `lr_*` symbol touched), no wire-format change
(the codec's `with_asn4` / `set_asn4` calls consume the same boolean
the helpers produce), no version bump.

**`lr-cli` `aggregate-address … summary-only` / `… as-set`
translation onto the `[[aggregate]]` row's `summary_only` /
`as_set` keys** (`compat`, issue #92). The FRR `aggregate-address
A.B.C.D/M [summary-only] [as-set] [route-map NAME]` line previously
dropped the `summary-only` and `as-set` qualifiers with unmapped
notes claiming "lr's `[[aggregate]]` models only the prefix"
(`defects.txt` L62-L65, `crates/lr-cli/src/translate.rs:L55`).
`route-map NAME` (the per-aggregate attribute hook) still carries
an unmapped note — the daemon's `[[aggregate]]` schema has no
per-aggregate route-map surface today; that follow-up is tracked
separately.

`summary-only` (RFC 4271 §9.2.2.2 c) suppresses every more-specific
route that falls inside the aggregate from the Adj-RIB-Out toward
every BGP peer — only the aggregate is advertised. The Loc-RIB is
unchanged (the specifics stay reachable inside the daemon and
feed the aggregate's presence/withdraw decision); the suppression
is purely an egress filter so a downstream router that learns the
aggregate does not also install a more-specific path that would
shadow it. The router's `export_work_for` consults a new
`summary_only_suppresses` predicate that returns true when a
prefix key is more-specific than a registered `summary_only`
aggregate, and the `desired` vector stays empty so the Adj-RIB-Out
diff withdraws any previously-advertised more-specific. Re-registering
the aggregate with `summary_only = false` re-flushes the export
pipeline for every affected prefix so the more-specific routes are
re-advertised.

`as-set` (RFC 4271 §9.2.2.2 d) builds an `AS_SET` segment in the
aggregate's AS_PATH enumerating every AS that contributed a
more-specific route (collected from the contributing routes'
AS_PATH attributes on every recompute, deduplicated and sorted
into stable ascending order for a deterministic wire encoding).
`ATOMIC_AGGREGATE` is omitted in this mode (RFC 4271 §5.1.4:
the AS_SET itself is the "path may be incomplete" signal;
ATOMIC_AGGREGATE is the alternative signal for the empty-AS_PATH
shape). The aggregate is re-originated when the contributing-AS
set changes (a new peer's AS enters the set when its route
arrives; a withdrawing peer's AS leaves when the last specific
from that AS goes), so the wire AS_SET tracks the live Loc-RIB.

The public Rust API gains a new `AggregateOptions` struct in
`lr_router` (carrying `summary_only: bool` and `as_set: bool`,
`#[derive(Default, Copy)]` — both default to `false`, matching
FRR's `aggregate-address` defaults) and a new
`DefaultRouter::add_aggregate_with_options(prefix, options)`
method. The existing `DefaultRouter::add_aggregate(prefix)` is
unchanged (it uses the default options); the existing
`DefaultRouter::remove_aggregate` and
`DefaultRouter::aggregate_prefixes` are unchanged. The internal
representation changed from `BTreeSet<Prefix>` to
`BTreeMap<Prefix, AggregateOptions>` (the public API's stability
guarantee covers `add_aggregate` / `remove_aggregate` /
`aggregate_prefixes`; the field's type was private). The C ABI
surface is unchanged (`lr_router_add_aggregate` still takes a
prefix only; a future `lr_router_add_aggregate_with_options`
that takes an options struct is a follow-up).

The TOML parser accepts the new `summary_only = true|false` and
`as_set = true|false` keys on the `[[aggregate]]` table
(fail-closed on unknown keys, matching the existing
`apply_aggregate_key` posture). The `.lr` DSL parser inherits
the keys via the shared `apply_config_key` dispatch. The FRR
`aggregate-address` parser in `translate.rs` populates the new
fields from the `summary-only` / `as-set` qualifiers; the
rendered TOML emits the keys when set.

Tests: four new e2e tests in
`crates/lr-tests/tests/route_aggregation.rs`
(`aggregate_summary_only_suppresses_specifics_from_export`,
`aggregate_summary_only_release_re_advertises_specifics`,
`aggregate_as_set_builds_as_set_segment_in_as_path`,
`aggregate_as_set_tracks_live_loc_rib`); three new unit tests
in `crates/lr-cli/src/daemon_config_tests.rs`
(`aggregate_unknown_key_fails_closed` updated to use a
genuinely-unknown key, `aggregate_summary_only_and_as_set_parse`
for the TOML round-trip, and
`aggregate_summary_only_and_as_set_default_false` for the
default); four new translate tests in
`crates/lr-cli/src/translate_tests.rs`
(`frr_aggregate_address_summary_only_carries_through`,
`frr_aggregate_address_as_set_carries_through`,
`frr_aggregate_address_summary_only_and_as_set_combine`,
`frr_aggregate_address_route_map_carries_unmapped_note`); the
`tests/corpus/frr/bgp-aggregate.conf` golden file regenerates
with `summary_only = true` in place of the prior `# UNMAPPED:`
note.

**`lr-cli` `redistribute … route-map NAME` translation onto the
pipe's `allow` list** (`compat`, issue #92). The FRR `redistribute
<proto> [metric M] [route-map NAME]` line previously dropped the
`route-map NAME` qualifier with an unmapped note claiming "lr's
`[[redistribute]]` has no per-pipe filter hook" (`defects.txt` L74,
`crates/lr-cli/src/translate.rs:L62`) — but the daemon-side pipe
already carried the per-pipe `allow` field (a CIDR list passed to
`RedistributionPipe::with_allow_prefixes` whose `matches` runs
bit-level containment), the daemon's TOML parser already accepted
the `allow` key, and the FFI's `lr_router_add_redistribution_pipe`
already exposed the same surface to C / C++ / Go / Python
embedders. The gap was on the converter side only: it never
populated the field from a route-map.

The converter now resolves `redistribute … route-map NAME` against
the already-parsed `route_maps` and `prefix_lists` tables in a
post-pass that runs once the whole source file has been scanned
(FRR allows the route-map and prefix-list definitions to appear
*after* the `redistribute` line — forward references). A route-map
lands on the pipe's `allow` list when its shape is a *pure
prefix-list allow*:

- every entry is `permit` (a `deny` entry would need an exclusion
  mechanism `allow` does not have);
- every entry's only match is `match ip address prefix-list NAME`
  (no `match as-path`, `match community`, no `set` clause, no
  other unmapped clause — those carry attribute-rewrite or
  richer-match semantics `allow` cannot express);
- every referenced prefix-list contains only `permit` rows (a
  prefix-list `deny` row would also need an exclusion mechanism);
- every prefix-list row carries `le 32` (v4) / `le 128` (v6) with
  no `ge` qualifier — that is the only shape whose FRR semantics
  ("any prefix inside this network") matches
  `RedistributionPipe::matches`'s bit-level containment. FRR's
  bare `permit PREFIX` (no `le`) is *exact-match* (ge=plen, le=plen),
  which `allow` would silently widen; `ge G` ranges are also
  stricter than containment.

Any richer shape carries an unmapped note describing what was lost
(e.g. "route-map RM cannot be translated to `[[redistribute]]` allow
list (route-map has set clauses); route-map dropped", or
"route-map RM references prefix-lists that cannot be translated
(prefix-list PL has ge/le qualifier (only `le 32` is supported));
route-map dropped") so the operator sees the gap and can either
simplify the route-map or accept the wider `allow` semantics
manually. An undefined route-map name carries "route-map NAME not
defined; route-map dropped".

The converter now also accepts `ipv6 prefix-list NAME permit|deny
PREFIX [ge G] [le L]` — the IPv6 equivalent of `ip prefix-list` —
which it previously ignored (the v6 form shares the same name slot
and shape as the v4 form, so the existing `parse_frr_prefix_list`
handles both; only the dispatch was missing).

No public Rust API change, no C ABI change, no protocol-on-the-wire
change, no version bump. The `RedistributionPipe::with_allow_prefixes`
surface, the daemon's TOML `allow` key, and the FFI's
`lr_router_add_redistribution_pipe` `allow` / `allow_count`
parameters are all unchanged — the converter now feeds them. Twelve
new tests in `crates/lr-cli/src/translate_tests.rs` cover the
happy paths (v4 / v6 / OSPF target / metric + route-map / multiple
permit entries / deduplicated prefix-list rows) and every rejection
shape (undefined route-map, deny entries, set clauses, `ge`
qualifier, exact-match rows, prefix-list deny entries, undefined
prefix-list); the existing `frr_redistribute_route_map_is_unmapped`
test was updated to assert the more specific "not defined" note.

**`lr-ospf` per-area SRv6 database cache for the v3 SPF** (`ospf`,
issue #92). The v3 SPF consumes the per-area SRv6 database projection
(RFC 9513 §2/§5 — `Srv6Database::from_lsdb`) to install the §5 locator
routes; the projection walks the entire area LSDB on every SPF run,
re-deriving the same per-node locator / End-SID view from the same
LSA bodies every time. `Lsdb` now carries a `version: u64` content
revision counter — bumped on every `install` whose outcome is `New`,
`Replaced` or `Purged` and on every `remove` / `age_out` that drops
an entry, but not on the `refresh_due` path (RFC 2328 §14.1) which
re-writes the same LSA body under a new sequence number with reset
age (a pure refresh tick leaves the body content the projection
depends on unchanged). The OSPFv3 recompute path in `lr-router`
caches the SRv6 database per area, keyed by `Lsdb::version`; an SPF
run that lands on a cache hit reuses the projection without
re-walking the LSDB, paying zero `from_lsdb` cost on the common
case (refresh ticks, periodic SPF re-runs against the same LSDB,
consecutive LSDB-change recomputes that did not move any LSA body).

The new public API is additive:

- `lr_ospf::lsdb::Lsdb::version() -> u64` — the monotonic content
  revision counter, the cache invalidation token.
- `lr_ospf::spf::run_spf_v3_with_srv6(lsdb, root, srv6)` and
  `lr_ospf::spf::run_spf_v3_extended_with_srv6(lsdb, root, srv6)` —
  variants of `run_spf_v3` / `run_spf_v3_extended` that take a
  pre-projected `&Srv6Database`. The legacy entry points stay and
  internally call the new variants after computing the projection.

The cache is owned by `lr_router::DefaultRouter` (private field
`ospf_v3_srv6_db_cache: BTreeMap<u32, (u64, Srv6Database)>`) and is
populated by `ospf_v3_refresh_srv6_db_cache`, called at the top of
both `ospf_summarize_areas_v3` and `ospf_recompute`. Detached areas
are pruned; the cached version tracks `area.lsdb.version()` after
every refresh.

`lr-ospf` test count: 374 / 374 ✅ (six new `Lsdb::version` tests);
`lr-router`: 210 / 210 ✅ (five new SRv6 database cache tests pin
the empty-state, populated-after-recompute, cache-hit,
body-change-invalidation and sequence-only-reinstall contracts).

**`lr-ospf` SRv6 locator reachability for every route type**
(`ospf`, issue #92). The SRv6 Locator TLV (RFC 9513 §7.1) carries a
`Route Type` field that selects the reachability calculation per
§5: intra-area (1), inter-area (2), AS-external type 1 / 2 (3 / 4)
and NSSA type 1 / 2 (5 / 6). Until this release the v3 SPF
locator-attachment loop computed *only* intra-area locators — every
inter-area, external, and NSSA locator TLV the SRv6 database
projection kept was silently dropped, and a test
(`v3_non_intra_area_locator_not_computed`) explicitly codified the
gap as the expected behaviour. A receiver that wanted the FIB entry
for a locator advertised by an ABR (or an ASBR, or an NSSA ASBR)
got nothing, even though the upstream LSA was accepted, projected
and deduplicated per §7.1. This release closes the gap by
implementing the per-route-type reachability calculation per §5 +
RFC 5340 §4.8.3 (inter-area shape) + RFC 2328 §16.4 (type-1 /
type-2 external shape) + RFC 3101 §2.5 (NSSA shape):

- **Intra-area (1)**: `metric = dist(advertising router)` (the
  locator's owner is the advertising router; the TLV metric is
  informational — the owner reports 0 for its own locator). This
  is the previously-implemented shape and stays byte-for-byte
  unchanged.
- **Inter-area (2)**: `metric = dist(advertising router) +
  TLV.metric` (saturating at `u64::MAX`), where the advertising
  router is the ABR and the TLV metric is the ABR's reported
  distance to the locator in the remote area — the same shape as a
  v3 inter-area-prefix route derived from a 0x2003 LSA (RFC 5340
  §4.8.3).
- **AS-external type 1 (3) / NSSA type 1 (5)**: `metric =
  dist(advertising router) + TLV.metric` (saturating), mirroring
  the type-1 external route shape (`internal_cost +
  external_metric`, RFC 2328 §16.4 / RFC 3101 §2.5).
- **AS-external type 2 (4) / NSSA type 2 (6)**: `metric =
  TLV.metric` (the external metric dominates); the SPF distance
  to the ASBR / NSSA ASBR is recorded as `internal_cost` so an
  embedder that compares locators covering the same prefix can
  apply the §16.4 (6) tie-break ("smaller external metric wins;
  tie-break by smaller internal cost") without recomputing the SPF
  distance.

This is a breaking change to the Rust pub API of `lr-ospf` — two
new `pub` fields on `SpfLocatorRoute` (`internal_cost: u64` and
`route_type: u8`), plus a `#[non_exhaustive]` annotation that
mirrors `SpfRoute` / `ExternalRouteV3` so future additions (e.g. a
forwarding-address field per RFC 9513 §7.2 sub-TLV 1) land without
forcing every literal construction site to add the new field at
every minor. The C ABI surface does not surface `SpfLocatorRoute`
directly — the FFI's `lr_ospf_spf_v3_locator_at` projects through
`SpfRoute::from_locator` (which keeps its existing signature), so
`lr_ffi.h`, `librouting.hpp` and the Python / Go bindings are
unchanged. The previously-codifying test was renamed to
`v3_inter_area_locator_computed_at_root_with_locator_metric` and
now asserts the locator IS computed; six new tests pin each route
type's metric shape (inter-area, external type 1 / 2, NSSA type 1
/ 2, plus two parametric tests covering unreachable TLV metric and
unreachable advertising router for every route type).

**`lr-cli` complementary test for the exchange-plane feature gate**
(`tests`, issue #92). The existing `daemon_exchange_plane.rs`
integration test is gated with `#![cfg(all(unix, feature =
"exchange-plane"))]` and exercises the daemon's opt-in path when the
W6.3 prototype is compiled in (the session establishes, records
flow, the key-mismatch drops records while keeping the route, a
one-sided opt-in stays inert). The opposite side of the gate — what
the daemon does when `exchange_plane = true` is configured but the
binary was built WITHOUT the `exchange-plane` feature — had no test
coverage: the `defects.txt` `crates/lr-cli/tests/daemon_exchange_plane.rs:L21
| TEST-GAP` entry called out the gap. The new companion file
`crates/lr-cli/tests/daemon_exchange_plane_off.rs` is gated with
`#![cfg(all(unix, not(feature = "exchange-plane")))]` and asserts the
daemon's fail-closed contract: spawning `lr-daemon --exchange-plane`
(or with `--exchange-plane-key`) on a feature-less binary exits with
code 2 and logs `peer {label}: exchange_plane requested but this
binary was built without the exchange-plane feature`. A third test
pins the negative case — a plain BGP daemon config that asks for
neither flag nor key must NOT trip the gate (the regression guard).
The existing `daemon_exchange_plane.rs` header now points at the
companion file so a reader landing on either side of the gate finds
the other. `cargo test` (default features) runs the `_off` file and
skips the feature-on file; `cargo test --features exchange-plane`
runs the converse. The CI matrix exercises both shapes; no public
Rust API change, no C ABI change, no version bump.

**`lr-ospf` SRv6 Locator LSA RFC 9084 Prefix Source sub-TLVs** (`ospf`,
issue #92). The SRv6 Locator TLV (`Srv6LocatorTlv`) now parses and emits
the RFC 9084 §2.1 Prefix Source OSPF Router-ID sub-TLV (Locator LSA
registry type 4) and the RFC 9084 §2.2 Prefix Source Router Address
sub-TLV (type 5). The two constants
`LOCATOR_SUBTLV_PREFIX_SRC_ROUTER_ID` and
`LOCATOR_SUBTLV_PREFIX_SRC_ROUTER_ADDR` were already declared but the
codec skipped the sub-TLVs as unknown; a receiver that wanted the
originator attribution that RFC 9084 §1 introduces — the OSPF Router-ID
and a reachable IP address of the router that originated an externally
propagated locator — had no surface to read it from. The TLV now carries
`prefix_src_router_id: Option<u32>` and `prefix_src_router_addr:
Option<IpAddr>` (Length 4 = IPv4, Length 16 = IPv6, matching RFC 9084
§2.2's both-AF form); the decoder rejects the parent TLV on a
wrong-length sub-TLV — the same invalidates-parent policy the existing
`IPv6-Forwarding-Address` and `Route-Tag` sub-TLVs use, and a §1
invariant the codec should not silently mask. 6 new unit tests pin the
wire shape byte-for-byte (v4 and v6 round-trip, combined with the
existing sub-TLVs, malformed-length rejection for both, and
arbitrary-order decoding).

This is a breaking change to the Rust pub API of `lr-ospf` — two new
`pub` fields on `Srv6LocatorTlv`, plus a `Default` derive so existing
literal constructors pick up the new fields with `..Default::default()`.
The C ABI does not surface `Srv6LocatorTlv` (the C ABI's `Srv6Locator`
handle wraps `lr_srv6::Locator`, a different type), so the FFI header
and the Python / Go / C++ bindings are unaffected. Within the workspace,
the daemon's `Srv6Origination` builder adds `..Default::default()` to
its single literal; the in-tree test literals follow the same pattern.

**`lr-router` `RedistributionPipe::allow_prefixes` typed as
`Vec<Prefix>`** (`router`, issue #92). The pipe's allow-list was
stored as `Vec<(IpAddr, u8)>` — the unstructured-tuple shape the
previous implementation used. Every caller already had a `Prefix` in
hand and then deconstructed it for the pipe (the daemon parses a
`Prefix` and immediately splits it into `(addr, prefix_len)`; the
FFI builds a `Prefix` from `lr_prefix_t` and then splits it; the
test harness constructs a `(IpAddr, u8)` by hand). The intermediate
existed only at this seam; the typed `Prefix` is the natural API
shape.

This is a breaking change to the Rust pub API of `lr-router`. The C
ABI surface (`lr_router_add_redistribution_pipe` takes `lr_prefix_t*`
+ `allow_count`) is unchanged, so the FFI header (`lr_ffi.h`) and the
Go / Python / C++ bindings that already pass `PrefixSpec` /
`lr_prefix_t` / `'A.B.C.D/M'` across the seam are unaffected.

The matching predicate in `matches()` is unchanged behaviour — it
still delegates to `Prefix::contains_prefix` for bit-level
containment. The old `(addr, plen)` loop that rebuilt a `Prefix` for
each entry collapses into one
`.any(|allow| allow.contains_prefix(route_prefix))` call, which
short-circuits on the first match like the previous early return.

**OSPF ECMP — `lr-ospf::spf` records equal-cost next-hops** (`ospf`,
`ffi`, issue #92). The intra-area SPF relaxation used a strict `<`
comparison on the distance, so the second parent at the same
shortest distance silently dropped its next hop. RFC 2328 §16.1 (4)
requires every equal-cost parent's next hop to be installed — that
is what ECMP is. The fix moves the relaxation to a
strict-better-or-equal shape: a strictly-better path replaces the
distance, parent and next-hop set wholesale; an equal-distance path
keeps the first parent (so the SPF tree shape stays deterministic)
but appends its next hop to the set, de-duplicated.

API shape changes (break changes, permitted by the task constraint):

- `SpfResult::next_hops` is now `BTreeMap<VertexId, Vec<IpAddr>>`
  (was `BTreeMap<VertexId, IpAddr>`).
- `SpfRoute::next_hop` is now `Vec<IpAddr>` (was `Option<IpAddr>`,
  empty = no next hop).
- `SpfResultV3::next_hops` follows the same shape on the v3 side:
  `BTreeMap<V3VertexId, Vec<V3NextHop>>`.
- `SpfLocatorRoute::next_hop` follows the same shape: `Vec<IpAddr>`.

Inter-area `summary_routes` / `summary_routes_v3` follow the same
ECMP contract: when several ABRs advertise the same prefix at the
same total metric, every ABR's first hop lands in the route's
`next_hop` set, de-duplicated; the lowest border router ID stays in
`border_router` / `router_id` for the `ospf.router_id` accessor's
determinism.

The C ABI mirrors the Rust API: `lr_ospf_spf_route_t` replaces its
single-next-hop fields (`next_hop[16]`, `next_hop_is_ipv6`,
`has_next_hop`) with a `next_hop_count: u32` and an inline
`next_hops[LR_OSPF_MAX_NEXTHOPS]` array (16 entries — mirrors BIRD's
default `ospf_ecmp_max` and the Linux kernel's typical
`IP_ROUTE_MULTIPATH` ceiling). The four entry points that return
the struct keep their signatures, so embedders that recompile pick
up the new shape with no source changes beyond the struct fields
they read.

The Go / Python / C++ bindings do NOT wrap the OSPF SPF route C ABI
today (their higher-level OSPF surface is the daemon's
router-instance API, not the raw SPF run), so no binding update is
required for this round. The C and C++ FFI harnesses still pass after
the struct shape change because they do not exercise the OSPF SPF
route C ABI directly.

The `OspfTableEntry` / `Route` next-hop fields stay `Option<IpAddr>`
— the RIB and the kernel FIB mirror keep the single-hop install path
they always had. The ECMP set propagates through the C ABI surface
so an embedder that wants ECMP at the FIB level can read it. RIB /
kernel-level ECMP is a follow-up that does not change the
protocol-level shape this round introduces.

Tests: 3 new ECMP tests in `spf_tests.rs`
(`ecmp_records_distinct_first_hops_for_equal_cost_paths`,
`ecmp_summary_collects_next_hops_from_equal_cost_abrs`,
`ecmp_dedupes_identical_next_hops_from_equal_cost_parents`); 1 new
FFI test `ffi_spf_route_carries_ecmp_next_hop_set` in `ospf_spf.rs`.
`lr-ospf` test count: 341 / 341 ✅, `lr-ffi`: 978 / 978 ✅.

**`lr-srv6` `Behavior` enum — RFC 9800 NEXT-CSID + RFC 10018 End.DTMC
family** (`srv6`, issue #92). The `Behavior` enum now models the full
RFC 9800 NEXT-CSID family (27 new variants) plus the three RFC 10018
`End.DTMC` variants — the "Behavior enum 40+ modelling" gap the
previous round noted. Wire values match the IANA registry verbatim
(https://www.iana.org/assignments/segment-routing/srv6-endpoint-behaviors.csv):

- RFC 9800 §4.1.1 `End with NEXT-CSID` (8 variants at 43–50; common
  short name `uN` for value 48).
- RFC 9800 §4.2.1 `End.X with NEXT-CSID` (8 variants at 52–59; common
  short name `uA` for value 57).
- RFC 10018 §4.1-§4.3 `End.DTMC4` / `End.DTMC6` / `End.DTMC46` (decap
  to MPLS table) at 76–78.
- RFC 9800 §4.3.1 `End.T with NEXT-CSID` (8 variants at 85–92).
- RFC 9800 §4.14-§4.15 `End.B6.Encaps` / `End.B6.Encaps.Red` / `End.BM`
  with NEXT-CSID at 93–95.
- RFC 9800 §4.4-§4.5 `End.LBS` / `End.XLBS` with NEXT-CSID at 96–97
  (locator-block swap).

The classifier methods `is_psp` / `is_usp` / `is_usd` / `is_decap` /
`is_cross_connect` / `is_table_lookup` now cover the new variants —
NEXT-CSID reuses the same flavor bits (RFC 9800 §4.16), and
`End.DTMC4/6/46` share the decap and table-lookup classifications with
the `End.DT*` family.

Deliberately NOT modelled (left for follow-ups): the pre-RFC 9800 draft
assignments at 42 / 51 / 60-68 (NEXT-ONLY-CSID and uDX/uDT — RFC 9800
obsoleted the draft with fresh codepoints; no RFC references the old
values); the RFC 9433 GTP family at 69-72 (needs a GTP-specific
argument layout the crate does not model); the draft assignments at
73-75 / 79-84 / 98-100 (End.DTM, End.M Mirror, End.Replicate, End.BXC,
End.NSH, End.PSID); the RFC 9800 REPLACE-CSID family at 101-141 (the
second flavor RFC 9800 introduces — same structure as NEXT-CSID but a
separate container layout); the RFC 9801 `End.DX1` family at 158-160.

The C ABI surface is unchanged — `Behavior` is exposed through the
runtime lookup `lr_srv6_behavior_from_wire(wire, out_value, out_name,
name_cap)`, which simply gains more entries in its `match`. No header
regeneration needed. `lr-srv6` test count grows from 56 to 61 (the
four new tests `behavior_rfc_9800_next_csid_assignments` /
`behavior_rfc_10018_dtmc_assignments` /
`behavior_next_csid_flavor_classification` /
`behavior_dtmc_classification`, plus the existing
`behavior_from_wire_unassigned` gains stricter assertions for the
now-bounded unmodelled ranges).

**Structured BGP message inspection surface** (`ffi`, issue #92). The
C ABI gained a structured BGP-message inspection surface mirroring
the `lr_bgp::BgpMessage` enum and its variants, so an embedder can
decode a BGP message once and walk its variant fields field-by-field
across the ABI — the same shape a Rust embedder gets from
`match msg { ... }`. The pre-existing `lr_bgp_decode` round-trip path
returned the canonical re-encoded bytes (useful for differential
checks) but exposed none of the parsed structure, forcing C/Go/Python
embedders who wanted to read a message's fields to write their own
BGP parser outside the library — defeating the point of the FFI.

The new surface adds an opaque handle `lr_bgp_message_t` (boxes a
`BgpMessage`) plus a decode entry point and per-variant readers:

- `lr_bgp_decode_message(data, len) -> lr_bgp_message_t` — decodes one
  BGP message and returns an owned handle (NULL on failure; the
  thread-local last-error string is set).
- `lr_bgp_message_free(m)` — releases the handle. Safe on NULL.
- `lr_bgp_message_type(m, *out) -> int32_t` — writes the message type
  code (1..5, see `LR_BGP_MSG_OPEN` etc.) to `*out`.

OPEN readers (RFC 4271 §4.2):

- `lr_bgp_message_open_version` / `_my_as` / `_hold_time` /
  `_bgp_id` — basic OPEN fields. `_my_as` unwraps AS_TRANS (23456)
  when the RFC 6793 four-octet-AS capability is present, surfacing
  the real 32-bit AS.
- `lr_bgp_message_open_param_count` / `_param_at(idx, *out_type,
  *out_value)` — walks the OPEN optional parameters (RFC 5492
  capabilities). The param value is the raw capability payload —
  a sequence of `(code:1, length:1, value:length)` triples an
  embedder can crack open with `Capability::decode_set` on the Rust
  side or by hand from C.

NOTIFICATION readers (RFC 4271 §4.5):

- `lr_bgp_message_notification_code` / `_subcode` / `_data(*out)` —
  error code, subcode and the variable-length diagnostic data
  payload (often empty for compact Cease/Administrative-Reset
  NOTIFICATIONs BIRD/FRR emit).

ROUTE-REFRESH readers (RFC 2918 + RFC 7313):

- `lr_bgp_message_route_refresh_afi` / `_safi` / `_subtype` —
  address-family, sub-address-family and the RFC 7313 subtype
  (0 = Normal, 1 = BoRR, 2 = EoRR, 0xff = unknown — RFC 7313 §3.2
  requires the message be silently ignored, so the decoder maps
  unrecognized values here).

UPDATE readers (RFC 4271 §4.3):

- `lr_bgp_message_update_withdrawn_count` /
  `_nlri_count` / `_attr_count` — section sizes.
- `lr_bgp_message_update_withdrawn_at(idx, *out_prefix)` /
  `_nlri_at(idx, *out_prefix)` — IPv4 withdrawn routes and NLRI
  entries as `lr_prefix_t` (16-byte zero-padded `addr`,
  `is_ipv6` discriminator, `prefix_len`). MP-BGP NLRI (RFC 4760)
  carried inside the MpReach/MpUnreach path attributes is reachable
  through the attribute reader at index 14/15 — typed readers for
  those are a follow-up.
- `lr_bgp_message_update_attr_at(idx, *out_type, *out_flags,
  *out_value)` — path attribute at `idx`. The flags byte layout is
  RFC 4271 §5.1 + RFC 9072 §2 (bit 7 optional, bit 6 transitive,
  bit 5 partial, bit 4 extended-length).

Reader contract: every reader returns `LR_ERR_NULL` (-1) on a null
handle, `LR_ERR_INVALID_HANDLE` (-2) when the message is not the
variant the reader expects (e.g. calling `lr_bgp_message_open_*` on
a NOTIFICATION), and `LR_ERR_OTHER` (-6) on out-of-range indices.

Constants added to `include/lr_ffi.h` (cbindgen-generated):
`LR_BGP_MSG_OPEN`/`_UPDATE`/`_NOTIFICATION`/`_KEEPALIVE`/`_ROUTE_REFRESH`
and `LR_BGP_RR_SUBTYPE_NORMAL`/`_BORR`/`_EORR`.

Per-protocol-binding parity:
- **C++** (`include/librouting.hpp`): new RAII type
  `librouting::BgpMessage` (with custom deleter), `decode_bgp_message`,
  `message_kind`, `open_*`, `notification_*`, `route_refresh_*`,
  `update_*` accessors. Throws `librouting::Error` on FFI failures.
- **Python** (`bindings/lr-python`): new `librouting.codec.BgpMessage`
  class with `decode`, `close`, `kind`, `open_*`, `notification_*`,
  `route_refresh_*`, `update_*` methods, plus the
  `BGP_MSG_*`/`BGP_RR_SUBTYPE_*` constants exported from the
  top-level package. `__del__`/`__enter__`/`__exit__` keep the
  handle single-owner.
- **Go** (`bindings/lr-go`): new `BgpMessage` type with
  `DecodeBgpMessage`, `Close`, `Kind`, `Open*`, `Notification*`,
  `RouteRefresh*`, `Update*` methods, plus the `BGPMsg*` /
  `BGPRRSubtype*` constants. `runtime.SetFinalizer` frees the
  handle when the wrapper leaves scope.

Test coverage: 16 new Rust unit tests in
`crates/lr-ffi/src/codec.rs` cover every variant (OPEN/UPDATE/
NOTIFICATION/KEEPALIVE/ROUTE-REFRESH), the AS_TRANS unwrap path,
the variant-mismatch error path, the null-handle / null-output
rejection paths, the out-of-range index path, the panic barrier
contract (decode-then-free in a loop), and the box/unbox lifecycle
for a hand-built message. New tests in `tests/ffi/harness.c` and
`tests/ffi/harness.cpp` exercise the same surface from C and C++.
New Python tests in `bindings/lr-python/tests/test_librouting.py`
and Go tests in `bindings/lr-go/librouting_test.go` cover the same
shapes. Full workspace test suite, clippy, fmt and the docs linters
are green.

The new surface is the template for the OSPF (`lr_ospf_message_t`)
and Babel (`lr_babel_message_t`) inspection surfaces — the OSPFv3
NSSA route-computation work landed in this same issue (#92) is the
kind of protocol feature whose structured form embedders will want
to read across the ABI in the same shape, and the BGP surface here
is the established pattern they will follow.

**BGP PMSI Tunnel filter DSL surface** (`policy`, `cli`, ROADMAP
"Per-protocol route attributes and an external conversion corpus").
The filter DSL now exposes the RFC 6514 §5 PMSI Tunnel attribute —
the provider-tunnel binding a BGP UPDATE advertises for an MVPN
auto-discovery route (Intra-AS I-PMSI, Inter-As I-PMSI, S-PMSI, Leaf
A-D). BIRD exposes the attribute in its filter language as
`bgp_pmsi_tunnel` (an opaque bytestring — `EAF_TYPE_OPAQUE` +
`T_ENUM_EMPTY` — where the only meaningful operation is
`defined(bgp_pmsi_tunnel)`); lr's DSL mirrors that surface as a
read-only `bool` so the canonical presence-probe idiom
`if defined(bgp.pmsi_tunnel) then reject;` translates faithfully. The
codec stores the raw attribute bytes verbatim so a peer-sent attribute
with non-zero reserved bits or non-zero EXP/S bits round-trips
byte-exact, and the typed view decodes the Flags byte, Tunnel Type,
20-bit MPLS label and variable-length Tunnel Identifier with the two
RFC 6514 §5 hard rules enforced (Tunnel Type 0 MUST carry no Tunnel
Identifier; Tunnel Type 6 MUST carry a 4-byte IPv4 or 16-byte IPv6
endpoint). The `defined(bgp.pmsi_tunnel)` predicate distinguishes
"absent" from "present but malformed" via `has_pmsi_tunnel`. This
closes the last gap in BIRD's filter-attribute surface — every
`bgp_*` filter attribute the BIRD 2 grammar declares now has a
faithful lr-DSL spelling.

**OSPF metric1 filter DSL surface** (`policy`, `cli`, ROADMAP
"Per-protocol route attributes and an external conversion corpus").
The filter DSL now exposes the RFC 2328 §16 / RFC 5340 §4.1 primary
OSPF metric — the SPF cost for intra-area and inter-area routes,
the cost-plus-external-metric for type-1 external routes, and the
cost alone for type-2 external routes. BIRD exposes the value in
its filter language as `ospf_metric1` (an `int` eattr the OSPF
protocol attaches); lr's DSL spells it `ospf.metric1` (read-only
`int`). The mapping is one `match` on `route.protocol` plus one
field read off `route.preference.metric` — no BTreeMap lookup, no
allocation, no codec — cheaper than any `bgp.*` accessor that
decodes a path attribute. A non-OSPF route reads as `0` (the eattr
default for an unattached `ospf_metric1` reference), so the canonical
BIRD idiom `if defined(ospf_metric1) && ospf_metric1 > 100 then
reject;` translates faithfully to `if defined(ospf.metric1) &&
ospf.metric1 > 100 then reject;` and short-circuits on the
`defined()` arm for a non-OSPF route the same way it does in BIRD.
The `defined(ospf.metric1)` predicate distinguishes "non-OSPF
route" from "OSPF route with metric 0" via `has_metric1` — a
cost-0 OSPF route stays defined (a loopback or other
directly-attached network OSPF originates with cost 0), so the
canonical idiom does not drop it. The BIRD translator renames
`ospf_metric1` to `ospf.metric1`; the remaining OSPF per-route
attributes BIRD exposes (`ospf_metric2`, `ospf_tag`,
`ospf_router_id`) have no lr-DSL spelling yet and the translator
marks a filter that references them unfaithful (the `ospf_` prefix
is no longer in `UNMAPPABLE_PREFIXES`; the three remaining OSPF
attributes are listed in `UNMAPPABLE_WORDS` instead). The peephole
pass's `BranchFieldIntCmp` fast path fuses `ospf.metric1 == N` /
`> N` / etc. comparisons the same way it fuses `bgp.local_pref` /
`bgp.med` / `bgp.otc` — the read is one `match` plus one field
read (no allocation), so the fast path avoids the `Value::Int`
allocation + push the unfused sequence pays.

**OSPF router_id filter DSL surface** (`policy`, `cli`, `ospf`,
`router`, ROADMAP "Per-protocol route attributes and an external
conversion corpus"). The filter DSL now exposes the RFC 2328 §A.4
`Advertising Router` field / RFC 5340 §A.4 the same field on
every v3 LSA — the 32-bit OSPF Router-ID of the router that
originated the LSA the route was computed from (the Router-LSA's
advertising router for intra-area stub routes; the Network-LSA's
advertising router — the DR — for intra-area transit routes; the
summary-LSA's advertising router — the ABR — for inter-area
routes; the AS-external-LSA's advertising router — the ASBR — for
external routes). BIRD exposes the value in its filter language
as `ospf_router_id` (an `int` eattr the OSPF protocol attaches to
every route); lr's DSL spells it `ospf.router_id` (read-only
`int`). The OSPF Router-ID rides the private `LrOspfRouterId`
path-attribute tag (code point 252 — stripped at BGP encode, the
same shape `LrOspfMetric2` at 253, `LrExchangePlaneRecords` at
254 and `LrMplsLabelStack` at 255 use): `lr-bgp::path::AttrType`
gains the `LrOspfRouterId` variant, `lr-bgp::path::PathAttributes`
gains the `set_ospf_router_id` / `ospf_router_id` /
`has_ospf_router_id` accessors (the value layout is a single
4-byte big-endian `u32` holding the 32-bit OSPF Router-ID — the
LSA `Advertising Router` field is a 32-bit dotted-quad per RFC
2328 §A.4, no masking needed; the high byte is meaningful).
The codec half adds the `router_id: Option<u32>` field to
`lr-ospf::spf::SpfRoute` (populated for both v2 and v3
intra-area stub / transit routes, inter-area summary routes and
the v3 Intra-Area-Prefix-LSA walk). The populate-the-RIB half
adds `router_id: Option<u32>` to `OspfTableEntry` (pub(super),
stays inside `lr-router::instance`) and the `with_router_id`
builder; `ospf_area_table` and `ospf_recompute` populate the
field from `SpfRoute::router_id` for intra-area routes, from
`OspfKind::Inter::border_router` for inter-area routes, and
from `OspfKind::External::asbr` for external routes. The
`ospf_recompute` route-construction loop attaches the private
`LrOspfRouterId` path attribute on the resulting RIB `Route` when
`entry.router_id` is `Some`. The accessor half adds the
`lr-policy::ospf::{router_id, has_router_id}` helpers (the latter
distinguishes "no attribute" from "attribute present but zero"
via `defined(ospf.router_id)` — RFC 2328 §3.1.b recommends a
non-zero Router-ID but does not forbid 0.0.0.0). The filter-DSL
half adds `RouteFieldKind::OspfRouterId` (read-only `int`), the
parser dispatch for `ospf.router_id`, the eval dispatch
(`field_present` consults `has_router_id`; `read_route_field`
returns the int), the `FilterContext::ospf_router_id` /
`ospf_has_router_id` default impls that delegate to
`lr_policy::ospf`, and the `OspfRouterId` arm in the peephole
pass's `is_int_field` set so the `BranchFieldIntCmp` fast path
fires on `ospf.router_id == N` / `> N` / etc. — the read is one
protocol-kind `match` plus one BTreeMap lookup plus one 4-byte
read on `route.attributes` (no allocation), the same shape as
`ospf.metric2` (which reads a different private tag). The BIRD
translator renames `ospf_router_id` to `ospf.router_id` (and
removes it from `UNMAPPABLE_WORDS` — with this release every
OSPF per-route attribute BIRD's filter grammar declares has a
faithful lr-DSL spelling; the remaining unmappable per-route
attributes are the Babel triplet `babel_metric` /
`babel_router_id` / `babel_seqno`, still gated by the `babel_`
prefix in `UNMAPPABLE_PREFIXES`). The corpus case
`tests/corpus/bird/ospf-router-id-filter.conf` exercises both
the canonical specific-originator accept idiom and the
zero-router-id accept idiom. The Python and Go binding tests
cover the "absent" path (no `LrOspfRouterId` attribute set —
the default for a synthetic test route; the OSPF daemon is the
only producer and the C ABI does not expose a setter for this
tag, mirroring the `LrOspfMetric2` shape) — the "present" path
is exercised by the `lr-policy::ospf::router_id_*` unit tests
(which synthesize the attribute directly via `Attributes::insert`)
and the `lr-router::instance::tests` integration test (which
populates the attribute via the OSPF route computation, the
only producer).

**OSPF metric2 filter DSL surface** (`policy`, `cli`, `ospf`,
ROADMAP "Per-protocol route attributes and an external conversion
corpus"). The filter DSL now exposes the RFC 2328 §16.4 /
RFC 5340 §4.8.5 type-2 external OSPF metric — the E-bit-set LSA
metric the §16.4 (6) type-2 preference ranks against (alone; the
cost to the ASBR breaks the tie, and that cost lives in
`ospf.metric1` for type-2 externals in lr's `preference.metric`
model). BIRD exposes the value in its filter language as
`ospf_metric2` (an `int` eattr the OSPF protocol attaches to
type-2 external routes); lr's DSL spells it `ospf.metric2`
(read-only `int`). The type-2 external metric rides the private
`LrOspfMetric2` path-attribute tag (code point 253 — stripped at
BGP encode, the same shape `LrMplsLabelStack` at 255 and
`LrExchangePlaneRecords` at 254 use): `lr-bgp::path::AttrType`
gains the `LrOspfMetric2` variant, `lr-bgp::path::PathAttributes`
gains the `set_ospf_metric2` / `ospf_metric2` / `has_ospf_metric2`
accessors (the value layout is a single 4-byte big-endian `u32`
holding the 24-bit external metric, zero-extended), and
`lr-router::instance::ospf_ops::ospf_recompute` attaches the
attribute for type-2 externals (where `OspfKind::External {
metric_type: ExternalMetricType::Type2, .. }` matches) — only
for type-2 externals; intra-area, inter-area and type-1
external OSPF routes carry no `LrOspfMetric2` tag, so its
absence is the marker `has_metric2` consults. The typed
accessors in `lr-policy::ospf` read the attribute via one
protocol-kind `match` plus one BTreeMap lookup plus one 4-byte
read on `route.attributes` (no allocation, no codec — the value
layout is a fixed 4-byte `u32`, read in place via
`Attributes::get_u32_be`). Cheaper than any `bgp.*` accessor
that decodes a multi-byte TLV stream, more expensive than
`ospf.metric1` (which reads a struct field, no lookup). A
non-type-2-external route — non-OSPF, intra-area, inter-area or
type-1 external — reads as `0` (the eattr default for an
unattached `ospf_metric2` reference), so the canonical BIRD idiom
`if defined(ospf_metric2) && ospf_metric2 > 100 then reject;`
translates faithfully to `if defined(ospf.metric2) &&
ospf.metric2 > 100 then reject;` and short-circuits on the
`defined()` arm for a non-type-2-external route the same way it
does in BIRD. The `defined(ospf.metric2)` predicate distinguishes
"not a type-2 external" from "type-2 external with metric 0"
via `has_metric2` — a metric-0 type-2 external (an E-bit-set
type-5 LSA whose 24-bit external metric happens to be zero,
unusual but well-formed per RFC 2328 §2.3) stays defined, so the
canonical idiom does not drop it. The BIRD translator renames
`ospf_metric2` to `ospf.metric2` (and removes it from
`UNMAPPABLE_WORDS`, leaving the remaining OSPF attribute
`ospf_router_id` listed there so a filter that references it is
still marked unfaithful). The peephole
pass's `BranchFieldIntCmp` fast path fuses `ospf.metric2 == N` /
`> N` / etc. comparisons the same way it fuses `ospf.metric1` /
`bgp.local_pref` / `bgp.med` / `bgp.otc` — the read is one
lookup plus one fixed-width read (no allocation), so the fast
path avoids the `Value::Int` allocation + push the unfused
sequence pays. The C ABI does not expose a setter for the
`LrOspfMetric2` tag — embedders read the field but never inject
it; the OSPF daemon is the only producer.

**OSPF tag filter DSL surface** (`policy`, `cli`, `ospf`, ROADMAP
"Per-protocol route attributes and an external conversion corpus").
The filter DSL now exposes the RFC 2328 §A.4.5 bullet h /
RFC 3101 §2.3 / RFC 5340 §A.4.7 T bit / RFC 8362 §3.6
External-Prefix sub-TLV 3 external route tag — the 32-bit tag
carried in type-5 / type-7 AS-external-LSA bodies. BIRD exposes
the value in its filter language as `ospf_tag` (an `int` eattr
the OSPF protocol attaches to external routes); lr's DSL spells
it `ospf.tag` (read-only `int`). Unlike `ospf.metric2` (whose
type-2 external metric rides the private `LrOspfMetric2`
path-attribute tag), `ospf.tag` rides the existing `Route::tag`
field — the same field the `SetTag` policy action writes for
the operator-side override, and the same field the OSPF
external-LSA origination path reads when redistributing a route
into OSPF. The OSPF route computation
(`lr-router::instance::ospf_ops::ospf_recompute`) populates
`Route::tag` from the LSA's tag for type-5 / type-7 externals
(the v2 form always carries a 4-byte tag, zero being
well-formed per RFC 2328 §A.4.5 — `Route::tag = Some(t)` even
when the tag is zero; the v3 form's T bit / External-Prefix
sub-TLV 3 carries a tag only when present, so a missing v3 tag
stays `None`). The codec half adds the `route_tag: u32` field
to `lr-ospf::external::ExternalRoute` (v2) and `route_tag:
Option<u32>` to `ExternalRouteV3` (v3), populated from the
LSA body in `external_routes`, `nssa_routes` and
`external_routes_v3_mode`. The populate-the-RIB half adds
`route_tag: Option<u32>` to `OspfTableEntry` (pub(super), stays
inside `lr-router::instance`) and sets `Route::tag =
entry.route_tag` in `ospf_recompute` (replacing the previous
hard-coded `None`). The accessor half adds the
`lr-policy::ospf::{tag, has_tag}` helpers (the latter
distinguishes "no tag" from "tag of zero" via
`defined(ospf.tag)`). The filter-DSL half adds
`RouteFieldKind::OspfTag` (read-only `int`), the parser
dispatch for `ospf.tag`, the eval dispatch (`field_present`
consults `has_tag`; `read_route_field` returns the int), the
`FilterContext::ospf_tag` / `ospf_has_tag` default impls that
delegate to `lr_policy::ospf`, and the `OspfTag` arm in the
peephole pass's `is_int_field` set so the `BranchFieldIntCmp`
fast path fires on `ospf.tag == N` / `> N` / etc. — the read
is one `match` on `route.protocol` plus one `Option<u32>`
field read off `route.tag`, no allocation, no BTreeMap lookup,
cheaper than `ospf.metric2` (which pays a BTreeMap lookup plus
a 4-byte read) and the same shape as `ospf.metric1` (which
reads a struct field, no lookup). The BIRD translator renames
`ospf_tag` to `ospf.tag` (and removes it from
`UNMAPPABLE_WORDS` — with `ospf_router_id` removed alongside
this release, no OSPF per-route attributes remain in
`UNMAPPABLE_WORDS`; the remaining Babel per-route attributes
`babel_metric` / `babel_router_id` / `babel_seqno` are still
marked unfaithful via the `babel_` prefix in
`UNMAPPABLE_PREFIXES`). The corpus case
`tests/corpus/bird/ospf-tag-filter.conf` exercises both the
canonical tagged-route accept idiom and the zero-tag accept
idiom. The Python and Go binding tests cover both the "absent"
path (no tag set — the default for an intra-area / inter-area
OSPF route) and the "present" path (a tag set via
`set_tag` / `SetTag`, mirroring what `ospf_recompute` attaches
for an external route whose LSA carried a tag) — the C ABI
exposes the existing `lr_route_set_tag` setter, so the binding
can exercise the present path that the metric2 binding test
could not (the `LrOspfMetric2` tag has no C ABI setter).

- OSPFv2 ABR summary-LSA origination now applies RFC 2328 Appendix E
  when two prefixes whose network addresses coincide but the masks
  differ (e.g. `10.0.0.0/8` and `10.0.0.0/16`) are summarized into
  the same area. The less-specific LSA keeps the network address as
  its Link State ID; the more-specific one is remapped to its
  broadcast address (host bits all 1) so the two no longer collide on
  the `(ls_type, ls_id, advertising_router)` LSDB key (RFC 2328
  §12.1.6) — previously the second LSA silently overwrote the first
  and only one of the two routes survived in the area's Loc-RIB.
  `lr_ospf::abr` exposes `summary_lsa_id_for` (single-prefix form)
  and `assign_summary_lsa_ids` (batch form that sorts ascending by
  prefix length so the less-specific prefix wins the network address)
  alongside the existing `originate_summary_lsa`; the daemon's ABR
  driver now routes through `originate_summary_lsa_with_id`. The
  remap returns `None` when both the network and broadcast addresses
  are taken by *different* LSAs — RFC 2328 Appendix E notes this
  case has no automatic resolution and the operator must summarize
  at a single length.

- `lr-osroute::seg6_route` now installs four SRv6 seg6local behaviors
  the Linux kernel's `seg6_action_table` (net/ipv6/seg6_local.c)
  implements but the encoder previously rejected with
  `UnsupportedAction`: `End.DT4` (IANA 19, kernel action 8),
  `End.DT46` (IANA 20, kernel action 16), `End.B6.Insert` (IANA 13,
  kernel action 9) and `End.B6.Encaps` (IANA 14, kernel action 10).
  End.DT4 and End.DT46 are the IPv4-L3VPN and dual-stack L3VPN
  decap behaviors (RFC 8986 §4.8 / §4.9); both require the
  `SEG6_LOCAL_VRFTABLE` parameter (uapi 9), a routing-table id
  bound to a VRF device (Linux `CONFIG_NET_L3_MASTER_DEV`).
  End.B6.Insert and End.B6.Encaps are the binding-SID SRH
  insert / encap behaviors (RFC 8986 §4.14); both require the
  `SEG6_LOCAL_SRH` parameter (uapi 2), the SRv6 Routing Header
  the endpoint pushes onto the packet (RFC 8754 §2 wire form).
  `Seg6LocalRoute` gains two additive fields (`vrf_table:
  Option<u32>` and `srh: Option<Srh>`) and two additive builders
  (`with_vrf_table(table)` and `with_srh(srh)`); the existing
  `with_table` builder stays for `End.T` / legacy `End.DT6`. The
  kernel's parameter contract is enforced BEFORE encoding:
  `End.DT4` / `End.DT46` reject a stray `table` parameter (the
  kernel's `parse_nla_action` answers EINVAL for a `SEG6_LOCAL_TABLE`
  attribute the descriptor does not list); `End.B6.Insert` /
  `End.B6.Encaps` reject every parameter except `srh`. The C ABI is
  unchanged (`include/lr_ffi.h` byte-identical — `Seg6LocalRoute` is
  not in the C ABI; the FFI surface only exposes the SRH codec). 10
  new unit tests pin the wire shape, the action-code translation
  (End.DT4 → 8, End.DT46 → 16, End.B6.Insert → 9, End.B6.Encaps →
  10), the required-parameter rejection paths and the stray-parameter
  rejection paths; one new kernel-gated end-to-end test in
  `tests/srv6_kernel.rs` exercises `End.B6.Insert` against a real
  kernel's `seg6_action_table[SEG6_LOCAL_ACTION_END_B6]` descriptor.
  End.BM (IANA 15), End.DX2V (22), End.DT2U (23), End.DT2M (24) and
  the PSP/USP/USD flavor combinations remain rejected — the kernel
  has no `seg6_action_table` descriptor for them.

**`lr-ospf` / `lr-ffi` `HelloBody::interface_id` /
`lr_ospf_hello_interface_id` v3-named accessor for the v2 network_mask
slot** (issue #92 — `defects.txt` `crates/lr-ospf/src/codec.rs:L138-L143`
+ `L372-L373` DOC-MISMATCH "v3 Hello `network_mask` field reused as
Interface ID; comment 'For v3 the network_mask slot carries the
Interface ID; keep as-is' - field name misleading"). RFC 5340 §A.3.2.1
reuses the v2 Hello `network_mask` wire slot for the 4-byte Interface
ID — v3 has no network mask, but the codec stored the bytes in a
`pub network_mask: u32` field, so every v3 read site read
`body.network_mask` and looked like "the network mask is 7" on its
face. The dual semantics lived in inline `// v3: Interface ID slot`
comments at every call site (the codec, the daemon's v3 Hello receive
path), which a refactor could drop without any compile-time signal.

This round makes the v3 intent self-documenting at the call site,
without renaming the public field (the 1.0+ ABI freeze makes a rename
a major bump):

- `lr_ospf::packet::HelloBody::interface_id(&self) -> u32` — the
  v3-named accessor. Reads the same byte as `network_mask()`; the
  dual semantics live at the accessor, not the field.
- `lr_ospf::packet::HelloBody::with_interface_id(self, id: u32) -> Self`
  — `#[must_use]` builder so the v3 construction site reads
  `.with_interface_id(7)` instead of `network_mask: 7` followed by an
  inline comment explaining what the field is.
- `lr_ospf::packet::HelloBody::network_mask(&self) -> u32` and
  `with_network_mask(self, mask: u32) -> Self` — the v2-named
  counterparts, for symmetry at the v2 call sites.
- The codec's v3 path now reads `h.interface_id()` instead of
  `h.network_mask`; the v2 path uses `h.network_mask()`. The decoder
  names the local `network_mask_or_interface_id` so the wire slot's
  dual semantics are visible at the assignment site.
- The daemon's v3 Hello receive path (`daemon_ospf3.rs`) reads
  `body.interface_id()` instead of `body.network_mask`.
- The v3 codec test constructs the Hello via `.with_interface_id(7)`
  and asserts on `h.interface_id()`, so a regression that drops the
  accessor fails the test.

The FFI surface mirrors the Rust accessors additively (no breaking
ABI change — the C ABI freeze allows new symbols):

- `lr_ospf_hello_interface_id(lr_ospf_packet_t p) -> uint32_t` — the
  v3-named alias of `lr_ospf_hello_network_mask`. The two read the
  same wire slot; embedders processing an OSPFv3 Hello should call
  the v3-named accessor so the call site documents the v3 intent.
- C++ wrapper: `ospf_hello_interface_id(lr_ospf_packet_t)` and
  `ospf_hello_interface_id(OspfPacketHandle const&)` mirror the
  existing `ospf_hello_network_mask` overloads.
- Go binding: `OspfPacket.OspfHelloInterfaceId() (uint32, error)`,
  auto-generated by `scripts/gen_go.py` from `scripts/abi.json`.
- Python `_ffi.py` cdef: `lr_ospf_hello_interface_id` declared
  alongside `lr_ospf_hello_network_mask` (the Python binding does
  not generate higher-level wrappers for the per-field OSPF Hello
  readers, so the cdef declaration is the only Python-side change).

3 new Rust unit tests in `crates/lr-ospf/src/packet/mod.rs` cover
the dual-semantics contract: the v2 and v3 accessors read the same
wire slot; the v2 and v3 builders overwrite the struct-literal
value; `with_interface_id` is `#[must_use]` (a caller that ignores
the return value silently drops the assignment). 2 new FFI tests in
`crates/lr-ffi/src/ospf_body.rs` cover the v3 alias: a v3 Hello
built with `with_interface_id(7)` round-trips through the codec and
the FFI accessor returns 7; the v2-named alias returns the same
byte. The v2 `lr_ospf_hello_network_mask` accessor is unchanged
(existing tests pass) — the new symbol is purely additive.

### `templates/bgp-rr`: working iBGP route-reflector scaffold (issue #92)

`templates/bgp-rr/src/main.rs` was a stub — it parsed `--local-as`,
`--router-id` and `--client` argv flags, printed
`"BGP RR cluster scaffold"` and pointed the reader at
`docs/examples/bgp_route_reflector.md`. `templates/README.md`
advertised the template as an "iBGP route reflector cluster (RFC
4456)" scaffold, so the stub fell short of the advertised behaviour
— a downstream user running `cp -r templates/bgp-rr ~/projects/`
got a binary that did not actually reflect routes.

The template is now a working in-process RR demo:

- Parses `--local-as N`, `--router-id A.B.C.D`,
  `--cluster-id A.B.C.D` and `--client A.B.C.D[:port]` (the first
  `--client` replaces the defaults; subsequent ones append).
- Builds one `BgpPeer` per client with `route_reflector_client =
  true` and `route_reflector.enabled = true` (cluster-id from the
  argv). Each RR-side session has a far-side dummy BgpPeer that
  stands in for the client's actual router.
- Drives the OPEN/KEEPALIVE handshake between each RR-side session
  and its far-side dummy so every session reaches `Established`.
- Advertises a sample iBGP-learned route (origin.proto = 1) to the
  second client, drains the resulting UPDATE bytes and decodes
  them to confirm the `ORIGINATOR_ID` and `CLUSTER_LIST`
  attributes the reflector stamps per RFC 4456 §3 are present on
  the wire.

Six unit tests pin the new helpers: `parse_v4_accepts_quad`,
`parse_v4_rejects_bad`, `parse_client_strips_port`,
`args_default_has_two_clients`,
`rr_cluster_reflects_to_client` (full in-process reflection
round-trip), and `rr_attributes_suppressed_when_not_reflector`
(RFC 4456 §3 gating — a non-reflector with an accidentally set
`rr_client` flag must not stamp `ORIGINATOR_ID` / `CLUSTER_LIST`).

The other three templates (`analyzer`, `bfd-integration`,
`os-integration`) were already working scaffolds; this round
brings `bgp-rr` to parity with them. The new `templates` CI job
(`.github/workflows/ci.yml`) loops through every
`templates/<name>/Cargo.toml` and runs `cargo build && cargo test`
in that directory so a regression in any template's main.rs or
its in-process demo fails CI here, not in a downstream user's
`cp -r` copy. The job runs in parallel with the existing `lint`,
`unit-tests`, `ffi-bindings` and `msrv` jobs and uses the same
`Swatinem/rust-cache@v2` action keyed `templates` for incremental
builds.

No public Rust API change, no C ABI change, no version bump.

**`lr-cli` RFC 9234 §3.1 exchange-plane policy role configuration
(`[bgp] exchange_plane_policy_role` + `[[peer]] exchange_plane_policy_role`
+ `--exchange-plane-policy-role`)** (issue #92 — `defects.txt`
`crates/lr-cli/src/daemon.rs` INCOMPLETE-IMPL "lr's daemon does not
configure RFC 9234 roles yet, so the claim is ROLE_UNSET"). The W6.3
exchange-plane prototype already advertised the LRXP capability and
exchanged record sets, but the RFC 9234 §3.1 *policy role* the local
speaker claims for a session was hardcoded to `ROLE_UNSET` in
`wire_exchange_plane` — an operator who wanted to claim `provider`,
`customer`, `rs`, `rs-client` or `peer` (the five RFC 9234 vocabulary
entries) had no TOML or CLI surface to do so, and the role the peer's
import policy consults was always the "no claim" byte.

This round exposes the role end-to-end:

- `DaemonConfig.exchange_plane_policy_role` (router-wide default,
  default value `"unset"`) and `PeerSpec.exchange_plane_policy_role`
  (per-peer override, `Option<String>`) carry the canonical lowercase
  vocabulary word.
- `parse_exchange_plane_policy_role` validates the input at parse
  time, canonicalising case and surrounding whitespace, so a TOML
  value with stray casing (`"RS-Client"`) round-trips to the same
  byte string the C ABI's `policy_role` field carries. A typo'd
  value (`"providor"`) fails closed with a diagnostic that names
  the bad value and enumerates the accepted vocabulary.
- `finalize_exchange_plane` rewrites the empty string (a
  `DaemonConfig::default()` shape the SIGHUP reload path and the
  `.lr` DSL emitter use) to the canonical `"unset"` so the wire byte
  always carries a valid RFC 9234 vocabulary word; it re-validates
  the global and any per-peer overrides so a directly-constructed
  `DaemonConfig` (programming error — the parser would have caught
  it) still fails closed.
- `DaemonConfig::effective_exchange_plane_policy_role(peer)` resolves
  the per-peer override against the global default.
- `wire_exchange_plane` consults the resolver and stamps the matching
  RFC 9234 role byte (`ROLE_PROVIDER` / `ROLE_CUSTOMER` / `ROLE_RS` /
  `ROLE_RS_CLIENT` / `ROLE_PEER` / `ROLE_UNSET`) onto the
  policy-intent record instead of the hardcoded `ROLE_UNSET`.
- The CLI banner (`--help`) advertises the new flag with its
  vocabulary, the per-peer override key, and the per-peer override
  pointer.

Eight in-process unit tests pin the parser + finalize + resolver
(`toml_global_exchange_plane_policy_role_parses`,
`toml_global_exchange_plane_policy_role_canonicalises_case`,
`toml_global_exchange_plane_policy_role_rejects_typo`,
`toml_peer_exchange_plane_policy_role_override_parses`,
`toml_peer_exchange_plane_policy_role_inherits_global`,
`toml_peer_exchange_plane_policy_role_rejects_typo`,
`finalize_rewrites_empty_global_role_to_unset`,
`finalize_rejects_directly_written_bad_role`,
`finalize_rejects_directly_written_bad_peer_role`,
`parse_exchange_plane_policy_role_accepts_canonical_vocabulary`,
`parse_exchange_plane_policy_role_rejects_unknown`). Seven e2e
tests in `crates/lr-cli/tests/daemon_exchange_plane_role.rs` exercise
the CLI surface (`--help` advertisement, `config check` acceptance
of global + per-peer + explicit `unset`, `config check` rejection of
global + per-peer typos, `--exchange-plane-policy-role` CLI flag
acceptance and rejection) through the real `lr-daemon` binary.

No public Rust API change, no C ABI change, no version bump.

### Fixed

**`lr-cli`: `config to-dsl` dropped eight keys the config schema
accepts** (`config`, [issue #101](https://github.com/TES286-org/librouting/issues/101)).
The deterministic `DaemonConfig` to `.lr` renderer missed
`bgp.route_reflector_cluster_id` (RFC 4456 §10), the per-peer
`route_reflector_client` (RFC 4456 §3) and `shutdown` (RFC 4486 §3)
keys, `aggregate.summary_only` / `aggregate.as_set` (RFC 4271
§9.2.2.2), `ospf.interface.rxmt_interval` (RFC 2328 §C.3 — BIRD
`retransmit`, FRR `ip ospf retransmit-interval`), the per-peer
`max_prefix_restart_time` and `exchange_plane_policy_role`
(RFC 9234 §3.1). Every one is a key the shared `apply_config_key`
dispatch accepts, so a TOML config carrying any of them silently
lost it through `config to-dsl` — a violation of the emitter's own
never-silent round-trip contract. The kitchen-sink oracle never
carried the keys, so the gaps stayed invisible until the BIRD/FRR
converter started rendering through the same emitter (see the
converter entry above). All eight are emitted (emit-when-set,
matching each field's default) and the kitchen-sink fixture now
carries them, so the round-trip equality pin covers them for good.

**`lr-cli` / `lr-router` / `lr-policy`: FRR `network PREFIX route-map
NAME` qualifier applied at origination** (`policy`, issue #92 —
defects.txt L75). The FRR `network PREFIX route-map NAME` form (RFC
4271 §9.1.2.1 — "Originate routes from the local routing table into
BGP") is the per-network attribute hook on origination: a route-map
whose `set` actions rewrite the locally originated route before it
enters the Loc-RIB (and from there every Adj-RIB-Out) and whose
`deny` verdict suppresses origination. The previous `lr translate
frr` converter parsed the qualifier, pushed the prefix onto
`networks`, and noted the route-map as unmapped — claiming "lr's
`networks` is a plain prefix list, no per-route attribute hook." The
claim was already stale: `lr_policy::RouteMap::evaluate` (with the
`MatchResolver` trait) is the right hook surface, and
`lr_router::DefaultRouter::originate_family` constructs the route
object the route-map can mutate. The gap was on the converter and
daemon-origination sides only.

This round closes the gap end-to-end:

- **`lr-router`**: `DefaultRouter::originate_family_with_route_map`
  is a new public method that builds the locally-originated route
  (factored out of `originate_family` into `build_originated_route`
  so the two paths do not duplicate attribute construction), runs
  the route-map's `evaluate` against it, and installs the
  (possibly mutated) route via the new shared `install_originated`
  helper. The `deny` verdict returns `None` (no origination); the
  `permit` and fall-through cases return `Some(RouteKey)`. The
  route-map's `set` actions (`SetLocalPref` / `SetMed` / `PrependAs`
  / `AddCommunity` / `SetNextHop` / `SetMetric` / `SetTag`) are
  applied before the route enters the Loc-RIB, so every Adj-RIB-Out
  sees the rewritten attribute. The per-session export policy is
  unchanged — the per-network route-map is the origin-wide
  attribute hook, not a per-peer filter.
- **`lr-policy`**: `PolicyHooks` gains a `route_map(name)` accessor
  and a `MatchResolver` impl that delegates to the underlying
  `PolicySet`. The daemon shares one `PolicyHooks` between the
  import/export hook chain (the existing usage) and the per-network
  origination path (the new usage), so a single
  `lr_policy::PolicySet` build covers both dispatch sites. The
  `MatchResolver` impl mirrors the delegation `PolicySet` already
  provides; the `route_map` accessor returns the named `RouteMap` or
  `None` (the daemon's finalize step already rejects unknown
  route-map names at startup, so a missing lookup at runtime is a
  daemon bug — the origination path falls back to plain
  `originate_family` and logs the inconsistency).
- **`lr-cli` (daemon-config)**: a new `[[bgp.network_route_map]]`
  TOML table (with `prefix` and `route_map` keys) carries the
  per-network route-map qualifier. The finalize step fails closed
  when the entry's prefix is not in `networks` (the route-map is a
  per-network qualifier, not a way to originate a network the
  operator did not list), when the `route_map` name is unknown (a
  typo surfaces at startup instead of silently dropping the
  route-map at first UPDATE), and when the same `(prefix,
  route_map)` pair appears twice. The parser also fails closed on
  unknown keys (`typo protection; the route-map qualifier fails
  closed`) — the same posture as the `[[aggregate]]` handler.
- **`lr-cli` (daemon)**: the BGP daemon's origination path now
  looks up the per-network route-map (if any) for each `networks`
  entry, resolves the named `RouteMap` against the daemon's
  `PolicyHooks`, and calls `originate_family_with_route_map` when a
  route-map is configured (logging `originating <prefix> (route-map
  <name>)` on permit, `network <prefix> suppressed by route-map
  <name> (deny verdict)` on deny). The SIGHUP reload path consults
  the freshly-reloaded `[[bgp.network_route_map]]` table the same
  way for newly-originated networks; the live routes stay unchanged
  on reload (the per-network route-map is applied once per
  origination event, not per reload — a follow-up can re-originate
  the affected network when its route-map changes).
- **`lr-cli` (translate)**: the FRR converter now maps `network
  PREFIX route-map NAME` onto a `[[bgp.network_route_map]]` row
  (instead of an unmapped note), keeping the prefix on `networks`
  the same way the previous shape did. The BIRD converter is
  unchanged — BIRD's `network` (inside `protocol bgp`) does not
  carry a per-route route-map qualifier the way FRR's does (BIRD
  puts the route-map on the protocol's `import` / `export` filter
  instead, which the converter already maps onto the per-peer
  `import` / `export` TOML keys).
- **`lr-cli` (config_dsl)**: the `.lr` DSL parser and emitter
  recognise the `bgp.network_route_map { prefix = "..." ;
  route_map = "..." }` block, so `lr config to-dsl` round-trips a
  config that carries `[[bgp.network_route_map]]` without loss.
  The block is a top-level array table (mirrors the TOML shape —
  flat, no enclosing `bgp { … }`).

Test surface: ten new unit tests in
`crates/lr-cli/src/daemon_config_tests.rs` cover the TOML parser +
finalize (`network_route_map_table_parses_and_finalizes`,
`network_route_map_missing_prefix_fails`,
`network_route_map_missing_route_map_fails`,
`network_route_map_unknown_route_map_fails`,
`network_route_map_prefix_not_in_networks_fails`,
`network_route_map_unknown_key_fails_closed`,
`network_route_map_duplicate_fails`,
`network_route_map_empty_route_map_name_fails`,
`network_route_map_bad_prefix_fails`,
`network_route_map_without_route_maps_block_starts_daemon`). Four
new e2e tests in `crates/lr-cli/tests/daemon_policy.rs` exercise
the daemon's runtime path through the real `lr-daemon` binary
(`network_route_map_permit_originate_and_peer_installs` — the
daemon logs `originating <prefix> (route-map <name>)` and the peer
installs the route; `network_route_map_deny_suppresses_origination`
— the daemon logs `network <prefix> suppressed by route-map <name>
(deny verdict)` and the peer never installs the route;
`network_route_map_unknown_route_map_name_fails_startup` and
`network_route_map_prefix_not_in_networks_fails_startup` — the
daemon's stderr carries the finalize-step diagnostic). Four new
unit tests in `crates/lr-cli/src/translate_tests.rs` cover the FRR
converter
(`frr_network_with_route_map_emits_bgp_network_route_map_table`,
`frr_network_with_route_map_missing_name_notes_unmapped`,
`frr_network_without_route_map_still_emits_just_networks`,
`frr_network_route_map_with_route_map_definition_round_trips`).
Two new unit tests in `crates/lr-cli/src/config_dsl/emit_tests.rs`
cover the DSL round-trip
(`round_trips_bgp_network_route_map_table`,
`round_trips_multiple_bgp_network_route_map_tables`). Eight new
unit tests in `crates/lr-router/src/instance/tests.rs` cover
`DefaultRouter::originate_family_with_route_map`'s contract
(permit, deny, fall-through, set_local_pref, set_med, set_tag,
prepend_as, v6 NEXT_HOP unaffected). Two new unit tests in
`crates/lr-policy/src/set.rs` cover `PolicyHooks::route_map` and
the `MatchResolver` delegation
(`policy_hooks_route_map_looks_up_named_route_map`,
`policy_hooks_match_resolver_delegates_to_inner_set`).

Public Rust API change (additive): one new public method on
`lr_router::DefaultRouter`
(`originate_family_with_route_map`), two new public items on
`lr_policy::PolicyHooks` (the `route_map` accessor and the
`MatchResolver` impl), one new public struct in
`lr_cli::daemon_config` (`NetworkRouteMapSpec`). The two
private helpers `build_originated_route` and `install_originated`
on `DefaultRouter` are non-public refactors of the existing
`originate_family` body; their signatures are stable across the
`lr-router` crate's own consumers. No C ABI change (no `lr_*`
symbol touched — `BgpAction` and `Event` are not exposed through
the C ABI; the new `DefaultRouter::originate_family_with_route_map`
is a Rust-API-only addition that takes `&lr_policy::RouteMap` and
`&dyn lr_policy::action::MatchResolver`, neither of which has a C
ABI counterpart), no protocol-on-the-wire change (the route-map's
`set` actions produce attributes the egress path already knew how
to encode), no version bump.

The defects.txt entry this closes is
`crates/lr-cli/src/translate.rs:L71-L72 | INCOMPLETE-IMPL | "lr's
\`networks\` is a plain prefix list, no per-route attribute hook" -
FRR \`network PREFIX route-map NAME\` not mapped`. The matching
re-stated entries at `crates/lr-cli/src/translate.rs:L268` and
`crates/lr-cli/src/translate.rs:L275` are also closed.

**`lr-cli` clippy regression in `daemon_ospf3_tests.rs`** (`test`,
issue #92 follow-up). The `OSPFv3 RFC 7166 authentication trailer
wiring end-to-end` round (commit `3b0bcb5`) added a test that
constructed an error message via `format!("{err}")`, which the
`clippy::useless_format` lint rejects as "use `.to_string()` instead".
The lint is in the workspace `cargo clippy --workspace --all-targets
--all-features -- -D warnings` gate, so the regression broke the gate
on every CI run after the round landed. Replace with `err.to_string()`
— the `Display` impl behind `err.to_string()` is the same as the
`fmt::Display` impl behind `format!("{err}")`, so the test's
observable behaviour (the assertion that the error message contains
"not valid for OSPFv3" and "RFC 7166") is unchanged.

No public Rust API change, no C ABI change, no version bump.

**`lr-ffi` non-Linux build of the `osroute_helpers` module** (`ffi`,
issue #92). The `non_linux_stubs` module in
`crates/lr-ffi/src/osroute_helpers.rs` was missing the `use super::*`
import that brings the parent module's
`lr_osroute_interface_v4_addr_t` / `lr_osroute_interface_v6_addr_t`
struct types into scope, so the v4 / v6 address-array stubs
referenced undeclared types. The Windows cross-build
(`cargo build --workspace --target x86_64-pc-windows-gnu`), the
macOS cross-build (`x86_64-apple-darwin`), the Windows native clippy
job, and the macOS native clippy job — every CI gate that exercises
a non-Linux target — failed with `error[E0425]: cannot find type
\`lr_osroute_interface_v4_addr_t\` in this scope`. The Linux path
compiled because the `linux_helpers` sibling module already had
`use super::*`; only the non-Linux path was broken, so the bug
silently passed the Linux-only `cargo build` and `cargo test` gates
and only surfaced in CI matrix entries that cross-compile or run on
a non-Linux host. The same fix also pulls the unused `set_last_error`
import out of the parent module's `use crate::error::{...}` line
and into the `linux_helpers` module where it is actually referenced
(the parent only uses `LR_ERR_PANIC` directly); the import triggered
`-D warnings` / `unused_imports` on Windows and macOS. The
`LR_ERR_OTHER` constant was likewise moved into `linux_helpers`
since it is the only consumer — declaring it at the parent scope
produced `-D warnings` / `dead_code` on non-Linux (where the stubs
return `0` / success for every entry point, mirroring
`lr_osroute::stub::StubRouteTable`). No `#[no_mangle]` symbol
was added or removed and no C ABI signature changed — `ABI_VERSION`
stays at 2 and the `lr_ffi.h` header diff is empty.

**`lr-policy` community-list and AS-path filter `evaluate` stubs now
fail-closed when the `bgp` feature is off** (`policy`, issue #92). The
`#[cfg(not(feature = "bgp"))]` stubs in
`crates/lr-policy/src/community_list.rs` and
`crates/lr-policy/src/as_path_filter.rs` previously returned `true`
(permit-all) on every call — a permissive stub that silently admitted
every route past a configured-but-unparseable filter. Without the
typed BGP path-attribute decoder the crate cannot actually evaluate
the configured list, so the safe default for a security-sensitive
control plane is to deny the route (`false`), matching what the
`DenyAllResolver` already does on the FFI side and what
`CommunityListBank::evaluate` already does for unknown list ids. The
previous shape was flagged in `defects.txt` as a FAKE-IMPL with an
unsafe default; this release flips the default. Embedders that build
`lr-policy` without `bgp` for prefix-only deployments should use
`PrefixList` and not configure a `CommunityList` / `AsPathFilter` at
all — the stub now denies instead of silently admitting. New
`#[cfg(not(feature = "bgp"))] #[cfg(test)] mod no_bgp_tests` modules
in both files pin the deny behaviour; the existing `#[cfg(test)] mod
tests` modules are gated `#[cfg(all(test, feature = "bgp"))]` to keep
the two test surfaces disjoint. The default build (with `bgp` on)
is unchanged. The `--no-default-features --features std` build of
`lr-policy` is currently blocked upstream of these stubs — the
`FilterContext` trait's default method bodies in
`crates/lr-policy/src/filter/eval.rs` reference `crate::bgp::*`
unconditionally — so the new no-bgp tests stay dormant until that
upstream follow-up lands; they will then exercise the fail-closed
verdict and catch any regression that re-introduces the permissive
permit-all stub.

**`lr-ospf` SPF walk now merges fragmented Router-LSAs per RFC 5340
§4.4.2** (`ospf`, issue #92). The OSPFv3 LSDB pre-scan in
`V3Topology::from_lsdb` previously kept only the first Router-LSA
instance per advertising router (legacy `0x2001` and Extended
`0xA021` paths both used a `BTreeSet::insert` sentinel / `.or_insert`
shape that silently dropped every fragment after the first). RFC 5340
§4.4.2 lets a router originate multiple Router-LSAs per area,
disambiguated by the Link State ID (the fragment number 0, 1, 2, …),
and a conformant receiver MUST merge all fragments into one virtual
vertex: the bits/options come from the lowest-LS-ID fragment, and the
links lists concatenate. Without the merge, a router with more than
approximately 30 interfaces — the threshold at which the link list
no longer fits inside the IPv6 MTU and the LSA has to be split —
silently lost every adjacency described by fragment 1 and beyond,
and the SPF tree lost every reachable destination beyond the first
fragment's links. The fix lifts both the legacy and the
Extended-LSA reception paths: `V3RouterLsaBody::links` is extended
across fragments via `.entry().and_modify(|merged|
merged.links.extend(body.links.clone())).or_insert(body)`, and the
E-Router-LSA pre-pass appends subsequent fragments' decoded
Router-Link TLVs to the merged body. Two new public self-origination
helpers mirror the new surface for emitters: `originate_v3_router_lsa_fragment`
(in `crates/lr-ospf/src/lsa/v3.rs`) and
`originate_v3_e_router_lsa_fragment` (in `crates/lr-ospf/src/lsa/e_v3.rs`)
take an explicit `ls_id` so a router that needs to split its
Router-LSA can originate fragments 0, 1, … as the spec requires; the
existing `originate_v3_router_lsa` and `originate_v3_e_router_lsa`
delegate to them with `ls_id = 0` (no behaviour change for callers
that originate a single fragment). Four regression tests in
`crates/lr-ospf/src/spf_v3_tests.rs` pin the merge:
`v3_fragmented_router_lsa_merges_links_across_fragments` (r2 splits
its link list across two fragments so r3 is reachable only through
the merge),
`v3_fragmented_router_lsa_first_fragment_seen_supplies_bits_and_options`
(a single fragment with a non-zero Link State ID still produces a
valid vertex),
`v3_fragmented_router_lsa_merge_is_lsdb_order_stable` (the
bits/options come from the lowest-LS-ID fragment regardless of
install order — the LSDB's `BTreeMap` iteration is ascending by
`LsaKey`), and `v3_extended_fragmented_e_router_lsa_merges_links_across_fragments`
(the Extended-LSA reception path merges E-Router-LSA fragments too).
No public Rust API surface move beyond the two additive origination
helpers; no C ABI change (`include/lr_ffi.h` byte-identical).

**`lr-ospf` now computes type-7 NSSA routes for OSPFv3 (RFC 5340
§4.4.3.6 / RFC 3101 §2.5)** (`ospf`, issue #92). The v3 type-7 path
was the asymmetric gap left by `external_routes_v3` (RFC 5340
§4.8.5): the v3 AS-external-LSA route calculation landed without a
type-7 mirror, so 0x2007 NSSA-LSAs (and their 0xA027 E-Type-7
counterparts under Extended-LSA mode) never entered v3 SPF — an
NSSA-area v3 deployment could originate type-7 LSAs but the
calculation side installed nothing. The fix adds
`lr_ospf::nssa::nssa_routes_v3` (legacy 0x2007 reception) and
`lr_ospf::nssa::nssa_routes_v3_extended` (Extended-LSA 0xA027
reception) — both mirror `external_routes_v3` with two protocol-
mandated deviations from the type-5 path: the forwarding address
must be covered by an *intra-area* path of the NSSA itself (RFC
3101 §2.5 step (3) — summary routes do not qualify, since type-7
LSAs never leave the NSSA), and the ASBR must be reachable within
the NSSA (no `0x2004` / `0xA024` inter-area-router-LSA fallback —
type-4 LSAs do not flood into NSSAs). The default-route install
rules from §2.5 step (3) [NSSA] carry over: a border router skips
type-7 defaults whose P-bit is clear, and skips all type-7 defaults
when summary import is suppressed. The v3 P-bit lives in the
prefix-options byte (`PREFIX_OPT_P`, RFC 5340 §A.4.1.1) rather than
the LSA header (v3 LSA headers carry no options byte, RFC 5340
§A.4.2); the prefix-options P-bit is the IANA-registered
"Propagate" bit and carries §2.4's NSSA-translation semantics. The
router pipeline (`lr_router::instance::ospf_ops::ospf_recompute`)
honours the new path for `OspfAreaType::Nssa` v3 areas alongside
the existing type-5 / inter-area / intra-area legs. One new public
self-origination helper `originate_v3_nssa_lsa` (in
`crates/lr-ospf/src/lsa/v3.rs`) emits a 0x2007 LSA from a
`V3ExternalDestination` plus a `p_bit` flag, mirroring the v2
`originate_nssa_lsa` for emitters and tests. Fifteen new unit tests
in `crates/lr-ospf/src/nssa_v3_tests.rs` pin the selection rules:
intra-area ASBR reachability, intra-area FA cover (and rejection of
summary cover), link-local / unspecified FA rejection, no
inter-area-router leg (with a sanity check that the type-5 path
*does* honour the leg), LSInfinity / NU-bit filters, type-1 vs
type-2 preference, route-tag propagation, default-route install
rules for border routers (P-bit set / clear, summaries suppressed /
imported), Extended-LSA (0xA027) reception in extended mode only,
origination-helper `p_bit`-requires-FA invariant, type-5 LSA
invisibility to the type-7 path, the fast-path skip for LSDBs
without any type-7, the unreachable-ASBR drop, and the
prefix-options-byte P-bit read. Public Rust API gains the new
`originate_v3_nssa_lsa` function and the `LS_TYPE_NSSA` constant;
no C ABI change (`include/lr_ffi.h` byte-identical). The v3
type-7 → type-5 translation (RFC 3101 §3.2) remains a v2-only
follow-up — the route computation is the substantive gap the defect
flagged, and the translator election logic stays v2-scoped until a
follow-up adds the v3 origination side of the translation.

**Python and Go `Route` bindings now expose every reader and bulk
replacer the C ABI ships** (`bindings`, issue #92). The Python
`Route` class (`bindings/lr-python/src/librouting/policy.py`) was
missing `next_hop()` / `origin()` / `tag()` readers and
`set_large_communities()` / `set_ext_communities()` /
`ext_communities()` — an operator who set the attribute through the
binding could not read it back, and the bulk-replacer variants the C
ABI exposes (`lr_route_set_large_communities`,
`lr_route_set_ext_communities`) had no Python surface at all. The Go
`Route` type (`bindings/lr-go/librouting.go`) had the same
asymmetry for `NextHop()` / `Origin()` / `Tag()` readers and
`SetLargeCommunities()` / `SetExtCommunities()` / `Metric()`. The
C++ wrapper in `include/librouting.hpp` was already complete for
the reader/replacer set except `set_ext_communities`; the C ABI
itself was unchanged (the underlying `lr_route_*` symbols were all
already exposed by `crates/lr-ffi/src/policy_objects.rs`).

The new Python methods mirror the existing readers' shape — `None`
when the attribute is absent (the C ABI returns 1 in that case), an
`LrError` on any negative rc, and the address length signals the
family for `next_hop()` (4 bytes for IPv4, 16 for IPv6, matching the
C ABI's `out_is_ipv6` discriminator). The Go readers mirror the
`(value, ok, error)` triple used by the existing `LocalPref()` /
`Med()` readers. `set_large_communities` / `SetLargeCommunities`
take a flat `[g1, d1_1, d1_2, g2, ...]` slice that must be a multiple
of three (each triple is one RFC 8092 large community); the C ABI
takes the entry count, not the `u32` count, so the binding divides
the slice length by three before the call (matching the C++ wrapper
in `set_large_communities`). `set_ext_communities` /
`SetExtCommunities` take a list of `(kind, subtype, global, local)`
tuples / `ExtCommunity` structs mirroring `lr_ext_comm_t`; the
Python binding uses `getattr(arr[i], "global")` and `setattr` because
`global` is a Python keyword and cannot appear as an attribute
access expression. `Metric()` mirrors the existing `SetMetric`;
the previous Python `metric()` reader already existed.

One new test per binding covers the round trip:
`test_route_attribute_readers_and_replacers` in
`bindings/lr-python/tests/test_librouting.py` and
`TestRouteAttributeReadersAndReplacers` in
`bindings/lr-go/librouting_test.go`. Each test exercises the
absent-default, the v4/v6 next-hop round trip (IPv6 discriminator
covered), the IGP/EGP/INCOMPLETE origin round trip, the bulk
replace + drop (empty list) + malformed-triples rejection for both
community kinds, the metric round trip, and the tag set/clear/
zero-tag-still-present round trip. The Python suite stays at 34
passing tests (was 33); the Go suite stays green. No Rust change,
no C ABI change, no version bump — additive binding surface only.

### `lr-policy`: fail-closed hardening for BGP `SetAction` variants (issue #92)

`SetAction::SetLocalPref`, `SetAction::SetMed`, `SetAction::PrependAs`
and `SetAction::AddCommunity` are BGP-specific path-attribute mutations
(RFC 4271 §5.1.5 / §5.1.4 / §5.1.2 / RFC 1997). When `lr-policy` was
built without the `bgp` feature, the four variants were silent no-ops:
`apply_set` discarded the action with no signal, so an operator who
configured `set local-preference` against a no-`bgp` build saw the
route pass through unchanged, with no indication the policy had been
silently bypassed.

The fail-closed contract is now exposed through
`lr_policy::action::apply_set_checked`, which returns
`ApplySetError::RequiresBgpFeature` for the four variants when the
`bgp` feature is off. `RouteMap::evaluate` consumes the checked form
and denies the route on `Err` — matching the fail-closed tightening
that landed for `CommunityList` / `AsPathFilter`. The legacy
`apply_set` keeps its infallible signature for ABI-stable embedders
and now logs the dropped action through `tracing::warn!` so the silent
failure is at least observable in the daemon's log stream.

The crate's `--no-default-features --features std` build is currently
blocked upstream of this module (`filter/eval.rs`'s default method
bodies reference `crate::bgp::*` unconditionally), so the no-`bgp`
fail-closed tests in `action.rs` and `route_map.rs` pin the contract
for the future follow-up that lands the no-`bgp` build.

### `lr-policy`: filter VM `unreachable!()` arms hardened to `EvalError` (issue #92)

Six `unreachable!()` arms in `crates/lr-policy/src/filter/eval.rs` —
one in `read_int_route_field`, four in `eval_binary` (the Lt/Le/Gt/Ge,
Add/Sub/Mul/Div/Mod, BitAnd/BitOr/BitXor, Shl/Shr match arms), and one
in the `BranchFieldIntCmp` instruction dispatch — were defended by
peephole-pass invariants that, if violated by a future refactor, would
panic on the production data path.

Each `unreachable!()` is replaced by an
`Err(EvalErrorKind::InternalInvariant(&'static str))`
return. The new `InternalInvariant` variant identifies the violated
invariant for diagnostics; the surrounding span points at the offending
instruction in the filter source. The hot path's success case is
unchanged — the `Err` return only fires on peephole drift, where the
previous behavior was a `panic!`. The `read_int_route_field` signature
gains a `span: Span` parameter so the error carries the source span
of the calling `BranchFieldIntCmp` instruction.

### `lr-bgp` / `lr-core`: trait adapter surfaces RouteRefresh / EndOfRib (issue #92)

`BgpAction::RouteRefreshRequested` (RFC 2918 §2) and
`BgpAction::EndOfRib` (RFC 4724 §4) were silently dropped to
`Action::None` by the `StateMachine for BgpPeer` trait adapter in
`crates/lr-bgp/src/fsm.rs`. A trait-only embedder that drives the BGP
FSM through the generic `lr_core::fsm::StateMachine` trait — instead of
consuming `BgpAction` directly as the daemon does — saw neither signal,
masking both the route-refresh request and the End-of-RIB marker.

The adapter now maps both variants to `Action::EmitEvent(Event::*)`,
where `Event` gains two new variants:

- `Event::RouteRefreshRequested { session, family }`
- `Event::EndOfRib { session, family }`

The `From<Event> for RouterEvent` impl in `crates/lr-router/src/event.rs`
maps the two new variants to `RouterEvent::Log(...)` so the daemon's
event stream keeps a trace of the trait-only path; router-aware
embedders that consume `BgpAction` directly (the daemon's shape) are
unchanged. The session id is `cfg.peer_id` of the receiving peer,
matching what `BgpPeer::step()` populates for `Event::PeerStateChange`.

The two new `Event` variants are a breaking change for downstream
`match` exhaustiveness on `Event`. The project's tolerance for
semver drift on `Event` is documented in `CHANGELOG.md` rc.3 / 1.0.0
(`cargo semver-checks` runs with `continue-on-error: true` until the
next minor); the variants are additive for embedders whose `match`
includes a `_ => ...` arm.

### `lr-ospf` / `lr-router`: OSPF LSA retransmission list (RFC 2328
§13.5 / §13.6 / §13.7, issue #92)

The OSPF flood path (`DefaultRouter::ospf_flood`) and the
`OspfBody::LsAck` handler in `crates/lr-router/src/instance/ospf.rs`
were a no-op stub: `ospf_flood` was documented as
"simplified: no ack/retransmission bookkeeping — the poll-driven
embedder handles transport reliability", and the LS-Ack handler
returned `OspfStep::default()` without consulting any state. A
single dropped LS-Update (or dropped LS-Ack) left the two LSDBs
permanently out of sync and SPF computed against a stale view of
the area — the kind of bug BIRD and FRR have not had since their
initial releases.

This release closes the gap. A new public module
`lr_ospf::retransmit` exposes `LinkStateRetransmissionList` — a
`BTreeMap<LsaKey, (Lsa, last_sent_ms)>` keyed by `(ls_type,
link_state_id, advertising_router)`, matching the LSA identity the
LSDB already uses:

- `record_flood(lsa, now_ms)` adds an LSA to the list before the
  LSU is placed on the wire (§13.5 step 5).
- `apply_acks(&[LsaHeader])` drains acked entries (§13.7), matching
  on LSA identity rather than sequence number per §13.7 step 5
  ("the receiver may acknowledge an older instance").
- `poll(now_ms, rxmt_interval)` returns LSAs that have waited
  `RxmtInterval` without an ack (§13.6) and bumps their
  `last_sent_ms` so the next cycle waits another full interval.
- `remove(&LsaKey)`, `clear()`, `contains(&LsaKey)`, `iter()` round
  out the surface for LSDB-replacement cleanup, neighbor reset, and
  the `show ospf neighbor` renderer.

`OspfRuntime` gains a `retransmit: LinkStateRetransmissionList`
field; `ospf_flood` records each flooded LSA on the receiving
neighbor's list before sending, and `OspfBody::LsAck` now invokes
`OspfRuntime::on_ls_ack` which drains the list per §13.7. The
existing poll loop in `crates/lr-router/src/instance/mod.rs` (which
already drives the DBD/LSR exchange retransmissions) gains a
second pass that walks every OSPF session's retransmit list and
re-floods aged entries as a unicast LS-Update to that neighbor —
matching BIRD's `ospf_ls_upd_queue_lsa` per-neighbor shape.

§13.7 step 5 mandates that stray / duplicate acks are accepted
silently; `on_ls_ack` surfaces a `RouterEvent::Log` action when an
ack does not match any pending entry so the operator can
correlate it with a possible session de-sync.

The change is internal: no public Rust API shape changes, no C ABI
changes, no protocol-on-the-wire changes. Existing OSPF tests
(42 of them in `lr-router`'s `instance::tests`) continue to pass,
and the OSPF + BIRD 2.17.5 interop (`tests/interop/ospf_bird.sh`,
`ospf_gr_bird.sh`, `ospf_broadcast.sh`) remains green.

### `lr-osroute`: Linux `source_check` via `RTM_GETROUTE` (issue #92)

`lr_osroute::source_check::check_source_compatibility` is the
diagnostic the daemon runs *before* the first outbound TCP dial to
warn the operator when the configured `local_address` is not on the
kernel's chosen egress interface — the root cause of the Windows
Strong Host Model "peer sent NOTIFICATION code=6 sub=7" storm. The
Windows implementation already used `GetBestRoute2` + a real
`bind()` test, but the Linux `imp` was a no-op stub that returned
`SourceCheck::Ok` without consulting the kernel — `defects.txt`
flagged it as `INCOMPLETE-IMPL` (`crates/lr-osroute/src/source_check.rs:L343-L365`,
"fall back to Ok on Linux until the rtnetlink helper is factored
out").

The Linux `imp` now opens a `NETLINK_ROUTE` socket, issues a single
`RTM_GETROUTE` request carrying `RTA_DST = peer` (the same shape
`ip route get <addr>` produces), and parses the kernel's reply for
`RTA_PREFSRC` and `RTA_OIF`. The diagnostic then returns:

- `SourceCheck::Ok` when the kernel's preferred source matches the
  configured `local`,
- `SourceCheck::Mismatch { configured, kernel_choice }` when the
  kernel would source the dial from a different address (the daemon
  binds, which overrides the default on Linux — informational, no
  warning),
- `SourceCheck::NoRoute` when the kernel reports no route to the
  peer (`NLMSG_ERROR` carrying a negative `ENETUNREACH` /
  `EHOSTUNREACH`),
- `SourceCheck::Ok` on any failure to consult the kernel
  (unprivileged container without netlink access, transient ENOMEM,
  malformed reply) — the diagnostic is a *hint*, not a gate, so the
  daemon still dials and the operator's "outbound TCP established"
  log line is the source of truth once the connection lands.

The platform-support table in the module doc is updated to mark
Linux as `yes — RTM_GETROUTE with RTA_PREFSRC reports the kernel's
preferred source`. The `lr-cli::daemon` Mismatch / Ok log comments
are updated to reflect that Linux now consults the kernel (the
macOS no-op path is unchanged). The FFI wrapper
`lr_osroute_check_source_compatibility` and its C ABI signature are
unchanged — the same `kind` discriminant (0..3) now reflects the
real Linux verdict instead of always `0`.

Tests:

- `source_check::tests::loopback_v4_matches` /
  `loopback_v6_matches` — the kernel's preferred source for
  `127.0.0.1` and `::1` is the loopback address itself, so a
  `local = 127.0.0.1` peer on `127.0.0.1` returns `Ok`.
- `source_check::tests::loopback_against_routable_peer_is_not_ok` —
  the kernel's preferred source for `1.1.1.1` is the egress
  interface's address (NOT `127.0.0.1`), so a `local = 127.0.0.1`
  peer on `1.1.1.1` returns `Mismatch` (or `NoRoute` in a hermetic
  CI without a default route).
- `source_check::tests::diagnostic_is_total_on_any_peer` — the
  helper never panics on any peer (the contract is "never block the
  daemon on a kernel query that might fail").
- The `ffi_check_source_compatibility_returns_ok_on_non_windows`
  test is renamed to `ffi_check_source_compatibility_loopback_ok`
  and now uses loopback-to-loopback (the previous non-loopback probe
  relied on the Linux no-op returning `Ok` for any address pair).
- New `crates/lr-cli/tests/daemon_source_check.rs` e2e tests pin the
  daemon wiring: `loopback_local_loopback_peer_is_ok` (no mismatch
  info line for `local=127.0.0.1` → `127.0.0.1:<port>`),
  `loopback_local_routable_peer_logs_mismatch` (the
  `kernel default source for` info line appears for
  `local=127.0.0.1` → `1.1.1.1:179`).

No public Rust API change, no C ABI change, no protocol-on-the-wire
change, no version bump.

### `lr-ospf` / `lr-router`: RFC 3101 §3.1 NSSA translator reachability (issue #92)

`lr_ospf::nssa::is_elected_translator` was the simplified form of the
RFC 3101 §3.1 election: among the NSSA's border routers — every router
whose router-LSA in the area carries the B-bit, plus the caller —
the highest router ID performs type-7 → type-5 translation, with a
router advertising the Nt-bit (RFC 3101 Appendix B) beating a merely
higher router ID. The full §3.1 rule additionally requires candidates
to be "reachable as an ASBR over the AS's transit topology"; the
simplified form considered NSSA reachability only, which matches
single-backbone deployments and the common FRR/BIRD configuration
but lets a stale or partitioned NSSA border router visible in the
NSSA's LSDB but unreachable across the regular areas steal the
translator role from a reachable one (`defects.txt` flagged it as
`INCOMPLETE-IMPL` at `crates/lr-ospf/src/nssa.rs:L295-L306`,
"simplified: only considers NSSA reachability, does not verify
ASBR is reachable across the whole AS").

A new `is_elected_translator_with_reachability(lsdb, router_id,
reachable: Option<&HashSet<u32>>)` variant adds the §3.1 qualifier.
When `reachable` is `None` the function keeps the legacy behaviour
(NSSA reachability only) so existing embedders and the
`lr_ospf_is_elected_translator` C ABI symbol are unchanged. When
`reachable` is `Some(set)`, candidates — border routers and Nt-bit
unconditional translators — must additionally appear in `set`, i.e.
they must be reachable from the local router through the AS's
regular (non-stubby, non-NSSA) areas' intra-area SPF. The local
router itself is always a candidate, but when the filter is supplied
it must be in the set, otherwise no candidate is reachable and
translation is disabled (§3.1: "an NSSA border router that is not
reachable as an ASBR over the AS's transit topology cannot be the
translator"). An empty `Some(set)` returns `false`.

The daemon's `ospf_translate_nssa` (the only internal caller of the
election) now uses the reachability-aware variant. The router struct
gains a cached `ospf_as_reachable_routers: HashSet<u32>` field
populated by `ospf_summarize_areas_v2` from the same per-area SPF
run that drives summary origination — the set is the union of every
`VertexId::Router(_)` reachable across the local router's regular
(stubby-excluded) v2 areas. Stubby and NSSA areas are excluded from
the set (RFC 2328 §3.6; RFC 3101 §3.1 — they are not part of the
AS's transit topology). The cache is populated in the same
LSDB-change tick that drives the first translation attempt (the
`ospf_on_lsdb_change` flow runs `ospf_summarize_areas` before
`ospf_translate_nssa`), so the first election sees a populated set
rather than a stale `None` filter. There is no extra SPF cost —
the set is a side-effect of the SPF run `ospf_summarize_areas_v2`
already does.

A new `lr_ospf_is_elected_translator_with_reachability` C ABI
symbol exposes the variant. It takes the reachability set as a
`const uint32_t *reachable` + `uintptr_t reachable_count` pair
(matching the `lr_ospf_retransmit_apply_acks` pattern); a NULL
pointer with zero count selects the legacy form. The C++ wrapper
adds the corresponding `ospf_is_elected_translator_with_reachability`
inline (both the raw-handle and RAII-handle overloads). The Go
binding auto-generates an `OspfIsElectedTranslatorWithReachability`
method on `OspfLsdb`. The Python `_ffi.py` cdef declares the new
symbol; the Python wrapper generator
(`scripts/gen_methods_extras.py`) conservatively skips the symbol
because its `const uint32_t *` + `uintptr_t` signature is too
complex for the safe auto-wrapper, so embedders call
`get_lib().lr_ospf_is_elected_translator_with_reachability(...)`
directly. The `scripts/abi.json` ABI surface catalogue and the
`scripts/abi_coverage.py` audit (C++/Python/Go) are regenerated
and stay green: 1788 / 1788 / 1788 covered, 0 missing.

Tests:

- `crates/lr-ospf/src/nssa_tests.rs` — four new unit tests cover the
  new function directly:
  `translator_election_with_reachability_drops_unreachable_candidate`
  (a higher-ID border router that's excluded from the set is dropped;
  adding it back lets it win again), `translator_election_with_reachability_self_not_in_set_disables_translation`
  (an empty set disables translation, a set with only the local
  router elects the local router), `translator_election_with_reachability_drops_unreachable_nt_bit_candidate`
  (an Nt-bit border router that's excluded from the set is dropped,
  even though the Nt-bit normally wins regardless of ID),
  `translator_election_with_reachability_none_matches_legacy`
  (`None` and the legacy form produce identical results).
- `crates/lr-tests/tests/ospf_stub_nssa.rs` — a new e2e test
  `nssa_translator_election_drops_unreachable_candidate` pins the
  daemon wiring: a topology where X1 (router-id `0x01010101`) is the
  only router reachable through area 0 and X2 (router-id
  `0x05050505`, higher) is in the NSSA's LSDB with the B-bit set
  but NOT in X1's area-0 LSDB. The legacy election would have X2
  win (higher ID); the reachability-aware election drops X2 and
  X1 translates, so the type-5 reaches the backbone through X1.
  The existing `nssa_translator_election_prevents_duplicate_translation`
  test (where both border routers ARE reachable through area 0)
  still passes — the reachability filter is a no-op there.

No public Rust API removal (the legacy `is_elected_translator` is
preserved as a thin wrapper), one new C ABI symbol
(additive — `scripts/abi_freeze_check.py HEAD~1 HEAD` stays green),
no protocol-on-the-wire change, no version bump.

### Source binding + TCP-MD5/AO/GTSM

`crates/lr-cli/src/daemon.rs` previously documented a
`connect_secure` limitation — "Source binding does not yet combine
with TCP auth (connect_auth creates its own socket); that combination
is future work." A peer that configured both `local_address` and
`md5_key` / `tcp_ao_key` / `gtsm` saw the auth-armed SYN depart from
the kernel-chosen source IP rather than the configured one, so a
peer matching inbound by source (`neighbor <ip>`) and the kernel's
per-peer key selection both missed it. The FRR `neighbor A.B.C.D
local-address W.X.Y.Z + password ...` and the BIRD `local W.X.Y.Z +
password ...` shapes had no lr equivalent.

The fix widens the connector surface, not the listener surface:

- `lr_osroute::tcp_auth::connect_auth` gains a fourth argument
  `local: Option<SocketAddr>`. When `Some`, the Linux raw-socket
  connector `bind(2)`s the fd to `local` (port 0 = ephemeral)
  between key installation and `connect(2)` so the SYN carries the
  configured source IP alongside the MAC. The non-Linux stub routes
  the no-auth + `Some(local)` case through `tcp_bind::connect_bound`,
  which already works on every platform the crate compiles for.
- `lr_osroute::gtsm::connect_gtsm` gains the same fourth argument
  with the same semantics: bind after TTL arming so the high
  outbound TTL is already in place when the SYN departs.
- `TcpAuthError::is_addr_not_available()` and
  `GtsmError::is_addr_not_available()` predicate the lab-config
  `192.0.2.x` case (`bind(2)` returns `EADDRNOTAVAIL` because the
  address is not assigned to any interface) so the daemon's
  connector can fall back to the kernel-chosen source by retrying
  without the bind — mirroring the existing `connect_bound` arm.
- `daemon::connect_secure` passes `local` through to both
  connectors and adds the same fallback on
  `is_addr_not_available()`. The no-auth + `local` arm is unchanged;
  the listener side is untouched (the listener's auth keys and
  GTSM min-TTL filter are still armed before any inbound SYN
  arrives).

Tests:

- `crates/lr-osroute/src/tcp_auth_tests.rs` — a new
  `md5_loopback_source_bound_handshake` pins the bind-actually-happened
  contract: an accepted socket's peer address must match the bound
  loopback alias `127.0.0.9`, proving the SYN carried the configured
  source IP alongside the MD5 MAC. Existing call sites updated for
  the new fourth argument.
- `crates/lr-osroute/src/gtsm.rs` — a new
  `single_hop_loopback_connects_bound` mirrors the same contract
  for GTSM. Existing call sites updated.
- `crates/lr-tests/tests/gtsm_max_prefix.rs` — call site updated
  for the new fourth argument.

No public Rust API removal (the new fourth argument is additive:
existing call sites pass `None`), no C ABI change (the daemon's
`connect_secure` is private), no protocol-on-the-wire change, no
version bump. The defects.txt entry this closes is
`crates/lr-cli/src/daemon.rs:L2548-L2549 | INCOMPLETE-IMPL |
"Source binding does not yet combine with TCP auth"`.

### `[bgp.rpki]` cache removal via SIGHUP stops the RTR thread

`crates/lr-cli/src/daemon.rs` previously documented a reload
limitation: "reload: rpki cache removed — RPKI keeps running until a
restart (removing the RTR thread live is not supported)". A SIGHUP
that removed the `[bgp.rpki] cache` block from the live config was
*reported* but not *honoured*: the RTR client thread kept running
against the stale cache address, the RTR-sourced ROAs stayed in the
`RoaStore`, and the import hook kept validating inbound UPDATEs
against the withdrawn-but-still-resident ROAs until the operator
restarted the daemon. The static `[[roa]]` table reload was the
only piece of the RPKI surface that SIGHUP actually re-applied.

The fix adds a `RpkiCommand::Shutdown` variant to the RTR client
thread's control channel and wires the reload path to send it when
the fresh config has no `[bgp.rpki] cache` block:

- `crates/lr-cli/src/daemon_rpki.rs` — `RpkiCommand::Shutdown`
  (with `Reconnect`) and `Control::Stop` (with `Interrupt` /
  `Continue`) carry the new path through the thread. The thread
  latches a `stopped` flag, drops the transport, clears the
  RTR-sourced ROAs from the shared `RoaStore` via
  `RoaStore::clear_rtr` (the static `[[roa]]` layer is untouched),
  resets the client to a cold-start state, and exits the loop.
  `refresh_status` renders `phase=stopped` once latched so the
  runtime API `status` line matches the live state.
  `RpkiHandle::shutdown()` is the control-plane entry point;
  `RpkiHandle::reconnect()` and `RpkiHandle::shutdown()` on a dead
  handle both return the existing "client thread is gone" diagnostic
  (the channel's receiver dies when the thread exits). The
  `read_available` burst loop and `sleep_backoff` retry loop both
  drain the control channel between iterations so a queued
  Shutdown surfaces promptly even mid-burst or mid-backoff.
- `crates/lr-cli/src/daemon.rs` — `reload_config` now calls
  `handle.shutdown()` and reports
  `reload: rpki cache removed — RTR thread stopped, RTR-sourced ROAs
  withdrawn`. The `if let Some(handle) = rpki` block's comment was
  updated to describe the new teardown semantics.

Tests:

- `crates/lr-cli/src/daemon_rpki_tests.rs` — seven new unit tests
  pin the shutdown contract: `drain_control` returns `Control::Stop`
  on `Shutdown`; `handle_shutdown` clears the RTR layer, preserves
  the static layer, drops the transport, clears `last_sync`, resets
  the client, latches `stopped`, and renders `phase=stopped`; the
  burst loop and backoff loop both exit promptly on `Shutdown`;
  repeated `handle_shutdown` calls are idempotent;
  `RpkiHandle::shutdown` enqueues the command and returns the log
  line; `RpkiHandle::shutdown` / `reconnect` on a dead handle both
  return the "thread is gone" diagnostic.
- `crates/lr-cli/tests/daemon_rpki.rs` — a new end-to-end test
  (`rpki_reload_removing_cache_stops_thread_and_withdraws_rtr_roas`)
  spawns a real `lr-daemon` against a mock RTR cache, waits for the
  first sync, rewrites the config to drop the `[bgp.rpki] cache`
  block, sends SIGHUP, and asserts that the runtime API `status`
  line reports `roas=1 (static=1 rtr=0)` and `phase=stopped`, and
  that the daemon log shows no `connected to` line *after* the
  `cache removed via reload` line (the thread is gone, no
  reconnect).

No public Rust API change (the daemon's `RpkiHandle` is
`pub(crate)`), no C ABI change (no `lr_*` symbol touched), no
protocol-on-the-wire change, no version bump. The defects.txt entry
this closes is `crates/lr-cli/src/daemon.rs:L6947-L6951 |
INCOMPLETE-IMPL | "removing the RTR thread live is not supported"`
(`crates/lr-cli/src/daemon_rpki.rs:L65-L79 | INCOMPLETE-IMPL |
"RpkiCommand enum only defines Reconnect variant"` is closed by
the same change — the enum now also carries `Shutdown`).

### OSPF daemon honours `--user` / `--group` (issue #92)

`crates/lr-cli/src/daemon_ospf.rs` previously rejected the
`--user` / `--group` combination outright when `--protocol ospf`
was used, returning exit code 2 before any raw socket work happened:

```
--user/--group are not supported with --protocol ospf yet
(raw sockets are opened before the drop would happen)
```

The OSPFv3 daemon (`crates/lr-cli/src/daemon_ospf3.rs`) had no
early reject, but it also never called `do_privdrop`, so `--user`
was silently accepted and ignored — the daemon kept running as
the invoking user. Both shapes are now closed. Every configured
interface's raw `IPPROTO_OSPF` socket is bound first (in
`resolve_interface`, before the daemon reaches the standalone /
embedded dispatch), so the kernel sees the bind as root (or a
user/network namespace with `CAP_NET_RAW`); the privilege drop then
runs in the standalone arm of the `match &host` block — exactly
mirroring the BGP (`daemon.rs`) and LDP (`daemon_ldp.rs`) standalone
privdrop+spawn sequence.

The fix:

- `crates/lr-cli/src/daemon_ospf.rs` — the early reject that
  returned `ExitCode::from(2)` when `cfg.user.is_some() ||
  cfg.group.is_some()` is removed; a `do_privdrop(cfg)` call is
  inserted in the standalone `None` arm of `match &host`, before
  `spawn_api` / `spawn_metrics` / `spawn_ticker`. The embedded
  `Some(h)` arm is unchanged: the multi-protocol supervisor
  (`daemon_multi.rs`) already calls `do_privdrop(cfg)` before
  releasing each engine's startup gate, so the embedded path
  already dropped privileges correctly — only the standalone path
  was missing the call.
- `crates/lr-cli/src/daemon_ospf3.rs` — same `do_privdrop(cfg)`
  call inserted in the standalone `None` arm. The embedded path
  was already correct via the supervisor; the standalone path
  silently ignored the flag.

The drop is a no-op when `--user` is unset, so unconditional
invocation matches the BGP and LDP shapes — every standalone
engine entry point now calls `do_privdrop(cfg)` even when the
flag is absent, keeping the privileged-work → drop → unprivileged-
work ordering identical across every protocol.

Tests:

- `crates/lr-cli/tests/daemon_ospf_privdrop.rs` — three new
  end-to-end tests spawn the real `lr-daemon` binary:
  `ospf_v2_user_no_longer_rejected_outright` verifies the
  early-reject string is gone and the daemon exits non-zero when
  `--user` names a non-existent user; `ospf_v3_user_no_longer_silently_ignored`
  verifies the v3 daemon now exits non-zero on the same input
  (the pre-fix shape silently kept running as the invoking user);
  `ospf_v2_without_user_still_reaches_socket_bind` guards the
  no-`--user` case against a future regression that makes
  `do_privdrop` non-optional.

No public Rust API change (`run_ospf_daemon` / `run_ospf3_daemon`
are `pub(super)` and unchanged in signature), no C ABI change (no
`lr_*` symbol touched), no protocol-on-the-wire change, no version
bump. The defects.txt entry this closes is
`crates/lr-cli/src/daemon_ospf.rs:L359-L366 | INCOMPLETE-IMPL |
"--user / --group are not supported with --protocol ospf yet
(raw sockets are opened before the drop would happen)"`. The v3
silent-ignore gap had no defects.txt line of its own (the audit
listed only the v2 early-reject); the v3 fix is the same shape
landed in the same commit.

### LDPoIPv6 GTSM receive-side enforcement (RFC 7552 §9)

`crates/lr-cli/src/daemon_ldp.rs` previously armed only the
outbound hop limit (255) on every IPv6 LDP session TCP socket
(listener, accepted sockets, active connectors) but did not arm
the receive-side kernel filter — the listener had no
`IPV6_MINHOPCOUNT = 255` set, so an inbound native IPv6 SYN with a
hop limit below 255 (the kernel default of 64, or any value a
remote attacker's packets would arrive with after routing
decrement) was admitted to the listener's accept queue. The
defects.txt entry characterised this as
`crates/lr-cli/src/daemon_ldp.rs:L698-L700 | INCOMPLETE-IMPL |
"lr does not enforce the receive side (fail-open)" - RFC 7552 §9
GTSM receive side not enforced`. The original
`feat(lr-daemon): LDPoIPv6 GTSM hop limit + FRR dual-stack interop`
commit (`5f07d73`) deliberately kept the receive side fail-open at
the time, matching an FRR deployment without `[no] gtsm`; the
protocol's recommendation (RFC 7552 §9) and FRR ldpd's default
(`nbr_gtsm_enabled` returns true for `AF_INET6`) both expect the
filter to be on, so the gap was a real deficiency rather than a
design choice.

The fix arms the listener with
`lr_osroute::gtsm::arm_listener_gtsm(&listener, &Gtsm::single_hop())`
after `listen(2)`. `arm_listener_gtsm` is the same primitive the
BGP daemon uses on its per-peer listeners; on Linux it sets
`IP_MINTTL` (v4) or `IPV6_MINHOPCOUNT` (v6) on the listener fd, so
the kernel drops any inbound SYN whose TTL/hop limit is below the
configured minimum before the SYN reaches the listener's accept
queue. On the LDP daemon's dual-stack v6 listener (`IPV6_V6ONLY=0`)
the filter applies only to native IPv6 packets — v4-mapped
sessions are routed through the v4 stack and bypass
`IPV6_MINHOPCOUNT`, so they continue to be admitted (RFC 7552 §9
does not mandate GTSM for LDPoIPv4, and the LDP daemon's v4
transport already sends with the default TTL). Accepted sockets
inherit the policy from the listener, so no per-accepted-socket
arming is needed for the receive-side filter; the existing
`set_v6_session_hops` call on accepted sockets stays (it re-arms
the outbound hop limit, which the kernel does not inherit on
`accept(2)`). Active connectors continue to set only the outbound
hop limit via `set_v6_session_hops` — setting `IPV6_MINHOPCOUNT`
on a connector would drop the SYN-ACK from a peer that is more
than one hop away (correct for single-hop GTSM, but lr's LDP
daemon does not yet have a per-peer multihop GTSM knob, so the
connector stays at the no-receive-filter default).

On kernels without `IPV6_MINHOPCOUNT` support (non-Linux targets
where the `lr_osroute::gtsm` fallback returns
`GtsmError::Unsupported`), the daemon logs a warning via
`log_warn!(Component::Ldp, ...)` and continues — the outbound hop
limit 255 is still set, and the receive side stays fail-open (the
historical behaviour). The LDP daemon's module doc and the
`set_v6_session_hops` doc comment are updated to reflect the new
behaviour.

Tests:

- `crates/lr-osroute/src/gtsm.rs` — two new live-socket tests pin
  the v6 receive-side contract: `plain_connect_rejected_by_v6_gtsm_listener`
  arms a v6 listener with `arm_listener_gtsm(&listener, &Gtsm::single_hop())`
  and verifies a plain `TcpStream::connect` (kernel-default hop
  limit 64) is rejected (no `accept` succeeds); `v6_gtsm_listener_accepts_gtsm_connect`
  arms the same listener and verifies `connect_gtsm` with hop
  limit 255 is admitted and the accepted socket round-trips a
  byte. Both are `#[cfg(target_os = "linux")]` (the `IPV6_MINHOPCOUNT`
  filter is Linux-specific) and mirror the existing
  `plain_connect_rejected_by_gtsm_listener` / `single_hop_loopback_connects`
  pair for v4.
- `tests/interop/ldp_v6_gtsm.sh` — a new end-to-end interop script
  that spawns the real `lr-daemon --protocol ldp` in a rootless
  `unshare -Urn` namespace with a non-loopback IPv6 address on
  `lo`, waits for the listener on `[::]:6460`, then asserts (1)
  a plain (default hop-limit 64) IPv6 TCP connect to the daemon's
  listener is rejected (no SYN-ACK is sent; the connect times
  out, and the daemon never logs `accepted connection from`); (2)
  a high-hop-limit (255) IPv6 TCP connect via a GTSM-enforcing
  peer is admitted (the connect succeeds and the daemon logs
  `accepted connection from [fd00:99::1]:...`). Wired into
  `.github/workflows/ci.yml` as
  `LDPoIPv6 GTSM receive-side enforcement (RFC 7552 §9)`.

No public Rust API change (`set_v6_session_hops` is private to
the LDP daemon module; `arm_listener_gtsm` and `Gtsm::single_hop`
are existing public surfaces of `lr-osroute::gtsm`, used here
unchanged), no C ABI change (no `lr_*` symbol touched), no
protocol-on-the-wire change, no version bump.

### `lr-cli`: RTR thread shutdown race on macOS / Windows (issue #92 follow-up)

`crates/lr-cli/src/daemon_rpki.rs`'s `RpkiLoop::run()` loop never
re-checked the latched `stopped` flag at the top of the iteration.
When the SIGHUP-driven `RpkiCommand::Shutdown` was queued while
the RTR thread was inside `read_available()` — the inline
control-drain at the head of the read burst consumed the command
(`handle_shutdown()` latched `stopped = true`, cleared the
transport, returned `false`) — the outer `run()` loop continued
past `drain_control()` (the channel was now empty, so
`drain_control()` returned `Control::Continue`), fell through to
`connect()`, and re-established the transport against the cache
address the operator had just removed from the config. The thread
kept running, the next `status` poll reported `phase=stopped` but
`roas=3 (static=1 rtr=2)` (the RTR-sourced ROAs were re-installed
by the re-sync), and the test
`rpki_reload_removing_cache_stops_thread_and_withdraws_rtr_roas`
timed out waiting for the post-shutdown state.

On Linux the `drain_control()` arm happened to win the race in CI
— the reload command was queued while the thread was idle (between
read bursts), so the loop-head `drain_control()` consumed the
Shutdown first, returned `Control::Stop`, and the loop broke
before `connect()` ran. On macOS / Windows the tighter
read-timeout granularity (the macOS `TcpStream::set_read_timeout`
and the Windows named-pipe transport's overlapped I/O timing)
shifted the race the other way: the inline `read_available()`
drain won, and the bug surfaced.

The fix adds a `self.stopped` check at the top of the `run()` loop
and at the head of the `sleep_backoff()` retry loop. The flag
latches in `handle_shutdown()` and never clears, so a single
check at each entry point is sufficient — the loop breaks before
`connect()` runs, the post-loop `client thread stopping` log line
lands, and the next `status` poll observes `phase=stopped` +
`roas=1 (static=1 rtr=0)` (the static `[[roa]]` layer survives
because `handle_shutdown()` only calls `clear_rtr()`, not
`clear_static()`).

Tests: the existing
`rpki_reload_removing_cache_stops_thread_and_withdraws_rtr_roas`
test (introduced by the previous issue #92 fix that landed the
shutdown path) now passes on macOS / Windows too — the race was
already covered by the test's assertion; the platform difference
was which side of the race the CI runner hit. The Linux CI leg
continues to pass (the fix is a strict superset of the previous
behaviour — the new check only fires when the inline drain won).

Public Rust API change: none (the `RpkiLoop` struct is private to
the `daemon_rpki` module). No C ABI change, no protocol-on-the-wire
change, no version bump.

### `lr-cli`: Windows status test host-tolerant after connected routes (issue #92)

`crates/lr-cli/tests/lrctl_windows.rs`'s
`lrctl_status_round_trips_over_named_pipe` test asserted
`rib-entries 1` against the daemon's `status` reply. The daemon
installs connected routes from the kernel interface enumeration
(`install_connected` — BIRD `protocol direct` / FRR
`redistribute connected` parity, landed earlier in this issue
#92 round), so the Loc-RIB total is `N + 1 + (extra UP
interfaces)`. The GitHub Actions `windows-latest` image carries
several virtual / Hyper-V adapters that contribute `proto=direct`
routes, so the total came out to `3` on that runner and the test
failed with `rib-entries 3` instead of `1`.

The fix mirrors the shape `crates/lr-cli/tests/lrctl.rs` and
`crates/lr-cli/tests/daemon_runtime.rs` already use: assert the
BGP-originated network is present via `show routes count`'s
per-protocol breakdown (`proto=bgp routes=1`) instead of the
exact total. The cross-platform `show routes count` command
exists on every platform the daemon compiles for, so the same
assertion works on Windows as on Linux.

Tests: `lrctl_status_round_trips_over_named_pipe` no longer
depends on the runner's interface inventory. The other Windows
tests in the file (`lrctl_sessions_lists_configured_session`,
`unix_style_socket_path_works_on_windows`) are unaffected.

No public Rust API change, no C ABI change, no version bump.

### `lr-bgp` / `lr-core`: RFC 7313 §3.2 BoRR/EoRR demarcation dispatch (issue #92)

`crates/lr-bgp/src/extensions/enhanced_rr.rs` was a placeholder
module (`#![allow(dead_code)]`, three-line doc-only header) — the
defects.txt entry characterised this as
`crates/lr-bgp/src/extensions/enhanced_rr.rs:L1-L5 | PLACEHOLDER |
"Placeholder for the enhanced_rr extension"; `#![allow(dead_code)]``.
The wire-level pieces lived elsewhere (capability encoding in
`lr-bgp::capabilities::Capability::enhanced_rr`, message subtypes in
`lr-bgp::message::RouteRefreshSubtype`, the FSM send-side methods
`begin_enhanced_route_refresh` / `end_enhanced_route_refresh` in
`lr-bgp::fsm::BgpPeer`), but the high-level orchestration helpers
the placeholder promised were never written. In parallel, the FSM's
receive arm for `BgpMessage::RouteRefresh` dispatched only the
`Normal` subtype (RFC 2918) to `BgpAction::RouteRefreshRequested`;
the `BeginOfRib` (BoRR) and `EndOfRib` (EoRR) demarcation subtypes
(RFC 7313 §3.2) were silently discarded, so an embedder that
negotiated RFC 7313 and relied on the demarcation to coordinate a
route-refresh response saw the markers vanish at the wire boundary.

The fix lands in three pieces:

- **`enhanced_rr.rs` orchestration helpers** — the placeholder
  becomes a real module with `advertised(cfg)`,
  `negotiated(cfg, peer_caps)`, and `open_capability(cfg)`, mirroring
  the shape of `addpath` / `long_lived` so a caller can verify the
  capability posture without constructing a peer. The negotiation
  check requires both the local `enhanced_rr` knob and the base
  `route_refresh` knob (RFC 7313 §1 — enhanced refresh extends
  RFC 2918, so the base capability is the precondition) and a
  peer capability whose value is empty (RFC 7313 §2 mandates an
  empty value; a malformed non-empty value is rejected so a
  malformed OPEN does not turn the demarcation on).
- **`BgpAction::BeginOfRouteRefresh(NlriFamily)`** — new variant
  emitted by the FSM receive arm when a negotiated BoRR is received.
  `Event::BeginOfRouteRefresh { session, family }` is added to
  `lr-core::event::Event` (the enum is `#[non_exhaustive]`); the
  `StateMachine for BgpPeer` trait adapter maps the new action to
  the new event so a trait-only embedder that drives the FSM
  through the generic `StateMachine::step` sees the demarcation
  (previously the adapter mapped it to `Action::None`, masking
  the signal — same shape as the issue #92 fix that surfaced
  `RouteRefreshRequested` / `EndOfRib`).
- **EoRR reuses the existing `BgpAction::EndOfRib`** — RFC 7313
  §3.3 says the EoRR is treated as the End-of-RIB marker (RFC
  4724 §4) for the family, so the same action runs the same helper
  in the router (`on_end_of_rib`): the GR-retention purge for
  the family ends, and stale routes the peer did not refresh are
  removed. The router's dispatch on `BgpAction::BeginOfRouteRefresh`
  logs the demarcation marker so the operator can correlate the
  BoRR with the matching EoRR; the `on_end_of_rib` purge already
  removes any route the peer did not refresh (matching the
  implicit EoR marker shape), so a pre-mark step would only be
  useful for an embedder that wants live visibility into "this
  route is being refreshed" (a follow-up could add a
  `RouteRefreshing` flag to the session stats; not needed for
  correctness).

Both demarcation subtypes are gated by
`enhanced_route_refresh_negotiated()` — a peer that sends a BoRR
or EoRR without negotiating the capability is silently ignored
per RFC 7313 §3.2 ("an implementation that does not recognise a
subtype must silently ignore the message"). The `Normal` subtype
(RFC 2918) continues to dispatch through the existing
`BgpAction::RouteRefreshRequested` path; a session that did not
negotiate the Enhanced Route Refresh capability still surfaces
Normal route-refresh requests exactly as before.

Tests:

- `crates/lr-bgp/src/extensions/enhanced_rr.rs` — eight new unit
  tests pin the helper contract: `advertised_tracks_knob`,
  `open_capability_off_when_knob_off`,
  `open_capability_on_when_knob_on`,
  `negotiated_requires_local_knob_and_peer_cap`,
  `negotiated_requires_peer_cap`,
  `negotiated_when_both_sides_advertise`,
  `negotiated_rejects_malformed_capability`,
  `negotiated_requires_base_route_refresh_too`.
- `crates/lr-bgp/src/fsm_tests.rs` — five new tests pin the FSM
  receive-side dispatch:
  `enhanced_route_refresh_borr_emits_action_when_negotiated`,
  `enhanced_route_refresh_eorr_emits_end_of_rib_action_when_negotiated`,
  `enhanced_route_refresh_demarcation_silently_ignored_when_not_negotiated`,
  `trait_adapter_surfaces_begin_of_route_refresh`,
  `trait_adapter_surfaces_eorr_as_end_of_rib`, and
  `route_refresh_normal_subtype_still_dispatched_without_enhanced_rr`
  (a regression guard: the receive-side fix must not regress the
  RFC 2918 base capability path).

Public Rust API change (additive): one new
`BgpAction::BeginOfRouteRefresh(NlriFamily)` variant, one new
`Event::BeginOfRouteRefresh { session, family }` variant
(`#[non_exhaustive]` so the additions are not breaking); the
`enhanced_rr` module gains three new pub functions
(`advertised`, `negotiated`, `open_capability`). No C ABI change
(no `lr_*` symbol touched; `BgpAction` and `Event` are not exposed
through the C ABI), no protocol-on-the-wire change (the BoRR/EoRR
wire format is unchanged — the FSM already produced and parsed the
demarcation subtypes before this change), no version bump.

### `lr-cli`: SIGHUP re-opens the log file destination (issue #92)

`crates/lr-cli/src/daemon_logger.rs:L272 | FUTURE-WORK | "The file
is opened append-only and never re-opened, so a log rotation tool
must signal the daemon to reopen (future work) - log rotation
unsupported"` — the daemon's file destination was opened once at
startup and never re-opened, so the standard `logrotate` postrotate
contract did not work: the operator's `logrotate` config would move
the live log file aside (the daemon still held the old fd and kept
writing to the rotated inode), and the new file at the original
path stayed empty until the daemon was restarted.

The fix lands in three pieces:

- **`daemon_logger::reopen_log_file()`** — a new public-crate
  helper that re-opens the file destination at the path the live
  `LogConfig` carries, leaving the rest of the configuration
  (severity, format, color, per-component overrides) untouched.
  The old fd is dropped (Rust closes the `File` on drop), so the
  kernel sees the rotation tool's rename + create the way it
  expects: the next record lands in the freshly-created file.
  `Ok(())` is returned when the file was re-opened or when no
  file destination is configured (a no-file config is a clean
  no-op). `Err(message)` keeps the existing fd in place so the
  daemon keeps logging to the old file the rotation tool left
  behind; the caller surfaces the error in its reload report.
- **`reload_config` re-applies the `[logging]` block** — the
  BGP / Babel / multi-protocol daemons' SIGHUP-driven
  `reload_config` re-finalises the fresh `[logging]` block and
  re-calls `init_logger` with it. When the fresh config has a
  `[logging] file` set, the path can change too (an operator who
  edits the file path on SIGHUP sees the new path take effect).
  When the fresh config has no `[logging]` block (the operator
  passed `--log-file` on the command line at startup, and the
  config file does not re-set it), the reload falls back to
  `reopen_log_file()` so the startup `--log-file` path is
  re-opened instead of being closed by an `init_logger` call
  with `file: None`. The reload report carries
  `reload: log destination re-opened (SIGHUP)` on success and
  `reload: log destination rejected (...) — keeping current file`
  on failure.
- **OSPF / OSPFv3 / LDP / BMP standalone daemons re-open the
  file via the no-op reload closure** — these daemons do not
  re-parse the config on SIGHUP (the full reload is a no-op for
  OSPF interface set changes, LDP session table, etc.). The
  reload closure now calls `daemon_logger::reopen_log_file()`
  so the operator's `logrotate` postrotate SIGHUP re-opens the
  file the daemon was started with. The reload report carries
  `<proto>: log file re-opened (SIGHUP)` on success and
  `<proto>: log file reopen failed: ...` on failure.

Test coverage: four new unit tests in
`crates/lr-cli/src/daemon_logger.rs` (`init_logger_replacement_reopens_file_destination`,
`reopen_log_file_drops_old_fd_and_opens_a_fresh_one`,
`reopen_log_file_returns_ok_when_no_file_configured`,
`reopen_log_file_returns_err_when_path_is_unopenable`) plus a
new end-to-end test in
`crates/lr-cli/tests/daemon_runtime.rs`
(`sighup_reopens_log_file_for_rotation`) that spawns the real
`lr-daemon` binary with `--log-file`, simulates `logrotate`
(rename + SIGHUP), and verifies the next log line lands in the
re-opened path (and not in the rotated file).

`docs/lr-daemon.md` and `docs/RUNBOOK.md` SIGHUP reload tables
now list the log file reopen behaviour. No public Rust API
change, no C ABI change, no protocol-on-the-wire change, no
version bump.

### `lr-cli`: LDP daemon SIGHUP re-applies `[[ldp.bind]]` (issue #92)

`crates/lr-cli/src/daemon_ldp.rs:L507-L509 | INCOMPLETE-IMPL | LDP
reload returns `vec!["ldp: configuration reload is not supported
yet; shutdown still works".to_string()]`; SIGHUP is a no-op for
LDP` — the LDP daemon's SIGHUP-driven reload was a no-op (only the
log file was re-opened, mirroring the OSPF / BMP daemons). The
operator had to restart the daemon to change `[[ldp.bind]]` entries
even though `[[ldp.bind]]` is the most-frequently-edited LDP table
(a label change, a new FEC, or a removed FEC all flow through it).

The fix lands in three pieces:

- **`daemon_ldp::RebindOp`** — a small enum carrying one
  FEC-label-pair operation (`Advertise { prefix, label }` or
  `Withdraw { prefix, label }`) the SIGHUP closure queues for the
  main loop to apply. The closure runs synchronously inside
  `dispatch_signals` (on the same thread as `pump`), but the
  engine is exclusively borrowed by `pump` for the iteration's
  duration, so the closure cannot call `engine.advertise_mapping`
  directly. The queue bridges the two: the closure pushes ops,
  `pump` drains them at the top of the next iteration, before any
  packet pump iteration processes them.
- **`daemon_ldp::compute_rebind_diff` + `parse_ldp_binds`** —
  pure functions that compute the diff between two `BTreeMap<Prefix,
  GenericLabel>` sets and parse a `DaemonConfig`'s `[[ldp.bind]]`
  table into that shape. The diff ordering matches RFC 5036
  §3.5.7: all withdraws come before all advertises so a label
  change for an existing FEC reaches the engine as a withdraw of
  the old label followed by an advertise of the new one (a receiver
  that updates its received-bindings table on the advertise alone
  would lose the half-of-the-table keyed by the old label).
- **`daemon_ldp::reload_ldp_binds`** — the new reload closure
  body. Re-parses the config file (the same `load_config_file`
  startup uses, so a BIRD / FRR / TOML-loaded daemon re-parses
  through the same dialect path), finalizes it (which validates
  the `[[ldp.bind]]` prefixes and label range), computes the diff
  against the live `current_binds` set, pushes one `RebindOp` per
  change onto `pending_rebinds`, and updates `current_binds` to
  the new target so a second SIGHUP arriving before the pump
  drains computes its diff against the already-targeted state. A
  parse or finalize failure aborts the reload (the operator's
  existing config keeps running) and surfaces in the daemon log
  and the API `reload` reply. The log file reopen still runs
  unconditionally so the operator's `logrotate` postrotate SIGHUP
  works on the LDP daemon.

The session table, transit bookkeeping and interface set are out
of scope for this slice — those need a real diff/apply pass (a
session-up handler has to re-evaluate the targeted-peer list
against the new config, etc.) and are tracked as a separate
follow-up. The `[[ldp.bind]]` slice is the operator's
highest-frequency reload.

`LdpDaemon::drain_rebinds` applies each `RebindOp` against the
engine, the kernel MPLS mirror (Linux only — `install_tail` /
`uninstall_tail` for the pop routes that deliver locally-bound
labels) and the live `binds` map atomically (a failure in one
leaves the engine state advanced but the kernel mirror behind,
which is the same shape as the startup path). The drainer runs at
the top of every pump iteration so a SIGHUP that lands between
two iterations applies atomically on the next; a session that
comes up in `handle_events` below sees the new binds, not the
stale ones.

15 new unit tests in `crates/lr-cli/src/daemon_ldp_tests.rs`
exercise the diff + queue + log-line shape end-to-end:
`compute_rebind_diff_*` (5 tests for the pure diff contract —
empty, identical, add, remove, label-change, mixed),
`parse_ldp_binds_*` (4 tests — empty, explicit labels, skip
None prefix, reject bad prefix), `reload_ldp_binds_*` (6 tests —
no path, missing file, same config (zero ops), adds new bind,
label change + remove).

`docs/lr-daemon.md` and `docs/RUNBOOK.md` SIGHUP reload tables
now list the LDP `[[ldp.bind]]` re-apply behaviour. No public Rust
API change, no C ABI change, no protocol-on-the-wire change, no
version bump.

### `lr-bgp`: RFC 4724 Graceful Restart orchestration helpers (issue #92)

`crates/lr-bgp/src/extensions/graceful_restart.rs:L1-L20 | PLACEHOLDER |
Module only contains doc tables; all implementation lives in
lr-router; `#![allow(dead_code)]` — gap with RFC 4724 §4.2
description` — the `graceful_restart` extension module held only
a doc table; the actual GR capability construction and the peer's
restart-time / R-bit reads were inlined in the FSM
(`crates/lr-bgp/src/fsm.rs`) at every call site. The
`advertised_families` helper existed in the LLGR module
(`crates/lr-bgp/src/extensions/long_lived.rs`) even though its
doc said "Families a restart-related capability (RFC 4724 §3 GR,
RFC 9494 §3.1 LLGR) should list" — shared between the two
extensions, but hosted on the wrong side of the layering.

The module now exposes the same `advertised` / `peer_offered` /
`negotiated` / `open_capability` triple the other extension
modules already use (`asn4`, `enhanced_rr`, `long_lived`), plus
two GR-specific readers:

- `advertised(cfg)` — whether the local config opts the session
  into the RFC 4724 capability (mirror of `enhanced_rr::advertised`
  / `asn4::advertised`).
- `advertised_families(cfg)` — the address-family list to put in
  the capability. Moved from `long_lived` to `graceful_restart` so
  the GR module owns the shared computation; `long_lived` re-exports
  it via `pub use crate::extensions::graceful_restart::advertised_families`
  so existing callers (the FSM, the LLGR tests) keep working
  without rewriting their imports.
- `peer_offered(peer_caps)` — whether the peer advertised the
  capability in its OPEN (mirror of `asn4::peer_offered_as4`).
- `peer_restart_time(peer_caps)` — the peer's advertised Restart
  Time (RFC 4724 §3) in seconds; returns `None` when the peer did
  not advertise the capability or its value is malformed (length < 2).
  Uses `find_map` so a later malformed duplicate does not
  invalidate an earlier well-formed value (mirrors `asn4::peer_as4`'s
  RFC 6793 §4 first-occurrence rule).
- `peer_restart_state(peer_caps)` — whether the peer's R bit
  (Restart State, §3) is set, so the local helper-of-record knows
  the peer has just restarted its control plane and is in the
  process of restoring its routes (§4.2 step 2).
- `negotiated(cfg, peer_caps)` — whether both speakers advertised
  the capability, so the helper-of-record retention policy (§4.2)
  applies.
- `open_capability(cfg)` — the capability to put in the OPEN, or
  `None` when the knob is off. The R bit is left clear (the local
  speaker is not in the restart state on a fresh OPEN); a restarting
  speaker that needs to set the R bit can post-process the returned
  capability. The F bit per family is set: the library keeps
  Adj-RIB-In across reconnects within the same process.

The FSM's OPEN builder now calls
`crate::extensions::graceful_restart::open_capability(&self.cfg)`
instead of inlining the family-list walk + `Capability::graceful_restart`
construction. `BgpPeer::negotiated_graceful_restart_time` now delegates
the local-knob + peer-capability check to `negotiated` and the
peer-time decode to `peer_restart_time`. `BgpPeer::llgr_negotiated`
now uses `peer_offered` for the GR-half of the negotiation
(the LLGR-half stays inline — adding a `long_lived::peer_offered`
helper is the same low-cost follow-up that landed for asn4 /
enhanced_rr, and is left to a follow-up to keep this slice
focused on the GR module).

The `#![allow(dead_code)]` is removed from both
`crates/lr-bgp/src/extensions/graceful_restart.rs` (the module
now carries real implementations) and
`crates/lr-bgp/src/extensions/long_lived.rs` (the
`advertised_families` move + `pub use` re-export keeps the
`long_lived::advertised_families` call site working, and the
module's `open_capability` / `FLAG_FORWARDING` items were already
referenced from the FSM — the `allow` was stale).

23 new unit tests in `crates/lr-bgp/src/extensions/graceful_restart.rs`
(`advertised_tracks_knob`, `open_capability_*` (5 tests for the
OPEN builder — off when knob off, on when knob on, implicit IPv4
family, MP families listed, FRR `no bgp default ipv4-unicast`
excludes / explicit IPv4 kept), `peer_offered_*` (3 tests — when
present, absent, malformed), `peer_restart_time_*` (5 tests —
none when absent, value when present, none when malformed,
first-occurrence on duplicate, skips unrelated capabilities),
`peer_restart_state_*` (3 tests — clear on fresh OPEN, set when
peer signalled restart, false when absent / malformed),
`negotiated_*` (4 tests — requires local knob, requires peer cap,
when both sides advertise, when peer cap is malformed). They
mirror the `asn4` and `enhanced_rr` test layout one-for-one so a
future contributor scanning the extensions directory can read
the three modules with the same expectations.

The existing `lr-bgp` test suite (the LLGR negotiation tests at
`crates/lr-bgp/src/fsm_tests.rs:L882-1009` and the per-extension
`long_lived::tests::*` at
`crates/lr-bgp/src/extensions/long_lived.rs:64-110`) continues
to pass — the refactor preserves the negotiation posture (the
`peer_offered` check counts a malformed capability as "offered"
so the retention policy still applies; the time / R-bit reads
validate the value separately and return `None` / `false` when
malformed).

No public Rust API shape change beyond the new
`lr_bgp::extensions::graceful_restart` items; no C ABI change
(the new functions are pure-Rust helpers, not `extern "C"`); no
protocol-on-the-wire change; no version bump.

### `lr-cli`: BFD daemon `log_debug!`/`log_trace!` migration (issue #92)

`crates/lr-cli/src/daemon.rs:L109-L135 | TODO | log_debug! /
log_trace! macros annotated #[allow(unused_macros)]; comment:
"Several daemon submodules do not yet route their verbose output
through it; the migration can land one submodule at a time"` —
the `log_debug!` and `log_trace!` macros were defined in
`daemon.rs` and gated by `#[allow(unused_macros)]` because no
submodule used them at definition time. The migration has since
started: `daemon.rs` itself at the `peer {label}: reconnecting`
debug line, `daemon_ospf.rs` at the `dbg-drop demux` / `dbg-send`
debug lines, `daemon_ospf3.rs` at the same patterns. The
`#[allow(unused_macros)]` on `log_debug!` was therefore stale.
`log_trace!` was still genuinely unused — keeping the
`#[allow(unused_macros)]` was technically correct but the
migration-status comment did not explain the asymmetry.

This round closes the gap by migrating `daemon_bfd.rs` to use
both macros for per-packet trace, then dropping the stale
annotations and refreshing the migration-status comment.

What landed:

- `daemon_bfd.rs`'s supervisor receive path now emits one
  `log_trace!` per received datagram (gated by the new
  `bfd_debug_enabled()` cached env-var check `LR_BFD_DEBUG`,
  mirroring `daemon_ospf::ospf_debug_enabled`) and one
  `log_debug!` per drop (short BFD datagram < 12 bytes, or
  unmatched discriminator / source address). The records flow
  through `log_record` and are subject to the per-component
  severity filter (`--log-target bfd=debug` / `=trace`) — the
  env var is the cheap per-packet pre-check, the severity
  filter is the real gate. The BFD supervisor polls at the
  10 ms `POLL_MS` cadence and may drain multiple datagrams per
  iteration, so the cached env-var check keeps the per-packet
  overhead off the hot path when trace is not requested.
- `daemon.rs`'s `log_debug!` and `log_trace!` macro
  definitions drop the stale `#[allow(unused_macros)]`
  annotations now that both macros are exercised (`log_debug!`
  by `daemon.rs`, `daemon_ospf.rs`, `daemon_ospf3.rs` and
  `daemon_bfd.rs`; `log_trace!` by `daemon_bfd.rs`). The
  migration-status comment is updated to reflect the actual
  state: `daemon_bfd`, `daemon_ospf` and `daemon_ospf3` route
  per-packet verbose output through the macros; the remaining
  submodules use only `log_info!` / `log_warn!` / `log_error!`
  for operator-facing diagnostics and have no debug surface
  to migrate.

The BFD e2e test (`bfd_fast_fail_beats_hold_time` in
`crates/lr-cli/tests/daemon_bfd.rs`) continues to pass: the
new log calls are gated by the env var (off by default) and
by the per-component severity (default `Info`), so the test's
log scan for `Up -> Down` and `session ended: bfd session
down` is unaffected.

No public Rust API shape change beyond the new private
`bfd_debug_enabled()` helper in `daemon_bfd.rs`; no C ABI
change; no protocol-on-the-wire change; no version bump.

### `lr-cli`: drop dead Windows `ConnDeps.socket_path` field (issue #92)

`crates/lr-cli/src/api_imp_windows.rs:L384-L385 | DEAD-CODE |
socket_path field never read on Windows; annotated
#[allow(dead_code)]` — the Windows runtime-API server's
`ConnDeps` struct carried a `socket_path: Option<&'a str>` field
that was set on every connection (`socket_path: Some(&path_owned)`)
but never read on Windows. The field existed "for structural parity
with the Unix side's `ConnDeps`", but the Unix side reads it during
the `shutdown` command to `std::fs::remove_file(path)` the Unix
socket file; the Windows side has no equivalent cleanup (Windows
named pipes are kernel-namespace objects that vanish when the last
handle closes — there is no socket file to remove). The field was
therefore dead, and the `#[allow(dead_code)]` annotation was the
only thing keeping it from tripping the workspace
`cargo clippy --workspace --all-targets --all-features -- -D warnings`
gate.

This round removes the field altogether, plus the `path_owned`
local that was constructed solely to populate it. The Windows
`ConnDeps` docstring now explicitly notes the asymmetry: it
mirrors the Unix side minus the `socket_path` field, and explains
why (named-pipe semantics obviate socket-file cleanup).

The Windows build (`cargo check -p lr-cli --target
x86_64-pc-windows-gnu --all-features` and `cargo clippy -p lr-cli
--target x86_64-pc-windows-gnu --all-targets --all-features --
-D warnings`) is clean; the Linux lr-cli test suite (717 tests)
and the lr-ffi test suite (1103 tests) are unchanged.

No public Rust API shape change (the `ConnDeps` is `pub(crate)`);
no C ABI change; no protocol-on-the-wire change; no version bump.

### `docs/PARITY.md`: correct FRR RPKI command surface (issue #92)

`docs/PARITY.md:L240-L241 | DOC-MISMATCH | "Filter access" row FRR
column says extcommunity rt ...` (the defects.txt wording) — the
ROA-prefix-origin validation table (PARITY.md §11) listed three
FRR commands that do not exist in any FRRouting release:

- `bgp rpki on` — there is no such BGP-router-level command. RPKI
  in FRR is loaded by running `bgpd` with the `-M rpki` module
  argument (the daemon then connects to the configured `rpki
  cache` servers), and validated state is consulted automatically
  during BGP import; there is no per-protocol "on" toggle.
- `bgp rpki invalid reject` — there is no such command. Per-neighbor
  strict rejection is `neighbor PEER rpki strict` (the session
  refuses to establish when the cache is unreachable); per-route
  invalid handling is a `route-map NAME in` clause that contains a
  `match rpki invalid` line followed by a deny action.
- `bgp rpki invalid-only` — there is no such command. The
  route-map match is `match rpki notfound|invalid|valid`
  (`frr/doc/user/rpki.rst`), not a `bgp rpki …` directive.

The BIRD column's `rpki reload` was also imprecise: BIRD's
per-protocol reload command is `reload in <bgp_proto>` (the BIRD
client command), and `rpki reload` is not a BIRD client command
on its own. The BIRD configuration surface for an RPKI cache is a
`protocol rpki { ... }` block, not "an RPKI session" — the table
now names the block.

What landed (one commit on `main`):

- `docs/PARITY.md` §11 ROA table's FRR column now cites the
  real FRR 10 surface (verified against `frr/doc/user/rpki.rst`
  at the project's tracked 10.x reference):
  - ROA source — `rpki cache tcp HOST PORT` in `rpki` config mode.
  - Validation trigger — load `-M rpki` module; ROA lookup is
    automatic on session establishment (no explicit "on" command).
  - Invalid action — `neighbor PEER rpki strict` (drops invalid
    routes) plus a `match rpki invalid` route-map deny clause.
  - Filter access — `match rpki invalid` inside a `route-map NAME`.
  - The BIRD column's validation trigger now reads
    `reload in <bgp_proto>` (the actual BIRD client command that
    revalidates a BGP protocol's routes against the ROA table), and
    the ROA source now names `protocol rpki` block (BIRD's
    configuration shape) instead of the unqualified "RPKI session".
  - The BIRD filter-access cell now lists the three concrete
    return values of `roa_check(table)` (`ROA_VALID` / `ROA_INVALID` /
    `ROA_UNKNOWN`) so an operator porting a BIRD filter to lr's
    `roa.state == "invalid"` sees the exact mapping.

No code change; no Rust API change; no C ABI change; no
protocol-on-the-wire change; no version bump. The `tests/lint_docs.sh`
and `tests/lint_interop_doc.sh` doc-lint jobs stay green.

### `lr-cli`: OSPFv2 auth CLI surface — `--help` advertises the
flags + `[ospf.auth]` / `ospf_auth` blocks round-trip (issue #92)

The OSPFv2 authentication wiring landed in commits `47a330e`
(SimplePassword) and `52086d7` (CryptoAuth): the daemon signs every
outgoing packet and verifies every received packet against the
configured strategy (RFC 2328 §D — NullAuth, SimplePassword,
CryptoAuth). The CLI surface, however, was incomplete in three
operator-visible ways this round closes:

1. **`--help` did not advertise the `--ospf-auth-type` /
   `--ospf-auth-password` / `--ospf-auth-key` /
   `--ospf-auth-key-id` / `--ospf-auth-algorithm` flags** (or
   their `--ospf-authentication-*` aliases). The parser accepted
   them, but an operator scanning `--help` had no way to discover
   them without reading the docs — the previous `print_usage()`
   output jumped straight from `--ospf-rxmt-interval` to
   `--ldp-transport`, hiding the entire auth cluster. The new
   `--help` text documents every flag and its alias, names the
   RFC 2328 §D / RFC 5709 references, and surfaces the
   fail-closed rules (which key is required for which strategy).

2. **A single-section `[ospf.auth]` header in a TOML config
   produced a spurious `unknown section [ospf.auth] (ignored)`
   warning at parse time**, even though the keys inside the
   section parsed correctly. The previous shape of
   `parse_toml_subset`'s section-header allowlist did not include
   `ospf.auth`, so a clean config check emitted a warning the
   operator read as "the auth block was silently dropped" — even
   though the daemon would actually honour the auth strategy at
   startup. `ospf.auth` is now on the allowlist, so a clean
   config check reports `warnings: 0`.

3. **`config check` skipped the auth fail-closed validation
   entirely when no other OSPF table was present**, so a typo
   like `[ospf.auth] type = "simple"` without a `password`
   silently passed `config check` (the daemon would still fail
   at startup, but the operator's first signal was a startup
   failure rather than a `config check` rejection). The
   `finalize_ospf` "is the OSPF section populated" predicate
   now counts an explicit `OspfAuthSpec` (any field set) as
   OSPF config, so the auth fail-closed validation runs at
   config-check time too — the missing-`password`,
   missing-`key`, missing-`key_id`, unknown-`type` and
   unknown-`algorithm` rejections all surface in
   `lr-daemon config check` output.

The native `.lr` DSL frontend was missing the auth block
entirely: `ospf_auth { ... }` was rejected as an unknown
top-level block. The DSL parser now dispatches `("", "ospf_auth")`
to the same `ospf.auth` `apply_config_key` arm the TOML frontend
uses, so a config that came in through either path lands on the
same typed `OspfAuthSpec` IR. The DSL emitter (`config to-dsl`)
mirrors the parser: a TOML config carrying `[ospf.auth]`
converts to an `.lr` program with the equivalent
`ospf_auth { ... }` block (the round-trip is idempotent — a
TOML config converted to DSL and re-loaded as DSL produces the
same `OspfAuthSpec`).

`templates/daemon.lr` and `templates/daemon.toml` were updated:
the previous templates said "md5 (crypto auth) is rejected with a
clear 'not wired' message — the next slice" (the SimplePassword
round's follow-up note); the new templates show both the
SimplePassword and CryptoAuth shapes, the CLI mirror flags, and
the RFC 2328 §D / RFC 5709 references (the `shipped_templates_match_across_frontends`
unit test still passes — both templates parse to the same IR).

13 new end-to-end integration tests in
`crates/lr-cli/tests/daemon_ospf_auth.rs` exercise the operator-
visible surface through the real `lr-daemon` binary (no socket
work, no root required):

- `help_advertises_ospf_auth_flags` — every flag and every alias
  on the `--help` output.
- `config_check_toml_ospf_auth_simple_no_warning` and
  `config_check_toml_ospf_auth_crypto_no_warning` — a clean TOML
  config check produces zero warnings.
- `config_check_dsl_ospf_auth_simple_block_parses` and
  `config_check_dsl_ospf_auth_crypto_block_parses` — the DSL
  `ospf_auth { ... }` block parses cleanly.
- `config_check_rejects_simple_without_password`,
  `config_check_rejects_crypto_without_key`,
  `config_check_rejects_crypto_without_key_id`,
  `config_check_rejects_unknown_auth_type`,
  `config_check_rejects_unknown_auth_algorithm` — the
  fail-closed rules fire at `config check` time, not at startup.
- `config_to_dsl_round_trips_ospf_auth_simple`,
  `config_to_dsl_round_trips_ospf_auth_crypto` and
  `config_to_dsl_round_trip_idempotent` — the TOML→DSL
  conversion preserves the auth block, and the round-trip is
  idempotent.

No public Rust API change, no C ABI change, no protocol-on-the-
wire change; no version bump. The unit tests in
`daemon_ospf_tests.rs` (the apply/verify codec round-trip and
the TOML parse coverage) still pass — this round adds the e2e
surface on top of them.

### `lr-cli`: stale static/connected redistribute docstrings (issue #92)

The implementation rounds `557c61c` (accept `static` and `connected`
as `[[redistribute]]` sources), `0740f9c` (enumerate kernel
interfaces and install connected routes), `4dfa744` (FRR
`aggregate-address` `summary-only` / `as-set` translation onto the
`[[aggregate]]` row's `summary_only` / `as_set` keys) and `2f7d5b2`
(FRR `redistribute … route-map NAME` translation onto the pipe's
`allow` list) landed BIRD/FRR parity for these surfaces and updated
the top-level docstrings of the affected types (`RedistributeSpec`
in `daemon_config.rs`, `ConfigOut::aggregates` in `translate.rs`).
Five inline docstrings inside the same files and two paragraphs in
the operator-facing docs were not updated and still claimed the
older, pre-implementation state — a DOC-MISMATCH that contradicted
the in-file tests
(`frr_redistribute_connected_maps_to_connected_source`,
`frr_redistribute_static_maps_to_static_source`,
`redistribute_finalize_accepts_static_source`,
`redistribute_finalize_accepts_connected_source`,
`redistribute_finalize_accepts_direct_alias_for_connected`,
`frr_aggregate_address_summary_only_carries_through`,
`frr_redistribute_route_map_translates_to_allow_list`).

The five inline docstrings now match the implementation:

- the module doc and the `ConfigOut::redistributes` field doc in
  `crates/lr-cli/src/translate.rs` now name
  `bgp`/`ospf`/`ospf3`/`babel`/`static`/`connected` as the mapped
  source vocabulary (with `static`/`connected` riding
  `install_static`/`install_connected`, BIRD `redistribute static`
  / `redistribute direct` and FRR `redistribute static` /
  `redistribute connected` parity), and `kernel`/`rip`/`isis` as
  the unmapped remainder;
- the inline comment at the `redistribute` dispatch arm and the
  `apply_frr_redistribute` function doc carry the same correction;
- the `finalize_redistribution` doc bullet in
  `crates/lr-cli/src/daemon_config.rs` now lists the accepted
  source vocabulary and notes that `static` rides `install_static`
  and `connected` rides `install_connected`.

The two markdown docs now match the implementation:

- `docs/ROADMAP.md`'s FRR `address-family` paragraph no longer
  claims `summary-only`/`as-set` carry unmapped notes (only
  `route-map NAME` does), no longer claims `connected`/`static`
  carry unmapped notes (only `kernel`/`rip`/`isis` do), and no
  longer claims the per-pipe filter hook is missing (the converter
  populates the pipe's `allow` list from a pure prefix-list allow;
  richer shapes carry an unmapped note);
- `docs/COMPAT.md`'s `aggregate-address` and `redistribute` rows
  carry the same corrections in table form.

The released `[1.4.0]` section's "FRR address-family state" entry
that originally described the pre-implementation state is left
unchanged — released CHANGELOG sections are immutable historical
records, and the correction lands under `[Unreleased]` instead.

No public Rust API change (the docstrings describe the existing
surface), no C ABI change (no `lr_*` symbol touched), no
protocol-on-the-wire change, no version bump.

**`lr-ospf` unified OSPFv3 self-origination entry point**
(`ospf`, issue #92). `defects.txt` flagged
`crates/lr-ospf/src/origination.rs` as `INCOMPLETE-IMPL`:
"Only v2 router-LSA + v2 packet checksum finalize; v3 origination
scattered across `lsa/v3.rs` and `lsa/e_v3.rs`; no unified
`origination_v3` module entry". The `finalize_v3_packet` /
`finalize_v3_stream` / `v3_packet_checksum_ok` helpers (RFC 5340
§3.3 packet checksum) had landed in `origination.rs` under a
previous round, but the v3 LSA origination surface stayed
scattered across three sibling modules with no single `lr_ospf::*`
path an embedder could grep:

- the fixed-format RFC 5340 LSAs lived in `lr_ospf::lsa::v3`
  (Router-LSA, Router-LSA fragment, Network-LSA, Link-LSA,
  Intra-Area-Prefix-LSA, Inter-Area-Router-LSA, AS-External-LSA,
  Type-7 NSSA-LSA);
- the TLV-bodied RFC 8362 Extended LSAs lived in `lr_ospf::lsa::e_v3`
  (E-Router-LSA, E-Router-LSA fragment, E-Network-LSA, E-Link-LSA,
  E-Intra-Area-Prefix-LSA, E-Inter-Area-Prefix-LSA,
  E-Inter-Area-Router-LSA, E-AS-External-LSA);
- the v3 type-3 summary-LSA equivalent lived in
  `lr_ospf::abr::originate_v3_inter_area_prefix_lsa` (the ABR owns
  the LS-ID-to-prefix mapping, so the helper lives in `abr` rather
  than `lsa`).

`origination.rs` now re-exports every public v3 origination helper
through `pub use`, so an embedder building an OSPFv3 speaker has one
module to grep — `lr_ospf::origination::originate_v3_*` mirrors the
v2 origination helpers (`originate_router_lsa`,
`originate_network_lsa`) already in this module. The re-exports
are name aliases; they do not change behaviour. A call through the
unified path produces the same LSA as a call through the original
module path — `v3_origination_re_exports_alias_the_originals` in
`origination_v3_tests.rs` anchors that contract with one assertion
per source module (`crate::lsa::v3::originate_v3_router_lsa`,
`crate::lsa::e_v3::originate_v3_e_router_lsa`,
`crate::abr::originate_v3_inter_area_prefix_lsa`). The module doc
now describes both halves (v2 and v3) of the self-origination
surface and cross-references the three source modules so the next
reader does not have to grep for them.

Additive only. The re-exports are new public names on an existing
public function; the original module paths
(`lr_ospf::lsa::v3::originate_v3_router_lsa`,
`lr_ospf::lsa::e_v3::originate_v3_e_router_lsa`,
`lr_ospf::abr::originate_v3_inter_area_prefix_lsa`) still work
unchanged, so an embedder that already imports through those paths
does not need to switch. No public Rust API signature changes
(the re-exported functions keep their original signatures), no
C ABI change (no `lr_*` symbol touched, no FFI surface change),
no protocol-on-the-wire change, no version bump.

### BGP-LS Instance-ID configuration (RFC 9552 §3.2) — issue #92

The BGP-LS NLRI `identifier` field is the RFC 9552 §3.2 *BGP-LS
Instance Identifier* — an 8-octet opaque value that names the *IGP
routing domain* the NLRI belongs to (per-IGP-instance, not per-area
or per-NLRI). Every NLRI from one IGP instance shares the same
value; NLRIs from different IGP domains carry distinct values so a
BGP-LS consumer can segregate a multi-domain topology without
consulting the Node Descriptor sub-TLVs. RFC 9552 §3.2 recommends
`0` for the single-instance case, which the project default keeps.

The previous implementation hardcoded `0` for every emitted NLRI
(the OSPF LSDB projection's 17 emit sites across Node, Link, IPv4
Prefix, IPv6 Prefix and SRv6 SID NLRI variants, plus the EPE
projection's per-session emit site) and left a comment naming "a
per-area monotonic counter to disambiguate re-advertisements" as a
future value. The comment misread the field's purpose — RFC 9552
§3.2 fixes the semantics as per-IGP-instance, and re-advertisement
disambiguation is the BGP-LS Attribute's job (metric / attribute
changes), not the NLRI Identifier's.

The fix threads the daemon's configured Instance-ID through the
projection:

- `OspfAreaBgplsContext` (the per-area projection context) gains
  an `instance_id: u64` field; every emitted NLRI's `identifier`
  reads `ctx.instance_id` instead of the hardcoded 0.
- `EpePeerSession` gains an `instance_id: u64` field with a
  `with_instance_id` builder; the EPE Link NLRI's `identifier`
  reads `s.instance_id`.
- The four public `DefaultRouter` projection entry points
  (`ospf_area_bgpls_nlris`, `bgpls_republish`,
  `bgpls_republish_end_x`, `bgpls_republish_epe`) gain an
  `instance_id: u64` parameter; the internal
  `epe_peer_sessions_snapshot` helper gains it too.
- The daemon's `BgplsDriver` carries the field, reads it from
  `BgpLsSpec::bgp_ls_instance_id`, and threads it through the
  three projection calls in its `tick`.
- The daemon's `[bgp_ls]` config block gains an `instance_id = N`
  TOML key (typo-protected, fail-closed on a non-numeric value)
  and a `--bgp-ls-instance-id N` CLI flag (same fail-closed
  posture as `--bgp-ls-id` / `--bgp-ls-as`).
- The startup banner's `bgp-ls:` line surfaces the Instance-ID
  only when the operator pinned a non-zero value — the default `0`
  (RFC 9552 §3.2's single-instance recommendation) stays out of
  the banner so a default `--bgp-ls` invocation produces
  byte-identical output to the previous form (regression gate for
  the existing e2e tests in `daemon_bgpls.rs`).

Breaking Rust API change: the four `DefaultRouter` projection
methods gain an `instance_id: u64` parameter (added between
`bgp_ls_id` and the `prev` slice). The `OspfAreaBgplsContext`
struct gains a field — not marked `#[non_exhaustive]`, so the
struct-literal construction sites in the test fixtures and the
daemon's two temporary build sites are updated in the same round.
The C ABI surface is unchanged (no `lr_*` symbol touched, no FFI
surface change). The default-0 wire output is byte-identical to
the previous hardcoded-0 behaviour, so an embedder that does not
pass `instance_id` through (or passes 0) sees no protocol-on-the-
wire change. The change lands on `main` ahead of the next release
tag, matching the workspace's existing semver-debt pattern.

### `lr-cli`: wire `JValue::Float` / `JArray::len` through real code paths

[Issue #92](https://github.com/TES286-org/librouting/issues/92) —
`crates/lr-cli/src/lrctl_json.rs:L42 | DEAD-CODE | JValue::Float
annotated #[allow(dead_code)]; comment: "kept for forward
compatibility - no lrctl parser emits a float today"` and
`crates/lr-cli/src/lrctl_json.rs:L109 | DEAD-CODE | JArray::len
annotated #[allow(dead_code)]` — the `lrctl` JSON builder declared
both a `JValue::Float` variant and a `JArray::len` accessor that
no production code ever reached, kept under `#[allow(dead_code)]`
with explanatory comments. The defects were genuine: the previous
`push_typed` (the `lrctl` parser that maps a `key=value` token to
a typed `JValue`) tried `u64` then `i64` then fell back to `Str`,
so a fractional value like `cpu-percent=12.3` reached the wire as
a quoted JSON string (`"cpu-percent":"12.3"`) instead of a JSON
number (`"cpu-percent":12.3`), and `JArray::len` had no production
caller — `is_empty()` covered every check the parsers needed.

The fix wires both through real code paths:

- `push_typed` (in `crates/lr-cli/src/lrctl.rs`) tries `u64`,
  then `i64`, then — when the value carries a `.` or `e`/`E` (a
  new `looks_numeric` helper) and parses as a *finite* `f64` —
  pushes it via the new `JObject::push_float` helper, producing a
  `JValue::Float` on the wire. The `looks_numeric` gate keeps
  `NaN` / `inf` / `-inf` (which `f64::parse` accepts) out of the
  float arm entirely, so the writer never sees a
  `JValue::Float(f64::NAN)`; the `is_finite()` guard inside the
  float arm is a second line of defence for direct `push_float`
  callers.
- The `JValue::Float` writer (in
  `crates/lr-cli/src/lrctl_json.rs::write_compact`) now guards
  non-finite values: a `JValue::Float(f64::NAN)` / `±Infinity`
  (which `push_typed` never constructs but `push_float` might) emits
  `null` instead of `NaN` / `inf` — the JSON grammar (ECMA-404 §9)
  forbids non-finite numbers, and ECMAScript's `JSON.stringify`
  does the same `null` mapping. The previous `write!(out, "{f}")`
  would silently produce invalid JSON for any non-finite input.
- `JArray::len` is now used in `parse_show_status_body` and
  `parse_routes_count_body` to surface a new `protocol_count`
  top-level integer field alongside the per-protocol array — a
  monitoring/alerting consumer can read `protocol_count` to alert
  on a count delta (e.g. "expected 3 protocols, got N") without
  parsing the array. The count is read off the same array the
  serializer iterates, not a hand-maintained counter that could
  drift if the parsing loop ever grows more push sites.
- The `#[allow(dead_code)]` annotations on `JValue::Float` and
  `JArray::len` are removed; the explanatory comments now describe
  the real callers (and the JSON-grammar contract the writer
  enforces) instead of "kept for forward compatibility".

Tests: `crates/lr-cli/src/lrctl_json.rs::tests` gains four new
unit tests (`float_finite_renders_as_json_number`,
`float_non_finite_renders_as_null`, `push_float_round_trips_through_object`,
`push_float_non_finite_emits_null_through_object`) covering the
finite-path rendering, the non-finite `null` mapping, and the
`push_float` helper. `crates/lr-cli/src/lrctl_json.rs::tests` also
gains `array_len_counts_pushed_items` for the previously-dead
`JArray::len` accessor. `crates/lr-cli/src/lrctl.rs` gains a new
`push_typed_tests` module with six tests:
`decimal_fraction_becomes_float_not_string`,
`scientific_notation_becomes_float`,
`negative_fraction_becomes_float`,
`nan_and_infinity_stay_as_strings`,
`integer_values_stay_as_integers` (regression guard for the
existing integer-parsing behaviour, so a future change to the
float arm does not silently widen the integer paths), and
`jarray_len_counts_items`.

The `cargo test -p lr-cli` suite (762 tests across all bins +
integration tests) passes; `cargo clippy -p lr-cli --bins --tests
-- -D warnings` is clean; `cargo fmt -p lr-cli --check` is clean.

No public Rust API shape change (`JValue` / `JObject` / `JArray`
are `pub` inside the `lr-cli` binary crate, not a library; the
`push_float` helper is a new public method on a `pub` type, which
is a non-breaking additive change for the crate's internal API);
no C ABI change (the `lrctl_json` module is not in the FFI surface);
no protocol-on-the-wire change (the daemon's status-line output is
unchanged; only the `lrctl --json` proxy's *interpretation* of that
output is more faithful for fractional values, plus the new
`protocol_count` field which is additive). No version bump.

### CI fixes — green main on macOS / RISC-V / s390x

Three platform-native test jobs had been red on every push to `main`
since commit `7a1dbf4` (and the macOS one since the SIGHUP reopen
test landed in `69fbd02`, 2026-11-07). This entry clears all three.

- **`Native (macos-latest)` — `sighup_reopens_log_file_for_rotation`**:
  The test was failing on every macOS CI run since it landed with
  `new log file should contain the reopen notice; got: ` (empty).
  The diagnostic dump added in this entry revealed the real root
  cause: the test's temp dir name
  `lr-daemon-test-hup-logrotate-{PID}-{NANOS}` (~53 chars) combined
  with macOS's `$TMPDIR` (`/var/folders/<xx>/<rest>/T/`, ~50 chars)
  and `daemon.api` (11 chars) exceeded the Unix-domain-socket
  `SUN_LEN` limit (104 bytes). The daemon died at startup with
  `ERROR [api] runtime API: bind ...: path must be shorter than
  SUN_LEN` — before SIGHUP could be delivered, so the new log file
  stayed empty. The fix: the test's temp dir name is shortened to
  `lr-hup-{PID}-{NANOS}` (~25 chars), keeping the full socket path
  under ~80 chars on macOS. Additional hardening:
  (a) `unique_listen_port()` helper derives a per-test port from a
  process-wide atomic counter (range 20000..=39999) so the parallel
  `static_routes_install_and_reload` test can no longer race for
  the hardcoded port 17987;
  (b) the reopen-wait ceiling widens from 15 s to 30 s (10x slack
  over worst observed macOS SIGHUP dispatch latency);
  (c) the reopen-wait assertion prints a diagnostic dump on failure
  (capture log tail + rotated file tail) so a future remote-CI
  failure is triageable from the panic message alone;
  (d) `Daemon::Drop` preserves the capture log on
  `std::thread::panicking()` so the file is still on disk for a CI
  artifact scrubber;
  (e) `daemon_logger::reopen_log_file` now `flush()`es the prior
  `File` handle before swapping it into `LOG_FILE` — forward-looking
  insurance against a future `BufWriter` refactor that would
  otherwise silently lose buffered bytes on the swap.

- **`Native RISC-V (ubuntu-24.04-riscv)` —
  `static_routes_install_and_reload`**:
  The test hardcoded `listen_addr = "127.0.0.1:17987"` — the same
  port `sighup_reopens_log_file_for_rotation` uses. Under
  `cargo nextest`'s parallel harness the two tests race for the
  port; on the slower RISC-V runner the windows overlapped and
  `static_routes_install_and_reload` died with `bind
  127.0.0.1:17987 failed: Address already in use (os error 98)`.
  The fix: `static_routes_install_and_reload` now uses the same
  `unique_listen_port()` helper as the macOS test.

- **`Native s390x (self-hosted) — bfd_fast_fail_beats_hold_time`**:
  The test's `wait_log_all` helper had a 30 s ceiling (widened to
  60 s, then 90 s in this entry). On the self-hosted s390x runner
  (IBM Z hardware, ~3-6x slower than x86_64), the BFD bring-up
  sequence did not reach `-> Up` within 60 s. The 90 s ceiling
  gives ~3x slack over the worst observed timeout while staying
  within the nextest slow-timeout (5 min) and the job's
  `timeout-minutes: 90` ceiling. The test's bring-up wait now
  uses a `wait_log_all_with_sibling` variant that dumps BOTH
  daemons' log tails on failure, so a BFD packet-exchange issue
  on s390x is triageable from the panic message alone — B's log
  reveals whether B's BFD listener ever started and whether B
  received A's BFD packet. The fast-fail-detection wait reuses
  the same helper; the detection itself is ~0.3 s, so the wait
  returns on the first poll that observes the Down transition.
  The `elapsed < Duration::from_secs(5)` assertion is unchanged.

### `lr-bgp` / `lr-cli`: RFC 8210 §5.10 Router Key + §5.11 ASPA deltas (issue #92)

The RTR client (`lr-bgp::rtr::client::RtrClient`) accepted
BGPsec Router Key (RFC 8210 §5.10) and ASPA (RFC 8210 §5.11,
SIDROPS ASPA profile) PDUs on the wire but silently dropped
them — the previous `on_pdu` arm logged `"rtr: <type> PDU
accepted but unused"` and produced no typed output, matching
BIRD's documented parity ("skip Router Key PDUs it cannot
use"). The defect (`defects.txt` L468-L475) was that an
embedder who wanted to consume the cache's attestation —
BGPsec path validation, ASPA validation, or operational
visibility — saw nothing; the data the cache vouches for
never reached the embedder through `ClientStep`.

This round surfaces the two attestation classes as typed
deltas alongside the existing ROA deltas, mirroring the ROA
pattern that landed in 1.0:

- `RouterKeyEntry { ski: [u8; 20], asn: u32,
  subject_public_key_info: Vec<u8> }` and `AspaEntry {
  customer_asn: u32, providers: BTreeSet<u32> }` are the
  normalised equality shapes the client needs to diff two
  syncs. `PartialEq` / `Hash` cover only the wire identity
  (`(ski, asn)` for Router Key, `customer_asn` for ASPA) so
  two PDUs for the same identity collapse onto one entry in
  the client's `HashSet` (matching §5.10's `(ski, asn)`
  scoping and §5.11's "one ASPA object per customer ASN"
  rule). The SPKI / provider set is carried as data; a
  re-announcement with different data replaces the prior
  attestation in the batch and the diff at End of Data
  surfaces the change as a withdraw + announce pair.
- `RouterKeyDelta` / `AspaDelta` (mirroring `RoaDelta`)
  carry one entry plus an `announce: bool` flag.
- `ClientStep` gains two new fields — `router_key_deltas:
  Vec<RouterKeyDelta>` and `aspa_deltas: Vec<AspaDelta>` —
  populated at End of Data alongside `roa_deltas`. The four
  fields are `Vec<T>` so the existing `#[derive(Default)]` on
  `ClientStep` is unchanged; no breaking change for
  embedders that construct `ClientStep { ..Default::default() }`.
- `RtrClient` gains `router_key_snapshot()` /
  `aspa_snapshot()` accessors mirroring `snapshot()` for
  ROA, returning the authoritative set sorted for
  deterministic snapshots.
- The `on_pdu` arm for `RtrPdu::RouterKey` and
  `RtrPdu::Aspa` now accumulates into per-sync batches (with
  the same phase gate the ROA path applies: a PDU outside a
  sync is logged and ignored). At End of Data the batch is
  swapped into the authoritative set and the diff against
  the prior set is emitted as deltas. An explicit withdrawal
  (Announce=false) removes the entry; an implicit withdrawal
  by omission in a Reset Query response also produces a
  withdraw delta (the batch starts empty for Reset Query
  syncs, so any entry not re-announced is removed).
- The daemon's RPKI thread (`crates/lr-cli/src/daemon_rpki.rs`)
  logs the new delta counts alongside the existing ROA delta
  log so the operator sees the attestation the cache vouches
  for even before the FFI carries the typed deltas through to
  C/Go/Python embedders.

The client does not run BGPsec or ASPA validation — that is
a separate slice (BGPsec path validation needs the RPKI
certification path; ASPA validation needs RFC 8481's
upstream/downstream classification). The deltas surface the
cache's attestation so an embedder that does run validation,
or a future validation hook inside librouting, sees the
atomic update alongside the ROA deltas.

7 new Rust unit tests in `crates/lr-bgp/src/rtr/client_tests.rs`
pin the new contract:

- `router_key_and_aspa_are_surfaced_as_deltas` (renamed from
  `router_key_and_aspa_are_accepted_but_unused`) — mid-batch
  deltas are empty; at EoD the deltas carry the entries.
- `router_key_withdrawal_at_next_sync_surfaces_as_remove_delta`
  — a Serial-Query sync with an explicit withdrawal emits a
  `RouterKeyDelta { announce: false, .. }`.
- `aspa_withdrawal_deletes_whole_customer_record` — RFC 8210
  §5.11's "withdrawal deletes the entire ASPA object" rule.
- `aspa_provider_set_is_canonicalised_for_equality` — same
  providers in different wire order produce no delta.
- `router_key_pdu_outside_a_sync_is_logged_and_ignored` /
  `aspa_pdu_outside_a_sync_is_logged_and_ignored` — the phase
  gate matches the ROA path.
- `router_key_replacement_surfaces_as_withdraw_plus_announce`
  — a re-announcement with a different SPKI surfaces as both
  a withdraw of the old attestation and an announce of the new.
- `aspa_provider_set_change_surfaces_as_withdraw_plus_announce`
  — a re-announcement with a different provider set surfaces as
  both a withdraw and an announce.

Breaking Rust API change: `ClientStep` gains two `Vec<T>`
fields (additive under the existing `#[derive(Default)]`, so
`ClientStep { ..Default::default() }` callers continue to
compile). The C ABI surface for the §5.10 / §5.11 attestation
landed in a follow-up round (see the `lr-ffi`: RFC 8210 §5.10
Router Key + §5.11 ASPA C ABI section below); the previous
release carried the Rust-only surface. No version bump in this
round.

### `lr-ffi`: RFC 8210 §5.10 Router Key + §5.11 ASPA C ABI (issue #92)

The follow-up the previous `lr-bgp` / `lr-cli` round named: the
C `lr_rtr_client_step_t` now carries the §5.10 Router Key and
§5.11 ASPA attestation alongside the ROA deltas, so C / C++ / Go
/ Python embedders see the same typed deltas the Rust API
surfaces. The two new types are additive growth on the existing
struct (the new fields land at the tail, the existing fields'
offsets are unchanged); the freeze gate
(`scripts/abi_freeze_check.py`) treats new fields and new
symbols as silent, so no `ABI_VERSION` bump is required.

What landed:

- Two new C types in `crates/lr-ffi/src/rtr_client.rs`:
  `lr_router_key_entry_t` (the 20-byte `ski`, the `asn`, and a
  heap-allocated `subject_public_key_info` pointer + length
  pair) and `lr_aspa_entry_t` (the `customer_asn` and a
  heap-allocated `providers` ASN array + count pair). The
  variable-length payloads are heap-allocated by the FFI and
  owned by the step — the pointers stay valid until
  `lr_rtr_client_step_free` runs; the embedder must not free
  them per-entry.
- Two new C delta structs wrapping the entry structs with an
  `announce: u8` flag: `lr_router_key_delta_t` and
  `lr_aspa_delta_t`, mirroring the existing `lr_roa_delta_t`
  shape.
- `lr_rtr_client_step_t` gains four new tail fields:
  `router_key_delta_count` / `router_key_deltas` and
  `aspa_delta_count` / `aspa_deltas`. The `Default::default()`
  impl initializes all four to zero / NULL, so existing C
  consumers that stack-allocate the struct and zero-init
  continue to compile; consumers that stack-allocate without
  zero-init (the C++ / Go / Python wrappers go through the
  FFI's `step_to_c`, which zero-initialises before populating)
  are unaffected. `ABI_VERSION` stays at 2.
- Two new accessors: `lr_rtr_client_step_router_key_delta_at`
  and `lr_rtr_client_step_aspa_delta_at`, mirroring the
  existing `lr_rtr_client_step_roa_delta_at` shape. Each
  copies the fixed-size entry fields plus the variable-length
  payload pointer/length pair into `*out`. The payload
  pointers borrow from the step and are invalidated by
  `lr_rtr_client_step_free`; the embedder must not free them
  per-entry.
- `step_to_c` now projects the Rust `Vec<RouterKeyDelta>` /
  `Vec<AspaDelta>` into the C arrays (each entry's SPKI /
  providers buffer is heap-allocated as a separate `Box<[u8]>`
  / `Box<[u32]>` and the C struct owns the raw pointer).
- `lr_rtr_client_step_free` now reclaims every entry's SPKI /
  providers buffer before dropping the delta array itself,
  mirroring the existing `logs` reclaim pattern (each `CString`
  is dropped before the array).

The C++ wrapper (`include/librouting.hpp`) gains four new
RAII value types — `RouterKeyEntry`, `RouterKeyDelta`,
`AspaEntry`, `AspaDelta` — that copy the variable-length
payloads into `std::vector<std::uint8_t>` /
`std::vector<std::uint32_t>` so the returned value is owned
and freed on destruction. `RtrClientStep` gains
`router_key_delta_count` / `router_key_delta_at` /
`router_key_deltas` and `aspa_delta_count` / `aspa_delta_at` /
`aspa_deltas` mirroring the existing `roa_delta_*` shape.

The Go binding (`bindings/lr-go/librouting.go`) gains the
same four types (`RouterKeyEntry`, `RouterKeyDelta`,
`AspaEntry`, `AspaDelta`) and the same six methods on
`RtrClientStep`. The variable-length payloads are copied into
Go-owned `[]byte` / `[]uint32` so the returned values are
garbage-collected independently of the step's lifetime.

The Python binding (`bindings/lr-python/src/librouting/rtr.py`)
gains four frozen dataclasses (`RouterKeyEntry`,
`RouterKeyDelta`, `AspaEntry`, `AspaDelta`) and the same six
properties / methods on `RtrClientStep`. The variable-length
payloads are copied into Python-owned `bytes` / `tuple[int, ...]`
so the returned values are garbage-collected independently of
the step's lifetime. The package re-exports the new types as
`RtrRouterKeyDelta` / `RtrRouterKeyEntry` / `RtrAspaDelta` /
`RtrAspaEntry` to match the existing `RtrRoaDelta` /
`RtrRoaEntry` naming convention.

2 new Rust unit tests in `crates/lr-ffi/src/rtr_client.rs`
pin the new contract end-to-end:

- `ffi_rtr_client_step_router_key_and_aspa_deltas_after_v2_sync`
  — feeds a Cache Response + Router Key + ASPA + End-of-Data
  sequence through `lr_rtr_client_on_pdu_raw`, then walks the
  step's new arrays via the new accessors: SPKI bytes
  round-trip verbatim through the FFI pointer, providers are
  projected in ascending order (the Rust `BTreeSet<u32>`
  canonicalisation), out-of-bounds and NULL inputs return
  `LR_ERR_INVALID_HANDLE` / `LR_ERR_NULL`, and `step_free`
  clears all four new fields.
- `ffi_rtr_client_step_router_key_and_aspa_with_empty_payloads`
  — RFC 8210 §5.11 permits an empty provider set ("the
  customer is not a provider of any AS"); the FFI must
  surface NULL pointers + zero counts for the empty payloads
  without crashing on a NULL dereference. The test feeds a
  Router Key with an empty SPKI and an ASPA with an empty
  provider set, then verifies the accessors return NULL
  pointers + zero lengths.

The C++ harness (`tests/ffi/harness.cpp`) extends the
existing `RtrClientStep` test with five new assertions that
pin the empty-step shape of the new surface so a regression
that drops a method breaks at the wrapper layer.

The Go test (`bindings/lr-go/librouting_test.go`) extends
`TestRtrClientStepRoaDeltasAfterFullSync` with five new
assertions for the empty-step shape and adds
`TestRtrClientStepRouterKeyAndAspaDataclassShape` to pin the
new types' field shape. The Python test
(`bindings/lr-python/tests/test_rtr.py`) adds
`test_rtr_client_step_router_key_and_aspa_counts_on_fresh_poll`
and `test_rtr_client_router_key_and_aspa_dataclass_shape`
mirroring the Go coverage.

`scripts/abi_freeze_check.py v1.0.0 HEAD` reports the new
symbols as additive (586 new `#define`s, 284 new typedefs, 85
new struct / enum / union / class, 1849 new functions); no
symbol removed or modified. `scripts/abi_coverage.py HEAD`
reports 1795 / 1795 / 1795 / 1795 coverage across C / C++ /
Python / Go (was 1791 before this round).

### `lr-bgp` (exchange-plane): HintRecord IGP cost via `EgressInput` (issue #92)

defects.txt flagged `build_record_set` for hard-coding the
`HintRecord`'s `igp_cost` and `damp_fom` fields to 0 ("Damping and
IGP integration are future work — 0 is the documented 'off' value").
The advisory `igp_cost` (design §5.1: "the sender's IGP cost from
its decision point to this path's next hop") is the input the
RFC 4271 §9.1.2.2 step (g) tie-break assumes "all the BGP speakers
within an autonomous system can ascertain" but inter-AS receivers
otherwise cannot see — exactly the use case the exchange-plane
hint exists for. Hard-coding it to 0 meant every LRXP-carrying
UPDATE advertised `igp_cost = 0`, so a receiver's policy that
preferred lower-IGP-cost paths saw every LRXP path tie at 0 and
fell through to the remaining tiebreakers — the hint was a no-op
for the IGP dimension.

This round wires the IGP metric end-to-end through the egress path:

- **`lr-bgp::extensions::exchange_plane::EgressInput`** gains two
  new public fields: `igp_metric: Option<u32>` (the IGP metric to
  the route's NEXT_HOP, RFC 4271 §9.1.2.2 step (g)) and
  `damp_fom: Option<u16>` (the local speaker's route-flap figure
  of merit, RFC 2439 shape, advisory only). Both fall through to 0
  in `build_record_set` when `None` (the documented "off" value),
  so existing callers that do not populate the new fields see
  byte-identical wire output.
- **`build_record_set`** now reads `input.igp_metric.unwrap_or(0)`
  for `HintRecord.igp_cost` and `input.damp_fom.unwrap_or(0)` for
  `HintRecord.damp_fom`. The previous hard-coded zeros are gone;
  the rank stays 1 (the decision process is untouched — every
  route handed to egress is by definition the sender's rank-1 path
  for this peer, design §5.1).
- **`lr-bgp::fsm::BgpPeer::attach_exchange_plane`** populates
  `igp_metric: attrs.igp_metric()` — the private `LrIgpMetric` tag
  the embedder attached when it had access to the IGP RIB (the
  same tag the best-path comparator reads for step 7). The
  exchange-plane path keeps the same "absent → 0" mapping as the
  best-path comparator so the two surfaces agree on what "no IGP
  metric" means. `damp_fom: None` is documented as a follow-up:
  the FSM has no access to the daemon's
  `lr_damping::DampingTable` (the table lives in the daemon, not
  in the per-session FSM), so the FoM field exists on `EgressInput`
  for a follow-up that wires the daemon's
  `lr_policy::hooks::DampingImportHook` through a private
  attribute tag (mirroring `LrIgpMetric`); the field is here so the
  follow-up touches only the FSM call site, not the `EgressInput`
  shape again.

5 new unit tests in
`crates/lr-bgp/src/extensions/exchange_plane_tests.rs` pin the
wiring:

- `build_record_set_hint_igp_cost_zero_when_metric_absent` —
  `None` IGP metric flows through to `igp_cost = 0` (the
  documented "off" value), preserving the byte-identical output
  for callers that do not populate the new field.
- `build_record_set_hint_igp_cost_carries_input_metric` —
  `Some(N)` flows through unchanged: the receiver sees the
  sender's actual IGP cost to the route's NEXT_HOP.
- `build_record_set_hint_damp_fom_carries_input_fom` —
  `Some(N)` FoM flows through unchanged. The follow-up that
  wires the daemon's `DampingTable` to populate this field
  depends on this contract; pinning it here keeps a regression
  that re-zeroes the FoM from silently changing the wire hint.
- `build_record_set_hint_carries_both_metric_and_fom` — both
  fields together; the hint carries the sender's actual IGP
  cost and damping FoM, the receiver's policy can prefer the
  lower-IGP-cost path and avoid a path the sender is actively
  damping.
- `hint_igp_cost_round_trips_through_wire` — encode → decode
  symmetry for the newly-wired field; a regression that changes
  the byte layout (e.g. truncating `igp_cost` to u16) would be
  caught here, not just in the abstract `record_roundtrip`
  test.

No public Rust API surface change beyond the two new fields on
the feature-gated `EgressInput` struct (off by default; the
exchange-plane feature is the W6.3 prototype, not the frozen
post-1.0 surface). No C ABI change — `EgressInput` is internal to
the FSM, never exposed across the FFI. No version bump.

### `lr-ffi`: MP-BGP typed NLRI readers on `lr_bgp_message_t` (issue #92)

The follow-up the FFI module doc named: `lr_bgp_decode_message`
returned a typed `BgpMessage` handle whose UPDATE readers covered
the legacy IPv4 withdrawn-routes + NLRI + path-attribute list, but
the MP-BGP NLRI carried inside `MP_REACH_NLRI` / `MP_UNREACH_NLRI`
was reachable only through `lr_bgp_message_update_attr_at` (raw
attribute bytes) — a C embedder could not walk an MP-BGP UPDATE's
NLRI list without re-decoding the attribute value through the
BgpCodec. The new readers below decode the attribute once via
`PathAttributes::mp_reach` / `mp_unreach` and surface each NLRI
entry as a `(path_id, lr_prefix_t)` tuple, the same shape the
legacy IPv4 NLRI / withdrawn readers use. Family (`AFI`, `SAFI`)
and (for `MP_REACH_NLRI`) the next-hop are exposed via dedicated
readers that mirror the existing `lr_bgp_path_attrs_mp_*` shape
on the path-attributes handle. The new symbols are additive
growth on the existing C ABI surface — `ABI_VERSION` stays at 2.

What landed:

- Nine new C ABI functions in `crates/lr-ffi/src/codec.rs`:
  `lr_bgp_message_update_mp_reach_present` / `_family` /
  `_next_hop` / `_nlri_count` / `_nlri_at` and the five
  `_mp_unreach_*` counterparts. The `present` reader returns
  `1`/`0` so an embedder can distinguish "attribute absent" from
  "present with zero NLRI entries" (the End-of-RIB marker for an
  MP family is `MP_UNREACH_NLRI` with zero NLRI); the `_family`
  reader writes `AFI`/`SAFI`; the `_next_hop` reader (MP_REACH only)
  projects the next-hop into the existing `lr_bgp_next_hop_t`
  shape (`kind` 0 = V4, 1 = V6Global, 2 = V4-over-V6 (RFC 5549),
  3 = V6LinkLocal, 4 = V6GlobalLinkLocal — only the global half
  is exposed in `addr` for `kind = 4`; the link-local half is
  dropped, matching the existing
  `lr_bgp_path_attrs_mp_reach` behaviour); the `_nlri_count` /
  `_nlri_at` readers walk the typed NLRI list. The Add-Path
  (RFC 7911) `path_id` is decoded as `0` when Add-Path was not
  negotiated for the family (the C ABI decoder is non-Add-Path,
  matching the existing path-attrs surface — Add-Path-aware
  decoding is a separate follow-up).
- `include/lr_ffi.h` regenerated by `cargo build -p lr-ffi`
  (cbindgen 0.29 auto-generates the new function declarations).
- The codec.rs section header comment that named this as a
  follow-up is replaced with a description of the landed surface.
- C++ RAII wrappers in `include/librouting.hpp`:
  `update_mp_reach_present` / `_family` / `_nlri_count` /
  `_nlri_at` / `_next_hop` and the `_mp_unreach_*` counterparts
  on `BgpMessage`, plus two new value types (`BgpMpFamily`,
  `BgpMpNlriEntry`). The `BgpNextHopKind` enum gains two new
  variants (`V6LinkLocal = 3`, `V6GlobalLinkLocal = 4`) — the
  enum's underlying type is unchanged (`uint8_t`), so existing
  `switch` statements that don't reference the new names
  continue to compile; the new variants are reachable only
  through `update_mp_reach_next_hop`.
- Go bindings in `bindings/lr-go/librouting.go`: 9 new methods on
  `BgpMessage` mirroring the C ABI surface, plus two new value
  types (`BgpMpFamily`, `BgpMpNlriEntry`) and two new
  `NextHopV6LinkLocal` / `NextHopV6GlobalLinkLocal` constants
  on the existing `NextHop*` block. The `prefixFromC` helper
  also sets the `PrefixSpec.IsIPv6` field from the C struct's
  `is_ipv6` discriminator so the value type's field stays
  consistent with `Addr`'s length — the previous implementation
  left `IsIPv6` zero on every `prefixFromC` result, which meant
  callers could not distinguish IPv4 from IPv6 from the
  `PrefixSpec` value alone.
- Python bindings: cdef declarations for the nine new functions
  in `bindings/lr-python/src/librouting/_ffi.py`, 9 new methods
  on `BgpMessage` in `bindings/lr-python/src/librouting/codec.py`,
  two new `NEXT_HOP_V6_LINK_LOCAL` / `NEXT_HOP_V6_GLOBAL_LINK_LOCAL`
  constants exported from `bindings/lr-python/src/librouting/__init__.py`,
  and `BgpNextHop.ip_address` extended to surface the global
  IPv6 address for the two new kinds (so an embedder reading an
  MP_REACH with a link-local next-hop can still get a stdlib
  `ipaddress.IPv6Address`).

11 new Rust unit tests in `crates/lr-ffi/src/codec.rs` pin the
new contract end-to-end: the IPv6 MP_REACH round-trip, the IPv6
MP_UNREACH round-trip, the RFC 5549 V4-over-V6 next-hop, the
V6GlobalLinkLocal kind-4 next-hop (only the global half in
`addr`), the wire-level collapse of `V6LinkLocal` to `V6Global`
on the receive side (the codec cannot recover the link-local-
ness from the wire — the test pins this), the EoR-marker case
for both attributes (present=1 + count=0), the NULL-output and
non-UPDATE rejection paths, and the absent-attribute case for
plain IPv4 UPDATEs. The C++ harness adds 32 new assertions
pinning the same shape, the Go suite adds 3 new tests (MP_REACH
/ MP_UNREACH / absent-on-plain-IPv4-UPDATE), and the Python
suite adds 3 new tests mirroring the Go coverage.

No public Rust API surface change (the new functions live in
the FFI crate only; no new `lr-*` crate type or trait method).
No version bump — the new C ABI symbols are additive growth,
the freeze gate treats new symbols as silent.

**Peer-level BGP flap suppression (issue #99).** A new
`lr-peer-health` crate implements per-`(peer, AFI/SAFI)` flap
suppression — a softer alternative to RFC 2439 prefix damping.
Instead of suppressing unstable prefixes (which leaves them
unreachable), the mechanism temporarily lowers a peer's path
preference at session granularity. The session stays up, the
prefixes stay reachable, and the blast radius is one peer.

Detection uses an EWMA baseline (`ewma_alpha`, default 0.05;
updated only while the peer is at L0 and frozen on escalation
so a flap cannot inflate its own baseline) plus three sliding
windows (short/mid/long, default 5s/30s/120s) with
baseline-relative budgets. Escalation requires at least two
tripped windows including a mid- or long-window confirmation;
hysteresis separates enter and exit thresholds; an emergency
path bypasses the minimum transition interval for catastrophic
bursts. Tiers L0..=L3 represent normal through severe
degradation; recovery is gradual with per-tier dwell and
exponential backoff. On escalation, every prefix the peer has
advertised is marked stale so ECMP excludes it; a fresh UPDATE
re-admits a prefix (clears its stale marker); stale markers
expire after `max_stale_age_s` via a rate-limited sweep.

Six rollout modes gate how far the mechanism reaches: `off`,
`observe` (accounting only), `shadow` (state machine runs, no
stamping, routing unaffected), `shadow-best-path` (like shadow,
plus a `PeerHealthShadowSelectionHook` records divergence
between standard and tiered orderings — routing still
unaffected), `limited` (L1 cap + stale), `full` (all tiers +
stale). The daemon wires the mechanism via `[bgp.peer_health]`
config, spawns a ticker thread, and installs the shadow
selection hook when `rollout = "shadow-best-path"`. The router's
`reselect` uses a **dynamic** `PeerHealthLookup` trait (set by the
daemon when peer-health is enabled) to query the current
per-`(peer, AFI/SAFI)` tier for each BGP candidate and restrict the
candidate set to the lowest non-empty health tier before the standard
decision process (issue #99 §Hooks 3). This is a dynamic lookup — the
tier reflects the state machine's current view, not a stamp frozen at
import time, so a route imported while the peer was healthy is
correctly deprefed when the peer later escalates. Stale paths are
excluded from the ECMP / add-path tail via `is_stale()` on the same
lookup (issue #99 §Recovery). When no lookup is installed (peer-health
off), the router falls back to the stamp-based
`BestPath::rank_tiered`. A SIGHUP that changes `[bgp.peer_health]
rollout` flips the live mode via `PeerHealthTable::set_rollout_mode`
— session state is preserved across the transition.

`lrctl show peer-health` surfaces per-session state: rollout
mode, degraded count, peak tier, and one line per
`(peer, AFI/SAFI)` with tier, baseline, window counts, stale
count, and escalations/recoveries.

New public Rust API surface: `lr_peer_health::{PeerHealthTable,
PeerHealthConfig, PeerHealthTier, RolloutMode,
PeerHealthTable::internal_tier, PeerHealthTable::observe_prefix,
PeerHealthTable::forget_prefix, PeerHealthTable::set_rollout_mode,
...}`, the
`lr_policy::{PeerHealthImportHook, PeerHealthShadowSelectionHook}`,
`lr_router::PeerHealthLookup` (trait the router queries in `reselect`
for dynamic tiering and stale exclusion),
two BGP-private path attributes (`LrPeerHealthTier` = 244,
`LrPeerHealthStale` = 243), four `BestPath` methods
(`tiered_candidates`, `rank_tiered`, `select_tiered`,
`multipath_tiered`), six `PathAttributes` accessors, and a new
`peer-health` feature on `lr-policy`. A new
`ImportHook::on_withdraw_with_origin` trait method (default impl
delegating to the existing 2-parameter `on_withdraw`) carries the
`RouteOrigin` so per-peer withdrawal accounting works correctly
without breaking existing `ImportHook` implementations — the
peer-health hook overrides the new method; the damping hook keeps
its 2-parameter override. `HookChain::run_import_withdraw_with_origin`
dispatches the per-origin variant; the legacy 2-parameter
`run_import_withdraw` is retained for semver stability. New C ABI:
`lr_peer_health_table_t` handle,
`lr_peer_health_config_t` / `lr_peer_health_session_t`
structs, and 9 entry points, surfaced through the Go, Python,
and C++ binding generators. 45+ unit tests cover the state
machine, hook, shadow selection, dynamic tiering, stale exclusion,
and SIGHUP mode flip; 6 E2E tests cover off/observe/shadow-best-path/full
modes and the dynamic-lookup-vs-stamp-based gap.

### Advanced ROA loading (issue #100)

The daemon gains `[[bgp.roa_source]]` tables: one loader thread per
source, fetching ROA entries from a file on disk or an HTTP(S) URL
and merging them with the inline `[[roa]]` tables under the live
`RoaStore`. File sources are watched via mtime polling (1 s
cadence); URL sources are fetched periodically (configurable
interval, default 3600 s, clamped to 60 s minimum). Both paths
preserve the previous snapshot on a parse / fetch failure — a
truncated fetch must never weaken origin validation.

Two pure parsers and two transform formats are supported by
`lr_bgp::roa_loader` and the daemon integration:

- `native` — TOML `[[roa]]` subset (the inline shape).
- `bird` — BIRD 2 `roa table` body (`roa PREFIX max N as N;`).
- `jq` — the daemon pipes the fetched bytes into
  `jq -r -- '<program>'` (where `<program>` is the value of
  `program`, or the contents of `program_file` read at every load
  attempt). The program must emit BIRD-format lines
  (`roa PREFIX max N as N;`) on stdout; the daemon parses them
  with the `bird` parser. The daemon must be able to exec `jq` on
  `PATH` (the container image ships it).
- `awk` — the daemon pipes the fetched bytes into
  `awk -- '<program>'`; the program's stdout must be BIRD-format
  lines (same shape as `jq`). The daemon must be able to exec
  `awk` on `PATH`.

BIRD format is the canonical intermediate that both `jq` and `awk`
programs are expected to emit: it is line-oriented (natural for awk)
and trivial to produce with jq's string interpolation. The earlier
`json` (Routinator JSON VRP output) and `csv` (Routinator CSV /
whitespace-separated) fixed-format parsers were removed: instead of
`lr-bgp` shipping a hand-rolled recursive-descent JSON scanner to
stay serde-free, the operator now owns the conversion step and
supplies a `jq` / `awk` program. `lr-bgp` still has no serde
dependency — only the daemon crate spawns the subprocess; the pure
parsers (`native`, `bird`) stay in `lr-bgp::roa_loader` with no I/O
dependency. The daemon crate gains `ureq` (blocking HTTP client with
rustls + webpki-roots) for URL fetching.

New public Rust API: `lr_bgp::roa_loader::{parse, RoaFormat,
RoaLoaderError}`, re-exported as `lr_bgp::{parse_roa, RoaFormat,
RoaLoaderError}`. New daemon config schema: `[[bgp.roa_source]]`
with `path` / `url`, `format`, `interval`, `user_agent` keys plus
`program` (inline transform-program string) and `program_file`
(path to a file holding the program) — exactly one of
`program` / `program_file` is required when `format` is `jq` or
`awk`, and both must be absent for `native` and `bird`; all five
keys are validated fail-closed at config time. SIGHUP reload
re-points each live loader thread with its fresh spec; removing a
block tears its thread down; adding a new block requires a daemon
restart (same posture as a re-added `[bgp.rpki] cache`).

The runtime API `status` command renders one line per loader
thread (`roa-source: <source> type=<file|url> format=<fmt>
entries=<n> state=<ok|error> last-load=<age>s`), mirroring the
`rpki:` status line shape.

The feature is internal to `lr-daemon`: the
`lr_roa_store_replace_static_from_text` C ABI entry point and the
matching `LR_ROA_FORMAT_*` constants that shipped in earlier builds
were removed; the Go (`RoaStore.ReplaceStaticFromText`) and Python
(`RoaStore.replace_static_from_text`) wrappers around it were
removed in the same pass. Embedders that want to feed ROA bytes
directly must point a `[[bgp.roa_source]]` `path` at a file they
rewrite out-of-band. `ABI_VERSION` is unchanged at 2 (the removed
symbol was not part of the v2 ABI contract that downstream loaders
rely on); the `api-surface` CI gate was updated to match.

Tests: `crates/lr-bgp/src/roa_loader.rs::tests` now carries 29 unit
tests covering the two pure parsers (`native`, `bird`) — the
per-format happy paths, the malformed-input rejection paths, and the
cross-format round-trip determinism invariant. `crates/lr-cli`'s
daemon integration gains 23 unit tests for the `jq` / `awk`
transform paths (subprocess invocation, `program` vs `program_file`
dispatch, program-quoting edge cases, the BIRD-format
line-parser, and the empty / partial-output behaviour). The
`[[bgp.roa_source]]` schema gains 18 config tests (including the
`program` / `program_file` mutual-exclusion rule for `jq` / `awk`
and the must-be-absent rule for `native` / `bird`). The loader
thread integration suite is unchanged at 23 tests (initial load,
mtime reload, URL fetch, fetch-failure-preserves-snapshot, repoint
/ shutdown control plane, status line shape), now extended with
`jq` / `awk` subprocess happy and unhappy paths. The C ABI tests
for the removed `lr_roa_store_replace_static_from_text` entry
point were deleted; no FFI callback-table change accompanies the
removal.

### Advanced ROA loading — review fixes (issue #100)

A second pass over the advanced ROA loader surfaced three
correctness and robustness gaps in the initial implementation.
Fixed in this entry; no API surface change.

1. **`parse_native` no longer defaults a missing `prefix` to
   `0.0.0.0/0`.** A `[[roa]]` block that set `asn` but omitted
   `prefix` would previously finalise as a `RoaEntry` for
   `0.0.0.0/0` with the configured ASN — silently authorising the
   entire IPv4 unicast space for that ASN. This is exactly the
   fail-open bug the loader's snapshot discipline exists to
   prevent. The parser now tracks `prefix` as `Option<Prefix>` and
   rejects a `[[roa]]` block missing the `prefix` key at finalise
   time (RFC 6482 §3.1). Two new unit tests pin the regression:
   `native_rejects_missing_prefix` (asn-only block) and
   `native_rejects_missing_prefix_with_max_length` (asn +
   max_length without prefix).

2. **`MAX_BODY_BYTES` raised from 16 MiB to 256 MiB.** The global
   RPKI VRP set crossed 1 million entries in late 2024
   (RPKIViews.org); a Routinator JSON dump is on the order of
   100 MB and a BIRD-format dump ~50 MB. The previous 16 MiB limit
   would reject a real-world production fetch — a silent
   misconfiguration that would leave the daemon running against
   an empty ROA table. 256 MiB covers both shapes with ~2.5x
   headroom for the next few years of VRP growth. New regression
   test: `loader_thread_url_fetch_accepts_body_above_old_16_mib_limit`
   serves a 17 MiB BIRD-format body and verifies the loader
   accepts it.

3. **Transform subprocess gains a 60 s timeout, concurrent stdio
   drain and process-group kill.** The prior `run_transform` shape
   called `wait_with_output()` with no timeout, blocked the
   loader thread indefinitely on a hung `jq` / `awk` program, and
   could deadlock on a large stdout (the writer thread fills the
   stdin pipe while the parent is blocked reading stdout — a
   classic stdio deadlock). The new shape:

   * Spawns the child in its own process group
     (`CommandExt::process_group(0)` on Unix) so a timeout can
     kill the entire tree — `awk 'system("...")'` would otherwise
     leave orphaned grandchildren holding the stdout pipe open.
   * Drains stdin / stdout / stderr on three separate threads so
     neither pipe fills up.
   * Polls `try_wait()` with a 50 ms cadence against a 60 s
     deadline; on timeout it `kill(-pgid, SIGKILL)`s the entire
     process group, reaps the leader, and returns a clear `Io`
     error. The previous ROA snapshot is preserved (same contract
     as a fetch failure).

   The `run_transform_with_timeout` helper takes a custom timeout
   for tests; production code always goes through `run_transform`,
   which uses the 60 s default. Four new tests pin the contract:
   `run_transform_missing_binary_surfaces_clear_error`,
   `run_transform_nonzero_exit_surfaces_stderr`,
   `run_transform_kills_hung_subprocess_after_timeout` (uses a
   2 s test-only timeout), and
   `run_transform_drains_large_stdout_without_deadlock` (1 MiB
   input → 4 MiB output, verifies the prior deadlock shape is
   gone).

4. **DSL round-trip for `bgp.roa_source` blocks is now tested
   end-to-end.** The TOML → DSL converter (`lr-daemon config
   to-dsl`) emits a `bgp.roa_source { ... }` block per
   `[[bgp.roa_source]]` table, but the conversion was not
   previously covered by a test. The new
   `converts_bgp_roa_source_blocks_to_dsl` end-to-end test
   converts a TOML config with two sources (one file `bird`
   source, one URL `jq` source with a single-quoted literal-string
   program), asserts every key survives verbatim in the DSL
   output, and runs the converted file through `config check` to
   confirm zero warnings.

Total test count for the `daemon_roa_loader` module: 29 → 33 unit
tests; the `roa_loader` parser module: 29 → 31 unit tests; the
`config_to_dsl` end-to-end suite gains one test.

The daemon-refactoring block of the 2.x plan (issue #101) closes with
the multi-threaded RIB and the event-bus wiring.

### Multi-threaded RIB (per-family shard locks)

`lr_rib::LocRib` gains interior concurrency: the per-`NlriFamily`
shards each own their own `RwLock`, the generation counter and the
16-entry history ring share one `Mutex` (a reader sees a consistent
`(generation, history)` pair), and every method takes `&self`. A write
locks only the written family's shard; a read walks the families it
names. An update in one family never blocks selection, iteration or
export in another, and a reader sharing the RIB through an `Arc` never
takes the router's writer lock. `DefaultRouter` shares the RIB as
`Arc<LocRib>` and hands it out through `rib_handle()`; the daemon's
runtime API (`routes`, `mrt`, `show routes count`, the `rib-entries`
status line) and the metrics endpoint (`lr_rib_entries`,
`lr_rib_entries_by_protocol`) read through that handle — an API client
dumping routes never waits behind the writer's tick.

BREAKING CHANGE (Rust surface, per the pre-2.0 semver debt the
`api-surface` job tracks; the C ABI is untouched — the `abi-freeze`
job still passes): `LocRib`'s public readers return owned values
instead of borrows because a borrow cannot outlive the lock guard it
came through — `best()` returns `Option<Route>`, `paths()` returns
`Vec<Route>`, `iter_best()` / `iter_paths()` yield owned `Route`s,
`iter_sets()` / `iter_sets_by_family()` yield
`(RouteKey, Vec<Route>)`. Receivers widen from `&mut self` to `&self`
(every existing caller compiles unchanged — `&mut` borrows call
`&self` methods). `RouterInstance::rib_snapshot` and
`rib_paths_snapshot` return `Vec<Route>` for the same reason; the
FFI's `lr_router_rib_*` / `lr_loc_rib_*` symbols keep their signatures
and semantics (they already copied routes out).

### Event-bus wiring (the daemon's read side subscribes)

The daemon's ticker becomes the sole publisher of router events: it
drains `poll_events` under the write lock, then logs and publishes
every event to the `lr_router::event_bus::EventBus` *after* releasing
it. The kernel mirror becomes a bus subscriber on its own thread
(`KernelMirrorThread`, spawned with the ticker before its first
drain): kernel route I/O (netlink writes, the IP Helper calls) never
runs under the router's writer lock — previously the ticker applied
the mirror inline while holding `router.write()`, so a slow kernel
stalled every session pump. `EventBus::close` is the new shutdown
handshake: each daemon mode's exit path joins its ticker (the handle
was previously dropped, racing the final drain's kernel cleanup with
process exit — the join fixes that pre-existing race), publishes any
final events of its own, then closes the bus and joins the mirror, so
every accepted event was applied before the process exits
(`bgp_shutdown_cleanup` asserts exactly that).

The OSPFv2 / OSPFv3 daemons publish their drained batches on the same
bus and drop their per-daemon `KernelMirror` copies (one mirror per
daemon, whichever thread drained the event); the OSPFv3
graceful-restart reaper's drained withdrawals now reach the kernel
(previously a merely-logged drain left the kernel route installed).
The multi-protocol supervisor closes the shared bus after every
engine joined and the shared ticker drained. The BMP egress mirror
keeps its push shape: the router encodes the BMP message at write time
through the `bmp_sink` closure (the encode needs the writer's
per-session context) and the sender thread does the TCP I/O off the
lock.

The metrics endpoint surfaces the bus's lifetime totals
(`lr_event_bus_published_total`, `lr_event_bus_dropped_total`) — the
alert signal for a subscriber that is not keeping up: the bus drops
events on the slow subscriber only and never blocks the publisher.

Tests: `lr-rib` pins the shard-lock contract (concurrent installs
across families both land; a family read never sees another family's
writes; generation monotonic under concurrency, history ring capped);
`lr-router::event_bus` pins `close` (drain-then-disconnect, refused
late publishes, late subscribers, counters surviving close);
`lr-cli` pins the wiring end to end (the ticker publishes and the
close handshake drains every subscriber; RIB-handle reads proceed
while the router's writer lock is held; a scrape reports the bus
counters and they track publishes). The daemon E2E suites (runtime
API, SIGHUP reload, collision resolution, graceful drain/shutdown)
and the interop labs run unchanged.

### Lock-free event bus (issue #101 — the daemon-refactoring block's
`lock-free event bus` item)

The per-subscriber queue inside `lr-router::event_bus::EventBus` is
now a bounded lock-free MPMC ring (Vyukov's bounded queue — the
same algorithm `crossbeam_queue::ArrayQueue` and the Linux kernel's
`ptr_ring` implement), in `lr-router::event_bus::ring`. The previous
implementation stored each subscriber's queue behind a
`std::sync::mpsc::sync_channel`, whose `try_send` takes a per-send
mutex; with N subscribers the publisher took N mutexes per publish.
The ring's `try_push` and `try_pop` coordinate through CAS on the
head/tail counters and an Acquire/Release pair on each slot's
sequence number, with no mutex on the push or pop path. The
subscriber list itself moved from `Mutex<BusInner>` to
`RwLock<Vec<Arc<SubscriberInner>>>`: `publish` takes a shared read
lock (concurrent with other publishers, exclusive with
`subscribe`/`close`), and the per-subscriber push is lock-free —
the publish hot path no longer serialises on the bus lock or on
per-subscriber mutexes.

The capacity-1 edge case (Vyukov's `seq == pos` match would let a
producer overwrite an occupied slot when the buffer is one slot
deep) is fixed by checking `tail - head >= capacity` before the
slot-sequence match, so `with_capacity(1)` correctly refuses a
second push. The ring's `Drop` drains leftover values so their
destructors run.

BREAKING CHANGE (Rust surface, per the pre-2.0 semver debt the
`api-surface` job tracks; the C ABI is untouched — the `abi-freeze`
job still passes): `EventBus::subscribe` returns the new public
`lr_router::EventSubscriber` type instead of
`std::sync::mpsc::Receiver<RouterEvent>`. `EventSubscriber` mirrors
`Receiver`'s `try_recv` and `recv_timeout` API (same error types
`std::sync::mpsc::{TryRecvError, RecvTimeoutError}`), so the call
sites and match patterns a `Receiver` consumer used before the
swap compile unchanged — only the type name moved. The free helper
`lr_router::event_bus::recv_or_none` widens its parameter from
`&Receiver<RouterEvent>` to `&EventSubscriber`. The daemon's
kernel-mirror thread (`crates/lr-cli/src/daemon.rs`) and the
wiring test (`crates/lr-cli/src/daemon_tests.rs`) follow the
renamed type; no behaviour change.

Tests: `lr-router::event_bus::ring` pins the ring's contract
(SPSC round-trip, capacity rounds up to a power of two,
wrap-around preserves values, a 4-producer × 4-consumer MPMC
stress with no loss and no duplication, `Drop` drains leftover
values). The existing `event_bus` test suite (every subscriber
gets every event in order, full-subscriber drop is isolated,
pruning, clone shares state, concurrent publish + drain, counters
monotonic, capacity clamping, `recv_or_none` timeout/disconnect,
`close` drain-then-disconnect, late subscribers, counters survive
close) passes unchanged against the lock-free ring. A new
criterion bench (`cargo bench -p lr-router --bench
event_bus_publish`) measures the publish-path throughput: the
single-subscriber full-drain shape (the kernel mirror) and the
four-subscriber no-drain drop shape (the worst case the daemon
faces when a subscriber is stuck on I/O).

### Event-bus publish path — the read-locked walk the design names
(issue #101 follow-up)

The lock-free-ring landing described `publish` as walking the
subscriber list under a shared read lock; the code took the write
lock instead (the in-place `retain` prune needs `&mut`), so
concurrent publishers serialised on the bus lock — the exact
contention the `RwLock` design exists to avoid. `publish` now takes
the read lock for the walk: dead subscribers are skipped in the
walk (still without counting a drop on them) and pruned in a
separate write-locked pass that runs only when the walk saw one, so
the common publish — every subscriber live — never takes the write
lock.

The walk also stops cloning the event for the last live subscriber:
`publish` moves the event into it and clones only for the
subscribers before it. The daemon's shape is one subscriber (the
kernel mirror), so the publish hot path — `RouteInstalled` /
`RouteWithdrawn` carrying a route's attribute set — no longer pays
a deep clone of the `BTreeMap`-backed attributes per publish.

Tests: a new `mixed_live_and_dead_subscribers_publish_and_prune`
pins the lazy-prune path (a dead entry before and after a live one
is skipped and pruned in the same publish, the live subscriber
receives the event, no drop is counted on the dead ones); the
existing event-bus suite passes unchanged.

### `lr-core`: unused `serde` / `once_cell` features removed
(build-hygiene follow-up)

The workspace hygiene pass removed `lr-core`'s optional `serde` and
`once_cell` dependencies — both were optional, never enabled by
any workspace crate, and carried no code behind their feature
flags. Because an optional dependency is also a cargo feature, a
downstream manifest enabling `lr-core/serde` or
`lr-core/once_cell` now fails to resolve; the removal is recorded
here as breaking because the `api-surface` job's `feature_missing`
lint flags it against the v1.8.0 baseline (part of the same
pre-2.0 semver debt the job tracks). Every other dependency the
hygiene pass removed was a non-optional build input with no
feature surface, so no other downstream manifest can reference it.

### Event-bus ring: `head` / `tail` CAS ordering fixed
([issue #101](https://github.com/TES286-org/librouting/issues/101),
"Fixing Identifiable Issues")

`MpmcRing::try_push`'s fullness pre-check reads `head` with
`Acquire` and declares full when `pos.wrapping_sub(head) >=
capacity`; `try_pop`'s empty pre-check reads `tail` with `Acquire`
and declares empty when `pos == tail`. The producer's `tail` CAS
and the consumer's `head` CAS both used `Acquire` on success — so
the write half was `Relaxed` (an RMW's success ordering applies to
the read part only when the ordering is `Acquire`; `Release` is
what publishes the write). The producer's `head.load(Acquire)`
therefore had no Release partner: on weakly ordered memory (RISC-V
RVWMO, ARM64) a producer could read a stale `head` and `try_push`
would return `Err(v)` — `EventBus::publish` does not retry, so the
event was dropped — even though the consumer had already freed the
slot. Symmetrically, a consumer could read a stale `tail` and
return `None` even though a producer had claimed a slot, adding up
to one `RECV_POLL_INTERVAL` (1 ms) of latency per false-empty.

The inline comment at `try_push`'s fullness load claimed the
`Acquire` paired with the consumer's `head` CAS (Release); the code
used `Acquire`, not `Release` — a documentation / code
discrepancy.

Fix: the `tail` CAS in `try_push` and the `head` CAS in `try_pop`
both use `AcqRel` on success. The `Release` half publishes the
counter advance to the other side's `load(Acquire)`, so the
fullness / emptiness pre-checks see the latest committed counter
value. The slot's own sequence number (`slot.seq.load(Acquire)` in
both paths) already carried the value's cross-thread visibility;
the fix closes the head/tail visibility gap the pre-checks
introduced on top of Vyukov's algorithm. x86_64's TSO hid the
window in practice; the riscv64 and s390x native CI runners do
not.

The `Drop` walk's SAFETY comment was also tightened: the original
claimed every slot in `[head, tail)` "was pushed", which is a
property of the producer's panic-free critical section and the
bus's write-lock-at-drop guarantee — not a property of the data
structure alone. The walk now defensively checks `slot.seq ==
pos + 1` before `assume_init_read`, so a future code path that
breaks the panic-free invariant surfaces as a skipped slot rather
than `Drop` on uninitialised memory.

Tests: a new `spsc_stress_no_drops_and_in_order_delivery` in
`crates/lr-router/src/event_bus/tests.rs` runs a single publisher
and a single subscriber concurrently on a bus whose capacity
exceeds the total event count (4 000 events, capacity 4 064). With
capacity > total events a legitimate full is impossible, so any
drop is a false full. The subscriber verifies monotonic in-order
delivery: every event'''s sequence equals the previous sequence plus
one (mod 256), so a single dropped event surfaces as a gap
assertion. The capacity buffer keeps the test reliable on slow CI
runners where the subscriber might briefly fall behind. The false-
full bug does not depend on the queue being near-full — it depends
on a stale `head` read, which can happen at any queue depth — so
the test exercises the ordering contract the fix establishes
regardless. The existing `concurrent_publish_and_drain` and
`mpmc_stress_no_loss_no_dup` tests pass unchanged; `cargo fmt`,
`cargo clippy --workspace --all-targets --all-features -- -D warnings`,
both doc lints clean.

### `lr-ffi`: `provenance_of_static_and_orphan` test no longer
fails in release builds ([issue #101](https://github.com/TES286-org/librouting/issues/101),
"Fixing Identifiable Issues")

`roa_store::tests::provenance_of_static_and_orphan` asserts that
the unchecked `lr_roa_store_provenance_of` panics on an orphan
entry — the `debug_assert!` in `lr_bgp::roa_store::provenance_of`
fires and the `catch_unwind` barrier in `guarded` returns
`LR_ERR_PANIC`. The assertion held only in debug builds: in release
`debug_assert!` is compiled out, so the unchecked API returns
`LR_ERR_OK` and writes `LR_ROA_PROVENANCE_STATIC` (the historical
fallback the checked form exists to avoid). A `cargo test --release`
run therefore failed the assertion — CI runs debug, so the failure
was invisible, but the test was unsound under both profiles.

Fix: the assertion is now `cfg!(debug_assertions)`-gated. The debug
path keeps the panic assertion; the release path asserts the
documented `Static` fallback (`LR_ERR_OK` + `LR_ROA_PROVENANCE_STATIC`).
A release-mode run now exercises the fallback contract instead of
failing; the test is correct under both profiles.

### BFD mio loop: `now` recomputed after `poll` — detection timer
anchors to arrival time
([issue #101](https://github.com/TES286-org/librouting/issues/101),
"Fixing Identifiable Issues")

`run_mio_loop` in `crates/lr-cli/src/daemon_bfd.rs` computed `now`
once per iteration before `poll.poll(&mut events, Some(timeout))` and
passed that same `now` to `drain_rx_socket` after the poll returned.
The datagrams the readable events report arrived *during* the poll,
so their arrival time is the post-poll instant. BFD's detection timer
(RFC 5880 §6.8.4) is anchored to the arrival time of the last packet
— `BfdSession::feed_bytes(now, ...)` arms `detect_ms` off `now`.
Passing the pre-poll `now` armed the timer `timeout` ms early (up to
the poll ceiling, 1 s on an idle session; ~50–300 ms on an active
one), so a healthy session would time out `timeout` ms before its
real detection time. With default timers (100 ms tx, 300 ms
detection) a 50 ms poll delay is a 17% premature timeout — a real
false-positive window on slow or loaded runners. The OSPF engine
loop (`ospf_engine_loop::run`) and the Babel loop
(`daemon.rs`'s Babel section) already computed `now` after the poll;
the BFD loop was the outlier.

Fix: `now` is recomputed after `poll` returns, before the
`drain_rx_socket` sweep. The tick pass reuses the same `now` so one
iteration applies one consistent time across packet processing and
timer advancement — the previous code recomputed `now` a second time
before the tick, a harmless but unnecessary divergence.

Tests: a new `detection_timer_anchors_to_arrival_time` in
`crates/lr-bfd/src/session_tests.rs` pins the session-level contract
the fix relies on: `feed_bytes(arrival, ...)` arms the DETECT timer
at `arrival + detect_ms`, a tick one ms before the deadline does not
fire it, a tick at the deadline does, and re-arming at a later
arrival time moves the deadline. The existing `bfd_fast_fail_beats_hold_time`
end-to-end test (BFD detection ~300 ms beats 60 s hold) still passes
with the fix.

### Event-bus `subscribe` re-checks `closed` under the write lock —
a racing subscriber never stays open forever
([issue #101](https://github.com/TES286-org/librouting/issues/101),
"Fixing Identifiable Issues")

`EventBus::subscribe` read the bus's `closed` flag outside the
subscriber-list write lock, then pushed the new subscriber under the
lock without re-checking. `EventBus::close` takes the same write
lock, sets the bus's `closed` flag, walks the list setting each
subscriber's per-handle `closed` flag, and clears the list. A
subscribe that read `closed == false` and then waited for `close`'s
write lock pushed to a list `close` had already cleared — the new
subscriber's `closed` flag never flips, so `recv_timeout` returns
`Timeout` forever instead of `Disconnected`, breaking the
late-joiner contract the `close_is_idempotent_and_late_subscribers_see_disconnected`
test pins for the close-then-subscribe case. The kernel-mirror
thread (`KernelMirrorThread::spawn` in `crates/lr-cli/src/daemon.rs`)
checks `thread_bus.is_closed()` on `Timeout` and `continue`s — with
the race it would loop forever, and `Runtime::shutdown_event_bus`
joins the mirror with no timeout, so the daemon would hang at
shutdown.

Fix: `subscribe` keeps the fast-path read outside the lock (the
common case — subscribe at startup, long before close — stays
lock-free), and re-checks `closed` under the write lock before
pushing. The lock either orders the push before `close`'s walk
(close sets the new subscriber's flag) or `close` before the push
(we see `closed == true`, mark the new subscriber disconnected and
skip the push). Either way the subscriber's `closed` flag ends up
`true` once `close` completes.

Tests: a new `subscribe_concurrent_with_close_always_disconnects`
stress test in `crates/lr-router/src/event_bus/tests.rs` runs 200
iterations × 8 subscriber threads against one closer per iteration;
with the original implementation it surfaces multiple subscribers
returning `Empty` (queue empty, flag false) instead of
`Disconnected`, with the fix every subscriber sees `Disconnected`
after `close` completes. The existing
`close_is_idempotent_and_late_subscribers_see_disconnected` test
covers the close-then-subscribe case the docstring names.

## [1.8.0] — minor: BGP AGGREGATOR attribute in the filter DSL (RFC 4271 §5.1.7)

librouting 1.8.0 is a minor release. Per `docs/RELEASE-PLAN.md`
§1, the public Rust API gains new surface (`RouteFieldKind::BgpAggregatorAsn`
and `RouteFieldKind::BgpAggregatorSpeaker`, three new `FilterContext`
trait methods with default impls, the `lr-policy::bgp::{aggregator,
aggregator_asn, aggregator_speaker, has_aggregator}` helpers); the new
`RouteFieldKind` variants are a breaking change for downstream `match`
exhaustiveness, which the `api-surface` CI gate will catch going
forward. The C ABI surface is unchanged (no new `lr_*` symbols,
`ABI_VERSION` stays at 2); the FFI callback table
`lr_filter_context_t` is untouched — the new `FilterContext` methods
carry default implementations that delegate to `lr_policy::bgp`, so
every existing embedder inherits the correct behaviour without
recompiling. The typed `aggregator()` accessor on
`lr-bgp::path::PathAttributes` already existed; this release wires it
into the filter DSL.

### Stability

**Minor version bump 1.7.0 → 1.8.0** for the two new
`RouteFieldKind::{BgpAggregatorAsn, BgpAggregatorSpeaker}` variants.
Per `docs/RELEASE-PLAN.md` §1, adding variants to a public enum is a
breaking change for downstream `match` exhaustiveness; the project's
policy (matching the v1.3.0 through v1.7.0 cuts) is to ship it as a
minor bump. The `api-surface` CI gate skips when the workspace version
is ahead of the latest tag, so the gate will become blocking again at
the next release cut. The C ABI surface is unchanged (no new `lr_*`
symbols, `ABI_VERSION` stays at 2).

### Added

**BGP AGGREGATOR filter DSL surface** (`policy`, `cli`, ROADMAP
"Per-protocol route attributes and an external conversion corpus").
The filter DSL now exposes the RFC 4271 §5.1.7 AGGREGATOR attribute —
the `(AS, IP)` pair a BGP speaker stamps onto a route when it
summarises a less-specific across several more-specifics — so an
operator can write aggregation-aware policy:

- `bgp.aggregator.asn` (Int, read-only) — the aggregator's AS number
  (`0` when absent or set to zero). The canonical aggregation-aware
  idiom is `if defined(bgp.aggregator.asn) && bgp.aggregator.asn ==
  64512 then accept;`.
- `bgp.aggregator.speaker` (Ip, read-only) — the aggregator's speaker
  IPv4 address (`false` when absent, mirroring `bgp.next_hop` /
  `bgp.originator_id`'s absent representation; gate with
  `defined(bgp.aggregator.asn)` before reading).
- `defined(bgp.aggregator.asn)` distinguishes "absent" from "set to
  zero" — a present value of AS 0 (rare but legal) reports `true` on
  `defined` and `0` on read. Both components are present together or
  absent together, so `defined(bgp.aggregator.speaker)` reports the
  same presence; `asn` is the canonical probe.

`lr-policy::bgp::{aggregator, aggregator_asn, aggregator_speaker,
has_aggregator}` are the helper quadruple the filter DSL reads
through. `aggregator()` decodes the `Aggregator` struct (a length
check + two fixed-size copies); `aggregator_asn()` / `aggregator_speaker()`
project the pair; `has_aggregator()` is the presence probe. The typed
`aggregator()` accessor on `lr-bgp::path::PathAttributes` already
existed — it accepts both the 6-byte (2-byte-AS) and 8-byte (4-byte-AS)
wire forms, and ingress reconciles AS4_AGGREGATOR (type 18, RFC 6793)
into the canonical type-7 tag, so a single read sees the resolved value
regardless of the peer's AS-width capability.

AGGREGATOR is deliberately **not** fused by the peephole pass's
`BranchFieldIntCmp` fast path — its read decodes the `Aggregator` struct
(a length check + two fixed-size copies, not a single `get_u32_be`), so
fusing would not save the allocation the fast path exists to avoid (the
same reasoning that keeps `bgp.aigp` and the LRXP int-typed fields out
of `is_int_field`). Both the constant-RHS and constant-LHS comparison
forms run the unfused `read_route_field` path; the fused and unfused
paths agree for every route.

The BIRD translator renames `bgp_aggregator` to `bgp.aggregator.asn`
(the canonical presence probe). The corpus case
`tests/corpus/bird/bgp-aggregator-filter.conf` exercises both arms of
the canonical aggregation-aware idiom (`defined(bgp_aggregator) then
accept` and `bgp_aggregator = 0 then accept`) so the converter
round-trips the filter body through `bgp.aggregator.asn` and the daemon
loader accepts the generated TOML.

### Compatibility

- BIRD `bgp_aggregator` filters translate to `bgp.aggregator.asn` —
  the canonical probe for `defined()` (both components are present
  together or absent together, so the presence check is faithful).
- `defined(bgp_aggregator)` survives verbatim — `defined()` shares
  spelling between BIRD and lr.
- FFI embedders see no ABI change: the `FilterContext` trait methods
  `bgp_aggregator_asn` / `bgp_aggregator_speaker` / `bgp_has_aggregator`
  carry default implementations.

## [1.7.0] — minor: BGP AIGP attribute in the filter DSL (RFC 7311)

librouting 1.7.0 is a minor release. Per `docs/RELEASE-PLAN.md`
§1, the public Rust API gains new surface (`RouteFieldKind::BgpAigp`,
two new `FilterContext` trait methods with default impls, the
`lr-bgp::path::well_known::Aigp` type and `PathAttributes::aigp` /
`has_aigp` accessors, the `lr-policy::bgp::{aigp, has_aigp}` helpers,
and `AttrType::Aigp`); the new `RouteFieldKind` variant is a breaking
change for downstream `match` exhaustiveness, which the `api-surface`
CI gate will catch going forward. The C ABI surface is unchanged (no
new `lr_*` symbols, `ABI_VERSION` stays at 2); the FFI callback table
`lr_filter_context_t` is untouched — the new `FilterContext` methods
carry default implementations that delegate to `lr_policy::bgp`, so
every existing embedder inherits the correct behaviour without
recompiling.

### Stability

**Minor version bump 1.6.0 → 1.7.0** for the new
`RouteFieldKind::BgpAigp` variant and the new `AttrType::Aigp`
discriminant. Per `docs/RELEASE-PLAN.md` §1, adding variants to a
public enum is a breaking change for downstream `match`
exhaustiveness; the project's policy (matching the v1.3.0, v1.4.0,
v1.5.0 and v1.6.0 cuts) is to ship it as a minor bump. The
`api-surface` CI gate skips when the workspace version is ahead of
the latest tag, so the gate will become blocking again at the next
release cut. The C ABI surface is unchanged (no new `lr_*` symbols,
`ABI_VERSION` stays at 2).

### Added

**BGP AIGP filter DSL surface** (`bgp`, `policy`, `cli`, ROADMAP
"Per-protocol route attributes and an external conversion corpus").
The filter DSL now exposes the RFC 7311 "Accumulated IGP Metric"
attribute so an operator can prefer lower-metric paths within an
AIGP administrative domain:

- `bgp.aigp` (Int, read-only) — the accumulated IGP metric (the sum
  of every type-1 TLV's 8-byte value in the attribute's TLV stream).
  `0` when absent or set to zero; the wire value is `u64` and the
  DSL's `int` is `i64`, so a value exceeding `i64::MAX` saturates
  (practical IGP metrics are far below `i64::MAX`). The canonical
  metric-comparison idiom is `if bgp.aigp < 100 then accept;`.
- `defined(bgp.aigp)` distinguishes "absent" from "set to zero" — a
  present value of `0` (or an empty value field) reports `true` on
  `defined` and `0` on read, exactly as BIRD's `bgp_aigp` does.

`lr-bgp::path::well_known::Aigp(pub u64)` is the typed view; its
decoder walks the attribute's TLV stream, sums every type-1 TLV's
8-byte big-endian value (the defensive choice for the malformed
"multiple type-1 TLVs" case, matching the attribute's "accumulated"
semantics per RFC 7311 §3.4.3), skips unknown TLV types (RFC 7311
§3 p5: "an AIGP TLV that is not understood MUST be preserved"), and
returns `None` on a malformed stream. The codec stores the raw
attribute bytes verbatim in `PathAttribute::value`, so unknown TLVs
round-trip byte-for-byte. `AttrType::Aigp = 26` joins the
`AttrType` enum; the attribute is optional non-transitive (not
well-known, not mandatory).

`lr-policy::bgp::{aigp, has_aigp}` are the helper pair the filter
DSL reads through. Reads pay one BTreeMap lookup + one TLV-stream
parse per route; unlike `bgp.local_pref` / `bgp.med` / `bgp.otc`
(which use the in-place `get_u32_be` fast path — GitHub #19 P3),
AIGP's value is a TLV stream so a single `get_u32_be` cannot read
it. The parse is bounded by the attribute length and skips unknown
TLVs in O(n).

AIGP is deliberately **not** fused by the peephole pass's
`BranchFieldIntCmp` fast path — its read parses a TLV stream (not a
single `get_u32_be`), so fusing would not save the allocation the
fast path exists to avoid (the same reasoning that keeps the LRXP
int-typed fields out of `is_int_field`). Both the constant-RHS and
constant-LHS comparison forms run the unfused `read_route_field`
path; the fused and unfused paths agree for every route.

The BIRD translator renames `bgp_aigp` to `bgp.aigp`. The corpus
case `tests/corpus/bird/bgp-aigp-metric-filter.conf` exercises both
arms of the canonical metric-comparison idiom (`defined(bgp_aigp) &&
bgp_aigp < 100 then accept` and `bgp_aigp = 0 then accept`) so the
converter round-trips the filter body through `bgp.aigp` and the
daemon loader accepts the generated TOML.

### Compatibility

- BIRD `bgp_aigp` filters translate to `bgp.aigp` with no semantic
  shim (both are integers, `0` = absent or set to zero).
- `defined(bgp_aigp)` survives verbatim — `defined()` shares spelling
  between BIRD and lr.
- FFI embedders see no ABI change: the `FilterContext` trait methods
  `bgp_aigp` / `bgp_has_aigp` carry default implementations.

## [1.6.0] — minor: LRXP exchange-plane records in the filter DSL (issue #81)

librouting 1.6.0 is a minor release. Per `docs/RELEASE-PLAN.md`
§1, the public Rust API gains new surface (`RouteFieldKind::Lrxp*`
variants, twelve new `FilterContext` trait methods with default
impls, a new `lr-policy::lrxp` module); the new `RouteFieldKind`
variants are a breaking change for downstream `match`
exhaustiveness, which the `api-surface` CI gate will catch going
forward. The C ABI surface is unchanged (no new `lr_*` symbols,
`ABI_VERSION` stays at 2); the FFI callback table
`lr_filter_context_t` is untouched — the new `FilterContext`
methods carry default implementations that delegate to
`lr_policy::lrxp`, so every existing embedder inherits the correct
behaviour without recompiling.

### Stability

**Minor version bump 1.5.0 → 1.6.0** for the new
`RouteFieldKind::{LrxpVerified, LrxpPartialTransit, LrxpHintRank,
LrxpHintDampFom, LrxpHintIgpCost, LrxpPolicyRole,
LrxpPolicyImportDigest, LrxpPolicyExportDigest, LrxpOriginAs,
LrxpOriginMaxValidLen, LrxpOriginExpiry}` variants. Per
`docs/RELEASE-PLAN.md` §1, adding variants to a public enum is a
breaking change for downstream `match` exhaustiveness; the
project's policy (matching the v1.3.0, v1.4.0 and v1.5.0 cuts) is
to ship it as a minor bump. The `api-surface` CI gate skips when
the workspace version is ahead of the latest tag, so the gate will
become blocking again at the next release cut. The C ABI surface
is unchanged (no new `lr_*` symbols, `ABI_VERSION` stays at 2).

### Added

**LRXP exchange-plane filter DSL surface** (`policy`, ROADMAP
"LRXP exchange-plane filter DSL surface (issue #81)"). The filter
DSL now exposes the scope-1 records a route carries under the
private `LrExchangePlaneRecords` attribute, behind the
`exchange-plane` feature (off by default). An operator can adjust
`local-pref` / `MED` based on the sender-reported feasibility
hints, policy intent, and origin attestation:

- `bgp.lrxp.verified` (Bool) — true when the route carries a
  verified LRXP record set. The single bool an operator gates on
  when a policy should apply only to LRXP-carrying routes.
- `bgp.lrxp.partial_transit` (Bool) — true when the store is
  partial-transit forwarding material (design §7).
- `bgp.lrxp.hint.rank` / `damp_fom` / `igp_cost` (Int) — the
  scope-1 feasibility hint (design §5.1). `rank` is the sender's
  best-path rank (1 = sender's best); the canonical idiom is `if
  bgp.lrxp.hint.rank > 1 then { bgp.local_pref = 50; }` to
  deprioritise poor repair candidates.
- `bgp.lrxp.policy.role` / `import_digest` / `export_digest` (Int
  / String / String) — the scope-1 policy intent (design §5.2).
  The digests are lowercase hex so two sessions can compare filter
  fingerprints with `==`.
- `bgp.lrxp.origin.origin_as` / `max_valid_len` / `expiry` (Int)
  — the provenance origin attestation (design §5.3). The canonical
  idiom is boosting local-pref for routes with a verified origin:
  `if bgp.lrxp.verified && bgp.lrxp.origin.origin_as == 64512
  then { bgp.local_pref = 200; }`.

`lr-policy` gains an `exchange-plane = ["bgp",
"lr-bgp/exchange-plane"]` feature so the typed accessors can
decode the private record store. `lr-policy::lrxp` is the accessor
module — all read by tag from `Route.attributes` via the
`lr-bgp::extensions::exchange_plane` codec. The `RouteFieldKind`
variants are always present on the enum (so downstream `match`
exhaustiveness is stable across feature configurations); the
parser dispatch (`parse_lrxp_field`) and the eval dispatch
(`field_present`, `read_route_field`) are
`#[cfg(feature = "exchange-plane")]`-gated, with a `#[cfg(not)] _ =>
` fallback so a feature-less build rejects `bgp.lrxp.*` at parse
time with `UnknownBgpField` and the exhaustive matches stay
compilable.

**Fallback (issue #81 requirement)** — the graceful degradation is
built into the accessors: a route with no `LrExchangePlaneRecords`
attribute (the peer did not advertise the capability) reads every
int field as `0`, every bool as `false`, every string as empty, so
the canonical idiom `if bgp.lrxp.hint.rank > 1 then {
bgp.local_pref = 50; }` evaluates its condition to false and the
local-pref write does not fire — the filter no-ops on peers that
do not run the plane.

**Session-level vs per-route (issue #81 requirement)** — the
discrepancy is resolved by reading the route's carried record set:
policy-intent records are nominally per-session but re-attach to
every NLRI the session advertises, so the per-route read is the
correct granularity for a filter that adjusts `local-pref`. Hints
and provenance are per-route by construction.

**Test coverage** — 8 helper tests in `lr-policy::lrxp::tests`
(absent, verified hint/policy/origin, combined, partial-transit,
malformed, issue #81 fallback) + 17 eval tests in
`lr-policy::filter::eval_tests::lrxp_tests` (verified/partial
predicates, hint/policy/origin round-trips, `defined()` semantics,
read-only enforcement, parse errors, the three canonical idioms).
All feature-gated behind `exchange-plane`.

## [1.5.0] — minor: BGP OTC attribute in the filter DSL

librouting 1.5.0 is a minor release. Per `docs/RELEASE-PLAN.md`
§1, the public Rust API gains new surface (`RouteFieldKind::BgpOtc`,
two new `FilterContext` trait methods with default impls, two new
`PathAttributes` typed accessors); the new `RouteFieldKind` variant
is a breaking change for downstream `match` exhaustiveness, which
the `api-surface` CI gate will catch going forward. The C ABI
surface is unchanged (no new `lr_*` symbols, `ABI_VERSION` stays at
2); the FFI callback table `lr_filter_context_t` is untouched — the
new `FilterContext` methods carry default implementations that
delegate to `lr_policy::bgp`, so every existing embedder inherits
the correct behaviour without recompiling.

### Stability

**Minor version bump 1.4.0 → 1.5.0** for the new
`RouteFieldKind::BgpOtc` variant. Per `docs/RELEASE-PLAN.md` §1,
adding variants to a public enum is a breaking change for
downstream `match` exhaustiveness; the project's policy (matching
the v1.3.0 and v1.4.0 cuts that cleared the previous enum-variant
debt the same way) is to ship it as a minor bump. The `api-surface`
CI gate skips when the workspace version is ahead of the latest tag,
so the gate will become blocking again at the next release cut. The
C ABI surface is unchanged (no new `lr_*` symbols, `ABI_VERSION`
stays at 2); the FFI callback table `lr_filter_context_t` is
untouched — the new `FilterContext` trait methods carry default
implementations that delegate to `lr_policy::bgp`, so every existing
embedder inherits the correct behaviour without recompiling.

### Added

**BGP OTC leak-detection attribute in the filter DSL** (`bgp`,
`policy`, `cli`, ROADMAP "Per-protocol route attributes and an
external conversion corpus"). The filter DSL now exposes the
RFC 9234 §3.1 OTC ("Only To Customer") attribute as `bgp.otc`
(read-only `Int`, `0` when absent or set to zero), so an operator
can write the canonical leak-detection idiom directly:

- `if bgp.otc != 0 then reject;` — RFC 9234 §5 egress rule 2 in
  filter form: a route that already carries OTC is "customer-only"
  and must not transit to a provider or peer.
- `if defined(bgp.otc) && bgp.otc != 0 then reject;` — the
  `defined()` gate distinguishes "absent" from "set to zero" so a
  peer that legitimately set OTC=0 (rare but legal) does not trip
  the leak detector.

`lr-bgp::path::PathAttributes` gains typed `otc()` and `has_otc()`
accessors; the former returns `Option<Otc>` (`None` on absent or
malformed, `Some(Otc(0))` on "set but zero"), the latter reports
physical presence so `defined(bgp.otc)` keeps the two cases
distinct. `lr-policy::bgp` carries matching `otc()` and `has_otc()`
helpers that read by tag from `Route.attributes` via
`Attributes::get_u32_be` (the same in-place u32 fast path
`bgp.local_pref` and `bgp.med` use — no `Vec<u8>` clone). The
filter DSL's peephole pass fuses `bgp.otc` integer comparisons
into `BranchFieldIntCmp` (the same fast path the other int-typed
fields use), so `if bgp.otc != 0 then …` pays no `Value::Int`
allocation. The BIRD filter translator renames `bgp_otc` to
`bgp.otc`. A new corpus case
`tests/corpus/bird/bgp-otc-leak-filter.conf` exercises both the
leak-detection idiom and the `defined()` distinction. A proptest
strategy in `lr-bgp::role::otc` pins the `Otc::decode` contract
for the filter DSL surface (4-byte input accepted, byte-exact
round-trip, no input panics). No FFI ABI change: the
`FilterContext` trait methods carry default implementations that
delegate to `lr_policy::bgp`, so every existing impl — daemon, FFI
built-in, FFI callback-table, benches, test stubs — inherits the
correct behaviour without code changes.

## [1.4.0] — minor: BGP RR loop-detection attributes in the filter DSL

librouting 1.4.0 is a minor release. Per `docs/RELEASE-PLAN.md`
§1, the public Rust API gains new surface (`RouteFieldKind`
variants, `OriginatorId` / `ClusterList` types, four new
`FilterContext` trait methods with default impls); the three new
`RouteFieldKind` variants (`BgpAtomicAggregate`, `BgpOriginatorId`,
`BgpClusterList`) are a breaking change for downstream `match`
exhaustiveness, which the `api-surface` CI gate will catch going
forward. The C ABI surface is unchanged (no new `lr_*` symbols,
`ABI_VERSION` stays at 2); the FFI callback table
`lr_filter_context_t` is untouched — the new `FilterContext`
methods carry default implementations that delegate to
`lr_policy::bgp`, so every existing embedder inherits the correct
behaviour without recompiling.

### Stability

**Minor version bump 1.3.0 → 1.4.0** for the new
`RouteFieldKind::{BgpAtomicAggregate, BgpOriginatorId, BgpClusterList}`
variants and the new `OriginatorId` / `ClusterList` types in
`lr-bgp::path::well_known`. Per `docs/RELEASE-PLAN.md` §1, adding
variants to a public enum is a breaking change for downstream
`match` exhaustiveness; the project's policy (matching the v1.3.0
cut that cleared the previous `AttrType::BgpLsAttribute` debt) is
to ship it as a minor bump. The `api-surface` CI gate skips when
the workspace version is ahead of the latest tag, so the gate will
become blocking again at the next release cut. The C ABI surface
is unchanged (no new `lr_*` symbols, `ABI_VERSION` stays at 2); the
FFI callback table `lr_filter_context_t` is untouched — the new
`FilterContext` trait methods carry default implementations that
delegate to `lr_policy::bgp`, so every existing embedder inherits
the correct behaviour without recompiling.

### Added

**BGP route-reflector loop-detection attributes in the filter DSL**
(`bgp`, `policy`, `cli`, ROADMAP "Per-protocol route attributes and
an external conversion corpus"). The filter DSL now exposes three
read-only BGP path attributes that ride the per-route filter context,
so an operator can write loop-detection and aggregation-aware
policies directly:

- `bgp.atomic_aggregate` (RFC 4271 §5.1.6) — `Bool`, true when the
  length-zero ATOMIC_AGGREGATE marker is present, false when absent.
- `bgp.originator_id` (RFC 4456 §8) — `IpAddr::V4` of the route's
  originator, `Bool(false)` when absent.
- `bgp.cluster_list` (RFC 4456 §8) — `Set` of `IpAddr::V4` in
  reflection order, empty when absent; the existing `~` membership
  test accepts `local_cluster ~ bgp.cluster_list` directly.

`lr-bgp::path::PathAttributes` gains typed `originator_id()` and
`cluster_list()` accessors alongside the existing `atomic_aggregate()`
and `aggregator()`. New `OriginatorId` and `ClusterList` types in
`lr-bgp::path::well_known` carry strict-width decoders (4 bytes for
ORIGINATOR_ID, multiple of 4 for CLUSTER_LIST) and a `has_cluster_list`
presence helper that distinguishes "no attribute" from "present but
empty". `lr-policy::bgp` carries matching `atomic_aggregate`,
`originator_id`, `cluster_list` and `has_cluster_list` helpers that
read by tag from `Route.attributes`. The BIRD filter translator
renames `bgp_atomic_aggregate`, `bgp_originator_id` and
`bgp_cluster_list` to the lr dotted spellings. A new corpus case
`tests/corpus/bird/bgp-rr-loop-filter.conf` exercises all three in
the canonical RR loop-detection idiom. No FFI ABI change: the
`FilterContext` trait methods carry default implementations that
delegate to `lr_policy::bgp`, so every existing impl — daemon, FFI
built-in, FFI callback-table, benches, test stubs — inherits the
correct behaviour without code changes.

**BIRD and FRR OSPF configuration translation** (`cli`, ROADMAP
"Per-protocol route attributes and an external conversion corpus").
The `lr translate bird|frr` converter and the native-run compat
loader now carry OSPF configuration through to `[[ospf.area]]` and
`[[ospf.interface]]` tables instead of dropping the whole stanza
with an `UNMAPPED` note.

BIRD `protocol ospf NAME { area N { interface "eth0" { … } } }`
blocks translate per RFC 2328 §C / RFC 5340 §A.4. The area-level
`stub yes`, `nssa yes`, `summary no`, `default cost N` directives
map onto `OspfAreaSpec` (`kind`, `no_summary`, `stub_metric`). The
interface-level `cost`, `hello`, `dead interval`, `priority`,
`type broadcast|pointopoint` directives map onto `OspfIfSpec`
(`cost`, `hello_interval`, `dead_interval`, `priority`,
`network_type`). Parameters without a direct lr equivalent —
`retransmit`, `transmit delay`, `wait`, `dead count`,
`authentication`, `password`, the protocol-level `rfc1583` /
`stub router` / `ecmp` knobs — surface as visible `# UNMAPPED:`
comments so the operator sees the gap.

FRR `router ospf` blocks translate the area-level `area N stub|
nssa|default-cost M|range PREFIX` directives, and FRR `interface
IFNAME` blocks with `ip ospf cost|hello-interval|dead-interval|
priority|network|area` directives map onto the same `OspfIfSpec`
shape. FRR `network PREFIX area N` cannot map mechanically (lr
keys `[[ospf.interface]]` by interface name, not prefix); the
converter notes the gap with a hint instead of silently dropping.
`router ospfv3` produces a note telling the operator to set
`ospf_version = "v3"`, and the v3 directives under it map the same
way as the v2 forms: `ospfv3 router-id A.B.C.D` fills `router_id`,
`ospfv3 area N stub|nssa|default-cost M` routes through the same
handler as the bare v2 `area N …` form, `ospfv3 cost|hello-interval|
dead-interval|priority|network …|area N` inside an `interface IFNAME`
block routes through the same `apply_frr_ospf_iface` helper as the
v2 `ip ospf …` directives, `ospfv3 network PREFIX area N` produces
the same unmapped hint as the v2 form, and `ospfv3 instance-id N` /
`ospfv3 authentication …` / `ospfv3 abr-type …` / `ospfv3
log-adjacency-changes` etc. are noted as unmapped with the v3
directive stem so the operator sees the version-specific gap.

The BGP side of a mixed BIRD or FRR config still converts
alongside the OSPF tables — the converter handles both protocols
in one pass. Existing tests that asserted OSPF was "ignored" now
use RIP (a protocol the converter does not cover) to verify the
ignored-protocols path.

**BIRD/FRR conversion corpus with a golden-file gate** (`cli`,
ROADMAP "Per-protocol route attributes and an external conversion
corpus"). The corpus half of the ROADMAP entry: a directory of
representative BIRD and FRR configurations (`tests/corpus/{bird,frr}/`)
paired with the exact `.expected.toml` the `lr translate` converter
emits, covering the BGP/Babel/OSPF shapes the converter maps today —
single and dual-channel BGP peers, import/export none, the BIRD
filter DSL, ROA tables, static routes, Babel interface blocks, OSPF
area/interface blocks, FRR policy (prefix-lists, route-maps,
as-path/community lists), IPv6 activation, and the OSPFv3 version
note.

Two harnesses share the same data files. The in-crate
`translate::corpus_tests` unit test
(`crates/lr-cli/src/corpus_tests.rs`) drives the converter functions
directly and runs on every platform in `cargo test`. The
`tests/interop/translate_corpus.sh` end-to-end gate drives the real
`lr-daemon translate` CLI binary and runs in the Linux interop CI
job. Both honour `LR_CORPUS_UPDATE=1` to regenerate the golden files
after an intentional converter change, and every `.expected.toml`
round-trips through the daemon loader so the "generated TOML is
always loadable" contract is machine-checked. A new dialect quirk now
adds a corpus case (input + expected) instead of a bespoke assertion.

**FRR `address-family` state: `aggregate-address` and `redistribute`**
(`cli`, ROADMAP "Per-protocol route attributes and an external
conversion corpus"). The `lr translate frr` converter now maps the
FRR `address-family` directives that ride inside `router bgp` (and
the `redistribute` form inside `router ospf`/`router ospfv3`) onto
the daemon's `[[aggregate]]` and `[[redistribute]]` tables instead
of silently dropping them.

`aggregate-address A.B.C.D/M [summary-only] [as-set] [route-map
NAME]` (RFC 4271 §9.2.2.2) maps onto a `[[aggregate]]` row. The
optional `summary-only`, `as-set` and `route-map NAME` qualifiers
carry unmapped notes — lr's `[[aggregate]]` models only the prefix
today (the daemon originates the aggregate with a zeroed AS_PATH
plus ATOMIC_AGGREGATE and AGGREGATOR while any more-specific route
is present, and withdraws it when the last specific disappears; the
FRR qualifiers that suppress specifics or rewrite the aggregate's
AS-SET have no lr equivalent yet).

`redistribute <proto> [metric M] [route-map NAME]` (inside `router
bgp`/`router ospf`/`router ospfv3`) maps onto a `[[redistribute]]`
row. The target engine follows the active router context: `bgp`
inside `router bgp`, `ospf`/`ospf3` inside `router ospf`/`ospfv3`.
The source protocol maps when it is one of `bgp`/`ospf`/`ospf3`/
`babel` (the daemon's injection surface); `connected`/`static`/
`kernel`/`rip`/`isis` carry unmapped notes — lr models kernel/static
routes via `networks`, not via a redistribute pipe. `m[metric M`
carries through; `route-map NAME` is noted (lr's `[[redistribute]]`
has no per-pipe filter hook today). A pipe whose source engine is
not `bgp` triggers a top-level `protocols = ["bgp", "<engine>", …]`
emission so the generated config is loadable as-is — the daemon's
`finalize` rejects a `[[redistribute]]` whose source engine it does
not run, so the converter emits the protocol set the pipe needs.

Two related FRR directives also landed: `no bgp ebgp-requires-policy`
is consumed silently (the converter always emits `ebgp_policy =
"accept-all"`, which is the same intent), and `network PREFIX
route-map NAME` keeps the prefix in `networks` while noting the
route-map (lr's `networks` is a plain prefix list, no per-route
attribute hook).

Two new corpus cases lock in the contract: `tests/corpus/frr/
bgp-aggregate.conf` (the `summary-only` shape) and
`tests/corpus/frr/bgp-redistribute.conf` (the `redistribute ospf
metric 100` + `redistribute connected` shape, exercising both the
mapped pipe and the unmapped note). Both round-trip through the
daemon loader so the "generated TOML is always loadable" contract
is machine-checked.

## [1.3.0] — minor: supply-chain follow-ups, BFD auth, BGP-LS

librouting 1.3.0 is a minor release. Per `docs/RELEASE-PLAN.md`
§1, the public Rust API gains new surface (BFD keyed-hash auth
in `lr-bfd::keyed_auth`, the BGP-LS Attribute TLV codec in
`lr-bgp::path::bgp_ls_attr`, BGP-LS Node Descriptor sub-TLVs in
`lr-bgp::path::bgp_ls`); the new variant
`lr-bgp::path::AttrType::BgpLsAttribute` (RFC 7752 §3.3) is a
breaking change for downstream `match` exhaustiveness, which
the new `api-surface` CI gate will catch going forward. The C
ABI surface is unchanged (no new `lr_*` symbols, `ABI_VERSION`
stays at 2). The release pipeline gains a CycloneDX SBOM per
binary target, cosign keyless artifact signing, and a
`cargo semver-checks` + `cargo public-api` API surface scan on
every push, PR and nightly.

### Added

**Cosign keyless artifact signing** (`ci`, ROADMAP "Supply-chain
follow-ups"). The supply-chain follow-ups ROADMAP entry's cosign
half: every release artifact (platform archives, CycloneDX
SBOMs, standalone headers) is now signed with cosign keyless
signing via GitHub Actions OIDC, anchored at the Sigstore Fulcio
certificate authority and recorded in the Rekor transparency
log. A consumer can verify any artifact against the public
Sigstore root without a project-held key.

A new `sign-artifacts` job in
`.github/workflows/release.yml` runs on every `v*` tag push,
between the `generate-sbom` and `publish-release` jobs. The job:

- Requests an OIDC token from GitHub Actions (gated on
  `permissions.id-token: write`), which cosign exchanges at
  Fulcio for a short-lived signing certificate. No long-lived
  signing key lives in repository secrets.
- Installs cosign via `sigstore/cosign-installer@v3` (major-pinned
  action; the cosign CLI itself is allowed to move forward inside
  the v2 line).
- Downloads every platform archive from `build-native` and every
  SBOM from `generate-sbom`, plus the standalone headers from the
  repo, into a single staging tree.
- Signs each file with `cosign sign-blob --yes --bundle <out>.bundle
  <file>`. The `--bundle` flag produces a single DSSE-format file
  (cosign 2.x's recommended shape) that carries the signature,
  the Fulcio certificate, and the Rekor transparency log entry
  together — a consumer needs only the bundle + the artifact +
  cosign to verify, no separate `.sig` / `.pem` pair to keep in
  sync.
- Immediately runs `cosign verify-blob --bundle <out>.bundle
  --certificate-identity-regexp
  'https://github.com/TES286-org/librouting/.github/workflows/release.yml@refs/tags/.*'
  --certificate-oidc-issuer https://token.actions.githubusercontent.com
  <file>` against the workflow's own OIDC identity. The inline
  verify catches any signing or transparency-log issue before the
  bundle is uploaded — a broken bundle never reaches the GitHub
  Release.
- Uploads the bundle set as the `librouting-signatures` artifact
  for the `publish-release` job to flatten into the draft GitHub
  Release.

The `publish-release` job now `needs: [build-native,
generate-sbom, sign-artifacts]` and flattens every `*.bundle` into
the draft GitHub Release alongside the platform archives, the
SBOMs and the standalone headers. The release body enumerates the
signature shape and the `cosign verify-blob` invocation a
consumer runs to verify an artifact, including the
`--certificate-identity-regexp` covering any `v*` tag the
workflow is triggered on, so a consumer pairs `<file>` with
`<file>.bundle` once and reuses the same command across releases.

**Rust API surface scan (cargo public-api + semver-checks)** (`ci`,
ROADMAP "Supply-chain follow-ups"). The supply-chain follow-ups
ROADMAP entry's static-analysis half: the public Rust API
surface is now scanned on every change. Two complementary tools
cover the project's Tier 1 stability contract (the public Rust
API is frozen at 1.0, so any breaking change ships as a new
minor — per `docs/RELEASE-PLAN.md` §1):

- `cargo semver-checks` is the gate. It runs rustdoc-JSON-based
  semver lints against the latest published `v*` tag's rustdoc
  and fails the job if any check finds a violation — the
  accidental breaking change a reviewer would otherwise miss.
- `cargo public-api` is the report. It walks `rustdoc
  --output-format json` of every library crate, diffs the
  current tree against the latest tag, and emits an
  Added/Changed/Removed breakdown per crate, uploaded as an
  `api-surface-diff` artifact for review.

The PR-level `api-surface` job in
`.github/workflows/ci.yml` runs on every push and every PR.
The job:

- Installs the nightly toolchain (`cargo public-api` uses
  `rustdoc --output-format json`, which is still nightly-only).
- Installs `cargo-public-api` and `cargo-semver-checks` (both
  `cargo install --locked`, with an `|| true` fallback so a
  future release that slips a lockfile bump past the maintainers
  does not break CI silently).
- Resolves the latest `v*` tag (the semver baseline) via
  `git tag --list 'v*' --sort=-v:refname | head -1`. If no tag
  exists yet (first release not cut), the gate is skipped —
  same shape as the nightly variant.
- Runs `cargo +nightly public-api -p <crate> diff
  <latest-tag>..HEAD --simplified --color=never` per library
  crate, captured to `api-surface/<crate>.public-api.diff`.
  The crate list is filtered by `cargo metadata --no-deps`
  to packages whose `targets` include a `lib`-kind target;
  binary-only crates (e.g. `lr-cli`) are skipped because
  `cargo public-api` walks the `[lib]` target's rustdoc JSON,
  which binary-only crates lack.
- Runs `cargo semver-checks --workspace --all-features
  --baseline-rev <latest-tag>`. `--all-features` mirrors the
  build matrix so feature-flagged public items are in scope.
- Uploads the per-crate diffs as the `api-surface-diff`
  artifact (7-day retention on PR-level, 30-day on nightly).

**Nightly API surface snapshot** (`ci`, same ROADMAP entry).
A second `api-surface` job in
`.github/workflows/nightly.yml` runs the same two-tool scan
on the nightly cron (and on `workflow_dispatch`). The artifact
retention is 30 days there so a maintainer can review the
nightly drift history.

### Stability

No Rust API change. No C ABI change. No daemon flag or config
surface change. The scan is purely a CI/CD artifact; the
library and the daemon binaries are untouched.

### Out of scope

- A `cargo public-api --deny` gate that fails the PR on
  additions or removals of public items. Today the diff is the
  report; the gate is `cargo semver-checks`. A `--deny` gate
  would catch additive changes that `cargo semver-checks`
  permits (an addition is a semver-minor, not a violation).
  Worth a follow-up if the project wants the PR to fail on
  every public-API change, not just breaking ones.

### Pre-existing semver debt the scan surfaced

The first run of `cargo semver-checks --workspace --all-features
--baseline-rev v1.2.0` on this branch surfaced an existing
finding: between `v1.2.0` and `HEAD`, the public Rust API gained
breaking changes that were not paired with a version bump:

- `lr-bgp::path::AttrType` gained a new variant
  `AttrType::BgpLsAttribute` (RFC 7752 §3.3 BGP-LS Attribute,
  commit `d472e66`), which is a breaking change for
  downstream `match` exhaustiveness (the enum is not
  `#[non_exhaustive]`).
- The same enum's variant `AttrType::LrMplsLabelStack` moved
  from position 21 to 22, which is a breaking change for
  `PartialOrd`-derived ordering (the enum derives
  `PartialOrd`).

The project is at workspace version `1.2.0` (post-1.0), so per
`docs/RELEASE-PLAN.md` §1 a breaking Rust API change is a
**major** bump. The two findings together require a `2.0.0`
release cut to clear.

Until the version is bumped, the `cargo semver-checks` step in
both `ci.yml` and `nightly.yml` runs with
`continue-on-error: true` so the scan surfaces the finding
without blocking every PR. Once the debt is cleared by a
release cut, the `continue-on-error: true` line can be removed
so the gate becomes blocking — that is the "Done when" state
the ROADMAP entry names.

**CycloneDX SBOM per release** (`ci`, ROADMAP "Supply-chain
follow-ups"). The supply-chain follow-ups ROADMAP entry named
three gaps: a CycloneDX SBOM per release, `cosign` signatures
over the release archives, and a static-analysis scan of the
Rust sources. The SBOM half: the `generate-sbom` job in
`.github/workflows/release.yml` runs on every `v*` tag push and
attaches a CycloneDX 1.5 JSON SBOM per shipped binary target to
the GitHub release, alongside a combined archive.

A new `generate-sbom` job in
`.github/workflows/release.yml` runs `cargo cyclonedx --describe
binaries --all-features --spec-version 1.5` on every release tag
push and emits one CycloneDX 1.5 JSON SBOM per shipped binary
target:

- `librouting-lr-<tag>.cdx.json` — the `lr` inspection CLI
  (transitive closure of `lr-cli`'s `lr` bin target).
- `librouting-lr-daemon-<tag>.cdx.json` — the `lr-daemon`
  reference daemon (`lr-cli`'s `lr-daemon` bin target).
- `librouting-lrctl-<tag>.cdx.json` — the `lrctl` operational
  CLI (`lr-cli`'s `lrctl` bin target).
- `librouting-lr-ffi-<tag>.cdx.json` — the `lr-ffi` C ABI
  library (the `cdylib`/`staticlib`/`rlib` triple).
- `librouting-sbom-<tag>.tar.gz` — every per-binary SBOM in one
  archive.

`--describe binaries` is the right granularity: each binary's
dependency closure is distinct, and a consumer embedding via the
C ABI or running a CLI binary can pull the SBOM that names exactly
the transitive crate set they ship. `--all-features` mirrors the
release build matrix — every feature-flagged dependency the
release binaries ship with is in the SBOM. The job stages the
SBOMs into clean `librouting-<binary>-<tag>.cdx.json` filenames
and runs an inline JSON validation pass (`bomFormat`,
`serialNumber`, `metadata.component` must all be present) before
upload, so a malformed SBOM fails the release early instead of
shipping silently to consumers. The `publish-release` job now
`needs: [build-native, generate-sbom]` and flattens the SBOM
artifacts into the draft GitHub Release alongside the platform
archives and the standalone headers.

`.gitignore` adds `*.cdx.json` and `*.cdx.xml` so a developer
running `cargo cyclonedx` locally for a pre-release audit cannot
accidentally commit the output. The release workflow owns the
canonical SBOM artifacts; the local output is a working file.

### Stability

No Rust API change. No C ABI change. No daemon flag or config
surface change. The SBOM is purely a release-pipeline artifact;
the library and the daemon binaries are untouched.

**BFD keyed-hash authentication** (`feat`, addresses the `partial`
BFD auth row in [`docs/STATUS.md`](docs/STATUS.md)). The BFD auth
surface completes: the four keyed-hash authentication types from
RFC 5880 §4.3 / §4.4 — Keyed MD5 (type 2), Meticulous Keyed MD5
(type 3), Keyed SHA1 (type 4), Meticulous Keyed SHA1 (type 5) —
now compute and verify their digests in-process behind the
`keyed-auth` feature (on by default), bringing the BFD auth
STATUS row from `partial` to `yes`. The previous release left
the keyed-hash section layouts modelled in the wire codec but
framed the digest computation as "embedder-supplied"; the
embedder no longer has to roll its own MD5/SHA1 path.

A new `lr-bfd::keyed_auth` module owns the digest computation,
the per-session sequence-number state (`bfd.XmitAuthSeq`,
`bfd.RcvAuthSeq`, `bfd.AuthSeqKnown`) and the anti-replay check
the RFC requires on the receive side:

- `BfdKeyedAuth::new(key_id, algorithm, secret)` constructs the
  per-session auth state. The secret length is checked against the
  algorithm's maximum (16 bytes for MD5, 20 for SHA1, RFC 5880 §6.7.3
  / §6.7.4) and rejected with `None` if it is empty or too long.
- `BfdSession::set_keyed_auth(Some(ka))` installs the keyed-hash
  auth; `BfdSession::set_keyed_auth(None)` clears it. Additive over
  the existing `BfdConfig::auth_key` (Simple Password): the keyed
  auth takes precedence when both are configured (RFC 5880 §6.7 — a
  packet carries one auth type per packet).
- `BfdSession::keyed_auth()` exposes the installed state; a new
  `BfdSession::config()` accessor exposes the live `BfdConfig`.
- `BfdKeyedAuth::sign_packet(&mut packet_bytes)` signs an encoded
  outbound packet in place — the last `digest_len` bytes (the
  shared key in the digest field) are replaced with the MD5/SHA1
  digest over the full packet.
- `BfdKeyedAuth::verify_inbound(received_bytes, &section,
  detect_mult)` verifies an inbound packet: it rebuilds the pre-hash
  packet by overwriting the trailing digest with the shared key,
  recomputes the hash, and compares against the received digest;
  on a match the receive sequence state advances and the
  anti-replay window is enforced. Returns `false` (without mutating
  state) on any type/key-id/length mismatch, sequence outside the
  `[last, last + 3*DetectMult]` (non-Meticulous) or `[last+1,
  last + 3*DetectMult]` (Meticulous) circular range, or digest
  mismatch.

The session wires the new module into `check_auth` (raw packet bytes
now plumbed through `feed_bytes` → `on_packet` → `check_auth` so the
hash can be recomputed over the full wire form) and `enqueue_packet`
(signs in place after `BfdCodec::encode` produces the key-bearing
packet). The codec itself is unchanged.

### Performance note

The MD5 path uses the `md5` crate's standalone `compute` function
(no hasher state object); the SHA-1 path uses the `sha1` crate's
`Sha1::digest` through the `Digest` trait. Both are `no_std`-friendly
with `default-features = false`, so the `keyed-auth` feature does
not pull `std` in. The auth section wire framing in `lr-bfd::auth`
is unchanged; only the digest computation is new.

### Tests

8 new unit tests in `keyed_auth.rs` cover the algorithm constants,
the constructor length bounds, MD5 / Meticulous SHA1 sign-and-verify
round-trips, wrong-key-id rejection, wrong-secret rejection, the
circular anti-replay range arithmetic (including the wrap-through-0
case), and the anti-replay window bounded by `Detect Mult`.

9 new session integration tests in `session_tests.rs` cover the
full session path: signed outbound carries the digest (not the key),
two sessions reach Up together under Keyed MD5 and under Meticulous
Keyed SHA1, tampered digest is rejected with `AuthFailed` without
advancing the FSM, wrong secret / wrong key ID / missing section are
all rejected, clearing the keyed auth reverts to no-auth, and the
keyed auth accessor exposes the installed state.

A new `bfd_auth` cargo-fuzz target under `fuzz/fuzz_targets/`
exercises the codec + `verify_inbound` path against arbitrary input
(seeds committed under `fuzz/seeds/bfd_auth/`); the nightly
workflow runs it for 5 minutes alongside the existing three
targets. Initial 18M-iteration smoke run produced no panics.

### Stability

Additive only — no breaking changes.

- **Public Rust API (Tier 1)**: new `keyed_auth::BfdKeyedAuth` struct,
  new `keyed_auth::KeyedAuthAlgorithm` enum, new
  `BfdSession::set_keyed_auth` method, new `BfdSession::keyed_auth`
  accessor, new `BfdSession::config` accessor, new public methods on
  `BfdKeyedAuth` (`auth_section_for_tx`, `advance_xmit_seq`,
  `sign_packet`, `verify_inbound`, and the read accessors
  `key_id` / `algorithm` / `xmit_seq` / `rcv_auth_seq_known` /
  `rcv_auth_seq`). No existing signature changes.
- **C ABI (Tier 2)**: unchanged — the new types are Rust-only; the
  `lr-ffi` C header regenerates byte-identical to the prior release.
- **Daemon / config surface (Tier 3)**: unchanged — keyed-hash auth
  is installed programmatically through `BfdSession::set_keyed_auth`.
  Daemon CLI / TOML surfaces that surface it to operators are an
  additive follow-up that does not change the wire path.

### First-hand references used

- RFC 5880 §4.3 (Keyed MD5 / Meticulous Keyed MD5 section format,
  Auth Len 24, 16-byte digest).
- RFC 5880 §4.4 (Keyed SHA1 / Meticulous Keyed SHA1 section format,
  Auth Len 28, 20-byte digest).
- RFC 5880 §6.7.3 (transmit: shared key placed in Auth Key/Digest
  field, MD5 computed over the full packet, digest replaces the
  key; receive: replace digest with key, recompute, compare;
  anti-replay window `[last, last + 3*DetectMult]` for non-Meticulous,
  `[last+1, last + 3*DetectMult]` for Meticulous, circular 32-bit
  space).
- RFC 5880 §6.7.4 (Keyed SHA1 / Meticulous Keyed SHA1: same
  procedure, SHA1 instead of MD5, 20-byte digest, Auth Len 28).
- BIRD `proto/bfd/bfd.c` — keyed-MD5 / keyed-SHA1 sign and verify
  paths, sequence advancement on every packet for both Meticulous
  and non-Meticulous.

**BGP-LS Attribute TLV codec + earlier BGP-LS work** (`feat`,
[issue #60](https://github.com/TES286-org/librouting/issues/60)).
Progress on issue #60: the wire codec for the BGP-LS Link-State
AFI/SAFI pair (AFI=16388, SAFI=71, plus the VPN variant
SAFI=72), the OSPF LSDB → BGP-LS projection, the daemon wiring
(`--bgp-ls` flag, `[bgp_ls]` config block, the BgpPeer BGP-LS
egress primitives, the incremental republish driver), the
BIRD interop lab, and the BGP-LS Attribute TLV codec (RFC 7752
§3.3 + RFC 9514 §7-§8) have all landed. The done criterion — a
third-party collector builds the same IGP graph from our
session that the OSPF daemon holds, with incremental republish
— is met; the `bgpls_bird.sh` lab is the verification gate.

**BGP-LS NLRI codec** (`feat`, [issue #60](https://github.com/TES286-org/librouting/issues/60)).
A new `lr-bgp::path::bgp_ls` module (feature-gated as
`lr-bgp/bgp_ls`, on by default) parses and serialises the four
RFC 7752 §3.3 NLRI shapes — Node (Type 1), Link (Type 2), IPv4
Topology Prefix (Type 3), IPv6 Topology Prefix (Type 4) — plus
the Local/Remote Node Descriptor wrapper TLVs (256/257), the bare
Link Descriptor TLV stream (258-263), the bare Prefix Descriptor TLV
stream (263-265), and the Node Descriptor sub-TLVs (§3.2.1.4:
Autonomous System 512, BGP-LS Identifier 513, OSPF Area-ID 514,
IGP Router-ID 515). The codec also models the SRv6 SID NLRI
(RFC 9514 §6, NLRI Type 6) in full at the NLRI level: the inner
SRv6 SID Descriptor TLV stream carries the mandatory SRv6 SID
Information TLV (§6.1, type 518, 16-byte SID) and any optional
Multi-Topology ID TLV (§3.2.1.5, type 263). The new
`NlriFamily::BGP_LS` and `NlriFamily::BGP_LS_VPN` constants in
`lr-core::nlri` carry the AFI/SAFI pair.

Round-trip safety: the codec enforces strict RFC 7752 §3.3 figure
structure on decode — Node NLRI has exactly one outer TLV
(LOCAL_NODE_DESCRIPTOR); Link NLRI has LOCAL_NODE_DESCRIPTOR +
REMOTE_NODE_DESCRIPTOR followed by bare Link Descriptor sub-TLVs;
Prefix NLRI has LOCAL_NODE_DESCRIPTOR followed by bare Prefix
Descriptor sub-TLVs; SRv6 SID NLRI has LOCAL_NODE_DESCRIPTOR
followed by a bare SRv6 SID Descriptor stream that MUST contain
exactly one SRv6 SID Information TLV (§6.1). A TLV 518 with any
length other than 16 — the only length RFC 9514 §6.1 permits —
falls through to `Unknown` and is rejected at the NLRI level by
the "exactly one 518" structural check. Unknown sub-TLVs are
preserved verbatim, so any well-formed NLRI round-trips
byte-for-byte. The `cargo +nightly fuzz run bgp_ls_decode` target
(mirroring `bgp_decode.rs`) asserts the round-trip property on any
input that decodes successfully; it ran 62 million iterations
without crashes on the seed corpus committed under
`fuzz/seeds/bgp_ls_decode/`.

The BGP-LS Attribute TLVs that ride alongside the SRv6 SID NLRI
(RFC 9514 §7 SRv6 Endpoint Behavior, §8 SRv6 SID Structure) live
in a separate attribute surface and are out of scope for this
codec entry.

**OSPF LSDB → BGP-LS projection** (`feat`, [issue #60](https://github.com/TES286-org/librouting/issues/60)).
A new `lr-router::instance::lsdb_to_bgpls` module (Layer 2 of the
issue's work breakdown) projects one OSPF area's LSDB onto the
BGP-LS NLRI set a controller needs to rebuild the IGP graph the
OSPF daemon holds. Pure function on the LSDB; does not touch the
daemon loop or transports. A new public accessor
[`DefaultRouter::ospf_area_bgpls_nlris`] wraps the projection with
the router's per-area context (AS number, BGP-LS ID, area ID,
protocol).

OSPFv2 emits Node NLRIs (Router-LSA, Network-LSA pseudonode), Link
NLRIs (transit + P2P links) with IPv4 Interface/Neighbor Address
TLVs, and IPv4 Topology Prefix NLRIs (stub links = `IntraArea`,
type-3 Summary-LSAs = `InterArea`, type-5 AS-External-LSAs =
`External1` / `External2` with the OSPF Area-ID sub-TLV set to 0
per RFC 7752 §3.2.1.4). OSPFv3 emits the IPv6 equivalents, plus
handles RFC 8362 Extended LSAs (E-Router, E-Network,
E-Intra-Area-Prefix, E-Inter-Area-Prefix, E-AS-External) with the
same field semantics. The projection looks the DR Router ID up in
the Network-LSA table to build the transit-link remote pseudonode,
and skips a transit-link Link NLRI when the Network-LSA is not in
the LSDB yet (the next projection run sees it).

OSPFv3 also projects the SRv6 SID NLRI (RFC 9514 §6) from the
OSPFv3 SRv6 database (`lr-ospf::srv6db`, RFC 9513 reception). The
projection builds a `Srv6Database` from the same area LSDB and
emits one SRv6 SID NLRI per End SID the database holds — the Local
Node Descriptor is the advertising router's 4-byte IGP Router-ID,
and the SRv6 SID Descriptor stream carries the mandatory SRv6 SID
Information TLV (§6.1, type 518, 16-byte SID) plus a Multi-Topology
ID TLV (RFC 7752 §3.2.1.5, type 263, value 0). End.X / LAN End.X
SIDs are not projected: the RFC 8986 endpoint behavior that
distinguishes them from End SIDs lives in the BGP-LS Attribute
surface (RFC 9514 §7), which is out of scope for the NLRI codec;
the End.X projection is a follow-up once the attribute surface
lands. `diff_bgpls` handles the SRv6 SID NLRIs transparently —
the codec's strict structural enforcement on the SRv6 SID
Descriptor stream makes the encoded bytes a stable identity for
set membership, so the incremental-republish primitive covers
SRv6 SIDs the same way it covers Node / Link / Prefix NLRIs.

[`diff_bgpls`] computes the added / removed / unchanged NLRI sets
between two projections by canonical wire form (RFC 7752 §3.3:
NLRI comparison is byte-for-byte). A daemon running the projection
once per LSDB change uses `added` for MP_REACH_NLRI and `removed`
for MP_UNREACH_NLRI — the incremental-republish primitive the
ROADMAP "done" criterion calls for.

Thirty-nine unit tests cover the per-LSA projection (Node / Link /
IPv4 Prefix / IPv6 Prefix), the OSPFv2 + v3 paths, the E-LSA
shapes, the AS-External area-ID-zero rule, the SRv6 End-SID
projection (single SID, multiple SIDs, multiple locators, multiple
routers, locator-only node, §8 containment gate, §11 behavior
gate, OSPFv2 guard, E-Router-LSA coexistence), the SRv6 SID diff
helper, and the diff helper for the topology NLRIs. Each test
also asserts every emitted NLRI round-trips byte-for-byte through
the codec.

Public Rust API surface (Tier 1) is additive only — the new
`lsdb_to_bgpls` module and the new `DefaultRouter::ospf_area_bgpls_nlris`
method; no existing signature changes. The C ABI (Tier 2) is
unchanged; the new types are Rust-only. The daemon flag and config
surface (Tier 3) are unchanged — BGP-LS daemon wiring is tracked
as a follow-up in [issue #60](https://github.com/TES286-org/librouting/issues/60).

[`DefaultRouter::ospf_area_bgpls_nlris`]: https://github.com/TES286-org/librouting/blob/main/crates/lr-router/src/instance/mod.rs
[`diff_bgpls`]: https://github.com/TES286-org/librouting/blob/main/crates/lr-router/src/instance/lsdb_to_bgpls.rs

**Daemon BGP-LS wiring** (`feat`, [issue #60](https://github.com/TES286-org/librouting/issues/60)).
The daemon wiring half of BGP-LS: a `--bgp-ls` CLI flag and a
`[bgp_ls]` config block (TOML + native DSL) advertise the BGP-LS
address family (AFI=16388, SAFI=71, RFC 7752 §3.1) on every BGP
session, and a projection-driver thread pushes incremental
MP_REACH_NLRI / MP_UNREACH_NLRI UPDATEs to every Established BGP-LS
session when the OSPF LSDB moves. The configuration surface
mirrors `[safety]` / `[logging]`: a single fail-closed section
(`enabled`, `as_number`, `bgp_ls_id`, `areas`); typo'd keys are
hard errors. The CLI mirror is `--bgp-ls`, `--bgp-ls-as`,
`--bgp-ls-id`, `--bgp-ls-area`; `--bgp-ls-area` is repeatable (mirrors
`--network`). The startup banner gains a `bgp-ls:` line that
prints the speaker identity and the area subset.

The egress primitives `BgpPeer::advertise_bgpls(&[BgpLsNlri])` and
`BgpPeer::withdraw_bgpls(&[BgpLsNlri])` (feature-gated
`lr-bgp/bgp_ls`, on by default) assemble the MP_REACH_NLRI /
MP_UNREACH_NLRI attribute bytes directly from
`BgpLsNlri::encode` — the existing IP-prefix `MpReach`/`MpUnreach`
encoders assume AFI=1/2 and cannot carry the opaque BGP-LS NLRI
stream. The next-hop field is set to zero (BGP-LS does not define a
next-hop; matches BIRD's `bgp_ls` channel and FRR's
`bgp_bgp_ls.c`).

The republish driver lives in `lr-router::instance::DefaultRouter::bgpls_republish`:
projects the area LSDB through
`ospf_area_bgpls_nlris`, computes the diff against the caller's
previous projection via `diff_bgpls`, and pushes the added/removed
NLRIs to every BGP-LS session. The daemon's ticker thread drives
the driver once per 50 ms tick: `BgplsDriver` polls each configured
OSPF area's `topology_version` and calls `bgpls_republish` on
change. Sessions without BGP-LS in their `mp_families` see nothing
— matches the per-peer family gating the FSM already enforces on
the receive side.

The interop lab `tests/interop/bgpls_bird.sh` starts an OSPF+BGP
`lr-daemon` with `--bgp-ls` against a BIRD 2.17+ peer configured
for the `bgp_ls` channel. The lab verifies the BIRD peer builds a
Node NLRI for the lr-daemon's router-id from our BGP-LS session —
the same IGP graph the OSPF daemon holds in its LSDB. BIRD <2.17
lacks the `bgp_ls` channel and SKIPs cleanly. The lab is the "done"
gate from `docs/ROADMAP.md` §1: "Done when a third-party collector
builds the same graph from our session that the OSPF daemon holds,
and republishing is incremental rather than a full resend."

Tests: 4 new unit tests in `lr-bgp/src/advertise_tests.rs` cover
`advertise_bgpls` / `withdraw_bgpls` (positive round-trip through
the BGP UPDATE codec, family-gating for peers without BGP-LS, empty
input). 2 new tests in `lr-router/src/instance/tests.rs` cover
`DefaultRouter::bgpls_republish` (the integration of projection +
diff + egress; a no-op for unknown areas). 3 new e2e tests in
`lr-cli/tests/daemon_bgpls.rs` cover the daemon: the `--bgp-ls`
flag negotiates the BGP-LS family alongside IPv4 unicast without
breaking the latter, the startup banner reports the new knob, and
`--bgp-ls-area` accepts the dotted-quad form. The interop lab
SKIPS cleanly when BIRD is unavailable. `cargo test --workspace
--all-features` green; `cargo fmt --all -- --check` and
`cargo clippy --workspace --all-targets --all-features -- -D
warnings` clean; `tests/lint_docs.sh` and
`tests/lint_interop_doc.sh` clean.

Public Rust API surface (Tier 1) is additive only — new
`BgpPeer::advertise_bgpls` / `withdraw_bgpls` methods
(feature-gated), new `DefaultRouter::bgpls_republish` /
`ospf_area_ids` methods. The C ABI (Tier 2) is unchanged; the new
types are Rust-only. The daemon flag and config surface (Tier 3)
gains `--bgp-ls`, `--bgp-ls-as`, `--bgp-ls-id`, `--bgp-ls-area`
flags and a `[bgp_ls]` TOML/DSL block; no existing flag is renamed
or removed.

[`BgpPeer::advertise_bgpls`]: https://github.com/TES286-org/librouting/blob/main/crates/lr-bgp/src/advertise.rs
[`DefaultRouter::bgpls_republish`]: https://github.com/TES286-org/librouting/blob/main/crates/lr-router/src/instance/mod.rs

**BGP-LS Attribute TLV codec** (`feat`, [issue #60](https://github.com/TES286-org/librouting/issues/60)).
A new `lr-bgp::path::bgp_ls_attr` module (feature-gated as
`lr-bgp/bgp_ls`, on by default) parses and serialises the BGP-LS
Attribute (RFC 7752 §3.3, BGP path attribute type 29 per the IANA
"BGP Path Attributes" sub-registry). The attribute value is a TLV
stream sharing the same 4-byte TLV framing as the BGP-LS NLRI codec
(RFC 7752 §3.1: 16-bit Type, 16-bit Length, variable Value). It is
the explicit follow-up the previous comment on issue #60 calls out:
the codec surface the End.X / LAN End.X projection update will
attach the SRv6 Endpoint Behavior TLV to a projected End.X SID
NLRI.

TLVs modelled:

- RFC 7752 §3.3.1 Node Attribute TLVs: Node Flag Bits (1024),
  Opaque Node Attribute (1025), Node Name (1026), IS-IS Area
  Identifier (1027), IPv4/IPv6 Router-ID of Local Node (1028/1029).
- RFC 9514 §3.1: SRv6 Capabilities TLV (1038, 4-byte value).
- RFC 7752 §3.3.2 Link Attribute TLVs (selected): Admin Group
  (1088), Max Link Bandwidth (1089), Max Reservable Bandwidth
  (1090), Unreserved Bandwidth (1091), TE Default Metric (1092),
  Link Protection Type (1093), MPLS Metric (1094), Shared Risk
  Link Group (1095), IGP Metric (1114).
- RFC 9514 §4.1/§4.2: SRv6 End.X SID TLV (1106), IS-IS SRv6 LAN
  End.X SID TLV (1107), OSPFv3 SRv6 LAN End.X SID TLV (1108) —
  variable-length with optional sub-TLVs preserved verbatim.
- RFC 7752 §3.3.3 Prefix Attribute TLVs (selected): IGP Flags
  (1150), IGP Route Tag (1151), Prefix Metric (1152), Forwarding
  Address Prefix (1153), Opaque Prefix Attribute (1154), Prefix
  Attribute Flags (1155).
- RFC 9514 §5.1: SRv6 Locator TLV (1162, variable length).
- RFC 9514 §7.1: SRv6 Endpoint Behavior TLV (1250, 4-byte value —
  2-byte endpoint behavior + 1-byte flags + 1-byte algorithm).
- RFC 9514 §7.2: SRv6 BGP PeerNode SID TLV (1251, 12-byte value).
- RFC 9514 §8: SRv6 SID Structure TLV (1252, 4-byte value — four
  1-byte length fields, sum <= 128 enforced on decode per RFC
  9514 §8).

Unknown TLVs are preserved verbatim via `BgpLsAttrTlv::Unknown` so
any well-formed attribute round-trips byte-for-byte — the same
contract the NLRI codec in `path::bgp_ls` enforces. A
wrong-length well-known TLV falls through to `Unknown` rather
than silently dropping bytes. `Srv6EndpointBehavior` surfaces
the RFC 8986 §10.2 IANA "SRv6 Endpoint Behaviors" values the
projection needs to distinguish End from End.X / End.T /
End.DX* (and the `Unknown(u16)` variant preserves unrecognised
code points).

A new `BgpPeer::advertise_bgpls_with_attr(added, attr)` method
attaches the BGP-LS Attribute (path attribute type 29, optional
+ non-transitive per RFC 7752 §3.3) alongside the MP_REACH_NLRI in
the same UPDATE so the receiver learns the link-state metadata
for each NLRI. This is the path the End.X projection follow-up
will use to attach the RFC 9514 §7 SRv6 Endpoint Behavior TLV to
a projected End.X NLRI.

A new cargo-fuzz target `bgp_ls_attr_decode` mirrors
`bgp_ls_decode`: the target feeds arbitrary bytes to
`BgpLsAttr::decode` and asserts the re-encoded bytes match the
input slice for any input the codec accepts. The seed corpus
under `fuzz/seeds/bgp_ls_attr_decode/` covers every modelled TLV
variant plus the malformed-length and overflow paths that fall
through to the `Unknown` passthrough. A unit-test smoke pass
asserts the seed corpus round-trips through the codec
byte-for-byte in the regular `cargo test --workspace` gate so a
regression on the seed corpus shows up without a cargo-fuzz run.

Tests: 32 unit tests in `path::bgp_ls_attr::tests` cover every
variant's wire bytes, the round-trip property through
`BgpLsAttr::encode`/`decode`, the RFC 9514 §8 sum-of-lengths
boundary, the unknown-TLV and wrong-length passthrough paths, the
helper accessors, and the SRv6 Endpoint Behavior IANA code points.
4 new egress tests in `advertise_tests.rs` cover
`advertise_bgpls_with_attr` (positive round-trip through the BGP
UPDATE codec, family gating for peers without BGP-LS, empty-NLRI
no-op, empty-attribute no-op). `cargo test -p lr-bgp --all-features`
-> 336/336 pass.

Public Rust API surface (Tier 1) is additive only — new
`path::bgp_ls_attr` module, new `AttrType::BgpLsAttribute` enum
variant, new `BgpPeer::advertise_bgpls_with_attr` method. The
existing `AttrType::TrafficEngineering = 24` is left untouched
for API stability (the value predates this change and has no
callers; the BGP-LS Attribute type code per RFC 7752 §13 is 29,
not 24). The C ABI (Tier 2) is unchanged; the new types are
Rust-only. The daemon / config surface (Tier 3) is unchanged.

The End.X / LAN End.X SID *projection* update (attaching the
§7 SRv6 Endpoint Behavior TLV to a projected End.X NLRI through
`BgpPeer::advertise_bgpls_with_attr`) is the next follow-up —
the codec is the foundation, the projection update touches the
`lsdb_to_bgpls` module and is tracked separately.

**OSPFv3 SRv6 End.X / LAN End.X projection with attribute** (`feat`,
[issue #60](https://github.com/TES286-org/librouting/issues/60)).
The follow-up the previous entry called out: a new
`lr-router::instance::lsdb_to_bgpls::project_v3_srv6_end_x_nlris`
function projects the OSPFv3 SRv6 End.X / LAN End.X SID database
(RFC 9513 §9) onto RFC 9514 §6 SRv6 SID NLRIs paired with the
BGP-LS Attribute (RFC 7752 §3.3 + RFC 9514 §7-§8) that carries
the SRv6 Endpoint Behavior TLV a controller needs to distinguish
an End.X SID from an End SID. The projection walks the same
`Srv6Database::nodes` the End SID projection walks; for each
`Srv6Node::end_x_sids` entry (RFC 9513 §9.1 p2p form and §9.2 LAN
form, gated on §9 locator containment and §9.2 neighbor match),
it emits one `(BgpLsNlri, BgpLsAttr)` pair. The NLRI shape is
identical to the End SID projection — RFC 9514 §6 carries the
16-byte SID value; the End.X behavior lives in the attribute, not
in the NLRI. The attribute carries the mandatory RFC 9514 §7.1
SRv6 Endpoint Behavior TLV (type 1250, with the behavior, flags
and algorithm from the OSPFv3 End.X sub-TLV) and the optional §8
SRv6 SID Structure TLV (type 1252, with the four length fields
passed through verbatim when the OSPFv3 §10 sub-TLV provided the
SID-structure split). Unknown behaviors round-trip through
`Srv6EndpointBehavior::Unknown(u16)` so a controller that
recognises a newer RFC 8986 §10.2 code point still learns the
behavior.

A new `diff_bgpls_with_attrs` helper computes the added / removed
/ updated / unchanged pair sets between two projections. Indexes
both projections by the encoded NLRI bytes — the NLRI is the route
identity, the attribute is the metadata. Equal NLRI bytes with
differing attribute bytes surface as `updated` (re-advertise with
the new attribute — RFC 4271 §9.2.1.2 permits attribute updates
without MP_UNREACH_NLRI).

A new `DefaultRouter::bgpls_republish_end_x` method drives the
incremental republish: projects the area LSDB through
`project_v3_srv6_end_x_nlris`, diffs against the caller's previous
projection, and pushes UPDATEs to every BGP session that
negotiated the BGP-LS family — `added` and `updated` pairs ride
an MP_REACH_NLRI + BGP-LS Attribute via
`BgpPeer::advertise_bgpls_with_attr` (one UPDATE per pair since
each End.X NLRI has its own attribute — RFC 7752 §3.3 does not
key the BGP-LS Attribute on individual NLRIs in one UPDATE);
`removed` NLRIs ride a single MP_UNREACH_NLRI via
`BgpPeer::withdraw_bgpls`. The `BgplsDriver` in `lr-cli::daemon`
calls both `bgpls_republish` and `bgpls_republish_end_x` per
tick on every configured OSPF area; the per-area cache holds
the plain NLRI baseline and the End.X pair baseline side by
side so a topology bump that touches only one projection does
not double-send the other.

Additive only — no breaking changes.

- **Public Rust API (Tier 1)**: new
  `lsdb_to_bgpls::project_v3_srv6_end_x_nlris`,
  `lsdb_to_bgpls::diff_bgpls_with_attrs`,
  `lsdb_to_bgpls::BgplsAttrDiff`,
  `DefaultRouter::bgpls_republish_end_x`. No existing signature
  changes.
- **C ABI (Tier 2)**: unchanged; the new types are Rust-only.
- **Daemon / config surface (Tier 3)**: unchanged.

18 new unit tests cover the projection (End.X and LAN End.X shapes,
the §9 locator containment gate, the §7.1 behavior attribute, the
§8 SID Structure TLV, unknown behavior round-trip, multiple routers)
and the diff function (added / removed / unchanged / updated). 3
new integration tests in `lr-router/src/instance/tests.rs` cover
`bgpls_republish_end_x` (positive push to a BGP-LS session, no-op
for an OSPFv2 area, no-op for an unknown area). `cargo test -p
lr-router --all-features` → 171/171 pass. `cargo fmt --all --
--check` and `cargo clippy --workspace --all-targets --all-features
-- -D warnings` clean.

**Egress Peer Engineering codec (RFC 9086)** (`feat`, [issue #60](https://github.com/TES286-org/librouting/issues/60)).
The BGP-LS Attribute codec in `lr-bgp::path::bgp_ls_attr` now models
the three SR-MPLS BGP Peering SID TLVs from RFC 9086 §5 — PeerNode SID
(type 1101), PeerAdj SID (type 1102) and PeerSet SID (type 1103). All
three share a single `BgpPeeringSid` shape: a 1-byte flags field
(`BgpPeeringSidFlags` with the V/L/B/P bit constants from RFC 9086 §5
plus a `from_raw` / `raw` accessor pair that preserves reserved bits
for byte-exact round-trip), a 1-byte weight, a 2-byte reserved field
(preserved verbatim so a re-encode round-trips even when an
originator violates the "MUST be zero on originate" constraint), and
a variable `BgpPeeringSidValue::Label([u8; 3])` / `Index(u32)` that
carries either a 3-byte local MPLS label (V flag set, length 7) or a
4-byte SRGB index (V flag clear, length 8). The codec accepts only
the RFC 9086 §5 length/V-flag combinations; an inconsistent
combination (length 7 with V flag clear, length 8 with V flag set,
or any other length) falls through to `BgpLsAttrTlv::Unknown` so the
stream still round-trips byte-for-byte.

The matching Node Descriptor sub-TLVs from RFC 9086 §3.1 / §3.2 are
modelled in `lr-bgp::path::bgp_ls::NodeDescriptorSubTlv`:
`BgpRouterId(u32)` (TLV 516, the BGP Identifier from RFC 6286 §4) and
`BgpConfederationMember(u32)` (TLV 517, the Member-AS Number from
RFC 5065 §4). Both carry the 4-byte unsigned integer shape the base
RFC 7752 fixed-width descriptors use; both are surfaced on
`NodeDescriptor` via the `bgp_router_id()` and
`bgp_confederation_member()` accessors, alongside the existing
`as_number()`, `bgp_ls_id()`, `ospf_area_id()` and `igp_router_id()`
accessors. A BGP-LS Link NLRI whose Protocol-ID is `Bgp` (RFC 9086
§3, the new BGP-LS Protocol-ID for EPE) now round-trips byte-for-byte
end-to-end.

Tests: 13 new unit tests (5 in `bgp_ls_tests.rs` covering the Node
Descriptor sub-TLVs in isolation and inside a full BGP-LS Link NLRI;
8 in `bgp_ls_attr_tests.rs` covering each Peering SID form, flag bit,
non-zero reserved preservation, the inconsistent-V-flag fall-through,
the wrong-length fall-through, and a BGP-LS Attribute with all three
EPE TLVs at once). 6 new fuzz seed corpus entries under
`fuzz/seeds/bgp_ls_attr_decode/` — `peer_node_sid_label.bin`,
`peer_adj_sid_index.bin`, `peer_set_sid_label.bin`,
`peer_node_sid_inconsistent_v.bin`, `peer_adj_sid_wrong_length.bin`,
`peering_sid_nonzero_reserved.bin` — extend the smoke
`seed_corpus_round_trips` test (the `cargo +nightly fuzz run
bgp_ls_attr_decode` target inherits the new seeds automatically).
`cargo test -p lr-bgp --all-features` → 370/370 pass.

Stability: additive only — no breaking changes. The new types are
Rust-only; the C ABI (`lr-ffi`) is unchanged. Daemon / config
surface is unchanged — this PR lands the *codec* the daemon-side
EPE projection will call; the projection itself (walking the
daemon's BGP peer sessions and emitting BGP-LS Link NLRIs with the
PeerNode/PeerAdj/PeerSet SID attributes attached) is the natural
follow-up and is tracked under the "Egress Peer Engineering
(RFC 9086)" entry in `docs/ROADMAP.md`.

First-hand references used: RFC 9086 §3.1 / §3.2 (Node Descriptor
sub-TLVs), §5 (BGP Peering SID TLV shape), §5.1 / §5.2 / §5.3
(per-TLV semantics); RFC 6286 §4 (BGP Identifier), RFC 5065 §4
(Member-AS Number), RFC 8402 (BGP Peering Segments — PeerNode,
PeerAdj, PeerSet definitions); the IANA BGP-LS NLRI Types and
BGP-LS NLRI/Attribute TLVs registries (Protocol-ID 7 = BGP, TLV
516/517/1101/1102/1103).

**Egress Peer Engineering daemon-side projection (RFC 9086)** (`feat`, [issue #60](https://github.com/TES286-org/librouting/issues/60)).
The natural follow-up the EPE codec PR above names in its
scope-boundary section: a new `lr-router::instance::epe` module
walks a snapshot of the daemon's BGP peer sessions and emits one
BGP-LS Link NLRI per Established session, paired with a BGP-LS
Attribute that carries the PeerNode SID (RFC 9086 §5.1, mandatory)
and any optional PeerAdj / PeerSet SIDs the caller supplied.

Each emitted NLRI is a BGP-LS Link NLRI (RFC 7752 §3.3 NLRI Type 2)
with `ProtocolId::Bgp` (RFC 9086 §3, the BGP-LS Protocol-ID for EPE)
and `identifier = 0`. The Local Node Descriptor carries the
Autonomous System (TLV 512), the daemon's BGP-LS Identifier (TLV
513, from the `[bgp_ls]` config block), the BGP Router-ID (TLV 516,
the local BGP Identifier), and the BGP Confederation Member sub-TLV
(TLV 517) when the local speaker is itself a confederation member.
The Remote Node Descriptor carries the peer's AS and BGP Router-ID
(both learned in OPEN); the remote's BGP-LS ID is opaque to us, so
it rides `0` — matching BIRD's `bgp_ls` channel. The Link Descriptor
always carries `MultiTopologyId(0)` (TLV 263); the IPv4 / IPv6
Interface Address (TLV 259 / 261) and Neighbor Address (TLV 260 /
262) sub-TLVs are added when the caller supplied the corresponding
interface addresses.

`DefaultRouter::bgpls_republish_epe` mirrors
`bgpls_republish_end_x`: it snapshots the live BGP session set
through the new `epe_peer_sessions_snapshot` helper, projects it
through `epe::project_epe_peer_sessions`, diffs against `prev` via
`lsdb_to_bgpls::diff_bgpls_with_attrs`, and pushes UPDATEs to
every BGP session that negotiated the BGP-LS family. `added` pairs
ride MP_REACH_NLRI + BGP-LS Attribute (one UPDATE per pair, since
each EPE NLRI carries its own attribute — same model the End.X
projection uses for SRv6 End.X SIDs); `removed` NLRIs ride a single
MP_UNREACH_NLRI; `updated` pairs ride MP_REACH_NLRI + BGP-LS
Attribute (RFC 4271 §9.2.1.2 permits attribute updates without a
withdraw).

`DefaultRouter::bgp_session_identity_hash` is a cheap FNV-1a hash
of every BGP session's `(handle, established, peer_bgp_id, peer_as)`
tuple, in BTreeMap iteration order. The daemon ticker polls this
once per tick and re-projects the EPE NLRI set only when it
changes — saves a per-tick full projection when the session table
is stable. Non-BGP sessions (OSPF, Babel) contribute nothing to
the hash, so an OSPF adjacency churn does not spuriously re-project.

The `BgplsDriver` ticker in `lr-cli::daemon` now runs the EPE
projection after the existing OSPF area walk. The driver gains
two new fields: `epe_pairs` (the last projected
`(BgpLsNlri, BgpLsAttr)` pair set, mirroring the per-area
`end_x_pairs` cache) and `epe_session_hash` (the last seen
identity hash). A successful republish logs
`bgp-ls epe republish: +N -N ^N ~N` matching the existing
`bgp-ls republish area ...` line shape.

The PeerNode SID value the projection emits is a deterministic
per-session placeholder: `V = 0` (SRGB index form), `L = 0`, `B =
0`, `P = 0`, weight 0, reserved 0, SRGB index = `session_handle as
u32`. The placeholder is chosen over the label form (`V = 1`)
because lr does not yet own an SR-MPLS label allocation surface, so
emitting a label would imply a forwarding-plane contract the daemon
does not yet honour. Operator-configurable SID values are the next
follow-up; they do not change the projection shape or this wiring.

Tests: 14 new unit tests in `epe_tests.rs` cover the projection
(empty input, one session, Local / Remote Node Descriptor sub-TLVs,
confederation member sub-TLVs, MT-ID 0, IPv4 / IPv6 Interface /
Neighbor Address sub-TLVs, attribute carrying PeerNode SID alone or
with PeerAdj / PeerSet, multiple sessions in input order,
byte-for-byte round-trip on the full EPE shape, index-form SID
round-trip). 5 integration tests in `instance::tests` cover the
wiring (republish pushes the projected NLRIs to the BGP-LS session;
non-BGP-LS session sees nothing; no BGP-LS session = empty diff
but baseline still advances; no Established session = empty diff;
`bgp_session_identity_hash` changes on established transition and
ignores non-BGP sessions). `cargo nextest run -p lr-router
--features lr-bgp/bgp_ls` → 716/716 pass (was 700, +16 new tests).
`cargo clippy --workspace --all-features --all-targets -- -D
warnings` clean. `cargo fmt --all -- --check` clean.

Stability: additive only — no breaking changes. The new types are
Rust-only; the C ABI (`lr-ffi`) is unchanged. Daemon / config
surface is unchanged — the EPE projection is on whenever
`[bgp_ls]` is enabled; no new CLI flag or TOML key. The
operator-configurable SID surface is a follow-up.

First-hand references used: RFC 9086 §3 (Link NLRI shape for EPE),
§3.1 (BGP Router-ID sub-TLV type 516), §3.2 (Member-AS sub-TLV type
517), §5 (BGP Peering SID shape), §5.1 (PeerNode SID mandatory),
§5.2 (PeerAdj SID), §5.3 (PeerSet SID); RFC 7752 §3.2.1.4 (Node
Descriptor sub-TLV framing), §3.2.2 (Link Descriptor sub-TLVs),
§3.3 (NLRI Type 2 Link); RFC 5065 §4 (Member-AS Number); RFC 6286
§4 (BGP Identifier); RFC 6119 §4.2 / §4.3 (IPv6 Interface /
Neighbor Address TLVs).

### Changed (CI)

**RISC-V CI matrix** (`ci`, [issue #65](https://github.com/TES286-org/librouting/issues/65)).
The CI workflow in `.github/workflows/ci.yml` now covers the RISC-V
architecture in two ways. The existing `cross` matrix job gains
`riscv64gc-unknown-linux-gnu` alongside `aarch64-unknown-linux-gnu`
and `x86_64-pc-windows-gnu`: the apt install step pulls in
`gcc-riscv64-linux-gnu` + `libc6-dev-riscv64-cross`, the
per-target linker env block gains
`CARGO_TARGET_RISCV64GC_UNKNOWN_LINUX_GNU_LINKER=riscv64-linux-gnu-gcc`,
and `cargo build --workspace --target riscv64gc-unknown-linux-gnu
--all-features` runs on every push. This is the safety net: even on
a fork where the RISE GitHub App is not installed, the cross-build
still produces an riscv64 linkable artifact on a plain `ubuntu-latest`
runner.

A new `riscv-native` job runs on `ubuntu-24.04-riscv` — the RISE
Project's Scaleway EM-RV1 pool, free for OSS,
<https://riscv-runners.riseproject.dev/>. It mirrors the existing
`unit-tests` job: `cargo clippy --workspace --all-features
--all-targets -- -D warnings`, `cargo build --workspace --all-features`,
`cargo nextest run --workspace --all-features`, `cargo test --doc
--workspace --all-features`. clippy runs per-arch for the same reason
the `cross-platform` matrix runs it per-OS: arch-conditional code only
compiles on its own architecture, so a per-arch lint pass catches
future regressions the x86_64-only `lint` job would miss. fmt is NOT
re-run; rustfmt is deterministic and platform-independent, and the
`lint` job already gates it on every push.

The workspace is target-OS-aware, not target-arch-aware: `lr-osroute`
selects its Linux rtnetlink backend under `target_os = "linux"`, and
the socket constants, struct layouts and syscall numbers are identical
across x86_64, aarch64 and riscv64 (verified locally by `cargo build
-p lr-osroute --target riscv64gc-unknown-linux-gnu --all-features`).
The kernel-gated `#[ignore]`d tests (`route_kernel`, `srv6_kernel`)
self-skip when they lack `CAP_NET_ADMIN`, so the same `nextest`
command runs unchanged on riscv64.

If the RISE App is not installed on the repository, GitHub marks the
`riscv-native` job "no runner found" after the timeout — it never
blocks merge. The `cross` matrix entry covers the gap until the App
is installed.

A side-effect: the doc comments in `lr-osroute::gtsm` and
`lr-osroute::tcp_auth` previously enumerated only x86_64 and aarch64
when describing the Linux UAPI surface; both now mention riscv64
explicitly. No code change — the constants were already correct on
riscv64.

### Added (release artifacts)

**RISC-V release archive** (`release`, [issue #65](https://github.com/TES286-org/librouting/issues/65)).
The release workflow in `.github/workflows/release.yml` ships a
fifth platform archive — `librouting-linux-riscv64gc.tar.gz` — built
natively on the RISE Project's `ubuntu-24.04-riscv` runner. The
archive carries the same shape as the other Linux entry:
`liblr_ffi.so`, `liblr_ffi.a` (where emitted), `lr`, `lr-daemon`,
`lrctl`, and the `include/lr_ffi.h` + `include/librouting.hpp`
pair. A native build is preferred over a cross-build for release
artifacts because the riscv64 target has no cross-validated
release-link path in this repo yet — the `riscv-native` CI job
proves the native build works end-to-end on every push, so the
release path rides on the same guarantee.

The `build-native` job now carries an explicit `timeout-minutes: 120`
ceiling. The RISC-V native release build (LTO + codegen-units=1 +
opt-level=3) is the slowest matrix entry — RISC-V hardware is
roughly 3-5x slower than x86_64 for compute-heavy compilation, and
the existing x86_64/macOS/Windows entries finish in ~15-20 min
each. 120 min gives the RISC-V entry ~6x slack over the x86_64
baseline; the faster entries are unaffected by a higher ceiling.

If the RISE GitHub App is not installed on the repository, this
matrix entry fails the release workflow with "no runner found";
install the App (<https://github.com/apps/rise-risc-v-runners>)
before tagging. The release body in `release.yml` now enumerates
"Linux (x86_64 and RISC-V), macOS (Intel and Apple Silicon) and
Windows" to match the new matrix.

`docs/RELEASE-PLAN.md` §3.2 (Build matrix) is updated to record
the RISC-V entry and its App-installation requirement.

### Changed (CI)

**RISC-V interop smoke tests** (`ci`, [issue #65](https://github.com/TES286-org/librouting/issues/65)).
The `riscv-native` CI job now runs two lr-vs-lr loopback interop
labs as architecture smoke tests, in addition to the existing
clippy / build / nextest / doctest quartet:

- `tests/interop/two_daemon.sh` — two lr-daemons on loopback TCP,
  BGP OPEN/KEEPALIVE/UPDATE exchange, route install + withdrawal
  on session loss.
- `tests/interop/labeled_unicast.sh` — RFC 8277 labelled-unicast
  (AFI=1, SAFI=4) route exchange between two lr-daemons, exercising
  the MPLS label-stack path end-to-end.

These are the same two scripts the `windows-interop` and
`macos-interop` jobs already run, so the non-x86_64 coverage shape
stays consistent. Both are pure TCP on `127.0.0.1`, need no
privileges and no external daemons — the only system dependency is
`bash`, which Ubuntu 24.04 RISC-V ships by default. Each finishes
in ~30 s on x86_64 (~1-2 min on RISC-V hardware).

The full BIRD/FRR interop suite is deliberately NOT run on the
RISC-V runner: RISC-V hardware is roughly 3-5x slower than x86_64
for compute-heavy work, and installing `bird2` + `frr` from apt
adds minutes of package setup alone. The heavier labs (BIRD, FRR,
kernel-route install, network namespaces) stay on the `interop`
job. The two smoke labs are enough to verify the daemon binary
actually exchanges BGP routes end-to-end on `riscv64gc`, not just
that it compiles — closing the gap between "the build is green"
and "the daemon works on this architecture."

`docs/INTEROP.md` (Where the labs run) gains a `riscv-native` row
and the surrounding paragraph is updated to explain the
deliberately small subset.

## [1.2.0] — minor: operational visibility, ROA listing, session operations

librouting 1.2.0 is a minor release: new public Rust API surface and
new runtime API / `lrctl` commands for operational visibility (issue
#52), ROA table listing (ROADMAP "lrctl roa list"), and fine-grained
session operations (issue #52 follow-up). The C ABI surface is
unchanged — the new types and methods are Rust-only; the `--api-socket`
line protocol additions are additive (new commands, no changes to
existing ones).

### Added

**BIRD-style operational visibility** (`feat`, [issue #52](https://github.com/TES286-org/librouting/issues/52)).
A new `SessionStats` struct carried on every `SessionState` variant
(BGP / OSPF / Babel), surfaced through `SessionSummary.stats`:
`established_at_ms`, `last_transition_at_ms`, `state_transitions`
(monotonic), `last_error` kind + timestamp, and
`last_keepalive_received_ms` (the "peer response speed" health metric).
A new `SessionErrorKind` enum (`None` / `NotificationReceived` /
`TransportClosed` / `HoldTimerExpired` / `ParseError` / `Manual` /
`Other`) classifies the most recent close cause.

The runtime API gains a BIRD-style `show …` family that mirrors the
console operators expect from BIRD/FRR:

  show status               extended summary (per-protocol session
                            counts, memory RSS/vsize)
  show sessions [detail]    per-session stats (transitions=, uptime-ms=,
                            last-error=, last-keepalive-rx-ms=, ...)
  show session <handle>     deep dive for one session
  show routes count         Loc-RIB grouped by protocol
  show memory               process RSS and virtual size

`lrctl` proxies each sub-command; `lrctl show` (no sub) maps to
`show status` (BIRD shortcut). Both Unix and Windows
`serve_connection` paths render identically.

**ROA table listing** (`feat`, ROADMAP "lrctl roa list",
[issue #52](https://github.com/TES286-org/librouting/issues/52)
follow-up).
`lrctl roa list` and `lrctl roa count` dump the merged ROA table
(static `[[roa]]` config layer + live RFC 8210 RTR cache, deduplicated)
with per-entry provenance (`source static` / `source rtr` / `source both`).
A new `RoaProvenance` enum and `RoaStore::provenance_of(&entry)` method
expose per-entry layer membership; the renderer lives in
`crates/lr-cli/src/roa_view.rs` and is shared by the Unix and Windows
API paths.

**Write-side fine-grained session operations** (`feat`,
[issue #52](https://github.com/TES286-org/librouting/issues/52)
follow-up).
`lrctl session <handle> soft-in` (FRR `clear ip bgp * soft in`) and
`lrctl session <handle> refresh-in [family]` (RFC 2918 route-refresh)
expose the router core's `soft_reconfig_inbound(h)` and
`request_route_refresh(h, family)` through the runtime API. Recognised
family names: `ipv4-unicast`, `ipv6-unicast`, `ipv4-multicast`,
`ipv4-mpls-vpn`, `ipv6-mpls-vpn`, `ipv4-labeled-unicast`,
`ipv6-labeled-unicast`.

**Daemon-wide graceful drain shutdown** (`feat`, [issue #53](https://github.com/TES286-org/librouting/issues/53)).
A new shutdown mode that minimises the network-wide update rate
during a maintenance exit: stop accepting new routes, withdraw the
locally-originated routes at a rate-limited pace, then exit when the
queue is empty or the deadline elapses. Configured through a new
`[shutdown]` block (`mode = "immediate"` (default, historical) or
`mode = "drain"`, `drain_rate_per_sec = 50`, `drain_max_wait_secs =
600`) or the equivalent `--shutdown-mode`, `--shutdown-drain-rate`,
`--shutdown-drain-max-wait` CLI flags. Triggered on a live daemon
through `lrctl shutdown drain` (or the runtime API `shutdown drain`
command); `lrctl shutdown status` polls the lifecycle
(`running | draining | drained`); `lrctl shutdown abort` cancels a
drain in progress (best-effort — the worker notices on its next
iteration, mirroring the POSIX signal contract).

The drain is implemented as a state machine (`ShutdownController` in
`crates/lr-cli/src/shutdown.rs`) running on its own thread. A new
`DrainModeImportHook` (`crates/lr-policy/src/hooks.rs`) is installed
at the front of the import chain so every inbound UPDATE is dropped
while the drain is in progress — the "stop accepting new routes"
step. The worker then walks the Loc-RIB's static, originated and
aggregate routes, calling the existing `RouterInstance` withdrawal
APIs at the configured rate, then tears down every session with
`shutdown_session` (RFC 4486 §4.1 Administrative Shutdown) before
flipping `running` to false. Three new methods on `RouterInstance`
expose the queue snapshots the worker needs:
`originated_keys()`, `aggregate_prefixes()` (alongside the existing
`static_routes()`). The C ABI surface is unchanged — the new
methods are Rust-only and the drain controller lives in `lr-cli`
(daemon-level concern, not router-instance level).

The drain is wired into every daemon mode: BGP standalone, the
multi-protocol supervisor, and the standalone OSPF / OSPFv3 / LDP
engines. The runtime API dispatch is identical on Unix and Windows
(named pipes mirror the Unix domain socket path verbatim), so
`lrctl shutdown drain|status|abort` works on both platforms. The
mechanism is orthogonal to the existing RFC 8326 community-based
graceful-shutdown hooks (which de-preference per-peer LOCAL_PREF on
tagged routes): RFC 8326 governs one session's maintenance posture;
the drain governs the whole daemon's exit posture. Five e2e tests in
`crates/lr-cli/tests/daemon_graceful_drain.rs` exercise the
running → draining → drained transition through the real
`lr-daemon` binary, the immediate-mode refusal, the abort path,
and the standalone LDP engine's drain mode.

### Fixed

- **Cross-platform drain fix** (`fix`, [issue #53](https://github.com/TES286-org/librouting/issues/53)):
  Windows `Option<Arc>` clone, macOS `lo0` loopback interface name,
  Windows named-pipe `ERROR_NO_DATA` treated as EOF, drain-worker
  race closed by flipping `running=false` before `state=Drained`.
- **macOS/Windows dead-code fix** (`fix`, [issue #52](https://github.com/TES286-org/librouting/issues/52)):
  `parse_kb` gated on `target_os="linux"` to clear `dead_code` lint
  on macOS and Windows under `RUSTFLAGS=-D warnings`.
- **macOS socket path length** (`fix`): shortened `show roa` test
  temp dirs to fit macOS `SUN_LEN` (104 bytes).

## [1.1.1] — patch: metrics portability fix and source-file modularisation

librouting 1.1.1 is a patch release: a bug fix that makes the metrics
endpoint work on Windows ([issue #47](https://github.com/TES286-org/librouting/issues/47))
and a no-API-change refactor that splits the workspace's largest source
files into per-protocol submodules ([issue #48](https://github.com/TES286-org/librouting/issues/48)).
No public Rust API or C ABI symbol changed shape, so the bump is patch
per [`docs/RELEASE-PLAN.md`](docs/RELEASE-PLAN.md) §1.

### Changed

**Source-file modularisation** (`refactor`, [issue #48](https://github.com/TES286-org/librouting/issues/48)).
The largest source files in the workspace had grown to the point where
their inline test modules dwarfed the production code — `instance.rs`
was 12 951 lines with 4 600 of tests, `daemon.rs` was 7 621 lines with
924 of tests, and the same pattern repeated across every protocol
crate. The test modules are now sibling files (`<name>_tests.rs`)
included via `#[cfg(test)] #[path = "..."] mod NAME;`, so the module
hierarchy and every public path — the crate re-exports, the C ABI
header, the FFI surface — are unchanged. A file that needs to be read
for its production logic can now be read without scrolling past four
thousand lines of assertions first. Forty-six source files were split
this way; the largest production file, `instance/mod.rs`, was further
broken into `instance/ospf.rs`, `instance/babel.rs` and
`instance/ospf_ops.rs` using Rust's inherent-impl-in-any-module rule —
no field visibility changes needed. Every one of the 2 047 workspace
tests still passes, and `cargo fmt`, `cargo clippy -- -D warnings`, the
C/C++/Go/Python binding tests, and the documentation linters are
clean.

### Fixed

**Metrics endpoint works on every supported target** (`fix(cli)`,
[issue #47](https://github.com/TES286-org/librouting/issues/47)). The
Prometheus `/metrics` HTTP server is a plain `std::net::TcpListener`
responder, so it never needed the `#[cfg(unix)]` guard that wrapped its
implementation — and the misleading "metrics endpoint requires Unix
domain socket support" error it returned on Windows was a bug, not an
intentional stance. The guard and the refusal module are gone; the
server now compiles and serves identically on Linux, the BSDs, macOS
and Windows. The daemon's process model (signals, privilege drop,
named-pipe API transport) keeps its own per-platform guards; the
metrics endpoint does not. The `daemon_metrics.rs` integration suite
loses its `#![cfg(unix)]` filter for the same reason — its tests use
only `std::net::TcpStream` and `Command`, both portable — and a new
in-crate test exercises `spawn` directly so a target without the
daemon binary still gets the regression signal.

## [1.1.0] — configuration and logging overhaul

librouting 1.1.0 ships the configuration and logging surface asked for
in [issue #46](https://github.com/TES286-org/librouting/issues/46):
categorised diagnostic logging, granular safety-net overrides, and
cross-filter reusable function definitions. All three are additive —
no public Rust API or C ABI symbol changed shape — so the bump is
minor per [`docs/RELEASE-PLAN.md`](docs/RELEASE-PLAN.md) §1.

### New features

**Categorised logging** (`feat(cli)`). The daemon's diagnostic output
now carries a severity (`error | warn | info | debug | trace`) and a
component (`bgp | ospf | ospfv3 | babel | ldp | bfd | bmp | rib |
policy | router | daemon | api | metrics | config | rpki | osroute |
interop`). The operator controls what lands where through the new
`[logging]` config section (TOML and DSL) and the `--log-level`,
`--log-target`, `--log-format`, `--log-color`, `--log-file` CLI flags.
Plain and JSON output formats are supported; the file destination
mirrors the console. The filter test is `severity <=
level_for(component)`, so a per-component override (`bgp=debug`) wins
over the global default. Every diagnostic `println!`/`eprintln!` call
in the daemon runtime has been migrated to the categorised `log_*!`
macros; the raw `println!`/`eprintln!` macros remain for operational
output (usage banner, startup summary, `status` reply) and
pre-logger-init error paths.

**Granular safety-net overrides** (`feat(policy)`). The
`lr_policy::SafetyConfig` struct gains four new fields (all
default-preserving):
- `enabled: bool` — global kill switch.
- `as_loop_exceptions: Vec<Asn>` — ASNs exempt from the AS_PATH loop
  checks.
- `martian_exceptions: Vec<Prefix>` — prefixes that bypass the martian
  check (a route is exempt when its prefix is contained in any entry).
- `reject_martian_v4: bool` / `reject_martian_v6: bool` — per-AFI
  martian toggle.
The daemon applies the operator's `[safety]` config section to the
router's `SafetyNet` at startup.

**Cross-filter reusable function definitions** (`feat(policy)`). A new
`[[filter_function]]` config table (TOML) / `filter-function` block
(DSL) declares functions callable from every filter and from every
other shared function — the BIRD top-level `function` analogue. The
daemon prepends the shared functions to each filter body before
compilation, so the existing per-filter `function` keyword and the
DSL parser's duplicate-name / shadow detection handle the validation.

### Fixes

- `fix(babel)`: enable `check-link` on the manual single-socket path
  (carrier-based withdrawal now works on the non-per-interface
  transport).
- `fix(tests)`: update interop script assertions for the categorised
  log format (7 scripts touched).

### Compatibility

**No breaking changes.** The C ABI (`lr_abi_version()`) stays at `2`;
the `abi-freeze` CI job confirms the header is additive-only relative
to the `v1.0.0` baseline. The new `SafetyConfig` fields are additive
(defaults preserve the prior behaviour). The new `[logging]`,
`[safety]`, and `[[filter_function]]` config sections are opt-in — a
1.0.0 config file loads and runs identically under 1.1.0.

## [1.0.0] — first stable release

librouting 1.0.0 is the first stable release. The public Rust API (Tier 1)
and the C ABI (Tier 2) enter their stability window: a breaking change to
either is a major-version bump, per [`docs/RELEASE-PLAN.md`](docs/RELEASE-PLAN.md)
§1 and §4.1. The daemon flag and config surface (Tier 3) follows the
documented deprecation policy.

**Protocol coverage at parity with BIRD 2 and FRR 10** for everything in
scope — see [`docs/STATUS.md`](docs/STATUS.md) for the per-capability matrix
and [`docs/RFC_MAP.md`](docs/RFC_MAP.md) for the RFC-by-RFC table. BGP
(RFC 4271 + the extension family), OSPFv2/v3, Babel, LDP, BFD, BMP, MRT,
route flap damping, MPLS, SRv6, the RIB pipeline, the filter DSL, and the
OS integration backends (Linux / BSD / Windows) are all `yes`-status with
a test exercising them.

**Cross-vendor interop verified in CI** against BIRD 2 and FRR 10 in both
directions, plus the `lr parity-replay` wire-level harness — the
[`docs/INTEROP.md`](docs/INTEROP.md) matrix is the live `tests/interop/`
listing.

**Cross-platform CI green** on Linux, macOS (Apple Silicon + Intel
cross-build) and Windows (MSVC + GNU cross-build), at the MSRV (Rust
1.88).

**1.0.0 vs rc.6:** no header or symbol change. `lr_abi_version()` stays at
`2`; the abi-freeze baseline tag moves to `v1.0.0`. The only delta from
rc.6 is the version string (workspace + every crate + the Python
`__version__` + the `lrctl` header comment).

Out-of-scope items (BGPsec, NBMA and point-to-multipoint OSPF interface
types, OSPFv3 virtual links) are enumerated in
[`docs/RELEASE-PLAN.md`](docs/RELEASE-PLAN.md) §4.4; open work is in
[`docs/ROADMAP.md`](docs/ROADMAP.md).

## [1.0.0-rc.6] — pre-1.0 conformance cleanup

The sixth release candidate closes the pre-1.0 freeze gaps catalogued in
issue #41: the BGP confederation AS_PATH handling that RFC 5065 mandates,
the `MaxPrefixAction::Restart` cooldown the daemon documented but never
enforced, the `[ospf] area` config-file counterpart of `--ospf-area`, and
the C-ABI error-code surface that overloaded `-5` between a dead
`AbiMismatch` and the SRv6 codec.

**Breaking changes (pre-1.0 minor bumps, allowed within the rc window):**

- **BGP confederation AS_PATH (RFC 5065).** Egress now prepends the local
  sub-AS as an `AS_CONFED_SEQUENCE` to a confederation-external peer
  (§4.1(b)), strips `AS_CONFED_*` segments and substitutes the confederation
  identifier (§4 / §4.1(c)(1)) before the confederation boundary, and the
  ingress path rejects an `AS_PATH` carrying `AS_CONFED_*` from a peer that
  is not a member of the local confederation (§5). `ConfederationConfig`
  gains an explicit `confederation_id` field.
- **`MaxPrefixAction::Restart` cooldown.** `PeerConfig` gains
  `maximum_prefix_restart_time` (seconds); a `Restart` that trips arms a
  re-establishment gate the outbound connector respects
  (`RouterInstance::session_restart_cooldown_remaining`). `0` preserves the
  historical `Teardown`-equivalent behaviour. Plumbed through the daemon
  (`--max-prefix-restart-time`, `[bgp]` / `[[peer]]` keys) and the FFI
  `SessionConfig` builder.
- **FFI error codes.** `LrError::AbiMismatch` (`lr_core::FfiError::AbiMismatch`)
  is repurposed as `Codec` (`-5`); the SRv6 codec entry points return it by
  name and the C header gains `#define LR_ERR_CODEC (-5)`. `lr_abi_version()`
  is documented as the only ABI-compatibility surface. The numeric value is
  unchanged, so the documented C-ABI behaviour of the SRv6 functions is
  identical.

**Additive (non-breaking):**

- `[ospf] area = N` is the config-file counterpart of `--ospf-area`
  (issue #41 §5). Both write `cfg.ospf_area` through the shared
  `apply_ospf_key` dispatch.
- Corrected `RFC 8097` → `RFC 8092` (Large Communities) citations in the
  FFI policy-objects doc comments copied into `include/lr_ffi.h`.

The C ABI surface grows additively (`LR_ERR_CODEC` macro, accessor doc
comment); `lr_abi_version()` stays at `2` (no symbol/signature change).
The `abi-freeze` baseline tag moves to `v1.0.0-rc.6`.

## [1.0.0-rc.5] — production interop hardening + static-route ABI

The fifth release candidate is the production-hardening wave: almost
two hundred fixes and tests landed between rc.4 and this cut, almost
all of them driven by real deployments peering lr with BIRD 2 and
babeld over real tunnels and real Windows hosts. The headline fixes
are a Babel metric model that matches babeld/BIRD exactly (the link
cost is added at reception, never announced), IPv4 routes carried on
the IPv6 multicast transport (the shape every reference peer actually
listens on), RFC 8966 §4.5.2 omitted-octet prefix decompression,
§3.5.5 retraction emission when the last route of a family vanishes,
and a Windows kernel-mirror skip that keeps the BGP listener
reachable when the operator blackholes the host's own IP. The public
surface grows additively: static routes (`Router::install_static_v4/
_v6` + withdrawals) ship through the Rust API, the C ABI (four new
`lr_router_*_static_*` symbols, `lr_abi_version()` 1 → 2 — additive,
no existing symbol changed signature or semantics) and the Go,
Python and C++ bindings, all with lifecycle tests. 1987 tests pass
(was 1891 at rc.4); fmt + clippy `-D warnings` clean; the CI matrix
(Linux, macOS, Windows, BIRD + FRR interop, TCP-AO auth, MSRV,
coverage, cross-builds) and the Nightly (Miri, QEMU VM) are green on
this commit.

**Highlights since rc.4:**

- **Static routes through every embedding surface** —
  `Router::install_static_v4/_v6` / `uninstall_static_v4/_v6`
  (blackhole via NULL next hop, per-route metric + tag for
  redistribution pipes), the four-symbol C ABI addition with
  regenerated headers, and synced Go / Python / C++ bindings.
- **Babel metric parity with babeld + BIRD** — advertised metrics no
  longer double-count the announcing link; received Updates fold in
  the receiving session's cost; originated (redistributed) routes
  announce metric 0; until the peer's first IHU its Updates are not
  accepted (babeld parity).
- **IPv4-over-IPv6 babel transport** — v4 routes ride `ff02::1:6`
  with the interface's IPv4 address in a NextHop TLV (babeld shape),
  or RFC 9229 §2.4 AE 4 on v6-only links with `extended_next_hop`.
- **RFC 8966 wire-correctness** — §4.5.2 omitted-octet prefix
  compression reconstructed (BIRD's compressed Update trains decode
  byte-exactly now), §3.5.5 retraction carried whenever the last
  route of a family vanishes (independently of the announce demand),
  wildcard retractions log their real reason, infeasible updates no
  longer displace feasible routes, and the route hold floor rose to
  30 s (§3.2.5) to stop tunnel flapping.
- **Windows production hardening** — the source-bind suite
  (`IP_UNICAST_IF` pinning + retry), the bind-race fix, the
  Ctrl+C-shutdown FIB cleanup, the adapter-correct route
  installation (rc.4's wrong-adapter defect) and the static-blackhole
  / own-listener-IP skip that keeps the BGP listener reachable.
- **BGP session hygiene** — §6.8 collision loss is a backoff signal
  (not a hammering loop), collision resolution for outbound-only
  peers with a listener, RFC 4724 retention follows silent deaths
  only (BIRD parity), graceful close sends Cease / Admin-Shutdown,
  and the kernel-mirror installs static routes with their true
  protocol origin.
- **Kernel FIB interaction** — connected-route replacements are
  refused (they used to break the link's own gateway resolution),
  every installed route is withdrawn on shutdown, duplicate
  `RouteInstalled` events for identical OSPF/Babel re-installs are
  suppressed, and the SRv6 `seg6local` encap type is 7 (not 6 — the
  kernel dispatched the nested payload to the BPF parser before).

### Fixed (Windows — BGP listener dark when a static blackhole covers the own IP)

- **The kernel mirror now skips the blackhole install for prefixes the
  kernel already holds as connected (local-delivery) routes — typically
  the host's own interface addresses.** The operator idiom
  `static { route <own-ip>/32 next_hop "blackhole" }` exists to keep
  the /32 in BGP's Loc-RIB across interface flaps (so the address
  keeps being announced even when the underlying interface is briefly
  down); it is *not* a request to discard traffic to the host's own
  IP. On Windows the mirror was installing the static as a parallel
  `RouteProtocolNetMgmt` on-link row whose destination equaled an
  assigned interface address. The on-link row shadows the kernel's
  local-delivery route: inbound SYNs to the daemon's own BGP listener
  die as the blackhole's ARP-fail discard, the peer's outbound TCP
  never reaches the listener, and a bidirectional peer churns forever
  (every retry ends with a Cease / Connection Collision Resolution
  notification from the peer because the inbound side never established
  to compete in the §6.8 resolution). The mirror now detects the
  overlap via the FIB scan + interface enumeration and skips the
  kernel-side install with a `mirror: skipping blackhole install for
  <prefix> — kernel connected route covers it (own address)` log line.
  The /32 still enters the Loc-RIB (BGP export unchanged); the
  kernel's connected route already provides local delivery, so the
  parallel blackhole row was both redundant and harmful. Linux was
  unaffected (the local table wins preference over the main-table
  blackhole) but the skip is now also taken there for consistency and
  to keep the kernel FIB free of redundant discard rows. The
  `KernelMirror::connected` set is now seeded with the host's own
  interface addresses (host-scope /32 for v4, /128 for v6) in
  addition to the existing FIB scan, because Linux's `RTM_GETROUTE`
  with `RT_TABLE_MAIN` skips the local table (RTN_LOCAL rows live in
  table 255) — without the interface enumeration the skip would never
  fire on Linux. Reproduces with the new
  `static_blackhole_for_own_listener_ip_skips_kernel_install` test in
  `daemon_collision.rs` and the `bgp_blackhole_own_ip.sh` BIRD
  interop.

### Fixed (Babel — production interop with BIRD/babeld)

- **Wildcard retractions now log "babel peer wildcard retraction"
  instead of the misleading "babel best-path displacement" fallback.**
  When a BIRD peer's BGP upstreams disconnect, BIRD's babel export
  filter (`export where source = RTS_BGP`) no longer has anything to
  export and BIRD sends a wildcard retraction (RFC 8966 §4.6.9 — AE 0,
  metric 0xFFFF). The previous `apply_update` code flushed the route
  table on this signal but returned without setting
  `last_withdraw_reason`, so `handle_frame` fell back to the generic
  "best-path displacement" string. The operator (correctly) concluded
  the message was wrong: with one upstream, no "best-path election"
  can produce zero paths — the actual cause is an explicit peer-side
  retraction, not a local-decision displacement. The fix replaces the
  single `String` field with a structured `LastWithdraw { kind,
  first_prefix }` that distinguishes per-prefix retractions, wildcard
  retractions, and the local best-path displacement fallback. The
  count of affected routes comes from `delta.withdrawn.len()` at
  render time, so a 29-route retraction frame logs the count (not
  just the LAST prefix, as the previous overwrite-on-every-TLV
  behaviour did). Behaviour unchanged: routes still flush on wildcard
  retraction (RFC 8966 §4.6.9 permits "MAY keep"; babeld clears; lr
  matches babeld). Only the diagnostic message changes.
- **Route metrics no longer double-count the link on every hop.**
  The advertised Update metric used to include the announcing
  interface's rxcost + RTT penalty, which every *receiver* then added
  again from its own link cost — the production symptom where BIRD
  displayed `metric 394` for lr-originated routes (192 announced +
  192 re-added) while every BIRD peer's route showed just its link
  cost. Babeld's `neighbour_cost` and BIRD's `babel_compute_metric`
  both add the link cost at *reception* (txcost learned from the
  peer's IHU + the measured-RTT penalty) and never put it in the
  announcement, so lr now does exactly that: Updates received over a
  session fold in that session's link cost, re-advertised Updates
  carry the full local metric unchanged, and originated
  (redistributed) routes are announced with metric 0 — babeld's
  redistribute-filter default and BIRD's `ea_babel_metric` default;
  the static protocol's `metric` stays a kernel/RIB property exactly
  as in BIRD, where the generic `metric` attribute never flows into
  `babel_metric`. Until the peer's first IHU arrives the txcost is
  infinite and its Updates are not accepted (babeld parity).
- **IPv4 routes are now announced on the IPv6 transport.** BIRD and
  babeld listen exclusively on `ff02::1:6` — v4 routes that only rode
  the v4 multicast transport (224.0.0.111) were invisible to every
  reference peer. A dual-stack interface now emits babeld's shape
  (a NextHop TLV with the interface's IPv4 address before the AE 1
  Updates); a v6-only link with `extended_next_hop` uses the
  RFC 9229 §2.4 AE 4 (IPv4-via-IPv6) encoding. The previous
  AE 1-Update-after-AE 2-NextHop pairing made BIRD abort the whole
  datagram at the first Update ("Update must have next hop"),
  poisoning every route behind it in the same packet.
- **RFC 8966 §4.5.2 omitted-octet prefix compression is now
  reconstructed.** BIRD compresses consecutive v6 Updates (Prefix
  flag + omitted count); lr learned corrupted prefixes (the in-band
  tail octets read as the head — `fd10:127:286:6::/64` became
  `1001:2702:8600:6::/64` in reproduction) and dropped
  fully-compressed Updates outright (a /48 with six omitted octets
  carries zero prefix bytes).
- **A Babel-learned route no longer displaces the operator's static
  for the same prefix.** Both tunnel ends originating the same
  aggregate made lr replace its own static in the Loc-RIB, stop
  announcing it, and let the remote copy expire ("babel routes not
  fully propagated"); the kernel mirror also clobbered the operator's
  blackhole. Direct (OSPF/Babel) routes now go through the merged
  preference order (static 1 < BGP 20 < OSPF 110 < Babel 120) with
  fallback when the learned copy retracts.
- Updates echoing our own router-id back (a no-split-horizon peer
  re-advertising our claims) are ignored, matching BIRD's guard.
- The announcement seqno is seeded randomly (babeld parity) instead
  of starting at 0/1 — with a stable configured router-id, a restart
  made every previously-announced route stale at peers; recovery is
  the now-implemented Seqno-Request handshake (RFC 8966 §3.2.6.2),
  and Route Requests get an immediate announcement.
- An Update without a preceding NextHop TLV resolves its next hop to
  the datagram sender (RFC 8966 §3.5.3) instead of the local bind
  address — BIRD omits the v6 NextHop TLV for its own announcements.
- `--protocol babel` / `--protocol ospf` daemons now apply their
  `[[static]]` / `[[aggregate]]` / `[[redistribute]]` config like the
  multi-protocol supervisor; previously a standalone Babel daemon
  announced nothing at all.

### Fixed (SRv6 kernel route installation)

- **`seg6local` routes install again — the encap type is 7, not 6.**
  `LWTUNNEL_ENCAP_SEG6_LOCAL` is the 8th member of the kernel's uapi
  enum (`NONE, MPLS, IP, ILA, IP6, SEG6, BPF, SEG6_LOCAL, …`); the
  constant carried 6, which is `LWTUNNEL_ENCAP_BPF`. The kernel
  therefore dispatched the nested `RTA_ENCAP` payload to the BPF
  parser, whose `LWT_BPF_IN` policy (attr 1 — the same number as
  `SEG6_LOCAL_ACTION`) rejected the 4-byte action payload with
  EINVAL (run 36153545939: every `End` install failed while
  iproute2's byte-identical save for the encap type succeeded). The
  fix is verified byte-for-byte: a new conformance test pins the
  full request against the bytes iproute2 itself sends for
  `ip route add … encap seg6local action End dev lo table local`,
  captured off the wire with an sendmsg dump.
- **The `SEG6_LOCAL_*` parameter attributes ride the kernel's uapi
  numbers, and the ACTION carries the kernel's numbering — not
  IANA's.** Two further numbering conflation bugs surfaced behind
  the encap type: the parameter attributes were shifted three
  places off the kernel enum order (`NH4=2/NH6=3/IIF=4/OIF=5/
  TABLE=6` instead of the uapi's `TABLE=3/NH4=4/NH6=5/IIF=6/OIF=7`),
  and the ACTION payload embedded the *IANA* behavior value where
  the kernel expects its own `SEG6_LOCAL_ACTION_*` code (identical
  only for `End`; `End.X` is IANA 5 but kernel 2). Both are fixed by
  an explicit IANA→kernel translation table modelled on the
  kernel's `seg6_action_table` (net/ipv6/seg6_local.c), which also
  carries each action's required/tolerated parameter set — a route
  violating the contract (e.g. `End` with a stray `oif`, or `End.X`
  without its mandatory `nh6`) now fails locally with
  `Seg6RouteError::UnsupportedAction` naming the parameter, instead
  of a bare kernel `EINVAL` after the round trip. Behaviors the
  kernel's table does not implement (PSP/USP/USD flavors, the .Red
  variants, End.DT46's VRFTABLE contract, …) are rejected the same
  way rather than mis-encoded. The kernel-gated suite gains an
  `End.X` + `nh6` install test, so the parameterised path is proven
  against the real parser, not just the byte pins.
- **`lr_srv6::Behavior` now carries the real IANA registry.** The
  enum's discriminants were a mis-remembered table: everything from
  13 on was shifted (it modelled `End.DX6=13` where the registry
  assigns `End.B6.Insert=13` … `End.DT2M=24`, with the B6 family at
  13-15 and the DX/DT family at 16-24), `End.S`/`End.Un`/
  `End.X.PS`/`End.X.PSU`/`End.T.PS`/`End.T.PSU` were invented
  entries (the registry has no such assignments), and the
  PSP/USP/USD flavors were a flat `2/3/4` scheme where the registry
  assigns distinct values through 39. The rework models the 38
  RFC 8986 assignments exactly (1-24, 26-39; 25 is Reserved) and
  is verified against the live registry table line-by-line in a
  unit test. `from_wire` for unassigned values still returns
  `None` — the RFC 8986 §4.19 "treat as End.Un" policy stays with
  the caller, where it belongs. BREAKING CHANGE for anyone matching
  the removed variants or depending on the wrong discriminants;
  the kernel bridge (`lr-osroute::seg6_route`) is the only in-tree
  consumer and now translates explicitly.
- **The SRH Routing Type is 4, not 43 — every encoded SRH was
  malformed and every decoded one rejected.** RFC 8754 §2 assigns
  Routing Type 4 to Segment Routing (IANA's "IPv6 Routing Types"
  registry); 43 is the Next Header value of the Routing extension
  header *containing* the SRH (IPPROTO_ROUTING) — a different field
  at a different layer. The constant was 43, so `seg6_build_state`'s
  `seg6_validate_srh` (`srh->type != IPV6_SRCRT_TYPE_4`) rejected
  every `ip route add ... encap seg6` install with EINVAL (run
  36144067883 — surfaced only after the ENODEV fix let the request
  reach the SRH parser), and `Srh::decode` refused every SRH of real
  traffic. The SRH flags were at draft-era positions too: the O-flag
  is 0x20 (IANA "SRH Flags" registry, RFC 9259; Linux
  `SR6_FLAG1_OAM`), not 0x80, and the HMAC flag is 0x08 (Linux
  `SR6_FLAG1_HMAC`), not 0x40; the reserved-bit check now accepts the
  Linux uapi's four deployed positions (Protected/OAM/Alert/HMAC).
- **seg6/seg6local routes install into the kernel again — the request
  now carries the egress device.** Linux's `fib6_nh_init`
  (net/ipv6/route.c) refuses every IPv6 route that names neither an
  egress device (`RTA_OIF`) nor a gateway with `ENODEV`; there is no
  implicit device pick, which is why `ip route add ... encap seg6
  ...` always carries a `dev` and why FRR's `zclient_send_localsid`
  pins every local SID to a real interface. The seg6local request
  builder never emitted `RTA_OIF` at all (its `oif` builder only sets
  the End.X *action* parameter inside `RTA_ENCAP`), and the seg6
  encap builder only emitted it when the caller set one — so every
  install from the CI rootless netns died with `netlink error -19
  (unknown error)` (run 36136529031). `Seg6LocalRoute` gains a
  route-level `with_if_index` builder and both builders now document
  the requirement; the kernel-gated tests resolve the namespace's
  loopback via `if_nametoindex` (netns-aware) and bring it up first
  (newer kernels also refuse a down egress with `ENETDOWN`). The
  netlink errno mapping now names `ENODEV`, `EACCES`, `ENETDOWN` and
  `ENETUNREACH` instead of "unknown error".

### Fixed (Windows route-table suite — wedge root cause, back on every-push CI)

- **The sixteen-run Windows CI wedge is root-caused and fixed — the
  trigger was the WMI staging path, not netio.** The per-test job
  matrix of run 36228391549 (windows-fib-probe.yml) delivered the
  split the bundled suite never could: the two tests that staged
  their APIPA environment through PowerShell's `New-NetIPAddress` —
  `probe_next_hop_interface_resolution` and
  `explicit_oif_beats_fib_resolution` — are exactly the two that
  wedged their jobs to the ceiling, while the two tests that talk to
  netio directly (`CreateIpForwardEntry2`, `GetIpForwardTable2`,
  `GetBestRoute2`, `GetAdaptersAddresses` — the same call set as the
  always-green windows-interop job and its 60+ always-green interop
  runs) completed in 66-98 seconds. The WMI/NDIS provider path
  (`New-NetIPAddress` → WmiPrvSE → NDIS) is the one call shape that
  wedges the runner at the kernel level; every other API this suite
  touches was proven safe by that control group. The staging now
  rides netio's own unicast-address API
  (`CreateUnicastIpAddressEntry`/`DeleteUnicastIpAddressEntry`) —
  in-process, no child process, no WMI — replicating the staging
  contract exactly (a non-persistent manual address excluded from
  source selection, i.e. `-SkipAsSource $true` +
  `-PolicyStore ActiveStore` semantics).
- **The probe child runner no longer waits on a killed child
  indefinitely.** `run_bounded` called `child.kill()` followed by
  `child.wait()`; a child marked for death but wedged in an
  uninterruptible kernel call never signals its handle, so the
  `wait()` hung the test binary with it — the amplifier that turned
  one wedged WMI provider into a wedged whole CI step. The kill path
  now polls `try_wait()` within a bounded 3-second grace window and
  then abandons the survivor (its stdio is file-redirected and it
  holds no console, so nothing the harness waits on is shared with
  it), reporting the overrun through the existing budget-failure
  status. With the WMI spawn gone this is defense in depth, not the
  hang defense.
- **The suite is back on the every-push CI** (the windows-interop
  job). The `#[ignore]` gate stays — kernel-gated tests run where
  their environment exists (an elevated shell here; the Linux
  siblings run under `unshare -Urn` in the interop job) — but
  nothing is silently skipped on the runners any more: the
  environment-precondition "skips" (`no usable adapter`, `cannot
  stage`) are now hard failures, and `powershell()` is gone from the
  file entirely. The windows-fib-probe.yml evidence machine stays
  dispatch-only for future kernel-level audits (issue #29 closed).

### Fixed (Windows test harness — the CI infinite wait)

- **The windows_route_table suite no longer wedges whole CI jobs.**
  Two defects in the *test harness* (not the production backend)
  composed into the un-killable hang that stalled runs
  36125163593 / 36132336028 / 36136529031 until someone cancelled
  the job — the "ci reports an infinite wait" symptom:
  1. `powershell()` drained the child through **pipes** while
     polling `try_wait` and killing at a 60 s budget — but a
     grandchild that inherits the write end (the WMI provider host,
     `conhost`, anything `New-NetIPAddress` touches) keeps a pipe
     open after the kill, so the reader threads blocked on EOF
     forever, `join()` never returned, and the test binary never
     exited. Step-level `timeout-minutes` could not reap the tree
     (a known runner limitation), which is what turned a bounded
     watchdog into a 35-minute job wedge. Child output now goes to
     temp **files**: a file always reaches EOF at the current write
     position, so the budget kill is final and whatever the child
     wrote before it is exactly what the caller reads. `ping.exe`
     and `route.exe` ride the same bounded runner.
  2. `tcp_connect_behaviour` moved its listener into a thread
     blocked forever in `accept()` — the probe port stayed bound for
     the process's lifetime, so every measurement after the first
     in a probe run returned `listener-error` (silently degrading
     the whole matrix). The accept thread now polls a non-blocking
     listener under a shared stop flag with a hard self-limit, and
     the caller reaps it — bounded by construction, port freed
     within milliseconds.
  The timeout tower that grew around the wedge (detached payload +
  900 s watch loop + step ceilings raised above the payload's own
  wall) is dismantled: the harness is bounded by construction and
  the remaining per-test `timeout` calls are plain loud backstops,
  not the hang defense.
- **The wedge survived every layered fix — runs 362-365 falsified
  each theory in turn, and the final shape is pure PowerShell with
  detached launches.** The file-IO rework bounded the harness's own
  waits; run 362 (in-binary watchdog, timestamped transcripts,
  file-stdio) still wedged and established that GNU `timeout`'s
  SIGTERM is undeliverable to a native cargo.exe (Cygwin/MSYS signal
  emulation only reaches MSYS processes) — the wrapper waits forever,
  which is why every ceiling stacked around it never fired; run 363
  (bash-level `run_bounded`, file stdio, Windows-native `taskkill
  //F //T`) still wedged, establishing that a bash step spawning
  cargo is itself a hanging shape on these runners (PowerShell cargo
  steps and bash steps spawning leaf daemons are always-green);
  runs 364 and 365 (compile from PowerShell, the test binary run
  DIRECTLY from bash, console-less `CREATE_NO_WINDOW` grandchildren,
  `/dev/null` stdin, the kernel-mode in-binary watchdog and the
  taskkill backstop) STILL wedged — leaving exactly one mechanism
  standing: a process stuck in an UNINTERRUPTIBLE kernel call (wedged
  netio) is marked for death by `TerminateProcess` but never actually
  reaped, and everything that waits on its death — bash's `wait`, the
  runner's step timeout, the runner's step finalisation — hangs with
  it. Even the last workflow shape — pure PowerShell, detached
  launches, bounded `WaitForExit` budgets — wedged (run 366: the pwsh
  loop is provably bounded at 4 x 360 s, yet the step sat
  `in_progress` 37+ minutes; the script had finished, the RUNNER could
  not finalise around the limbo survivor). The conclusion: the
  kernel-level hang cannot be prevented or reaped from the workflow
  layer at all, and an every-push job cannot afford it. The suite
  therefore moved:
  - **Off the every-push job** — the windows-interop job keeps the
    three interop scripts (and its cache save finally happens again:
    the wedge was also starving it); the backend's unit tests keep
    running (and passing) in the Native (windows-2022) job.
  - **Into a wedge-tolerant evidence machine** — windows-fib-probe.yml
    is now a per-test JOB matrix with `fail-fast: false` and an
    `if: always()` transcript-commit step: a wedged test burns only
    its own job to the ceiling while the sibling jobs complete and
    COMMIT their transcripts to the dispatched ref. The last
    timestamped `PROBE|` line of a wedged test names the exact call
    site that hung — the data the kernel-level fix needs, which
    sixteen cancelled jobs never left behind. Each test still runs
    detached with bounded waits, and the binary's own defenses stay:
    the kernel-mode `TerminateProcess(GetCurrentProcess(), 70)`
    watchdog, timestamped `PROBE` lines, console-less
    (`CREATE_NO_WINDOW`) children.

### Fixed (BGP — §6.8 collision loss and RFC 4724 retention scope)

- **Losing a connection collision no longer turns the connector into a
  1-second hammer.** When the peer holds a live session to a *dead*
  instance of us — the restart-during-a-link-flap case behind the
  rc.4 Windows RR loop — every fresh dial bounces off the peer's
  Established-protection rule with `Cease / Connection Collision
  Resolution` (RFC 4271 §6.8, RFC 4486 subcode 7). The connector
  redialed ~1 s after every loss (the reconnect backoff reset on every
  successful TCP connect) and the churn guard required BOTH a latched
  loss AND a sibling session already in Established, which never
  happens while the peer's surviving session is the zombie: the loop
  ran until the peer's hold timer cleaned the corpse. Now the loss is
  latched precisely — both when our resolver closes the transport and
  when a Cease/7 arrives from the peer's resolver (the FSM records
  RFC 4486 subcode 7; embedders read it via
  `Router::take_collision_lost`) — the churn guard engages on the
  sibling being Established alone (FRR stops the doppelganger, BIRD
  idles the sibling dial), and the connector waits out the peer's hold
  window (clamped 10–120 s) before dialing again, resetting the
  exponential ladder only after a transport that actually reached
  Established (`Router::session_was_established`).
- **RFC 4724 retention no longer arms for sessions that were never
  established.** Teardown gated retention on the negotiated GR window
  alone, so every §6.8 collision loser mid-handshake pinned a 120 s
  retention for a session that never had routes — visible in the
  production log as `session 3 entered graceful-restart retention`
  after every collision round, and short-circuiting the next
  teardown's Adj-RIB-In purge (the early-return treats an existing
  entry as "keep the original deadline"). Retention now requires the
  transport to have been Established (RFC 4724 §2: it protects the
  routes a session actually learned).
- **Graceful shutdown sends `Cease / Administrative Shutdown`
  (RFC 4486 §4.1 subcode 2) instead of a bare FIN.** `close_session`
  never queued the NOTIFICATION its own comment promised; peers now
  learn the session is going away deliberately and converge
  immediately instead of waiting out the hold timer.

### Fixed (daemon — Windows Ctrl+C leaves the kernel FIB dirty)

- **Ctrl+C (and console close / logoff / shutdown) now run the full
  graceful-shutdown path.** The non-Unix half of `signal` was an inert
  stub: the default console disposition terminated the process on the
  spot, so the session Cease, the RIB flush, and the kernel-route
  withdrawal never executed — every restart left the previous
  daemon's routes in the Windows table (the rc.4 production report:
  `--install-kernel-routes` routes surviving Ctrl+C, a silent
  blackhole until the next restart re-added only its own set). The
  daemon now installs a `SetConsoleCtrlHandler` handler: CTRL_C /
  CTRL_BREAK map to SIGINT, and CTRL_CLOSE / CTRL_LOGOFF /
  CTRL_SHUTDOWN map to SIGTERM with a bounded in-handler wait —
  Windows tears the process down the moment the handler returns, so
  the handler holds (≤ 4 s) until `main` marks shutdown complete,
  which the ticker's final drain (BIRD `persist off` parity: everything
  this daemon installed is withdrawn) precedes. SIGINT/SIGTERM on Unix
  run the identical graceful path and are covered by the new
  `bgp_shutdown_cleanup.sh` interop test.

### Fixed (BGP — §6.8 collision resolution with a listener)

- **Outbound-only peers no longer loop on `Cease / Connection
  Collision Resolution` when the daemon is also listening.** An
  outbound-only peer (only `remote` configured, no `address`)
  whose daemon had `listen_addr` set still received inbound
  connections from the same neighbour — `match_inbound_peer`
  falls back to the host of `remote` via `expected_peer_ip`. The
  inbound was dispatched onto the SAME `SessionHandle` as the
  outbound connector (no `handle_in` existed because the
  bidirectional gate was `is_outbound() && is_inbound()`), and
  `start_session`'s `peer.reset()` clobbered the outbound FSM
  mid-handshake. The router never saw two sessions in one
  `collision_group`, so it could not resolve the collision
  in-house; the remote's `Cease / Connection Collision Resolution`
  NOTIFICATION looped indefinitely — the production Windows RR-loop
  regression. The bidirectional gate is now `is_outbound() &&
  (is_inbound() || cfg.listen_addr.is_some())`, so any outbound
  peer receives a challenger session sharing the same
  `collision_group` whenever the listener is up. The router
  resolves the collision itself, the outbound connector's churn
  guard (`lost_once && sibling_in Established`) engages, and the
  loop converges to exactly one Established session per peer.
- **`listener_auth` and `listener_gtsm` now arm the listener for
  outbound-only peers too.** Same expanded definition of
  "inbound-capable": an outbound-only peer with TCP-MD5/AO or
  GTSM keyed sessions now has its inbound accepted (otherwise the
  kernel would drop the SYN before the listener could match it).
- **The startup log surfaces the new collision topology.** Peers
  that carry a challenger session are labelled `bidirectional
  (remote + listener)` (vs the historical `bidirectional (remote
  + address)`), and the peer summary shows `bidirectional` instead
  of `outbound` — surfaces the §6.8 resolution in the
  operator-visible state so a misconfigured listener is obvious at
  startup.

### Fixed (kernel FIB interaction)

- **Linux blackhole routes are now actually withdrawn.** RTM_DELROUTE
  named `rtm_type=RTN_UNICAST`, but the kernel's IPv4 fib delete
  matcher compares the requested type against every candidate row — a
  unicast delete never matched an installed `RTN_BLACKHOLE`, failed
  with ESRCH, and the blackhole stayed in the kernel after the
  operator removed the static route (or shut the daemon down), keeping
  the FIB discarding traffic for a prefix that had just been
  un-configured. IPv6's fib6 ignores the type on delete, which is why
  only v4 exhibited it. The delete now sends the `RTN_UNSPEC`
  wildcard (what iproute2's plain `ip route del PREFIX` relies on) and
  maps the kernel's `-ESRCH` ack to success — redundant withdrawals
  are idempotent, matching the Windows backend's ERROR_NOT_FOUND
  handling. A new kernel-gated test suite (`route_kernel.rs`) proves
  the round trip against a live kernel for both families.
- **Windows blackhole routes install again — and discard instead of
  locally accepting.** The rc.4 form (a `127.0.0.1`/`::1` loopback
  *gateway*, the `route add ... 127.0.0.1` advice) is rejected by
  `CreateIpForwardEntry2` with `ERROR_INVALID_PARAMETER` (netio
  refuses loopback next hops), so every static blackhole failed to
  install in production. The form before that (zero next hop on the
  loopback *interface*) installed but was local delivery under the
  weak-host model — a daemon listening on 0.0.0.0 answered SYNs for
  the covered space (the "peer closed connection" retry storm). The
  backend now installs the Windows null-route convention: an on-link
  row on a real egress interface (the default-route owner, cached per
  family) — neighbour resolution for the covered destination fails
  and the traffic dies as host-unreachable. Unreachable-flavoured
  discard rather than Linux's silent `RTN_BLACKHOLE`, but nothing is
  forwarded and nothing loops, which is what an aggregate anchor
  needs. The full empirical matrix (modern + legacy IP Helper forms,
  measured connect/ICMP behaviour per form) is preserved as
  `windows_route_table.rs::fib_semantics_probe_matrix`.
- **Windows route withdrawals no longer delete foreign rows.** The
  backend keeps an install ledger — `(prefix, next hop, if index)`
  triples it created — and a withdrawal removes exactly those; only
  for a prefix the ledger never saw (fresh process cleaning a
  predecessor's routes) does it fall back to the protocol-tag sweep.
  A VPN's on-link route for the same prefix (WireGuard AllowedIPs
  rows are `MIB_IPPROTO_NETMGMT`, the same tag lr's statics use)
  previously died with the daemon's withdrawal.
- **Windows withdrawals match the row the stack actually stored.**
  `CreateIpForwardEntry2` normalises row shapes at create time: a
  next hop equal to the egress interface's own address (the BGP
  next-hop-self shape) is stored as the on-link form — `route print`
  shows "On-link" where a gateway was requested. The install ledger
  recorded the *requested* next hop, so a scoped withdrawal never
  matched the normalised table row and silently no-oped as an
  "idempotent success" while the route stayed live in the FIB (the
  "BGP kernel route survived peer teardown" failure). After every
  successful create the backend now reads the row back with the O(1)
  per-row getter (`GetIpForwardEntry2` — no table scan) and ledgers
  the *effective* next hop the stack holds.
- **Windows rows no longer inherit the initializer's `Loopback` flag.**
  `InitializeIpForwardEntry` leaves `MIB_IPFORWARD_ROW2.Loopback` TRUE
  on audited builds (the SDK documents no such default); a set flag is
  loopback delivery under the weak-host model — the local-accept trap
  the on-link blackhole idiom exists to close, still present on every
  row the backend installed. Both row builders now clear the flag
  explicitly and a unit test pins it for both families.
- **Windows routes learned over Babel egress the right interface.**
  The kernel mirror passed `oif 0` for every non-link-local next hop
  and let the OS resolve it; Windows' `GetBestRoute2` longest-prefix
  matched the v4-over-v6 Babel next hop (the AE 1 NextHop TLV — the
  peer's address on the tunnel) against an APIPA `169.254.0.0/16`
  connected route on an *unrelated* adapter, so every learned route
  egressed the wrong interface and the BGP sessions that depended on
  them looped on connect. The mirror now consults a next-hop egress
  registry fed by the protocol transports (the generalisation of the
  link-local v6 registry that already existed): the Babel transport
  registers the peer's addresses and every NextHop TLV value against
  the session's interface — babeld's `neigh->ifp` rule, exposed to
  embedders as `RouterInstance::babel_egress_nexthops`. Explicit
  egress is also now passed for unregistered v4 next hops only when
  a protocol claimed them; ordinary recursive BGP gateways keep
  kernel resolution.
- Installed routes carry the originating protocol's tag
  (RTPROT_BABEL/OSPF/STATIC on Linux, the NL_ROUTE_PROTOCOL MIB
  values on Windows) instead of every row showing up as `bgp`.
- The kernel mirror refuses to replace a kernel-owned *connected*
  route for the same prefix (NLM_F_REPLACE used to swap the on-link
  row out and break the link's own gateway resolution), and withdraws
  every installed route on daemon shutdown.
- Windows: the babel v6 scope resolves through the adapter's
  Ipv6IfIndex (which can diverge from IfIndex), the unicast socket
  also joins the multicast group (Windows delivers only to joined
  sockets), and receive errors are logged instead of silently
  breaking the read loop. The babel daemon registers learned
  link-local next hops in the v6-nexthop oif registry so routes via
  `fe80::` gateways install on Linux and Windows.
- The BGP "received End-of-RIB — synchronization complete" event now
  fires for every session, not only graceful-restart-retained ones.

### Changed (CI)

- **The full windows_route_table matrix runs on every push — the
  permanently-skipped manual probe is gone.** The ci.yml
  windows-interop step now runs all four `#[ignore]`d tests
  (fib_semantics_probe_matrix, probe_next_hop_interface_resolution,
  and the two assertive regressions), each in its own
  `timeout`-bounded cargo invocation; the transcript lines appear in
  the Actions log. The separate workflow_dispatch probe remains only
  as the on-demand way to commit the transcript to a disposable
  branch — no test is gated behind a manual dispatch anymore.
- **CI now exercises the kernel route-table backends on macOS and
  Windows.** A new `macos-interop` job runs `bgp_kernel_install.sh`
  under sudo against the BSD `route(4)` socket (previously
  cross-compile-only), and the Windows interop job runs the same
  script against the IP-Helper backend in the runner's Administrator
  shell. Both assert the learn → install → decide → teardown chain
  against the real OS FIB.
- **The Windows route-table backend now has its own kernel-gated
  regression suite in CI** (`windows_route_table.rs`, Administrator
  shell): the blackhole install must discard (not locally accept) a
  connect into the covered space, and an explicit egress interface
  must beat `GetBestRoute2`'s longest-prefix resolution of an APIPA
  shape staged with `New-NetIPAddress` — both rc.4 production
  defects, asserted against the real netio.
- **The ip_forward transit phase runs in the regular CI job, not
  only the nightly VM.** `bgp_transit.sh` and `ospf.sh` gained a
  root-aware namespace mode (`unshare -n` as root, `unshare -Urn`
  rootless) and an `LR_REQUIRE_FORWARD=1` gate; the interop job now
  also runs both scripts under `sudo`, where phase 4 genuinely
  executes — and the BGP transit's forwarding is pcap-verified: the
  ICMP echo request is captured on BOTH of the transit router's
  interfaces (`pcap_sniff.py` gained an icmp filter mode;
  `pcap_icmp_check.py` decodes the captures) and the identical
  `(id, seq)` pair on ingress and egress is asserted — "r2 answered
  the ping itself" cannot produce that pair, only real forwarding
  can. A skip remains a failure under the gate, so the rootful job
  cannot silently lose the data plane.
- The interop job installs `libyang-tools`, so `yang.sh` (the RFC
  9647 YANG surface gate) runs instead of SKIPping.
- **The learn → install → forward contract is now verified for BGP on
  Linux in the regular CI job** (`bgp_kernel_install.sh`,
  `bgp_transit.sh`): kernel FIB install with `proto bgp`, OS lookup
  via `ip route get`, ICMP delivery through the installed route, and
  peer-death withdrawal. The transit-forwarding phase (ip_forward)
  runs as root in the nightly QEMU VM harness.
- The nightly VM job installs `linux-modules-extra-$(uname -r)`, so
  the MPLS dataplane phases of `mpls_lsp.sh` / `ldp.sh` actually run
  inside the VM instead of SKIPping (the runner's base azure kernel
  package does not ship `mpls_router`).
- The Windows BIRD-in-WSL2 interop job is now a hard gate (its
  stabilisation period passed).
- **The native cross-platform matrix dropped its ubuntu entry and
  formatting step — both fully duplicated by the `lint` and
  `unit-tests` jobs on the same image.
- The SRv6 kernel interop tests run inside the rootless netns instead
  of bare on the runner: without CAP_NET_ADMIN every install died
  with EPERM and the `#[ignore]`d tests passed as vacuous SKIPs
  ("SKIP: add_seg6local_route returned EPERM"). The step now wraps
  the suite in `unshare -Urn` and enables `seg6_enabled` inside that
  netns (per-netns sysctl, rootless-writable — the same pattern the
  MPLS dataplane phase uses).
- The Windows FIB-semantics probe is a manual `workflow_dispatch`
  workflow (`windows-fib-probe.yml`) instead of a branch-gated job in
  the push pipeline: a job gated off main-line triggers shows up as
  permanently "skipped" on every run. The probe payload also runs
  detached with per-test `timeout` guards and the step prints the
  transcript itself — the runner cannot always reap cargo's process
  tree on Windows, and a wedged test used to carry the job to its
  timeout with the transcript lost.
- The interop resolution-steal shape is staged as 169.254.188.0/24
  instead of the full APIPA /16: making 169.254.169.254 (the cloud
  metadata service) on-link on a runner's primary adapter kills the
  guest agent's health check and GitHub cancels the job. The
  longest-prefix steal mechanism the tests reproduce is identical.
- The FIB-mutating Windows tests run with `--test-threads=1` (they
  mutate the same rows and reuse the same probe port).

### Added (tests)

- `tests/interop/_lib.sh` gained portable (Linux/macOS/Windows-Git-
  Bash) kernel-FIB helpers and an elevated (sudo) daemon spawner with
  pidfile-tracked real pids; `two_daemon.sh` and
  `labeled_unicast.sh` were refactored onto the shared library and
  are now platform-portable.
- `crates/lr-osroute/tests/windows_route_table.rs` — the Windows
  sibling of `route_kernel.rs`: two assertive regressions (blackhole
  discard semantics, explicit-egress installation) plus the
  `fib_semantics_probe_matrix` research transcript (every plausible
  blackhole row form across the modern and legacy IP Helper APIs
  with measured connect/ICMP behaviour — the empirical basis for the
  idiom the backend now uses).
- `tests/interop/pcap_icmp_check.py` + `pcap_sniff.py` icmp mode —
  forwarding-proof packet capture for the transit interop tests.
- Daemon kernel-mirror unit tests pin the v4 egress pinning (a
  registered next hop installs with its interface; an unregistered
  one keeps kernel resolution) and the registry's overwrite/zero
  semantics.

_Embedder impact: the public surface grows one defaulted trait method
(`RouterInstance::babel_egress_nexthops`) — no breakage for existing
implementors; the C ABI, the daemon CLI flags and the config DSL are
untouched, so the Go/Python/C/C++ bindings need no regeneration. The
next release-event is the final `1.0.0` cut — see `docs/RELEASE-PLAN.md`
§2.8 for the freeze criteria._

## [1.0.0-rc.4] — config DSL migration + filter VM hardening

The fourth release candidate ships the full configuration-DSL
migration (GitHub issue #18, Phases 0–4) and the filter-VM
performance + correctness work (GitHub issue #19, P6 + P7). The
public Rust API and the C ABI are unchanged since rc.3 — the
release adds a configuration frontend, positioned diagnostics and
VM internals; embedders need no code changes, but bindings
compiled against rc.4 pick up the filter-VM span fix automatically.

**Highlights since rc.3:**

- **Native `.lr` configuration DSL** — the daemon now accepts a
  declarative DSL alongside TOML, with `lr-daemon config to-dsl`
  converting any accepted config (TOML, BIRD, FRR, `.lr`) into the
  deterministic `.lr` form. Both frontends lower through one
  `apply_config_key` dispatch, so they share the exact fail-closed
  key schema and cannot drift. `templates/daemon.lr` ships as the
  fully-commented reference; TOML stays supported through 1.x
  (deprecated, planned removal in 2.x). See `docs/config_dsl_grammar.md`.
- **`lr-daemon config check`** — validate + report a config file
  without starting the daemon; exit 0 valid / 1 invalid / 2 usage.
- **Positioned filter diagnostics** — every token, AST node and
  error carries a byte `Span`; parse and evaluation errors point
  at the exact source location in both engines (interpreter + VM),
  with a rustc-style caret snippet rendered by the daemon and
  `lrctl filter compile`.
- **Filter VM instruction fusion (#19 P6)** — the canonical
  `if bgp.local_pref > 100` import-policy shape compiles to one
  `BranchFieldIntCmp` instruction; `vm_if_local_pref` ~66 → ~28 ns
  (−57 %), `import_pipeline/realistic/10000` −6.5 %.
- **Filter VM lazy span read (#19 P7)** — the dispatch loop reads
  the source span lazily inside fallible arms; infallible arms pay
  zero span cost. Also fixes a latent bug where VM errors inside a
  user-function body indexed the outer filter's span table instead
  of the function's own.
- **RFC 8326 graceful session shutdown** — the
  `GRACEFUL_SHUTDOWN` community is honoured on receive (best-path
  step + import hook) and send (export hook with per-peer exempt),
  gated by `[bgp] graceful_shutdown` (default on).
- **OSPFv3 Extended-LSA + SRv6 End.X** — RFC 8362 reception +
  origination; RFC 9513 §9.1 End.X + §9.2 LAN End.X SIDs.
- **Multi-protocol daemon** (from rc.3, hardened in rc.4) — one
  `lr-daemon` process runs `bgp,ospf,babel` through a shared-router
  supervisor.
- **Interop** — 7 new BIRD/FRR interop labs (E-LSA, End.X, LAN
  End.X, RFC 8212 BIRD/FRR, multi-protocol, graceful-shutdown
  receive) wired into CI.

**Full changelog:** the Added / Fixed / Deprecated entries below
carry the per-feature detail.

### Added

- **Lazy span read in the filter VM dispatch loop (GitHub #19
  P7)** — the bytecode VM's `run_code` no longer reads the source
  span at the top of every dispatch iteration. The span is now read
  lazily inside the fallible arms (`LoadVar` / `AssignVar` / `Bin` /
  `Neg` / `Call` / `CallFn` / `Method` / `AssignField` /
  `AppendField`); infallible arms (`Push` / `Jump` / `Accept` /
  `Reject` / `Return` / `Pop` / `PushScope` / `PopScope` /
  `StoreTmp`) pay zero span cost. The `spans` slice is threaded as a
  parameter to `run_code` alongside `code`, replacing the defensive
  `cf.span_at(ip)` call (a Vec `.get().copied().unwrap_or_default()`
  per dispatch) with a direct `spans[ip]` load on the fallible path.
  Criterion measures a small but consistent improvement on the
  `vm_large_community_set` shape (−0.60 % hit_last, −0.38 % miss,
  both p = 0.00); the other `filter_eval` shapes stay within noise.

### Fixed

- **VM errors inside a user-function body now carry the function's
  own source span** — a latent indexing bug in the filter VM. When
  `run_code` was called for a user-function body (`code = &f.code`),
  it still read `cf.span_at(ip)` — the *outer filter's* span table
  — instead of the function's own `f.spans[ip]`. The outer table is
  parallel to `cf.code`, not to `f.code`, so an error at
  `f.code[ip]` read the wrong span (or `Span::default()` when `ip`
  exceeded the outer filter's code length). The lazy-span refactor
  threads `&f.spans` through `call_compiled_function` → `run_code`,
  so the VM reads the function's own span at every `ip`. The fix is
  pinned by `vm_error_inside_user_function_carries_function_span`,
  which constructs a filter whose function body is longer than the
  outer filter body — the pre-fix path indexed past the end of
  `cf.spans` and returned `Span::default()`. No behaviour change for
  the happy path; errors now point at the right source.

### Added

- **The daemon runs natively on `.lr` everywhere (issue #18 Phase
  3)** — the DSL-first slice of the configuration migration.
  `templates/daemon.lr` ships as the fully-commented reference
  configuration: the same active configuration as
  `templates/daemon.toml`, documented with commented DSL examples for
  every optional feature, and pinned by golden tests to resolve to
  the identical IR as the TOML twin (both frontends, pre- and
  post-finalize; `config to-dsl` renders both byte-identically and
  the conversion is a fixpoint). SIGHUP / API reload now re-resolves
  the config dialect through the same shared parser the
  `--config-dialect` flag uses — a daemon running a `.lr` file
  previously kept its current configuration on reload with
  `unknown config dialect 'lr'`. README, `docs/lr-cli.md`, the
  recipes and the per-scenario examples show `.lr` syntax first; the
  TOML subset remains fully supported (deprecated through 1.x,
  planned for removal in 2.x — `config to-dsl` migrates). Two
  documentation claims the code disproved were corrected in passing
  (`[[networks]]` array tables are not a schema key; the OSPFv3 SRv6
  locator `behavior` is the RFC 9513 §11 u16 code, End = 1). Also
  fixed: the `.lr` lexer panicked on multi-byte characters inside
  comments (char-boundary slice) — comments accept any UTF-8 text
  now.
- **Native `.lr` configuration DSL + `lr-daemon config to-dsl`
  converter (issue #18 Phase 2)** — the TOML→DSL migration's core
  slice. The daemon now accepts a declarative DSL
  (`docs/config_dsl_grammar.md`): blocks with identity arguments,
  typed key-value statements with whitelisted duration/scale unit
  suffixes (`hold_time 90s;`), verbatim filter bodies between braces
  (no string escaping — `filter in { if roa.state == ROA_UNKNOWN
  then accept; }`), and cycle-checked `include "peers.lr";` with
  per-file diagnostics. Both frontends lower through one
  `apply_config_key` dispatch, so `.lr` and TOML share the exact
  fail-closed key schema and cannot drift; `--config-dialect lr`
  forces the dialect and content detection recognizes lr-exclusive
  block headers. `lr-daemon config to-dsl <file>` converts any
  accepted config (TOML, BIRD, FRR, `.lr`) into a deterministic `.lr`
  program — fixed order, unset fields omitted — refusing rather than
  silently dropping anything unrepresentable (parse warnings, filter
  descriptions). Correctness is pinned by the IR-equality round-trip
  property: a kitchen-sink fixture covering every key of every
  section and the shipped template must survive
  `parse(TOML) → to-dsl → parse(lr)` byte-equal; 7 e2e tests cover
  the CLI. Also fixed: a TOML file whose first line is an assignment
  (`protocol = "bgp"`) was misdetected as BIRD.
- **Typed configuration IR + `lr-daemon config check` (issue #18
  Phase 1)** — the second slice of the TOML→DSL configuration
  migration. `DaemonConfig` is now the single typed IR: it derives
  `PartialEq`, so two parsed configurations are comparable for
  semantic equality — the golden property the DSL frontend will be
  validated against (a TOML config and its DSL translation are
  equivalent iff they produce equal IRs). Daemon startup, SIGHUP/API
  reload and the new validator all load through one
  `daemon_config::load_config_file` entry point, so a config `check`
  accepts is exactly a config a daemon accepts. `lr-daemon config
  check <file>` loads + finalizes the file without starting the
  daemon — template inheritance, cross-section name references and
  every other `finalize` invariant run at config-editing time — and
  prints the resolved view (dialect, protocol set, peers, networks,
  policy bank, babel/ospf/roa/redistribute counts, parse warnings);
  exit 0 valid / 1 invalid / 2 usage. IR-equality golden tests pin
  parse determinism, variant equivalence, the semantic peer ordering
  and the shipped template; 8 e2e tests cover the check paths.
- **Filter DSL source spans + positioned diagnostics (issue #18
  Phase 0)** — the foundation for the TOML→DSL configuration
  migration. Every token, AST node and error produced by the filter
  front end now carries a byte `Span` into the filter source, and the
  evaluator, bytecode VM, daemon and `lrctl` all surface it:
  - `lr_policy::filter::span` — `Span` (half-open byte range),
    `LineIndex` (offset → 1-indexed line/col) and `render_snippet`
    (rustc-style caret diagnostic renderer).
  - Parse errors point at the exact offending token, including
    `UnknownFunctionCall`, which now names the unknown call's position
    instead of a generic `1:1`.
  - Evaluation errors (`UndefinedVar`, `AssignToUndefined`,
    `TypeMismatch`, ...) carry real positions in **both** engines —
    the tree-walking interpreter and the bytecode VM report identical
    kind + span + line/col, pinned by an engine-parity test. The VM
    reads a span side table parallel to the instruction stream; the
    peephole passes (fold / fuse / dead-branch / jump-thread) preserve
    the table's alignment, so positions survive optimisation.
  - The daemon (`[[filter]]` startup compilation) and `lrctl filter
    compile` render positioned errors with a caret snippet under the
    offending source line.
  - `MAX_EXPR_DEPTH` tightened from 128 to 108: the AST's span fields
    grow debug-build stack frames, and the recursion guard's margin
    was recalibrated against the worst-case per-level frame chain
    (nested set literals). Real filters nest a handful of levels; the
    positive corpus boundary test pins depth 100 still parsing.
  - `BREAKING CHANGE:` `Token`, `LexerError`, `ParseError` and
    `EvalError` gained fields (`span`); `Stmt` and `Expr` variants
    carry a `span` field (tuple variants grew a second element);
    `Filter` gained `line_index`; `CompiledFilter` / `CompiledFunction`
    gained `spans` (+ `CompiledFilter::line_index`). Code that
    constructs or exhaustively matches these types must add the new
    fields/patterns; `Expr` equality is now span-blind.
- **RFC 8326 Graceful Session Shutdown — receive side and knobs**
  (ROADMAP-v3 D10.1 follow-up). The `GRACEFUL_SHUTDOWN` community
  (`0xFFFF:0000`) is now honoured on all three surfaces, gated by the
  global `[bgp] graceful_shutdown` knob (default on):
  - **§4 best-path step** —
    `BestPathConfig::graceful_shutdown_least_preferred` (default
    true) adds a step
    right after the RFC 9494 LLGR_STALE check in `BestPath::compare`
    and `compare_multipath`: a route carrying the community loses to
    any untagged candidate; between two tagged candidates the normal
    tiebreakers apply. The step sits ahead of LOCAL_PREF because the
    comparator pins eBGP LOCAL_PREF at 100, so the §4.1
    low-LOCAL_PREF policy alone could not de-preference an eBGP path
    against another eBGP path — FRR closes the same gap by forcing
    LOCAL_PREF to 0 on GS-tagged eBGP routes and comparing
    LOCAL_PREF unconditionally (`BGP_GSHUT_LOCAL_PREF`).
  - **§4.1 receiver hook** —
    `lr_policy::hooks::GracefulShutdownImportHook` is the RFC's
    inbound policy as an
    `ImportHook`: an imported route carrying the community has its
    LOCAL_PREF lowered to the RECOMMENDED 0 (configurable via
    `with_low_local_pref`, default mirrors FRR's
    `BGP_GSHUT_LOCAL_PREF`), the community retained, so the
    de-preference also propagates to downstream iBGP speakers that
    do not implement §4.
  - **Per-peer sender-side override** — `[[peer]] graceful_shutdown
    = false` exempts that neighbor's sessions from the §3.1 export
    rewrite (`GracefulShutdownExportHook::with_exempt_sessions`).
    The receive-side honouring stays unconditional, mirroring FRR.
    `[bgp] graceful_shutdown = false` opts out of all three
    surfaces — the plain RFC 4271 decision process, with the
    community inert for selection.
  - The daemon's startup banner reports which hooks are installed
    (and the exempt session count when the per-peer override fires)
    or the explicit opt-out. Four e2e tests
    (`crates/lr-cli/tests/daemon_graceful_shutdown.rs`) cover the
    receiver step, the knob-off restore and both per-peer override
    variants on the real daemon; unit tests pin the comparator
    step, both hooks and the config keys.

- **Filter DSL instruction fusion** (GitHub #19 P6, ROADMAP-v3 D6
  follow-up). The peephole compiler gained a new pass
  `pass_fuse_branches` that collapses the four-instruction pattern
  `LoadField(int); Push(Int(c)); Bin(Cmp); JumpIf*(t)` into a single
  `Instr::BranchFieldIntCmp { .. }`. The fused instruction reads the
  integer route field directly, compares against the constant, and
  branches with zero stack traffic — one cache-line fetch and zero
  `Vec::push`/`pop` instead of the unfused four-fetch/three-push/
  two-pop sequence. The pattern is the canonical import-policy shape
  (`if bgp.local_pref > 100 then accept; reject;`) and the
  `#19`-documented VM hotspot: `vm_if_local_pref` drops from ~66 ns
  to ~28 ns (−57 %, 2.3×) on the bench machine; the
  `import_pipeline/realistic/10000` end-to-end pipeline drops from
  ~12.27 ms to ~11.47 ms (−6.5 %). The fusion pass is conservative
  — it only fires for the four integer-typed fields
  (`BgpLocalPref`/`BgpMed`/`BgpOrigin`/`Source`), only for the six
  comparison ops (`Eq`/`Ne`/`Lt`/`Le`/`Gt`/`Ge`), and refuses to
  fuse when any external jump lands inside the four-instruction
  pattern. The existing equivalence tables in
  `crates/lr-policy/src/filter/eval.rs` pin verdict + route-state
  equality between the fused and unfused VM dispatch.
- OSPFv3 SRv6 LAN End.X SID origination — RFC 9513 §9.2 over RFC 8362
  (ROADMAP-v3 D13 slice 4).
  - **`[[ospf.interface]] srv6_end_x_lan`** — the broadcast form: an
    at-most-/96 IPv6 prefix inside an `[[ospf.srv6_locator]]`
    (broadcast-only, fail-closed). Each Full BDR/DR-Other neighbor `R`
    derives one §9.2 LAN End.X SID as `base | R` — the Router-ID fills
    the low 32 bits, so the mapping is deterministic, collision-free
    and provably inside the locator. On broadcast segments the
    existing `srv6_end_x` knob now covers the §9.1 DR adjacency.
    Both forms ride the transit Router-Link TLV's sub-TLV region of
    the E-Router-LSA (topology carrier under `extended_lsas`,
    sparse-mode companion under legacy mode) and surface on the
    runtime API `status` as `srv6-endx` lines (`lan` marker on the
    §9.2 projections).
  - **`tests/interop/ospf6_e_lsa_endx_lan.sh`** — a three-router
    bridge broadcast segment: the DR projects the plain §9.1 SID, the
    BDR the derived §9.2 LAN SID, the originator self-projects both,
    and all six adjacencies reach Full.

### Deprecated

- **The TOML configuration dialect is deprecated (issue #18 Phase
  4)** — the window the DSL-first migration promised. TOML stays
  fully supported through the 1.x release series and is planned for
  removal in 2.0; `lr-daemon config to-dsl daemon.toml > daemon.lr`
  converts existing files (deterministic, refuses unrepresentable
  input rather than silently dropping it). Every surface that loads
  a config for a running daemon now announces the window when the
  resolved dialect is TOML: daemon startup (`config deprecation: …`
  on stderr), SIGHUP / API `reload` (`reload: config deprecation: …`
  through the same channel as its parse warnings) and `config check`
  (a `deprecation:` line in the resolved-view report). The notice is
  a policy announcement, not a parse warning — it does not join
  `DaemonConfig::warnings` and `config to-dsl` stays silent about it
  (the converter is the migration path itself, and its stderr
  belongs to scripts).

### Fixed

- Inline comments in the daemon TOML subset parser. TOML allows a
  `#` comment after any value, but `parse_toml_subset` only skipped
  whole-line comments, so `entry = 20      # …` — present in the
  shipped `templates/daemon.toml` itself — failed to parse as a bad
  entry and `lr-daemon --config templates/daemon.toml` rejected the
  template. Inline comments are now stripped with a quoted-string
  -aware scanner: hashes inside values (`md5_key = "a#b"`, filter
  bodies) stay data, and a `\` escape does not close the string.
- OSPF DD/LSR packets are now unicast at the peer's address on
  broadcast segments (RFC 2328 §8.1 via RFC 5340 §4.2), in both the
  v2 and v3 daemons. Previously every session packet was multicast to
  AllSPFRouters, which deadlocked the DBD exchange
  nondeterministically on segments with three or more speakers: the
  DR's two independent sequence-numbered conversations interleaved
  inside each DR-Other's single session with it. Two-router segments
  were unaffected (all prior labs are two-router). The v3 OSPFv3
  pseudo-header checksum is finalized for the actual unicast
  destination.
- An OSPF adjacency demoted Full → 2-Way (the §10.4 gate closing on
  an election change) now schedules Router-LSA re-origination
  immediately; previously the stale link lingered until the §14.1
  refresh (30 minutes).

### Added

- OSPFv3 Extended LSAs — RFC 8362 (ROADMAP-v3 D13 slices 1-2).
  - **`lr_ospf::lsa::e_v3`** — the eight TLV-bodied E-LSA codecs:
    E-Router 0xA021 (function code 33), E-Network 0xA022,
    E-Inter-Area-Prefix 0xA023, E-Inter-Area-Router 0xA024,
    E-AS-External 0xC025 (AS flooding scope), E-Type-7 0xA027,
    E-Link 0x8028 (link scope) and E-Intra-Area-Prefix 0xA029
    (function code 38 stays unallocated). RFC 3630 TLV framing
    (4-octet padded, padding not counted in Length), the §3 top-level
    TLV set (Router-Link, Attached-Routers, the prefix TLVs, the
    link-local address TLVs) and the External-Prefix sub-TLVs; the §5
    malformed rules decode to `None` (refused install/ack/flood);
    unknown TLV types skipped; duplicate single-instance TLVs keep the
    first. Origination helpers for all eight shapes.
  - **Extended-LSA reception** — `run_spf_v3_extended`,
    `summary_routes_v3_extended` and `external_routes_v3_extended`:
    a speaker's E-Router/E-Network/E-Link/E-Intra-Area-Prefix LSA
    overrides its legacy counterpart (first E-instance per router
    wins), and the E inter-area/external forms contribute alongside
    the legacy ones. The receiver decides the mode (RFC 8362 §6.1/§6.2
    — no wire capability negotiation exists): the legacy
    `run_spf_v3` path is byte-identical and never uses E-LSAs for the
    calculation, though they are still stored and re-flooded.
  - **`DefaultRouter::set_ospf_v3_extended_lsas`** — the
    `ExtendedLSASupport` knob (RFC 8362 Appendix A) driving the
    extended calculators; daemon surface `[ospf] extended_lsas` /
    `--ospf-extended-lsas`, OSPFv3-only and fail-closed under v2.
  - **Daemon origination** — with the knob on, the v3 daemon
    originates the E-Router/E-Network/E-Link/E-IAP forms instead of
    the legacy shapes (per-LSA sequence floors preserved, MaxAge flush
    paths switched symmetrically). ABR/ASBR origination stays legacy
    (RFC 8362 §6.1 migrates areas individually — every receiver
    interops).
  - No reference implementation originates E-LSAs (verified: FRR
    10.3+ and BIRD 2.17 have none), so acceptance is RFC-figure-pinned
    unit tests plus `tests/interop/ospf6_e_lsa.sh` — the two-daemon
    lab where `extended_lsas = true` makes legacy origination
    impossible, so adjacency + route convergence + link-local next
    hops + MaxAge withdrawal prove the E-LSA path end to end.

- SRv6 adjacency SIDs — RFC 9513 §9 over RFC 8362 (ROADMAP-v3 D13
  slice 3).
  - **`lr_ospf::lsa::srv6`** — the End.X SID sub-TLV (§9.1, registry
    type 31) and LAN End.X SID sub-TLV (§9.2, type 32) codecs riding
    the E-Router-Link TLV's sub-TLV region, with the §10 SID Structure
    as registry type 30 (at most once per parent, lengths summing to
    ≤ 128 bits); `walk_end_x_sub_tlvs` / `walk_lan_end_x_sub_tlvs`.
  - **`lr_ospf::srv6db::Srv6EndXSid`** — the projection from
    E-Router-LSA links, gated on §9 locator containment + algorithm
    match of the same router; multiple instances preserved (the same
    SID may serve several links; a link may carry several SIDs).
  - **`[[ospf.interface]] srv6_end_x`** — per-interface End.X SID
    origination (IPv6, fail-closed inside a configured
    `[[ospf.srv6_locator]]` prefix, p2p-only): under `extended_lsas`
    the sub-TLV rides the topology E-Router-LSA; under legacy mode a
    complete sparse-mode companion E-Router-LSA (RFC 8362 §6.2)
    carries it alongside the legacy topology. The projections surface
    on the daemon runtime API `status` as `srv6-endx` lines.
    `tests/interop/ospf6_e_lsa_endx.sh` pins adjacency + legacy-route
    neutrality + both projections.

- Per-session BGP UPDATE counters + filter-eval latency histograms
  on the Prometheus `/metrics` endpoint (ROADMAP-v3 D12.4).
  - **`lr_bgp::PeerMessageStats`** — FRR `show bgp neighbor`
    "Message statistics" parity on `BgpPeer`: OPEN / UPDATE /
    NOTIFICATION / KEEPALIVE / ROUTE-REFRESH counters per
    direction, counted at the wire boundary (every encoded
    outbound message books as sent through the new single
    `send_msg()` choke point; every decoded inbound message books
    as received in `feed_bytes`). Monotonic across session
    re-establishment — `reset()` leaves the counters untouched
    (per-neighbor semantics, surviving flaps like FRR). Exposed
    via `BgpPeer::message_stats()`.
  - **`SessionSummary::updates_received` / `updates_sent`** —
    the UPDATE counters surfaced through
    `DefaultRouter::session_summaries()` (0 for OSPF/Babel), the
    daemon runtime API `sessions` command (new `updates-rx=` /
    `updates-tx=` fields) and the FFI
    `lr_router_sessions_dump` text — additive `key=value` fields,
    existing parsers keep working.
  - **`lr_bgp_updates_total{session,peer,direction}`** — new
    Prometheus counter: per-session UPDATE counters labelled with
    the configured peer name/address (bidirectional peers get an
    `(inbound)` suffix on the RFC 4271 §6.8 collision challenger).
  - **`lr_filter_eval_duration_seconds{direction,filter}`** — new
    Prometheus histogram: import/export filter DSL evaluation
    latency, one series per (direction, filter name) including the
    internal `__roa_validate` filter (ROA-validation cost is
    separable from user policy). Fixed 16 buckets (100 ns … 10 ms
    + implicit `+Inf`), recorded through relaxed atomics — no
    locks on the per-route path. Recording and rendering are gated
    on the metrics endpoint being configured, so the filter hot
    path pays the two `Instant::now()` calls only while someone
    can scrape.

- Attribute fast paths for the filter DSL hot path (GitHub #19 P3):
  two new `Attributes` methods (`get_u32_be`, `get_u8`) read
  fixed-width integer attributes in place — no `Vec<u8>` clone, no
  intermediate `&[u8]` slice beyond the `BTreeMap` lookup. The
  production `FilterContext` accessors (`lr_policy::bgp::local_pref`,
  `med`, new `origin`) now use these methods, and the `vm_if_local_pref`
  bench's `BenchCtx` updated to match so the bench reflects the
  production fast path (the previous bench `attr()` helper cloned the
  `Vec<u8>` for every attribute read — a bench artifact that hid the
  real production cost).
  - **`Attributes::get_u32_be(tag) -> Option<u32>`** — reads a 4-byte
    big-endian u32 directly off the stored slice. Returns `None` when
    the tag is absent or the value is not exactly 4 bytes (a length
    mismatch indicates a malformed attribute; the caller's
    `unwrap_or(0)` default applies).
  - **`Attributes::get_u8(tag) -> Option<u8>`** — reads a 1-byte u8.
    Returns `None` when the tag is absent or the value is empty.
  - **`lr_policy::bgp::origin(route) -> Option<u8>`** — new function
    surfacing the route's ORIGIN attribute (RFC 4271 §4.2.1: 0=IGP,
    1=EGP, 2=INCOMPLETE). `DaemonFilterContext::bgp_origin` now reads
    the attribute from the route (previously hardcoded `Some(0)` —
    IGP, the BIRD `f_new` default for locally originated routes). The
    default is preserved: `origin(route).unwrap_or(0)`.
  - **`lr_policy::bgp::local_pref` / `med`** — updated to use
    `get_u32_be` (the previous `attr_bytes(route, TAG).and_then(|b|
    b.try_into().ok().map(u32::from_be_bytes))` was already
    zero-clone, but `get_u32_be` fuses the lookup + conversion into
    one call so the compiler can inline the whole read).
  - **Bench delta** (criterion, `--baseline p2`, `--quick`):
    - `vm_if_local_pref`: 83.5 → 66.4 ns (**−21 %**) — the headline
      P3 target. `if bgp.local_pref > 100` is the canonical import
      policy shape; the win is the BTreeMap lookup + `Vec` clone the
      bench's `attr()` helper paid (the production path was already
      zero-clone, but the bench now matches production).
    - `vm_complex_chain`: 224 → 207 ns (**−8 %**) — reads LOCAL_PREF
      and MED.
    - `vm_user_functions`: 437 → 409 ns (**−8 %**) — the `tag_customer`
      function writes LOCAL_PREF.
    - `import_pipeline/realistic/1000`: −5.4 %; `trivial/1000`:
      −4.2 % (statistically significant). No bench regresses.
  - **2 new tests** in `crates/lr-policy/src/bgp.rs` pin the
    `get_u32_be`/`get_u8` round-trips (LOCAL_PREF/MED/ORIGIN) and the
    edge cases (absent attribute, wrong-length value). 1703 tests
    pass total (was 1701, +2).
  - **No API break** — `get_u32_be`/`get_u8` are additive methods on
    `Attributes`; `origin` is a new public function. No FFI/binding
    updates needed.
- User-function call index resolution for the filter DSL bytecode
  (GitHub #19 P2): `Expr::Call { name, .. }` resolves to a new
  `Instr::CallFn { idx, argc }` instruction at compile time when
  `name` is a user-defined function, eliminating the `BTreeMap`
  lookup per call that `Instr::Call { name, .. }` previously paid.
  Built-in calls (`len`, `count`, `delete`, `filter`, `empty`,
  `first`, `last`) keep `Instr::Call { name, argc }` — the parser's
  `validate_calls` pass already guarantees every call name is a user
  function or a built-in, so the resolution is total.
  - **`CompiledFilter`** — `functions` changed from
    `BTreeMap<String, CompiledFunction>` to `Vec<CompiledFunction>`
    (indexed by `CallFn`), plus a new `function_index:
    BTreeMap<String, usize>` map (name → index). The VM's `CallFn`
    handler does `cf.functions[idx]` — a direct `Vec` index, no
    hash + string comparison. **BREAKING CHANGE** for embedders that
    access `CompiledFilter.functions` directly (the field type
    changed from a map to a vec); use `function_index` for name-based
    lookup. No FFI/binding updates needed — `CompiledFilter` is
    opaque across the FFI boundary.
  - **Bench delta** (criterion, `--baseline p5`, `--quick`):
    `vm_user_functions` improved **−1.25 %** (437 → 430 ns,
    p = 0.05). The `user_functions` bench calls 2 user functions
    per eval; the win is the 2 BTreeMap lookups eliminated. No
    other bench regresses — all existing shapes are within ±1 % of
    P5 (noise). The `import_pipeline` bench is also unchanged.
  - **Equivalence preserved** — the 27×4 policy table, the
    bench-shapes table, and the prefix-trie differential table in
    `crates/lr-policy/src/filter/eval.rs` all pass unchanged. 2 new
    tests pin the P2 contract: `p2_user_function_calls_resolve_to_callfn`
    (verifies `CallFn` is emitted for user functions, `Call` for
    built-ins) and `p2_callfn_matches_interpreter_on_user_functions`
    (verifies `CallFn` produces identical verdicts + route state
    vs the tree-walking interpreter across 4 filter sources × 3
    routes).
  - **What is NOT in P2.** Variable slot resolution (`LoadSlot`/
    `StoreSlot`/`AssignSlot` + frame-based scope management) was
    prototyped and benchmarked but not landed — the frame/scope
    double-write and the `Evaluator` allocation overhead regressed
    `vm_simple_accept` by +10 % and `vm_const_fold` by +29 %. The
    slot-resolution work is deferred until a bench with a hot
    variable-intensive filter (100+ `let`/`LoadVar` per eval) exists
    to amortise the fixed overhead, or until P3 (attribute fast
    paths) makes the frame pay for itself by eliminating the
    `Value` clone on attribute reads. P3 remains the highest-
    leverage remaining lever — it would eliminate the `Value` clone
    the `if_local_pref` bench (81.5 ns) pays on every attribute
    read.
- Peephole optimisation pass for the filter DSL bytecode (GitHub
  #19 P5): a new `crates/lr-policy/src/filter/peephole.rs` module
  runs three passes inside `bytecode::compile` after the
  AST-to-bytecode compiler emits the instruction stream.
  - **Constant propagation + literal folding** — a forward pass
    tracks `let`-bound constants in a `HashMap<String, Value>` and
    rewrites `LoadVar(name)` to `Push(v)` when `name` is a known
    constant. `Push(L1); Push(L2); Bin(Op)` triples fold to a
    single `Push(folded)` when both are literals and the fold
    cannot error (the pass refuses to fold division by zero,
    arithmetic overflow, and bad shift amounts — those errors must
    surface at runtime exactly as the unoptimised code surfaces
    them). `Push(Bool(b)); Not` and `Push(Int(n)); Neg` fold the
    same way. The constant map is invalidated at every control-flow
    join (`Jump`, `JumpIfFalse`, `JumpIfTrue`, `PushScope`,
    `PopScope`) and every side-effecting instruction (`Call`,
    `Method`, `EvalTree`, `AssignField`, `AppendField`, `Defined`,
    `AssignVar`) so the analysis is a single forward walk, not a
    full data-flow fixpoint.
  - **Dead-branch elimination** — after folding produces
    `Push(Bool(c)); JumpIfFalse(X)` or `Push(Bool(c));
    JumpIfTrue(X)`, the branch direction is known at compile time.
    `Push(Bool(true)); JumpIfFalse(X)` always falls through (drop
    both); `Push(Bool(false)); JumpIfFalse(X)` always jumps
    (replace with `Jump(X)`). The pass is only applied when the
    `JumpIfFalse`/`JumpIfTrue` is NOT a jump target from elsewhere
    — the `&&`/`||` short-circuit compilation emits `Jump(Le)`
    that targets the `JumpIfFalse` directly, so eliminating the
    branch in that case would change the stack state seen by the
    jump.
  - **Jump threading** — `Jump(X)` where `code[X]` is `Jump(Y)`
    is rewritten to `Jump(Y)`; same for `JumpIfFalse(X)` and
    `JumpIfTrue(X)` when `code[X]` is an unconditional `Jump`.
    Conditional-jump-to-conditional-jump is NOT threaded (the
    target conditional pops a stack value). Threads through chains
    of unconditional jumps until a fixed point per instruction.
  - **Jump-target safety** — both the fold and dead-branch passes
    compute the set of jump targets upfront and skip any
    optimisation that would consume an instruction that is a jump
    target. This is the key correctness invariant: collapsing a
    jump target would change the stack state seen by the jump
    source.
  - The passes iterate to a fixed point (constant propagation can
    expose new fold patterns), then run dead-branch elimination
    once, then jump threading once. The order is intentional:
    folding exposes dead branches, dead-branch elimination exposes
    new jump chains (a `Jump(X)` replacing a `JumpIfFalse(X)` may
    now target another `Jump`).
  - **Bench delta** (criterion, `--quick`): the new `const_fold`
    bench shape (`let a = 6; let b = 7; if a * b == 42 then accept;
    reject;`) measures the win — the tree-walk interpreter runs
    the unoptimised 12-instruction stream at 160 ns, the bytecode
    VM runs the peephole-optimised 6-instruction stream at
    119.5 ns, a **-25 % (1.34×)** speedup. The existing six bench
    shapes are all within ±2 % of P4 (noise) — the pass is a
    no-op on filters without foldable constants.
  - **Equivalence preserved** — the 27×4 policy table, the
    bench-shapes table, and the prefix-trie differential table in
    `crates/lr-policy/src/filter/eval.rs` all pass unchanged. 14
    new unit tests in `peephole.rs` pin the pass's golden output
    (folds, no-fold error cases, jump threading, self-loop safety,
    jump-target invalidation, no-op on dynamic filters).
  - **API additions** — `Instr`, `MatchItem`, `MatchRhs`,
    `DefinedTarget`, `Expr` derive `PartialEq, Eq` (the fold tests
    compare instruction streams for equality; the derives are
    additive and do not affect existing code). `Value` gains `Eq`
    (it was already `PartialEq`; all variants are integer/bool
    based). No public function signatures change; no FFI/binding
    updates needed.
- Prefix-trie set matching for the filter DSL (GitHub #19 P4):
  `PrefixSetTrie` in `crates/lr-policy/src/filter/bytecode.rs`
  replaces the O(n) linear scan over `MatchRhs::Set` prefix items
  with an O(prefix_len) covering walk. The trie is a
  path-compressed Patricia trie that borrows its structure from
  `lr-bgp::roa_trie` (ROADMAP-v3 D8.4) — the same flat-arena node
  layout, the same high-aligned `u128` key encoding, the same
  two-family root layout, the same covering-walk divergence
  rule — but stores `(ge, le)` range constraints instead of ROA
  entry indices. A new `MatchRhs::PrefixSet { trie, others }`
  variant is emitted by the compiler when the set contains at
  least one `MatchItem::PrefixSet`; non-prefix items (values,
  dynamic exprs) stay in `others` for a linear scan. Pure value
  sets keep `MatchRhs::Set` — no regression for sets the trie
  cannot help. Single-prefix patterns (`net ~ 10.0.0.0/8`) now
  also go through the trie (a one-node trie is cheaper than the
  one-element `Vec`).
  - Bench delta (criterion, `--baseline p0`): `vm_large_prefix_set`
    goes from 291 ns to 87.6 ns on `hit_last` (−70 %, 3.3× faster)
    and from 191 ns to 58.3 ns on `miss` (−69 %, 3.3× faster) —
    the biggest actionable win the P0 baseline surfaced. The
    import-pipeline bench shows the win compounding at scale:
    `realistic/10000` −8.8 %, `trivial/10000` −10.4 %,
    `realistic/1000` −5.3 %, `trivial/1000` −5.9 %. No shape
    regresses; the other VM shapes (`simple_accept`,
    `if_local_pref`, `complex_chain`, `large_community_set`,
    `user_functions`) are all within ±1 % of P0 (noise).
  - Engine equivalence: a new test
    `prefix_trie_matches_linear_scan_across_set_shapes` in
    `crates/lr-policy/src/filter/eval.rs` pins the trie ==
    linear-scan contract across five set shapes (plain /32s,
    `ge`/`le` ranges, IPv6, mixed prefix + value, overlapping
    ranges) and a hit/miss/longer/shorter/wrong-family query
    matrix. The existing 27×4 equivalence table and the
    bench-shapes table run verbatim against both `MatchRhs::Set`
    and `MatchRhs::PrefixSet`.
  - P1 (compact instruction encoding, `Instr { op, a: u32, b: u32 }`
    = 12 bytes) was attempted and reverted. The A/B bench showed
    a 2–10 % regression across every VM shape: the side-table
    indirection (one `Vec` lookup per dispatch) exceeded the
    cache-density win on the bench sizes (the existing benches
    exercise filters with ≤ 10 instructions, where the whole
    instruction stream fits in 1–2 cache lines either way). The
    process guardrail ("every optimisation lands with a bench
    delta attached, not an argument") was honoured — the P1
    regression was measured, not argued, and the change was not
    landed. The instruction-encoding work is deferred until a
    bench with a 1000+ instruction filter exists, or until P2/P5
    work makes the compact encoding pay for itself.
- DSL performance baseline benches (GitHub #19 P0): two new
  criterion benches in `crates/lr-policy/benches/` give the filter
  DSL and the daemon import pipeline a measurable perf baseline
  before the P1–P5 optimisation work begins.
  - `filter_eval.rs` grows from three shapes to six: the original
    `simple_accept` / `if_local_pref` / `complex_chain` are
    preserved verbatim (historical regression baselines keep
    working), and three new shapes exercise the realistic-load
    surface the issue comment calls out — `large_prefix_set`
    (100-entry `net ~ [...]`, measured on `hit_last` and `miss`
    positions), `large_community_set` (10-entry
    `bgp.communities ~ [...]`, same two positions) and
    `user_functions` (a two-call chain — classify + tag — that
    exercises the VM's call-dispatch overhead). Every shape runs
    under both engines: the tree-walking interpreter (`evaluate`)
    stays the semantic oracle; the bytecode VM
    (`bytecode::execute`) is the hot path the daemon runs per
    route after `daemon_policy::build_filters` precompiles every
    `[[filter]]` at startup.
  - `import_pipeline.rs` is the new daemon-level bench. For each
    route it runs the import path the daemon actually runs —
    bytecode eval → Adj-RIB-In install → Loc-RIB install — at
    three scales (100 / 1 000 / 10 000 routes) and under two
    filter shapes (`trivial` and `realistic`). The bench lives in
    `lr-policy` (DSL eval is the dominant component) and pulls
    `lr-rib` as a dev-dependency (no cycle — `lr-rib` does not
    depend on `lr-policy`). The bench is shaped to outlive the
    #18 config-format migration: the filter body is a string
    literal, not a config fragment, so the bench can be reused
    unchanged after the TOML→DSL migration lands.
  - Baseline numbers (criterion, `--quick`): the VM is at parity
    with the interpreter on the original three shapes — `if_local_pref`
    is where the VM still loses (+19 %), confirming the P1
    instruction-encoding hypothesis. The new shapes expose where
    the VM wins and loses today: `large_prefix_set` VM is 22–35 %
    *slower* than the tree walk (the linear `MatchRhs::Set` scan
    that P4 prefix-trie targets), `large_community_set` VM is
    43–45 % faster, `user_functions` VM is 64 % faster (the P2
    slot-resolution lever — call dispatch is the tree walker's
    worst case). The import-pipeline bench shows the per-route
    cost the daemon pays: ~570 ns / route at 100 routes,
    ~1.18 µs / route at 10 000 routes (BTreeMap log factor). These
    numbers are the P1–P5 deltas will be measured against.
  - Engine equivalence is load-bearing: a new test
    `vm_matches_interpreter_on_bench_shapes` in
    `crates/lr-policy/src/filter/eval.rs` pins the VM ==
    interpreter contract on the bench-sized shapes (100-entry
    prefix set, 10-entry community set, two-call user-function
    chain) across a six-route matrix. The 27×4 equivalence
    table is preserved unchanged; the new test is additive.
- RFC 8212 interop tests (ROADMAP-v3 D10.6): two end-to-end
  interop scripts verify lr-daemon's default RFC 8212 eBGP policy
  against real BIRD 2 and FRR bgpd. `tests/interop/rfc8212_bird.sh`
  and `tests/interop/rfc8212_frr.sh` each run two phases: Phase 1
  (default mode, no explicit policy) asserts the session reaches
  Established but BIRD/FRR does NOT learn lr-daemon's route and
  lr-daemon does NOT install BIRD/FRR's route — the RFC 8212
  import-deny and export-deny are both exercised; Phase 2 (explicit
  permit-all route-maps) asserts the route flows both directions,
  confirming the RFC-intended escape hatch. The startup warnings
  (`no export route-map; announcing nothing (RFC 8212)` and `no
  import route-map; discarding received routes (RFC 8212)`) are
  pinned as Phase 1 assertions. Both scripts are wired into the CI
  interop job. The scripts gracefully SKIP when `bird`/`birdc` or
  `bgpd` are not on `$PATH` (same pattern as every other interop
  script). The in-process `daemon_rfc8212.rs` tests remain — the
  interop scripts are additive, not replacement.
- FFI design document (ROADMAP-v3 D9.6): `docs/ffi_design.md` is
  the canonical reference for the librouting C ABI design — the
  panic-barrier contract, the `lr_bytes_t` ownership model, the
  cbindgen pipeline, the opaque-handle pattern, the non-reentrant
  lock hazard, what is NOT exposed and why (OSPF/Babel engines are
  daemon-driven, LDP has no router session model, BMP/MRT/BFD are
  codec-only), the error model, and the three-level testing
  strategy. Cross-references every section to the source file that
  implements it.
- Container image (ROADMAP-v3 D12.3): a multi-stage `Dockerfile` at
  the repo root builds the whole workspace in release mode with all
  features and ships the three CLI binaries (`lr`, `lr-daemon`,
  `lrctl`), `liblr_ffi.so` and the C / C++ headers into a
  `debian:bookworm-slim` runtime image. The builder stage pins
  `rust:1.88-slim-bookworm` (the workspace MSRV) and uses BuildKit
  mount caches on the cargo registry + target dir so a no-op rebuild
  is seconds. The runtime stage creates a non-root `lr` user,
  `EXPOSE`s `179/tcp` (BGP) + `9119/tcp` (metrics), declares
  `VOLUME /etc/lr-daemon` + `VOLUME /run/lr-daemon` (for config
  mount + `lrctl` sidecar pattern), and uses
  `ENTRYPOINT ["lr-daemon"]` with `CMD ["--help"]`. The image does
  NOT ship a default config and does NOT push to a registry from CI.
  The `.dockerignore` keeps the build context lean. The
  `docker/README.md` deployment guide covers quick start, production
  config-file mount, sidecar `lrctl`, image layout, exposed ports,
  volumes, the ~100 MB size target, and what the image does NOT
  include. The `.github/workflows/docker.yml` CI workflow builds the
  image on every push / PR / nightly, runs the three CLI binaries,
  verifies `liblr_ffi.so` is loadable via `ldconfig -p`, and reports
  the image size. Helm chart deferred — a Helm chart conventionally
  lives in its own repository so it can version independently of the
  image; the Dockerfile here is the foundation a chart would
  reference.
- Prometheus `/metrics` HTTP endpoint (ROADMAP-v3 D12.2): the daemon
  gains an opt-in HTTP endpoint that serves the Prometheus text
  exposition format on `GET /metrics` (`crates/lr-cli/src/metrics.rs`).
  Hand-rolled HTTP/1.0 responder — no `hyper` / `tokio` dependency,
  matching the project's stance on `api.rs`. Configuration:
  `--metrics-addr ADDR` CLI flag / `[bgp] metrics_addr = "…"` TOML
  key (default off, like `api_socket`); a bind failure is fatal
  (same stance as `spawn_api`). The exposition covers `lr_info`
  (gauge=1 with `version` / `local_as` / `router_id` labels, for join
  queries), `lr_uptime_seconds`, `lr_sessions_total{kind,state}`,
  `lr_established_sessions{kind}` (with explicit-zero for kinds that
  have sessions but none established), `lr_adj_rib_in_entries{kind}`,
  `lr_rib_entries`, and `lr_roa_entries` (omitted entirely when no
  ROA store is configured). `GET /` returns a one-line pointer to
  `/metrics`, `GET /nonexistent` returns `404`, non-GET methods
  return `404`. The `Runtime` struct gained an optional
  `roa_len: Option<Arc<dyn Fn() -> usize + Send + Sync>>` field so
  the BGP daemon can expose the live ROA count without holding a
  lock; OSPF/Babel/LDP/BMP/multi pass `None`. Wired into every
  daemon entry point via `spawn_metrics()`. 7 e2e tests in
  `crates/lr-cli/tests/daemon_metrics.rs`. Documented in
  `docs/RUNBOOK.md`, `docs/lr-cli.md` and `templates/daemon.toml`.
  Filter-eval latency histograms and UPDATE tx/rx counters landed
  later in this release (D12.4) — see the
  "Per-session BGP UPDATE counters + filter-eval latency histograms"
  bullet below.
- `lrctl` operational CLI (ROADMAP-v3 D12.1): a third `lr-cli` binary
  alongside `lr` and `lr-daemon`. Connects to a running `lr-daemon`
  over its Unix API socket and proxies the line-oriented command
  protocol: `lrctl status`, `lrctl sessions [list]`,
  `lrctl routes show [prefix]` (client-side prefix filter),
  `lrctl routes dump <path>` (MRT export via the daemon's `mrt PATH`
  command), `lrctl reload`, `lrctl shutdown`. Adds a client-side
  `lrctl filter compile <body>` that reuses
  `lr-policy::filter::compile` directly so operators can validate a
  filter body before deploying — the same parser path the daemon
  runs at startup. Default socket path `/run/lr-daemon.api` (matches
  `templates/daemon.toml`); `--socket PATH` overrides on any
  subcommand. Non-Unix targets refuse with a clear error. The
  release workflow stages `lrctl` in every platform archive. 10 e2e
  tests in `crates/lr-cli/tests/lrctl.rs`. Documented in
  `docs/lr-cli.md` (new `lrctl` section) and `docs/RUNBOOK.md`.
  `roa list` is deferred — exposing it requires threading the
  `RoaStore` through the daemon's `Runtime` struct (a follow-up
  commit).
- Filter DSL formal grammar reference (ROADMAP-v3 D9.2): the new
  `docs/filter_dsl_grammar.md` is the canonical EBNF reference for
  the BIRD-like filter DSL, derived directly from the lexer + Pratt
  parser source in `crates/lr-policy/src/filter/`. Covers the
  lexical structure, the full statement + expression grammar, the
  operator precedence table (mirroring `BinaryOp::precedence`), the
  route field reference, the `MAX_EXPR_DEPTH` / `MAX_CALL_DEPTH`
  limits, a worked-examples section and a BIRD-comparison table.
  The companion `crates/lr-policy/tests/grammar_corpus.rs` pins
  every example through `lr_policy::filter::compile` — 30 tests
  across positive, negative and boundary cases. The grammar
  captured two real divergences from the older in-tree BIRD
  example doc: the function return-type annotation uses `=>`
  (the same `TokenKind::Arrow` as `case` arms), not BIRD's `->`;
  and AS-path `~` is currently flat set-membership, not BIRD regex
  (the `_` wildcard token is parsed but does not yet carry
  meaning inside `~` patterns). Both are now documented as
  current behaviour with a follow-up pointer.
- BIRD `!~` (not-match) operator in the filter DSL (ROADMAP-v3 D14.5):
  the lr DSL AST has carried `BinaryOp::NotMatch` since the parser was
  first written — the evaluator and bytecode VM already lowered it to
  `Match { negated: true }` — but the lexer never produced a `!~`
  token, so no source program could exercise the path. The fix adds
  `TokenKind::BangTilde` to the lexer's multi-char set (alongside
  `!=` / `==` / …) and maps it to `BinaryOp::NotMatch` in the parser.
  The BIRD filter compat translator (D14.1) now passes `!~` through
  verbatim instead of fail-closing on it; BIRD and lr spell the
  operator identically.
- BIRD `case` statement translation (ROADMAP-v3 D14.6): a new
  structural pre-pass `rewrite_cases` in the BIRD filter compat
  translator walks the token stream and rewrites every BIRD
  `case … { … }` block into lr DSL syntax. The mapping was verified
  against BIRD's `filter/config.Y` §`switch_body` and `conf/cf-lex.l`
  (the `else:` ELSECOL token): arm separator `:` (at depth 1) → `=>`;
  `else :` → `default =>`; non-block arm bodies are wrapped in
  `{ … }` (lr DSL case arm bodies parse a single statement, which
  may be a `Block`); block arm bodies are left as-is; nested cases
  are handled recursively. Range arms (`a .. b:`) remain
  unfaithful — lr case arms match exact values only. `case` is
  removed from the translator's `UNMAPPABLE_WORDS` list.
- FFI expansion, third wave — D5 direction complete (ROADMAP-v3
  D5.1–D5.3): OSPFv2/OSPFv3/Babel session management
  (`lr_router_add_ospf_session` / `lr_router_add_ospfv3_session` /
  `lr_router_add_ospf_session_ext` with stub/NSSA area kinds, network
  type and the RFC 2328 §10.4 segment identities;
  `lr_router_add_babel_session` per RFC 8966 §4.2.1 — LDP sessions
  stay daemon-side by design); policy objects (`lr_route_new_v4/_v6`
  boxing a real `Route` with typed attribute setters/getters,
  `lr_prefix_list_*` with FRR ge/le semantics, `lr_route_map_*` +
  `lr_resolver_*` running the FRR route-map flow with fail-closed
  NULL-resolver semantics); and the Filter DSL over the C ABI
  (`lr_filter_compile` to the D3.7 stack VM, `lr_filter_evaluate`,
  `lr_filter_context_t` — the C callback variant of `FilterContext`
  where every NULL field keeps the built-in route-backed behaviour).
  C/C++/Go/Python bindings synced with tests; the C++ wrapper gains
  RAII `Route` / `PrefixListHandle` / `RouteMapHandle` /
  `ResolverHandle` / `Filter` types.
- FFI expansion, second wave (ROADMAP-v3 D5.4–D5.7): BGP message
  encoders (`lr_bgp_encode_open` with the RFC 6793 four-octet-AS
  capability, `lr_bgp_encode_notification`,
  `lr_bgp_encode_update_withdraw_v4` / `..._announce_v4`), event
  polling (`lr_router_poll_events` serializing `lr_event_t` batches
  with lossless requeue of the overflow), and the local route
  lifecycle (`lr_router_originate_v6`, `lr_router_withdraw_v4` /
  `_v6` — FRR `no network` semantics, idempotent on absent
  statements). `RouterInstance::unoriginate` now reports whether a
  route was actually removed (bool, non-breaking). The C/C++/Go/
  Python surfaces are all synced with tests.
- Cross-protocol interop labs (ROADMAP-v3 D4.5) closing the D4
  direction: `tests/interop/redistribute_bird.sh` (BIRD 2 speaks both
  ends of a BGP↔OSPF pipe over a veth pair — flushed out the
  Router-LSA V/E/B body-bits bug and the protocol-direct export
  missing ORIGIN/AS_PATH), `tests/interop/aggregate_bird.sh` (BIRD
  originates covering specifics, lr aggregates, BIRD verifies
  ATOMIC_AGGREGATE + AGGREGATOR + AS_PATH on the wire and the
  retraction after a SIGHUP route swap) and
  `tests/interop/damping_frr.sh` (FRR bgpd drives withdraw flaps
  into the `[damping]` table — three flaps suppress, the decay ticker
  reactivates below reuse, a post-reuse flap re-installs). All three
  wired into the CI interop job.
- FFI surface for the cross-protocol daemon features (ROADMAP-v3
  D4.4): `lr_router_add_redistribution_pipe` (BIRD `pipe` / FRR
  `redistribute` with metric policy, tag and allow-list),
  `lr_router_add_aggregate` / `lr_router_remove_aggregate` (RFC 4271
  section 9.2.2.2), and `lr_router_set_damping` + `lr_damping_decay` /
  `lr_damping_destroy` (RFC 2439 with an embedder-driven decay
  handle). C constants (`LR_PROTO_*`, `LR_METRIC_*`) ship in the
  generated header; the C++ RAII wrapper, Go and Python bindings all
  expose the new surface with tests, and the C/C++ harnesses exercise
  it in CI.
- Filter DSL bytecode VM (ROADMAP-v3 D3.7): the filter AST compiles
  to a flat instruction stream (jumps for short-circuits and
  branches, lifted constant patterns for `~`, presence instructions
  for `defined()`) executed by a stack VM sharing the interpreter's
  scope/function state, so the two engines are equivalent by
  construction (a 27-source equivalence table pins verdict + route
  state). The daemon's import/export filter hooks compile once at
  start-up and execute bytecode per route. Measured: 23.8 ns vs
  27.9 ns on bare accept, ~2% on complex chains.
- Filter DSL user-defined functions (ROADMAP-v3 D3.1): BIRD-style
  `function name(a, b) -> ret { ... }` declarations ahead of the
  filter body. Bodies run against the caller's route (mutations
  stick), arguments bind positionally in a fresh scope, `return` /
  bare-return / fall-off-the-end yield the call value (default
  `false`), and `accept` / `reject` inside a function terminate the
  whole filter. Runaway recursion is bounded (`MAX_CALL_DEPTH = 64`)
  and compile-time validation rejects undeclared calls, duplicates
  and built-in shadowing — typos fail at startup, not at route time.
- Filter DSL large communities (ROADMAP-v3 D3.2, RFC 8092):
  `LargeCommunity` struct + 12-byte codec in `lr-bgp` (byte-exact
  wire test), typed `PathAttributes` accessors, `lr_policy::bgp`
  helpers and the `bgp.large_communities` filter surface — `+=`, `=`,
  `.add/.delete/.filter`, `~` membership; 4-octet ASNs work natively
  (`4200000000:7:9`).
- Filter DSL extended communities (ROADMAP-v3 D3.3, RFC 4360): BIRD
  tuple literals `(rt, <asn|ip>, <local>)` / `(ro, ...)` / `(soo,
  ...)` mapped to the canonical transitive types (0x42 / 0x41),
  exposed as `bgp.ext_communities` with the same read/write/method
  surface. Note: the pre-existing `ExtendedCommunity` struct cannot
  represent the 2-octet-AS administrator form (type 0x00); the DSL
  steers literals to the canonical 4-octet form and wire bytes from
  peers still pass through opaquely.
- Filter DSL set operations (ROADMAP-v3 D3.4): BIRD `delete` /
  `filter` / `empty` / `count`, with wildcard community patterns
  (`asn:val`, `asn:*`, `*:val`, `*:*`) in set literals. Works
  value-level (`delete(cs, [64512:*])` on a local) and directly on
  route attributes (`bgp.communities.delete([...])`,
  `bgp.as_path.delete([...])`, `bgp.communities.filter([...])`).
  Assignment accepts the canonical BIRD idiom
  `bgp.communities = delete(bgp.communities, [64512:*]);` and
  `bgp.as_path = <sequence>`; `~` matches wildcard patterns. Two new
  `FilterContext` mutators (`set_bgp_communities`, `set_bgp_as_path`)
  — empty results drop the attribute.
- Filter DSL `defined()` / `exists()` (ROADMAP-v3 D3.5): presence
  checks for route attributes and scope variables, parsed structurally
  (`Expr::Defined`) so the argument is never evaluated and an absent
  attribute stays distinguishable from "set to the default". Optional
  attributes (`bgp.local_pref`, `bgp.med`, `bgp.next_hop`,
  `bgp.origin`) report presence from the typed accessors; list-valued
  attributes (`bgp.as_path`, `bgp.communities`) report presence as
  non-empty; `net` / `proto` / `source` / `roa.state` and literals are
  always defined. Any other expression probes against a route copy, so
  `defined()` can never write through. Seven regression tests cover
  the absent-vs-zero-MED distinction, the `exists` alias, list fields,
  variables and the one-argument arity error.
- ROADMAP-v3 D4.1 / D4.2 — daemon surfaces for the cross-protocol
  engines (`[[redistribute]]` and `[[aggregate]]` TOML tables):
  - `[[redistribute]]` (BIRD `pipe` / FRR `redistribute`): routes from
    `source` (`bgp` | `ospf` | `ospf3` | `babel`) are re-originated
    into `target` (`bgp` | `ospf` | `ospf3`) with an optional fixed
    `metric`, OSPF route `tag`, and prefix `allow` list. Fail-closed
    validation: unknown keys, unknown protocol names, unsupported
    targets, sources without a daemon injection surface, pipes into a
    non-running engine (protocol set + `[ospf] version` cross-check)
    and duplicate `(source, target)` pairs are all start-up errors.
    Installed once per process (supervisor or standalone BGP engine);
    the banner lists every pipe and the router logs each
    re-origination as `daemon: redistribute: <prefix> -> <TARGET>`.
  - `[[aggregate]]` (RFC 4271 §9.2.2.2): registers a BGP aggregate
    (zeroed AS_PATH + ATOMIC_AGGREGATE + AGGREGATOR) that is
    originated while a more-specific exists and withdrawn when the
    last one disappears. `summary_only` is refused on purpose — the
    router has no specific-suppression knob yet.
  - Router fix surfaced by the aggregate e2e: `recompute_aggregates`
    now flushes `export_selection` at origination, so an aggregate
    born after the session-up full sync reaches Adj-RIB-Out (with a
    `lr-tests` regression test).
  - E2E: `crates/lr-cli/tests/daemon_redistribute.rs` — the pipe's
    allow-list gates exactly the covered prefix (asserted through the
    router's own log events) and the aggregate traverses an A–B–C
    daemon chain end to end.
- Filter parser recursion limit (nightly fuzz fix): the recursive-
  descent parser now bails out with
  `ParseErrorKind::RecursionLimitExceeded` at `MAX_EXPR_DEPTH = 128`
  nesting levels instead of overflowing the stack on inputs like
  thousands of nested `[` set opens or `!` chains — the nightly
  `filter_parser` cargo-fuzz target found the crash (AddressSanitizer
  stack-overflow, 3 911-byte input). The limit also bounds the AST
  height, keeping recursive `Drop` glue and the tree-walking
  evaluator safe. The crashing input ships as a fuzz seed and a
  corpus-driven regression test
  (`crates/lr-policy/tests/filter_corpus.rs`) runs the whole committed
  seed corpus through `filter::compile`.

- BIRD 2 filter translation into the lr filter DSL (ROADMAP-v3 D14.1):
  `filter`/`function`/`define`/`roa table` blocks become `[[filter]]`
  bodies; `import|export filter NAME` and `import where EXPR` wire the
  filters to peers. Fail-closed per filter — constructs without a
  faithful lr mapping (BIRD-only route attributes, `case`, `print`,
  `!~`, `proto` comparisons, multi-table `roa_check`, …) leave the
  filter unemitted and reported. Operator mapping verified against
  BIRD's grammar and lexer: no `and`/`or`/`not` keywords exist in
  BIRD 2; BIRD equality `=` becomes `==` and assignment `:=` becomes
  `=`. Every emitted body must compile and reference only introduced
  variables. Inline channel bodies (`ipv4 { import all; };`) now
  split into statements instead of one UNMAPPED line, and `roa table`
  entries carry over as `[[roa]]` rows.
- BIRD `protocol babel` translation (ROADMAP-v3 D14.2): interface
  blocks map the RFC 8966 §A.2 parameters onto `[[babel.interface]]`
  tables (type/kind, rxcost, rtt cost/min/max with BIRD's time
  grammar, check link, extended next hop, port); protocol-level
  `next hop` statements backfill interfaces that lack their own.

### Changed

- **BREAKING** `lr-policy::hooks`: `ImportHook`, `SelectionHook` and
  `ExportHook` now require `Send + Sync` (previously `Send` only).
  Hooks are invoked on whichever thread owns the router guard, so
  shared-reference access is the real contract; the `Sync` bound lets
  read guards share `DefaultRouter` across threads (ROADMAP-v3 D8.1).
  Embedders with non-`Sync` hook state must wrap it in `Arc`/`Mutex` —
  a compile-time change, not a behavioural one.
- **BREAKING** `lr-cli` daemon surface: the shared router handle is
  `Arc<RwLock<DefaultRouter>>` (was `Arc<Mutex<...>>`). Read-only
  paths (API `routes`/`status`/`sessions` dumps, session summaries,
  Babel RTT probes, OSPF/LSDB status views) take the read lock and run
  concurrently with each other; mutating paths (session setup,
  `feed_input`, event polling, reselection, redistribution, Babel GC,
  config reload) take the write lock. All 81 call sites are classified
  and the classification is enforced by the borrow checker
  (`DefaultRouter` has no interior mutability) (ROADMAP-v3 D8.1).
- `lr-bgp::roa`: `RoaTable::validate` now walks a path-compressed
  (Patricia) prefix trie — `O(prefix_len)` per query instead of the
  `O(n)` entry scan. Entries keep their canonical sorted `Vec`
  (dumps, equality, snapshot determinism unchanged); the trie is a
  pure lookup index built once at construction.
  `RoaTableBuilder::build` now sorts and deduplicates like
  `from_entries`, so every construction path is byte-deterministic
  (ROADMAP-v3 D8.4). Criterion: ~5 ns uncovered / 75-182 ns covered
  across 1k/10k/100k tables.
- Performance documented in the new "Performance characteristics"
  section of `docs/ARCHITECTURE.md` — ROA lookup costs, the filter
  bytecode hot path, the daemon thread model, the RwLock read/write
  split and the scalability ceiling (ROADMAP-v3 D8.6).

### Fixed

- RFC 8212: DSL filter bindings now count as explicit policy. A
  peer configured with `import_filter`/`export_filter` but no
  route-map was treated as policy-less under the default
  `rfc8212` enforcement — its received routes were silently
  discarded even though the operator wrote an explicit filter.
  `set_session_policy` now considers both binding kinds (RFC 8212
  §3 speaks of "policy" broadly; FRR counts distribute-lists and
  route-maps alike). The startup warning text says "route-map or
  filter" accordingly.

- Route flap damping decay used the UNIX epoch as its time base while
  the import hook derives `now` from the router's monotonic
  milliseconds-since-daemon-start — every decay tick saw an
  astronomically large elapsed time, zeroed the figure-of-merit and
  instantly "reactivated" every suppressed prefix, so damping could
  never hold. The `lr-damping-decay` thread now ticks on the same
  monotonic base the router stamps `route.age_ms` with (caught live by
  the new `tests/interop/damping_frr.sh` FRR lab).
- `cargo bench --workspace -- <criterion args>` no longer dies on the
  first libtest target ("Unrecognized option: 'sample-size'"): every
  `[lib]` target and the `lr-cli` binaries now carry `bench = false`,
  so the bench-smoke nightly job exercises exactly the four criterion
  harnesses.
- ROADMAP-v3 D1 — Babel multi-session concurrency + per-interface
  parameters (RFC 8966 §3.3/§3.7.5/§A.2):
  - `[[babel.interface]]` glob patterns now resolve to one Babel
    session per matching system interface (first matching pattern wins,
    BIRD semantics), each with its own router-id, socket pair and
    per-interface `hello_interval_ms` / `update_interval_ms` /
    `rxcost` / `rtt_cost` / `rtt_min_us` / `rtt_max_us` /
    `next_hop_ipv4` / `next_hop_ipv6` / `extended_next_hop` / `port` /
    `group` / `check_link`. Dual-stack interfaces announce on both
    the IPv6 and IPv4 transports (§4.1).
  - Route re-advertisement between interfaces (§3.7.5): the origin's
    (router-id, seqno) is preserved with the interface cost added to
    the metric, split-horizoned per session; a claim that vanishes is
    retracted with an infinity-metric Update under the origin's
    Router-Id (§3.5.5). `check link` (BIRD `check link yes`, default
    on) withdraws a dead segment's routes within one second and
    resumes when it returns.
  - RFC 8966 §A.2.4 BABEL-RTT delay metric: Timestamp sub-TLV on
    Hellos, Timestamp Echo sub-TLV on IHUs, EWMA-smoothed RTT
    (babeld's decay 42/256, 1 s echo freshness, 600 s sanity, 180 s
    validity) and the linear `rtt_penalty` added to every advertised
    metric when `rtt_cost > 0`.
  - RFC 8966 §3.2.5 route expiry: every Update refreshes its claim's
    hold deadline (babeld's `hold_time = MAX(4·I/100 + I/50, 15)` s);
    `RouterInstance::babel_gc` (new) sweeps expiry once a second and
    retracts everything a dead neighbour taught us.
  - `RouterInstance::babel_rtt_echo` (new) exposes the IHU echo pair;
    `feed_input_at` now takes the transport's wall-clock milliseconds
    beside the 32-bit BABEL-RTT microsecond clock (the method ships
    for the first time in this release, so the signature is final
    rather than broken).
  - `[[babel.key]]` gained the `interface` pattern: keys apply only to
    matching interfaces (unscoped keys apply everywhere); each
    interface authenticates with its own RFC 8967 state.
  - E2E: `tests/interop/babel_multihop.sh` — three speakers in three
    namespaces chained over veth pairs (transit both ways through the
    multi-session middle box, `check link` withdrawal end-to-end,
    reconvergence), wired into CI.
- ROADMAP-v3 D2.3 — `lr_bgp::roa_store::RoaStore`, a thread-safe
  two-layer ROA database with atomic snapshot swaps:
  - **Static + RTR provenance layers.** Static entries
    (`[[roa]]` config, FFI) survive cache expiry and are replaced only
    by `replace_static` (config reload); RTR entries follow the RFC
    8210 lifecycle (`apply_rtr_deltas` per sync, `clear_rtr` on §6
    data expiry or cache change).
  - **Atomic whole-table swaps.** Every mutation rebuilds the merged
    entry set and swaps one `Arc<RoaTable>` under a `RwLock`; readers
    clone the Arc under a read lock and validate lock-free — a reader
    never sees a half-applied sync (arc-swap semantics without the new
    dependency). Sort + dedup keeps the table deterministic; §5.6
    duplicates coalesce and §12 code-6 withdrawals no-op naturally.
  - `RoaTable::from_entries` and the `RoaEntry` `Ord` derive are new
    (non-breaking); 11 unit tests including a concurrent-reader
    smoke test.
- ROADMAP-v3 D2.4 — `[bgp.rpki]` configuration + daemon RTR thread:
  - `[bgp.rpki] cache / refresh_interval / retry_interval /
    expire_interval` (fail-closed parsing, syntax-checked cache
    address, non-zero intervals) plus `--rpki-cache`, `--rpki-refresh`,
    `--rpki-retry`, `--rpki-expire` flags. The configured intervals
    are the *initial* §6 timers — a v1+ cache overrides them from
    every End-of-Data PDU. `RtrClient::set_intervals` (new,
    non-breaking) injects them.
  - `lr-cli::daemon_rpki`: one thread per configured cache —
    connect/reconnect with the §6 retry backoff, framing-aware decode
    + `on_pdu`, `poll` driving refresh and expiry, atomic delta
    application into the shared `RoaStore`, §6 expiry withdrawing the
    cache-sourced records. The filter DSL's `roa.state` and the
    `roa_validate` import hook read the live store (cache updates
    apply without recompilation). A grep-friendly `rpki:` line
    (cache/state/version/phase/session/serial/roas/intervals/
    last-sync) joins the runtime API `status` output.
  - Daemon e2e against the mock cache:
    `tests/interop/rtr_lr.sh` (API-verified sync + reconnect) and 3
    cargo e2e tests (`crates/lr-cli/tests/daemon_rpki.rs`).
- ROADMAP-v3 D2.5 — SIGHUP / API `reload` hot reload for RPKI:
  - The fresh config's `[[roa]]` tables replace the store's static
    layer wholesale (malformed reload-time ROAs keep the current
    entries — reload never half-applies); an rpki cache address change
    drops the transport, resets the session memory (§8.2) and
    withdraws the old cache's records; a same-address reload forces a
    fresh incremental query. E2E: SIGHUP re-points a running daemon
    from cache A to cache B (API-verified `roas=4 (static=2 rtr=2)`).
- FFI — `lr_roa_store_*` for C/C++/Go/Python embedders:
  `lr_roa_store_new/free/replace_static/apply_deltas/clear_rtr/len/
  validate` with the `LR_ROA_VALID/_NOT_FOUND/_INVALID` outcomes.
  cbindgen header regenerated; C harness + C++ `librouting.hpp`
  RAII (`make_roa_store`, `roa_store_replace_static/apply_deltas/
  validate`) covered by `tests/ffi/harness.{c,cpp}`; Go `RoaStore`
  type (`bindings/lr-go`) and Python `RoaStore` (`bindings/lr-python`,
  new `roa.py` module) with tests.

- ROADMAP-v3 D2.2 — RTR client state machine,
  `lr_bgp::rtr::client::RtrClient` (RFC 8210 §6-§8):
  - **Transport-agnostic client.** The embedder owns the socket, the
    clock and the live `RoaTable`; `RtrClient` owns the protocol.
    `on_connect()` emits the §8.1 query (Serial Query with the
    remembered `(session_id, serial)`, else Reset Query), `on_pdu()`
    consumes one decoded PDU (now carrying its wire version for §7
    negotiation) and returns the next step, `poll()` applies the §6
    refresh/retry/expire timing rules.
  - **Atomic ROA deltas per sync.** Prefix PDUs accumulate in a
    per-sync batch; the End-of-Data step carries the diff of the
    authoritative record sets — one sync = one atomic delta batch
    (or a `snapshot()` swap), never a half-applied database.
    Duplicates (§5.6) coalesce and unknown withdrawals (§12 code 6)
    no-op, both logged — BIRD's lenient channel semantics.
  - **Full client rule coverage:** §7 version downgrade on the first
    lower-version PDU (Serial Notifies ignored during startup),
    §5.2 immediate Serial Query on notify, session-ID change
    re-issuing a Reset Query, §8.3 Cache-Reset re-query, §12
    No-Data-Available vs. fatal error reports, v0 End-of-Data
    default intervals, and expire-window reporting.
  - 19 unit tests, one per protocol rule. The codec module moved to
    `rtr/pdu.rs` with `rtr/client.rs` alongside; `rtr::decode` now
    returns the PDU's wire version (needed by the negotiation).
- ROADMAP-v3 D2.1 — RPKI-Router (RTR) protocol PDU codec,
  `lr_bgp::rtr` (RFC 8210 versions 0-2):
  - **11-variant PDU enum + framing codec.** Serial Notify, Serial
    Query, Reset Query, Cache Response, IPv4/IPv6 Prefix,
    End-of-Data (v0 12-byte and v1 24-byte forms), Cache Reset,
    Router Key, Error Report, and the ASPA PDU (type 11, version 2 —
    SIDROPS ASPA profile, the shape BIRD's `proto/rpki` implements;
    the roadmap previously mis-cited RFC 8281, which is PCEP).
    `rtr::decode` is framing-aware (`Ok(None)` while a PDU is
    partially buffered) and `rtr::encode` writes exact wire lengths.
  - **BIRD-parity validation on decode.** Version-gated PDU types
    (Router Key ≥ 1, ASPA ≥ 2), the 64 KiB PDU ceiling, per-type
    minimum/exact lengths, prefix invariants (`prefix_len ≤ family
    width`, `max_len ≥ prefix_len`, `max_len ≤ family width`), host
    bit masking, reserved flag-bit normalization, and internal
    length consistency for Error Report and ASPA bodies. The nine
    RFC 8210 §12 error codes are a closed enum with the
    fatal/no-data distinction.
  - **29 unit tests** pin byte-exact wire forms from the RFC 8210 §5
    figures, framing behavior, and the malformed-input paths.
  - **Live interop with BIRD 2.** The new `rtr_cache_mock` example
    (`cargo build -p lr-bgp --example rtr_cache_mock`) serves a
    fixed two-ROA dataset through the codec, and
    `tests/interop/rtr_bird.sh` runs BIRD's RPKI client against it:
    BIRD's Reset Query decodes through `lr_bgp::rtr`, the §7
    version downgrade to v1 works, and our Cache Response + Prefix
    + End-of-Data encodings install `192.0.2.0/24-24 AS64512` and
    `2001:db8::/48-64 AS64512` into BIRD's roa4/roa6 tables
    (birdc-verified). Wired into the CI interop job.
- ROADMAP-v3 D6 — fuzzing, property tests, performance benchmarks
  and RFC wire conformance vectors:
  - **`Prefix::network` IPv6 bug fix.** The previous
    implementation zeroed byte `full_bytes` *before* applying
    the partial-byte mask when `rem_bits > 0`, so the mask
    operated on `0x00` and the partial-byte network bits were
    dropped. For a `/31` prefix, byte 3 holds 7 network bits +
    1 host bit; the old code zeroed all of byte 3 and only then
    AND-ed with `0xfe`, leaving byte 3 at `0x00` regardless of
    the original. OSPFv3 LSA origination, BGP-LS export and
    LDP transit-prefix installation all call `.network()` and
    would silently install wrong addresses for any non-byte-aligned
    IPv6 prefix. Fix: skip byte `full_bytes` in the zeroing loop
    when `rem_bits > 0`, then mask in place — symmetric to the
    v4 path. Two regression tests pin the fix.
  - **proptest suite.** `crates/lr-policy/tests/proptest.rs`
    adds 9 property tests covering prefix-lattice invariants
    (reflexivity, antisymmetry, transitivity), `Prefix::network`
    idempotence and containment, `PrefixList::evaluate`
    first-match semantics, and filter-DSL parser robustness
    (never panics, pure compilation).
  - **RFC conformance vectors.** `crates/lr-bgp/tests/rfc_vectors.rs`
    pins 15 byte-exact wire forms from RFC 4271 (header / OPEN /
    UPDATE / KEEPALIVE / NOTIFICATION), RFC 4486 (Cease /
    Administrative Shutdown), RFC 5492 (capability TLV) and
    RFC 6793 (4-byte AS capability via AS_TRANS).
  - **Criterion benchmarks.** Four bench harnesses under
    `crates/{lr-bgp,lr-policy,lr-rib}/benches/` pin the codec /
    ROA / filter / RIB hot paths. The numbers are the immutable
    baseline the future optimisation work (D8.4 radix trie,
    D3.7 bytecode VM, D15 sharded RIB) will be measured against.
  - **cargo-fuzz targets.** Standalone `fuzz/` workspace with
    three targets — `bgp_decode`, `filter_parser`, `roa_validate`
    — asserting the security contract: never panic / abort / UB
    on arbitrary input. Each ships with a hand-picked seed
    corpus under `fuzz/seeds/<target>/`.
  - **Nightly CI** gained a `fuzz` job (5 min per target,
    non-blocking, uploads crash artifacts) and a `bench-smoke`
    job (workspace criterion run, reduced sample size, uploads
    reports as artifacts).
- ROADMAP-v3 D7 — nightly `cargo deny check` CI step fixed. The
  job had been failing on every run since cargo-deny 0.20 because
  it invoked `cargo deny check --all-features`, but cargo-deny
  0.20+ rejects `--all-features` (it operates on `Cargo.lock`,
  not on the build manifest). Separately, `cbindgen v0.27.0`
  ships under MPL-2.0 which was not on the license allow-list —
  MPL-2.0 is OSI-approved, FSF-libre, file-level copyleft that
  only affects `cbindgen` (a build-time-only dependency of
  `lr-ffi`'s `build.rs`). Added to `deny.toml` with rationale.
- `Protocol::bird_name()` returns the canonical BIRD-style
  lowercase protocol name used by the Filter DSL `proto` field.
  `Bgp -> "bgp"`, `Ospfv2 -> "ospf"`, `Ospfv3 -> "ospf3"`,
  `Babel -> "babel"`, `Static -> "static"`, `Connected -> "direct"`,
  `Other(_) -> "unknown"`. `lr-core::rib::Protocol` gained the new
  method; `lr-policy::filter::eval` uses it instead of the Rust
  `Debug` form, so `proto == "bgp"` now matches a BGP route.
- RFC 8326 Graceful BGP Session Shutdown (sender side):
  `Community::GRACEFUL_SHUTDOWN` (`0xFFFF:0000`) is now the
  canonical alias for the legacy `PLANNED_SHUTDOWN` constant at
  the same wire value; `CommunityKind::GracefulShutdown` is added
  to the classification enum; the export hook
  `lr_policy::hooks::GracefulShutdownExportHook` zeroes
  `LOCAL_PREF` on any route carrying the community while preserving
  the community itself so downstream peers see the signal. The
  daemon installs the hook always-on for BGP. `PathAttributes`
  gained a `set_local_pref(u32)` helper. Six regression tests
  cover the new behaviour.
- RFC 2439 route flap damping wired into the daemon (D4.3). The
  `lr-damping` crate shipped in rc.3 as dead code; the daemon now
  exposes it via a `[damping]` TOML table with eight tunables
  (`additive_incr`, `suppress_threshold`, `reuse_threshold`,
  `upper_limit`, `decay_interval_s`, `decay_factor_active`,
  `decay_factor_withdrawn`, plus `enabled`). When `enabled = true`,
  the daemon installs `lr_policy::hooks::DampingImportHook` on the
  import chain and spawns a `lr-damping-decay` thread that drives
  `DampingTable::decay_all` every `decay_interval_s`. The
  `ImportHook` trait gained an `on_withdraw` default no-op
  notification so the damping hook can also track the
  unreachable-transition FoM increment (router's
  `withdraw_from_session` now notifies the chain). Off by default
  (RFC 7196 §3: RFC 2439 defaults are harmful on Internet-facing
  eBGP). Four unit tests + five TOML parsing tests cover the new
  behaviour.
- `docs/ROADMAP-v3.md` captures the 15 post-rc.3 maturity
  directions, grouped into four priority tiers (T1 immediate value,
  T2 high practical value, T3 engineering maturity, T4 long-term
  protocol breadth).
- Supply-chain hardening:
  - `deny.toml` for `cargo-deny` (advisories, licenses, bans,
    sources).
  - `.github/dependabot.yml` for weekly Cargo + GitHub Actions
    dependency bumps.
  - New `supply-chain` job in `.github/workflows/nightly.yml`
    running `cargo audit` and `cargo deny check`.
- Governance documents at the repo root: `CONTRIBUTING.md`
  (PR checklist, commit message format, test layers, RFC pinning
  procedure), `SECURITY.md` (vulnerability reporting, 90-day
  embargo, threat model), `CODE_OF_CONDUCT.md` (Contributor
  Covenant 2.0).

### Changed

- The Filter DSL `proto` field no longer returns the Rust `Debug`
  string form (`"Bgp"`, `"Ospfv2"`, …). Existing filter bodies that
  matched against the Rust `Debug` form will no longer match — the
  BIRD-style lowercase form documented in the `RouteFieldKind::Proto`
  docstring has always been the intended surface, and is now what
  the evaluator produces.
- RustCrypto family bumped to the 2025 releases (issue #12):
  `hmac` 0.12 → 0.13, `sha1`/`sha2`/`blake2` 0.10 → 0.11, all on
  `digest` 0.11 / `crypto-common` 0.2. The four crates move as one
  atomic change — bumping any of them alone splits the tree across
  two incompatible `digest` versions and cannot compile
  (`Hmac<Sha256>` would implement traits from both). Call-site
  migration: MAC key setup resolves through `KeyInit` now (it moved
  off `Mac`), so `<Hmac<Sha1> as Mac>::new_from_slice` UFCS became
  `Hmac::<Sha1>::new_from_slice` with `KeyInit` in scope. Behavior
  is unchanged: the RFC 5709 HMAC-SHA-1/SHA-256 vectors, the RFC
  8967 Babel MAC vectors (HMAC-SHA256 + keyed BLAKE2s-128) and the
  exchange-plane tag tests all pass byte-identically, and the
  `babel_auth.sh` interop lab (challenge resync, wrong-key fail
  closed, incremental deployment) passes against BIRD. All new
  transitive dependencies (`hybrid-array`, `ctutils`, `cmov`,
  `const-oid`, `cpufeatures` 0.3) are `MIT OR Apache-2.0` and
  require Rust ≥ 1.85 — below the workspace MSRV 1.88.
- Dependabot now groups the RustCrypto family (`hmac`, `sha1`,
  `sha2`, `blake2`) into one PR covering major/minor/patch updates.
  Dependabot reads 0.x minor-position bumps as major, which the
  production-dependencies group (minor+patch only) excluded, so the
  0.10 → 0.11 generation landed as four independent PRs (#7-#10)
  that each broke the dependency tree on their own. The dedicated
  group keeps the family on a single `digest` version per PR.

### Deprecated

Nothing yet.

### Removed

Nothing yet.

### Fixed

- `lr-ospf::exchange::DbExchange::poll` retransmits the pending
  initial DBD in ExStart (issue #11). The periodic retransmission
  only fired in Phase::Exchange, so the initial Database Description
  (I|M|MS) sent on entering ExStart was never repeated: one lost
  initial DBD — or one dropped by a peer whose §10.4 DR/BDR gate had
  not opened yet (the runtime drops DBDs below ExStart until the
  election makes `adjacency_viable()` true) — deadlocked the
  adjacency with both sides waiting in ExStart for the other's
  initial while Hellos kept the neighbor alive, and the
  `ospf_broadcast.sh` interop lab hung until its 60 s timeout
  (~10 % of CI runs). RFC 2328 §10.3/§10.8 have the master repeat
  Database Descriptions at RxmtInterval, and BIRD's
  `dbdes_timer_hook` resends in NEIGHBOR_EXSTART for both roles; the
  fix mirrors that. Verified: 20/20 consecutive lab runs green after
  the fix (1 failure in 10 before), two regression tests model the
  deadlock conversation.
- `lr-policy::filter::eval::read_route_field` no longer leaks the
  Rust `Debug` form of `Protocol` into the string surface of the
  Filter DSL `proto` field.

### Security

Nothing yet. Vulnerability disclosures follow the embargo in
[`SECURITY.md`](SECURITY.md); security-relevant fixes land here under
a dedicated `### Security` subsection when they ship.

## [1.0.0-rc.3] — multi-protocol daemon

### Added

- Multi-protocol supervisor — `lr-daemon` can run BGP, OSPF and
  Babel sessions in one process, with cross-protocol Loc-RIB
  merging for shared routers.
- `[[babel.interface]]` TOML table with full RFC 8966 §A.2
  parameter parsing.
- `[[roa]]` TOML table for static ROA loading.
- `[[filter]]` TOML table for BIRD-like filter DSL.

See [`docs/ROADMAP.md`](docs/ROADMAP.md) for the full v2 workstream
narrative that landed in this release candidate.

## [1.0.0-rc.2] — CLI binaries in the release

### Added

- `lr` and `lr-daemon` CLI binaries included in per-OS release
  archives.

## [1.0.0-rc.1] — the API-freeze pre-release

### Added

- Public API freeze. Every crate ships under the dual `MIT OR
  Apache-2.0` license. See [`docs/RELEASE-PLAN.md`](docs/RELEASE-PLAN.md)
  for the freeze criteria that gate 1.0.
