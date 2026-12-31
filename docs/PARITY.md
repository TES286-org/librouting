# Behaviour parity: lr against BIRD 2 and FRR

Where a routing RFC leaves an implementation latitude, mature
implementations take different sides of it, and interoperability depends
on knowing which side each speaker is on. This page is the single home
for every place lr differs from BIRD 2 (any 2.x) or FRR (8 and later),
taken from their own documentation and source rather than folklore. Read
it when you are migrating a configuration, or when you want to know
whether an lr default is deliberate before you "fix" it.

Each section states a divergence, what BIRD does, what FRR does, what lr
does, and how to change it. Sections that are pure reference mapping say
so. Where lr's default is the standard-conforming one, the section also
names the knob that selects the reference implementation's default.

The reference for dialect-level defaults when lr runs a BIRD or FRR
configuration file is [`COMPAT.md`](COMPAT.md); this page is about the
knobs themselves.

## 1. Route acceptance without policy (RFC 8212)

| Speaker | Knob | Default |
| --- | --- | --- |
| lr | `[bgp] ebgp_policy = "rfc8212" \| "accept-all"`, CLI `--ebgp-policy` | `rfc8212` |
| FRR | `bgp ebgp-requires-policy` | enabled in the traditional profile, disabled in the datacenter profile |
| BIRD | no knob - eBGP requires an explicit `import`/`export` | enforced |

- RFC 8212 section 3: a route from an external peer is not eligible for the
  decision process without an import policy, and must not enter that
  peer's Adj-RIB-Out without an export policy.
- FRR: without the incoming filter no route is accepted, without the
  outgoing filter none is announced, and changing the setting requires a
  session clear. The datacenter profile relaxes it.
- BIRD: "Due to RFC 8212, external BGP protocol requires explicit
  configuration of import and export policies." Other protocols keep the
  `import all` / `export none` defaults.
- lr: `rfc8212` denies both directions for an external peer without an
  explicit policy; iBGP and confederation-internal sessions are exempt.
  `accept-all` is the RFC 4271 section 9.1.3 default that RFC 8212 Appendix A
  calls out as the insecure deviation, and lr warns per policy-less
  external peer when it is selected.
- Change it with `--ebgp-policy accept-all` (or the `[bgp]` key, or the
  `lr: ebgp-policy` directive in a BIRD/FRR file). The interop labs pin
  `accept-all` on the lr side so that they exercise wire behaviour, not
  policy; `tests/interop/rfc8212_bird.sh` and `rfc8212_frr.sh` cover the
  default itself.

## 2. Enforce first AS (RFC 4271 section 6.3)

| Speaker | Knob | Default |
| --- | --- | --- |
| lr | `[bgp] enforce_first_as`, CLI `--enforce-first-as` / `--no-enforce-first-as` | off |
| FRR | `bgp enforce-first-as`, per-neighbour `no neighbor NAME enforce-first-as` | on |
| BIRD | `enforce first as <switch>` per protocol | off |

- Semantics agree: an eBGP UPDATE whose leftmost AS_PATH sequence segment
  does not start with the peer's AS is rejected before Adj-RIB-In. BIRD
  additionally treats it as a withdrawal, FRR logs and drops, and lr
  surfaces the rejection as one `RouterEvent::Log` per session.
- The defaults deliberately differ. RFC 4271 section 6.3 says a speaker MAY
  enforce, and a route-server session legitimately breaks the assumption
  -- FRR's own documentation says peering with a route server MUST disable
  the check. lr follows the permissive latitude.
- Scope: lr applies the check at eBGP and confederation boundaries and
  exempts iBGP, like the other two. FRR allows a per-neighbour override;
  the lr knob is router-wide.
- Change it with `--enforce-first-as` to get FRR's default.

## 3. Best-path tie-break: router ID or older route (RFC 5004)

| Speaker | Knob | Default |
| --- | --- | --- |
| lr | `[bgp] bestpath_compare_routerid`, CLI `--bestpath-compare-routerid` / `--no-bestpath-compare-routerid` | on |
| FRR | `bgp bestpath compare-routerid` | off |
| BIRD | `prefer older <switch>`, inverted polarity | off |

All three express the same pair of alternatives:

- **Deterministic router-ID tie-break (RFC 5004 section 3).** When local
  preference, AS_PATH length and MED are equal, prefer the lowest BGP
  identifier (ORIGINATOR_ID when present, else the peer's router ID).
  This is lr's default with `bestpath_compare_routerid = on`, BIRD's
  default (`prefer older` off), and FRR's non-default.
- **Prefer the older route (RFC 5004 section 4).** Prefer the route already
  selected. This reduces churn and is the oscillation-sensitive
  non-deterministic form. It is FRR's default, BIRD's `prefer older on`,
  and lr's `--no-bestpath-compare-routerid`.

## 4. Implicit IPv4 unicast activation

| Speaker | Knob | Default |
| --- | --- | --- |
| lr | `[bgp] default_ipv4_unicast`, CLI `--default-ipv4-unicast` / `--no-...`, per-peer `[peer] default_ipv4_unicast` | on |
| FRR | `bgp default ipv4-unicast` | on |
| BIRD | no knob - channels are explicit | n/a |

- FRR: "By default, only the IPv4 unicast address family is announced to
  all neighbors." `no bgp default ipv4-unicast` makes activation explicit
  per address family.
- BIRD has no implicit family: a session exchanges only the families of
  its configured channels and refuses a session whose capabilities match
  none of them (`Required capability missing`).
- lr's flag gates the RFC 4271 legacy section - withdrawals, NLRI,
  end-of-RIB - plus the implicit IPv4 unicast family. Because BIRD
  insists that the capability be advertised explicitly, the daemon adds
  IPv4 unicast to the advertised capability list when the flag is on,
  while FRR needs no such capability. The one flag therefore produces a
  different wire shape per peer dialect; that is a necessity, not a
  policy choice. With the flag off, the configured `mp_families` is used
  verbatim.
- Change it with `--no-default-ipv4-unicast`.

## 5. Local AS in a received AS_PATH (RFC 4271 section 9.1.2)

| Speaker | Knob | Default |
| --- | --- | --- |
| lr | `[bgp] allow_local_as = N \| "any"`, CLI `--allow-local-as [N]` / `--allowas-any`, per-peer `[peer] allow_local_as` | `0` |
| FRR | `neighbor PEER allowas-in [<1-10>\|origin]` | off |
| BIRD | `allow local as [<number>]` | off |

- All three reject a received AS_PATH containing the local AS by default
  and scope the relaxation to eBGP; iBGP is exempt everywhere, because
  the route would be a loop.
- `N` admits up to N occurrences: any `u32` in lr, 1 to 10 in FRR, any
  number in BIRD. `"any"`, `allowas-any` and BIRD's argument-less form
  disable the check entirely.
- lr's tolerance relaxes both of its own loop gates - the strict
  any-occurrence check (`safety.reject_as_loop`) and the count check
  (`safety.reject_excessive_as_loop` past `max_as_path_loops`) - so a
  peer with `allow_local_as = N` admits up to N occurrences whichever
  gate would have fired.
- Not modelled: FRR's `allowas-in origin`, which accepts only routes
  originated with the local AS - a different predicate from occurrence
  counting.

## 6. Soft reconfiguration inbound

| Speaker | Knob | Default |
| --- | --- | --- |
| lr | `[bgp] soft_reconfig_inbound`, CLI `--soft-reconfig-inbound` / `--no-...`, per-peer `[peer] soft_reconfig_inbound` | off |
| FRR | `neighbor PEER soft-reconfiguration inbound` | off |
| BIRD | no knob | always retains |

- FRR: without the knob, a route an import filter rejects is forgotten
  and the only recovery is a route refresh or a session clear. With it,
  the pre-policy routes are retained so policy can be re-applied with
  `clear ip bgp * soft in` without re-fetching.
- BIRD does not need the knob: every received route lives in a table and
  the filters re-run on a configuration change by design.
- lr uses the router pipeline and therefore stores post-policy
  Adj-RIB-In, so it needs an explicit second store like FRR. When the
  flag is on, the raw pre-policy routes are kept per session and
  `soft_reconfig_inbound(h)` re-runs the full import pipeline - the
  RFC 8212 check, the safety net, then the import hooks - without
  touching the session, the same walk FRR's `clear soft in` takes
  through `bgp_update`. The default is off, matching FRR and avoiding
  duplicate RIB memory per peer; RFC 2918 and RFC 7313 route refresh is
  the always-available alternative, exactly as in FRR.

## 7. Babel MAC incremental deployment (RFC 8967 section 5)

| Speaker | Knob | Default |
| --- | --- | --- |
| lr | `[[babel.key]]` plus `[babel] accept_unauthenticated`, CLI `--babel-key` / `--babel-accept-unauthenticated` | strict |
| BIRD | babel `key ...` per interface | strict |
| babeld | `key ...` / `auth` | strict |

- With keys configured, all three sign every datagram and drop
  unauthenticated ones. lr's `--babel-accept-unauthenticated` is exactly
  the RFC 8967 section 5 migration mode: send authenticated, accept
  unauthenticated. It is for rolling MAC authentication out across a
  running network and for interoperating with a speaker that cannot be
  upgraded.
- The verification side is full RFC 8967 section 4.3 either way - per-neighbour
  PC state, challenge and resync with rate limits, with the RFC 9467 section 3.1
  PC split and section 3.2 windows on top. The flag relaxes the acceptance of
  unauthenticated packets and never the signing.

## 8. Transport and session hardening (reference map)

These are standard features, not deviation knobs, but the configuration
surface differs per implementation, so the mapping is listed once.
TCP-AO availability differs as well: lr and BIRD speak it where the
Linux kernel supports it, and FRR's bgpd has no TCP-AO neighbour knob.

| Feature | lr | FRR | BIRD |
| --- | --- | --- | --- |
| GTSM (RFC 5082) | `[peer] gtsm`, `--gtsm` | `neighbor PEER ttl-security hops N` | `ttl security` |
| TCP MD5 (RFC 2385) | `[peer] md5_key`, `--md5-key` | `neighbor PEER password ...` | `password "..."` |
| TCP-AO (RFC 5925) | `[peer] tcp_ao_keys` plus `tcp_ao_algorithm` and `tcp_ao_maclen` | no bgpd knob | `key ... algorithm tcp-ao ...` |
| BFD single-hop (RFC 5881) | `--bfd`, `[peer] bfd` | `bfd` plus a bfdd profile | `protocol bfd` plus `bfd on` |
| BFD multihop (RFC 5883) | `--bfd-multihop`, `bfd_multihop` | bfdd `multihop` | bfd `multihop` |
| Maximum-prefix | `[peer] max_prefixes`, `max_prefix_action`, `max_prefix_threshold` | `neighbor PEER maximum-prefix N [warn-only]` | `max prefix N [restart\|warn]` |
| Route refresh (RFC 2918, RFC 7313) | always available, BoRR and EoRR when negotiated | always available | `enable/require (enhanced) route refresh` |

Notes:

- **Maximum-prefix.** lr defaults to the Warn action with a 75 % early
  warning (the BIRD and FRR convention). `max_prefix_action` also takes
  `teardown`, which reproduces FRR's hard reset: teardown sends a CEASE
  NOTIFICATION and purges the routes the peer installed (RFC 4271
  section 8.2.2). `restart` does the same and re-establishes the session after
  `max_prefix_restart_time` seconds; with a zero cooldown it is an alias
  for `teardown`.
- **TCP-AO.** lr's keys are installed on the socket through
  `lr-osroute::tcp_auth`, which needs a kernel built with `CONFIG_TCP_AO`
  (Linux 6.7 and later). On an older kernel the key install fails with
  `Protocol not available` and there is no fallback; use TCP MD5 or plain
  TCP with BFD. `tests/interop/tcp_ao.sh` probes this and skips cleanly
  elsewhere.

## 9. OSPF network type and DR election (RFC 2328 section 9.4, section 10.4)

| Speaker | Broadcast knob | Default network type | DR election |
| --- | --- | --- | --- |
| lr | `[[ospf.interface]] network_type = "broadcast"` | point-to-point | full section 9.4: Waiting window, BackupSeen and WaitTimer, the section 9.4 step-4 re-election, the section 10.4 adjacency gate, the section 12.4.2 Network-LSA |
| BIRD 2 | interface `type broadcast`, or auto-classified | auto: broadcast on multiaccess plus multicast media, ptp otherwise | full section 9.4 (`ospf_dr_election`) |
| FRR 10 | `ip ospf network broadcast` | auto: broadcast on ethernet-classed media | full section 9.4 (`ospf_dr_election`) |

- lr's daemon behaves p2p everywhere until a per-interface
  `network_type = "broadcast"` opts in, so existing labs keep their
  adjacency behaviour. The election follows the RFC step order and was
  cross-checked against BIRD's `elect_bdr` and `elect_dr` and FRR's
  `ospf_dr_election`: the identity is the IP interface address
  (section A.3.2) with a router-ID tie-break.
- While an lr broadcast interface is Waiting - one RouterDeadInterval
  after the interface comes up (section 9.3) - no adjacency forms, the same as
  BIRD's `can_do_adj` in `OSPF_IS_WAITING`.
- A secondary address on a broadcast interface stays a type-3 stub link
  when the primary address is described by a transit link. BIRD models
  each address as its own OSPF interface and FRR keeps one interface
  structure per connected prefix; in all three the extra prefix stays
  routed.

## 10. Dialect defaults when lr runs a BIRD or FRR file

A compat-loaded configuration follows its source dialect's defaults rather than
lr's own. The table lives in [`COMPAT.md`](COMPAT.md) section Dialect defaults,
next to the surface it describes; an `lr:` directive overrides any single
default explicitly.

## 11. ROA prefix-origin validation (RFC 6811)

| Feature | lr | BIRD | FRR |
| --- | --- | --- | --- |
| ROA source | `[[roa]] prefix, max_length, asn` | `roa table` plus a `protocol rpki` block | `rpki cache tcp HOST PORT` in `rpki` config mode |
| Validation trigger | `[bgp] roa_validate = true` | `reload in <bgp_proto>` (BIRD client) | load `-M rpki` module; ROA lookup is automatic on session establishment |
| Invalid action | `roa_invalid_action = "reject"` | `reject` filter action on a `roa_check()` reject | `neighbor PEER rpki strict` (drops invalid routes) + `match rpki invalid` route-map deny clause |
| Filter access | `roa.state == "invalid"` | `roa_check(table)` returns `ROA_VALID` / `ROA_INVALID` / `ROA_UNKNOWN` | `match rpki invalid` (inside `route-map NAME`) |
| Malformed ROA | fail closed | strict | strict |

## 12. BIRD-like filter DSL

lr's `[[filter]]` tables target a subset of BIRD's filter grammar. The
compiler in `lr-policy::filter` lowers a body to a flat instruction stream
executed by a stack-machine bytecode VM, with the tree-walking interpreter
kept as the semantic oracle. An equivalence table pins verdict and
attribute-state equality between the two engines so they cannot drift,
and the daemon precompiles every `[[filter]]` at startup so each
import/export evaluation takes the bytecode path.

| Feature | lr | BIRD |
| --- | --- | --- |
| `if`/`then`/`else` | yes | yes |
| `let` bindings | yes | yes (`int x = ...`) |
| Arithmetic `+ - * / %` | yes | yes |
| Comparison `== != < <= > >=` | yes | yes |
| Boolean `&& \|\| !` | yes | yes (`and or not`) |
| Bitwise `& \| ^ << >>` | yes | yes |
| Prefix-set `net ~ [ p{ge,le} ]` | yes | yes |
| `bgp.local_pref = N` | yes | yes |
| `bgp.communities += [ asn:val ]` | yes | yes |
| `bgp.as_path.prepend(N)` | yes | yes |
| `accept` / `reject` | yes | yes |
| `case` | yes, arms match by equality | yes, arms also match `{ge,le}` ranges (`val_in_range`) |
| `len(bgp.as_path)` | yes | yes |
| `roa.state == "invalid"` | yes | `roa_check()` |
| Bytecode compilation | yes, stack VM | yes, `f_line` |

Implementation and harnesses: `crates/lr-policy/src/filter/` for the
compiler, VM and peephole pass, and
`crates/lr-policy/benches/` for the criterion benches.

## 13. Babel multi-NIC with glob patterns

| Feature | lr | BIRD |
| --- | --- | --- |
| Per-interface parameters | `[[babel.interface]]` | `interface "eth0" { ... }` |
| Glob patterns | `name = "eth*"`, with `*`, `?` and `\` | `interface "eth*" { ... }` |
| Wired, wireless, tunnel | `type = "wired"` | `type wired` |
| RTT-based cost | `rtt_cost`, `rtt_min_us`, `rtt_max_us` | `rtt cost`, `rtt min`, `rtt max` |
| Per-interface keys | `[[babel.key]]`, global | `passwords`, per interface |
| First match wins | yes, in file order | yes, in file order |

## 14. Kernel FIB mirroring

Not a protocol knob, but a visible divergence in what an operator sees in
the routing table.

- **BIRD** installs routes through `protocol kernel` (or `protocol
  static`), whose `import`/`export` filters and preference decide what
  reaches the kernel.
- **FRR** routes between bgpd and the kernel through zebra, which
  arbitrates every protocol's contribution by administrative distance.
- **lr** installs kernel routes only when asked: `--install-kernel-routes`
  (or `install_kernel`, or the `lr: install-kernel` directive). The
  router pipeline owns the Loc-RIB, so the kernel mirror is opt-in and
  off by default. `tests/interop/bgp_kernel_install.sh` pins the
  learn, install, decide, forward and teardown contract on the real FIB
  of each platform.

## 15. Route aggregation

- **BIRD** aggregates through a `protocol aggregate` stanza that has its
  own table and filters.
- **FRR** aggregates with `aggregate-address`, which also takes
  `summary-only` and an `as-set` form.
- **lr** takes `[[aggregate]]` entries, originates the aggregate when at
  least one specific is present, zeroes the AS_PATH and sets
  ATOMIC_AGGREGATE and AGGREGATOR (RFC 4271 section 9.2.2.2). `summary_only`
  suppresses the more-specific routes from the Adj-RIB-Out, and `as_set`
  builds an AS_SET segment from the contributing ASes instead of
  ATOMIC_AGGREGATE. There is no per-aggregate filter; use a `[[filter]]`
  for the policy part. `tests/interop/aggregate_bird.sh` checks the
  shape against BIRD.

## 16. Egress MED and non-transitive attributes (RFC 4271 section 5)

Pure reference map - the three speakers strip the same attributes by
default, so no knob changes the outcome:

- **MED** leaves the speaker toward a plain eBGP peer only when the
  route is locally originated or the export policy set it. FRR removes
  it in `bgp_attr_adjust` before route-maps ("Remove MED if its an
  EBGP peer - will get overwritten by route-maps"), BIRD in
  `bgp_update_attrs` unless the filter set it this pass. lr runs
  `BgpPeer::strip_non_transitive_egress` at the same position. A
  route-server client keeps the MED (RFC 7947 section 2.5 transparent
  exchange), and a confederation peer keeps it under the RFC 5065
  section 5.2 exception. FRR's `neighbor X med-unchanged` and BIRD's
  `allow med` keep a learned MED toward eBGP; lr has no equivalent
  knob - the exceptions the RFC names are the only ones.
- **ORIGINATOR_ID and CLUSTER_LIST** stay inside the local member-AS.
  BIRD unsets both toward any peer outside it, FRR clears them on
  every non iBGP-to-iBGP direction, and lr strips them toward every
  peer outside iBGP and confederation-internal sessions.
- **Well-known communities (RFC 1997 section 2)** gate the advertisement:
  `no-advertise` withholds the route everywhere, `no-export` outside
  the local confederation, `no-export-subconfed` outside the local
  member-AS. BIRD and FRR enforce the same three gates; FRR relaxes
  them only for a transparent route-server client pair, which
  lr does not model.

## 17. Administrative distance model

Read this when a daemon runs more than one protocol and the same prefix
arrives from two of them, or when a migration relies on which protocol's
route lands in the kernel.

- **FRR** arbitrates in two layers. Each daemon submits one best path
  per prefix (`bgpd` runs the RFC 4271 section 9.1.2 decision process first),
  then zebra compares the submissions by administrative distance.
  BGP's distances are three-way (`bgpd/bgp_route.c`
  `bgp_distance_apply` over `lib/frrdistance.h`): eBGP 20, iBGP 200,
  locally originated (`network`, aggregates, redistribution) 200. OSPF
  is 110, Babel 100, static 1, connected 0.
- **BIRD** has no administrative distance. A channel's `preference`
  (higher wins, protocol-dependent defaults) orders the table's
  contributions, and same-protocol routes fall to the protocol's own
  algorithm.
- **lr** runs the same two layers in one ranking: a mixed candidate
  set first reduces each protocol's paths to that protocol's best
  (`lr_rib::RouteSelector::select` runs the BGP decision process for
  BGP paths - the locally originated step a redistributed copy wins
  with, the step FRR models as weight 32768), then the per-protocol
  winners arbitrate by the FRR distance table
  (`lr_core::rib::Protocol::default_admin_distance` and the
  `BGP_ADMIN_DISTANCE_*` split). A redistributed copy therefore keeps
  BGP's export set (FRR `bgpd` still submits it) while its local
  distance 200 keeps the source protocol's route in the shared
  Loc-RIB slot - the distance engine that stops a bidirectional
  redistribution pipe from feeding itself. There is no knob: an
  operator who needs different weights writes them as filter actions.

## 18. Minimum Route Advertisement Interval (RFC 4271 section 9.2.1.1)

Read this when a peer sees lr's UPDATEs arriving slower than a BIRD or
FRR peer's, or when a convergence-time comparison is being made.

| Speaker | Knob | Default |
| --- | --- | --- |
| lr | `bgp { mrai_ms }`, per-peer `mrai_ms` override (library: `SessionConfig::with_mrai_ms`) | 0 (off) |
| FRR | `neighbor PEER advertisement-interval (0-600)` | 0 (off) |
| BIRD | none | off |

- RFC 4271 section 9.2.1.1 paces the UPDATE stream per destination and offers
  two iBGP shapes: either the internal interval is shorter, or the
  procedure does not apply to internal peers at all. section 10 suggests
  30 s for eBGP connections and 5 s for iBGP connections.
- **lr ships MRAI off, matching both references.** An unset
  `mrai_ms` keeps 0 - no pacing - so a lr peer re-advertises
  steady-state changes as promptly as a same-topology FRR or BIRD
  peer and allocates none of the per-destination pacing state they
  never carry. An explicit `mrai_ms N;` (or `with_mrai_ms(N)` in a
  library embedder) turns the interval on; the daemon key resolves
  per-peer override over `[bgp]` global over the 0 default, and a
  SIGHUP that changes the resolved interval applies it in place - no
  session bounce (FRR's `neighbor PEER advertisement-interval` also
  takes effect without a reset). The value is capped at 600000 ms,
  the ceiling FRR's knob also enforces.
- **FRR ships MRAI off.** The `neighbor PEER advertisement-interval`
  command restores the pacing per peer; its user guide states the
  default advertisement interval is 0.
- **BIRD does not implement MRAI.** The knob does not exist in the
  BIRD 2 configuration language; BIRD's own development roadmap tracks
  MRAI as a missing feature.
- lr's withdrawals stay outside the interval: a withdrawal transmits
  immediately and does not consume the next advertisement's slot, so
  a withdraw->re-announce flap is paced against the last UPDATE that
  carried an advertisement, not against the withdrawal. The pacing
  anchors are released by a sweep that runs after 4096 withdrawals on
  a session and drops the anchors of destinations the session no
  longer advertises - without it, one anchor per ever-advertised
  prefix stays resident for the session's lifetime, where BIRD and
  FRR keep no per-destination state at all. A single withdrawal
  keeps its anchor, so flap pacing within the interval is unchanged.

## 19. Best-path selection steps the daemon can switch

The daemon exposes six steps of the RFC 4271 section 9.1.2.2 decision process
beyond the router-ID tie-break of section 3. Three follow FRR commands; three
have no FRR or BIRD counterpart because the references offer no way to
turn the step off.

| Step | lr | FRR | BIRD |
| --- | --- | --- | --- |
| MED across AS boundaries | `[bgp] always_compare_med`, default off | `bgp always-compare-med`, default off | `med metric`, default off |
| Missing MED | `[bgp] missing_med_as_infinity`, default off | `bgp bestpath med missing-as-worst`, default off | `default bgp_med <number>`, default 0 |
| Confederation members in AS_PATH length | `[bgp] count_confed_in_path_len`, default off | `bgp bestpath as-path confed`, default off | no knob: confederation segments count as zero length |
| eBGP over iBGP, section 9.1.2.2 (e) | `[bgp] prefer_externals`, default on | no switch: the external check always runs | no switch: the step always runs |
| Interior cost to NEXT_HOP, section 9.1.2.2 (f) | `[bgp] compare_igp_metric`, default on | no switch: the IGP cost check always runs | `igp metric`, default on |
| NEXT_HOP equals the peer's own source | `[bgp] prefer_next_hop_self`, default on | no such step | no such step |

The three FRR-spelled knobs carry FRR's own defaults, so a migrated
configuration behaves identically. The BIRD shapes differ in kind:
`med metric` is the same always-compare switch, `default bgp_med` sets
the value a missing MED reads as (any number stands where lr and FRR
offer a single worst switch), and BIRD's `igp metric` is the same
off switch lr offers. The eBGP-over-iBGP step runs unconditionally on
both references, so the lr off switch moves off both at once - it
exists for IGP-less test topologies where every candidate ties
through to the wire-shape tiebreakers.

`prefer_next_hop_self` is lr's own tiebreak, past the RFC 4271
section 9.1.2.2 (a)-(g) list: among paths whose equal-cost interior metrics
still tie, the path whose NEXT_HOP equals the peer's own transport
source wins - that path is the route the peer originated (interior
cost zero by construction) against one the peer re-advertises. FRR
and BIRD have no such step, so a tie that reaches it can resolve
differently on lr; `prefer_next_hop_self = false` reproduces the
references' result. The daemon injects the peer's transport source
under the private `LrPeerSourceAddress` tag at route learn time, so
the step is inert on library-embedded sessions that do not supply the
tag - a two-way tie among untagged candidates falls through to the
next tiebreak.

## 20. OSPF SPF-run pacing (RFC 2328 Appendix B)

RFC 2328 Appendix B recommends delaying route-table recalculations so
a burst of LSDB changes does not recompute the table per change. The
references take different shapes:

| Speaker | Knob | Default |
| --- | --- | --- |
| lr | `[ospf] spf_delay_ms` / `spf_hold_ms` / `spf_max_hold_ms`, CLI `--ospf-spf-delay-ms` &c. | `0 / 50 / 5000` ms (daemon); off (library) |
| FRR | `timers throttle spf <delay> <hold> <max-hold>` | `0 / 50 / 5000` ms |
| BIRD | `tick <number>` | `1` s |

- **FRR's algorithm is adaptive**: a change outside the hold window
  runs after the delay; a change inside it defers and the hold
  interval doubles per consecutive deferred run, capped at the
  max-hold. lr implements FRR's exact schedule computation (from
  `ospf_spf_calculate_schedule` in `ospfd/ospf_spf.c`) and ships
  FRR's same defaults, so a migrated configuration converges with
  identical pacing.
- **BIRD's is a fixed batching period**: every route calculation and
  LSDB cleanup waits for the next `tick` (default 1 s), no
  exponential backoff. A `spf_hold_ms 1000` with `spf_delay_ms 0`
  approximates BIRD's steady shape for lab comparisons, minus the
  doubling.
- **The lr library default is off** (`0/0/0`): every LSDB change runs
  the recompute chain inline, the contract library embedders and
  in-process tests drive (`DefaultRouter::feed_input` installs
  routes synchronously, no tick required). The daemon arms
  `0/50/5000` at startup - the daemon is where LSU bursts arrive.
  `spf_hold_ms 0` restores the inline behaviour on the daemon.

## 21. Graceful restart: announcing the restart state (RFC 4724 section 4.1)

The restarting speaker tells its helpers it is restarting through the
R bit in the Graceful Restart capability. The references derive that
state on their own; lr asks the operator:

| Speaker | Knob | Default |
| --- | --- | --- |
| lr | `[bgp] graceful_restart_state`, CLI `--graceful-restart-state` | off |
| FRR | none - the R bit is set while the startup timer runs or the speaker is in graceful restart (`bgp_open.c`) | automatic |
| BIRD | none - the R bit follows the daemon's recovery mode (`gr_recovery`, `packets.c`) | automatic |

- **FRR and BIRD detect the restart internally** - the R bit is on
  for OPENs built during the startup/recovery window. lr's daemon has
  no equivalent probe for "the kernel kept my FIB": the operator (or
  the service manager) knows whether the restart preserved forwarding,
  so the recovery run passes `--graceful-restart-state` and the next
  plain start leaves it off.
- **The window itself follows the RFC in all three**: the R bit stops
  once the restarting speaker's per-family End-of-RIB re-advertisement
  finished, so a mid-recovery re-establishment still announces the
  restart while a later flap does not.

## Deliberate non-parities

Recorded so that nobody "fixes" them by accident:

1. **lr's defaults are RFC-first.** Enforce-first-as is off, matching
   BIRD and the RFC latitude, although FRR defaults it on. The
   deterministic router-ID tie-break is on, matching BIRD and RFC 5004,
   although FRR defaults to the older route. The knobs let an operator
   select FRR's defaults per deployment.
2. **`ebgp_policy = "accept-all"` exists at all** because lab and
   route-server deployments need the RFC 8212 Appendix-A insecure mode.
   The daemon still warns per policy-less external peer.
3. **BIRD needs the IPv4 unicast capability advertised and FRR does
   not**, so the one `default_ipv4_unicast` flag produces per-dialect
   capability lists (section 4). This is a wire-level necessity.
