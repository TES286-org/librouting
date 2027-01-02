# Changelog

All notable changes to librouting are documented here. The format is based on
[Keep a Changelog](https://keepachangelog.com/en/1.1.0/), and this project
adheres to [Semantic Versioning](https://semver.org/spec/v2.0.0.html).

Pre-1.0 release candidates (`1.0.0-rc.N`) freeze the public API;
breaking changes after a `-rc` lands are recorded under the next
`-rc` heading with a `BREAKING CHANGE:` marker.

The narrative for each landed workstream is the commit history; this file
is the consumer-facing summary - protocol features that ship, breaking
changes that affect embedders, dependency bumps. Forward-looking work
lives in [`docs/ROADMAP.md`](docs/ROADMAP.md).

## [Unreleased] - minor

### Added

- **A runner-relative regression gate on the nightly bench.** The
  `bench-real-data` leg had correctness and convergence gates only,
  so the RSS and throughput numbers stayed artifacts a human had to
  read and a memory or CPU regression was not machine-visible.
  `tests/bench/regression_gate.py` compares lr against BIRD on the
  same run: same runner, same table, same minute, so host generations
  do not matter. Convergence time and peak/settled RSS stay within a
  ceiling with an order of magnitude of headroom, the settled route
  count must equal BIRD's, and the inbound soft reload's RSS peak
  stays within a multiple of lr's own settled size. A breach names
  the ratio, the ceiling and both sides, fails the leg, and lands in
  the artifact next to the series files; a run without a BIRD
  reference reports the skip and stays green. The unit tests cover
  each gate's pass, breach and skip paths.
- **Fuzz targets for every wire codec.** The OSPF v2/v3 packet
  codec, the OSPF LSA body decoders (fixed-format, SR, SRv6,
  Extended-LSA, Grace), the Babel TLV codec, the LDP PDU codec, the
  BMP collector codec and the MRT reader each gained a cargo-fuzz
  target with a committed seed corpus - six targets, closing the gap
  between SECURITY.md's "every wire codec" claim and the six targets
  that existed (the BGP family, the filter DSL, ROA and BFD). LDP
  (TCP 646) and OSPF (multicast-reachable) are real exposure
  surfaces; the nightly job runs each new target for five minutes.
- **LDP session authentication (RFC 5036 section 2.9.2).** `[ldp] md5_key` /
  `--ldp-md5-key` sets the RFC 2385 TCP MD5 password for every LDP
  session the speaker opens or accepts - one password serves each
  potential peer, the section 2.9.2 model. The session listener arms the
  wildcard key (fail-closed on kernels without `TCP_MD5SIG`), every
  dial connects through the armed socket so the SYN carries the MAC,
  and a SIGHUP that edits the key answers with a restart-required
  receipt instead of half-applying it to live sessions. Unset keeps
  plain TCP, the historical behaviour; FRR's per-neighbour
  `neighbor <lsr-id> password` override has no lr key yet. The
  `ldp_md5.sh` lab pins the right-key / wrong-key / FRR shapes.
- **LDP session events at the C ABI.** `lr_ldp_session_take_events` drains
  the events the session drivers buffer (`lr_ldp_session_start` / `_tick` /
  `_shutdown` / `_feed_pdu` / `_transport_closed`) into a
  `lr_ldp_session_event_t` array - SessionUp with its negotiated
  advertisement mode, loop detection and FT Session parameters, SessionDown
  with its reason, Notification status codes, address lists and every
  label-plane message with its FEC, label and loop-detection fields. Events
  that do not fit stay queued at the front, in order; the Go, Python and C++
  bindings follow.
- **BGP graceful-restart restarting speaker.** The RFC 4724 section 4.1 Restart
  State bit reaches the wire: `PeerConfig::graceful_restart_state` carries the
  posture into `open_capability`, the session seeds a per-family recovery
  window, and the R bit stays set while any family's End-of-RIB re-advertisement
  is pending. The router (`SessionConfig::with_graceful_restart_state`), the C
  ABI (`lr_session_config_with_graceful_restart_state`, additive), every binding
  and the daemon (`[bgp] graceful_restart_state`, `--graceful-restart-state`)
  expose the same knob.
- **OSPF-to-BGP-LS metric attributes.** Every Link NLRI carries the IGP Metric
  TLV and every metric-bearing Prefix NLRI the Prefix Metric TLV (RFC 7752
  section 3.3.2.4), so a controller can compute weighted paths; Node NLRIs, v3
  intra-area prefixes and SRv6 End SIDs keep an empty attribute (section 3.3),
  and a metric change re-advertises the NLRI instead of withdrawing and
  re-adding it.
- **Origination-family warnings.** `finalize` warns at load time when a
  `networks` or `labeled_networks` entry's family is carried by no
  `mp_families` surface, naming the missing family; IPv4 unicast is exempt
  while `default_ipv4_unicast` holds.
- **OSPF SPF pacing.** `DefaultRouter` carries FRR's adaptive schedule (RFC
  2328 Appendix B, FRR `timers throttle spf`), configured through the `[ospf]`
  keys `spf_delay_ms` / `spf_hold_ms` / `spf_max_hold_ms` (CLI
  `--ospf-spf-*`, FRR's 0 / 50 / 5000 ms defaults) or
  `DefaultRouter::set_ospf_spf_throttle_ms`; the library default stays off, a
  SIGHUP re-arms in place, and `lrctl status` answers the armed triple.
- **FRR peer-group conversion.** `lr-daemon translate frr` maps
  `neighbor <pg> peer-group` onto a `peer-template` block and the member line
  onto the member's `extends` key, so group-level settings survive conversion
  instead of materialising a stub peer that drops at the remote-as pass.
- **`mrt_feed` config keys.** `mrt_feed` / `mrt_feed_cap` are top-level `.lr`
  DSL keys on every file frontend (a file overrides the `--mrt-feed` /
  `--mrt-feed-cap` flags), `finalize` refuses an orphan cap with one message,
  and a reload that changes the pair reports a restart-required receipt.
- **`--mrai-ms` startup flag.** The RFC 4271 section 9.2.1.1 Minimum Route
  Advertisement Interval is settable on the command line (`--mrai-ms MS`, the
  CLI form of `[bgp] mrai_ms`): `0` disables the pacing and the 600-second
  ceiling rejects unit-confused values.
- **Reverse real-data bench leg.** `lr mrt to-bird` writes the dump's
  prefixes as a BIRD static-route fragment and BIRD exports its own table
  over eBGP; the new `lr mrt diff --prefixes` checks that no prefix in the
  source's dump is missing from the target's (the prefix-set mode exists
  because a locally-originated route carries no AS path).
- **OSPFv3 Instance ID.** The RFC 5340 section A.3.1/section 4.2.2 Instance ID
  flows end to end: `SessionConfig::with_ospf_instance_id` and the
  `lr_router_add_ospf_session_ext` C ABI argument carry it onto the session,
  Hellos and flooded LS-Updates carry it, and the receive boundary drops a
  packet whose Instance ID does not match the interface. The
  `[[ospf.interface]] instance_id` key exposes it (v3-only; `finalize` rejects
  it under v2), and an instance change at reload restarts the unit.
- **Live path attributes on `routes` lines.** A BGP row appends the
  well-known attributes it carries to both the runtime API `routes` line and
  the `show route` line (`as-path=`, `origin=`, `local-pref=`, `med=`,
  `communities=`, `large-communities=`), and the `lrctl` table gains an ATTRS
  column plus one JSON field per attribute.
- **BFD local Demand mode.** `BfdSession::set_demand` installs or clears local
  Demand mode (RFC 5880 section 6.6): the D bit rides the wire once both systems
  are Up, the bit change initiates the section 6.6 Poll Sequence, the
  receive-based detection timer suspends while the peer is silent at our
  request, and the section 6.8.4 window bounds an unanswered poll. The surface
  is `lr_bfd_session_set_demand` / `lr_bfd_session_demand` (Go, Python and C++
  bindings included).
- **Named neighbours.** `sessions` / `show sessions` now render one row per
  neighbour, reporting the live direction's state tagged with `name=` and
  `direction=in|out` (a peer that both dials and accepts no longer shows as
  two rows, one permanently idle), `sessions directions` splits every pair
  apart, and every session-addressing command (`show session`, `session
  <target> <op>`, `neighbor <target>`) accepts the configured name or the
  numeric handle. `lrctl` also resolves its API socket without `--socket`
  through `LRCTL_SOCKET` or the config's `api_socket` key.
- **ARM64 CI and release artifacts.** aarch64-unknown-linux-gnu and
  aarch64-pc-windows-msvc now build and test natively on GitHub-hosted ARM
  runners as merge gates, and the release matrix gains
  `librouting-linux-aarch64.tar.gz` and `librouting-windows-aarch64.zip`.
- **`next_hop_self` / `next_hop_self_force` / `next_hop_preserve`.** The
  per-session NEXT_HOP egress keys (per peer and router-wide in the DSL,
  both converter dialects) resolve into one `lr_bgp::NextHopPolicy` layered
  over the role default, with `lr_router_set_next_hop_policy` at the FFI and
  the Go, Python and C++ bindings following; contradictory combinations are
  load errors.
- **RFC 9234 OTC procedures.** A session with a role configured now runs
  the full section 5 set in both directions - the ingress withdrawal checks
  (rules 1-2), ingress tagging (rule 3), egress stamping (rule 1) and the
  egress propagation refusal (rule 2); a session without a role is
  unchanged.
- **Multi-address BGP listening.** `listen_addr` is repeatable (once per
  address in the DSL, and `--listen` on the command line) and each address
  gets its own bound, armed socket in a listener slab; startup refuses two
  addresses that share one kernel bind slot, and the reload diffs the
  listener table per address (a DSL surface - the TOML converter subset
  keeps its single key).
- **PATHS-LIMIT Cease teardown.** The new `[bgp] paths_limit_action` key
  (`discard` (default) or `teardown`) and `paths_limit_cease_subcode`, with
  per-peer overrides, choose what happens when an inbound Add-Path path
  exceeds the locally advertised limit; `teardown` sends the
  draft-ietf-idr-addpath-paths-limit-00 section 4 Cease NOTIFICATION with its
  Figure 2 data field, once per session lifetime.
- **Real-data RIB replay benchmark.** `lr-daemon --mrt-feed <file>` loads a
  TABLE_DUMP_V2 RIB dump into the Loc-RIB at startup and the existing export
  path advertises the best routes, `lr bench replay --mrt` measures Loc-RIB
  parse / install throughput and storage-side path-selection correctness,
  and `lr bench fetch` downloads a public RIB dump; a multi-speaker harness
  runs lr, BIRD and FRR targets against the fed daemon and diffs their
  Loc-RIBs with `lr mrt diff`.
- **FRR best-path comparison for MRT replay.** The real-data benchmark
  captures FRR's selected IPv4 paths and compares them prefix by prefix with
  the librouting and BIRD MRT dumps; a fixture check fails both comparisons
  when a selected path changes.
- **OSPF / OSPFv3 / Babel interface-set reload.** The three non-BGP daemons
  reload their interface sets on SIGHUP / runtime-API `reload` with per-unit
  atomicity: a removal closes its adjacencies and flushes its LSAs or
  session, an add resolves against the kernel, and a re-tune updates cost /
  timers / priority / auth in place. Daemon-wide OSPF auth and
  graceful-restart helper policies swap in place, and a validation failure
  keeps the running configuration unchanged.
- **Atomic BGP configuration reload.** A SIGHUP / runtime-API reload replaces
  the BGP configuration atomically and restarts only the changed units: a
  reconfigured peer closes with the matching RFC 4486 section 4.1 Cease, policy
  recompiles and swaps in place with a soft re-import or an RFC 2918
  ROUTE-REFRESH, and the listener, BFD timers and origination follow; everything
  fallible is validated before anything changes. The follow-up hardening round
  fans the ROUTE-REFRESH out over every MP-BGP family, gives collision groups a
  monotonic allocator, and restores the startup banner's filter counts.
- **FFI session-close variants.** `lr_router_reset_session` (Cease / 4
  Administrative Reset) and `lr_router_deconfigure_session` (Cease / 3 Peer
  De-configured) join `lr_router_shutdown_session` in the C ABI so an
  embedder can drive a reload-shaped lifecycle; the Go / Python / C++
  bindings follow.
- **`lrctl` pretty status output.** `lrctl` gains
  `--format=plain|pretty|json|json:pretty` and `--color=auto|always|never`:
  the `pretty` renderer (the TTY default) draws section headings, aligned
  tables, colour-coded session states and human-friendly uptime and memory,
  while the plain wire form and the JSON shapes are byte-for-byte unchanged.
- **BGP capability block.** Eight capabilities land on the OPEN surface -
  RFC 5291/5292 ORF, RFC 8654 Extended Message, RFC 9234 BGP Role (with the
  2/11 Role Mismatch NOTIFICATION), FQDN, BFD Strict-Mode, Software Version,
  PATHS-LIMIT and Link-Local Next Hop - each with a typed codec and
  `PeerConfig` / daemon-config keys. The follow-up round fixes
  `Capability::encode_set` length wrapping, shares the FQDN 253-octet
  budget, refuses partial trailing tuples, withholds a 16-octet IPv6
  NEXT_HOP for IPv4 unicast without RFC 5549, and refuses RFC 8277 labelled
  SAFI in MP_REACH / MP_UNREACH.
- **RFC 9072 Extended Optional Parameters Length.** The OPEN codec emits the
  base RFC 4271 encoding while the optional parameters fit in 255 octets and the
  RFC 9072 extended form above that, accepts the extended form on receipt per
  section 2, and rejects an overrunning extended region with a Bad OPEN Length
  NOTIFICATION; OPEN and KEEPALIVE stay at the RFC 4271 section 4.1 4096-octet
  ceiling after Extended Message negotiation (RFC 8654 section 4).
- **Filter DSL per-protocol route attributes.** The filter DSL exposes
  `bgp.pmsi_tunnel` (read-only `bool`), `ospf.metric1`, `ospf.metric2`,
  `ospf.tag`, `ospf.router_id`, `babel.metric`, `babel.seqno` and
  `babel.router_id` (read-only `int`, reading 0 when the route does not
  carry the attribute, like BIRD's eattr references), with `defined()`
  distinguishing "absent" from "present but zero". The Rust API grows the
  matching `RouteFieldKind` and `AttrType` variants, `FilterContext`
  methods and `PathAttributes` accessors - breaking for downstream `match`
  exhaustiveness - while the C ABI surface is unchanged. The BIRD
  translator renames `ospf_metric1` / `ospf_metric2` / `ospf_tag` /
  `ospf_router_id` / `bgp_pmsi_tunnel` to the lr spellings.
- **Kernel FIB export filter.** The `[kernel] export_filter` key names a
  `[[filter]]` that the kernel mirror consults before every plain,
  blackhole and LSP install: an explicit `reject` keeps the route in the
  Loc-RIB for BGP / Babel export while leaving the FIB untouched (BIRD
  `protocol kernel { export filter ... }` parity). The name is resolved by
  `config check` and compiled fail-closed at startup.
- **IBM Power / IBM Z CI.** The CI covers
  `powerpc64le-unknown-linux-gnu` and `s390x-unknown-linux-gnu` through
  cross-builds plus a native job on the IBM Power-Z runner labels, keeping
  the non-x86_64 coverage shape consistent with RISC-V (issue #95).
- **OSPF daemon authentication.** `[ospf.auth]` and the `--ospf-auth-*`
  flags wire all three strategies end to end: `type = "simple"`
  (SimplePassword, RFC 2328 section D.2), `type = "crypto"` with `key`, `key_id`
  and `algorithm` (the RFC 2328 section D.3 / RFC 5709 HMAC trailer with
  anti-replay), and the RFC 7166 trailer for OSPFv3 - where
  `type = "simple"` is rejected, since RFC 5340 section A.3.1 removed the
  auth_data field. Every outgoing packet is signed and every received
  packet is verified before the LSDB sees it; the default `null` is
  unchanged (issue #92).
- **OSPF `rxmt_interval`.** `SessionConfig::with_ospf_rxmt_interval`, the
  `[ospf] rxmt_interval` / `[[ospf.interface]] rxmt_interval` keys (alias
  `retransmit_interval`) and `--ospf-rxmt-interval` override the RFC 2328
  Appendix B retransmit gap per session, defaulting to the 5 s BIRD / FRR
  value; BIRD `retransmit` and FRR `ip ospf retransmit-interval` now
  translate (issue #92).
- **Per-peer administrative shutdown.** `[[peer]] shutdown` (backed by
  `PeerConfig::admin_down` / `SessionConfig::with_admin_down`) keeps the
  connector passive, refuses that peer's inbound connections, and tears
  down an Established session with the RFC 4486 section 3 / RFC 8203 section 2
  Administrative Shutdown Cease; FRR `neighbor X shutdown` and BIRD
  `disabled` now translate (issue #92).
- **Four-octet-AS orchestration helpers.** `lr_bgp::extensions::asn4`
  replaces its placeholder module with the `advertised` / `negotiated` /
  `peer_as4` helper set (RFC 6793); the negotiation posture, wire format
  and public ABI are unchanged (issue #92).
- **`aggregate-address` `summary-only` / `as-set`.** FRR `aggregate-address ...
  summary-only` now suppresses every more-specific route from the Adj-RIB-Out
  (RFC 4271 section 9.2.2.2 c) and `as-set` builds the AS_SET of contributing
  ASes, re-originated when the set changes (section 9.2.2.2 d); the
  `[[aggregate]] summary_only` / `as_set` keys and the additive
  `DefaultRouter::add_aggregate_with_options` carry them (issue #92).
- **`redistribute ... route-map` translation.** FRR
  `redistribute <proto> route-map NAME` lands on the `[[redistribute]]`
  pipe's `allow` list when the route-map is a pure prefix-list allow (every
  entry `permit`, only `match ip address prefix-list`, `le 32` / `le 128`
  rows); richer shapes carry an unmapped note describing what was dropped,
  and `ipv6 prefix-list` definitions now parse (issue #92).
- **Per-area SRv6 database cache.** `Lsdb::version()` exposes a content
  revision counter, and the OSPFv3 recompute path caches the RFC 9513
  projection per area keyed on it, so refresh ticks and unchanged
  recomputes skip the LSDB walk; `run_spf_v3_with_srv6` /
  `run_spf_v3_extended_with_srv6` accept a pre-projected database
  (issue #92).
- **SRv6 locator reachability for every route type.** The v3 SPF computes RFC
  9513 section 5 locator routes for inter-area, AS-external and NSSA TLVs with
  their section 16.4 metric shapes instead of only intra-area; `SpfLocatorRoute`
  gains public `internal_cost` and `route_type` fields (breaking for Rust
  construction, `#[non_exhaustive]`), with the C ABI unchanged (issue #92).
- **Exchange-plane feature-gate test.** A companion test pins the daemon's
  fail-closed contract: `--exchange-plane` on a binary built without the
  feature exits with code 2 and logs the reason (issue #92).
- **RFC 9084 Prefix Source sub-TLVs.** The SRv6 Locator TLV parses and emits the
  section 2.1 Prefix Source OSPF Router-ID (type 4) and section 2.2 Prefix
  Source Router Address (type 5) sub-TLVs, with a wrong-length sub-TLV
  invalidating the parent; the two new public fields on `Srv6LocatorTlv` are
  breaking for Rust literal construction (issue #92).
- **OSPF ECMP next-hop sets.** The SPF relaxation records every
  equal-cost parent's next hop (RFC 2328 section 16.1 (4)) instead of only the
  first: `SpfRoute::next_hop` and the v2 / v3 result maps become
  `Vec`-shaped, inter-area routes collect every equal-cost ABR's first
  hop, and `lr_ospf_spf_route_t` carries `next_hop_count` plus an inline
  16-entry `next_hops` array - a breaking change for both surfaces
  (issue #92).
- **SRv6 `Behavior` enum growth.** The enum models the RFC 9800 NEXT-CSID
  family (End, End.X, End.T, End.B6.Encaps / End.BM, End.LBS / End.XLBS)
  and the RFC 10018 `End.DTMC4` / `End.DTMC6` / `End.DTMC46` decap
  behaviors with their IANA wire values, and the flavor classifier methods
  cover them (issue #92).
- **Structured BGP message inspection (C ABI).** `lr_bgp_decode_message`
  returns an owned `lr_bgp_message_t` and per-variant readers expose the
  OPEN, NOTIFICATION, ROUTE-REFRESH and UPDATE fields (parameter walk,
  AS_TRANS unwrap, withdrawn / NLRI / attribute entries), with C++ /
  Python / Go wrappers (issue #92).
- **Seg6local `End.DT4` / `End.DT46` / `End.B6.Insert` / `End.B6.Encaps`.**
  `Seg6LocalRoute` installs the four behaviors the Linux kernel implements (RFC
  8986 section 4.8 / section 4.9 / section 4.14) with their required
  `SEG6_LOCAL_VRFTABLE` / `SEG6_LOCAL_SRH` parameters and rejects stray ones,
  through the additive `with_vrf_table` / `with_srh` builders.
- **`HelloBody::interface_id`.** OSPFv3's reuse of the v2 `network_mask`
  wire slot for the Interface ID (RFC 5340 section A.3.2.1) gains
  self-documenting accessors - `interface_id()` / `with_interface_id()` on
  the Rust side plus the additive `lr_ospf_hello_interface_id` FFI alias -
  leaving the frozen field name and the v2 accessors unchanged
  (issue #92).
- **`templates/bgp-rr` route-reflector scaffold.** The template is now a working
  in-process iBGP route-reflector demo (RFC 4456 section 3): it drives each
  configured `--client` session to `Established` and verifies the
  `ORIGINATOR_ID` / `CLUSTER_LIST` attributes on the wire. A `templates` CI job
  builds and tests every template so a regression fails here, not in a
  downstream copy.
- **Exchange-plane policy role (RFC 9234 section 3.1).** `lr-cli` exposes the
  role end to end: the `[bgp] exchange_plane_policy_role` router-wide key, the
  `[[peer]] exchange_plane_policy_role` override and the
  `--exchange-plane-policy-role` flag validate the five vocabulary words at
  parse time, and the wire exchange stamps the matching role byte on the
  policy-intent record instead of a hardcoded `ROLE_UNSET`.
- **FRR `network PREFIX route-map NAME` at origination.** A new
  `[[bgp.network_route_map]]` table applies a route-map when a `networks`
  prefix is originated - `set` actions rewrite the route before it enters
  the Loc-RIB and a `deny` verdict suppresses origination (RFC 4271
  section 9.1.2.1) - through the new
  `DefaultRouter::originate_family_with_route_map` and
  `PolicyHooks::route_map`, failing closed at startup on an unknown
  route-map name or a prefix outside `networks`. The FRR converter and the
  `.lr` DSL round-trip the qualifier instead of noting it unmapped.
- **OSPFv3 type-7 NSSA routes.** `nssa_routes_v3` and `nssa_routes_v3_extended`
  compute type-7 NSSA routes for OSPFv3 (RFC 5340 section 4.4.3.6 / RFC 3101
  section 2.5) from legacy `0x2007` and Extended-LSA `0xA027` LSAs, honouring
  the NSSA-only forwarding-address and ASBR-reachability rules and the P-bit
  default-route install rules. `originate_v3_nssa_lsa` and the `LS_TYPE_NSSA`
  constant are new for emitters; the type-7 to type-5 translation remains
  v2-only.
- **Python and Go `Route` bindings.** The bindings expose every reader and
  bulk replacer the C ABI ships: Python gains `next_hop()`, `origin()`,
  `tag()` and `ext_communities()` readers plus `set_large_communities()` /
  `set_ext_communities()`; Go gains `NextHop()`, `Origin()`, `Tag()`,
  `Metric()` and `SetLargeCommunities()` / `SetExtCommunities()`. The C ABI
  itself is unchanged.
- **OSPF LSA retransmission list.** A new `lr_ospf::retransmit` module
  (`LinkStateRetransmissionList`) implements the RFC 2328 section 13.5 / section
  13.6 / section 13.7 flood bookkeeping: flooded LSAs are recorded per
  neighbour, acked entries drain on LS-Ack, and entries unacked for
  `RxmtInterval` are re-flooded as unicast LS-Updates, so a dropped LS-Update or
  LS-Ack no longer leaves the LSDBs permanently out of sync.
- **RFC 4724 Graceful Restart helpers.**
  `lr_bgp::extensions::graceful_restart` gains the `advertised` /
  `peer_offered` / `negotiated` / `open_capability` triple plus
  `peer_restart_time` and `peer_restart_state` readers, and now hosts
  `advertised_families` (moved from `long_lived`, which re-exports it); the
  FSM builds the OPEN capability through the module instead of inlining it.
- **Unified OSPFv3 origination path.** `lr_ospf::origination` re-exports
  every public v3 origination helper (`originate_v3_*` from `lsa::v3`,
  `lsa::e_v3` and `abr`) so an embedder building an OSPFv3 speaker has one
  module to grep; the original module paths keep working.
- **BGP-LS Instance-ID.** The RFC 9552 section 3.2 Instance Identifier is now
  configurable per `[bgp_ls] instance_id` / `--bgp-ls-instance-id` and
  threaded through the OSPF and EPE projections instead of being hardcoded
  to 0 (the banner surfaces only non-zero values). Breaking Rust change:
  the four `DefaultRouter` BGP-LS projection methods gain an `instance_id`
  parameter; default-0 wire output is byte-identical.
- **RTR Router Key and ASPA deltas (RFC 8210 section 5.10 / section 5.11).**
  `RtrClient` surfaces BGPsec Router Key and ASPA PDUs as typed deltas -
  `router_key_deltas` / `aspa_deltas` on `ClientStep` plus
  `router_key_snapshot()` / `aspa_snapshot()` - instead of accepting them as
  unused; no BGPsec or ASPA validation is run. The C ABI grows
  `lr_router_key_entry_t` / `lr_aspa_entry_t`, matching delta structs and
  accessors on `lr_rtr_client_step_t`, surfaced through the C++, Go and Python
  bindings.
- **Exchange-plane IGP cost hint.** `EgressInput` gains `igp_metric` and
  `damp_fom` fields, and the FSM populates `igp_metric` from the route's IGP
  metric tag so the LRXP `HintRecord` carries the sender's real IGP cost to the
  NEXT_HOP (RFC 4271 section 9.1.2.2 step (g)) instead of a hardcoded 0; unset
  fields keep the wire output byte-identical, and `damp_fom` is reserved for a
  follow-up.
- **MP-BGP NLRI readers on `lr_bgp_message_t`.** Nine new C ABI functions
  (`lr_bgp_message_update_mp_reach_present` / `_family` / `_next_hop` /
  `_nlri_count` / `_nlri_at` and the `_mp_unreach_*` counterparts) walk
  the MP_REACH_NLRI / MP_UNREACH_NLRI lists of a decoded UPDATE, including
  the End-of-RIB marker shape (present with zero NLRI), with matching C++,
  Go and Python surfaces and two new `BgpNextHopKind` variants
  (`V6LinkLocal`, `V6GlobalLinkLocal`).
- **Peer-level BGP flap suppression (issue #99).** A new `lr-peer-health`
  crate demotes flapping peers at `(peer, AFI/SAFI)` granularity - an EWMA
  baseline plus three sliding windows drive tiers L0..=L3, `reselect`
  consults a dynamic `PeerHealthLookup` to restrict candidates to the
  lowest non-empty health tier, and an escalated peer's prefixes are
  marked stale until a fresh UPDATE re-admits them. `[bgp.peer_health]`
  gates the rollout modes `off` / `observe` / `shadow` /
  `shadow-best-path` / `limited` / `full` (flippable on SIGHUP), `lrctl
  show peer-health` renders per-session state, and a C ABI handle plus
  bindings expose the table.
- **Advanced ROA loading (issue #100).** New `[[bgp.roa_source]]` tables
  load ROAs from mtime-watched files or periodically fetched HTTP(S) URLs
  in `native` or `bird` format, optionally piped through a `jq` or `awk`
  transform program (`lr_bgp::roa_loader::{parse, RoaFormat,
  RoaLoaderError}` is the public parser surface), always preserving the
  previous snapshot on a failed fetch or parse; SIGHUP re-points live
  loaders, `status` renders one line per source, and the fixed `json` /
  `csv` parsers plus the `lr_roa_store_replace_static_from_text` C ABI
  entry point (with its Go and Python wrappers) are removed. The review
  pass rejects a `[[roa]]` block missing `prefix` (previously defaulted
  to `0.0.0.0/0`), raises the fetch cap to 256 MiB, and gives transform
  subprocesses a 60 s timeout with process-group kill.

### Changed

- **Housekeeping batch.** `TimerQueue::cancel` rebuilds the queue with
  a linear heapify, `BinaryHeap::from(Vec)`, where the push-based
  collect paid n O(log n) insertions; cancel is hot on the session
  queues because every BFD state change re-cancels the detect timer.
  BREAKING (Rust, 2.0-window debt): the unreferenced public
  `lr_policy::as_path_filter::parse_as_path_2` helper is removed, as is
  the private `DefaultRouter::rib_mux` field; the `RibMux` API stays
  with the FFI. The translate entry point is named after the binary
  that dispatches it (`lr-daemon translate`), including the converter's
  output banner and the regenerated golden corpus. The nightly
  bench-smoke comment counts the twelve criterion harnesses across
  seven crates. RELEASE-PLAN section 4.1 records the 2.0 corrective
  window: which CI gates run advisory while the 1.x line accumulates
  the debt and when they return to blocking. The multiple-RIB / VRF
  gap has an explicit post-2.0 ROADMAP entry with COMPAT.md pointing
  at it.
- **`daemon_ospf3` is `daemon_ospfv3`.** The OSPFv3 daemon-mode
  module was the one place that spelled the protocol "ospf3" while
  everything else - `SessionConfig::ospfv3`, `Protocol::Ospfv3`,
  the docs - writes OSPFv3. The file, its test module and every
  reference use the `daemon_ospfv3` name now; the operator-facing
  engine label stays `ospf3` in the `--protocol` combinations, the log
  line prefixes and the reload report, because that surface is
  configuration rather than a module name.
- **The RFC 2328 section 13.1 LSA comparison carries every rule, and a dead
  neighbour's crypto-auth record resets.** Which of two instances of
  an LSA is more recent is decided by the full section 13.1 order - sequence
  number, then (equal sequences) the larger checksum, then the
  MaxAge-only instance, then the younger instance when the ages
  differ by more than MaxAgeDiff (15 minutes) - with the stored copy
  comparing at its age now, aged locally since install, and the same
  comparator serving both the receive-install path and the Database
  Exchange procedure (section 13.1's own requirement that the two agree).
  The OSPFv2/v3 crypto-auth anti-replay records reset when the
  neighbour transitions to Down (section D.5.3's explicit rule): a peer that
  rolled its sending sequence back to 0 (the section D.3 rollover the RFC
  prescribes) re-establishes after RouterDeadInterval as specified,
  instead of comparing below the stale record forever.
- **Usage banners are declared and rendered.** The `lr`, `lrctl` and
  `lr-daemon` banners - and every one-line `usage:` hint, including the
  runtime API's refusal replies - come from one renderer
  (`crates/lr-cli/src/usage.rs`): the banner is data (title, synopsis,
  sections of `label => help` entries) and the renderer computes the
  column alignment, the word wrapping and the terminal width, so an
  entry can be reworded without re-counting spaces. A colour variant
  (bold headings, grey labels) turns on when the destination is a
  terminal that advertises colour support; `NO_COLOR` opts out and the
  runtime API's wire replies stay plain. Riding along: `lr-daemon translate`
  usage hints name the binary that actually dispatches the subcommand
  (`lr-daemon translate ...`), the daemon's `help` reply renders the same
  command table on the Unix socket and the Windows named pipe from one
  declaration, and a bare `mrt` on the runtime API answers with
  `usage: mrt <path>` instead of the unknown-command reply (the line
  is trimmed before dispatch, so the spelling never reached the arm
  the reply was written for).
- **MRAI defaults to off.** An unset `mrai_ms` keeps 0 - no RFC 4271
  section 9.2.1.1 pacing - instead of the RFC's suggested 30 s eBGP / 5 s
  iBGP, matching both references: FRR's
  `neighbor PEER advertisement-interval` defaults to 0 and BIRD does
  not implement MRAI. A paced lr peer re-advertised steady-state
  changes up to 30 s later than either and held one pacing anchor per
  advertised prefix per session they never allocate. The C ABI
  session constructors (`lr_router_add_bgp_session[_ext]`) take the
  same 0 default. An explicit `[bgp]` / per-peer `mrai_ms` (or
  `with_mrai_ms` in a library embedder) turns the interval on as
  before; the value keeps its 600000 ms ceiling and the in-place
  SIGHUP apply.
- **Filter reject visibility.** Every filter series the metrics endpoint
  already carries gains `lr_filter_rejects_total{direction,filter}` - a
  `Drop` verdict is otherwise silent (the route never reaches the RIB and
  nothing says why), so a filter rejecting the whole feed read as a peer
  that stopped sending. The first rejection of a series also logs one warn
  naming the filter, a sample prefix and the reason a `reject "..."`
  statement carried; FRR and BIRD log route-map denials per route at debug
  level, the counter plus one sample keeps the surface scrapeable.
- **Out-of-range community literals fail at parse.** A well-known community
  pattern whose AS half exceeds 65535 (`[ 70000:1 ]`) is a parse error:
  the RFC 1997 wire form is two octets, so the pattern could never match
  and an assignment of it could never land. The spelling surfaced before as
  a per-route evaluation failure on the assignment path - and as a silent
  never-matching filter on the match path.
- **OSPF 2-Way in one Hello.** A Hello that lists the local router fires
  `HelloReceived` and `2-WayReceived` in the same packet (RFC 2328
  section 10.2, the BIRD/FRR pairing), so a cold adjacency reaches 2-Way and the
  ExStart decision on the first Hello instead of one HelloInterval later.
- **OSPF LS-Ack instance matching.** An LS-Acknowledgment clears a
  retransmission entry only when it names the same instance - equal
  sequence number and checksum with matching MaxAge class (RFC 2328
  section 13.7; FRR's `ospf_lsa_more_recent`, BIRD's `lsa_comp`), logged as a
  questionable acknowledgment otherwise - where it previously cleared on
  LSA identity alone and could stop the section 13.6 retransmission of an
  instance the neighbor had not acknowledged.
- **Import hot-path attribute work.** The private-tag stamps the router
  applies to every learned route (`LrPeerSourceAddress`, `LrPeerBgpId`)
  write straight into the contiguous attribute bag instead of rebuilding
  the map form around them - 2xN heap allocations per route the import
  no longer pays - and the per-route read-side gates follow: the
  `enforce-first-as` and `allowas-in` checks decode the AS_PATH off the
  bag, and the safety net decodes it once for all its gates and formats
  the rejection key only when a gate fires. A new
  `safety_check` criterion bench pins the net's per-route cost
  (3.3x faster on the clean path, 1.4x on the loop-rejection path).
- **`TimerQueue::tick` catch-up.** A periodic timer that missed more than one
  deadline - a clock step or a long stall between pumps - fires once and
  rearms from `now` instead of replaying one firing per skipped period, and
  a saturated re-arm deadline drops the timer, so a large step bounds the
  walk to the heap size instead of the missed-period count (BIRD's timer
  catch-up behaves the same).
- **MRAI anchor sweep.** A sweep runs per session after 4096 withdrawals and
  releases the `last_sent` anchors of destinations the session no longer
  advertises, so a full-table feed no longer pins one map entry per prefix for
  the daemon's lifetime.
- **Export-walk skip for unchanged re-arrivals.** The reselect checks the
  ranked set against the stored one first (`LocRib::set_unchanged`) and skips
  the egress walk when nothing moved, so a soft reconfiguration or a refresh
  storm no longer pays O(table x sessions) of churn whose diff is discarded.
- **Egress attribute bag re-interning.** Every egress candidate merges onto
  its interned instance after the strip and the export hooks, so N export
  sessions share one bag per distinct stripped form instead of holding one
  private bag per (session, prefix).
- **Clone-free reselect ranking.** The tier restriction, the ranking and the
  stale filter run in place over the owned candidates and the egress pass
  reads the same `Vec` before `install_set` consumes it, so a
  re-announcement pass over a converged table clones one route per prefix
  instead of three.
- **Inline Loc-RIB path sets.** A shard's map value is a `PathSet` whose
  `One` arm holds the single route inline in the map node, so a complete
  Internet table drops 1.4M side allocations; the public API (`paths`,
  `iter_sets`, `sets_for_prefix`) still hands out `Vec<Route>`.
- **Standalone daemon reload receipts.** The standalone daemons' own reload
  closures now report the surfaces they cannot apply - `[shutdown]`,
  `[[static.route]]` (which also re-applies on reload), the OSPFv3 SRv6
  origination knobs, `kernel { export_filter }` body edits, the Babel
  `import_filter` / `export_filter`, the manual-socket auth globals and `bgp
  exchange_plane_keys` rotation - as restart-required receipts instead of
  silent no-ops.
- **Exchange-plane damping FoM.** The feasibility hint's `damp FoM` field
  (feature `exchange-plane`) is wired through a private attribute tag
  (`LrDampFom`, code point 248): the daemon's damping import hook stamps the
  prefix's RFC 2439 figure of merit onto imported routes with flap history,
  and the egress path reads it back; the tag is never transmitted.
- **Off-thread SIGHUP reload.** The reload runs on a short-lived `lr-reload`
  thread holding the same gate the API `reload` command holds, so a stalled
  configuration read no longer parks the engine loops; a SIGHUP arriving while
  one runs is coalesced, and the API command stays synchronous.
- **Off-thread LDP final flush.** A `CloseConnection`'s queued Notification (RFC
  5036 section 3.5.1.2.7) drains on a short-lived `lr-ldp-final-flush` thread
  that owns the deregistered socket, so one peer that stopped reading no longer
  parks every session for the 500 ms write timeout.
- **Contiguous attribute bag.** An `Attributes` set is one tag-sorted buffer
  (181 bytes for the seven-attribute Internet shape where the `BTreeMap` took
  roughly 660), one allocation per distinct set after interning; `get` and
  `iter` return an `AttributeView` borrowing the bag instead of allocating,
  with `AttributeView::to_owned_attribute` rebuilding the by-value form.
- **Load-time family and origination list validation.**
  `DaemonConfig::finalize` refuses an unknown `mp_families` name and an
  unparseable `networks` / `labeled_networks` entry with an error naming the
  recognised family values or the offending entry, instead of a per-session
  warning and a silently narrowed advertisement set; the reference doc now
  names the fifth family (`bgp-ls`, RFC 7752) the session builder has
  recognised all along.
- **Documented boundary conditions.** Five implementation boundaries reach the
  tracking docs: the SRv6 locator intake installs algorithm-0 locators only,
  inbound peers on a shared BGP listener share one auth configuration, LDP and
  BMP stay outside the shared-router supervisor, the LDP collision path
  approximates RFC 5036 section 2.5.4.2 by dial-role pre-assignment, and the
  exchange plane's feasibility hint always carries `damp FoM = 0`.
- **Daemon best-path selection knobs.** Six `[bgp]` keys (and matching
  `--flag` / `--no-flag` CLI pairs) reach the daemon - `always_compare_med`,
  `missing_med_as_infinity`, `count_confed_in_path_len`, `prefer_externals`,
  `compare_igp_metric`, `prefer_next_hop_self` - hot-reloading with one
  report line per knob that moved; multipath installation stays
  library-only.
- **`PeerTopology::can_advertise` speaker scope.** The iBGP re-advertisement
  gate takes the local speaker's reflector status as a new
  `local_is_reflector` parameter and applies the RFC 4456 section 6 condition,
  instead of passing on peer labels alone. BREAKING (Rust + C ABI,
  2.0-window debt): the parameter is added at the tail of
  `PeerTopology::can_advertise` and `lr_bgp_peer_topology_can_advertise` (the
  C++ wrapper keeps source compatibility through a defaulted argument).
- **Peer-health aggregates from a per-tier census.** A four-bin per-tier
  census moves one count per insert, tier transition and removal and every
  counter derives in constant time, so a steady-state `account_update` at
  1 000 sessions drops 3.47 us to 150 ns and the tick's growth drops from
  quadratic to linear.
- **`LocRib::diff_since` history-window signal.** `diff_since` /
  `diff_since_by_family` return `None` for a generation the 16-entry history
  ring no longer retains, instead of answering a partial diff as a complete
  one; the C ABI's `lr_loc_rib_diff_since` returns `1` with zeroed counts,
  and the C++, Python and Go `RibDiff` carry a `history_lost` /
  `HistoryLost` flag. The return-type move is a 2.0-window break recorded
  in the semver gate's debt list.
- **Intern table keyed on bag content.** The intern table's entry is a flat
  pair - the bag's content hash plus the weak reference, inline in one
  `hashbrown::HashTable` allocation - and the lookup hashes the bag in place,
  dropping the boxed encoding copy per distinct set; at the full Internet
  table's distinct-set count the resting footprint drops 129.6 MB to
  17.8 MB. `AttrInternTable`'s public surface is unchanged.
- **Per-session table dumps walk one family shard.** The initial dump and
  the ROUTE-REFRESH re-advertisement read the family shard the session speaks
  (`LocRib::iter_sets_by_family`) instead of cloning the whole Loc-RIB per
  spoken family - a v6-only session's initial dump over a 400,000-route
  dual-stack table runs 129 ms where the full walk took 466 ms, identical
  bytes on the wire.
- **Default log level.** Per-route records (`route installed` / `route
  withdrawn`, the kernel mirror's per-route lines) move from `info` to
  `debug`, and admission-gate rejections log a bounded volume - the first in
  full, one running-total line per decade crossing, the final count at
  teardown - instead of one line per rejected route.
- **Route counting from shard totals.** `show routes count`, the metrics
  scraper's per-protocol gauges and `paths_len` read the shards' running
  totals instead of cloning every route per query - `lrctl routes count`
  answers in the API-socket round trip where the walk took over 100 ms at
  400,000 prefixes.
- **Cross-route attribute interning.** The `AttrInternTable` interns every
  attribute bag onto one shared instance per distinct set; the router's
  import path and the MRT feed loader merge the bags they receive, two
  interned sets compare equal through one pointer check, and the full
  dual-stack table's replay fits in 1.69 GB where the pre-interning build
  was OOM-killed in the same 4 GB sandbox.
- **Single-prefix route queries.** The runtime API grows the point form
  `routes <prefix>`, and `lrctl routes show <prefix>` / `show route
  <prefix>` answer through the new Loc-RIB point reads (`sets_for_prefix` /
  `paths_for_prefix`), so only the named prefix's paths cross the socket; a
  prefix that does not parse is refused loudly.
- **`lrctl` whole-command argument.** `lrctl -s sock "routes count"` splits
  the quoted whole command on its spaces, so the quoted and the split
  spellings are the same command (`birdc`-style); data tokens keep their
  whitespace-free rejection.
- **Nightly real-data bench.** The nightly replays the full uncapped RRC26
  dual-stack table, points the Criterion bench at the same dump, and a
  second job feeds three collectors' dumps into one target daemon running
  multi-peer best-path selection; a whole-dump prefix cap now counts per
  address family, so a capped dual-stack feed keeps both stacks.
- **Egress UPDATE NLRI packing.** The initial dump and the ROUTE-REFRESH re-dump
  group the snapshot's routes by their egress form and pack each group into
  shared UPDATEs filled to the session's message ceiling (RFC 4271 section 4.1
  4096 octets, RFC 8654 section 3 65535 with Extended Message) - the shape RFC
  4271 section 4.3 designs - while every route still runs the full per-route
  egress pipeline.
- **`mrai_ms` daemon configuration.** The daemon takes `mrai_ms` under
  `[bgp]` and per `peer` block - milliseconds with `s`/`ms` suffixes, capped
  at 600000, `0` disables, unset keeps the 30 s eBGP / 5 s iBGP role
  defaults - and a SIGHUP that changes the resolved interval applies it in
  place, with no session bounce.
- **Copy-on-write attribute bags.** The `Attributes` map lives behind a
  reference count with copy-on-write on the first mutation, and the BGP
  receive path converts the UPDATE's attribute set once per message and
  hands every NLRI's route a reference to it (RFC 4271 section 4.3); the public
  type, its methods and the C ABI are unchanged.
- **Streaming MRT feed load.** The loader ranks, truncates and releases
  each prefix's candidates when the next prefix's record starts, so the fed
  source's load peak drops from 118 MiB to 66 MiB and its settled resident
  set from 115 MiB to 63 MiB at 50,000 prefixes.
- **Inline Adj-RIB-Out entries.** The per-prefix value holds the
  `(identifier, route)` pair inline and promotes to the map only at a second
  distinct transmit identifier, so 200,000 single-path entries take 376
  bytes per advertised prefix instead of 1,725; the public `AdjRibOut`
  surface is unchanged.
- **Last junk-drawer FFI modules.** `misc_helpers.rs` and `enum_extras.rs`
  dissolve along their content seams (`babel_metric.rs`, `ldp_session.rs`,
  `ospf_sr.rs`, `bfd.rs`, `bmp.rs`, and the rest), and the shared `name_ptr`
  buffer moves beside the last-error string; no exported symbol, signature
  or header value changes.
- **Remaining PR-named FFI modules.** `babel_batch.rs`,
  `constants_batch.rs`, `policy_batch.rs` and `gap_fill_batch.rs` dissolve
  into content-named modules (`babel_route_table.rs`, `constants.rs`,
  `policy_chain.rs`, `mpls.rs`, `bfd_auth.rs`, `filters.rs`, `core_util.rs`,
  ...); the regenerated `include/lr_ffi.h` is byte-identical.
- **Batch-named FFI source files.** `gap_fill_3.rs` and the `core_extras*`
  pair move to content-named modules (`bgp_peer_config.rs`, `srv6_srh.rs`,
  `rib.rs`, `core_buf.rs`, `core.rs`, `core_util.rs`); no exported symbol,
  signature or header layout changes.
- **Nightly CI matrix.** The Power-Z nightly drops the POWER9 entry and
  runs the two approved images, macOS moves from per-push CI to the nightly
  (the release workflow still builds both architectures per tag), and the
  interop job turns off Ubuntu's AppArmor unprivileged-userns restriction so
  the rootless netns labs run instead of skipping (#95).
- **Runtime-API reply escaping.** The daemon now escapes every
  non-printable, non-ASCII or backslash character in a free-form reply
  value at the render boundary (`\u{...}` spellings), covering session and
  protocol names, the peer-advertised FQDN and Software Version, config and
  MRT-dump paths and interface names, so a newline in a configured peer
  name can no longer forge a reply line; the FQDN and Software Version
  decoders accept any valid UTF-8 again, and `lrctl` renders the spellings
  per format (`json` decodes them back).
- **LDP engine event loop.** The LDP daemon now rides one `mio::Poll`
  (discovery sockets, the TCP listener, every session stream with
  WRITABLE-interest partial writes), with the poll timeout at the earliest
  timer deadline, instead of the ten-wakeups-a-second poll-and-sleep sweep;
  the graceful shutdown flush is unchanged.
- **TOML configuration dialect removal.** Startup, `SIGHUP`, API `reload`
  and `config check` now refuse a TOML config with a one-line error naming
  the migration command (`lr-daemon config to-dsl <file> > <file>.lr`);
  the converter still parses the subset, a reload without an explicit
  dialect detects the file's dialect, `config to-dsl` keeps a configured
  `bgp_ls.instance_id` (RFC 9552 section 3.2), and the `config-deprecation`
  status line and `lr_config_dialect_deprecated` gauge are gone (BREAKING
  for operators loading `.toml` files).
- The `lr-daemon` root module is split along its engine seams (BGP, Babel,
  the kernel mirror, the BMP collector, the BGP-LS driver, address
  resolution); pure move plus re-exports, no behaviour change.
- **Boolean config keys.** The `[ldp]`, `[safety]` and `[bgp_ls]` sections
  now accept the documented spelling set (`true|false|1|0|yes|no|on|off`)
  through the shared fail-closed parser, instead of only `true`/`false`.
- **Impossible-value rejection.** `--ospf-rxmt-interval 0` now fails with
  the same diagnostic the DSL reports instead of silently clamping to 1,
  and a `max_prefix_threshold` above 100 fails with a `0..=100`-range
  error naming the key, in the global `[bgp]` section, per-peer and on the
  command line alike.
- **Protocol-set inference.** A config that spells no `protocol` key now
  infers the set from its engine content (BGP peers or a listen address,
  OSPF, Babel or LDP tables; no engine content keeps the BGP default),
  spelling the key pins the set exactly, and Babel gains the
  ignored-tables warning OSPF and LDP already carried.
- **IBM Power-Z CI (#95).** The s390x and ppc64le native builds and tests
  move from per-push CI to the nightly `ibm-pz-native` matrix on the
  Power-Z runner labels; ppc64le gains native execution for the first
  time, and the per-push cross-build safety net stays.
- **Test and lab configs in `.lr`.** The e2e/config-surface test suites and
  the BIRD/FRR interop labs now generate their daemon configurations in
  the native `.lr` dialect instead of TOML heredocs (the TOML-surface
  fixtures stay on purpose), and `lr-daemon yang render` loads through the
  shared dialect-aware loader so `.lr` inputs render the same instance
  data.
- **Speaker identity reload.** A SIGHUP / runtime-API reload that changes
  `local_as` or `router_id` is applied as one daemon-wide unit instead of
  being refused with a restart-required diagnostic: every peer's sessions
  close with the RFC 4486 section 4.1 Administrative Reset Cease and re-add with
  the fresh identity, and the runtime API and metrics endpoint read the
  identity live.
- **Damping re-tune on reload.** A reload that keeps `[damping]` enabled
  re-points the live table through `DampingTable::update_config`,
  preserving the figure-of-merit history (FRR `bgp dampening` re-tune
  semantics); a raised `reuse_threshold` reactivates qualifying suppressed
  entries on the next decay pass.
- **`cargo semver-checks` gate suspended.** The Rust API-surface CI job
  carries `continue-on-error` through the 1.x -> 2.0 transition so the
  intentional pre-2.0 breaking changes do not block PRs; the gate blocks
  again at the 2.0.0 cut, and the additive-only `abi-freeze` job stays
  blocking throughout.
- **Babel no longer imports kernel connected routes by default.** A
  standalone `--protocol babel` daemon previously imported and re-announced
  the system's connected routes; the import is now opt-in through
  `[babel] import_kernel_routes` (default off), while BGP / OSPF daemons
  keep it.
- **BIRD / FRR converter renders the native `.lr` DSL.** `lr-daemon
  translate bird|frr` and compat mode map the source dialect into the typed
  config IR and render it through the one shared DSL emitter instead of the
  deprecated TOML subset - the prerequisite for the TOML removal - with
  unmapped source lines carrying their block context and a hold time past
  the RFC 4271 section 4.2 ceiling failing the conversion by peer name.
- **s390x native CI on a self-hosted runner.** The IBM matrix job is
  replaced by a single `s390x-native` job on a self-hosted runner; ppc64le
  native coverage is removed until a runner is available and stays
  cross-build only (issue #95).
- **CI apt installs retry.** Every `apt-get update` / `apt-get install`
  step in `ci.yml` passes `-o Acquire::Retries=5` with a 15-minute ceiling,
  so a transient mirror stall no longer fails a job.
- **Windows daemon tests spawn detached.** The test harness spawns
  `lr-daemon` with `DETACHED_PROCESS | CREATE_NEW_PROCESS_GROUP` so
  nextest's CTRL_C / CTRL_BREAK coordination cannot tear the daemon down
  mid-test.
- **`RedistributionPipe::allow_prefixes` typed as `Vec<Prefix>`.** The
  pipe's allow list drops the unstructured `(IpAddr, u8)` tuples for the
  typed `Prefix` every caller already holds - breaking for direct Rust
  constructors, with matching behaviour and the C ABI unchanged
  (issue #92).
- **`CommunityList` / `AsPathFilter` no-`bgp` stubs.** Built without the
  `bgp` feature, the `evaluate` stubs now deny the route instead of
  silently permitting every route past a configured filter.
- **`SetAction` fail-closed without `bgp`.** `apply_set_checked` returns
  `ApplySetError::RequiresBgpFeature` for `SetLocalPref` / `SetMed` /
  `PrependAs` / `AddCommunity` when the `bgp` feature is off, and
  `RouteMap::evaluate` denies the route on error; the legacy `apply_set`
  keeps its signature but logs the dropped action instead of silently
  no-oping.
- **Filter VM invariant errors.** Six `unreachable!()` arms in the filter
  bytecode VM now return `EvalErrorKind::InternalInvariant` with the
  offending instruction's source span instead of panicking on the
  production data path.
- **BFD daemon verbose logging.** The BFD supervisor emits per-datagram
  `log_trace!` and per-drop `log_debug!` records, gated by the
  `LR_BFD_DEBUG` env var and the per-component severity filter, and the
  now-exercised `log_debug!` / `log_trace!` macros drop their
  `#[allow(unused_macros)]` annotations.
- **Windows `ConnDeps` cleanup.** The dead `socket_path` field is removed
  from the Windows runtime-API server's `ConnDeps` struct - Windows named
  pipes leave no socket file to remove, so the Unix-parity field was never
  read.
- **Multi-threaded RIB.** `LocRib` takes `&self` with a per-`NlriFamily`
  shard lock, so a write in one family never blocks selection, iteration
  or export in another, and the runtime API and metrics endpoints read
  through a shared `Arc` handle (`rib_handle()`) instead of waiting behind
  the writer's tick. Breaking (Rust): public readers return owned values
  (`best()` yields `Option<Route>`, `paths()` yields `Vec<Route>`, the
  iterators yield owned routes); the FFI symbols are unchanged.
- **Event-bus wiring.** The daemon's ticker becomes the sole publisher on
  `lr_router::event_bus::EventBus` and the kernel mirror runs as a
  subscriber on its own thread, so kernel route I/O no longer runs under
  the router's writer lock; `EventBus::close` is the shutdown handshake
  that drains every subscriber before exit (the OSPFv3 graceful-restart
  reaper's withdrawals now reach the kernel), and the metrics endpoint
  surfaces `lr_event_bus_published_total` / `lr_event_bus_dropped_total`
  (the bus drops events on a slow subscriber and never blocks the
  publisher).
- **Lock-free event bus.** Each subscriber queue becomes a bounded
  lock-free MPMC ring with no mutex on the push or pop path, and
  `publish` walks the subscriber list under a read lock, lazily pruning
  dead subscribers and moving the event into the last live one without a
  clone. Breaking (Rust): `EventBus::subscribe` returns the new
  `EventSubscriber` type instead of `std::sync::mpsc::Receiver` (same
  `try_recv` / `recv_timeout` API).
- **`lr-core` optional features removed.** The unused optional `serde` and
  `once_cell` dependencies are gone, so a downstream manifest enabling
  `lr-core/serde` or `lr-core/once_cell` no longer resolves.

### Fixed

- **Contract alignment across the C ABI.** `lr_rtr_client_on_pdu_raw`
  answers the packet-feeder contract (`LR_ERR_CODEC`, -5) on a decode
  failure, the code the crate's error table reserves for the feed
  entry points, instead of the generic `LR_ERR_OTHER`. The two BGP
  peer entry points whose panic fallback said `LR_ERR_NULL` now say
  `LR_ERR_PANIC`, keeping a panic distinguishable from a NULL-handle
  rejection. `lr_filter_context_t`'s doc comment is no longer split
  by module constants, so the generated header carries its full
  safety text; `lr_osroute_platform_name` documents its per-thread
  buffer and lifetime, the route entry points document the -6 a
  malformed prefix actually answers with, the MP_REACH next-hop
  projection doc no longer claims a 32-byte kind-4 `addr` slot, and
  the LDP engine drain entry points document their flat record
  layouts instead of pointing at enumeration helpers that do not
  exist.
- **MPLS route deletion is idempotent.** The rtnetlink MPLS backend's
  delete paths treat `-ESRCH` ("no such route") as success, the same
  posture as the IP-route and SRv6 backends, so a double withdraw or
  a mirror reconcile over an already-removed route no longer reports
  a spurious failure. Verified against the kernel's
  `mpls_route_del` (label-keyed deletes answer 0; IP-route encap
  deletes answer -ESRCH when the route is gone).
- **The RUNBOOK's damping-reload story matches the daemon.** Both
  places claiming damping cannot be turned off by a reload now
  describe the implemented behaviour: dropping `enabled = true`
  passes the import hook through, re-imports the routes it was
  holding and stops the decay thread.
- **The session-handle budget is enforced, not asserted.** Session
  handles pack into the high 24 bits of a u32 TimerId, so a handle
  past `0x00ff_ffff` routes timer expiries to a foreign session. The
  budget was two `debug_assert`s - a release build handed out a
  wrapped handle silently - and reaching the line needs 16.7M
  registrations, a churn count a long-running process can genuinely
  reach, not a simultaneous peer count. The allocator now refuses the
  registration with an error naming the budget; `add_session`
  surfaces it, and an OSPF virtual-link materialization that cannot
  allocate logs an operator-visible line and retries on the next
  pass instead of corrupting the timer routing.
- **A more-recent OSPF LSA inside the MinLSArrival window is discarded
  on receive.** RFC 2328 section 13 step (5)(a) says a router with a
  database copy installed less than MinLSArrival (Appendix B, 1
  second) ago discards a new, more-recent instance *without
  acknowledging it* - the retransmit ladder re-delivers it after
  RxmtInterval, by which time the window has passed. lr installed
  every more-recent instance unconditionally, so a flapping or
  misbehaving originator could drive install, flood and SPF on every
  arrival. The gate lives in the exchange driver's `on_ls_update`,
  shared by the v2 and v3 receive paths, consults the area LSDB the
  caller passes, and discards an in-window instance without acking,
  request-queue credit or flood - the BIRD section 13 (5a) and FRR
  `ospf_flood` `min_ls_arrival` shapes. `Lsdb::install` itself stays
  unconditional: the throttle is a receiver's rule, and the
  self-origination, exchange and MaxAge-flush paths that install
  through it keep their own spacing. BREAKING (C ABI, 2.0-window
  debt): `lr_ospf_db_exchange_on_ls_update_packet` gains the `lsdb`
  and `now_ms` parameters the gate needs - the same parameters the
  DBD and LS-Request entry points already take - and the Go, Python
  and C++ bindings follow.
- **A malformed Four-Octet-AS capability is refused like the malformed
  chain it is.** RFC 6793 section 4's capability value is exactly 4
  bytes; a decoded capability with any other value length now draws
  the same Open Message Error (2/0) the overrunning-chain shape draws,
  matching FRR (`bgp_capability_length_check`'s per-code table and
  `bgp_capability_as4`'s own probe) and BIRD
  (`bgp_read_capabilities` case 65). The old lenient posture switched
  the session's AS_PATH to the 4-byte encoding on the capability code
  alone while the AS number itself could not be read back from the
  value, and a test pinned the behaviour as intentional.
- **The BGP encoder family returns the documented error codes.** The
  five `lr_bgp_encode_*` entry points in the codec layer -
  `lr_bgp_encode_keepalive`, `_open`, `_notification`,
  `_update_withdraw_v4` and `_update_announce_v4` - answered -2 when
  the message failed to encode and -3 for a rejected parameter, codes
  the error table reserves for `LR_ERR_INVALID_HANDLE` and
  `LR_ERR_BAD_UTF8`. An encode failure now answers `LR_ERR_CODEC`
  (-5) and a rejected parameter `LR_ERR_OTHER` (-6), the same table
  the decode entry points already return; the last-error string
  naming the rejected value is unchanged. The header now documents
  the per-function code table.
- **`lr_bgp_message_new_open`'s header contract states the failure
  shape it can return.** The doc comment rendered into
  `include/lr_ffi.h` claimed an illegal hold time is rejected with
  `LR_ERR_OTHER` (-6), a code a handle-returning constructor has no
  way to hand back. The comment now documents the real contract: a
  hold time of 1-2 seconds, or an AS above 65535 with `as4` unset, is
  rejected with NULL and a last-error string naming the rejected
  value, the same failure shape the panic barrier produces.
- **`lr_resolver_route_map_names` leaves no uninitialized slots and
  answers the count it wrote.** The enumeration wrote route-map names
  into the caller's byte buffer but answered the total number of names
  when the bytes ran out mid-list, so the unwritten `out_offsets` /
  `out_lens` slots held whatever the caller's allocator left there,
  and the documented "return greater than cap" too-small signal could
  never fire because a name count never exceeds a byte count under the
  documented `count * 64` sizing. The function now writes whole
  NUL-terminated names while they fit, touches only the entries the
  return value counts, and answers the number written; a NULL buffer
  or zero capacity answers the total, the sizing half of the two-call
  pattern, and `lr_resolver_route_map_count` answers the same. The
  64-byte-per-name bound the sizing recipe relied on is enforced in
  code as `LR_ROUTE_MAP_NAME_MAX`; a longer name truncates to 63 bytes
  plus the NUL, the fixed-budget text contract `lr_event_t` uses, so
  `count * 64` bytes always hold every registered name.
- **Config typos point at the key they meant, and a re-set key stops
  being silent.** The warn-only unknown-key surfaces in the root,
  `[bgp]` and `[[peer]]` schemas, the documented forward-compat
  tolerance, now append the closest accepted key when one is close
  enough to guess, so `bgp.maximum_paths` warns `did you mean
  'bgp.max_prefixes'?` and a one-letter typo names its target; the
  suggestion ranks by shared prefix before edit distance so a wrong
  suffix stays inside its key family. And the `.lr` DSL warns when a
  key is set twice - in one block or across repeated blocks, where the
  merge silently kept the later value - naming both lines; array-table
  entries stay separate key spaces and a snippet overriding its
  includer through `include` stays silent. The root and peer
  suggestion inventories are kept in lockstep with the dispatch arms
  by a source-extracting test.
- **The kernel FIB mirror reconciles after event-bus drops.** A full
  subscriber's queue drops events by design; the publisher is never
  blocked. The kernel mirror is the daemon's one subscriber, and the
  dropped installs and withdrawals left the FIB diverged from the
  Loc-RIB until the next change for each affected prefix landed - a
  silent blackhole window during a full-table reconvergence. A rise in
  the bus's drop counter now asks the mirror for a full
  reconciliation: every Loc-RIB best path re-applies through the
  normal install arm, which is replace-shaped so a matching row is a
  no-op and a stale next hop repairs, and a mirror-held prefix the
  Loc-RIB no longer carries withdraws through the normal arm, keeping
  the kernel-owned connected rows and the export filter's guards.
  BIRD's krt resync, run on demand instead of on a timer. The warning
  line and `lr_event_bus_dropped_total` stay as the operator's view.
- **OSPF externals gate on the ASBR's E bit.** A type-5 LSA whose
  advertising router's Router-LSA carries no E bit no longer installs,
  and no type-4 ASBR summary describes such a router - both derive
  from the advertising router's AS boundary status (RFC 2328 section
  A.4.2 for the v2 flags word, RFC 5340 section A.4.3 and RFC 8362 for
  the v3 leading flags byte), matching BIRD's `ORTA_ASBR` check and
  FRR's `ospf_ase.c` gate, so a misconfigured or partial speaker
  cannot inject externals into the RIB. The v3 daemon also
  re-originates every area's Router-LSA when its own ASBR status
  flips - the v2 daemon's transition arm - instead of waiting out the
  section 14.1 refresh, so peers see the E bit by the time the first
  type-5 LSA arrives.
- **Filtered log records no longer evaluate their arguments.** The
  `log_*!` macros built their `format_args!` before the level filter
  ran, so a daemon not running at Debug still paid the argument
  evaluation for every per-route record - the `route installed ...
  via {}` arm's `next_hop.to_string()` being one String allocation
  per event, a full-table sync being roughly 1.4M of them. Every
  macro now checks `level_allows` first: a filtered record costs one
  level lookup, and the arguments never run.
- **A netlink route message with an out-of-family prefix length is
  dropped.** The parser passed `rtm_dst_len` straight into
  `Prefix::new_v4` / `new_v6` - const constructors that trust the
  caller - so a forged or buggy reply could plant a /33 IPv4 or
  /129 IPv6 prefix in the mirror. The kernel never emits either;
  the parser rejects them now.
- **The BFD encoder clears the reserved Multipoint bit.** RFC 5880
  section 4.1 makes M MUST-be-zero on transmit; the encoder wrote
  the flags byte verbatim, so a codec-level caller that set the bit
  shipped a packet every receiver is required to drop
  (section 6.8.6). The bit is cleared at encode, the same rule the
  session layer applies on receipt.
- **The BMP sender speaks the RFC 7854 connection lifecycle.** The
  `--bmp-target` station connection opened straight into data: no
  Initiation message (section 4.3 makes one mandatory as the first
  message), no Termination on the daemon's exit (section 4.5), and the
  Peer Up message carried a zero local address, a placeholder port
  pair and two empty OPEN PDUs (section 4.10) - an OPEN-parsing
  collector could not key the feed. Each connection now opens with the
  Initiation message (sysDescr naming `lr-daemon` and its version,
  sysName the host's own name) and the daemon's shutdown path closes
  with the Termination (reason 0, session administratively closed)
  after draining what the router still queued. The reactor records the
  connected socket's local address and both port numbers
  (`RouterInstance::set_session_endpoints`), so Peer Up reports the
  real endpoints, and the FSM retains the exact sent and received
  OPEN PDUs - a collector parses the bytes the session actually
  exchanged.
- **The BMP Peer Down message reports why the session died.** The
  reason byte was always 2 with the zero event code: the local
  NOTIFICATION detection scanned a `BgpAction::Send` variant the FSM
  never emits, and a feed-driven session death from a peer NOTIFICATION
  emitted no Peer Down at all, leaving a phantom peer on the station.
  The message now walks the RFC 7854 section 4.9 ladder: the sent
  NOTIFICATION PDU (reason 1), the received NOTIFICATION PDU (reason
  3), a remote-classified transport close - the peer's FIN, a
  transport failure, a BFD-declared unreachable peer, via
  `DefaultRouter::close_session_remote` (reason 4) - and a local close
  without a notification (reason 2, event code 0, 0).
- **The bindings return the C ABI's sentinel answers instead of
  raising on them.** The generated Go and Python wrappers turned every
  negative `int32` into an error, so an ordering comparator's -1
  ("first operand preferred", `lr_best_path_compare`,
  `lr_best_path_compare_multipath`, `lr_ldp_compare_transport_addrs`,
  `lr_route_selector_compare`) and
  `lr_bgp_peer_negotiated_graceful_restart_time`'s -1 ("the peer did
  not advertise the GR capability", RFC 4724 section 4) surfaced as
  failures with an empty message. Both generators carry a per-entry
  sentinel-floor table now; the status-only `*_out` comparators keep
  their whole negative range as errors - the previous Go heuristic
  (a "compare" substring) also lumped those in, so a NULL-handle -1
  sailed through as a result.
- **Python exposes the best-path comparison entry points.** The
  generator's owner heuristic filed `lr_best_path_compare*` and
  `lr_route_selector_compare` as methods of the hand-written `Route`
  class, and methods of hand-written classes are dropped - the
  comparison family had no Python wrapper at all (Go and C++ had all
  of them). The two-route operations render at module level now.
- **The generator test runners execute the tests defined after their
  main loop.** Both `gen_go_test.py` and `gen_python_test.py` placed
  the `__main__` block before later-added tests, so those never ran;
  the block moved to the end of each file and every test passes.
- **A filter pattern's `{ge,le}` range survives the trip through a
  variable.** `let s = [ 10.0.0.0/8{16,24} ]; if net ~ s ...` silently
  matched every more-specific prefix of `10.0.0.0/8` - the set's
  elements evaluated to bare prefixes, dropping the bounds - while the
  identical inline spelling was correct. A pattern now evaluates to a
  value that carries its bounds, on both the interpreter and the
  bytecode VM, so the same pattern means the same thing wherever it
  is written.
- **`case` arms match a prefix pattern with the pattern's own
  semantics.** Both engines compared the scrutinee for plain equality,
  which left a ranged arm (`case net { 10.0.0.0/8{16,24} => ... }`)
  unmatchable and a bare arm exact-only; a prefix arm now matches under
  the same covering-plus-bounds rule as the identical `~` test (an lr
  extension - BIRD's switch grammar admits only scalar atoms). The
  grammar reference documents the arm rule.
- **`bgp.communities.add()` and `+=` share one operand rule.** The
  method silently dropped the integer items `+=` coerces (`add([
  64512 ])` was a no-op while `bgp.communities += [ 64512 ]` added
  `64512:0`), and a set literal bypassed its mismatched-operand guard,
  so wildcards and wrong-typed items also vanished without a word; both
  spellings now coerce or reject identically.
- **Babel's authenticated first contact completes on a router past its
  neighbour-expiry clock.** A neighbour entry the challenge handshake
  creates was born with a zero activity timestamp, so on a daemon that
  had been up longer than `neighbour_expiry_ms` (5 minutes) every
  subsequent packet from the peer judged the just-created entry idle
  and discarded the in-flight nonce (RFC 8967 section 4.4 defines
  expiry by *inactivity*); the Hello-and-Update burst that rides
  between a Challenge Request and its Reply destroyed each challenge
  as it was issued, and the handshake never completed. The entry is
  stamped with the timestamp of the verified packet that provoked it.
- **The Babel Hello schedule keeps its epoch under late poll loops.**
  The catch-up timer advanced the deadline by whole periods but then
  reset it to the observation time on every successful send,
  reintroducing exactly the drift the catch-up arithmetic exists to
  prevent - BIRD's receiver-side Hello expiry (1.5x interval) fired
  between two Hellos, and with `limit 2` the neighbour was declared
  unreachable. The advance is now committed only when a Hello reached
  a transport, a fully failed send leaves the deadline in the past so
  the next 1 s poll retries, and the seqno is taken back on that
  failed path so the retry is not read as a lost Hello.
- **`route_metric` saturates at INFINITY.** The public Babel metric
  fold summed link costs with plain addition, so a long path wrapped
  past `u32::MAX` and handed an FFI consumer (`lr_babel_route_metric_sum`)
  a metric that, encoded on the wire, truncates to an unrelated finite
  value; the sum now saturates at the 16-bit INFINITY (RFC 8966
  section 4.6.9 - 0xFFFF is the retraction sentinel, so a finite
  metric cannot exceed 0xFFFE), the same algebra the daemon's
  reception path already applies.
- **The interop labs' log polling survives dash-prefixed patterns.**
  The ASCII sweep turned the labs' log-matching patterns from the
  typographic arrow to `->`, and a pattern argument that begins with
  `-` is option-parsed by grep (GNU grep and ugrep alike) - with the
  helper's `2>/dev/null` eating the error, every `wait_log "-> ..."`
  waited out its full deadline while the line it waited for sat in the
  log (reproduced locally: the two-daemon lab's wait missed an
  `-> Established` line present in the file, matching at the first
  poll once `--` separates the pattern). Every log-polling helper in
  `tests/interop/` passes `--` before its pattern now. The sweep also
  left the `daemon_collision` parser matching the old typographic
  arrow while the daemon logs the ASCII one - the parser reads the
  ASCII arrow, and the collision tests pass in seconds again.
- **STATUS.md's pending CI-gate bullets state the gate, not the
  build colour of the day.** Each bullet claimed "the cross-build job
  is green on `main`" - a statement that rots with every push; the
  gate condition (green for a release window) already carries the
  meaning. RFC_MAP's RFC 8966 row also had a sentence truncated
  mid-clause (Router-ID 0 acceptance), its tail displaced into the
  IHU sentence; both read whole again.
- **The filter DSL's `bgp.local_pref` and `bgp.med` assignment range
  error names the field.** Both re-used the AS_PATH prepend's
  `AsnOutOfRange` variant, so an out-of-range value reported "ASN -1
  out of u32 range"; a dedicated `FieldOutOfRange` now reads
  "bgp.local_pref value -1 out of u32 range".
- **ROA URL fetches back off after a failure (issue #348).** The URL
  loader scheduled the next fetch from the last successful load, so
  after a failure the deadline was already in the past and a failing
  origin was retried in a tight loop (every second after a startup
  failure). Both outcomes now schedule an explicit next attempt -
  `now + interval` on success, an exponential 60 s-to-one-hour ladder
  per consecutive failure - a numeric `Retry-After` response header
  is honoured as a lower bound (capped at 24 h), the ladder resets on
  success or a repointed source, and an interrupt-driven reload does
  not duplicate the poll.
- **STATUS.md's legend describes the `partial` rows it carries.** The
  "Outstanding work" preamble claimed every row above is `yes` and no
  single row is `partial` - while the tables above it carry `partial`
  rows (EPE SR-MPLS Peering SID TLVs, the v3 half of NSSA type-7 ->
  type-5 translation, the requester side of LDP Downstream On Demand).
  The preamble now states the actual contract: `partial`
  names the shipped capability and its documented missing subset, and
  work not started lives in `ROADMAP.md`.
- **Operator whole-table dumps stop re-walking the table per session.**
  The `mrt <path>` runtime-API command built the peer index with one
  full-table scan per BGP session - O(sessions x routes) over a full
  Internet table before a single record was written. One pass now
  builds the set of contributing sessions, and the `routes` reply
  streams the snapshot iterator instead of collecting it: both
  operator paths hold exactly the one path snapshot `LocRib` hands
  out (`snapshot_paths`), where `iter_paths().collect()` allocated a
  second full-table `Vec` on top of it.
- **Dual-stack listeners authenticate their IPv4 peers (RFC 2385).**
  `tcp_auth::arm_listener` installed only the listener's own-family
  wildcard MD5 key. The kernel matches MD5 keys by the connection's
  family, so on the common `IPV6_V6ONLY`-off listener an IPv4 peer
  either never established (its SYN hash found no key) or connected
  unauthenticated (a hashless SYN found no key either) - the LDP
  session listener is dual-stack whenever the speaker has an IPv6
  transport address. The arm now installs the `::ffff:0.0.0.0`
  wildcard alongside `::/0`, which the kernel stores as the IPv4
  wildcard; a live-loopback regression test pins the v4-mapped
  handshake. TCP-AO keeps its single family: the kernel has no
  prefix-0 v4-mapped MKT spelling, so `ao_required` rejects those
  connections instead (AO deployments bind per-family listeners).
- **`config to-dsl` keeps explicit off/zero postures.** The converter
  seeded its parse with the derived all-zero defaults and diffed
  against them, while the daemon loads with the shipped defaults
  (`hold_time 90`, `graceful_shutdown` on, `spf_hold_ms 50`, ...), so an
  explicit off/zero spelling (`hold_time = 0`, `graceful_shutdown =
  false`, `spf_hold_ms = 0`, `prefer_ipv6 = false`, ...) was omitted from
  the emitted `.lr` file and re-loaded as the shipped default - the
  round-trip tests stayed green because both of their parses shared the
  wrong seed. Both the converter's parse and the emitter's baseline use
  the shipped defaults now, and `lr-daemon translate` builds on the
  same baseline.
- **`peer-template` `mrai_ms` inheritance.** The template merge listed
  every per-peer key except the RFC 4271 section 9.2.1.1 pacing interval, so a
  template's `mrai_ms` was silently ignored by a peer extending it and
  the peer fell back to the global or built-in default. The key
  inherits like every other per-peer knob; a per-peer spelling still
  wins.
- **`local_address` spellings fail closed.** The `bgp.local_address` /
  `bgp.local_address_v6` keys (and both per-peer spellings) accepted any
  string, and a value no consumer can parse (a hostname, a typo'd
  address) made the key silently inert: the session ran with no
  configured source address and the load produced no diagnostic.
  `finalize` refuses such spellings with the key named - the posture
  the other address keys (`remote`, `address`, the BFD endpoints)
  already take. The v6 egress source accepts the same forms the dial
  path reads (a bare literal, `[v6]`, `%zone`, `host:port`), and a
  wrong-family value stays admissible: the dial path documents it as
  ignored, and a dual-stack peer legitimately carries both keys.
- **NEXT_HOP value validation (RFC 4271 section 6.3 via RFC 7606 section
  5.2(e)).** A NEXT_HOP whose value is not a valid IPv4 host address -
  `0.0.0.0/8` or `224.0.0.0/4` - now treats the whole message as withdrawn while
  the session stays up, for the well-known attribute and both the plain and
  labelled MP_REACH_NLRI arms; only the length was checked before, so an eBGP
  peer could feed an unusable next hop into the RIB. `127.0.0.0/8` stays
  admissible (the loopback-lab transport two daemons or a daemon and a BIRD/FRR
  reference peer peer over) and `240.0.0.0/4` follows the reclamation drafts;
  the policy layer's `reject_invalid_next_hop` remains the strict posture.
- **Local hold-time proposal guard (RFC 4271 section 4.2).** A `PeerConfig`
  with `hold_time` 1 or 2 - values every conformant peer MUST reject -
  no longer reaches the wire: the session refuses to start and a Cease
  NOTIFICATION names the knob, the same posture an oversized capability
  takes. The daemon's config layer already rejected the values; this
  is the library-side guard for embedders constructing `PeerConfig`
  directly.
- **OSPF natural age-out flushes (RFC 2328 section 14).** An LSA whose age
  reaches MaxAge now leaves the router as a flooded MaxAge instance -
  age rewritten to 3600, sequence number and checksum left alone
  (section 14.1) - riding the regular flood path with its retransmission
  lists. The silent removal let a missed expiry re-introduce the
  expired instance through a neighbour's late retransmission, whose
  sequence number would compare as new again.
- **OSPF Exchange-phase newer-LSA reliability (RFC 2328 section 13.3
  step 1(d)).** The newer instance a Database Description page's older
  header provokes is now recorded on the neighbour's Link state
  retransmission list, so a dropped LS-Update (or dropped LS-Ack)
  retransmits at `RxmtInterval` instead of healing only through the
  30-minute refresh ladder. The `ExchangeStep` gained a `flooded` field
  that separates these floods from LS-Request replies (section 10.7 keeps
  those off the list), and the C ABI step struct gained the matching
  `out_flooded_lsas` array.
- **OSPF SPF equal-cost inheritance.** A vertex deeper than an
  equal-cost parent inherits the parent's full next-hop set instead of
  its first entry, so an equal-cost path found at one depth keeps every
  first hop it discovered for all deeper vertices (RFC 2328 section 16.1 (4),
  RFC 5340 section 4.8) - both the v2 and v3 calculations truncated the set at
  depth 3 and deeper, silently dropping equal-cost members from the FIB.
- **Go/Python double-free on `with_graceful_restart_state`.** The C
  ABI's `lr_session_config_with_graceful_restart_state` returns the
  receiver's own handle like every other `lr_session_config_with_*`
  chainer, but it was missing from both generators' borrowed-returns
  tables - the generated Go wrapper attached a runtime finalizer and
  the Python wrapper took ownership, so the receiver's handle was
  freed twice once both wrappers were collected. Both generators
  register the chainer as borrowed (one line each), and a new
  invariant test derives the full `lr_session_config_with_*` family
  from the ABI so the next chainer added without a table entry fails
  the generator suite instead of shipping a double-free.
- **Peer-health window accounting is no longer quadratic in the
  churn it measures.** The per-session event vector stays sorted
  (in-order timestamps push in O(1), a rare out-of-order one inserts
  at its binary-searched position), so the window counts and the
  aging prune are binary searches instead of full scans. A burst
  that lands one event per route - a full-table feed on the very
  session the windows exist to observe - used to pay four linear
  scans per event (O(events^2) over the burst); the criterion burst
  bench pins the new shape at ~2 ns per event, linear in the burst
  size (a 1 000 000-event burst completes in ~2 ms).
- **LDP error model (RFC 5036 section 3.4.1, section 3.5.1.2.1, section
  3.5.11.1).** A message carrying a U=0 unknown TLV now answers with an Unknown
  TLV notification and the message is ignored instead of being processed; a
  message missing a mandatory parameter is answered with a Missing Message
  Parameters notification and the session stays up instead of dying with
  Malformed TLV Value (the decoder steps over the defective message by its
  boundary-checked length); a wildcard Label Release now releases every
  advertised binding (label-scoped with a Label TLV) instead of being ignored;
  the discovery adjacency and targeted-request tables are bounded, and targeted
  Hellos from unconfigured sources are refused unless `accept_targeted` is on (a
  configured `targeted_peers` entry is always accepted).
- **`show route` dump budget.** The BIRD-style alias took the
  short-command budget while the same table under `lrctl routes` read the
  dump budget, so a loaded machine timed the alias out on the very dump
  its target command delivered - the alias now takes the dump budget too.
- **`lrctl metrics` mid-body stall.** A scrape that stalled part-way
  through the exposition broke out of the quiet read and handed the
  partial body to the caller as complete - printed under the
  already-received 200 status line, exit 0. The read now uses the same
  silence budget the API-socket replies use: the deadline resets on every
  chunk, and a stall past it fails loudly with exit 1.
- **`show status` config path escaping.** The path arrives through the
  display-escape contract the legacy `status` command honours - a newline
  in a configured path no longer forges a reply line.
- **Go generator `bool` parameter cast.** A `bool` parameter crossed
  the generated wrapper as `bool(x)` - Go's own cast - where cgo needs
  `C.bool(x)` (`_Ctype__Bool`); the committed wrapper of the only such
  entry point had been hand-corrected, so the gap surfaced when the
  regeneration ran. The generator now emits the CGO name and a
  regression test pins the cast.
- **Damping FoM clamp.** A withdraw clamps the figure of merit to
  `upper_limit` in float space instead of flooring it through an integer
  cast, so a below-ceiling penalty keeps the fractional part its decay left
  (RFC 2439 section 4.8.2).
- **MRT BGP4MP unassigned AFI.** A record whose endpoint AFI is neither 1
  nor 2 fails the decode with an error naming the value (RFC 6396 section 4.4)
  instead of being decoded as IPv4 - a guess that mis-sizes both endpoint
  addresses and parses every later field from the wrong offset.
- **`reload_in_flight` panic retirement.** The off-thread SIGHUP reload's
  single-flight flag retires through a drop guard, so a panic inside the
  reload closure unwinds through the retirement - a later SIGHUP starts a
  fresh reload instead of coalescing into a flag no thread will ever clear.
- **MRAI flush scan, egress encode scratch, Adj-RIB-In counts.** The MRAI
  flush pops a due-time index (a binary heap with lazy deletion) instead of
  scanning every session's pending set each tick, the peer encodes every
  outbound message into one reused scratch buffer sized to the negotiated
  ceiling instead of a fresh ceiling-sized allocation, and Adj-RIB-In
  session counts come from per-origin path counters (`len_for_origin`)
  instead of walking every path per scrape.
- **`config to-dsl` OSPF keys.** The TOML converter emits the `[ospf]`
  `rxmt_interval` and the `spf_delay_ms` / `spf_hold_ms` / `spf_max_hold_ms`
  triple, which it previously dropped so a migrated `.lr` file silently reset
  them to the defaults.
- **RPKI cache reload receipt.** A reload that adds an `[bgp.rpki] cache` to
  a daemon started without one reports the restart-required receipt instead
  of silently validating against the static `[[roa]]` table.
- **Duplicate peer transport identities.** `finalize` refuses two `[[peer]]`
  blocks with the same `(remote, address)` pair after template resolution (a
  duplicate can hide behind two templates); the split form - two outbound
  peers whose remotes share a host at different ports - stays valid.
- **Reload-added Babel sockets.** Every Babel socket - unicast and
  multicast, startup, manual and reload-built - is non-blocking from birth
  in `bind_babel_socket`, so a reload-added interface's first readable
  event no longer parks the engine loop inside `recv_from`.
- **Babel retraction semantics.** A retraction (metric 0xffff, RFC 8966
  section 3.5.5) bypasses the feasibility gate and displaces the stored entry in
  the single-neighbour route table the C ABI drives through
  `lr_babel_route_table_insert_timed`, matching babeld; the feasibility
  distance and expiry deadline stay where the last finite announcement put
  them, and a retraction for a key the table never held is ignored.
- **Short UPDATE error classification.** An UPDATE shorter than the
  23-octet minimum reports Message Header Error / Bad Message Length with
  the erroneous length in the Data field (RFC 4271 section 6.1), the same shape
  OPEN, KEEPALIVE and NOTIFICATION already used, instead of Update Error /
  Malformed Attribute List.
- **Hold-time-0 KEEPALIVE guard.** The Established arm of `(TimerKeepalive)`
  cancels a stale timer entry on a hold-time-0 session instead of sending
  and re-arming forever, matching the OpenConfirm arm (RFC 4271 section 4.4).
- **Exchange-plane hop digest comparison.** The provenance walk
  (`verify_provenance_chain`) compares the wire-supplied HMAC-SHA256 hop
  digest in constant time, like every other MAC check, instead of a
  short-circuit `!=` that leaked how many leading octets matched.
- **OSPFv3 summary LS-ID reuse.** The v3 summary LS-ID map no longer blindly
  reuses a remembered id whose slot changed owners - RFC 5340 section A.4.5 keys
  an LSA by (LS type, LS ID, advertising router), so two prefixes could
  collapse onto one LSDB key and overwrite each other forever; a slot that
  changed owners goes back through allocation.
- **BMP collector MP-BGP and disconnect cleanup.** The collector decodes
  MP_REACH_NLRI / MP_UNREACH_NLRI (RFC 4760 section 3/section 4), so a v6
  monitoring stream installs and retracts under its own family with the MP next
  hop instead of being silently dropped, and a station that disconnects retracts
  every prefix its stream originated instead of leaving phantom prefixes in the
  Loc-RIB.
- **LDP collision role guard.** The accepting side runs the RFC 5036 section
  2.5.2 transport-address comparison before registering a session: an
  out-of-turn dial answers the new `EngineEvent::ConnectionRejected` (FFI kind
  23) and the connection closes, while the next establishment pass dials as the
  comparison assigns. The RFC_MAP row for RFC 5036 now cites section 2.5.2.
- **Reload receipts for the shared path.** Five surfaces that parsed,
  validated and were then ignored by SIGHUP now report restart-required
  receipts: `[shutdown]`, the `[bgp_ls]` speaker knobs (whose edits now
  rebuild the projection driver in place), `[bgp.peer_health]`, `[ospf]
  sr_receive` / `srv6_receive`, and `gr_state_file`.
- **EPE PeerNode-SID status.** STATUS.md marks the RFC 9086 section 5 Peering
  SID TLVs `partial` - the daemon projects PeerNode-SID as `Index(session
  handle)`, a placeholder with no operator key behind it, so steering onto it
  blackholes - and the first EPE projection logs the caveat once per daemon
  lifetime.
- **Reference template fixes.** `templates/daemon.lr` spells the Babel
  interface example `4000`/`12000` instead of `hello_interval_ms 4s`, and
  the `[bgp.rpki]` RTR cache block appears, commented like every other
  optional block.
- **Loc-RIB unchanged detection.** `LocRib::install` / `install_set`
  compare with `Route::same_path` instead of the derived `==` that folds in
  `age_ms`, so an unchanged re-announcement no longer replaces the set,
  pushes a spurious `modified` `RibDiff` or bumps the generation, and
  `lr_loc_rib_diff_since` no longer hands embedders phantom modifications.
- **LDP over-length message.** The session PDU packer drops a single
  message whose encoded form exceeds the negotiated Max PDU Length (RFC
  5036 section 3.5.3 makes a longer PDU fatal) instead of sending it as one
  over-limit PDU, reporting it through the new
  `EngineEvent::MessageDiscarded` (C ABI kind 22).
- **Constant-time authenticators.** The OSPFv2 crypto trailer (RFC 2328 section
  D.3 / RFC 5709 section 3.3), the OSPFv3 authentication trailer (RFC 7166), the
  OSPFv2 simple password check and every other protocol's MAC comparison use the
  one canonical `lr_core::util::ct::constant_time_eq`; `WriteBuf::patch` also
  stops computing its end offset with a wrapping `at + len`.
- **Babel wildcard with a finite metric.** The decoder refuses a finite-metric
  AE 0 Update (RFC 8966 section 4.6.9), and the stateless `verify_packet` (RFC
  8967 section 4.3) matches the stateful path on both counts: a MAC TLV in the
  packet body is ignored (section 6.1) and the PC TLV's Index is capped at 32
  octets (section 6.2).
- **BFD AdminDown discard order.** The receive path follows RFC 5880
  section 6.8.6's step order - authentication check, remote-state update,
  outstanding-poll termination - before the AdminDown discard, which
  previously sat at the top and skipped all three.
- **MRT RIB writer prefix bound.** `encode_rib_table` refuses a prefix
  longer than the family the subtype names (RFC 6396 section 4.3.2) with
  `InvalidValue`, instead of encoding an impossible length octet its own
  reader rejects.
- **Comment and help-text corrections.** The `lrctl ping` table row names
  the `help` wire command it round-trips, the `--mrt-feed-cap` and
  `--protocol` flag comments describe the real behaviour, and the
  session-handle budget behind `encode_timer`'s u32 `TimerId` is written
  down and asserted.
- **LDP dual-stack noncompliance reset.** An adjacency for the other family
  arriving under an established legacy single-stack session resets it with
  the fatal `Dual-Stack Noncompliance` notification (0x00000033), per RFC
  7552 section 6.1.1 rules 3a/3b - the status code previously had no sender.
- **BGP-LS v2 point-to-point note.** The OSPFv2 projection's module note
  quotes the RFC 7752 section 3.2.2 rule the projection actually follows instead
  of a sentence the RFC does not contain.
- **MRT feed route origins.** The `--mrt-feed` loader stamps its routes in
  the reserved range at and above `SYNTHETIC_ORIGIN_BASE` (2^62) instead of
  the dump's peer-index numbers, which collided with session handles and
  withheld prefixes from the first session; RFC 1997 re-advertisement
  markers are stripped at decode, and prefixes no reference implementation
  accepts as unicast NLRI never enter the feed.
- **Real-data bench admission posture.** The lr targets in `real_data.sh`,
  `reverse_feed.sh` and `multi_feed.sh` run with no AS-path length ceiling
  and no martian-prefix rejection - BIRD and FRR apply neither by default -
  so every target settles on the feed's exact prefix count; the daemon's
  defaults are unchanged.
- **Soft-reload measurement snapshot.** The FRR soft-reload measurement
  waits for its own accepted-prefix counter to hold still for the settle
  window before requesting the refresh, instead of snapshotting a counter
  that can still be climbing.
- **VM initramfs lab helpers.** The QEMU initramfs packs the labs' port
  picker beside `_lib.sh` so the kernel-gated labs stop failing with
  rc=127, and `lr mrt --help` and the other no-operand spellings answer
  with the usage line instead of panicking.
- **Windows runtime-API session commands.** The Windows named-pipe arm
  renders `sessions` / `sessions directions` and resolves `session <target>`
  peer names through the one shared implementation the Unix socket calls,
  so both transports answer byte-identical rows.
- **OTC family scope and confederation identifier.** The RFC 9234 section 5 OTC
  rules now take their address-family scope (unicast IPv4/IPv6 only), so a
  labelled-unicast or BGP-LS route on a role-configured session is no
  longer withdrawn as a leak or tagged with the local AS, and an OTC added
  on egress from an AS Confederation carries the Confederation Identifier,
  never a Member-AS number.
- **Event-bus ring fullness test.** The per-subscriber MPMC ring's fullness
  test reads `head + capacity <= pos`, so a producer raced past its `tail`
  snapshot no longer underflows the subtraction and drops the event.
- **LDP targeted Hello request bit.** Initiated targeted Hellos (the
  configured `targeted_peers`) carry R=1 per RFC 5036 section 3.5.2, so an
  asymmetric extended-discovery deployment receives the answering Hellos; a
  Hello answering a received request keeps R=0.
- **Babel Router-Id / Next Hop parser state.** Both decoders advance the section
  4.5 parser state before an unknown mandatory sub-TLV invalidates the TLV (RFC
  8966 section 4.4.2), so a speaker that grew one keeps the router-id and the
  advertised next hop instead of losing them.
- **Filter address scrutinee.** `bgp.next_hop ~ 10.0.0.0/8` matches when
  the address falls inside the pattern's prefix - bare, in a set and
  through the trie fast path - instead of evaluating to false on every
  route; `{ge,le}` still qualifies only a prefix scrutinee.
- **NetBSD `SO_RCVTIMEO`.** The route(4) backend uses NetBSD's `0x100c`
  constant instead of FreeBSD's `0x1006`, so the backend opens on NetBSD;
  the cross-build matrix gains a check-only `x86_64-unknown-netbsd` leg
  over `lr-osroute`.
- **BSD netmask slice bounds.** The `NET_RT_DUMP` parser's NETMASK arms
  skip the mask when its claimed `sa_len` does not fit the message, the
  same fall-through the sibling arms take, instead of panicking the
  slice.
- **Interop lab port picking.** The interop labs pick free listener ports
  through `tests/interop/_pick_port.sh` instead of fixed defaults, so a
  leftover daemon no longer fails every later lab with `EADDRINUSE`; the
  WSL2 lab also opens and closes its own firewall allow rule scoped to the
  port it picked.
- **Grace-flag and feed-cap range checks.** `--ospf-grace-period` and
  `--ospf-helper-grace-cap` reject values outside RFC 3623 section 2.1's
  1..=1800 s range at parse like the DSL does, and `--mrt-feed-cap` without
  `--mrt-feed` is refused instead of parsed and silently ignored.
- **BGP FSM transport-failure retry chain.** A transport failure in Active
  re-arms the ConnectRetryTimer before releasing to Idle (RFC 4271 section
  8.2.3), and the IdleHoldTimer expiry in Idle re-starts the session (section
  8.2.1 Event
  13) instead of falling through silently, so an FSM-driven session keeps a
  retry chain after a dial failure.
- **Named-pipe DACL connect rights.** The runtime API's named-pipe DACL
  grants generic read/write only - the access a client's `CreateFileW`
  asks for - dropping `FILE_CREATE_PIPE_INSTANCE`, which let a compromised
  client mint further listening instances of the daemon's pipe.
- **Rtnetlink sibling socket reads.** The source-resolution probe, the
  SRv6 and the MPLS route sockets read through the same `MSG_PEEK |
  MSG_TRUNC` peek-grow helper as the backend, so an over-8-KiB reply no
  longer truncates on those three paths.
- **Redistribution pipe removal per plane.**
  `remove_redistribution_pipe` reads the plane of every OSPF attribution
  before flushing, so removing a `bgp -> ospf` pipe no longer takes the v6
  externals of a still-configured `bgp -> ospf3` pipe with it.
- **Origination fast path through the pipes.** A locally originated route
  with no peer path competing for its key runs the redistribution pass and
  the BMP route monitor over the installed route, instead of sitting in
  the Loc-RIB until an unrelated event re-ranks the key.
- **Windows pipe owner scope.** The runtime API's named pipe is created
  with a DACL granting the daemon's own account, `SYSTEM` and the local
  Administrators group and nothing else, instead of the Windows default
  pipe ACL that grants read access to Everyone and the anonymous logon.
- **OSPF-target redistribution withdrawal.** A pipe targeting OSPF
  MaxAge-flushes its type-5/0x4005 AS-external LSAs when the source
  contribution disappears or the pipe is removed, instead of flooding them
  for the life of the process.
- **Netlink read sizing.** The rtnetlink reads size their buffer to the
  datagram (`MSG_PEEK | MSG_TRUNC`, the iproute2/libnl shape), cap the
  read at a 1 MiB ceiling and restart on `EINTR`, so a dump chunk larger
  than the old 8 KiB buffer no longer arrives with its tail silently cut.
- **Real-data bench settle counter.** The full-table comparison leg
  settles only on the route count the feed advertises, so a mid-import
  stall in FRR no longer reads as settled; the reverse leg drops its
  ripgrep dependency and the loopback-alias peer test probes the bind it
  depends on.
- **Session-removal cleanup.** `remove_session` purges the per-session
  state the teardown path keeps for a re-establishment - the ORF entries,
  the administrative-close latch, the collision-loss latch, the
  exchange-plane records - so session flaps no longer grow the maps
  without bound.
- **Loopback-alias peers.** The daemon's self-connect guard matches the
  whole loopback range instead of exactly `127.0.0.1`/`::1`, so a peer
  listening on `127.0.0.2` or another alias is no longer refused as a
  self-connect on every dial.
- **OTC on role-less sessions.** A session without a `bgp_role` passes an
  OTC-tagged route through unchanged instead of silently withholding it from
  every peer (RFC 9234 section 5); a configured upstream role still withholds,
  counted per session in `BgpPeer::otc_withheld` with one log line.
- **Babel Plen family bounds and skipped AEs.** Every decoder path rejects
  a Plen beyond the family the AE names, and an Update of an AE this
  receiver does not apply returns the new `DecodedUpdate::Skip` with no
  parser state derived from it, so a skipped encoding can no longer seed
  another family's compression slot and install a route the peer never
  announced.
- **Babel Acknowledgment and Seqno Requests.** Received Acknowledgment Requests
  surface through `RouterInstance::babel_take_ack_requests` and the new
  `lr_router_babel_take_ack_requests` C entry point, and the daemon answers each
  with an unicast Acknowledgment TLV (RFC 8966 section 4.6.4). A Seqno Request
  naming a foreign router-id now triggers the immediate announcement or is
  forwarded toward the origin (`babel_take_seqno_forwards` /
  `lr_router_babel_take_seqno_forwards`), and the own-router-id arm advances the
  seqno by exactly one per request (section 3.8.1.2).
- **Babel infeasible-update requests and source records.** An infeasible
  update generates a unicast Seqno Request toward the neighbour that
  delivered the claim (RFC 8966 section 3.8.2.2), surfaced through
  `babel_take_generated_seqno_requests` /
  `lr_router_babel_take_generated_seqno_requests`; the C value struct is
  renamed `lr_babel_unicast_seqno_request_t`. Source records carry the
  last claim's time, stop gating past a 200 s GC window, and are collected
  by the route-expiry sweep.
- **Babel Hello interval 0 and dead peers.** A Hello whose interval field
  is 0 no longer overwrites the learned cadence, and the neighbour table's
  gc sweep collects dead peers whose Hello history is clear, so the table
  no longer grows without bound (RFC 8966 section 4.6.2).
- **Babel unknown mandatory sub-TLVs.** An unknown mandatory sub-TLV
  invalidates the whole enclosing TLV - every self-terminating TLV -
  instead of being silently skipped (RFC 8966 section 4.4.2); Route and Seqno
  Requests parse the RFC 9079 Source Prefix sub-TLV, and a Seqno Request
  with AE 0 or an all-zeroes/all-ones Router-Id is rejected (section 4.6.11).
- **OSPF unknown-neighbor datagrams.** The v2 and v3 receive paths open a
  session only for a Hello from a router the interface has heard; every
  other datagram from an unknown source is dropped (RFC 2328 section 8.2), so a
  spoofer on the multicast group can no longer grow the neighbor table
  without bound.
- **SPF network-vertex tie-break.** The v2 heap's tie key settles network
  vertices before router vertices on a distance tie (RFC 2328 section 16.1 (3)),
  with Router-ID / Link-State-ID breaking the remaining tie, so an
  equal-cost path through a transit network lands in the ECMP set.
- **BGP-LS endpoint behavior 13.** `Srv6EndpointBehavior` decodes IANA
  endpoint behavior 13 as `EndB6Insert` - the live registry's assignment -
  instead of a nonexistent `EndB`, matching the `lr-srv6` crate; the Rust
  variant rename touches no FFI surface and wire values are unchanged.
- **SRv6 citation corrections.** The `lr-srv6` behavior enum's RFC 8986
  section citations follow the RFC's actual section map, and both
  End.B6.Insert variants cite the draft that registers them; wire values
  and the RFC 9800 NEXT-CSID citations are unchanged.
- **OSPF authentication rekey.** A rekey carries the sending sequence and the
  per-neighbour anti-replay records through the change
  (`CryptoAuth::carry_sequence_state_from` /
  `V3Auth::carry_sequence_state_from`, RFC 2328 section D.3.2 / RFC 7166 section
  4.6), so the adjacency re-forms instead of every next packet reading as a
  replay.
- **`parse_dst_cmsg` slicing.** The Linux OSPFv3 transport slices each
  ancillary message relative to its own start, so a PKTINFO behind a
  preceding cmsg no longer panics the slice or silently drops the
  datagram's destination address.
- **Include nesting limit.** The DSL depth check counts include
  statements - a glob's N matches count as one level - so a
  peers-directory include with sixteen or more matches no longer reports
  "nesting deeper than 16" at a real nesting depth of one.
- **Prefix-set range bounds.** A non-integer token in a bound position is
  an `InvalidPrefixRange` error instead of vanishing, the documented
  omitted-lower-bound form `{,24}` parses, and a range carrying no bound
  at all is rejected.
- **Unnamed BIRD `protocol bgp`.** The translator generates the same
  `bgpN` names BIRD gives unnamed protocols, so a deferred filter
  attachment finds its peer instead of rendering accept-all or
  cross-wiring between peers.
- **RTR mock cache bounds.** The `rtr_cache_mock` example applies the PDU
  length window before allocating, so a hostile header can no longer
  underflow the subtraction or pre-allocate gigabytes.
- **`mrt_replay` bench on multipath dumps.** The bench reduces the dump
  by `(key, path_id)` with the last entry winning, so a real multipath
  RouteViews bview no longer panics the distinct-prefix assertion.
- **`templates/daemon.toml` peer key list.** The migration-input
  template's peer "Available keys" list mirrors `templates/daemon.lr`,
  which matches the parser (the old list named 24 keys of the 55
  `apply_peer_key` accepts).
- **OSPF premature aging.** `Lsa::maxage_flush` keeps the LSA's sequence number
  (RFC 2328 section 14.1) - receivers rank the flush through section 13.1's
  same-sequence-MaxAge rule - works at `MaxSequenceNumber`, and refuses only a
  second flush of an already-MaxAge instance, instead of advancing the sequence
  and failing at the edge.
- **BGP FSM ConnectRetryTimer arms.** ConnectRetryTimer expiry in Connect
  re-arms and stays (RFC 4271 section 8.2.4), expiry in Active re-arms and moves
  to Connect (section 8.2.5), and a transport failure in OpenSent moves to
  Active (section 8.2.2), so a session driven purely through the FSM API no
  longer sits in Active forever.
- **Aggregate ORIGIN.** `recompute_aggregate` follows RFC 4271 section 9.2.2.2's
  comparative rule - any INCOMPLETE contributor makes the aggregate
  INCOMPLETE, else any EGP, else IGP - instead of hardcoding IGP.
- **Adj-RIB-Out advertised-path recording.**
  `send_advertisement_set` records only the paths the egress rules
  actually advertised, so a path refused by iBGP split-horizon, OTC or
  LLGR_STALE no longer leaves the Adj-RIB-Out believing the peer has it.
- **Empty `.toml` files.** An empty or comment-only file named `.toml`
  answers with the one-line TOML migration error instead of the generic
  dialect-detection failure; a detected dialect still wins over the
  extension.
- **GTSM on initiated sessions.** The GTSM connector arms `IP_MINTTL` /
  `IPV6_MINHOPCOUNT` on its own socket with the listener's threshold, so
  every inbound segment of an actively initiated session is filtered (RFC
  5082) instead of accepted at any TTL. BREAKING: `connect_auth`'s
  trailing argument changed from `outbound_ttl: Option<u8>` to `gtsm:
  Option<&Gtsm>`; a heterogeneous inbound hop-count table behind one
  listener is now refused before anything is armed.
- **Best-path RFC 4271 section 9.1.2.2 citations.** The code and bindings cite
  the decision-process steps by the RFC's own lettering - the
  interior-cost step is (e), the peer-address tiebreak is (g), the MED
  rule is (c) - instead of letters and numbers the RFC does not define.
- **OSPFv3 area types.** The v3 daemon applies `[[ospf.area]]` types: the
  Hello Options E/N bits follow the area (RFC 2328 section 10.5 on the v3
  Options word, RFC 3101 section 2.1), the DD Options word and Router-LSA E-bit
  follow it on both planes, redistributed v6 externals follow it (type-7
  with the P-bit rule in NSSAs), and a type-7 can no longer enter a
  regular area's LSDB.
- **Reload honesty, logging replay and protocol edges.** SIGHUP reports
  the startup-only protocol surfaces (the protocol set, `[[redistribute]]`
  / `[[aggregate]]`, `labeled_networks`, `[babel] import_kernel_routes`,
  `ospf_version`) as restart-required, and every standalone daemon
  replays the fresh `[logging]` block. Self-originated AS-external and
  NSSA LSAs leave route calculation (RFC 2328 section 16.4 (2)), SRv6 Locator
  LSA bodies skip unknown top-level TLVs (RFC 9513 section 7), plain IPv4 egress
  strips stale MP_REACH/MP_UNREACH attributes, and a few more decoder and
  DSL edges close.
- **Router-global BGP posture reload.** A SIGHUP replays the
  router-global knobs - `enforce_first_as`, `ebgp_policy`, bestpath
  tiebreakers, `graceful_shutdown`, the Add-Path cap, the `[safety]`
  block, `roa_validate` - inside the same atomic reload and reports one
  line per knob that moved, instead of reporting success while the
  startup value kept running. BREAKING (Rust): the graceful-shutdown
  hooks gain `with_shared_enabled` builders, `DefaultRouter` gains
  `clear_safety_net` / `hooks` / `best_path_config` accessors, and the
  filter-metrics registry gains `lookup_or_register`.
- **LOCAL_PREF across the member-AS boundary.** LOCAL_PREF crosses the
  confederation member-AS boundary in both directions (RFC 5065 section 5.2) -
  the egress injects the default 100 and the receive side accepts it -
  while ORIGINATOR_ID / CLUSTER_LIST stay member-AS-scoped (RFC 4456 section 8).
  BREAKING (Rust): `UpdateSession` gains the `confederation` field.
- **BFD Simple Password constant-time verify.** The Simple Password arm
  (RFC 5880 section 6.7.2) compares through the one constant-time helper both
  authentication classes share, instead of a short-circuiting `Vec`
  equality that leaked the matching-prefix length of the local secret.
- **`LdpEngine::reserve_binding_label` on a free value.** A free value
  reserves and answers `None`, instead of the early `holder_of(label)?`
  return skipping the reserve so a later transit allocation could hand
  the bound value to a second FEC.
- **`config check` startup gates.** The check runs the per-peer daemon
  gates and the safety block's own finalisation through one shared
  validator (`DaemonConfig::validate_peer_startup_gates`) with identical
  messages, so a bad peer or safety-block spelling fails the check instead
  of the boot.
- **Unspecified ORF bounds.** An Address-Prefix ORF entry with both Minlen and
  Maxlen unspecified matches the exact length only (RFC 5292 section 4 Table 1
  row 1), and the codec holds section 2's `0 <= Length < Minlen <= Maxlen`
  constraint on the wire.
- **Add-Path initial dump PATHS-LIMIT.** The initial table dump truncates
  each prefix's ranked set to the peer's advertised receive limit like the
  steady-state export, so a limit-enforcing peer no longer resets on
  every reconnect.
- **Community literal range.** A community assignment with a 4-byte ASN
  fails closed at evaluation - the route is rejected and what it already
  carried stays intact - instead of silently writing an empty COMMUNITIES
  attribute; the RFC 8092 large-community field still accepts a 4-byte
  ASN.
- **`roa_invalid_action = "warn"`.** The warn arm logs one warning per
  Invalid route naming the prefix and the origin AS and keeps the route,
  instead of compiling to a plain `accept;` that never warned.
- **Operator-facing doc claims.** The BFD example names the router-wide
  timer keys (`bfd_min_tx_ms` / `bfd_min_rx_ms` / `bfd_multiplier`), the
  ABR/NSSA example drops the area-ordering claim (order is irrelevant),
  and the Babel `update_interval_ms` comments say three times the hello
  interval, not four (RFC 8966 section A.2).
- **Validation error wording.** Every frontend-facing validation error
  names the block the way the `.lr` DSL spells it - the redistribute, ROA,
  RPKI, kernel, Babel, OSPF, LDP and peer-section errors, the unknown-key
  guards, the startup validation lines, the bgp next-hop-policy
  contradictions, the rpki cache hint, the ldp label-range errors, the
  translator's UNMAPPED notes and the CLI usage text - instead of the
  removed TOML dialect's `[[table]]` notation; messages that only fire
  inside `config to-dsl` keep the table notation.
- **Reload policy-change detection.** `policy_config_changed` compares
  the policy bindings - the route-map and filter tables plus the per-peer
  `import` / `export` names - instead of the whole `peers` table, so a
  rename or a timer edit no longer route-refreshes every surviving peer's
  entire Adj-RIB-In for nothing.
- **FRR static-route conversion.** `lr translate frr` maps `ip route` /
  `ipv6 route` onto `[[static.route]]` (gateway, `blackhole` / `Null0`,
  `tag`, the mask form, the distance onto `metric` with a note) instead
  of dropping the lines silently; interface-form gateways and the
  per-nexthop qualifiers carry unmapped notes.
- **Filter fall-through verdict.** A filter body that ends without an
  `accept` or `reject` drops the route - BIRD's implicit verdict - on
  every daemon surface, instead of keeping it; `EvalResult::Fallthrough`
  stays a distinct variant at the library and FFI layer.
- **Treat-as-withdraw on attribute-list framing.** The two RFC 7606 section 4
  framing errors inside a path-attribute list - the last attribute's
  length overrunning the Total Attribute Length, or a truncated attribute
  header - withdraw the message's routes (`BgpError::TreatAsWithdraw`)
  instead of resetting the session; the RFC 4271 section 6.3 message-level
  overrun still answers Malformed Attribute List.
- **Filter peephole join point.** The constant-propagation pass refuses
  to re-enter the fall-through literal at an `AssignVar` join point, so
  the optimised VM no longer disagrees with the interpreter on
  short-circuit assignments.
- **FFI byte-buffer bounds checks.** `lr_read_buf_advance`,
  `lr_read_buf_get_bytes` and `lr_write_buf_patch` compare through
  `checked_add`, so a huge C-side length or offset no longer wraps past
  the check and panics the embedding process.
- **`lr_ospf_v3_external_dest_new` prefix bound.** The FFI entry point
  rejects a `prefix_len` above 128 up front, instead of slicing past the
  16-byte address at encode and panicking.
- **Babel reload local-address gate.** A Babel interface added by reload
  runs `set_babel_local_addresses`, so the RFC 8966 section 4.6.6 IHU gate is
  armed instead of accepting every IHU.
- **LDP reload label reservation.** An LDP binding added by SIGHUP
  reserves its label in the transit pool before advertising, displacing a
  live transit FEC onto a fresh label (the RFC 5036 section 3.5.7.1.1 flow) - a
  reload-added binding could previously collide with a later transit
  allocation.
- **Listener gate re-arm on strictness.** The listener gate's
  source-matching strictness is part of the armed identity each listener
  records, so a reload that reshapes the peer set re-arms every shared
  address instead of keeping the accept-any posture.
- **Quoted array elements.** Quotes protect the commas inside one
  element, so an RFC 8277 labelled network stack (`"10.0.0.0/8
  100,200,3"`) parses as one element instead of three, with `config
  check` green and the stack broken only at origination time.
- **Value-flag diagnostics.** A value-taking `lr-daemon` flag that ends
  the command line answers "needs a value" instead of `unknown arg`, for
  every spelling through one list-driven path.
- **`allowas-in N` and the loop gates.** `allow_local_as` covers both
  loop-family violations up to the same count ceiling, so a path carrying
  the local AS four times is admitted with `allow_local_as = 5` even
  with the `max_as_path_loops` gate armed, matching FRR's
  `neighbor X allowas-in N`.
- **Equal-deadline timer order.** `TimerQueue`'s ordering tie-breaks on
  the timer id so the earlier-armed timer fires first, and
  `ReadBuf::advance` compares through `checked_add` instead of a wrapping
  assert.
- **Operator surface spellings.** A typo'd boolean in the SR tables names
  the table it sits in, `show route protocol <name>` accepts both the
  BIRD and the daemon spellings (case-exact), `docs/api/policy.md`
  states the two safety checks that default to off, and a 4-byte ASN in
  `SetAction::AddCommunity` logs a warning instead of a silent no-op.
- **`LR_ABI_VERSION`.** The header defines `LR_ABI_VERSION` (injected from
  `lr_core::ABI_VERSION` by `build.rs`, so it cannot drift), both C and C++
  harnesses assert `lr_abi_version() == LR_ABI_VERSION`, and `ffi_design.md`
  section 9/section 10 describe the real surface - including the LDP and
  BMP/BFD/MRT entry points it claimed did not exist.
- **Netlink read timeouts.** Every ACK-style netlink read waits for
  readability under a shared two-second budget and fails with a typed
  error on a silent kernel, instead of parking the daemon's kernel mirror
  on an unbounded blocking read.
- **`network` route-map fall-through.** `network PREFIX route-map NAME`
  originates only on a matching `permit` entry - an explicit `deny` and
  the implicit no-match deny both suppress the route - matching FRR's
  implicit deny instead of originating on no match.
- **`config check` policy compilation.** The check compiles every policy
  body with the same builders the daemon's boot and reload pre-check run
  (`build_policy_set`, `build_filters`), so a `[[filter]]` syntax error
  fails the check instead of the boot.
- **OSPFv3 SPF V6/R gates.** The v3 SPF applies the V6-bit and R-bit
  gates from the Router-LSA Options word (RFC 5340 section A.2, section 4.8.1 as
  corrected by erratum 2078): a router without the V6-bit never enters
  the tree, and a clear R-bit keeps the router as a destination while its
  links are skipped. The daemon originates B/E only - the phantom "V6"
  type bit is gone - and `LR_OSPF_V3_ROUTER_BIT_V` replaces
  `LR_OSPF_V3_ROUTER_BIT_V6` in the FFI constants.
- **SRv6 and kernel-contract corrections.** `Locator::contains_sid`
  masks the partial byte before comparing, so a non-octet-aligned locator
  no longer misclassifies every externally sourced SID; the BSD
  `NET_RT_DUMP` parser reads `rtm_flags`, so host routes no longer enter
  the mirror as /0 defaults; `End.DT6` accepts either table or vrftable
  and enforces the exactly-one rule the kernel demands; and the BFD
  keyed-MD5/SHA1 verify folds its digest comparison in constant time.
- **Damping entry reaping.** The decay pass reaps entries whose figure
  of merit sits at zero and that are not suppressed (RFC 2439 section 4.8.1),
  instead of keeping every prefix that ever flapped for the table's
  lifetime.
- **Ingress UPDATE family gate.** The ingress path consults the same
  `update_family_active` gate the egress applies, so a peer that never
  negotiated a family can no longer inject its routes; an MP_REACH for
  an uncarried family is skipped and logged, and a ROUTE-REFRESH for one
  is ignored (RFC 2918 section 4).
- **BIRD prefix-set item semantics.** The BIRD filter translator pins a
  plain set item to `{len,len}` - BIRD's plain item is an exact-length
  match - maps `P/L+` onto lr's plain item, and reports `P/L-` as
  unfaithful, so a ported `if net ~ [ 10.0.0.0/8 ]` no longer becomes
  permit-all for the whole 10/8 space.
- **Cross-protocol Loc-RIB tie.** `RouteSelector::select` keeps the
  incumbent on `Ordering::Equal`, so two paths that tie every decision
  step no longer flip the winner with map iteration order and churn the
  Adj-RIB-Out.
- **Local origination beside peer paths.** `install_originated` re-runs
  the merged decision process when peer paths hold the key, so an
  originated copy no longer evicts the peer paths from the Loc-RIB view;
  static and connected installs enter the ranking the same way.
- **MRAI withdrawal anchor.** A withdrawal no longer records into the
  `last_sent` map, so a withdraw/re-announce flap near the interval
  boundary no longer waits a full extra interval before the fresh UPDATE
  can leave.
- **`--graceful-restart` banner.** The `lr-daemon --help` banner says
  "(default 0; off until set)", matching the resolved config, instead of
  claiming a 120 s default the daemon never advertised.
- **OSPF auth examples.** The two authentication examples in
  `docs/lr-daemon-reference.md` show the native `ospf_auth { }` DSL form
  and pass `lr-daemon config check` verbatim, instead of the removed TOML
  dialect a reader could not load.
- **Immediate MRAI send vs the queued set.** The immediate branch of the
  advertisement queue drops the set the per-prefix interval already
  queued for the same key, so a shrunk `lr_router_set_mrai` no longer
  leaves a stale set to re-send after the fresh UPDATE.
- **Same-named policy list rows.** `build_policy_set` merges same-named
  prefix-list, as-path and community-list rows into one list in file
  order (as the route-map family already does), instead of letting the
  last row silently replace every earlier one.
- **Shutdown-toggle Cease subcode.** The teardown dispatches the
  reload's chosen subcode - Administrative Shutdown (RFC 4486 section 4.1
  subcode 2) for the `shutdown` toggle, Peer De-configured for a removed
  peer - instead of Administrative Reset for every administrative
  close.
- **`lrctl` commands and wire tokens.** `lrctl show peer-health` and
  `lrctl memory` are wired instead of exiting 2, and operator-supplied
  tokens are validated before joining a wire command, so a newline inside
  an argument can no longer execute a second unsolicited command (a
  hostile `routes dump $'/tmp/x\nshutdown'` wrote the dump and shut the
  daemon down).
- **BGP-LS egress attributes.** `advertise_bgpls`,
  `advertise_bgpls_with_attr` and `withdraw_bgpls` stamp the mandatory
  set (ORIGIN, AS_PATH, LOCAL_PREF on iBGP - RFC 4760 section 3) and fragment
  the NLRI to the negotiated message ceiling, so a real peer no longer
  discards every BGP-LS UPDATE as a treat-as-withdraw while the driver's
  counts look healthy.
- **Global-only `[bgp]` edits on reload.** The peer classification also
  compares what each side resolves to - the `SessionConfig` the session
  would negotiate plus the transport auth - so a SIGHUP that moves only
  a global every per-peer override inherits restarts exactly the
  inheriting sessions instead of answering "no network changes".
- **ROA transform stderr.** Every pipe of the transform subprocess gets
  its own reader thread, so a large stderr report no longer fills the
  pipe, blocks the child and surfaces as a 60 s timeout.
- **CI lab and fuzz wiring.** The interop job runs every Linux lab and
  the nightly fuzz job runs every target the documents promise (kept
  machine-checked in both directions by `tests/lint_ci_wiring.sh`), and
  the fuzz job becomes non-blocking; the first runs exposed and fixed
  latent lab defects (RFC 6126 TLV shapes in `babel_send.py`, the
  subshell PID registry, the dead capture-analysis checks).
- **Daemon-owned static surface reload receipts.** Every daemon's reload
  report diffs the fresh file against the startup snapshot and reports
  one restart-required line per changed management surface - the runtime
  API listener, the metrics endpoint, the kernel mirror, the BMP sender,
  the privilege drop - instead of answering "no network changes" while
  the key stays at its startup value.
- **OSPF sequence and SRGB arithmetic.** The LSA sequence advance goes
  through one shared checked helper and the daemon-side floors compare
  signed as RFC 2328 section 12.1.2 specifies, so a network-supplied floor at
  `0xffffffff` no longer panics or wraps; a received SRGB passes the
  `16..=1048575` label-space bounds and the label resolvers keep checked
  arithmetic.
- **Multi-protocol daemon BGP surfaces.** The multi-protocol
  supervisor's reload applies the BGP engine's daemon-level surfaces -
  `[damping]`, `[[roa]]`, `[[bgp.roa_source]]`, `[bgp.rpki]`,
  `[bgp.peer_health]` - through the same helpers the standalone daemon
  uses, instead of silently doing nothing.
- **LDP daemon reload receipts.** The LDP reload reports one
  restart-required line per changed group - session timers and the port,
  loop detection, the label space, graceful restart, the transport
  addresses, `install_kernel`, the discovery scope, the speaker
  router-id - while the bind diff keeps running.
- **Late BGP-LS sessions.** The republish paths hold the baseline while
  no BGP-LS session is Established and clear every cached baseline when
  the Established BGP-LS session set changes, so a controller attaching
  after the first cycle receives the full projection instead of only
  future deltas.
- **Reload-added OSPF interfaces.** A reload-added interface's transport
  fd joins the engine loop's mio poll (and a removal deregisters before
  the close), so its packets wake the pump immediately instead of at the
  50 ms timeout ceiling.
- **LDP session protocol discipline.** Five RFC 5036 gaps close: a fatal
  Notification before the handshake completes is the peer's verdict
  (`PeerNotification`); a NAK'd Initialization throttles the next dial
  (15 s to the 2-minute maximum, surfaced as
  `EngineEvent::EstablishmentBackoff`, FFI kind 21); framing errors
  answer their fatal Notification before the close; a Path Vector at
  PVLim is a detected loop rather than a forwarded one; and the
  negotiated advertisement discipline gates unsolicited mappings
  (`LdpEngine::session_advertisement`).
- **BGP administrative distance.** BGP routes carry FRR's three-way
  split - 20 for plain eBGP, 200 for iBGP, confederation and locally
  originated routes (`lr_core::rib::BGP_ADMIN_DISTANCE_*`) - and Babel
  moves to 100, so an iBGP backup no longer outranks OSPF; the mixed-set
  selector runs the full RFC 4271 section 9.1.2 decision process before the
  per-protocol distance arbitration (the frozen C ABI's per-protocol
  table still answers the eBGP value).
- **LDP targeted Hellos over IPv6.** Targeted Hellos egress through the
  IPv6 discovery socket (RFC 7552 section 5.2), so a `[[ldp.targeted]]` peer
  configured with an IPv6 address receives its Hello and the adjacency
  forms; a send failure logs a warning instead of vanishing.
- **`lr-policy` feature surface.** `lr-bgp` is a mandatory dependency of
  `lr-policy` - the advertised optional-`bgp` split never compiled - and
  the fake `bgp` and `std` features are removed, with a CI clippy line
  pinning the bare `--no-default-features` build.
- **AGGREGATOR / AS4_AGGREGATOR.** The AS4_PATH reconciliation gains its
  aggregator counterpart: a NEW speaker's AS4_AGGREGATOR is discarded at
  ingress, an OLD speaker's pair reconciles by the AS_TRANS rule, and
  egress renders the survivor at the negotiated AS width (RFC 6793
  section 4.1/section 4.2.2).
- **Selection hooks run.** `HookChain::run_selection` is invoked by the
  BGP ranking in `DefaultRouter::reselect` - the first hook returning
  `Some(Ordering)` decides the pair - so the peer-health shadow counters
  and any embedder selection hook are no longer silently dead.
- **`lr_bgp_large_community_encode_set` and the grace drain.** The
  encoder reads its `count` as `(global_admin, local_data1,
  local_data2)` triples with an overflow guard, as the header documents,
  and `lr_router_drain_ospf_grace_events` keeps the overflow queued and
  treats `cap == 0` as a no-op, as the header promises.
- **BIRD compat mappings.** The BIRD converter resolves `include`
  lexically (relative paths, globs in alphabetic order, an 8-deep cap),
  maps `template bgp` onto the `peer-template` + `extends` pair, and
  records the `protocol ospf v3` marker as `ospf_version`, so
  deployments using those shapes load instead of silently shrinking.
- **Babel feasibility distance per source.** The single-neighbour
  `BabelRouteTable` the C ABI exports keys its feasibility distance by
  the RFC 8966 section 3.5.2 (router-id, prefix) source pair, so two origins
  announcing one destination no longer starve each other; no FFI
  signature changed.
- **API-socket owner gate.** The peer-credential gate compares each
  connection against the peer credential the kernel reports for a probe
  connection the daemon makes to its own listener at bind time, so a
  divergent idmapped view (a container `/tmp`) no longer rejects the
  daemon's own clients.
- **FFI ownership on refusal paths.**
  `lr_mpls_label_stack_from_vec` validates the whole handle array before
  the first handle is taken, the C++ RAII wrappers re-take the raw
  pointer on the error path so the deleter frees it, and `parse_srv6_sid`
  / `parse_srv6_locator` copy the `string_view` before the C-string
  parsers read past its bytes.
- **Best-path FFI error channel.** The additive
  `lr_best_path_compare_out` / `_compare_multipath_out` write the
  ordering to a caller's out-slot and report the status separately (the
  old forms returned `-1` both for "a is preferred" and for
  `LR_ERR_NULL`), and `lr_best_path_rank` / `lr_best_path_multipath`
  match each input slot at most once, so the output is a true
  permutation.
- **BGP-LS attribute TLV reads.** The typed read path exists on the
  attribute handle itself (`lr_bgp_ls_attr_tlv_count`, `_tlv_type_at`,
  `_tlv_len_at`, `encode_tlv_at` - additive) instead of directing the
  caller to an accessor for a different handle type, and
  `lr_adj_rib_out_advertised_keys` refuses an AFI above 255 before the
  family truncates.
- **`lr_babel_ihu_address` layout.** The IHU accessor writes an IPv4
  address into the last 4 bytes of the 16-byte buffer - the IPv4-mapped
  layout the route-key and next-hop accessors use - instead of the
  first 4.
- **BSD route round-trip failure.** A `PF_ROUTE` round-trip whose
  bounded reads expire without the matching `rtm_seq` echo reports `EIO`
  instead of errno 0, so a rejected `RTM_ADD` no longer reports success
  to the FIB mirror.
- **AS-path filters and AS_SET members.** The route-level accessor
  flattens every segment member in wire order, so `_65002_` matches the
  aggregate form `65001 {65002 65003}` (RFC 4271 section 9.2.4.2) as in FRR;
  the frozen `lr_bgp_as_path_as_sequence` view keeps its sequence-only
  contract, and the filter DSL's `bgp.as_path` uses the flattened view.
- **ROA origin of an aggregate.** ROA origin validation takes the
  rightmost AS of the final AS_SEQUENCE, so an AS_SET-terminated path
  carries no origin and validates as NotFound (RFC 6811 section 2) instead of
  a false Valid or Invalid against a set member.
- **AS-path pattern dialect.** A `[[as-path-list]]` pattern carrying
  FRR regex operators fails the load with an error naming the supported
  tokens, and `lr-daemon translate frr` renders the row as an UNMAPPED
  note, instead of installing a filter that silently never matches.
- **Impossible prefix-set ranges.** A `{ge,le}` range with `ge` above
  `le`, or either bound past the family maximum, fails the parse
  instead of producing a set that can never match.
- **Bare `?` in the filter lexer.** The lexer produces the `Underscore`
  token for both `?` and `_`, as the grammar documents, instead of
  failing with a misleading `EmptyFilterBody` double error.
- **Last stale TOML wordings.** The remaining `translate.rs` comments
  describe the rendered `.lr` DSL output as the DSL, and the
  `yang render` and `--config` usage lines no longer call the input a
  daemon TOML.
- **LRXP replay window.** The exchange-plane receive path now verifies a
  record's authentication tag before committing its sequence into the
  per-session replay tracker, so an unauthenticated sender can no longer
  park the window at a high-water mark and have every later legitimate
  record dropped as stale for the rest of the session.
- **`AsPath` segment encoding.** A path segment with 256 or more ASes now splits
  into consecutive segments of the same kind at the 255 bound
  (`AsPath::encode_2` / `AsPath::encode_4`) instead of wrapping the RFC 4271
  section 4.3 one-octet Path Segment Length to 0 - a malformed segment a
  compliant receiver answered by treating the whole UPDATE as withdrawn (RFC
  7606 section 7.2).
- **MRT RIB re-dumps.** `encode_attributes` now recognizes an MP_REACH value
  already in the reduced RFC 6396 section 4.3.4 RIB-entry form and passes it
  through unchanged, so a re-dumped RIB entry keeps its next hop instead of
  erasing it.
- **`lr_ldp_session_drain_outgoing`.** The drain now sizes its buffer to
  the session's negotiated Max PDU Length (RFC 5036 section 3.5.3) and fails a
  message that does not fit with `LR_ERR_CODEC` plus a `lr_last_error`
  diagnostic, instead of silently dropping it behind a fixed 4096-byte
  buffer.
- **BMP sender queue.** The exporter's queue is bounded at 4096 messages;
  overflow drops the newest message, counts it and logs a warning at a
  log2-spaced cadence, instead of accumulating in RAM for as long as the
  monitoring station stays unreachable.
- The last TOML-remnant comments (the OSPF area-type reader, the policy
  import bench, the `DaemonConfig` header) now describe the `.lr` DSL
  configuration surface instead of TOML.
- **Well-known community names.** `llgr-stale`, `no-llgr` and `no-peer` now
  resolve through `lr_bgp::path::communities::Community` and carry their
  registry values; three of the five hand-written literals named the wrong
  communities (`llgr-stale` mapped onto `GRACEFUL_SHUTDOWN`, RFC 8326 section 4;
  `no-llgr` onto `ACCEPT_OWN`, RFC 7611; `no-peer` onto
  `NO_EXPORT_SUBCONFED` instead of `NOPEER`, RFC 9494 section 3.2/section 3.3).
- **Daemon failure surfaces.** A `--mrt-feed` that fails to load is now
  fatal at startup (exit 1, standalone and embedded), a BGP connector or
  BFD supervisor thread that cannot be spawned reports the failure instead
  of disappearing, the runtime API's pre-exit drain caps total bytes at
  64 KiB, and an unstamped standalone-engine reload (OSPF, OSPFv3, LDP)
  detects the config file's dialect instead of forcing the removed TOML
  one.
- **OSPF receive-side integrity gates.** The received-LSA Fletcher checksum is
  verified before anything else (RFC 2328 section 13 step 1), the OSPFv3 daemon
  verifies the IPv6 upper-layer checksum against the observed pseudo-header (RFC
  5340 section A.4.3.3), and a packet declaring an authentication type the
  interface did not configure is discarded (RFC 2328 section D.5) - none of
  these gates ran before.
- **`show ospf neighbors`.** The Hello handler now learns the neighbour's
  Router-ID from the packet header on every Hello (RFC 2328 section A.3.2), so
  the neighbour view and the FFI report name the peer instead of this
  router's own ID.
- **SRGB bounds checks.** The `[ospf] srgb_base + srgb_range - 1` and the
  mapping-server `sid + range_size` checks run in u64, so a range near
  `u32::MAX` is a config error instead of wrapping past the very ceiling
  the check exists to enforce.
- **`Prefix::from_str`.** Rejects a plus-signed prefix length
  (`10.0.0.0/+8`), matching the address half of the same grammar.
- **OSPF 1-Way Hello demotion.** The neighbour FSM gains the RFC 2328
  section 10.2 `1-WayReceived` event: every state from 2-Way up demotes to Init
  with `SessionErrorKind::OspfOneWay` (`ospf-one-way` on `show sessions`)
  and the exchange lists clear, the v2 daemon clears its established latch
  and re-originates the Router-LSA when a session leaves Full, and the v2
  receive boundary drops a same-area packet whose IP source is outside
  every configured prefix (RFC 2328 section 8.2, with the unnumbered-/32
  exemption). New FFI: `lr_ospf_neighbor_step_one_way`.
- **Go and Python binding ownership.** The generated wrappers now render
  the `lr_session_config_with_*` chainers as borrowed (no Go finalizer,
  `__wrap_borrowed__` in Python), resolve `lr_osroute_destroy` as the free
  function, and free aliased handles through their `alias_of` type's
  destructor - closing a deterministic double-free and two leak classes.
- **`lrctl` client contract.** A daemon `error:` reply now renders through
  the error view and exits 1 in every format (the pretty paths previously
  exited 0, and pretty is the default on a TTY), every command pipelines
  `quit` behind itself so a multi-write reply arrives whole, and
  `lrctl --json show status` parses `sessions N established M` into two
  number fields.
- **BGP-LS Attribute TLV code points.** The `tlv_type` constants and their
  FFI mirrors now carry the IANA registry values (the IGP Metric is 1095
  per RFC 7752 section 3.3.2, not 1114; the prefix family was offset across the
  board). BREAKING: `MplsMetric` renames to `MplsProtocolMask` and the C
  constants change value and rename (`LR_BGP_LS_TLV_PREFIX_FLAG_BITS`
  becomes `LR_BGP_LS_TLV_IGP_FLAGS`, `LR_BGP_LS_TLV_MPLS_MASK` becomes
  `LR_BGP_LS_TLV_MPLS_PROTOCOL_MASK`).
- **LDP status-code constants.** The FFI constants now carry the
  RFC 5036 / RFC 7552 registry values (advisory codes lose the fatal
  E-bit, KeepAlive Timer Expired is 0x80000014, Transport Connection
  Mismatch 0x80000032, Dual-Stack Noncompliance 0x80000033) and gain the
  codes they were missing. BREAKING: the listed C constants change value,
  `LR_LDP_STATUS_SESSION_REJECTED` carries its full registry name and
  `LR_LDP_STATUS_LABEL_WITHDRAW` is removed.
- **`LR_SRV6_TLV_PADN`.** Now 4 per RFC 8754 section 2.1.1.2 (was 1, a value no
  third-party SRv6 stack accepts); the Python binding renames its padding
  constants to `SRH_TLV_PAD1` / `SRH_TLV_PADN`, ending a collision with
  the Babel module's `TLV_PADN` (RFC 8966 section 4.6.2).
- **`lr_policy_peephole_optimize`.** The byte-form refusal message now
  names the real surface (`lr_filter_compile`) instead of two entry points
  that do not exist, and the header states the contract: there is no byte
  codec for the filter VM's `Instr` values.
- **OSPFv2 crypto-authentication wire form.** The header's auth_data field now
  carries RFC 2328 section D.3 Figure 18's order and the appended trailer the
  bare digest alone (RFC 5709 section 3.3), so the packets interoperate with
  FRR, BIRD and Wireshark. BREAKING: `CryptoAuth::verify` / `verify_from` read
  the Key ID, Auth Data Len and Crypto Seq from the packet header and expect
  `trailer` to be the bare digest; `CryptoAlgorithm::trailer_len` returns the
  digest length.
- **BGP UPDATE error subcodes.** `BgpUpdateErrorSubcode`'s values 8-12 now
  follow the RFC 4271 section 4.5 registry (11 = Malformed AS_PATH) instead of
  being shifted by one; the invented `InvalidAsPath` variant and the
  `LR_BGP_UPDATE_INVALID_AS_PATH` C constant are removed (BREAKING).
- **OSPFv2 inter-area and external next hops.** Inter-area and type-5/7 external
  routes now carry a resolved next hop (RFC 2328 section 16.2/section 16.4, RFC
  3101 section 2.5) instead of staying Loc-RIB-only behind a gateway-less entry
  the kernel mirror skips; `lr_ospf_external_route_next_hop` exposes the field
  through the FFI (the Rust `ExternalRoute` struct grew a field).
- **OSPF LS-Request and LS-Ack paging.** Both packet types now page by the
  interface MTU - RFC 5340 section A.1 forbids IPv6 fragmentation, so an
  oversized LS-Request was silently dropped on the wire and the adjacency
  never left Loading on a large LSDB - and the next LS-Request page goes
  out the moment the in-flight one is fully answered.
- **BGP-LU encap withdrawal.** The kernel mirror now records
  Push-classified (RFC 8277 BGP-LU) installs and spends a
  `delete_encap_route` on withdrawal, so a withdrawn labelled prefix no
  longer leaves its MPLS encap route in the kernel forever, forwarding
  into a dead LSP.
- **Borrowed FFI returns.** The Go and Python generators carry a
  borrowed-returns table for the pointers the C side still owns
  (`lr_policy_chain`, `lr_best_path_select`, `lr_babel_frame_array_at`,
  the BGP-LS and OSPF external-route vector accessors), so their wrappers
  no longer attach finalizers that freed the owner's handle; the Go
  binding also gains the idiomatic `BestPathSelect(routes []*Route, cfg)`.
- **`lr_router_add_roa_entry`.** An out-of-range `prefix_len` now fails
  with the malformed-argument return (-3) and leaves the store untouched,
  instead of truncating to the family width (a v4 entry with length 200
  landed as a /32 ROA authorizing a different prefix).
- **Babel datagram framing.** A datagram that is not exactly one
  well-formed packet is now malformed and dropped with its bytes discarded
  (RFC 8966 section 4) - a forged four-octet header previously parked bytes and
  silently silenced the session; the streaming `Decoder` stays for
  embedder byte streams and now bounds the declared body length at what a
  UDP datagram can carry.
- **Refresh and dump export gates.** A ROUTE-REFRESH (RFC 2918), ORF
  IMMEDIATE (RFC 5291 section 6) or soft-reconfiguration snapshot now passes the
  same export gates as the initial dump: only BGP routes re-enter
  advertisements, `summary_only` suppression holds (RFC 4271 section 9.2.2.2 c)
  and redistributed copies ride along.
- **IPv6 LDP link Hellos.** The transmit socket now sets the multicast hop limit
  to 255 at bind (RFC 7552 section 5.1, the RFC 5082 section 3 GTSM posture)
  instead of 1, which made lr's own IPv6 link discovery drop its own Hellos at
  every RFC 7552 receiver.
- **BIRD config tokenizer.** The two-byte operator probe now matches the
  raw bytes and only slices at a verified character boundary, so a BIRD
  config carrying multi-byte UTF-8 outside the `#` comment strip no longer
  panics `lr-daemon --config` at startup.
- **BGP reactor final flush.** A session teardown's bounded blocking flush
  of the final NOTIFICATION (RFC 4486 section 4.1) now runs on a detached
  short-lived thread that owns the socket, so a peer that stopped reading
  no longer serialises every close behind its 500 ms write timeout and a
  mass close finishes within the shutdown grace window.
- **`shutdown drain` spawn failure.** A drain worker that cannot be
  spawned now reverts the controller to `Running` with the drop-all gate
  clear, returns failure and logs the reason - and the reply arm names it
  (`drain failed to start`) - instead of silently dropping every inbound
  UPDATE behind a drain that never began.
- **Event-bus drop logging.** The ticker now logs a warning on the first
  new `lr_event_bus_dropped_total` drop, repeating at most every 30 s, so
  a stalled subscriber's lost events reach the daemon log instead of only
  the metrics endpoint.
- **Documentation corrections.** Five doc pages now match the code: the
  daemon's route-reflector knobs (`route_reflector_client`, `[bgp]
  route_reflector_cluster_id`), the removed TOML deprecation window and
  the in-place filter reload on SIGHUP, the GTSM STATUS row, the
  Linux-only SRv6 kernel mirror (`seg6` / `seg6local`), and the daemon's
  `bgp_role` keys.
- **FSM Error NOTIFICATION subcode.** The five FSM Error sites now send
  the RFC 4271 section 4.5 state-naming subcode (1 OpenSent, 2 OpenConfirm,
  3 Established) instead of always 0 ("Finite State Machine Error,
  unspecific").
- **OPEN capability encoding.** A capability whose value crosses the
  RFC 5492 section 3 one-octet-length ceiling now refuses the session with a
  Cease (subcode 6) naming the overflowing capability's code, instead of
  silently omitting it and negotiating without the configured feature.
- **Bad-OPEN-length NOTIFICATION.** The optional-parameters inconsistency
  NOTIFICATION now carries subcode 0 (RFC 4271 section 4.5 Unspecific, FRR
  parity) instead of the deprecated draft-era 8; a received 8 is still
  named on decode.
- **Runtime API socket ownership.** The Unix management socket now refuses
  a live endpoint and never unlinks a non-socket path, is bound under a
  per-process staging name chmod'ed to 0600 and published with an atomic
  rename, and gates every accepted connection on kernel-supplied peer
  credentials (`SO_PEERCRED` / `LOCAL_PEERCRED`) against the socket
  owner's uid.
- **FFI panic contract.** The crate Safety prose and the `LR_ERR_PANIC`
  documentation now state both profiles: a release build (`panic =
  "abort"`) terminates the host process on a panic, and only a
  catch_unwind build returns -4.
- **eBGP AIGP egress.** The egress strip now drops the AIGP attribute
  toward a plain eBGP peer (RFC 7311 section 3.3's default-disabled posture)
  whether the route is peer-learned or locally originated, while iBGP and
  confederation-internal sessions keep it.
- **BGP Role capability octet.** The value is now stored and decoded
  verbatim (RFC 9234 section 4.1 fixes it at one octet with no mask); a value
  outside the five roles rejects the session with the section 4.2 Role Mismatch
  NOTIFICATION instead of the low-4-bit mask aliasing it onto a valid
  pairing partner.
- **MP_REACH_NLRI Reserved octet.** Both readers (the typed `MpReach` view
  and the labelled-unicast decode) now refuse an attribute value that ends
  with the next hop - RFC 4760 section 3's Reserved octet is mandatory - instead
  of treating a truncated frame as a well-formed empty NLRI list.
- **OSPFv3 `dead_interval` gate.** The config gate now checks every
  per-interface `dead_interval` alongside the global, so a v3 daemon
  refuses to start with an interface override that cannot be announced in
  the RFC 5340 section A.3.2 16-bit field.
- **BGP/BFD registration snapshot.** Registration now reads the BFD
  liveness flags once and feeds the same value to the router and the
  sweep baseline, so a transition landing between the old double read can
  no longer leave an Established session up over a dead probe (the
  fast-fail loss #192 tracks).
- **OPEN capability chain decoding.** A capability whose declared length
  overruns the optional parameter now refuses the session with a
  code-2/subcode-0 NOTIFICATION (RFC 6793 section 4.2.2; FRR and BIRD parity)
  instead of silently dropping it and every one behind it;
  `lr_bgp_cap_decode_set` surfaces `LR_ERR_CODEC` instead of dropping the
  tail.
- **Consumed FFI handles.** The Go, Python and C++ generators carry
  consumed-handle tables, so wrappers for the entry points that move their
  argument (`lr_bfd_session_set_keyed_auth`, `lr_ldp_engine_new`,
  `lr_safety_net_with_local_addr`, `lr_roa_table_builder_build`,
  `lr_mpls_label_stack_into_vec`, the `with_ttl` / `with_tc` clones)
  detach the caller's pointer instead of double-freeing it at collection
  time.
- **Blocking daemon surfaces.** The LDP active open dials on a helper
  thread whose completed sockets the loop adopts, the BMP collector
  accepts through a mio-driven loop on its own thread, and the RPKI-RTR
  client's write side carries its own 5 s timeout.
- **Pending shutdown signals.** The signal slot is now a bit per signal
  and `take_pending` drains shutdown first (SIGTERM, SIGINT, SIGHUP), so a
  SIGHUP landing between a SIGTERM and the dispatcher's poll can no longer
  overwrite the pending stop.
- **`/metrics` request line.** The request-line read is now raw bytes with
  a 4096-byte cap (a line reaching the cap without ending answers `431`),
  a line arriving in segments survives the read timeout between its
  parts, and the header drain consumes the bytes the first read already
  carried past the newline.
- **`allowas-in`.** The tolerance branch now yields to the remaining
  admission gates, so a tolerated route still faces the
  `enforce-first-as` check instead of entering Adj-RIB-In with a first AS
  that is not the peer's own.
- **Inbound source matching.** A single legacy `--peer <ip>` (or
  `[[peer]]` address) now source-matches inbound connections like the
  explicit forms, so an arbitrary source can no longer reset a live
  session or hold the challenger slot before speaking valid BGP;
  accept-any remains only for the bare `--listen` form and hostname
  `remote`s.
- **rtnetlink reply correlation.** Every backend socket now matches
  `nlmsg_seq` and the kernel port ID on received datagrams, so a local
  process that discovered the port ID can no longer forge an `NLMSG_ERROR`
  ACK for an install the kernel never confirmed or poison a dump with
  fake `RTM_NEWROUTE` rows.
- **macOS routing socket.** Sockaddr strides are now per-system - xnu's
  4-byte `ROUNDUP32` on macOS, the 8-byte round-up the other BSDs'
  kernels use - so a v6 route no longer mis-carries its gateway and
  netmask on macOS in both the write and the dump paths.
- **BMP per-peer header.** The RFC 7854 section 3.3 Peer Address now carries the
  session's actual transport peer address (through the additive
  `RouterInstance::set_session_peer_address`) with the V flag set for
  IPv6, instead of the BGP Identifier in the low 4 bytes; the best-path
  comparator's peer-source stamping uses the same ground truth.
- **BFD AdminDown transmission.** `admin_down` now sends the first
  AdminDown packet immediately and re-transmits at the RFC 5880 section 6.8.3
  idle floor for a budget covering a Detection Time in both directions
  (section 6.8.16), instead of going silent on the transition. BREAKING:
  `BfdSession::admin_down` takes the current `Instant` and
  `lr_bfd_session_admin_down` takes a `now_ms` parameter.
- **Damping on duplicate withdraws.** A withdraw for a route already held
  unreachable is now a no-op that reports the current suppression (RFC 2439
  section 5 penalizes only the reachable-to-unreachable transition), so an
  embedder's repeated withdraws no longer over-penalize the prefix.
- **Malformed OSPF/Babel frames.** A decode failure in a fed batch now
  records `SessionErrorKind::ParseError` and a `RouterEvent::Log` line
  naming the session and the parse error - the same visibility the BGP
  path has - instead of silently dropping the remainder of the batch.
- **ROA loader spawn failure.** `spawn_roa_loader` now returns `Err` and
  the startup path logs it and exits with a failure status, instead of
  panicking - an outright abort under the release profile's `panic =
  "abort"` - under RLIMIT_NPROC or memory pressure.
- **`Attributes::get_u8`.** Returns `None` unless the stored value is
  exactly one byte, matching `get_u32_be` / `get_u64_be`; a malformed
  multi-byte ORIGIN no longer silently truncates to its low octet.
- **`lr_ldp_session_send_address_message`.** An overflowing entry count is
  now rejected with `LR_ERR_OTHER` and a last-error message before any
  buffer access, instead of producing an empty slice and panicking on the
  first entry.
- **DoNotAge LSAs.** The install comparison, the MaxAge flush and the
  aging sweeps now read the masked age (`LsaHeader::do_not_age()`,
  `age_seconds()`), so a DoNotAge LSA (RFC 1793 section 2.2) installs and stays
  in the LSDB instead of being flushed on arrival, and still leaves
  through a received MaxAge instance.
- **OSPFv3 SPF network edge.** The network-to-router relax now requires the
  router's Router-LSA to carry the transit link back to the network (RFC 2328
  section 16.1 step (2)(b), carried into v3 by RFC 5340 section 4.8), so a stale
  or forged Network-LSA cannot plant routes on a nonexistent adjacency.
- **Babel Router-Id flag (R bit).** The engine now computes the Update's
  router-id from the flag itself (RFC 8966 section 4.6.9), keeps a packet-scoped
  router-id from the Router-Id TLV, and ignores a finite-metric Update
  with no source at all - so babeld's routes are no longer attributed to
  the wrong origin.
- **Babel IHU addressing.** An IHU whose address is not among the
  interface's bound addresses (declared through
  `RouterInstance::set_babel_local_addresses`) is now ignored (RFC 8966
  section 4.6.6), so an aggregated IHU addressed to another node on a shared
  segment no longer overwrites this node's txcost.
- **Route-map deny verdicts.** A deny verdict is now returned before the
  entry's set actions run (FRR semantics), so a denied route leaves the
  map unmodified instead of carrying the policy's edits to every consumer
  that reuses it after the rejection.
- **Peer-health snapshot cost.** `lr_peer_health::SessionState`'s `stale`
  and `prefixes` sets moved behind `Arc`, so the per-UPDATE snapshot is
  O(1) in the table size instead of deep-cloning the peer's full
  advertised-prefix set. BREAKING (Rust surface only): the two field types
  changed to `Arc<StaleSet>` and `Arc<BTreeSet<Prefix>>`.
- **BMP collector privilege drop.** `--protocol bmp` now drops `--user` /
  `--group` between the listener bind and the accept loop, instead of
  parsing the routers' fully untrusted BMP feeds as root.
- **`lr_ldp_engine_adjacency_at`.** Validates every scalar out-pointer
  before the first write (a NULL now returns `LR_ERR_NULL` instead of
  crashing a Python embedder); the two address buffers stay optional.
- **BGP header-error NOTIFICATION Data fields.** An erroneous Length field
  is now carried in the Data field where RFC 4271 section 6.1 mandates it, and
  Unsupported Version Number names a locally supported version
  (`0x0004`, section 6.2), instead of both going out empty.
- **Netlink `NLMSG_ERROR` floor.** The source-check and MPLS resolve
  parsers now use the 20-byte `nlmsgerr` floor their siblings already
  had, so a 16-to-19-byte reply can no longer panic the parser.
- **RTR Error-Report length guard.** Uses `checked_add`, so an `enc_len`
  of 0xFFFFFFFF decodes to the overrun error on a 32-bit target instead
  of wrapping past the guard and panicking on the encapsulated-PDU
  slice.
- **OSPF drop-diagnostic rate.** Auth and Hello-mismatch drops now log
  the first drop per (interface, peer) per minute at `warn` and the rest
  at debug, with the gate's key set capped, instead of logging every
  dropped packet at line rate.
- **STATUS FQDN row.** Names the real shared 253-octet budget of the FQDN
  and Software Version strings instead of "capped at 255 octets".
- **Canonical wire prefixes.** Every wire decoder (BGP NLRI including the
  MP_REACH/MP_UNREACH and RFC 8277 labelled forms, the LDP Prefix FEC, the
  Babel Update) now emits the canonical network form (RFC 4271 section 4.3,
  RFC 5036 section 3.4.1, RFC 8966 section 4.6.9), so a padded spelling and its
  canonical withdrawal name one route instead of holding two Adj-RIB-In
  entries forever; `lr-core` exposes `Prefix::normalized`.
- **Summary-LSA LS-ID remapping.** The Appendix E slot derivation treats
  a same-length occupant of the broadcast slot as the prefix's own prior
  instance, so an ABR summarizing overlapping prefixes converges instead
  of flushing and re-originating the remapped LSA forever.
- **MRT BGP4MP constructors.** `lr_mrt_record_bgp4mp_message` and
  `lr_mrt_record_bgp4mp_state_change` now accept only AFI 1 with 4-byte
  (or absent) addresses and AFI 2 with 16-byte addresses, returning NULL
  with a last-error message for anything else.
- **`lr_tcp_ao_key_copy`.** Rejects an out-of-range `key_len` with
  `LR_ERR_OTHER` instead of reading past the 80-byte `key_buf` array.
- **Non-Linux interface-address stubs.** The
  `lr_osroute_interface_v4_addrs` / `lr_osroute_interface_v6_addrs`
  replacements now NULL-check `out_count` / `out_array` like the Linux
  path, instead of crashing on a NULL.
- **Per-protocol log components.** The OSPF, OSPFv3 and LDP sites that
  recorded under `Component::Bgp` (the session-add warnings, the area-add
  warning, the LDP targeted-peer line) now record under their own
  components, so `--log-target ospf=debug` surfaces them.
- **`lr_filter_eval_duration_seconds`.** The Prometheus exposition now
  closes each series with its `le="+Inf"` bucket, so the cumulative
  buckets add up to `_count` as the metric's own documentation describes.
- **BMP collector non-blocking failure.** The `set_nonblocking` failure
  path now returns its exit code instead of logging the error and
  panicking anyway.
- **Runtime API command-line cap.** A line longer than the 4 KiB cap now
  gets `error: command too long` whether or not it ends with a newline,
  and the rejected line's tail is drained so it cannot run as the next
  command - a fast client could previously have a multi-megabyte command
  dispatched.
- **OSPF kernel route tag.** OSPF routes now install with the kernel's
  `RTPROT_OSPF` (188; the old 10 is `RTPROT_MRT`), so `ip route` stops
  labelling them `proto mrt`, and the dump parser maps `RTPROT_OSPF` and
  `RTPROT_BABEL` back into `Protocol`.
- **Interval arithmetic overflow.** Babel's `3 * hello` derivation now
  multiplies in u64 and BFD's millisecond-to-microsecond conversion
  saturates at the largest value the RFC 5880 section 4.1 wire field can name,
  with the DSL, the per-key line and the `--bfd-min-tx-ms` /
  `--bfd-min-rx-ms` flags rejecting a too-large value up front.
- The nightly VM harness boots again: `run_vm.sh` passes `-cpu max` by
  default (`LR_VM_CPU` overrides) so the amd64v3 guest userland runs, and
  the initramfs packer groups files by content into hardlink entries - the
  image is 44 MiB again instead of ~370 MiB.
- **TCP-AO/MD5 + GTSM.** `connect_auth` takes the outbound TTL and arms
  `IP_TTL` / `IPV6_UNICAST_HOPS` on the fd before `connect(2)`, so a peer
  configured with both TCP auth and single-hop GTSM no longer has its SYN
  discarded by a min-TTL 255 listener (RFC 5082 section 3.1).
- **FSM close reasons.** `BgpPeer` now latches the NOTIFICATION it last
  sent and the router's Close dispatch reads it - Hold Timer Expired,
  `parse-error` for codes 1-3, with the codes and diagnostic in a log
  line - instead of the generic `last-error=other`.
- **IPv6 `%zone` peer addresses.** A numeric zone stays the interface
  index and an interface name resolves through `if_nametoindex`, so
  `remote = "[fe80::1%eth0]:179"` (bracketed or bare) now dials instead
  of failing resolution and retrying forever.
- **RFC 8950 next hops.** The decoder now accepts the 16- and 32-octet IPv4-NLRI
  next-hop forms (RFC 8950 section 3, built per RFC 2545 section 3) once the
  `(1, 1, 2)` tuple is negotiated, with slot selection mirroring the IPv6
  family; without the tuple an IPv6 next hop for IPv4 NLRI is treated as
  withdrawn (RFC 7606 section 2).
- **BFD Down during the handshake (#192).** The OpenConfirm-to-Established
  transition now re-evaluates the recorded BFD state for a probe that has
  been Up, applying draft-ietf-idr-bgp-bfd-strict-mode-19 section 8.7.2 at the
  boundary, so a fast-fail that fired mid-handshake tears the session
  down instead of leaving it Established over a dead probe; the close
  reason says `bfd session down`.
- **`config check` policy references.** `finalize` now validates the
  cross-section name references on every load path - route-map entries
  against the declared lists, peers against the declared route-maps and
  filters, the Babel filter surfaces, each `[[redistribute]]` allow entry
  as a parseable CIDR - so a typo'd name no longer checks OK and kills
  the daemon at boot.
- **Missing flag values.** `--config`, `--config-dialect` and
  `--protocol` as the final token now report `--flag needs a value` with
  the expected shape instead of falling through to the unknown-argument
  arm.
- **Wire-decoder reserved values.** Babel ignores an Update with a
  corrupt or duplicated Source Prefix sub-TLV (RFC 9079 section 7.1) and
  saturates metric composition at 0xFFFF (RFC 8966 section 3.5.2);
  labelled-unicast decode leaves the RFC 8277 section 2.2 reserved bits zero; a
  malformed AIGP attribute is the RFC 7311 section 3.2 attribute-discard; an LDP
  Label Withdraw removes only the named label (RFC 5036 section 3.5.10.1); an
  OSPFv3 SRv6 Locator LSA decodes every locator (RFC 9513 section 7);
  out-of-range OSPFv2 SR mapping ranges are ignored (RFC 8665 section 4); the
  MRT reader consumes a record whose body fails to decode; and the
  peer-health stale sweep compares in u128.
- **FFI accessor corrections.** The damping default macros now match
  `DampingConfig::default` (upper limit 12000, decay factors 0.977160),
  `lr_bmp_peer_down_reason_name` carries the RFC 7854 section 4.9 names, and
  `lr_ospf_db_exchange_phase_name` accepts exactly the published
  `LR_OSPF_PHASE_*` values instead of being shifted by one.
- **IPv6 link-local BGP sessions.** A link-local peer address is pinned
  to the session socket's egress interface in the `NEXTHOP_OIFS`
  registry so a link-local NEXT_HOP resolves to the link the session runs
  on, and the connect path derives a link-local source's zone from the
  peer sockaddr so `local_address` can bind (RFC 4291 section 2.5.6).
- **BIRD/FRR converter semantics.** `lr translate frr` keeps the
  traditional profile's `ebgp-requires-policy` strictness (the RFC 8212
  default) instead of forcing `accept-all`; BIRD `bfd off;` stays off;
  `no bgp enforce-first-as` maps; both FRR `ospf router-id` spellings
  map; `no bgp default ipv4-unicast` maps onto the per-peer default; and
  unmapped FRR `router ...` statements surface as UNMAPPED notes instead
  of vanishing.
- **BGP withdrawal and AIGP wire formats.** Withdrawals now derive the
  origin slot from the session role, so a live MP_UNREACH for an
  iBGP-learned route finds its Adj-RIB-In entry; the AIGP TLV carries the
  RFC 7311 section 3 11-octet form (BREAKING: `well_known::AIGP_TLV_AIGP` is
  now `u8`); and the RFC 8277 section 2.4 withdrawal carries no label stack.
- **Babel link cost.** `BabelRuntime::link_cost` gates on both the txcost
  and the rxcost (RFC 8966 section 3.4.3), the IHU hold timer expires txcost to
  infinity after 3.5 x the advertised interval (section 3.4.2), the interface's
  configured `rxcost` feeds the local side, and
  `lr_router_set_babel_link_cost_params` gains a `nominal_rxcost`
  parameter (0 refused).
- **OPEN receive boundary.** A zero BGP Identifier is now a Bad BGP
  Identifier (2/3) per RFC 4271 section 6.1 and RFC 6286 section 2.2, the
  duplicate-identifier check is scoped to iBGP sessions, and an
  unrecognized Optional Parameter gets the RFC 4271 section 6.2 (2/4) refusal.
- **RFC 7607 AS 0.** AS 0 in an AS_PATH now treats every route in the
  message as withdrawn, in AGGREGATOR / AS4_PATH / AS4_AGGREGATOR it is
  an attribute discard, aggregate origination no longer falls back to
  the `(AS 0, 0.0.0.0)` AGGREGATOR, and `router_id = 0.0.0.0` and
  `peer_as = 0` are refused at the source.
- The nightly supply-chain and VM jobs are green again: the lockfile
  moves to serde_json 1.0.157 (RUSTSEC-2026-0650, a stack overflow
  parsing untrusted input) and clears two yanked entries, and the VM
  initramfs packs the `modprobe --show-depends` closure of the guest's
  three modules instead of a ~500 MB module tree.
- **Short OPEN NOTIFICATION.** An OPEN below the 29-octet minimum is now
  a Message Header Error / Bad Message Length with the declared length
  in the Data field (RFC 4271 section 6.1), instead of an OPEN Message Error
  with the unregistered subcode 8.
- **`config check` startup gates.** `config check` now seeds from the
  daemon's own `with_defaults()` base and `finalize` carries the startup
  gates: a parseable router-id, a router-id for every wired engine (a
  local AS for BGP), a valid `tcp_ao_algorithm` when TCP-AO is
  configured, and `bfd_multiplier = 0` and Babel/LDP `port = 0` refused.
- **Peer hostname resolution.** A DNS resolution failure now rides the
  connector's backoff ladder like a refused dial, instead of permanently
  disabling a peer configured by hostname after one transient failure.
- **OSPF interface MTU.** The `SIOCGIFMTU` decode now reads the full
  host-endian word through the shared `ifreq_mtu` helper, clamped to the
  DBD field's range, so the big-endian target (s390x) no longer rewrites
  every real MTU to the 576 floor and fails the RFC 2328 section 10.6
  comparison.
- **`poll` FFI declarations.** The `nfds_t` parameter is now `usize`
  (`unsigned long` on every Unix ABI) instead of `u64`, which only
  matched by accident on the 64-bit targets.
- **Peer FQDN and Software Version strings.** The two capability decoders
  (codes 73 and 75) refuse a value carrying a control character, so a
  peer can no longer forge `lrctl` reply lines (any line starting with
  `error:` flips the exit code) or open terminal escape sequences.
- **Export policy reload.** A policy swap now re-runs the egress pipeline
  for every online session (`soft_reconfig_outbound`, FRR's
  `clear ip bgp * soft out` semantics), withdrawing the advertisements
  the fresh policy no longer permits, and names sessions whose inbound
  policy could not be re-applied.
- **BFD detect multiplier reload.** The multiplier now rides
  `lr_bfd_session_update_timers` to live sessions - RFC 5880 section 6.8.4
  derives the peer's detection time from each received packet, so no
  Poll sequence is needed - instead of updating only the supervisor's
  stored triple.
- **`lrctl` timeout exit code.** A short command that times out with an
  empty reply now fails and exits 1 instead of printing nothing and
  exiting 0.
- **DSL statement diagnostics.** A `key value;` diagnostic now anchors on
  the statement's own line (the key token, the block header, the
  filter's opening brace) instead of the line of the token after the
  semicolon.
- **Multi-protocol reload and `[damping]`.** A SIGHUP whose fresh
  `[damping]` block differs from the one the engine runs appends a
  restart-required line to the reload report, instead of silently keeping
  the old table; the `NextHop::decode` doc comment and the `set_tag`
  policy-digest and FRR-converter follow-ups are corrected alongside.
- **OSPF crypto-auth anti-replay.** The last-seen record is now per
  sending neighbour (`CryptoAuth::verify_from` keys by IPv4 source; the
  v3 side keys by source and packet type per RFC 7166 section 4.6), so one
  neighbour's sequence no longer makes another's legitimate sequence 1
  look like a replay.
- **Extended communities.** The struct stores the six value octets raw
  and interprets them through the kind byte (RFC 4360), so every
  registered kind round-trips byte-exact; the egress strip removes the
  attribute's non-transitive entries at the AS boundary (section 6), and
  `lr_ext_comm_t` and its handle entry points carry the raw octets.
- **OSPFv2 crypto-auth checksum.** The checksum field is now written and
  accepted as zero under AuType 2 (RFC 2328 section D.4.3(2)), so an
  authenticated adjacency with FRR or BIRD can form; the receive-side
  gate also runs before the section 10.5 Hello processing.
- **Filter DSL verdict latching.** The interpreter now consumes a
  verdict latched while a statement's expressions run (`reject with
  admit();`), matching the VM - the two engines previously disagreed on
  the top-level verdict.
- **Go `AddCommunityList`.** The entries' communities are now malloc'd
  and freed around the registration call instead of storing a Go-heap
  pointer inside the array that crosses the cgo boundary, which panicked
  every call before the FFI ran.
- **Generated C++ wrappers.** Free and destroy methods now resolve both
  the `_free` and `_destroy` spellings and handle-typed parameters,
  aliases free through the canonical function, and methods that consume
  their receiver take the handle by non-const reference - fixing double
  frees and no-op deleters.
- **`lr-bfd` without `keyed-auth`.** The keyed-auth field and its
  install/verify/sign paths are feature-gated, so
  `--no-default-features` builds the wire codec without the MD5/SHA1
  dependencies; a featureless build keeps Simple Password auth.
- **BMP decoder unknown frames.** The drain loop over unrecognized
  message types (RFC 7854 section 4.1) is now iterative, so a read chunk of
  unknown frames can no longer overflow the stack.
- **eBGP non-transitive strip.** `BgpPeer::advertise` now strips MULTI_EXIT_DISC
  - except toward a route-server client (RFC 7947 section 2.5), a confederation
  peer (RFC 5065 section 5.2) or a locally originated MED - plus ORIGINATOR_ID
  and CLUSTER_LIST (RFC 4271 section 5, RFC 4456 section 5) toward external
  peers, before the export policy, so a route-map `set_med` still reaches the
  wire while an inherited MED does not.
- **Well-known community egress.** `no-advertise` withholds a route from
  every peer, `no-export` outside the local confederation and
  `no-export-subconfed` outside the local member-AS (RFC 1997 section 2);
  NOPEER stays inert, as in both references.
- **Graceful LDP shutdown.** Shutdown now uninstalls every tracked
  transit swap route before the heads and tails, so a restarting daemon
  no longer leaves labelled traffic steering at a next hop it has no
  session with.
- **C++ `Bytes` handle.** The deleter now deletes the heap struct after
  releasing the buffer (every encoder call previously leaked the 24-byte
  struct), with `detail::ScopedBytes` guarding stack storage and the two
  helpers that never released the buffer.
- **Filter route-target tuples.** The tuple parser now emits the
  transitive types (RFC 5668 section 2's `0x02`, RFC 4360 section 3.1's `0x01`)
  instead of ORing the non-transitive bit into the type octet, so an
  exchanged route target now matches a translated filter.
- **`RouteSelector::select_bgp`.** Now runs the RFC 4271 section 9.1.2.2 BGP
  decision process through `lr_bgp::best_path::BestPath` instead of the
  mixed-protocol comparator that ranked by administrative distance and
  metric.
- **BIRD filter `=` assignments.** The translator now decides `=`
  positionally - an `=` opening a statement's lvalue stays an assignment,
  every other `=` becomes `==` - so an imported `bgp_local_pref = 100;`
  keeps its set action instead of silently becoming a discarded
  comparison.
- **Babel zero intervals.** A zero `hello_interval_ms` or
  `update_interval_ms` on a `[[babel.interface]]` now fails the load on
  every load path, instead of crashing the running daemon with an
  integer division by zero in the Hello ticker.
- **Peer-template toggles.** `shutdown`, `route_reflector_client` and
  `graceful_shutdown` now inherit from `[peer-template.<name>]` like
  every other template key (the per-peer spelling still winning),
  instead of silently falling back to the global default.
- **`show sessions` uptime.** The summary's `uptime-ms=` now reads as an
  age computed at snapshot time, and the KEEPALIVE-driven establishment
  path records its own up and down transitions at the arrival instant of
  the bytes that drove the flip, so `transitions=` and the derived ages
  no longer stay at zero for a session that is up.
- **Container image comments.** The image's comments now recommend
  `/etc/lr-daemon/daemon.lr` and `templates/daemon.lr` instead of the
  removed TOML path; the image contents are unchanged.
- **OSPF crypto-auth trailer.** The receive boundary now strips the
  RFC 5709 trailer after verification (the OSPFv3 RFC 7166 path
  likewise), so the streaming decoder no longer treats the trailer's
  bytes as the next frame and wedges the adjacency after a long-lived
  sequence run.
- **OSPF Hello parameter checks.** The RFC 2328 section 10.5 receive-time checks
  (HelloInterval, RouterDeadInterval, network mask on broadcast, the
  E-bit/N-bit pair vs area type) now run at the receive boundary with a
  warning naming the field; the transmitted Options byte follows the area
  type (RFC 3101 section 2.1), and OSPFv3 enforces the same interval agreement
  (RFC 5340 Appendix C.3).
- **Configuration-surface refusals.** The route-map `set_tag` action is
  configurable (the FRR `set tag N` maps to it), a non-integer set_*
  value fails closed, the `# lr: max-prefix-threshold` global directive
  works, a `hold_time` of 1-2 seconds fails the load (RFC 4271 section 4.2),
  and `AsPath::loop_check` scans the full path (section 9.1.2) instead of
  sequence segments only.
- **`[damping]` reload failure.** A fresh `[damping]` block that fails
  the RFC 2439 section 4.2 cross-field check now keeps damping off with a
  report line while the reload continues, instead of aborting the whole
  reload and skipping the peer-health rollout re-sync.
- **Inbound UPDATE validation.** The BGP-LS Attribute (type 29) is now
  accepted in its RFC 7752 section 3.3 optional non-transitive form (it was
  classified transitive and treated as withdrawn); forged
  librouting-private code points (243-255) are dropped before the bag
  conversion; route reflection honours the ORIGINATOR_ID and
  CLUSTER_LIST loop checks (RFC 4456 section 8); and a confederation member's
  OPEN accepts only the configured peer AS or another member AS
  (RFC 5065 section 4).
- **Add-Path identifiers.** An advertised path now keeps its
  (prefix, identifier) across a re-rank - identifiers come from the
  Adj-RIB-Out, recycled free-then-allocate (RFC 7911) - so a BMP monitor
  no longer sees the whole path set churn on every selection change.
- **Standalone Babel daemon.** `--protocol babel` now drops `--user` /
  `--group` after the UDP sockets bind and before the API socket and
  event loop start, matching the other standalone engines.
- **Config typos fail closed.** A typo'd `[bgp]` numeric
  (`hold_time = 9O`), boolean (`graceful_shutdown = "flase"`), `gtsm`
  value or a zero limit now fails the load with an error naming the key
  or flag, in the TOML subset, the `.lr` dialect and the CLI flags alike.
- **Re-selection candidate set.** `reselect` now collects every
  contribution - the redistributed copy, static, connected,
  protocol-direct and peer paths - into one candidate set, so a
  redistributed copy or a learned route can no longer evict a static or
  connected route it never ranked.
- **`.lr` dialect detection.** A `.lr` file led by `protocol bgp;` (and
  the other protocol-set spellings) now loads as the native dialect,
  instead of the BIRD reader dropping the statement and starting from
  an emptied config.
- **`show roa count`.** The daemon now answers the count form on both
  transports, `lrctl show roa [count]` proxies it, `lrctl roa count`
  sends the new command instead of stripping the entry lines off a full
  dump, and `help` lists `show roa count` and `show peer-health`.
- **`templates/daemon.lr` examples.** The commented roa_source jq program
  and the filter example now parse once uncommented (double-quoted
  strings; the or-longer range spells `10.0.0.0/8{8,}` instead of BIRD's
  `+` shorthand).
- **Secrets in diagnostics.** The OSPF simple-auth truncation warning now
  counts bytes only, and the TCP-AO / exchange-plane key-parse errors
  quote the parsed key id or nothing, never the whole `ID:SECRET` value
  in the startup log, reload receipt or `config check` output.
- **Re-selection cost.** `AdjRibIn` carries a secondary index from route
  key to contributing `(origin, path_id)` pairs, so a re-select reads
  only its prefix's paths and full-table convergence is linear instead
  of quadratic (a 10 000-route transfer drops from 272 ms to 82 ms of
  decision-process time); the index adds ~120 MB RSS at a
  one-million-route table.
- **Aggregate recompute scope.** The recompute now evaluates only the
  aggregates whose covered range includes the changed prefix, through
  range-bounded probes of the Loc-RIB, instead of snapshotting the whole
  Loc-RIB per re-selected prefix.
- **`lrctl routes` parse failures.** Rows the parser does not match are
  now counted and reported on stderr (a dump where nothing matched names
  the format drift), instead of silently rendering `(no routes)` or a
  short JSON array.
- The metrics lab now re-probes and respawns (bounded, 3 attempts) when a
  concurrent test steals the probed port between the probe and the
  daemon's bind under nextest's parallelism.
- The MD5 armed-identity lab now probes the exact `TCP_MD5SIG_EXT`
  arming path the daemon takes and skips with a logged reason on kernels
  built without TCP-MD5 (the RISC-V runner), instead of burning its 60 s
  deadline.
- The BFD fast-fail lab (#192) now dumps both daemons' logs on failure,
  not only one side's, so the next CI occurrence of the one-off flake can
  be diagnosed from the logs alone.
- **IPv4-mapped IPv6 canonicalization.** The mapped and plain IPv4
  spellings of one address are now canonicalized
  (`IpAddr::to_ipv4_unmapped` / `canonical`, RFC 4291 section 2.5.5.2) at every
  trust boundary - configuration storage, the inbound gate, BFD
  discovery, LDP - so both shapes no longer fail source matching or
  count as different peers to a reload.
- **Listener armed identity.** The reload's listener diff now compares
  address, session-auth key set and the RFC 5082 GTSM filter as one unit
  (a `gtsm_hops` change replaces the listener; a failed replacement
  re-arms the recorded triple), a heterogeneous auth table is refused
  before anything is applied, and the reactor's attach carries an
  acknowledgement instead of being fire-and-forget.
- **UPDATE attribute grading.** Attribute defects are now graded per
  RFC 7606 sections 2-7: a defect in a selection-relevant attribute treats every
  route in the message as withdrawn while the session stays up (with the
  reason logged), a never-affecting attribute is discarded and
  processing continues, and the session reset survives only where section 5.3
  and section 7.11 keep it, now with the right NOTIFICATION - the previous
  silent skip and blanket reset are gone.
- **Multipath ordering, duplicate OPEN, dump budget.**
  `BestPath::multipath` now returns its members best-first with the
  selection winner always in the set (mirroring FRR's walk); a duplicate
  OPEN received while the BFD strict-mode gate holds the FSM in OpenSent
  is now a Finite State Machine Error (code 5, subcode 0); and an
  `lrctl routes` dump gets its own, generous silence budget instead of
  the short-command one.
- **Reload serialization and BFD re-pointing.** A listener rebind
  failure a foreign process causes no longer detaches the still-serving
  listener; reloads now serialize through one gate (a racing
  `lrctl reload` and a SIGHUP can no longer cross-apply plans); and a
  restarted peer's BFD session is re-pointed to the fresh configuration
  instead of leaking or duplicating.
- **RIB differential identity.** The Loc-RIB best-path change detector
  and the Adj-RIB-Out re-advertisement diff now compare
  `Route::same_path` (every field but `age_ms`), so a policy-unchanged
  soft reconfiguration or a duplicate UPDATE no longer re-advertises the
  whole table; the ORF encoder (RFC 5292 section 3) rejects Min/Max bounds its
  own decoder would drop.
- **FFI borrow and drain contract.** The LDP session feed/send entry
  points (`lr_ldp_session_feed_pdu`, `lr_ldp_session_send_label_*`) now
  borrow the handles they are given (the header documents it),
  `lr_ldp_engine_take_events` keeps overflow queued at the front in
  order, and `lr_babel_codec_decode_authenticated_slice` rejects a NULL
  keys array with `LR_ERR_NULL` instead of dereferencing it.
- **Generated binding transcription.** The Python cdef now carries the C
  structs' inline arrays (`next_hops[16]`, `key_buf[80]`, `text[128]`) so
  cffi-sized buffers no longer undershoot the C writes; the ABI parser
  resolves named dimensions and function-pointer fields, with a CI gate
  comparing the cdef against a fresh header parse; and the Go generator
  consumes the receiver only at parameter zero, fixing wrappers that
  passed the receiver for a same-typed argument.
- **Reload admission and Babel expiry.** `soft_reconfig_inbound` re-runs
  the full admission gate set (the RFC 8212 check, the safety net,
  `enforce-first-as`), as FRR's `clear soft in` does; the Babel expiry
  sweep now propagates install-only deltas so an improving metric
  reaches the Loc-RIB; and a listener replacement builds and arms the
  fresh socket before closing the old one, so a moved address has no
  listener-less window.
- **Best-path local-route step.** The comparator now prefers a locally
  originated path over a learned one right after LOCAL_PREF (FRR's
  order), in both `compare` and `compare_multipath`, so a
  route-map-prepended `network` route or an AS_SET aggregate no longer
  loses to a shorter learned path.
- **`lrctl` route queries.** `routes show [prefix]` and its `show routes
  [prefix]` alias now render aligned tables or JSON arrays with one
  entry per path; a prefix filter applies in every output format, and
  transport and daemon errors exit 1 with the standard error object in
  JSON mode.
- **BGP multipath eligibility.** `compare_multipath` no longer runs the
  router-id comparison, so two routes from peers with different BGP
  Identifiers can join the multipath set (the full `compare` keeps ordering
  by it); different CLUSTER_LIST lengths still gate equality, matching
  FRR's `paths_eq` semantics.
- **MPLS route-install wire form.** `RTA_ENCAP_TYPE` is sent as the kernel's
  two-byte `NLA_U16` form - the four-byte form failed every MPLS install on
  big-endian s390x - and `RTA_ENCAP` now carries `NLA_F_NESTED`, matching
  iproute2 and the kernel's strict validation.
- **section 6.8 collision total-loss recovery.** A collision pair that legally
  loses both transports (an RFC 4271 section 6.8 delivery skew) now redials in
  seconds through the ordinary doubling ladder instead of waiting out the
  peer's full hold-time window; the hold-window backoff still applies when
  the peer's session is unobservable or Established. A daemon E2E test that
  shared port 18301 with the collision suite now listens on its own.
- **BGP FSM hold-time-0 and misplaced messages.** A hold-time-0 session is no
  longer torn down 240 s after transport open (the RFC 4271 section 8.2.1.5
  OpenSent timer is cancelled once the negotiated value is known, per section
  8), the ORF encoder rejects a `prefix_len` past the family ceiling with
  `EncodeError::InvalidValue` (RFC 5292 section 3) instead of desynchronising
  the block, and a KEEPALIVE in OpenSent or a ROUTE-REFRESH before Established
  now draws a Finite State Machine Error - with the BFD-strict OpenSent
  KEEPALIVE exception.
- **BGP FSM section 8.2 timer and event arms.** The OpenConfirm KEEPALIVE is
  sent unconditionally, Connect/Active -> OpenSent arms the four-minute
  HoldTimer, OpenSent and OpenConfirm answer HoldTimerExpired and TimerKeepalive
  per RFC 4271 section 8.2.2/section 8.2.3, and an UPDATE before Established or
  a duplicate OPEN draws a Finite State Machine Error. `start_session` also
  drains the previous transport's buffered output, and `lr mrt replay`'s
  synthetic clock starts at zero.
- **Legacy NLRI encoder.** The UPDATE / NLRI encoder returns
  `EncodeError::InvalidValue` for an unrepresentable `Prefix` (RFC 4271
  section 4.3) instead of panicking or silently corrupting the stream -
  `nlri::encode_ipv4_nlri` now returns `Result`, breaking for direct Rust
  callers while the FFI entry keeps its contract. `lr mrt diff` no longer
  reports prefixes whose entries are all dumping artifacts, and the
  real-data bench's correctness gate fails on any divergence instead of
  always passing.
- **Peephole join points, Python prefix buffer, metric-type constants.**
  Constant propagation no longer crosses jump landing points (the optimized
  VM could accept a route the interpreter rejects), `OspfExternalDest.prefix()`
  returns all 16 address octets instead of overflowing the Python heap, and
  the OSPF external metric-type constants carry the C ABI's 0/1 values in
  the Python, Go and C++ bindings.
- **OSPF DBD duplicate handling.** A retransmitted Database Description in
  Exchange, Loading or Full is answered per RFC 2328 section 10.6 - the master
  discards, the slave repeats its last DBD - instead of restarting the
  adjacency from ExStart, and a mid-exchange Options change is a
  SeqNumberMismatch (section 10.8).
- **Filter runtime errors reject the route.** Both engines map a filter
  runtime error to `Reject` with the error text (BIRD's section 5 semantics)
  instead of a silent permit-all, and the bytecode compiler scopes
  `case`-arm bodies so the two engines stay bit-identical.
- **LDP Hello negotiation and teardown; OSPF raw-socket fds.** A 0 hold-time
  proposal resolves through the Hello type's default before the minimum (RFC
  5036 section 3.5.2), every deliberate teardown funnels through one
  `purge_peer_state` so transit FECs stop pointing at a dead peer, and the
  OSPFv2 / v3 raw-socket constructors stop closing their fd twice on sockopt
  error paths.
- **FFI and bindings contract batch.** `lr_loc_rib_install_set` consumes
  the handles its header documents instead of cloning and leaking them,
  `lr_prefix_list_add` resolves `ge` / `le` the FRR way (0 = unset,
  `le = 255` = no upper bound, impossible windows rejected), Python RIB
  iterators yield owned snapshots through the additive `lr_route_clone`,
  C++ trampolines latch and rethrow instead of unwinding across
  `extern "C"`, three Python cdef signatures mirror `lr_ffi.h`, and the
  codec error codes align (-4 panic-only, -6 truncated, `LR_ERR_CODEC`
  -5).
- **Link-local IPv6 inbound peer matching.** A peer configured as
  `fe80::1` or `remote = "[fe80::1%eth0]:179"` now matches an inbound
  connection: bare IPv6 literals parse whole before the `host:port` split
  and the `%zone` suffix is stripped.
- **Redistribution copies stay exported.** A route re-originated into BGP
  by a `[[redistribute]]` pipe is advertised even when its source outranks
  the copy in the Loc-RIB (a static blackhole aggregate), in both the
  steady-state export path and the session-up initial dump; split horizon,
  ORF, RFC 8212 and `summary-only` gates still apply.
- **MRT wire format.** The Add-Path RIB subtype numbers match the RFC 8050
  section 5.2 registry (they ran one below, stamping GEO_PEER_TABLE instead),
  `RIB_GENERIC_ADDPATH` drops the phantom per-entry path identifier (section
  4.2), MP_REACH inside RIB entries uses the RFC 6396 section 4.3.4 reduced
  form, BGP4MP `_LOCAL` subtypes 6/7 decode per section 4.4.5/section 4.4.6, and
  the invented 64 KiB record cap becomes a 16 MiB sanity fence.
- **BMP wire format.** Peer Up drops the two spurious u16 length prefixes
  before the OPEN messages (RFC 7854 section 4.10), Peer Down reasons map the
  actual teardown (section 4.9), a decode failure drops only the bad frame and
  resynchronizes, unknown message types are skipped per section 4.1, and Peer
  Type 3 (RFC 9069 section 4.1) decodes.
- **Route flap damping.** Decay keys on reachability (RFC 2439 section 4.2),
  only removals are penalized and a first announcement creates no entry (section
  5, section 4.8.3), a suppressed route whose figure-of-merit decays below reuse
  is re-imported through `DefaultRouter::reimport_damped` (a SIGHUP that
  disables damping re-imports what is held), and the defaults match the FRR `bgp
  dampening` scale.
- **Per-peer flap suppression.** Recovery at or above the soft budget is
  rate-limited instead of frozen (the wedge kept every degraded session
  until restart), the hard budget's forced L0->L1 no longer marks healthy
  peers' prefixes stale, the EWMA baseline seeds on the first sample and
  freezes while over budget, and the recovery backoff survives an L0
  return.
- **SRv6 SRH details.** PadN TLVs use type 4 (RFC 8754 section 2.1.1.2), the
  reduced-SRH `Segments Left == Last Entry + 1` state (section 4.1.1) decodes
  instead of being rejected everywhere, `Locator::contains_sid` compares
  bit-granularly (RFC 8986 section 3.1), and `Srh::hdr_ext_len` accounts for
  auto-padding.
- **Protocol-semantics batch.** A forged UPDATE can no longer inject the private
  243-255 attribute code points, an OSPF MaxAge instance flushes the LSDB only
  after the section 12.1.6 sequence comparison, the v2 crypto anti-replay
  accepts legal retransmissions (RFC 2328 section D.5.3(2); v3 keeps the
  strictly-greater rule of RFC 7166 section 4.6), hold-time-0 sessions establish
  and survive, Babel AE-3 addresses reconstruct the implied `fe80::/64` (RFC
  8966 section 4.1.4), eBGP LOCAL_PREF is compared (RFC 4271 section 9.1.2.2
  (c)(1)), and route reflection implements all of RFC 4456 section 6 with the
  section 8 stamps on every reflected UPDATE (`advertise_with_originator` gains
  a flag - breaking for direct Rust callers; the additive
  `lr_bgp_peer_advertise_reflected` lands in the FFI).
- **Policy-engine batch.** A latched `reject` on the last statement is no
  longer dropped, the bytecode VM resolves user functions from its
  tree-walking fallbacks, `first(bgp.as_path) == 64500` compares across
  `Asn` / `Int`, the read-only accessors (`first`, `last`, `len`, `count`,
  `empty`) exist on `bgp.as_path` and the community sets, the
  `reject_invalid_origin` / `reject_oversized_local_pref` / `max_local_pref`
  knobs are actually enforced, and a bare prefix-list entry matches exactly
  (FRR semantics - `PrefixListEntry::new` is exact now, breaking for Rust
  embedders that relied on the covering match).
- **`lr bench replay` memory metrics.** The reader returns both `VmHWM` and
  `VmRSS`: peak metrics take the high-water mark while final and drift
  metrics take the current resident set, so `steady_state_drift_kb` can
  actually report a release.
- **LDP engine binding and establishment.** PDUs route by the connection they
  arrived on (a sender mismatch is the RFC 5036 section 3.5.3 / section 3.9 Bad
  LDP Identifier fatal error), the dual-stack Address advertisement keeps one
  family per TLV (section 3.4.3) with the transport family first, and a session
  whose handshake never completes is torn down after a 15 s establishment window
  with an explicit Shutdown.
- **Nightly CI regressions.** The `url` lockfile moves to the patched 2.5.9
  (RUSTSEC-2026-0592, a stack overflow in `Url::origin()`), the bench step
  installs the `bird2` package name, and the nightly
  `cargo semver-checks` gate carries the same `continue-on-error`
  treatment as the PR-level gate.
- **Two timing-sensitive CI tests.** The accept-retry test polls for the
  settled outcome within a budget instead of sleeping a fixed 450 ms, and
  the `daemon_collision` asserts wait (bounded) for the loser's teardown
  and require exactly one session whose last logged state is Established
  (RFC 4271 section 6.8).
- **SRH segment-list wire order.** `Srh::encode_vec` writes the segment
  list reversed per RFC 8754 section 2 (wire position 0 = the final segment) - a
  compliant receiver or the Linux kernel previously forwarded straight to
  the end of the path, skipping every intermediate hop - and
  `current_destination()` follows the section 4.3.1 wire-index semantics; the
  Rust API keeps visit order, so only the wire bytes change (breaking for
  multi-segment SRH consumers).
- **C ABI header completeness.** A new `abi-export` CI gate cross-checks
  `include/lr_ffi.h` against the Rust exports and fixes what it found: the
  `lr_bgp_ls_tlv_t` name collision (the flat-array entry becomes
  `lr_bgp_ls_tlv_entry_t`), ten LDP engine entry points that never reached
  the header, four undefined `#define`s, twenty-five constants dropped by
  same-name duplication, the wrong LDP status and discovery-kind
  numberings, and Python / Go declaration drift on four entry points - a
  corrective breaking change for symbols that never worked.
- **Five FFI contract violations.** `lr_ospf_walk_e_lsa_tlvs` reports real
  value offsets instead of heap addresses,
  `lr_bgp_ext_community_decode_set` writes the documented 12-byte stride,
  the `LR_COMMUNITY_KIND_*` constants carry the enum's discriminant order,
  `lr_mpls_label_stack_error_name` answers for all four codes,
  `lr_bgp_decode_ipv4_nlri`'s documented layout says 18 bytes, and the
  TCP-MD5 / TCP-AO and GTSM sockaddr builders write `sin6_scope_id` in
  native byte order (link-local peers previously failed key matching on
  every little-endian target).
- **Default route in the FIB mirror; BFD AdminDown restart.** A missing
  `RTA_DST` with `dst_len == 0` decodes as the default route, so the FIB
  mirror sees `0.0.0.0/0` and `::/0`, and `admin_down()` resets the
  started flag so a later `start()` re-enters the session (RFC 5880
  section 6.8.16).
- **Babel default route, GTSM send TTL, TCP-AO fail-closed.** A Plen=0
  Update installs and retracts the default route (RFC 8966 section 4.6.9), the
  GTSM multihop sender transmits at TTL 255 with only the receive
  threshold carrying the hop budget (RFC 5082 Appendix A), and a kernel
  that accepts `TCP_AO_ADD_KEY` but not `TCP_AO_INFO` fails closed with
  `TcpAuthError::AoRequiredUnavailable` (RFC 5925 section 7.1) unless
  `TcpAuth::tcp_ao_without_ao_required` re-arms explicitly.
- **`max_prefix_action` validation.** The `[bgp]` / per-peer key and the
  `--max-prefix-action` flag reject anything but `warn`, `teardown` and
  `restart` at parse time, so a typo no longer silently downgrades the
  maximum-prefix protection to `warn`.
- **Peer template capability inheritance.** `peer extends` now inherits
  the whole 2.x capability block (`extended_message`, `bgp_role`,
  `bfd_strict_mode`, `paths_limit`, `orf`, ...) instead of falling back to
  the router-wide defaults.
- **Five remotely triggerable decoder panics/aborts.** The BGP Add-Path
  NLRI trailing path-id, the RTR End-of-Data length-check order, the OSPF
  LS-Update capacity clamp, the Babel RTT EWMA `u64` mix, and the OSPFv2
  auth-drop warn path no longer crash the process on crafted input.
- **Four-octet-AS negotiation drives the data path.** Both directions
  follow the per-session negotiated width (RFC 6793 section 4.1): egress to a
  downgraded session substitutes AS_TRANS (23456) and attaches AS4_PATH
  exactly when the path is not fully mappable (section 4.2.2), an AS4_PATH
  between NEW speakers is discarded (section 4.1), and `reconcile_as4` stops
  duplicating the leading wire ASes (section 4.2.3) - previously a
  four-octet-capable speaker paired with a two-octet peer dropped every
  announcement.
- **Filter DSL multi-pattern case arms.** A comma-separated case arm
  compiles to a `JumpIfTrue` chain into the body (any match enters) -
  previously the arm's body ran only when the scrutinee equalled all of its
  patterns, so it never fired under the VM.
- **Three FFI contract violations.** `lr_babel_router_id_bytes` writes
  exactly the 8-byte id the header promises, `lr_ldp_session_drain_outgoing`
  stamps the sender's own LDP identifier (RFC 5036 section 3.1), and
  `lr_mrt_reader_feed` buffers instead of silently losing every chunk's
  first record (`MrtReader::feed` / `next_record` are public now).
- **`-i64::MIN` and the step-10 tiebreak.** Unary negation uses
  `checked_neg` in both filter engines (the evaluator never panics), and
  the RFC 5004 deterministic-mode tiebreak reads ORIGINATOR_ID, then the
  advertising peer's BGP Identifier, then 0 - instead of comparing every
  route without one as identifier 0.
- **Real-data benchmark repairs.** `MrtReader` compacts its buffer instead
  of draining per record (a 320 MB dump parsed quadratically),
  `--mrt-feed` installs the decision process's ranked set per prefix
  instead of the last entry, `lr bench replay`'s correctness check compares
  against the ranked set, the BIRD harness leg runs on an unprivileged
  port, and the harness frees the source peer slot between targets and
  fails when an enabled target cannot produce a stable route count and
  RSS.
- **MRT extended-length attributes.** `encode_attributes` stops writing a
  spurious `0xff` marker byte before the 2-octet length - RFC 4271 section 4.3
  selects the form through the Extended-Length flag bit - so lr's own
  dumps round-trip through the RFC-compliant reader.
- **FFI policy introspection.** `lr_policy_route_field_is_settable` answers
  the parser's real predicate behind the new `LR_ROUTE_FIELD_*` constants,
  `lr_policy_value_truthy` answers the kind-level question it can honestly
  answer (`LR_VALUE_*`), and `lr_policy_binary_op_precedence` covers all
  20 operators through published `LR_BINARY_OP_*` ids; the Go / Python /
  C++ bindings gain the constant families.
- **BGP session reactor registration race.** The reactor drains one pass
  after every session and listener registration, so bytes arriving between
  connect()/accept() and the registration no longer stall the OPEN
  exchange until the hold timer kills the session; a cfg-gated import that
  broke `cargo test -p lr-bgp --lib` without the `exchange-plane` feature
  is also fixed.
- **Windows named-pipe test flake.** The status round-trip test
  distinguishes "daemon already gone" from a real transport failure by
  checking `Daemon::is_alive()` after the shutdown retry, instead of
  failing on `CreateFileW (error 2)`.
- **Wire-validation gaps.** An OSPF LSU whose declared count mismatches the
  parsed count is rejected (RFC 2328 section A.3.5 / RFC 5340 section A.3.5), an
  OSPFv3 inter-area-prefix or prefix-link-local entry with Plen > 128 returns
  `None` (RFC 5340 section 4.4.3.4 / RFC 7684 section 2), and a Babel AE=0
  wildcard retraction with non-zero Plen or Omitted is rejected (RFC 8966
  section 4.6.9).
- **Link-local next hop on a link-local transport.** An LL-only MP_REACH
  next hop is accepted and emitted when the capability was negotiated or
  the transport itself is IPv6 link-local (RFC 2545 section 3, the form BIRD and
  FRR accept on fe80:: sessions); the strict treat-as-withdraw still fires
  on a non-link-local transport without the capability.
- **Per-peer filters scoped to their neighbor.** A DSL filter bound to one
  `[[peer]]` now evaluates only that peer's routes in both directions -
  previously it sat on the router-wide hook chain, where one neighbor's
  `reject;` import filter discarded every other peer's routes; the built-in
  ROA validation hook keeps its router-wide scope.
- **Kernel installs resolve recursive next hops.** A next hop reachable
  only through an IGP / Babel route (or an IPv4 prefix over an IPv6
  gateway, RFC 5549) is installed through the resolved underlay gateway
  and output interface via an `RTM_GETROUTE` lookup, with deferred
  installs retried on the idle tick, instead of failing with
  `EHOSTUNREACH` / `ENETUNREACH`.
- **`show roa` sees the live table.** The multi-protocol supervisor
  creates the router-wide `RoaStore` and the Babel engine shares it, so
  `lrctl roa list` and Babel filters evaluate `roa.state` against the
  real table instead of `roa-total 0`.
- **Babel datagram splitting.** An announcement that exceeds the RFC 8966
  section 4 datagram cap is split across multiple UDP datagrams - previously the
  daemon sent a zero-byte datagram and peers declared the neighbour dead;
  trailing frames re-emit the Router-Id and per-family NextHop TLVs they
  need, and every datagram stays under the IPv6 minimum MTU so the first
  frame never fragments.
- **Babel `rtt_send`.** The new `rtt_send` config key separates sending
  BABEL-RTT timestamp sub-TLVs (RFC 8966 section A.2.4) from applying an RTT
  metric penalty: an operator with the default `rtt_cost = 0` can set
  `rtt_send true` to measure RTT without influencing route selection.
- **Babel per-neighbour route selection.** The router keeps one `BabelNeighbor`
  per peer source address and `BabelRouteCache` stores one route per
  (destination, neighbour), picking the lowest-metric feasible route per
  destination (RFC 8966 section 3.2.6 / section 3.5.1 / section 3.6) -
  previously every learned route inherited the last datagram's cost and next
  hop.
- **Connected routes and the kernel mirror.** The mirror skips
  `Protocol::Connected` on install and withdrawal (the FIB already owns
  those rows) and tracks what it installed so a blind delete is a no-op,
  and IPv6 connected prefixes carry the network address
  (`InterfaceV6Addr::network()` zeroes the host bits) instead of the
  host address.
- **IPv6 transports source from `local_address_v6`.** A v6 dial resolves
  the per-peer then global `local_address_v6` and ignores a wrong-family
  value instead of failing `bind()`, so a dual-stack config no longer
  dials an IPv6 peer from an IPv4 source.
- **IPv4 routes over IPv6 next hops.** A cross-family next hop travels as
  `RTA_VIA` (the form iproute2 emits for
  `ip route add PREFIX via inet6 GW`) instead of `RTA_GATEWAY`, which the
  IPv4 FIB read as the first four bytes of the IPv6 address and failed
  with `ENETUNREACH`; `list_routes()` decodes `RTA_VIA` back.
- **OSPF graceful-restart status.** The `lrctl status` helper line reports
  the remaining grace ("Xs grace left", clamped at zero) instead of the
  absolute deadline (v2) or the advertised period (v3), which never moved
  as the window elapsed.
- **LDP transport write queue.** A session's connection keeps the unsent
  tail of a PDU instead of truncating it on `WouldBlock` (RFC 5036 section 1.2
  reliability; a truncated PDU reset the session), and the shutdown path
  drains blocking with a bounded 500 ms write timeout so the Shutdown
  Notification reaches the peer before the FIN.
- **Accept reactor re-arm.** After a hard `accept` error (EMFILE, ENFILE,
  ENOBUFS) the listener drains the queue and re-arms the registration
  when the backoff window closes, so a connection whose accept failed is
  served instead of waiting indefinitely for an unrelated event.
- **BGP reactor timing and teardown flush.** The reactor threads the post-poll
  `now_ms` through `feed_input_at`, so `lr_session_last_keepalive_received_ms`
  and `ka_rx` latch real arrival times (the metric was dead for every production
  session, issue #52), and teardown flushes the final NOTIFICATION through a
  blocking stream with a bounded 500 ms write timeout (RFC 4486 section 4.1 /
  RFC 4271 section 6.4) instead of dropping it on `WouldBlock`.
- **Filter lexer IPv6 literals.** An IPv6 literal whose first hextet
  starts with a letter (`fd00:...`, `dead:...`) stays one token, so a prefix
  set carrying the literal parses; community pairs and large communities
  lex as before.
- **`[[filter_function]]` return types.** The generated preamble renders
  the DSL's `=>` arrow instead of `->`, so a function with a
  `return_type` compiles.
- **OSPFv2 ABR summary-LSA IDs.** Two prefixes whose network addresses
  coincide but whose masks differ (`10.0.0.0/8` and `10.0.0.0/16`) no
  longer collide on the LSDB key: RFC 2328 Appendix E remaps the
  more-specific LSA to its broadcast address, where previously the second
  LSA silently overwrote the first.
- **`config to-dsl` key coverage.** The `.lr` renderer silently dropped eight
  keys the config schema accepts - `bgp.route_reflector_cluster_id` (RFC 4456
  section 10), per-peer `route_reflector_client` (RFC 4456 section 3) and
  `shutdown` (RFC 4486 section 3), `aggregate.summary_only` / `aggregate.as_set`
  (RFC 4271 section 9.2.2.2), `ospf.interface.rxmt_interval` (RFC 2328 section
  C.3), per-peer `max_prefix_restart_time` and `exchange_plane_policy_role` (RFC
  9234 section 3.1); all eight are now emitted and pinned by the round-trip
  fixture.
- **`daemon_ospf3_tests.rs` clippy regression.** A `format!("{err}")` in
  the OSPFv3 auth trailer test tripped `clippy::useless_format` and broke
  the workspace `-D warnings` gate on every CI run; the test now uses
  `err.to_string()`.
- **Non-Linux `lr-ffi` build.** The `osroute_helpers` non-Linux stubs
  referenced undeclared types, failing every Windows and macOS cross-build
  and clippy job with `error[E0425]`; the module now imports the parent
  types, and the unused-import and dead-code warnings the stubs produced
  are gone. No `lr_*` symbol changed; `ABI_VERSION` stays at 2.
- **OSPFv3 fragmented Router-LSA merge.** The v3 SPF pre-scan kept only
  the first Router-LSA per router, silently losing every adjacency
  described by later fragments (RFC 5340 section 4.4.2 requires merging); both
  the legacy `0x2001` and Extended `0xA021` paths now merge fragments, and
  `originate_v3_router_lsa_fragment` / `originate_v3_e_router_lsa_fragment`
  let emitters split their link list across fragments.
- **Trait-adapter RouteRefresh / EndOfRib.** The `StateMachine for BgpPeer`
  adapter dropped `BgpAction::RouteRefreshRequested` (RFC 2918 section 2) and
  `EndOfRib` (RFC 4724 section 4) to `Action::None`, masking both signals for
  trait-only embedders; both now map to new `Event::RouteRefreshRequested` /
  `Event::EndOfRib` variants (additive for `match`es with a `_` arm).
- **Linux `source_check`.** `check_source_compatibility` no longer returns
  `Ok` unconditionally on Linux: it issues an `RTM_GETROUTE` request and
  reports `Mismatch` or `NoRoute` against the kernel's preferred source
  before the first dial, still treating any failure to consult the kernel
  as `Ok` (a hint, not a gate).
- **NSSA translator reachability (RFC 3101 section 3.1).** The type-7 to type-5
  translator election no longer lets a border router that is unreachable
  across the AS's regular areas steal the role: the daemon now uses
  `is_elected_translator_with_reachability`, which requires candidates to
  be ASBR-reachable. The legacy form is preserved, and a new
  `lr_ospf_is_elected_translator_with_reachability` C ABI symbol exposes
  the variant (Python embedders call the symbol directly; the safe
  auto-wrapper skips its signature).
- **Source binding with TCP auth.** `connect_auth` and `connect_gtsm`
  gain a `local: Option<SocketAddr>` argument and `bind(2)` it before
  `connect(2)`, so a peer configuring both `local_address` and `md5_key` /
  `tcp_ao_key` / `gtsm` sends the auth-armed SYN from the configured
  source IP, with a fallback to the kernel-chosen source on
  `EADDRNOTAVAIL`.
- **RPKI cache removal on SIGHUP.** Removing the `[bgp.rpki] cache` block
  on reload now stops the RTR thread and withdraws the RTR-sourced ROAs
  (the static `[[roa]]` layer is untouched) instead of keeping the thread
  running against the stale cache until restart; `status` reports
  `phase=stopped`.
- **OSPF `--user` / `--group`.** The OSPF daemon no longer rejects the
  combination outright and OSPFv3 no longer silently ignores the flags:
  every configured interface's raw socket is bound first and the privilege
  drop runs in the standalone path, matching the BGP and LDP daemons.
- **LDPoIPv6 GTSM receive side (RFC 7552 section 9).** The IPv6 LDP listener now
  arms `IPV6_MINHOPCOUNT` = 255 so the kernel drops inbound SYNs with a
  lower hop limit; v4-mapped sessions and active connectors are
  unchanged, and kernels without the socket option warn and keep the
  previous fail-open behaviour.
- **RTR shutdown race.** The RTR thread's run loop re-checks the latched
  `stopped` flag at each iteration and in the backoff path, so a
  `RpkiCommand::Shutdown` consumed mid-read-burst no longer falls through
  to `connect()` and re-establishes the transport against a cache the
  operator just removed - the race the macOS / Windows CI legs hit.
- **Windows status test.** `lrctl_status_round_trips_over_named_pipe`
  asserts the BGP-originated route via `show routes count`'s per-protocol
  breakdown instead of the exact `rib-entries` total, which varies with
  the runner's virtual adapters.
- **RFC 7313 BoRR / EoRR dispatch.** The FSM receive arm silently
  discarded the `BeginOfRib` / `EndOfRib` demarcation subtypes (RFC 7313
  section 3.2); a negotiated BoRR now emits the new
  `BgpAction::BeginOfRouteRefresh`, EoRR reuses `BgpAction::EndOfRib`,
  both are gated on `enhanced_route_refresh_negotiated()`, and the
  `enhanced_rr` module gains real `advertised` / `negotiated` /
  `open_capability` helpers.
- **Log rotation via SIGHUP.** SIGHUP re-opens the file log destination
  (and applies a changed `[logging] file` path), so the standard
  `logrotate` postrotate contract works; the OSPF / OSPFv3 / LDP / BMP
  standalone daemons re-open their startup `--log-file` path too.
- **LDP `[[ldp.bind]]` reload.** SIGHUP no longer no-ops for LDP binds:
  the reload re-parses the config and applies the diff - withdraws before
  advertises (RFC 5036 section 3.5.7) - to the engine and the kernel MPLS
  mirror, keeping the running config on a parse failure; sessions and
  interfaces stay out of scope.
- **`docs/PARITY.md` RPKI table.** The FRR column now cites the real RPKI
  surface (`rpki cache tcp`, the `-M rpki` module load, `neighbor PEER
  rpki strict`, `match rpki invalid`) instead of three non-existent
  `bgp rpki` commands, and the BIRD column names `reload in <bgp_proto>`
  and the `protocol rpki` block.
- **OSPFv2 auth CLI surface.** `--help` advertises the `--ospf-auth-type`
  / `--ospf-auth-password` / `--ospf-auth-key` / `--ospf-auth-key-id` /
  `--ospf-auth-algorithm` flags and aliases, a single `[ospf.auth]`
  section no longer produces a spurious `unknown section` warning,
  `config check` runs the auth fail-closed validation even with no other
  OSPF table, and the `.lr` DSL parses and round-trips an `ospf_auth {
  ... }` block.
- **Redistribute docstrings.** The inline docstrings and ROADMAP / COMPAT
  rows that still described `static` / `connected` redistribution and
  `aggregate-address` `summary-only` / `as-set` as unmapped now match the
  implemented surface.
- **`lrctl --json` fractional values.** A fractional `key=value` token
  (e.g. `cpu-percent=12.3`) now renders as a JSON number instead of a
  quoted string, non-finite floats render as `null` per the JSON grammar,
  and the `show status` / `routes count` parsers surface a new
  `protocol_count` field.
- **CI platform fixes.** The macOS log-reopen test, the RISC-V
  static-routes test and the s390x BFD test no longer fail on their
  native runners: the macOS temp-dir path stays under the Unix-socket
  `SUN_LEN` limit, the shared hardcoded port is derived per test, and
  the s390x BFD wait ceiling widens for the slower hardware.
- **Event-bus ring CAS ordering.** The `tail` / `head` CAS operations in
  `MpmcRing::try_push` / `try_pop` now use `AcqRel`, so weakly ordered
  targets (riscv64, s390x) no longer see a stale counter - a false-full
  that dropped an event or a false-empty that added latency.
- **`provenance_of_static_and_orphan` under release.** The release-mode
  assertion now expects the documented `Static` fallback instead of a
  panic that only `debug_assert!` produced, so the test passes under both
  profiles.
- **BFD detection timer anchor.** The BFD mio loop recomputes `now` after
  `poll`, so the RFC 5880 section 6.8.4 detection timer anchors to packet
  arrival time instead of firing up to the poll timeout early on a
  healthy session.
- **Event-bus `subscribe` close race.** `subscribe` re-checks `closed`
  under the write lock, so a subscriber racing `EventBus::close` always
  observes `Disconnected` instead of timing out forever - the shape that
  hung the kernel-mirror join at shutdown.

## [1.8.0] - minor: BGP AGGREGATOR in the filter DSL (RFC 4271 section 5.1.7)

librouting 1.8.0 is a minor release. Per `docs/RELEASE-PLAN.md` section 1, the
public Rust API gains new surface (`RouteFieldKind::BgpAggregatorAsn` and
`RouteFieldKind::BgpAggregatorSpeaker`, three new `FilterContext` trait methods
with default impls, the `lr-policy::bgp::{aggregator, aggregator_asn,
aggregator_speaker, has_aggregator}` helpers); the new `RouteFieldKind` variants
are a breaking change for downstream `match` exhaustiveness, which the
`api-surface` CI gate will catch going forward. The C ABI surface is unchanged
(no new `lr_*` symbols, `ABI_VERSION` stays at 2); the FFI callback table
`lr_filter_context_t` is untouched - the new `FilterContext` methods carry
default implementations that delegate to `lr_policy::bgp`, so every existing
embedder inherits the correct behaviour without recompiling. The typed
`aggregator()` accessor on `lr-bgp::path::PathAttributes` already existed; this
release wires it into the filter DSL.

### Stability

**Minor version bump 1.7.0 -> 1.8.0** for the two new
`RouteFieldKind::{BgpAggregatorAsn, BgpAggregatorSpeaker}` variants.
Per `docs/RELEASE-PLAN.md` section 1, adding variants to a public enum is a
breaking change for downstream `match` exhaustiveness; the project's
policy (matching the v1.3.0 through v1.7.0 cuts) is to ship it as a
minor bump. The `api-surface` CI gate skips when the workspace version
is ahead of the latest tag, so the gate will become blocking again at
the next release cut. The C ABI surface is unchanged (no new `lr_*`
symbols, `ABI_VERSION` stays at 2).

### Added

**BGP AGGREGATOR filter DSL surface** (`policy`, `cli`, ROADMAP
"Per-protocol route attributes and an external conversion corpus").
The filter DSL now exposes the RFC 4271 section 5.1.7 AGGREGATOR attribute -
the `(AS, IP)` pair a BGP speaker stamps onto a route when it
summarises a less-specific across several more-specifics - so an
operator can write aggregation-aware policy:

- `bgp.aggregator.asn` (Int, read-only) - the aggregator's AS number
  (`0` when absent or set to zero). The canonical aggregation-aware
  idiom is `if defined(bgp.aggregator.asn) && bgp.aggregator.asn ==
  64512 then accept;`.
- `bgp.aggregator.speaker` (Ip, read-only) - the aggregator's speaker
  IPv4 address (`false` when absent, mirroring `bgp.next_hop` /
  `bgp.originator_id`'s absent representation; gate with
  `defined(bgp.aggregator.asn)` before reading).
- `defined(bgp.aggregator.asn)` distinguishes "absent" from "set to
  zero" - a present value of AS 0 (rare but legal) reports `true` on
  `defined` and `0` on read. Both components are present together or
  absent together, so `defined(bgp.aggregator.speaker)` reports the
  same presence; `asn` is the canonical probe.

`lr-policy::bgp::{aggregator, aggregator_asn, aggregator_speaker,
has_aggregator}` are the helper quadruple the filter DSL reads
through. `aggregator()` decodes the `Aggregator` struct (a length
check + two fixed-size copies); `aggregator_asn()` / `aggregator_speaker()`
project the pair; `has_aggregator()` is the presence probe. The typed
`aggregator()` accessor on `lr-bgp::path::PathAttributes` already
existed - it accepts both the 6-byte (2-byte-AS) and 8-byte (4-byte-AS)
wire forms, and ingress reconciles AS4_AGGREGATOR (type 18, RFC 6793)
into the canonical type-7 tag, so a single read sees the resolved value
regardless of the peer's AS-width capability.

AGGREGATOR is deliberately **not** fused by the peephole pass's
`BranchFieldIntCmp` fast path - its read decodes the `Aggregator` struct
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

- BIRD `bgp_aggregator` filters translate to `bgp.aggregator.asn` -
  the canonical probe for `defined()` (both components are present
  together or absent together, so the presence check is faithful).
- `defined(bgp_aggregator)` survives verbatim - `defined()` shares
  spelling between BIRD and lr.
- FFI embedders see no ABI change: the `FilterContext` trait methods
  `bgp_aggregator_asn` / `bgp_aggregator_speaker` / `bgp_has_aggregator`
  carry default implementations.

## [1.7.0] - minor: BGP AIGP attribute in the filter DSL (RFC 7311)

librouting 1.7.0 is a minor release. Per `docs/RELEASE-PLAN.md`
section 1, the public Rust API gains new surface (`RouteFieldKind::BgpAigp`,
two new `FilterContext` trait methods with default impls, the
`lr-bgp::path::well_known::Aigp` type and `PathAttributes::aigp` /
`has_aigp` accessors, the `lr-policy::bgp::{aigp, has_aigp}` helpers,
and `AttrType::Aigp`); the new `RouteFieldKind` variant is a breaking
change for downstream `match` exhaustiveness, which the `api-surface`
CI gate will catch going forward. The C ABI surface is unchanged (no
new `lr_*` symbols, `ABI_VERSION` stays at 2); the FFI callback table
`lr_filter_context_t` is untouched - the new `FilterContext` methods
carry default implementations that delegate to `lr_policy::bgp`, so
every existing embedder inherits the correct behaviour without
recompiling.

### Stability

**Minor version bump 1.6.0 -> 1.7.0** for the new
`RouteFieldKind::BgpAigp` variant and the new `AttrType::Aigp`
discriminant. Per `docs/RELEASE-PLAN.md` section 1, adding variants to a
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

- `bgp.aigp` (Int, read-only) - the accumulated IGP metric (the sum
  of every type-1 TLV's 8-byte value in the attribute's TLV stream).
  `0` when absent or set to zero; the wire value is `u64` and the
  DSL's `int` is `i64`, so a value exceeding `i64::MAX` saturates
  (practical IGP metrics are far below `i64::MAX`). The canonical
  metric-comparison idiom is `if bgp.aigp < 100 then accept;`.
- `defined(bgp.aigp)` distinguishes "absent" from "set to zero" - a
  present value of `0` (or an empty value field) reports `true` on
  `defined` and `0` on read, exactly as BIRD's `bgp_aigp` does.

`lr-bgp::path::well_known::Aigp(pub u64)` is the typed view; its
decoder walks the attribute's TLV stream, sums every type-1 TLV's
8-byte big-endian value (the defensive choice for the malformed
"multiple type-1 TLVs" case, matching the attribute's "accumulated"
semantics per RFC 7311 section 3.4.3), skips unknown TLV types (RFC 7311
section 3 p5: "an AIGP TLV that is not understood MUST be preserved"), and
returns `None` on a malformed stream. The codec stores the raw
attribute bytes verbatim in `PathAttribute::value`, so unknown TLVs
round-trip byte-for-byte. `AttrType::Aigp = 26` joins the
`AttrType` enum; the attribute is optional non-transitive (not
well-known, not mandatory).

`lr-policy::bgp::{aigp, has_aigp}` are the helper pair the filter
DSL reads through. Reads pay one BTreeMap lookup + one TLV-stream
parse per route; unlike `bgp.local_pref` / `bgp.med` / `bgp.otc`
(which use the in-place `get_u32_be` fast path - GitHub #19 P3),
AIGP's value is a TLV stream so a single `get_u32_be` cannot read
it. The parse is bounded by the attribute length and skips unknown
TLVs in O(n).

AIGP is deliberately **not** fused by the peephole pass's
`BranchFieldIntCmp` fast path - its read parses a TLV stream (not a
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
- `defined(bgp_aigp)` survives verbatim - `defined()` shares spelling
  between BIRD and lr.
- FFI embedders see no ABI change: the `FilterContext` trait methods
  `bgp_aigp` / `bgp_has_aigp` carry default implementations.

## [1.6.0] - minor: LRXP exchange-plane records in the filter DSL (issue #81)

librouting 1.6.0 is a minor release. Per `docs/RELEASE-PLAN.md`
section 1, the public Rust API gains new surface (`RouteFieldKind::Lrxp*`
variants, twelve new `FilterContext` trait methods with default
impls, a new `lr-policy::lrxp` module); the new `RouteFieldKind`
variants are a breaking change for downstream `match`
exhaustiveness, which the `api-surface` CI gate will catch going
forward. The C ABI surface is unchanged (no new `lr_*` symbols,
`ABI_VERSION` stays at 2); the FFI callback table
`lr_filter_context_t` is untouched - the new `FilterContext`
methods carry default implementations that delegate to
`lr_policy::lrxp`, so every existing embedder inherits the correct
behaviour without recompiling.

### Stability

**Minor version bump 1.5.0 -> 1.6.0** for the new
`RouteFieldKind::{LrxpVerified, LrxpPartialTransit, LrxpHintRank,
LrxpHintDampFom, LrxpHintIgpCost, LrxpPolicyRole,
LrxpPolicyImportDigest, LrxpPolicyExportDigest, LrxpOriginAs,
LrxpOriginMaxValidLen, LrxpOriginExpiry}` variants. Per
`docs/RELEASE-PLAN.md` section 1, adding variants to a public enum is a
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

- `bgp.lrxp.verified` (Bool) - true when the route carries a
  verified LRXP record set. The single bool an operator gates on
  when a policy should apply only to LRXP-carrying routes.
- `bgp.lrxp.partial_transit` (Bool) - true when the store is
  partial-transit forwarding material (design section 7).
- `bgp.lrxp.hint.rank` / `damp_fom` / `igp_cost` (Int) - the
  scope-1 feasibility hint (design section 5.1). `rank` is the sender's
  best-path rank (1 = sender's best); the canonical idiom is `if
  bgp.lrxp.hint.rank > 1 then { bgp.local_pref = 50; }` to
  deprioritise poor repair candidates.
- `bgp.lrxp.policy.role` / `import_digest` / `export_digest` (Int
  / String / String) - the scope-1 policy intent (design section 5.2).
  The digests are lowercase hex so two sessions can compare filter
  fingerprints with `==`.
- `bgp.lrxp.origin.origin_as` / `max_valid_len` / `expiry` (Int)
  -- the provenance origin attestation (design section 5.3). The canonical
  idiom is boosting local-pref for routes with a verified origin:
  `if bgp.lrxp.verified && bgp.lrxp.origin.origin_as == 64512
  then { bgp.local_pref = 200; }`.

`lr-policy` gains an `exchange-plane = ["bgp",
"lr-bgp/exchange-plane"]` feature so the typed accessors can
decode the private record store. `lr-policy::lrxp` is the accessor
module - all read by tag from `Route.attributes` via the
`lr-bgp::extensions::exchange_plane` codec. The `RouteFieldKind`
variants are always present on the enum (so downstream `match`
exhaustiveness is stable across feature configurations); the
parser dispatch (`parse_lrxp_field`) and the eval dispatch
(`field_present`, `read_route_field`) are
`#[cfg(feature = "exchange-plane")]`-gated, with a `#[cfg(not)] _ =>
` fallback so a feature-less build rejects `bgp.lrxp.*` at parse
time with `UnknownBgpField` and the exhaustive matches stay
compilable.

**Fallback (issue #81 requirement)** - the graceful degradation is
built into the accessors: a route with no `LrExchangePlaneRecords`
attribute (the peer did not advertise the capability) reads every
int field as `0`, every bool as `false`, every string as empty, so
the canonical idiom `if bgp.lrxp.hint.rank > 1 then {
bgp.local_pref = 50; }` evaluates its condition to false and the
local-pref write does not fire - the filter no-ops on peers that
do not run the plane.

**Session-level vs per-route (issue #81 requirement)** - the
discrepancy is resolved by reading the route's carried record set:
policy-intent records are nominally per-session but re-attach to
every NLRI the session advertises, so the per-route read is the
correct granularity for a filter that adjusts `local-pref`. Hints
and provenance are per-route by construction.

**Test coverage** - 8 helper tests in `lr-policy::lrxp::tests`
(absent, verified hint/policy/origin, combined, partial-transit,
malformed, issue #81 fallback) + 17 eval tests in
`lr-policy::filter::eval_tests::lrxp_tests` (verified/partial
predicates, hint/policy/origin round-trips, `defined()` semantics,
read-only enforcement, parse errors, the three canonical idioms).
All feature-gated behind `exchange-plane`.

## [1.5.0] - minor: BGP OTC attribute in the filter DSL

librouting 1.5.0 is a minor release. Per `docs/RELEASE-PLAN.md`
section 1, the public Rust API gains new surface (`RouteFieldKind::BgpOtc`,
two new `FilterContext` trait methods with default impls, two new
`PathAttributes` typed accessors); the new `RouteFieldKind` variant
is a breaking change for downstream `match` exhaustiveness, which
the `api-surface` CI gate will catch going forward. The C ABI
surface is unchanged (no new `lr_*` symbols, `ABI_VERSION` stays at
2); the FFI callback table `lr_filter_context_t` is untouched - the
new `FilterContext` methods carry default implementations that
delegate to `lr_policy::bgp`, so every existing embedder inherits
the correct behaviour without recompiling.

### Stability

**Minor version bump 1.4.0 -> 1.5.0** for the new
`RouteFieldKind::BgpOtc` variant. Per `docs/RELEASE-PLAN.md` section 1,
adding variants to a public enum is a breaking change for
downstream `match` exhaustiveness; the project's policy (matching
the v1.3.0 and v1.4.0 cuts that cleared the previous enum-variant
debt the same way) is to ship it as a minor bump. The `api-surface`
CI gate skips when the workspace version is ahead of the latest tag,
so the gate will become blocking again at the next release cut. The
C ABI surface is unchanged (no new `lr_*` symbols, `ABI_VERSION`
stays at 2); the FFI callback table `lr_filter_context_t` is
untouched - the new `FilterContext` trait methods carry default
implementations that delegate to `lr_policy::bgp`, so every existing
embedder inherits the correct behaviour without recompiling.

### Added

**BGP OTC leak-detection attribute in the filter DSL** (`bgp`,
`policy`, `cli`, ROADMAP "Per-protocol route attributes and an
external conversion corpus"). The filter DSL now exposes the
RFC 9234 section 3.1 OTC ("Only To Customer") attribute as `bgp.otc`
(read-only `Int`, `0` when absent or set to zero), so an operator
can write the canonical leak-detection idiom directly:

- `if bgp.otc != 0 then reject;` - RFC 9234 section 5 egress rule 2 in
  filter form: a route that already carries OTC is "customer-only"
  and must not transit to a provider or peer.
- `if defined(bgp.otc) && bgp.otc != 0 then reject;` - the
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
`bgp.local_pref` and `bgp.med` use - no `Vec<u8>` clone). The
filter DSL's peephole pass fuses `bgp.otc` integer comparisons
into `BranchFieldIntCmp` (the same fast path the other int-typed
fields use), so `if bgp.otc != 0 then ...` pays no `Value::Int`
allocation. The BIRD filter translator renames `bgp_otc` to
`bgp.otc`. A new corpus case
`tests/corpus/bird/bgp-otc-leak-filter.conf` exercises both the
leak-detection idiom and the `defined()` distinction. A proptest
strategy in `lr-bgp::role::otc` pins the `Otc::decode` contract
for the filter DSL surface (4-byte input accepted, byte-exact
round-trip, no input panics). No FFI ABI change: the
`FilterContext` trait methods carry default implementations that
delegate to `lr_policy::bgp`, so every existing impl - daemon, FFI
built-in, FFI callback-table, benches, test stubs - inherits the
correct behaviour without code changes.

## [1.4.0] - minor: BGP RR loop-detection attributes in the filter DSL

librouting 1.4.0 is a minor release. Per `docs/RELEASE-PLAN.md`
section 1, the public Rust API gains new surface (`RouteFieldKind`
variants, `OriginatorId` / `ClusterList` types, four new
`FilterContext` trait methods with default impls); the three new
`RouteFieldKind` variants (`BgpAtomicAggregate`, `BgpOriginatorId`,
`BgpClusterList`) are a breaking change for downstream `match`
exhaustiveness, which the `api-surface` CI gate will catch going
forward. The C ABI surface is unchanged (no new `lr_*` symbols,
`ABI_VERSION` stays at 2); the FFI callback table
`lr_filter_context_t` is untouched - the new `FilterContext`
methods carry default implementations that delegate to
`lr_policy::bgp`, so every existing embedder inherits the correct
behaviour without recompiling.

### Stability

**Minor version bump 1.3.0 -> 1.4.0** for the new
`RouteFieldKind::{BgpAtomicAggregate, BgpOriginatorId, BgpClusterList}`
variants and the new `OriginatorId` / `ClusterList` types in
`lr-bgp::path::well_known`. Per `docs/RELEASE-PLAN.md` section 1, adding
variants to a public enum is a breaking change for downstream
`match` exhaustiveness; the project's policy (matching the v1.3.0
cut that cleared the previous `AttrType::BgpLsAttribute` debt) is
to ship it as a minor bump. The `api-surface` CI gate skips when
the workspace version is ahead of the latest tag, so the gate will
become blocking again at the next release cut. The C ABI surface
is unchanged (no new `lr_*` symbols, `ABI_VERSION` stays at 2); the
FFI callback table `lr_filter_context_t` is untouched - the new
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

- `bgp.atomic_aggregate` (RFC 4271 section 5.1.6) - `Bool`, true when the
  length-zero ATOMIC_AGGREGATE marker is present, false when absent.
- `bgp.originator_id` (RFC 4456 section 8) - `IpAddr::V4` of the route's
  originator, `Bool(false)` when absent.
- `bgp.cluster_list` (RFC 4456 section 8) - `Set` of `IpAddr::V4` in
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
delegate to `lr_policy::bgp`, so every existing impl - daemon, FFI
built-in, FFI callback-table, benches, test stubs - inherits the
correct behaviour without code changes.

**BIRD and FRR OSPF configuration translation** (`cli`, ROADMAP
"Per-protocol route attributes and an external conversion corpus").
The `lr translate bird|frr` converter and the native-run compat
loader now carry OSPF configuration through to `[[ospf.area]]` and
`[[ospf.interface]]` tables instead of dropping the whole stanza
with an `UNMAPPED` note.

BIRD `protocol ospf NAME { area N { interface "eth0" { ... } } }`
blocks translate per RFC 2328 section C / RFC 5340 section A.4. The area-level
`stub yes`, `nssa yes`, `summary no`, `default cost N` directives
map onto `OspfAreaSpec` (`kind`, `no_summary`, `stub_metric`). The
interface-level `cost`, `hello`, `dead interval`, `priority`,
`type broadcast|pointopoint` directives map onto `OspfIfSpec`
(`cost`, `hello_interval`, `dead_interval`, `priority`,
`network_type`). Parameters without a direct lr equivalent -
`retransmit`, `transmit delay`, `wait`, `dead count`,
`authentication`, `password`, the protocol-level `rfc1583` /
`stub router` / `ecmp` knobs - surface as visible `# UNMAPPED:`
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
handler as the bare v2 `area N ...` form, `ospfv3 cost|hello-interval|
dead-interval|priority|network ...|area N` inside an `interface IFNAME`
block routes through the same `apply_frr_ospf_iface` helper as the
v2 `ip ospf ...` directives, `ospfv3 network PREFIX area N` produces
the same unmapped hint as the v2 form, and `ospfv3 instance-id N` /
`ospfv3 authentication ...` / `ospfv3 abr-type ...` / `ospfv3
log-adjacency-changes` etc. are noted as unmapped with the v3
directive stem so the operator sees the version-specific gap.

The BGP side of a mixed BIRD or FRR config still converts
alongside the OSPF tables - the converter handles both protocols
in one pass. Existing tests that asserted OSPF was "ignored" now
use RIP (a protocol the converter does not cover) to verify the
ignored-protocols path.

**BIRD/FRR conversion corpus with a golden-file gate** (`cli`,
ROADMAP "Per-protocol route attributes and an external conversion
corpus"). The corpus half of the ROADMAP entry: a directory of
representative BIRD and FRR configurations (`tests/corpus/{bird,frr}/`)
paired with the exact `.expected.toml` the `lr translate` converter
emits, covering the BGP/Babel/OSPF shapes the converter maps today -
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
NAME]` (RFC 4271 section 9.2.2.2) maps onto a `[[aggregate]]` row. The
optional `summary-only`, `as-set` and `route-map NAME` qualifiers
carry unmapped notes - lr's `[[aggregate]]` models only the prefix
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
`kernel`/`rip`/`isis` carry unmapped notes - lr models kernel/static
routes via `networks`, not via a redistribute pipe. `m[metric M`
carries through; `route-map NAME` is noted (lr's `[[redistribute]]`
has no per-pipe filter hook today). A pipe whose source engine is
not `bgp` triggers a top-level `protocols = ["bgp", "<engine>", ...]`
emission so the generated config is loadable as-is - the daemon's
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

## [1.3.0] - minor: supply-chain follow-ups, BFD auth, BGP-LS

librouting 1.3.0 is a minor release. Per `docs/RELEASE-PLAN.md`
section 1, the public Rust API gains new surface (BFD keyed-hash auth
in `lr-bfd::keyed_auth`, the BGP-LS Attribute TLV codec in
`lr-bgp::path::bgp_ls_attr`, BGP-LS Node Descriptor sub-TLVs in
`lr-bgp::path::bgp_ls`); the new variant
`lr-bgp::path::AttrType::BgpLsAttribute` (RFC 7752 section 3.3) is a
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
  together - a consumer needs only the bundle + the artifact +
  cosign to verify, no separate `.sig` / `.pem` pair to keep in
  sync.
- Immediately runs `cosign verify-blob --bundle <out>.bundle
  --certificate-identity-regexp
  'https://github.com/TES286-org/librouting/.github/workflows/release.yml@refs/tags/.*'
  --certificate-oidc-issuer https://token.actions.githubusercontent.com <file>`
  against the workflow's own OIDC identity. The inline verify catches any
  signing or transparency-log issue before the bundle is uploaded - a broken
  bundle never reaches the GitHub Release.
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
minor - per `docs/RELEASE-PLAN.md` section 1):

- `cargo semver-checks` is the gate. It runs rustdoc-JSON-based
  semver lints against the latest published `v*` tag's rustdoc
  and fails the job if any check finds a violation - the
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
  exists yet (first release not cut), the gate is skipped -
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
  `AttrType::BgpLsAttribute` (RFC 7752 section 3.3 BGP-LS Attribute,
  commit `d472e66`), which is a breaking change for
  downstream `match` exhaustiveness (the enum is not
  `#[non_exhaustive]`).
- The same enum's variant `AttrType::LrMplsLabelStack` moved
  from position 21 to 22, which is a breaking change for
  `PartialOrd`-derived ordering (the enum derives
  `PartialOrd`).

The project is at workspace version `1.2.0` (post-1.0), so per
`docs/RELEASE-PLAN.md` section 1 a breaking Rust API change is a
**major** bump. The two findings together require a `2.0.0`
release cut to clear.

Until the version is bumped, the `cargo semver-checks` step in
both `ci.yml` and `nightly.yml` runs with
`continue-on-error: true` so the scan surfaces the finding
without blocking every PR. Once the debt is cleared by a
release cut, the `continue-on-error: true` line can be removed
so the gate becomes blocking - that is the "Done when" state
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

- `librouting-lr-<tag>.cdx.json` - the `lr` inspection CLI
  (transitive closure of `lr-cli`'s `lr` bin target).
- `librouting-lr-daemon-<tag>.cdx.json` - the `lr-daemon`
  reference daemon (`lr-cli`'s `lr-daemon` bin target).
- `librouting-lrctl-<tag>.cdx.json` - the `lrctl` operational
  CLI (`lr-cli`'s `lrctl` bin target).
- `librouting-lr-ffi-<tag>.cdx.json` - the `lr-ffi` C ABI
  library (the `cdylib`/`staticlib`/`rlib` triple).
- `librouting-sbom-<tag>.tar.gz` - every per-binary SBOM in one
  archive.

`--describe binaries` is the right granularity: each binary's
dependency closure is distinct, and a consumer embedding via the
C ABI or running a CLI binary can pull the SBOM that names exactly
the transitive crate set they ship. `--all-features` mirrors the
release build matrix - every feature-flagged dependency the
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
RFC 5880 section 4.3 / section 4.4 - Keyed MD5 (type 2), Meticulous Keyed MD5
(type 3), Keyed SHA1 (type 4), Meticulous Keyed SHA1 (type 5) -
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
  algorithm's maximum (16 bytes for MD5, 20 for SHA1, RFC 5880 section 6.7.3
  / section 6.7.4) and rejected with `None` if it is empty or too long.
- `BfdSession::set_keyed_auth(Some(ka))` installs the keyed-hash
  auth; `BfdSession::set_keyed_auth(None)` clears it. Additive over
  the existing `BfdConfig::auth_key` (Simple Password): the keyed
  auth takes precedence when both are configured (RFC 5880 section 6.7 - a
  packet carries one auth type per packet).
- `BfdSession::keyed_auth()` exposes the installed state; a new
  `BfdSession::config()` accessor exposes the live `BfdConfig`.
- `BfdKeyedAuth::sign_packet(&mut packet_bytes)` signs an encoded
  outbound packet in place - the last `digest_len` bytes (the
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
now plumbed through `feed_bytes` -> `on_packet` -> `check_auth` so the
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

Additive only - no breaking changes.

- **Public Rust API (Tier 1)**: new `keyed_auth::BfdKeyedAuth` struct,
  new `keyed_auth::KeyedAuthAlgorithm` enum, new
  `BfdSession::set_keyed_auth` method, new `BfdSession::keyed_auth`
  accessor, new `BfdSession::config` accessor, new public methods on
  `BfdKeyedAuth` (`auth_section_for_tx`, `advance_xmit_seq`,
  `sign_packet`, `verify_inbound`, and the read accessors
  `key_id` / `algorithm` / `xmit_seq` / `rcv_auth_seq_known` /
  `rcv_auth_seq`). No existing signature changes.
- **C ABI (Tier 2)**: unchanged - the new types are Rust-only; the
  `lr-ffi` C header regenerates byte-identical to the prior release.
- **Daemon / config surface (Tier 3)**: unchanged - keyed-hash auth
  is installed programmatically through `BfdSession::set_keyed_auth`.
  Daemon CLI / TOML surfaces that surface it to operators are an
  additive follow-up that does not change the wire path.

### First-hand references used

- RFC 5880 section 4.3 (Keyed MD5 / Meticulous Keyed MD5 section format,
  Auth Len 24, 16-byte digest).
- RFC 5880 section 4.4 (Keyed SHA1 / Meticulous Keyed SHA1 section format,
  Auth Len 28, 20-byte digest).
- RFC 5880 section 6.7.3 (transmit: shared key placed in Auth Key/Digest
  field, MD5 computed over the full packet, digest replaces the
  key; receive: replace digest with key, recompute, compare;
  anti-replay window `[last, last + 3*DetectMult]` for non-Meticulous,
  `[last+1, last + 3*DetectMult]` for Meticulous, circular 32-bit
  space).
- RFC 5880 section 6.7.4 (Keyed SHA1 / Meticulous Keyed SHA1: same
  procedure, SHA1 instead of MD5, 20-byte digest, Auth Len 28).
- BIRD `proto/bfd/bfd.c` - keyed-MD5 / keyed-SHA1 sign and verify
  paths, sequence advancement on every packet for both Meticulous
  and non-Meticulous.

**BGP-LS Attribute TLV codec + earlier BGP-LS work** (`feat`,
[issue #60](https://github.com/TES286-org/librouting/issues/60)).
Progress on issue #60: the wire codec for the BGP-LS Link-State
AFI/SAFI pair (AFI=16388, SAFI=71, plus the VPN variant
SAFI=72), the OSPF LSDB -> BGP-LS projection, the daemon wiring
(`--bgp-ls` flag, `[bgp_ls]` config block, the BgpPeer BGP-LS
egress primitives, the incremental republish driver), the
BIRD interop lab, and the BGP-LS Attribute TLV codec (RFC 7752
section 3.3 + RFC 9514 sections 7-8) have all landed. The done criterion - a
third-party collector builds the same IGP graph from our
session that the OSPF daemon holds, with incremental republish
-- is met; the `bgpls_bird.sh` lab is the verification gate.

**BGP-LS NLRI codec** (`feat`,
[issue #60](https://github.com/TES286-org/librouting/issues/60)). A new
`lr-bgp::path::bgp_ls` module (feature-gated as `lr-bgp/bgp_ls`, on by default)
parses and serialises the four RFC 7752 section 3.3 NLRI shapes - Node (Type 1),
Link (Type 2), IPv4 Topology Prefix (Type 3), IPv6 Topology Prefix (Type 4) -
plus the Local/Remote Node Descriptor wrapper TLVs (256/257), the bare Link
Descriptor TLV stream (258-263), the bare Prefix Descriptor TLV stream
(263-265), and the Node Descriptor sub-TLVs (section 3.2.1.4: Autonomous System
512, BGP-LS Identifier 513, OSPF Area-ID 514, IGP Router-ID 515). The codec also
models the SRv6 SID NLRI (RFC 9514 section 6, NLRI Type 6) in full at the NLRI
level: the inner SRv6 SID Descriptor TLV stream carries the mandatory SRv6 SID
Information TLV (section 6.1, type 518, 16-byte SID) and any optional
Multi-Topology ID TLV (section 3.2.1.5, type 263). The new `NlriFamily::BGP_LS`
and `NlriFamily::BGP_LS_VPN` constants in `lr-core::nlri` carry the AFI/SAFI
pair.

Round-trip safety: the codec enforces strict RFC 7752 section 3.3 figure
structure on decode - Node NLRI has exactly one outer TLV
(LOCAL_NODE_DESCRIPTOR); Link NLRI has LOCAL_NODE_DESCRIPTOR +
REMOTE_NODE_DESCRIPTOR followed by bare Link Descriptor sub-TLVs;
Prefix NLRI has LOCAL_NODE_DESCRIPTOR followed by bare Prefix
Descriptor sub-TLVs; SRv6 SID NLRI has LOCAL_NODE_DESCRIPTOR
followed by a bare SRv6 SID Descriptor stream that MUST contain
exactly one SRv6 SID Information TLV (section 6.1). A TLV 518 with any
length other than 16 - the only length RFC 9514 section 6.1 permits -
falls through to `Unknown` and is rejected at the NLRI level by
the "exactly one 518" structural check. Unknown sub-TLVs are
preserved verbatim, so any well-formed NLRI round-trips
byte-for-byte. The `cargo +nightly fuzz run bgp_ls_decode` target
(mirroring `bgp_decode.rs`) asserts the round-trip property on any
input that decodes successfully; it ran 62 million iterations
without crashes on the seed corpus committed under
`fuzz/seeds/bgp_ls_decode/`.

The BGP-LS Attribute TLVs that ride alongside the SRv6 SID NLRI
(RFC 9514 section 7 SRv6 Endpoint Behavior, section 8 SRv6 SID Structure) live
in a separate attribute surface and are out of scope for this
codec entry.

**OSPF LSDB -> BGP-LS projection** (`feat`,
[issue #60](https://github.com/TES286-org/librouting/issues/60)). A new
`lr-router::instance::lsdb_to_bgpls` module (Layer 2 of the issue's work
breakdown) projects one OSPF area's LSDB onto the BGP-LS NLRI set a controller
needs to rebuild the IGP graph the OSPF daemon holds. Pure function on the LSDB;
does not touch the daemon loop or transports. A new public accessor
[`DefaultRouter::ospf_area_bgpls_nlris`] wraps the projection with the router's
per-area context (AS number, BGP-LS ID, area ID, protocol).

OSPFv2 emits Node NLRIs (Router-LSA, Network-LSA pseudonode), Link
NLRIs (transit + P2P links) with IPv4 Interface/Neighbor Address
TLVs, and IPv4 Topology Prefix NLRIs (stub links = `IntraArea`,
type-3 Summary-LSAs = `InterArea`, type-5 AS-External-LSAs =
`External1` / `External2` with the OSPF Area-ID sub-TLV set to 0
per RFC 7752 section 3.2.1.4). OSPFv3 emits the IPv6 equivalents, plus
handles RFC 8362 Extended LSAs (E-Router, E-Network,
E-Intra-Area-Prefix, E-Inter-Area-Prefix, E-AS-External) with the
same field semantics. The projection looks the DR Router ID up in
the Network-LSA table to build the transit-link remote pseudonode,
and skips a transit-link Link NLRI when the Network-LSA is not in
the LSDB yet (the next projection run sees it).

OSPFv3 also projects the SRv6 SID NLRI (RFC 9514 section 6) from the
OSPFv3 SRv6 database (`lr-ospf::srv6db`, RFC 9513 reception). The
projection builds a `Srv6Database` from the same area LSDB and
emits one SRv6 SID NLRI per End SID the database holds - the Local
Node Descriptor is the advertising router's 4-byte IGP Router-ID,
and the SRv6 SID Descriptor stream carries the mandatory SRv6 SID
Information TLV (section 6.1, type 518, 16-byte SID) plus a Multi-Topology
ID TLV (RFC 7752 section 3.2.1.5, type 263, value 0). End.X / LAN End.X
SIDs are not projected: the RFC 8986 endpoint behavior that
distinguishes them from End SIDs lives in the BGP-LS Attribute
surface (RFC 9514 section 7), which is out of scope for the NLRI codec;
the End.X projection is a follow-up once the attribute surface
lands. `diff_bgpls` handles the SRv6 SID NLRIs transparently -
the codec's strict structural enforcement on the SRv6 SID
Descriptor stream makes the encoded bytes a stable identity for
set membership, so the incremental-republish primitive covers
SRv6 SIDs the same way it covers Node / Link / Prefix NLRIs.

[`diff_bgpls`] computes the added / removed / unchanged NLRI sets
between two projections by canonical wire form (RFC 7752 section 3.3:
NLRI comparison is byte-for-byte). A daemon running the projection
once per LSDB change uses `added` for MP_REACH_NLRI and `removed`
for MP_UNREACH_NLRI - the incremental-republish primitive the
ROADMAP "done" criterion calls for.

Thirty-nine unit tests cover the per-LSA projection (Node / Link /
IPv4 Prefix / IPv6 Prefix), the OSPFv2 + v3 paths, the E-LSA
shapes, the AS-External area-ID-zero rule, the SRv6 End-SID
projection (single SID, multiple SIDs, multiple locators, multiple
routers, locator-only node, section 8 containment gate, section 11 behavior
gate, OSPFv2 guard, E-Router-LSA coexistence), the SRv6 SID diff
helper, and the diff helper for the topology NLRIs. Each test
also asserts every emitted NLRI round-trips byte-for-byte through
the codec.

Public Rust API surface (Tier 1) is additive only - the new `lsdb_to_bgpls`
module and the new `DefaultRouter::ospf_area_bgpls_nlris` method; no existing
signature changes. The C ABI (Tier 2) is unchanged; the new types are Rust-only.
The daemon flag and config surface (Tier 3) are unchanged - BGP-LS daemon wiring
is tracked as a follow-up in
[issue #60](https://github.com/TES286-org/librouting/issues/60).

[`DefaultRouter::ospf_area_bgpls_nlris`]:
https://github.com/TES286-org/librouting/blob/main/crates/lr-router/src/instance/mod.rs
[`diff_bgpls`]:
https://github.com/TES286-org/librouting/blob/main/crates/lr-router/src/instance/lsdb_to_bgpls.rs

**Daemon BGP-LS wiring** (`feat`,
[issue #60](https://github.com/TES286-org/librouting/issues/60)). The daemon
wiring half of BGP-LS: a `--bgp-ls` CLI flag and a `[bgp_ls]` config block (TOML
+ native DSL) advertise the BGP-LS address family (AFI=16388, SAFI=71, RFC 7752
section 3.1) on every BGP session, and a projection-driver thread pushes
incremental MP_REACH_NLRI / MP_UNREACH_NLRI UPDATEs to every Established BGP-LS
session when the OSPF LSDB moves. The configuration surface mirrors `[safety]` /
`[logging]`: a single fail-closed section (`enabled`, `as_number`, `bgp_ls_id`,
`areas`); typo'd keys are hard errors. The CLI mirror is `--bgp-ls`,
`--bgp-ls-as`, `--bgp-ls-id`, `--bgp-ls-area`; `--bgp-ls-area` is repeatable
(mirrors `--network`). The startup banner gains a `bgp-ls:` line that prints the
speaker identity and the area subset.

The egress primitives `BgpPeer::advertise_bgpls(&[BgpLsNlri])` and
`BgpPeer::withdraw_bgpls(&[BgpLsNlri])` (feature-gated
`lr-bgp/bgp_ls`, on by default) assemble the MP_REACH_NLRI /
MP_UNREACH_NLRI attribute bytes directly from
`BgpLsNlri::encode` - the existing IP-prefix `MpReach`/`MpUnreach`
encoders assume AFI=1/2 and cannot carry the opaque BGP-LS NLRI
stream. The next-hop field is set to zero (BGP-LS does not define a
next-hop; matches BIRD's `bgp_ls` channel and FRR's
`bgp_bgp_ls.c`).

The republish driver lives in
`lr-router::instance::DefaultRouter::bgpls_republish`: projects the area LSDB
through `ospf_area_bgpls_nlris`, computes the diff against the caller's previous
projection via `diff_bgpls`, and pushes the added/removed NLRIs to every BGP-LS
session. The daemon's ticker thread drives the driver once per 50 ms tick:
`BgplsDriver` polls each configured OSPF area's `topology_version` and calls
`bgpls_republish` on change. Sessions without BGP-LS in their `mp_families` see
nothing -- matches the per-peer family gating the FSM already enforces on the
receive side.

The interop lab `tests/interop/bgpls_bird.sh` starts an OSPF+BGP
`lr-daemon` with `--bgp-ls` against a BIRD 2.17+ peer configured
for the `bgp_ls` channel. The lab verifies the BIRD peer builds a
Node NLRI for the lr-daemon's router-id from our BGP-LS session -
the same IGP graph the OSPF daemon holds in its LSDB. BIRD <2.17
lacks the `bgp_ls` channel and SKIPs cleanly. The lab is the "done"
gate from `docs/ROADMAP.md` section 1: "Done when a third-party collector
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

Public Rust API surface (Tier 1) is additive only - new
`BgpPeer::advertise_bgpls` / `withdraw_bgpls` methods
(feature-gated), new `DefaultRouter::bgpls_republish` /
`ospf_area_ids` methods. The C ABI (Tier 2) is unchanged; the new
types are Rust-only. The daemon flag and config surface (Tier 3)
gains `--bgp-ls`, `--bgp-ls-as`, `--bgp-ls-id`, `--bgp-ls-area`
flags and a `[bgp_ls]` TOML/DSL block; no existing flag is renamed
or removed.

[`BgpPeer::advertise_bgpls`]:
https://github.com/TES286-org/librouting/blob/main/crates/lr-bgp/src/advertise.rs
[`DefaultRouter::bgpls_republish`]:
https://github.com/TES286-org/librouting/blob/main/crates/lr-router/src/instance/mod.rs

**BGP-LS Attribute TLV codec** (`feat`,
[issue #60](https://github.com/TES286-org/librouting/issues/60)). A new
`lr-bgp::path::bgp_ls_attr` module (feature-gated as `lr-bgp/bgp_ls`, on by
default) parses and serialises the BGP-LS Attribute (RFC 7752 section 3.3, BGP
path attribute type 29 per the IANA "BGP Path Attributes" sub-registry). The
attribute value is a TLV stream sharing the same 4-byte TLV framing as the
BGP-LS NLRI codec (RFC 7752 section 3.1: 16-bit Type, 16-bit Length, variable
Value). It is the explicit follow-up the previous comment on issue #60 calls
out: the codec surface the End.X / LAN End.X projection update will attach the
SRv6 Endpoint Behavior TLV to a projected End.X SID NLRI.

TLVs modelled:

- RFC 7752 section 3.3.1 Node Attribute TLVs: Node Flag Bits (1024),
  Opaque Node Attribute (1025), Node Name (1026), IS-IS Area
  Identifier (1027), IPv4/IPv6 Router-ID of Local Node (1028/1029).
- RFC 9514 section 3.1: SRv6 Capabilities TLV (1038, 4-byte value).
- RFC 7752 section 3.3.2 Link Attribute TLVs (selected): Admin Group
  (1088), Max Link Bandwidth (1089), Max Reservable Bandwidth
  (1090), Unreserved Bandwidth (1091), TE Default Metric (1092),
  Link Protection Type (1093), MPLS Metric (1094), Shared Risk
  Link Group (1095), IGP Metric (1114).
- RFC 9514 section 4.1/section 4.2: SRv6 End.X SID TLV (1106), IS-IS SRv6 LAN
  End.X SID TLV (1107), OSPFv3 SRv6 LAN End.X SID TLV (1108) -
  variable-length with optional sub-TLVs preserved verbatim.
- RFC 7752 section 3.3.3 Prefix Attribute TLVs (selected): IGP Flags
  (1150), IGP Route Tag (1151), Prefix Metric (1152), Forwarding
  Address Prefix (1153), Opaque Prefix Attribute (1154), Prefix
  Attribute Flags (1155).
- RFC 9514 section 5.1: SRv6 Locator TLV (1162, variable length).
- RFC 9514 section 7.1: SRv6 Endpoint Behavior TLV (1250, 4-byte value -
  2-byte endpoint behavior + 1-byte flags + 1-byte algorithm).
- RFC 9514 section 7.2: SRv6 BGP PeerNode SID TLV (1251, 12-byte value).
- RFC 9514 section 8: SRv6 SID Structure TLV (1252, 4-byte value - four
  1-byte length fields, sum <= 128 enforced on decode per RFC
  9514 section 8).

Unknown TLVs are preserved verbatim via `BgpLsAttrTlv::Unknown` so
any well-formed attribute round-trips byte-for-byte - the same
contract the NLRI codec in `path::bgp_ls` enforces. A
wrong-length well-known TLV falls through to `Unknown` rather
than silently dropping bytes. `Srv6EndpointBehavior` surfaces
the RFC 8986 section 10.2 IANA "SRv6 Endpoint Behaviors" values the
projection needs to distinguish End from End.X / End.T /
End.DX* (and the `Unknown(u16)` variant preserves unrecognised
code points).

A new `BgpPeer::advertise_bgpls_with_attr(added, attr)` method
attaches the BGP-LS Attribute (path attribute type 29, optional
+ non-transitive per RFC 7752 section 3.3) alongside the MP_REACH_NLRI in
the same UPDATE so the receiver learns the link-state metadata
for each NLRI. This is the path the End.X projection follow-up
will use to attach the RFC 9514 section 7 SRv6 Endpoint Behavior TLV to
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
`BgpLsAttr::encode`/`decode`, the RFC 9514 section 8 sum-of-lengths
boundary, the unknown-TLV and wrong-length passthrough paths, the
helper accessors, and the SRv6 Endpoint Behavior IANA code points.
4 new egress tests in `advertise_tests.rs` cover
`advertise_bgpls_with_attr` (positive round-trip through the BGP
UPDATE codec, family gating for peers without BGP-LS, empty-NLRI
no-op, empty-attribute no-op). `cargo test -p lr-bgp --all-features`
-> 336/336 pass.

Public Rust API surface (Tier 1) is additive only - new
`path::bgp_ls_attr` module, new `AttrType::BgpLsAttribute` enum
variant, new `BgpPeer::advertise_bgpls_with_attr` method. The
existing `AttrType::TrafficEngineering = 24` is left untouched
for API stability (the value predates this change and has no
callers; the BGP-LS Attribute type code per RFC 7752 section 13 is 29,
not 24). The C ABI (Tier 2) is unchanged; the new types are
Rust-only. The daemon / config surface (Tier 3) is unchanged.

The End.X / LAN End.X SID *projection* update (attaching the
section 7 SRv6 Endpoint Behavior TLV to a projected End.X NLRI through
`BgpPeer::advertise_bgpls_with_attr`) is the next follow-up -
the codec is the foundation, the projection update touches the
`lsdb_to_bgpls` module and is tracked separately.

**OSPFv3 SRv6 End.X / LAN End.X projection with attribute** (`feat`,
[issue #60](https://github.com/TES286-org/librouting/issues/60)).
The follow-up the previous entry called out: a new
`lr-router::instance::lsdb_to_bgpls::project_v3_srv6_end_x_nlris`
function projects the OSPFv3 SRv6 End.X / LAN End.X SID database
(RFC 9513 section 9) onto RFC 9514 section 6 SRv6 SID NLRIs paired with the
BGP-LS Attribute (RFC 7752 section 3.3 + RFC 9514 sections 7-8) that carries
the SRv6 Endpoint Behavior TLV a controller needs to distinguish
an End.X SID from an End SID. The projection walks the same
`Srv6Database::nodes` the End SID projection walks; for each
`Srv6Node::end_x_sids` entry (RFC 9513 section 9.1 p2p form and section 9.2 LAN
form, gated on section 9 locator containment and section 9.2 neighbor match),
it emits one `(BgpLsNlri, BgpLsAttr)` pair. The NLRI shape is
identical to the End SID projection - RFC 9514 section 6 carries the
16-byte SID value; the End.X behavior lives in the attribute, not
in the NLRI. The attribute carries the mandatory RFC 9514 section 7.1
SRv6 Endpoint Behavior TLV (type 1250, with the behavior, flags
and algorithm from the OSPFv3 End.X sub-TLV) and the optional section 8
SRv6 SID Structure TLV (type 1252, with the four length fields
passed through verbatim when the OSPFv3 section 10 sub-TLV provided the
SID-structure split). Unknown behaviors round-trip through
`Srv6EndpointBehavior::Unknown(u16)` so a controller that
recognises a newer RFC 8986 section 10.2 code point still learns the
behavior.

A new `diff_bgpls_with_attrs` helper computes the added / removed
/ updated / unchanged pair sets between two projections. Indexes
both projections by the encoded NLRI bytes - the NLRI is the route
identity, the attribute is the metadata. Equal NLRI bytes with
differing attribute bytes surface as `updated` (re-advertise with
the new attribute - RFC 4271 section 9.2.1.2 permits attribute updates
without MP_UNREACH_NLRI).

A new `DefaultRouter::bgpls_republish_end_x` method drives the
incremental republish: projects the area LSDB through
`project_v3_srv6_end_x_nlris`, diffs against the caller's previous
projection, and pushes UPDATEs to every BGP session that
negotiated the BGP-LS family - `added` and `updated` pairs ride
an MP_REACH_NLRI + BGP-LS Attribute via
`BgpPeer::advertise_bgpls_with_attr` (one UPDATE per pair since
each End.X NLRI has its own attribute - RFC 7752 section 3.3 does not
key the BGP-LS Attribute on individual NLRIs in one UPDATE);
`removed` NLRIs ride a single MP_UNREACH_NLRI via
`BgpPeer::withdraw_bgpls`. The `BgplsDriver` in `lr-cli::daemon`
calls both `bgpls_republish` and `bgpls_republish_end_x` per
tick on every configured OSPF area; the per-area cache holds
the plain NLRI baseline and the End.X pair baseline side by
side so a topology bump that touches only one projection does
not double-send the other.

Additive only - no breaking changes.

- **Public Rust API (Tier 1)**: new
  `lsdb_to_bgpls::project_v3_srv6_end_x_nlris`,
  `lsdb_to_bgpls::diff_bgpls_with_attrs`,
  `lsdb_to_bgpls::BgplsAttrDiff`,
  `DefaultRouter::bgpls_republish_end_x`. No existing signature
  changes.
- **C ABI (Tier 2)**: unchanged; the new types are Rust-only.
- **Daemon / config surface (Tier 3)**: unchanged.

18 new unit tests cover the projection (End.X and LAN End.X shapes,
the section 9 locator containment gate, the section 7.1 behavior attribute, the
section 8 SID Structure TLV, unknown behavior round-trip, multiple routers)
and the diff function (added / removed / unchanged / updated). 3
new integration tests in `lr-router/src/instance/tests.rs` cover
`bgpls_republish_end_x` (positive push to a BGP-LS session, no-op
for an OSPFv2 area, no-op for an unknown area). `cargo test -p
lr-router --all-features` -> 171/171 pass. `cargo fmt --all --
--check` and `cargo clippy --workspace --all-targets --all-features
-- -D warnings` clean.

**Egress Peer Engineering codec (RFC 9086)** (`feat`,
[issue #60](https://github.com/TES286-org/librouting/issues/60)). The BGP-LS
Attribute codec in `lr-bgp::path::bgp_ls_attr` now models the three SR-MPLS BGP
Peering SID TLVs from RFC 9086 section 5 - PeerNode SID (type 1101), PeerAdj SID
(type 1102) and PeerSet SID (type 1103). All three share a single
`BgpPeeringSid` shape: a 1-byte flags field (`BgpPeeringSidFlags` with the
V/L/B/P bit constants from RFC 9086 section 5 plus a `from_raw` / `raw` accessor
pair that preserves reserved bits for byte-exact round-trip), a 1-byte weight, a
2-byte reserved field (preserved verbatim so a re-encode round-trips even when
an originator violates the "MUST be zero on originate" constraint), and a
variable `BgpPeeringSidValue::Label([u8; 3])` / `Index(u32)` that carries either
a 3-byte local MPLS label (V flag set, length 7) or a 4-byte SRGB index (V flag
clear, length 8). The codec accepts only the RFC 9086 section 5 length/V-flag
combinations; an inconsistent combination (length 7 with V flag clear, length 8
with V flag set, or any other length) falls through to `BgpLsAttrTlv::Unknown`
so the stream still round-trips byte-for-byte.

The matching Node Descriptor sub-TLVs from RFC 9086 section 3.1 / section 3.2
are modelled in `lr-bgp::path::bgp_ls::NodeDescriptorSubTlv`: `BgpRouterId(u32)`
(TLV 516, the BGP Identifier from RFC 6286 section 4) and
`BgpConfederationMember(u32)` (TLV 517, the Member-AS Number from RFC 5065
section 4). Both carry the 4-byte unsigned integer shape the base RFC 7752
fixed-width descriptors use; both are surfaced on `NodeDescriptor` via the
`bgp_router_id()` and `bgp_confederation_member()` accessors, alongside the
existing `as_number()`, `bgp_ls_id()`, `ospf_area_id()` and `igp_router_id()`
accessors. A BGP-LS Link NLRI whose Protocol-ID is `Bgp` (RFC 9086 section 3,
the new BGP-LS Protocol-ID for EPE) now round-trips byte-for-byte end-to-end.

Tests: 13 new unit tests (5 in `bgp_ls_tests.rs` covering the Node
Descriptor sub-TLVs in isolation and inside a full BGP-LS Link NLRI;
8 in `bgp_ls_attr_tests.rs` covering each Peering SID form, flag bit,
non-zero reserved preservation, the inconsistent-V-flag fall-through,
the wrong-length fall-through, and a BGP-LS Attribute with all three
EPE TLVs at once). 6 new fuzz seed corpus entries under
`fuzz/seeds/bgp_ls_attr_decode/` - `peer_node_sid_label.bin`,
`peer_adj_sid_index.bin`, `peer_set_sid_label.bin`,
`peer_node_sid_inconsistent_v.bin`, `peer_adj_sid_wrong_length.bin`,
`peering_sid_nonzero_reserved.bin` - extend the smoke
`seed_corpus_round_trips` test (the `cargo +nightly fuzz run
bgp_ls_attr_decode` target inherits the new seeds automatically).
`cargo test -p lr-bgp --all-features` -> 370/370 pass.

Stability: additive only - no breaking changes. The new types are
Rust-only; the C ABI (`lr-ffi`) is unchanged. Daemon / config
surface is unchanged - this PR lands the *codec* the daemon-side
EPE projection will call; the projection itself (walking the
daemon's BGP peer sessions and emitting BGP-LS Link NLRIs with the
PeerNode/PeerAdj/PeerSet SID attributes attached) is the natural
follow-up and is tracked under the "Egress Peer Engineering
(RFC 9086)" entry in `docs/ROADMAP.md`.

First-hand references used: RFC 9086 section 3.1 / section 3.2 (Node Descriptor
sub-TLVs), section 5 (BGP Peering SID TLV shape), section 5.1 / section 5.2 /
section 5.3 (per-TLV semantics); RFC 6286 section 4 (BGP Identifier), RFC 5065
section 4 (Member-AS Number), RFC 8402 (BGP Peering Segments - PeerNode,
PeerAdj, PeerSet definitions); the IANA BGP-LS NLRI Types and BGP-LS
NLRI/Attribute TLVs registries (Protocol-ID 7 = BGP, TLV
516/517/1101/1102/1103).

**Egress Peer Engineering daemon-side projection (RFC 9086)** (`feat`,
[issue #60](https://github.com/TES286-org/librouting/issues/60)). The natural
follow-up the EPE codec PR above names in its scope-boundary section: a new
`lr-router::instance::epe` module walks a snapshot of the daemon's BGP peer
sessions and emits one BGP-LS Link NLRI per Established session, paired with a
BGP-LS Attribute that carries the PeerNode SID (RFC 9086 section 5.1, mandatory)
and any optional PeerAdj / PeerSet SIDs the caller supplied.

Each emitted NLRI is a BGP-LS Link NLRI (RFC 7752 section 3.3 NLRI Type 2)
with `ProtocolId::Bgp` (RFC 9086 section 3, the BGP-LS Protocol-ID for EPE)
and `identifier = 0`. The Local Node Descriptor carries the
Autonomous System (TLV 512), the daemon's BGP-LS Identifier (TLV
513, from the `[bgp_ls]` config block), the BGP Router-ID (TLV 516,
the local BGP Identifier), and the BGP Confederation Member sub-TLV
(TLV 517) when the local speaker is itself a confederation member.
The Remote Node Descriptor carries the peer's AS and BGP Router-ID
(both learned in OPEN); the remote's BGP-LS ID is opaque to us, so
it rides `0` - matching BIRD's `bgp_ls` channel. The Link Descriptor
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
each EPE NLRI carries its own attribute - same model the End.X
projection uses for SRv6 End.X SIDs); `removed` NLRIs ride a single
MP_UNREACH_NLRI; `updated` pairs ride MP_REACH_NLRI + BGP-LS
Attribute (RFC 4271 section 9.2.1.2 permits attribute updates without a
withdraw).

`DefaultRouter::bgp_session_identity_hash` is a cheap FNV-1a hash
of every BGP session's `(handle, established, peer_bgp_id, peer_as)`
tuple, in BTreeMap iteration order. The daemon ticker polls this
once per tick and re-projects the EPE NLRI set only when it
changes - saves a per-tick full projection when the session table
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
--features lr-bgp/bgp_ls` -> 716/716 pass (was 700, +16 new tests).
`cargo clippy --workspace --all-features --all-targets -- -D
warnings` clean. `cargo fmt --all -- --check` clean.

Stability: additive only - no breaking changes. The new types are
Rust-only; the C ABI (`lr-ffi`) is unchanged. Daemon / config
surface is unchanged - the EPE projection is on whenever
`[bgp_ls]` is enabled; no new CLI flag or TOML key. The
operator-configurable SID surface is a follow-up.

First-hand references used: RFC 9086 section 3 (Link NLRI shape for EPE),
section 3.1 (BGP Router-ID sub-TLV type 516), section 3.2 (Member-AS sub-TLV
type 517), section 5 (BGP Peering SID shape), section 5.1 (PeerNode SID
mandatory), section 5.2 (PeerAdj SID), section 5.3 (PeerSet SID); RFC 7752
section 3.2.1.4 (Node Descriptor sub-TLV framing), section 3.2.2 (Link
Descriptor sub-TLVs), section 3.3 (NLRI Type 2 Link); RFC 5065 section 4
(Member-AS Number); RFC 6286 section 4 (BGP Identifier); RFC 6119 section 4.2 /
section 4.3 (IPv6 Interface / Neighbor Address TLVs).

### Changed (CI)

**RISC-V CI matrix** (`ci`,
[issue #65](https://github.com/TES286-org/librouting/issues/65)). The CI
workflow in `.github/workflows/ci.yml` now covers the RISC-V architecture in two
ways. The existing `cross` matrix job gains `riscv64gc-unknown-linux-gnu`
alongside `aarch64-unknown-linux-gnu` and `x86_64-pc-windows-gnu`: the apt
install step pulls in `gcc-riscv64-linux-gnu` + `libc6-dev-riscv64-cross`, the
per-target linker env block gains
`CARGO_TARGET_RISCV64GC_UNKNOWN_LINUX_GNU_LINKER=riscv64-linux-gnu-gcc`, and
`cargo build --workspace --target riscv64gc-unknown-linux-gnu --all-features`
runs on every push. This is the safety net: even on a fork where the RISE GitHub
App is not installed, the cross-build still produces an riscv64 linkable
artifact on a plain `ubuntu-latest` runner.

A new `riscv-native` job runs on `ubuntu-24.04-riscv` - the RISE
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
`riscv-native` job "no runner found" after the timeout - it never
blocks merge. The `cross` matrix entry covers the gap until the App
is installed.

A side-effect: the doc comments in `lr-osroute::gtsm` and
`lr-osroute::tcp_auth` previously enumerated only x86_64 and aarch64
when describing the Linux UAPI surface; both now mention riscv64
explicitly. No code change - the constants were already correct on
riscv64.

### Added (release artifacts)

**RISC-V release archive** (`release`,
[issue #65](https://github.com/TES286-org/librouting/issues/65)). The release
workflow in `.github/workflows/release.yml` ships a fifth platform archive -
`librouting-linux-riscv64gc.tar.gz` - built natively on the RISE Project's
`ubuntu-24.04-riscv` runner. The archive carries the same shape as the other
Linux entry: `liblr_ffi.so`, `liblr_ffi.a` (where emitted), `lr`, `lr-daemon`,
`lrctl`, and the `include/lr_ffi.h` + `include/librouting.hpp` pair. A native
build is preferred over a cross-build for release artifacts because the riscv64
target has no cross-validated release-link path in this repo yet - the
`riscv-native` CI job proves the native build works end-to-end on every push, so
the release path rides on the same guarantee.

The `build-native` job now carries an explicit `timeout-minutes: 120`
ceiling. The RISC-V native release build (LTO + codegen-units=1 +
opt-level=3) is the slowest matrix entry - RISC-V hardware is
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

`docs/RELEASE-PLAN.md` section 3.2 (Build matrix) is updated to record
the RISC-V entry and its App-installation requirement.

### Changed (CI)

**RISC-V interop smoke tests** (`ci`,
[issue #65](https://github.com/TES286-org/librouting/issues/65)). The
`riscv-native` CI job now runs two lr-vs-lr loopback interop labs as
architecture smoke tests, in addition to the existing clippy / build / nextest /
doctest quartet:

- `tests/interop/two_daemon.sh` - two lr-daemons on loopback TCP,
  BGP OPEN/KEEPALIVE/UPDATE exchange, route install + withdrawal
  on session loss.
- `tests/interop/labeled_unicast.sh` - RFC 8277 labelled-unicast
  (AFI=1, SAFI=4) route exchange between two lr-daemons, exercising
  the MPLS label-stack path end-to-end.

These are the same two scripts the `windows-interop` and
`macos-interop` jobs already run, so the non-x86_64 coverage shape
stays consistent. Both are pure TCP on `127.0.0.1`, need no
privileges and no external daemons - the only system dependency is
`bash`, which Ubuntu 24.04 RISC-V ships by default. Each finishes
in ~30 s on x86_64 (~1-2 min on RISC-V hardware).

The full BIRD/FRR interop suite is deliberately NOT run on the
RISC-V runner: RISC-V hardware is roughly 3-5x slower than x86_64
for compute-heavy work, and installing `bird2` + `frr` from apt
adds minutes of package setup alone. The heavier labs (BIRD, FRR,
kernel-route install, network namespaces) stay on the `interop`
job. The two smoke labs are enough to verify the daemon binary
actually exchanges BGP routes end-to-end on `riscv64gc`, not just
that it compiles - closing the gap between "the build is green"
and "the daemon works on this architecture."

`docs/INTEROP.md` (Where the labs run) gains a `riscv-native` row
and the surrounding paragraph is updated to explain the
deliberately small subset.

## [1.2.0] - minor: operational visibility, ROA listing, session operations

librouting 1.2.0 is a minor release: new public Rust API surface and
new runtime API / `lrctl` commands for operational visibility (issue
#52), ROA table listing (ROADMAP "lrctl roa list"), and fine-grained
session operations (issue #52 follow-up). The C ABI surface is
unchanged - the new types and methods are Rust-only; the `--api-socket`
line protocol additions are additive (new commands, no changes to
existing ones).

### Added

**BIRD-style operational visibility** (`feat`,
[issue #52](https://github.com/TES286-org/librouting/issues/52)). A new
`SessionStats` struct carried on every `SessionState` variant (BGP / OSPF /
Babel), surfaced through `SessionSummary.stats`: `established_at_ms`,
`last_transition_at_ms`, `state_transitions` (monotonic), `last_error` kind +
timestamp, and `last_keepalive_received_ms` (the "peer response speed" health
metric). A new `SessionErrorKind` enum (`None` / `NotificationReceived` /
`TransportClosed` / `HoldTimerExpired` / `ParseError` / `Manual` / `Other`)
classifies the most recent close cause.

The runtime API gains a BIRD-style `show ...` family that mirrors the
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

**Daemon-wide graceful drain shutdown** (`feat`,
[issue #53](https://github.com/TES286-org/librouting/issues/53)). A new shutdown
mode that minimises the network-wide update rate during a maintenance exit: stop
accepting new routes, withdraw the locally-originated routes at a rate-limited
pace, then exit when the queue is empty or the deadline elapses. Configured
through a new `[shutdown]` block (`mode = "immediate"` (default, historical) or
`mode = "drain"`, `drain_rate_per_sec = 50`, `drain_max_wait_secs = 600`) or the
equivalent `--shutdown-mode`, `--shutdown-drain-rate`,
`--shutdown-drain-max-wait` CLI flags. Triggered on a live daemon through `lrctl
shutdown drain` (or the runtime API `shutdown drain` command); `lrctl shutdown
status` polls the lifecycle (`running | draining | drained`); `lrctl shutdown
abort` cancels a drain in progress (best-effort - the worker notices on its next
iteration, mirroring the POSIX signal contract).

The drain is implemented as a state machine (`ShutdownController` in
`crates/lr-cli/src/shutdown.rs`) running on its own thread. A new
`DrainModeImportHook` (`crates/lr-policy/src/hooks.rs`) is installed
at the front of the import chain so every inbound UPDATE is dropped
while the drain is in progress - the "stop accepting new routes"
step. The worker then walks the Loc-RIB's static, originated and
aggregate routes, calling the existing `RouterInstance` withdrawal
APIs at the configured rate, then tears down every session with
`shutdown_session` (RFC 4486 section 4.1 Administrative Shutdown) before
flipping `running` to false. Three new methods on `RouterInstance`
expose the queue snapshots the worker needs:
`originated_keys()`, `aggregate_prefixes()` (alongside the existing
`static_routes()`). The C ABI surface is unchanged - the new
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
running -> draining -> drained transition through the real
`lr-daemon` binary, the immediate-mode refusal, the abort path,
and the standalone LDP engine's drain mode.

### Fixed

- **Cross-platform drain fix** (`fix`,
  [issue #53](https://github.com/TES286-org/librouting/issues/53)): Windows
  `Option<Arc>` clone, macOS `lo0` loopback interface name, Windows named-pipe
  `ERROR_NO_DATA` treated as EOF, drain-worker race closed by flipping
  `running=false` before `state=Drained`.
- **macOS/Windows dead-code fix** (`fix`,
  [issue #52](https://github.com/TES286-org/librouting/issues/52)): `parse_kb`
  gated on `target_os="linux"` to clear `dead_code` lint on macOS and Windows
  under `RUSTFLAGS=-D warnings`.
- **macOS socket path length** (`fix`): shortened `show roa` test
  temp dirs to fit macOS `SUN_LEN` (104 bytes).

## [1.1.1] - patch: metrics portability fix and source-file modularisation

librouting 1.1.1 is a patch release: a bug fix that makes the metrics endpoint
work on Windows
([issue #47](https://github.com/TES286-org/librouting/issues/47)) and a
no-API-change refactor that splits the workspace's largest source files into
per-protocol submodules
([issue #48](https://github.com/TES286-org/librouting/issues/48)). No public
Rust API or C ABI symbol changed shape, so the bump is patch per
[`docs/RELEASE-PLAN.md`](docs/RELEASE-PLAN.md) section 1.

### Changed

**Source-file modularisation** (`refactor`,
[issue #48](https://github.com/TES286-org/librouting/issues/48)). The largest
source files in the workspace had grown to the point where their inline test
modules dwarfed the production code - `instance.rs` was 12 951 lines with 4 600
of tests, `daemon.rs` was 7 621 lines with 924 of tests, and the same pattern
repeated across every protocol crate. The test modules are now sibling files
(`<name>_tests.rs`) included via `#[cfg(test)] #[path = "..."] mod NAME;`, so
the module hierarchy and every public path - the crate re-exports, the C ABI
header, the FFI surface - are unchanged. A file that needs to be read for its
production logic can now be read without scrolling past four thousand lines of
assertions first. Forty-six source files were split this way; the largest
production file, `instance/mod.rs`, was further broken into `instance/ospf.rs`,
`instance/babel.rs` and `instance/ospf_ops.rs` using Rust's
inherent-impl-in-any-module rule - no field visibility changes needed. Every one
of the 2 047 workspace tests still passes, and `cargo fmt`, `cargo clippy -- -D
warnings`, the C/C++/Go/Python binding tests, and the documentation linters are
clean.

### Fixed

**Metrics endpoint works on every supported target** (`fix(cli)`,
[issue #47](https://github.com/TES286-org/librouting/issues/47)). The
Prometheus `/metrics` HTTP server is a plain `std::net::TcpListener`
responder, so it never needed the `#[cfg(unix)]` guard that wrapped its
implementation - and the misleading "metrics endpoint requires Unix
domain socket support" error it returned on Windows was a bug, not an
intentional stance. The guard and the refusal module are gone; the
server now compiles and serves identically on Linux, the BSDs, macOS
and Windows. The daemon's process model (signals, privilege drop,
named-pipe API transport) keeps its own per-platform guards; the
metrics endpoint does not. The `daemon_metrics.rs` integration suite
loses its `#![cfg(unix)]` filter for the same reason - its tests use
only `std::net::TcpStream` and `Command`, both portable - and a new
in-crate test exercises `spawn` directly so a target without the
daemon binary still gets the regression signal.

## [1.1.0] - configuration and logging overhaul

librouting 1.1.0 ships the configuration and logging surface asked for
in [issue #46](https://github.com/TES286-org/librouting/issues/46):
categorised diagnostic logging, granular safety-net overrides, and
cross-filter reusable function definitions. All three are additive -
no public Rust API or C ABI symbol changed shape - so the bump is
minor per [`docs/RELEASE-PLAN.md`](docs/RELEASE-PLAN.md) section 1.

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
- `enabled: bool` - global kill switch.
- `as_loop_exceptions: Vec<Asn>` - ASNs exempt from the AS_PATH loop
  checks.
- `martian_exceptions: Vec<Prefix>` - prefixes that bypass the martian
  check (a route is exempt when its prefix is contained in any entry).
- `reject_martian_v4: bool` / `reject_martian_v6: bool` - per-AFI
  martian toggle.
The daemon applies the operator's `[safety]` config section to the
router's `SafetyNet` at startup.

**Cross-filter reusable function definitions** (`feat(policy)`). A new
`[[filter_function]]` config table (TOML) / `filter-function` block
(DSL) declares functions callable from every filter and from every
other shared function - the BIRD top-level `function` analogue. The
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
`[safety]`, and `[[filter_function]]` config sections are opt-in - a
1.0.0 config file loads and runs identically under 1.1.0.

## [1.0.0] - first stable release

librouting 1.0.0 is the first stable release. The public Rust API (Tier 1) and
the C ABI (Tier 2) enter their stability window: a breaking change to either is
a major-version bump, per [`docs/RELEASE-PLAN.md`](docs/RELEASE-PLAN.md) section
1 and section 4.1. The daemon flag and config surface (Tier 3) follows the
documented deprecation policy.

**Protocol coverage at parity with BIRD 2 and FRR 10** for everything in
scope - see [`docs/STATUS.md`](docs/STATUS.md) for the per-capability matrix
and [`docs/RFC_MAP.md`](docs/RFC_MAP.md) for the RFC-by-RFC table. BGP
(RFC 4271 + the extension family), OSPFv2/v3, Babel, LDP, BFD, BMP, MRT,
route flap damping, MPLS, SRv6, the RIB pipeline, the filter DSL, and the
OS integration backends (Linux / BSD / Windows) are all `yes`-status with
a test exercising them.

**Cross-vendor interop verified in CI** against BIRD 2 and FRR 10 in both
directions, plus the `lr parity-replay` wire-level harness - the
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
[`docs/RELEASE-PLAN.md`](docs/RELEASE-PLAN.md) section 4.4; open work is in
[`docs/ROADMAP.md`](docs/ROADMAP.md).

## [1.0.0-rc.6] - pre-1.0 conformance cleanup

The sixth release candidate closes the pre-1.0 freeze gaps catalogued in
issue #41: the BGP confederation AS_PATH handling that RFC 5065 mandates,
the `MaxPrefixAction::Restart` cooldown the daemon documented but never
enforced, the `[ospf] area` config-file counterpart of `--ospf-area`, and
the C-ABI error-code surface that overloaded `-5` between a dead
`AbiMismatch` and the SRv6 codec.

**Breaking changes (pre-1.0 minor bumps, allowed within the rc window):**

- **BGP confederation AS_PATH (RFC 5065).** Egress now prepends the local sub-AS
  as an `AS_CONFED_SEQUENCE` to a confederation-external peer (section 4.1(b)),
  strips `AS_CONFED_*` segments and substitutes the confederation identifier
  (section 4 / section 4.1(c)(1)) before the confederation boundary, and the
  ingress path rejects an `AS_PATH` carrying `AS_CONFED_*` from a peer that is
  not a member of the local confederation (section 5). `ConfederationConfig`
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
  (issue #41 section 5). Both write `cfg.ospf_area` through the shared
  `apply_ospf_key` dispatch.
- Corrected `RFC 8097` -> `RFC 8092` (Large Communities) citations in the
  FFI policy-objects doc comments copied into `include/lr_ffi.h`.

The C ABI surface grows additively (`LR_ERR_CODEC` macro, accessor doc
comment); `lr_abi_version()` stays at `2` (no symbol/signature change).
The `abi-freeze` baseline tag moves to `v1.0.0-rc.6`.

## [1.0.0-rc.5] - production interop hardening + static-route ABI

The fifth release candidate is the production-hardening wave: almost
two hundred fixes and tests landed between rc.4 and this cut, almost
all of them driven by real deployments peering lr with BIRD 2 and
babeld over real tunnels and real Windows hosts. The headline fixes
are a Babel metric model that matches babeld/BIRD exactly (the link
cost is added at reception, never announced), IPv4 routes carried on
the IPv6 multicast transport (the shape every reference peer actually
listens on), RFC 8966 section 4.5.2 omitted-octet prefix decompression,
section 3.5.5 retraction emission when the last route of a family vanishes,
and a Windows kernel-mirror skip that keeps the BGP listener
reachable when the operator blackholes the host's own IP. The public
surface grows additively: static routes (`Router::install_static_v4/
_v6` + withdrawals) ship through the Rust API, the C ABI (four new
`lr_router_*_static_*` symbols, `lr_abi_version()` 1 -> 2 - additive,
no existing symbol changed signature or semantics) and the Go,
Python and C++ bindings, all with lifecycle tests. 1987 tests pass
(was 1891 at rc.4); fmt + clippy `-D warnings` clean; the CI matrix
(Linux, macOS, Windows, BIRD + FRR interop, TCP-AO auth, MSRV,
coverage, cross-builds) and the Nightly (Miri, QEMU VM) are green on
this commit.

**Highlights since rc.4:**

- **Static routes through every embedding surface** -
  `Router::install_static_v4/_v6` / `uninstall_static_v4/_v6`
  (blackhole via NULL next hop, per-route metric + tag for
  redistribution pipes), the four-symbol C ABI addition with
  regenerated headers, and synced Go / Python / C++ bindings.
- **Babel metric parity with babeld + BIRD** - advertised metrics no
  longer double-count the announcing link; received Updates fold in
  the receiving session's cost; originated (redistributed) routes
  announce metric 0; until the peer's first IHU its Updates are not
  accepted (babeld parity).
- **IPv4-over-IPv6 babel transport** - v4 routes ride `ff02::1:6`
  with the interface's IPv4 address in a NextHop TLV (babeld shape),
  or RFC 9229 section 2.4 AE 4 on v6-only links with `extended_next_hop`.
- **RFC 8966 wire-correctness** - section 4.5.2 omitted-octet prefix
  compression reconstructed (BIRD's compressed Update trains decode
  byte-exactly now), section 3.5.5 retraction carried whenever the last
  route of a family vanishes (independently of the announce demand),
  wildcard retractions log their real reason, infeasible updates no
  longer displace feasible routes, and the route hold floor rose to
  30 s (section 3.2.5) to stop tunnel flapping.
- **Windows production hardening** - the source-bind suite
  (`IP_UNICAST_IF` pinning + retry), the bind-race fix, the
  Ctrl+C-shutdown FIB cleanup, the adapter-correct route
  installation (rc.4's wrong-adapter defect) and the static-blackhole
  / own-listener-IP skip that keeps the BGP listener reachable.
- **BGP session hygiene** - section 6.8 collision loss is a backoff signal
  (not a hammering loop), collision resolution for outbound-only
  peers with a listener, RFC 4724 retention follows silent deaths
  only (BIRD parity), graceful close sends Cease / Admin-Shutdown,
  and the kernel-mirror installs static routes with their true
  protocol origin.
- **Kernel FIB interaction** - connected-route replacements are
  refused (they used to break the link's own gateway resolution),
  every installed route is withdrawn on shutdown, duplicate
  `RouteInstalled` events for identical OSPF/Babel re-installs are
  suppressed, and the SRv6 `seg6local` encap type is 7 (not 6 - the
  kernel dispatched the nested payload to the BPF parser before).

### Fixed (Windows - BGP listener dark when a static blackhole covers own IP)

- **The kernel mirror now skips the blackhole install for prefixes the
  kernel already holds as connected (local-delivery) routes - typically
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
  to compete in the section 6.8 resolution). The mirror now detects the
  overlap via the FIB scan + interface enumeration and skips the
  kernel-side install with a `mirror: skipping blackhole install for
  <prefix> - kernel connected route covers it (own address)` log line.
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
  table 255) - without the interface enumeration the skip would never
  fire on Linux. Reproduces with the new
  `static_blackhole_for_own_listener_ip_skips_kernel_install` test in
  `daemon_collision.rs` and the `bgp_blackhole_own_ip.sh` BIRD
  interop.

### Fixed (Babel - production interop with BIRD/babeld)

- **Wildcard retractions now log "babel peer wildcard retraction"
  instead of the misleading "babel best-path displacement" fallback.**
  When a BIRD peer's BGP upstreams disconnect, BIRD's babel export
  filter (`export where source = RTS_BGP`) no longer has anything to
  export and BIRD sends a wildcard retraction (RFC 8966 section 4.6.9 - AE 0,
  metric 0xFFFF). The previous `apply_update` code flushed the route
  table on this signal but returned without setting
  `last_withdraw_reason`, so `handle_frame` fell back to the generic
  "best-path displacement" string. The operator (correctly) concluded
  the message was wrong: with one upstream, no "best-path election"
  can produce zero paths - the actual cause is an explicit peer-side
  retraction, not a local-decision displacement. The fix replaces the
  single `String` field with a structured `LastWithdraw { kind,
  first_prefix }` that distinguishes per-prefix retractions, wildcard
  retractions, and the local best-path displacement fallback. The
  count of affected routes comes from `delta.withdrawn.len()` at
  render time, so a 29-route retraction frame logs the count (not
  just the LAST prefix, as the previous overwrite-on-every-TLV
  behaviour did). Behaviour unchanged: routes still flush on wildcard
  retraction (RFC 8966 section 4.6.9 permits "MAY keep"; babeld clears; lr
  matches babeld). Only the diagnostic message changes.
- **Route metrics no longer double-count the link on every hop.**
  The advertised Update metric used to include the announcing
  interface's rxcost + RTT penalty, which every *receiver* then added
  again from its own link cost - the production symptom where BIRD
  displayed `metric 394` for lr-originated routes (192 announced +
  192 re-added) while every BIRD peer's route showed just its link
  cost. Babeld's `neighbour_cost` and BIRD's `babel_compute_metric`
  both add the link cost at *reception* (txcost learned from the
  peer's IHU + the measured-RTT penalty) and never put it in the
  announcement, so lr now does exactly that: Updates received over a
  session fold in that session's link cost, re-advertised Updates
  carry the full local metric unchanged, and originated
  (redistributed) routes are announced with metric 0 - babeld's
  redistribute-filter default and BIRD's `ea_babel_metric` default;
  the static protocol's `metric` stays a kernel/RIB property exactly
  as in BIRD, where the generic `metric` attribute never flows into
  `babel_metric`. Until the peer's first IHU arrives the txcost is
  infinite and its Updates are not accepted (babeld parity).
- **IPv4 routes are now announced on the IPv6 transport.** BIRD and
  babeld listen exclusively on `ff02::1:6` - v4 routes that only rode
  the v4 multicast transport (224.0.0.111) were invisible to every
  reference peer. A dual-stack interface now emits babeld's shape
  (a NextHop TLV with the interface's IPv4 address before the AE 1
  Updates); a v6-only link with `extended_next_hop` uses the
  RFC 9229 section 2.4 AE 4 (IPv4-via-IPv6) encoding. The previous
  AE 1-Update-after-AE 2-NextHop pairing made BIRD abort the whole
  datagram at the first Update ("Update must have next hop"),
  poisoning every route behind it in the same packet.
- **RFC 8966 section 4.5.2 omitted-octet prefix compression is now
  reconstructed.** BIRD compresses consecutive v6 Updates (Prefix
  flag + omitted count); lr learned corrupted prefixes (the in-band
  tail octets read as the head - `fd10:127:286:6::/64` became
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
  of starting at 0/1 - with a stable configured router-id, a restart
  made every previously-announced route stale at peers; recovery is
  the now-implemented Seqno-Request handshake (RFC 8966 section 3.2.6.2),
  and Route Requests get an immediate announcement.
- An Update without a preceding NextHop TLV resolves its next hop to
  the datagram sender (RFC 8966 section 3.5.3) instead of the local bind
  address - BIRD omits the v6 NextHop TLV for its own announcements.
- `--protocol babel` / `--protocol ospf` daemons now apply their
  `[[static]]` / `[[aggregate]]` / `[[redistribute]]` config like the
  multi-protocol supervisor; previously a standalone Babel daemon
  announced nothing at all.

### Fixed (SRv6 kernel route installation)

- **`seg6local` routes install again - the encap type is 7, not 6.**
  `LWTUNNEL_ENCAP_SEG6_LOCAL` is the 8th member of the kernel's uapi
  enum (`NONE, MPLS, IP, ILA, IP6, SEG6, BPF, SEG6_LOCAL, ...`); the
  constant carried 6, which is `LWTUNNEL_ENCAP_BPF`. The kernel
  therefore dispatched the nested `RTA_ENCAP` payload to the BPF
  parser, whose `LWT_BPF_IN` policy (attr 1 - the same number as
  `SEG6_LOCAL_ACTION`) rejected the 4-byte action payload with
  EINVAL (run 36153545939: every `End` install failed while
  iproute2's byte-identical save for the encap type succeeded). The
  fix is verified byte-for-byte: a new conformance test pins the
  full request against the bytes iproute2 itself sends for
  `ip route add ... encap seg6local action End dev lo table local`,
  captured off the wire with an sendmsg dump.
- **The `SEG6_LOCAL_*` parameter attributes ride the kernel's uapi
  numbers, and the ACTION carries the kernel's numbering - not
  IANA's.** Two further numbering conflation bugs surfaced behind
  the encap type: the parameter attributes were shifted three
  places off the kernel enum order (`NH4=2/NH6=3/IIF=4/OIF=5/
  TABLE=6` instead of the uapi's `TABLE=3/NH4=4/NH6=5/IIF=6/OIF=7`),
  and the ACTION payload embedded the *IANA* behavior value where
  the kernel expects its own `SEG6_LOCAL_ACTION_*` code (identical
  only for `End`; `End.X` is IANA 5 but kernel 2). Both are fixed by
  an explicit IANA->kernel translation table modelled on the
  kernel's `seg6_action_table` (net/ipv6/seg6_local.c), which also
  carries each action's required/tolerated parameter set - a route
  violating the contract (e.g. `End` with a stray `oif`, or `End.X`
  without its mandatory `nh6`) now fails locally with
  `Seg6RouteError::UnsupportedAction` naming the parameter, instead
  of a bare kernel `EINVAL` after the round trip. Behaviors the
  kernel's table does not implement (PSP/USP/USD flavors, the .Red
  variants, End.DT46's VRFTABLE contract, ...) are rejected the same
  way rather than mis-encoded. The kernel-gated suite gains an
  `End.X` + `nh6` install test, so the parameterised path is proven
  against the real parser, not just the byte pins.
- **`lr_srv6::Behavior` now carries the real IANA registry.** The
  enum's discriminants were a mis-remembered table: everything from
  13 on was shifted (it modelled `End.DX6=13` where the registry
  assigns `End.B6.Insert=13` ... `End.DT2M=24`, with the B6 family at
  13-15 and the DX/DT family at 16-24), `End.S`/`End.Un`/
  `End.X.PS`/`End.X.PSU`/`End.T.PS`/`End.T.PSU` were invented
  entries (the registry has no such assignments), and the
  PSP/USP/USD flavors were a flat `2/3/4` scheme where the registry
  assigns distinct values through 39. The rework models the 38
  RFC 8986 assignments exactly (1-24, 26-39; 25 is Reserved) and
  is verified against the live registry table line-by-line in a
  unit test. `from_wire` for unassigned values still returns
  `None` - the RFC 8986 section 4.19 "treat as End.Un" policy stays with
  the caller, where it belongs. BREAKING CHANGE for anyone matching
  the removed variants or depending on the wrong discriminants;
  the kernel bridge (`lr-osroute::seg6_route`) is the only in-tree
  consumer and now translates explicitly.
- **The SRH Routing Type is 4, not 43 - every encoded SRH was
  malformed and every decoded one rejected.** RFC 8754 section 2 assigns
  Routing Type 4 to Segment Routing (IANA's "IPv6 Routing Types"
  registry); 43 is the Next Header value of the Routing extension
  header *containing* the SRH (IPPROTO_ROUTING) - a different field
  at a different layer. The constant was 43, so `seg6_build_state`'s
  `seg6_validate_srh` (`srh->type != IPV6_SRCRT_TYPE_4`) rejected
  every `ip route add ... encap seg6` install with EINVAL (run
  36144067883 - surfaced only after the ENODEV fix let the request
  reach the SRH parser), and `Srh::decode` refused every SRH of real
  traffic. The SRH flags were at draft-era positions too: the O-flag
  is 0x20 (IANA "SRH Flags" registry, RFC 9259; Linux
  `SR6_FLAG1_OAM`), not 0x80, and the HMAC flag is 0x08 (Linux
  `SR6_FLAG1_HMAC`), not 0x40; the reserved-bit check now accepts the
  Linux uapi's four deployed positions (Protected/OAM/Alert/HMAC).
- **seg6/seg6local routes install into the kernel again - the request
  now carries the egress device.** Linux's `fib6_nh_init`
  (net/ipv6/route.c) refuses every IPv6 route that names neither an
  egress device (`RTA_OIF`) nor a gateway with `ENODEV`; there is no
  implicit device pick, which is why `ip route add ... encap seg6
  ...` always carries a `dev` and why FRR's `zclient_send_localsid`
  pins every local SID to a real interface. The seg6local request
  builder never emitted `RTA_OIF` at all (its `oif` builder only sets
  the End.X *action* parameter inside `RTA_ENCAP`), and the seg6
  encap builder only emitted it when the caller set one - so every
  install from the CI rootless netns died with `netlink error -19
  (unknown error)` (run 36136529031). `Seg6LocalRoute` gains a
  route-level `with_if_index` builder and both builders now document
  the requirement; the kernel-gated tests resolve the namespace's
  loopback via `if_nametoindex` (netns-aware) and bring it up first
  (newer kernels also refuse a down egress with `ENETDOWN`). The
  netlink errno mapping now names `ENODEV`, `EACCES`, `ENETDOWN` and
  `ENETUNREACH` instead of "unknown error".

### Fixed (Windows route-table suite - wedge root cause, back on every-push CI)

- **The sixteen-run Windows CI wedge is root-caused and fixed - the
  trigger was the WMI staging path, not netio.** The per-test job
  matrix of run 36228391549 (windows-fib-probe.yml) delivered the
  split the bundled suite never could: the two tests that staged
  their APIPA environment through PowerShell's `New-NetIPAddress` -
  `probe_next_hop_interface_resolution` and
  `explicit_oif_beats_fib_resolution` - are exactly the two that
  wedged their jobs to the ceiling, while the two tests that talk to
  netio directly (`CreateIpForwardEntry2`, `GetIpForwardTable2`,
  `GetBestRoute2`, `GetAdaptersAddresses` - the same call set as the
  always-green windows-interop job and its 60+ always-green interop
  runs) completed in 66-98 seconds. The WMI/NDIS provider path
  (`New-NetIPAddress` -> WmiPrvSE -> NDIS) is the one call shape that
  wedges the runner at the kernel level; every other API this suite
  touches was proven safe by that control group. The staging now
  rides netio's own unicast-address API
  (`CreateUnicastIpAddressEntry`/`DeleteUnicastIpAddressEntry`) -
  in-process, no child process, no WMI - replicating the staging
  contract exactly (a non-persistent manual address excluded from
  source selection, i.e. `-SkipAsSource $true` +
  `-PolicyStore ActiveStore` semantics).
- **The probe child runner no longer waits on a killed child
  indefinitely.** `run_bounded` called `child.kill()` followed by
  `child.wait()`; a child marked for death but wedged in an
  uninterruptible kernel call never signals its handle, so the
  `wait()` hung the test binary with it - the amplifier that turned
  one wedged WMI provider into a wedged whole CI step. The kill path
  now polls `try_wait()` within a bounded 3-second grace window and
  then abandons the survivor (its stdio is file-redirected and it
  holds no console, so nothing the harness waits on is shared with
  it), reporting the overrun through the existing budget-failure
  status. With the WMI spawn gone this is defense in depth, not the
  hang defense.
- **The suite is back on the every-push CI** (the windows-interop
  job). The `#[ignore]` gate stays - kernel-gated tests run where
  their environment exists (an elevated shell here; the Linux
  siblings run under `unshare -Urn` in the interop job) - but
  nothing is silently skipped on the runners any more: the
  environment-precondition "skips" (`no usable adapter`, `cannot
  stage`) are now hard failures, and `powershell()` is gone from the
  file entirely. The windows-fib-probe.yml evidence machine stays
  dispatch-only for future kernel-level audits (issue #29 closed).

### Fixed (Windows test harness - the CI infinite wait)

- **The windows_route_table suite no longer wedges whole CI jobs.**
  Two defects in the *test harness* (not the production backend)
  composed into the un-killable hang that stalled runs
  36125163593 / 36132336028 / 36136529031 until someone cancelled
  the job - the "ci reports an infinite wait" symptom:
  1. `powershell()` drained the child through **pipes** while
     polling `try_wait` and killing at a 60 s budget - but a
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
     blocked forever in `accept()` - the probe port stayed bound for
     the process's lifetime, so every measurement after the first
     in a probe run returned `listener-error` (silently degrading
     the whole matrix). The accept thread now polls a non-blocking
     listener under a shared stop flag with a hard self-limit, and
     the caller reaps it - bounded by construction, port freed
     within milliseconds.
  The timeout tower that grew around the wedge (detached payload +
  900 s watch loop + step ceilings raised above the payload's own
  wall) is dismantled: the harness is bounded by construction and
  the remaining per-test `timeout` calls are plain loud backstops,
  not the hang defense.
- **The wedge survived every layered fix - runs 362-365 falsified
  each theory in turn, and the final shape is pure PowerShell with
  detached launches.** The file-IO rework bounded the harness's own
  waits; run 362 (in-binary watchdog, timestamped transcripts,
  file-stdio) still wedged and established that GNU `timeout`'s
  SIGTERM is undeliverable to a native cargo.exe (Cygwin/MSYS signal
  emulation only reaches MSYS processes) - the wrapper waits forever,
  which is why every ceiling stacked around it never fired; run 363
  (bash-level `run_bounded`, file stdio, Windows-native `taskkill
  //F //T`) still wedged, establishing that a bash step spawning
  cargo is itself a hanging shape on these runners (PowerShell cargo
  steps and bash steps spawning leaf daemons are always-green);
  runs 364 and 365 (compile from PowerShell, the test binary run
  DIRECTLY from bash, console-less `CREATE_NO_WINDOW` grandchildren,
  `/dev/null` stdin, the kernel-mode in-binary watchdog and the
  taskkill backstop) STILL wedged - leaving exactly one mechanism
  standing: a process stuck in an UNINTERRUPTIBLE kernel call (wedged
  netio) is marked for death by `TerminateProcess` but never actually
  reaped, and everything that waits on its death - bash's `wait`, the
  runner's step timeout, the runner's step finalisation - hangs with
  it. Even the last workflow shape - pure PowerShell, detached
  launches, bounded `WaitForExit` budgets - wedged (run 366: the pwsh
  loop is provably bounded at 4 x 360 s, yet the step sat
  `in_progress` 37+ minutes; the script had finished, the RUNNER could
  not finalise around the limbo survivor). The conclusion: the
  kernel-level hang cannot be prevented or reaped from the workflow
  layer at all, and an every-push job cannot afford it. The suite
  therefore moved:
  - **Off the every-push job** - the windows-interop job keeps the
    three interop scripts (and its cache save finally happens again:
    the wedge was also starving it); the backend's unit tests keep
    running (and passing) in the Native (windows-2022) job.
  - **Into a wedge-tolerant evidence machine** - windows-fib-probe.yml
    is now a per-test JOB matrix with `fail-fast: false` and an
    `if: always()` transcript-commit step: a wedged test burns only
    its own job to the ceiling while the sibling jobs complete and
    COMMIT their transcripts to the dispatched ref. The last
    timestamped `PROBE|` line of a wedged test names the exact call
    site that hung - the data the kernel-level fix needs, which
    sixteen cancelled jobs never left behind. Each test still runs
    detached with bounded waits, and the binary's own defenses stay:
    the kernel-mode `TerminateProcess(GetCurrentProcess(), 70)`
    watchdog, timestamped `PROBE` lines, console-less
    (`CREATE_NO_WINDOW`) children.

### Fixed (BGP - section 6.8 collision loss and RFC 4724 retention scope)

- **Losing a connection collision no longer turns the connector into a
  1-second hammer.** When the peer holds a live session to a *dead*
  instance of us - the restart-during-a-link-flap case behind the
  rc.4 Windows RR loop - every fresh dial bounces off the peer's
  Established-protection rule with `Cease / Connection Collision
  Resolution` (RFC 4271 section 6.8, RFC 4486 subcode 7). The connector
  redialed ~1 s after every loss (the reconnect backoff reset on every
  successful TCP connect) and the churn guard required BOTH a latched
  loss AND a sibling session already in Established, which never
  happens while the peer's surviving session is the zombie: the loop
  ran until the peer's hold timer cleaned the corpse. Now the loss is
  latched precisely - both when our resolver closes the transport and
  when a Cease/7 arrives from the peer's resolver (the FSM records
  RFC 4486 subcode 7; embedders read it via
  `Router::take_collision_lost`) - the churn guard engages on the
  sibling being Established alone (FRR stops the doppelganger, BIRD
  idles the sibling dial), and the connector waits out the peer's hold
  window (clamped 10-120 s) before dialing again, resetting the
  exponential ladder only after a transport that actually reached
  Established (`Router::session_was_established`).
- **RFC 4724 retention no longer arms for sessions that were never
  established.** Teardown gated retention on the negotiated GR window
  alone, so every section 6.8 collision loser mid-handshake pinned a 120 s
  retention for a session that never had routes - visible in the
  production log as `session 3 entered graceful-restart retention`
  after every collision round, and short-circuiting the next
  teardown's Adj-RIB-In purge (the early-return treats an existing
  entry as "keep the original deadline"). Retention now requires the
  transport to have been Established (RFC 4724 section 2: it protects the
  routes a session actually learned).
- **Graceful shutdown sends `Cease / Administrative Shutdown`
  (RFC 4486 section 4.1 subcode 2) instead of a bare FIN.** `close_session`
  never queued the NOTIFICATION its own comment promised; peers now
  learn the session is going away deliberately and converge
  immediately instead of waiting out the hold timer.

### Fixed (daemon - Windows Ctrl+C leaves the kernel FIB dirty)

- **Ctrl+C (and console close / logoff / shutdown) now run the full
  graceful-shutdown path.** The non-Unix half of `signal` was an inert
  stub: the default console disposition terminated the process on the
  spot, so the session Cease, the RIB flush, and the kernel-route
  withdrawal never executed - every restart left the previous
  daemon's routes in the Windows table (the rc.4 production report:
  `--install-kernel-routes` routes surviving Ctrl+C, a silent
  blackhole until the next restart re-added only its own set). The
  daemon now installs a `SetConsoleCtrlHandler` handler: CTRL_C /
  CTRL_BREAK map to SIGINT, and CTRL_CLOSE / CTRL_LOGOFF /
  CTRL_SHUTDOWN map to SIGTERM with a bounded in-handler wait -
  Windows tears the process down the moment the handler returns, so
  the handler holds (<= 4 s) until `main` marks shutdown complete,
  which the ticker's final drain (BIRD `persist off` parity: everything
  this daemon installed is withdrawn) precedes. SIGINT/SIGTERM on Unix
  run the identical graceful path and are covered by the new
  `bgp_shutdown_cleanup.sh` interop test.

### Fixed (BGP - section 6.8 collision resolution with a listener)

- **Outbound-only peers no longer loop on `Cease / Connection
  Collision Resolution` when the daemon is also listening.** An
  outbound-only peer (only `remote` configured, no `address`)
  whose daemon had `listen_addr` set still received inbound
  connections from the same neighbour - `match_inbound_peer`
  falls back to the host of `remote` via `expected_peer_ip`. The
  inbound was dispatched onto the SAME `SessionHandle` as the
  outbound connector (no `handle_in` existed because the
  bidirectional gate was `is_outbound() && is_inbound()`), and
  `start_session`'s `peer.reset()` clobbered the outbound FSM
  mid-handshake. The router never saw two sessions in one
  `collision_group`, so it could not resolve the collision
  in-house; the remote's `Cease / Connection Collision Resolution`
  NOTIFICATION looped indefinitely - the production Windows RR-loop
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
  of `outbound` - surfaces the section 6.8 resolution in the
  operator-visible state so a misconfigured listener is obvious at
  startup.

### Fixed (kernel FIB interaction)

- **Linux blackhole routes are now actually withdrawn.** RTM_DELROUTE
  named `rtm_type=RTN_UNICAST`, but the kernel's IPv4 fib delete
  matcher compares the requested type against every candidate row - a
  unicast delete never matched an installed `RTN_BLACKHOLE`, failed
  with ESRCH, and the blackhole stayed in the kernel after the
  operator removed the static route (or shut the daemon down), keeping
  the FIB discarding traffic for a prefix that had just been
  un-configured. IPv6's fib6 ignores the type on delete, which is why
  only v4 exhibited it. The delete now sends the `RTN_UNSPEC`
  wildcard (what iproute2's plain `ip route del PREFIX` relies on) and
  maps the kernel's `-ESRCH` ack to success - redundant withdrawals
  are idempotent, matching the Windows backend's ERROR_NOT_FOUND
  handling. A new kernel-gated test suite (`route_kernel.rs`) proves
  the round trip against a live kernel for both families.
- **Windows blackhole routes install again - and discard instead of
  locally accepting.** The rc.4 form (a `127.0.0.1`/`::1` loopback
  *gateway*, the `route add ... 127.0.0.1` advice) is rejected by
  `CreateIpForwardEntry2` with `ERROR_INVALID_PARAMETER` (netio
  refuses loopback next hops), so every static blackhole failed to
  install in production. The form before that (zero next hop on the
  loopback *interface*) installed but was local delivery under the
  weak-host model - a daemon listening on 0.0.0.0 answered SYNs for
  the covered space (the "peer closed connection" retry storm). The
  backend now installs the Windows null-route convention: an on-link
  row on a real egress interface (the default-route owner, cached per
  family) - neighbour resolution for the covered destination fails
  and the traffic dies as host-unreachable. Unreachable-flavoured
  discard rather than Linux's silent `RTN_BLACKHOLE`, but nothing is
  forwarded and nothing loops, which is what an aggregate anchor
  needs. The full empirical matrix (modern + legacy IP Helper forms,
  measured connect/ICMP behaviour per form) is preserved as
  `windows_route_table.rs::fib_semantics_probe_matrix`.
- **Windows route withdrawals no longer delete foreign rows.** The
  backend keeps an install ledger - `(prefix, next hop, if index)`
  triples it created - and a withdrawal removes exactly those; only
  for a prefix the ledger never saw (fresh process cleaning a
  predecessor's routes) does it fall back to the protocol-tag sweep.
  A VPN's on-link route for the same prefix (WireGuard AllowedIPs
  rows are `MIB_IPPROTO_NETMGMT`, the same tag lr's statics use)
  previously died with the daemon's withdrawal.
- **Windows withdrawals match the row the stack actually stored.**
  `CreateIpForwardEntry2` normalises row shapes at create time: a
  next hop equal to the egress interface's own address (the BGP
  next-hop-self shape) is stored as the on-link form - `route print`
  shows "On-link" where a gateway was requested. The install ledger
  recorded the *requested* next hop, so a scoped withdrawal never
  matched the normalised table row and silently no-oped as an
  "idempotent success" while the route stayed live in the FIB (the
  "BGP kernel route survived peer teardown" failure). After every
  successful create the backend now reads the row back with the O(1)
  per-row getter (`GetIpForwardEntry2` - no table scan) and ledgers
  the *effective* next hop the stack holds.
- **Windows rows no longer inherit the initializer's `Loopback` flag.**
  `InitializeIpForwardEntry` leaves `MIB_IPFORWARD_ROW2.Loopback` TRUE
  on audited builds (the SDK documents no such default); a set flag is
  loopback delivery under the weak-host model - the local-accept trap
  the on-link blackhole idiom exists to close, still present on every
  row the backend installed. Both row builders now clear the flag
  explicitly and a unit test pins it for both families.
- **Windows routes learned over Babel egress the right interface.**
  The kernel mirror passed `oif 0` for every non-link-local next hop
  and let the OS resolve it; Windows' `GetBestRoute2` longest-prefix
  matched the v4-over-v6 Babel next hop (the AE 1 NextHop TLV - the
  peer's address on the tunnel) against an APIPA `169.254.0.0/16`
  connected route on an *unrelated* adapter, so every learned route
  egressed the wrong interface and the BGP sessions that depended on
  them looped on connect. The mirror now consults a next-hop egress
  registry fed by the protocol transports (the generalisation of the
  link-local v6 registry that already existed): the Babel transport
  registers the peer's addresses and every NextHop TLV value against
  the session's interface - babeld's `neigh->ifp` rule, exposed to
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
- The BGP "received End-of-RIB - synchronization complete" event now
  fires for every session, not only graceful-restart-retained ones.

### Changed (CI)

- **The full windows_route_table matrix runs on every push - the
  permanently-skipped manual probe is gone.** The ci.yml
  windows-interop step now runs all four `#[ignore]`d tests
  (fib_semantics_probe_matrix, probe_next_hop_interface_resolution,
  and the two assertive regressions), each in its own
  `timeout`-bounded cargo invocation; the transcript lines appear in
  the Actions log. The separate workflow_dispatch probe remains only
  as the on-demand way to commit the transcript to a disposable
  branch - no test is gated behind a manual dispatch anymore.
- **CI now exercises the kernel route-table backends on macOS and
  Windows.** A new `macos-interop` job runs `bgp_kernel_install.sh`
  under sudo against the BSD `route(4)` socket (previously
  cross-compile-only), and the Windows interop job runs the same
  script against the IP-Helper backend in the runner's Administrator
  shell. Both assert the learn -> install -> decide -> teardown chain
  against the real OS FIB.
- **The Windows route-table backend now has its own kernel-gated
  regression suite in CI** (`windows_route_table.rs`, Administrator
  shell): the blackhole install must discard (not locally accept) a
  connect into the covered space, and an explicit egress interface
  must beat `GetBestRoute2`'s longest-prefix resolution of an APIPA
  shape staged with `New-NetIPAddress` - both rc.4 production
  defects, asserted against the real netio.
- **The ip_forward transit phase runs in the regular CI job, not
  only the nightly VM.** `bgp_transit.sh` and `ospf.sh` gained a
  root-aware namespace mode (`unshare -n` as root, `unshare -Urn`
  rootless) and an `LR_REQUIRE_FORWARD=1` gate; the interop job now
  also runs both scripts under `sudo`, where phase 4 genuinely
  executes - and the BGP transit's forwarding is pcap-verified: the
  ICMP echo request is captured on BOTH of the transit router's
  interfaces (`pcap_sniff.py` gained an icmp filter mode;
  `pcap_icmp_check.py` decodes the captures) and the identical
  `(id, seq)` pair on ingress and egress is asserted - "r2 answered
  the ping itself" cannot produce that pair, only real forwarding
  can. A skip remains a failure under the gate, so the rootful job
  cannot silently lose the data plane.
- The interop job installs `libyang-tools`, so `yang.sh` (the RFC
  9647 YANG surface gate) runs instead of SKIPping.
- **The learn -> install -> forward contract is now verified for BGP on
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
  formatting step - both fully duplicated by the `lint` and
  `unit-tests` jobs on the same image.
- The SRv6 kernel interop tests run inside the rootless netns instead
  of bare on the runner: without CAP_NET_ADMIN every install died
  with EPERM and the `#[ignore]`d tests passed as vacuous SKIPs
  ("SKIP: add_seg6local_route returned EPERM"). The step now wraps
  the suite in `unshare -Urn` and enables `seg6_enabled` inside that
  netns (per-netns sysctl, rootless-writable - the same pattern the
  MPLS dataplane phase uses).
- The Windows FIB-semantics probe is a manual `workflow_dispatch`
  workflow (`windows-fib-probe.yml`) instead of a branch-gated job in
  the push pipeline: a job gated off main-line triggers shows up as
  permanently "skipped" on every run. The probe payload also runs
  detached with per-test `timeout` guards and the step prints the
  transcript itself - the runner cannot always reap cargo's process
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
- `crates/lr-osroute/tests/windows_route_table.rs` - the Windows
  sibling of `route_kernel.rs`: two assertive regressions (blackhole
  discard semantics, explicit-egress installation) plus the
  `fib_semantics_probe_matrix` research transcript (every plausible
  blackhole row form across the modern and legacy IP Helper APIs
  with measured connect/ICMP behaviour - the empirical basis for the
  idiom the backend now uses).
- `tests/interop/pcap_icmp_check.py` + `pcap_sniff.py` icmp mode -
  forwarding-proof packet capture for the transit interop tests.
- Daemon kernel-mirror unit tests pin the v4 egress pinning (a
  registered next hop installs with its interface; an unregistered
  one keeps kernel resolution) and the registry's overwrite/zero
  semantics.

_Embedder impact: the public surface grows one defaulted trait method
(`RouterInstance::babel_egress_nexthops`) - no breakage for existing
implementors; the C ABI, the daemon CLI flags and the config DSL are
untouched, so the Go/Python/C/C++ bindings need no regeneration. The
next release-event is the final `1.0.0` cut - see `docs/RELEASE-PLAN.md`
section 2.8 for the freeze criteria._

## [1.0.0-rc.4] - config DSL migration + filter VM hardening

The fourth release candidate ships the full configuration-DSL
migration (GitHub issue #18, Phases 0-4) and the filter-VM
performance + correctness work (GitHub issue #19, P6 + P7). The
public Rust API and the C ABI are unchanged since rc.3 - the
release adds a configuration frontend, positioned diagnostics and
VM internals; embedders need no code changes, but bindings
compiled against rc.4 pick up the filter-VM span fix automatically.

**Highlights since rc.3:**

- **Native `.lr` configuration DSL** - the daemon now accepts a
  declarative DSL alongside TOML, with `lr-daemon config to-dsl`
  converting any accepted config (TOML, BIRD, FRR, `.lr`) into the
  deterministic `.lr` form. Both frontends lower through one
  `apply_config_key` dispatch, so they share the exact fail-closed
  key schema and cannot drift. `templates/daemon.lr` ships as the
  fully-commented reference; TOML stays supported through 1.x
  (deprecated, planned removal in 2.x). See `docs/config_dsl_grammar.md`.
- **`lr-daemon config check`** - validate + report a config file
  without starting the daemon; exit 0 valid / 1 invalid / 2 usage.
- **Positioned filter diagnostics** - every token, AST node and
  error carries a byte `Span`; parse and evaluation errors point
  at the exact source location in both engines (interpreter + VM),
  with a rustc-style caret snippet rendered by the daemon and
  `lrctl filter compile`.
- **Filter VM instruction fusion (#19 P6)** - the canonical
  `if bgp.local_pref > 100` import-policy shape compiles to one
  `BranchFieldIntCmp` instruction; `vm_if_local_pref` ~66 -> ~28 ns
  (-57 %), `import_pipeline/realistic/10000` -6.5 %.
- **Filter VM lazy span read (#19 P7)** - the dispatch loop reads
  the source span lazily inside fallible arms; infallible arms pay
  zero span cost. Also fixes a latent bug where VM errors inside a
  user-function body indexed the outer filter's span table instead
  of the function's own.
- **RFC 8326 graceful session shutdown** - the
  `GRACEFUL_SHUTDOWN` community is honoured on receive (best-path
  step + import hook) and send (export hook with per-peer exempt),
  gated by `[bgp] graceful_shutdown` (default on).
- **OSPFv3 Extended-LSA + SRv6 End.X** - RFC 8362 reception +
  origination; RFC 9513 section 9.1 End.X + section 9.2 LAN End.X SIDs.
- **Multi-protocol daemon** (from rc.3, hardened in rc.4) - one
  `lr-daemon` process runs `bgp,ospf,babel` through a shared-router
  supervisor.
- **Interop** - 7 new BIRD/FRR interop labs (E-LSA, End.X, LAN
  End.X, RFC 8212 BIRD/FRR, multi-protocol, graceful-shutdown
  receive) wired into CI.

**Full changelog:** the Added / Fixed / Deprecated entries below
carry the per-feature detail.

### Added

- **Lazy span read in the filter VM dispatch loop (GitHub #19
  P7)** - the bytecode VM's `run_code` no longer reads the source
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
  `vm_large_community_set` shape (-0.60 % hit_last, -0.38 % miss,
  both p = 0.00); the other `filter_eval` shapes stay within noise.

### Fixed

- **VM errors inside a user-function body now carry the function's
  own source span** - a latent indexing bug in the filter VM. When
  `run_code` was called for a user-function body (`code = &f.code`),
  it still read `cf.span_at(ip)` - the *outer filter's* span table
  -- instead of the function's own `f.spans[ip]`. The outer table is
  parallel to `cf.code`, not to `f.code`, so an error at
  `f.code[ip]` read the wrong span (or `Span::default()` when `ip`
  exceeded the outer filter's code length). The lazy-span refactor
  threads `&f.spans` through `call_compiled_function` -> `run_code`,
  so the VM reads the function's own span at every `ip`. The fix is
  pinned by `vm_error_inside_user_function_carries_function_span`,
  which constructs a filter whose function body is longer than the
  outer filter body - the pre-fix path indexed past the end of
  `cf.spans` and returned `Span::default()`. No behaviour change for
  the happy path; errors now point at the right source.

### Added

- **The daemon runs natively on `.lr` everywhere (issue #18 Phase
  3)** - the DSL-first slice of the configuration migration.
  `templates/daemon.lr` ships as the fully-commented reference
  configuration: the same active configuration as
  `templates/daemon.toml`, documented with commented DSL examples for
  every optional feature, and pinned by golden tests to resolve to
  the identical IR as the TOML twin (both frontends, pre- and
  post-finalize; `config to-dsl` renders both byte-identically and
  the conversion is a fixpoint). SIGHUP / API reload now re-resolves
  the config dialect through the same shared parser the
  `--config-dialect` flag uses - a daemon running a `.lr` file
  previously kept its current configuration on reload with
  `unknown config dialect 'lr'`. README, `docs/lr-cli.md`, the
  recipes and the per-scenario examples show `.lr` syntax first; the
  TOML subset remains fully supported (deprecated through 1.x,
  planned for removal in 2.x - `config to-dsl` migrates). Two
  documentation claims the code disproved were corrected in passing
  (`[[networks]]` array tables are not a schema key; the OSPFv3 SRv6
  locator `behavior` is the RFC 9513 section 11 u16 code, End = 1). Also
  fixed: the `.lr` lexer panicked on multi-byte characters inside
  comments (char-boundary slice) - comments accept any UTF-8 text
  now.
- **Native `.lr` configuration DSL + `lr-daemon config to-dsl`
  converter (issue #18 Phase 2)** - the TOML->DSL migration's core
  slice. The daemon now accepts a declarative DSL
  (`docs/config_dsl_grammar.md`): blocks with identity arguments,
  typed key-value statements with whitelisted duration/scale unit
  suffixes (`hold_time 90s;`), verbatim filter bodies between braces
  (no string escaping - `filter in { if roa.state == ROA_UNKNOWN
  then accept; }`), and cycle-checked `include "peers.lr";` with
  per-file diagnostics. Both frontends lower through one
  `apply_config_key` dispatch, so `.lr` and TOML share the exact
  fail-closed key schema and cannot drift; `--config-dialect lr`
  forces the dialect and content detection recognizes lr-exclusive
  block headers. `lr-daemon config to-dsl <file>` converts any
  accepted config (TOML, BIRD, FRR, `.lr`) into a deterministic `.lr`
  program - fixed order, unset fields omitted - refusing rather than
  silently dropping anything unrepresentable (parse warnings, filter
  descriptions). Correctness is pinned by the IR-equality round-trip
  property: a kitchen-sink fixture covering every key of every
  section and the shipped template must survive
  `parse(TOML) -> to-dsl -> parse(lr)` byte-equal; 7 e2e tests cover
  the CLI. Also fixed: a TOML file whose first line is an assignment
  (`protocol = "bgp"`) was misdetected as BIRD.
- **Typed configuration IR + `lr-daemon config check` (issue #18
  Phase 1)** - the second slice of the TOML->DSL configuration
  migration. `DaemonConfig` is now the single typed IR: it derives
  `PartialEq`, so two parsed configurations are comparable for
  semantic equality - the golden property the DSL frontend will be
  validated against (a TOML config and its DSL translation are
  equivalent iff they produce equal IRs). Daemon startup, SIGHUP/API
  reload and the new validator all load through one
  `daemon_config::load_config_file` entry point, so a config `check`
  accepts is exactly a config a daemon accepts. `lr-daemon config
  check <file>` loads + finalizes the file without starting the
  daemon - template inheritance, cross-section name references and
  every other `finalize` invariant run at config-editing time - and
  prints the resolved view (dialect, protocol set, peers, networks,
  policy bank, babel/ospf/roa/redistribute counts, parse warnings);
  exit 0 valid / 1 invalid / 2 usage. IR-equality golden tests pin
  parse determinism, variant equivalence, the semantic peer ordering
  and the shipped template; 8 e2e tests cover the check paths.
- **Filter DSL source spans + positioned diagnostics (issue #18
  Phase 0)** - the foundation for the TOML->DSL configuration
  migration. Every token, AST node and error produced by the filter
  front end now carries a byte `Span` into the filter source, and the
  evaluator, bytecode VM, daemon and `lrctl` all surface it:
  - `lr_policy::filter::span` - `Span` (half-open byte range),
    `LineIndex` (offset -> 1-indexed line/col) and `render_snippet`
    (rustc-style caret diagnostic renderer).
  - Parse errors point at the exact offending token, including
    `UnknownFunctionCall`, which now names the unknown call's position
    instead of a generic `1:1`.
  - Evaluation errors (`UndefinedVar`, `AssignToUndefined`,
    `TypeMismatch`, ...) carry real positions in **both** engines -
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
- **RFC 8326 Graceful Session Shutdown - receive side and knobs**
  (ROADMAP-v3 D10.1 follow-up). The `GRACEFUL_SHUTDOWN` community
  (`0xFFFF:0000`) is now honoured on all three surfaces, gated by the
  global `[bgp] graceful_shutdown` knob (default on):
  - **section 4 best-path step** -
    `BestPathConfig::graceful_shutdown_least_preferred` (default
    true) adds a step
    right after the RFC 9494 LLGR_STALE check in `BestPath::compare`
    and `compare_multipath`: a route carrying the community loses to
    any untagged candidate; between two tagged candidates the normal
    tiebreakers apply. The step sits ahead of LOCAL_PREF because the
    comparator pins eBGP LOCAL_PREF at 100, so the section 4.1
    low-LOCAL_PREF policy alone could not de-preference an eBGP path
    against another eBGP path - FRR closes the same gap by forcing
    LOCAL_PREF to 0 on GS-tagged eBGP routes and comparing
    LOCAL_PREF unconditionally (`BGP_GSHUT_LOCAL_PREF`).
  - **section 4.1 receiver hook** -
    `lr_policy::hooks::GracefulShutdownImportHook` is the RFC's
    inbound policy as an
    `ImportHook`: an imported route carrying the community has its
    LOCAL_PREF lowered to the RECOMMENDED 0 (configurable via
    `with_low_local_pref`, default mirrors FRR's
    `BGP_GSHUT_LOCAL_PREF`), the community retained, so the
    de-preference also propagates to downstream iBGP speakers that
    do not implement section 4.
  - **Per-peer sender-side override** - `[[peer]] graceful_shutdown
    = false` exempts that neighbor's sessions from the section 3.1 export
    rewrite (`GracefulShutdownExportHook::with_exempt_sessions`).
    The receive-side honouring stays unconditional, mirroring FRR.
    `[bgp] graceful_shutdown = false` opts out of all three
    surfaces - the plain RFC 4271 decision process, with the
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
  branches with zero stack traffic - one cache-line fetch and zero
  `Vec::push`/`pop` instead of the unfused four-fetch/three-push/
  two-pop sequence. The pattern is the canonical import-policy shape
  (`if bgp.local_pref > 100 then accept; reject;`) and the
  `#19`-documented VM hotspot: `vm_if_local_pref` drops from ~66 ns
  to ~28 ns (-57 %, 2.3x) on the bench machine; the
  `import_pipeline/realistic/10000` end-to-end pipeline drops from
  ~12.27 ms to ~11.47 ms (-6.5 %). The fusion pass is conservative
  -- it only fires for the four integer-typed fields
  (`BgpLocalPref`/`BgpMed`/`BgpOrigin`/`Source`), only for the six
  comparison ops (`Eq`/`Ne`/`Lt`/`Le`/`Gt`/`Ge`), and refuses to
  fuse when any external jump lands inside the four-instruction
  pattern. The existing equivalence tables in
  `crates/lr-policy/src/filter/eval.rs` pin verdict + route-state
  equality between the fused and unfused VM dispatch.
- OSPFv3 SRv6 LAN End.X SID origination - RFC 9513 section 9.2 over RFC 8362
  (ROADMAP-v3 D13 slice 4).
  - **`[[ospf.interface]] srv6_end_x_lan`** - the broadcast form: an
    at-most-/96 IPv6 prefix inside an `[[ospf.srv6_locator]]`
    (broadcast-only, fail-closed). Each Full BDR/DR-Other neighbor `R`
    derives one section 9.2 LAN End.X SID as `base | R` - the Router-ID fills
    the low 32 bits, so the mapping is deterministic, collision-free
    and provably inside the locator. On broadcast segments the
    existing `srv6_end_x` knob now covers the section 9.1 DR adjacency.
    Both forms ride the transit Router-Link TLV's sub-TLV region of
    the E-Router-LSA (topology carrier under `extended_lsas`,
    sparse-mode companion under legacy mode) and surface on the
    runtime API `status` as `srv6-endx` lines (`lan` marker on the
    section 9.2 projections).
  - **`tests/interop/ospf6_e_lsa_endx_lan.sh`** - a three-router
    bridge broadcast segment: the DR projects the plain section 9.1 SID, the
    BDR the derived section 9.2 LAN SID, the originator self-projects both,
    and all six adjacencies reach Full.

### Deprecated

- **The TOML configuration dialect is deprecated (issue #18 Phase
  4)** - the window the DSL-first migration promised. TOML stays
  fully supported through the 1.x release series and is planned for
  removal in 2.0; `lr-daemon config to-dsl daemon.toml > daemon.lr`
  converts existing files (deterministic, refuses unrepresentable
  input rather than silently dropping it). Every surface that loads
  a config for a running daemon now announces the window when the
  resolved dialect is TOML: daemon startup (`config deprecation: ...`
  on stderr), SIGHUP / API `reload` (`reload: config deprecation: ...`
  through the same channel as its parse warnings) and `config check`
  (a `deprecation:` line in the resolved-view report). The notice is
  a policy announcement, not a parse warning - it does not join
  `DaemonConfig::warnings` and `config to-dsl` stays silent about it
  (the converter is the migration path itself, and its stderr
  belongs to scripts).

### Fixed

- Inline comments in the daemon TOML subset parser. TOML allows a
  `#` comment after any value, but `parse_toml_subset` only skipped
  whole-line comments, so `entry = 20      # ...` - present in the
  shipped `templates/daemon.toml` itself - failed to parse as a bad
  entry and `lr-daemon --config templates/daemon.toml` rejected the
  template. Inline comments are now stripped with a quoted-string
  -aware scanner: hashes inside values (`md5_key = "a#b"`, filter
  bodies) stay data, and a `\` escape does not close the string.
- OSPF DD/LSR packets are now unicast at the peer's address on broadcast
  segments (RFC 2328 section 8.1 via RFC 5340 section 4.2), in both the v2 and
  v3 daemons. Previously every session packet was multicast to AllSPFRouters,
  which deadlocked the DBD exchange nondeterministically on segments with three
  or more speakers: the DR's two independent sequence-numbered conversations
  interleaved inside each DR-Other's single session with it. Two-router segments
  were unaffected (all prior labs are two-router). The v3 OSPFv3 pseudo-header
  checksum is finalized for the actual unicast destination.
- An OSPF adjacency demoted Full -> 2-Way (the section 10.4 gate closing on
  an election change) now schedules Router-LSA re-origination
  immediately; previously the stale link lingered until the section 14.1
  refresh (30 minutes).

### Added

- OSPFv3 Extended LSAs - RFC 8362 (ROADMAP-v3 D13 slices 1-2).
  - **`lr_ospf::lsa::e_v3`** - the eight TLV-bodied E-LSA codecs:
    E-Router 0xA021 (function code 33), E-Network 0xA022,
    E-Inter-Area-Prefix 0xA023, E-Inter-Area-Router 0xA024,
    E-AS-External 0xC025 (AS flooding scope), E-Type-7 0xA027,
    E-Link 0x8028 (link scope) and E-Intra-Area-Prefix 0xA029
    (function code 38 stays unallocated). RFC 3630 TLV framing
    (4-octet padded, padding not counted in Length), the section 3 top-level
    TLV set (Router-Link, Attached-Routers, the prefix TLVs, the
    link-local address TLVs) and the External-Prefix sub-TLVs; the section 5
    malformed rules decode to `None` (refused install/ack/flood);
    unknown TLV types skipped; duplicate single-instance TLVs keep the
    first. Origination helpers for all eight shapes.
  - **Extended-LSA reception** - `run_spf_v3_extended`,
    `summary_routes_v3_extended` and `external_routes_v3_extended`:
    a speaker's E-Router/E-Network/E-Link/E-Intra-Area-Prefix LSA
    overrides its legacy counterpart (first E-instance per router
    wins), and the E inter-area/external forms contribute alongside
    the legacy ones. The receiver decides the mode (RFC 8362 section 6.1/section 6.2
    -- no wire capability negotiation exists): the legacy
    `run_spf_v3` path is byte-identical and never uses E-LSAs for the
    calculation, though they are still stored and re-flooded.
  - **`DefaultRouter::set_ospf_v3_extended_lsas`** - the
    `ExtendedLSASupport` knob (RFC 8362 Appendix A) driving the
    extended calculators; daemon surface `[ospf] extended_lsas` /
    `--ospf-extended-lsas`, OSPFv3-only and fail-closed under v2.
  - **Daemon origination** - with the knob on, the v3 daemon
    originates the E-Router/E-Network/E-Link/E-IAP forms instead of
    the legacy shapes (per-LSA sequence floors preserved, MaxAge flush
    paths switched symmetrically). ABR/ASBR origination stays legacy
    (RFC 8362 section 6.1 migrates areas individually - every receiver
    interops).
  - No reference implementation originates E-LSAs (verified: FRR
    10.3+ and BIRD 2.17 have none), so acceptance is RFC-figure-pinned
    unit tests plus `tests/interop/ospf6_e_lsa.sh` - the two-daemon
    lab where `extended_lsas = true` makes legacy origination
    impossible, so adjacency + route convergence + link-local next
    hops + MaxAge withdrawal prove the E-LSA path end to end.

- SRv6 adjacency SIDs - RFC 9513 section 9 over RFC 8362 (ROADMAP-v3 D13
  slice 3).
  - **`lr_ospf::lsa::srv6`** - the End.X SID sub-TLV (section 9.1, registry
    type 31) and LAN End.X SID sub-TLV (section 9.2, type 32) codecs riding
    the E-Router-Link TLV's sub-TLV region, with the section 10 SID Structure
    as registry type 30 (at most once per parent, lengths summing to
    <= 128 bits); `walk_end_x_sub_tlvs` / `walk_lan_end_x_sub_tlvs`.
  - **`lr_ospf::srv6db::Srv6EndXSid`** - the projection from
    E-Router-LSA links, gated on section 9 locator containment + algorithm
    match of the same router; multiple instances preserved (the same
    SID may serve several links; a link may carry several SIDs).
  - **`[[ospf.interface]] srv6_end_x`** - per-interface End.X SID
    origination (IPv6, fail-closed inside a configured
    `[[ospf.srv6_locator]]` prefix, p2p-only): under `extended_lsas`
    the sub-TLV rides the topology E-Router-LSA; under legacy mode a
    complete sparse-mode companion E-Router-LSA (RFC 8362 section 6.2)
    carries it alongside the legacy topology. The projections surface
    on the daemon runtime API `status` as `srv6-endx` lines.
    `tests/interop/ospf6_e_lsa_endx.sh` pins adjacency + legacy-route
    neutrality + both projections.

- Per-session BGP UPDATE counters + filter-eval latency histograms
  on the Prometheus `/metrics` endpoint (ROADMAP-v3 D12.4).
  - **`lr_bgp::PeerMessageStats`** - FRR `show bgp neighbor`
    "Message statistics" parity on `BgpPeer`: OPEN / UPDATE /
    NOTIFICATION / KEEPALIVE / ROUTE-REFRESH counters per
    direction, counted at the wire boundary (every encoded
    outbound message books as sent through the new single
    `send_msg()` choke point; every decoded inbound message books
    as received in `feed_bytes`). Monotonic across session
    re-establishment - `reset()` leaves the counters untouched
    (per-neighbor semantics, surviving flaps like FRR). Exposed
    via `BgpPeer::message_stats()`.
  - **`SessionSummary::updates_received` / `updates_sent`** -
    the UPDATE counters surfaced through
    `DefaultRouter::session_summaries()` (0 for OSPF/Babel), the
    daemon runtime API `sessions` command (new `updates-rx=` /
    `updates-tx=` fields) and the FFI
    `lr_router_sessions_dump` text - additive `key=value` fields,
    existing parsers keep working.
  - **`lr_bgp_updates_total{session,peer,direction}`** - new
    Prometheus counter: per-session UPDATE counters labelled with
    the configured peer name/address (bidirectional peers get an
    `(inbound)` suffix on the RFC 4271 section 6.8 collision challenger).
  - **`lr_filter_eval_duration_seconds{direction,filter}`** - new
    Prometheus histogram: import/export filter DSL evaluation
    latency, one series per (direction, filter name) including the
    internal `__roa_validate` filter (ROA-validation cost is
    separable from user policy). Fixed 16 buckets (100 ns ... 10 ms
    + implicit `+Inf`), recorded through relaxed atomics - no
    locks on the per-route path. Recording and rendering are gated
    on the metrics endpoint being configured, so the filter hot
    path pays the two `Instant::now()` calls only while someone
    can scrape.

- Attribute fast paths for the filter DSL hot path (GitHub #19 P3):
  two new `Attributes` methods (`get_u32_be`, `get_u8`) read
  fixed-width integer attributes in place - no `Vec<u8>` clone, no
  intermediate `&[u8]` slice beyond the `BTreeMap` lookup. The
  production `FilterContext` accessors (`lr_policy::bgp::local_pref`,
  `med`, new `origin`) now use these methods, and the `vm_if_local_pref`
  bench's `BenchCtx` updated to match so the bench reflects the
  production fast path (the previous bench `attr()` helper cloned the
  `Vec<u8>` for every attribute read - a bench artifact that hid the
  real production cost).
  - **`Attributes::get_u32_be(tag) -> Option<u32>`** - reads a 4-byte
    big-endian u32 directly off the stored slice. Returns `None` when
    the tag is absent or the value is not exactly 4 bytes (a length
    mismatch indicates a malformed attribute; the caller's
    `unwrap_or(0)` default applies).
  - **`Attributes::get_u8(tag) -> Option<u8>`** - reads a 1-byte u8.
    Returns `None` when the tag is absent or the value is empty.
  - **`lr_policy::bgp::origin(route) -> Option<u8>`** - new function
    surfacing the route's ORIGIN attribute (RFC 4271 section 4.2.1: 0=IGP,
    1=EGP, 2=INCOMPLETE). `DaemonFilterContext::bgp_origin` now reads
    the attribute from the route (previously hardcoded `Some(0)` -
    IGP, the BIRD `f_new` default for locally originated routes). The
    default is preserved: `origin(route).unwrap_or(0)`.
  - **`lr_policy::bgp::local_pref` / `med`** - updated to use
    `get_u32_be` (the previous `attr_bytes(route, TAG).and_then(|b|
    b.try_into().ok().map(u32::from_be_bytes))` was already
    zero-clone, but `get_u32_be` fuses the lookup + conversion into
    one call so the compiler can inline the whole read).
  - **Bench delta** (criterion, `--baseline p2`, `--quick`):
    - `vm_if_local_pref`: 83.5 -> 66.4 ns (**-21 %**) - the headline
      P3 target. `if bgp.local_pref > 100` is the canonical import
      policy shape; the win is the BTreeMap lookup + `Vec` clone the
      bench's `attr()` helper paid (the production path was already
      zero-clone, but the bench now matches production).
    - `vm_complex_chain`: 224 -> 207 ns (**-8 %**) - reads LOCAL_PREF
      and MED.
    - `vm_user_functions`: 437 -> 409 ns (**-8 %**) - the `tag_customer`
      function writes LOCAL_PREF.
    - `import_pipeline/realistic/1000`: -5.4 %; `trivial/1000`:
      -4.2 % (statistically significant). No bench regresses.
  - **2 new tests** in `crates/lr-policy/src/bgp.rs` pin the
    `get_u32_be`/`get_u8` round-trips (LOCAL_PREF/MED/ORIGIN) and the
    edge cases (absent attribute, wrong-length value). 1703 tests
    pass total (was 1701, +2).
  - **No API break** - `get_u32_be`/`get_u8` are additive methods on
    `Attributes`; `origin` is a new public function. No FFI/binding
    updates needed.
- User-function call index resolution for the filter DSL bytecode
  (GitHub #19 P2): `Expr::Call { name, .. }` resolves to a new
  `Instr::CallFn { idx, argc }` instruction at compile time when
  `name` is a user-defined function, eliminating the `BTreeMap`
  lookup per call that `Instr::Call { name, .. }` previously paid.
  Built-in calls (`len`, `count`, `delete`, `filter`, `empty`,
  `first`, `last`) keep `Instr::Call { name, argc }` - the parser's
  `validate_calls` pass already guarantees every call name is a user
  function or a built-in, so the resolution is total.
  - **`CompiledFilter`** - `functions` changed from
    `BTreeMap<String, CompiledFunction>` to `Vec<CompiledFunction>`
    (indexed by `CallFn`), plus a new `function_index:
    BTreeMap<String, usize>` map (name -> index). The VM's `CallFn`
    handler does `cf.functions[idx]` - a direct `Vec` index, no
    hash + string comparison. **BREAKING CHANGE** for embedders that
    access `CompiledFilter.functions` directly (the field type
    changed from a map to a vec); use `function_index` for name-based
    lookup. No FFI/binding updates needed - `CompiledFilter` is
    opaque across the FFI boundary.
  - **Bench delta** (criterion, `--baseline p5`, `--quick`):
    `vm_user_functions` improved **-1.25 %** (437 -> 430 ns,
    p = 0.05). The `user_functions` bench calls 2 user functions
    per eval; the win is the 2 BTreeMap lookups eliminated. No
    other bench regresses - all existing shapes are within +/-1 % of
    P5 (noise). The `import_pipeline` bench is also unchanged.
  - **Equivalence preserved** - the 27x4 policy table, the
    bench-shapes table, and the prefix-trie differential table in
    `crates/lr-policy/src/filter/eval.rs` all pass unchanged. 2 new
    tests pin the P2 contract: `p2_user_function_calls_resolve_to_callfn`
    (verifies `CallFn` is emitted for user functions, `Call` for
    built-ins) and `p2_callfn_matches_interpreter_on_user_functions`
    (verifies `CallFn` produces identical verdicts + route state
    vs the tree-walking interpreter across 4 filter sources x 3
    routes).
  - **What is NOT in P2.** Variable slot resolution (`LoadSlot`/
    `StoreSlot`/`AssignSlot` + frame-based scope management) was
    prototyped and benchmarked but not landed - the frame/scope
    double-write and the `Evaluator` allocation overhead regressed
    `vm_simple_accept` by +10 % and `vm_const_fold` by +29 %. The
    slot-resolution work is deferred until a bench with a hot
    variable-intensive filter (100+ `let`/`LoadVar` per eval) exists
    to amortise the fixed overhead, or until P3 (attribute fast
    paths) makes the frame pay for itself by eliminating the
    `Value` clone on attribute reads. P3 remains the highest-
    leverage remaining lever - it would eliminate the `Value` clone
    the `if_local_pref` bench (81.5 ns) pays on every attribute
    read.
- Peephole optimisation pass for the filter DSL bytecode (GitHub
  #19 P5): a new `crates/lr-policy/src/filter/peephole.rs` module
  runs three passes inside `bytecode::compile` after the
  AST-to-bytecode compiler emits the instruction stream.
  - **Constant propagation + literal folding** - a forward pass
    tracks `let`-bound constants in a `HashMap<String, Value>` and
    rewrites `LoadVar(name)` to `Push(v)` when `name` is a known
    constant. `Push(L1); Push(L2); Bin(Op)` triples fold to a
    single `Push(folded)` when both are literals and the fold
    cannot error (the pass refuses to fold division by zero,
    arithmetic overflow, and bad shift amounts - those errors must
    surface at runtime exactly as the unoptimised code surfaces
    them). `Push(Bool(b)); Not` and `Push(Int(n)); Neg` fold the
    same way. The constant map is invalidated at every control-flow
    join (`Jump`, `JumpIfFalse`, `JumpIfTrue`, `PushScope`,
    `PopScope`) and every side-effecting instruction (`Call`,
    `Method`, `EvalTree`, `AssignField`, `AppendField`, `Defined`,
    `AssignVar`) so the analysis is a single forward walk, not a
    full data-flow fixpoint.
  - **Dead-branch elimination** - after folding produces
    `Push(Bool(c)); JumpIfFalse(X)` or `Push(Bool(c));
    JumpIfTrue(X)`, the branch direction is known at compile time.
    `Push(Bool(true)); JumpIfFalse(X)` always falls through (drop
    both); `Push(Bool(false)); JumpIfFalse(X)` always jumps
    (replace with `Jump(X)`). The pass is only applied when the
    `JumpIfFalse`/`JumpIfTrue` is NOT a jump target from elsewhere
    -- the `&&`/`||` short-circuit compilation emits `Jump(Le)`
    that targets the `JumpIfFalse` directly, so eliminating the
    branch in that case would change the stack state seen by the
    jump.
  - **Jump threading** - `Jump(X)` where `code[X]` is `Jump(Y)`
    is rewritten to `Jump(Y)`; same for `JumpIfFalse(X)` and
    `JumpIfTrue(X)` when `code[X]` is an unconditional `Jump`.
    Conditional-jump-to-conditional-jump is NOT threaded (the
    target conditional pops a stack value). Threads through chains
    of unconditional jumps until a fixed point per instruction.
  - **Jump-target safety** - both the fold and dead-branch passes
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
    reject;`) measures the win - the tree-walk interpreter runs
    the unoptimised 12-instruction stream at 160 ns, the bytecode
    VM runs the peephole-optimised 6-instruction stream at
    119.5 ns, a **-25 % (1.34x)** speedup. The existing six bench
    shapes are all within +/-2 % of P4 (noise) - the pass is a
    no-op on filters without foldable constants.
  - **Equivalence preserved** - the 27x4 policy table, the
    bench-shapes table, and the prefix-trie differential table in
    `crates/lr-policy/src/filter/eval.rs` all pass unchanged. 14
    new unit tests in `peephole.rs` pin the pass's golden output
    (folds, no-fold error cases, jump threading, self-loop safety,
    jump-target invalidation, no-op on dynamic filters).
  - **API additions** - `Instr`, `MatchItem`, `MatchRhs`,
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
  `lr-bgp::roa_trie` (ROADMAP-v3 D8.4) - the same flat-arena node
  layout, the same high-aligned `u128` key encoding, the same
  two-family root layout, the same covering-walk divergence
  rule - but stores `(ge, le)` range constraints instead of ROA
  entry indices. A new `MatchRhs::PrefixSet { trie, others }`
  variant is emitted by the compiler when the set contains at
  least one `MatchItem::PrefixSet`; non-prefix items (values,
  dynamic exprs) stay in `others` for a linear scan. Pure value
  sets keep `MatchRhs::Set` - no regression for sets the trie
  cannot help. Single-prefix patterns (`net ~ 10.0.0.0/8`) now
  also go through the trie (a one-node trie is cheaper than the
  one-element `Vec`).
  - Bench delta (criterion, `--baseline p0`): `vm_large_prefix_set`
    goes from 291 ns to 87.6 ns on `hit_last` (-70 %, 3.3x faster)
    and from 191 ns to 58.3 ns on `miss` (-69 %, 3.3x faster) -
    the biggest actionable win the P0 baseline surfaced. The
    import-pipeline bench shows the win compounding at scale:
    `realistic/10000` -8.8 %, `trivial/10000` -10.4 %,
    `realistic/1000` -5.3 %, `trivial/1000` -5.9 %. No shape
    regresses; the other VM shapes (`simple_accept`,
    `if_local_pref`, `complex_chain`, `large_community_set`,
    `user_functions`) are all within +/-1 % of P0 (noise).
  - Engine equivalence: a new test
    `prefix_trie_matches_linear_scan_across_set_shapes` in
    `crates/lr-policy/src/filter/eval.rs` pins the trie ==
    linear-scan contract across five set shapes (plain /32s,
    `ge`/`le` ranges, IPv6, mixed prefix + value, overlapping
    ranges) and a hit/miss/longer/shorter/wrong-family query
    matrix. The existing 27x4 equivalence table and the
    bench-shapes table run verbatim against both `MatchRhs::Set`
    and `MatchRhs::PrefixSet`.
  - P1 (compact instruction encoding, `Instr { op, a: u32, b: u32 }`
    = 12 bytes) was attempted and reverted. The A/B bench showed
    a 2-10 % regression across every VM shape: the side-table
    indirection (one `Vec` lookup per dispatch) exceeded the
    cache-density win on the bench sizes (the existing benches
    exercise filters with <= 10 instructions, where the whole
    instruction stream fits in 1-2 cache lines either way). The
    process guardrail ("every optimisation lands with a bench
    delta attached, not an argument") was honoured - the P1
    regression was measured, not argued, and the change was not
    landed. The instruction-encoding work is deferred until a
    bench with a 1000+ instruction filter exists, or until P2/P5
    work makes the compact encoding pay for itself.
- DSL performance baseline benches (GitHub #19 P0): two new
  criterion benches in `crates/lr-policy/benches/` give the filter
  DSL and the daemon import pipeline a measurable perf baseline
  before the P1-P5 optimisation work begins.
  - `filter_eval.rs` grows from three shapes to six: the original
    `simple_accept` / `if_local_pref` / `complex_chain` are
    preserved verbatim (historical regression baselines keep
    working), and three new shapes exercise the realistic-load
    surface the issue comment calls out - `large_prefix_set`
    (100-entry `net ~ [...]`, measured on `hit_last` and `miss`
    positions), `large_community_set` (10-entry
    `bgp.communities ~ [...]`, same two positions) and
    `user_functions` (a two-call chain - classify + tag - that
    exercises the VM's call-dispatch overhead). Every shape runs
    under both engines: the tree-walking interpreter (`evaluate`)
    stays the semantic oracle; the bytecode VM
    (`bytecode::execute`) is the hot path the daemon runs per
    route after `daemon_policy::build_filters` precompiles every
    `[[filter]]` at startup.
  - `import_pipeline.rs` is the new daemon-level bench. For each
    route it runs the import path the daemon actually runs -
    bytecode eval -> Adj-RIB-In install -> Loc-RIB install - at
    three scales (100 / 1 000 / 10 000 routes) and under two
    filter shapes (`trivial` and `realistic`). The bench lives in
    `lr-policy` (DSL eval is the dominant component) and pulls
    `lr-rib` as a dev-dependency (no cycle - `lr-rib` does not
    depend on `lr-policy`). The bench is shaped to outlive the
    #18 config-format migration: the filter body is a string
    literal, not a config fragment, so the bench can be reused
    unchanged after the TOML->DSL migration lands.
  - Baseline numbers (criterion, `--quick`): the VM is at parity
    with the interpreter on the original three shapes - `if_local_pref`
    is where the VM still loses (+19 %), confirming the P1
    instruction-encoding hypothesis. The new shapes expose where
    the VM wins and loses today: `large_prefix_set` VM is 22-35 %
    *slower* than the tree walk (the linear `MatchRhs::Set` scan
    that P4 prefix-trie targets), `large_community_set` VM is
    43-45 % faster, `user_functions` VM is 64 % faster (the P2
    slot-resolution lever - call dispatch is the tree walker's
    worst case). The import-pipeline bench shows the per-route
    cost the daemon pays: ~570 ns / route at 100 routes,
    ~1.18 us / route at 10 000 routes (BTreeMap log factor). These
    numbers are the P1-P5 deltas will be measured against.
  - Engine equivalence is load-bearing: a new test
    `vm_matches_interpreter_on_bench_shapes` in
    `crates/lr-policy/src/filter/eval.rs` pins the VM ==
    interpreter contract on the bench-sized shapes (100-entry
    prefix set, 10-entry community set, two-call user-function
    chain) across a six-route matrix. The 27x4 equivalence
    table is preserved unchanged; the new test is additive.
- RFC 8212 interop tests (ROADMAP-v3 D10.6): two end-to-end
  interop scripts verify lr-daemon's default RFC 8212 eBGP policy
  against real BIRD 2 and FRR bgpd. `tests/interop/rfc8212_bird.sh`
  and `tests/interop/rfc8212_frr.sh` each run two phases: Phase 1
  (default mode, no explicit policy) asserts the session reaches
  Established but BIRD/FRR does NOT learn lr-daemon's route and
  lr-daemon does NOT install BIRD/FRR's route - the RFC 8212
  import-deny and export-deny are both exercised; Phase 2 (explicit
  permit-all route-maps) asserts the route flows both directions,
  confirming the RFC-intended escape hatch. The startup warnings
  (`no export route-map; announcing nothing (RFC 8212)` and `no
  import route-map; discarding received routes (RFC 8212)`) are
  pinned as Phase 1 assertions. Both scripts are wired into the CI
  interop job. The scripts gracefully SKIP when `bird`/`birdc` or
  `bgpd` are not on `$PATH` (same pattern as every other interop
  script). The in-process `daemon_rfc8212.rs` tests remain - the
  interop scripts are additive, not replacement.
- FFI design document (ROADMAP-v3 D9.6): `docs/ffi_design.md` is
  the canonical reference for the librouting C ABI design - the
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
  the image size. Helm chart deferred - a Helm chart conventionally
  lives in its own repository so it can version independently of the
  image; the Dockerfile here is the foundation a chart would
  reference.
- Prometheus `/metrics` HTTP endpoint (ROADMAP-v3 D12.2): the daemon
  gains an opt-in HTTP endpoint that serves the Prometheus text
  exposition format on `GET /metrics` (`crates/lr-cli/src/metrics.rs`).
  Hand-rolled HTTP/1.0 responder - no `hyper` / `tokio` dependency,
  matching the project's stance on `api.rs`. Configuration:
  `--metrics-addr ADDR` CLI flag / `[bgp] metrics_addr = "..."` TOML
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
  later in this release (D12.4) - see the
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
  filter body before deploying - the same parser path the daemon
  runs at startup. Default socket path `/run/lr-daemon.api` (matches
  `templates/daemon.toml`); `--socket PATH` overrides on any
  subcommand. Non-Unix targets refuse with a clear error. The
  release workflow stages `lrctl` in every platform archive. 10 e2e
  tests in `crates/lr-cli/tests/lrctl.rs`. Documented in
  `docs/lr-cli.md` (new `lrctl` section) and `docs/RUNBOOK.md`.
  `roa list` is deferred - exposing it requires threading the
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
  every example through `lr_policy::filter::compile` - 30 tests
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
  first written - the evaluator and bytecode VM already lowered it to
  `Match { negated: true }` - but the lexer never produced a `!~`
  token, so no source program could exercise the path. The fix adds
  `TokenKind::BangTilde` to the lexer's multi-char set (alongside
  `!=` / `==` / ...) and maps it to `BinaryOp::NotMatch` in the parser.
  The BIRD filter compat translator (D14.1) now passes `!~` through
  verbatim instead of fail-closing on it; BIRD and lr spell the
  operator identically.
- BIRD `case` statement translation (ROADMAP-v3 D14.6): a new
  structural pre-pass `rewrite_cases` in the BIRD filter compat
  translator walks the token stream and rewrites every BIRD
  `case ... { ... }` block into lr DSL syntax. The mapping was verified
  against BIRD's `filter/config.Y` section `switch_body` and `conf/cf-lex.l`
  (the `else:` ELSECOL token): arm separator `:` (at depth 1) -> `=>`;
  `else :` -> `default =>`; non-block arm bodies are wrapped in
  `{ ... }` (lr DSL case arm bodies parse a single statement, which
  may be a `Block`); block arm bodies are left as-is; nested cases
  are handled recursively. Range arms (`a .. b:`) remain
  unfaithful - lr case arms match exact values only. `case` is
  removed from the translator's `UNMAPPABLE_WORDS` list.
- FFI expansion, third wave - D5 direction complete (ROADMAP-v3
  D5.1-D5.3): OSPFv2/OSPFv3/Babel session management
  (`lr_router_add_ospf_session` / `lr_router_add_ospfv3_session` /
  `lr_router_add_ospf_session_ext` with stub/NSSA area kinds, network
  type and the RFC 2328 section 10.4 segment identities;
  `lr_router_add_babel_session` per RFC 8966 section 4.2.1 - LDP sessions
  stay daemon-side by design); policy objects (`lr_route_new_v4/_v6`
  boxing a real `Route` with typed attribute setters/getters,
  `lr_prefix_list_*` with FRR ge/le semantics, `lr_route_map_*` +
  `lr_resolver_*` running the FRR route-map flow with fail-closed
  NULL-resolver semantics); and the Filter DSL over the C ABI
  (`lr_filter_compile` to the D3.7 stack VM, `lr_filter_evaluate`,
  `lr_filter_context_t` - the C callback variant of `FilterContext`
  where every NULL field keeps the built-in route-backed behaviour).
  C/C++/Go/Python bindings synced with tests; the C++ wrapper gains
  RAII `Route` / `PrefixListHandle` / `RouteMapHandle` /
  `ResolverHandle` / `Filter` types.
- FFI expansion, second wave (ROADMAP-v3 D5.4-D5.7): BGP message
  encoders (`lr_bgp_encode_open` with the RFC 6793 four-octet-AS
  capability, `lr_bgp_encode_notification`,
  `lr_bgp_encode_update_withdraw_v4` / `..._announce_v4`), event
  polling (`lr_router_poll_events` serializing `lr_event_t` batches
  with lossless requeue of the overflow), and the local route
  lifecycle (`lr_router_originate_v6`, `lr_router_withdraw_v4` /
  `_v6` - FRR `no network` semantics, idempotent on absent
  statements). `RouterInstance::unoriginate` now reports whether a
  route was actually removed (bool, non-breaking). The C/C++/Go/
  Python surfaces are all synced with tests.
- Cross-protocol interop labs (ROADMAP-v3 D4.5) closing the D4
  direction: `tests/interop/redistribute_bird.sh` (BIRD 2 speaks both
  ends of a BGP<->OSPF pipe over a veth pair - flushed out the
  Router-LSA V/E/B body-bits bug and the protocol-direct export
  missing ORIGIN/AS_PATH), `tests/interop/aggregate_bird.sh` (BIRD
  originates covering specifics, lr aggregates, BIRD verifies
  ATOMIC_AGGREGATE + AGGREGATOR + AS_PATH on the wire and the
  retraction after a SIGHUP route swap) and
  `tests/interop/damping_frr.sh` (FRR bgpd drives withdraw flaps
  into the `[damping]` table - three flaps suppress, the decay ticker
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
  and built-in shadowing - typos fail at startup, not at route time.
- Filter DSL large communities (ROADMAP-v3 D3.2, RFC 8092):
  `LargeCommunity` struct + 12-byte codec in `lr-bgp` (byte-exact
  wire test), typed `PathAttributes` accessors, `lr_policy::bgp`
  helpers and the `bgp.large_communities` filter surface - `+=`, `=`,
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
  -- empty results drop the attribute.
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
- ROADMAP-v3 D4.1 / D4.2 - daemon surfaces for the cross-protocol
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
  - `[[aggregate]]` (RFC 4271 section 9.2.2.2): registers a BGP aggregate
    (zeroed AS_PATH + ATOMIC_AGGREGATE + AGGREGATOR) that is
    originated while a more-specific exists and withdrawn when the
    last one disappears. `summary_only` is refused on purpose - the
    router has no specific-suppression knob yet.
  - Router fix surfaced by the aggregate e2e: `recompute_aggregates`
    now flushes `export_selection` at origination, so an aggregate
    born after the session-up full sync reaches Adj-RIB-Out (with a
    `lr-tests` regression test).
  - E2E: `crates/lr-cli/tests/daemon_redistribute.rs` - the pipe's
    allow-list gates exactly the covered prefix (asserted through the
    router's own log events) and the aggregate traverses an A-B-C
    daemon chain end to end.
- Filter parser recursion limit (nightly fuzz fix): the recursive-
  descent parser now bails out with
  `ParseErrorKind::RecursionLimitExceeded` at `MAX_EXPR_DEPTH = 128`
  nesting levels instead of overflowing the stack on inputs like
  thousands of nested `[` set opens or `!` chains - the nightly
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
  filters to peers. Fail-closed per filter - constructs without a
  faithful lr mapping (BIRD-only route attributes, `case`, `print`,
  `!~`, `proto` comparisons, multi-table `roa_check`, ...) leave the
  filter unemitted and reported. Operator mapping verified against
  BIRD's grammar and lexer: no `and`/`or`/`not` keywords exist in
  BIRD 2; BIRD equality `=` becomes `==` and assignment `:=` becomes
  `=`. Every emitted body must compile and reference only introduced
  variables. Inline channel bodies (`ipv4 { import all; };`) now
  split into statements instead of one UNMAPPED line, and `roa table`
  entries carry over as `[[roa]]` rows.
- BIRD `protocol babel` translation (ROADMAP-v3 D14.2): interface
  blocks map the RFC 8966 section A.2 parameters onto `[[babel.interface]]`
  tables (type/kind, rxcost, rtt cost/min/max with BIRD's time
  grammar, check link, extended next hop, port); protocol-level
  `next hop` statements backfill interfaces that lack their own.

### Changed

- **BREAKING** `lr-policy::hooks`: `ImportHook`, `SelectionHook` and
  `ExportHook` now require `Send + Sync` (previously `Send` only).
  Hooks are invoked on whichever thread owns the router guard, so
  shared-reference access is the real contract; the `Sync` bound lets
  read guards share `DefaultRouter` across threads (ROADMAP-v3 D8.1).
  Embedders with non-`Sync` hook state must wrap it in `Arc`/`Mutex` -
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
  (Patricia) prefix trie - `O(prefix_len)` per query instead of the
  `O(n)` entry scan. Entries keep their canonical sorted `Vec`
  (dumps, equality, snapshot determinism unchanged); the trie is a
  pure lookup index built once at construction.
  `RoaTableBuilder::build` now sorts and deduplicates like
  `from_entries`, so every construction path is byte-deterministic
  (ROADMAP-v3 D8.4). Criterion: ~5 ns uncovered / 75-182 ns covered
  across 1k/10k/100k tables.
- Performance documented in the new "Performance characteristics"
  section of `docs/ARCHITECTURE.md` - ROA lookup costs, the filter
  bytecode hot path, the daemon thread model, the RwLock read/write
  split and the scalability ceiling (ROADMAP-v3 D8.6).

### Fixed

- RFC 8212: DSL filter bindings now count as explicit policy. A
  peer configured with `import_filter`/`export_filter` but no
  route-map was treated as policy-less under the default
  `rfc8212` enforcement - its received routes were silently
  discarded even though the operator wrote an explicit filter.
  `set_session_policy` now considers both binding kinds (RFC 8212
  section 3 speaks of "policy" broadly; FRR counts distribute-lists and
  route-maps alike). The startup warning text says "route-map or
  filter" accordingly.

- Route flap damping decay used the UNIX epoch as its time base while
  the import hook derives `now` from the router's monotonic
  milliseconds-since-daemon-start - every decay tick saw an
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
- ROADMAP-v3 D1 - Babel multi-session concurrency + per-interface
  parameters (RFC 8966 section 3.3/section 3.7.5/section A.2):
  - `[[babel.interface]]` glob patterns now resolve to one Babel
    session per matching system interface (first matching pattern wins,
    BIRD semantics), each with its own router-id, socket pair and
    per-interface `hello_interval_ms` / `update_interval_ms` /
    `rxcost` / `rtt_cost` / `rtt_min_us` / `rtt_max_us` /
    `next_hop_ipv4` / `next_hop_ipv6` / `extended_next_hop` / `port` /
    `group` / `check_link`. Dual-stack interfaces announce on both
    the IPv6 and IPv4 transports (section 4.1).
  - Route re-advertisement between interfaces (section 3.7.5): the origin's
    (router-id, seqno) is preserved with the interface cost added to
    the metric, split-horizoned per session; a claim that vanishes is
    retracted with an infinity-metric Update under the origin's
    Router-Id (section 3.5.5). `check link` (BIRD `check link yes`, default
    on) withdraws a dead segment's routes within one second and
    resumes when it returns.
  - RFC 8966 section A.2.4 BABEL-RTT delay metric: Timestamp sub-TLV on
    Hellos, Timestamp Echo sub-TLV on IHUs, EWMA-smoothed RTT
    (babeld's decay 42/256, 1 s echo freshness, 600 s sanity, 180 s
    validity) and the linear `rtt_penalty` added to every advertised
    metric when `rtt_cost > 0`.
  - RFC 8966 section 3.2.5 route expiry: every Update refreshes its claim's
    hold deadline (babeld's `hold_time = MAX(4*I/100 + I/50, 15)` s);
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
  - E2E: `tests/interop/babel_multihop.sh` - three speakers in three
    namespaces chained over veth pairs (transit both ways through the
    multi-session middle box, `check link` withdrawal end-to-end,
    reconvergence), wired into CI.
- ROADMAP-v3 D2.3 - `lr_bgp::roa_store::RoaStore`, a thread-safe
  two-layer ROA database with atomic snapshot swaps:
  - **Static + RTR provenance layers.** Static entries
    (`[[roa]]` config, FFI) survive cache expiry and are replaced only
    by `replace_static` (config reload); RTR entries follow the RFC
    8210 lifecycle (`apply_rtr_deltas` per sync, `clear_rtr` on section 6
    data expiry or cache change).
  - **Atomic whole-table swaps.** Every mutation rebuilds the merged
    entry set and swaps one `Arc<RoaTable>` under a `RwLock`; readers
    clone the Arc under a read lock and validate lock-free - a reader
    never sees a half-applied sync (arc-swap semantics without the new
    dependency). Sort + dedup keeps the table deterministic; section 5.6
    duplicates coalesce and section 12 code-6 withdrawals no-op naturally.
  - `RoaTable::from_entries` and the `RoaEntry` `Ord` derive are new
    (non-breaking); 11 unit tests including a concurrent-reader
    smoke test.
- ROADMAP-v3 D2.4 - `[bgp.rpki]` configuration + daemon RTR thread:
  - `[bgp.rpki] cache / refresh_interval / retry_interval /
    expire_interval` (fail-closed parsing, syntax-checked cache
    address, non-zero intervals) plus `--rpki-cache`, `--rpki-refresh`,
    `--rpki-retry`, `--rpki-expire` flags. The configured intervals
    are the *initial* section 6 timers - a v1+ cache overrides them from
    every End-of-Data PDU. `RtrClient::set_intervals` (new,
    non-breaking) injects them.
  - `lr-cli::daemon_rpki`: one thread per configured cache -
    connect/reconnect with the section 6 retry backoff, framing-aware decode
    + `on_pdu`, `poll` driving refresh and expiry, atomic delta
    application into the shared `RoaStore`, section 6 expiry withdrawing the
    cache-sourced records. The filter DSL's `roa.state` and the
    `roa_validate` import hook read the live store (cache updates
    apply without recompilation). A grep-friendly `rpki:` line
    (cache/state/version/phase/session/serial/roas/intervals/
    last-sync) joins the runtime API `status` output.
  - Daemon e2e against the mock cache:
    `tests/interop/rtr_lr.sh` (API-verified sync + reconnect) and 3
    cargo e2e tests (`crates/lr-cli/tests/daemon_rpki.rs`).
- ROADMAP-v3 D2.5 - SIGHUP / API `reload` hot reload for RPKI:
  - The fresh config's `[[roa]]` tables replace the store's static
    layer wholesale (malformed reload-time ROAs keep the current
    entries - reload never half-applies); an rpki cache address change
    drops the transport, resets the session memory (section 8.2) and
    withdraws the old cache's records; a same-address reload forces a
    fresh incremental query. E2E: SIGHUP re-points a running daemon
    from cache A to cache B (API-verified `roas=4 (static=2 rtr=2)`).
- FFI - `lr_roa_store_*` for C/C++/Go/Python embedders:
  `lr_roa_store_new/free/replace_static/apply_deltas/clear_rtr/len/
  validate` with the `LR_ROA_VALID/_NOT_FOUND/_INVALID` outcomes.
  cbindgen header regenerated; C harness + C++ `librouting.hpp`
  RAII (`make_roa_store`, `roa_store_replace_static/apply_deltas/
  validate`) covered by `tests/ffi/harness.{c,cpp}`; Go `RoaStore`
  type (`bindings/lr-go`) and Python `RoaStore` (`bindings/lr-python`,
  new `roa.py` module) with tests.

- ROADMAP-v3 D2.2 - RTR client state machine,
  `lr_bgp::rtr::client::RtrClient` (RFC 8210 sections 6-8):
  - **Transport-agnostic client.** The embedder owns the socket, the
    clock and the live `RoaTable`; `RtrClient` owns the protocol.
    `on_connect()` emits the section 8.1 query (Serial Query with the
    remembered `(session_id, serial)`, else Reset Query), `on_pdu()`
    consumes one decoded PDU (now carrying its wire version for section 7
    negotiation) and returns the next step, `poll()` applies the section 6
    refresh/retry/expire timing rules.
  - **Atomic ROA deltas per sync.** Prefix PDUs accumulate in a
    per-sync batch; the End-of-Data step carries the diff of the
    authoritative record sets - one sync = one atomic delta batch
    (or a `snapshot()` swap), never a half-applied database.
    Duplicates (section 5.6) coalesce and unknown withdrawals (section 12 code 6)
    no-op, both logged - BIRD's lenient channel semantics.
  - **Full client rule coverage:** section 7 version downgrade on the first
    lower-version PDU (Serial Notifies ignored during startup),
    section 5.2 immediate Serial Query on notify, session-ID change
    re-issuing a Reset Query, section 8.3 Cache-Reset re-query, section 12
    No-Data-Available vs. fatal error reports, v0 End-of-Data
    default intervals, and expire-window reporting.
  - 19 unit tests, one per protocol rule. The codec module moved to
    `rtr/pdu.rs` with `rtr/client.rs` alongside; `rtr::decode` now
    returns the PDU's wire version (needed by the negotiation).
- ROADMAP-v3 D2.1 - RPKI-Router (RTR) protocol PDU codec,
  `lr_bgp::rtr` (RFC 8210 versions 0-2):
  - **11-variant PDU enum + framing codec.** Serial Notify, Serial
    Query, Reset Query, Cache Response, IPv4/IPv6 Prefix,
    End-of-Data (v0 12-byte and v1 24-byte forms), Cache Reset,
    Router Key, Error Report, and the ASPA PDU (type 11, version 2 -
    SIDROPS ASPA profile, the shape BIRD's `proto/rpki` implements;
    the roadmap previously mis-cited RFC 8281, which is PCEP).
    `rtr::decode` is framing-aware (`Ok(None)` while a PDU is
    partially buffered) and `rtr::encode` writes exact wire lengths.
  - **BIRD-parity validation on decode.** Version-gated PDU types
    (Router Key >= 1, ASPA >= 2), the 64 KiB PDU ceiling, per-type
    minimum/exact lengths, prefix invariants (`prefix_len <= family
    width`, `max_len >= prefix_len`, `max_len <= family width`), host
    bit masking, reserved flag-bit normalization, and internal
    length consistency for Error Report and ASPA bodies. The nine
    RFC 8210 section 12 error codes are a closed enum with the
    fatal/no-data distinction.
  - **29 unit tests** pin byte-exact wire forms from the RFC 8210 section 5
    figures, framing behavior, and the malformed-input paths.
  - **Live interop with BIRD 2.** The new `rtr_cache_mock` example
    (`cargo build -p lr-bgp --example rtr_cache_mock`) serves a
    fixed two-ROA dataset through the codec, and
    `tests/interop/rtr_bird.sh` runs BIRD's RPKI client against it:
    BIRD's Reset Query decodes through `lr_bgp::rtr`, the section 7
    version downgrade to v1 works, and our Cache Response + Prefix
    + End-of-Data encodings install `192.0.2.0/24-24 AS64512` and
    `2001:db8::/48-64 AS64512` into BIRD's roa4/roa6 tables
    (birdc-verified). Wired into the CI interop job.
- ROADMAP-v3 D6 - fuzzing, property tests, performance benchmarks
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
    when `rem_bits > 0`, then mask in place - symmetric to the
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
    three targets - `bgp_decode`, `filter_parser`, `roa_validate`
    -- asserting the security contract: never panic / abort / UB
    on arbitrary input. Each ships with a hand-picked seed
    corpus under `fuzz/seeds/<target>/`.
  - **Nightly CI** gained a `fuzz` job (5 min per target,
    non-blocking, uploads crash artifacts) and a `bench-smoke`
    job (workspace criterion run, reduced sample size, uploads
    reports as artifacts).
- ROADMAP-v3 D7 - nightly `cargo deny check` CI step fixed. The
  job had been failing on every run since cargo-deny 0.20 because
  it invoked `cargo deny check --all-features`, but cargo-deny
  0.20+ rejects `--all-features` (it operates on `Cargo.lock`,
  not on the build manifest). Separately, `cbindgen v0.27.0`
  ships under MPL-2.0 which was not on the license allow-list -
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
  (RFC 7196 section 3: RFC 2439 defaults are harmful on Internet-facing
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
  string form (`"Bgp"`, `"Ospfv2"`, ...). Existing filter bodies that
  matched against the Rust `Debug` form will no longer match - the
  BIRD-style lowercase form documented in the `RouteFieldKind::Proto`
  docstring has always been the intended surface, and is now what
  the evaluator produces.
- RustCrypto family bumped to the 2025 releases (issue #12):
  `hmac` 0.12 -> 0.13, `sha1`/`sha2`/`blake2` 0.10 -> 0.11, all on
  `digest` 0.11 / `crypto-common` 0.2. The four crates move as one
  atomic change - bumping any of them alone splits the tree across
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
  require Rust >= 1.85 - below the workspace MSRV 1.88.
- Dependabot now groups the RustCrypto family (`hmac`, `sha1`,
  `sha2`, `blake2`) into one PR covering major/minor/patch updates.
  Dependabot reads 0.x minor-position bumps as major, which the
  production-dependencies group (minor+patch only) excluded, so the
  0.10 -> 0.11 generation landed as four independent PRs (#7-#10)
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
  initial DBD - or one dropped by a peer whose section 10.4 DR/BDR gate had
  not opened yet (the runtime drops DBDs below ExStart until the
  election makes `adjacency_viable()` true) - deadlocked the
  adjacency with both sides waiting in ExStart for the other's
  initial while Hellos kept the neighbor alive, and the
  `ospf_broadcast.sh` interop lab hung until its 60 s timeout
  (~10 % of CI runs). RFC 2328 section 10.3/section 10.8 have the master repeat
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

## [1.0.0-rc.3] - multi-protocol daemon

### Added

- Multi-protocol supervisor - `lr-daemon` can run BGP, OSPF and
  Babel sessions in one process, with cross-protocol Loc-RIB
  merging for shared routers.
- `[[babel.interface]]` TOML table with full RFC 8966 section A.2
  parameter parsing.
- `[[roa]]` TOML table for static ROA loading.
- `[[filter]]` TOML table for BIRD-like filter DSL.

See [`docs/ROADMAP.md`](docs/ROADMAP.md) for the full v2 workstream
narrative that landed in this release candidate.

## [1.0.0-rc.2] - CLI binaries in the release

### Added

- `lr` and `lr-daemon` CLI binaries included in per-OS release
  archives.

## [1.0.0-rc.1] - the API-freeze pre-release

### Added

- Public API freeze. Every crate ships under the dual `MIT OR
  Apache-2.0` license. See [`docs/RELEASE-PLAN.md`](docs/RELEASE-PLAN.md)
  for the freeze criteria that gate 1.0.
