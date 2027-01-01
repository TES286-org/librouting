# Capability status

What `librouting` implements, one row per capability, with the
module that carries it. Read this before assuming a mechanism exists,
then read the module's doc comment: a cell holds a few words, and the
detail belongs next to the code. Planned work is in
[`ROADMAP.md`](ROADMAP.md), release history in
[`../CHANGELOG.md`](../CHANGELOG.md), the RFC-to-module mapping in
[`RFC_MAP.md`](RFC_MAP.md), and the deliberately out-of-scope protocols
in [`RELEASE-PLAN.md`](RELEASE-PLAN.md) section 4.4.

Status values: `yes` means the mechanism exists and a test exercises it;
`partial` means it exists with a documented subset missing. Every row
names a path that exists in the workspace - modules under `crates/`, or
files of the `lr-cli` binary crate, which is not a library.

## Shared primitives - `lr-core`

| Capability | Status | Module |
| --- | --- | --- |
| Address, prefix, ASN and router-ID types, v4 and v6 | yes | `lr-core::addr` |
| Path-attribute store with fixed-width read paths | yes | `lr-core::attr` |
| Streaming read and write buffers | yes | `lr-core::buf` |
| `Codec`, `Encoder` and `Decoder` traits | yes | `lr-core::codec` |
| Generic finite-state-machine engine | yes | `lr-core::fsm` |
| Timer queue over an injected clock | yes | `lr-core::timer`, `lr-core::time` |
| Event sink model | yes | `lr-core::event` |
| RIB data model (`Route`, `RouteKey`, `Protocol`) | yes | `lr-core::rib` |
| NLRI family keys | yes | `lr-core::nlri` |
| Checksums and bit-flag helpers | yes | `lr-core::util` |

## BGP - `lr-bgp`

| Capability | Status | Module |
| --- | --- | --- |
| FSM, hold and keepalive timers (RFC 4271) | yes | `lr-bgp::fsm` |
| OPEN, UPDATE, KEEPALIVE, NOTIFICATION codec | yes | `lr-bgp::message`, `lr-bgp::codec` |
| Capability advertisement (RFC 5492) | yes | `lr-bgp::capabilities`; a capability whose value exceeds the one-octet length never truncates and never rides the session - the OPEN builder refuses the session with a Cease (`try_encode_set`), and partial tuple tails are refused |
| Four-octet AS, AS4_PATH reconstruction and the AGGREGATOR/AS4_AGGREGATOR session-width pair (RFC 6793) | yes | `lr-bgp::extensions::asn4`, `lr-bgp::path::as_path`, `lr-bgp::fsm`, `lr-bgp::advertise` |
| MP-BGP NLRI, IPv4 and IPv6 unicast (RFC 4760) | yes | `lr-bgp::path::mp_nlri`, `lr-bgp::path::PathAttributes::{mp_reach_family, mp_unreach_family, mp_reach_header}`; plain decoders refuse labelled SAFI |
| Extended next hop (RFC 8950) | yes | `lr-bgp::extensions::extended_next_hop`, `lr-bgp::path::mp_nlri`, `lr-bgp::advertise`; IPv4 NLRI with an IPv6 next-hop goes out via MP_REACH only when (1,1,2) is negotiated, otherwise the route is withheld; inbound accepts the 16- and 32-octet next-hop forms with the same negotiation gate (without the tuple the routes are treated as withdrawn) |
| Add-Path send, receive and path-id framing (RFC 7911) | yes | `lr-bgp::extensions::addpath` |
| Route refresh (RFC 2918) and BoRR/EoRR (RFC 7313) | yes | `lr-bgp::message::route_refresh`, `lr-bgp::extensions::enhanced_rr` |
| Graceful restart and End-of-RIB (RFC 4724), helper and restarting sides | yes | `lr-bgp::extensions::graceful_restart` |
| Long-lived graceful restart (RFC 9494) | yes | `lr-bgp::extensions::long_lived` |
| Route reflection, ORIGINATOR_ID and CLUSTER_LIST (RFC 4456) | yes | `lr-bgp::role::cluster` |
| Confederation segments (RFC 5065) | yes | `lr-bgp::role::confederation` |
| Route server egress (RFC 7947) | yes | `lr-bgp::role::route_server` |
| OTC attribute and role negotiation (RFC 9234) | yes | `lr-bgp::role::otc`, `lr-bgp::extensions::bgp_role` |
| Extended Message capability and codec gate (RFC 8654) | yes | `lr-bgp::extensions::extended_message`, `lr-bgp::codec::BgpCodec::set_extended_message`, `lr-bgp::advertise` |
| Extended Optional Parameters Length for OPEN (RFC 9072) | yes | `lr-bgp::codec`, `lr-bgp::message::open`; both encodings decoded, the extended encoding emitted when the parameters exceed 255 octets |
| Outbound Route Filtering capability and egress filter (RFC 5291/5292) | yes | `lr-bgp::extensions::orf`, `lr-bgp::message::route_refresh`, `lr-router::instance::{apply_orf, send_orf}` |
| FQDN/Hostname capability (draft-walton-bgp-hostname-capability-02) | yes | `lr-bgp::extensions::fqdn`, `lr-router::session::SessionSummary::peer_fqdn`, `show session <h>`; the two strings share a 253-octet budget (hostname first, UTF-8-safe truncation) so the single-octet Capability Length never wraps; the strings reach operator output through the display escape (`lr-cli`'s `display_escape`), so controls and non-ASCII render as `\u{...}` spellings and a peer cannot forge output lines |
| BFD Strict-Mode capability and establishment gate (draft-ietf-idr-bgp-bfd-strict-mode-19) | yes | `lr-bgp::extensions::bfd_strict_mode`, `lr-bgp::fsm`, `lr-router::instance`, `lr-cli::bgp_reactor` |
| Software Version capability (draft-abraitis-bgp-version-capability-18) | yes | `lr-bgp::extensions::software_version`, `lr-bgp::capabilities_extra::SoftwareVersionEncoding`, `lr-router::session::SessionSummary::peer_software_version`, `show session <h>`; raw UTF-8 by default, draft-11 length-prefixed encoding selectable per peer, both decoded; the string reaches operator output through the display escape (`lr-cli`'s `display_escape`), so controls and non-ASCII render as `\u{...}` spellings and a peer cannot forge output lines |
| PATHS-LIMIT capability, per-prefix ingress/egress caps and the section 4 teardown action (draft-ietf-idr-addpath-paths-limit-00) | yes | `lr-bgp::extensions::paths_limit`, `lr-bgp::capabilities::Capability::paths_limit`, `lr-router::instance` |
| Link-Local Next Hop capability and MP next-hop handling (draft-ietf-idr-linklocal-capability-06) | yes | `lr-bgp::extensions::link_local_next_hop`, `lr-bgp::path::mp_nlri`, `lr-bgp::fsm`, `lr-bgp::advertise` |
| Best-path selection and the router-id tiebreak | yes | `lr-bgp::best_path` |
| Standard, extended and large communities | yes | `lr-bgp::path::communities`; the extended form stores the six value octets raw and interprets them per the RFC 4360/RFC 5668 kind byte, and the egress strips the non-transitive entries at the AS boundary (`BgpPeer::strip_non_transitive_egress`) |
| Well-known communities and attribute flags | yes | `lr-bgp::path::well_known`, `lr-bgp::path`; the RFC 1997 section 2 egress gates run in `lr-bgp::advertise` |
| ATOMIC_AGGREGATE, AGGREGATOR, ORIGINATOR_ID, CLUSTER_LIST typed accessors (RFC 4271 section 5.1.6/section 5.1.7, RFC 4456 section 7/section 8) | yes | `lr-bgp::path::PathAttributes`, `lr-bgp::path::well_known::{OriginatorId, ClusterList}` |
| AIGP typed accessor and TLV codec (RFC 7311) | yes | `lr-bgp::path::PathAttributes`, `lr-bgp::path::well_known::Aigp`; 1-octet Type + 2-octet Length (inclusive, minimum 3), Type 1 / Length 11 / 8-octet metric, first type-1 TLV wins |
| PMSI Tunnel typed accessor and codec (RFC 6514 section 5) | yes | `lr-bgp::path::PathAttributes`, `lr-bgp::path::well_known::PmsiTunnel` |
| Labelled-unicast NLRI and MP helpers (RFC 8277) | yes | `lr-bgp::path::labeled_nlri`, `lr-bgp::path::mp_nlri`; SAFI 4 dispatch, announcements use the label-stack form, withdrawals the section 2.4 Length/Compatibility/Prefix form, plain decoders reject SAFI 4, header readers still report family/next-hop |
| NLRI types and prefix encoding | yes | `lr-bgp::nlri` |
| Egress rewrite rules, iBGP split horizon, next-hop-self, non-transitive attribute strip (RFC 4271 section 5) | yes | `lr-bgp::advertise`; the per-session policy (`lr-bgp::peer::NextHopPolicy`: FRR `next-hop-self [force]` / BIRD `next hop keep`) layers over the role default; `BgpPeer::strip_non_transitive_egress` runs before the export policy in `lr-router::instance` |
| Per-peer configuration: hold time, families, max-prefix | yes | `lr-bgp::peer` |
| RPKI-RTR PDU codec and client (RFC 8210) | yes | `lr-bgp::rtr::pdu`, `lr-bgp::rtr::client` |
| ROA table and origin validation (RFC 6811) | yes | `lr-bgp::roa`, `lr-bgp::roa_store`, `lr-bgp::roa_loader` |
| Advanced ROA loading: URL fetch + file watch, native/bird parsers + jq/awk transform formats | yes | `lr-cli::daemon_roa_loader`, `lr-bgp::roa_loader` |
| BGP-LS Node/Link/Prefix/SRv6 SID NLRI codec (RFC 7752, RFC 9514) | yes | `lr-bgp::path::bgp_ls` |
| BGP-LS Attribute TLV codec (RFC 7752 section 3.3 + RFC 9514 sections 7-8) | yes | `lr-bgp::path::bgp_ls_attr` |
| BGP-LS NLRI egress (`BgpPeer::advertise_bgpls` / `withdraw_bgpls`) | yes | `lr-bgp::advertise` |
| BGP-LS Attribute egress (`BgpPeer::advertise_bgpls_with_attr`) | yes | `lr-bgp::advertise` |
| OSPF LSDB -> BGP-LS projection (RFC 7752 section 3 + section 3.3 attributes + RFC 9514 section 6 SRv6 SID NLRI) | yes | `lr-router::instance::lsdb_to_bgpls` |
| OSPFv3 SRv6 End.X / LAN End.X projection with attribute (RFC 9513 section 9 -> RFC 9514 section 6 NLRI + sections 7-8 attribute) | yes | `lr-router::instance::lsdb_to_bgpls::project_v3_srv6_end_x_nlris` |
| BGP-LS projection incremental republish driver | yes | `lr-router::instance::DefaultRouter::bgpls_republish` |
| BGP-LS End.X projection incremental republish driver | yes | `lr-router::instance::DefaultRouter::bgpls_republish_end_x` |
| Egress Peer Engineering peer-session -> BGP-LS Link NLRI projection (RFC 9086 section 3) | yes | `lr-router::instance::epe::project_epe_peer_sessions` |
| Egress Peer Engineering projection incremental republish driver | yes | `lr-router::instance::DefaultRouter::bgpls_republish_epe` |
| Daemon `--bgp-ls` flag and `[bgp_ls]` config block | yes | `lr-cli::daemon_config::BgpLsSpec`, `lr-cli::daemon::BgplsDriver` |
| Daemon `--bgp-ls-instance-id` flag and `[bgp_ls] instance_id` key (RFC 9552 section 3.2) | yes | `lr-cli::daemon_config::BgpLsSpec::bgp_ls_instance_id`, `lr-cli::daemon::BgplsDriver::instance_id` |
| Egress Peer Engineering SR-MPLS BGP Peering SID TLVs (RFC 9086 section 5) | partial | `lr-bgp::path::bgp_ls_attr::BgpLsAttrTlv::{PeerNodeSid, PeerAdjSid, PeerSetSid}` - codec complete; the daemon projects PeerNode-SID as `Index(session handle)`, a stable per-session placeholder no operator key replaces (no configuration surface allocates a real SRGB index yet), so a controller resolving it against the local SRGB gets a label that was never allocated. PeerAdj/PeerSet SIDs are omitted. See `ROADMAP.md` section Protocol coverage, "Egress Peer Engineering SID configuration" |
| Egress Peer Engineering Node Descriptor sub-TLVs (RFC 9086 section 3) | yes | `lr-bgp::path::bgp_ls::NodeDescriptorSubTlv::{BgpRouterId, BgpConfederationMember}` |

## OSPF - `lr-ospf`

| Capability | Status | Module |
| --- | --- | --- |
| v2 and v3 packet codec, including the v3 pseudo-header checksum | yes | `lr-ospf::packet`, `lr-ospf::codec` |
| Received-packet integrity gates: the v2 packet checksum and au-type agreement (RFC 2328 section 8.2, section D.5), the v3 pseudo-header checksum against the observed source and destination (RFC 5340 section A.4.3.3), and the received-LSA Fletcher checksum (RFC 2328 section 13 step 1) | yes | `lr-ospf::exchange::DbExchange::on_ls_update`, `lr-cli::daemon_ospf::authenticated_ospf_packet`, `lr-cli::daemon_ospfv3::v3_packet_checksum_gate_ok` |
| Receive-side MinLSArrival throttle: a more-recent instance whose database copy was installed less than one second ago is discarded without acknowledgment, so a flapping originator's rapid re-instances cannot drive install, flood and SPF on every arrival (RFC 2328 section 13 step (5)(a), Appendix B) | yes | `lr-ospf::exchange::DbExchange::on_ls_update`, `lr-ospf::lsdb::MIN_LS_ARRIVAL_MS` |
| Neighbor FSM, Down through Full | yes | `lr-ospf::neighbor` |
| Interface FSM, DR and BDR election, v2 and v3 | yes | `lr-ospf::interface` |
| DBD, LSR, LSU and LSAck exchange | yes | `lr-ospf::exchange` |
| Per-area LSDB and flooding | yes | `lr-ospf::lsdb` |
| Received DoNotAge LSAs: the LS age's top bit is masked before every install, refresh and aging decision, so an RFC 4136 flooding-reduction peer's LSAs stay in the database unaged (RFC 1793 section 2.2) | yes | `lr-ospf::lsdb`, `lr-ospf::lsa::LsaHeader` |
| Dijkstra SPF for v2 and v3 | yes | `lr-ospf::spf` |
| OSPFv2 SPF checks transit links in both directions (RFC 2328 section 16.1) | yes | `lr-ospf::spf::run_spf` |
| OSPFv3 SPF checks transit links in both directions (RFC 2328 section 16.1 carried through RFC 5340 section 4.8) | yes | `lr-ospf::spf::run_spf_v3` |
| OSPFv3 SPF examines the Router-LSA Options word: a router without the V6-bit is excluded from the IPv6 calculation entirely, and a router without the R-bit stays reachable as a destination while its links are ignored - no traffic transits through it (RFC 5340 section 4.8.1 as corrected by erratum 2078, section A.2, section 2.5) | yes | `lr-ospf::spf::V3Topology::router_v6_capable`, `lr-ospf::spf::V3Topology::router_forwarding_capable` |
| Self-LSA origination: Router-LSA, Network-LSA, refresh | yes | `lr-ospf::origination` |
| ABR summary-LSAs and ASBR summaries (section 12.4.3, section 16.2) | yes | `lr-ospf::abr` |
| AS-external routes and type-5 calculation (section 16.4) | yes | `lr-ospf::external` |
| Stub, totally-stubby and NSSA areas - both the v2 and v3 daemons apply the configured type (Hello/DD E/N bits, LSA admission, ABR defaults, type-7 origination) | yes | `lr-ospf::nssa` (route computation), `lr-router::instance::ospf_ops` (defaults), `daemon_ospf.rs` / `daemon_ospfv3.rs` (wiring) |
| NSSA type-7 -> type-5 translation (RFC 3101 section 3.2) - v2; v3 NSSAs receive and compute type-7s but originate no translations | partial | `lr-router::instance::ospf_ops::ospf_translate_nssa` |
| Graceful restart, helper and restarting roles (RFC 3623) | yes | `lr-ospf::gr` |
| Grace-LSA codec, v2 opaque and v3 link-scoped | yes | `lr-ospf::lsa::grace` |
| HMAC-SHA authentication (RFC 5709) | yes | `lr-ospf::auth::crypto`; the anti-replay record is per sending neighbour (RFC 2328 section D.5.3, `CryptoAuth::verify_from`) and resets with the adjacency (the section D.5.3 Down-transition rule, `CryptoAuth::forget_peer`); the v3 record is per neighbour and packet type (RFC 7166 section 4.6) and resets the same way |
| v3 authentication trailer (RFC 7166) | yes | `lr-ospf::auth::v3_auth` |
| Received Hello parameter agreement: intervals, network mask on broadcast, E/N option bits (RFC 2328 section 10.5, RFC 3101 section 2.1; v3: RFC 5340 Appendix C.3 intervals) | yes | `lr-cli::daemon_ospf::hello_segment_mismatch`, `lr-cli::daemon_ospfv3::v3_hello_intervals_match` |
| Opaque LSA type space and the O-bit (RFC 5250) | yes | `lr-ospf::lsa`, `lr-ospf::exchange` |
| OSPFv3 fixed-format LSA bodies (RFC 5340 section A.4) | yes | `lr-ospf::lsa::v3` |
| Prefix-link-local LSA and its option bits | yes | `lr-ospf::lsa::v3_prefix_options` |
| Extended LSAs and their TLV framing (RFC 8362) | yes | `lr-ospf::lsa::e_v3` |
| Router Information LSA and capability TLVs (RFC 7770) | yes | `lr-ospf::lsa::srv6` |
| OSPFv2 extended prefix and link opaque LSAs (RFC 7684) | yes | `lr-ospf::lsa::sr` |
| OSPFv2 Segment Routing control plane (RFC 8665) | yes | `lr-ospf::lsa::sr`, `lr-ospf::srdb` |
| OSPFv3 SRv6 control plane and reception (RFC 9513) | yes | `lr-ospf::lsa::srv6`, `lr-ospf::srv6db` |

## Babel - `lr-babel`

| Capability | Status | Module |
| --- | --- | --- |
| Datagram codec and TLV framing (RFC 8966) | yes | `lr-babel::message`, `lr-babel::tlv` |
| Streaming codec over the TLV set | yes | `lr-babel::codec` |
| Neighbor state and route table with feasibility | yes | `lr-babel::neighbor`, `lr-babel::route` |
| Metric computation and sequence-number handling | yes | `lr-babel::metric` |
| Source-specific routing (RFC 9079) | yes | `lr-babel::source` |
| MAC authentication and relaxed counter checks | yes | `lr-babel::auth` |
| Router-Id sources on Update: the Router-Id TLV, the R flag's prefix-derived router-id, and the no-source rejection of finite-metric Updates (RFC 8966 section 4.6.9) | yes | `lr-babel::message::Update::router_id_from_prefix`, `lr-router::instance::babel` |
| IHU destination gate: an IHU addressed to another node's address is ignored (RFC 8966 section 4.6.6) | yes | `lr-router::instance::babel::BabelRuntime`, `lr-router::RouterInstance::set_babel_local_addresses` |
| Unknown mandatory sub-TLV invalidates the enclosing TLV; the parser state (compression prefix, R-flag router-id, the Router-Id TLV's router-id, the Next Hop TLV's per-family next hop) advances before the mandatory rule (RFC 8966 section 4.4.2 / section 4.5) | yes | `lr-babel::message`, `lr-babel::message::PrefixCache::decode_update`, `lr-router::instance::babel` |
| Acknowledgment Requests are answered: each AckReq surfaces as a (peer, opaque) pair and the transport answers with an unicast Ack TLV (RFC 8966 section 3.3 / section 4.6.3/section 4.6.4) | yes | `lr-router::instance::babel::BabelRuntime`, `lr-router::RouterInstance::babel_take_ack_requests`, `crates/lr-cli/src/daemon_babel.rs` |
| Foreign Seqno Requests: answered from a satisfying selected route, or forwarded unicast to a route's neighbour with the hop count decremented; a request naming our own router-id bumps the announcement seqno by exactly one and is never forwarded (RFC 8966 section 3.8.1.2) | yes | `DefaultRouter::babel_process_seqno_requests`, `lr-router::RouterInstance::babel_take_seqno_forwards`, `crates/lr-cli/src/daemon_babel.rs` |
| Infeasible updates generate a unicast Seqno Request toward the origin through the neighbour that delivered the claim, gated by the improvement and seqno-distance rules (RFC 8966 section 3.8.2.2) | yes | `lr-router::instance::babel::BabelRuntime::consider_seqno_request`, `lr-router::RouterInstance::babel_take_generated_seqno_requests`, `crates/lr-cli/src/daemon_babel.rs` |
| Source records carry freshness: a record past the GC window stops gating, is replaced by the claim that broke through it, and is collected when no live route references it (babeld `SOURCE_GC_TIME`, BIRD `BABEL_GARBAGE_INTERVAL`) | yes | `lr-babel::route_cache::BabelRouteCache` |
| A Hello with interval 0 keeps the previously learned cadence; a neighbour that never announced one fails dead on the first expiry sweep (RFC 8966 section 4.6.2) | yes | `lr-babel::neighbor::BabelNeighbor::hello`, `lr-babel::neighbor::BabelNeighbor::expire_hellos` |
| The neighbour table flushes a peer whose Hello history is empty; its routes age out on their own hold time and the peer is re-created by its next frame (BIRD `babel_flush_neighbor`) | yes | `lr-router::instance::babel::BabelRuntime::gc` |
| Source-specific Route and Seqno Requests (RFC 9079 section 4/section 5): the Source Prefix sub-TLV is parsed, and a wildcard/unknown-AE/AE-3/degenerate-router-id request is rejected | yes | `lr-babel::message::{RouteRequest, SeqnoRequest}` |
| Every Plen the decoder reads is bounded by the AE's address family - an Update's, a Route/Seqno Request's, the Source Prefix sub-TLV's (RFC 8966 section 4.1.4) | yes | `lr-babel::message` |
| An Update of an AE the receiver does not apply (AE 3, link-local IPv6; an unknown AE) is skipped whole - no parser state derives from it, so its Prefix flag cannot seed another encoding's compression slot (RFC 8966 section 4.5.2); an AE 3 Update with Omitted non-zero does not decode (section 4.6.9 MUST) | yes | `lr-babel::message::PrefixCache::decode_update`, `lr-babel::message::DecodedUpdate::Skip` |

## LDP - `lr-ldp`

| Capability | Status | Module |
| --- | --- | --- |
| PDU, TLV and message codec (RFC 5036) | yes | `lr-ldp::pdu`, `lr-ldp::tlv`, `lr-ldp::message` |
| Session FSM and parameter negotiation (section 2.5.4, section 3.5.3) | yes | `lr-ldp::session` |
| Session establishment backoff after a rejected Initialization (section 2.5.3): 15 s, doubling to the 2-minute maximum; cleared by an operational session | yes | `lr-ldp::engine::LdpEngine` |
| Session authentication (section 2.9.2): the RFC 2385 TCP MD5 password - one key arms the session listener (wildcards for both families of a dual-stack listener) and rides every dial before `connect(2)`; a wrong or missing MAC leaves the session down while unauthenticated UDP discovery keeps the adjacency | yes | `lr-cli/src/daemon_ldp.rs`, `lr-osroute::tcp_auth` |
| Error Notifications answer framing and pre-establishment failures (section 3.5.1.1/section 3.5.1.2): Bad Protocol Version / Bad PDU Length / Bad Message Length / Bad TLV Length / Malformed TLV Value before the close | yes | `lr-ldp::engine::LdpEngine::feed_tcp` |
| Link and targeted discovery (section 3.5.2, RFC 7552), with the R bit set on the Hellos of initiated extended discovery so an asymmetric targeted peer answers | yes | `lr-ldp::discovery` |
| Label bookkeeping: learn, advertise, withdraw | yes | `lr-ldp::mapping` |
| Label advertisement disciplines: Downstream Unsolicited and the responder side of Downstream On Demand - mappings on request only (section 3.5.7.1.3); the requester side is embedder-driven (`send_label_request` / `session_advertisement`) | partial | `lr-ldp::engine::LdpEngine` |
| Loop Detection (section 2.8): receive-side checks, the section 3.5.3 PVLim transmit verdict (a FEC whose propagation would exceed the limit behaves as a loop-detected one) | yes | `lr-ldp::engine::LdpEngine` |
| Transit-LSR label allocation | yes | `lr-ldp::transit` |
| Engine glue and session events | yes | `lr-ldp::engine` |

## Monitoring, detection and damping

| Capability | Status | Module |
| --- | --- | --- |
| BFD packet codec and session FSM (RFC 5880) | yes | `lr-bfd::packet`, `lr-bfd::session` |
| BFD Demand mode, both directions (RFC 5880 section 6.6): the peer's D bit ceases our periodic transmission, local mode via `BfdSession::set_demand` suspends the receive-based detection timer and verifies liveness through Poll Sequences on the section 6.8.4 Demand-mode detection window | yes | `lr-bfd::session` |
| BFD Simple Password authentication (RFC 5880 section 4.2 / section 6.7.2) | yes | `lr-bfd::auth`, `lr-bfd::session::BfdConfig::auth_key` |
| BFD Keyed MD5 / Meticulous Keyed MD5 / Keyed SHA1 / Meticulous Keyed SHA1 authentication (RFC 5880 section 4.3 / section 4.4 / section 6.7.3 / section 6.7.4) | yes | `lr-bfd::keyed_auth::BfdKeyedAuth`, `lr-bfd::session::BfdSession::set_keyed_auth` |
| BMP codec, split feed, peer headers (RFC 7854) | yes | `lr-bmp` |
| BMP sender station handshake and per-peer events (RFC 7854): Initiation on connect and Termination on shutdown (sections 4.3 / 4.5), Peer Up with the transport endpoints and both OPEN PDUs (section 4.10), Peer Down with the reason ladder (section 4.9) | yes | `lr-router::DefaultRouter::set_bmp_sink`, `crates/lr-cli/src/bmp_collector.rs` |
| MRT TABLE_DUMP_V2 read and write with the RFC 8050 Add-Path subtypes and the section 4.3.4 reduced MP_REACH form, BGP4MP including the `_LOCAL` subtypes and header timestamps (RFC 6396) | yes | `lr-mrt` |
| IPv4 MRT replay and reference path comparison | yes | [Real-data benchmark](examples/real_data_benchmark.md) |
| Live IPv4 soft-reload memory comparison | yes | [Inbound Route Refresh benchmark](examples/real_data_benchmark.md#measure-a-live-inbound-soft-reload) |
| Route flap damping figure of merit (RFC 2439) | yes | `lr-damping` |
| Per-peer flap suppression | yes | `lr-peer-health`, `lr-policy::hooks::{PeerHealthImportHook, PeerHealthShadowSelectionHook}`, `lr-router::PeerHealthLookup` (dynamic tiering in `reselect`), `lr-bgp::best_path::BestPath::rank_tiered` (stamp-based fallback), `lr-cli::peer_health_view` (`show peer-health`), SIGHUP live rollout-mode reload |

## RIB and router - `lr-rib`, `lr-router`

| Capability | Status | Module |
| --- | --- | --- |
| Adj-RIB-In, Adj-RIB-Out and Loc-RIB | yes | `lr-rib::adj_rib_in`, `lr-rib::adj_rib_out`, `lr-rib::loc_rib` - the Loc-RIB is sharded per `NlriFamily` with one `RwLock` per shard (`&self` methods) |
| Router event bus (bounded MPMC broadcast) | yes | `lr-router::event_bus` |
| Per-protocol route selection | yes | `lr-rib::selection` |
| Cross-protocol merge by administrative distance | yes | `lr-rib::merging` |
| Router instance: sessions, Loc-RIB, policy, scheduler | yes | `lr-router::instance` |
| Session configuration, handles and summaries | yes | `lr-router::session` |
| Embedder-supplied connection abstraction | yes | `lr-router::connection` |
| Router events, including OSPF grace events | yes | `lr-router::event` |
| Cross-protocol redistribution pipes | yes | `lr-router::redistribution` |

## Policy - `lr-policy`

| Capability | Status | Module |
| --- | --- | --- |
| Route maps, prefix lists, AS-path filters, community lists | yes | `lr-policy::route_map`, `lr-policy::prefix_list`, `lr-policy::as_path_filter`, `lr-policy::community_list` |
| Import, selection and export hooks | yes | `lr-policy::hooks` |
| Safety net: AS loops, next-hop sanity, martians, ORIGIN validity, LOCAL_PREF ceiling | yes | `lr-policy::safety` |
| Safety net granular overrides: global kill switch, per-AFI martian, per-rule exceptions | yes | `lr-policy::safety::SafetyConfig` |
| Policy chains and verdicts | yes | `lr-policy::policy` |
| Named policy sets and per-route actions | yes | `lr-policy::set`, `lr-policy::action` |
| BGP attribute access from policy | yes | `lr-policy::bgp` |
| OSPF metric / tag / router-id access from policy (`ospf.metric1`, RFC 2328 section 16 / RFC 5340 section 4.1; `ospf.metric2`, RFC 2328 section 16.4 / RFC 5340 section 4.8.5; `ospf.tag`, RFC 2328 section A.4.5 bullet h / RFC 3101 section 2.3 / RFC 5340 section A.4.7 T bit / RFC 8362 section 3.6 External-Prefix sub-TLV 3; `ospf.router_id`, RFC 2328 section A.4 `Advertising Router` field / RFC 5340 section A.4 the same field on every v3 LSA) | yes | `lr-policy::ospf`, `lr-bgp::path::AttrType::LrOspfMetric2`, `lr-bgp::path::AttrType::LrOspfRouterId`, `lr-ospf::external`, `lr-ospf::spf`, `lr-router::instance::ospf_ops` |
| Babel metric / seqno / router-id access from policy (`babel.metric`, RFC 8966 section 3.2 + section 3.4.3; `babel.seqno`, RFC 8966 section 3.2 + section 4.6.9; `babel.router_id`, RFC 8966 section 3.2 + section 4.6.8 - the 64-bit EUI-64-style Router-ID) | yes | `lr-policy::babel`, `lr-bgp::path::AttrType::LrBabelSeqno`, `lr-bgp::path::AttrType::LrBabelRouterId`, `lr-babel::route`, `lr-router::instance::babel` |
| Filter DSL: lexer, parser, AST, interpreter | yes | `lr-policy::filter`, `lr-policy::filter::{lexer, parser, ast, eval}` |
| Filter DSL bytecode compiler and stack VM | yes | `lr-policy::filter::bytecode` |
| Filter DSL peephole optimisation | yes | `lr-policy::filter::peephole` |
| Source spans and positioned diagnostics | yes | `lr-policy::filter::span` |
| Cross-filter reusable function definitions | yes | `lr-cli::daemon_policy::build_filters` |
| Filter DSL route fields: `bgp.atomic_aggregate`, `bgp.originator_id`, `bgp.cluster_list` (RFC 4271 section 5.1.6, RFC 4456 section 7/section 8), `bgp.otc` (RFC 9234 section 3.1), `bgp.aigp` (RFC 7311), `bgp.aggregator.asn` / `bgp.aggregator.speaker` (RFC 4271 section 5.1.7), `bgp.pmsi_tunnel` (RFC 6514 section 5), `ospf.metric1` (RFC 2328 section 16 / RFC 5340 section 4.1), `ospf.metric2` (RFC 2328 section 16.4 / RFC 5340 section 4.8.5), `ospf.tag` (RFC 2328 section A.4.5 bullet h / RFC 3101 section 2.3 / RFC 5340 section A.4.7 T bit / RFC 8362 section 3.6 External-Prefix sub-TLV 3), `ospf.router_id` (RFC 2328 section A.4 `Advertising Router` field / RFC 5340 section A.4 the same field on every v3 LSA), `babel.metric` (RFC 8966 section 3.2 + section 3.4.3), `babel.seqno` (RFC 8966 section 3.2 + section 4.6.9), `babel.router_id` (RFC 8966 section 3.2 + section 4.6.8 - the 64-bit EUI-64-style Router-ID), `bgp.lrxp.*` (LRXP exchange-plane records; feature `exchange-plane`) | yes | `lr-policy::filter::ast::RouteFieldKind`, `lr-policy::bgp`, `lr-policy::ospf`, `lr-policy::babel`, `lr-policy::lrxp` |

## OS integration and data plane - `lr-osroute`, `lr-mpls`, `lr-srv6`

| Capability | Status | Module |
| --- | --- | --- |
| Linux rtnetlink route table | yes | `lr-osroute::linux` |
| BSD and macOS `route(4)` socket route table | yes | `lr-osroute::bsd` |
| Windows IP Helper route table | yes | `lr-osroute::windows` |
| Compile-only stub for other systems | yes | `lr-osroute::stub` |
| TCP MD5 and TCP-AO socket keys (RFC 2385, RFC 5925) | yes | `lr-osroute::tcp_auth` |
| GTSM TTL arming and receive filter (RFC 5082) | yes | `lr-osroute::gtsm` |
| OSPF raw-socket transport | yes | `lr-osroute::ospf_transport` |
| BFD UDP transport, single-hop and multihop | yes | `lr-osroute::bfd_transport` |
| Source-bound TCP connect and source-address diagnostic | yes | `lr-osroute::tcp_bind`, `lr-osroute::source_check` |
| Linux `AF_MPLS` LSP install and delete | yes | `lr-osroute::mpls_route` |
| Linux `seg6` and `seg6local` route install | yes | `lr-osroute::seg6_route` |
| MPLS label and label-stack codec (RFC 3032) | yes | `lr-mpls` |
| SRv6 SID, locator, SRH and behavior registry | yes | `lr-srv6::sid`, `lr-srv6::locator`, `lr-srv6::srh`, `lr-srv6::behavior` |

## Embedder surface - `lr-ffi`, `lr-cli`, bindings

| Capability | Status | Module |
| --- | --- | --- |
| C ABI entry points and cbindgen header | yes | `lr-ffi` |
| FFI router, sessions, policy objects and route objects | yes | `lr-ffi::router`, `lr-ffi::sessions`, `lr-ffi::policy_objects`, `lr-ffi::policy` |
| FFI BGP message encoders and event polling | yes | `lr-ffi::codec`, `lr-ffi::events` |
| FFI ROA store and origin validation | yes | `lr-ffi::roa_store`, `lr-ffi::filters` |
| C++ header-only RAII wrapper | yes | `include/librouting.hpp` |
| Go and Python bindings | yes | `bindings/lr-go`, `bindings/lr-python` |
| Daemon for BGP, OSPFv2, OSPFv3, Babel, LDP, BMP and combinations | yes | `crates/lr-cli/src/daemon_bgp.rs`, `daemon_babel.rs`, `daemon_ospf.rs`, `daemon_ospfv3.rs`, `daemon_ldp.rs`, `bmp_collector.rs`, `daemon_multi.rs`, `shutdown.rs` |
| Categorised logging: severity, components, per-component levels, plain/JSON format, file mirror | yes | `crates/lr-cli/src/daemon_logger.rs` |
| Runtime API socket and `lrctl` client | yes | `crates/lr-cli/src/api.rs`, `crates/lr-cli/src/lrctl.rs` |
| Prometheus exposition on `/metrics` | yes | `crates/lr-cli/src/metrics.rs` |
| Config: native `.lr` DSL (loads), TOML subset (one-way `config to-dsl` migration input), BIRD and FRR dialects (adoption inputs) | yes | `crates/lr-cli/src/daemon_config.rs`, `crates/lr-cli/src/compat.rs`, `crates/lr-cli/src/translate.rs` |
| BIRD `protocol babel` interface-block translation (RFC 8966 section A.2) | yes | `crates/lr-cli/src/translate::translate_bird` |
| BIRD `protocol ospf` area/interface translation (RFC 2328 section C / RFC 5340 section A.4) | yes | `crates/lr-cli/src/translate::translate_bird` |
| FRR `router ospf` and `interface IFNAME` OSPF translation (RFC 2328 section C) | yes | `crates/lr-cli/src/translate::translate_frr` |
| FRR `router ospfv3` and `ospfv3 ...` interface directives (RFC 5340 section A.4) | yes | `crates/lr-cli/src/translate::translate_frr` |
| FRR `aggregate-address` translation (RFC 4271 section 9.2.2.2) | yes | `crates/lr-cli/src/translate::translate_frr` |
| FRR `redistribute <proto>` translation (router bgp / router ospf) | yes | `crates/lr-cli/src/translate::translate_frr` |
| BIRD/FRR conversion corpus with golden-file gate | yes | `tests/corpus/`, `crates/lr-cli/src/corpus_tests.rs`, `tests/interop/translate_corpus.sh` |
| Config validation without starting the daemon | yes | `crates/lr-cli/src/config_check.rs` |
| RPKI-RTR cache client in the daemon | yes | `crates/lr-cli/src/daemon_rpki.rs` |
| YANG instance data for Babel and key chains | yes | `crates/lr-cli/src/yang.rs`, `yang/ietf-babel@2024-10-10.yang` |
| Privilege drop, signal handling and reload | yes | `crates/lr-cli/src/privdrop.rs`, `crates/lr-cli/src/signal.rs` |
| Atomic configuration reload with minimal-unit restart: peer add/remove/replace (RFC 4486 section 4.1 Cease/3, Cease/4), `shutdown` toggle, policy swap with soft re-configure / RFC 2918 refresh and an outbound re-export (`DefaultRouter::soft_reconfig_outbound`), listener replacement, BFD membership, timers and detect multiplier (RFC 5880 section 6.8.3 / section 6.8.4); the OSPF/Babel interface sets and the LDP `[[ldp.bind]]` table reload per unit, and every engine's reload reports the keys it does not apply as restart-required instead of skipping them silently - the daemon-owned surfaces included (the API socket, the metrics endpoint, the kernel mirror, the BMP sender, the privilege drop) and the startup-only protocol surfaces (protocol set, redistribute/aggregate, labeled_networks, babel import_kernel_routes, ospf_version; `crates/lr-cli/src/daemon_static_surface.rs` snapshots the startup file and every reload diffs against it) | yes | `crates/lr-cli/src/daemon_peer_reload.rs`, `crates/lr-cli/src/daemon_policy::LivePolicyState`, `crates/lr-cli/src/daemon_bfd::BfdSupervisor`, `crates/lr-cli/src/bgp_reactor`, `crates/lr-cli/src/daemon_ospf.rs`, `daemon_babel.rs`, `daemon_ldp.rs`, `daemon_static_surface.rs` |
| Cross-crate integration tests | yes | `crates/lr-tests/tests/` |

## Outstanding work - partial / not started

The rows above mark a shipped capability `yes` when the workspace
covers its documented scope, `partial` when the capability exists with
a named subset missing - the `partial` rows above are the EPE
SR-MPLS Peering SID TLVs (the codec is complete; the daemon projects
a placeholder no operator key replaces), the v3 half of NSSA
type-7 -> type-5 translation, and the embedder-driven requester side
of Downstream On Demand. Anything not started stays out of these
tables and lives in [`ROADMAP.md`](ROADMAP.md) under its own section;
read it before assuming a feature listed here covers the entire RFC
scope. The major ones:

- **Egress Peer Engineering receiver-side (RFC 9086 section 4,
  controller-mode daemon)** - the projection rows above (`Egress Peer
  Engineering peer-session -> BGP-LS Link NLRI projection (RFC 9086 section 3)`
  and friends) cover the egress side only. A controller-mode daemon
  that ingests EPE Link NLRIs from its BGP-LS peers and surfaces them
  through its Loc-RIB is not started: the daemon's
  `RouteKey { prefix, family }` does not fit a BGP-LS NLRI, and
  the receiver-side ingestion path is independent of the projection.
  See [`ROADMAP.md`](ROADMAP.md) section Protocol coverage, `Egress Peer
  Engineering (RFC 9086)`.
- **BGP SR Policy (RFC 9256) with the SRv6 binding (RFC 9430)** -
  not started. Nothing consumes an SR Policy address family or the
  tunnel-encapsulations attribute. See [`ROADMAP.md`](ROADMAP.md)
  section Protocol coverage, `BGP SR Policy (RFC 9256) with the SRv6 binding
  (RFC 9430)`.
- **RISC-V CI gate** - pending. The gate closes when the
  `riscv-native` job has been green for a release window without an
  arch-specific patch landing. See
  [`ROADMAP.md`](ROADMAP.md) section Compatibility, `RISC-V targeted
  compatibility improvements`.
- **IBM Power (ppc64le) and IBM Z (s390x) CI gate** - pending.
  The gate closes when the nightly `ibm-pz-native` matrix (the IBM
  Power-Z App runners `ubuntu-26.04-s390x` and
  `ubuntu-26.04-ppc64le-p10`, the images the Power-Z service
  approved for this repository) has been green for a release window
  without an arch-specific patch landing.
  See [`ROADMAP.md`](ROADMAP.md) section Compatibility, `IBM
  Power (ppc64le) and IBM Z (s390x) targeted compatibility
  improvements`.
- **ARM64 (aarch64) Linux and Windows CI gate** - pending. The
  gate closes when the native `arm-native` (Linux) and
  `windows-arm-native` (Windows) jobs have
  been green for a release window without an arch-specific patch
  landing. See [`ROADMAP.md`](ROADMAP.md) section Compatibility, `ARM64
  (aarch64) targeted compatibility improvements`.

The deliberately out-of-scope protocols (BGPsec, NBMA, p2mp OSPF,
OSPFv3 virtual links) are listed in [`RELEASE-PLAN.md`](RELEASE-PLAN.md)
section 4.4 and are not tracked here.
