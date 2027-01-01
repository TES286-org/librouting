//! Sessions - one per peer/neighbor/adjacency.

use lr_core::addr::{Asn, RouterId};

/// What kind of session this is.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash)]
pub enum SessionKind {
    Bgp,
    Ospfv2,
    Ospfv3,
    Babel,
}

/// Opaque per-session identifier.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct SessionHandle(pub u64);

/// The transport endpoints of one BGP session's TCP connection, as a
/// BMP Peer Up message reports them (RFC 7854 section 4.10): the
/// local address plus both port numbers. The embedder records them
/// from the connected socket when it registers the session - the
/// router itself is transport-agnostic and cannot learn them.
///
/// Peer Up messages built without endpoints (an embedder that never
/// recorded them) carry the all-zero address and port pair the RFC
/// assigns to a session without a transport.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct SessionEndpoints {
    /// Local IP address of the connection.
    pub local_address: lr_core::addr::IpAddr,
    /// Local TCP port (an ephemeral port for a dial, 179 for a
    /// listener-accepted connection).
    pub local_port: u16,
    /// Remote TCP port.
    pub remote_port: u16,
}

/// OSPF area type policy (RFC 2328 section 3.6 stub areas; RFC 3101 NSSA).
///
/// Attached to a session via [`SessionConfig::ospfv2`] +
/// [`SessionConfig::with_ospf_area_type`]; the first session attaching
/// to an area fixes its type (mismatching later sessions are rejected
/// unless [`crate::DefaultRouter::ospf_set_area_type`] changed it).
/// Stub/NSSA semantics apply to OSPFv2 areas only.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OspfAreaType {
    /// Regular area: type-3/type-4 summaries and type-5 externals flow.
    Normal,
    /// Stub area (RFC 2328 section 3.6): no type-5 or type-4 LSAs enter; the
    /// border routers inject a type-3 summary default (`0.0.0.0/0`)
    /// with `default_metric`. `no_summary` additionally suppresses all
    /// other type-3 summaries ("totally stubby").
    Stub {
        default_metric: u32,
        no_summary: bool,
    },
    /// Not-So-Stubby area (RFC 3101): like stub, but internal ASBRs
    /// may redistribute externals as area-scoped type-7 LSAs, which the
    /// elected border router translates into type-5s for the rest of
    /// the AS (section 3.2). The border-router default is a type-7 LSA while
    /// summaries are imported, or a type-3 summary default with
    /// `no_summary` ("totally NSSA", section 2.7).
    Nssa {
        default_metric: u32,
        no_summary: bool,
    },
}

impl OspfAreaType {
    /// A stub area with the given default-route metric (summaries
    /// imported - the RFC 2328 default).
    pub fn stub(default_metric: u32) -> Self {
        Self::Stub {
            default_metric,
            no_summary: false,
        }
    }

    /// A totally-stubby stub area (no type-3 summaries except the
    /// injected default).
    pub fn stub_no_summary(default_metric: u32) -> Self {
        Self::Stub {
            default_metric,
            no_summary: true,
        }
    }

    /// An NSSA with the given default-route metric (summaries
    /// imported - the RFC 3101 section 2.7 default).
    pub fn nssa(default_metric: u32) -> Self {
        Self::Nssa {
            default_metric,
            no_summary: false,
        }
    }

    /// A totally-NSSA (no type-3 summaries except the type-3 default).
    pub fn nssa_no_summary(default_metric: u32) -> Self {
        Self::Nssa {
            default_metric,
            no_summary: true,
        }
    }

    pub fn is_stub(&self) -> bool {
        matches!(self, Self::Stub { .. })
    }

    pub fn is_nssa(&self) -> bool {
        matches!(self, Self::Nssa { .. })
    }

    /// Type-5 and type-4 LSAs are refused (flooded to no stub/NSSA area).
    pub fn is_stubby(&self) -> bool {
        self.is_stub() || self.is_nssa()
    }

    pub fn no_summary(&self) -> bool {
        match self {
            Self::Normal => false,
            Self::Stub { no_summary, .. } | Self::Nssa { no_summary, .. } => *no_summary,
        }
    }

    /// Metric of the border-router-injected default route, if any.
    pub fn default_metric(&self) -> Option<u32> {
        match self {
            Self::Normal => None,
            Self::Stub { default_metric, .. } | Self::Nssa { default_metric, .. } => {
                Some(*default_metric)
            }
        }
    }
}

/// OSPF interface network type (RFC 2328 section 9.1/section 9.4). Determines
/// how adjacencies form on the segment: point-to-point links always become
/// adjacent, broadcast segments elect a DR/BDR and only become adjacent with
/// them (section 10.4).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum OspfNetworkType {
    /// RFC 2328 section 9.1 point-to-point: every bidirectional neighbor
    /// becomes adjacent (the historical lr behavior - matches the
    /// `type ptp` BIRD/FRR configurations the interop labs pin).
    PointToPoint,
    /// RFC 2328 section 9.1 broadcast: the segment elects a DR/BDR (section
    /// 9.4) and adjacencies follow section 10.4. Hellos carry the elected
    /// DR/BDR IP interface addresses (section A.3.2) and the DR originates the
    /// Network-LSA (section 12.4.2).
    Broadcast,
}

impl OspfNetworkType {
    pub fn name(self) -> &'static str {
        match self {
            Self::PointToPoint => "point-to-point",
            Self::Broadcast => "broadcast",
        }
    }
}

/// Configuration for a new session.
///
/// `#[non_exhaustive]` allows new fields (e.g. `route_reflector_client`,
/// `route_reflector`, `peer_address`) to land on `main` between releases
/// without forcing every literal `SessionConfig { ... }` site to add the
/// new field at every minor. The `bgp` / `ospfv2` constructors stay the
/// source of truth for new fields; the FFI surface constructs via
/// `SessionConfig::bgp(..).with_*(..)` for new fields, falling back to
/// `SessionConfig { known_fields, ..SessionConfig::bgp(0, 0, 0) }` for
/// the raw FFI struct-expression form (the `..Default::default()` is
/// not available because `SessionConfig` does not implement `Default`
/// -- it has no single zero value across `kind`/`local_as`/`peer_as`).
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SessionConfig {
    pub kind: SessionKind,
    pub local_as: Asn,
    pub peer_as: Asn,
    pub local_bgp_id: RouterId,
    pub hold_time: u16,
    pub keepalive: u16,
    pub asn4: bool,
    /// Advertise and use RFC 2918 route refresh when the peer supports it.
    pub route_refresh: bool,
    /// Advertise and use RFC 7313 enhanced refresh when the peer supports it.
    pub enhanced_route_refresh: bool,
    /// Advertise RFC 7911 Add-Path (send + receive) for the session's
    /// families. Effective only when the peer also offers the capability;
    /// the router additionally limits how many paths per prefix are kept
    /// and advertised (see `DefaultRouter::set_add_path_max_paths`).
    pub add_path: bool,
    /// RFC 5549 Extended Next-Hop tuples advertised in OPEN. Each tuple
    /// is `(NLRI AFI, NLRI SAFI, Nexthop AFI)`; the canonical entry is
    /// `(1, 1, 2)` (IPv4 unicast NLRI resolved over an IPv6 next-hop).
    /// Effective only when the peer also offers the capability.
    pub extended_next_hop: Vec<(u16, u8, u16)>,
    /// Retain peer routes over an RFC 4724 graceful restart.
    pub graceful_restart: bool,
    /// Maximum restart duration advertised to the peer, in seconds.
    pub graceful_restart_time: u16,
    /// The speaker restarted with its forwarding state preserved
    /// (RFC 4724 section 4.1): the OPEN carries the R bit until every
    /// family's End-of-RIB re-advertisement finished. Propagated to
    /// [`lr_bgp::PeerConfig::graceful_restart_state`].
    pub graceful_restart_state: bool,
    /// Advertise RFC 9494 Long-Lived Graceful Restart and retain the
    /// peer's routes for the negotiated long-lived stale time after the
    /// RFC 4724 restart window elapses. Requires `graceful_restart`.
    pub long_lived_gr: bool,
    /// Long-Lived Stale Time (seconds) advertised per address family
    /// (RFC 9494 section 3.1).
    pub long_lived_stale_time: u32,
    /// Optional local cap (seconds) applied to the LLGR stale time
    /// received from peers (RFC 9494 section 4.2: received timers SHOULD be
    /// modifiable by local configuration). `None` = honour the peer.
    pub llgr_max_stale_time: Option<u32>,
    /// Minimum interval between UPDATE advertisements for one prefix.
    /// Zero disables MRAI batching for this session.
    pub mrai_ms: u64,
    pub mp_families: Vec<lr_core::nlri::NlriFamily>,
    /// FRR `bgp default ipv4-unicast`: when `true` (the default),
    /// IPv4 unicast is implicitly active for this peer even when
    /// `mp_families` does not list it. When `false`, IPv4 unicast must
    /// be added explicitly to `mp_families` to be active. The daemon
    /// populates this from the per-peer or router-level config; the
    /// FSM gates legacy-section IPv4 NLRI processing on it.
    pub default_ipv4_unicast: bool,
    /// FRR `neighbor X allowas-in N` / BIRD `allow local as`:
    /// the maximum number of times the local AS may appear in a
    /// received UPDATE's AS_PATH before the route is rejected. `0`
    /// (the default) rejects any occurrence; `N > 0` admits up to N
    /// occurrences; `u32::MAX` admits any number (FRR `allowas-any`).
    /// iBGP is exempt.
    pub local_as_tolerance: u32,
    /// FRR `neighbor X soft-reconfiguration inbound`: retain
    /// the pre-policy Adj-RIB-In so a policy reconfiguration can be
    /// applied without re-fetching from the peer. Off by default
    /// (FRR's default; the cost is duplicate RIB memory per peer).
    pub soft_reconfig_inbound: bool,
    /// Local interface address: used as NEXT_HOP for eBGP egress
    /// (next-hop-self) and as the local identity for Babel/OSPF runtimes.
    pub local_address: Option<lr_core::addr::IpAddr>,
    /// FRR `neighbor X next-hop-self [force]` / BIRD `next hop self` /
    /// `next hop keep`: the per-session NEXT_HOP egress policy layered over the
    /// topological role's RFC 4271 section 5.1.3/section 10 default. See
    /// `lr_bgp::NextHopPolicy`.
    pub next_hop_policy: lr_bgp::NextHopPolicy,
    /// OSPF area ID (0 = backbone).
    pub area_id: u32,
    /// OSPF area type policy (stub/NSSA, RFC 2328 section 3.6 + RFC 3101).
    pub ospf_area_type: OspfAreaType,
    /// OSPF interface MTU advertised in DBD packets (RFC 2328 section 10.6 -
    /// peers reject DBDs announcing a larger MTU). The daemon fills
    /// this from the kernel interface.
    pub ospf_mtu: u16,
    /// OSPF interface network type (RFC 2328 section 9.4). `PointToPoint`
    /// (the default) always becomes adjacent with every bidirectional
    /// neighbor; `Broadcast` gates adjacency on the section 10.4 DR/BDR
    /// relationship driven by the election results pushed via
    /// `DefaultRouter::set_ospf_dr_state`.
    pub ospf_network_type: OspfNetworkType,
    /// Our own segment identity (RFC 2328 section 12.4.1.2 transit-link Link
    /// Data on v2 - the IPv4 interface address; RFC 5340 section 4.1.2 on v3 -
    /// the Router ID). This is the value the section 10.4 adjacency decision
    /// compares against the elected DR/BDR when deciding whether *we*
    /// are one of them. `None` = the embedder has not supplied one
    /// (section 10.4 treats us as DR-Other).
    pub ospf_interface_ip: Option<u32>,
    /// The neighbor's segment identity (the v2 interface address / the
    /// v3 Router ID) - what a received Hello's DR/BDR fields are
    /// compared against when deciding whether the *neighbor* is DR/BDR.
    pub ospf_neighbor_ip: Option<u32>,
    /// RFC 2328 Appendix B `RxmtInterval` (BIRD `rxmtint`, FRR
    /// `retransmit-interval`): the gap at which an unacknowledged
    /// Database Description, LS-Request or LSA-Update is retransmitted
    /// to this neighbour. Stored in milliseconds because the
    /// underlying `DbExchange::poll` clock is millisecond-grained; the
    /// daemon converts the operator's seconds-grained config / argv
    /// value to ms at session-build time. The default 5_000 matches
    /// BIRD/FRR (and [`lr_ospf::exchange::RXMT_INTERVAL_MS`]); the
    /// field is per-session so a noisy satellite link can sit at 30 s
    /// without slowing a LAN neighbour on the same router. The OSPF
    /// runtime clamps a 0 ms value to 1 ms so the poll loop cannot
    /// busy-spin on `saturating_sub(now, last) >= 0`.
    pub ospf_rxmt_interval_ms: u64,
    /// RFC 5340 section A.3.1 Instance ID (FRR `ipv6 ospf6 instance-id`,
    /// BIRD `instance id`): the value this session's OSPFv3 packets
    /// carry in the header's byte 14 so several OSPF communities can
    /// share one link. OSPFv3 only - under v2 the same header slot is
    /// the AuType the authentication layer writes. The default 0
    /// matches every interface that never configured an instance
    /// (RFC 5340 section 4.2.2). The embedder keeps the receive side honest:
    /// it drops packets whose Instance ID does not match the receiving
    /// interface (section 4.2.2).
    pub ospf_instance_id: u8,
    /// Per-peer maximum-prefix limit (BIRD `maximum prefix`, FRR
    /// `maximum-prefix`). `None` = no limit.
    pub maximum_prefix: Option<u32>,
    /// Action when the limit is exceeded: warn / teardown / restart.
    pub maximum_prefix_action: lr_bgp::MaxPrefixAction,
    /// Early-warning threshold percentage (0..=100). 0 disables.
    pub maximum_prefix_threshold: u8,
    /// Re-establishment cooldown (seconds) for the `Restart` action.
    /// `0` keeps `Restart` equivalent to `Teardown`.
    pub maximum_prefix_restart_time: u32,
    /// RFC 4271 section 6.8 connection-collision group: BGP sessions sharing a
    /// group number are collision candidates. When an OPEN advances one
    /// of them out of OpenSent, the router examines the group siblings
    /// (section 6.8: OpenConfirm MUST, OpenSent MAY - FRR parity) and closes
    /// the losing transport with a Cease / Connection Collision
    /// Resolution NOTIFICATION (RFC 4486 subcode 7). `None` (the
    /// default) excludes a session from collision resolution entirely -
    /// single-transport peers never collide.
    pub collision_group: Option<u64>,
    /// section 6.8 TCP initiator role: `true` for a session whose transport the
    /// local system connected out on, `false` for an accepted (passive)
    /// transport. The section 6.8 convention - retain the connection initiated
    /// by the speaker with the higher BGP Identifier - is a statement
    /// about transport roles, which the router core cannot observe on
    /// its own (it is transport-agnostic), so the embedder supplies it.
    /// Only meaningful together with `collision_group`.
    pub locally_initiated: bool,
    /// True when the peer on the other end of this session is an RFC 4456
    /// route-reflector client of the local speaker. Propagated to
    /// [`lr_bgp::PeerConfig::route_reflector_client`] by
    /// [`crate::DefaultRouter::add_session`]; the reflection path in
    /// `lr_bgp::advertise` stamps ORIGINATOR_ID + CLUSTER_LIST only when
    /// *both* this flag and [`Self::route_reflector`].`enabled` are set
    /// (RFC 4456 section 3).
    pub route_reflector_client: bool,
    /// Route-reflector configuration for the local speaker (RFC 4456).
    /// Propagated to [`lr_bgp::PeerConfig::route_reflector`] by
    /// [`crate::DefaultRouter::add_session`]. Left at the default
    /// (`enabled = false`) when the local speaker is not a reflector;
    /// setting `enabled = true` activates the per-speaker reflection
    /// posture used together with [`Self::route_reflector_client`].
    pub route_reflector: lr_bgp::role::RouteReflectorConfig,
    /// The configured peer transport source IP address - the peer
    /// whose transport this session runs over. The router instance
    /// attaches this address to every BGP route learned from the
    /// session under the private
    /// [`lr_bgp::path::AttrType::LrPeerSourceAddress`] tag at
    /// InstallRoute time; the best-path comparator's step 8 (lr's
    /// tiebreak past the RFC 4271 section 9.1.2.2 (a)-(g) list) then
    /// compares the route's `next_hop` to the peer source - a
    /// route whose NEXT_HOP matches its peer source is the route
    /// the peer originated, winning over one the peer re-advertises.
    ///
    /// `None` (the default) when the embedder has not configured a
    /// peer transport address - FFI sessions, test scaffolds, or
    /// redistributed BGP routes whose transport origin is not
    /// known. The comparator's step 8 ties through to the remaining
    /// tiebreakers in that case.
    pub peer_address: Option<lr_core::addr::IpAddr>,
    /// FRR `neighbor X shutdown` / BIRD `disabled`: the peer is
    /// administratively down. The daemon's connector stays passive
    /// (no outbound dial), the listener refuses inbound SYNs from
    /// this peer's address, and a peer that was already Established
    /// is torn down with a Cease NOTIFICATION carrying subcode 2
    /// "Administrative Shutdown" (RFC 4486 section 3, RFC 8203 section 2).
    /// Propagated to [`lr_bgp::PeerConfig::admin_down`] by
    /// [`crate::DefaultRouter::add_session`]. Default `false`.
    pub admin_down: bool,
    /// RFC 8654 Extended Message capability. Propagated to
    /// [`lr_bgp::PeerConfig::extended_message`] by
    /// [`crate::DefaultRouter::add_session`]; the codec raises the
    /// per-message length ceiling to 65535 octets when negotiated.
    /// Default `false` (the codec stays at the RFC 4271 section 4.1 4096
    /// ceiling).
    pub extended_message: bool,
    /// RFC 9234 BGP Role capability. Propagated to
    /// [`lr_bgp::PeerConfig::bgp_role`] by
    /// [`crate::DefaultRouter::add_session`]; the OTC attribute path
    /// keeps running under [`Self::otc_role`] (set by the daemon at
    /// finalize time from the same config). `None` does not
    /// advertise the capability.
    pub bgp_role: Option<(lr_bgp::role::OtcRole, bool)>,
    /// FQDN capability (draft-walton-bgp-hostname-capability-02).
    /// Propagated to [`lr_bgp::PeerConfig::fqdn`].
    pub fqdn: Option<(String, String)>,
    /// Whether BFD is configured and enabled for the session (the
    /// draft's `BfdEnabled`). Propagated to
    /// [`lr_bgp::PeerConfig::bfd_enabled`]; the strict-mode capability
    /// is advertised only when this and [`Self::bfd_strict_mode`] are
    /// both true.
    pub bfd_enabled: bool,
    /// BFD Strict-Mode capability
    /// (draft-ietf-idr-bgp-bfd-strict-mode-19). Propagated to
    /// [`lr_bgp::PeerConfig::bfd_strict_mode`]. The FSM gates the
    /// KEEPALIVE/OpenConfirm transition on BFD Up when the peer also
    /// advertised the capability.
    pub bfd_strict_mode: bool,
    /// Software Version capability
    /// (draft-abraitis-bgp-version-capability-18). Propagated to
    /// [`lr_bgp::PeerConfig::software_version`].
    pub software_version: Option<String>,
    /// Wire encoding for the Software Version capability. Propagated
    /// to [`lr_bgp::PeerConfig::software_version_encoding`]; the
    /// decoder accepts both encodings regardless.
    pub software_version_encoding: lr_bgp::capabilities_extra::SoftwareVersionEncoding,
    /// PATHS-LIMIT capability
    /// (draft-ietf-idr-addpath-paths-limit-00). The triples are the
    /// local receive limits per AFI/SAFI; the router enforces them on
    /// ingress and caps egress at the peer's advertised limit.
    /// Propagated to [`lr_bgp::PeerConfig::paths_limit`].
    pub paths_limit: Vec<(u16, u8, u16)>,
    /// What to do when an inbound Add-Path path exceeds the local
    /// PATHS-LIMIT (draft-ietf-idr-addpath-paths-limit-00 section 4/section 5).
    /// Propagated to
    /// [`lr_bgp::PeerConfig::paths_limit_action`].
    pub paths_limit_action: lr_bgp::PathsLimitAction,
    /// Wire value for the "Maximum Number of Paths Reached" Cease subcode
    /// (draft-ietf-idr-addpath-paths-limit-00 section 4/section 7.2 - the IANA
    /// value is still TBD, so the operator picks it). `None` keeps the section
    /// 5 graceful handling even with the `Teardown` action. Propagated to
    /// [`lr_bgp::PeerConfig::paths_limit_cease_subcode`].
    pub paths_limit_cease_subcode: Option<u8>,
    /// Link-Local Next Hop capability
    /// (draft-ietf-idr-linklocal-capability-06). Propagated to
    /// [`lr_bgp::PeerConfig::link_local_next_hop`].
    pub link_local_next_hop: bool,
    /// RFC 5291 ORF capability. Propagated to
    /// [`lr_bgp::PeerConfig::orf`].
    pub orf: Vec<lr_bgp::capabilities_extra::OrfEntry>,
    /// RFC 5291 ORF entries to send to the peer once the session
    /// establishes. Each entry is per address family; the router sends
    /// an IMMEDIATE ORF update only when the local capability mode is
    /// SEND/BOTH and the peer advertised RECEIVE/BOTH. The lifetime of
    /// the entries is the session: a re-established session resends
    /// them.
    pub orf_entries: Vec<(
        lr_core::nlri::NlriFamily,
        Vec<lr_bgp::message::AddressPrefixOrf>,
    )>,
    /// RFC 9234 OTC role override. When `Some(role)`, propagated to
    /// [`lr_bgp::PeerConfig::otc_role`] by
    /// [`crate::DefaultRouter::add_session`]; the OTC attribute path
    /// (RFC 9234 section 5) uses this role for ingress/egress decisions. The
    /// daemon sets this from the same `[bgp] bgp_role` / `peer.bgp_role`
    /// config that drives the BGP Role capability (code 9), so the
    /// two stay in sync; an explicit FFI-set `PeerConfig::otc_role`
    /// still takes precedence for embedders that want to drive them
    /// independently.
    pub otc_role: Option<lr_bgp::role::OtcRole>,
}

impl SessionConfig {
    pub fn bgp(local_as: Asn, peer_as: Asn, local_bgp_id: RouterId) -> Self {
        Self {
            kind: SessionKind::Bgp,
            local_as,
            peer_as,
            local_bgp_id,
            hold_time: 90,
            keepalive: 0,
            asn4: true,
            route_refresh: true,
            enhanced_route_refresh: true,
            add_path: false,
            extended_next_hop: Vec::new(),
            graceful_restart: true,
            graceful_restart_time: 120,
            graceful_restart_state: false,
            long_lived_gr: false,
            long_lived_stale_time: 0,
            llgr_max_stale_time: None,
            // RFC 4271 section 9.2.1.1 *suggests* 30 s for eBGP and 5 s for
            // iBGP, but both references ship no pacing: FRR's
            // `neighbor PEER advertisement-interval` defaults to 0 and
            // BIRD does not implement MRAI at all (its roadmap tracks
            // it as a missing feature). The default matches them - a
            // paced lr peer re-advertises a steady-state change up to
            // 30 s later than either, and pays one pacing anchor per
            // advertised prefix per session they never allocate.
            // `with_mrai_ms` (or the daemon's `[bgp]` / per-peer
            // `mrai_ms` key) restores the interval, 0..=600000 ms.
            mrai_ms: 0,
            // Advertise MP-BGP for IPv4 unicast (RFC 4760). Modern
            // speakers (BIRD 2, FRR) require the capability to match one
            // of their channels - without it BIRD refuses the session
            // with "Required capability missing".
            mp_families: vec![lr_core::nlri::NlriFamily::IPV4_UNICAST],
            // W2.1: FRR `bgp default ipv4-unicast` defaults to on. The
            // daemon overrides per-peer when `[bgp] default_ipv4_unicast
            // = false` is set, then `add_session` propagates it here.
            default_ipv4_unicast: true,
            local_as_tolerance: 0,
            soft_reconfig_inbound: false,
            local_address: None,
            next_hop_policy: lr_bgp::NextHopPolicy::Role,
            area_id: 0,
            ospf_area_type: OspfAreaType::Normal,
            ospf_mtu: 1500,
            ospf_network_type: OspfNetworkType::PointToPoint,
            ospf_interface_ip: None,
            ospf_neighbor_ip: None,
            ospf_rxmt_interval_ms: lr_ospf::exchange::RXMT_INTERVAL_MS,
            ospf_instance_id: 0,
            maximum_prefix: None,
            maximum_prefix_action: lr_bgp::MaxPrefixAction::Warn,
            maximum_prefix_threshold: 75,
            maximum_prefix_restart_time: 0,
            collision_group: None,
            locally_initiated: false,
            route_reflector_client: false,
            route_reflector: lr_bgp::role::RouteReflectorConfig::default(),
            peer_address: None,
            admin_down: false,
            extended_message: false,
            bgp_role: None,
            fqdn: None,
            bfd_enabled: false,
            bfd_strict_mode: false,
            software_version: None,
            software_version_encoding: lr_bgp::capabilities_extra::SoftwareVersionEncoding::Latest,
            paths_limit: Vec::new(),
            paths_limit_action: lr_bgp::PathsLimitAction::Discard,
            paths_limit_cease_subcode: None,
            link_local_next_hop: false,
            orf: Vec::new(),
            orf_entries: Vec::new(),
            otc_role: None,
        }
    }

    /// Enable BFD liveness for this session (the draft's
    /// `BfdEnabled`). The embedder still reports the actual BFD state
    /// through [`crate::RouterInstance::set_bfd_state`].
    pub fn with_bfd(mut self) -> Self {
        self.bfd_enabled = true;
        self
    }

    /// Enable the BFD Strict-Mode capability
    /// (draft-ietf-idr-bgp-bfd-strict-mode-19). Implies
    /// [`Self::with_bfd`]: strict-mode has no effect without BFD.
    pub fn with_bfd_strict_mode(mut self) -> Self {
        self.bfd_enabled = true;
        self.bfd_strict_mode = true;
        self
    }

    /// Select the outgoing Software Version capability encoding
    /// (draft-abraitis-bgp-version-capability-18). The default is the
    /// latest encoding; `Draft11` emits the older length-prefixed
    /// value for a peer that has not updated.
    pub fn with_software_version_encoding(
        mut self,
        encoding: lr_bgp::capabilities_extra::SoftwareVersionEncoding,
    ) -> Self {
        self.software_version_encoding = encoding;
        self
    }

    /// Override the MP-BGP address families advertised in OPEN.
    pub fn with_mp_families(mut self, families: Vec<lr_core::nlri::NlriFamily>) -> Self {
        self.mp_families = families;
        self
    }

    /// Install RFC 5291 Address Prefix ORF entries to send to the peer
    /// once the session establishes. Replaces any entries previously
    /// configured for the same family.
    pub fn with_orf_entries(
        mut self,
        family: lr_core::nlri::NlriFamily,
        entries: Vec<lr_bgp::message::AddressPrefixOrf>,
    ) -> Self {
        self.orf_entries.retain(|(f, _)| *f != family);
        if !entries.is_empty() {
            self.orf_entries.push((family, entries));
        }
        self
    }

    /// Advertise RFC 7911 Add-Path for this session's families (send +
    /// receive). Requires the peer to offer the capability too.
    pub fn with_add_path(mut self) -> Self {
        self.add_path = true;
        self
    }

    /// Advertise the PATHS-LIMIT capability
    /// (draft-ietf-idr-addpath-paths-limit-00 section 3) and cap the number
    /// of Add-Path paths accepted per prefix at `limit` for `family`.
    /// A zero limit is ignored (the draft's sentinel). Effective only
    /// when Add-Path is negotiated for the family.
    pub fn with_paths_limit(mut self, family: lr_core::nlri::NlriFamily, limit: u16) -> Self {
        if limit != 0 && !self.paths_limit.contains(&(family.afi, family.safi, limit)) {
            self.paths_limit.push((family.afi, family.safi, limit));
        }
        self
    }

    /// Set what happens when an inbound Add-Path path exceeds the local
    /// PATHS-LIMIT (draft-ietf-idr-addpath-paths-limit-00 section 4/section 5):
    /// the default discards the excess paths (section 5 graceful handling);
    /// `Teardown` terminates the peering with the section 4 "Maximum Number of
    /// Paths Reached" Cease NOTIFICATION. The teardown needs a wire value for
    /// the subcode - [`Self::with_paths_limit_cease_subcode`] - because the
    /// draft's IANA registration is still TBD (section 7.2); without one the
    /// enforcement stays on the graceful path.
    pub fn with_paths_limit_action(mut self, action: lr_bgp::PathsLimitAction) -> Self {
        self.paths_limit_action = action;
        self
    }

    /// Set the wire value for the "Maximum Number of Paths Reached"
    /// Cease subcode (draft-ietf-idr-addpath-paths-limit-00 section 4).
    /// Operators on the `Teardown` action set the value their peer
    /// and lr agreed on; the default flips to the IANA-assigned
    /// number once the registry entry lands (section 7.2).
    pub fn with_paths_limit_cease_subcode(mut self, subcode: u8) -> Self {
        self.paths_limit_cease_subcode = Some(subcode);
        self
    }

    /// Advertise RFC 5549 Extended Next-Hop with the canonical
    /// `(1, 1, 2)` tuple - IPv4 unicast NLRI resolved over an IPv6
    /// next-hop. Effective only when the peer also offers the capability.
    /// Idempotent: calling twice adds the tuple once.
    pub fn with_extended_next_hop(mut self) -> Self {
        let t = (1, 1, 2);
        if !self.extended_next_hop.contains(&t) {
            self.extended_next_hop.push(t);
        }
        self
    }

    /// Advertise an arbitrary RFC 5549 Extended Next-Hop tuple
    /// `(NLRI AFI, NLRI SAFI, Nexthop AFI)`. Idempotent.
    pub fn with_extended_next_hop_tuple(
        mut self,
        nlri_afi: u16,
        nlri_safi: u8,
        nexthop_afi: u16,
    ) -> Self {
        let t = (nlri_afi, nlri_safi, nexthop_afi);
        if !self.extended_next_hop.contains(&t) {
            self.extended_next_hop.push(t);
        }
        self
    }

    /// Configure RFC 4724 graceful-restart advertisement and retention.
    pub fn with_graceful_restart(mut self, restart_time_secs: u16) -> Self {
        self.graceful_restart = restart_time_secs != 0;
        self.graceful_restart_time = restart_time_secs.min(0x0fff);
        self
    }

    /// Declare the RFC 4724 section 4.1 restart state: the speaker restarted
    /// with its forwarding state preserved, so the OPEN carries the R
    /// bit until every family's End-of-RIB re-advertisement finished.
    /// Set by the embedder when it resumes with the FIB intact; leave
    /// off for a plain start.
    pub fn with_graceful_restart_state(mut self, state: bool) -> Self {
        self.graceful_restart_state = state;
        self
    }

    /// Advertise RFC 9494 Long-Lived Graceful Restart with the given
    /// stale time (seconds) and retain the peer's routes accordingly.
    /// Zero disables LLGR for this session.
    pub fn with_long_lived_gr(mut self, stale_time_secs: u32) -> Self {
        self.long_lived_gr = stale_time_secs != 0;
        self.long_lived_stale_time = stale_time_secs;
        self
    }

    /// Cap the LLGR stale time received from peers (RFC 9494 section 4.2).
    pub fn with_llgr_max_stale_time(mut self, cap_secs: u32) -> Self {
        self.llgr_max_stale_time = Some(cap_secs);
        self
    }

    /// Override the RFC 4271 MRAI interval for this BGP session.
    /// Set to zero to disable batching.
    pub fn with_mrai_ms(mut self, mrai_ms: u64) -> Self {
        self.mrai_ms = mrai_ms;
        self
    }

    /// Set the local interface address (next-hop-self / protocol identity).
    pub fn with_local_address(mut self, addr: lr_core::addr::IpAddr) -> Self {
        self.local_address = Some(addr);
        self
    }

    /// Set the per-session NEXT_HOP egress policy (FRR
    /// `neighbor X next-hop-self [force]` / BIRD `next hop self` /
    /// `next hop keep`; see `lr_bgp::NextHopPolicy`). The policy
    /// rewrites or preserves the NEXT_HOP of advertised routes
    /// relative to the topological role's default.
    pub fn with_next_hop_policy(mut self, policy: lr_bgp::NextHopPolicy) -> Self {
        self.next_hop_policy = policy;
        self
    }

    /// Set the peer's transport source address: the router instance
    /// attaches this address to every BGP route learned from the
    /// session under the private
    /// `LrPeerSourceAddress` attribute tag; the best-path comparator's
    /// step 8 (lr's tiebreak past the RFC 4271 section 9.1.2.2 (a)-(g) list)
    /// then compares the route's `next_hop` to the peer source
    /// -- a route whose NEXT_HOP matches its peer source is the route
    /// the peer originated (IGP cost zero by construction), winning
    /// over one the peer re-advertises.
    pub fn with_peer_address(mut self, addr: lr_core::addr::IpAddr) -> Self {
        self.peer_address = Some(addr);
        self
    }

    /// Set the OSPF area type policy (stub/NSSA) of the area this
    /// session attaches to (RFC 2328 section 3.6, RFC 3101). Ignored for
    /// non-OSPF sessions.
    pub fn with_ospf_area_type(mut self, area_type: OspfAreaType) -> Self {
        self.ospf_area_type = area_type;
        self
    }

    /// Configure per-peer maximum-prefix (BIRD `maximum prefix`, FRR
    /// `maximum-prefix`). When the peer's Adj-RIB-In exceeds `limit`
    /// prefixes the router fires `action`. The early-warning threshold
    /// defaults to 75% (BIRD/FRR convention).
    pub fn with_maximum_prefix(mut self, limit: u32, action: lr_bgp::MaxPrefixAction) -> Self {
        self.maximum_prefix = Some(limit);
        self.maximum_prefix_action = action;
        self
    }

    /// Override the early-warning threshold percentage (0..=100). 0
    /// disables the warning. Takes effect only when
    /// [`with_maximum_prefix`] is also set.
    pub fn with_maximum_prefix_threshold(mut self, pct: u8) -> Self {
        self.maximum_prefix_threshold = pct.min(100);
        self
    }

    /// Set the re-establishment cooldown (seconds) for the `Restart`
    /// max-prefix action (FRR `bgp maximum-prefix restart <secs>`,
    /// BIRD `restart time`). Takes effect only when
    /// [`with_maximum_prefix`] is also set with [`MaxPrefixAction::Restart`];
    /// `0` keeps `Restart` equivalent to `Teardown`.
    pub fn with_maximum_prefix_restart_time(mut self, secs: u32) -> Self {
        self.maximum_prefix_restart_time = secs;
        self
    }

    /// Set the OSPF interface MTU (RFC 2328 section 10.6).
    pub fn with_ospf_mtu(mut self, mtu: u16) -> Self {
        self.ospf_mtu = mtu;
        self
    }

    /// Set the OSPF interface network type (RFC 2328 section 9.4). Broadcast
    /// segments gate adjacency on the elected DR/BDR (section 10.4) and take
    /// part in Network-LSA origination (section 12.4.2) on the daemon side.
    pub fn with_ospf_network_type(mut self, network: OspfNetworkType) -> Self {
        self.ospf_network_type = network;
        self
    }

    /// Set our own identity on the OSPF segment: the IPv4 interface
    /// address on v2 (section 10.4 identity and transit-link Link Data,
    /// section 12.4.1.2) or the Router ID on v3 (RFC 5340 section 4.1.2).
    pub fn with_ospf_interface_ip(mut self, ip: u32) -> Self {
        self.ospf_interface_ip = Some(ip);
        self
    }

    /// Set the neighbor's identity on the OSPF segment (the v2
    /// interface address / the v3 Router ID - what the elected DR/BDR
    /// is compared against, section 10.4).
    pub fn with_ospf_neighbor_ip(mut self, ip: u32) -> Self {
        self.ospf_neighbor_ip = Some(ip);
        self
    }

    /// Set the RFC 2328 Appendix B `RxmtInterval` (BIRD `rxmtint`,
    /// FRR `retransmit-interval`) in milliseconds - the gap at which
    /// the OSPF exchange driver retransmits an unacknowledged DBD,
    /// LS-Request or LSA-Update. A 0 ms value is clamped to 1 ms so
    /// the poll loop cannot busy-spin on a 0 ms `saturating_sub`
    /// floor (matches the [`lr_ospf::exchange::DbExchange::with_rxmt_interval`]
    /// contract). The default 5_000 ms (BIRD/FRR default) is left
    /// in place when this builder is not called.
    pub fn with_ospf_rxmt_interval(mut self, ms: u64) -> Self {
        self.ospf_rxmt_interval_ms = ms.max(1);
        self
    }

    /// RFC 5340 section A.3.1 Instance ID for an OSPFv3 session (FRR
    /// `ipv6 ospf6 instance-id`, BIRD `instance id`): the value every
    /// packet this session emits carries in the header's byte 14, so
    /// several OSPF communities can share one link without reading
    /// each other's traffic. No-op for OSPFv2 and Babel sessions -
    /// under v2 the same header slot is the authentication AuType.
    /// The default 0 is what every interface that never configured an
    /// instance runs (RFC 5340 section 4.2.2).
    pub fn with_ospf_instance_id(mut self, instance_id: u8) -> Self {
        if matches!(self.kind, SessionKind::Ospfv3) {
            self.ospf_instance_id = instance_id;
        }
        self
    }

    /// Mark this BGP session as a route-reflector client (RFC 4456 section 3).
    /// Sets [`Self::route_reflector_client`] = `true`; the reflection
    /// path also requires [`Self::route_reflector`]`.`[`enabled`]
    /// = `true` on the local speaker, which the builder does NOT
    /// flip implicitly (per RFC 4456 section 3, the two flags are
    /// independent so a non-reflector with an accidentally set
    /// `rr_client` flag does not stamp reflection attributes).
    ///
    /// No-op for OSPF / Babel sessions.
    ///
    /// [`enabled`]: lr_bgp::role::RouteReflectorConfig::enabled
    pub fn with_route_reflector_client(mut self) -> Self {
        self.route_reflector_client = true;
        self
    }

    /// Configure the local speaker as an RFC 4456 route reflector with
    /// the given cluster id. When `cluster_id` is `None`, the effective
    /// cluster id falls back to the local BGP identifier (see
    /// [`lr_bgp::role::RouteReflectorConfig::effective_cluster_id`]).
    ///
    /// Sets [`Self::route_reflector`]`.`[`enabled`] = `true` and stamps
    /// the cluster id; reflection still requires the per-peer flag
    /// [`Self::with_route_reflector_client`] to be set on the sessions
    /// whose peer is a client.
    ///
    /// No-op for OSPF / Babel sessions.
    ///
    /// [`enabled`]: lr_bgp::role::RouteReflectorConfig::enabled
    pub fn with_route_reflector(mut self, cluster_id: Option<lr_bgp::role::ClusterId>) -> Self {
        self.route_reflector.enabled = true;
        if let Some(c) = cluster_id {
            self.route_reflector.cluster_id = c;
        }
        self
    }

    /// Mark this peer as administratively down (FRR `neighbor X
    /// shutdown`, BIRD `disabled`). The daemon's connector stays
    /// passive (no outbound dial), the listener refuses inbound SYNs
    /// from this peer's address, and a peer that was already
    /// Established is torn down with a Cease NOTIFICATION carrying
    /// subcode 2 "Administrative Shutdown" (RFC 4486 section 3, RFC 8203
    /// section 2). Pass `false` to undo a previously-set shutdown (FRR `no
    /// neighbor X shutdown`, BIRD `disabled no`).
    ///
    /// No-op for OSPF / Babel sessions (the daemon consults the
    /// BGP-only connector / listener surface; OSPF / Babel admin-down
    /// is the embedder's responsibility via `remove_session`).
    pub fn with_admin_down(mut self, admin_down: bool) -> Self {
        self.admin_down = admin_down;
        self
    }

    /// Build an OSPFv2 session config.
    pub fn ospfv2(router_id: RouterId, area_id: u32) -> Self {
        Self {
            kind: SessionKind::Ospfv2,
            local_as: Asn(0),
            peer_as: Asn(0),
            local_bgp_id: router_id,
            hold_time: 0,
            keepalive: 0,
            asn4: false,
            route_refresh: false,
            enhanced_route_refresh: false,
            add_path: false,
            extended_next_hop: Vec::new(),
            graceful_restart: false,
            graceful_restart_time: 0,
            graceful_restart_state: false,
            long_lived_gr: false,
            long_lived_stale_time: 0,
            llgr_max_stale_time: None,
            mrai_ms: 0,
            mp_families: Vec::new(),
            default_ipv4_unicast: true,
            local_as_tolerance: 0,
            soft_reconfig_inbound: false,
            local_address: None,
            next_hop_policy: lr_bgp::NextHopPolicy::Role,
            area_id,
            ospf_area_type: OspfAreaType::Normal,
            ospf_mtu: 1500,
            ospf_network_type: OspfNetworkType::PointToPoint,
            ospf_interface_ip: None,
            ospf_neighbor_ip: None,
            ospf_rxmt_interval_ms: lr_ospf::exchange::RXMT_INTERVAL_MS,
            ospf_instance_id: 0,
            maximum_prefix: None,
            maximum_prefix_action: lr_bgp::MaxPrefixAction::Warn,
            maximum_prefix_threshold: 75,
            maximum_prefix_restart_time: 0,
            collision_group: None,
            locally_initiated: false,
            route_reflector_client: false,
            route_reflector: lr_bgp::role::RouteReflectorConfig::default(),
            peer_address: None,
            admin_down: false,
            extended_message: false,
            bgp_role: None,
            fqdn: None,
            bfd_enabled: false,
            bfd_strict_mode: false,
            software_version: None,
            software_version_encoding: lr_bgp::capabilities_extra::SoftwareVersionEncoding::Latest,
            paths_limit: Vec::new(),
            paths_limit_action: lr_bgp::PathsLimitAction::Discard,
            paths_limit_cease_subcode: None,
            link_local_next_hop: false,
            orf: Vec::new(),
            orf_entries: Vec::new(),
            otc_role: None,
        }
    }

    /// Build an OSPFv3 session config (RFC 5340): the same shared-area
    /// machinery as [`Self::ospfv2`], marked `Ospfv3` so the area runs
    /// v3 end to end (16-byte packet headers, 16-bit v3 LSA types,
    /// IPv6 route publication). Router IDs stay 32-bit; interfaces need
    /// no address at all - Hellos ride IPv6 link-local multicast.
    pub fn ospfv3(router_id: RouterId, area_id: u32) -> Self {
        let mut cfg = Self::ospfv2(router_id, area_id);
        cfg.kind = SessionKind::Ospfv3;
        cfg
    }

    /// Build a Babel session config.
    pub fn babel(local_addr: lr_core::addr::IpAddr) -> Self {
        Self {
            kind: SessionKind::Babel,
            local_as: Asn(0),
            peer_as: Asn(0),
            local_bgp_id: RouterId::from_u32(0),
            hold_time: 0,
            keepalive: 0,
            asn4: false,
            route_refresh: false,
            enhanced_route_refresh: false,
            add_path: false,
            extended_next_hop: Vec::new(),
            graceful_restart: false,
            graceful_restart_time: 0,
            graceful_restart_state: false,
            long_lived_gr: false,
            long_lived_stale_time: 0,
            llgr_max_stale_time: None,
            mrai_ms: 0,
            mp_families: Vec::new(),
            default_ipv4_unicast: true,
            local_as_tolerance: 0,
            soft_reconfig_inbound: false,
            local_address: Some(local_addr),
            next_hop_policy: lr_bgp::NextHopPolicy::Role,
            area_id: 0,
            ospf_area_type: OspfAreaType::Normal,
            ospf_mtu: 1500,
            ospf_network_type: OspfNetworkType::PointToPoint,
            ospf_interface_ip: None,
            ospf_neighbor_ip: None,
            ospf_rxmt_interval_ms: lr_ospf::exchange::RXMT_INTERVAL_MS,
            ospf_instance_id: 0,
            maximum_prefix: None,
            maximum_prefix_action: lr_bgp::MaxPrefixAction::Warn,
            maximum_prefix_threshold: 75,
            maximum_prefix_restart_time: 0,
            collision_group: None,
            locally_initiated: false,
            route_reflector_client: false,
            route_reflector: lr_bgp::role::RouteReflectorConfig::default(),
            peer_address: None,
            admin_down: false,
            extended_message: false,
            bgp_role: None,
            fqdn: None,
            bfd_enabled: false,
            bfd_strict_mode: false,
            software_version: None,
            software_version_encoding: lr_bgp::capabilities_extra::SoftwareVersionEncoding::Latest,
            paths_limit: Vec::new(),
            paths_limit_action: lr_bgp::PathsLimitAction::Discard,
            paths_limit_cease_subcode: None,
            link_local_next_hop: false,
            orf: Vec::new(),
            orf_entries: Vec::new(),
            otc_role: None,
        }
    }
}

/// Operational statistics tracked by the router core for one session
///.
///
/// Complements [`SessionSummary`] with monotonic counters and
/// timestamps that the BIRD-style `show session <handle>` surface
/// renders. The BGP message counters (`open`/`update`/`notification`/
/// `keepalive`/`route_refresh`, by direction) already live on
/// [`lr_bgp::PeerMessageStats`] and are surfaced separately; this
/// struct carries the per-session *operational* state that no
/// lower-layer type exposes uniformly across BGP / OSPF / Babel.
///
/// All timestamps are millisecond ticks of the router's logical clock
/// (`DefaultRouter::now_ms`), so they advance only while the router
/// is being driven. Zero means "never observed".
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub struct SessionStats {
    /// Logical time (ms since router epoch) of the most recent
    /// transition into the protocol's fully-established state
    /// (BGP `Established`, OSPF `Full`, Babel `Up`). Zero before the
    /// first establishment.
    pub established_at_ms: u64,
    /// Logical time of the most recent state transition (any
    /// direction). Zero before the first transition.
    pub last_transition_at_ms: u64,
    /// Total number of state transitions since session creation
    /// (monotonic - never reset, even across BGP session
    /// re-establishment, matching FRR `NeighborCaps`/BIRD `state
    /// changes` parity).
    pub state_transitions: u64,
    /// Most recent error cause, encoded as a small enum so the
    /// value stays `Copy` and the wire format stable. Zero means
    /// "no error observed since the last reset".
    pub last_error: SessionErrorKind,
    /// Logical time of the most recent error. Zero when no error
    /// has been observed.
    pub last_error_at_ms: u64,
    /// Logical time of the most recent KEEPALIVE received from the
    /// peer (BGP only; zero for OSPF/Babel which do not use
    /// KEEPALIVE). Updated by the router core's `feed_input_at`
    /// path when the `PeerMessageStats::keepalive_received` counter
    /// advances - the router observes the counter delta rather
    /// than threading a timestamp through the FSM's `feed_bytes`,
    /// so the FSM's public API stays unchanged.
    ///
    /// This is the "peer response speed" health metric issue #52
    /// asks for: a recent `last_keepalive_received_ms` means the
    /// peer is alive and responsive; a stale value (relative to
    /// `now_ms` and the negotiated hold time) means the session is
    /// heading for a hold-timer expiry.
    pub last_keepalive_received_ms: u64,
}

/// Coarse classification of the most recent error that ended a
/// session, exposed as a small numeric tag so `SessionStats` stays
/// `Copy` and the wire format stays stable across releases.
///
/// `#[non_exhaustive]` allows new variants (e.g. `OspfKill`,
/// `OspfSeqMismatch`, `OspfBadLsa`) to land on `main` between
/// releases without forcing every `match SessionErrorKind { ... }`
/// site to grow a new arm at every minor. The discriminant values
/// are stable across releases (the `#[repr(u8)]` is part of the
/// wire format) - new variants are appended to the end.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
#[repr(u8)]
#[non_exhaustive]
pub enum SessionErrorKind {
    /// No error observed since the last session reset (the default).
    #[default]
    None = 0,
    /// RFC 4271 section 6.6 NOTIFICATION received from the peer.
    NotificationReceived = 1,
    /// The transport closed without an explicit NOTIFICATION
    /// (TCP reset, EOF, connect timeout).
    TransportClosed = 2,
    /// RFC 4271 section 6.5 hold-timer expiry.
    HoldTimerExpired = 3,
    /// A wire codec error made the peer unrecoverable.
    ParseError = 4,
    /// The session was closed by operator action (`ManualStop`,
    /// `lrctl shutdown`, max-prefix teardown).
    Manual = 5,
    /// Anything not enumerated above - the FSM reports a Close
    /// without further classification.
    Other = 6,
    /// OSPF neighbour killed by an unrecoverable mismatch (RFC 2328 section
    /// 10.6 - AdjOk? / section 10.3 - Hello parameter mismatch). The OSPF
    /// equivalent of `NotificationReceived`: the peer was reachable but the
    /// adjacency cannot come up because of a Hello / option mismatch that the
    /// FSM does not recover from.
    OspfKill = 7,
    /// OSPF DBD sequence mismatch (RFC 2328 section 10.9 / Fig. 12). The
    /// exchange FSM restarts the adjacency from ExStart; the kind
    /// records the last mismatch rather than counting every restart
    /// (the restart counter lives in `SessionStats::state_transitions`).
    OspfSeqMismatch = 8,
    /// OSPF received a malformed or inconsistent LSA in an LS-Update or
    /// LS-Request (RFC 2328 section 13.7 / section A.3 - Bad LSA event). The
    /// peer is reset; the offending LSA is dropped from the LSDB and the
    /// adjacency re-floods from the ExStart state.
    OspfBadLsa = 9,
    /// BFD reported Down for a session with BFD configured. The FSM
    /// sends Cease / BFD Down (6/10, RFC 9384 section 4.1) and the peer's
    /// routes are purged rather than retained under graceful restart:
    /// the forwarding path failed, so keeping them would blackhole
    /// traffic (draft-ietf-idr-bgp-bfd-strict-mode-19 section 8.7.2).
    BfdDown = 10,
    /// OSPF `1-WayReceived` (RFC 2328 section 10.2): the neighbour's Hellos
    /// no longer list us, so the two-way communication the adjacency
    /// was built on is gone. The neighbour FSM demotes from 2-Way or
    /// greater to `Init` and the exchange lists are cleared; the
    /// session stays open and the adjacency re-forms through a fresh
    /// exchange once the peer lists us again.
    OspfOneWay = 11,
}

impl SessionErrorKind {
    /// Stable wire name for the BIRD-style `show` output. The string
    /// is part of the operator-visible protocol - do not rename it
    /// without bumping the major version.
    pub fn as_str(self) -> &'static str {
        match self {
            Self::None => "none",
            Self::NotificationReceived => "notification-received",
            Self::TransportClosed => "transport-closed",
            Self::HoldTimerExpired => "hold-timer-expired",
            Self::ParseError => "parse-error",
            Self::Manual => "manual",
            Self::Other => "other",
            Self::OspfKill => "ospf-kill",
            Self::OspfSeqMismatch => "ospf-seq-mismatch",
            Self::OspfBadLsa => "ospf-bad-lsa",
            Self::BfdDown => "bfd-down",
            Self::OspfOneWay => "ospf-one-way",
        }
    }
}

impl SessionStats {
    /// Record a state transition at the given logical time. The
    /// caller passes the new established-state so the
    /// `established_at_ms` field latches only on the up-transition.
    pub fn record_transition(&mut self, now_ms: u64, established: bool) {
        self.last_transition_at_ms = now_ms;
        self.state_transitions = self.state_transitions.saturating_add(1);
        if established {
            self.established_at_ms = now_ms;
        }
    }

    /// Record an error cause at the given logical time. Idempotent
    /// across consecutive calls with the same kind - only the
    /// timestamp advances.
    pub fn record_error(&mut self, kind: SessionErrorKind, now_ms: u64) {
        self.last_error = kind;
        self.last_error_at_ms = now_ms;
    }

    /// Uptime (ms since the most recent establishment). Zero when
    /// the session has never established.
    pub fn uptime_ms(&self, now_ms: u64) -> u64 {
        if self.established_at_ms == 0 {
            0
        } else {
            now_ms.saturating_sub(self.established_at_ms)
        }
    }
}

/// Operational summary of one session - the introspection view behind
/// management surfaces (`lr-daemon` runtime API, FFI dumps, bindings).
///
/// Produced by [`crate::DefaultRouter::session_summaries`]; fields outside
/// the session's protocol are zero/`None`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct SessionSummary {
    /// Opaque session handle.
    pub handle: SessionHandle,
    /// Protocol kind: `"bgp"`, `"ospf"` or `"babel"`.
    pub kind: &'static str,
    /// Configured local AS (BGP only).
    pub local_as: Asn,
    /// Configured peer AS (BGP only).
    pub peer_as: Asn,
    /// Current protocol state name (`"Established"`, `"Full"`, `"Up"`, ...).
    pub state: &'static str,
    /// Whether the session is currently fully established.
    pub established: bool,
    /// BGP identifier advertised by the peer (BGP only, post-OPEN).
    pub peer_bgp_id: Option<RouterId>,
    /// Hold time negotiated on the current connection (BGP only).
    pub negotiated_hold_time: u16,
    /// Routes currently held in this session's Adj-RIB-In.
    pub adj_rib_in_len: usize,
    /// UPDATE messages received from the peer (BGP only; 0 for
    /// OSPF/Babel, whose update mechanisms are not BGP UPDATEs).
    /// Monotonic across session re-establishment - see
    /// [`lr_bgp::PeerMessageStats`].
    pub updates_received: u64,
    /// UPDATE messages sent to the peer (BGP only; 0 for OSPF/Babel).
    /// Monotonic across session re-establishment.
    pub updates_sent: u64,
    /// Full per-message BGP counters (open/update/notification/
    /// keepalive/route_refresh, by direction). Zero for non-BGP
    /// sessions (OSPF/Babel do not have BGP's PDU taxonomy). The
    /// `updates_received` / `updates_sent` fields above are
    /// convenience copies of `message_stats.update_received` /
    /// `message_stats.update_sent`, retained so existing callers
    /// that read only those two do not have to be updated.
    ///
    /// Added so the metrics exporter and `show sessions
    /// detail` can surface the full per-PDU breakdown (BIRD `show
    /// protocols all <name>` parity) without a second router query.
    pub message_stats: lr_bgp::PeerMessageStats,
    /// Per-session operational statistics: uptime,
    /// transition count, last error kind + time.
    pub stats: SessionStats,
    /// Uptime of the most recent establishment (ms since it latched,
    /// on the router's logical clock - zero when the session never
    /// established). The value is computed at snapshot time so every
    /// consumer that renders an "uptime" reads a growing age instead
    /// of re-deriving it from the `stats` timestamps.
    pub uptime_ms: u64,
    /// The peer's FQDN/hostname capability value
    /// (draft-walton-bgp-hostname-capability-02), `(hostname, domain)`.
    /// `None` when the peer did not advertise it (or the session is not
    /// BGP).
    pub peer_fqdn: Option<(String, String)>,
    /// The peer's Software Version capability value
    /// (draft-abraitis-bgp-version-capability-18). `None` when the peer
    /// did not advertise it (or the session is not BGP).
    pub peer_software_version: Option<String>,
}

/// One session.
pub struct Session {
    pub handle: SessionHandle,
    pub kind: SessionKind,
    pub state: &'static str,
    pub established: bool,
    pub outbound: Vec<u8>,
}

impl Session {
    pub fn new(handle: SessionHandle, kind: SessionKind) -> Self {
        Self {
            handle,
            kind,
            state: "Idle",
            established: false,
            outbound: Vec::new(),
        }
    }
}

#[cfg(test)]
mod session_stats_tests {
    use super::*;

    #[test]
    fn record_transition_latches_established_at_only_on_up() {
        let mut s = SessionStats::default();
        // First transition DOWN: timestamp advances, established_at_ms stays 0.
        s.record_transition(1_000, false);
        assert_eq!(s.last_transition_at_ms, 1_000);
        assert_eq!(s.state_transitions, 1);
        assert_eq!(s.established_at_ms, 0);

        // First UP transition: established_at_ms latches.
        s.record_transition(2_000, true);
        assert_eq!(s.established_at_ms, 2_000);
        assert_eq!(s.state_transitions, 2);
        assert_eq!(s.last_transition_at_ms, 2_000);

        // Subsequent DOWN: established_at_ms unchanged.
        s.record_transition(3_000, false);
        assert_eq!(s.established_at_ms, 2_000);
        assert_eq!(s.state_transitions, 3);
        assert_eq!(s.last_transition_at_ms, 3_000);

        // Re-establish: established_at_ms advances to the new timestamp.
        s.record_transition(5_000, true);
        assert_eq!(s.established_at_ms, 5_000);
        assert_eq!(s.state_transitions, 4);
    }

    #[test]
    fn record_error_advances_timestamp_and_kind() {
        let mut s = SessionStats::default();
        s.record_error(SessionErrorKind::HoldTimerExpired, 1_000);
        assert_eq!(s.last_error, SessionErrorKind::HoldTimerExpired);
        assert_eq!(s.last_error_at_ms, 1_000);

        // A second, different error overwrites the kind and timestamp.
        s.record_error(SessionErrorKind::NotificationReceived, 2_000);
        assert_eq!(s.last_error, SessionErrorKind::NotificationReceived);
        assert_eq!(s.last_error_at_ms, 2_000);
    }

    #[test]
    fn uptime_ms_is_zero_before_first_establishment() {
        let mut s = SessionStats::default();
        assert_eq!(s.uptime_ms(10_000), 0);

        s.record_transition(5_000, true);
        assert_eq!(s.uptime_ms(8_000), 3_000);
        // Saturates when `now` predates `established_at_ms` (should not
        // happen in practice, but the helper must not underflow).
        assert_eq!(s.uptime_ms(0), 0);
    }

    #[test]
    fn error_kind_as_str_is_stable() {
        // The strings are part of the operator-visible runtime API;
        // renaming one is a breaking change. Pin them.
        let cases = [
            (SessionErrorKind::None, "none"),
            (
                SessionErrorKind::NotificationReceived,
                "notification-received",
            ),
            (SessionErrorKind::TransportClosed, "transport-closed"),
            (SessionErrorKind::HoldTimerExpired, "hold-timer-expired"),
            (SessionErrorKind::ParseError, "parse-error"),
            (SessionErrorKind::Manual, "manual"),
            (SessionErrorKind::Other, "other"),
            (SessionErrorKind::OspfKill, "ospf-kill"),
            (SessionErrorKind::OspfSeqMismatch, "ospf-seq-mismatch"),
            (SessionErrorKind::OspfBadLsa, "ospf-bad-lsa"),
            (SessionErrorKind::BfdDown, "bfd-down"),
        ];
        for (kind, name) in cases {
            assert_eq!(kind.as_str(), name);
        }
    }

    #[test]
    fn state_transitions_saturate_at_u64_max() {
        // Defensive: a router that has run an absurd number of
        // transitions must not panic on overflow.
        let mut s = SessionStats {
            state_transitions: u64::MAX,
            ..SessionStats::default()
        };
        s.record_transition(0, false);
        assert_eq!(s.state_transitions, u64::MAX);
    }
}
