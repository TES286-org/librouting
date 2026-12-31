//! BGP peer configuration. Transport is abstract - the FSM emits bytes via
//! [`crate::fsm::BgpAction::Send`] and the embedder pumps inbound bytes via
//! [`crate::fsm::BgpPeer::feed_bytes`].

use lr_core::addr::{Asn, RouterId};

use crate::capabilities_extra::SoftwareVersionEncoding;
use crate::role::{
    ConfederationConfig, OtcRole, PeerRole, PeerTopology, RouteReflectorConfig, RouteServerConfig,
};

/// Per-peer configuration. Used to build a [`crate::fsm::BgpPeer`].
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerConfig {
    /// Local AS number.
    pub local_as: Asn,
    /// Peer AS number. Determines whether the session is eBGP.
    pub peer_as: Asn,
    /// Local BGP identifier.
    pub local_bgp_id: RouterId,
    /// Proposed hold time (seconds), sent in our OPEN. The negotiated Hold
    /// Timer is the smaller of the two OPENs' values (RFC 4271 section 4.2).
    /// `0` disables the Hold Timer entirely (section 4.4: no periodic
    /// KEEPALIVEs; section 8: the HoldTimer is not started) - it does not defer
    /// to the peer's value.
    pub hold_time: u16,
    /// True if this is a route-reflector client (RFC 4456).
    pub route_reflector_client: bool,
    /// True if this is a confederation peer (RFC 5065 / RFC 6793).
    pub confederation_member: bool,
    /// Optional: override the peer's BGP identifier.
    pub peer_bgp_id: Option<RouterId>,
    /// Optional: enable 4-byte AS capability (RFC 4893).
    pub asn4: bool,
    /// Optional: enable MP-BGP for given families.
    pub mp_families: Vec<lr_core::nlri::NlriFamily>,
    /// FRR `bgp default ipv4-unicast`: when `true` (the default -
    /// matches FRR and the RFC 4271 implicit IPv4 unicast family), IPv4
    /// unicast is implicitly active for this peer even when
    /// [`mp_families`](Self::mp_families) does not list it. When `false`,
    /// IPv4 unicast must be added explicitly to `mp_families` to be
    /// active - the FRR `no bgp default ipv4-unicast` posture where each
    /// peer is activated per address-family.
    ///
    /// See [`PeerConfig::ipv4_unicast_active`] for the negotiated view.
    pub default_ipv4_unicast: bool,
    /// Optional: enable AddPath (RFC 7911).
    pub add_path: bool,
    /// Optional: RFC 5549 Extended Next-Hop tuples this session
    /// advertises in OPEN. The canonical entry is `(1, 1, 2)` - IPv4
    /// unicast NLRI resolved over an IPv6 next-hop. Tuples for families
    /// the session does not speak are filtered out at OPEN time.
    pub extended_next_hop: Vec<(u16, u8, u16)>,
    /// Optional: enable graceful restart (RFC 4724).
    pub graceful_restart: bool,
    /// Maximum restart time advertised in the RFC 4724 capability, in seconds.
    pub graceful_restart_time: u16,
    /// The speaker is in the RFC 4724 section 4.1 restart state: its control
    /// plane restarted while the forwarding plane kept the routes
    /// (the FIB survived the process restart). The OPEN carries the
    /// R bit (Restart State, section 3) for as long as the recovery runs -
    /// the session clears it per address family once the family's
    /// End-of-RIB marker went out (the initial table re-advertisement
    /// finished), so a re-established session during recovery still
    /// announces the restart while a later flap does not. Set by the
    /// embedder when it restarts with forwarding preserved; `false`
    /// on a plain start (the receiver keys its retention policy on
    /// the *peer's* R bit, not this one). Read once at
    /// [`crate::BgpPeer::new`] to seed the recovery window - set it
    /// on the config before constructing the peer.
    pub graceful_restart_state: bool,
    /// Optional: advertise and accept route refresh (RFC 2918).
    pub route_refresh: bool,
    /// Optional: enable enhanced route refresh (RFC 7313).
    pub enhanced_rr: bool,
    /// Optional: keepalive interval (seconds). 0 = hold_time / 3.
    pub keepalive: u16,
    /// Optional: long-lived graceful restart (RFC 9494). Requires
    /// `graceful_restart` - RFC 9494 section 4.1 mandates the GR capability
    /// accompanies LLGR, otherwise LLGR is ignored.
    pub long_lived: bool,
    /// Long-Lived Stale Time (seconds) advertised per address family
    /// (RFC 9494 section 3.1). Zero advertises negotiation without retention.
    pub long_lived_stale_time: u32,
    /// Topological role (eBGP/iBGP/confed-*) - overrides the auto-detection.
    /// If `None`, [`PeerConfig::compute_topology`] derives it from local/peer
    /// ASN + confederation configuration.
    pub role_override: Option<PeerRole>,
    /// OTC role (RFC 9234). Defaults to [`OtcRole::Unset`].
    pub otc_role: OtcRole,
    /// Confederation configuration (RFC 6793). Optional.
    pub confederation: Option<ConfederationConfig>,
    /// Route-reflector configuration (RFC 4456). Used when
    /// `route_reflector_client` is true.
    pub route_reflector: RouteReflectorConfig,
    /// Route-server configuration (RFC 7947).
    pub route_server: RouteServerConfig,
    /// Session identifier stamped into every route this peer installs
    /// (`RouteOrigin::peer`). The router assigns it; routes decoded by the
    /// FSM carry it so the RIB can attribute them back to the session.
    pub peer_id: u64,
    /// Local interface address used as NEXT_HOP when advertising to eBGP
    /// peers ("next-hop-self"). When `None` the received NEXT_HOP is
    /// preserved, which is correct for iBGP and for shared-medium eBGP.
    pub local_address: Option<lr_core::addr::IpAddr>,
    /// FRR `neighbor X next-hop-self [force]` / BIRD `next hop self` /
    /// `next hop keep`: the per-session NEXT_HOP egress policy layered
    /// over the topological role's default. See [`NextHopPolicy`].
    pub next_hop_policy: NextHopPolicy,
    /// FRR `neighbor X allowas-in N` / BIRD `allow local as`
    ///: the maximum number of times the local AS may appear in
    /// a received UPDATE's AS_PATH before the route is rejected.
    ///
    /// `0` (the default) rejects ANY occurrence - the RFC 4271
    /// section 9.1.2 AS_PATH loop check the safety net enforces. `N > 0`
    /// admits a route whose AS_PATH contains the local AS up to N
    /// times (FRR's `allowas-in N`, default N=1). The special value
    /// `u32::MAX` admits any number (FRR `allowas-any`).
    ///
    /// iBGP is exempt by default - FRR/BIRD scope this to eBGP
    /// sessions, where the local AS would otherwise always form a
    /// loop; the router applies the same exemption.
    pub local_as_tolerance: u32,
    /// FRR `neighbor X soft-reconfiguration inbound`: when
    /// `true`, the router retains the **pre-policy** view of the
    /// peer's Adj-RIB-In - the raw received routes before the import
    /// hook chain runs - so a policy reconfiguration can be applied
    /// without re-fetching from the peer (`clear ip bgp * soft in`).
    /// Off by default (FRR's default; the cost is duplicate RIB
    /// memory per peer).
    pub soft_reconfig_inbound: bool,
    /// Per-peer maximum-prefix limit. When the peer's Adj-RIB-In exceeds
    /// this many prefixes the router fires the configured action
    /// ([`MaxPrefixAction`]). `None` = no limit (the default).
    pub maximum_prefix: Option<u32>,
    /// Action to take when the maximum-prefix limit is exceeded.
    /// Defaults to [`MaxPrefixAction::Warn`].
    pub maximum_prefix_action: MaxPrefixAction,
    /// Threshold percentage (0..=100) at which a warning is logged before
    /// the hard limit is reached. 0 disables the early warning. Defaults
    /// to 75 (BIRD/FRR convention).
    pub maximum_prefix_threshold: u8,
    /// Cooldown (seconds) applied only when [`MaxPrefixAction::Restart`]
    /// fires: after tearing the session down the router refuses to
    /// re-establish it until the cooldown elapses, matching FRR's
    /// `bgp maximum-prefix restart <secs>` and BIRD's `restart time`.
    /// `0` disables the cooldown so `Restart` behaves like [`Self::Teardown`].
    pub maximum_prefix_restart_time: u32,
    /// FRR `neighbor X shutdown` / BIRD `disabled`: the peer is
    /// administratively down. The connector stays passive (no outbound
    /// dial), the listener refuses inbound SYNs from this peer's
    /// address, and a peer that was already Established is torn down
    /// with a Cease NOTIFICATION carrying subcode 2 "Administrative
    /// Shutdown" (RFC 4486 section 3, RFC 8203 section 2). The flag is the
    /// configuration-side mirror of the operator's CLI knob - it does
    /// not by itself drive the FSM, the daemon's connector and
    /// listener consult it before starting or accepting a transport.
    /// Default `false` (peer is up).
    pub admin_down: bool,
    /// RFC 8654 section 3 BGP Extended Message capability. When both peers
    /// advertise it, the per-message length ceiling rises from the
    /// RFC 4271 section 4.1 4096-octet limit to 65535 octets - the codec
    /// accepts and emits the larger messages once negotiated. Default
    /// `false` (the codec stays at the RFC 4271 ceiling).
    pub extended_message: bool,
    /// RFC 9234 section 3 BGP Role capability. When `Some((role, strict))`
    /// the OPEN advertises the role (Provider / RS / RS-Client /
    /// Customer / Peer) and the strict bit; the existing
    /// [`otc_role`](Self::otc_role) field stays the source of truth
    /// for the OTC path attribute behaviour (the two are reconciled
    /// at finalize time - see `daemon_config`). `None` does not
    /// advertise the capability (the RFC 9234 OTC attribute path
    /// still runs when `otc_role` is set, but the peer does not learn
    /// the role from the OPEN).
    pub bgp_role: Option<(crate::role::OtcRole, bool)>,
    /// draft-walton-bgp-hostname-capability-02 FQDN capability
    /// (code 73). When `Some((hostname, domain))` the OPEN advertises
    /// the strings; `None` does not advertise. Either string may be
    /// empty - the encoder handles the empty case.
    pub fqdn: Option<(String, String)>,
    /// Whether BFD is configured and enabled for this session (the
    /// draft's `BfdEnabled`). The strict-mode capability is advertised
    /// only when this is `true` as well; the FSM also treats an
    /// unknown BFD state as not-Up for the establishment gate. The
    /// daemon sets it from `effective_bfd`; standalone embedders set
    /// it together with [`Self::bfd_strict_mode`] and feed
    /// [`crate::BgpEvent::Bfd`]. Default `false`.
    pub bfd_enabled: bool,
    /// draft-ietf-idr-bgp-bfd-strict-mode-19 BFD Strict-Mode capability
    /// (code 74). When `true` (and [`Self::bfd_enabled`] is also
    /// `true`) the OPEN advertises the capability. When the peer
    /// advertised it too, the FSM holds the KEEPALIVE and the
    /// OpenConfirm transition until BFD reports Up or AdminDown, and
    /// a BFD Down in OpenSent/OpenConfirm tears the session down with
    /// Cease / BFD Down (6/10). Default `false`.
    pub bfd_strict_mode: bool,
    /// `BfdHoldTime` in seconds (draft-ietf-idr-bgp-bfd-strict-mode-19
    /// section 3): how long the FSM waits for BFD to come Up while the
    /// negotiated BGP hold time is zero. A non-zero BGP hold time
    /// bounds the wait instead, matching the draft. Default 30.
    pub bfd_hold_time: u16,
    /// draft-abraitis-bgp-version-capability-18 Software Version
    /// capability (code 75). When `Some(version)` the OPEN advertises
    /// the UTF-8 string (the draft recommends `product/version` form,
    /// e.g. `lr/2.0`); `None` does not advertise. An empty string is
    /// treated as not configured, because the latest draft calls a
    /// zero-length value an encoding error.
    pub software_version: Option<String>,
    /// Wire encoding for the Software Version capability. The default
    /// is [`SoftwareVersionEncoding::Latest`], matching
    /// draft-abraitis-bgp-version-capability-18 and later;
    /// [`SoftwareVersionEncoding::Draft11`] emits the older
    /// length-prefixed value for peers that still expect it. The
    /// decoder accepts both regardless of this setting.
    pub software_version_encoding: SoftwareVersionEncoding,
    /// draft-ietf-idr-addpath-paths-limit-00 PATHS-LIMIT
    /// capability (code 76). The list carries `(afi, safi, limit)`
    /// triples the local speaker advertises as the maximum number of
    /// AddPath paths it is willing to *receive* per prefix for the
    /// family. The router enforces that limit on ingress and caps
    /// egress at the limit the peer advertised (the two directions
    /// are independent - see [`crate::extensions::paths_limit`]). A
    /// limit of `0` is the draft's "ignore this tuple" sentinel. The
    /// capability is ignored when AddPath is not negotiated for the
    /// family (the draft's mandatory gating).
    pub paths_limit: Vec<(u16, u8, u16)>,
    /// What the router does when an inbound Add-Path path exceeds the local
    /// PATHS-LIMIT for its family (draft-ietf-idr-addpath-paths-limit-00
    /// section 4/section 5). The default, [`PathsLimitAction::Discard`], is the
    /// graceful handling section 5 recommends (excess paths are dropped, the
    /// session survives); [`PathsLimitAction::Teardown`] terminates the peering
    /// with the Cease / "Maximum Number of Paths Reached" NOTIFICATION section
    /// 4 defines.
    pub paths_limit_action: PathsLimitAction,
    /// The wire value for the "Maximum Number of Paths Reached" Cease subcode
    /// (draft-ietf-idr-addpath-paths-limit-00 section 4/section 7.2). The
    /// draft's IANA request is still TBD, so an implementation cannot pick a
    /// number on its own - an operator running the `Teardown` action sets the
    /// value both peers of a session agreed on, and the default flips to the
    /// IANA-assigned number once the registry entry lands. `None` (the default)
    /// keeps the enforcement on the section 5 graceful path regardless of
    /// [`Self::paths_limit_action`].
    pub paths_limit_cease_subcode: Option<u8>,
    /// draft-ietf-idr-linklocal-capability-06 Link-Local Next Hop
    /// capability (code 77). When `true` the OPEN advertises the
    /// capability and the codec accepts a link-local IPv6 next-hop in
    /// MP_REACH_NLRI for IPv6 NLRI (16-octet Next Hop field carries
    /// only the link-local; 32-octet carries link-local + global).
    /// Default `false`.
    pub link_local_next_hop: bool,
    /// RFC 5291 section 3 ORF capability (code 3). The list carries
    /// `(afi, safi, [(orf_type, mode)])` entries the local speaker
    /// advertises; `mode` is 1 = RECEIVE (willing to receive ORF
    /// entries from peer), 2 = SEND (wants to send), 3 = BOTH. Empty
    /// = do not advertise. The wire encoding of ORF entries inside
    /// ROUTE_REFRESH messages is handled by `lr-bgp::message::route_refresh`.
    pub orf: Vec<crate::capabilities_extra::OrfEntry>,
}

/// Action taken when a peer exceeds its configured maximum-prefix limit.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum MaxPrefixAction {
    /// Log a warning but keep the session and all routes. The operator
    /// is expected to notice the log and adjust the configuration.
    #[default]
    Warn,
    /// Tear the session down immediately with a NOTIFICATION CEASE, subcode 1
    /// "Maximum Number of Prefixes Reached" (RFC 4486 section 3). The routes
    /// the peer already installed are purged (RFC 4271 section 8.2.2).
    Teardown,
    /// Tear down the session and refuse to re-establish it for the
    /// configured cooldown ([`PeerConfig::maximum_prefix_restart_time`]).
    /// A cooldown of `0` makes `Restart` behave like [`Self::Teardown`].
    /// The teardown itself is the same CEASE NOTIFICATION (subcode 1)
    /// and route purge as `Teardown`; the cooldown gates re-establishment
    /// at the connector, so the peer cannot re-learn a route that would
    /// immediately re-trip the limit.
    Restart,
}

impl MaxPrefixAction {
    pub fn name(self) -> &'static str {
        match self {
            Self::Warn => "warn",
            Self::Teardown => "teardown",
            Self::Restart => "restart",
        }
    }
}

/// Action taken when an inbound Add-Path path exceeds the locally
/// advertised PATHS-LIMIT for its family
/// (draft-ietf-idr-addpath-paths-limit-00 section 4/section 5).
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, Default)]
pub enum PathsLimitAction {
    /// The graceful handling section 5 recommends: discard the excess paths
    /// and keep the session. Terminating the peering over one prefix
    /// would discard every path for every prefix, so section 5 prefers this
    /// wherever it is feasible.
    #[default]
    Discard,
    /// Terminate the peering with a NOTIFICATION Cease / "Maximum
    /// Number of Paths Reached" (section 4). Requires
    /// [`PeerConfig::paths_limit_cease_subcode`] to carry the wire
    /// value - the subcode's IANA registration is still TBD (section 7.2),
    /// so without an operator-chosen value the enforcement stays on
    /// the [`Self::Discard`] path.
    Teardown,
}

impl PathsLimitAction {
    pub fn name(self) -> &'static str {
        match self {
            Self::Discard => "discard",
            Self::Teardown => "teardown",
        }
    }
}

/// FRR `neighbor X next-hop-self [force]` / BIRD `next hop self`: the
/// per-session NEXT_HOP egress policy, layered on top of the
/// topological role's RFC 4271 section 5.1.3/section 10 behaviour.
///
/// The role-based default rewrites the NEXT_HOP to the local address
/// toward an external peer (eBGP and confederation-external) and
/// preserves it toward an internal one (iBGP and confederation-internal).
/// `SelfAddress` and `Force` widen the rewrite; `Preserve` narrows it.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Default)]
pub enum NextHopPolicy {
    /// The role-based default: external peers get the local address
    /// when one is configured (RFC 4271 section 5.1.3), internal peers keep
    /// the received NEXT_HOP (RFC 4271 section 10).
    #[default]
    Role,
    /// FRR `neighbor X next-hop-self` / BIRD `next hop self`: every
    /// advertisement to this session carries the local address as
    /// NEXT_HOP - except a route learned from an iBGP peer when this
    /// session is itself internal (FRR's `ibgp_to_ibgp` exception,
    /// which keeps the originator's next hop intact so reflection and
    /// recursion keep working).
    ///
    /// The classic use is an iBGP neighbor that should receive
    /// eBGP-learned routes with our own address as next hop, so the
    /// IGP does not have to carry the eBGP gateway.
    SelfAddress,
    /// FRR `neighbor X next-hop-self force`:
    /// [`NextHopPolicy::SelfAddress`] without the iBGP-learned
    /// exception - reflected routes are re-pointed at our own address
    /// too.
    Force,
    /// FRR `neighbor X attribute-unchanged next-hop` / BIRD
    /// `next hop keep`: the received NEXT_HOP survives even toward an
    /// external peer (the route-server/third-party next-hop posture,
    /// where the peer is expected to resolve the original gateway).
    Preserve,
}

impl PeerConfig {
    pub fn new(local_as: Asn, peer_as: Asn, local_bgp_id: RouterId) -> Self {
        Self {
            local_as,
            peer_as,
            local_bgp_id,
            hold_time: 90,
            route_reflector_client: false,
            confederation_member: false,
            peer_bgp_id: None,
            asn4: true,
            mp_families: Vec::new(),
            default_ipv4_unicast: true,
            add_path: false,
            extended_next_hop: Vec::new(),
            graceful_restart: false,
            graceful_restart_time: 120,
            graceful_restart_state: false,
            route_refresh: true,
            enhanced_rr: true,
            keepalive: 0,
            long_lived: false,
            long_lived_stale_time: 0,
            role_override: None,
            otc_role: OtcRole::Unset,
            confederation: None,
            route_reflector: RouteReflectorConfig::default(),
            route_server: RouteServerConfig::default(),
            peer_id: 0,
            local_address: None,
            next_hop_policy: NextHopPolicy::Role,
            local_as_tolerance: 0,
            soft_reconfig_inbound: false,
            maximum_prefix: None,
            maximum_prefix_action: MaxPrefixAction::Warn,
            maximum_prefix_threshold: 75,
            maximum_prefix_restart_time: 0,
            admin_down: false,
            extended_message: false,
            bgp_role: None,
            fqdn: None,
            bfd_enabled: false,
            bfd_strict_mode: false,
            bfd_hold_time: 30,
            software_version: None,
            software_version_encoding: SoftwareVersionEncoding::Latest,
            paths_limit: Vec::new(),
            paths_limit_action: PathsLimitAction::Discard,
            paths_limit_cease_subcode: None,
            link_local_next_hop: false,
            orf: Vec::new(),
        }
    }

    /// True if this is an eBGP session (peer in a different AS).
    pub fn is_ebgp(&self) -> bool {
        !self.peer_role().is_internal()
    }

    /// True when IPv4 unicast is active for this peer.
    ///
    /// IPv4 unicast is active when either:
    /// - [`default_ipv4_unicast`](Self::default_ipv4_unicast) is `true`
    ///   (the FRR default - RFC 4271's implicit IPv4 unicast family), or
    /// - the peer's [`mp_families`](Self::mp_families) explicitly lists
    ///   `NlriFamily::IPV4_UNICAST` (FRR `no bgp default ipv4-unicast`
    ///   with an explicit `address-family ipv4 unicast` /
    ///   `neighbor X activate`).
    ///
    /// This gates legacy-section IPv4 NLRI processing in the FSM,
    /// egress in `advertise.rs`, End-of-RIB emission and the families
    /// listed by Add-Path / LLGR capabilities.
    pub fn ipv4_unicast_active(&self) -> bool {
        self.default_ipv4_unicast
            || self
                .mp_families
                .contains(&lr_core::nlri::NlriFamily::IPV4_UNICAST)
    }

    /// Returns the topological role of the peer (eBGP/iBGP/confed-*).
    pub fn peer_role(&self) -> PeerRole {
        self.role_override.unwrap_or_else(|| {
            PeerRole::from_asns(self.local_as, self.peer_as, self.confederation.as_ref())
        })
    }

    /// True if this peer is a route-reflector client (RFC 4456).
    pub fn is_rr_client(&self) -> bool {
        self.route_reflector_client
    }

    /// True if this peer is a route-server client (RFC 7947).
    pub fn is_rs_client(&self) -> bool {
        self.route_server.client
    }

    /// Build the full peer topology, combining role, RR-client, RS-client,
    /// and OTC role.
    pub fn compute_topology(&self) -> PeerTopology {
        PeerTopology {
            role: self.peer_role(),
            rr_client: self.route_reflector_client,
            rs_client: self.route_server.client,
            otc: self.otc_role,
        }
    }

    pub fn keepalive_interval(&self) -> u16 {
        if self.keepalive != 0 {
            self.keepalive
        } else {
            (self.hold_time / 3).max(1)
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    #[test]
    fn ebgp_role_auto_detected() {
        let cfg = PeerConfig::new(Asn(100), Asn(200), RouterId::from_v4([10, 0, 0, 1]));
        assert_eq!(cfg.peer_role(), PeerRole::Ebgp);
        assert!(cfg.is_ebgp());
    }

    #[test]
    fn ibgp_role_auto_detected() {
        let cfg = PeerConfig::new(Asn(100), Asn(100), RouterId::from_v4([10, 0, 0, 1]));
        assert_eq!(cfg.peer_role(), PeerRole::Ibgp);
        assert!(!cfg.is_ebgp());
    }

    #[test]
    fn confederation_role_auto_detected() {
        let mut cfg = PeerConfig::new(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]));
        cfg.confederation = Some(ConfederationConfig::new(vec![64512, 64513, 64514]));
        assert_eq!(cfg.peer_role(), PeerRole::ConfederationExternal);
    }

    #[test]
    fn role_override_takes_precedence() {
        let mut cfg = PeerConfig::new(Asn(100), Asn(100), RouterId::from_v4([10, 0, 0, 1]));
        cfg.role_override = Some(PeerRole::Ebgp);
        assert_eq!(cfg.peer_role(), PeerRole::Ebgp);
        assert!(cfg.is_ebgp());
    }

    // ===== FRR `bgp default ipv4-unicast` =====

    #[test]
    fn default_ipv4_unicast_defaults_on() {
        // Library default: matches FRR `bgp default ipv4-unicast` and
        // the RFC 4271 implicit IPv4 unicast family.
        let cfg = PeerConfig::new(Asn(100), Asn(200), RouterId::from_v4([10, 0, 0, 1]));
        assert!(cfg.default_ipv4_unicast);
        assert!(cfg.ipv4_unicast_active());
    }

    #[test]
    fn no_default_ipv4_unicast_excludes_implicit_v4() {
        // FRR `no bgp default ipv4-unicast`: IPv4 unicast must be added
        // explicitly to `mp_families`.
        let mut cfg = PeerConfig::new(Asn(100), Asn(200), RouterId::from_v4([10, 0, 0, 1]));
        cfg.default_ipv4_unicast = false;
        assert!(!cfg.ipv4_unicast_active());
    }

    #[test]
    fn explicit_v4_in_mp_families_activates_v4_even_when_default_off() {
        // FRR `no bgp default ipv4-unicast` + explicit
        // `neighbor X activate` in `address-family ipv4 unicast`:
        // IPv4 unicast is active again.
        let mut cfg = PeerConfig::new(Asn(100), Asn(200), RouterId::from_v4([10, 0, 0, 1]));
        cfg.default_ipv4_unicast = false;
        cfg.mp_families
            .push(lr_core::nlri::NlriFamily::IPV4_UNICAST);
        assert!(cfg.ipv4_unicast_active());
    }

    #[test]
    fn no_default_ipv4_unicast_keeps_other_mp_families_independent() {
        // A pure IPv6 BGP session: `default_ipv4_unicast = false` +
        // `mp_families = [ipv6-unicast]`. IPv4 unicast is NOT active,
        // IPv6 unicast is in mp_families as configured.
        let mut cfg = PeerConfig::new(Asn(100), Asn(200), RouterId::from_v4([10, 0, 0, 1]));
        cfg.default_ipv4_unicast = false;
        cfg.mp_families
            .push(lr_core::nlri::NlriFamily::IPV6_UNICAST);
        assert!(!cfg.ipv4_unicast_active());
    }

    // ===== FRR `neighbor X shutdown` / BIRD `disabled` (admin down) =====

    #[test]
    fn admin_down_defaults_off() {
        // Library default: a freshly-built PeerConfig is up - the
        // operator's CLI knob (`neighbor X shutdown` / `disabled`)
        // is the only path that flips this on.
        let cfg = PeerConfig::new(Asn(100), Asn(200), RouterId::from_v4([10, 0, 0, 1]));
        assert!(!cfg.admin_down);
    }

    #[test]
    fn admin_down_is_independent_of_other_knobs() {
        // Setting `admin_down = true` does not alter any other field -
        // a peer that comes back up via `no neighbor X shutdown` /
        // `disabled no` keeps its hold time, families, route-reflector
        // client flag and every other knob the operator configured.
        let mut cfg = PeerConfig::new(Asn(100), Asn(200), RouterId::from_v4([10, 0, 0, 1]));
        cfg.hold_time = 30;
        cfg.route_reflector_client = true;
        cfg.mp_families
            .push(lr_core::nlri::NlriFamily::IPV6_UNICAST);
        cfg.admin_down = true;
        assert!(cfg.admin_down);
        assert_eq!(cfg.hold_time, 30);
        assert!(cfg.route_reflector_client);
        assert_eq!(
            cfg.mp_families,
            vec![lr_core::nlri::NlriFamily::IPV6_UNICAST]
        );
        // Flipping the flag back off is a one-line change.
        cfg.admin_down = false;
        assert!(!cfg.admin_down);
        assert_eq!(cfg.hold_time, 30);
        assert!(cfg.route_reflector_client);
    }
}
