//! Configuration model for `lr-daemon`: globals (the historical
//! single-peer CLI flags / `bgp { ... }` DSL block) plus explicit
//! `peer "name" { ... }` blocks for multi-peer deployments.
//!
//! Inheritance rule: every `peer` field left unset inherits the
//! corresponding global. The legacy single-peer keys (`--peer`,
//! `bgp.peer_addr`) are synthesised into one implicit peer so old
//! configs behave exactly as before.
//!
//! The native `.lr` DSL (parsed by `crate::config_dsl`) is the only
//! loadable authoring surface. The TOML subset parsed by
//! [`parse_toml_subset`] no longer loads - the load paths answer with
//! `crate::compat::TOML_LOAD_REMOVAL_ERROR` - and survives only as the
//! input side of the one-way `config to-dsl` migration converter (and
//! the YANG renderer, which shares its reader). The compat converter
//! (`crate::translate`) renders `.lr`, so the TOML parser is
//! independent of it.

use std::process::ExitCode;
use std::str::FromStr;

use lr_babel::BabelMacAlgorithm;

use super::parse_labeled_network;
use crate::daemon_policy::{AsPathListSpec, CommunityListSpec, PrefixListSpec, RouteMapSpec};

/// Per-peer settings - one `peer "..." { ... }` DSL block (or one
/// `--peer` CLI flag). `None` fields inherit the `bgp { ... }`
/// globals.
#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) struct PeerSpec {
    /// Human-readable label used in logs (defaults to remote/address).
    pub name: Option<String>,
    /// Remote `host:port` to connect to (outbound peer). Combining
    /// `remote` and `address` on one peer makes it bidirectional: the
    /// daemon connects out AND accepts inbound connections for it,
    /// running the two transports on separate sessions and resolving
    /// them per RFC 4271 section 6.8 (the connection initiated by the speaker
    /// with the higher BGP Identifier survives; the loser gets a Cease
    /// / Connection Collision Resolution NOTIFICATION).
    pub remote: Option<String>,
    /// Expected source IP of inbound connections (listen-only peer).
    pub address: Option<String>,
    /// Peer AS; an unset key (`0` internally) inherits the global
    /// `peer_as` through the merge. RFC 7607 reserves AS 0 itself, so
    /// the parse layers reject an explicit `peer_as = 0` before the
    /// sentinel can be reached from a config file.
    pub peer_as: u32,
    /// Name of a `[peer-template.<name>]` this peer extends
    /// (`extends = "<name>"`); per-peer keys override template keys.
    pub extends: Option<String>,
    /// Import route-map name (`import = "..."`).
    pub import: Option<String>,
    /// Export route-map name (`export = "..."`).
    pub export: Option<String>,
    /// Import filter DSL name (`import_filter = "..."`). When set the
    /// peer's import path runs the named `[[filter]]` body after the
    /// route-map (if both are set). The route-map is the FRR-style
    /// fast path; the filter DSL is the BIRD-style expressive path.
    pub import_filter: Option<String>,
    /// Export filter DSL name (`export_filter = "..."`).
    pub export_filter: Option<String>,

    // --- per-peer overrides (None/empty = inherit the global value) ---
    pub hold_time: Option<u16>,
    /// RFC 4271 section 9.2.1.1 Minimum Route Advertisement Interval
    /// (milliseconds) for this peer; `None` inherits the `[bgp]
    /// global, whose own `None` keeps the default 0 (off - the
    /// posture FRR ships and BIRD's only option). An explicit value
    /// turns the pacing on, `0` keeps it off. A reload applies the
    /// change in place - no session bounce.
    pub mrai_ms: Option<u64>,
    /// RFC 4724 graceful restart time (seconds).
    pub gr_restart_time: Option<u16>,
    /// RFC 9494 LLGR stale time (seconds).
    pub llgr_stale_time: Option<u32>,
    /// Local cap on the peer-advertised LLGR stale time (seconds).
    pub llgr_max_stale_time: Option<u32>,
    /// Source address for next-hop-self egress.
    pub local_address: Option<String>,
    /// IPv6 source address for IPv6 NLRI / RFC 5549 ENH egress.
    pub local_address_v6: Option<String>,
    /// FRR `neighbor X next-hop-self` / BIRD `next hop self`: the
    /// per-peer next-hop-self bit. `None` inherits the router-wide
    /// `[bgp] next_hop_self` (off). Combined with
    /// [`next_hop_self_force`](Self::next_hop_self_force) into
    /// `lr_bgp::NextHopPolicy` at session-build time.
    pub next_hop_self: Option<bool>,
    /// FRR `neighbor X next-hop-self force`: rewrite the NEXT_HOP to
    /// the local address even for iBGP-learned routes advertised to an
    /// internal peer (route reflection). `None` inherits the
    /// router-wide `[bgp] next_hop_self_force` (off). Has no effect
    /// unless next-hop-self is on.
    pub next_hop_self_force: Option<bool>,
    /// BIRD `next hop keep` / FRR `neighbor X attribute-unchanged
    /// next-hop`: preserve the received NEXT_HOP even toward an
    /// external peer. `None` inherits the router-wide
    /// `[bgp] next_hop_preserve` (off). Mutually exclusive with
    /// next-hop-self (finalize fails closed on the combination).
    pub next_hop_preserve: Option<bool>,
    /// RFC 2385 TCP MD5 shared secret.
    pub md5_key: Option<String>,
    /// RFC 5925 TCP-AO keys as `id:secret` pairs.
    pub tcp_ao_keys: Option<Vec<String>>,
    pub tcp_ao_algorithm: Option<String>,
    pub tcp_ao_maclen: Option<u8>,
    /// RFC 7911 Add-Path capability.
    pub add_path: Option<bool>,
    pub add_path_max_paths: Option<u32>,
    /// RFC 4760 MP-BGP families beyond the default IPv4 unicast.
    pub mp_families: Option<Vec<String>>,
    /// FRR `bgp default ipv4-unicast`: per-peer override of the
    /// router-wide default. `None` = inherit the router default.
    pub default_ipv4_unicast: Option<bool>,
    /// FRR `neighbor X allowas-in N` / BIRD `allow local as`:
    /// per-peer tolerance for the local AS in a received AS_PATH.
    /// `None` = inherit the router default (0 = reject any).
    /// `0` = reject any occurrence; `N > 0` = admit up to N occurrences
    /// (FRR `allowas-in N`); `u32::MAX` = admit any number (FRR
    /// `allowas-any`).
    pub allow_local_as: Option<u32>,
    /// FRR `neighbor X soft-reconfiguration inbound`: per-peer
    /// toggle for pre-policy Adj-RIB-In retention. `None` = inherit
    /// the router default (off).
    pub soft_reconfig_inbound: Option<bool>,
    /// RFC 5549 Extended Next-Hop.
    pub extended_next_hop: Option<bool>,
    /// RFC 5082 GTSM hop count (`Some(1)` = single-hop TTL security).
    pub gtsm_hops: Option<u8>,
    /// Per-peer maximum-prefix limit.
    pub max_prefixes: Option<u32>,
    pub max_prefix_action: Option<String>,
    pub max_prefix_threshold: Option<u8>,
    /// Re-establishment cooldown (seconds) for the `restart` action.
    /// `None` inherits the global setting.
    pub max_prefix_restart_time: Option<u32>,
    /// BFD fast-fail for this peer (`bfd = true`, RFC 5880/5881).
    /// `None` inherits the global setting.
    pub bfd: Option<bool>,
    /// BFD multihop mode (RFC 5883 - UDP 4784, no TTL check).
    /// `None` inherits the global setting.
    pub bfd_multihop: Option<bool>,
    /// Exchange plane (`exchange_plane = true`): per-peer
    /// override of the router-wide default. `None` inherits the global.
    /// Requires a binary built with the `exchange-plane` feature.
    pub exchange_plane: Option<bool>,
    /// RFC 9234 section 3.1 policy role for this peer's exchange-plane
    /// session (`exchange_plane_policy_role = "provider"` in
    /// `[[peer]]` blocks). `None` inherits the router-wide
    /// `[bgp] exchange_plane_policy_role`. Recognised values: the
    /// five RFC 9234 roles ("provider", "customer", "rs",
    /// "rs-client", "peer") and "unset". Other strings fail-closed
    /// at finalize time so an operator does not silently advertise a
    /// typo'd role to a peer's import policy.
    pub exchange_plane_policy_role: Option<String>,
    /// RFC 8326 per-peer override (`graceful_shutdown = false`): exempt
    /// this neighbor's sessions from the section 3.1 sender-side LOCAL_PREF
    /// zeroing on GRACEFUL_SHUTDOWN-tagged exports. `None` inherits the
    /// global `[bgp] graceful_shutdown`. The section 4.1 receive-side honouring
    /// is not scoped per peer (mirroring FRR, which de-preferences
    /// GS-tagged eBGP routes regardless of configuration).
    pub graceful_shutdown: Option<bool>,
    /// RFC 4456 section 3 route-reflector client flag (per-peer). When
    /// `Some(true)` this peer is treated as an RR client: the local speaker
    /// reflects routes between RR clients (and from non-clients to clients),
    /// stamping ORIGINATOR_ID + CLUSTER_LIST on reflected UPDATEs. `None` (the
    /// default) inherits `false`. The local speaker needs
    /// [`DaemonConfig::route_reflector_cluster_id`] (or a non-zero default
    /// cluster id derived from the local BGP identifier) for the reflection
    /// path to actually stamp CLUSTER_LIST - the daemon turns the global
    /// `[bgp] route_reflector_cluster_id` (or any per-peer
    /// `route_reflector_client = true`) into [`SessionConfig`]'s
    /// `route_reflector.enabled` flag so the per-peer and global sides agree on
    /// who is a reflector.
    ///
    /// The two flags are independent per RFC 4456 section 3 -
    /// `route_reflector_client` on a peer whose local speaker has no
    /// `route_reflector.enabled` does not stamp reflection attributes,
    /// mirroring the [`lr_router::SessionConfig`] contract.
    ///
    /// [`SessionConfig`]: lr_router::SessionConfig
    pub route_reflector_client: Option<bool>,
    /// RFC 8654 Extended Message capability - per-peer override of
    /// the router-wide `[bgp] extended_message`. `None` inherits.
    pub extended_message: Option<bool>,
    /// RFC 9234 BGP Role capability - per-peer override of the
    /// router-wide `[bgp] bgp_role`. `None` inherits. The string is
    /// one of `"provider"`, `"rs"`, `"rs-client"`, `"customer"`,
    /// `"peer"` (mapped to [`lr_bgp::role::OtcRole`] at finalize
    /// time); the boolean is the strict bit.
    pub bgp_role: Option<(String, bool)>,
    /// FQDN capability - per-peer override of the router-wide
    /// `[bgp] hostname` / `[bgp] domain_name`. `None` inherits.
    pub fqdn: Option<(String, String)>,
    /// BFD Strict-Mode capability - per-peer override of the
    /// router-wide `[bgp] bfd_strict_mode`. `None` inherits.
    pub bfd_strict_mode: Option<bool>,
    /// Software Version capability - per-peer override of the
    /// router-wide `[bgp] software_version`. `None` inherits.
    pub software_version: Option<String>,
    /// Software Version capability encoding - per-peer override of
    /// the router-wide `[bgp] software_version_encoding`. `None`
    /// inherits.
    pub software_version_encoding: Option<lr_bgp::capabilities_extra::SoftwareVersionEncoding>,
    /// PATHS-LIMIT capability - per-peer override of the router-wide
    /// `[bgp] paths_limit`. `None` inherits.
    pub paths_limit: Option<Vec<(u16, u8, u16)>>,
    /// PATHS-LIMIT enforcement action - per-peer override of the
    /// router-wide `[bgp] paths_limit_action`. `None` inherits.
    pub paths_limit_action: Option<lr_bgp::PathsLimitAction>,
    /// Wire value for the "Maximum Number of Paths Reached" Cease subcode
    /// (draft-ietf-idr-addpath-paths-limit-00 section 4/section 7.2 - the IANA
    /// registration is still TBD). Per-peer override of the router-wide
    /// `[bgp] paths_limit_cease_subcode`; `None` inherits.
    pub paths_limit_cease_subcode: Option<u8>,
    /// Link-Local Next Hop capability - per-peer override of the
    /// router-wide `[bgp] link_local_next_hop`. `None` inherits.
    pub link_local_next_hop: Option<bool>,
    /// RFC 5291 ORF capability - per-peer override of the
    /// router-wide `[bgp] orf`. `None` inherits.
    pub orf: Option<Vec<OrfEntrySpec>>,
    /// RFC 5291 Address Prefix ORF entries - per-peer override of the
    /// router-wide `[bgp] orf_entries`. `None` inherits.
    pub orf_entries: Option<Vec<(u16, u8, Vec<lr_bgp::message::AddressPrefixOrf>)>>,
    /// FRR `neighbor X shutdown` / BIRD `disabled`: administratively
    /// down the peer. `None` (the default) inherits `false`; `Some(true)`
    /// keeps the outbound connector passive (no dial) and refuses
    /// inbound SYNs from this peer's address; `Some(false)` explicitly
    /// brings an administratively down peer back up (FRR `no neighbor X
    /// shutdown`, BIRD `disabled no`). Translated onto
    /// [`SessionConfig::admin_down`] by [`build_session_config`].
    ///
    /// [`SessionConfig::admin_down`]: lr_router::SessionConfig::admin_down
    pub shutdown: Option<bool>,
}

impl PeerSpec {
    /// Short description for log lines: the explicit name, else the
    /// remote address, else the expected inbound address.
    pub fn label(&self) -> &str {
        self.name
            .as_deref()
            .or(self.remote.as_deref())
            .or(self.address.as_deref())
            .unwrap_or("(unnamed)")
    }

    /// True when the peer can accept inbound connections (an expected
    /// source address is configured).
    pub fn is_inbound(&self) -> bool {
        self.address.is_some()
    }

    /// True when the daemon should connect out to this peer.
    pub fn is_outbound(&self) -> bool {
        self.remote.is_some()
    }
}

/// OSPFv2 authentication configuration (RFC 2328 section D). The daemon
/// applies the configured strategy to every outgoing OSPFv2 packet
/// (Hello, DD, LSR, LSU, LSAck) and verifies it on every received
/// packet - a mismatched or missing credential drops the packet
/// before the LSDB sees it (fail-closed, RFC 2328 section D.1 "If the
/// authentication proves unsuccessful, the packet is dropped").
///
/// Supported types:
/// - `"null"` (default) - [`lr_ospf::auth::NullAuth`]. No
///   authentication; the auth_data field is zero on every packet and
///   any received value is accepted (RFC 2328 section D.1 AuType 0).
/// - `"simple"` - [`lr_ospf::auth::SimplePassword`]. The 8-byte
///   auth_data field carries the configured password (zero-padded
///   when shorter, truncated when longer). RFC 2328 section D.2 warns the
///   password crosses the network in cleartext; use on trusted
///   segments only.
/// - `"crypto"` (alias `"md5"`, `"message-digest"`) -
///   [`lr_ospf::auth::CryptoAuth`]. Appends an RFC 5709 authentication trailer
///   to every packet (Key ID + Auth Data Len + Crypto Seq + HMAC-SHA digest)
///   and verifies it on every received packet with anti-replay protection (RFC
///   2328 section D.3 + RFC 5709 HMAC-SHA-256 / HMAC-SHA-1). The default
///   algorithm is HMAC-SHA-256 (RFC 5709 section 2.2); override with
///   `algorithm = "hmac-sha1"` (RFC 5709 section 2.1).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct OspfAuthSpec {
    /// `"null"` (default), `"simple"`, `"crypto"` (alias `"md5"`,
    /// `"message-digest"`). Unknown values are rejected at parse
    /// time.
    pub auth_type: Option<String>,
    /// Password for `"simple"` auth. Ignored for `"null"`. Required
    /// for `"simple"` (the daemon fails closed at startup if
    /// `auth_type = "simple"` and `password` is absent). For
    /// `"crypto"`, use [`OspfAuthSpec::key`] instead - `password` is
    /// ignored when `auth_type = "crypto"`.
    pub password: Option<String>,
    /// Crypto auth key (RFC 2328 section D.3). Required for `"crypto"`; the
    /// daemon fails closed at startup if `auth_type = "crypto"` and
    /// `key` is absent. Keys longer than the digest length (20 bytes
    /// for HMAC-SHA-1, 32 for HMAC-SHA-256) are hashed first per RFC
    /// 5709 section 3.3 (1); shorter keys are zero-padded by the `hmac`
    /// crate.
    pub key: Option<String>,
    /// Crypto auth Key ID (RFC 2328 section D.3.1, 1 byte: 0..=255). Required
    /// for `"crypto"`; the daemon fails closed at startup if
    /// `auth_type = "crypto"` and `key_id` is absent.
    pub key_id: Option<u8>,
    /// Crypto auth algorithm (RFC 5709 section 2): `"hmac-sha256"` (default,
    /// section 2.2) or `"hmac-sha1"` (section 2.1). Unknown values are rejected
    /// at parse time.
    pub algorithm: Option<String>,
}

impl OspfAuthSpec {
    /// Resolve to the effective auth type, defaulting to `"null"`.
    pub fn effective_type(&self) -> &str {
        self.auth_type.as_deref().unwrap_or("null")
    }

    /// Resolve to the effective crypto algorithm (RFC 5709 section 2),
    /// defaulting to `"hmac-sha256"` (the section 2.2 recommendation). The
    /// daemon's [`build_ospf_auth`] helper maps this string onto the
    /// typed [`lr_ospf::auth::CryptoAlgorithm`] (after the parser has
    /// rejected unknown values).
    pub fn effective_algorithm(&self) -> &str {
        self.algorithm.as_deref().unwrap_or("hmac-sha256")
    }
}

/// One `[[ospf.area]]` table: area ID plus stub/NSSA policy
/// (RFC 2328 section 3.6, RFC 3101). The backbone (area 0) is always normal
/// and needs no declaration.
#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) struct OspfAreaSpec {
    /// Area ID: dotted quad (`"0.0.0.1"`) or plain integer (`1`).
    pub id: Option<u32>,
    /// `"normal"` (default) | `"stub"` | `"nssa"`.
    pub kind: Option<String>,
    /// Suppress type-3 summaries - "totally stubby" / totally-NSSA.
    pub no_summary: Option<bool>,
    /// Metric of the default route injected into stub/NSSA areas.
    pub stub_metric: Option<u32>,
}

/// Default metric of the summary-default injected into stub/NSSA areas
/// when `stub_metric` is not configured (matches the interface cost
/// baseline FRR documents for `area default-cost`).
pub(crate) const DEFAULT_STUB_METRIC: u32 = 10;

/// Map one `[[ospf.area]]` table onto the router's area-type enum.
/// `None` for a normal area (or a missing ID) - the router's default
/// is normal, so those need no `ospf_set_area_type` call. Shared by
/// the OSPFv2 and OSPFv3 daemons: both speak the same area policy,
/// one config table.
pub(crate) fn area_kind(spec: &OspfAreaSpec) -> Option<lr_router::OspfAreaType> {
    use lr_router::OspfAreaType;
    let metric = spec.stub_metric.unwrap_or(DEFAULT_STUB_METRIC);
    match (spec.kind.as_deref(), spec.no_summary.unwrap_or(false)) {
        (Some("stub"), false) => Some(OspfAreaType::stub(metric)),
        (Some("stub"), true) => Some(OspfAreaType::stub_no_summary(metric)),
        (Some("nssa"), false) => Some(OspfAreaType::nssa(metric)),
        (Some("nssa"), true) => Some(OspfAreaType::nssa_no_summary(metric)),
        _ => None,
    }
}

/// One `[[ospf.prefix_sid]]` table (RFC 8665 section 5): a locally originated
/// prefix advertised with a Segment Routing Prefix-SID.
#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) struct OspfPrefixSidSpec {
    /// Prefix (IPv4, required).
    pub prefix: Option<String>,
    /// SID index into the SRGB (required; the label peers derive is
    /// `srgb_base + sid`).
    pub sid: Option<u32>,
    /// RFC 7684 section 2.1 N-flag: the prefix identifies the node itself (an
    /// SR-Node / loopback), so peers may treat it as a node segment.
    pub node: Option<bool>,
    /// RFC 8665 section 5 NP flag (FRR `no-php-flag`): the penultimate hop
    /// must NOT pop - neighbours one hop away still push
    /// `srgb_base + sid`. Clear by default (PHP, the FRR default).
    pub no_php: Option<bool>,
}

/// One `[[ospf.interface]]` table (or `--ospf-interface` flag).
#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) struct OspfIfSpec {
    /// Kernel interface name (required).
    pub name: Option<String>,
    /// Area ID; unset inherits the global default (area 0).
    pub area: Option<u32>,
    /// Interface cost advertised in Router-LSA links (default 10).
    pub cost: Option<u16>,
    pub hello_interval: Option<u16>,
    pub dead_interval: Option<u32>,
    /// RFC 2328 Appendix B `RxmtInterval` (BIRD `rxmtint`, FRR
    /// `retransmit-interval`) in seconds. `None` inherits the global
    /// [`DaemonConfig::ospf_rxmt_interval`] (which itself defaults to
    /// 5 s, the BIRD/FRR default). The daemon converts to ms at
    /// session-build time (BIRD/FRR expose the knob in seconds; the
    /// underlying [`lr_ospf::exchange::DbExchange`] clock is
    /// millisecond-grained).
    pub rxmt_interval: Option<u32>,
    /// DR election priority (default 1).
    pub priority: Option<u8>,
    /// RFC 2328 section 9.1 network type: "p2p" (default) or "broadcast".
    /// Broadcast runs the section 9.4 DR/BDR election and gates adjacency per
    /// section 10.4.
    pub network_type: Option<String>,
    /// RFC 8665 section 6: the local adjacency segment this interface
    /// advertises once its adjacency is Full - an absolute SRLB label
    /// (V/L shape). Neighbours steer traffic over the link by pushing
    /// it. Optional; absent = the interface originates no Extended
    /// Link LSA.
    pub adj_sid: Option<u32>,
    /// RFC 9513 section 9.1 (OSPFv3): the local End.X SID this interface
    /// advertises on the E-Router-LSA's Router-Link TLV once its p2p
    /// adjacency is Full - an IPv6 SID that MUST fall inside one of
    /// the `[[ospf.srv6_locator]]` prefixes (fail-closed at finalize).
    /// On broadcast segments it covers the adjacency to the DR (the
    /// section 9.1 form is defined for exactly that adjacency there).
    /// Optional; absent = no End.X sub-TLV.
    pub srv6_end_x: Option<String>,
    /// RFC 9513 section 9.2 (OSPFv3, broadcast segments): the base prefix the
    /// per-neighbor LAN End.X SIDs derive from - an IPv6 prefix of at
    /// most /96; each Full BDR/DR-Other neighbor `R` gets
    /// `base | R` (the Router-ID fills the low 32 bits, the RFC 8402
    /// argument position), so the mapping is deterministic and
    /// collision-free. MUST fall inside an `[[ospf.srv6_locator]]`
    /// prefix (every derived SID then provably does too - fail-closed
    /// at finalize). Optional; absent = no LAN End.X sub-TLVs.
    pub srv6_end_x_lan: Option<String>,
    /// RFC 5340 section A.3.1 Instance ID (FRR `ipv6 ospf6 instance-id`,
    /// BIRD `instance id`): the value every packet this interface
    /// emits carries in the v3 header's byte 14, and the receive side
    /// matches incoming headers against (section 4.2.2 - a mismatched
    /// instance is another community's traffic and is discarded).
    /// OSPFv3 only; the finalize pass rejects the key under v2
    /// (under v2 the same header slot is the auth AuType). Optional;
    /// absent = 0, the RFC 5340 section 4.2.2 default.
    pub instance_id: Option<u8>,
}

impl OspfIfSpec {
    /// Human-readable label for log lines.
    pub fn label(&self) -> &str {
        self.name.as_deref().unwrap_or("(unnamed)")
    }
}

/// One `[[ospf.mapping_server]]` table (RFC 8665 section 4 / RFC 8661 section
/// 3.2): the SR Mapping Server role - advertise prefix->SID bindings for
/// prefixes this router does not own. The Extended Prefix Range TLV covers
/// `range_size` consecutive prefixes starting at `prefix`, the first carrying
/// `sid` (later ones shift by their offset).
#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) struct OspfMappingServerSpec {
    /// Base prefix of the range (IPv4, required).
    pub prefix: Option<String>,
    /// SID index assigned to the range's first prefix (required).
    pub sid: Option<u32>,
    /// Number of consecutive prefixes covered (default 1; RFC 8665 section 4
    /// Range Size).
    pub range_size: Option<u32>,
    /// RFC 8665 section 5 NP flag for the range's Prefix-SID (FRR
    /// `no-php-flag` semantics): set to keep the label on the
    /// penultimate hop. Clear by default.
    pub no_php: Option<bool>,
}

/// One `[[ospf.srv6_locator]]` table (RFC 9513 sections 7-8, OSPFv3 only): a
/// locally originated SRv6 locator, advertised in a per-area Locator
/// LSA with its End SID. The OSPFv3 counterpart of
/// [`OspfPrefixSidSpec`].
#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) struct OspfSrv6LocatorSpec {
    /// Locator prefix (IPv6, required) - the section 7.1 Locator TLV prefix.
    pub prefix: Option<String>,
    /// IGP algorithm the locator is associated with (section 7.1; default
    /// 0 = SPF).
    pub algorithm: Option<u8>,
    /// The section 7.1 locator metric (default 0).
    pub metric: Option<u32>,
    /// RFC 9513 section 6 AC-bit: the locator is anycast (default false).
    pub anycast: Option<bool>,
    /// The section 8 End SID value (IPv6 address). Default: the locator
    /// prefix itself with the host bits zeroed (the RFC 8986 End
    /// behavior on the locator prefix).
    pub sid: Option<String>,
    /// RFC 8986 endpoint behavior advertised with the End SID
    /// (section 8; default 1 = End).
    pub behavior: Option<u16>,
    /// section 10 SID Structure Locator-Block length in bits. The four
    /// lengths are all-or-none; when all are set the section 10 sub-TLV rides
    /// the End SID.
    pub block_len: Option<u8>,
    /// section 10 Locator-Node length in bits (see `block_len`).
    pub node_len: Option<u8>,
    /// section 10 Function length in bits (see `block_len`).
    pub function_len: Option<u8>,
    /// section 10 Argument length in bits (see `block_len`).
    pub argument_len: Option<u8>,
}

/// One `[[babel.key]]` table (or `--babel-key` flag): a symmetric MAC
/// key for RFC 8967 Babel authentication.
#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) struct BabelKeySpec {
    /// Shared secret (raw string bytes; RFC 8967 section 7 recommends 32 octets
    /// chosen randomly - passphrases should go through a KDF upstream).
    pub secret: Option<String>,
    /// `"hmac-sha256"` (default, mandatory to implement) or `"blake2s"`
    /// (keyed BLAKE2s, 16-octet digest).
    pub algorithm: Option<String>,
    /// Restrict this key to interfaces whose name matches the glob
    /// pattern (`eth*`, `eth?`). `None` (the default) applies the key
    /// to every Babel interface - the pre-multi-session behaviour.
    /// BIRD mirrors this as per-interface `authentication` blocks in
    /// `protocol babel`.
    pub interface: Option<String>,
}

/// One RFC 5291 section 3 ORF entry, parsed from the operator-facing
/// config into the same shape [`lr_bgp::capabilities_extra::OrfEntry`]
/// carries. The `mode` string is `"receive"`, `"send"` or `"both"`
/// (mapped to the wire values 1, 2, 3 at finalize time).
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct OrfEntrySpec {
    /// Address family identifier (1 = IPv4, 2 = IPv6).
    pub afi: u16,
    /// Subsequent address family identifier (1 = unicast).
    pub safi: u8,
    /// ORF type (64 = prefix-ORF, the only type RFC 5291 / RFC 5292
    /// define today; the field is open for future types).
    pub orf_type: u8,
    /// `"receive"` (willing to receive ORF entries from peer),
    /// `"send"` (wants to send), `"both"`.
    pub mode: String,
}

impl OrfEntrySpec {
    /// Resolve the mode string to its RFC 5291 section 3 wire value. Returns
    /// `None` for unknown strings so the caller can fail-closed at
    /// finalize time.
    pub fn mode_value(&self) -> Option<u8> {
        match self.mode.as_str() {
            "receive" => Some(1),
            "send" => Some(2),
            "both" => Some(3),
            _ => None,
        }
    }
}

/// One `[[babel.interface]]` table - per-interface Babel parameters
/// (RFC 8966 section A.2). `name` accepts shell-like glob patterns (`*`, `?`,
/// `\`) so the same parameters can apply to a fleet of similar
/// interfaces (`eth*`). The first matching pattern wins, mirroring
/// BIRD's `interface` directive in `proto/babel/config.Y`.
///
/// When no `[[babel.interface]]` block exists the daemon keeps the
/// legacy single-socket path: one Babel session bound to the global
/// `--local-address`. When one or more blocks exist the daemon
/// enumerates system interfaces via `lr_osroute::ospf_transport::
/// list_interfaces`, matches each name against the patterns in file
/// order, and spawns one `BabelIface` (one Babel session) per matched
/// system interface - see `resolve_babel_interfaces` in `daemon.rs`
/// and `docs/examples/babel_multi_nic.md`. An interface whose sockets
/// cannot bind is skipped with a warning; zero usable interfaces is
/// the hard error.
#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) struct BabelInterfaceSpec {
    /// Kernel interface name or glob pattern (`eth*`, `eth?`).
    pub name: Option<String>,
    /// `"wired"` (default), `"wireless"` or `"tunnel"` (RFC 8966
    /// section A.2 link cost model selection).
    pub kind: Option<String>,
    /// Hello interval in milliseconds (RFC 8966 section 3.1; BIRD default
    /// 4000 ms wired, 12000 ms wireless).
    pub hello_interval_ms: Option<u32>,
    /// Update (multicast) interval in milliseconds (RFC 8966 section 3.1).
    pub update_interval_ms: Option<u32>,
    /// Receive cost the interface advertises for peers it learns
    /// (RFC 8966 section 3.5.2; BIRD default 96 wired, 256 wireless).
    pub rxcost: Option<u16>,
    /// RTT-based cost (RFC 8966 section A.2.4): when RTT exceeds
    /// `rtt_min`, an additional `rtt_cost` is added. Off when 0.
    pub rtt_cost: Option<u16>,
    /// Send BABEL-RTT timestamp sub-TLVs in Hellos and echo them in
    /// IHUs (RFC 8966 section A.2.4 / BIRD `rtt send yes`, FRR `babel
    /// enable-timestamps`). Defaults to off, matching both reference
    /// implementations. Setting `rtt_cost > 0` implicitly enables
    /// sending timestamps as well, so a config that only sets
    /// `rtt_cost` keeps working.
    pub rtt_send: Option<bool>,
    /// Lower RTT bound (microseconds) below which no RTT cost is
    /// added (RFC 8966 section A.2.4; BIRD default 10 ms).
    pub rtt_min_us: Option<u32>,
    /// Upper RTT bound (microseconds) above which the RTT cost is
    /// applied in full (RFC 8966 section A.2.4; BIRD default 120 ms).
    pub rtt_max_us: Option<u32>,
    /// Per-interface IPv4 next-hop advertised in Babel Updates
    /// (RFC 8966 section 3.5.3; defaults to the interface's primary IPv4).
    pub next_hop_ipv4: Option<String>,
    /// Per-interface IPv6 next-hop advertised in Babel Updates
    /// (RFC 8966 section 3.5.3; defaults to the interface's link-local).
    pub next_hop_ipv6: Option<String>,
    /// RFC 5549 extended next-hop: advertise IPv4 prefixes over an
    /// IPv6 next-hop on this interface (BIRD `extended next hop yes`).
    pub extended_next_hop: Option<bool>,
    /// Withdraw routes when the interface goes operationally down
    /// (BIRD `check link yes`, default on).
    pub check_link: Option<bool>,
    /// Override the global `[babel] port` for this interface.
    pub port: Option<u16>,
    /// Override the global `[babel] group` for this interface.
    pub group: Option<String>,
}

// `PeerSpec`, `OspfIfSpec` and `LdpIfSpec` each expose a `label()`
// helper because the daemon's session-key log path calls them. The
// Babel interface matcher in `run_babel_daemon` reads `spec.name`
// directly (multi-NIC spawning uses the kernel interface name
// `entry.name`), so no `label()` is needed here.

/// One `[[roa]]` table - a Route Origin Authorization binding
/// (RFC 6482 section 3 / RFC 6811 section 2). Loaded at startup into the
/// router-wide [`lr_bgp::RoaTable`] used by the import hook
/// (`[bgp] roa_validate = true`) and the filter DSL's `roa.state`
/// accessor.
#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) struct RoaSpec {
    /// Authorized prefix (`"203.0.113.0/24"`), required.
    pub prefix: Option<String>,
    /// Maximum authorized prefix length. Defaults to the prefix
    /// length when unset (exact-prefix authorization). Must be >= the
    /// prefix length and <= 32 (v4) or 128 (v6).
    pub max_length: Option<u8>,
    /// Authorized origin AS (RFC 6482 section 3.2). AS 0 marks a ROA for
    /// the blackhole range (RFC 6483 section 4); it does not match any
    /// real AS but still produces `Invalid` for any actual route
    /// under the prefix.
    pub asn: Option<u32>,
}

/// One `[[static.route]]` table - an operator-configured static route
/// (BIRD `protocol static { route <prefix> via <gateway>; }`, FRR
/// `ip route <prefix> <gateway>`). Installed into the Loc-RIB at
/// startup with `Protocol::Static` and admin distance 1, winning over
/// every dynamic protocol except Connected. Reloadable via SIGHUP /
/// the runtime API `reload` command: added routes are installed,
/// removed routes are withdrawn, identical routes are left alone.
///
/// A route with `next_hop = None` is a blackhole (FRR `Null0`,
/// BIRD `blackhole`). The `family` is derived from the prefix's
/// address family - no separate v4/v6 table is needed.
#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) struct StaticRouteSpec {
    /// Destination prefix (`"203.0.113.0/24"`), required. IPv4 or
    /// IPv6; the family is derived from the address.
    pub prefix: Option<String>,
    /// Next-hop gateway (`"198.51.100.1"`). `None` (the default)
    /// installs a blackhole route - packets to `prefix` are dropped
    /// at this router (FRR `Null0`, BIRD `blackhole`).
    pub next_hop: Option<String>,
    /// Route metric within the static protocol (default 0). Used as
    /// the right half of [`lr_core::rib::Preference`]; lower wins.
    pub metric: Option<u32>,
    /// Operator-assigned 32-bit route tag (RFC 4271 section 9.1.2 path
    /// attribute space; OSPF external LSAs carry it as the External
    /// Route Tag). Cross-protocol redistribution pipes propagate
    /// the tag through.
    pub tag: Option<u32>,
}

/// The `[bgp.rpki]` table - the RPKI-RTR cache client configuration
/// (RFC 8210;). When `cache` is set the daemon spawns
/// an RTR client thread at startup: it connects to the cache, syncs
/// the ROA database (Serial/Reset Query sequencing, section 7 version
/// negotiation) and applies every completed sync's delta batch to the
/// router-wide [`lr_bgp::RoaStore`], alongside the static `[[roa]]`
/// entries. The configured intervals are the *initial* section 6 timers -
/// a v1+ cache overrides them in every End-of-Data PDU (the RFC 8210
/// section 6 "SHOULD honor the cache's values" rule).
#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) struct RpkiSpec {
    /// Cache transport address, `"host:port"` (standard RTR port
    /// 8282, e.g. `"rpki.example.net:8282"` or `"127.0.0.1:8282"`).
    /// `None` (default) - the RTR client thread is not started and
    /// validation runs on the static `[[roa]]` table only.
    pub cache: Option<String>,
    /// Initial refresh interval in seconds (RFC 8210 section 6): how long
    /// the client waits after a successful sync before polling with
    /// a Serial Query. Default 3600 (the RFC 8210 section 6 / RTR v0
    /// convention); a v1+ cache replaces it from End-of-Data.
    pub refresh_interval: Option<u32>,
    /// Initial retry interval in seconds (RFC 8210 section 6): how long the
    /// client waits after a failed or rejected sync before trying
    /// again. Default 600.
    pub retry_interval: Option<u32>,
    /// Initial expire interval in seconds (RFC 8210 section 6): how long
    /// client-side data remains usable without a successful sync.
    /// Default 7200; on expiry the RTR-sourced ROAs are withdrawn
    /// from the [`lr_bgp::RoaStore`].
    pub expire_interval: Option<u32>,
}

/// One `[[filter]]` table - a BIRD-like filter body compiled into
/// an [`lr_policy::filter::Filter`] and attachable to peers via
/// `import_filter` / `export_filter`. See `crates/lr-policy/src/filter/`
/// for the DSL grammar (lexer + Pratt parser + evaluator).
#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) struct FilterSpec {
    /// Filter name (referenced from `[[peer]] import_filter` /
    /// `export_filter`), required and unique across the config.
    pub name: Option<String>,
    /// DSL body - a string carrying the filter source. TOML
    /// `\"` escapes are processed by the daemon config parser so
    /// the DSL's own string literals (`if proto == \"bgp\"`) reach
    /// the lexer intact.
    pub body: Option<String>,
    /// Optional human-readable description, accepted for migration
    /// compatibility (FRR route-map descriptions). Not surfaced by any
    /// command today, and a filter carrying one blocks `config to-dsl`
    /// (the DSL filter block has no description key) - see
    /// `config_dsl/emit.rs`.
    pub description: Option<String>,
}

/// A reusable function declaration shared across every filter
/// (`[[filter_function]]` in TOML, `filter-function` in the DSL).
///
/// The daemon prepends every shared function's source to each filter
/// body before compilation, so a function declared here is callable
/// from any filter (and from any other shared function). This is the
/// BIRD top-level `function` analogue; the per-filter `function`
/// declaration stays available for filter-private helpers.
///
/// asks for "filters to reference functions, enabling the
/// definition of reusable logic that can be invoked by various filters
/// or functions." This struct is the config carrier; `build_filters`
/// in `daemon_policy.rs` does the prepending.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct FilterFunctionSpec {
    /// Function name - must be unique across the shared-function
    /// table and must not shadow a built-in (`len`, `bgp.first_as`,
    /// ...). The filter parser fails closed on a collision.
    pub name: Option<String>,
    /// Formal parameter names, in positional order.
    pub params: Vec<String>,
    /// Optional `-> type` annotation. Documentation only; the DSL
    /// is dynamically typed so it is never enforced.
    pub return_type: Option<String>,
    /// DSL body - the function's statement list, without the
    /// surrounding `function name(...) { ... }` wrapper. The daemon
    /// reconstructs the wrapper at prepend time so the operator
    /// writes the body in the same shape they would inline.
    pub body: Option<String>,
}

/// `[damping]` table - RFC 2439 route flap damping.
///
/// Off by default. When `enabled = true`, the daemon installs an
/// [`lr_policy::hooks::DampingImportHook`] on the import chain
/// and spawns a background thread that periodically calls
/// [`lr_damping::DampingTable::decay_all`] so suppressed prefixes
/// re-emerge as the figure-of-merit decays below the reuse
/// threshold.
///
/// SIGHUP-driven toggle (live reload): the `enabled` flag is
/// re-evaluated on every SIGHUP / runtime-API reload. Flipping
/// `enabled` to `false` mid-run flips the installed hook to
/// pass-through (the FoM table state is preserved in memory) and
/// signals the decay ticker to exit; flipping back to `true`
/// re-installs a hook and respawns the decay ticker. A kept-enabled
/// reload re-points the live table to the fresh parameters through
/// [`lr_damping::DampingTable::update_config`] - the figure-of-merit
/// history is preserved (a re-tune, not a reset), every future
/// computation reads the fresh parameters, and a fresh decay ticker
/// runs at the reloaded `decay_interval_s`.
///
/// The parameters mirror [`lr_damping::DampingConfig`] verbatim -
/// no unit conversion is performed. RFC 2439 section 4.7 documents the
/// defaults; RFC 7196 section 3 prescribes the conservative tunings that
/// make RFD usable on Internet-facing eBGP (raise the suppress
/// threshold, lower the decay factor). The TOML defaults match
/// [`lr_damping::DampingConfig::default()`] so the config knob is
/// purely opt-in (any subset of the parameters can be specified;
/// the rest inherit the defaults).
#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) struct DampingSpec {
    /// Master switch. `false` (default) - damping is off, the
    /// `[damping]` table is parsed for validation only. `true` -
    /// the hook + decay ticker are installed at daemon start.
    pub enabled: bool,
    /// Damping configuration. Defaults match
    /// [`lr_damping::DampingConfig::default()`].
    pub config: lr_damping::DampingConfig,
}

/// `[bgp.peer_health]` table - per-peer flap suppression.
///
/// Off by default (`rollout = "off"`). When the rollout mode is
/// anything other than `off`, the daemon installs a
/// [`lr_policy::hooks::PeerHealthImportHook`] on the import chain
/// and spawns a background ticker thread that periodically calls
/// [`lr_peer_health::PeerHealthTable::tick`] so tiers transition
/// and stale prefixes are swept.
#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) struct PeerHealthSpec {
    /// Rollout mode string. Parsed into
    /// [`lr_peer_health::RolloutMode`] at daemon start.
    pub rollout: String,
    /// The peer-health configuration. Defaults match
    /// [`lr_peer_health::PeerHealthConfig::default()`].
    pub config: lr_peer_health::PeerHealthConfig,
}

impl PeerHealthSpec {
    /// True when the rollout mode is anything other than `off`.
    pub fn is_enabled(&self) -> bool {
        self.rollout != "off" && !self.rollout.is_empty()
    }

    /// Parse the rollout string into a [`RolloutMode`]. Returns
    /// `Off` for unrecognized values (with a warning logged at
    /// daemon start).
    pub fn rollout_mode(&self) -> lr_peer_health::RolloutMode {
        lr_peer_health::RolloutMode::from_name(&self.rollout)
            .unwrap_or(lr_peer_health::RolloutMode::Off)
    }
}

/// One `[[redistribute]]` table: a cross-protocol
/// redistribution pipe between two protocols the daemon runs.
///
/// Routes from `source` that enter the Loc-RIB are re-originated into
/// `target` - the BIRD `pipe` / FRR `redistribute` equivalent, backed
/// by [`lr_router::RedistributionPipe`]. Supported targets: `bgp`
/// (re-origination into BGP, RFC 4271) and `ospf` / `ospf3`
/// (type-5 AS-external LSA, RFC 2328 section 12.4.5 / RFC 5340). Supported
/// sources are the protocols the daemon can actually learn routes
/// with: `bgp`, `ospf`, `ospf3`, `babel`, `static` (operator-configured
/// `[[static.route]]` table, BIRD `protocol static`, FRR `ip route`)
/// and `connected` (kernel interface network prefixes the daemon
/// enumerates from `getifaddrs`, BIRD `protocol direct`, FRR
/// `redistribute connected`). The `static` and `connected` injection
/// surfaces flow through the pipe into the target protocol exactly as
/// BIRD/FRR operators expect; the daemon's `install_connected` mirrors
/// `install_static` for interface networks.
#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) struct RedistributeSpec {
    /// Source protocol name (`"bgp"`, `"ospf"`, `"ospf3"`,
    /// `"babel"`, `"static"`, `"connected"`). Required.
    pub source: Option<String>,
    /// Target protocol name (`"bgp"`, `"ospf"`, `"ospf3"`). Required.
    pub target: Option<String>,
    /// Fixed metric override for every re-originated route
    /// ([`lr_router::MetricPolicy::Fixed`]). Absent = inherit the
    /// source route's metric.
    pub metric: Option<u32>,
    /// Protocol tag (OSPF external route tag; informational for BGP
    /// targets). Absent = 0 (no tag).
    pub tag: Option<u32>,
    /// Optional allow-list of CIDR prefixes - only routes inside one
    /// of them are redistributed. Empty = redistribute everything.
    pub allow: Vec<String>,
}

/// One `[[aggregate]]` table: a BGP route aggregate
/// (RFC 4271 section 9.2.2.2) originated while at least one more-specific
/// route is present in the Loc-RIB. Backed by
/// [`lr_router::RouterInstance::add_aggregate`] - the BIRD
/// `aggregate` / FRR `aggregate-address` equivalent.
#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) struct AggregateSpec {
    /// Aggregate prefix (CIDR, required). The aggregate is originated
    /// with a zeroed AS_PATH plus ATOMIC_AGGREGATE and AGGREGATOR, and
    /// withdrawn when the last specific disappears.
    pub prefix: Option<String>,
    /// `summary-only` (FRR `aggregate-address ... summary-only`,
    /// RFC 4271 section 9.2.2.2 c): when set, the daemon suppresses every
    /// more-specific route that falls inside the aggregate from the
    /// Adj-RIB-Out toward every BGP peer - only the aggregate is
    /// advertised. The Loc-RIB is unchanged (the specifics stay
    /// reachable inside the daemon and feed the aggregate's
    /// presence/withdraw decision); the suppression is purely an
    /// egress filter so a downstream router that learns the aggregate
    /// does not also install a more-specific path that would shadow
    /// it. Defaults to `false` (FRR's default - both the aggregate
    /// and the specifics are advertised).
    pub summary_only: bool,
    /// `as-set` (FRR `aggregate-address ... as-set`,
    /// RFC 4271 section 9.2.2.2 d): when set, the aggregate's AS_PATH
    /// carries an `AS_SET` segment enumerating every AS that
    /// contributed a more-specific route, instead of an empty
    /// `AS_SEQUENCE` plus `ATOMIC_AGGREGATE`. The contributing ASes
    /// are collected from the Loc-RIB's more-specific routes' AS_PATH
    /// attributes on every recompute (the set reflects the current
    /// contributing peers). `ATOMIC_AGGREGATE` is omitted in this
    /// mode (RFC 4271 section 9.2.2.2: an aggregate that carries an AS_SET
    /// already signals "the path may be incomplete"; ATOMIC_AGGREGATE
    /// is the alternative signal for the empty-AS_PATH shape).
    /// Defaults to `false`.
    pub as_set: bool,
}

/// One `[[bgp.network_route_map]]` table: an FRR `network PREFIX
/// route-map NAME` qualifier (RFC 4271 section 9.1.2.1 - "Originate routes
/// from the local routing table into BGP") whose per-network
/// route-map is applied at origination, not at export. The route-map
/// can set LOCAL_PREF / MED / AS_PATH-prepend / communities / next-hop
/// on the locally originated route, and the modified attributes
/// enter the Loc-RIB (and from there every Adj-RIB-Out) once - the
/// per-session export policy is unchanged. FRR evaluates the
/// route-map each time the network is (re-)originated; lr evaluates
/// it once at startup and on SIGHUP reload (re-origination walks the
/// same path).
///
/// The `prefix` MUST also appear in `networks` (the daemon fails
/// closed at finalize when the entry's prefix is not in the plain
/// `networks` list - the route-map is a per-network *qualifier*, not
/// a way to originate a network the operator did not list). The
/// `route_map` MUST name a `[[route-map]]` table the daemon already
/// parsed (finalize surfaces a typo as a startup error, not a silent
/// drop at first UPDATE).
#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) struct NetworkRouteMapSpec {
    /// Locally originated prefix (CIDR, required). MUST also appear
    /// in [`DaemonConfig::networks`] - the finalize step fails
    /// closed when the entry's prefix is not in the plain list.
    pub prefix: Option<String>,
    /// `[[route-map]]` name applied at origination (required). MUST
    /// name a route-map the daemon already parsed; finalize fails
    /// closed when the name is unknown so a typo surfaces at startup
    /// instead of silently dropping the route-map at first UPDATE.
    pub route_map: Option<String>,
}

/// One `[[ldp.interface]]` table (or `--ldp-interface` flag): an
/// interface running basic (link) discovery, RFC 5036 section 3.5.2.
#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) struct LdpIfSpec {
    /// Kernel interface name (required).
    pub name: Option<String>,
}

impl LdpIfSpec {
    /// Human-readable label for log lines.
    pub fn label(&self) -> &str {
        self.name.as_deref().unwrap_or("(unnamed)")
    }
}

/// One `[[ldp.targeted]]` table (or `--ldp-targeted` flag): an
/// extended-discovery peer - periodic targeted Hellos to `address`
/// (RFC 5036 section 3.5.2, LDP-over-TCP without a shared link).
#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) struct LdpTargetedSpec {
    /// Peer transport address, optionally with a port suffix
    /// (`"10.0.0.2"` or `"10.0.0.2:646"`). Without a port the local
    /// LDP port is used (the standard symmetric deployment).
    pub address: Option<String>,
}

impl LdpTargetedSpec {
    /// Human-readable label for log lines.
    pub fn label(&self) -> &str {
        self.address.as_deref().unwrap_or("(unnamed)")
    }
}

/// One `[[ldp.bind]]` table (or `--ldp-bind` flag): a local FEC-label
/// binding advertised downstream-unsolicited to every operational
/// peer. Labels are allocated explicitly when the table carries a
/// non-zero `label` value, or automatically from the `[ldp]
/// label_min..=label_max` range when `label = 0` - the daemon walks
/// the range, hands out the first free value that does not collide
/// with an explicit bind, and rewrites the entry in place (see
/// `DaemonConfig::finalize_ldp`).
#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) struct LdpBindSpec {
    /// FEC prefix (`"203.0.113.0/24"`), required.
    pub prefix: Option<String>,
    /// MPLS label value, 16..=1048575 (0..=15 are reserved per
    /// RFC 3032 section 1.2), required.
    pub label: u32,
}

/// `[bgp_ls]` configuration block. When
/// `enabled`, the daemon advertises the BGP-LS address family
/// (AFI=16388, SAFI=71, RFC 7752 section 3.1) on every BGP session and runs
/// the OSPF LSDB -> BGP-LS projection's incremental republish driver
/// on LSDB changes.
///
/// `as_number` and `bgp_ls_id` form the BGP-LS speaker identity (RFC
/// 7752 section 3.2.1.4 AS sub-TLV 512 + BGP-LS Identifier sub-TLV 513) -
/// both are required for the projection NLRIs to be unambiguous
/// across speakers. `as_number` defaults to the daemon's `local_as`
/// and `bgp_ls_id` defaults to 0 (the simplest legal value).
///
/// `bgp_ls_instance_id` (RFC 9552 section 3.2) is the BGP-LS Instance-ID
/// carried in every emitted NLRI's `identifier` field - names the
/// IGP routing domain the NLRI belongs to (per-IGP-instance, not
/// per-area or per-NLRI). Defaults to 0 (the RFC 9552 section 3.2
/// single-instance recommendation); operators that project multiple
/// IGP domains from one BGP-LS speaker must assign the same non-zero
/// Instance-ID to every producer in a given domain and distinct
/// Instance-IDs across domains.
///
/// `areas` selects which OSPF area IDs to project. An empty list
/// (the default) means "every area the router holds" - a router that
/// learns areas dynamically (e.g. via OSPF adjacency) does not need
/// them listed up front. An explicit list is for routers that want
/// to publish a subset.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct BgpLsSpec {
    /// Master switch. Off by default - a daemon without `[bgp_ls]`
    /// stays byte-identical to a pre-BGP-LS one.
    pub enabled: bool,
    /// BGP-LS speaker AS number (RFC 7752 section 3.2.1.4 sub-TLV 512).
    /// `0` = inherit the daemon's `local_as` at runtime.
    pub as_number: u32,
    /// BGP-LS Identifier (RFC 7752 section 3.2.1.4 sub-TLV 513). Defaults
    /// to `0`.
    pub bgp_ls_id: u32,
    /// RFC 9552 section 3.2 BGP-LS Instance-ID - opaque 8-octet value
    /// carried in every emitted NLRI's `identifier` field, naming
    /// the IGP routing domain the projection belongs to. Defaults
    /// to `0` (the RFC 9552 section 3.2 single-instance recommendation).
    pub bgp_ls_instance_id: u64,
    /// OSPF area IDs to project. Empty = all areas the router holds.
    pub areas: Vec<u32>,
}

impl BgpLsSpec {
    /// Resolve `as_number` against the daemon's `local_as` when the
    /// operator left it at the inherit sentinel (`0`).
    pub(crate) fn effective_as_number(&self, local_as: u32) -> u32 {
        if self.as_number == 0 {
            local_as
        } else {
            self.as_number
        }
    }
}

/// Parse an OSPF area ID: dotted quad (`"0.0.0.1"`) or integer
/// (`"1"`). Both BIRD and FRR accept the two spellings.
pub(crate) fn parse_area_id(value: &str) -> Option<u32> {
    if value.contains('.') {
        let ip: std::net::Ipv4Addr = value.parse().ok()?;
        Some(u32::from(ip))
    } else {
        value.parse().ok()
    }
}

/// True when `addr` falls inside the IPv6 prefix `p` (an IPv4 `p`
/// contains nothing). Shared by the RFC 9513 section 9 fail-closed checks:
/// the section 9.1 SID containment and the section 9.2 LAN base containment.
pub(crate) fn v6_prefix_contains(p: &lr_core::addr::Prefix, addr: &[u8; 16]) -> bool {
    let lr_core::addr::IpAddr::V6(pb) = p.addr else {
        return false;
    };
    let len = (p.prefix_len as usize).min(128);
    let full = len / 8;
    let rem = len % 8;
    if addr[..full] != pb[..full] {
        return false;
    }
    rem == 0 || {
        let mask = !0u8 << (8 - rem);
        addr[full] & mask == pb[full] & mask
    }
}

/// Daemon configuration (the `.lr` DSL, a BIRD/FRR config via the
/// translator, or CLI flags). The global fields are the defaults every
/// `PeerSpec` inherits from; `peers` carries the explicit per-peer
/// entries.
///
/// This struct is the typed configuration IR: every frontend - the
/// native DSL and the legacy TOML reader behind the one-way
/// `config to-dsl` converter - resolves into exactly one
/// `DaemonConfig` value, and two configs are semantically equivalent
/// iff their IRs compare equal (`PartialEq`). That equality is the
/// golden property `config check` and `config to-dsl` are validated
/// against.
#[derive(Debug, Clone, Default, PartialEq)]
pub(crate) struct DaemonConfig {
    pub local_as: u32,
    pub peer_as: u32,
    pub router_id: String,
    /// Legacy single-peer remote address (`bgp.peer_addr` in TOML).
    pub peer_addr: Option<String>,
    /// Local listen addresses (inbound connections), in configuration
    /// order. One entry per `listen_addr` key - the DSL accepts the
    /// statement repeatedly and `--listen` is repeatable, so a
    /// speaker can serve several addresses at once (the TOML subset
    /// carries a single value per file, matching its schema).
    /// Duplicates are collapsed at apply time: one address, one
    /// listener.
    pub listen_addrs: Vec<String>,
    /// Explicit local interface address (next-hop-self).
    pub local_address: Option<String>,
    /// Locally originated networks.
    pub networks: Vec<String>,
    /// Path to an MRT TABLE_DUMP_V2 RIB dump whose routes the daemon
    /// installs into the Loc-RIB at startup (issue #101 "Benchmark
    /// Based on Real Data" feed path). Each `(prefix, entry)` in the
    /// dump becomes one `Route` installed through `LocRib::install`,
    /// preserving the dump's path attributes; the daemon's existing
    /// BGP export path advertises them to peers as if learned from a
    /// session. `None` (the default) keeps the classic daemon shape.
    pub mrt_feed: Option<String>,
    /// Cap on the number of prefixes installed from [`Self::mrt_feed`],
    /// counted per address family: the first `cap` IPv4 unicast
    /// prefixes and the first `cap` IPv6 unicast ones (a public dump
    /// writes its whole IPv4 block ahead of the first IPv6 record, so
    /// a whole-dump cap would slice the second stack off every
    /// capped dual-stack feed). `0` (the default) means no cap -
    /// install every route in the dump. The harness uses a non-zero
    /// cap to keep the BIRD comparison leg within a CI job's budget.
    pub mrt_feed_cap: usize,
    /// Locally originated RFC 8277 labelled networks, in the form
    /// `"prefix label1[,label2,...]"`, e.g. `"203.0.113.0/24 100"` or
    /// `"10.0.0.0/8 100,200,3"`. Originated as IPv4 labelled-unicast
    /// (AFI=1, SAFI=4) for IPv4 prefixes and IPv6 labelled-unicast
    /// (AFI=2, SAFI=4) for IPv6 prefixes.
    pub labeled_networks: Vec<String>,
    /// Install best routes into the kernel FIB.
    pub install_kernel: bool,
    /// Name of a `[[filter]]` body consulted before a Loc-RIB route is
    /// installed into the kernel FIB (BIRD `protocol kernel { export
    /// filter ...; }`). `None` (the default) installs every selected
    /// route. This is the FIB-only counterpart of the BGP/Babel export
    /// filters: a static aggregate or a blackhole anchor kept in the
    /// Loc-RIB for advertisement does not need a kernel row, and on
    /// Linux a blackhole covering a peer's address makes `connect()`
    /// fail with EINVAL. The mirror compiles this filter once at
    /// startup; changing it takes a daemon restart, like
    /// `install_kernel` itself (the netlink table's lifetime is the
    /// process's).
    pub kernel_export_filter: Option<String>,
    /// BGP hold time (seconds).
    pub hold_time: u16,
    /// RFC 4271 section 9.2.1.1 Minimum Route Advertisement Interval
    /// (milliseconds). `Some(ms)` turns the pacing on for every peer
    /// that leaves its per-peer key unset; `0` keeps it off and
    /// `None` keeps the default 0 (off - the posture FRR ships and
    /// BIRD's only option; the RFC's 30 s / 5 s are suggestions).
    /// The per-peer override (`PeerSpec::mrai_ms`) inherits this when
    /// unset, and a reload applies the freshly resolved value in
    /// place - no session bounce (the interval is a local timer, not
    /// negotiated state).
    pub mrai_ms: Option<u64>,
    /// RFC 4724 graceful restart time to advertise (seconds). 0 disables.
    pub gr_restart_time: u16,
    /// RFC 4724 section 4.1 restart state: this daemon resumed with its
    /// forwarding state preserved (the kernel kept the FIB across the
    /// process restart), so every session's OPEN carries the R bit
    /// until the family's End-of-RIB re-advertisement finished. Set
    /// for the recovery run only - a plain start leaves it off, and
    /// the next non-recovery restart clears it again.
    pub gr_restart_state: bool,
    /// RFC 9494 Long-Lived Graceful Restart stale time (seconds).
    pub llgr_stale_time: u32,
    /// Optional local cap (seconds) for the received LLGR stale time.
    pub llgr_max_stale_time: u32,
    /// RFC 2385 TCP MD5 shared secret for the BGP session.
    pub md5_key: Option<String>,
    /// RFC 5925 TCP-AO keys as "id:secret" pairs.
    pub tcp_ao_keys: Vec<String>,
    /// TCP-AO MAC algorithm ("hmac-sha1" or "cmac-aes").
    pub tcp_ao_algorithm: String,
    /// TCP-AO MAC length in bytes (0 = algorithm default).
    pub tcp_ao_maclen: u8,
    /// Drop privileges to this user (name or uid) after binding.
    pub user: Option<String>,
    /// Drop privileges to this group (name or gid).
    pub group: Option<String>,
    /// Runtime API socket path (Unix domain socket, 0600).
    pub api_socket: Option<String>,
    /// Prometheus `/metrics` HTTP endpoint address (TCP, opt-in).
    /// `None` -> the metrics exporter is disabled (the default). When
    /// set, the daemon binds a TCP listener on the address and serves
    /// the Prometheus text exposition format on `GET /metrics`
    ///.
    pub metrics_addr: Option<String>,
    /// Configuration file the daemon was started with (reload source).
    pub config_path: Option<String>,
    /// Dialect of the config file: `"lr"` (native DSL), `"bird"` or
    /// `"frr"` (compat surface). Set at load time; the deprecated
    /// TOML dialect refuses to load, so a running daemon never
    /// carries `"toml"`. SIGHUP / API `reload` re-parse the file
    /// through the same dialect path.
    pub config_dialect: Option<String>,
    /// RFC 7911 Add-Path capability.
    pub add_path: bool,
    /// RFC 7911: how many paths per prefix the decision process keeps.
    pub add_path_max_paths: u32,
    /// RFC 4760 MP-BGP families advertised in OPEN.
    pub mp_families: Vec<String>,
    /// RFC 5549 Extended Next-Hop.
    pub extended_next_hop: bool,
    /// RFC 8654 Extended Message capability - the per-message length
    /// ceiling rises from 4096 to 65535 octets when negotiated. The
    /// per-peer override (`PeerSpec::extended_message`) inherits this
    /// when unset. Default off (the codec stays at the RFC 4271 section 4.1
    /// ceiling).
    pub extended_message: bool,
    /// RFC 9234 BGP Role capability - advertised as `(role, strict)`
    /// from the peer-level `bgp_role` field. The router-wide
    /// `[bgp] bgp_role` key sets the default role peers inherit; the
    /// strict bit defaults to `false`. `None` (the default) does not
    /// advertise the capability. The OTC attribute path keeps its
    /// own `otc_role` field - when only `otc_role` is set the
    /// capability is not advertised but the OTC attribute path
    /// still runs.
    pub bgp_role: Option<(String, bool)>,
    /// FQDN capability (draft-walton-bgp-hostname-capability-02) -
    /// advertised as `(hostname, domain)` from the peer-level
    /// `fqdn` field. The router-wide `[bgp] hostname` /
    /// `[bgp] domain_name` keys set the defaults peers inherit.
    pub hostname: Option<String>,
    /// Domain name component of the FQDN capability. See
    /// [`Self::hostname`].
    pub domain_name: Option<String>,
    /// draft-ietf-idr-bgp-bfd-strict-mode-19 BFD Strict-Mode capability.
    /// Per-peer override (`PeerSpec::bfd_strict_mode`) inherits this
    /// when unset. Default off. Requires `bfd_enabled` for the
    /// strict-mode gate to fire.
    pub bfd_strict_mode: bool,
    /// draft-abraitis-bgp-version-capability-18 Software Version
    /// capability - advertised as a UTF-8 string from the
    /// peer-level `software_version` field. The router-wide
    /// `[bgp] software_version` key sets the default peers inherit.
    pub software_version: Option<String>,
    /// Software Version capability wire encoding. `"latest"` (the
    /// default) follows draft-abraitis-bgp-version-capability-18 and
    /// later; `"draft-11"` emits the older length-prefixed value for
    /// a peer that has not updated. The receiver accepts both
    /// encodings regardless. The per-peer
    /// `PeerSpec::software_version_encoding` overrides this.
    pub software_version_encoding: lr_bgp::capabilities_extra::SoftwareVersionEncoding,
    /// draft-ietf-idr-addpath-paths-limit-00 PATHS-LIMIT
    /// capability - the router-wide default `(afi, safi, limit)`
    /// triples peers inherit. Empty (the default) does not
    /// advertise the capability.
    pub paths_limit: Vec<(u16, u8, u16)>,
    /// What happens when an inbound Add-Path path exceeds the local PATHS-LIMIT
    /// (draft-ietf-idr-addpath-paths-limit-00 section 4/section 5): `"discard"`
    /// (the default) drops the excess paths and keeps the session; `"teardown"`
    /// terminates the peering with the section 4 Cease NOTIFICATION. The
    /// per-peer `PeerSpec::paths_limit_action` overrides this.
    pub paths_limit_action: lr_bgp::PathsLimitAction,
    /// Wire value for the "Maximum Number of Paths Reached" Cease
    /// subcode (draft-ietf-idr-addpath-paths-limit-00 section 4). The
    /// subcode's IANA registration is still TBD (section 7.2), so an
    /// operator choosing the `teardown` action supplies the value
    /// both peers agreed on; the default flips to the assigned
    /// number once the registry entry lands. `None` (the default)
    /// keeps the section 5 graceful handling.
    pub paths_limit_cease_subcode: Option<u8>,
    /// draft-ietf-idr-linklocal-capability-06 Link-Local Next Hop
    /// capability. Per-peer override (`PeerSpec::link_local_next_hop`)
    /// inherits this when unset. Default off.
    pub link_local_next_hop: bool,
    /// RFC 5291 ORF capability - the router-wide default
    /// `(afi, safi, [(orf_type, mode)])` entries peers inherit.
    /// Empty (the default) does not advertise the capability.
    pub orf: Vec<OrfEntrySpec>,
    /// RFC 5291 section 6 Address Prefix ORF entries to send after the
    /// session establishes, grouped per address family. Peers inherit
    /// this unless they set their own `orf_entries`. Empty (the
    /// default) sends no ORF.
    pub orf_entries: Vec<(u16, u8, Vec<lr_bgp::message::AddressPrefixOrf>)>,
    /// Local IPv6 source address for next-hop-self egress.
    pub local_address_v6: Option<String>,
    /// RFC 5082 GTSM: `None` = disabled; `Some(hops)` = multihop.
    pub gtsm_hops: Option<u8>,
    /// Per-peer maximum-prefix limit. `None` = no limit.
    pub max_prefixes: Option<u32>,
    /// Action when the limit is exceeded: "warn", "teardown", "restart".
    pub max_prefix_action: String,
    /// Early-warning threshold percentage (0..=100). 0 disables.
    pub max_prefix_threshold: u8,
    /// Re-establishment cooldown (seconds) for the `restart` action.
    /// `0` keeps `restart` equivalent to `teardown`.
    pub max_prefix_restart_time: u32,
    /// BFD fast-fail enabled for peers that do not override
    /// (`--bfd` / `[bgp] bfd`). Sessions run on the RFC 5881 ports and
    /// a BFD Down tears the BGP session immediately instead of
    /// waiting out the hold timer.
    pub bfd_enabled: bool,
    /// BFD multihop default (RFC 5883: UDP 4784, no TTL 255 check).
    pub bfd_multihop: bool,
    /// BFD DesiredMinTxInterval in milliseconds (RFC 5880 section 6.8.1).
    pub bfd_min_tx_ms: u32,
    /// BFD RequiredMinRxInterval in milliseconds.
    pub bfd_min_rx_ms: u32,
    /// BFD detection multiplier (packets lost before Down).
    pub bfd_multiplier: u8,
    /// Protocol(s) to run, as a comma-separated list: "bgp" (the
    /// default), "babel", "ospf", "bmp", "ldp" or a combination
    /// like "bgp,ospf". `--protocol` is repeatable and each value may
    /// itself carry several comma-separated names; the TOML
    /// equivalents are `protocol = "bgp,ospf"` and
    /// `protocols = ["bgp", "ospf"]`. See [`DaemonConfig::protocol_set`].
    pub protocol: String,
    /// Whether any *frontend* spelled the protocol key: the CLI
    /// `--protocol` flags, the TOML `protocol`/`protocols` keys or
    /// the DSL `protocol`/`protocols` statements. When the operator
    /// spelled nothing, [`DaemonConfig::protocol_set`] infers the set
    /// from the configured engine content instead of running the
    /// historical bgp-only default (a Babel-only file runs the Babel
    /// engine its interfaces name, not a BGP daemon that ignores
    /// them). Assigning `protocol` directly on the struct (test
    /// harnesses, reload seeds, the translator's redistribute pass)
    /// does not count as spelling: only the load paths set this.
    pub protocol_explicit: bool,
    /// Babel multicast group address (default: ff02::1:6).
    pub babel_group: Option<String>,
    /// Babel local port (default: 6696).
    pub babel_port: u16,
    /// RFC 8967 MAC keys (`[[babel.key]]` tables / repeatable
    /// `--babel-key`). When non-empty the babel transport signs every
    /// datagram (one MAC TLV per key) and verifies inbound ones with the
    /// full RFC 8967 section 4.3 state machine.
    pub babel_keys: Vec<BabelKeySpec>,
    /// RFC 8967 section 5 incremental deployment: send authenticated packets
    /// but accept unauthenticated inbound ones
    /// (`--babel-accept-unauthenticated`).
    pub babel_accept_unauthenticated: bool,
    /// RFC 9467 section 3.1 unicast/multicast PC split (RECOMMENDED, default
    /// on; `--babel-no-pc-split` disables it).
    pub babel_split_unicast_multicast: bool,
    /// RFC 9467 section 3.2 window size for PC verification (OPTIONAL; 0 =
    /// off).
    pub babel_pc_window: usize,
    /// Name of a `[[filter]]` body applied to every Babel UPDATE
    /// received on every Babel interface before the route enters the
    /// Loc-RIB (BIRD `protocol babel { import filter ...; }`). `None`
    /// (the default) admits every route. The filter runs through the
    /// router's import hook chain, so an operator-supplied body that
    /// scopes itself with `if proto != "babel" then accept;` is a
    /// no-op for non-Babel routes (e.g. a BGP route being installed in
    /// a multi-protocol daemon). Reloadable via SIGHUP / the runtime
    /// API `reload` command.
    pub babel_import_filter: Option<String>,
    /// Name of a `[[filter]]` body applied to every route the daemon
    /// selects for a Babel announcement (BIRD `protocol babel {
    /// export filter ...; }`). `None` (the default) advertises every
    /// route the Loc-RIB holds that is not itself a Babel-learned
    /// route (the section 3.7.5 split-horizon carve-out). Reloadable.
    pub babel_export_filter: Option<String>,
    /// Import the kernel's connected routes (BIRD `protocol direct`,
    /// FRR `redistribute connected` parity) into the Loc-RIB -
    /// enumerated from the system interface table by
    /// `install_connected_routes`. **Default off for a daemon running
    /// the Babel engine**: the operator asked for only the config file
    /// to be announced (`[networks]`, `[[static.route]]`,
    /// `[[aggregate]]` and the `[[redistribute]]` pipes) plus what
    /// peers announce over the wire - a connected route the daemon
    /// imported from the system would ride every Babel announcement
    /// to a peer as an ordinary route, which no config line asked for.
    /// For BGP/OSPF daemons the connected import stays on (BIRD
    /// parity). Startup-only, like `install_kernel` - toggling it
    /// needs a daemon restart.
    pub babel_import_kernel_routes: bool,
    /// `[[babel.interface]]` blocks - per-interface Babel parameters
    /// with shell-like name wildcards (RFC 8966 section A.2). When empty
    /// the daemon runs the legacy single-socket path bound to
    /// `--local-address`. When non-empty it enumerates system
    /// interfaces, matches them against the patterns in file order,
    /// and uses the first match's parameters for the single Babel
    /// session. The first matching pattern wins (BIRD `interface`
    /// directive parity).
    pub babel_interfaces: Vec<BabelInterfaceSpec>,
    /// `[[static.route]]` tables - operator-configured static routes
    /// (BIRD `protocol static`, FRR `ip route`). Installed into the
    /// Loc-RIB at startup with `Protocol::Static` and admin distance 1.
    /// Reloadable via SIGHUP / the runtime API `reload` command.
    pub static_routes: Vec<StaticRouteSpec>,
    /// BMP monitoring station to mirror Peer Up/Down + Route Monitoring
    /// to (`--bmp-target host:port` / `[bgp] bmp_target`).
    pub bmp_target: Option<String>,
    /// RFC 8212 default eBGP route behaviors: `"rfc8212"` (default -
    /// deny-in/deny-out for external peers without explicit policy) or
    /// `"accept-all"` (the RFC 4271 default the RFC allows as a
    /// deviation, section 3 / Appendix A "insecure-mode").
    pub ebgp_policy: String,
    /// FRR `bgp enforce-first-as`: when on, an eBGP UPDATE
    /// whose AS_PATH leftmost sequence segment's first AS is not the
    /// peer's AS is rejected before Adj-RIB-In. Off by default -
    /// matches FRR `no bgp enforce-first-as`.
    pub enforce_first_as: bool,
    /// FRR `bgp bestpath compare-routerid`: when on (the
    /// default), the best-path tiebreaker uses the lowest BGP
    /// IDENTIFIER (RFC 5004 deterministic mode). When off, the
    /// oldest-received route wins (FRR's default).
    pub bestpath_compare_routerid: bool,
    /// FRR `bgp always-compare-med` (RFC 4271 section 9.1.2.2 (c) relaxes
    /// the MED comparison to same-neighboring-AS paths): when on,
    /// the MED is compared across AS boundaries - two paths from
    /// different neighbor ASes tie-break on their MED values instead
    /// of skipping the step. Off by default (the RFC restricts the
    /// comparison; both FRR and BIRD require the opt-in).
    pub always_compare_med: bool,
    /// FRR `bgp bestpath med missing-as-worst`: a path with no MED
    /// loses to a path with one (missing MED counts as `u32::MAX`
    /// instead of the best possible 0). Off by default - the missing
    /// value reads as 0, so a MED-suppressing peer cannot lose to a
    /// MED-advertising one by omission.
    pub missing_med_as_infinity: bool,
    /// FRR `bgp bestpath as-path confed` (RFC 5065 section 5.3(3) SHOULD
    /// NOT): count AS_CONFED_SEQUENCE / AS_CONFED_SET members in the
    /// AS_PATH length comparison. Off by default, matching the RFC.
    pub count_confed_in_path_len: bool,
    /// RFC 4271 section 9.1.2.2 step (e): a path learned from an external
    /// peer wins over one learned internally when everything before
    /// the step ties. On by default (the RFC-mandated order; FRR and
    /// BIRD apply the same preference). The off switch exists for
    /// embedders and test scenarios that want the plain RFC 4271
    /// steps with no eBGP/iBGP preference - no FRR/BIRD command
    /// disables the step.
    pub prefer_externals: bool,
    /// RFC 4271 section 9.1.2.2 step (f): the path with the lower interior
    /// cost to the NEXT_HOP wins (the metric reaches the comparator
    /// under the private `LrIgpMetric` tag - absent counts as
    /// `u32::MAX`). On by default (the RFC-mandated step); disabling
    /// it fits test scenarios without an IGP (see
    /// `BestPathConfig::compare_igp_metric`).
    pub compare_igp_metric: bool,
    /// lr's own tiebreak past the RFC 4271 section 9.1.2.2 (a)-(g) list: the
    /// path whose NEXT_HOP equals the peer's own transport source
    /// wins - that path is the route the peer originated (interior
    /// cost zero by construction) against one the peer
    /// re-advertises. The peer source reaches the comparator under
    /// the private `LrPeerSourceAddress` tag the daemon injects at
    /// route learn time. On by default; no FRR/BIRD command exists
    /// (the step is lr-specific, documented in `docs/PARITY.md`), so
    /// the off switch is the only way to reproduce an FRR tie result.
    pub prefer_next_hop_self: bool,
    /// FRR `bgp default ipv4-unicast`: when on (the default -
    /// matches FRR), IPv4 unicast is implicitly active for every BGP
    /// peer even when its `mp_families` does not list it. When off,
    /// IPv4 unicast must be added explicitly to the peer's
    /// `mp_families` (FRR `no bgp default ipv4-unicast` with explicit
    /// `address-family ipv4 unicast` / `neighbor X activate`).
    pub default_ipv4_unicast: bool,
    /// FRR `bgp allow-local-as [N]`: router-wide default for the
    /// per-peer `allow_local_as` knob. `0` (the default) rejects any
    /// occurrence of the local AS in a received AS_PATH (RFC 4271
    /// section 9.1.2). `N > 0` admits up to N occurrences (FRR
    /// `allowas-in N`); `u32::MAX` admits any number (FRR
    /// `allowas-any`). Per-peer overrides via `[peer] allow_local_as`.
    pub allow_local_as: u32,
    /// FRR `bgp soft-reconfiguration inbound`: router-wide
    /// default for the per-peer `soft_reconfig_inbound` knob. When
    /// on, the router retains the pre-policy Adj-RIB-In for every BGP
    /// peer - the raw received routes before the import hook chain
    /// runs - so a policy reconfiguration can be applied without
    /// re-fetching from the peer (`clear ip bgp * soft in`). Off by
    /// default (FRR's default; the cost is duplicate RIB memory per
    /// peer). Per-peer overrides via `[peer] soft_reconfig_inbound`.
    pub soft_reconfig_inbound: bool,
    /// FRR `neighbor X next-hop-self` / BIRD `next hop self`:
    /// router-wide default for the per-peer `next_hop_self` knob.
    /// When on, every BGP session advertises the local address as
    /// NEXT_HOP (except iBGP-learned routes toward an internal peer,
    /// FRR's `ibgp_to_ibgp` exception - force covers those). Off by
    /// default. Per-peer overrides via `[[peer]] next_hop_self`.
    pub next_hop_self: bool,
    /// FRR `neighbor X next-hop-self force`: router-wide default for
    /// the per-peer `next_hop_self_force` knob - the local address as
    /// NEXT_HOP even for iBGP-learned routes (route reflection). Off
    /// by default; no effect unless next-hop-self is on.
    pub next_hop_self_force: bool,
    /// BIRD `next hop keep` / FRR `neighbor X attribute-unchanged
    /// next-hop`: router-wide default for the per-peer
    /// `next_hop_preserve` knob - the received NEXT_HOP survives even
    /// toward an external peer. Off by default. Mutually exclusive
    /// with next-hop-self (finalize fails closed on the combination).
    pub next_hop_preserve: bool,
    /// RFC 4456 section 10 route-reflector cluster id (router-wide). When
    /// `Some("A.B.C.D")` the local speaker identifies as a route
    /// reflector with the given 4-byte cluster id, the value is
    /// propagated to every BGP session's `route_reflector.enabled =
    /// true` / `route_reflector.cluster_id` at `build_session_config`
    /// time, and the speaker prepends it to CLUSTER_LIST when
    /// reflecting a route to an RR client. When `None` the speaker
    /// becomes a route reflector only when at least one peer has
    /// `[[peer]] route_reflector_client = true` set; in that case the
    /// effective cluster id falls back to the local BGP identifier
    /// (RFC 4456 section 10: "the BGP Identifier of the route reflector ...
    /// can serve as the cluster id").
    ///
    /// FRR `bgp cluster-id A.B.C.D` / BIRD `route reflector cluster_id
    /// A.B.C.D;` both translate to this key. The lr DSL exposes the
    /// same `route_reflector_cluster_id` key under `[bgp]`.
    pub route_reflector_cluster_id: Option<String>,
    /// Exchange plane (`[bgp] exchange_plane`,
    /// `--exchange-plane`): advertise the LRXP capability (code 251) on
    /// every BGP peer and activate the record plane where the peer
    /// negotiates it. Off by default. Requires a binary built with the
    /// `exchange-plane` feature; enabling it on a feature-less binary
    /// is a startup error (fail closed).
    pub exchange_plane: bool,
    /// Exchange-plane record keys as `"id:secret"` pairs
    /// (`[[bgp] exchange_plane_keys]` / repeatable
    /// `--exchange-plane-key`). HMAC-SHA256 (design section 8 prototype
    /// trust); the key-id intersection with the peer's advertisement
    /// decides activation, and every negotiated key id stays valid
    /// while rotating (new key id added before the old one removed).
    pub exchange_plane_keys: Vec<String>,
    /// RFC 9234 section 3.1 policy role the local speaker claims for every
    /// exchange-plane session (`[bgp] exchange_plane_policy_role` /
    /// `--exchange-plane-policy-role`). One of the five RFC 9234
    /// roles ("provider", "customer", "rs", "rs-client", "peer") or
    /// "unset" (default, leaves the role unspecified - the previous
    /// hardcoded behaviour). The role rides in the policy-intent
    /// record (design section 5.2) so the peer can drive its own import
    /// policy from it; the value is the literal RFC 9234 vocabulary,
    /// not an lr-specific name, so an operator familiar with FRR
    /// `bgp policy-role` / BIRD `policy role` recognises every value
    /// without cross-referencing the docs. Per-peer overrides land
    /// via [`PeerSpec::exchange_plane_policy_role`].
    pub exchange_plane_policy_role: String,

    /// RFC 8326 Graceful Session Shutdown (``[bgp] graceful_shutdown``, default
    /// on). When on, the daemon honours the ``GRACEFUL_SHUTDOWN`` community
    /// (``0xFFFF:0000``) on all three surfaces: the section 3.1 sender side
    /// (export hook zeroes LOCAL_PREF on tagged routes), the section 4.1
    /// receiver side (import hook lowers LOCAL_PREF on tagged routes to the
    /// RECOMMENDED 0) and the section 4 best-path step (a tagged route is the
    /// least preferred for its prefix). Setting it to ``false`` opts out of all
    /// three - the plain RFC 4271 decision process, with the community inert
    /// for selection. Per-peer ``[[peer]] graceful_shutdown = false`` exempts
    /// one neighbor's sessions from the section 3.1 sender-side rewrite only
    /// (the receive-side honouring is unconditional, mirroring FRR, which
    /// de-preferences GS-tagged eBGP routes regardless of configuration).
    pub graceful_shutdown: bool,

    /// Daemon-wide graceful drain. Default `"immediate"` -
    /// the historical behaviour: `shutdown` flips the `running` flag and
    /// the daemon exits at the next poll. `"drain"` enters a rate-limited
    /// drain first: stop accepting new routes, walk the Loc-RIB and pull
    /// back withdrawals at `shutdown_drain_rate_per_sec`, then exit when
    /// the queue is empty or `shutdown_drain_max_wait_secs` elapses.
    pub shutdown_mode: String,
    /// Withdrawals per second the drain worker emits. Higher values
    /// finish faster but stress the peer's MinRouteUpdateInterval and
    /// the import pipeline downstream; a value of `0` is rejected at
    /// `finalize()` (a drain that never makes progress would never
    /// terminate). Default `50` - well under any common peer's
    /// MinRouteUpdateInterval (RFC 4271 section 9.2.1.1, default 0 on most
    /// vendors) yet fast enough to drain a 10k-route table inside the
    /// 200 s default `max_wait`.
    pub shutdown_drain_rate_per_sec: u32,
    /// Hard ceiling on drain wall-clock time. If the queue is not empty
    /// by the deadline the drain worker exits anyway and the daemon
    /// tears down with an unsatisfied-drain log line - better a noisy
    /// exit than a wedged process. Default `600` s.
    pub shutdown_drain_max_wait_secs: u32,

    /// `[[roa]]` tables - Route Origin Authorizations (RFC 6482)
    /// loaded into the router-wide [`lr_bgp::RoaTable`] at startup.
    /// When `roa_validate` is on, every received BGP UPDATE is
    /// validated per RFC 6811 section 2; `roa_invalid_action` decides the
    /// `Invalid` outcome. The filter DSL exposes the state via
    /// `roa.state` regardless of `roa_validate` so an explicit
    /// `if roa.state == "invalid" then { reject; }` always works.
    pub roas: Vec<RoaSpec>,
    /// `[[bgp.roa_source]]` tables - advanced ROA loading (issue
    /// #100). Each entry points at a file on disk or an HTTP(S) URL
    /// and is parsed by the loader thread into `RoaEntry`s that
    /// merge with the static `[[roa]]` layer under the live
    /// `RoaStore`. File sources are watched via mtime polling; URL
    /// sources are re-fetched on a configurable interval. Each
    /// source's contribution is unioned with the others (and with
    /// the inline `[[roa]]` tables), so an operator can mix a
    /// local override file with a live URL without either
    /// clobbering the other.
    pub roa_sources: Vec<crate::daemon_roa_loader::RoaSourceSpec>,
    /// RFC 6811 section 2 prefix-origin validation: when on, every received
    /// BGP UPDATE is validated against `[[roa]]` tables at import
    /// time (before the user-supplied import hook chain runs). Off
    /// by default - matches BIRD's opt-in `rpki reload` model.
    pub roa_validate: bool,
    /// Action when a received route is `Invalid` per RFC 6811 section 2:
    /// `"reject"` (default - drop the route before Adj-RIB-In),
    /// `"warn"` (accept; one warning per route names the prefix and
    /// the origin AS - the filter DSL still sees
    /// `roa.state == "invalid"`), or `"accept"` (silent accept -
    /// operator who wants RFC 8212 default-accept must use this;
    /// otherwise Invalid is rejected).
    pub roa_invalid_action: String,

    /// `[[filter]]` tables - BIRD-like filter bodies attached to
    /// peers via `import_filter` / `export_filter`. Compiled into
    /// [`lr_policy::filter::Filter`] instances at startup and
    /// evaluated against every route through the existing policy
    /// hook chain.
    pub filters: Vec<FilterSpec>,
    /// `[[filter_function]]` tables - reusable function declarations
    /// prepended to every filter body before compilation.
    /// A function declared here is callable from any filter (and from
    /// any other shared function); the per-filter `function` keyword
    /// stays available for filter-private helpers.
    pub filter_functions: Vec<FilterFunctionSpec>,

    /// `[damping]` table - RFC 2439 route flap damping. Off by default;
    /// when `enabled = true` the daemon
    /// installs an `lr_policy::hooks::DampingImportHook` on the
    /// import chain and spawns a decay ticker thread that
    /// periodically calls `DampingTable::decay_all`. The hook
    /// drops any route whose prefix has accumulated enough
    /// figure-of-merit to cross the suppress threshold; the decay
    /// ticker re-enables suppressed prefixes once FoM drops below
    /// the reuse threshold.
    pub damping: DampingSpec,

    /// `[bgp.peer_health]` table - per-peer flap suppression.
    /// Off by default. When `rollout != "off"`, the daemon installs a
    /// [`lr_policy::hooks::PeerHealthImportHook`] on the import chain
    /// and spawns a ticker thread that periodically calls
    /// [`lr_peer_health::PeerHealthTable::tick`].
    pub peer_health: PeerHealthSpec,

    /// `[[redistribute]]` tables - cross-protocol
    /// redistribution pipes installed on the shared router at startup
    /// (`lr_router::RedistributionPipe`).
    pub redistributes: Vec<RedistributeSpec>,

    /// `[[aggregate]]` tables - BGP route aggregates
    /// registered on the shared router at startup (RFC 4271 section 9.2.2.2).
    pub aggregates: Vec<AggregateSpec>,

    /// `[[bgp.network_route_map]]` tables - per-network
    /// route-map qualifiers for `networks` (FRR `network PREFIX
    /// route-map NAME`). Each entry names one prefix in
    /// [`Self::networks`] and one `[[route-map]]`; the daemon applies
    /// the route-map at origination (sets LOCAL_PREF / MED / AS_PATH
    /// prepend / communities / next-hop on the locally originated
    /// route before it enters the Loc-RIB). The per-session export
    /// policy is unchanged.
    pub network_route_maps: Vec<NetworkRouteMapSpec>,

    /// `[bgp.rpki]` table - the RPKI-RTR cache client (RFC 8210).
    /// Off by default (`cache = None`); set `cache = "host:port"` to
    /// spawn the RTR client thread and sync ROAs from the cache into
    /// the router-wide [`lr_bgp::RoaStore`].
    pub rpki: RpkiSpec,

    /// OSPF protocol version: `"v2"` (default) or `"v3"` (RFC 5340).
    /// One version per daemon process - the two are independent
    /// protocols with separate LSDBs (FRR runs ospfd and ospf6d the
    /// same way).
    pub ospf_version: String,
    /// OSPF hello interval default (seconds; RFC 2328 default 10).
    pub ospf_hello_interval: u16,
    /// OSPF dead interval default (seconds; RFC 2328 default 4x hello).
    pub ospf_dead_interval: u32,
    /// OSPF retransmit interval default (seconds; RFC 2328 Appendix B
    /// `RxmtInterval`, BIRD `rxmtint`, FRR `retransmit-interval`). The
    /// default 5 s matches BIRD/FRR and the
    /// [`lr_ospf::exchange::RXMT_INTERVAL_MS`] constant; per-interface
    /// overrides land in [`OspfIfSpec::rxmt_interval`]. The daemon
    /// converts to ms at session-build time (BIRD/FRR expose the knob
    /// in seconds; the underlying `DbExchange::poll` clock is
    /// millisecond-grained).
    pub ospf_rxmt_interval: u32,
    /// FRR `timers throttle spf`, first leg: the delay in ms from an
    /// LSDB change that lands outside every hold window to the SPF
    /// run. Default 0 (run inline, FRR's shipped default).
    pub ospf_spf_delay_ms: u32,
    /// FRR `timers throttle spf`, second leg: the initial hold
    /// interval in ms between consecutive SPF runs. A change that
    /// lands inside the window defers; the interval doubles per
    /// consecutive deferred run, capped at
    /// [`DaemonConfig::ospf_spf_max_hold_ms`]. Default 50 (FRR's
    /// shipped default). `0` disables pacing - every change runs
    /// the recompute chain inline.
    pub ospf_spf_hold_ms: u32,
    /// FRR `timers throttle spf`, third leg: the cap in ms the
    /// doubled hold interval stops at. Default 5000 (FRR's shipped
    /// default).
    pub ospf_spf_max_hold_ms: u32,
    /// Default area for interfaces without one. Set by `--ospf-area` or the
    /// `[ospf] area = N` config key (the file-side counterpart of the flag);
    /// defaults to 0 (the backbone).
    pub ospf_area: u32,
    /// `[[ospf.area]]` tables - non-backbone areas must be declared.
    pub ospf_areas: Vec<OspfAreaSpec>,
    /// `[[ospf.interface]]` tables / `--ospf-interface` flags.
    pub ospf_interfaces: Vec<OspfIfSpec>,
    /// RFC 8665 section 3.2: this router's SRGB base label (first label of
    /// the range). Absent until `[ospf] srgb_base` is configured.
    pub ospf_srgb_base: Option<u32>,
    /// RFC 8665 section 3.2: SRGB range size (label count).
    pub ospf_srgb_range: Option<u32>,
    /// `[[ospf.prefix_sid]]` tables - locally originated prefixes
    /// advertised with a Prefix-SID in an Extended Prefix Opaque LSA.
    pub ospf_prefix_sids: Vec<OspfPrefixSidSpec>,
    /// `[[ospf.mapping_server]]` tables - the SR Mapping Server role
    /// (RFC 8665 section 4): Extended Prefix Range TLVs binding ranges of
    /// prefixes to SID indexes on behalf of their owners.
    pub ospf_mapping_servers: Vec<OspfMappingServerSpec>,
    /// RFC 8665 reception (`[ospf] sr_receive`): project the area LSDB
    /// into a per-node SR database and attach the resolved Prefix-SID
    /// labels (RFC 8660 head end) to the routes they map onto. Off by
    /// default - a router that never enables it stays byte-identical
    /// to a pre-SR one.
    pub ospf_sr_receive: bool,
    /// RFC 9513 section 5 reception (`[ospf] srv6_receive`, OSPFv3 only):
    /// project learned Locator LSAs into the per-node SRv6 database
    /// and install the section 5 locator routes. Off by default (fail
    /// closed - the `sr_receive` counterpart on the v3 plane).
    pub ospf_srv6_receive: bool,
    /// RFC 9513 section 2 (`[ospf] srv6_o_flag`): advertise the RFC 9259
    /// SRH O-flag in the SRv6 Capabilities TLV. Off by default.
    pub ospf_srv6_o_flag: bool,
    /// RFC 8362 Extended-LSA mode (`[ospf] extended_lsas`, OSPFv3
    /// only): originate the Extended LSAs and use them for the SPF
    /// computation - the `ExtendedLSASupport` knob of Appendix A. Off
    /// by default (fail closed; a router that never enables it stays
    /// byte-identical to a pre-E-LSA one).
    pub ospf_extended_lsas: bool,
    /// Node MSD limits advertised in the RI LSA's Node MSD TLV when
    /// set (RFC 8476 section 2 carrier, RFC 9352 section 4 MSD types).
    pub ospf_srv6_max_sl: Option<u8>,
    /// See `ospf_srv6_max_sl` (SRH Max End Pop, MSD type 42).
    pub ospf_srv6_max_end_pop: Option<u8>,
    /// See `ospf_srv6_max_sl` (SRH Max H.Encaps, MSD type 44).
    pub ospf_srv6_max_h_encaps: Option<u8>,
    /// See `ospf_srv6_max_sl` (SRH Max End D, MSD type 45).
    pub ospf_srv6_max_end_d: Option<u8>,
    /// `[[ospf.srv6_locator]]` tables - locally originated SRv6
    /// locators (RFC 9513 section 7), OSPFv3 only.
    pub ospf_srv6_locators: Vec<OspfSrv6LocatorSpec>,
    /// OSPF graceful restart, restarting side (RFC 3623 section 2): on
    /// shutdown, originate Grace-LSAs per interface and exit without
    /// the session-close teardown (kernel routes persist); after the
    /// restart, suppress topology-LSA origination until every
    /// pre-restart adjacency is Full again (`--ospf-graceful-restart`).
    pub ospf_graceful_restart: bool,
    /// Grace period offered in the Grace-LSAs (`--ospf-grace-period`,
    /// seconds, 1..=1800 per RFC 3623 section 2.1; BIRD/FRR default 120).
    pub ospf_grace_period: u32,
    /// OSPF graceful restart helper mode (RFC 3623 section 3, default on -
    /// BIRD `AWARE`/FRR helper default): retain a restarting
    /// neighbour's adjacency and LSAs for the grace period
    /// (`--ospf-no-gr-helper` to refuse).
    pub ospf_gr_helper: bool,
    /// Helper ceiling: the maximum grace period this router will
    /// honour (`--ospf-helper-grace-cap`, seconds; FRR
    /// `supported_grace_time`, default 120 - longer requests are
    /// clamped, not refused).
    pub ospf_helper_grace_cap: u32,
    /// Graceful-restart state file (`--ospf-gr-state-file`,
    /// `[ospf] gr_state_file`): written at graceful shutdown with the
    /// grace deadline, consumed by the restarted process to resume
    /// RFC 3623 section 2 recovery. Defaults to `<api-socket>.gr` when the
    /// runtime API socket is configured; absent -> restarts re-sync
    /// without the section 2 origination suppression.
    pub ospf_gr_state_file: Option<String>,
    /// OSPFv2 authentication (`[ospf.auth]` table, `--ospf-auth-type` /
    /// `--ospf-auth-password`). Defaults to `null` auth (no
    /// authentication) - see [`OspfAuthSpec`] for the supported
    /// strategies and the fail-closed validation rules.
    pub ospf_auth: OspfAuthSpec,

    /// LDP transport address advertised in Hellos and used for the
    /// TCP session transport (`--ldp-transport`). When unset it
    /// defaults to the first `[[ldp.interface]]` address.
    pub ldp_transport: Option<String>,
    /// IPv6 TCP session transport (`--ldp-transport-v6`, RFC 7552
    /// section 6.1 rule 5: a global unicast address). When unset it defaults
    /// to the first global unicast address of the `[[ldp.interface]]`
    /// set; when neither exists the speaker stays IPv4-only.
    pub ldp_transport_v6: Option<String>,
    /// RFC 5036 section 2.9.2 session authentication: the RFC 2385 TCP MD5
    /// shared secret for every LDP session this speaker opens or
    /// accepts (`md5_key` in the `[ldp]` block, `--ldp-md5-key`).
    /// One password serves every peer - the RFC configures "a
    /// password for each potential LDP peer", and the global key is
    /// that password for each of them; FRR's per-neighbour
    /// `neighbor <lsr-id> password` override has no lr spelling yet.
    /// Unset (the default) runs plain TCP, the historical behaviour.
    pub ldp_md5_key: Option<String>,
    /// The RFC 7552 section 6.1.1 transport-connection preference for
    /// dual-stack peers (the RFC default is LDPoIPv6;
    /// `--ldp-prefer-ipv4` flips it).
    pub ldp_prefer_ipv6: bool,
    /// Mirror the LDP dataplane into the kernel: a pop route per
    /// local binding label and an encap route per learned binding
    /// (Linux `AF_MPLS`, the `install_kernel` counterpart of the
    /// BGP-LU mirror). Off by default.
    pub ldp_install_kernel: bool,
    /// Inclusive bounds of the automatic label allocation range
    /// (RFC 3032 platform-wide range; FRR `mpls label range` parity).
    pub ldp_label_min: u32,
    /// See `ldp_label_min`.
    pub ldp_label_max: u32,
    /// RFC 5036 section 3.5.7.1.1 transit-LSR label allocation: allocate one
    /// local label per FEC learned from peers, re-advertise it
    /// upstream and (with `ldp_install_kernel`) mirror the resulting
    /// swap into the kernel MPLS dataplane. Default on - a real LSR
    /// forwards labeled traffic; `[ldp] transit_allocation = false`
    /// (or `--ldp-no-transit`) pins the daemon to the egress/ingress
    /// roles of its explicitly configured bindings only.
    pub ldp_transit_allocation: bool,
    /// RFC 3478 LDP graceful restart (`[ldp] graceful_restart`,
    /// `--ldp-graceful-restart`; off by default - matches FRR's
    /// `mpls ldp graceful-restart`). When on, the Init advertises the
    /// FT Session TLV and an unexpected session failure retains the
    /// failed peer's bindings (marked stale) instead of purging them:
    /// the kernel LSPs keep forwarding while the peer restarts.
    pub ldp_graceful_restart: bool,
    /// Advertised FT Reconnect Timeout in milliseconds (RFC 3478 section 2):
    /// how long a peer should keep its forwarding state for our LSPs
    /// when the session with us fails. FRR's default is 15000.
    pub ldp_gr_reconnect_ms: u32,
    /// Advertised Recovery Time in milliseconds (RFC 3478 section 2). The
    /// honest default is 0: the daemon does not preserve its MPLS
    /// forwarding state across its own restart (the kernel mirror is
    /// deleted on shutdown), so peers delete their stale bindings for
    /// us on reconnection and relearn from our re-advertisements.
    pub ldp_gr_recovery_ms: u32,
    /// RFC 5036 section 2.8 Loop Detection: propose the D bit (PVLim =
    /// `ldp_loop_pv_limit`) in the Init and enforce the section 3.4.4.1/A.2.6
    /// Hop Count and Path Vector checks on received Label Mapping and
    /// Label Request messages. Off by default (a per-domain option:
    /// enable on all LSRs in the domain or not at all).
    pub ldp_loop_detection: bool,
    /// Maximum Hop Count accepted on received messages (RFC 5036
    /// section 2.8.1 "configured maximum value"; a value of 0 means unknown).
    pub ldp_loop_hc_limit: u8,
    /// Maximum Path Vector length accepted (PVLim proposed in the
    /// Init; RFC 5036 section 2.8.2 "maximum allowable length").
    pub ldp_loop_pv_limit: u8,
    /// LDP UDP/TCP port (RFC 5036 section 3.10.1: 646; overridable for
    /// multi-instance testing on shared hosts).
    pub ldp_port: u16,
    /// Session KeepAlive Time proposal in seconds (section 3.5.3; 15 default).
    pub ldp_keepalive_time: u16,
    /// Link Hello hold time proposal in seconds (section 3.5.2.1; 15 default).
    pub ldp_link_hold: u16,
    /// Targeted Hello hold time proposal in seconds (section 3.5.2.1; 45
    /// default).
    pub ldp_targeted_hold: u16,
    /// `[[ldp.interface]]` tables / `--ldp-interface` flags (basic
    /// discovery).
    pub ldp_interfaces: Vec<LdpIfSpec>,
    /// `[[ldp.targeted]]` tables / `--ldp-targeted` flags (extended
    /// discovery peers).
    pub ldp_targeted: Vec<LdpTargetedSpec>,
    /// `[[ldp.bind]]` tables / `--ldp-bind` flags: local FEC-label
    /// bindings advertised downstream-unsolicited.
    pub ldp_binds: Vec<LdpBindSpec>,

    /// Explicit `[[peer]]` entries and repeatable `--peer` flags.
    /// Post-parse, [`DaemonConfig::finalize`] also synthesises the
    /// legacy single-peer entry when this is empty.
    pub peers: Vec<PeerSpec>,
    /// True when at least one `[[peer]]` table was parsed - switches
    /// the listener to strict source-address matching instead of the
    /// historical accept-any behaviour.
    pub explicit_peers: bool,
    /// Non-fatal configuration problems (unknown keys / sections),
    /// collected during parsing and reported at startup and reload.
    /// Keeping them here (instead of printing directly) makes the
    /// parser unit-testable.
    pub warnings: Vec<String>,

    /// `[[prefix-list]]` tables (see `daemon_policy::PrefixListSpec`).
    pub prefix_lists: Vec<PrefixListSpec>,
    /// `[[as-path-list]]` tables.
    pub as_path_lists: Vec<AsPathListSpec>,
    /// `[[community-list]]` tables.
    pub community_lists: Vec<CommunityListSpec>,
    /// `[[route-map]]` tables - one instance per entry.
    pub route_maps: Vec<RouteMapSpec>,
    /// `[peer-template.<name>]` tables - reusable `[[peer]]` defaults.
    pub peer_templates: std::collections::BTreeMap<String, PeerSpec>,
    /// `[logging]` - severity, format, color, file and per-component
    /// level overrides. Parsed from TOML `[logging]` and the DSL
    /// `logging { ... }` block; CLI flags `--log-level`,
    /// `--log-target`, `--log-format`, `--log-file`, `--log-color`
    /// merge into the same struct. The daemon installs it once at
    /// startup through `daemon_logger::init_logger`.
    pub logging: LogConfigSpec,
    /// `[safety]` - granular safety-net overrides. Parsed
    /// from TOML `[safety]` and the DSL `safety { ... }` block. The
    /// daemon applies it to the router's `SafetyNet` at startup.
    pub safety: SafetyConfigSpec,
    /// `[bgp_ls]` - BGP-LS speaker configuration. Parsed from TOML
    /// `[bgp_ls]` and the DSL
    /// `bgp-ls { ... }` block. When `enabled`, the daemon advertises
    /// the BGP-LS address family (AFI=16388, SAFI=71) on every BGP
    /// session and runs the OSPF LSDB -> BGP-LS projection's
    /// incremental republish driver on LSDB changes.
    pub bgp_ls: BgpLsSpec,
}

/// Operator-facing logging configuration. Mirrors the runtime
/// `daemon_logger::LogConfig` but owns strings (not enums / paths) so
/// the TOML and DSL frontends can build it without pulling the
/// logger types into the config crate. [`LogConfigSpec::finalise`]
/// converts it to the runtime form.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct LogConfigSpec {
    /// Default minimum severity: `error` | `warn` | `info` | `debug` |
    /// `trace`. Empty string means "use the logger default" (info).
    pub level: String,
    /// Output format: `plain` (default) | `json`.
    pub format: String,
    /// ANSI colour policy: `auto` | `on` | `off` (default).
    pub color: String,
    /// Optional file path mirrored in addition to the console.
    pub file: Option<String>,
    /// Per-component level overrides, as `name=level` directives.
    /// Wildcard `*=level` sets the default. Stored in declaration
    /// order so the operator sees overrides in the order they were
    /// written.
    pub targets: Vec<String>,
}

impl LogConfigSpec {
    /// True when no logging key was set. The daemon uses this to
    /// decide whether to install the default config or the
    /// operator-supplied one.
    pub fn is_empty(&self) -> bool {
        self.level.is_empty()
            && self.format.is_empty()
            && self.color.is_empty()
            && self.file.is_none()
            && self.targets.is_empty()
    }

    /// Convert to the runtime [`daemon_logger::LogConfig`]. Unknown
    /// levels, formats and components are reported as errors so a
    /// typo fails at startup, not silently.
    pub fn finalise(&self) -> Result<crate::daemon_logger::LogConfig, String> {
        use crate::daemon_logger::{ColorMode, Component, LogConfig, LogFormat, Severity};
        let mut cfg = LogConfig::default();
        if !self.level.is_empty() {
            cfg.default_level = Severity::from_str(&self.level).ok_or_else(|| {
                format!(
                    "bad logging level '{}' (expected error|warn|info|debug|trace)",
                    self.level
                )
            })?;
        }
        if !self.format.is_empty() {
            cfg.format = LogFormat::from_str(&self.format).ok_or_else(|| {
                format!("bad logging format '{}' (expected plain|json)", self.format)
            })?;
        }
        if !self.color.is_empty() {
            cfg.color = ColorMode::from_str(&self.color).ok_or_else(|| {
                format!("bad logging color '{}' (expected auto|on|off)", self.color)
            })?;
        }
        if let Some(path) = &self.file {
            cfg.file = Some(std::path::PathBuf::from(path));
        }
        for directive in &self.targets {
            cfg.apply_target_directive(directive).map_err(|e| {
                // Surface the bad directive in the error so the
                // operator can find it in the config file.
                format!("bad logging target '{directive}': {e}")
            })?;
        }
        // Sanity: keep the import used even when the field list is
        // empty (the `Component` enum documents the recognised names
        // and is referenced by error messages elsewhere).
        let _ = Component::all();
        Ok(cfg)
    }
}

/// Operator-facing safety-net configuration. Mirrors the
/// runtime `lr_policy::SafetyConfig` but owns strings (not enums) so
/// the TOML and DSL frontends can build it without pulling the policy
/// types into the config crate. [`SafetyConfigSpec::finalise`]
/// converts it to the runtime form.
#[derive(Debug, Clone, Default, PartialEq, Eq)]
pub(crate) struct SafetyConfigSpec {
    /// Global kill switch. `None` = leave the default (`true`).
    pub enabled: Option<bool>,
    /// Per-rule toggles. `None` = leave the default.
    pub reject_as_loop: Option<bool>,
    pub reject_invalid_next_hop: Option<bool>,
    pub reject_empty_as_path_ebgp: Option<bool>,
    pub reject_invalid_origin: Option<bool>,
    pub reject_excessive_as_loop: Option<bool>,
    pub max_as_path_loops: Option<u8>,
    pub reject_oversized_as_path: Option<bool>,
    pub max_as_path_length: Option<usize>,
    pub reject_martian_prefix: Option<bool>,
    pub reject_martian_v4: Option<bool>,
    pub reject_martian_v6: Option<bool>,
    pub reject_oversized_local_pref: Option<bool>,
    pub max_local_pref: Option<u32>,
    /// ASNs exempt from the AS_PATH loop check, as decimal strings.
    /// Parsed into `Asn` at finalise time so a typo fails at startup.
    pub as_loop_exceptions: Vec<String>,
    /// Prefixes that bypass the martian check, as CIDR strings.
    /// Parsed into `Prefix` at finalise time.
    pub martian_exceptions: Vec<String>,
}

impl SafetyConfigSpec {
    /// True when no safety key was set. The daemon uses this to
    /// decide whether to install a default `SafetyNet` or the
    /// operator-supplied one.
    pub fn is_empty(&self) -> bool {
        self.enabled.is_none()
            && self.reject_as_loop.is_none()
            && self.reject_invalid_next_hop.is_none()
            && self.reject_empty_as_path_ebgp.is_none()
            && self.reject_invalid_origin.is_none()
            && self.reject_excessive_as_loop.is_none()
            && self.max_as_path_loops.is_none()
            && self.reject_oversized_as_path.is_none()
            && self.max_as_path_length.is_none()
            && self.reject_martian_prefix.is_none()
            && self.reject_martian_v4.is_none()
            && self.reject_martian_v6.is_none()
            && self.reject_oversized_local_pref.is_none()
            && self.max_local_pref.is_none()
            && self.as_loop_exceptions.is_empty()
            && self.martian_exceptions.is_empty()
    }

    /// Convert to a runtime `lr_policy::SafetyConfig`, starting from
    /// the default and applying every set field. Bad ASNs and prefixes
    /// are reported as errors so a typo fails at startup.
    pub fn finalise(&self) -> Result<lr_policy::SafetyConfig, String> {
        use lr_core::addr::{Asn, Prefix};
        let mut cfg = lr_policy::SafetyConfig::default();
        if let Some(v) = self.enabled {
            cfg.enabled = v;
        }
        if let Some(v) = self.reject_as_loop {
            cfg.reject_as_loop = v;
        }
        if let Some(v) = self.reject_invalid_next_hop {
            cfg.reject_invalid_next_hop = v;
        }
        if let Some(v) = self.reject_empty_as_path_ebgp {
            cfg.reject_empty_as_path_ebgp = v;
        }
        if let Some(v) = self.reject_invalid_origin {
            cfg.reject_invalid_origin = v;
        }
        if let Some(v) = self.reject_excessive_as_loop {
            cfg.reject_excessive_as_loop = v;
        }
        if let Some(v) = self.max_as_path_loops {
            cfg.max_as_path_loops = v;
        }
        if let Some(v) = self.reject_oversized_as_path {
            cfg.reject_oversized_as_path = v;
        }
        if let Some(v) = self.max_as_path_length {
            cfg.max_as_path_length = v;
        }
        if let Some(v) = self.reject_martian_prefix {
            cfg.reject_martian_prefix = v;
        }
        if let Some(v) = self.reject_martian_v4 {
            cfg.reject_martian_v4 = v;
        }
        if let Some(v) = self.reject_martian_v6 {
            cfg.reject_martian_v6 = v;
        }
        if let Some(v) = self.reject_oversized_local_pref {
            cfg.reject_oversized_local_pref = v;
        }
        if let Some(v) = self.max_local_pref {
            cfg.max_local_pref = v;
        }
        for s in &self.as_loop_exceptions {
            let asn: Asn = s.parse().map_err(|_| {
                format!("bad safety as_loop_exceptions entry '{s}' (expected an AS number)")
            })?;
            cfg.as_loop_exceptions.push(asn);
        }
        for s in &self.martian_exceptions {
            let p: Prefix = s.parse().map_err(|_| {
                format!("bad safety martian_exceptions entry '{s}' (expected a CIDR prefix)")
            })?;
            cfg.martian_exceptions.push(p);
        }
        Ok(cfg)
    }
}

/// The running speaker identity a reload parse starts from: the
/// protocol set, router-id, local AS, OSPF version and labelled
/// networks the daemon booted with (CLI flags included). Reload
/// paths seed a fresh [`DaemonConfig`] with these values before
/// loading the file, so `finalize` validates the same identity the
/// startup path used and a file that omits a flag-supplied value
/// still reloads. The file still overrides every field it carries.
#[derive(Debug, Clone, PartialEq, Eq)]
pub(crate) struct ReloadIdentity {
    pub(crate) protocol: String,
    pub(crate) router_id: String,
    pub(crate) local_as: u32,
    pub(crate) ospf_version: String,
    pub(crate) labeled_networks: Vec<String>,
    /// The startup MRT feed and its cap - a startup-only pair. Seeded
    /// like the identity keys so a file that omits the pair reloads
    /// as "unchanged"; a file that spells a different pair gets the
    /// restart-required receipt in `reload_config` (the daemon has
    /// no removal path for the routes an earlier feed installed, so
    /// the change cannot be applied live).
    pub(crate) mrt_feed: Option<String>,
    pub(crate) mrt_feed_cap: usize,
    /// The `[shutdown]` block the daemon booted with - the drain
    /// controller and its front-of-chain import gate are installed
    /// once at startup, so a reload that spells a different block
    /// gets the restart-required receipt the reload contract owes
    /// every key it cannot apply. Seeded like the identity keys so a
    /// file that omits the block reloads as "unchanged".
    pub(crate) shutdown_mode: String,
    pub(crate) shutdown_drain_rate_per_sec: u32,
    pub(crate) shutdown_drain_max_wait_secs: u32,
}

impl ReloadIdentity {
    /// Capture the running identity off the startup-resolved config.
    /// The protocol field is the resolved set joined with commas so a
    /// content-inferred set (`bgp,ospf` from the file's own tables)
    /// survives the reload parse when the file omits the key.
    pub(crate) fn from_config(cfg: &DaemonConfig) -> Self {
        Self {
            protocol: cfg.protocol_set().join(","),
            router_id: cfg.router_id.clone(),
            local_as: cfg.local_as,
            ospf_version: cfg.ospf_version.clone(),
            labeled_networks: cfg.labeled_networks.clone(),
            mrt_feed: cfg.mrt_feed.clone(),
            mrt_feed_cap: cfg.mrt_feed_cap,
            shutdown_mode: cfg.shutdown_mode.clone(),
            shutdown_drain_rate_per_sec: cfg.shutdown_drain_rate_per_sec,
            shutdown_drain_max_wait_secs: cfg.shutdown_drain_max_wait_secs,
        }
    }

    /// Seed a fresh reload parse with the running identity. The
    /// protocol key is marked explicit so the file's engine content
    /// cannot re-infer a different set behind the operator's back
    /// (a file that spells `protocol`/`protocols` still overwrites
    /// the value in `load_config_file` and flips the flag itself).
    pub(crate) fn seed(&self, cfg: &mut DaemonConfig) {
        cfg.protocol = self.protocol.clone();
        cfg.protocol_explicit = true;
        cfg.router_id = self.router_id.clone();
        cfg.local_as = self.local_as;
        cfg.ospf_version = self.ospf_version.clone();
        cfg.labeled_networks = self.labeled_networks.clone();
        cfg.mrt_feed = self.mrt_feed.clone();
        cfg.mrt_feed_cap = self.mrt_feed_cap;
        cfg.shutdown_mode = self.shutdown_mode.clone();
        cfg.shutdown_drain_rate_per_sec = self.shutdown_drain_rate_per_sec;
        cfg.shutdown_drain_max_wait_secs = self.shutdown_drain_max_wait_secs;
    }
}

impl DaemonConfig {
    /// Field defaults that differ from `Default::default()`.
    pub fn with_defaults() -> Self {
        Self {
            hold_time: 90,
            tcp_ao_algorithm: "hmac-sha1".to_string(),
            add_path_max_paths: 6,
            max_prefix_action: "warn".to_string(),
            max_prefix_threshold: 75,
            max_prefix_restart_time: 0,
            extended_message: false,
            bfd_strict_mode: false,
            paths_limit: Vec::new(),
            link_local_next_hop: false,
            orf: Vec::new(),
            orf_entries: Vec::new(),
            bfd_min_tx_ms: 100,
            bfd_min_rx_ms: 100,
            bfd_multiplier: 3,
            protocol: "bgp".to_string(),
            babel_port: 6696,
            babel_keys: Vec::new(),
            babel_accept_unauthenticated: false,
            babel_split_unicast_multicast: true,
            babel_pc_window: 0,
            babel_import_filter: None,
            babel_export_filter: None,
            kernel_export_filter: None,
            babel_interfaces: Vec::new(),
            static_routes: Vec::new(),
            ebgp_policy: "rfc8212".to_string(),
            enforce_first_as: false,
            bestpath_compare_routerid: true,
            always_compare_med: false,
            missing_med_as_infinity: false,
            count_confed_in_path_len: false,
            prefer_externals: true,
            compare_igp_metric: true,
            prefer_next_hop_self: true,
            default_ipv4_unicast: true,
            allow_local_as: 0,
            soft_reconfig_inbound: false,
            next_hop_self: false,
            next_hop_self_force: false,
            next_hop_preserve: false,
            exchange_plane: false,
            exchange_plane_keys: Vec::new(),
            exchange_plane_policy_role: "unset".to_string(),
            graceful_shutdown: true,
            shutdown_mode: "immediate".to_string(),
            shutdown_drain_rate_per_sec: 50,
            shutdown_drain_max_wait_secs: 600,
            roas: Vec::new(),
            roa_sources: Vec::new(),
            roa_validate: false,
            roa_invalid_action: "reject".to_string(),
            filters: Vec::new(),
            damping: DampingSpec::default(),
            peer_health: PeerHealthSpec::default(),
            redistributes: Vec::new(),
            aggregates: Vec::new(),
            rpki: RpkiSpec::default(),
            ospf_version: "v2".to_string(),
            ospf_hello_interval: 10,
            ospf_dead_interval: 40,
            ospf_rxmt_interval: 5,
            ospf_spf_delay_ms: 0,
            ospf_spf_hold_ms: 50,
            ospf_spf_max_hold_ms: 5000,
            ospf_area: 0,
            ospf_sr_receive: false,
            ospf_srv6_receive: false,
            ospf_srv6_o_flag: false,
            ospf_extended_lsas: false,
            ospf_graceful_restart: false,
            ospf_grace_period: lr_ospf::gr::DEFAULT_GRACE_PERIOD_SECS,
            ospf_gr_helper: true,
            ospf_helper_grace_cap: lr_ospf::gr::DEFAULT_GRACE_PERIOD_SECS,
            ospf_gr_state_file: None,
            ospf_auth: OspfAuthSpec::default(),
            ldp_port: 646,
            ldp_transport_v6: None,
            ldp_prefer_ipv6: true,
            ldp_install_kernel: false,
            ldp_label_min: 16,
            ldp_label_max: 1048575,
            ldp_transit_allocation: true,
            ldp_graceful_restart: false,
            ldp_gr_reconnect_ms: 15000,
            ldp_gr_recovery_ms: 0,
            ldp_loop_detection: false,
            ldp_loop_hc_limit: 32,
            ldp_loop_pv_limit: 32,
            ldp_keepalive_time: 15,
            ldp_link_hold: 15,
            ldp_targeted_hold: 45,
            logging: LogConfigSpec::default(),
            safety: SafetyConfigSpec::default(),
            ..Default::default()
        }
    }

    /// The first configured listen address - the historical
    /// single-address surface. `None` when the speaker listens
    /// nowhere. Consumers that need *a* listener (the BMP collector
    /// bind, the Babel manual-transport fallback, the
    /// `peer_local_address` listener fallback) read this; consumers
    /// that need *every* listener iterate [`Self::listen_addrs`].
    pub fn listen_addr(&self) -> Option<&str> {
        self.listen_addrs.first().map(String::as_str)
    }

    /// The protocol set this daemon runs (rc.3). When the operator
    /// spelled the protocol key on any frontend
    /// ([`Self::protocol_explicit`]), the comma-separated
    /// [`Self::protocol`] string splits into an order-preserving,
    /// duplicate-free list of names. When nothing was spelled, the
    /// set is inferred from the configured engine content - the
    /// tables a config wires name the engines that consume them, so
    /// a Babel-only file runs the Babel engine (no BGP daemon that
    /// ignores its interfaces and demands a router-id Babel does not
    /// need), an OSPF-only file runs OSPF, and a file that wires both
    /// BGP peers and Babel interfaces runs the multi-protocol
    /// supervisor. Either way at least one name always comes out (a
    /// config with no engine content keeps the historical `bgp`
    /// default - a bare `lr-daemon` is a BGP daemon).
    ///
    /// Combinations run in one process through the multi-protocol
    /// supervisor (`bgp,ospf`, `bgp,babel`, `ospf,babel`, ...); a single
    /// name takes the classic dedicated daemon path. Name validation
    /// is fail-closed and lives with the dispatcher so every entry
    /// point (CLI, TOML, reload diagnostics) shares one message.
    pub fn protocol_set(&self) -> Vec<String> {
        if !self.protocol_explicit {
            let inferred = self.inferred_protocol_set();
            if !inferred.is_empty() {
                return inferred;
            }
        }
        let mut set: Vec<String> = Vec::new();
        for name in self
            .protocol
            .split(',')
            .map(str::trim)
            .filter(|name| !name.is_empty())
        {
            if !set.iter().any(|seen| seen == name) {
                set.push(name.to_string());
            }
        }
        if set.is_empty() {
            set.push("bgp".to_string());
        }
        set
    }

    /// The engines the *configured content* names, in dispatcher
    /// order. This is the inference half of [`Self::protocol_set`]:
    /// every marker below is a table whose only consumer is the named
    /// engine, and the fields are read after the peer-template merge
    /// in `finalize` (every consumer of `protocol_set` runs
    /// post-merge). An explicit protocol key suppresses the
    /// inference entirely.
    fn inferred_protocol_set(&self) -> Vec<String> {
        let mut set: Vec<String> = Vec::new();
        // BGP: a session surface (peers, a listen address, the legacy
        // single-peer address) or an origination table; a spelled
        // local/peer AS declares the same intent on its own.
        let bgp = !self.peers.is_empty()
            || self.peer_addr.is_some()
            || !self.listen_addrs.is_empty()
            || !self.networks.is_empty()
            || !self.labeled_networks.is_empty()
            || self.local_as != 0
            || self.peer_as != 0;
        if bgp {
            set.push("bgp".to_string());
        }
        if !self.ospf_areas.is_empty() || !self.ospf_interfaces.is_empty() {
            set.push("ospf".to_string());
        }
        if !self.babel_interfaces.is_empty() {
            set.push("babel".to_string());
        }
        if !self.ldp_interfaces.is_empty() || !self.ldp_targeted.is_empty() {
            set.push("ldp".to_string());
        }
        set
    }

    /// True when the protocol set includes `name`.
    pub fn runs_protocol(&self, name: &str) -> bool {
        self.protocol_set().iter().any(|p| p == name)
    }

    /// Apply the legacy-single-peer synthesis after all inputs (CLI +
    /// TOML) are merged: with no explicit peers, the historical
    /// `--peer` / `bgp.peer_addr` (or a bare `--listen`) maps onto one
    /// implicit peer so previous behaviour is preserved exactly. Then
    /// every `extends = "<template>"` is resolved (least-specific
    /// first; per-peer keys win, template chains supported, cycles
    /// and unknown names are errors - fail closed).
    pub fn finalize(&mut self) -> Result<(), String> {
        if self.peers.is_empty() && (self.peer_addr.is_some() || !self.listen_addrs.is_empty()) {
            self.peers.push(PeerSpec {
                remote: self.peer_addr.clone(),
                ..Default::default()
            });
        }
        for idx in 0..self.peers.len() {
            let mut chain: Vec<String> = Vec::new();
            let mut resolved = self.peers[idx].clone();
            // Walk the extends chain from the peer upward; each level
            // only fills fields the level above left unset.
            while let Some(name) = resolved.extends.clone() {
                if chain.contains(&name) {
                    return Err(format!(
                        "peer {}: extends cycle via '{}'",
                        resolved.label(),
                        name
                    ));
                }
                let template = self.peer_templates.get(&name).cloned().ok_or_else(|| {
                    format!(
                        "peer {}: unknown peer-template '{}'",
                        resolved.label(),
                        name
                    )
                })?;
                chain.push(name);
                resolved.extends = template.extends.clone();
                merge_spec(&mut resolved, &template);
            }
            resolved.extends = None;
            self.peers[idx] = resolved;
        }
        self.finalize_peer_identities()?;
        self.finalize_ospf()?;
        self.finalize_ldp()?;
        self.finalize_roa()?;
        self.finalize_roa_sources()?;
        self.finalize_rpki()?;
        self.finalize_filters()?;
        self.finalize_babel_interfaces()?;
        self.finalize_static_routes()?;
        self.finalize_redistribution()?;
        self.finalize_aggregates()?;
        self.finalize_network_route_maps()?;
        self.finalize_mp_families()?;
        self.finalize_networks()?;
        self.finalize_policy_references()?;
        self.finalize_shutdown()?;
        self.finalize_paths_limit()?;
        self.finalize_exchange_plane()?;
        self.finalize_hold_time()?;
        self.finalize_next_hop_policy()?;
        self.finalize_local_addresses()?;
        self.finalize_speaker_identity()?;
        self.finalize_mrt_feed()?;
        Ok(())
    }

    /// The MRT feed pair must arrive whole: a cap without a dump to
    /// bound does nothing. The CLI frontend refuses the orphan at
    /// flag-parse time (`--mrt-feed-cap needs --mrt-feed`); the file
    /// frontends cannot - the path may ride a flag parsed after the
    /// key's own line - so the shared refusal lands here, where every
    /// frontend (startup, reload, `config check`) converges on one
    /// message.
    fn finalize_mrt_feed(&mut self) -> Result<(), String> {
        if self.mrt_feed.is_none() && self.mrt_feed_cap != 0 {
            return Err("mrt_feed_cap needs mrt_feed (the cap bounds the dump it installs)".into());
        }
        Ok(())
    }

    /// A peer's transport identity is `(remote, address)` after
    /// template resolution - the key the reload engine plans peer
    /// add/remove/replace on. Two peer blocks sharing an identity
    /// describe the same neighbour twice: the reload plan matches
    /// both blocks onto the same live session (the first wins), and
    /// two connectors dial the same `remote`. BIRD refuses a
    /// duplicate neighbour at parse time; the check runs
    /// post-resolution (after templates merged, where a duplicate can
    /// hide behind two different templates) so every frontend
    /// (startup, reload, `config check`) reports it with one message.
    /// The inbound-side ambiguity the tuple does not cover - two
    /// peers whose expected source IP (`address` or `remote`) is the
    /// same address at different ports - is already fail-closed at
    /// the connection: the gate refuses it with "claimed by more
    /// than one peer", and such a split can be a working topology
    /// (two outbound-only sessions to one multi-hop host), so it
    /// stays a runtime refusal rather than a config error.
    fn finalize_peer_identities(&mut self) -> Result<(), String> {
        let mut identities: std::collections::BTreeSet<(Option<&str>, Option<&str>)> =
            std::collections::BTreeSet::new();
        for spec in &self.peers {
            let identity = (spec.remote.as_deref(), spec.address.as_deref());
            if !identities.insert(identity) {
                let remote = spec.remote.as_deref().unwrap_or("<unset>");
                let address = spec.address.as_deref().unwrap_or("<unset>");
                return Err(format!(
                    "peer '{}' repeats the transport identity (remote '{remote}', \
                     address '{address}') of an earlier peer block - the reload engine \
                     keys its peer plan on that pair, so only the first block \
                     would ever apply",
                    spec.label()
                ));
            }
        }
        Ok(())
    }

    /// The NEXT_HOP egress knobs are one policy, not three: preserve
    /// contradicts next-hop-self (one asks the daemon to rewrite the
    /// NEXT_HOP everywhere, the other to never rewrite it), and
    /// `next_hop_self_force` without `next_hop_self` is dead weight
    /// the operator cannot see. Resolve the combination per peer (the
    /// template merge above has run), fail closed on contradictions,
    /// and reject the force bit that has nothing to force. The router
    /// globals are checked first so an inherited peer reports the
    /// effective source of the conflict.
    fn finalize_next_hop_policy(&mut self) -> Result<(), String> {
        if self.next_hop_preserve && self.next_hop_self {
            return Err(
                "bgp next_hop_preserve and next_hop_self contradict each other \
                 (one preserves the received NEXT_HOP, the other rewrites it to the \
                 local address); set only one"
                    .to_string(),
            );
        }
        if self.next_hop_self_force && !self.next_hop_self {
            return Err(
                "bgp next_hop_self_force without next_hop_self has no effect; \
                 set next_hop_self too"
                    .to_string(),
            );
        }
        for peer in &self.peers {
            let self_ = peer.next_hop_self.unwrap_or(self.next_hop_self);
            let force = peer.next_hop_self_force.unwrap_or(self.next_hop_self_force);
            let preserve = peer.next_hop_preserve.unwrap_or(self.next_hop_preserve);
            let label = peer.label();
            if preserve && self_ {
                return Err(format!(
                    "peer {label}: next_hop_preserve and next_hop_self contradict each other \
                     (one preserves the received NEXT_HOP, the other rewrites it to the \
                     local address); set only one"
                ));
            }
            if force && !self_ {
                return Err(format!(
                    "peer {label}: next_hop_self_force without next_hop_self has no effect; \
                     set next_hop_self too"
                ));
            }
        }
        Ok(())
    }

    /// The source-address keys (`bgp.local_address`,
    /// `bgp.local_address_v6`, and both per-peer spellings) take an
    /// address literal: a bare IP, a bracketed IPv6 with an optional
    /// `%zone` or `:port`, or `host:port` whose host is a literal.
    /// Every consumer reads exactly those forms - the dial-time bind
    /// (`daemon_bgp::dial_local_address`) and the next-hop-self
    /// egress source (`daemon_bgp::peer_local_address`) - so any
    /// other value (a hostname, a typo'd address) made the key
    /// silently inert: the session ran with no configured source and
    /// the load produced no diagnostic. Fail the load at the source
    /// instead, the posture the other address keys (`remote`,
    /// `address`, the BFD endpoints) already take. A value of the
    /// wrong family stays admissible: the dial path documents it as
    /// ignored, and a dual-stack peer legitimately carries both
    /// keys.
    fn finalize_local_addresses(&mut self) -> Result<(), String> {
        let shape = |key: &str, value: &str| {
            format!(
                "{key} '{value}': not an address literal (expected a bare IP, \
                 [v6] with optional %zone or :port, or host:port with a literal host)"
            )
        };
        for (key, value) in [
            ("bgp.local_address", self.local_address.as_ref()),
            ("bgp.local_address_v6", self.local_address_v6.as_ref()),
        ] {
            if let Some(v) = value {
                if crate::resolve::transport_ip(v).is_none() {
                    return Err(shape(key, v));
                }
            }
        }
        for peer in &self.peers {
            for (key, value) in [
                ("local_address", peer.local_address.as_ref()),
                ("local_address_v6", peer.local_address_v6.as_ref()),
            ] {
                if let Some(v) = value {
                    if crate::resolve::transport_ip(v).is_none() {
                        return Err(format!("peer {}: {}", peer.label(), shape(key, v)));
                    }
                }
            }
        }
        Ok(())
    }

    /// RFC 4271 section 4.2: a proposed Hold Time must be zero or at least
    /// three seconds. The FSM already rejects a received OPEN that
    /// proposes 1-2 (Unacceptable Hold Time), but a locally configured
    /// 1-2 proposed the value anyway and every peer refused the
    /// session with a NOTIFICATION the operator could only decode by
    /// reading the wire. Fail the load at the source instead - the
    /// global `hold_time` and every per-peer override.
    fn finalize_hold_time(&mut self) -> Result<(), String> {
        let bad = |where_: &str, v: u16| {
            format!(
                "bad hold_time {v} in {where_} (RFC 4271 section 4.2: zero or at least 3 seconds)"
            )
        };
        if self.hold_time != 0 && self.hold_time < 3 {
            return Err(bad("bgp", self.hold_time));
        }
        for peer in &self.peers {
            if let Some(v) = peer.hold_time {
                if v != 0 && v < 3 {
                    return Err(bad(&format!("peer '{}'", peer.label()), v));
                }
            }
        }
        // RFC 4724 section 4.1: the restart-state posture rides the GR
        // capability's R bit - with the capability off the bit has
        // nowhere to go, so the flag is a configuration mistake
        // (every frontend would otherwise silently ignore it).
        if self.gr_restart_state && self.gr_restart_time == 0 {
            return Err(
                "bgp graceful_restart_state requires graceful restart (set a nonzero \
                 graceful_restart_time)"
                    .to_string(),
            );
        }
        Ok(())
    }

    /// The startup gates the daemon itself runs: the router-id, the
    /// local AS for the BGP engine, the TCP-AO algorithm names and
    /// the values that can only ever be configuration mistakes. Every
    /// load path funnels through `finalize` - TOML, the `.lr` DSL,
    /// the BIRD/FRR translators and `lr-daemon config check` - so a
    /// config that would be refused at boot is refused at the source
    /// instead, and `config check` passes exactly when a daemon would
    /// accept the file.
    ///
    /// The checks mirror the daemon's own startup sequence
    /// (`daemon.rs`): every engine except a babel-only daemon needs a
    /// router-id (Babel derives its router-id from the local address,
    /// RFC 8966 section 3.3); a BGP engine needs a non-zero local AS; the
    /// TCP-AO algorithm name only reaches the kernel when TCP-AO keys
    /// are configured and MD5 is not in play
    /// (`build_peer_tcp_auth`), so the same shapes are validated
    /// here.
    fn finalize_speaker_identity(&mut self) -> Result<(), String> {
        // Router-id: required and a dotted-quad IPv4 when the config
        // wires an engine that needs one - every engine except a
        // babel-only daemon derives its speaker identity from it
        // (Babel derives its router-id from the local address, RFC
        // 8966 section 3.3). A fragment with no engine content (a
        // filter-only file, a policy library) is a legitimate
        // `config check` input and carries no engine identity to
        // validate; a config that declares peers or interfaces is a
        // whole config, and a daemon would refuse it at boot without
        // the identity.
        let babel_only = self.protocol_set().len() == 1
            && self.protocol_set().first().is_some_and(|p| p == "babel");
        let wires_an_engine = !self.peers.is_empty()
            || self.peer_addr.is_some()
            || !self.listen_addrs.is_empty()
            || !self.networks.is_empty()
            || !self.labeled_networks.is_empty()
            || !self.ospf_interfaces.is_empty()
            || !self.ospf_areas.is_empty()
            || !self.ldp_interfaces.is_empty()
            || !self.ldp_targeted.is_empty()
            || !self.babel_interfaces.is_empty();
        if !self.router_id.is_empty() {
            match lr_core::prelude::RouterId::from_str(&self.router_id) {
                Err(_) => {
                    return Err(format!(
                        "invalid router_id '{}' (expected a dotted-quad IPv4 address)",
                        self.router_id
                    ));
                }
                // RFC 6286 section 2.2: "a BGP speaker MUST NOT use the value
                // 0 as its BGP Identifier" - every FRR or BIRD peer
                // answers the resulting OPEN with Bad BGP Identifier
                // (2/3), so the session can never form. Refuse the
                // value at the source instead of letting the daemon
                // start into a guaranteed-dead session. The OSPF
                // router-id rides the same field and is equally
                // unusable at zero.
                Ok(id) if id.as_u32() == 0 => {
                    return Err(
                        "router_id 0.0.0.0 is reserved (RFC 6286 section 2.2: the BGP Identifier MUST NOT be zero)"
                            .to_string(),
                    );
                }
                Ok(_) => {}
            }
        } else if !babel_only && wires_an_engine {
            return Err("router_id is required (the babel-only daemon derives its router-id from the local address)".to_string());
        }
        // Local AS: the BGP OPEN carries it (RFC 4271 section 4.2); AS 0 is
        // the "not set" sentinel and the daemon refuses to boot the
        // BGP engine with it. The same engine-content gate as the
        // router-id keeps fragments checkable.
        if self.runs_protocol("bgp") && self.local_as == 0 && wires_an_engine {
            return Err("local_as is required for the bgp engine".to_string());
        }
        // TCP-AO algorithm: mirror `build_peer_tcp_auth`'s resolution
        // - MD5 wins when both are configured, and without keys the
        // name never reaches the kernel. An unreachable name is a
        // typo, and the daemon's per-peer error at session build time
        // is too late for `config check` to have claimed "OK".
        if self.md5_key.is_none() && !self.tcp_ao_keys.is_empty() {
            let name = self.tcp_ao_algorithm.trim();
            if lr_osroute::tcp_auth::TcpAoAlgorithm::parse(name).is_none() {
                return Err(format!(
                    "unknown tcp_ao_algorithm '{name}' (use hmac-sha1 or cmac-aes)"
                ));
            }
        }
        for peer in &self.peers {
            let md5 = peer.md5_key.as_ref().or(self.md5_key.as_ref());
            let ao_keys = peer
                .tcp_ao_keys
                .clone()
                .unwrap_or_else(|| self.tcp_ao_keys.clone());
            if md5.is_some() || ao_keys.is_empty() {
                continue;
            }
            let name = peer
                .tcp_ao_algorithm
                .clone()
                .unwrap_or_else(|| self.tcp_ao_algorithm.clone());
            let name = name.trim();
            if lr_osroute::tcp_auth::TcpAoAlgorithm::parse(name).is_none() {
                return Err(format!(
                    "peer '{}': unknown tcp_ao_algorithm '{name}' (use hmac-sha1 or cmac-aes)",
                    peer.label()
                ));
            }
        }
        // BFD detect multiplier: RFC 5880 section 6.8.6 - "If the Detect Mult
        // field is zero, the packet MUST be discarded" - and the
        // packet encoder refuses to write a zero on the wire, so a
        // configured zero can only ever surface as an encoder error
        // per transmitted packet. Reject it at the source.
        if self.bfd_multiplier == 0 {
            return Err(
                "bad bfd_multiplier 0 (RFC 5880 section 6.8.6: the Detect Mult field must be non-zero)"
                    .to_string(),
            );
        }
        // Well-known service ports: a zero port binds to a
        // kernel-assigned ephemeral port, so the daemon would listen
        // where no peer ever dials - a silent no-peers configuration
        // that no valid deployment wants. Babel: RFC 8966 section B.1 port
        // 6696 (the old 6697 was never a default); LDP: RFC 5036
        // section 4.2 port 646.
        if self.babel_port == 0 {
            return Err("bad babel port 0 (a zero port binds an ephemeral port no peer dials; RFC 8966 section B.1 uses 6696)".to_string());
        }
        if self.ldp_port == 0 {
            return Err("bad ldp port 0 (a zero port binds an ephemeral port no peer dials; RFC 5036 section 4.2 uses 646)".to_string());
        }
        Ok(())
    }

    /// Validate the PATHS-LIMIT enforcement surface
    /// (draft-ietf-idr-addpath-paths-limit-00 section 4/section 7.2): a peer
    /// that resolves to the `teardown` action with a live limit must also
    /// resolve to a cease subcode. The subcode's IANA registration is still
    /// TBD, so no default exists - without an operator-chosen value the section
    /// 4 NOTIFICATION cannot be sent, and failing at config time beats silently
    /// running the section 5 graceful path under a `teardown` label. A
    /// `teardown` action with no non-zero limit is inert (nothing is
    /// advertised, nothing can fire) and passes.
    fn finalize_paths_limit(&mut self) -> Result<(), String> {
        for peer in &self.peers {
            let action = peer.paths_limit_action.unwrap_or(self.paths_limit_action);
            if action != lr_bgp::PathsLimitAction::Teardown {
                continue;
            }
            let limits = peer
                .paths_limit
                .clone()
                .unwrap_or_else(|| self.paths_limit.clone());
            if !limits.iter().any(|(_, _, limit)| *limit != 0) {
                continue;
            }
            let subcode = peer
                .paths_limit_cease_subcode
                .or(self.paths_limit_cease_subcode);
            if subcode.is_none() {
                return Err(format!(
                    "peer {}: paths_limit_action = teardown needs \
                     paths_limit_cease_subcode (the draft's IANA value is still \
                     TBD, so the value must be agreed with the peer)",
                    peer.label()
                ));
            }
        }
        Ok(())
    }

    /// Validate the `[bgp] exchange_plane_policy_role` global and any
    /// per-peer overrides. A `DaemonConfig` constructed via
    /// `Default::default()` (the SIGHUP reload path, the `.lr` DSL
    /// emitter, several tests) leaves `exchange_plane_policy_role`
    /// at the empty string; treat that as the canonical "unset" so
    /// the field always carries a valid RFC 9234 vocabulary word by
    /// the time `wire_exchange_plane` stamps it onto the policy-intent
    /// record. Per-peer overrides are validated at parse time; this
    /// step is a safety net against direct construction with a
    /// typo'd value.
    fn finalize_exchange_plane(&mut self) -> Result<(), String> {
        if self.exchange_plane_policy_role.is_empty() {
            self.exchange_plane_policy_role = "unset".to_string();
        }
        // Re-validate the canonical form so a caller that constructed
        // the DaemonConfig directly (not through the parser) gets the
        // same fail-closed posture as a TOML parse error.
        parse_exchange_plane_policy_role(&self.exchange_plane_policy_role)?;
        for peer in &self.peers {
            if let Some(role) = peer.exchange_plane_policy_role.as_deref() {
                parse_exchange_plane_policy_role(role)?;
            }
        }
        Ok(())
    }

    /// Validate the `[shutdown]` block. `mode = "immediate"` (the
    /// default) and `mode = "drain"` are the only accepted values; the
    /// drain rate must be non-zero (a drain that never makes progress
    /// would never terminate) and the maximum wait must be non-zero
    /// (an unbounded drain would hang the daemon on a misconfigured
    /// peer). The TOML parser already rejects a bad `mode` string at
    /// parse time; this catches the `--shutdown-mode drain
    /// --shutdown-drain-rate 0` shape the CLI permits.
    /// The empty string is treated as `"immediate"` - a `DaemonConfig`
    /// constructed via `Default::default()` (rather than
    /// [`with_defaults`](Self::with_defaults)) has the field unset, and
    /// the most useful behaviour is to default it rather than fail.
    fn finalize_shutdown(&mut self) -> Result<(), String> {
        if self.shutdown_mode.is_empty() {
            self.shutdown_mode = "immediate".to_string();
        }
        if !matches!(self.shutdown_mode.as_str(), "immediate" | "drain") {
            return Err(format!(
                "bad shutdown.mode '{}' (expected \"immediate\" | \"drain\")",
                self.shutdown_mode
            ));
        }
        if self.shutdown_mode == "drain" && self.shutdown_drain_rate_per_sec == 0 {
            return Err("shutdown.drain_rate_per_sec must be > 0 in drain mode \
                 (a zero rate would never complete)"
                .to_string());
        }
        if self.shutdown_mode == "drain" && self.shutdown_drain_max_wait_secs == 0 {
            return Err("shutdown.drain_max_wait_secs must be > 0 in drain mode \
                 (an unbounded drain would hang the daemon on a wedged peer)"
                .to_string());
        }
        Ok(())
    }

    /// Validate the `[[static.route]]` tables: every entry has a
    /// `prefix`, the prefix parses, and `next_hop` (when present)
    /// parses as an IP address. The family mismatch check (v4 prefix
    /// with v6 next-hop and vice versa) is enforced here too - a
    /// typo'd static route silently wins over every dynamic protocol
    /// and is a fail-closed error.
    fn finalize_static_routes(&mut self) -> Result<(), String> {
        for route in &self.static_routes {
            let Some(prefix_str) = route.prefix.as_deref() else {
                return Err("static route without 'prefix'".to_string());
            };
            let prefix: lr_core::addr::Prefix = prefix_str
                .parse()
                .map_err(|_| format!("static route: bad prefix '{prefix_str}'"))?;
            if let Some(nh_str) = route.next_hop.as_deref() {
                let nh: std::net::IpAddr = nh_str
                    .parse()
                    .map_err(|_| format!("static route {prefix_str}: bad next_hop '{nh_str}'"))?;
                let prefix_is_v4 = prefix.addr.is_ipv4();
                let nh_is_v4 = nh.is_ipv4();
                if prefix_is_v4 != nh_is_v4 {
                    return Err(format!(
                        "static route {prefix_str}: next_hop family mismatch (prefix is {}, next_hop is {})",
                        if prefix_is_v4 { "v4" } else { "v6" },
                        if nh_is_v4 { "v4" } else { "v6" },
                    ));
                }
            }
        }
        Ok(())
    }

    /// Validate and complete the `[[redistribute]]` configuration
    ///. Cross-checked here - not just at key-parse
    /// time - so the invariants read as one unit:
    ///
    /// * `source` and `target` are both present and parseable;
    /// * the pipe actually transports: only `bgp`, `ospf`, `ospf3`
    ///   targets are implemented by the router's redistribution
    ///   engine (anything else would silently drop routes);
    /// * the source is one of `bgp`, `ospf`, `ospf3`, `babel`,
    ///   `static`, `connected` - the protocols the daemon either
    ///   peers with (`bgp`/`ospf`/`ospf3`/`babel`) or injects itself
    ///   (`static` via `install_static`, `connected` via
    ///   `install_connected`); other names are rejected at parse time
    ///   by `parse_daemon_protocol`;
    /// * no `(source, target)` pair is declared twice.
    fn finalize_redistribution(&mut self) -> Result<(), String> {
        let mut seen: std::collections::BTreeSet<(String, String)> =
            std::collections::BTreeSet::new();
        for spec in &self.redistributes {
            let source = spec
                .source
                .as_deref()
                .ok_or_else(|| "redistribute block without 'source'".to_string())?;
            let target = spec
                .target
                .as_deref()
                .ok_or_else(|| "redistribute block without 'target'".to_string())?;
            let source_proto =
                parse_daemon_protocol(source).map_err(|e| format!("redistribute block: {e}"))?;
            let target_proto =
                parse_daemon_protocol(target).map_err(|e| format!("redistribute block: {e}"))?;
            use lr_core::rib::Protocol;
            match target_proto {
                Protocol::Bgp | Protocol::Ospfv2 | Protocol::Ospfv3 => {}
                _ => {
                    return Err(format!(
                        "redistribute block: target '{target}' is not supported (expected bgp | ospf | ospf3)"
                    ));
                }
            }
            match source_proto {
                Protocol::Bgp
                | Protocol::Ospfv2
                | Protocol::Ospfv3
                | Protocol::Babel
                | Protocol::Static
                | Protocol::Connected => {}
                _ => {
                    return Err(format!(
                        "redistribute block: source '{source}' is not supported \
                         (expected bgp | ospf | ospf3 | babel | static | connected)"
                    ));
                }
            }
            // Same-protocol pipes are allowed (the router's
            // redistribution table supports BGP->BGP re-origination as
            // locally-originated and OSPF->OSPF via ospf_redistribute;
            // its feedback guard terminates the re-selection loop).
            // A BGP target re-originates v4/v6 unicast only; an OSPF
            // target rides the v2 (v4) or v3 (v6) external plane - the
            // family mismatch is handled per-route by the engine, but
            // a babel->ospf3 pipe still needs the v3 engine running.
            // Cross-check the pipe against the configured protocol set
            // (and the OSPF version - the daemon runs one of v2/v3,
            // never both) so a pipe into a protocol the daemon does
            // not run fails at startup instead of sitting dormant.
            let runs = |name: &str| self.runs_protocol(name);
            let ospf_version_matches =
                |proto: lr_core::rib::Protocol| match (proto, self.ospf_version.as_str()) {
                    (lr_core::rib::Protocol::Ospfv2, "v2") => true,
                    (lr_core::rib::Protocol::Ospfv3, "v3") => true,
                    (lr_core::rib::Protocol::Ospfv2, _) | (lr_core::rib::Protocol::Ospfv3, _) => {
                        false
                    }
                    _ => true,
                };
            let ospf_hint = |proto: lr_core::rib::Protocol| {
                if proto == Protocol::Ospfv3 && self.ospf_version != "v3" {
                    " and set the ospf block's version to \"v3\""
                } else {
                    ""
                }
            };
            let source_engine = match source_proto {
                Protocol::Bgp => Some("bgp"),
                Protocol::Ospfv2 => Some("ospf"),
                Protocol::Ospfv3 => Some("ospf"),
                Protocol::Babel => Some("babel"),
                // `static` and `connected` are daemon-injected
                // (operator `[[static.route]]` table / kernel
                // interface enumeration); they do not require a
                // routing-protocol engine to be in `--protocol`, so
                // skip the engine-presence cross-check for them. The
                // daemon's `apply_cross_protocol_config` (BGP daemon)
                // and the OSPF/Babel daemon's startup paths call
                // `install_static` / `install_connected` before the
                // session loop starts.
                Protocol::Static | Protocol::Connected => None,
                _ => unreachable!(),
            };
            if let Some(engine) = source_engine {
                if !runs(engine) || !ospf_version_matches(source_proto) {
                    return Err(format!(
                        "redistribute block: source '{source}' but the daemon does not run the \
                         {engine} engine (add it to --protocol{})",
                        ospf_hint(source_proto)
                    ));
                }
            }
            let target_engine = match target_proto {
                Protocol::Bgp => "bgp",
                Protocol::Ospfv2 | Protocol::Ospfv3 => "ospf",
                _ => unreachable!(),
            };
            if !runs(target_engine) || !ospf_version_matches(target_proto) {
                return Err(format!(
                    "redistribute block: target '{target}' but the daemon does not run the \
                     {target_engine} engine (add it to --protocol{})",
                    ospf_hint(target_proto)
                ));
            }
            if !seen.insert((source.to_string(), target.to_string())) {
                return Err(format!(
                    "redistribute block: {source} -> {target} declared twice (duplicate pipe)"
                ));
            }
            // The daemon parses each `allow` entry as a CIDR prefix
            // when it wires the pipe; parsing it here puts the same
            // diagnostic on the `config check` path.
            for text in &spec.allow {
                if text.parse::<lr_core::addr::Prefix>().is_err() {
                    return Err(format!("redistribute allow: bad prefix '{text}'"));
                }
            }
        }
        Ok(())
    }

    /// Validate and complete the `[[aggregate]]` configuration
    ///. Every table needs a parseable prefix; the
    /// same prefix must not be declared twice.
    fn finalize_aggregates(&mut self) -> Result<(), String> {
        let mut seen: std::collections::BTreeSet<lr_core::addr::Prefix> =
            std::collections::BTreeSet::new();
        for spec in &self.aggregates {
            let text = spec
                .prefix
                .as_deref()
                .ok_or_else(|| "aggregate block without 'prefix'".to_string())?;
            let prefix: lr_core::addr::Prefix = text
                .parse()
                .map_err(|_| format!("aggregate block: bad prefix '{text}'"))?;
            if !seen.insert(prefix) {
                return Err(format!("aggregate {text} declared twice (duplicate)"));
            }
        }
        Ok(())
    }

    /// Validate the `[[bgp.network_route_map]]` table (FRR
    /// `network PREFIX route-map NAME` qualifier). Each entry's
    /// `prefix` MUST also appear in `networks` (the route-map is a
    /// per-network *qualifier*, not a way to originate a network the
    /// operator did not list), each `route_map` MUST name a
    /// `[[route-map]]` the daemon already parsed (a typo surfaces at
    /// startup instead of silently dropping the route-map at first
    /// UPDATE), and the same `(prefix, route_map)` pair MUST NOT
    /// appear twice (last-write-wins would silently hide a duplicate
    /// the operator did not intend).
    fn finalize_network_route_maps(&mut self) -> Result<(), String> {
        let mut seen: std::collections::BTreeSet<(lr_core::addr::Prefix, String)> =
            std::collections::BTreeSet::new();
        let network_set: std::collections::BTreeSet<String> =
            self.networks.iter().cloned().collect();
        let route_map_set: std::collections::BTreeSet<String> =
            self.route_maps.iter().map(|m| m.name.clone()).collect();
        for spec in &self.network_route_maps {
            let prefix_text = spec
                .prefix
                .as_deref()
                .ok_or_else(|| "bgp.network_route_map block without 'prefix'".to_string())?;
            let prefix: lr_core::addr::Prefix = prefix_text
                .parse()
                .map_err(|_| format!("bgp.network_route_map: bad prefix '{prefix_text}'"))?;
            let route_map_name = spec
                .route_map
                .as_deref()
                .ok_or_else(|| format!("bgp.network_route_map {prefix_text} without 'route_map'"))?
                .to_string();
            if !network_set.contains(prefix_text) {
                return Err(format!(
                    "bgp.network_route_map {prefix_text} is not in `networks` \
                     (the route-map is a per-network qualifier; add the prefix to \
                     `networks` to originate it)"
                ));
            }
            if !route_map_set.contains(&route_map_name) {
                return Err(format!(
                    "bgp.network_route_map {prefix_text} names unknown \
                     route-map '{route_map_name}' (no route-map block with name = \
                     \"{route_map_name}\" was parsed)"
                ));
            }
            if !seen.insert((prefix, route_map_name.clone())) {
                return Err(format!(
                    "bgp.network_route_map {prefix_text} route-map \
                     '{route_map_name}' declared twice (duplicate)"
                ));
            }
        }
        Ok(())
    }

    /// Validate the `mp_families` name lists: the router-wide list and
    /// every peer's. An unknown family name used to reach the session
    /// builder, which logged a warning per session and advertised the
    /// families that did parse - a typo'd `ipv4-unicst` silently
    /// narrowed the advertisement set (and the import side) with the
    /// evidence buried in the startup log. The check names the
    /// recognised values and runs on every load path (startup,
    /// reload, `config check`), so the typo surfaces at the source.
    /// Only the BGP engine reads the lists; the other engines ignore
    /// the BGP keys, so a single-protocol config carrying leftover
    /// BGP keys is not refused here.
    fn finalize_mp_families(&mut self) -> Result<(), String> {
        const RECOGNISED: &str = "ipv4-unicast | ipv6-unicast | \
                                  ipv4-labeled-unicast | ipv6-labeled-unicast | bgp-ls";
        if !self.runs_protocol("bgp") {
            return Ok(());
        }
        for name in &self.mp_families {
            if mp_family_from_name(name).is_none() {
                return Err(format!(
                    "mp_families: unknown family '{name}' \
                     (recognised: {RECOGNISED})"
                ));
            }
        }
        for peer in &self.peers {
            let Some(families) = &peer.mp_families else {
                continue;
            };
            for name in families {
                if mp_family_from_name(name).is_none() {
                    return Err(format!(
                        "peer {}: mp_families: unknown family '{name}' \
                         (recognised: {RECOGNISED})",
                        peer.label()
                    ));
                }
            }
        }
        Ok(())
    }

    /// Validate the locally originated network lists: every `networks`
    /// entry must parse as a prefix and every `labeled_networks` entry
    /// as a `<prefix> <labels>` pair. The origination loop used to
    /// answer a bad entry with one `log_error!` line and run on
    /// without the route - a typo'd prefix silently shaped the
    /// daemon's advertisement set (and, for a labelled entry, its LSP
    /// tail). The parse here is the same one the origination loop
    /// runs, so the two surfaces cannot disagree on what a valid
    /// entry is. Skipped for the engines that ignore the BGP keys
    /// (see [`Self::finalize_mp_families`]).
    fn finalize_networks(&mut self) -> Result<(), String> {
        if !self.runs_protocol("bgp") {
            return Ok(());
        }
        for net in &self.networks {
            lr_core::addr::Prefix::from_str(net)
                .map_err(|_| format!("networks: bad prefix '{net}'"))?;
        }
        for entry in &self.labeled_networks {
            parse_labeled_network(entry)
                .map_err(|msg| format!("labeled_networks: bad entry '{entry}' ({msg})"))?;
        }
        // The origination families the lists imply must be carried by
        // some advertisement surface - the router-wide `mp_families`
        // or a peer's override - or no session can ever take the
        // route: the family is negotiated per session, and a route
        // whose family nobody negotiated is originated into the
        // Loc-RIB and then never leaves it. IPv4 unicast is exempt
        // while `default_ipv4_unicast` holds (the FRR default). A
        // warning, not an error: a labelled entry also programs its
        // kernel LSP tail, so a deliberately local-only list is
        // legitimate - the operator just gets told what the
        // advertisement side of the list will do.
        let mut carried: Vec<&str> = self.mp_families.iter().map(String::as_str).collect();
        for peer in &self.peers {
            if let Some(families) = &peer.mp_families {
                carried.extend(families.iter().map(String::as_str));
            }
        }
        let needs = |name: &str| !carried.contains(&name);
        let v6_network = self.networks.iter().any(|net| {
            lr_core::addr::Prefix::from_str(net)
                .is_ok_and(|p| matches!(p.addr, lr_core::addr::IpAddr::V6(_)))
        });
        if v6_network && needs("ipv6-unicast") {
            self.warnings.push(
                "networks: a v6 prefix needs the ipv6-unicast family but no mp_families \
                 surface (router-wide or per-peer) lists it - no session will advertise it"
                    .into(),
            );
        }
        if !self.default_ipv4_unicast && !self.networks.is_empty() && needs("ipv4-unicast") {
            self.warnings.push(
                "networks: a v4 prefix needs the ipv4-unicast family (or default_ipv4_unicast) \
                 but no mp_families surface (router-wide or per-peer) lists it - no session \
                 will advertise it"
                    .into(),
            );
        }
        let v4_labeled = self.labeled_networks.iter().any(|entry| {
            parse_labeled_network(entry)
                .is_ok_and(|(p, _)| matches!(p.addr, lr_core::addr::IpAddr::V4(_)))
        });
        let v6_labeled = self.labeled_networks.iter().any(|entry| {
            parse_labeled_network(entry)
                .is_ok_and(|(p, _)| matches!(p.addr, lr_core::addr::IpAddr::V6(_)))
        });
        if v4_labeled && needs("ipv4-labeled-unicast") {
            self.warnings.push(
                "labeled_networks: a v4 entry needs the ipv4-labeled-unicast family but no \
                 mp_families surface (router-wide or per-peer) lists it - no session will \
                 advertise it (the kernel LSP tail still installs)"
                    .into(),
            );
        }
        if v6_labeled && needs("ipv6-labeled-unicast") {
            self.warnings.push(
                "labeled_networks: a v6 entry needs the ipv6-labeled-unicast family but no \
                 mp_families surface (router-wide or per-peer) lists it - no session will \
                 advertise it (the kernel LSP tail still installs)"
                    .into(),
            );
        }
        Ok(())
    }

    /// The cross-section name references the daemon resolves when it
    /// wires its live policy (`daemon_policy.rs`): route-map entries
    /// name their match lists, peers name their import/export
    /// route-maps and their import/export filters, and the Babel
    /// import/export surfaces name their filters. Running the check
    /// inside `finalize` puts it on every load path - `config check`,
    /// startup and reload - so a typo'd name fails at the source with
    /// the same sentence the daemon's own startup resolution reports,
    /// instead of sailing through the check and killing the boot
    /// (the kernel export filter and the per-network route-maps are
    /// validated by their own finalize steps above).
    fn finalize_policy_references(&mut self) -> Result<(), String> {
        let prefix_lists: std::collections::BTreeSet<&str> =
            self.prefix_lists.iter().map(|s| s.name.as_str()).collect();
        let as_path_lists: std::collections::BTreeSet<&str> =
            self.as_path_lists.iter().map(|s| s.name.as_str()).collect();
        let community_lists: std::collections::BTreeSet<&str> = self
            .community_lists
            .iter()
            .map(|s| s.name.as_str())
            .collect();
        let route_maps: std::collections::BTreeSet<&str> =
            self.route_maps.iter().map(|s| s.name.as_str()).collect();
        // `finalize_filters` has run: every filter carries a
        // non-empty, unique name.
        let declared_filters: std::collections::BTreeSet<&str> = self
            .filters
            .iter()
            .filter_map(|s| s.name.as_deref())
            .collect();
        for map in &self.route_maps {
            if let Some(name) = &map.match_prefix {
                if !prefix_lists.contains(name.as_str()) {
                    return Err(format!(
                        "route-map '{}': unknown prefix-list '{name}'",
                        map.name
                    ));
                }
            }
            if let Some(name) = &map.match_as_path {
                if !as_path_lists.contains(name.as_str()) {
                    return Err(format!(
                        "route-map '{}': unknown as-path-list '{name}'",
                        map.name
                    ));
                }
            }
            if let Some(name) = &map.match_community {
                if !community_lists.contains(name.as_str()) {
                    return Err(format!(
                        "route-map '{}': unknown community-list '{name}'",
                        map.name
                    ));
                }
            }
        }
        for peer in &self.peers {
            if let Some(name) = &peer.import {
                if !route_maps.contains(name.as_str()) {
                    return Err(format!("peer {}: unknown route-map '{name}'", peer.label()));
                }
            }
            if let Some(name) = &peer.export {
                if !route_maps.contains(name.as_str()) {
                    return Err(format!("peer {}: unknown route-map '{name}'", peer.label()));
                }
            }
            if let Some(name) = &peer.import_filter {
                if !declared_filters.contains(name.as_str()) {
                    return Err(format!("peer {}: unknown filter '{name}'", peer.label()));
                }
            }
            if let Some(name) = &peer.export_filter {
                if !declared_filters.contains(name.as_str()) {
                    return Err(format!("peer {}: unknown filter '{name}'", peer.label()));
                }
            }
        }
        // The same sentence `compile_named_filter` reports at startup
        // (owner "babel"), declared list included - the check and the
        // boot failure read identically.
        for name in [&self.babel_import_filter, &self.babel_export_filter]
            .into_iter()
            .flatten()
        {
            if !declared_filters.contains(name.as_str()) {
                return Err(format!(
                    "babel: unknown filter '{name}' (declared filters: {})",
                    declared_filters
                        .iter()
                        .copied()
                        .collect::<Vec<_>>()
                        .join(", ")
                ));
            }
        }
        Ok(())
    }

    /// Validate and complete the ROA configuration (RFC 6482 invariants).
    /// Surfaced as a separate step so the daemon can collect every
    /// ROA error before bailing out, instead of failing on the first
    /// malformed entry.
    fn finalize_roa(&mut self) -> Result<(), String> {
        let mut seen: std::collections::BTreeSet<(lr_core::addr::Prefix, u32)> =
            std::collections::BTreeSet::new();
        for spec in &self.roas {
            let Some(prefix_text) = spec.prefix.as_deref() else {
                return Err("roa block without 'prefix'".to_string());
            };
            let prefix: lr_core::addr::Prefix = prefix_text
                .parse()
                .map_err(|_| format!("roa block: bad prefix '{prefix_text}'"))?;
            let asn = spec.asn.ok_or_else(|| {
                format!("roa block {prefix_text} without 'asn' (RFC 6482 section 3.2)")
            })?;
            // The RoaEntry invariant: max_length >= prefix_len and <=
            // family width. RoaEntry::with_max_length enforces this
            // and produces the canonical error string the daemon
            // surfaces in its startup log.
            let _entry = match spec.max_length {
                Some(ml) => lr_bgp::RoaEntry::with_max_length(prefix, ml, lr_core::addr::Asn(asn))
                    .map_err(|e| format!("roa block {prefix_text}: {e}"))?,
                None => lr_bgp::RoaEntry::exact(prefix, lr_core::addr::Asn(asn)),
            };
            if !seen.insert((prefix, asn)) {
                return Err(format!(
                    "roa block {prefix_text} asn {asn} declared twice (duplicate)"
                ));
            }
        }
        Ok(())
    }

    /// Validate and complete the `[[bgp.roa_source]]` configuration
    ///. Each source must specify exactly one of `path`
    /// or `url`, and `format` (or the inferred extension) must map
    /// onto a known parser. URL sources must specify a non-zero
    /// `interval` (clamped to 60 s by the loader at runtime - the
    /// finalize step rejects a literal zero so the operator sees
    /// the typo at config time rather than after the first poll
    /// cycle lands).
    fn finalize_roa_sources(&mut self) -> Result<(), String> {
        for (i, src) in self.roa_sources.iter().enumerate() {
            let label = match (src.path.as_deref(), src.url.as_deref()) {
                (Some(p), _) => format!("bgp.roa_source path \"{p}\""),
                (_, Some(u)) => format!("bgp.roa_source url \"{u}\""),
                _ => {
                    return Err(format!(
                        "bgp.roa_source #{}: missing 'path' or 'url'",
                        i + 1
                    ));
                }
            };
            if src.path.is_some() && src.url.is_some() {
                return Err(format!(
                    "{label}: 'path' and 'url' are mutually exclusive (set one or the other)"
                ));
            }
            // Resolve the format (explicit pin or extension
            // inference). Surface a fail-closed error here so a
            // typo'd format name does not reach the loader thread.
            if let Err(e) = src.resolve_format() {
                return Err(format!("{label}: {e}"));
            }
            // URL sources: a literal zero interval is rejected
            // (the loader would clamp it to 60 s, but a typo'd
            // `interval = 0` deserves a config-time error).
            if src.url.is_some() {
                if let Some(0) = src.interval {
                    return Err(format!(
                        "{label}: 'interval = 0' (set a non-zero value, in seconds)"
                    ));
                }
            }
            // File sources: ignore `interval` (warn the operator
            // so they know the key is a no-op for files).
            if src.path.is_some() && src.interval.is_some() {
                self.warnings.push(format!(
                    "{label}: 'interval' is ignored for file sources (file is watched via mtime)"
                ));
            }
            // Transform formats (`jq`, `awk`) require a `program`
            // or `program_file`. Pure formats (`native`, `bird`)
            // must not set either - a `program` on a `bird` source
            // is a config typo that would silently be ignored
            // otherwise.
            let format = src.resolve_format().map_err(|e| format!("{label}: {e}"))?;
            if format.requires_program() {
                if src.program.is_some() && src.program_file.is_some() {
                    return Err(format!(
                        "{label}: 'program' and 'program_file' are mutually exclusive (set one or the other)"
                    ));
                }
                if src.program.is_none() && src.program_file.is_none() {
                    return Err(format!(
                        "{label}: format '{}' requires 'program' or 'program_file' (the transform that emits BIRD-format lines)",
                        format.as_str()
                    ));
                }
            } else if src.program.is_some() || src.program_file.is_some() {
                return Err(format!(
                    "{label}: 'program' / 'program_file' set but format is '{}' (only 'jq' and 'awk' use a transform program)",
                    format.as_str()
                ));
            }
        }
        Ok(())
    }

    /// Validate and complete the `[bgp.rpki]` configuration (RFC 8210).
    /// The cache address must be a parseable `host:port` - hostnames
    /// are resolved by the RTR thread at connect time (the cache may
    /// come up after the daemon does), so only the syntax is checked
    /// here. The section 6 intervals must be non-zero - a zero refresh or
    /// retry would spin the client loop, a zero expire would disable
    /// data expiry outright. (No upper cap is needed: the client's
    /// clock math is u64 milliseconds.)
    fn finalize_rpki(&mut self) -> Result<(), String> {
        if let Some(cache) = &self.rpki.cache {
            if cache.is_empty() {
                return Err("bgp.rpki cache is empty (expected \"host:port\")".to_string());
            }
            let Some((host, port)) = cache.rsplit_once(':') else {
                return Err(format!(
                    "bgp.rpki cache '{cache}' lacks a port (expected \"host:port\")"
                ));
            };
            if host.is_empty() {
                return Err(format!("bgp.rpki cache '{cache}' lacks a host"));
            }
            // A v6 literal may carry the port in `[..]:port` form -
            // strip the brackets before the reachability-agnostic
            // syntax check below (no DNS at parse time).
            let host = host.trim_start_matches('[').trim_end_matches(']');
            let port: u16 = port
                .parse()
                .map_err(|_| format!("bgp.rpki cache '{cache}' has a bad port"))?;
            if host.parse::<std::net::IpAddr>().is_err() && host.contains(':') {
                return Err(format!(
                    "bgp.rpki cache '{cache}': unbracketed IPv6 literal (use \"[host]:{port}\")"
                ));
            }
        }
        let intervals = [
            ("refresh_interval", self.rpki.refresh_interval),
            ("retry_interval", self.rpki.retry_interval),
            ("expire_interval", self.rpki.expire_interval),
        ];
        for (name, value) in intervals {
            if value == Some(0) {
                return Err(format!(
                    "bgp.rpki {name} must be non-zero (RFC 8210 section 6)"
                ));
            }
        }
        Ok(())
    }

    /// Validate and complete the filter DSL configuration. Each
    /// `[[filter]]` table needs a non-empty `name` and a non-empty
    /// `body`. Names are unique across the config (the peer attachment
    /// references them). The DSL body itself is compiled by
    /// `daemon_policy::build_policy_set` (which delegates to
    /// `lr_policy::filter::Filter::compile`) so every per-filter
    /// syntax error surfaces in one pass.
    fn finalize_filters(&mut self) -> Result<(), String> {
        let mut seen: std::collections::BTreeSet<String> = std::collections::BTreeSet::new();
        for spec in &self.filters {
            let Some(name) = spec.name.as_deref() else {
                return Err("filter without 'name'".to_string());
            };
            if name.is_empty() {
                return Err("filter with empty 'name'".to_string());
            }
            if !seen.insert(name.to_string()) {
                return Err(format!("filter name '{name}' declared twice"));
            }
            if spec.body.as_deref().map(str::is_empty).unwrap_or(true) {
                return Err(format!("filter '{name}' without 'body'"));
            }
        }
        // Resolve the kernel FIB filter name at config-check time so a
        // typo is reported by `config check`, not at the first route
        // install (where the daemon would have to fail closed midway).
        if let Some(name) = &self.kernel_export_filter {
            if !seen.contains(name) {
                return Err(format!(
                    "kernel export_filter '{name}' is not a declared filter"
                ));
            }
        }
        Ok(())
    }

    /// Validate the `[[babel.interface]]` blocks. Each needs a name
    /// (the glob pattern). RTT bounds must satisfy
    /// `rtt_min_us < rtt_max_us` when both are set (RFC 8966 section A.2.4
    /// / BIRD's `RTT MIN must be smaller than MAX` rule). Wildcard
    /// patterns are syntax-checked against the same shell-like
    /// grammar BIRD uses (`*`, `?`, `\`); the actual interface
    /// matching happens at daemon startup in `run_babel_daemon`.
    fn finalize_babel_interfaces(&mut self) -> Result<(), String> {
        // The OSPF and LDP finalize gates warn when their tables are
        // present but their engine is not in the protocol set (the
        // tables are silently ignored otherwise). Babel owes the same
        // contract: with the content inference in `protocol_set` this
        // fires only when the operator *spelled* a set that leaves the
        // babel engine out - the warning names the choice, and the
        // validation below skips content the daemon will never read.
        if !self.babel_interfaces.is_empty() && !self.runs_protocol("babel") {
            self.warnings.push(format!(
                "Babel tables present but the protocol set is '{}' (ignored)",
                self.protocol
            ));
            return Ok(());
        }
        for iface in &self.babel_interfaces {
            let Some(name) = iface.name.as_deref() else {
                return Err("babel interface without 'name'".to_string());
            };
            if name.is_empty() {
                return Err("babel interface with empty 'name'".to_string());
            }
            // Validate the glob pattern is well-formed (no stray
            // backslashes). BIRD's patmatch treats `\` as an escape,
            // so a trailing `\` is a syntax error in the pattern itself.
            if let Err(e) = glob_pattern_validate(name) {
                return Err(format!("babel interface: bad pattern '{name}': {e}"));
            }
            // RFC 8966 section A.2: the Hello and Update intervals schedule the
            // periodic Hellos / Updates the engine's ticker divides by
            // (`periods_missed = 1 + delta / interval`); a zero interval
            // is a division-by-zero in the daemon's main loop, not a
            // "fastest possible" cadence. Reject it at the source on
            // every load path (TOML, `.lr`, the BIRD/FRR translators
            // all funnel through here) so the config surface stays
            // fail-closed instead of crashing a running daemon.
            if iface.hello_interval_ms == Some(0) {
                return Err(format!(
                    "babel interface {name}: hello_interval must be > 0 (RFC 8966 section A.2)"
                ));
            }
            if iface.update_interval_ms == Some(0) {
                return Err(format!(
                    "babel interface {name}: update_interval must be > 0 (RFC 8966 section A.2)"
                ));
            }
            if let (Some(min), Some(max)) = (iface.rtt_min_us, iface.rtt_max_us) {
                if min >= max {
                    return Err(format!(
                        "babel interface {name}: rtt_min ({min}us) must be < rtt_max ({max}us) (RFC 8966 section A.2.4)"
                    ));
                }
            }
        }
        // A per-key interface pattern must overlap at least one declared
        // `[[babel.interface]]` block - a typo there would silently
        // disable authentication on the intended interface. Overlap is
        // checked in both directions (the key may be broader or narrower
        // than the interface block's own pattern).
        for key in &self.babel_keys {
            let Some(pat) = key.interface.as_deref() else {
                continue;
            };
            if self.babel_interfaces.is_empty() {
                return Err(format!(
                    "babel key interface '{pat}' declared but no babel interface blocks exist to scope it to"
                ));
            }
            let overlaps = self.babel_interfaces.iter().any(|iface| {
                let name = iface.name.as_deref().unwrap_or("");
                glob_match(pat, name) || glob_match(name, pat)
            });
            if !overlaps {
                return Err(format!(
                    "babel key interface pattern '{pat}' matches no babel interface block"
                ));
            }
        }
        Ok(())
    }

    /// Validate and complete the OSPF configuration (only meaningful
    /// with `--protocol ospf`; other protocols get a warning when OSPF
    /// tables are present). Fills interface areas from the global
    /// default and enforces the fail-closed rules: every interface
    /// named, non-backbone areas declared exactly once, valid area
    /// types, the backbone never stub/NSSA.
    fn finalize_ospf(&mut self) -> Result<(), String> {
        if self.ospf_areas.is_empty()
            && self.ospf_interfaces.is_empty()
            && self.ospf_prefix_sids.is_empty()
            && self.ospf_srgb_base.is_none()
            && self.ospf_srgb_range.is_none()
            && self.ospf_srv6_locators.is_empty()
            && !self.ospf_srv6_receive
            && !self.ospf_srv6_o_flag
            && !self.ospf_extended_lsas
            && self.ospf_srv6_max_sl.is_none()
            && self.ospf_srv6_max_end_pop.is_none()
            && self.ospf_srv6_max_h_encaps.is_none()
            && self.ospf_srv6_max_end_d.is_none()
            // An explicit `[ospf.auth]` block (any of the spec's
            // fields set to a non-default value) is OSPF config -
            // count it toward the "is the OSPF section populated"
            // predicate so an operator who configures only auth
            // (no interfaces, no areas) still gets the fail-closed
            // validation below. The previous shape of this gate
            // skipped the auth validation entirely when no other
            // OSPF table was present, so a typo like
            // `[ospf.auth] type = "simple"` without a `password`
            // silently passed `config check` (the daemon would
            // still fail at startup, but the operator's first
            // signal would be a startup failure rather than a
            // `config check` rejection).
            && self.ospf_auth == OspfAuthSpec::default()
        {
            return Ok(());
        }
        if !self.runs_protocol("ospf") {
            self.warnings.push(format!(
                "OSPF tables present but the protocol set is '{}' (ignored)",
                self.protocol
            ));
            return Ok(());
        }
        // RFC 5340 section A.3.2: the v3 Hello dead interval is a 16-bit field
        // (half the v2 width), so RouterDeadInterval must fit it. The
        // per-interface override is checked alongside the global
        // default - the v3 session builder inherits either one, and a
        // 70000 s override would arm the local dead timer at 70000 s
        // while the wire Hello announced the truncated 4464 s, leaving
        // the two sides of one adjacency disagreeing about liveness.
        if self.ospf_version == "v3" {
            if self.ospf_dead_interval > 65535 {
                return Err(format!(
                    "OSPFv3 dead_interval {} exceeds the 16-bit Hello field (max 65535)",
                    self.ospf_dead_interval
                ));
            }
            for spec in &self.ospf_interfaces {
                if let Some(v) = spec.dead_interval {
                    if v > 65535 {
                        return Err(format!(
                            "OSPFv3 interface {}: dead_interval {v} exceeds the 16-bit \
                             Hello field (max 65535)",
                            spec.label()
                        ));
                    }
                }
            }
        }
        // OSPFv3 daemon: the v2-scoped extensions (SR-MPLS, Adj-SIDs)
        // are not wired - fail closed instead of silently ignoring
        // configured features. Broadcast segments run the RFC 5340
        // section 4.1.2 election (Router-ID identity); graceful restart is
        // RFC 5187 (the v3 counterpart of the v2 RFC 3623 surface -
        // same knobs, same state-file semantics).
        if self.ospf_version == "v3" {
            for spec in &self.ospf_interfaces {
                if spec.adj_sid.is_some() {
                    return Err(
                        "OSPFv3 does not support adj_sid (SR is an OSPFv2 extension)".to_string(),
                    );
                }
            }
            if self.ospf_srgb_base.is_some()
                || self.ospf_srgb_range.is_some()
                || !self.ospf_prefix_sids.is_empty()
                || !self.ospf_mapping_servers.is_empty()
            {
                return Err(
                    "OSPFv3 does not support the SR-MPLS configuration (srgb/prefix_sid/mapping_server are OSPFv2 extensions)"
                        .to_string(),
                );
            }
        }
        // SRv6 (RFC 9513) is an OSPFv3-only extension: under v2 the
        // config is rejected outright instead of being ignored.
        if self.ospf_version != "v3"
            && (!self.ospf_srv6_locators.is_empty()
                || self.ospf_srv6_receive
                || self.ospf_srv6_o_flag
                || self.ospf_extended_lsas
                || self.ospf_srv6_max_sl.is_some()
                || self.ospf_srv6_max_end_pop.is_some()
                || self.ospf_srv6_max_h_encaps.is_some()
                || self.ospf_srv6_max_end_d.is_some()
                || self.ospf_interfaces.iter().any(|i| i.srv6_end_x.is_some())
                || self
                    .ospf_interfaces
                    .iter()
                    .any(|i| i.srv6_end_x_lan.is_some()))
        {
            return Err(
                "SRv6/Extended-LSA configuration (srv6_*, extended_lsas) is OSPFv3-only (RFC 9513/8362); set the ospf block's version to \"v3\""
                    .to_string(),
            );
        }
        // RFC 5340 section A.3.1 Instance ID: the v3 header slot for the
        // per-interface community tag. Under v2 the same two bytes are
        // the authentication AuType (RFC 2328 Appendix D), so the key
        // would silently configure nothing - rejected instead. (The
        // RFC 6549 v2 multi-instance reading of the slot is out of
        // scope: the daemon runs one v2 process.)
        if self.ospf_version != "v3" && self.ospf_interfaces.iter().any(|i| i.instance_id.is_some())
        {
            return Err(
                "instance_id is OSPFv3-only (RFC 5340 section A.3.1 - under v2 the same header slot is the authentication AuType); set the ospf block's version to \"v3\""
                    .to_string(),
            );
        }
        // Per-locator validation (RFC 9513 section 7.1/section 8/section 10):
        // an IPv6 prefix, an End-SID-valid behavior, and an all-or-none section
        // 10 SID Structure whose lengths sum to <= 128 bits. Duplicate locator
        // prefixes are a config bug (they would emit two indistinguishable
        // TLVs) - fail closed.
        let mut seen_locators = std::collections::BTreeSet::new();
        for loc in &self.ospf_srv6_locators {
            let Some(text) = loc.prefix.as_deref() else {
                return Err("ospf srv6_locator without 'prefix'".to_string());
            };
            let prefix: lr_core::addr::Prefix = text
                .parse()
                .map_err(|_| format!("srv6_locator: bad prefix '{text}'"))?;
            if matches!(prefix.addr, lr_core::addr::IpAddr::V4(_)) {
                return Err(format!(
                    "srv6_locator: prefix '{text}' must be IPv6 (RFC 9513 section 7.1)"
                ));
            }
            if !seen_locators.insert(prefix) {
                return Err(format!("srv6_locator: prefix '{text}' configured twice"));
            }
            if let Some(sid) = loc.sid.as_deref() {
                let sid: lr_core::addr::IpAddr = sid
                    .parse()
                    .map_err(|_| format!("srv6_locator: bad sid '{sid}'"))?;
                if matches!(sid, lr_core::addr::IpAddr::V4(_)) {
                    return Err(format!("srv6_locator: sid '{sid}' must be an IPv6 address"));
                }
            }
            if let Some(b) = loc.behavior {
                if !lr_ospf::lsa::srv6::behavior_valid_for_end_sid(b) {
                    return Err(format!(
                        "srv6_locator: behavior {b} is not valid in an End SID sub-TLV (RFC 9513 section 8)"
                    ));
                }
            }
            let lens = [
                loc.block_len,
                loc.node_len,
                loc.function_len,
                loc.argument_len,
            ];
            if lens.iter().any(|l| l.is_some()) && lens.iter().any(|l| l.is_none()) {
                return Err(
                    "srv6_locator: the section 10 SID Structure needs all of block_len/node_len/function_len/argument_len (or none)"
                        .to_string(),
                );
            }
            if let [Some(b), Some(n), Some(f), Some(a)] = lens {
                if u32::from(b) + u32::from(n) + u32::from(f) + u32::from(a) > 128 {
                    return Err(format!(
                        "srv6_locator: SID structure {b}+{n}+{f}+{a} exceeds 128 bits (RFC 9513 section 10)"
                    ));
                }
            }
        }
        // RFC 9513 section 9: every configured End.X SID must be subsumed by
        // the subnet of one of the router's own locators ("End.X SIDs
        // that do not meet this requirement MUST be ignored" - the
        // daemon refuses to originate what receivers would drop).
        // `srv6_end_x` covers the p2p adjacency (section 9.1) or the DR
        // adjacency on broadcast (section 9.1); `srv6_end_x_lan` is the base
        // the per-neighbor LAN End.X SIDs derive from on broadcast
        // segments (section 9.2).
        if self.ospf_version == "v3" {
            for spec in &self.ospf_interfaces {
                let is_broadcast = spec.network_type.as_deref() == Some("broadcast");
                if let Some(text) = spec.srv6_end_x.as_deref() {
                    let sid: lr_core::addr::IpAddr = text.parse().map_err(|_| {
                        format!("ospf interface {}: bad srv6_end_x '{text}'", spec.label())
                    })?;
                    let lr_core::addr::IpAddr::V6(sid) = sid else {
                        return Err(format!(
                            "ospf interface {}: srv6_end_x '{text}' must be an IPv6 address",
                            spec.label()
                        ));
                    };
                    if !self.ospf_srv6_locators.iter().any(|loc| {
                        loc.prefix
                            .as_deref()
                            .and_then(|t| t.parse::<lr_core::addr::Prefix>().ok())
                            .is_some_and(|p| v6_prefix_contains(&p, &sid))
                    }) {
                        return Err(format!(
                            "ospf interface {}: srv6_end_x '{text}' falls outside every ospf srv6-locator prefix (RFC 9513 section 9)",
                            spec.label()
                        ));
                    }
                }
                if let Some(text) = spec.srv6_end_x_lan.as_deref() {
                    let base: lr_core::addr::Prefix = text.parse().map_err(|_| {
                        format!(
                            "ospf interface {}: bad srv6_end_x_lan '{text}'",
                            spec.label()
                        )
                    })?;
                    let lr_core::addr::IpAddr::V6(base_octets) = base.addr else {
                        return Err(format!(
                            "ospf interface {}: srv6_end_x_lan '{text}' must be an IPv6 prefix",
                            spec.label()
                        ));
                    };
                    if base.prefix_len > 96 {
                        return Err(format!(
                            "ospf interface {}: srv6_end_x_lan '{text}' needs a prefix length of at most /96 - the neighbor Router-ID fills the low 32 bits (RFC 9513 section 9.2)",
                            spec.label()
                        ));
                    }
                    if !is_broadcast {
                        return Err(format!(
                            "ospf interface {}: srv6_end_x_lan needs network_type \"broadcast\" (RFC 9513 section 9.2 covers the BDR/DR-Other adjacencies on broadcast segments)",
                            spec.label()
                        ));
                    }
                    // The base must itself sit inside a locator: every
                    // derived SID keeps the locator's prefix bits (the
                    // Router-ID only ever fills the low 32 bits, below
                    // any legal base length), so this single check
                    // covers the whole derivation.
                    if !self.ospf_srv6_locators.iter().any(|loc| {
                        loc.prefix
                            .as_deref()
                            .and_then(|t| t.parse::<lr_core::addr::Prefix>().ok())
                            .is_some_and(|p| {
                                v6_prefix_contains(&p, &base_octets)
                                    && base.prefix_len >= p.prefix_len
                            })
                    }) {
                        return Err(format!(
                            "ospf interface {}: srv6_end_x_lan '{text}' falls outside every ospf srv6-locator prefix (RFC 9513 section 9)",
                            spec.label()
                        ));
                    }
                }
            }
        }
        // Areas: id present, unique, kind valid; backbone stays normal.
        let mut seen = std::collections::BTreeSet::new();
        for area in &self.ospf_areas {
            let Some(id) = area.id else {
                return Err("ospf area without 'id'".to_string());
            };
            if !seen.insert(id) {
                return Err(format!("area {} declared twice", area_label(id)));
            }
            match area.kind.as_deref() {
                None | Some("normal") | Some("stub") | Some("nssa") => {}
                Some(other) => {
                    return Err(format!(
                        "area {}: unknown type '{}' (normal | stub | nssa)",
                        area_label(id),
                        other
                    ))
                }
            }
            if id == 0 && matches!(area.kind.as_deref(), Some("stub" | "nssa")) {
                return Err("the OSPF backbone (area 0) cannot be a stub or NSSA area".into());
            }
        }
        // Interfaces: named, area resolved + declared (area 0 implicit).
        let declared = |id: u32| id == 0 || seen.contains(&id);
        for iface in &mut self.ospf_interfaces {
            if iface.name.as_deref().is_none_or(str::is_empty) {
                return Err("ospf interface without 'name'".to_string());
            }
            let area = iface.area.unwrap_or(self.ospf_area);
            if !declared(area) {
                return Err(format!(
                    "interface {}: area {} is not declared (declare it as an ospf area block)",
                    iface.label(),
                    area_label(area)
                ));
            }
            iface.area = Some(area);
        }
        // Segment Routing (RFC 8665): prefix SIDs need an SRGB; a
        // base without a range (or vice versa) is a config bug. When
        // only the SRGB is configured (no prefix SIDs yet) it still
        // gets advertised - the node is SR-capable even before it
        // originates SIDs (that is what a future mapping server or
        // Adj-SID slice builds on).
        if (self.ospf_srgb_base.is_some()) != (self.ospf_srgb_range.is_some()) {
            return Err("ospf srgb_base and srgb_range must be set together".to_string());
        }
        for spec in &self.ospf_prefix_sids {
            let Some(prefix) = spec.prefix.as_deref().filter(|p| !p.is_empty()) else {
                return Err("ospf prefix_sid without 'prefix'".to_string());
            };
            prefix
                .parse::<lr_core::addr::Prefix>()
                .map_err(|_| format!("ospf prefix_sid: bad prefix '{prefix}'"))?;
            spec.sid
                .ok_or_else(|| format!("ospf prefix_sid {prefix} without 'sid'"))?;
        }
        for spec in &self.ospf_mapping_servers {
            let Some(prefix) = spec.prefix.as_deref().filter(|p| !p.is_empty()) else {
                return Err("ospf mapping_server without 'prefix'".to_string());
            };
            prefix
                .parse::<lr_core::addr::Prefix>()
                .map_err(|_| format!("ospf mapping_server: bad prefix '{prefix}'"))?;
            spec.sid
                .ok_or_else(|| format!("ospf mapping_server {prefix} without 'sid'"))?;
        }
        if !self.ospf_prefix_sids.is_empty() || !self.ospf_mapping_servers.is_empty() {
            // FRR's default SRGB (16000/8000) applies when the
            // operator configures SIDs without an explicit block.
            let base = self.ospf_srgb_base.unwrap_or(16_000);
            let range = self.ospf_srgb_range.unwrap_or(8_000);
            self.ospf_srgb_base = Some(base);
            self.ospf_srgb_range = Some(range);
            // u64 arithmetic: `base + range - 1` in u32 wraps exactly
            // on the inputs the check exists to catch (a range near
            // u32::MAX), so a release build passed the overflow and a
            // debug build panicked instead of refusing.
            if u64::from(base) + u64::from(range) - 1 > 1_048_575 {
                return Err(format!(
                    "ospf srgb_base {base} + srgb_range {range} overflows the MPLS label space"
                ));
            }
            for spec in &self.ospf_prefix_sids {
                let sid = spec.sid.unwrap_or(0);
                if sid >= range {
                    return Err(format!(
                        "ospf prefix-sid {sid} falls outside the SRGB range 0..={}",
                        range - 1
                    ));
                }
            }
            for spec in &self.ospf_mapping_servers {
                let sid = spec.sid.unwrap_or(0);
                let size = spec.range_size.unwrap_or(1).max(1);
                // u64 for the same reason as the label-space check:
                // `sid + size` wraps in u32 on the inputs the check
                // exists to refuse.
                if size > range
                    || sid >= range
                    || u64::from(sid) + u64::from(size) > u64::from(range)
                {
                    return Err(format!(
                        "ospf mapping-server range sid {sid} + size {size} falls outside \
                         the SRGB range 0..={}",
                        range - 1
                    ));
                }
                // RFC 8665 section 4: the Range Size must fit the prefix's
                // address space.
                let parsed = spec
                    .prefix
                    .as_deref()
                    .unwrap_or("")
                    .parse::<lr_core::addr::Prefix>()
                    .map_err(|_| "ospf mapping_server: bad prefix".to_string())?;
                if parsed.prefix_len > 32 {
                    return Err(format!(
                        "ospf mapping-server: bad prefix length {}",
                        parsed.prefix_len
                    ));
                }
                let space: u64 = 1u64 << (32 - u32::from(parsed.prefix_len));
                if u64::from(size) > space {
                    return Err(format!(
                        "ospf mapping-server: range_size {size} exceeds the /{} address space",
                        parsed.prefix_len
                    ));
                }
            }
        }
        for spec in &self.ospf_interfaces {
            // RFC 3032 platform label space; 0..=15 are reserved.
            if let Some(sid) = spec.adj_sid {
                if !(16..=1_048_575).contains(&sid) {
                    return Err(format!(
                        "ospf interface: adj_sid {sid} outside the MPLS label range 16..=1048575"
                    ));
                }
            }
        }
        // RFC 2328 section D: validate the OSPFv2 auth block. `simple` auth
        // requires a `password` (an empty password is wire-valid but
        // weak - the daemon logs a warning at startup; here we only
        // fail closed on a missing password key, which is almost
        // certainly a typo). `null` is the default and needs no
        // password. Crypto auth (`crypto`/`md5`) requires a `key` and
        // a `key_id`; the algorithm defaults to `hmac-sha256`
        // (RFC 5709 section 2.2).
        //
        // OSPFv3 (RFC 5340) removed the auth_data field from the
        // header, so `simple` is not a v3 strategy - RFC 7166 is the
        // only cryptographic strategy on v3 (it appends a trailer to
        // every packet). A `[ospf.auth] type = "simple"` block under
        // `[ospf] version = "v3"` is therefore a config bug - fail
        // closed instead of silently ignoring the block.
        if self.ospf_version == "v3" && self.ospf_auth.effective_type() == "simple" {
            return Err(
                "ospf_auth type = \"simple\" is not valid for OSPFv3 (RFC 5340 section A.3.1 \
                 removed the auth_data field from the header); use type = \"crypto\" \
                 (RFC 7166 authentication trailer) for v3 cryptographic authentication"
                    .into(),
            );
        }
        match self.ospf_auth.effective_type() {
            "simple" => {
                if self.ospf_auth.password.is_none() {
                    return Err("ospf_auth type = \"simple\" requires a 'password' key \
                     (RFC 2328 section D.2 - set password = \"\" for an all-zero credential)"
                        .into());
                }
                // RFC 2328 section D.2: the password is exactly 8 bytes on the
                // wire. A longer secret is silently truncated by
                // `SimplePassword::new`; surface a warning so the
                // operator notices. The warning counts bytes only -
                // the password itself never reaches a log, a reload
                // receipt or a `config check` output.
                if let Some(p) = self.ospf_auth.password.as_deref() {
                    if p.len() > 8 {
                        self.warnings.push(format!(
                            "ospf.auth password is {} bytes but RFC 2328 section D.2 truncates to 8 - the wire carries the first 8 bytes",
                            p.len()
                        ));
                    }
                }
            }
            "crypto" => {
                // RFC 2328 section D.3.1: Key ID is the 1-byte identifier the
                // receiver uses to look up the secret. Missing key_id
                // is almost certainly a typo; fail closed.
                if self.ospf_auth.key_id.is_none() {
                    return Err(
                        "ospf_auth type = \"crypto\" requires a 'key_id' key (RFC 2328 section D.3.1, \
                         0..=255)"
                            .into(),
                    );
                }
                // RFC 2328 section D.3: the secret key. The hmac crate
                // zero-pads short keys; missing key is a typo.
                if self.ospf_auth.key.as_deref().is_none_or(str::is_empty) {
                    return Err(
                        "ospf_auth type = \"crypto\" requires a non-empty 'key' key \
                         (RFC 2328 section D.3 / RFC 5709 section 3.3 - the HMAC secret)"
                            .into(),
                    );
                }
                // The algorithm was already validated at parse time;
                // surface the resolved value so the operator sees
                // which digest is on the wire.
                let algo = self.ospf_auth.effective_algorithm();
                if algo != "hmac-sha256" {
                    self.warnings.push(format!(
                        "ospf.auth algorithm '{algo}': RFC 5709 section 2.2 recommends HMAC-SHA-256; \
                         SHA-1 is supported for legacy interop but should not be used on \
                         new deployments"
                    ));
                }
                // `password` is ignored under crypto - surface a
                // warning if the operator set both so the stale line
                // does not stay silently accepted.
                if self.ospf_auth.password.is_some() {
                    self.warnings.push(
                        "ospf.auth 'password' is ignored when type = \"crypto\" (use 'key' instead)"
                            .into(),
                    );
                }
            }
            _ => {}
        }
        Ok(())
    }

    /// Validate and complete the LDP configuration (only meaningful
    /// with `--protocol ldp`; other protocols get a warning when LDP
    /// tables are present). Fail-closed rules: named interfaces,
    /// addressed targeted peers, valid bind prefixes and labels
    /// (16..=1048575 per RFC 3032 - 0..=15 are reserved), KeepAlive
    /// Time non-zero (section 3.5.3), and at least one discovery source
    /// (interface or targeted peer) when the mode runs.
    fn finalize_ldp(&mut self) -> Result<(), String> {
        // RFC 2385 section 2/section 3: the MD5 password is 1..=80 bytes, and
        // the kernel `TCP_MD5SIG` key refuses anything longer. Validate at
        // config time so every frontend (startup, reload, `config check`)
        // reports one message instead of the daemon failing at listener arming.
        // The message never echoes the key - it is a secret, and it reaches the
        // startup log and the reload receipt.
        if let Some(k) = &self.ldp_md5_key {
            if k.is_empty() || k.len() > lr_osroute::tcp_auth::MAX_KEY_LEN {
                return Err(format!(
                    "ldp md5_key: passwords are 1..={} bytes (RFC 2385 section 3; got {})",
                    lr_osroute::tcp_auth::MAX_KEY_LEN,
                    k.len()
                ));
            }
        }
        if self.ldp_interfaces.is_empty()
            && self.ldp_targeted.is_empty()
            && self.ldp_binds.is_empty()
            && self.ldp_transport.is_none()
            && !self.runs_protocol("ldp")
        {
            return Ok(());
        }
        if !self.runs_protocol("ldp") {
            self.warnings.push(format!(
                "LDP tables present but the protocol set is '{}' (ignored)",
                self.protocol
            ));
            return Ok(());
        }
        for iface in &self.ldp_interfaces {
            if iface.name.as_deref().is_none_or(str::is_empty) {
                return Err("ldp interface without 'name'".to_string());
            }
        }
        for peer in &self.ldp_targeted {
            let spec = peer.address.as_deref().unwrap_or_default();
            if spec.is_empty() {
                return Err("ldp targeted without 'address'".to_string());
            }
            // RFC 7552 section 5.2: link-local addresses MUST NOT be used as
            // targeted-Hello source or destination. Reject them at
            // parse time (fail closed) instead of discovering the
            // problem on the wire.
            if let Some((lr_core::addr::IpAddr::V6(octets), _)) = parse_targeted_spec(spec) {
                if (u16::from_be_bytes([octets[0], octets[1]]) & 0xffc0) == 0xfe80 {
                    return Err(format!(
                        "ldp targeted {spec}: link-local addresses must not be \
                         used for targeted discovery (RFC 7552 section 5.2)"
                    ));
                }
            }
        }
        for bind in &self.ldp_binds {
            let Some(p) = bind.prefix.as_deref() else {
                return Err("ldp bind without 'prefix'".to_string());
            };
            if p.parse::<lr_core::addr::Prefix>().is_err() {
                return Err(format!("ldp bind: invalid prefix '{p}'"));
            }
        }
        let mut seen_prefixes = std::collections::BTreeSet::new();
        for bind in &self.ldp_binds {
            let p = bind.prefix.as_deref().unwrap_or_default();
            if !seen_prefixes.insert(p.to_string()) {
                return Err(format!("ldp bind: prefix {p} bound twice"));
            }
        }
        // Label allocation: an explicit label must sit in the
        // platform-writable range (16..=1048575 per RFC 3032 section 1.2 -
        // 0..=15 are reserved; 0 in the config means "allocate"). Auto
        // labels hand out the first free value inside the configured
        // range ([ldp] label_min..=label_max), skipping explicit ones.
        if self.ldp_label_min < 16
            || self.ldp_label_min > 1048575
            || self.ldp_label_max < 16
            || self.ldp_label_max > 1048575
            || self.ldp_label_min > self.ldp_label_max
        {
            return Err(format!(
                "ldp label range {}..={} is invalid (both bounds must be \
                 16..=1048575 and min <= max, RFC 3032 section 1.2)",
                self.ldp_label_min, self.ldp_label_max
            ));
        }
        let mut next_auto = self.ldp_label_min;
        for idx in 0..self.ldp_binds.len() {
            if self.ldp_binds[idx].label == 0 {
                while self.ldp_binds.iter().any(|b| b.label == next_auto) {
                    next_auto += 1;
                }
                if next_auto > self.ldp_label_max {
                    return Err(format!(
                        "ldp automatic label allocation exhausted the range \
                         {}..={} - add explicit labels or widen it",
                        self.ldp_label_min, self.ldp_label_max
                    ));
                }
                self.ldp_binds[idx].label = next_auto;
            } else if self.ldp_binds[idx].label > 1048575 {
                return Err(format!(
                    "ldp bind: label {} out of range (16..=1048575, RFC 3032)",
                    self.ldp_binds[idx].label
                ));
            } else if self.ldp_binds[idx].label < 16 {
                return Err(format!(
                    "ldp bind: label {} is reserved (RFC 3032 section 1.2: 0..=15)",
                    self.ldp_binds[idx].label
                ));
            }
        }
        if self.ldp_keepalive_time == 0 {
            return Err("ldp keepalive_time must be non-zero (RFC 5036 section 3.5.3)".to_string());
        }
        if self.ldp_link_hold == 0 || self.ldp_targeted_hold == 0 {
            return Err("ldp hold times must be non-zero (RFC 5036 section 3.5.2.1)".to_string());
        }
        if self.ldp_interfaces.is_empty() && self.ldp_targeted.is_empty() {
            return Err(
                "--protocol ldp needs at least one discovery source: an interface \
                 (--ldp-interface / ldp interface blocks) or a targeted peer \
                 (--ldp-targeted / ldp targeted blocks)"
                    .to_string(),
            );
        }
        Ok(())
    }

    /// Effective peer AS for `peer` (per-peer value or the global).
    pub fn effective_peer_as(&self, peer: &PeerSpec) -> u32 {
        if peer.peer_as != 0 {
            peer.peer_as
        } else {
            self.peer_as
        }
    }

    /// The per-peer daemon gates the BGP engine runs at startup and
    /// the reload validation pass re-runs against a fresh
    /// configuration: an explicit peer needs a `remote` or an
    /// `address` to reach (or be reached at), every peer needs a peer
    /// AS (per-peer or the global), and an inbound peer needs a
    /// listener. `config check` runs the same pair so a file that
    /// passes the check is one the daemon accepts - the spelling of
    /// each message is shared verbatim by all three callers.
    pub fn validate_peer_startup_gates(&self) -> Result<(), String> {
        for spec in &self.peers {
            if self.explicit_peers && !spec.is_outbound() && !spec.is_inbound() {
                return Err(format!(
                    "peer {}: 'remote' or 'address' is required",
                    spec.label()
                ));
            }
            if self.effective_peer_as(spec) == 0 {
                return Err(format!(
                    "peer {}: no peer AS configured (set peer_as or the global --peer-as)",
                    spec.label()
                ));
            }
            if spec.is_inbound() && self.listen_addrs.is_empty() {
                return Err(format!(
                    "peer {}: inbound peers require --listen",
                    spec.label()
                ));
            }
        }
        Ok(())
    }

    /// BFD fast-fail resolved for one peer (per-peer override of the
    /// `[bgp]` / `--bfd` global).
    pub fn effective_bfd(&self, peer: &PeerSpec) -> bool {
        peer.bfd.unwrap_or(self.bfd_enabled)
    }

    /// BFD mode resolved for one peer.
    pub fn effective_bfd_multihop(&self, peer: &PeerSpec) -> bool {
        peer.bfd_multihop.unwrap_or(self.bfd_multihop)
    }

    /// RFC 9234 section 3.1 policy role resolved for one peer (per-peer
    /// override of the `[bgp]` / `--exchange-plane-policy-role`
    /// global). Returns the canonical lowercase vocabulary word
    /// ("provider" / "customer" / "rs" / "rs-client" / "peer" /
    /// "unset") the daemon stamps into the exchange-plane
    /// policy-intent record for the peer.
    ///
    /// Gated on `test` or the `exchange-plane` feature: the helper
    /// only has live callers under the feature (the
    /// `wire_exchange_plane` path), and the `test` arm keeps the
    /// unit tests in this file compiled without forcing the
    /// exchange-plane feature on.
    #[cfg(any(test, feature = "exchange-plane"))]
    pub fn effective_exchange_plane_policy_role<'a>(&'a self, peer: &'a PeerSpec) -> &'a str {
        peer.exchange_plane_policy_role
            .as_deref()
            .unwrap_or(&self.exchange_plane_policy_role)
    }
}

/// Area IDs render as dotted quads when they look like one (BIRD/FRR
/// habit); plain small integers stay integers.
pub(crate) fn area_label(id: u32) -> String {
    std::net::Ipv4Addr::from(id).to_string()
}

/// The `mp_families` name table - the single source of truth the
/// session-family builder (`peer_effective_families`) and the
/// config-time validation ([`DaemonConfig::finalize_mp_families`])
/// both read. Recognised names: `ipv4-unicast`, `ipv6-unicast`,
/// `ipv4-labeled-unicast` and `ipv6-labeled-unicast` (RFC 8277), and
/// `bgp-ls` (RFC 7752, AFI 16388 / SAFI 71). A name that is not in
/// the table is a configuration error, not a silently skipped
/// family.
pub(crate) fn mp_family_from_name(name: &str) -> Option<lr_core::nlri::NlriFamily> {
    use lr_core::nlri::NlriFamily;
    match name {
        "ipv4-unicast" => Some(NlriFamily::IPV4_UNICAST),
        "ipv6-unicast" => Some(NlriFamily::IPV6_UNICAST),
        "ipv4-labeled-unicast" => Some(NlriFamily::IPV4_LABELED_UNICAST),
        "ipv6-labeled-unicast" => Some(NlriFamily::IPV6_LABELED_UNICAST),
        "bgp-ls" => Some(NlriFamily::BGP_LS),
        _ => None,
    }
}

/// Fill unset fields of `over` from `base` (per-peer key wins).
fn merge_spec(over: &mut PeerSpec, base: &PeerSpec) {
    fn opt<T: Clone>(dst: &mut Option<T>, src: &Option<T>) {
        if dst.is_none() {
            *dst = src.clone();
        }
    }
    opt(&mut over.name, &base.name);
    opt(&mut over.remote, &base.remote);
    opt(&mut over.address, &base.address);
    if over.peer_as == 0 {
        over.peer_as = base.peer_as;
    }
    opt(&mut over.import, &base.import);
    opt(&mut over.export, &base.export);
    opt(&mut over.import_filter, &base.import_filter);
    opt(&mut over.export_filter, &base.export_filter);
    opt(&mut over.hold_time, &base.hold_time);
    // RFC 4271 section 9.2.1.1 pacing: a template's `mrai_ms` inherits like
    // every other per-peer knob - the template is the place an
    // operator centralises a per-neighbour posture, and a peer
    // extending it without its own key silently fell back to the
    // global or built-in default instead.
    opt(&mut over.mrai_ms, &base.mrai_ms);
    opt(&mut over.gr_restart_time, &base.gr_restart_time);
    opt(&mut over.llgr_stale_time, &base.llgr_stale_time);
    opt(&mut over.llgr_max_stale_time, &base.llgr_max_stale_time);
    opt(&mut over.local_address, &base.local_address);
    opt(&mut over.local_address_v6, &base.local_address_v6);
    opt(&mut over.next_hop_self, &base.next_hop_self);
    opt(&mut over.next_hop_self_force, &base.next_hop_self_force);
    opt(&mut over.next_hop_preserve, &base.next_hop_preserve);
    opt(&mut over.md5_key, &base.md5_key);
    if over.tcp_ao_keys.is_none() {
        over.tcp_ao_keys = base.tcp_ao_keys.clone();
    }
    opt(&mut over.tcp_ao_algorithm, &base.tcp_ao_algorithm);
    if over.tcp_ao_maclen.is_none() {
        over.tcp_ao_maclen = base.tcp_ao_maclen;
    }
    if over.add_path.is_none() {
        over.add_path = base.add_path;
    }
    if over.add_path_max_paths.is_none() {
        over.add_path_max_paths = base.add_path_max_paths;
    }
    if over.mp_families.is_none() {
        over.mp_families = base.mp_families.clone();
    }
    if over.extended_next_hop.is_none() {
        over.extended_next_hop = base.extended_next_hop;
    }
    if over.gtsm_hops.is_none() {
        over.gtsm_hops = base.gtsm_hops;
    }
    if over.max_prefixes.is_none() {
        over.max_prefixes = base.max_prefixes;
    }
    opt(&mut over.max_prefix_action, &base.max_prefix_action);
    if over.max_prefix_threshold.is_none() {
        over.max_prefix_threshold = base.max_prefix_threshold;
    }
    if over.max_prefix_restart_time.is_none() {
        over.max_prefix_restart_time = base.max_prefix_restart_time;
    }
    if over.bfd.is_none() {
        over.bfd = base.bfd;
    }
    if over.bfd_multihop.is_none() {
        over.bfd_multihop = base.bfd_multihop;
    }
    if over.default_ipv4_unicast.is_none() {
        over.default_ipv4_unicast = base.default_ipv4_unicast;
    }
    if over.allow_local_as.is_none() {
        over.allow_local_as = base.allow_local_as;
    }
    if over.soft_reconfig_inbound.is_none() {
        over.soft_reconfig_inbound = base.soft_reconfig_inbound;
    }
    if over.exchange_plane.is_none() {
        over.exchange_plane = base.exchange_plane;
    }
    opt(
        &mut over.exchange_plane_policy_role,
        &base.exchange_plane_policy_role,
    );
    // The capability block (issue #101): every per-peer capability
    // override inherits from the template the same way the
    // transport/policy fields above do - a template carrying
    // capability knobs is the point of naming it.
    opt(&mut over.extended_message, &base.extended_message);
    opt(&mut over.bgp_role, &base.bgp_role);
    opt(&mut over.fqdn, &base.fqdn);
    opt(&mut over.bfd_strict_mode, &base.bfd_strict_mode);
    opt(&mut over.software_version, &base.software_version);
    opt(
        &mut over.software_version_encoding,
        &base.software_version_encoding,
    );
    opt(&mut over.paths_limit, &base.paths_limit);
    opt(&mut over.paths_limit_action, &base.paths_limit_action);
    opt(
        &mut over.paths_limit_cease_subcode,
        &base.paths_limit_cease_subcode,
    );
    opt(&mut over.link_local_next_hop, &base.link_local_next_hop);
    opt(&mut over.orf, &base.orf);
    opt(&mut over.orf_entries, &base.orf_entries);
    // The three administrative/toggle keys inherit the same way -
    // a template marking a peer as an RR client, shutting it down,
    // or exempting it from graceful shutdown is the point of putting
    // the key on the template; silently dropping it changed the
    // rendered peer back to the global default.
    opt(&mut over.shutdown, &base.shutdown);
    opt(
        &mut over.route_reflector_client,
        &base.route_reflector_client,
    );
    opt(&mut over.graceful_shutdown, &base.graceful_shutdown);
}

/// Parse a boolean configuration value, failing closed on a spelling
/// the schema does not name: `true | false | 1 | 0 | yes | no | on |
/// off`. The lenient predecessor mapped every unrecognized spelling to
/// `false`, so a typo (`graceful_shutdown = "flase"`) silently turned
/// the feature off instead of failing the load - the opposite of the
/// fail-closed posture every other key family in this file documents.
fn parse_bool_key(key: &str, value: &str) -> Result<bool, String> {
    match value {
        "true" | "1" | "yes" | "on" => Ok(true),
        "false" | "0" | "no" | "off" => Ok(false),
        other => Err(format!(
            "bad {key} '{other}' (expected true | false | 1 | 0 | yes | no | on | off)"
        )),
    }
}

/// [`parse_bool_key`] with the source line the dispatcher reports
/// (`apply_config_key` inlines its line prefix; the sub-schema
/// helpers produce bare errors their caller prefixes).
fn parse_bool_line(key: &str, value: &str, lineno: usize) -> Result<bool, String> {
    parse_bool_key(key, value).map_err(|e| format!("line {}: {e}", lineno + 1))
}

/// The largest millisecond value that survives the ms->us conversion
/// into the RFC 5880 section 4.1 u32-microsecond wire field.
pub(crate) const BFD_INTERVAL_MS_MAX: u32 = 4_294_967;

/// Reject a BFD timer a u32-microsecond wire field cannot carry.
/// A `lineno` of 0 means the value came from the command line, whose
/// diagnostics do not carry a line number.
fn check_bfd_interval_ms(key: &str, ms: u32, lineno: usize) -> Result<(), String> {
    if ms > BFD_INTERVAL_MS_MAX {
        let at = if lineno == 0 {
            String::new()
        } else {
            format!("line {}: ", lineno + 1)
        };
        return Err(format!(
            "{at}bad {key} '{ms}' (0..={BFD_INTERVAL_MS_MAX} milliseconds; \
             RFC 5880 encodes the interval as a u32-microsecond field)"
        ));
    }
    Ok(())
}

/// The largest RFC 4271 section 9.2.1.1 Minimum Route Advertisement Interval
/// the daemon accepts, in milliseconds: FRR caps its
/// `neighbor PEER advertisement-interval` at 600 seconds, and an
/// interval beyond that has no operational meaning while hiding
/// unit-confusion typos (`mrai_ms 300` read as seconds).
pub(crate) const MRAI_MS_MAX: u64 = 600_000;

/// Parse an `mrai_ms` configuration value, failing closed on a typo and
/// rejecting the out-of-range values FRR's knob also refuses: `0`
/// disables the pacing (the posture FRR ships), and the ceiling keeps
/// a unit-confused value from silently pacing for hours.
fn parse_mrai_ms(key: &str, value: &str) -> Result<u64, String> {
    let ms: u64 = value
        .parse()
        .map_err(|_| format!("bad {key} '{value}' (expected milliseconds)"))?;
    if ms > MRAI_MS_MAX {
        return Err(format!(
            "bad {key} '{ms}' (0..={MRAI_MS_MAX} milliseconds; FRR caps its \
             advertisement-interval at 600 seconds)"
        ));
    }
    Ok(ms)
}

/// Parse a numeric configuration value, failing closed on a typo: the
/// silent `unwrap_or(default)` predecessor turned `hold_time = "9O"`
/// into 90 without a word, and a typo'd `max_prefixes` into *no limit
/// at all*.
fn parse_num_line<T: std::str::FromStr>(
    key: &str,
    value: &str,
    lineno: usize,
) -> Result<T, String> {
    value.parse().map_err(|_| {
        format!(
            "line {}: bad {key} '{value}' (expected an integer)",
            lineno + 1
        )
    })
}

/// [`parse_num_line`] without the source line: the bare-error form
/// the sub-schema helpers (the route-map key table) produce for their
/// caller to prefix.
fn parse_num_key<T: std::str::FromStr>(key: &str, value: &str) -> Result<T, String> {
    value
        .parse()
        .map_err(|_| format!("bad {key} '{value}' (expected an integer)"))
}

/// Process `\\`, `\"`, `\n`, `\t`, `\r` escapes in a string value.
/// Used by the filter DSL `body` field (which carries a multi-line
/// DSL program with embedded `\"` for the DSL's own string literals,
/// e.g. `if proto == \"bgp\"`). The caller has already stripped the
/// outer `"` quotes via `trim_matches('"')` - this function only
/// walks the interior, replacing escape sequences. The inverse of
/// [`unescape_string`]: escape a raw string into the string channel
/// the shared key dispatch receives filter bodies through. The
/// native `.lr` DSL (config_dsl) captures filter bodies verbatim
/// between braces and hands them to `apply_config_key` through this
/// escape, so `escape then unescape` is the identity and both frontends
/// store byte-identical bodies.
pub(crate) fn escape_string(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    for c in value.chars() {
        match c {
            '\\' => out.push_str("\\\\"),
            '"' => out.push_str("\\\""),
            '\n' => out.push_str("\\n"),
            '\t' => out.push_str("\\t"),
            '\r' => out.push_str("\\r"),
            other => out.push(other),
        }
    }
    out
}

fn unescape_string(value: &str) -> String {
    let mut out = String::with_capacity(value.len());
    let mut chars = value.chars();
    while let Some(c) = chars.next() {
        if c == '\\' {
            match chars.next() {
                Some('\\') => out.push('\\'),
                Some('"') => out.push('"'),
                Some('n') => out.push('\n'),
                Some('t') => out.push('\t'),
                Some('r') => out.push('\r'),
                Some(other) => {
                    // Unknown escape - preserve verbatim (forward
                    // compatibility).
                    out.push('\\');
                    out.push(other);
                }
                None => out.push('\\'),
            }
        } else {
            out.push(c);
        }
    }
    out
}

/// Split an array literal's inner text into element strings on the
/// commas that separate elements - not the commas inside a quoted
/// element. A flat `split(',')` cut through a quoted element: an
/// RFC 8277 labelled network whose label stack is comma-separated
/// inside the one element (`"10.0.0.0/8 100,200,3"`) parsed as
/// three elements (`"10.0.0.0/8 100"`, `"200"`, `"3"`), silently -
/// `config check` green, the extra entries failing only at
/// origination time. Quotes protect the separator inside one
/// element the same way they protect `#` in inline comments.
fn split_array_items(inner: &str) -> Vec<&str> {
    let mut items = Vec::new();
    let mut start = 0usize;
    let mut quote: Option<char> = None;
    for (i, c) in inner.char_indices() {
        match quote {
            Some(q) if c == q => quote = None,
            Some(_) => {}
            None => {
                if c == '"' || c == '\'' {
                    quote = Some(c);
                } else if c == ',' {
                    items.push(&inner[start..i]);
                    start = i + c.len_utf8();
                }
            }
        }
    }
    items.push(&inner[start..]);
    items
}

fn parse_str_array(value: &str) -> Vec<String> {
    let inner = value.trim_start_matches('[').trim_end_matches(']');
    split_array_items(inner)
        .into_iter()
        .map(|item| unquote_toml_value(item).to_string())
        .filter(|item| !item.is_empty())
        .collect()
}

/// Canonicalize the address literal inside an address-valued
/// configuration value: an IPv4-mapped IPv6 spelling
/// (`::ffff:a.b.c.d`) becomes the plain IPv4 address it carries
/// (RFC 4291 section 2.5.5.2). One address, one spelling - the two forms can
/// never become two peers, two listeners or a spurious reload diff,
/// and a peer spelled in the mapped form matches the plain-IPv4
/// source the kernel reports on a non-dual-stack listener.
///
/// Values that carry no address literal (hostnames, interface names)
/// and addresses that are already canonical pass through unchanged;
/// every other spelling (hex case, long forms) is also preserved
/// verbatim - only the mapped form rewrites. Brackets and ports are
/// kept; a `%zone` is dropped with the mapping (a zone is meaningless
/// on the IPv4 result) and preserved on every other value.
pub(crate) fn normalize_addr_value(value: &str) -> String {
    use lr_core::addr::IpAddr;
    // The host part of one literal, zone-stripped: the only input the
    // mapped-form rewrite ever applies to.
    fn rewrite(host: &str) -> Option<String> {
        IpAddr::from_str(host)
            .ok()
            .and_then(|ip| ip.to_ipv4_unmapped())
            .map(|v4| v4.to_string())
    }
    // Bracketed IPv6 form: `[v6]` or `[v6]:port`.
    if let Some(rest) = value.strip_prefix('[') {
        let Some((inner, tail)) = rest.split_once(']') else {
            return value.to_string();
        };
        let host = inner.split_once('%').map_or(inner, |(h, _)| h);
        return match rewrite(host) {
            Some(v4) => format!("[{v4}]{tail}"),
            None => value.to_string(),
        };
    }
    // A bare literal (IPv4, IPv6, optional `%zone`) - tried whole
    // first: an IPv6 literal's last colon belongs to the address.
    let host = value.split_once('%').map_or(value, |(h, _)| h);
    if let Some(v4) = rewrite(host) {
        return v4;
    }
    // `host:port` - only the host side can be an address literal; a
    // hostname with a port passes through.
    if let Some((h, port)) = value.rsplit_once(':') {
        let host = h.split_once('%').map_or(h, |(hh, _)| hh);
        if let Some(v4) = rewrite(host) {
            return format!("{v4}:{port}");
        }
    }
    value.to_string()
}

/// Parse the RFC 5082 GTSM key: a boolean spelling (`true` arms the
/// single-hop filter, `false` disables it) or a multihop hop count.
/// `0` and `255` are rejected - `Gtsm::multihop` asserts `1..=254`
/// (255 is the single-hop spelling, 0 is meaningless), and the
/// lenient predecessor mapped both straight into that panic.
fn parse_gtsm(key: &str, value: &str) -> Result<Option<u8>, String> {
    match value {
        "true" | "1" | "yes" | "on" => Ok(Some(1)),
        "false" | "no" | "off" => Ok(None),
        other => {
            let hops: u8 = other.parse().map_err(|_| {
                format!("bad {key} '{other}' (expected true | false or a hop count 1..=254)")
            })?;
            if hops == 0 || hops == 255 {
                return Err(format!(
                    "bad {key} '{other}' (a multihop hop count is 1..=254; use false to disable)"
                ));
            }
            Ok(Some(hops))
        }
    }
}

/// Validate an RFC 9234 section 3.1 policy-role vocabulary entry. Returns the
/// canonical lowercase spelling on success so a TOML value with stray
/// casing ("Provider", "RS-Client") round-trips to the same byte string
/// the C ABI's `ExchangePlaneConfig::policy_role` carries. The five
/// RFC 9234 roles plus "unset" (the explicit "no claim" form) are the
/// accepted set; any other string fails closed so an operator does
/// not silently advertise a typo'd role to a peer's import policy.
fn parse_exchange_plane_policy_role(value: &str) -> Result<String, String> {
    let canonical = value.trim().to_ascii_lowercase();
    match canonical.as_str() {
        "provider" | "customer" | "rs" | "rs-client" | "peer" | "unset" => Ok(canonical),
        _ => Err(format!(
            "bad exchange_plane_policy_role '{value}' (expected one of: \
             provider | customer | rs | rs-client | peer | unset)"
        )),
    }
}

/// Parse a BGP Role capability value (RFC 9234 section 3) for the
/// `[bgp] bgp_role` and `peer.bgp_role` keys. The accepted shapes
/// are:
///
/// - `"provider"` / `"customer"` / `"rs"` / `"rs-client"` / `"peer"`
///   -- the role, with the strict bit defaulting to `false`.
/// - `"provider strict"` / `"customer strict"` / etc. - the role
///   followed by the optional strict flag (FRR/BIRD extension).
///
/// Returns the `(role_string, strict)` pair; the role string is the
/// canonical lowercase spelling, which the daemon maps onto
/// [`lr_bgp::role::OtcRole`] at finalize time (the same vocabulary
/// `parse_exchange_plane_policy_role` accepts, so the operator's
/// role-typed fields share one spelling set).
fn parse_bgp_role_value(value: &str) -> Result<(String, bool), String> {
    let trimmed = value.trim();
    let (role_str, strict_str) = trimmed
        .split_once(char::is_whitespace)
        .unwrap_or((trimmed, ""));
    let canonical = role_str.to_ascii_lowercase();
    match canonical.as_str() {
        "provider" | "customer" | "rs" | "rs-client" | "peer" => {}
        _ => {
            return Err(format!(
                "bad bgp_role '{value}' (expected one of: provider | customer | rs | rs-client | peer, optionally followed by 'strict')"
            ));
        }
    }
    let strict = match strict_str.trim() {
        "" => false,
        "strict" => true,
        other => {
            return Err(format!(
                "bad bgp_role strict flag '{other}' (expected 'strict' or empty)"
            ));
        }
    };
    Ok((canonical, strict))
}

/// Parse a max-prefix enforcement action (BIRD `max prefix`, FRR
/// `maximum-prefix`) for the `[bgp] max_prefix_action`,
/// `peer.max_prefix_action` and `--max-prefix-action` surfaces:
/// `warn` only logs, `teardown` closes the session with the RFC 4486
/// section 3 Cease/1 NOTIFICATION, `restart` is teardown plus a
/// re-establishment cooldown. The parser is strict - a typo'd action
/// silently downgraded to `warn` would strip the protection the
/// operator asked for (FRR rejects an unknown action word the same
/// way).
fn parse_max_prefix_action(value: &str) -> Result<lr_bgp::MaxPrefixAction, String> {
    match value.trim() {
        "warn" => Ok(lr_bgp::MaxPrefixAction::Warn),
        "teardown" => Ok(lr_bgp::MaxPrefixAction::Teardown),
        "restart" => Ok(lr_bgp::MaxPrefixAction::Restart),
        other => Err(format!(
            "bad max_prefix_action '{other}' (expected 'warn', 'teardown' or 'restart')"
        )),
    }
}

/// Parse a Software Version capability encoding
/// (draft-abraitis-bgp-version-capability-18) for the `[bgp]
/// software_version_encoding` and `peer.software_version_encoding`
/// keys. `"latest"` follows draft-15 and later; `"draft-11"` emits
/// the older length-prefixed value. The parser is strict so a typo
/// does not silently select the wrong wire format.
fn parse_software_version_encoding(
    value: &str,
) -> Result<lr_bgp::capabilities_extra::SoftwareVersionEncoding, String> {
    value.trim().parse().map_err(|_| {
        format!("bad software_version_encoding '{value}' (expected 'latest' or 'draft-11')")
    })
}

/// Parse a PATHS-LIMIT capability value
/// (draft-ietf-idr-addpath-paths-limit-00) for the `[bgp]
/// paths_limit` and `peer.paths_limit` keys. The accepted shape is a
/// comma-separated list of `afi:safi:limit` triples (e.g.
/// `"1:1:16,2:1:32"`). Returns the parsed triples; an empty string
/// returns an empty vector (no advertisement).
fn parse_paths_limit(value: &str) -> Result<Vec<(u16, u8, u16)>, String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for triple in trimmed.split(',') {
        let triple = triple.trim();
        if triple.is_empty() {
            continue;
        }
        let parts: Vec<&str> = triple.split(':').collect();
        if parts.len() != 3 {
            return Err(format!(
                "bad paths_limit triple '{triple}' (expected 'afi:safi:limit')"
            ));
        }
        let afi: u16 = parts[0]
            .trim()
            .parse()
            .map_err(|_| format!("bad paths_limit afi '{}'", parts[0]))?;
        let safi: u8 = parts[1]
            .trim()
            .parse()
            .map_err(|_| format!("bad paths_limit safi '{}'", parts[1]))?;
        let limit: u16 = parts[2]
            .trim()
            .parse()
            .map_err(|_| format!("bad paths_limit value '{}'", parts[2]))?;
        out.push((afi, safi, limit));
    }
    Ok(out)
}

/// Parse a PATHS-LIMIT enforcement action
/// (draft-ietf-idr-addpath-paths-limit-00 section 4/section 5) for the `[bgp]
/// paths_limit_action` and `peer.paths_limit_action` keys.
/// `"discard"` (the default) drops excess Add-Path paths and keeps
/// the session - the graceful handling section 5 recommends; `"teardown"`
/// terminates the peering with the section 4 Cease NOTIFICATION. The parser
/// is strict so a typo does not silently select the graceful path
/// over the enforcement the operator asked for.
fn parse_paths_limit_action(value: &str) -> Result<lr_bgp::PathsLimitAction, String> {
    match value.trim() {
        "discard" => Ok(lr_bgp::PathsLimitAction::Discard),
        "teardown" => Ok(lr_bgp::PathsLimitAction::Teardown),
        other => Err(format!(
            "bad paths_limit_action '{other}' (expected 'discard' or 'teardown')"
        )),
    }
}

/// Parse the wire value for the "Maximum Number of Paths Reached" Cease subcode
/// (draft-ietf-idr-addpath-paths-limit-00 section 4/section 7.2) for the
/// `[bgp] paths_limit_cease_subcode` and `peer.paths_limit_cease_subcode` keys.
/// The IANA registration is still TBD, so the value is whatever both peers of a
/// session agreed on - an unsigned byte.
fn parse_paths_limit_cease_subcode(value: &str) -> Result<u8, String> {
    value
        .trim()
        .parse::<u8>()
        .map_err(|_| format!("bad paths_limit_cease_subcode '{value}' (expected 0..=255)"))
}

/// Parse an RFC 5291 section 3 ORF capability value for the `[bgp] orf` and
/// `peer.orf` keys. The accepted shape is a comma-separated list of
/// `afi:safi:type:mode` quadruples (e.g. `"1:1:64:both,2:1:64:receive"`).
/// `mode` is `receive`, `send`, or `both`; the wire values 1, 2, 3
/// are resolved by [`OrfEntrySpec::mode_value`] at finalize time.
fn parse_orf_entries(value: &str) -> Result<Vec<OrfEntrySpec>, String> {
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let mut out = Vec::new();
    for entry in trimmed.split(',') {
        let entry = entry.trim();
        if entry.is_empty() {
            continue;
        }
        let parts: Vec<&str> = entry.split(':').collect();
        if parts.len() != 4 {
            return Err(format!(
                "bad orf entry '{entry}' (expected 'afi:safi:type:mode')"
            ));
        }
        let afi: u16 = parts[0]
            .trim()
            .parse()
            .map_err(|_| format!("bad orf afi '{}'", parts[0]))?;
        let safi: u8 = parts[1]
            .trim()
            .parse()
            .map_err(|_| format!("bad orf safi '{}'", parts[1]))?;
        let orf_type: u8 = parts[2]
            .trim()
            .parse()
            .map_err(|_| format!("bad orf type '{}'", parts[2]))?;
        let mode = parts[3].trim().to_ascii_lowercase();
        match mode.as_str() {
            "receive" | "send" | "both" => {}
            _ => {
                return Err(format!(
                    "bad orf mode '{mode}' (expected receive | send | both)"
                ));
            }
        }
        out.push(OrfEntrySpec {
            afi,
            safi,
            orf_type,
            mode,
        });
    }
    Ok(out)
}

/// Parse the RFC 5292 section 3 Address Prefix ORF entries for the
/// `[bgp] orf_entries` and `peer.orf_entries` keys.
///
/// The accepted shape is a comma-separated list of whitespace-separated
/// entries:
///
/// ```text
/// afi:safi sequence permit|deny prefix minlen maxlen
/// ```
///
/// for example `"1:1 10 permit 10.0.0.0/16 0 24, 1:1 20 deny
/// 198.51.100.0/24 0 0"`. Whitespace (not `:`) separates the fields so
/// an IPv6 prefix such as `2001:db8::/32` parses without escaping.
/// `minlen` / `maxlen` are 0 when unspecified. Entries sharing an
/// AFI/SAFI are grouped into one ORF message for that family.
fn parse_orf_prefix_entries(
    value: &str,
) -> Result<Vec<(u16, u8, Vec<lr_bgp::message::AddressPrefixOrf>)>, String> {
    use lr_core::addr::Prefix;
    let trimmed = value.trim();
    if trimmed.is_empty() {
        return Ok(Vec::new());
    }
    let mut out: Vec<(u16, u8, Vec<lr_bgp::message::AddressPrefixOrf>)> = Vec::new();
    for entry in trimmed.split(',') {
        let entry = entry.trim();
        if entry.is_empty() {
            continue;
        }
        let parts: Vec<&str> = entry.split_whitespace().collect();
        if parts.len() != 6 {
            return Err(format!(
                "bad orf_entries entry '{entry}' (expected \
                 'afi:safi sequence permit|deny prefix minlen maxlen')"
            ));
        }
        let (afi, safi) = parts[0]
            .split_once(':')
            .ok_or_else(|| format!("bad orf_entries family '{}'", parts[0]))?;
        let afi: u16 = afi
            .parse()
            .map_err(|_| format!("bad orf_entries afi '{}'", parts[0]))?;
        let safi: u8 = safi
            .parse()
            .map_err(|_| format!("bad orf_entries safi '{}'", parts[0]))?;
        let sequence: u32 = parts[1]
            .parse()
            .map_err(|_| format!("bad orf_entries sequence '{}'", parts[1]))?;
        let permit = match parts[2].to_ascii_lowercase().as_str() {
            "permit" => true,
            "deny" => false,
            other => {
                return Err(format!(
                    "bad orf_entries match '{other}' (expected permit | deny)"
                ));
            }
        };
        let prefix: Prefix = parts[3]
            .parse()
            .map_err(|_| format!("bad orf_entries prefix '{}'", parts[3]))?;
        let min_len: u8 = parts[4]
            .parse()
            .map_err(|_| format!("bad orf_entries minlen '{}'", parts[4]))?;
        let max_len: u8 = parts[5]
            .parse()
            .map_err(|_| format!("bad orf_entries maxlen '{}'", parts[5]))?;
        let entry =
            lr_bgp::message::AddressPrefixOrf::add(sequence, permit, prefix, min_len, max_len);
        match out.iter_mut().find(|(a, s, _)| *a == afi && *s == safi) {
            Some((_, _, entries)) => entries.push(entry),
            None => out.push((afi, safi, vec![entry])),
        }
    }
    Ok(out)
}

/// Strip a `#`-to-end-of-line comment from a TOML line, respecting
/// both basic (`"..."`) and literal (`'...'`) string forms so a `#`
/// inside a quoted value is preserved (e.g. `md5_key = "a#b"` keeps
/// its hash, and `program = '.roas[] | "x#y";'` keeps the `#` inside
/// the inner string). TOML section "Comments" allows a comment after any
/// value; the subset parser previously accepted whole-line comments
/// only, which made `templates/daemon.toml` itself (e.g.
/// `entry = 20      # everything else stays internal`) unparseable.
fn strip_inline_comment(line: &str) -> &str {
    // Tracks the quote char currently open (`"` or `'`), or `None`
    // when not inside any string. A literal string (`'...'`) does
    // not process escapes, so `\'` inside it does NOT close the
    // string; a basic string (`"..."`) does, so `\"` inside it is
    // an escaped quote, not a string terminator.
    let mut quote: Option<char> = None;
    let mut escaped = false;
    for (idx, ch) in line.char_indices() {
        if escaped {
            escaped = false;
            continue;
        }
        match (ch, quote) {
            (c, Some(q)) if c == q => {
                // Closing quote of the open string.
                quote = None;
            }
            ('\\', Some('"')) => {
                // Escape inside a basic string only; literal
                // strings do not process backslash escapes.
                escaped = true;
            }
            ('"' | '\'', None) => {
                quote = Some(ch);
            }
            ('#', None) => return &line[..idx],
            _ => {}
        }
    }
    line
}

/// Strip one pair of surrounding quotes from a TOML scalar value.
///
/// Handles both basic strings (`"..."`) and literal strings (`'...'`)
/// per TOML section "Strings". A value without surrounding quotes is returned
/// unchanged (bare values like `true` and `123` are accepted by the
/// subset parser). Unlike `str::trim_matches('"')`, this strips at
/// most one matching pair, so a value like `"hello\"world"` is correctly
/// stripped to `hello\"world`, not `hello\` - and a literal string
/// `'.roas[] | "roa \(.prefix);"'` is stripped to the inner
/// `.roas[] | "roa \(.prefix);"` verbatim.
///
/// The caller is still responsible for unescaping basic-string escapes
/// (`\"`, `\\`, `\n`, ...) on the returned interior; that step happens
/// only for fields whose values carry string escapes (filter DSL
/// bodies and the like), via [`unescape_string`].
fn unquote_toml_value(value: &str) -> &str {
    let value = value.trim();
    let bytes = value.as_bytes();
    if bytes.len() >= 2
        && bytes[0] == bytes[bytes.len() - 1]
        && (bytes[0] == b'"' || bytes[0] == b'\'')
    {
        return &value[1..value.len() - 1];
    }
    value
}

/// Minimal TOML subset parser: `key = value` lines, `[section]` headers,
/// `[[peer]]` array-of-table sections, `#` comments, and quoted strings.
/// Sufficient for the daemon's config schema (see `templates/daemon.toml`).
///
/// **Migration reader only.** The native `.lr` DSL
/// (`crate::config_dsl`) is the only loadable authoring surface; a TOML
/// config reaching a load path is refused with
/// `crate::compat::TOML_LOAD_REMOVAL_ERROR`. This parser exists for the
/// one-way `lr-daemon config to-dsl daemon.toml > daemon.lr` converter
/// and the YANG renderer that shares its reader.
pub(crate) fn parse_toml_subset(text: &str, cfg: &mut DaemonConfig) -> Result<(), String> {
    let mut section = String::new();
    for (lineno, raw) in text.lines().enumerate() {
        // Inline comments are stripped before anything else, quoted
        // strings excepted - `md5_key = "a#b"` keeps its hash while
        // `entry = 20 # comment` loses the comment (both shapes appear
        // in templates/daemon.toml).
        let line = strip_inline_comment(raw.trim()).trim();
        if line.is_empty() || line.starts_with('#') {
            continue;
        }
        // Array-of-tables: `[[peer]]` starts a new peer entry; the
        // policy tables accumulate into their spec vectors.
        if line.starts_with("[[") && line.ends_with("]]") {
            let name = line[2..line.len() - 2].trim();
            match name {
                "peer" => {
                    cfg.peers.push(PeerSpec::default());
                    cfg.explicit_peers = true;
                    section = "peer".to_string();
                }
                "prefix-list" => {
                    cfg.prefix_lists.push(PrefixListSpec::default());
                    section = "prefix-list".to_string();
                }
                "as-path-list" => {
                    cfg.as_path_lists.push(AsPathListSpec::default());
                    section = "as-path-list".to_string();
                }
                "community-list" => {
                    cfg.community_lists.push(CommunityListSpec::default());
                    section = "community-list".to_string();
                }
                "route-map" => {
                    cfg.route_maps.push(RouteMapSpec::default());
                    section = "route-map".to_string();
                }
                "ospf.area" => {
                    cfg.ospf_areas.push(OspfAreaSpec::default());
                    section = "ospf.area".to_string();
                }
                "ospf.interface" => {
                    cfg.ospf_interfaces.push(OspfIfSpec::default());
                    section = "ospf.interface".to_string();
                }
                "ospf.prefix_sid" => {
                    cfg.ospf_prefix_sids.push(OspfPrefixSidSpec::default());
                    section = "ospf.prefix_sid".to_string();
                }
                "ospf.mapping_server" => {
                    cfg.ospf_mapping_servers
                        .push(OspfMappingServerSpec::default());
                    section = "ospf.mapping_server".to_string();
                }
                "ospf.srv6_locator" => {
                    cfg.ospf_srv6_locators.push(OspfSrv6LocatorSpec::default());
                    section = "ospf.srv6_locator".to_string();
                }
                "ospf.auth" => {
                    // Single-table block (only one auth strategy per
                    // OSPFv2 daemon - RFC 2328 section D keys the auth by the
                    // area, but the daemon runs one area config; per-
                    // area auth is a follow-up).
                    section = "ospf.auth".to_string();
                }
                "babel.key" => {
                    cfg.babel_keys.push(BabelKeySpec::default());
                    section = "babel.key".to_string();
                }
                "babel.interface" => {
                    cfg.babel_interfaces.push(BabelInterfaceSpec::default());
                    section = "babel.interface".to_string();
                }
                "static.route" => {
                    cfg.static_routes.push(StaticRouteSpec::default());
                    section = "static.route".to_string();
                }
                "roa" => {
                    cfg.roas.push(RoaSpec::default());
                    section = "roa".to_string();
                }
                "bgp.roa_source" => {
                    cfg.roa_sources
                        .push(crate::daemon_roa_loader::RoaSourceSpec {
                            path: None,
                            url: None,
                            format: None,
                            interval: None,
                            user_agent: None,
                            program: None,
                            program_file: None,
                        });
                    section = "bgp.roa_source".to_string();
                }
                "filter" => {
                    cfg.filters.push(FilterSpec::default());
                    section = "filter".to_string();
                }
                "filter_function" => {
                    cfg.filter_functions.push(FilterFunctionSpec::default());
                    section = "filter_function".to_string();
                }
                "redistribute" => {
                    cfg.redistributes.push(RedistributeSpec::default());
                    section = "redistribute".to_string();
                }
                "aggregate" => {
                    cfg.aggregates.push(AggregateSpec::default());
                    section = "aggregate".to_string();
                }
                "bgp.network_route_map" => {
                    cfg.network_route_maps.push(NetworkRouteMapSpec::default());
                    section = "bgp.network_route_map".to_string();
                }
                "ldp.interface" => {
                    cfg.ldp_interfaces.push(LdpIfSpec::default());
                    section = "ldp.interface".to_string();
                }
                "ldp.targeted" => {
                    cfg.ldp_targeted.push(LdpTargetedSpec::default());
                    section = "ldp.targeted".to_string();
                }
                "ldp.bind" => {
                    cfg.ldp_binds.push(LdpBindSpec::default());
                    section = "ldp.bind".to_string();
                }
                _ => {
                    // Unknown array table: tolerate (forward compatibility),
                    // but leave peer context so keys do not leak into one.
                    cfg.warnings.push(format!(
                        "line {}: unknown table [[{}]] (ignored)",
                        lineno + 1,
                        name
                    ));
                    section = format!("unknown-array.{name}");
                }
            }
            continue;
        }
        if line.starts_with('[') && line.ends_with(']') {
            section = line[1..line.len() - 1].trim().to_string();
            // [peer-template.<name>] - reusable peer defaults. Keys use
            // the [[peer]] schema; unknown keys are hard errors.
            if let Some(name) = section.strip_prefix("peer-template.") {
                if name.is_empty() || name.contains('.') {
                    return Err(format!(
                        "line {}: bad template section [{}]",
                        lineno + 1,
                        section
                    ));
                }
                cfg.peer_templates.entry(name.to_string()).or_default();
            } else if section != "bgp"
                && section != "ospf"
                && section != "babel"
                && section != "ldp"
                && section != "damping"
                && section != "bgp.rpki"
                && section != "bgp.roa_source"
                && section != "bgp.peer_health"
                && section != "bgp_ls"
                && section != "logging"
                && section != "safety"
                && section != "kernel"
                && section != "shutdown"
                && section != "ospf.auth"
                && !section.starts_with("unknown-array.")
            {
                cfg.warnings.push(format!(
                    "line {}: unknown section [{}] (ignored)",
                    lineno + 1,
                    section
                ));
            }
            continue;
        }
        let Some((key, value)) = line.split_once('=') else {
            return Err(format!("line {}: expected `key = value`", lineno + 1));
        };
        let key = key.trim();
        let value = unquote_toml_value(value);
        apply_config_key(cfg, &section, key, value, lineno)?;
    }
    Ok(())
}

/// Every key the root dispatch (`match full.as_str()` in
/// [`apply_config_key`]) accepts, in arm order. The unknown-key
/// warning suggests from this inventory; the lockstep test at the
/// bottom of `daemon_config_tests.rs` re-extracts the arm literals
/// from the source and fails when the two drift apart. The boolean
/// and enumeration value words that appear in the arms' validation
/// sub-matches are not keys and stay out.
const ROOT_SCHEMA_KEYS: &[&str] = &[
    "api_socket",
    "bgp.add_path",
    "bgp.add_path_max_paths",
    "bgp.allow_local_as",
    "bgp.always_compare_med",
    "bgp.bestpath_compare_routerid",
    "bgp.bfd",
    "bgp.bfd_min_rx_ms",
    "bgp.bfd_min_tx_ms",
    "bgp.bfd_multihop",
    "bgp.bfd_multiplier",
    "bgp.bfd_strict_mode",
    "bgp.bgp_role",
    "bgp.bmp_target",
    "bgp.compare_igp_metric",
    "bgp.count_confed_in_path_len",
    "bgp.default_ipv4_unicast",
    "bgp.domain_name",
    "bgp.ebgp_policy",
    "bgp.enforce_first_as",
    "bgp.exchange_plane",
    "bgp.exchange_plane_keys",
    "bgp.exchange_plane_policy_role",
    "bgp.extended_message",
    "bgp.extended_next_hop",
    "bgp.graceful_restart_state",
    "bgp.graceful_restart_time",
    "bgp.graceful_shutdown",
    "bgp.gtsm",
    "bgp.hold_time",
    "bgp.hostname",
    "bgp.install_kernel",
    "bgp.labeled_networks",
    "bgp.link_local_next_hop",
    "bgp.listen_addr",
    "bgp.llgr_max_stale_time",
    "bgp.llgr_stale_time",
    "bgp.local_address",
    "bgp.local_address_v6",
    "bgp.local_as",
    "bgp.max_prefix_action",
    "bgp.max_prefix_restart_time",
    "bgp.max_prefix_threshold",
    "bgp.max_prefixes",
    "bgp.md5_key",
    "bgp.missing_med_as_infinity",
    "bgp.mp_families",
    "bgp.mrai_ms",
    "bgp.networks",
    "bgp.next_hop_preserve",
    "bgp.next_hop_self",
    "bgp.next_hop_self_force",
    "bgp.orf",
    "bgp.orf_entries",
    "bgp.paths_limit",
    "bgp.paths_limit_action",
    "bgp.paths_limit_cease_subcode",
    "bgp.peer_addr",
    "bgp.peer_as",
    "bgp.prefer_externals",
    "bgp.prefer_next_hop_self",
    "bgp.roa_invalid_action",
    "bgp.roa_validate",
    "bgp.route_reflector_cluster_id",
    "bgp.router_id",
    "bgp.soft_reconfig_inbound",
    "bgp.software_version",
    "bgp.software_version_encoding",
    "bgp.tcp_ao_algorithm",
    "bgp.tcp_ao_keys",
    "bgp.tcp_ao_maclen",
    "group",
    "labeled_networks",
    "metrics_addr",
    "mrt_feed",
    "mrt_feed_cap",
    "networks",
    "protocol",
    "protocols",
    "roa_invalid_action",
    "roa_validate",
    "shutdown.drain_max_wait_secs",
    "shutdown.drain_rate_per_sec",
    "shutdown.mode",
    "user",
];

/// Every key the peer schema (`apply_peer_key`) accepts - the same
/// lockstep discipline as [`ROOT_SCHEMA_KEYS`].
const PEER_SCHEMA_KEYS: &[&str] = &[
    "add_path",
    "add_path_max_paths",
    "address",
    "allow_local_as",
    "bfd",
    "bfd_multihop",
    "bfd_strict_mode",
    "bgp_role",
    "default_ipv4_unicast",
    "domain_name",
    "exchange_plane",
    "exchange_plane_policy_role",
    "export",
    "export_filter",
    "extended_message",
    "extended_next_hop",
    "extends",
    "fqdn",
    "graceful_restart_time",
    "graceful_shutdown",
    "gtsm",
    "hold_time",
    "hostname",
    "import",
    "import_filter",
    "link_local_next_hop",
    "llgr_max_stale_time",
    "llgr_stale_time",
    "local_address",
    "local_address_v6",
    "max_prefix_action",
    "max_prefix_restart_time",
    "max_prefix_threshold",
    "max_prefixes",
    "md5_key",
    "mp_families",
    "mrai_ms",
    "name",
    "next_hop_preserve",
    "next_hop_self",
    "next_hop_self_force",
    "orf",
    "orf_entries",
    "paths_limit",
    "paths_limit_action",
    "paths_limit_cease_subcode",
    "peer_as",
    "remote",
    "route_reflector_client",
    "shutdown",
    "soft_reconfig_inbound",
    "software_version",
    "software_version_encoding",
    "tcp_ao_algorithm",
    "tcp_ao_keys",
    "tcp_ao_maclen",
];

/// Bounded edit distance between two ASCII key spellings: the classic
/// two-row Levenshtein table (insert, delete, substitute). The inputs
/// are schema keys and typos - short, ASCII, no allocation needed
/// beyond the scratch row.
fn edit_distance(a: &str, b: &str) -> usize {
    let a = a.as_bytes();
    let b = b.as_bytes();
    if a.is_empty() {
        return b.len();
    }
    if b.is_empty() {
        return a.len();
    }
    let mut prev: Vec<usize> = (0..=b.len()).collect();
    let mut cur = vec![0usize; b.len() + 1];
    for (i, &ca) in a.iter().enumerate() {
        cur[0] = i + 1;
        for (j, &cb) in b.iter().enumerate() {
            let cost = usize::from(ca != cb);
            cur[j + 1] = (prev[j + 1] + 1).min(cur[j] + 1).min(prev[j] + cost);
        }
        core::mem::swap(&mut prev, &mut cur);
    }
    prev[b.len()]
}

/// The schema key an unknown key most likely meant, or `None` when
/// nothing is close enough to guess. Two tiers, matching the shapes
/// real typos take: a near miss (edit distance at most 2 - a dropped
/// letter, a swapped pair) or a shared prefix of at least 5 characters
/// (the right family with the wrong suffix - the FRR spelling of an
/// implemented knob). Ranking prefers the longest shared prefix, then
/// the smallest distance, then the shorter key: a wrong suffix stays
/// inside its family (`bgp.maximum_paths` suggests `bgp.max_prefixes`,
/// not the edit-distance-neighbour `bgp.add_path`). A suggestion is
/// only ever a hint appended to the warning - a wrong guess costs
/// nothing, silence costs the operator a round trip to the reference.
fn did_you_mean<'a>(unknown: &str, candidates: &[&'a str]) -> Option<&'a str> {
    let mut best: Option<(usize, usize, &'a str)> = None;
    for &candidate in candidates {
        let shared = unknown
            .bytes()
            .zip(candidate.bytes())
            .take_while(|(a, b)| a == b)
            .count();
        let distance = edit_distance(unknown, candidate);
        let near_miss = distance <= 2;
        let same_family = shared >= 5;
        if !near_miss && !same_family {
            continue;
        }
        let better = match best {
            None => true,
            Some((best_shared, best_distance, best_key)) => {
                shared > best_shared
                    || (shared == best_shared
                        && (distance < best_distance
                            || (distance == best_distance && candidate.len() < best_key.len())))
            }
        };
        if better {
            best = Some((shared, distance, candidate));
        }
    }
    best.map(|(_, _, key)| key)
}

/// Apply one `key value` pair to `cfg` within `section` - the single
/// dispatch both configuration frontends drive: the TOML subset parser
/// calls it once per
/// `key = value` line, the native `.lr` DSL lowering once per
/// `key value;` statement. Sharing the dispatch is what makes the
/// two frontends unable to drift: the same fail-closed key schemas,
/// the same typo protection, the same IR.
///
/// `lineno` is the 0-based source line the pair came from (diagnostics
/// report `lineno + 1`, matching the TOML parser's convention).
pub(crate) fn apply_config_key(
    cfg: &mut DaemonConfig,
    section: &str,
    key: &str,
    value: &str,
    lineno: usize,
) -> Result<(), String> {
    if section == "peer" {
        let Some(peer) = cfg.peers.last_mut() else {
            return Err(format!("line {}: key outside a peer block", lineno + 1));
        };
        if !apply_peer_key(peer, key, value).map_err(|e| format!("line {}: {}", lineno + 1, e))? {
            cfg.warnings
                .push(match did_you_mean(key, PEER_SCHEMA_KEYS) {
                    Some(guess) => format!(
                        "line {}: unknown peer key '{}' (ignored) - did you mean '{}'?",
                        lineno + 1,
                        key,
                        guess
                    ),
                    None => format!("line {}: unknown peer key '{}' (ignored)", lineno + 1, key),
                });
        }
        return Ok(());
    }
    if let Some(name) = section.strip_prefix("peer-template.") {
        let Some(template) = cfg.peer_templates.get_mut(name) else {
            return Err(format!("line {}: unknown template", lineno + 1));
        };
        if !apply_peer_key(template, key, value)
            .map_err(|e| format!("line {}: {}", lineno + 1, e))?
        {
            return Err(format!(
                "line {}: unknown peer-template key '{}' (typo protection)",
                lineno + 1,
                key
            ));
        }
        return Ok(());
    }
    // Policy table sections have their own key schemas; unknown
    // keys inside them are hard errors (typo protection for
    // policy the operator expects to be in force - fail closed).
    if apply_policy_key(cfg, section, key, value)
        .map_err(|e| format!("line {}: {}", lineno + 1, e))?
    {
        return Ok(());
    }
    // Kernel FIB export policy: fail-closed. A typo here silently
    // changes which selected routes reach the FIB.
    if apply_kernel_key(cfg, section, key, value)
        .map_err(|e| format!("line {}: {}", lineno + 1, e))?
    {
        return Ok(());
    }
    // Babel tables and globals: protocol configuration is fail-closed -
    // an unknown key is a typo that could silently disable link
    // authentication or alter replay handling.
    if apply_babel_key(cfg, section, key, value)
        .map_err(|e| format!("line {}: {}", lineno + 1, e))?
    {
        return Ok(());
    }
    // ROA and filter tables: fail-closed like every other
    // protocol surface - a typo'd prefix or filter body silently
    // changes origin validation behaviour.
    if apply_roa_key(cfg, section, key, value).map_err(|e| format!("line {}: {}", lineno + 1, e))? {
        return Ok(());
    }
    if apply_roa_source_key(cfg, section, key, value)
        .map_err(|e| format!("line {}: {}", lineno + 1, e))?
    {
        return Ok(());
    }
    if apply_static_route_key(cfg, section, key, value)
        .map_err(|e| format!("line {}: {}", lineno + 1, e))?
    {
        return Ok(());
    }
    if apply_filter_key(cfg, section, key, value)
        .map_err(|e| format!("line {}: {}", lineno + 1, e))?
    {
        return Ok(());
    }
    // `[[filter_function]]` - reusable functions prepended to every
    // filter body. Same fail-closed posture as `[[filter]]`.
    if apply_filter_function_key(cfg, section, key, value)
        .map_err(|e| format!("line {}: {}", lineno + 1, e))?
    {
        return Ok(());
    }
    if apply_damping_key(cfg, section, key, value)
        .map_err(|e| format!("line {}: {}", lineno + 1, e))?
    {
        return Ok(());
    }
    if apply_peer_health_key(cfg, section, key, value)
        .map_err(|e| format!("line {}: {}", lineno + 1, e))?
    {
        return Ok(());
    }
    // Redistribution and aggregation tables:
    // fail-closed - a typo'd protocol name or prefix silently
    // changes which routes cross the pipe or get aggregated.
    if apply_redistribute_key(cfg, section, key, value)
        .map_err(|e| format!("line {}: {}", lineno + 1, e))?
    {
        return Ok(());
    }
    if apply_aggregate_key(cfg, section, key, value)
        .map_err(|e| format!("line {}: {}", lineno + 1, e))?
    {
        return Ok(());
    }
    // `[[bgp.network_route_map]]` (FRR `network PREFIX
    // route-map NAME` qualifier): fail-closed for the same reason as
    // the aggregate handler above - a typo'd `route_map` name would
    // silently drop the route-map at origination.
    if apply_network_route_map_key(cfg, section, key, value)
        .map_err(|e| format!("line {}: {}", lineno + 1, e))?
    {
        return Ok(());
    }
    // RPKI-RTR cache client (`[bgp.rpki]`): fail-closed - a typo'd
    // cache address or a mis-scaled interval silently changes
    // which ROA database the origin validation runs against.
    if apply_rpki_key(cfg, section, key, value)
        .map_err(|e| format!("line {}: {}", lineno + 1, e))?
    {
        return Ok(());
    }
    // OSPF tables and globals: protocol configuration is fail-closed -
    // an unknown key is a typo that could silently alter adjacency
    // behaviour (hello intervals, area types), so it is an error.
    if apply_ospf_key(cfg, section, key, value)
        .map_err(|e| format!("line {}: {}", lineno + 1, e))?
    {
        return Ok(());
    }
    // LDP tables and globals: same fail-closed posture - a typo'd
    // hold time or a mis-spelled bind silently changes discovery
    // or label origination.
    if apply_ldp_key(cfg, section, key, value).map_err(|e| format!("line {}: {}", lineno + 1, e))? {
        return Ok(());
    }
    // `[logging]` - fail-closed: a typo'd level or component name
    // would silently change which records reach the operator, so it
    // is a hard error. The finalise step (runtime conversion) runs
    // the same checks a second time so a CLI-only invocation that
    // bypasses the file parser still fails loudly on a bad value.
    if apply_logging_key(cfg, section, key, value)
        .map_err(|e| format!("line {}: {}", lineno + 1, e))?
    {
        return Ok(());
    }
    // `[safety]` - fail-closed like every other protocol surface:
    // a typo'd AS number or CIDR would silently change which routes
    // the safety net admits, so it is a hard error.
    if apply_safety_key(cfg, section, key, value)
        .map_err(|e| format!("line {}: {}", lineno + 1, e))?
    {
        return Ok(());
    }
    // `[bgp_ls]` - fail-closed like every other protocol surface:
    // a typo'd AS number or area ID would silently change which NLRIs
    // the projection emits, so it is a hard error.
    if apply_bgp_ls_key(cfg, section, key, value)
        .map_err(|e| format!("line {}: {}", lineno + 1, e))?
    {
        return Ok(());
    }
    let full = if section.is_empty() {
        key.to_string()
    } else {
        format!("{}.{}", section, key)
    };
    match full.as_str() {
        "bgp.local_as" => {
            cfg.local_as = value
                .parse()
                .map_err(|_| format!("line {}: bad local_as", lineno + 1))?
        }
        "bgp.peer_as" => {
            let parsed: u32 = value
                .parse()
                .map_err(|_| format!("line {}: bad peer_as", lineno + 1))?;
            // RFC 7607 reserves AS 0; the historical "unset" sentinel
            // read it back later as "no peer AS configured", which
            // hid the typo behind a message about a missing value.
            if parsed == 0 {
                return Err(format!(
                    "line {}: peer_as 0 is reserved (RFC 7607)",
                    lineno + 1
                ));
            }
            cfg.peer_as = parsed;
        }
        "bgp.router_id" => cfg.router_id = value.to_string(),
        "bgp.peer_addr" => cfg.peer_addr = Some(normalize_addr_value(value)),
        "bgp.listen_addr" => {
            let addr = normalize_addr_value(value);
            if !cfg.listen_addrs.contains(&addr) {
                cfg.listen_addrs.push(addr);
            }
        }
        "bgp.local_address" => cfg.local_address = Some(normalize_addr_value(value)),
        "bgp.hold_time" => {
            cfg.hold_time = parse_num_line("bgp.hold_time", value, lineno)?;
        }
        "bgp.mrai_ms" => {
            cfg.mrai_ms = Some(parse_mrai_ms("bgp.mrai_ms", value)?);
        }
        "bgp.graceful_restart_time" => {
            cfg.gr_restart_time = parse_num_line("bgp.graceful_restart_time", value, lineno)?;
        }
        "bgp.graceful_restart_state" => {
            cfg.gr_restart_state = parse_bool_line("bgp.graceful_restart_state", value, lineno)?;
        }
        "bgp.llgr_stale_time" => {
            cfg.llgr_stale_time = parse_num_line("bgp.llgr_stale_time", value, lineno)?;
        }
        "bgp.llgr_max_stale_time" => {
            cfg.llgr_max_stale_time = parse_num_line("bgp.llgr_max_stale_time", value, lineno)?;
        }
        "bgp.install_kernel" => {
            cfg.install_kernel = parse_bool_line("bgp.install_kernel", value, lineno)?
        }
        "bgp.add_path" => cfg.add_path = parse_bool_line("bgp.add_path", value, lineno)?,
        "bgp.add_path_max_paths" => {
            cfg.add_path_max_paths = parse_num_line("bgp.add_path_max_paths", value, lineno)?;
        }
        "bgp.extended_next_hop" => {
            cfg.extended_next_hop = parse_bool_line("bgp.extended_next_hop", value, lineno)?
        }
        "bgp.extended_message" => {
            cfg.extended_message = parse_bool_line("bgp.extended_message", value, lineno)?
        }
        "bgp.bgp_role" => {
            cfg.bgp_role = Some(parse_bgp_role_value(value)?);
        }
        "bgp.hostname" => cfg.hostname = Some(value.to_string()),
        "bgp.domain_name" => cfg.domain_name = Some(value.to_string()),
        "bgp.bfd_strict_mode" => {
            cfg.bfd_strict_mode = parse_bool_line("bgp.bfd_strict_mode", value, lineno)?
        }
        "bgp.software_version" => cfg.software_version = Some(value.to_string()),
        "bgp.software_version_encoding" => {
            cfg.software_version_encoding = parse_software_version_encoding(value)?;
        }
        "bgp.paths_limit" => cfg.paths_limit = parse_paths_limit(value)?,
        "bgp.paths_limit_action" => {
            cfg.paths_limit_action = parse_paths_limit_action(value)?;
        }
        "bgp.paths_limit_cease_subcode" => {
            cfg.paths_limit_cease_subcode = Some(parse_paths_limit_cease_subcode(value)?);
        }
        "bgp.link_local_next_hop" => {
            cfg.link_local_next_hop = parse_bool_line("bgp.link_local_next_hop", value, lineno)?
        }
        "bgp.orf" => cfg.orf = parse_orf_entries(value)?,
        "bgp.orf_entries" => cfg.orf_entries = parse_orf_prefix_entries(value)?,
        "bgp.local_address_v6" => cfg.local_address_v6 = Some(normalize_addr_value(value)),
        "bgp.gtsm" => {
            cfg.gtsm_hops =
                parse_gtsm("bgp.gtsm", value).map_err(|e| format!("line {}: {e}", lineno + 1))?;
        }
        "bgp.max_prefixes" => {
            let n: u32 = parse_num_line("bgp.max_prefixes", value, lineno)?;
            if n == 0 {
                return Err(format!(
                    "line {}: bad bgp.max_prefixes '0' (must be >= 1; omit the key for no limit)",
                    lineno + 1
                ));
            }
            cfg.max_prefixes = Some(n);
        }
        "bgp.max_prefix_action" => {
            cfg.max_prefix_action = parse_max_prefix_action(value)?.name().to_string();
        }
        "bgp.max_prefix_threshold" => {
            let pct: u8 = parse_num_line("bgp.max_prefix_threshold", value, lineno)?;
            // The session layer clamps at 100 (`SessionConfig`'s
            // documented range is `0..=100`); reject the out-of-range
            // value at the source instead, so the operator's file and
            // the running session agree on the threshold.
            if pct > 100 {
                return Err(format!(
                    "line {}: bad bgp.max_prefix_threshold '{value}' (0..=100 percentage)",
                    lineno + 1
                ));
            }
            cfg.max_prefix_threshold = pct;
        }
        "bgp.max_prefix_restart_time" => {
            cfg.max_prefix_restart_time =
                parse_num_line("bgp.max_prefix_restart_time", value, lineno)?;
        }
        "bgp.mp_families" => cfg.mp_families = parse_str_array(value),
        "bgp.bfd" => cfg.bfd_enabled = parse_bool_line("bgp.bfd", value, lineno)?,
        "bgp.bfd_multihop" => {
            cfg.bfd_multihop = parse_bool_line("bgp.bfd_multihop", value, lineno)?
        }
        "bgp.bfd_min_tx_ms" => {
            let ms: u32 = parse_num_line("bgp.bfd_min_tx_ms", value, lineno)?;
            // RFC 5880 section 4.1 encodes the interval as u32 microseconds,
            // so a millisecond value above ~4_294_967 cannot reach the
            // wire. Reject it at the source - the alternative used to
            // be a silent wrap that scheduled a transmit storm.
            check_bfd_interval_ms("bgp.bfd_min_tx_ms", ms, lineno)?;
            cfg.bfd_min_tx_ms = ms;
        }
        "bgp.bfd_min_rx_ms" => {
            let ms: u32 = parse_num_line("bgp.bfd_min_rx_ms", value, lineno)?;
            check_bfd_interval_ms("bgp.bfd_min_rx_ms", ms, lineno)?;
            cfg.bfd_min_rx_ms = ms;
        }
        "bgp.bfd_multiplier" => {
            cfg.bfd_multiplier = parse_num_line("bgp.bfd_multiplier", value, lineno)?;
        }
        "bgp.md5_key" => cfg.md5_key = Some(value.to_string()),
        "bgp.bmp_target" => cfg.bmp_target = Some(value.to_string()),
        "bgp.ebgp_policy" => {
            if value != "rfc8212" && value != "accept-all" {
                return Err(format!(
                    "line {}: bad ebgp_policy '{}' (expected \"rfc8212\" or \"accept-all\")",
                    lineno + 1,
                    value
                ));
            }
            cfg.ebgp_policy = value.to_string();
        }
        "bgp.enforce_first_as" => {
            cfg.enforce_first_as = parse_bool_line("bgp.enforce_first_as", value, lineno)?
        }
        "bgp.route_reflector_cluster_id" => {
            // RFC 4456 section 10: a 4-byte IPv4-shaped cluster id. The
            // `ClusterId::from_str` parser (lr_bgp::role::cluster)
            // rejects anything that does not parse as an IPv4
            // dotted-quad, so a malformed value surfaces here as a
            // parse error instead of landing silently in the TOML
            // as a string the daemon cannot resolve.
            lr_bgp::role::ClusterId::from_str(value).map_err(|_| {
                format!(
                    "line {}: bad route_reflector_cluster_id '{}' (expected A.B.C.D)",
                    lineno + 1,
                    value,
                )
            })?;
            cfg.route_reflector_cluster_id = Some(value.to_string());
        }
        "bgp.bestpath_compare_routerid" => {
            cfg.bestpath_compare_routerid =
                parse_bool_line("bgp.bestpath_compare_routerid", value, lineno)?;
        }
        "bgp.always_compare_med" => {
            cfg.always_compare_med = parse_bool_line("bgp.always_compare_med", value, lineno)?;
        }
        "bgp.missing_med_as_infinity" => {
            cfg.missing_med_as_infinity =
                parse_bool_line("bgp.missing_med_as_infinity", value, lineno)?;
        }
        "bgp.count_confed_in_path_len" => {
            cfg.count_confed_in_path_len =
                parse_bool_line("bgp.count_confed_in_path_len", value, lineno)?;
        }
        "bgp.prefer_externals" => {
            cfg.prefer_externals = parse_bool_line("bgp.prefer_externals", value, lineno)?;
        }
        "bgp.compare_igp_metric" => {
            cfg.compare_igp_metric = parse_bool_line("bgp.compare_igp_metric", value, lineno)?;
        }
        "bgp.prefer_next_hop_self" => {
            cfg.prefer_next_hop_self = parse_bool_line("bgp.prefer_next_hop_self", value, lineno)?;
        }
        "bgp.graceful_shutdown" => {
            cfg.graceful_shutdown = parse_bool_line("bgp.graceful_shutdown", value, lineno)?
        }
        "bgp.default_ipv4_unicast" => {
            cfg.default_ipv4_unicast = parse_bool_line("bgp.default_ipv4_unicast", value, lineno)?
        }
        "bgp.allow_local_as" => {
            // Accept "any" / "allowas-any" as the u32::MAX sentinel,
            // integers as N. FRR `allow-local-as [N]` defaults to
            // N=1 when the value is omitted - but a TOML value
            // without an integer would be a syntax error; the
            // daemon accepts `true`/`false` to mean N=1/0 for
            // BIRD `allow local as` parity.
            cfg.allow_local_as = match value.trim() {
                "any" | "allowas-any" => u32::MAX,
                "true" => 1,
                "false" => 0,
                other => other.parse().map_err(|_| {
                    format!("line {}: bad allow_local_as '{other}' (expected integer N, 'any', or 'true'/'false')", lineno + 1)
                })?,
            };
        }
        "bgp.soft_reconfig_inbound" => {
            cfg.soft_reconfig_inbound = parse_bool_line("bgp.soft_reconfig_inbound", value, lineno)?
        }
        "bgp.next_hop_self" => {
            cfg.next_hop_self = parse_bool_line("bgp.next_hop_self", value, lineno)?
        }
        "bgp.next_hop_self_force" => {
            cfg.next_hop_self_force = parse_bool_line("bgp.next_hop_self_force", value, lineno)?
        }
        "bgp.next_hop_preserve" => {
            cfg.next_hop_preserve = parse_bool_line("bgp.next_hop_preserve", value, lineno)?
        }
        "bgp.exchange_plane" => {
            cfg.exchange_plane = parse_bool_line("bgp.exchange_plane", value, lineno)?
        }
        "bgp.exchange_plane_keys" => cfg.exchange_plane_keys = parse_str_array(value),
        "bgp.exchange_plane_policy_role" => {
            cfg.exchange_plane_policy_role = parse_exchange_plane_policy_role(value)
                .map_err(|e| format!("line {}: {e}", lineno + 1))?;
        }
        "bgp.roa_validate" | "roa_validate" => {
            cfg.roa_validate = parse_bool_line("bgp.roa_validate", value, lineno)?;
        }
        "bgp.roa_invalid_action" | "roa_invalid_action" => {
            if !matches!(value, "reject" | "warn" | "accept") {
                return Err(format!(
                    "line {}: bad roa_invalid_action '{}' (expected \"reject\" | \"warn\" | \"accept\")",
                    lineno + 1,
                    value
                ));
            }
            cfg.roa_invalid_action = value.to_string();
        }
        "bgp.tcp_ao_keys" => cfg.tcp_ao_keys = parse_str_array(value),
        "bgp.tcp_ao_algorithm" => cfg.tcp_ao_algorithm = value.to_string(),
        "bgp.tcp_ao_maclen" => {
            cfg.tcp_ao_maclen = parse_num_line("bgp.tcp_ao_maclen", value, lineno)?;
        }
        // rc.3 multi-protocol selection. Top-level keys: the
        // string form mirrors the CLI (`protocol = "bgp,ospf"`),
        // the array form reads better in operator configs
        // (`protocols = ["bgp", "ospf"]`). Like every other
        // overlapping key they override the CLI value. Names are
        // validated fail-closed by the dispatcher, not here, so
        // the reload diagnostics name the same error. Spelling the
        // key on any frontend also suppresses the content
        // inference in `protocol_set` (the operator picked, the
        // content does not).
        "protocol" => {
            if value.is_empty() {
                return Err(format!(
                    "line {}: an empty protocol value needs at least one name",
                    lineno + 1
                ));
            }
            cfg.protocol = value.to_string();
            cfg.protocol_explicit = true;
        }
        "protocols" => {
            let list = parse_str_array(value);
            if list.is_empty() {
                return Err(format!(
                    "line {}: protocols = [...] needs at least one name",
                    lineno + 1
                ));
            }
            cfg.protocol = list.join(",");
            cfg.protocol_explicit = true;
        }
        "user" => cfg.user = Some(value.to_string()),
        "group" => cfg.group = Some(value.to_string()),
        "api_socket" => cfg.api_socket = Some(value.to_string()),
        "metrics_addr" => cfg.metrics_addr = Some(value.to_string()),
        // The startup MRT feed (issue #101's real-data bench path) -
        // the same two keys the `--mrt-feed` / `--mrt-feed-cap` flags
        // carry, so a file-driven deployment can express the feed
        // without the CLI. Like every overlapping key, a file that
        // spells them overrides the flags. The pair is startup-only:
        // `reload_config` reports a restart-required receipt when a
        // reload changes it (the daemon has no removal path for the
        // routes an earlier feed installed).
        "mrt_feed" => cfg.mrt_feed = Some(value.to_string()),
        "mrt_feed_cap" => {
            cfg.mrt_feed_cap = parse_num_line("mrt_feed_cap", value, lineno)?;
        }
        "networks" | "bgp.networks" => cfg.networks = parse_str_array(value),
        "labeled_networks" | "bgp.labeled_networks" => {
            cfg.labeled_networks = parse_str_array(value)
        }
        // Daemon-wide graceful drain. `[shutdown]` block
        // with three keys: `mode = "immediate"` (default, historical)
        // or `mode = "drain"` (new - stop accepting new routes,
        // withdraw the Loc-RIB's locally-originated routes at
        // `drain_rate_per_sec`, then exit when the queue is empty or
        // `drain_max_wait_secs` elapses). The dispatcher builds the
        // full `section.key` form, so `[shutdown]` + `mode = "drain"`
        // arrives here as `"shutdown.mode"`.
        "shutdown.mode" => {
            if !matches!(value, "immediate" | "drain") {
                return Err(format!(
                    "line {}: bad shutdown.mode '{}' (expected \"immediate\" | \"drain\")",
                    lineno + 1,
                    value
                ));
            }
            cfg.shutdown_mode = value.to_string();
        }
        "shutdown.drain_rate_per_sec" => {
            cfg.shutdown_drain_rate_per_sec =
                parse_num_line("shutdown.drain_rate_per_sec", value, lineno)?;
        }
        "shutdown.drain_max_wait_secs" => {
            cfg.shutdown_drain_max_wait_secs =
                parse_num_line("shutdown.drain_max_wait_secs", value, lineno)?;
        }
        _ => {
            cfg.warnings
                .push(match did_you_mean(&full, ROOT_SCHEMA_KEYS) {
                    Some(guess) => format!(
                        "line {}: unknown key '{}' (ignored) - did you mean '{}'?",
                        lineno + 1,
                        full,
                        guess
                    ),
                    None => format!("line {}: unknown key '{}' (ignored)", lineno + 1, full),
                });
        }
    }
    Ok(())
}

/// Apply one `key = value` pair to the current policy table
/// (`[[prefix-list]]`, `[[as-path-list]]`, `[[community-list]]`,
/// `[[route-map]]`). Returns `Some(error)` for unknown keys so
/// policy typos fail at parse time instead of silently passing
/// traffic. Returns `None` for sections that are not policy tables
/// (the caller falls through to the global schema).
fn apply_policy_key(
    cfg: &mut DaemonConfig,
    section: &str,
    key: &str,
    value: &str,
) -> Result<bool, String> {
    match section {
        "prefix-list" => {
            let Some(list) = cfg.prefix_lists.last_mut() else {
                return Err("key outside a prefix-list block".into());
            };
            match key {
                "name" => list.name = value.to_string(),
                "prefix" => list.prefix = value.to_string(),
                "ge" => {
                    list.ge = Some(value.parse::<u8>().map_err(|_| {
                        format!("bad prefix-list ge '{value}' (expected a prefix length)")
                    })?);
                }
                "le" => {
                    list.le = Some(value.parse::<u8>().map_err(|_| {
                        format!("bad prefix-list le '{value}' (expected a prefix length)")
                    })?);
                }
                "permit" => {
                    list.permit = Some(parse_bool_key(&format!("{section}.permit"), value)?)
                }
                _ => {
                    return Err(format!(
                        "unknown prefix-list key '{}' (typo protection; policy fails closed)",
                        key
                    ))
                }
            }
        }
        "as-path-list" => {
            let Some(list) = cfg.as_path_lists.last_mut() else {
                return Err("key outside an as-path-list block".into());
            };
            match key {
                "name" => list.name = value.to_string(),
                "pattern" => list.pattern = value.to_string(),
                "permit" => {
                    list.permit = Some(parse_bool_key(&format!("{section}.permit"), value)?)
                }
                _ => {
                    return Err(format!(
                        "unknown as-path-list key '{}' (typo protection; policy fails closed)",
                        key
                    ))
                }
            }
        }
        "community-list" => {
            let Some(list) = cfg.community_lists.last_mut() else {
                return Err("key outside a community-list block".into());
            };
            match key {
                "name" => list.name = value.to_string(),
                "communities" => list.communities = parse_str_array(value),
                "permit" => {
                    list.permit = Some(parse_bool_key(&format!("{section}.permit"), value)?)
                }
                _ => {
                    return Err(format!(
                        "unknown community-list key '{}' (typo protection; policy fails closed)",
                        key
                    ))
                }
            }
        }
        "route-map" => {
            let Some(map) = cfg.route_maps.last_mut() else {
                return Err("key outside a route-map block".into());
            };
            match key {
                "name" => map.name = value.to_string(),
                "entry" => {
                    map.entry = value
                        .parse()
                        .map_err(|_| format!("bad entry '{}'", value))?
                }
                "match_prefix" => map.match_prefix = Some(value.to_string()),
                "match_as_path" => map.match_as_path = Some(value.to_string()),
                "match_community" => map.match_community = Some(value.to_string()),
                "set_local_pref" => {
                    map.set_local_pref = Some(parse_num_key("route-map.set_local_pref", value)?)
                }
                "set_med" => map.set_med = Some(parse_num_key("route-map.set_med", value)?),
                "set_metric" => {
                    map.set_metric = Some(parse_num_key("route-map.set_metric", value)?)
                }
                "set_tag" => map.set_tag = Some(parse_num_key("route-map.set_tag", value)?),
                "set_next_hop" => map.set_next_hop = Some(value.to_string()),
                "prepend" => map.prepend = Some(value.to_string()),
                "add_community" => map.add_community = Some(value.to_string()),
                "permit" => map.permit = Some(parse_bool_key("route-map.permit", value)?),
                _ => {
                    return Err(format!(
                        "unknown route-map key '{}' (typo protection; policy fails closed)",
                        key
                    ))
                }
            }
        }
        // Not a policy section: signal the caller to fall through to
        // the global schema.
        _ => return Ok(false),
    }
    Ok(true)
}

/// The `[kernel]` section: FIB export policy. BIRD parity is
/// `protocol kernel { export filter ...; }` - lr names the compiled
/// `[[filter]]` instead of inlining the body, the same indirection
/// `[babel] import_filter`/`export_filter` uses. Fail-closed: an
/// unknown key silently changing what reaches the FIB is exactly the
/// class of typo the daemon must reject at startup.
fn apply_kernel_key(
    cfg: &mut DaemonConfig,
    section: &str,
    key: &str,
    value: &str,
) -> Result<bool, String> {
    if section != "kernel" {
        return Ok(false);
    }
    match key {
        "export_filter" => {
            cfg.kernel_export_filter = Some(unquote_toml_value(value).to_string());
        }
        _ => {
            return Err(format!(
                "unknown kernel key '{key}' (typo protection; kernel export fails closed)"
            ))
        }
    }
    Ok(true)
}

/// Apply one `key = value` pair to the Babel schema: the `[babel]`
/// globals plus the `[[babel.key]]` tables. Fail-closed like the
/// OSPF schema: an unknown key may mean authentication silently
/// disabled, so it is a hard error.
/// Returns `Ok(true)` when the key was consumed here, `Ok(false)` to fall
/// through to the next section schema.
fn apply_babel_key(
    cfg: &mut DaemonConfig,
    section: &str,
    key: &str,
    value: &str,
) -> Result<bool, String> {
    match section {
        "babel" => match key {
            "group" => {
                cfg.babel_group = Some(value.to_string());
            }
            "port" => {
                cfg.babel_port = value
                    .parse()
                    .map_err(|_| format!("bad babel port '{value}'"))?;
            }
            "accept_unauthenticated" => {
                cfg.babel_accept_unauthenticated =
                    parse_bool_key("babel.accept_unauthenticated", value)?;
            }
            "split_unicast_multicast" => {
                cfg.babel_split_unicast_multicast =
                    parse_bool_key("babel.split_unicast_multicast", value)?;
            }
            "pc_window" => {
                cfg.babel_pc_window = value
                    .parse()
                    .map_err(|_| format!("bad babel pc_window '{value}'"))?;
            }
            "import_filter" => {
                cfg.babel_import_filter = Some(unquote_toml_value(value).to_string());
            }
            "export_filter" => {
                cfg.babel_export_filter = Some(unquote_toml_value(value).to_string());
            }
            "import_kernel_routes" => {
                cfg.babel_import_kernel_routes =
                    parse_bool_key("babel.import_kernel_routes", value)?;
            }
            _ => {
                return Err(format!(
                    "unknown babel key '{key}' (typo protection; Babel config fails closed)"
                ))
            }
        },
        "babel.key" => {
            let Some(k) = cfg.babel_keys.last_mut() else {
                return Err("key outside a babel key block".into());
            };
            match key {
                "secret" => k.secret = Some(value.to_string()),
                "algorithm" => {
                    if BabelMacAlgorithm::from_name(value).is_none() {
                        return Err(format!(
                            "unknown babel key algorithm '{value}' (hmac-sha256 | blake2s)"
                        ));
                    }
                    k.algorithm = Some(value.to_string());
                }
                "interface" => {
                    if let Err(e) = glob_pattern_validate(value) {
                        return Err(format!("bad babel key interface pattern '{value}': {e}"));
                    }
                    k.interface = Some(value.to_string());
                }
                _ => {
                    return Err(format!(
                        "unknown babel key '{key}' (typo protection; Babel config fails closed)"
                    ))
                }
            }
        }
        "babel.interface" => {
            let Some(iface) = cfg.babel_interfaces.last_mut() else {
                return Err("key outside a babel interface block".into());
            };
            match key {
                "name" => iface.name = Some(value.to_string()),
                "type" | "kind" => {
                    let v = unquote_toml_value(value);
                    if !matches!(v, "wired" | "wireless" | "tunnel") {
                        return Err(format!(
                            "bad babel interface type '{v}' (use \"wired\" | \"wireless\" | \"tunnel\")"
                        ));
                    }
                    iface.kind = Some(v.to_string());
                }
                "hello_interval_ms" | "hello_interval" => {
                    iface.hello_interval_ms = Some(
                        value
                            .parse()
                            .map_err(|_| format!("bad hello_interval '{value}'"))?,
                    );
                }
                "update_interval_ms" | "update_interval" => {
                    iface.update_interval_ms = Some(
                        value
                            .parse()
                            .map_err(|_| format!("bad update_interval '{value}'"))?,
                    );
                }
                "rxcost" => {
                    iface.rxcost = Some(
                        value
                            .parse()
                            .map_err(|_| format!("bad rxcost '{value}'"))?,
                    );
                }
                "rtt_cost" => {
                    iface.rtt_cost = Some(
                        value
                            .parse()
                            .map_err(|_| format!("bad rtt_cost '{value}'"))?,
                    );
                }
                "rtt_send" => {
                    iface.rtt_send = Some(parse_bool_key("babel.interface.rtt_send", value)?);
                }
                "rtt_min_us" | "rtt_min" => {
                    iface.rtt_min_us = Some(
                        value
                            .parse()
                            .map_err(|_| format!("bad rtt_min '{value}'"))?,
                    );
                }
                "rtt_max_us" | "rtt_max" => {
                    iface.rtt_max_us = Some(
                        value
                            .parse()
                            .map_err(|_| format!("bad rtt_max '{value}'"))?,
                    );
                }
                "next_hop_ipv4" | "next_hop_v4" => {
                    iface.next_hop_ipv4 = Some(value.to_string());
                }
                "next_hop_ipv6" | "next_hop_v6" => {
                    iface.next_hop_ipv6 = Some(value.to_string());
                }
                "extended_next_hop" => {
                    iface.extended_next_hop =
                        Some(parse_bool_key("babel.interface.extended_next_hop", value)?);
                }
                "check_link" => {
                    iface.check_link = Some(parse_bool_key("babel.interface.check_link", value)?);
                }
                "port" => {
                    iface.port = Some(
                        value
                            .parse()
                            .map_err(|_| format!("bad babel interface port '{value}'"))?,
                    );
                }
                "group" => {
                    iface.group = Some(value.to_string());
                }
                _ => {
                    return Err(format!(
                        "unknown babel interface key '{key}' (typo protection; Babel config fails closed)"
                    ))
                }
            }
        }
        _ => return Ok(false),
    }
    Ok(true)
}

/// Apply one `key = value` pair to the ROA schema: the `[[roa]]`
/// tables. Fail-closed like every other policy surface - a typo'd
/// prefix silently weakens origin validation, so it is a hard error.
/// Returns `Ok(true)` when the key was consumed here, `Ok(false)`
/// to fall through to the next section schema.
fn apply_roa_key(
    cfg: &mut DaemonConfig,
    section: &str,
    key: &str,
    value: &str,
) -> Result<bool, String> {
    if section != "roa" {
        return Ok(false);
    }
    let Some(roa) = cfg.roas.last_mut() else {
        return Err("key outside a roa block".into());
    };
    match key {
        "prefix" => {
            let v = unquote_toml_value(value);
            if v.parse::<lr_core::addr::Prefix>().is_err() {
                return Err(format!("bad roa prefix '{v}' (expected CIDR)"));
            }
            roa.prefix = Some(v.to_string());
        }
        "max_length" | "max_len" => {
            let n: u8 = value
                .parse()
                .map_err(|_| format!("bad roa max_length '{value}' (0..=128)"))?;
            roa.max_length = Some(n);
        }
        "asn" | "origin_as" => {
            roa.asn = Some(
                value
                    .parse()
                    .map_err(|_| format!("bad roa asn '{value}' (u32)"))?,
            );
        }
        _ => {
            return Err(format!(
                "unknown roa key '{key}' (typo protection; ROA config fails closed)"
            ))
        }
    }
    Ok(true)
}

/// Apply one `key = value` pair to the advanced ROA loader schema:
/// the `[[bgp.roa_source]]` tables. Fail-closed like
/// every other ROA surface - a typo'd path or URL silently weakens
/// origin validation. Returns `Ok(true)` when the key was consumed
/// here, `Ok(false)` to fall through to the next section schema.
fn apply_roa_source_key(
    cfg: &mut DaemonConfig,
    section: &str,
    key: &str,
    value: &str,
) -> Result<bool, String> {
    if section != "bgp.roa_source" {
        return Ok(false);
    }
    let Some(src) = cfg.roa_sources.last_mut() else {
        return Err("key outside a bgp.roa_source block".into());
    };
    match key {
        "path" | "file" => {
            let v = unquote_toml_value(value).to_string();
            if v.is_empty() {
                return Err(format!("bad roa_source path '{v}' (empty)"));
            }
            src.path = Some(v);
            // Path and URL are mutually exclusive - a section that
            // sets both is rejected at finalize time.
        }
        "url" => {
            let v = unquote_toml_value(value).to_string();
            if v.is_empty() {
                return Err(format!("bad roa_source url '{v}' (empty)"));
            }
            // Light syntax check: must look like http(s)://.
            if !v.starts_with("http://") && !v.starts_with("https://") {
                return Err(format!(
                    "bad roa_source url '{v}' (expected 'http://' or 'https://' scheme)"
                ));
            }
            src.url = Some(v);
        }
        "format" => {
            let v = unquote_toml_value(value);
            match lr_bgp::RoaFormat::from_name(v) {
                Some(f) => src.format = Some(f),
                None => {
                    return Err(format!(
                        "unknown roa_source format '{v}' (expected: native, bird, jq, awk)"
                    ));
                }
            }
        }
        "interval" => {
            let n: u32 = value
                .parse()
                .map_err(|_| format!("bad roa_source interval '{value}' (u32 seconds)"))?;
            src.interval = Some(n);
        }
        "user_agent" => {
            src.user_agent = Some(unquote_toml_value(value).to_string());
        }
        "program" => {
            let v = unquote_toml_value(value).to_string();
            if v.is_empty() {
                return Err(format!("bad roa_source program '{v}' (empty)"));
            }
            // program and program_file are mutually exclusive -
            // a section that sets both is rejected at finalize time.
            src.program = Some(v);
        }
        "program_file" => {
            let v = unquote_toml_value(value).to_string();
            if v.is_empty() {
                return Err(format!("bad roa_source program_file '{v}' (empty)"));
            }
            src.program_file = Some(v);
        }
        _ => {
            return Err(format!(
                "unknown bgp.roa_source key '{key}' (typo protection; ROA loader config fails closed)"
            ));
        }
    }
    Ok(true)
}

/// Apply one `key = value` pair to the static-route schema: the
/// `[[static.route]]` tables. Fail-closed like every other policy
/// surface - a typo'd prefix or next-hop silently installs the wrong
/// route. Returns `Ok(true)` when the key was consumed here,
/// `Ok(false)` to fall through to the next section schema.
fn apply_static_route_key(
    cfg: &mut DaemonConfig,
    section: &str,
    key: &str,
    value: &str,
) -> Result<bool, String> {
    if section != "static.route" {
        return Ok(false);
    }
    let Some(route) = cfg.static_routes.last_mut() else {
        return Err("key outside a static route block".into());
    };
    match key {
        "prefix" => {
            let v = unquote_toml_value(value);
            if v.parse::<lr_core::addr::Prefix>().is_err() {
                return Err(format!("bad static route prefix '{v}' (expected CIDR)"));
            }
            route.prefix = Some(v.to_string());
        }
        "next_hop" | "via" | "gateway" => {
            let v = unquote_toml_value(value);
            // Allow the operator to spell out "blackhole" or "Null0"
            // for clarity - the daemon treats these the same as a
            // missing next_hop (FRR/BIRD parity).
            if v.eq_ignore_ascii_case("blackhole") || v.eq_ignore_ascii_case("Null0") {
                route.next_hop = None;
            } else {
                if v.parse::<std::net::IpAddr>().is_err() {
                    return Err(format!("bad static route next_hop '{v}' (expected IP)"));
                }
                route.next_hop = Some(normalize_addr_value(v));
            }
        }
        "metric" => {
            route.metric = Some(
                value
                    .parse()
                    .map_err(|_| format!("bad static route metric '{value}' (u32)"))?,
            );
        }
        "tag" => {
            route.tag = Some(
                value
                    .parse()
                    .map_err(|_| format!("bad static route tag '{value}' (u32)"))?,
            );
        }
        _ => {
            return Err(format!(
            "unknown static route key '{key}' (typo protection; static route config fails closed)"
        ))
        }
    }
    Ok(true)
}

/// Apply one `key = value` pair to the filter DSL schema: the
/// `[[filter]]` tables. Fail-closed - a typo'd key on a filter
/// silently changes route handling. Returns `Ok(true)` when
/// consumed, `Ok(false)` to fall through.
fn apply_filter_key(
    cfg: &mut DaemonConfig,
    section: &str,
    key: &str,
    value: &str,
) -> Result<bool, String> {
    if section != "filter" {
        return Ok(false);
    }
    let Some(filter) = cfg.filters.last_mut() else {
        return Err("key outside a filter block".into());
    };
    match key {
        "name" => filter.name = Some(value.to_string()),
        // The body is a string value with `\"` escapes that the DSL
        // parser expects to see unescaped. `unescape_string` converts
        // `\"` back to `"` so `if proto == \"bgp\"` reaches the DSL
        // parser as `if proto == "bgp"`.
        "body" => filter.body = Some(unescape_string(value)),
        "description" | "desc" => filter.description = Some(value.to_string()),
        _ => {
            return Err(format!(
                "unknown filter key '{key}' (typo protection; filter config fails closed)"
            ))
        }
    }
    Ok(true)
}

/// Apply one `[[filter_function]]` key. Recognised keys:
/// `name`, `params` (an array of parameter-name strings), `return_type`
/// (an optional type annotation), and `body` (the function's DSL
/// statement list, without the surrounding `function name(...) { ... }`
/// wrapper - the daemon reconstructs the wrapper at prepend time).
///
/// Fail-closed: a typo'd key is a hard error.
fn apply_filter_function_key(
    cfg: &mut DaemonConfig,
    section: &str,
    key: &str,
    value: &str,
) -> Result<bool, String> {
    if section != "filter_function" {
        return Ok(false);
    }
    let Some(func) = cfg.filter_functions.last_mut() else {
        return Err("key outside a filter-function block".into());
    };
    match key {
        "name" => func.name = Some(value.to_string()),
        "params" => func.params = parse_str_array(value),
        // Single-param convenience: `param = "lp"` adds one param.
        "param" => func.params.push(value.to_string()),
        "return_type" => func.return_type = Some(value.to_string()),
        "body" => func.body = Some(unescape_string(value)),
        _ => {
            return Err(format!(
                "unknown filter-function key '{key}' (typo protection; filter function config fails closed)"
            ))
        }
    }
    Ok(true)
}

/// Parse one `[damping]` table key into `cfg.damping`.
///
/// The damping table is a single-section config (not array-of-tables),
/// so the parser handles it directly: the `[damping]` section name
/// is registered in the section-name allow-list and the keys are
/// dispatched here. Unknown keys are hard errors - damping has a
/// small, well-defined schema and a typo'd threshold would silently
/// change flap-suppression behaviour. Mirrors the fail-closed posture
/// of every other protocol configuration section.
fn apply_damping_key(
    cfg: &mut DaemonConfig,
    section: &str,
    key: &str,
    value: &str,
) -> Result<bool, String> {
    if section != "damping" {
        return Ok(false);
    }
    let d = &mut cfg.damping;
    match key {
        "enabled" => {
            // Reuse the workspace's permissive bool parser so the
            // damping knob accepts the same forms (`true` / `1` /
            // `yes`) as every other bool in the daemon config. A
            // typo'd value silently disables damping - same posture
            // as every other bool knob here.
            d.enabled = parse_bool_key("damping.enabled", value)?;
        }
        "additive_incr" => {
            d.config.additive_incr = value
                .parse()
                .map_err(|_| format!("invalid u32 for damping.additive_incr: '{value}'"))?;
        }
        "suppress_threshold" => {
            d.config.suppress_threshold = value
                .parse()
                .map_err(|_| format!("invalid u32 for damping.suppress_threshold: '{value}'"))?;
        }
        "reuse_threshold" => {
            d.config.reuse_threshold = value
                .parse()
                .map_err(|_| format!("invalid u32 for damping.reuse_threshold: '{value}'"))?;
        }
        "upper_limit" => {
            d.config.upper_limit = value
                .parse()
                .map_err(|_| format!("invalid u32 for damping.upper_limit: '{value}'"))?;
        }
        "decay_interval_s" => {
            d.config.decay_interval_s = value
                .parse()
                .map_err(|_| format!("invalid u64 for damping.decay_interval_s: '{value}'"))?;
        }
        "decay_factor_active" => {
            d.config.decay_factor_active = value
                .parse()
                .map_err(|_| format!("invalid f64 for damping.decay_factor_active: '{value}'"))?;
        }
        "decay_factor_withdrawn" => {
            d.config.decay_factor_withdrawn = value.parse().map_err(|_| {
                format!("invalid f64 for damping.decay_factor_withdrawn: '{value}'")
            })?;
        }
        _ => {
            return Err(format!(
                "unknown damping key '{key}' (typo protection; damping config fails closed)"
            ));
        }
    }
    Ok(true)
}

/// Apply one `[bgp.peer_health]` key. Mirrors
/// `apply_damping_key` - the section name is `bgp.peer_health`,
/// and unknown keys fail closed with a typo-protected error.
fn apply_peer_health_key(
    cfg: &mut DaemonConfig,
    section: &str,
    key: &str,
    value: &str,
) -> Result<bool, String> {
    if section != "bgp.peer_health" {
        return Ok(false);
    }
    let ph = &mut cfg.peer_health;
    match key {
        "rollout" => {
            // Validate the name but store the string - the actual
            // RolloutMode enum is resolved at daemon start so the
            // config round-trips through TOML save/load.
            let r = lr_peer_health::RolloutMode::from_name(value).ok_or_else(|| {
                format!(
                    "unknown rollout mode '{value}' for [bgp.peer_health] (expected: off, observe, shadow, shadow-best-path, limited, full)"
                )
            })?;
            ph.rollout = r.name().to_string();
        }
        "short_window_s" => {
            ph.config.short_window.window_s = value.parse().map_err(|_| {
                format!("invalid u64 for bgp.peer_health.short_window_s: '{value}'")
            })?;
        }
        "mid_window_s" => {
            ph.config.mid_window.window_s = value
                .parse()
                .map_err(|_| format!("invalid u64 for bgp.peer_health.mid_window_s: '{value}'"))?;
        }
        "long_window_s" => {
            ph.config.long_window.window_s = value
                .parse()
                .map_err(|_| format!("invalid u64 for bgp.peer_health.long_window_s: '{value}'"))?;
        }
        "baseline_window_s" => {
            ph.config.baseline_window_s = value.parse().map_err(|_| {
                format!("invalid u64 for bgp.peer_health.baseline_window_s: '{value}'")
            })?;
        }
        "min_transition_interval_s" => {
            ph.config.min_transition_interval_s = value.parse().map_err(|_| {
                format!("invalid u64 for bgp.peer_health.min_transition_interval_s: '{value}'")
            })?;
        }
        "min_recovery_interval_s" => {
            ph.config.min_recovery_interval_s = value.parse().map_err(|_| {
                format!("invalid u64 for bgp.peer_health.min_recovery_interval_s: '{value}'")
            })?;
        }
        "max_stale_age_s" => {
            ph.config.max_stale_age_s = value.parse().map_err(|_| {
                format!("invalid u64 for bgp.peer_health.max_stale_age_s: '{value}'")
            })?;
        }
        "tick_interval_s" => {
            ph.config.tick_interval_s = value.parse().map_err(|_| {
                format!("invalid u64 for bgp.peer_health.tick_interval_s: '{value}'")
            })?;
        }
        "soft_degraded" => {
            ph.config.global_budgets.soft_degraded = value
                .parse()
                .map_err(|_| format!("invalid u32 for bgp.peer_health.soft_degraded: '{value}'"))?;
        }
        "hard_degraded" => {
            ph.config.global_budgets.hard_degraded = value
                .parse()
                .map_err(|_| format!("invalid u32 for bgp.peer_health.hard_degraded: '{value}'"))?;
        }
        _ => {
            return Err(format!(
                "unknown [bgp.peer_health] key '{key}' (typo protection; peer-health config fails closed)"
            ));
        }
    }
    Ok(true)
}

/// Parse a daemon protocol name into a [`lr_core::rib::Protocol`].
///
/// Accepts the vocabulary the daemon itself uses (`--protocol bgp`,
/// `ospf` with `[ospf] version = "v2"|"v3"`) plus the unambiguous
/// aliases (`ospfv2`, `ospfv3`, the BIRD `direct` name for connected
/// routes). This is the inverse of the *daemon* naming, not
/// [`lr_core::rib::Protocol::bird_name`] - the daemon runs `ospf` or
/// `ospf3` as separate engines rather than one `ospf` version.
pub(crate) fn parse_daemon_protocol(name: &str) -> Result<lr_core::rib::Protocol, String> {
    use lr_core::rib::Protocol;
    match name {
        "bgp" => Ok(Protocol::Bgp),
        "ospf" | "ospfv2" => Ok(Protocol::Ospfv2),
        "ospf3" | "ospfv3" => Ok(Protocol::Ospfv3),
        "babel" => Ok(Protocol::Babel),
        "static" => Ok(Protocol::Static),
        "connected" | "direct" => Ok(Protocol::Connected),
        other => Err(format!(
            "unknown protocol name '{other}' (expected bgp | ospf | ospf3 | babel | static | connected)"
        )),
    }
}

/// Parse one `[[redistribute]]` table key. Unknown
/// keys are hard errors - a typo'd protocol name or a silently
/// ignored allow entry would change which routes cross the pipe.
fn apply_redistribute_key(
    cfg: &mut DaemonConfig,
    section: &str,
    key: &str,
    value: &str,
) -> Result<bool, String> {
    if section != "redistribute" {
        return Ok(false);
    }
    let Some(spec) = cfg.redistributes.last_mut() else {
        return Err("key outside a redistribute block".into());
    };
    match key {
        "source" => {
            // Validate eagerly so the error carries the bad name, but
            // keep the raw string - `finalize_redistribution` re-parses
            // for the canonical cross-check.
            let v = unquote_toml_value(value);
            parse_daemon_protocol(v).map_err(|e| format!("bad redistribute source: {e}"))?;
            spec.source = Some(v.to_string());
        }
        "target" => {
            let v = unquote_toml_value(value);
            parse_daemon_protocol(v).map_err(|e| format!("bad redistribute target: {e}"))?;
            spec.target = Some(v.to_string());
        }
        "metric" => {
            spec.metric = Some(
                value
                    .parse()
                    .map_err(|_| format!("bad redistribute metric '{value}' (u32)"))?,
            );
        }
        "tag" => {
            spec.tag = Some(
                value
                    .parse()
                    .map_err(|_| format!("bad redistribute tag '{value}' (u32)"))?,
            );
        }
        "allow" => {
            let items = parse_str_array(value);
            if items.is_empty() {
                return Err(format!(
                    "bad redistribute allow '{value}' (expected [\"prefix/len\", ...])"
                ));
            }
            for item in items {
                let p: lr_core::addr::Prefix = item.parse().map_err(|_| {
                    format!("bad redistribute allow prefix '{item}' (expected CIDR)")
                })?;
                spec.allow.push(p.to_string());
            }
        }
        _ => {
            return Err(format!(
                "unknown redistribute key '{key}' (typo protection; redistribution fails closed)"
            ));
        }
    }
    Ok(true)
}

/// Parse one `[[aggregate]]` table key. Unknown keys
/// are hard errors - an ignored aggregate silently changes what BGP
/// originates.
fn apply_aggregate_key(
    cfg: &mut DaemonConfig,
    section: &str,
    key: &str,
    value: &str,
) -> Result<bool, String> {
    if section != "aggregate" {
        return Ok(false);
    }
    let Some(spec) = cfg.aggregates.last_mut() else {
        return Err("key outside an aggregate block".into());
    };
    match key {
        "prefix" => {
            let v = unquote_toml_value(value);
            let p: lr_core::addr::Prefix = v
                .parse()
                .map_err(|_| format!("bad aggregate prefix '{v}' (expected CIDR)"))?;
            spec.prefix = Some(p.to_string());
        }
        "summary_only" => {
            spec.summary_only = parse_bool_key("aggregate.summary_only", value)?;
        }
        "as_set" => {
            spec.as_set = parse_bool_key("aggregate.as_set", value)?;
        }
        _ => {
            return Err(format!(
                "unknown aggregate key '{key}' (typo protection; aggregation fails closed)"
            ));
        }
    }
    Ok(true)
}

/// Parse one `[[bgp.network_route_map]]` table key (FRR
/// `network PREFIX route-map NAME` qualifier). Unknown keys are hard
/// errors - a typo'd `route_map` name silently drops the route-map
/// at origination, the same fail-closed posture as the aggregate
/// handler above.
fn apply_network_route_map_key(
    cfg: &mut DaemonConfig,
    section: &str,
    key: &str,
    value: &str,
) -> Result<bool, String> {
    if section != "bgp.network_route_map" {
        return Ok(false);
    }
    let Some(spec) = cfg.network_route_maps.last_mut() else {
        return Err("key outside a bgp.network_route_map block".into());
    };
    match key {
        "prefix" => {
            let v = unquote_toml_value(value);
            let p: lr_core::addr::Prefix = v
                .parse()
                .map_err(|_| format!("bad bgp.network_route_map prefix '{v}' (expected CIDR)"))?;
            spec.prefix = Some(p.to_string());
        }
        "route_map" => {
            let v = unquote_toml_value(value);
            if v.is_empty() {
                return Err("bgp.network_route_map route_map is empty".to_string());
            }
            spec.route_map = Some(v.to_string());
        }
        _ => {
            return Err(format!(
                "unknown bgp.network_route_map key '{key}' (typo protection; the route-map qualifier fails closed)"
            ));
        }
    }
    Ok(true)
}

/// Parse one `[bgp.rpki]` table key into `cfg.rpki` (RFC 8210 RTR
/// cache client). Unknown keys are hard errors - a
/// typo'd cache address or a mis-scaled interval silently changes
/// which ROA database the origin validation runs against. Mirrors the
/// fail-closed posture of the `[damping]` section handler above.
fn apply_rpki_key(
    cfg: &mut DaemonConfig,
    section: &str,
    key: &str,
    value: &str,
) -> Result<bool, String> {
    if section != "bgp.rpki" {
        return Ok(false);
    }
    match key {
        "cache" => {
            if value.is_empty() {
                return Err("bgp.rpki cache must be \"host:port\"".to_string());
            }
            cfg.rpki.cache = Some(value.to_string());
        }
        "refresh_interval" => {
            cfg.rpki.refresh_interval =
                Some(value.parse().map_err(|_| {
                    format!("invalid u32 for bgp.rpki.refresh_interval: '{value}'")
                })?);
        }
        "retry_interval" => {
            cfg.rpki.retry_interval = Some(
                value
                    .parse()
                    .map_err(|_| format!("invalid u32 for bgp.rpki.retry_interval: '{value}'"))?,
            );
        }
        "expire_interval" => {
            cfg.rpki.expire_interval = Some(
                value
                    .parse()
                    .map_err(|_| format!("invalid u32 for bgp.rpki.expire_interval: '{value}'"))?,
            );
        }
        _ => {
            return Err(format!(
                "unknown bgp.rpki key '{key}' (typo protection; rpki config fails closed)"
            ));
        }
    }
    Ok(true)
}

fn apply_ospf_key(
    cfg: &mut DaemonConfig,
    section: &str,
    key: &str,
    value: &str,
) -> Result<bool, String> {
    match section {
        "ospf" => match key {
            "version" => {
                let v = match value {
                    "2" | "v2" => "v2",
                    "3" | "v3" => "v3",
                    other => {
                        return Err(format!("bad OSPF version '{other}' (use \"v2\" or \"v3\")"))
                    }
                };
                cfg.ospf_version = v.to_string();
            }
            "hello_interval" => {
                cfg.ospf_hello_interval = value
                    .parse()
                    .map_err(|_| format!("bad hello_interval '{value}'"))?;
            }
            "dead_interval" => {
                cfg.ospf_dead_interval = value
                    .parse()
                    .map_err(|_| format!("bad dead_interval '{value}'"))?;
            }
            // RFC 2328 Appendix B `RxmtInterval` (BIRD `rxmtint`, FRR
            // `retransmit-interval`). Whole seconds; the daemon
            // multiplies by 1_000 at session-build time so the
            // underlying `DbExchange::poll` clock (millisecond-grained)
            // reads the right gap. A 0 s value is rejected here so the
            // poll loop never busy-spins - `OspfRuntime::new` would
            // otherwise clamp a 0 ms override to 1 ms (the same
            // `DbExchange::with_rxmt_interval` contract), but a 0 in
            // the operator's config is almost certainly a typo.
            "rxmt_interval" | "retransmit_interval" => {
                let secs: u32 = value
                    .parse()
                    .map_err(|_| format!("bad rxmt_interval '{value}' (expected whole seconds)"))?;
                if secs == 0 {
                    return Err(
                        "rxmt_interval 0 is invalid - use a positive whole-seconds value"
                            .to_string(),
                    );
                }
                cfg.ospf_rxmt_interval = secs;
            }
            // Default area for interfaces without an explicit one. Mirrors
            // `--ospf-area` so the daemon can be fully configured from a
            // file instead of only the command line.
            "area" => {
                let area: u32 = value
                    .parse()
                    .map_err(|_| format!("bad area '{value}' (expected a 32-bit area id)"))?;
                cfg.ospf_area = area;
            }
            "graceful_restart" => {
                cfg.ospf_graceful_restart = parse_bool_key("ospf.graceful_restart", value)?;
            }
            "grace_period" => {
                let secs: u32 = value
                    .parse()
                    .map_err(|_| format!("bad grace_period '{value}'"))?;
                if !(1..=lr_ospf::gr::MAX_GRACE_PERIOD_SECS).contains(&secs) {
                    return Err(format!(
                        "grace_period {secs} outside RFC 3623 section 2.1 range 1..={}",
                        lr_ospf::gr::MAX_GRACE_PERIOD_SECS
                    ));
                }
                cfg.ospf_grace_period = secs;
            }
            "graceful_restart_helper" => {
                cfg.ospf_gr_helper = parse_bool_key("ospf.graceful_restart_helper", value)?;
            }
            "helper_grace_cap" => {
                let secs: u32 = value
                    .parse()
                    .map_err(|_| format!("bad helper_grace_cap '{value}'"))?;
                if !(1..=lr_ospf::gr::MAX_GRACE_PERIOD_SECS).contains(&secs) {
                    return Err(format!(
                        "helper_grace_cap {secs} outside RFC 3623 section 2.1 range 1..={}",
                        lr_ospf::gr::MAX_GRACE_PERIOD_SECS
                    ));
                }
                cfg.ospf_helper_grace_cap = secs;
            }
            "gr_state_file" => {
                cfg.ospf_gr_state_file = Some(value.to_string());
            }
            // FRR `timers throttle spf D H M`: SPF-run pacing. Delay
            // (ms) from a quiet-window LSDB change to the run, hold
            // interval (ms) that doubles per consecutive deferred run,
            // cap (ms) it stops at. `spf_hold_ms 0` disables pacing.
            // Same clamps as FRR's `(0-600000)` command ranges.
            "spf_delay_ms" => {
                let v: u32 = value.parse().map_err(|_| {
                    format!("bad spf_delay_ms '{value}' (expected milliseconds 0..=600000)")
                })?;
                if v > 600_000 {
                    return Err(format!(
                        "spf_delay_ms {v} outside the 0..=600000 range FRR allows"
                    ));
                }
                cfg.ospf_spf_delay_ms = v;
            }
            "spf_hold_ms" => {
                let v: u32 = value.parse().map_err(|_| {
                    format!("bad spf_hold_ms '{value}' (expected milliseconds 0..=600000)")
                })?;
                if v > 600_000 {
                    return Err(format!(
                        "spf_hold_ms {v} outside the 0..=600000 range FRR allows"
                    ));
                }
                cfg.ospf_spf_hold_ms = v;
            }
            "spf_max_hold_ms" => {
                let v: u32 = value.parse().map_err(|_| {
                    format!("bad spf_max_hold_ms '{value}' (expected milliseconds 0..=600000)")
                })?;
                if v > 600_000 {
                    return Err(format!(
                        "spf_max_hold_ms {v} outside the 0..=600000 range FRR allows"
                    ));
                }
                cfg.ospf_spf_max_hold_ms = v;
            }
            // RFC 8665 section 3.2: the Segment Routing Global Base this
            // router advertises in its Router Information LSA. A
            // base without a range (or vice versa) is a config bug -
            // rejected, defaulted together in finalize() instead.
            "srgb_base" => {
                let base: u32 = value
                    .parse()
                    .map_err(|_| format!("bad srgb_base '{value}'"))?;
                if !(16..=1_048_575).contains(&base) {
                    return Err(format!(
                        "srgb_base {base} outside the MPLS label space 16..=1048575"
                    ));
                }
                cfg.ospf_srgb_base = Some(base);
            }
            "srgb_range" => {
                let range: u32 = value
                    .parse()
                    .map_err(|_| format!("bad srgb_range '{value}'"))?;
                if range == 0 {
                    return Err("srgb_range must be non-zero".into());
                }
                cfg.ospf_srgb_range = Some(range);
            }
            // RFC 8665 reception: resolve Prefix-SIDs learned from the
            // LSDB into MPLS labels and let the kernel mirror install
            // the RFC 8660 encap routes. Off by default (fail closed).
            "sr_receive" => {
                cfg.ospf_sr_receive = parse_bool_key("ospf.sr_receive", value)?;
            }
            // RFC 9513 section 5 reception (OSPFv3): project learned Locator
            // LSAs into the per-node SRv6 database and install the section 5
            // locator routes. Off by default (fail closed - the
            // `sr_receive` counterpart on the v3 plane).
            "srv6_receive" => {
                cfg.ospf_srv6_receive = parse_bool_key("ospf.srv6_receive", value)?;
            }
            // RFC 9513 section 2: advertise the RFC 9259 SRH O-flag in the
            // SRv6 Capabilities TLV (OSPFv3).
            "srv6_o_flag" => {
                cfg.ospf_srv6_o_flag = parse_bool_key("ospf.srv6_o_flag", value)?;
            }
            // RFC 8362 Extended-LSA mode (OSPFv3): originate the
            // Extended LSAs and use them for the SPF computation -
            // the `ExtendedLSASupport` knob of Appendix A.
            "extended_lsas" => {
                cfg.ospf_extended_lsas = parse_bool_key("ospf.extended_lsas", value)?;
            }
            // RFC 8476 Node MSD limits (RFC 9352 section 4 MSD types 41/42/
            // 44/45), advertised in the v3 RI LSA when set.
            "srv6_max_sl" => {
                cfg.ospf_srv6_max_sl = Some(
                    value
                        .parse()
                        .map_err(|_| format!("bad srv6_max_sl '{value}'"))?,
                );
            }
            "srv6_max_end_pop" => {
                cfg.ospf_srv6_max_end_pop = Some(
                    value
                        .parse()
                        .map_err(|_| format!("bad srv6_max_end_pop '{value}'"))?,
                );
            }
            "srv6_max_h_encaps" => {
                cfg.ospf_srv6_max_h_encaps = Some(
                    value
                        .parse()
                        .map_err(|_| format!("bad srv6_max_h_encaps '{value}'"))?,
                );
            }
            "srv6_max_end_d" => {
                cfg.ospf_srv6_max_end_d = Some(
                    value
                        .parse()
                        .map_err(|_| format!("bad srv6_max_end_d '{value}'"))?,
                );
            }
            _ => {
                return Err(format!(
                    "unknown ospf key '{key}' (typo protection; OSPF config fails closed)"
                ))
            }
        },
        "ospf.area" => {
            let Some(area) = cfg.ospf_areas.last_mut() else {
                return Err("key outside an ospf area block".into());
            };
            match key {
                "id" => {
                    area.id = Some(parse_area_id(value).ok_or_else(|| {
                        format!("bad area id '{value}' (integer or dotted quad)")
                    })?);
                }
                "type" => area.kind = Some(value.to_string()),
                "no_summary" => {
                    area.no_summary = Some(parse_bool_key("ospf.area.no_summary", value)?)
                }
                "stub_metric" => {
                    area.stub_metric = Some(
                        value
                            .parse()
                            .map_err(|_| format!("bad stub_metric '{value}'"))?,
                    );
                }
                _ => {
                    return Err(format!(
                        "unknown ospf area key '{key}' (typo protection; OSPF config fails closed)"
                    ))
                }
            }
        }
        "ospf.auth" => match key {
            "type" | "auth_type" => {
                let t = value.to_ascii_lowercase();
                match t.as_str() {
                    "null" | "none" | "off" => cfg.ospf_auth.auth_type = Some("null".into()),
                    "simple" | "simple-password" | "password" => {
                        cfg.ospf_auth.auth_type = Some("simple".into());
                    }
                    "md5" | "crypto" | "message-digest" => {
                        cfg.ospf_auth.auth_type = Some("crypto".into());
                    }
                    _ => {
                        return Err(format!(
                            "unknown ospf.auth type '{t}' (expected: null, simple, crypto)"
                        ));
                    }
                }
            }
            "password" => cfg.ospf_auth.password = Some(value.to_string()),
            "key" => cfg.ospf_auth.key = Some(value.to_string()),
            "key_id" => {
                let id: u8 = value
                    .parse()
                    .map_err(|_| format!("ospf.auth key_id '{value}' is not a u8 (0..=255)"))?;
                cfg.ospf_auth.key_id = Some(id);
            }
            "algorithm" => {
                let a = value.to_ascii_lowercase();
                match a.as_str() {
                    "hmac-sha256" | "hmac-sha-256" | "sha256" => {
                        cfg.ospf_auth.algorithm = Some("hmac-sha256".into());
                    }
                    "hmac-sha1" | "hmac-sha-1" | "sha1" => {
                        cfg.ospf_auth.algorithm = Some("hmac-sha1".into());
                    }
                    _ => {
                        return Err(format!(
                            "unknown ospf.auth algorithm '{a}' (expected: hmac-sha256, hmac-sha1)"
                        ));
                    }
                }
            }
            _ => {
                return Err(format!(
                    "unknown ospf_auth key '{key}' (typo protection; OSPF config fails closed)"
                ));
            }
        },
        "ospf.interface" => {
            let Some(iface) = cfg.ospf_interfaces.last_mut() else {
                return Err("key outside an ospf interface block".into());
            };
            match key {
                "name" => iface.name = Some(value.to_string()),
                "area" => {
                    iface.area = Some(
                        parse_area_id(value)
                            .ok_or_else(|| format!("bad area '{value}' (integer or dotted quad)"))?,
                    );
                }
                "cost" => {
                    iface.cost = Some(value.parse().map_err(|_| format!("bad cost '{value}'"))?);
                }
                "hello_interval" => {
                    iface.hello_interval = Some(
                        value
                            .parse()
                            .map_err(|_| format!("bad hello_interval '{value}'"))?,
                    );
                }
                "dead_interval" => {
                    iface.dead_interval = Some(
                        value
                            .parse()
                            .map_err(|_| format!("bad dead_interval '{value}'"))?,
                    );
                }
                // RFC 2328 Appendix B `RxmtInterval` (BIRD `rxmtint`,
                // FRR `retransmit-interval`). Whole seconds; the
                // daemon multiplies by 1_000 at session-build time.
                // `None` inherits [`DaemonConfig::ospf_rxmt_interval`].
                // A 0 s value is rejected for the same reason as the
                // global key - see the `ospf.rxmt_interval` arm above.
                "rxmt_interval" | "retransmit_interval" => {
                    let secs: u32 = value
                        .parse()
                        .map_err(|_| {
                            format!("bad rxmt_interval '{value}' (expected whole seconds)")
                        })?;
                    if secs == 0 {
                        return Err(
                            "rxmt_interval 0 is invalid - use a positive whole-seconds value"
                                .to_string(),
                        );
                    }
                    iface.rxmt_interval = Some(secs);
                }
                "priority" => {
                    iface.priority = Some(
                        value
                            .parse()
                            .map_err(|_| format!("bad priority '{value}'"))?,
                    );
                }
                "network_type" => {
                    let v = unquote_toml_value(value);
                    if !matches!(v, "p2p" | "point-to-point" | "broadcast") {
                        return Err(format!(
                            "bad network_type '{v}' (use \"p2p\" or \"broadcast\")"
                        ));
                    }
                    iface.network_type = Some(v.to_string());
                }
                "adj_sid" => {
                    iface.adj_sid = Some(
                        value
                            .parse()
                            .map_err(|_| format!("bad adj_sid '{value}'"))?,
                    );
                }
                // RFC 9513 section 9.1: the local End.X SID (OSPFv3 only -
                // validated against the configured locators at
                // finalize).
                "srv6_end_x" => {
                    let v = unquote_toml_value(value);
                    if v.parse::<std::net::Ipv6Addr>().is_err() {
                        return Err(format!("bad srv6_end_x '{v}' (IPv6 address)"));
                    }
                    iface.srv6_end_x = Some(v.to_string());
                }
                // RFC 9513 section 9.2: the per-neighbor LAN End.X base
                // (OSPFv3 broadcast segments only - validated against
                // the configured locators at finalize).
                "srv6_end_x_lan" => {
                    let v = unquote_toml_value(value);
                    if v.parse::<lr_core::addr::Prefix>().is_err() {
                        return Err(format!(
                            "bad srv6_end_x_lan '{v}' (IPv6 prefix, e.g. 2001:db8:a:1:ffff::/96)"
                        ));
                    }
                    iface.srv6_end_x_lan = Some(v.to_string());
                }
                // RFC 5340 section A.3.1 Instance ID (FRR `ipv6 ospf6
                // instance-id`, BIRD `instance id`): the community
                // tag for the interfaces of one link. The key is
                // v3-only - the finalize pass rejects it under v2,
                // where the same header slot is the authentication
                // AuType.
                "instance_id" => {
                    let v: u8 = value
                        .parse()
                        .map_err(|_| format!("bad instance_id '{value}' (0..=255)"))?;
                    iface.instance_id = Some(v);
                }
                _ => {
                    return Err(format!(
                        "unknown ospf interface key '{key}' (typo protection; OSPF config fails closed)"
                    ))
                }
            }
        }
        "ospf.mapping_server" => {
            let Some(ms) = cfg.ospf_mapping_servers.last_mut() else {
                return Err("key outside an ospf mapping-server block".into());
            };
            match key {
                "prefix" => ms.prefix = Some(value.to_string()),
                "sid" => {
                    ms.sid = Some(value.parse().map_err(|_| format!("bad sid '{value}'"))?);
                }
                "range_size" => {
                    ms.range_size = Some(
                        value
                            .parse()
                            .map_err(|_| format!("bad range_size '{value}'"))?,
                    );
                }
                "no_php" => ms.no_php = Some(parse_bool_key("ospf.mapping_server.no_php", value)?),
                _ => {
                    return Err(format!(
                        "unknown ospf mapping-server key '{key}' (typo protection; OSPF config fails closed)"
                    ))
                }
            }
        }
        "ospf.prefix_sid" => {
            let Some(sid) = cfg.ospf_prefix_sids.last_mut() else {
                return Err("key outside an ospf prefix-sid block".into());
            };
            match key {
                "prefix" => sid.prefix = Some(value.to_string()),
                "sid" => {
                    sid.sid = Some(
                        value
                            .parse()
                            .map_err(|_| format!("bad sid '{value}'"))?,
                    );
                }
                "node" => sid.node = Some(parse_bool_key("ospf.prefix_sid.node", value)?),
                "no_php" => sid.no_php = Some(parse_bool_key("ospf.prefix_sid.no_php", value)?),
                _ => {
                    return Err(format!(
                        "unknown ospf prefix-sid key '{key}' (typo protection; OSPF config fails closed)"
                    ))
                }
            }
        }
        "ospf.srv6_locator" => {
            let Some(loc) = cfg.ospf_srv6_locators.last_mut() else {
                return Err("key outside an ospf srv6-locator block".into());
            };
            match key {
                "prefix" => loc.prefix = Some(value.to_string()),
                "algorithm" => {
                    loc.algorithm = Some(
                        value
                            .parse()
                            .map_err(|_| format!("bad algorithm '{value}'"))?,
                    );
                }
                "metric" => {
                    loc.metric = Some(
                        value
                            .parse()
                            .map_err(|_| format!("bad metric '{value}'"))?,
                    );
                }
                "anycast" => loc.anycast = Some(parse_bool_key("ospf.srv6_locator.anycast", value)?),
                "sid" => loc.sid = Some(value.to_string()),
                "behavior" => {
                    loc.behavior = Some(
                        value
                            .parse()
                            .map_err(|_| format!("bad behavior '{value}'"))?,
                    );
                }
                "block_len" => {
                    loc.block_len = Some(
                        value
                            .parse()
                            .map_err(|_| format!("bad block_len '{value}'"))?,
                    );
                }
                "node_len" => {
                    loc.node_len = Some(
                        value
                            .parse()
                            .map_err(|_| format!("bad node_len '{value}'"))?,
                    );
                }
                "function_len" => {
                    loc.function_len = Some(
                        value
                            .parse()
                            .map_err(|_| format!("bad function_len '{value}'"))?,
                    );
                }
                "argument_len" => {
                    loc.argument_len = Some(
                        value
                            .parse()
                            .map_err(|_| format!("bad argument_len '{value}'"))?,
                    );
                }
                _ => {
                    return Err(format!(
                        "unknown ospf srv6-locator key '{key}' (typo protection; OSPF config fails closed)"
                    ))
                }
            }
        }
        _ => return Ok(false),
    }
    Ok(true)
}

/// Parse a targeted-peer spec (`ADDR`, `ADDR:PORT`, `[V6]:PORT`)
/// into its address and optional port. The bracketed form exists
/// because a bare IPv6 already uses colons; RFC 7552 makes v6 targeted
/// peers a first-class deployment.
pub(crate) fn parse_targeted_spec(spec: &str) -> Option<(lr_core::addr::IpAddr, Option<u16>)> {
    use std::str::FromStr;
    // Bracketed IPv6: `[2001:db8::1]` or `[2001:db8::1]:646`.
    if let Some(rest) = spec.strip_prefix('[') {
        let (inner, after) = rest.split_once(']')?;
        let addr = lr_core::addr::IpAddr::from_str(inner).ok()?;
        let port = match after.strip_prefix(':') {
            Some(p) => Some(p.parse().ok()?),
            None if after.is_empty() => None,
            _ => return None,
        };
        return Some((addr, port));
    }
    match spec.rsplit_once(':') {
        // `ADDR:PORT` - only when both halves parse; a bare IPv6 has
        // colons but no parseable port after the last one.
        Some((a, p)) => match (lr_core::addr::IpAddr::from_str(a), p.parse::<u16>()) {
            (Ok(addr), Ok(port)) => Some((addr, Some(port))),
            _ => lr_core::addr::IpAddr::from_str(spec)
                .ok()
                .map(|addr| (addr, None)),
        },
        None => lr_core::addr::IpAddr::from_str(spec)
            .ok()
            .map(|addr| (addr, None)),
    }
}

/// Validate a shell-like glob pattern. BIRD's `patmatch`
/// (lib/patmatch.c) accepts `*` (any sequence), `?` (any single
/// character) and `\` (escape next character). A pattern that ends
/// with a dangling `\` is malformed and rejected here - every other
/// byte is accepted.
///
/// This is a syntax-only check; the actual matching is [`glob_match`].
pub(crate) fn glob_pattern_validate(pattern: &str) -> Result<(), String> {
    let bytes = pattern.as_bytes();
    let mut i = 0;
    while i < bytes.len() {
        if bytes[i] == b'\\' {
            if i + 1 >= bytes.len() {
                return Err("dangling '\\' at end of pattern".to_string());
            }
            i += 2;
        } else {
            i += 1;
        }
    }
    Ok(())
}

/// Shell-like glob match (`*`, `?`, `\`) - same semantics as BIRD's
/// `patmatch` (lib/patmatch.c, 1998 Martin Mares). `*` matches any
/// (possibly empty) sequence of characters; `?` matches any single
/// character; `\` escapes the next character to make it literal.
///
/// Used by the `[[babel.interface]]` matcher to apply per-interface
/// parameters to a fleet of similar interfaces (`eth*`, `eth?`,
/// `wlp*`, etc.). The matcher is iterative on the `*` recursion -
/// matching `eth*` against `ethernet-extra-long` does not blow the
/// stack.
pub(crate) fn glob_match(pattern: &str, name: &str) -> bool {
    let p = pattern.as_bytes();
    let s = name.as_bytes();
    let mut pi = 0usize;
    let mut si = 0usize;
    let mut star_p: Option<usize> = None;
    let mut star_s: usize = 0;
    while si < s.len() {
        if pi < p.len() {
            match p[pi] {
                b'?' => {
                    pi += 1;
                    si += 1;
                    continue;
                }
                b'*' => {
                    star_p = Some(pi);
                    star_s = si;
                    pi += 1;
                    continue;
                }
                b'\\' if pi + 1 < p.len() => {
                    if p[pi + 1] == s[si] {
                        pi += 2;
                        si += 1;
                        continue;
                    }
                }
                c if c == s[si] => {
                    pi += 1;
                    si += 1;
                    continue;
                }
                _ => {}
            }
        }
        // No match - backtrack to the last `*` if we have one.
        if let Some(sp) = star_p {
            pi = sp + 1;
            star_s += 1;
            si = star_s;
        } else {
            return false;
        }
    }
    // Skip trailing `*` in the pattern; everything else must match
    // exactly (no leftover pattern bytes after the input ends).
    while pi < p.len() && p[pi] == b'*' {
        pi += 1;
    }
    pi == p.len()
}

/// Apply one `key = value` pair to the LDP schema: the `[ldp]`
/// globals plus the `[[ldp.interface]]` / `[[ldp.targeted]]` /
/// `[[ldp.bind]]` tables. Unknown keys are errors (fail closed - see
/// the parser). Returns `Ok(false)` for non-LDP sections so the caller
/// falls through.
fn apply_ldp_key(
    cfg: &mut DaemonConfig,
    section: &str,
    key: &str,
    value: &str,
) -> Result<bool, String> {
    match section {
        "ldp" => match key {
            "transport" => cfg.ldp_transport = Some(normalize_addr_value(value)),
            "transport_v6" => cfg.ldp_transport_v6 = Some(normalize_addr_value(value)),
            "md5_key" => cfg.ldp_md5_key = Some(value.to_string()),
            "prefer_ipv6" => {
                cfg.ldp_prefer_ipv6 = parse_bool_key("ldp.prefer_ipv6", value)?;
            }
            "install_kernel" => {
                cfg.ldp_install_kernel = parse_bool_key("ldp.install_kernel", value)?;
            }
            "label_min" => {
                cfg.ldp_label_min = value
                    .parse()
                    .map_err(|_| format!("bad label_min '{value}'"))?;
            }
            "label_max" => {
                cfg.ldp_label_max = value
                    .parse()
                    .map_err(|_| format!("bad label_max '{value}'"))?;
            }
            "transit_allocation" => {
                cfg.ldp_transit_allocation = parse_bool_key("ldp.transit_allocation", value)?;
            }
            "graceful_restart" => {
                cfg.ldp_graceful_restart = parse_bool_key("ldp.graceful_restart", value)?;
            }
            "gr_reconnect_ms" => {
                cfg.ldp_gr_reconnect_ms = value
                    .parse()
                    .map_err(|_| format!("bad gr_reconnect_ms '{value}'"))?;
            }
            "gr_recovery_ms" => {
                cfg.ldp_gr_recovery_ms = value
                    .parse()
                    .map_err(|_| format!("bad gr_recovery_ms '{value}'"))?;
            }
            "port" => {
                cfg.ldp_port = value
                    .parse()
                    .map_err(|_| format!("bad ldp port '{value}'"))?;
            }
            "keepalive_time" => {
                cfg.ldp_keepalive_time = value
                    .parse()
                    .map_err(|_| format!("bad keepalive_time '{value}'"))?;
            }
            "link_hold_time" => {
                cfg.ldp_link_hold = value
                    .parse()
                    .map_err(|_| format!("bad link_hold_time '{value}'"))?;
            }
            "targeted_hold_time" => {
                cfg.ldp_targeted_hold = value
                    .parse()
                    .map_err(|_| format!("bad targeted_hold_time '{value}'"))?;
            }
            "loop_detection" => {
                cfg.ldp_loop_detection = parse_bool_key("ldp.loop_detection", value)?;
            }
            "loop_hop_count_limit" => {
                cfg.ldp_loop_hc_limit = value
                    .parse()
                    .map_err(|_| format!("bad loop_hop_count_limit '{value}'"))?;
            }
            "loop_path_vector_limit" => {
                cfg.ldp_loop_pv_limit = value
                    .parse()
                    .map_err(|_| format!("bad loop_path_vector_limit '{value}'"))?;
            }
            _ => {
                return Err(format!(
                    "unknown ldp key '{key}' (typo protection; LDP config fails closed)"
                ))
            }
        },
        "ldp.interface" => {
            let Some(iface) = cfg.ldp_interfaces.last_mut() else {
                return Err("key outside an ldp interface block".into());
            };
            match key {
                "name" => iface.name = Some(value.to_string()),
                _ => {
                    return Err(format!(
                    "unknown ldp interface key '{key}' (typo protection; LDP config fails closed)"
                ))
                }
            }
        }
        "ldp.targeted" => {
            let Some(peer) = cfg.ldp_targeted.last_mut() else {
                return Err("key outside an ldp targeted block".into());
            };
            match key {
                "address" => peer.address = Some(normalize_addr_value(value)),
                _ => {
                    return Err(format!(
                    "unknown ldp targeted key '{key}' (typo protection; LDP config fails closed)"
                ))
                }
            }
        }
        "ldp.bind" => {
            let Some(bind) = cfg.ldp_binds.last_mut() else {
                return Err("key outside an ldp bind block".into());
            };
            match key {
                "prefix" => bind.prefix = Some(value.to_string()),
                "label" => {
                    bind.label = value.parse().map_err(|_| format!("bad label '{value}'"))?;
                }
                _ => {
                    return Err(format!(
                        "unknown ldp bind key '{key}' (typo protection; LDP config fails closed)"
                    ))
                }
            }
        }
        _ => return Ok(false),
    }
    Ok(true)
}

/// Apply one `[logging]` key. Recognised keys: `level`, `format`,
/// `color`, `file`, `targets` (an array of `name=level` directives).
/// Returns `Ok(false)` for keys outside the `[logging]` section so
/// the shared dispatch can try the next handler.
///
/// Fail-closed: a typo'd level or component name is a hard error so
/// the operator sees it at startup, not after a session drops without
/// a trace. The runtime conversion (`LogConfigSpec::finalise`) runs
/// the same validation a second time, so a CLI-only invocation that
/// bypasses the file parser still fails loudly.
fn apply_logging_key(
    cfg: &mut DaemonConfig,
    section: &str,
    key: &str,
    value: &str,
) -> Result<bool, String> {
    if section != "logging" {
        return Ok(false);
    }
    match key {
        "level" => {
            // Validate here so a typo surfaces at parse time, not at
            // finalise. The runtime conversion re-checks.
            if crate::daemon_logger::Severity::from_str(value).is_none() {
                return Err(format!(
                    "bad logging level '{value}' (expected error|warn|info|debug|trace)"
                ));
            }
            cfg.logging.level = value.to_string();
        }
        "format" => {
            if crate::daemon_logger::LogFormat::from_str(value).is_none() {
                return Err(format!(
                    "bad logging format '{value}' (expected plain|json)"
                ));
            }
            cfg.logging.format = value.to_string();
        }
        "color" => {
            if crate::daemon_logger::ColorMode::from_str(value).is_none() {
                return Err(format!(
                    "bad logging color '{value}' (expected auto|on|off)"
                ));
            }
            cfg.logging.color = value.to_string();
        }
        "file" => cfg.logging.file = Some(value.to_string()),
        "targets" => {
            // The value is the array-of-strings form - either the
            // bracketed spelling (`["a", "b"]`, the historical
            // TOML text form the grammar still accepts) or a
            // comma-separated list: split on commas, strip
            // whitespace, drop empties. Each directive is validated
            // at finalise time so a typo in one element surfaces
            // with its full context.
            let parsed = parse_str_array(value);
            cfg.logging.targets.extend(parsed);
        }
        "target" => {
            // Single directive convenience: `target = "bgp=debug"`.
            // Useful when an operator wants one override without the
            // array syntax.
            cfg.logging.targets.push(value.to_string());
        }
        _ => {
            return Err(format!(
                "unknown logging key '{key}' (typo protection; logging config fails closed)"
            ))
        }
    }
    Ok(true)
}

/// Apply one `[safety]` key. Recognised keys: the boolean
/// per-rule toggles (`reject_as_loop`, `reject_invalid_next_hop`,
/// `reject_empty_as_path_ebgp`, `reject_invalid_origin`,
/// `reject_excessive_as_loop`, `reject_oversized_as_path`,
/// `reject_martian_prefix`, `reject_martian_v4`, `reject_martian_v6`,
/// `reject_oversized_local_pref`, `enabled`), the numeric limits
/// (`max_as_path_loops`, `max_as_path_length`, `max_local_pref`), and
/// the exception arrays (`as_loop_exceptions`, `martian_exceptions`).
///
/// Fail-closed: a typo'd key, AS number or CIDR is a hard error.
fn apply_safety_key(
    cfg: &mut DaemonConfig,
    section: &str,
    key: &str,
    value: &str,
) -> Result<bool, String> {
    if section != "safety" {
        return Ok(false);
    }
    // All boolean keys in the `[safety]` section route through the
    // shared `parse_bool_key`, so the section accepts the same
    // boolean spellings the grammar documents
    // (`true|false|1|0|yes|no|on|off`) and fails closed on a typo.
    match key {
        "enabled" => cfg.safety.enabled = Some(parse_bool_key("safety.enabled", value)?),
        "reject_as_loop" => {
            cfg.safety.reject_as_loop = Some(parse_bool_key("safety.reject_as_loop", value)?)
        }
        "reject_invalid_next_hop" => {
            cfg.safety.reject_invalid_next_hop =
                Some(parse_bool_key("safety.reject_invalid_next_hop", value)?)
        }
        "reject_empty_as_path_ebgp" => {
            cfg.safety.reject_empty_as_path_ebgp =
                Some(parse_bool_key("safety.reject_empty_as_path_ebgp", value)?)
        }
        "reject_invalid_origin" => {
            cfg.safety.reject_invalid_origin =
                Some(parse_bool_key("safety.reject_invalid_origin", value)?)
        }
        "reject_excessive_as_loop" => {
            cfg.safety.reject_excessive_as_loop =
                Some(parse_bool_key("safety.reject_excessive_as_loop", value)?)
        }
        "max_as_path_loops" => {
            cfg.safety.max_as_path_loops = Some(
                value
                    .parse()
                    .map_err(|_| format!("bad max_as_path_loops '{value}' (0..=255)"))?,
            );
        }
        "reject_oversized_as_path" => {
            cfg.safety.reject_oversized_as_path =
                Some(parse_bool_key("safety.reject_oversized_as_path", value)?)
        }
        "max_as_path_length" => {
            cfg.safety.max_as_path_length =
                Some(value.parse().map_err(|_| {
                    format!("bad max_as_path_length '{value}' (non-negative integer)")
                })?);
        }
        "reject_martian_prefix" => {
            cfg.safety.reject_martian_prefix =
                Some(parse_bool_key("safety.reject_martian_prefix", value)?)
        }
        "reject_martian_v4" => {
            cfg.safety.reject_martian_v4 = Some(parse_bool_key("safety.reject_martian_v4", value)?)
        }
        "reject_martian_v6" => {
            cfg.safety.reject_martian_v6 = Some(parse_bool_key("safety.reject_martian_v6", value)?)
        }
        "reject_oversized_local_pref" => {
            cfg.safety.reject_oversized_local_pref =
                Some(parse_bool_key("safety.reject_oversized_local_pref", value)?)
        }
        "max_local_pref" => {
            cfg.safety.max_local_pref = Some(
                value
                    .parse()
                    .map_err(|_| format!("bad max_local_pref '{value}' (0..=4294967295)"))?,
            );
        }
        "as_loop_exceptions" => {
            // Array of ASN strings: ["65000", "65001"]. Each entry
            // is validated at finalise time so a typo surfaces there
            // with the offending value.
            cfg.safety.as_loop_exceptions.extend(parse_str_array(value));
        }
        "as_loop_exception" => {
            // Single-entry convenience: `as_loop_exception = "65000"`.
            cfg.safety.as_loop_exceptions.push(value.to_string());
        }
        "martian_exceptions" => {
            cfg.safety.martian_exceptions.extend(parse_str_array(value));
        }
        "martian_exception" => {
            cfg.safety.martian_exceptions.push(value.to_string());
        }
        _ => {
            return Err(format!(
                "unknown safety key '{key}' (typo protection; safety config fails closed)"
            ))
        }
    }
    Ok(true)
}

/// Apply one `key = value` pair under `[bgp_ls]` - fail-closed
/// (typo protection). Returns `Ok(false)` when the section is not
/// `bgp_ls` so the caller can keep walking the dispatch chain.
fn apply_bgp_ls_key(
    cfg: &mut DaemonConfig,
    section: &str,
    key: &str,
    value: &str,
) -> Result<bool, String> {
    if section != "bgp_ls" {
        return Ok(false);
    }
    match key {
        "enabled" => cfg.bgp_ls.enabled = parse_bool_key("bgp_ls.enabled", value)?,
        "as_number" => {
            cfg.bgp_ls.as_number = value
                .parse()
                .map_err(|_| format!("bad as_number '{value}' (0..=u32::MAX)"))?;
        }
        "bgp_ls_id" => {
            cfg.bgp_ls.bgp_ls_id = value
                .parse()
                .map_err(|_| format!("bad bgp_ls_id '{value}' (0..=u32::MAX)"))?;
        }
        "instance_id" => {
            cfg.bgp_ls.bgp_ls_instance_id = value
                .parse()
                .map_err(|_| format!("bad instance_id '{value}' (0..=u64::MAX)"))?;
        }
        "areas" => {
            // Array of area IDs (decimal or dotted quad). Each entry
            // is validated through `parse_area_id` so a typo surfaces
            // here, not at daemon start.
            let mut out = Vec::new();
            for s in parse_str_array(value) {
                let id = parse_area_id(&s)
                    .ok_or_else(|| format!("bad area '{s}' (decimal or dotted-quad)"))?;
                out.push(id);
            }
            cfg.bgp_ls.areas = out;
        }
        "area" => {
            // Single-entry convenience: `area = 0` (mirrors the OSPF
            // `area` key's singular form).
            let id = parse_area_id(value)
                .ok_or_else(|| format!("bad area '{value}' (decimal or dotted-quad)"))?;
            cfg.bgp_ls.areas.push(id);
        }
        _ => {
            return Err(format!(
                "unknown bgp_ls key '{key}' (typo protection; bgp_ls config fails closed)"
            ))
        }
    }
    Ok(true)
}

/// Apply one `key = value` pair to the current `[[peer]]` entry.
/// Returns `Ok(false)` when the key is not part of the schema so the
/// caller can surface an unknown-key warning.
fn apply_peer_key(peer: &mut PeerSpec, key: &str, value: &str) -> Result<bool, String> {
    match key {
        "name" => peer.name = Some(value.to_string()),
        "remote" => peer.remote = Some(normalize_addr_value(value)),
        "address" => peer.address = Some(normalize_addr_value(value)),
        "peer_as" => {
            let parsed: u32 = value.parse().map_err(|_| "bad peer_as".to_string())?;
            // RFC 7607 reserves AS 0; an explicit `peer_as = 0` here
            // would otherwise silently ride the inheritance merge as
            // an unset key and pick up the global value - a typo the
            // operator cannot see. Leaving the key out inherits the
            // global `peer_as`.
            if parsed == 0 {
                return Err(
                    "peer_as 0 is reserved (RFC 7607); leave the key out to inherit the global peer_as"
                        .to_string(),
                );
            }
            peer.peer_as = parsed;
        }
        "extends" => peer.extends = Some(value.to_string()),
        "hold_time" => peer.hold_time = Some(value.parse().map_err(|_| "bad hold_time")?),
        "mrai_ms" => peer.mrai_ms = Some(parse_mrai_ms("mrai_ms", value)?),
        "graceful_restart_time" => {
            peer.gr_restart_time = Some(value.parse().map_err(|_| "bad graceful_restart_time")?)
        }
        "llgr_stale_time" => {
            peer.llgr_stale_time = Some(value.parse().map_err(|_| "bad llgr_stale_time")?)
        }
        "llgr_max_stale_time" => {
            peer.llgr_max_stale_time = Some(value.parse().map_err(|_| "bad llgr_max_stale_time")?)
        }
        "local_address" => peer.local_address = Some(normalize_addr_value(value)),
        "local_address_v6" => peer.local_address_v6 = Some(normalize_addr_value(value)),
        // FRR `neighbor X next-hop-self [force]` / BIRD `next hop self`.
        // `false` is the explicit un-set (a template override turning
        // an inherited value back off), so it stays a `Some(false)`
        // rather than a reset.
        "next_hop_self" => peer.next_hop_self = Some(parse_bool_key("next_hop_self", value)?),
        "next_hop_self_force" => {
            peer.next_hop_self_force = Some(parse_bool_key("next_hop_self_force", value)?)
        }
        // BIRD `next hop keep` / FRR `neighbor X attribute-unchanged
        // next-hop`: the received NEXT_HOP survives even toward an
        // external peer.
        "next_hop_preserve" => {
            peer.next_hop_preserve = Some(parse_bool_key("next_hop_preserve", value)?)
        }
        "md5_key" => peer.md5_key = Some(value.to_string()),
        "tcp_ao_keys" => peer.tcp_ao_keys = Some(parse_str_array(value)),
        "tcp_ao_algorithm" => peer.tcp_ao_algorithm = Some(value.to_string()),
        "tcp_ao_maclen" => {
            peer.tcp_ao_maclen = Some(value.parse().map_err(|_| "bad tcp_ao_maclen")?)
        }
        "add_path" => peer.add_path = Some(parse_bool_key("add_path", value)?),
        "add_path_max_paths" => {
            peer.add_path_max_paths = Some(value.parse().map_err(|_| "bad add_path_max_paths")?)
        }
        "mp_families" => peer.mp_families = Some(parse_str_array(value)),
        "default_ipv4_unicast" => {
            peer.default_ipv4_unicast = Some(parse_bool_key("default_ipv4_unicast", value)?)
        }
        "allow_local_as" => {
            peer.allow_local_as = Some(match value.trim() {
                "any" | "allowas-any" => u32::MAX,
                "true" => 1,
                "false" => 0,
                other => other.parse().map_err(|_| {
                    format!("bad allow_local_as '{other}' (expected integer N, 'any', or 'true'/'false')")
                })?,
            });
        }
        "soft_reconfig_inbound" => {
            peer.soft_reconfig_inbound = Some(parse_bool_key("soft_reconfig_inbound", value)?)
        }
        "exchange_plane" => peer.exchange_plane = Some(parse_bool_key("exchange_plane", value)?),
        "exchange_plane_policy_role" => {
            peer.exchange_plane_policy_role = Some(parse_exchange_plane_policy_role(value)?);
        }
        "graceful_shutdown" => {
            peer.graceful_shutdown = Some(parse_bool_key("graceful_shutdown", value)?)
        }
        "extended_next_hop" => {
            peer.extended_next_hop = Some(parse_bool_key("extended_next_hop", value)?)
        }
        "extended_message" => {
            peer.extended_message = Some(parse_bool_key("extended_message", value)?)
        }
        "bgp_role" => peer.bgp_role = Some(parse_bgp_role_value(value)?),
        "hostname" => {
            peer.fqdn = Some((
                value.to_string(),
                peer.fqdn
                    .as_ref()
                    .map(|(_, d)| d.clone())
                    .unwrap_or_default(),
            ));
        }
        "domain_name" => {
            peer.fqdn = Some((
                peer.fqdn
                    .as_ref()
                    .map(|(h, _)| h.clone())
                    .unwrap_or_default(),
                value.to_string(),
            ));
        }
        "fqdn" => {
            // Accept `"hostname,domain"` as a single value for the
            // DSL, which does not have a natural pair syntax. A peer
            // that needs independent control uses `hostname` and
            // `domain_name` separately.
            let (h, d) = value
                .split_once(',')
                .map(|(h, d)| (h.trim().to_string(), d.trim().to_string()))
                .unwrap_or((value.to_string(), String::new()));
            peer.fqdn = Some((h, d));
        }
        "bfd_strict_mode" => peer.bfd_strict_mode = Some(parse_bool_key("bfd_strict_mode", value)?),
        "software_version" => peer.software_version = Some(value.to_string()),
        "software_version_encoding" => {
            peer.software_version_encoding = Some(parse_software_version_encoding(value)?);
        }
        "paths_limit" => peer.paths_limit = Some(parse_paths_limit(value)?),
        "paths_limit_action" => {
            peer.paths_limit_action = Some(parse_paths_limit_action(value)?);
        }
        "paths_limit_cease_subcode" => {
            peer.paths_limit_cease_subcode = Some(parse_paths_limit_cease_subcode(value)?);
        }
        "link_local_next_hop" => {
            peer.link_local_next_hop = Some(parse_bool_key("link_local_next_hop", value)?)
        }
        "orf" => peer.orf = Some(parse_orf_entries(value)?),
        "orf_entries" => peer.orf_entries = Some(parse_orf_prefix_entries(value)?),
        "gtsm" => peer.gtsm_hops = parse_gtsm("peer.gtsm", value)?,
        "max_prefixes" => {
            let n: u32 = value
                .parse()
                .map_err(|_| format!("bad max_prefixes '{value}' (expected an integer)"))?;
            if n == 0 {
                return Err(
                    "bad max_prefixes '0' (must be >= 1; omit the key for no limit)".to_string(),
                );
            }
            peer.max_prefixes = Some(n);
        }
        "max_prefix_action" => {
            peer.max_prefix_action = Some(parse_max_prefix_action(value)?.name().to_string());
        }
        "max_prefix_threshold" => {
            let pct: u8 = value
                .parse()
                .map_err(|_| "bad max_prefix_threshold (expected 0..=100)")?;
            if pct > 100 {
                return Err("bad max_prefix_threshold (expected 0..=100)".to_string());
            }
            peer.max_prefix_threshold = Some(pct);
        }
        "max_prefix_restart_time" => {
            peer.max_prefix_restart_time =
                Some(value.parse().map_err(|_| "bad max_prefix_restart_time")?)
        }
        "bfd" => peer.bfd = Some(parse_bool_key("bfd", value)?),
        "bfd_multihop" => peer.bfd_multihop = Some(parse_bool_key("bfd_multihop", value)?),
        // RFC 4456 section 3 route-reflector client flag. The local speaker's
        // route-reflector enabled flag and cluster id are router-wide
        // (the daemon owns the cluster id; the local speaker is one
        // route reflector), so the per-peer key only flips the client
        // membership for this session.
        "route_reflector_client" => {
            peer.route_reflector_client = Some(parse_bool_key("route_reflector_client", value)?)
        }
        // FRR `neighbor X shutdown` / BIRD `disabled`: the peer is
        // administratively down. The daemon's connector stays passive
        // and the listener refuses inbound SYNs from this peer's
        // address. `shutdown = false` explicitly undoes a previously-
        // set shutdown (FRR `no neighbor X shutdown`, BIRD
        // `disabled no`).
        "shutdown" => peer.shutdown = Some(parse_bool_key("shutdown", value)?),
        "import" => peer.import = Some(value.to_string()),
        "export" => peer.export = Some(value.to_string()),
        "import_filter" => peer.import_filter = Some(value.to_string()),
        "export_filter" => peer.export_filter = Some(value.to_string()),
        _ => return Ok(false), // unknown key - caller warns
    }
    Ok(true)
}

/// Shared configuration-file entry point: daemon
/// startup ([`parse_args`]), SIGHUP / API `reload` (`daemon.rs`) and
/// the `lr-daemon config check` validator all load through this one
/// function, so the set of configs a daemon accepts is exactly the set
/// `check` accepts and the three surfaces cannot drift apart.
///
/// Reads `path`, resolves the dialect (the `--config-dialect` override
/// wins, else the content is recognised) and parses into `cfg` through
/// `crate::compat::load_config_text` - BIRD / FRR files go through the
/// compat surface and land in the same typed IR. A TOML file answers
/// with `crate::compat::TOML_LOAD_REMOVAL_ERROR` unless `toml` names
/// the one-way conversion reader (`config to-dsl` - the only
/// [`crate::compat::TomlLoad::Convert`] caller). On success the IR
/// carries `config_path` / `config_dialect`; parse warnings stay in
/// `cfg.warnings` for the caller to present in its own voice.
pub(crate) fn load_config_file(
    path: &str,
    forced: Option<crate::compat::Dialect>,
    cfg: &mut DaemonConfig,
    toml: crate::compat::TomlLoad,
) -> Result<(), String> {
    let text =
        std::fs::read_to_string(path).map_err(|e| format!("cannot read config {path}: {e}"))?;
    crate::compat::load_config_text(
        &text,
        forced,
        Some((path, std::path::Path::new(path))),
        cfg,
        toml,
    )?;
    if cfg.config_dialect.is_none() {
        cfg.config_dialect = forced
            .map(|d| d.name().to_string())
            .or_else(|| crate::compat::detect_dialect(&text).map(|d| d.name().to_string()));
    }
    // Remember the file so `status` can show it and SIGHUP / `reload`
    // can re-apply it.
    cfg.config_path = Some(path.to_string());
    Ok(())
}

/// Parse a numeric CLI flag value, failing closed on a typo. The
/// silent `unwrap_or(default)` predecessor turned `--hold-time 9O`
/// into 90 and `--local-as 64S12` into AS 0 without a word - the
/// flag surface now fails the same way the config-file surface does.
fn cli_num<T: std::str::FromStr>(flag: &str, value: &str) -> Result<T, ExitCode> {
    value.parse().map_err(|_| {
        eprintln!("bad {flag} '{value}' (expected an integer)");
        ExitCode::from(2)
    })
}

/// Every flag that consumes one value. Each has a match arm of the
/// shape `"--flag" if i + 1 < args.len()` below - the guard means a
/// bare spelling of the flag as the LAST argument matches no arm and
/// reaches the fallthrough. The fallthrough consults this list so the
/// operator hears "`--flag` needs a value" instead of "unknown arg",
/// which sent them looking for a flag-name typo instead of the
/// missing value. Add every new value flag to this list;
/// [`tests::value_flag_list_matches_the_guarded_arms`] fails when the
/// list and the arms drift apart.
const VALUE_FLAGS: &[&str] = &[
    "--add-path-max",
    "--api-socket",
    "--babel-group",
    "--babel-key",
    "--babel-pc-window",
    "--babel-port",
    "--bfd-min-rx-ms",
    "--bfd-min-tx-ms",
    "--bfd-multiplier",
    "--bgp-ls-area",
    "--bgp-ls-as",
    "--bgp-ls-id",
    "--bgp-ls-instance-id",
    "--bmp-target",
    "--config",
    "--config-dialect",
    "--ebgp-policy",
    "--exchange-plane-key",
    "--exchange-plane-policy-role",
    "--graceful-restart",
    "--group",
    "--hold-time",
    "--labeled-network",
    "--ldp-bind",
    "--ldp-interface",
    "--ldp-keepalive",
    "--ldp-label-max",
    "--ldp-label-min",
    "--ldp-link-hold",
    "--ldp-loop-hc-limit",
    "--ldp-loop-pv-limit",
    "--ldp-md5-key",
    "--ldp-port",
    "--ldp-targeted",
    "--ldp-targeted-hold",
    "--ldp-transport",
    "--ldp-transport-v6",
    "--listen",
    "--llgr",
    "--llgr-max-stale",
    "--local-address",
    "--local-address-v6",
    "--local-as",
    "--log-color",
    "--log-file",
    "--log-format",
    "--log-level",
    "--log-target",
    "--max-prefix-action",
    "--max-prefix-restart-time",
    "--max-prefix-threshold",
    "--max-prefixes",
    "--md5-key",
    "--metrics-addr",
    "--mp-family",
    "--mrai-ms",
    "--mrt-feed",
    "--mrt-feed-cap",
    "--network",
    "--ospf-area",
    "--ospf-auth-algorithm",
    "--ospf-authentication-algorithm",
    "--ospf-auth-key",
    "--ospf-authentication-key",
    "--ospf-auth-key-id",
    "--ospf-authentication-key-id",
    "--ospf-auth-password",
    "--ospf-authentication-password",
    "--ospf-auth-type",
    "--ospf-authentication-type",
    "--ospf-dead-interval",
    "--ospf-gr-state-file",
    "--ospf-grace-period",
    "--ospf-hello-interval",
    "--ospf-helper-grace-cap",
    "--ospf-interface",
    "--ospf-rxmt-interval",
    "--ospf-retransmit-interval",
    "--ospf-spf-delay-ms",
    "--ospf-spf-hold-ms",
    "--ospf-spf-max-hold-ms",
    "--ospf-srv6-locator",
    "--ospf-version",
    "--peer",
    "--peer-as",
    "--protocol",
    "--router-id",
    "--rpki-cache",
    "--rpki-expire",
    "--rpki-refresh",
    "--rpki-retry",
    "--shutdown-drain-max-wait",
    "--shutdown-drain-rate",
    "--shutdown-mode",
    "--tcp-ao-alg",
    "--tcp-ao-key",
    "--tcp-ao-maclen",
    "--user",
];

pub(crate) fn parse_args() -> Result<DaemonConfig, ExitCode> {
    let args: Vec<String> = std::env::args().collect();
    parse_args_from(&args)
}

/// Parse the daemon's command line. Pure in `args` (the config file
/// named by `--config` still loads - that is the documented behaviour
/// of the flag), so tests can drive every arm without touching the
/// process environment.
fn parse_args_from(args: &[String]) -> Result<DaemonConfig, ExitCode> {
    let mut cfg = DaemonConfig::with_defaults();
    let mut config_path: Option<String> = None;
    let mut config_dialect: Option<String> = None;
    // rc.3 multi-protocol: `--protocol` is repeatable and every value
    // may carry a comma-separated list (`--protocol bgp --protocol
    // ospf` == `--protocol bgp,ospf`). The flags accumulate here and
    // merge into `cfg.protocol` below, before the config file load -
    // so a `protocol`/`protocols` key in the file still overrides the
    // CLI, exactly like every other overlapping key.
    let mut protocol_flags: Vec<String> = Vec::new();
    // Whether --mrt-feed-cap appeared on the command line. The cap is
    // only meaningful with --mrt-feed; the post-parse check below
    // refuses the orphan flag instead of letting the daemon start and
    // silently ignore it. The check cannot run at flag-parse time: a
    // config file may carry the `mrt_feed` key the cap bounds.
    let mut mrt_feed_cap_flag = false;
    let mut i = 1;
    while i < args.len() {
        let a = args[i].as_str();
        match a {
            "--config" if i + 1 < args.len() => {
                config_path = Some(args[i + 1].clone());
                i += 2;
            }
            "--config-dialect" if i + 1 < args.len() => {
                match crate::compat::Dialect::from_flag(&args[i + 1]) {
                    Ok(_) => config_dialect = Some(args[i + 1].clone()),
                    Err(e) => {
                        eprintln!("error: {e}");
                        return Err(ExitCode::from(2));
                    }
                }
                i += 2;
            }
            "--local-as" if i + 1 < args.len() => {
                cfg.local_as = cli_num("--local-as", &args[i + 1])?;
                i += 2;
            }
            "--peer-as" if i + 1 < args.len() => {
                cfg.peer_as = cli_num("--peer-as", &args[i + 1])?;
                i += 2;
            }
            "--router-id" if i + 1 < args.len() => {
                cfg.router_id = args[i + 1].clone();
                i += 2;
            }
            // Repeatable: each --peer adds one outbound peer using the
            // global --peer-as (per-peer AS requires a TOML [[peer]]).
            "--peer" if i + 1 < args.len() => {
                cfg.peers.push(PeerSpec {
                    remote: Some(normalize_addr_value(&args[i + 1])),
                    ..Default::default()
                });
                i += 2;
            }
            "--listen" if i + 1 < args.len() => {
                // Repeatable: every occurrence adds one listen
                // address (the DSL `listen_addr` statement matches).
                let addr = normalize_addr_value(&args[i + 1]);
                if !cfg.listen_addrs.contains(&addr) {
                    cfg.listen_addrs.push(addr);
                }
                i += 2;
            }
            "--local-address" if i + 1 < args.len() => {
                cfg.local_address = Some(normalize_addr_value(&args[i + 1]));
                i += 2;
            }
            "--network" if i + 1 < args.len() => {
                cfg.networks.push(args[i + 1].clone());
                i += 2;
            }
            "--mrt-feed" if i + 1 < args.len() => {
                cfg.mrt_feed = Some(args[i + 1].clone());
                i += 2;
            }
            "--mrt-feed-cap" if i + 1 < args.len() => {
                cfg.mrt_feed_cap = cli_num("--mrt-feed-cap", &args[i + 1])?;
                mrt_feed_cap_flag = true;
                i += 2;
            }
            "--labeled-network" if i + 1 < args.len() => {
                cfg.labeled_networks.push(args[i + 1].clone());
                i += 2;
            }
            "--hold-time" if i + 1 < args.len() => {
                cfg.hold_time = cli_num("--hold-time", &args[i + 1])?;
                i += 2;
            }
            "--mrai-ms" if i + 1 < args.len() => {
                // The RFC 4271 section 9.2.1.1 pacing the DSL `bgp.mrai_ms` key
                // and the per-peer `mrai_ms` carry - the same value and
                // range check both frontends apply, so the flag shares
                // `parse_mrai_ms` instead of a bare `cli_num`.
                cfg.mrai_ms = Some(parse_mrai_ms("--mrai-ms", &args[i + 1]).map_err(|e| {
                    eprintln!("{e}");
                    ExitCode::from(2)
                })?);
                i += 2;
            }
            "--graceful-restart" if i + 1 < args.len() => {
                cfg.gr_restart_time = cli_num("--graceful-restart", &args[i + 1])?;
                i += 2;
            }
            // RFC 4724 section 4.1 restart state: the recovery-run posture
            // (the FIB survived the restart). The orchestrator passes
            // it on the restart invocation only.
            "--graceful-restart-state" => {
                cfg.gr_restart_state = true;
                i += 1;
            }
            "--llgr" if i + 1 < args.len() => {
                cfg.llgr_stale_time = cli_num("--llgr", &args[i + 1])?;
                i += 2;
            }
            "--llgr-max-stale" if i + 1 < args.len() => {
                cfg.llgr_max_stale_time = cli_num("--llgr-max-stale", &args[i + 1])?;
                i += 2;
            }
            "--md5-key" if i + 1 < args.len() => {
                cfg.md5_key = Some(args[i + 1].clone());
                i += 2;
            }
            "--tcp-ao-key" if i + 1 < args.len() => {
                cfg.tcp_ao_keys.push(args[i + 1].clone());
                i += 2;
            }
            "--tcp-ao-alg" if i + 1 < args.len() => {
                cfg.tcp_ao_algorithm = args[i + 1].clone();
                i += 2;
            }
            "--tcp-ao-maclen" if i + 1 < args.len() => {
                cfg.tcp_ao_maclen = cli_num("--tcp-ao-maclen", &args[i + 1])?;
                i += 2;
            }
            "--bmp-target" if i + 1 < args.len() => {
                cfg.bmp_target = Some(args[i + 1].clone());
                i += 2;
            }
            "--ebgp-policy" if i + 1 < args.len() => {
                let v = args[i + 1].as_str();
                if v != "rfc8212" && v != "accept-all" {
                    // Fail closed: an unknown mode must not silently
                    // fall back to the permissive behaviour.
                    eprintln!("bad --ebgp-policy '{}' (expected rfc8212 or accept-all)", v);
                    return Err(ExitCode::from(2));
                }
                cfg.ebgp_policy = v.to_string();
                i += 2;
            }
            "--enforce-first-as" => {
                cfg.enforce_first_as = true;
                i += 1;
            }
            "--no-enforce-first-as" => {
                cfg.enforce_first_as = false;
                i += 1;
            }
            "--bestpath-compare-routerid" => {
                cfg.bestpath_compare_routerid = true;
                i += 1;
            }
            "--no-bestpath-compare-routerid" => {
                cfg.bestpath_compare_routerid = false;
                i += 1;
            }
            "--always-compare-med" => {
                cfg.always_compare_med = true;
                i += 1;
            }
            "--no-always-compare-med" => {
                cfg.always_compare_med = false;
                i += 1;
            }
            "--missing-med-as-infinity" => {
                cfg.missing_med_as_infinity = true;
                i += 1;
            }
            "--no-missing-med-as-infinity" => {
                cfg.missing_med_as_infinity = false;
                i += 1;
            }
            "--count-confed-in-path-len" => {
                cfg.count_confed_in_path_len = true;
                i += 1;
            }
            "--no-count-confed-in-path-len" => {
                cfg.count_confed_in_path_len = false;
                i += 1;
            }
            "--prefer-externals" => {
                cfg.prefer_externals = true;
                i += 1;
            }
            "--no-prefer-externals" => {
                cfg.prefer_externals = false;
                i += 1;
            }
            "--compare-igp-metric" => {
                cfg.compare_igp_metric = true;
                i += 1;
            }
            "--no-compare-igp-metric" => {
                cfg.compare_igp_metric = false;
                i += 1;
            }
            "--prefer-next-hop-self" => {
                cfg.prefer_next_hop_self = true;
                i += 1;
            }
            "--no-prefer-next-hop-self" => {
                cfg.prefer_next_hop_self = false;
                i += 1;
            }
            "--default-ipv4-unicast" => {
                cfg.default_ipv4_unicast = true;
                i += 1;
            }
            "--no-default-ipv4-unicast" => {
                cfg.default_ipv4_unicast = false;
                i += 1;
            }
            "--allow-local-as" => {
                // FRR `neighbor X allowas-in` defaults to N=1 when
                // no argument is given.
                let n = match args.get(i + 1) {
                    Some(v) if !v.starts_with("--") => cli_num("--allow-local-as", v)?,
                    _ => 1,
                };
                cfg.allow_local_as = n;
                i += if args
                    .get(i + 1)
                    .map(|v| !v.starts_with("--"))
                    .unwrap_or(false)
                {
                    2
                } else {
                    1
                };
            }
            "--allowas-any" => {
                cfg.allow_local_as = u32::MAX;
                i += 1;
            }
            "--soft-reconfig-inbound" => {
                cfg.soft_reconfig_inbound = true;
                i += 1;
            }
            "--no-soft-reconfig-inbound" => {
                cfg.soft_reconfig_inbound = false;
                i += 1;
            }
            "--exchange-plane" => {
                cfg.exchange_plane = true;
                i += 1;
            }
            "--no-exchange-plane" => {
                cfg.exchange_plane = false;
                i += 1;
            }
            "--exchange-plane-key" if i + 1 < args.len() => {
                cfg.exchange_plane_keys.push(args[i + 1].clone());
                i += 2;
            }
            "--exchange-plane-policy-role" if i + 1 < args.len() => {
                cfg.exchange_plane_policy_role =
                    match parse_exchange_plane_policy_role(&args[i + 1]) {
                        Ok(v) => v,
                        Err(e) => {
                            eprintln!("bad --exchange-plane-policy-role '{e}'");
                            return Err(ExitCode::from(2));
                        }
                    };
                i += 2;
            }
            // BGP-LS speaker (RFC 7752 daemon wiring). The
            // master switch advertises the BGP-LS family on every BGP
            // session; `--bgp-ls-as`, `--bgp-ls-id`, `--bgp-ls-area`
            // configure the speaker identity and the area subset.
            // Repeated `--bgp-ls-area` flags append (mirrors `--network`).
            "--bgp-ls" => {
                cfg.bgp_ls.enabled = true;
                i += 1;
            }
            "--no-bgp-ls" => {
                cfg.bgp_ls.enabled = false;
                i += 1;
            }
            "--bgp-ls-as" if i + 1 < args.len() => {
                match args[i + 1].parse::<u32>() {
                    Ok(v) => cfg.bgp_ls.as_number = v,
                    Err(_) => {
                        eprintln!("bad --bgp-ls-as '{}' (expected integer)", args[i + 1]);
                        return Err(ExitCode::from(2));
                    }
                }
                i += 2;
            }
            "--bgp-ls-id" if i + 1 < args.len() => {
                match args[i + 1].parse::<u32>() {
                    Ok(v) => cfg.bgp_ls.bgp_ls_id = v,
                    Err(_) => {
                        eprintln!("bad --bgp-ls-id '{}' (expected integer)", args[i + 1]);
                        return Err(ExitCode::from(2));
                    }
                }
                i += 2;
            }
            "--bgp-ls-instance-id" if i + 1 < args.len() => {
                match args[i + 1].parse::<u64>() {
                    Ok(v) => cfg.bgp_ls.bgp_ls_instance_id = v,
                    Err(_) => {
                        eprintln!(
                            "bad --bgp-ls-instance-id '{}' (expected 0..=u64::MAX)",
                            args[i + 1]
                        );
                        return Err(ExitCode::from(2));
                    }
                }
                i += 2;
            }
            "--bgp-ls-area" if i + 1 < args.len() => {
                match parse_area_id(&args[i + 1]) {
                    Some(id) => cfg.bgp_ls.areas.push(id),
                    None => {
                        eprintln!(
                            "bad --bgp-ls-area '{}' (decimal or dotted-quad)",
                            args[i + 1]
                        );
                        return Err(ExitCode::from(2));
                    }
                }
                i += 2;
            }
            "--install-kernel-routes" => {
                cfg.install_kernel = true;
                i += 1;
            }
            "--add-path" => {
                cfg.add_path = true;
                i += 1;
            }
            "--add-path-max" if i + 1 < args.len() => {
                cfg.add_path_max_paths = cli_num("--add-path-max", &args[i + 1])?;
                i += 2;
            }
            "--mp-family" if i + 1 < args.len() => {
                cfg.mp_families.push(args[i + 1].clone());
                i += 2;
            }
            "--extended-next-hop" => {
                cfg.extended_next_hop = true;
                i += 1;
            }
            "--local-address-v6" if i + 1 < args.len() => {
                cfg.local_address_v6 = Some(normalize_addr_value(&args[i + 1]));
                i += 2;
            }
            "--gtsm" => {
                // Bare --gtsm -> single-hop (TTL=255). --gtsm N ->
                // multihop. A value that is present but does not
                // parse is a typo, not an implicit single-hop - and
                // 0/255 fall into `Gtsm::multihop`'s 1..=254 assert,
                // so they are rejected here with a message instead of
                // panicking at config build.
                if i + 1 < args.len() && !args[i + 1].starts_with("--") {
                    let hops: u8 = cli_num("--gtsm", &args[i + 1])?;
                    if hops == 0 || hops == 255 {
                        eprintln!(
                            "bad --gtsm '{}' (a multihop hop count is 1..=254; \
                             a bare --gtsm arms the single-hop filter)",
                            args[i + 1]
                        );
                        return Err(ExitCode::from(2));
                    }
                    cfg.gtsm_hops = Some(hops);
                    i += 2;
                    continue;
                }
                cfg.gtsm_hops = Some(1); // single-hop
                i += 1;
            }
            "--max-prefixes" if i + 1 < args.len() => {
                let n: u32 = cli_num("--max-prefixes", &args[i + 1])?;
                if n == 0 {
                    eprintln!("bad --max-prefixes '0' (must be >= 1; omit the flag for no limit)");
                    return Err(ExitCode::from(2));
                }
                cfg.max_prefixes = Some(n);
                i += 2;
            }
            "--max-prefix-action" if i + 1 < args.len() => {
                match parse_max_prefix_action(&args[i + 1]) {
                    Ok(action) => cfg.max_prefix_action = action.name().to_string(),
                    Err(e) => {
                        eprintln!("bad --max-prefix-action: {e}");
                        return Err(ExitCode::from(2));
                    }
                }
                i += 2;
            }
            "--max-prefix-threshold" if i + 1 < args.len() => {
                let pct: u8 = cli_num("--max-prefix-threshold", &args[i + 1])?;
                if pct > 100 {
                    eprintln!("--max-prefix-threshold is a percentage (0..=100), got {pct}");
                    return Err(ExitCode::from(2));
                }
                cfg.max_prefix_threshold = pct;
                i += 2;
            }
            "--max-prefix-restart-time" if i + 1 < args.len() => {
                cfg.max_prefix_restart_time = cli_num("--max-prefix-restart-time", &args[i + 1])?;
                i += 2;
            }
            "--bfd" => {
                cfg.bfd_enabled = true;
                i += 1;
            }
            "--bfd-multihop" => {
                cfg.bfd_multihop = true;
                i += 1;
            }
            "--bfd-min-tx-ms" if i + 1 < args.len() => {
                let ms: u32 = cli_num("--bfd-min-tx-ms", &args[i + 1])?;
                check_bfd_interval_ms("--bfd-min-tx-ms", ms, 0).map_err(|e| {
                    eprintln!("{e}");
                    ExitCode::from(2)
                })?;
                cfg.bfd_min_tx_ms = ms;
                i += 2;
            }
            "--bfd-min-rx-ms" if i + 1 < args.len() => {
                let ms: u32 = cli_num("--bfd-min-rx-ms", &args[i + 1])?;
                check_bfd_interval_ms("--bfd-min-rx-ms", ms, 0).map_err(|e| {
                    eprintln!("{e}");
                    ExitCode::from(2)
                })?;
                cfg.bfd_min_rx_ms = ms;
                i += 2;
            }
            "--bfd-multiplier" if i + 1 < args.len() => {
                cfg.bfd_multiplier = cli_num("--bfd-multiplier", &args[i + 1])?;
                i += 2;
            }
            "--protocol" if i + 1 < args.len() => {
                protocol_flags.push(args[i + 1].clone());
                i += 2;
            }
            "--babel-group" if i + 1 < args.len() => {
                cfg.babel_group = Some(args[i + 1].clone());
                i += 2;
            }
            "--babel-port" if i + 1 < args.len() => {
                cfg.babel_port = cli_num("--babel-port", &args[i + 1])?;
                i += 2;
            }
            "--babel-key" if i + 1 < args.len() => {
                // Repeatable: every flag adds one key. The default algorithm
                // is HMAC-SHA256 (RFC 8967 section 4.1 mandatory); TOML
                // `[[babel.key]]` tables allow per-key algorithm selection
                // and per-interface scoping via `interface = "eth*"`.
                cfg.babel_keys.push(BabelKeySpec {
                    secret: Some(args[i + 1].clone()),
                    algorithm: None,
                    interface: None,
                });
                i += 2;
            }
            "--babel-accept-unauthenticated" => {
                cfg.babel_accept_unauthenticated = true;
                i += 1;
            }
            "--babel-no-pc-split" => {
                cfg.babel_split_unicast_multicast = false;
                i += 1;
            }
            "--babel-pc-window" if i + 1 < args.len() => {
                cfg.babel_pc_window = cli_num("--babel-pc-window", &args[i + 1])?;
                i += 2;
            }
            // Repeatable: each --ospf-interface adds one interface; its
            "--ospf-version" if i + 1 < args.len() => {
                match args[i + 1].as_str() {
                    "2" | "v2" => cfg.ospf_version = "v2".to_string(),
                    "3" | "v3" => cfg.ospf_version = "v3".to_string(),
                    other => {
                        eprintln!("invalid OSPF version '{other}' (use \"v2\" or \"v3\")");
                        return Err(ExitCode::from(2));
                    }
                }
                i += 2;
            }
            // area defaults to --ospf-area (resolved in finalize).
            "--ospf-interface" if i + 1 < args.len() => {
                cfg.ospf_interfaces.push(OspfIfSpec {
                    name: Some(args[i + 1].clone()),
                    ..Default::default()
                });
                i += 2;
            }
            "--ospf-area" if i + 1 < args.len() => {
                match parse_area_id(&args[i + 1]) {
                    Some(id) => cfg.ospf_area = id,
                    None => {
                        eprintln!("invalid area id: {}", args[i + 1]);
                        return Err(ExitCode::from(2));
                    }
                }
                i += 2;
            }
            "--ospf-hello-interval" if i + 1 < args.len() => {
                cfg.ospf_hello_interval = cli_num("--ospf-hello-interval", &args[i + 1])?;
                i += 2;
            }
            "--ospf-dead-interval" if i + 1 < args.len() => {
                cfg.ospf_dead_interval = cli_num("--ospf-dead-interval", &args[i + 1])?;
                i += 2;
            }
            // RFC 2328 Appendix B `RxmtInterval` (BIRD `rxmtint`, FRR
            // `retransmit-interval`). Whole seconds; the daemon multiplies
            // by 1_000 at session-build time. A 0 s value is rejected
            // (it would busy-spin the retransmit poll loop) and a
            // value that does not parse is a typo and fails the parse
            // like every other flag.
            "--ospf-rxmt-interval" | "--ospf-retransmit-interval" if i + 1 < args.len() => {
                // The DSL rejects 0 ("use a positive whole-seconds
                // value") because a 0 s interval busy-spins the
                // retransmit poll loop; the CLI rejects it too instead
                // of silently clamping to 1 - the same directive must
                // behave the same in every frontend.
                let secs = cli_num::<u32>("--ospf-rxmt-interval", &args[i + 1])?;
                if secs == 0 {
                    eprintln!(
                        "--ospf-rxmt-interval 0 is invalid - use a positive whole-seconds value"
                    );
                    return Err(ExitCode::from(2));
                }
                cfg.ospf_rxmt_interval = secs;
                i += 2;
            }
            // FRR `timers throttle spf D H M`: SPF-run pacing. Same
            // three legs as the `[ospf] spf_*_ms` keys, ms-grained and
            // clamped to FRR's `(0-600000)` command ranges; the shared
            // validation keeps the two frontends from drifting.
            "--ospf-spf-delay-ms" if i + 1 < args.len() => {
                let v = cli_num::<u32>("--ospf-spf-delay-ms", &args[i + 1])?;
                if v > 600_000 {
                    eprintln!("--ospf-spf-delay-ms {v} outside the 0..=600000 range FRR allows");
                    return Err(ExitCode::from(2));
                }
                cfg.ospf_spf_delay_ms = v;
                i += 2;
            }
            "--ospf-spf-hold-ms" if i + 1 < args.len() => {
                let v = cli_num::<u32>("--ospf-spf-hold-ms", &args[i + 1])?;
                if v > 600_000 {
                    eprintln!("--ospf-spf-hold-ms {v} outside the 0..=600000 range FRR allows");
                    return Err(ExitCode::from(2));
                }
                cfg.ospf_spf_hold_ms = v;
                i += 2;
            }
            "--ospf-spf-max-hold-ms" if i + 1 < args.len() => {
                let v = cli_num::<u32>("--ospf-spf-max-hold-ms", &args[i + 1])?;
                if v > 600_000 {
                    eprintln!("--ospf-spf-max-hold-ms {v} outside the 0..=600000 range FRR allows");
                    return Err(ExitCode::from(2));
                }
                cfg.ospf_spf_max_hold_ms = v;
                i += 2;
            }
            // RFC 3623 graceful restart (restarting + helper sides).
            "--ospf-graceful-restart" => {
                cfg.ospf_graceful_restart = true;
                i += 1;
            }
            "--ospf-no-graceful-restart" => {
                cfg.ospf_graceful_restart = false;
                i += 1;
            }
            "--ospf-grace-period" if i + 1 < args.len() => {
                // The DSL rejects a grace period outside RFC 3623
                // section 2.1's 1..=1800 s range; the CLI refuses the same
                // values instead of accepting them and silently
                // clamping at engine start - the same directive must
                // behave the same in every frontend.
                let secs = cli_num::<u32>("--ospf-grace-period", &args[i + 1])?;
                if !(1..=lr_ospf::gr::MAX_GRACE_PERIOD_SECS).contains(&secs) {
                    eprintln!(
                        "--ospf-grace-period {secs} outside RFC 3623 section 2.1 range 1..={}",
                        lr_ospf::gr::MAX_GRACE_PERIOD_SECS
                    );
                    return Err(ExitCode::from(2));
                }
                cfg.ospf_grace_period = secs;
                i += 2;
            }
            "--ospf-no-gr-helper" => {
                cfg.ospf_gr_helper = false;
                i += 1;
            }
            "--ospf-helper-grace-cap" if i + 1 < args.len() => {
                // Same frontend-parity rule as --ospf-grace-period:
                // the DSL range-checks the helper cap (RFC 3623 section 2.1),
                // so the CLI rejects instead of silently clamping.
                let secs = cli_num::<u32>("--ospf-helper-grace-cap", &args[i + 1])?;
                if !(1..=lr_ospf::gr::MAX_GRACE_PERIOD_SECS).contains(&secs) {
                    eprintln!(
                        "--ospf-helper-grace-cap {secs} outside RFC 3623 section 2.1 range 1..={}",
                        lr_ospf::gr::MAX_GRACE_PERIOD_SECS
                    );
                    return Err(ExitCode::from(2));
                }
                cfg.ospf_helper_grace_cap = secs;
                i += 2;
            }
            "--ospf-gr-state-file" if i + 1 < args.len() => {
                cfg.ospf_gr_state_file = Some(args[i + 1].clone());
                i += 2;
            }
            // RFC 2328 section D authentication: `--ospf-auth-type` selects
            // the strategy (null/simple/crypto); `--ospf-auth-password`
            // supplies the secret for `simple`; `--ospf-auth-key`,
            // `--ospf-auth-key-id` and `--ospf-auth-algorithm` supply
            // the crypto auth material (RFC 2328 section D.3 / RFC 5709).
            "--ospf-auth-type" | "--ospf-authentication-type" if i + 1 < args.len() => {
                let t = args[i + 1].to_ascii_lowercase();
                match t.as_str() {
                    "null" | "none" | "off" => cfg.ospf_auth.auth_type = Some("null".into()),
                    "simple" | "simple-password" | "password" => {
                        cfg.ospf_auth.auth_type = Some("simple".into());
                    }
                    "md5" | "crypto" | "message-digest" => {
                        cfg.ospf_auth.auth_type = Some("crypto".into());
                    }
                    _ => {
                        eprintln!(
                            "error: unknown --ospf-auth-type '{t}' (expected: null, simple, crypto)"
                        );
                        return Err(ExitCode::from(2));
                    }
                }
                i += 2;
            }
            "--ospf-auth-password" | "--ospf-authentication-password" if i + 1 < args.len() => {
                cfg.ospf_auth.password = Some(args[i + 1].clone());
                i += 2;
            }
            "--ospf-auth-key" | "--ospf-authentication-key" if i + 1 < args.len() => {
                cfg.ospf_auth.key = Some(args[i + 1].clone());
                i += 2;
            }
            "--ospf-auth-key-id" | "--ospf-authentication-key-id" if i + 1 < args.len() => {
                match args[i + 1].parse::<u8>() {
                    Ok(id) => cfg.ospf_auth.key_id = Some(id),
                    Err(_) => {
                        eprintln!(
                            "error: --ospf-auth-key-id '{}' is not a u8 (0..=255)",
                            args[i + 1]
                        );
                        return Err(ExitCode::from(2));
                    }
                }
                i += 2;
            }
            "--ospf-auth-algorithm" | "--ospf-authentication-algorithm" if i + 1 < args.len() => {
                let a = args[i + 1].to_ascii_lowercase();
                match a.as_str() {
                    "hmac-sha256" | "hmac-sha-256" | "sha256" => {
                        cfg.ospf_auth.algorithm = Some("hmac-sha256".into());
                    }
                    "hmac-sha1" | "hmac-sha-1" | "sha1" => {
                        cfg.ospf_auth.algorithm = Some("hmac-sha1".into());
                    }
                    _ => {
                        eprintln!(
                            "error: unknown --ospf-auth-algorithm '{a}' (expected: hmac-sha256, hmac-sha1)"
                        );
                        return Err(ExitCode::from(2));
                    }
                }
                i += 2;
            }
            // RFC 9513 (OSPFv3 SRv6): a repeatable --ospf-srv6-locator
            // flag configures one locally originated locator; the
            // remaining attributes (algorithm/metric/...) come from
            // [[ospf.srv6_locator]] tables.
            "--ospf-srv6-locator" if i + 1 < args.len() => {
                cfg.ospf_srv6_locators.push(OspfSrv6LocatorSpec {
                    prefix: Some(args[i + 1].clone()),
                    ..Default::default()
                });
                i += 2;
            }
            "--ospf-srv6-receive" => {
                cfg.ospf_srv6_receive = true;
                i += 1;
            }
            "--ospf-srv6-o-flag" => {
                cfg.ospf_srv6_o_flag = true;
                i += 1;
            }
            "--ospf-extended-lsas" => {
                cfg.ospf_extended_lsas = true;
                i += 1;
            }
            "--rpki-cache" if i + 1 < args.len() => {
                // RFC 8210 RTR cache transport address ("host:port").
                // Finalized (syntax-checked) with the TOML path.
                cfg.rpki.cache = Some(args[i + 1].clone());
                i += 2;
            }
            "--rpki-refresh" if i + 1 < args.len() => {
                match args[i + 1].parse() {
                    Ok(v) => cfg.rpki.refresh_interval = Some(v),
                    Err(_) => {
                        eprintln!("bad --rpki-refresh '{}' (expected seconds)", args[i + 1]);
                        return Err(ExitCode::from(2));
                    }
                }
                i += 2;
            }
            "--rpki-retry" if i + 1 < args.len() => {
                match args[i + 1].parse() {
                    Ok(v) => cfg.rpki.retry_interval = Some(v),
                    Err(_) => {
                        eprintln!("bad --rpki-retry '{}' (expected seconds)", args[i + 1]);
                        return Err(ExitCode::from(2));
                    }
                }
                i += 2;
            }
            "--rpki-expire" if i + 1 < args.len() => {
                match args[i + 1].parse() {
                    Ok(v) => cfg.rpki.expire_interval = Some(v),
                    Err(_) => {
                        eprintln!("bad --rpki-expire '{}' (expected seconds)", args[i + 1]);
                        return Err(ExitCode::from(2));
                    }
                }
                i += 2;
            }
            "--ldp-transport" if i + 1 < args.len() => {
                cfg.ldp_transport = Some(normalize_addr_value(&args[i + 1]));
                i += 2;
            }
            "--ldp-transport-v6" if i + 1 < args.len() => {
                cfg.ldp_transport_v6 = Some(normalize_addr_value(&args[i + 1]));
                i += 2;
            }
            "--ldp-md5-key" if i + 1 < args.len() => {
                // The RFC 2385 secret as-is: no whitespace trimming
                // (the password may carry either), no echo of the
                // value in errors. `finalize` enforces the length.
                cfg.ldp_md5_key = Some(args[i + 1].clone());
                i += 2;
            }
            "--ldp-prefer-ipv4" => {
                cfg.ldp_prefer_ipv6 = false;
                i += 1;
            }
            "--ldp-loop-detection" => {
                cfg.ldp_loop_detection = true;
                i += 1;
            }
            "--ldp-loop-hc-limit" if i + 1 < args.len() => {
                cfg.ldp_loop_hc_limit = cli_num("--ldp-loop-hc-limit", &args[i + 1])?;
                i += 2;
            }
            "--ldp-loop-pv-limit" if i + 1 < args.len() => {
                cfg.ldp_loop_pv_limit = cli_num("--ldp-loop-pv-limit", &args[i + 1])?;
                i += 2;
            }
            "--ldp-install-kernel" => {
                cfg.ldp_install_kernel = true;
                i += 1;
            }
            "--ldp-label-min" if i + 1 < args.len() => {
                cfg.ldp_label_min = cli_num("--ldp-label-min", &args[i + 1])?;
                i += 2;
            }
            "--ldp-label-max" if i + 1 < args.len() => {
                cfg.ldp_label_max = cli_num("--ldp-label-max", &args[i + 1])?;
                i += 2;
            }
            "--ldp-no-transit" => {
                cfg.ldp_transit_allocation = false;
                i += 1;
            }
            "--ldp-graceful-restart" => {
                cfg.ldp_graceful_restart = true;
                i += 1;
            }
            "--ldp-port" if i + 1 < args.len() => {
                cfg.ldp_port = cli_num("--ldp-port", &args[i + 1])?;
                i += 2;
            }
            "--ldp-keepalive" if i + 1 < args.len() => {
                cfg.ldp_keepalive_time = cli_num("--ldp-keepalive", &args[i + 1])?;
                i += 2;
            }
            "--ldp-link-hold" if i + 1 < args.len() => {
                cfg.ldp_link_hold = cli_num("--ldp-link-hold", &args[i + 1])?;
                i += 2;
            }
            "--ldp-targeted-hold" if i + 1 < args.len() => {
                cfg.ldp_targeted_hold = cli_num("--ldp-targeted-hold", &args[i + 1])?;
                i += 2;
            }
            "--ldp-interface" if i + 1 < args.len() => {
                // Repeatable: every flag adds one basic-discovery
                // interface.
                cfg.ldp_interfaces.push(LdpIfSpec {
                    name: Some(args[i + 1].clone()),
                });
                i += 2;
            }
            "--ldp-targeted" if i + 1 < args.len() => {
                // Repeatable: every flag adds one extended-discovery
                // peer.
                cfg.ldp_targeted.push(LdpTargetedSpec {
                    address: Some(normalize_addr_value(&args[i + 1])),
                });
                i += 2;
            }
            "--ldp-bind" if i + 1 < args.len() => {
                // Repeatable `prefix=label` (label optional -> auto-pick
                // the next free label from 16).
                let (prefix, label) = match args[i + 1].split_once('=') {
                    Some((p, l)) => match l.parse::<u32>() {
                        Ok(n) => (p.to_string(), n),
                        Err(_) => {
                            eprintln!("invalid --ldp-bind label '{}'", l);
                            return Err(ExitCode::from(2));
                        }
                    },
                    None => (args[i + 1].clone(), 0),
                };
                cfg.ldp_binds.push(LdpBindSpec {
                    prefix: Some(prefix),
                    label,
                });
                i += 2;
            }
            "--user" if i + 1 < args.len() => {
                cfg.user = Some(args[i + 1].clone());
                i += 2;
            }
            "--group" if i + 1 < args.len() => {
                cfg.group = Some(args[i + 1].clone());
                i += 2;
            }
            "--api-socket" if i + 1 < args.len() => {
                cfg.api_socket = Some(args[i + 1].clone());
                i += 2;
            }
            "--metrics-addr" if i + 1 < args.len() => {
                cfg.metrics_addr = Some(args[i + 1].clone());
                i += 2;
            }
            // daemon-wide graceful drain. `--shutdown-mode
            // drain` opts into the new posture (stop accepting new
            // routes, withdraw the Loc-RIB at `--shutdown-drain-rate`
            // per second, exit when empty or
            // `--shutdown-drain-max-wait` seconds elapse). The
            // default `immediate` keeps the historical `shutdown`
            // behaviour (flip the running flag, exit at the next
            // poll). The TOML equivalents are `[shutdown] mode`,
            // `[shutdown] drain_rate_per_sec`, `[shutdown]
            // drain_max_wait_secs`.
            "--shutdown-mode" if i + 1 < args.len() => {
                let v = &args[i + 1];
                if !matches!(v.as_str(), "immediate" | "drain") {
                    eprintln!(
                        "bad --shutdown-mode '{}' (expected \"immediate\" | \"drain\")",
                        v
                    );
                    return Err(ExitCode::from(2));
                }
                cfg.shutdown_mode = v.clone();
                i += 2;
            }
            "--shutdown-drain-rate" if i + 1 < args.len() => {
                cfg.shutdown_drain_rate_per_sec = cli_num("--shutdown-drain-rate", &args[i + 1])?;
                i += 2;
            }
            "--shutdown-drain-max-wait" if i + 1 < args.len() => {
                cfg.shutdown_drain_max_wait_secs =
                    cli_num("--shutdown-drain-max-wait", &args[i + 1])?;
                i += 2;
            }
            // Logging configuration. The CLI flags merge
            // into the same `LogConfigSpec` the `[logging]` TOML
            // section populates; CLI wins by overwriting the field,
            // matching the precedence of every other CLI/TOML pair.
            // Per-component overrides accumulate across `--log-target`
            // repeats and merge with `[logging].targets` from the file
            // (file first, CLI appended, last-write-wins for the same
            // component).
            "--log-level" if i + 1 < args.len() => {
                let v = &args[i + 1];
                if crate::daemon_logger::Severity::from_str(v).is_none() {
                    eprintln!(
                        "bad --log-level '{}' (expected error|warn|info|debug|trace)",
                        v
                    );
                    return Err(ExitCode::from(2));
                }
                cfg.logging.level = v.clone();
                i += 2;
            }
            "--log-target" if i + 1 < args.len() => {
                cfg.logging.targets.push(args[i + 1].clone());
                i += 2;
            }
            "--log-format" if i + 1 < args.len() => {
                let v = &args[i + 1];
                if crate::daemon_logger::LogFormat::from_str(v).is_none() {
                    eprintln!("bad --log-format '{}' (expected plain|json)", v);
                    return Err(ExitCode::from(2));
                }
                cfg.logging.format = v.clone();
                i += 2;
            }
            "--log-color" if i + 1 < args.len() => {
                let v = &args[i + 1];
                if crate::daemon_logger::ColorMode::from_str(v).is_none() {
                    eprintln!("bad --log-color '{}' (expected auto|on|off)", v);
                    return Err(ExitCode::from(2));
                }
                cfg.logging.color = v.clone();
                i += 2;
            }
            "--log-file" if i + 1 < args.len() => {
                cfg.logging.file = Some(args[i + 1].clone());
                i += 2;
            }
            // The three value flags an operator most plausibly ends a
            // command line with keep a richer message than the generic
            // [`VALUE_FLAGS`] path below names (the flags' value
            // vocabularies). Their guarded arms above consumed the
            // `--flag value` form, so a bare spelling means the flag is
            // the LAST argument - its value is missing.
            "--config" => {
                eprintln!("--config needs a value (a configuration file path)");
                return Err(ExitCode::from(2));
            }
            "--config-dialect" => {
                eprintln!("--config-dialect needs a value (lr | toml | bird | frr)");
                return Err(ExitCode::from(2));
            }
            "--protocol" => {
                eprintln!("--protocol needs a value (bgp | babel | ospf | bmp | ldp)");
                return Err(ExitCode::from(2));
            }
            "-h" | "--help" => {
                return Err(ExitCode::SUCCESS);
            }
            _ => {
                // A value flag whose guarded arm did not match is, by
                // construction, the LAST argument: its value is
                // missing, not the flag unknown. The three arms above
                // already answered the flags with a richer message;
                // everything else in [`VALUE_FLAGS`] lands here.
                if VALUE_FLAGS.contains(&a) {
                    eprintln!("{a} needs a value");
                    return Err(ExitCode::from(2));
                }
                eprintln!("unknown arg: {}", a);
                return Err(ExitCode::from(2));
            }
        }
    }
    if !protocol_flags.is_empty() {
        cfg.protocol = protocol_flags.join(",");
        // The operator spelled the set on the command line: the
        // config file's engine content no longer infers anything.
        cfg.protocol_explicit = true;
    }
    if let Some(path) = config_path {
        // Dialect resolution: `--config-dialect` forces an
        // interpretation, otherwise the content is recognised (lr
        // TOML, BIRD 2 or FRR) - `load_config_file` owns the details,
        // shared with reload and `config check`.
        let forced = match config_dialect.as_deref() {
            Some(f) => match crate::compat::Dialect::from_flag(f) {
                Ok(d) => Some(d),
                Err(e) => {
                    eprintln!("error: {e}");
                    return Err(ExitCode::from(2));
                }
            },
            None => None,
        };
        load_config_file(&path, forced, &mut cfg, crate::compat::TomlLoad::Reject).map_err(
            |e| {
                eprintln!("error: {e}");
                ExitCode::from(1)
            },
        )?;
        for w in &cfg.warnings {
            eprintln!("config warning: {}", w);
        }
    }
    // The orphan-cap refusal runs after the file load, not beside
    // the flag arms: a config file may carry the `mrt_feed` path the
    // cap bounds, and the eager pre-load check refused exactly that
    // combination (`--mrt-feed-cap N --config feed.lr`). A file-only
    // orphan cap is refused later, by `finalize_mrt_feed`.
    if mrt_feed_cap_flag && cfg.mrt_feed.is_none() {
        eprintln!("--mrt-feed-cap needs --mrt-feed (the cap bounds the dump it installs)");
        return Err(ExitCode::from(2));
    }
    Ok(cfg)
}

#[cfg(test)]
#[path = "daemon_config_tests.rs"]
mod tests;
