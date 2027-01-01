//! `lr-daemon --protocol ospf` with `[ospf] version = "v3"` - OSPFv3
//! daemon mode (RFC 5340).
//!
//! The v3 counterpart of [`daemon_ospf`](crate::daemon_ospf): the same
//! poll-driven split (the [`DefaultRouter`] pipeline owns the neighbor
//! FSMs, per-area LSDBs, flooding and SPF; this module owns everything
//! the embedder must supply), with the v3 specifics:
//!
//! - **Transport** - one raw IPv6 socket per configured interface
//!   ([`lr_osroute::ospf_transport::OspfV6Transport`]), multicasting to
//!   ff02::5 (RFC 5340 section 4.2.1). No interface address is required: the
//!   source is the link-local address (`interface_v6_addrs`), which the
//!   daemon also advertises in its Link-LSA (section 4.4.3.4).
//! - **Interface IDs** - the kernel ifindex (FRR convention). The
//!   neighbor's Interface ID comes from its Hello's Interface ID field,
//!   which is exactly what our Router-LSA's p2p link descriptions need
//!   (section A.4.3).
//! - **Self-origination** - a Router-LSA per area (p2p links per Full
//!   adjacency, or the RFC 5340 section 4.4.3.2 transit links on broadcast
//!   segments), a Link-LSA per interface (the section 4.4.3.4 MUST, carrying
//!   the link-local address and the interface's global prefixes), and
//!   the Intra-Area-Prefix-LSAs attaching the global prefixes to the
//!   Router-LSA (section 4.4.3.5) - plus, as the elected DR of a broadcast
//!   segment, the Network-LSA (section 4.4.3.3) and the network-referenced
//!   Intra-Area-Prefix-LSA carrying the segment's prefixes.
//! - **Broadcast segments** - `network_type = "broadcast"` runs the RFC 5340
//!   section 4.1.2 interface FSM over the RFC 2328 section 9.4 election
//!   (Router-ID identity, [`lr_ospf::interface::elect_v3`]): Waiting ->
//!   DR/BDR/DR-Other, Hello DR/BDR fields (section A.3.2), the section 10.4
//!   adjacency gate pushed through `set_ospf_dr_state`, the section 12.4.2 (v3
//!   section 4.4.3.3) Network-LSA lifecycle and the section 4.4.3.5
//!   network-referenced prefix split (the DR advertises the segment's prefixes;
//!   transit-reported interfaces stay out of the router's own
//!   Intra-Area-Prefix-LSA).
//! - **Checksum egress** - every packet's IPv6 upper-layer checksum is
//!   finalized with the pseudo-header (source link-local, destination
//!   ff02::5) right before the sendto (RFC 5340 section A.3.1); receive-side
//!   verification is skipped like FRR's ospf6d.
//! - **Next-hop bookkeeping for the kernel** - the link-local ->
//!   interface mapping learned from Hello sources feeds
//!   [`crate::nexthop_oifs`], so the kernel mirror can attach the
//!   RTA_OIF a link-local gateway needs.
//! - **Graceful restart (RFC 5187)** - the v3 counterpart of the v2
//!   daemon's RFC 3623 machinery: helper mode (section 3 via
//!   [`lr_ospf::gr::HelperEntry`], one per neighbour session - the
//!   restarting router's Hellos stop, so the dead timer keeps the
//!   neighbour while helper mode is active), the graceful-shutdown
//!   Grace-LSA flood (section 2.1 - LS type 0x000b, Link State ID = the
//!   Interface ID, state-file-persisted deadline and sequence floor)
//!   and the restarting router's recovery (section 2.2/section 2.3: origination
//!   suppressed, pre-restart adjacencies re-established from the
//!   retained Router-LSA's p2p links, Grace-LSA flush on exit). The
//!   Interface IDs the retained LSAs are keyed by are the kernel
//!   ifindexes - stable across the process restart (RFC 5187 section 3.2's
//!   preservation requirement holds structurally while the interface
//!   stays up).
//! - **Authentication (RFC 7166)** - the v3 counterpart of the v2 daemon's RFC
//!   2328 section D strategies. OSPFv3 removed the authentication fields from
//!   the header (RFC 5340 section A.3.1 replaced them with the Instance ID), so
//!   the only cryptographic strategy on v3 is the RFC 7166 Authentication
//!   Trailer, appended to every packet after the body (and after the optional
//!   LLS data block, which the daemon does not currently emit) and NOT covered
//!   by the OSPF checksum. The daemon's `[ospf.auth] type = "crypto"` block
//!   (the same `OspfAuthSpec` the v2 daemon uses) maps to the trailer; the
//!   `key_id` widens to the v3 16-bit SA ID, the algorithm defaults to
//!   HMAC-SHA-256 (RFC 5709 section 2.2 - RFC 7166 section 4.5 inherits the
//!   same algorithm set) with `algorithm = "hmac-sha1"` override.
//!   `type = "simple"` is rejected at finalize time under v3 (RFC 5340 section
//!   A.3.1 removed the auth_data field). The send path (`pump_outbound`,
//!   `send_grace_lsas`, `pump_hellos`) appends the trailer on every outgoing
//!   packet with the interface's link-local as the source embedded in Apad (RFC
//!   7166 section 2.3/section 4.5); the receive path (`pump_inbound`) verifies
//!   the trailer with the received packet's source IPv6 (the peer's link-local)
//!   before any further processing - Hello tracking or router `feed_input` -
//!   drops a packet whose trailer is missing, malformed, fails the MAC check or
//!   fails the anti-replay check (RFC 7166 section 4.6).
//!
//! Scope of slice 1 was point-to-point segments only; broadcast segments (DR
//! election, Network-LSAs, network-referenced Intra-Area-Prefix-LSAs) are the
//! current slice. Slice 3 adds the RFC 9513 SRv6 surface: with
//! `[[ospf.srv6_locator]]` configuration the daemon originates the area-scoped
//! Router Information LSA (the SRv6 Capabilities, SR-Algorithm and Node MSD
//! TLVs, RFC 9513 sections 2-4) and the SRv6 Locator LSA (section 7, with the
//! section 8 End SID and the optional section 10 SID Structure) alongside the
//! topology LSAs, and `[ospf] srv6_receive` opens the section 5
//! locator-reception gate on the router pipeline.

use crate::Component;
use std::collections::BTreeMap;
use std::collections::HashMap;
use std::net::Ipv6Addr;
use std::process::ExitCode;
use std::sync::{Arc, Mutex, RwLock};
use std::time::Duration;

use lr_core::addr::{IpAddr, RouterId};
use lr_ospf::codec::OspfCodec;
use lr_ospf::gr::{HelperCheck, HelperEntry, RestartTracker};
use lr_ospf::interface::{elect_v3, IfState, V3Elector};
use lr_ospf::lsa::grace::{originate_grace_lsa_v3, GraceLsaBody, GraceReason};
use lr_ospf::lsa::srv6::{locator_route_type, msd_type, NodeMsd};
use lr_ospf::lsa::v3::{
    originate_v3_intra_area_prefix_lsa, originate_v3_link_lsa, originate_v3_network_lsa,
    originate_v3_router_lsa, V3LinkLsaBody, V3Prefix, V3RouterLsaBody, LINK_TYPE_POINTTOPOINT,
    LINK_TYPE_TRANSIT, LS_TYPE_INTRA_PREFIX, LS_TYPE_LINK, LS_TYPE_NETWORK, LS_TYPE_ROUTER,
    ROUTER_BIT_B, ROUTER_BIT_E,
};
use lr_ospf::lsa::Lsa;
use lr_ospf::lsa::{
    originate_v3_e_intra_area_prefix_lsa, originate_v3_e_link_lsa, originate_v3_e_network_lsa,
    originate_v3_e_router_lsa, EPrefixTlv, ERouterLinkTlv, LS_TYPE_E_INTRA_PREFIX, LS_TYPE_E_LINK,
    LS_TYPE_E_NETWORK, LS_TYPE_E_ROUTER,
};
use lr_ospf::lsa::{
    originate_v3_srv6_locator_lsa, originate_v3_srv6_ri_lsa, Srv6EndSidSubTlv, Srv6LocatorTlv,
    Srv6SidStructure, PREFIX_OPT_AC, PREFIX_OPT_LA, PREFIX_OPT_NU, SRV6_CAP_O_FLAG,
};
use lr_ospf::lsa::{LS_TYPE_SRV6_LOCATOR, LS_TYPE_V3_ROUTER_INFORMATION};
use lr_ospf::lsa::{OSPF_V3_OPT_E, OSPF_V3_OPT_N, OSPF_V3_OPT_R, OSPF_V3_OPT_V6};
use lr_ospf::origination::finalize_v3_packet;
use lr_ospf::packet::{HelloBody, OspfBody, OspfPacketType, OSPF_V3_OPTIONS_DEFAULT};
use lr_osroute::ospf_transport::{interface_v6_addrs, OspfV6Transport};
use lr_router::{
    DefaultRouter, OspfGraceEvent, OspfNetworkType, RouterInstance, SessionConfig, SessionHandle,
};

use crate::daemon_config::{area_kind, area_label, DaemonConfig, OspfIfSpec, OspfSrv6LocatorSpec};
use crate::daemon_multi::{EngineHost, EngineReport};
use crate::daemon_ospf::{
    datagram_may_open_session, grace_sequence_base, packet_kind_name, DropWarnGate, DROP_WARN_AUTH,
    DROP_WARN_HELLO, GRACE_FLOOD_INTERVAL_MS, GRACE_FLOOD_REPEATS, GRACE_PUMP_SLICE_MS,
};

/// The interface transport's poll-registration input: its raw fd on
/// unix. Off unix there is no raw-fd surface (`raw_fd` exists on the
/// linux/BSD transports only) and no loop registration to feed, so
/// the sentinel is inert. The v2 daemon carries a twin.
fn iface_poll_fd(iface: &Ospf3Interface) -> i32 {
    #[cfg(target_family = "unix")]
    let fd = iface.transport.raw_fd();
    #[cfg(not(target_family = "unix"))]
    let fd = {
        let _ = iface;
        -1
    };
    fd
}

/// The v3 daemon's own drop reason on the shared [`DropWarnGate`]:
/// a packet whose RFC 5340 section A.4.3.3 checksum did not verify. The
/// numbers live in the v2 daemon's gate namespace (0 auth, 1 hello,
/// 2 source); this one is v3-only and uses the v3-local slot.
const DROP_WARN_CHECKSUM: u8 = 3;

/// Delay before an adjacency-driven Router-LSA re-origination:
/// receivers throttle new LSA instances by MinLSArrival (RFC 2328
/// section 14, 1 s) - mirrored from the v2 daemon.
const REORIGINATE_DELAY_MS: u64 = 1_500;

/// RFC 2328 section 14.1 (extended to v3 by section 4.4.3): self-originated
/// LSAs are refreshed before they reach half MaxAge - the v2 default cadence.
const LS_REFRESH_MS: u64 = 1_800_000;

/// Previous-sequence floor for one self-originated LSA: the in-memory
/// lineage OR the instance currently in the area LSDB, whichever is
/// newer. After a graceful-restart recovery (RFC 5187 section 2.3 (1)/(2),
/// inheriting RFC 3623) the pre-restart instances the helpers
/// re-delivered through the database exchange ARE the floor - a fresh
/// 0x80000001 would be older than every neighbour's copy and silently
/// ignored (RFC 2328 section 12.1.2 signed comparison), so the LSA would never
/// refresh and age out an hour later. A free function (not a method)
/// because the call sites sit inside `&mut self.interfaces` walks.
fn lsa_seq_floor(
    router: &DefaultRouter,
    area: u32,
    ls_type: u16,
    ls_id: u32,
    adv: u32,
    memory: Option<u32>,
) -> Option<u32> {
    let lsdb = router
        .ospf_area_lsa(area, ls_type, ls_id, adv)
        .map(|l| l.header.ls_sequence_number);
    crate::daemon_ospf::lsa_sequence_floor(memory, lsdb)
}

/// RFC 9513 section 9.2: resolve the LAN End.X derivation base - the
/// configured prefix masked to its length (host bits cleared, so the
/// derived `base | R` SIDs are pure functions of the base and the
/// neighbor's Router-ID), with the covering locator's algorithm (0
/// when the locator leaves it default). The finalize pass already
/// fail-closed on containment and the <= /96 length.
fn mask_lan_base(text: &str, locators: &[OspfSrv6LocatorSpec]) -> Option<([u8; 16], u8)> {
    let p: lr_core::addr::Prefix = text.parse().ok()?;
    let lr_core::addr::IpAddr::V6(octets) = p.addr else {
        return None;
    };
    let len = (p.prefix_len as usize).min(128);
    let mut base = octets;
    for (i, b) in base.iter_mut().enumerate() {
        let bit_start = i * 8;
        if bit_start >= len {
            *b = 0;
        } else if bit_start + 8 > len {
            *b &= !0u8 << (8 - (len - bit_start));
        }
    }
    let algorithm = covering_locator_algorithm(locators, &base).unwrap_or(0);
    Some((base, algorithm))
}

/// The algorithm of the first `[[ospf.srv6_locator]]` whose prefix
/// covers `sid` (RFC 9513 section 9's containment requirement), or `None`
/// when no locator covers it. The finalize pass fail-closes on
/// uncovered SIDs; this is the resolve-time lookup shared by the section 9.1
/// SID and the section 9.2 LAN base.
fn covering_locator_algorithm(locators: &[OspfSrv6LocatorSpec], sid: &[u8; 16]) -> Option<u8> {
    locators.iter().find_map(|loc| {
        let p: lr_core::addr::Prefix = loc.prefix.as_deref()?.parse().ok()?;
        let lr_core::addr::IpAddr::V6(pb) = p.addr else {
            return None;
        };
        let len = (p.prefix_len as usize).min(128);
        let full = len / 8;
        let rem = len % 8;
        let covered = sid[..full] == pb[..full]
            && (rem == 0 || {
                let mask = !0u8 << (8 - rem);
                sid[full] & mask == pb[full] & mask
            });
        covered.then_some(loc.algorithm.unwrap_or(0))
    })
}

/// The Router-Link TLV form of a legacy link descriptor (RFC 8362
/// section 3.2) - the E-Router-LSA origination switch. p2p links on an
/// interface with a configured End.X SID (`[[ospf.interface]]
/// srv6_end_x`, RFC 9513 section 9.1) carry it in the sub-TLV region.
/// Broadcast transit links carry the RFC 9513 section 9 set: the plain
/// section 9.1 End.X for the DR adjacency (when we are not the DR) plus one
/// section 9.2 LAN End.X per Full BDR/DR-Other neighbor.
///
/// The RFC 9513 section 9 origination inputs for one broadcast interface.
struct LanEndXSpec {
    /// section 9.1: the DR adjacency rides the plain End.X sub-TLV - `None`
    /// when we are the DR (no adjacency to ourselves), when the DR
    /// adjacency is not Full, or when `srv6_end_x` is not configured.
    dr_sid: Option<([u8; 16], u8)>,
    /// section 9.2: the masked `srv6_end_x_lan` base + the covering
    /// locator's algorithm; each Full neighbor `R` in `neighbors`
    /// gets the SID `base | R`.
    base: Option<([u8; 16], u8)>,
    /// The Full neighbors the LAN End.X sub-TLVs cover: everyone but
    /// the DR (the BDR + the DR-Others; RFC 2328 section A.4 keeps
    /// DR-Others at 2-Way with each other, so this is exactly our
    /// Full set minus the DR). Router-ID order (the neighbors
    /// BTreeMap's iteration order).
    neighbors: Vec<u32>,
}

fn e_router_links(
    links: &[lr_ospf::lsa::v3::V3RouterLink],
    end_x_by_if: &BTreeMap<u32, ([u8; 16], u8)>,
    lan_end_x_by_if: &BTreeMap<u32, LanEndXSpec>,
) -> Vec<ERouterLinkTlv> {
    links
        .iter()
        .map(|l| {
            let mut sub_tlvs = Vec::new();
            match l.link_type {
                LINK_TYPE_POINTTOPOINT => {
                    if let Some((sid, algorithm)) = end_x_by_if.get(&l.interface_id) {
                        lr_ospf::lsa::Srv6EndXSidSubTlv {
                            flags: 0,
                            behavior: 5, // End.X (RFC 8986)
                            algorithm: *algorithm,
                            weight: 0,
                            sid: *sid,
                            structure: None,
                        }
                        .encode(&mut sub_tlvs);
                    }
                }
                LINK_TYPE_TRANSIT => {
                    // RFC 9513 section 9, broadcast segments: the plain section
                    // 9.1 End.X covers the DR adjacency (a non-DR router's view
                    // of the network vertex), and one section 9.2 LAN End.X per
                    // Full BDR/DR-Other neighbor - the neighbor Router-ID field
                    // distinguishing the per-neighbor SIDs riding the same
                    // link.
                    if let Some(spec) = lan_end_x_by_if.get(&l.interface_id) {
                        if let Some((sid, algorithm)) = spec.dr_sid {
                            lr_ospf::lsa::Srv6EndXSidSubTlv {
                                flags: 0,
                                behavior: 5, // End.X (RFC 8986)
                                algorithm,
                                weight: 0,
                                sid,
                                structure: None,
                            }
                            .encode(&mut sub_tlvs);
                        }
                        if let Some((base, algorithm)) = spec.base {
                            for rid in &spec.neighbors {
                                // `base | R`: the Router-ID fills the
                                // low 32 bits (the base is masked, so
                                // the OR never collides with prefix
                                // bits).
                                let mut sid = base;
                                for (i, b) in rid.to_be_bytes().iter().enumerate() {
                                    sid[12 + i] |= b;
                                }
                                lr_ospf::lsa::Srv6LanEndXSidSubTlv {
                                    flags: 0,
                                    behavior: 5, // End.X (RFC 8986)
                                    algorithm,
                                    weight: 0,
                                    neighbor_router_id: *rid,
                                    sid,
                                    structure: None,
                                }
                                .encode(&mut sub_tlvs);
                            }
                        }
                    }
                }
                _ => {}
            }
            ERouterLinkTlv {
                link_type: l.link_type,
                metric: l.metric,
                interface_id: l.interface_id,
                neighbor_interface_id: l.neighbor_interface_id,
                neighbor_router_id: l.neighbor_router_id,
                sub_tlvs,
            }
        })
        .collect()
}

/// The Intra-Area-Prefix TLV form of legacy prefixes (RFC 8362 section 3.7).
fn e_prefix_tlvs(prefixes: Vec<V3Prefix>) -> Vec<EPrefixTlv> {
    prefixes
        .into_iter()
        .map(|p| EPrefixTlv {
            metric: 0,
            prefix: p,
            sub_tlvs: Vec::new(),
        })
        .collect()
}

/// The v3-extended Debug wire trace (`LR_OSPF_DEBUG`): walk a packet
/// stream and print kind/length/router-id per frame.
fn dbg_send_trace(bytes: &[u8]) {
    if std::env::var_os("LR_OSPF_DEBUG").is_none() {
        return;
    }
    let mut off = 0usize;
    while off + lr_ospf::packet::OspfHeader::LEN_V3 <= bytes.len() {
        let len = u16::from_be_bytes([bytes[off + 2], bytes[off + 3]]) as usize;
        if len < lr_ospf::packet::OspfHeader::LEN_V3 || off + len > bytes.len() {
            break;
        }
        log_debug!(
            Component::Ospfv3,
            "dbg-send kind={} len={} rid={:08x}",
            bytes[off + 1],
            len,
            u32::from_be_bytes([
                bytes[off + 4],
                bytes[off + 5],
                bytes[off + 6],
                bytes[off + 7]
            ])
        );
        off += len;
    }
}

/// One configured v3 interface, resolved against the running kernel.
struct Ospf3Interface {
    name: String,
    area: u32,
    cost: u16,
    /// Interface MTU advertised in DBDs.
    mtu: u16,
    hello_interval: u16,
    dead_interval: u32,
    /// RFC 2328 Appendix B `RxmtInterval` (BIRD `rxmtint`, FRR
    /// `retransmit-interval`) in milliseconds. Resolved from the
    /// per-interface `OspfIfSpec::rxmt_interval` (seconds) -> global
    /// `DaemonConfig::ospf_rxmt_interval` (seconds) -> 5 s default,
    /// multiplied by 1_000 so the underlying `DbExchange::poll` clock
    /// reads the right gap. OSPFv3 carries the same per-interface
    /// constant as v2 (RFC 5340 section 4.2.1).
    rxmt_interval_ms: u64,
    /// The kernel ifindex - our OSPFv3 Interface ID on this link
    /// (FRR convention, and the value the kernel mirror needs).
    interface_id: u32,
    /// Our link-local source address on the link (the value peers use
    /// as their next hop toward us).
    link_local: Ipv6Addr,
    /// Global IPv6 prefixes configured on the interface - the stub
    /// prefixes the Link-LSA and Intra-Area-Prefix-LSA advertise.
    prefixes: Vec<(Ipv6Addr, u8)>,
    transport: OspfV6Transport,
    /// The 24-bit Options word this interface's Hellos carry, derived
    /// from the area's type at resolution time
    /// ([`v3_area_hello_options`]: E-bit per the area's external
    /// capability, N-bit for an NSSA - RFC 2328 section 10.5 carried over
    /// by RFC 5340's Options word, RFC 3101 section 2.1).
    hello_options: u32,
    /// Last Hello we sent (ms since daemon start).
    last_hello_ms: u64,
    /// Router-ids heard on this interface (from their Hellos).
    heard: BTreeMap<u32, HeardNeighbor>,
    /// RFC 2328 section 9.1 network type: p2p (default) or broadcast. Only
    /// broadcast segments run the section 9.4 DR/BDR election (RFC 5340
    /// section 4.1.2 keeps the v2 election on Router-ID identity).
    network_type: OspfNetworkType,
    /// RFC 9513 section 9.1: the local End.X SID
    /// (`[[ospf.interface]] srv6_end_x`) with the algorithm of the
    /// locator it is allocated from - rides the E-Router-LSA's p2p
    /// Router-Link TLV sub-TLV region once the adjacency is Full; on
    /// broadcast segments it covers the adjacency to the DR.
    end_x_sid: Option<([u8; 16], u8)>,
    /// RFC 9513 section 9.2: the LAN End.X derivation base
    /// (`[[ospf.interface]] srv6_end_x_lan`, masked to its prefix
    /// length) with the covering locator's algorithm - one LAN End.X
    /// sub-TLV per Full BDR/DR-Other neighbor `R` on the broadcast
    /// segment, the SID derived as `base | R` (the Router-ID fills
    /// the low 32 bits, the RFC 8402 argument position).
    end_x_lan: Option<([u8; 16], u8)>,
    /// Router Priority advertised in Hellos (section A.3.2; 0 = never DR/BDR).
    priority: u8,
    /// RFC 5340 section A.3.1 Instance ID (`[[ospf.interface]] instance_id`,
    /// FRR `ipv6 ospf6 instance-id`, BIRD `instance id`): the
    /// community tag this interface's packets carry in the v3
    /// header's byte 14 - 0 (the RFC 5340 section 4.2.2 default) unless the
    /// operator split one link into several OSPF communities. The
    /// receive side matches every demultiplexed header against it
    /// (section 4.2.2: a mismatched instance is another community's
    /// traffic and is discarded).
    instance_id: u8,
    /// Interface FSM state (section 9.1): Waiting until the WaitTimer or
    /// BackupSeen, then DR/Backup/DR-Other from the election. p2p
    /// interfaces stay PointToPoint.
    if_state: IfState,
    /// Elected DR - its Router ID (the v3 section 10.4 identity; 0 = none).
    dr: u32,
    /// Elected Backup Designated Router (Router ID; 0 = none).
    bdr: u32,
    /// When the section 9.3 WaitTimer fires (ms since daemon start).
    wait_deadline_ms: u64,
    /// Set when a received Hello changes the election input (a
    /// neighbor became bidirectional, or its DR/BDR declarations or
    /// priority changed - section 9.3 NeighborChange); the next pump
    /// re-runs the election.
    election_dirty: bool,
    /// Sequence number of our current Network-LSA for this segment
    /// (section 4.4.3.3) and whether one is live in the area LSDB.
    net_lsa_seq: Option<u32>,
    net_lsa_active: bool,
    /// Sequence number of our current network-referenced
    /// Intra-Area-Prefix-LSA (section 4.4.3.5) and whether one is live.
    net_iap_seq: Option<u32>,
    net_iap_active: bool,
}

/// One neighbor heard on an interface. The v3-specific datum is the
/// neighbor's Interface ID on the shared link, from its Hello's
/// Interface ID field - the Neighbor Interface ID of our p2p link
/// description (section A.4.3) and the key to its Link-LSA. On broadcast
/// segments the Hello's DR/BDR fields (Router IDs, section A.3.2) and the
/// Router Priority feed the section 9.4 election.
#[derive(Debug, Clone, Copy)]
struct HeardNeighbor {
    /// The neighbor's Interface ID on this link.
    interface_id: u32,
    priority: u8,
    /// The neighbor's link-local address (the Hello's source).
    link_local: Ipv6Addr,
    last_ms: u64,
    /// The neighbor lists our router-id (state >= 2-Way, section 10.1).
    bidirectional: bool,
    /// The DR the neighbor claims in its Hellos (Router ID; 0 = none).
    stated_dr: u32,
    /// The BDR the neighbor claims in its Hellos (Router ID).
    stated_bdr: u32,
}

/// One dynamic neighbor session, keyed `(area, router-id)`.
struct Neighbor {
    handle: SessionHandle,
    ifindex: u32,
    established: bool,
    /// RFC 3623 section 3 / RFC 5187 (the helper half): retains the
    /// adjacency (dead-timer suspension in `pump_dead_timer`) while
    /// the restarting neighbour's Hellos are silent.
    helper: HelperEntry,
}

/// OSPFv3 authentication runtime state (RFC 7166).
///
/// OSPFv3 removed the authentication fields from the header (they were
/// replaced by the Instance ID, RFC 5340 section A.3.1), so the only
/// cryptographic strategy on v3 is the RFC 7166 Authentication Trailer -
/// appended to every packet after the body (and after the optional LLS
/// data block), and NOT covered by the OSPF checksum.
///
/// `None` (the default) is NullAuth - no per-packet work. `Crypto`
/// carries an `Arc<Mutex<V3Auth>>` so the send path can advance the
/// `crypto_seq` (via `advance_seq`) and the receive path can update
/// the anti-replay `last_peer_seq` (via `verify_with_source`).
///
/// The anti-replay record is kept per sending neighbor and packet
/// type (RFC 7166 section 4.6: the sequence number "MUST be greater than the
/// sequence number in the last accepted OSPFv3 packet of the same
/// OSPFv3 packet type" from that neighbor) - `verify_with_source`
/// keys the record by the packet's source IPv6 address and its packet
/// type, so a shared key on a multi-access segment never lets one
/// neighbor's sequence number make another's packets look like
/// replays, and out-of-order arrival between types (RFC 4222
/// prioritisation) never trips the check.
///
/// The `source_v6` field on the inner [`V3Auth`] is left at the
/// `[0;16]` default - the daemon sends from a per-interface
/// link-local source and receives from a per-packet peer source, so
/// the field cannot hold the right value for every call. The send
/// and verify paths pass the source explicitly through
/// [`V3Auth::sign_trailer_with_source`] / [`V3Auth::verify_with_source`]
/// (the additive variants that take the source as a parameter).
#[derive(Debug, Clone, Default)]
enum OspfV3AuthState {
    /// No authentication (the default) - every packet is sent without
    /// a trailer and every received packet is accepted.
    #[default]
    None,
    /// RFC 7166 Authentication Trailer (HMAC-SHA-256 default,
    /// HMAC-SHA-1 optional). The `Arc<Mutex<_>>` lets the send and
    /// receive paths advance / read the shared `crypto_seq` and
    /// `last_peer_seq` without re-borrowing `self`.
    Crypto(Arc<Mutex<lr_ospf::auth::V3Auth>>),
}

impl OspfV3AuthState {
    /// RFC 7166 section 4.6's record is per sending neighbor; the RFC 2328
    /// section D.5.3 reset rule the v3 model inherits applies: the record is
    /// set to zero whenever the neighbor's state transitions to
    /// "Down". No-op for the null strategy (no per-neighbor record).
    /// The dead-timer calls this in bulk for every neighbor that just
    /// went Down.
    fn forget_peers(&mut self, sources: &[Ipv6Addr]) {
        if let OspfV3AuthState::Crypto(arc) = self {
            let mut ca = arc.lock().unwrap();
            for src in sources {
                ca.forget_peer(src.octets());
            }
        }
    }

    /// True when the strategy is anything other than NullAuth - the
    /// send path uses this to choose between "append trailer then
    /// finalize the checksum" (auth active) and "send the body as
    /// encoded" (NullAuth). The receive path uses it to gate the
    /// verify call (a packet without a trailer under NullAuth is
    /// accepted; the same packet under Crypto is rejected).
    fn is_active(&self) -> bool {
        matches!(self, Self::Crypto(_))
    }
}

// ---------------------------------------------------------------------
// Configuration reload - the interface set as units (issue #101).
//
// The v3 mirror of the v2 daemon's reload section: one configured
// interface is one unit (add / remove / retune with only that
// interface's adjacencies affected; an area or network-type change
// restarts the unit), the RFC 7166 auth strategy and the RFC 5187 section 3
// helper policy swap in place, and everything else is reported as
// requiring a restart honestly. The v3-specific LSA lifecycle on
// teardown: the interface's Link-LSA, Network-LSA (as DR) and
// network-referenced Intra-Area-Prefix-LSA flush with the unit; an
// emptied area additionally flushes its Router-LSA (plus the
// sparse-mode E-Router-LSA, the router-referenced IAP and the SRv6
// RI / Locator LSAs) and closes its anchor session.
//
// Threading matches the v2 shape: the reload closure (signal / API
// thread) validates, resolves and queues; the engine pump applies on
// its next pass (<=50 ms). Flush-before-close ordering: the MaxAge
// instances are fed through the anchor and the wire drained BEFORE
// the neighbour sessions close.
// ---------------------------------------------------------------------

/// The effective (resolved) parameters of one configured interface - the diff
/// surface of the v3 interface-set reload. The pure half of
/// [`resolve_interface`]: per-interface overrides over `[ospf]` globals over
/// RFC 5340 defaults, plus the RFC 9513 section 9.1/section 9.2 End.X
/// resolutions against the fresh locator table.
#[derive(Debug, Clone, PartialEq, Eq)]
struct Ospf3IfEffective {
    name: String,
    area: u32,
    network_type: OspfNetworkType,
    cost: u16,
    hello_interval: u16,
    dead_interval: u32,
    rxmt_interval_ms: u64,
    priority: u8,
    end_x_sid: Option<([u8; 16], u8)>,
    end_x_lan: Option<([u8; 16], u8)>,
    /// RFC 5340 section A.3.1 Instance ID - identity, not a timer: a change
    /// restarts the interface (adjacencies re-form on the new
    /// community), the same reload semantic an area change carries.
    instance_id: u8,
}

impl Ospf3IfEffective {
    fn resolve(cfg: &DaemonConfig, spec: &OspfIfSpec) -> Result<Self, String> {
        let name = spec.label().to_string();
        let network_type = match spec.network_type.as_deref() {
            None | Some("p2p") | Some("point-to-point") | Some("") => OspfNetworkType::PointToPoint,
            Some("broadcast") => OspfNetworkType::Broadcast,
            Some(other) => {
                return Err(format!(
                    "interface {name}: unknown network_type '{other}' \
                     (use \"p2p\" or \"broadcast\")"
                ))
            }
        };
        let hello = spec
            .hello_interval
            .unwrap_or(cfg.ospf_hello_interval)
            .max(1);
        let dead = spec
            .dead_interval
            .unwrap_or(cfg.ospf_dead_interval)
            .max(u32::from(hello));
        let rxmt_secs = spec.rxmt_interval.unwrap_or(cfg.ospf_rxmt_interval).max(1);
        let end_x_sid = spec.srv6_end_x.as_deref().and_then(|text| {
            let sid: Ipv6Addr = text.parse().ok()?;
            let algorithm =
                covering_locator_algorithm(&cfg.ospf_srv6_locators, &sid.octets()).unwrap_or(0);
            Some((sid.octets(), algorithm))
        });
        let end_x_lan = spec
            .srv6_end_x_lan
            .as_deref()
            .and_then(|text| mask_lan_base(text, &cfg.ospf_srv6_locators));
        Ok(Self {
            name,
            area: spec.area.unwrap_or(cfg.ospf_area),
            network_type,
            cost: spec.cost.unwrap_or(10),
            hello_interval: hello,
            dead_interval: dead,
            rxmt_interval_ms: u64::from(rxmt_secs) * 1_000,
            priority: spec.priority.unwrap_or(1),
            end_x_sid,
            end_x_lan,
            instance_id: spec.instance_id.unwrap_or(0),
        })
    }
}

/// In-place parameter deltas for one kept interface: `None` fields
/// keep the live value.
#[derive(Debug, Default, Clone, Copy, PartialEq, Eq)]
struct Ospf3IfRetune {
    cost: Option<u16>,
    hello_interval: Option<u16>,
    dead_interval: Option<u32>,
    rxmt_interval_ms: Option<u64>,
    priority: Option<u8>,
    end_x_sid: Option<Option<([u8; 16], u8)>>,
    end_x_lan: Option<Option<([u8; 16], u8)>>,
}

impl Ospf3IfRetune {
    fn is_empty(&self) -> bool {
        *self == Self::default()
    }

    /// Whether the retune touches LSA content: a cost re-metrics the
    /// Router-LSA links; an End.X change re-shapes the E-Router-LSA's
    /// sub-TLV region (RFC 9513 section 9). Timers and priority are wire / FSM
    /// parameters the next Hello and election pass carry - no LSA.
    fn lsa_relevant(&self) -> bool {
        self.cost.is_some() || self.end_x_sid.is_some() || self.end_x_lan.is_some()
    }

    fn summary(&self) -> String {
        let mut parts: Vec<String> = Vec::new();
        if let Some(v) = self.cost {
            parts.push(format!("cost -> {v}"));
        }
        if let Some(v) = self.hello_interval {
            parts.push(format!("hello -> {v}s"));
        }
        if let Some(v) = self.dead_interval {
            parts.push(format!("dead -> {v}s"));
        }
        if let Some(v) = self.rxmt_interval_ms {
            parts.push(format!("rxmt -> {}s", v / 1_000));
        }
        if let Some(v) = self.priority {
            parts.push(format!("priority -> {v}"));
        }
        if self.end_x_sid.is_some() {
            parts.push("end-x -> fresh".into());
        }
        if self.end_x_lan.is_some() {
            parts.push("end-x-lan -> fresh".into());
        }
        parts.join(", ")
    }
}

/// One planned interface-set operation, in apply order.
enum Ospf3IfOp {
    /// Install a newly resolved interface (transport bound; the apply
    /// pass re-anchors the broadcast WaitTimer base).
    Add(Box<Ospf3Interface>),
    /// Tear one interface down by name (adjacencies closed, its
    /// Link / Network / network-IAP LSAs flushed; an emptied area
    /// flushes its Router / E-Router / IAP / SRv6 LSAs and closes
    /// the anchor).
    Remove(String),
    /// Update a kept interface's parameters in place.
    Retune(String, Ospf3IfRetune),
}

/// One validated reload plan (see the v2 twin for the contract).
struct Ospf3ReloadPlan {
    ops: Vec<Ospf3IfOp>,
    auth: Option<OspfV3AuthState>,
    gr_helper: Option<(bool, u32)>,
    /// Fresh stub/NSSA kinds (`[[ospf.area]]` tables resolved to
    /// `OspfAreaType`) for areas whose anchor the apply pass may
    /// create - an interface added at reload can introduce a new
    /// area, and that area comes up with its configured kind, not
    /// Normal.
    area_kinds: BTreeMap<u32, lr_router::OspfAreaType>,
}

/// The reload coordination state shared between the reload closure
/// and the engine loop (the v2 twin's contract: target tables advance
/// at queue time so consecutive reloads chain).
struct Ospf3ReloadCoord {
    target: Mutex<Vec<Ospf3IfEffective>>,
    target_auth: Mutex<crate::daemon_config::OspfAuthSpec>,
    target_gr_helper: Mutex<(bool, u32)>,
    /// SPF-run pacing the daemon last applied - `(delay, hold,
    /// max-hold)` in ms; the startup triple at construction, each
    /// live re-arm advances it. The v2 twin's contract.
    target_spf_throttle: Mutex<(u32, u32, u32)>,
    /// The shared router the live re-arm applies to (a router-global
    /// setter, not interface state, so the plan applies it directly
    /// instead of queuing an op).
    router: std::sync::Arc<std::sync::RwLock<lr_router::DefaultRouter>>,
    /// Startup snapshot for the restart-required diffs: router-id,
    /// SRv6 locators, extended-LSA mode, area specs, graceful-restart
    /// role + grace period.
    identity: Ospf3IdentitySnapshot,
    queue: Mutex<Vec<Ospf3ReloadPlan>>,
}

/// The startup identity/origination snapshot behind
/// [`Ospf3ReloadCoord::identity`] - a tuple alias so the field's type
/// stays a single name (a struct would buy nothing: every consumer
/// destructures positionally).
type Ospf3IdentitySnapshot = (
    String,
    Vec<OspfSrv6LocatorSpec>,
    bool,
    Vec<crate::daemon_config::OspfAreaSpec>,
    (bool, u32),
    bool,
    Option<String>,
    Srv6OriginationKnobs,
);

/// The RFC 9513 origination knobs outside the locator table: the
/// section 2 SRv6 Capabilities O-flag and the four Node MSD TLV values
/// (RFC 8476 section 2, 8-bit each) the Router-LSA advertises.
/// `Srv6Origination` folds them once at startup, so a reload that
/// edits them cannot apply in place - the receipt below says so
/// instead of a silent no-op.
type Srv6OriginationKnobs = (bool, Option<u8>, Option<u8>, Option<u8>, Option<u8>);

impl Ospf3ReloadCoord {
    fn new(
        cfg: &DaemonConfig,
        router: std::sync::Arc<std::sync::RwLock<lr_router::DefaultRouter>>,
    ) -> Self {
        let target = cfg
            .ospf_interfaces
            .iter()
            .map(|spec| Ospf3IfEffective::resolve(cfg, spec))
            .collect::<Result<Vec<_>, _>>()
            .unwrap_or_default();
        Self {
            target: Mutex::new(target),
            target_auth: Mutex::new(cfg.ospf_auth.clone()),
            target_gr_helper: Mutex::new((cfg.ospf_gr_helper, cfg.ospf_helper_grace_cap)),
            target_spf_throttle: Mutex::new((
                cfg.ospf_spf_delay_ms,
                cfg.ospf_spf_hold_ms,
                cfg.ospf_spf_max_hold_ms,
            )),
            router,
            identity: (
                cfg.router_id.clone(),
                cfg.ospf_srv6_locators.clone(),
                cfg.ospf_extended_lsas,
                cfg.ospf_areas.clone(),
                (cfg.ospf_graceful_restart, cfg.ospf_grace_period),
                cfg.ospf_srv6_receive,
                cfg.ospf_gr_state_file.clone(),
                (
                    cfg.ospf_srv6_o_flag,
                    cfg.ospf_srv6_max_sl,
                    cfg.ospf_srv6_max_end_pop,
                    cfg.ospf_srv6_max_h_encaps,
                    cfg.ospf_srv6_max_end_d,
                ),
            ),
            queue: Mutex::new(Vec::new()),
        }
    }

    fn take_plans(&self) -> Vec<Ospf3ReloadPlan> {
        std::mem::take(&mut *self.queue.lock().unwrap())
    }
}

/// Validate the fresh configuration against the live target and queue
/// the plan (the v2 twin's contract: fallible work happens here; an
/// `Err` aborts with nothing queued).
fn plan_ospf3_reload(
    fresh: &DaemonConfig,
    coord: &Ospf3ReloadCoord,
) -> Result<Vec<String>, String> {
    let mut lines = Vec::new();
    let mut ops: Vec<Ospf3IfOp> = Vec::new();

    let target = coord.target.lock().unwrap().clone();
    let mut fresh_eff: Vec<Ospf3IfEffective> = Vec::new();
    for spec in &fresh.ospf_interfaces {
        let eff = Ospf3IfEffective::resolve(fresh, spec).map_err(|e| format!("ospf: {e}"))?;
        if fresh_eff.iter().any(|e| e.name == eff.name) {
            return Err(format!(
                "ospf: duplicate interface '{}' in the fresh configuration",
                eff.name
            ));
        }
        fresh_eff.push(eff);
    }

    for old in &target {
        if !fresh_eff.iter().any(|f| f.name == old.name) {
            ops.push(Ospf3IfOp::Remove(old.name.clone()));
            lines.push(format!(
                "ospf: interface {} removed (adjacencies closed, LSAs re-originated)",
                old.name
            ));
        }
    }

    for eff in &fresh_eff {
        let spec = fresh
            .ospf_interfaces
            .iter()
            .find(|s| s.label() == eff.name)
            .expect("fresh_eff was built from this table");
        let Some(old) = target.iter().find(|t| t.name == eff.name) else {
            ops.push(Ospf3IfOp::Add(Box::new(
                resolve_interface(fresh, spec).map_err(|e| format!("ospf: {e}"))?,
            )));
            lines.push(format!(
                "ospf: interface {} added (area {}, {})",
                eff.name,
                area_label(eff.area),
                if eff.network_type == OspfNetworkType::Broadcast {
                    "broadcast"
                } else {
                    "point-to-point"
                },
            ));
            continue;
        };
        if old.area != eff.area
            || old.network_type != eff.network_type
            || old.instance_id != eff.instance_id
        {
            let teardown = matches!(
                ops.last(),
                Some(Ospf3IfOp::Remove(n)) if *n == eff.name
            );
            if !teardown {
                ops.push(Ospf3IfOp::Remove(old.name.clone()));
            }
            ops.push(Ospf3IfOp::Add(Box::new(
                resolve_interface(fresh, spec).map_err(|e| format!("ospf: {e}"))?,
            )));
            lines.push(format!(
                "ospf: interface {} restarted (identity change -> area {}, {})",
                eff.name,
                area_label(eff.area),
                if eff.network_type == OspfNetworkType::Broadcast {
                    "broadcast"
                } else {
                    "point-to-point"
                },
            ));
            continue;
        }
        let retune = Ospf3IfRetune {
            cost: (old.cost != eff.cost).then_some(eff.cost),
            hello_interval: (old.hello_interval != eff.hello_interval)
                .then_some(eff.hello_interval),
            dead_interval: (old.dead_interval != eff.dead_interval).then_some(eff.dead_interval),
            rxmt_interval_ms: (old.rxmt_interval_ms != eff.rxmt_interval_ms)
                .then_some(eff.rxmt_interval_ms),
            priority: (old.priority != eff.priority).then_some(eff.priority),
            end_x_sid: (old.end_x_sid != eff.end_x_sid).then_some(eff.end_x_sid),
            end_x_lan: (old.end_x_lan != eff.end_x_lan).then_some(eff.end_x_lan),
        };
        if !retune.is_empty() {
            ops.push(Ospf3IfOp::Retune(eff.name.clone(), retune));
            lines.push(format!(
                "ospf: interface {} re-tuned ({})",
                eff.name,
                retune.summary()
            ));
        }
    }

    let fresh_auth = fresh.ospf_auth.clone();
    let auth_changed = *coord.target_auth.lock().unwrap() != fresh_auth;
    let auth = if auth_changed {
        Some(build_ospf_v3_auth(fresh))
    } else {
        None
    };
    if auth_changed {
        lines.push(format!(
            "ospf: auth strategy -> {} (new packets carry the fresh trailer)",
            fresh.ospf_auth.effective_type()
        ));
    }
    let fresh_gr = (fresh.ospf_gr_helper, fresh.ospf_helper_grace_cap);
    let gr_changed = *coord.target_gr_helper.lock().unwrap() != fresh_gr;
    if gr_changed {
        lines.push(format!(
            "ospf: gr-helper policy -> enabled={} cap={}s",
            fresh_gr.0, fresh_gr.1
        ));
    }

    // SPF-run pacing is a live router-global: diff the fresh triple
    // against the last applied one and re-arm the router in place -
    // the v2 twin's contract and report shape.
    let fresh_spf = (
        fresh.ospf_spf_delay_ms,
        fresh.ospf_spf_hold_ms,
        fresh.ospf_spf_max_hold_ms,
    );
    {
        let mut applied = coord.target_spf_throttle.lock().unwrap();
        if *applied != fresh_spf {
            coord.router.write().unwrap().set_ospf_spf_throttle_ms(
                fresh_spf.0,
                fresh_spf.1,
                fresh_spf.2,
            );
            let (od, oh, om) = *applied;
            lines.push(format!(
                "ospf: spf throttle {od}/{oh}/{om} -> {}/{}/{} ms \
                 (delay/hold/max-hold re-armed in place)",
                fresh_spf.0, fresh_spf.1, fresh_spf.2
            ));
            *applied = fresh_spf;
        }
    }

    let (rid, locators, extended, areas, gr_role, srv6_receive, gr_state_file, srv6_knobs) =
        &coord.identity;
    if *rid != fresh.router_id {
        lines.push("ospf: router-id change requires a restart (the OSPF speaker identity)".into());
    }
    if *locators != fresh.ospf_srv6_locators {
        lines.push(
            "ospf: SRv6 locator changes require a restart (the RFC 9513 origination set)".into(),
        );
    }
    // The origination knobs beside the locator table: the O-flag and
    // the four Node MSD values are folded into `Srv6Origination` once
    // at startup, so a SIGHUP that flips the O-flag or re-tunes an
    // MSD cannot re-originate the Router-LSA in place - the receipt
    // the reload contract owes every startup-only key.
    if *srv6_knobs
        != (
            fresh.ospf_srv6_o_flag,
            fresh.ospf_srv6_max_sl,
            fresh.ospf_srv6_max_end_pop,
            fresh.ospf_srv6_max_h_encaps,
            fresh.ospf_srv6_max_end_d,
        )
    {
        lines.push(
            "ospf: SRv6 origination knob changes require a restart \
             (the O-flag and the Node MSD TLVs, RFC 9513 section 2 / RFC 8476 section 2)"
                .into(),
        );
    }
    if *extended != fresh.ospf_extended_lsas {
        lines.push("ospf: extended-LSA mode changes require a restart (RFC 8362)".into());
    }
    if *areas != fresh.ospf_areas {
        lines.push("ospf: area type changes require a restart".into());
    }
    if *gr_role != (fresh.ospf_graceful_restart, fresh.ospf_grace_period) {
        lines.push(
            "ospf: graceful-restart role/period changes require a restart (the shutdown path)"
                .into(),
        );
    }
    // RFC 9513 section 5 reception: the same startup-armed walk the v2
    // `sr_receive` twin has - disarming mid-flight would leave the
    // locator routes the section 5 walk installed before the switch in the
    // table until their LSAs refresh, and arming it would miss every
    // Locator LSA already in the LSDB. The receipt lands instead.
    if *srv6_receive != fresh.ospf_srv6_receive {
        lines.push(
            "ospf: srv6_receive changes require a restart (the RFC 9513 section 5 walk is armed at startup)"
                .into(),
        );
    }
    // The graceful-restart state file is read once, at boot, to
    // resume adjacencies a restart interrupted; a changed path or
    // socket-derived default takes effect at the next restart.
    if *gr_state_file != fresh.ospf_gr_state_file {
        lines.push(
            "ospf: gr_state_file changes require a restart (the state is read at boot)".into(),
        );
    }

    if ops.is_empty() && auth.is_none() && !gr_changed {
        *coord.target.lock().unwrap() = fresh_eff;
        *coord.target_auth.lock().unwrap() = fresh_auth;
        *coord.target_gr_helper.lock().unwrap() = fresh_gr;
        return Ok(lines);
    }
    let n_units = ops.len();
    // The stub/NSSA kinds of the fresh configuration, for areas this
    // plan may anchor (an Add can introduce a new area).
    let area_kinds: BTreeMap<u32, lr_router::OspfAreaType> = fresh
        .ospf_areas
        .iter()
        .filter_map(|spec| Some((spec.id?, area_kind(spec)?)))
        .collect();
    coord.queue.lock().unwrap().push(Ospf3ReloadPlan {
        ops,
        auth,
        gr_helper: gr_changed.then_some(fresh_gr),
        area_kinds,
    });
    *coord.target.lock().unwrap() = fresh_eff;
    *coord.target_auth.lock().unwrap() = fresh_auth;
    *coord.target_gr_helper.lock().unwrap() = fresh_gr;
    lines.push(format!(
        "ospf: interface-set reload queued ({n_units} unit(s) - applied on the next engine pass)"
    ));
    Ok(lines)
}

/// Encode one self-origination LSU (the reoriginate_area wire shape -
/// the v3 checksum is finalized per-packet at send time, so the
/// encoded bytes feed the anchor directly). The header's Instance ID
/// is 0: the bytes never reach the wire - the anchor session's
/// output is discarded and the flooding path re-encodes per-session
/// LS-Updates with each session's own instance (RFC 5340 section A.3.1).
fn v3_reload_lsu(rid: RouterId, area: u32, lsas: Vec<Lsa>) -> Option<Vec<u8>> {
    let packet = lr_ospf::packet::OspfPacket {
        header: lr_ospf::packet::OspfHeader {
            version: lr_ospf::packet::OspfVersion::V3 as u8,
            kind: OspfPacketType::LinkStateUpdate as u8,
            length: 0,
            router_id: rid.as_u32(),
            area_id: area,
            checksum: 0,
            au_type_or_instance: 0,
            auth_data: 0,
        },
        body: OspfBody::LsUpdate(lr_ospf::packet::LsUpdateBody {
            lsa_count: lsas.len() as u32,
            lsas,
        }),
    };
    OspfCodec::v3().encode_vec(&packet).ok()
}

struct Ospf3Daemon {
    router: Arc<RwLock<DefaultRouter>>,
    /// Protocol snapshots shared with the runtime API (`show ospf`).
    views: Arc<crate::proto_views::ProtoViews>,
    /// The daemon's router-event bus (the event-bus wiring): the
    /// drained `poll_events` batches publish here and
    /// the kernel-mirror thread subscribes (spawned with the ticker),
    /// applying the route events to the kernel FIB off the router
    /// lock. The ticker is the other publisher for tick-generated
    /// events - each drained event is published exactly once, by
    /// whichever thread drained it.
    event_bus: lr_router::event_bus::EventBus,
    interfaces: Vec<Ospf3Interface>,
    neighbors: BTreeMap<(u32, u32), Neighbor>,
    /// Router-LSA re-origination due times (area -> ms), MinLSArrival
    /// spaced like the v2 daemon.
    pending_reorig: BTreeMap<u32, u64>,
    /// Latched ASBR status for the E-bit transition (RFC 5340
    /// A.4.3 / RFC 8362 E-Router-LSA, inheriting the RFC 2328 A.4.2
    /// rule): a flip re-originates every area's Router-LSA.
    asbr_latched: Option<bool>,
    /// Area -> anchor session (registers the area; self-origination
    /// rides it, output discarded).
    anchors: BTreeMap<u32, SessionHandle>,
    /// Per-LSA sequence floors: area -> Router-LSA, (area, ifindex) ->
    /// Link-LSA, (area, ls_id) -> Intra-Area-Prefix-LSA, area ->
    /// SRv6 Router-Information-LSA, area -> SRv6 Locator-LSA.
    router_lsa_seq: BTreeMap<u32, u32>,
    /// Area -> E-Router-LSA (the RFC 8362 carrier - shared by the
    /// extended mode and the RFC 9513 section 9 sparse-mode companion).
    e_router_lsa_seq: BTreeMap<u32, u32>,
    link_lsa_seq: BTreeMap<(u32, u32), u32>,
    iap_lsa_seq: BTreeMap<(u32, u32), u32>,
    ri_lsa_seq: BTreeMap<u32, u32>,
    srv6_lsa_seq: BTreeMap<u32, u32>,
    /// Last self-origination per area (ms) - the section 14.1 refresh cadence.
    last_orig_ms: BTreeMap<u32, u64>,
    /// RFC 9513 origination state (`None` = SRv6 off - the daemon stays
    /// byte-identical to a pre-SRv6 one).
    srv6: Option<Srv6Origination>,
    /// RFC 8362 Extended-LSA mode (`[ospf] extended_lsas`): originate
    /// the E-Router/E-Network/E-Link/E-Intra-Area-Prefix LSAs instead
    /// of the legacy shapes (`ExtendedLSASupport`, Appendix A). Off by
    /// default - byte-identical to a pre-E-LSA daemon.
    extended_lsas: bool,
    router_id: RouterId,
    /// Snapshot for the runtime API `status` command.
    status: Arc<Mutex<Vec<String>>>,
    // ---- Graceful restart (RFC 5187) ----
    /// section 3 helper policy (default on, `--ospf-no-gr-helper` refuses).
    gr_helper_enabled: bool,
    /// FRR `supported_grace_time`: the grace ceiling this router
    /// honours as a helper (`--ospf-helper-grace-cap`, seconds).
    gr_helper_cap: u32,
    /// The configured grace period (seconds) - advertised in the
    /// shutdown Grace-LSAs and persisted to the state file
    /// (`--ospf-grace-period`).
    gr_grace_period: u32,
    /// Monotonic floor for this router's Grace-LSA sequence lineage
    /// (each originated instance advances it; seeded from the state
    /// file across restarts so the post-recovery flush is always
    /// newer than the instances the helpers hold).
    gr_seq_floor: u32,
    /// Where the graceful-restart state (deadline + grace period +
    /// sequence floor) survives the restart - `--ospf-gr-state-file`,
    /// defaulting to `<api-socket>.gr`.
    gr_state_file: Option<String>,
    /// section 2 recovery, per area: each tracker holds that area's
    /// pre-restart adjacency set and latches its outcome. Non-empty
    /// while recovery is live.
    gr_recovery: BTreeMap<u32, RestartTracker>,
    /// Area -> last-seen LSDB topology version (the section 3.2 (3) exit).
    gr_topology: BTreeMap<u32, u64>,
    /// RFC 7166 OSPFv3 authentication trailer state - `None` (default)
    /// for NullAuth, `Crypto(Arc<Mutex<V3Auth>>)` for the HMAC-SHA
    /// trailer. Built once from the daemon's `[ospf.auth]` config at
    /// startup ([`build_ospf_v3_auth`]); the send path appends the
    /// trailer in [`apply_ospf_v3_auth`] and the receive path verifies
    /// it in [`verify_ospf_v3_auth`]. Shared across interfaces and
    /// peers; the per-interface / per-packet IPv6 source is passed
    /// explicitly through the `*_with_source` variants.
    auth: OspfV3AuthState,
    /// The reload coordination state shared with the reload closure
    /// (issue #101): the closure queues validated plans, the pump
    /// drains them - see [`Ospf3ReloadCoord`].
    reload_coord: Arc<Ospf3ReloadCoord>,
    /// The engine loop's registration handle (unix, mio loop): a
    /// reload-added interface registers its raw fd through it so
    /// its packets wake the loop immediately - the registration the
    /// startup fds get. `None` off the mio loop (non-unix, or the
    /// poll-and-sleep fallback), where the pump's own sweep still
    /// services new interfaces at the timeout ceiling.
    poll_registry: Option<crate::ospf_engine_loop::PollRegistry>,
    /// Receive-boundary drop diagnostics gate: an auth failure or a
    /// Hello mismatch logs at `warn` once per peer per minute, and
    /// at debug otherwise - see [`DropWarnGate`] (shared with the
    /// v2 daemon, which defines it).
    drop_warn_gate: DropWarnGate,
}

/// The resolved RFC 9513 origination state: what `reoriginate_area` advertises
/// in every configured area. Built once from the validated config (section 7.1
/// locators resolved to wire TLVs with their section 8 End SIDs).
struct Srv6Origination {
    /// SRv6 Capabilities TLV flags (RFC 9513 section 2; the O-flag).
    capabilities: u16,
    /// SR-Algorithm TLV values (RFC 8665 section 3.1): the distinct locator
    /// algorithms, ascending.
    algorithms: Vec<u8>,
    /// Node MSD TLV pairs (RFC 8476 section 2), MSD-type order 41/42/44/45.
    msds: Vec<NodeMsd>,
    /// The section 7.1 Locator TLVs, one per configured locator.
    locators: Vec<Srv6LocatorTlv>,
}

impl Srv6Origination {
    /// Resolve the validated `[[ospf.srv6_locator]]` configuration into
    /// the origination state. Parse failures cannot happen (finalize
    /// rejected them) but are handled fail-soft: the offending locator
    /// is dropped with a log line, never a panic.
    fn from_config(cfg: &DaemonConfig) -> Self {
        let capabilities = if cfg.ospf_srv6_o_flag {
            SRV6_CAP_O_FLAG
        } else {
            0
        };
        let mut algorithms = std::collections::BTreeSet::new();
        let mut locators = Vec::new();
        for spec in &cfg.ospf_srv6_locators {
            let Some(text) = spec.prefix.as_deref() else {
                continue; // finalize() already rejected this
            };
            let Ok(prefix) = text.parse::<lr_core::addr::Prefix>() else {
                continue;
            };
            let lr_core::addr::IpAddr::V6(octets) = prefix.addr else {
                continue;
            };
            // section 7.1: the locator prefix is advertised with the host
            // bits zeroed (the crate's Prefix keeps them that way).
            let algorithm = spec.algorithm.unwrap_or(0);
            algorithms.insert(algorithm);
            // section 8: the End SID value defaults to the locator prefix
            // itself (the RFC 8986 End behavior on the locator).
            let sid = match spec.sid.as_deref() {
                Some(text) => match text.parse::<lr_core::addr::IpAddr>() {
                    Ok(IpAddr::V6(octets)) => octets,
                    _ => {
                        log_warn!(
                            Component::Daemon,
                            "ospf3 srv6 locator {text}: bad sid, locator skipped"
                        );
                        continue;
                    }
                },
                None => octets,
            };
            let structure = match (
                spec.block_len,
                spec.node_len,
                spec.function_len,
                spec.argument_len,
            ) {
                (Some(lb), Some(ln), Some(f), Some(a)) => Some(Srv6SidStructure {
                    lb_len: lb,
                    ln_len: ln,
                    func_len: f,
                    arg_len: a,
                }),
                _ => None,
            };
            locators.push(Srv6LocatorTlv {
                route_type: locator_route_type::INTRA_AREA,
                algorithm,
                locator_len: prefix.prefix_len,
                options: if spec.anycast.unwrap_or(false) {
                    PREFIX_OPT_AC
                } else {
                    0
                },
                metric: spec.metric.unwrap_or(0),
                prefix: octets,
                end_sids: vec![Srv6EndSidSubTlv {
                    flags: 0,
                    behavior: spec.behavior.unwrap_or(1), // 1 = End
                    sid,
                    structure,
                }],
                fwd_addr: None,
                route_tag: None,
                ..Default::default()
            });
        }
        let mut msds = Vec::new();
        for (msd, value) in [
            (msd_type::SRH_MAX_SL, cfg.ospf_srv6_max_sl),
            (msd_type::SRH_MAX_END_POP, cfg.ospf_srv6_max_end_pop),
            (msd_type::SRH_MAX_H_ENCAPS, cfg.ospf_srv6_max_h_encaps),
            (msd_type::SRH_MAX_END_D, cfg.ospf_srv6_max_end_d),
        ] {
            if let Some(v) = value {
                msds.push((msd, v));
            }
        }
        Self {
            capabilities,
            algorithms: algorithms.into_iter().collect(),
            msds,
            locators,
        }
    }

    /// The origination gate: SRv6 state exists only when locators are
    /// configured - reception alone never turns a daemon into an
    /// SRv6 originator (fail-closed default).
    fn maybe_from_config(cfg: &DaemonConfig) -> Option<Self> {
        (!cfg.ospf_srv6_locators.is_empty()).then(|| Self::from_config(cfg))
    }
}

/// `lr-daemon --protocol ospf` with `[ospf] version = "v3"`.
pub fn run_ospf3_daemon(cfg: &DaemonConfig, rid: RouterId, host: Option<EngineHost>) -> ExitCode {
    if cfg.ospf_interfaces.is_empty() {
        log_error!(
            Component::Ospfv3,
            "--protocol ospf needs at least one interface \
             (--ospf-interface NAME or ospf interface blocks)"
        );
        return ExitCode::from(2);
    }
    let mut interfaces: Vec<Ospf3Interface> = Vec::new();
    for spec in &cfg.ospf_interfaces {
        match resolve_interface(cfg, spec) {
            Ok(iface) => {
                log_info!(
                    Component::Ospfv3,
                    "ospf3 interface {} area {} - ifindex {} (interface id), \
                     link-local {}, {} global prefix(es), cost {}, hello {}s dead {}s rxmt {}s, {}",
                    iface.name,
                    area_label(iface.area),
                    iface.interface_id,
                    iface.link_local,
                    iface.prefixes.len(),
                    iface.cost,
                    iface.hello_interval,
                    iface.dead_interval,
                    iface.rxmt_interval_ms / 1_000,
                    match iface.network_type {
                        OspfNetworkType::PointToPoint => "point-to-point",
                        OspfNetworkType::Broadcast => "broadcast",
                    },
                );
                interfaces.push(iface);
            }
            Err(e) => {
                log_warn!(Component::Daemon, "ospf interface {}: {}", spec.label(), e);
                return ExitCode::from(1);
            }
        }
    }
    // Standalone: apply the cross-protocol config ([[static]],
    // [[aggregate]], [[redistribute]]) like the multi-protocol
    // supervisor - a `--protocol ospf` daemon must not silently ignore
    // its [[static]] table.
    let router: Arc<RwLock<DefaultRouter>> = match &host {
        Some(h) => Arc::clone(&h.runtime.router),
        None => {
            let router = Arc::new(RwLock::new(DefaultRouter::new()));
            if let Err(e) = crate::apply_cross_protocol_config(
                cfg,
                &mut router.write().unwrap(),
                crate::import_connected_routes_enabled(cfg, false),
            ) {
                log_error!(Component::Ospfv3, "error: {e}");
                return ExitCode::from(2);
            }
            router
        }
    };
    // The event bus the daemon's drained events publish to (the
    // wiring). Standalone: created here and shared with the
    // Runtime below; embedded: the supervisor's runtime's bus.
    let event_bus = match &host {
        Some(h) => h.runtime.event_bus.clone(),
        None => lr_router::event_bus::EventBus::new(),
    };
    // The reload coordination (issue #101): built from the startup
    // config's interface table; shared between the reload closure
    // (standalone: `runtime.reload`; embedded: the supervisor's
    // engine-reload registry) and the daemon's pump.
    let reload_coord = Arc::new(Ospf3ReloadCoord::new(cfg, std::sync::Arc::clone(&router)));
    let mut daemon = Ospf3Daemon {
        router,
        views: match &host {
            Some(h) => Arc::clone(&h.runtime.protocol_views),
            None => Arc::new(crate::proto_views::ProtoViews::new()),
        },
        event_bus: event_bus.clone(),
        interfaces,
        neighbors: BTreeMap::new(),
        pending_reorig: BTreeMap::new(),
        asbr_latched: None,
        anchors: BTreeMap::new(),
        router_lsa_seq: BTreeMap::new(),
        e_router_lsa_seq: BTreeMap::new(),
        link_lsa_seq: BTreeMap::new(),
        iap_lsa_seq: BTreeMap::new(),
        ri_lsa_seq: BTreeMap::new(),
        srv6_lsa_seq: BTreeMap::new(),
        last_orig_ms: BTreeMap::new(),
        srv6: Srv6Origination::maybe_from_config(cfg),
        extended_lsas: cfg.ospf_extended_lsas,
        router_id: rid,
        status: Arc::new(Mutex::new(Vec::new())),
        gr_helper_enabled: cfg.ospf_gr_helper,
        gr_helper_cap: cfg.ospf_helper_grace_cap,
        gr_grace_period: cfg.ospf_grace_period,
        gr_seq_floor: 0,
        gr_state_file: cfg
            .ospf_gr_state_file
            .clone()
            .or_else(|| cfg.api_socket.as_ref().map(|s| format!("{s}.gr"))),
        gr_recovery: BTreeMap::new(),
        gr_topology: BTreeMap::new(),
        auth: build_ospf_v3_auth(cfg),
        reload_coord: Arc::clone(&reload_coord),
        poll_registry: None,
        drop_warn_gate: DropWarnGate::new(),
    };
    if let Some(s) = &daemon.srv6 {
        log_info!(
            Component::Ospfv3,
            "ospf3 SRv6 origination on - {} locator(s), algorithms {:?}, \
             o-flag {}, {} MSD limit(s)",
            s.locators.len(),
            s.algorithms,
            if cfg.ospf_srv6_o_flag { "on" } else { "off" },
            s.msds.len(),
        );
    }
    // ---- Router: one anchor session per area (v3). ---- RFC 5187 section 2
    // (inherited from RFC 3623 section 2): recovery is *resumed*, not assumed -
    // the state file written by the pre-restart process carries the grace
    // deadline. A fresh start (no file, or a deadline already past) runs normal
    // OSPF; a resume keeps topology-LSA origination suppressed until section
    // 2.2 exits (every pre-restart adjacency Full, an inconsistent LSA, or the
    // grace timeout).
    if cfg.ospf_graceful_restart {
        let now_unix_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0);
        match daemon.gr_state_file.as_deref().map(std::fs::read_to_string) {
            Some(Ok(text)) => {
                let mut parts = text.split_whitespace();
                let (deadline, period, floor) = (
                    parts.next().and_then(|d| d.parse::<u64>().ok()),
                    parts.next().and_then(|p| p.parse::<u32>().ok()),
                    parts.next().and_then(|s| s.parse::<u32>().ok()),
                );
                match (deadline, period) {
                    (Some(deadline), Some(period)) if deadline > now_unix_ms => {
                        log_info!(
                            Component::Ospfv3,
                            "ospf3 graceful restart recovery started \
                             (grace period {period}s, resuming a restart)"
                        );
                        // The pre-restart process's Grace-LSA sequence
                        // floor: every instance we send from here on is
                        // strictly newer than the ones the helpers hold.
                        if let Some(floor) = floor {
                            daemon.gr_seq_floor = daemon.gr_seq_floor.max(floor);
                        }
                        // The trackers run on the main-loop clock; the
                        // remaining wallclock seconds translate 1:1.
                        let remaining_secs = u32::try_from((deadline - now_unix_ms) / 1_000)
                            .unwrap_or(1)
                            .max(1);
                        for area in daemon.interfaces.iter().map(|i| i.area) {
                            daemon
                                .gr_recovery
                                .entry(area)
                                .or_insert_with(|| RestartTracker::new(remaining_secs, 0));
                        }
                    }
                    _ => {
                        // Expired or malformed: remove so a later
                        // graceful shutdown rewrites it cleanly.
                        let _ = daemon.gr_state_file.as_deref().map(std::fs::remove_file);
                        log_info!(
                            Component::Daemon,
                            "ospf3 graceful restart state expired - fresh start"
                        );
                    }
                }
            }
            _ => {
                log_info!(
                    Component::Ospfv3,
                    "ospf3 graceful restart enabled (no prior grace state - fresh start)"
                );
            }
        }
    }
    let iface_mtu = daemon.interfaces.first().map(|i| i.mtu).unwrap_or(1500);
    // Same anchor-session note as v2: the area-level anchor reflects
    // the operator's first-interface RxmtInterval; per-neighbor
    // overrides land in the per-neighbor builder below. The anchor is a
    // Loc-RIB entry, so its RxmtInterval is informational only.
    let iface_rxmt_ms = daemon
        .interfaces
        .first()
        .map(|i| i.rxmt_interval_ms)
        .unwrap_or(u64::from(cfg.ospf_rxmt_interval.max(1)) * 1_000);
    {
        let router_arc = Arc::clone(&daemon.router);
        let mut router = router_arc.write().unwrap();
        // SPF-run pacing (FRR `timers throttle spf`, RFC 2328
        // Appendix B's hold timer): the daemon arms FRR's shipped
        // 0/50/5000 ms unless the config says otherwise. The v2
        // engine carries the same startup call; the ticker thread's
        // 10 ms tick drains the pending runs.
        router.set_ospf_spf_throttle_ms(
            cfg.ospf_spf_delay_ms,
            cfg.ospf_spf_hold_ms,
            cfg.ospf_spf_max_hold_ms,
        );
        if cfg.ospf_srv6_receive {
            // RFC 9513 section 5 reception: project learned Locator LSAs into
            // the per-node SRv6 database and install the section 5 locator
            // routes (fail-closed off by default, like `sr_receive`).
            router.set_ospf_srv6_receive(true);
        }
        if cfg.ospf_extended_lsas {
            // RFC 8362 Extended-LSA mode (Appendix A
            // `ExtendedLSASupport`): the v3 calculations prefer a
            // speaker's Extended LSAs; the origination switch lives in
            // this module's self-origination walk.
            router.set_ospf_v3_extended_lsas(true);
        }
        for area in daemon.interfaces.iter().map(|i| i.area) {
            if daemon.anchors.contains_key(&area) {
                continue;
            }
            match router.add_session(
                SessionConfig::ospfv3(rid, area)
                    .with_ospf_mtu(iface_mtu)
                    .with_ospf_rxmt_interval(iface_rxmt_ms),
            ) {
                Ok(h) => {
                    daemon.anchors.insert(area, h);
                }
                Err(e) => {
                    log_warn!(
                        Component::Ospfv3,
                        "ospf add_session area {}: {}",
                        area_label(area),
                        e
                    );
                    return ExitCode::from(1);
                }
            }
        }
        // The v2 twin's area-type pass: every declared `[[ospf.area]]`
        // with a live anchor gets its stub/NSSA policy applied to the
        // router's area state (LSA admission, section 16.1 table filtering,
        // ABR summaries). A declared area without interfaces has no
        // anchor - nothing to type; its policy lands when an interface
        // for it arrives at a reload (the reload anchor loop below).
        for area_spec in &cfg.ospf_areas {
            let Some(area) = area_spec.id else {
                continue; // finalize() already rejected this
            };
            if !daemon.anchors.contains_key(&area) {
                continue; // declared area without interfaces - nothing to type
            }
            if let Some(kind) = area_kind(area_spec) {
                if !router.ospf_set_area_type(area, kind) {
                    log_warn!(
                        Component::Ospfv3,
                        "warning: could not set area {} type {:?}",
                        area_label(area),
                        area_spec.kind
                    );
                }
            }
        }
    }
    // ---- Signals + runtime API + ticker. ----
    // Signal installs are idempotent; the multi-protocol supervisor
    // already did them (and owns dispatch - see signal::set_supervised).
    if let Err(sig) = crate::signal::init() {
        log_error!(
            Component::Daemon,
            "cannot install signal handlers (signal {})",
            sig
        );
        return ExitCode::from(1);
    }
    // The OSPFv3 status view (helper snapshot + session summaries)
    // serves through whichever runtime API socket exists: the engine's
    // own when standalone, the supervisor's shared one when embedded.
    let status_lines = {
        let status = Arc::clone(&daemon.status);
        let router = Arc::clone(&daemon.router);
        Arc::new(move || {
            let mut lines = status.lock().map(|s| s.clone()).unwrap_or_default();
            if let Ok(router) = router.read() {
                // The armed SPF-run pacing - one global row ahead of
                // the per-session detail (the v2 status view carries
                // the same line).
                let (d, h, m) = router.ospf_spf_throttle_ms();
                lines.push(format!(
                    "spf-throttle delay={d}ms hold={h}ms max-hold={m}ms"
                ));
                for s in router.session_summaries() {
                    lines.push(format!(
                        "ospf3 session #{} kind={} state={}",
                        s.handle.0, s.kind, s.state
                    ));
                }
                // RFC 9513 section 9: the projected adjacency End.X SIDs, one
                // line per (node, SID) - grep-friendly for the interop
                // labs (`status | grep srv6-endx`).
                for (area, db) in router.ospf_srv6_databases() {
                    for (rid, node) in &db.nodes {
                        for x in &node.end_x_sids {
                            lines.push(format!(
                                "srv6-endx {} area={} router={:08x} behavior={} alg={} neighbor={:08x}{}",
                                Ipv6Addr::from(x.sid),
                                area_label(area),
                                rid,
                                x.behavior,
                                x.algorithm,
                                x.lan_neighbor_router_id
                                    .unwrap_or(x.neighbor_router_id),
                                if x.lan_neighbor_router_id.is_some() { " lan" } else { "" },
                            ));
                        }
                    }
                }
            }
            lines
        }) as Arc<dyn Fn() -> Vec<String> + Send + Sync>
    };
    // Standalone: own running flag, own runtime, own API socket and
    // ticker. Embedded: the supervisor's shared runtime, with the v3
    // status view registered into its MultiStatus registry and a
    // startup gate between the raw-socket binds above and the LSA
    // origination + main loop below.
    // The engine-reload closure (issue #101, the v2 twin's shape):
    // validates the fresh configuration, resolves every new interface
    // and queues the plan the pump applies. Registered twice -
    // standalone, wrapped in the config-file re-parse the
    // `runtime.reload` entry point needs; embedded, pushed onto the
    // supervisor's engine-reload registry (the supervisor loads and
    // finalizes the fresh configuration itself and hands every engine
    // its slice).
    let engine_reload: crate::EngineReloadFn = {
        let coord = Arc::clone(&reload_coord);
        Arc::new(move |fresh: &DaemonConfig| plan_ospf3_reload(fresh, &coord))
    };
    let runtime = match &host {
        Some(h) => {
            h.status.register(Arc::clone(&status_lines));
            h.runtime
                .engine_reloads
                .lock()
                .unwrap()
                .push(Arc::clone(&engine_reload));
            Arc::clone(&h.runtime)
        }
        None => {
            // daemon-wide drain: install the drain gate on
            // the router's import chain BEFORE the Runtime takes
            // ownership of the Arc. Mirrors the OSPFv2 path: the
            // queue is the [[static.route]] table.
            let shutdown = crate::build_shutdown(cfg, &daemon.router);
            Arc::new(crate::Runtime {
                event_bus: event_bus.clone(),
                kernel_mirror: std::sync::OnceLock::new(),
                reload_gate: Arc::new(Mutex::new(())),
                reload_in_flight: Arc::new(std::sync::atomic::AtomicBool::new(false)),
                reload: Arc::new({
                    let engine_reload = Arc::clone(&engine_reload);
                    let config_path = cfg.config_path.clone();
                    let config_dialect = cfg.config_dialect.clone();
                    let identity = crate::daemon_config::ReloadIdentity::from_config(cfg);
                    let surface_engines =
                        crate::daemon_static_surface::SurfaceEngines::from_protocols(
                            &cfg.protocol_set(),
                        );
                    let reload_router = Arc::clone(&daemon.router);
                    // The `[shutdown]` block the daemon booted with -
                    // the drain controller the standalone path builds
                    // is a startup-only install, and the receipt the
                    // reload contract owes the block.
                    let shutdown_surface = crate::daemon_static_surface::ShutdownSurface::of(cfg);
                    // The daemon-owned surfaces no reload re-applies
                    // (the API socket, the metrics endpoint, the
                    // kernel mirror, the privilege drop, startup-only
                    // protocol config): the startup file's own
                    // snapshot, so a SIGHUP that edits one of those
                    // keys answers with a restart-required line
                    // instead of applying nothing in silence.
                    let static_surface = cfg.config_path.as_deref().and_then(|path| {
                        crate::daemon_static_surface::DaemonStaticSurface::of_file(
                            path,
                            cfg.config_dialect.as_deref(),
                            &identity,
                            surface_engines,
                        )
                    });
                    move || {
                        // The log file is re-opened on every SIGHUP so
                        // the operator's `logrotate` postrotate works
                        // even when the reload cannot parse or apply
                        // the fresh config; a successful parse replays
                        // the fresh `[logging]` block below.
                        let Some(path) = config_path.as_deref() else {
                            let mut lines = crate::reopen_logging("ospf3");
                            lines.push(
                                "ospf3: no config file in use; nothing to reload \
                                 (only log file re-opened)"
                                    .to_string(),
                            );
                            return lines;
                        };
                        // Re-parse through the same dialect path the
                        // startup used (a BIRD/FRR-loaded daemon
                        // re-parses as BIRD/FRR). No stamped dialect
                        // means detection, exactly like a startup
                        // without `--config-dialect` - the same
                        // contract the BGP/Babel and supervisor
                        // reloads follow. (This arm once forced the
                        // TOML dialect; with TOML removed it would
                        // answer every unstamped reload with the
                        // migration error instead of reloading.)
                        let forced = match config_dialect.as_deref() {
                            Some(name) => match crate::compat::Dialect::from_flag(name) {
                                Ok(d) => Some(d),
                                Err(e) => {
                                    let mut lines = crate::reopen_logging("ospf3");
                                    lines.push(format!("ospf3: {e} (keeping current config)"));
                                    return lines;
                                }
                            },
                            None => None,
                        };
                        let mut fresh = DaemonConfig::with_defaults();
                        identity.seed(&mut fresh);
                        if let Err(e) = crate::daemon_config::load_config_file(
                            path,
                            forced,
                            &mut fresh,
                            crate::compat::TomlLoad::Reject,
                        ) {
                            let mut lines = crate::reopen_logging("ospf3");
                            lines.push(format!("ospf3: {e} (keeping current config)"));
                            return lines;
                        }
                        if let Err(e) = fresh.finalize() {
                            let mut lines = crate::reopen_logging("ospf3");
                            lines.push(format!("ospf3: {e} (keeping current config)"));
                            return lines;
                        }
                        let mut lines = Vec::new();
                        for w in &fresh.warnings {
                            lines.push(format!("ospf3: config warning: {w}"));
                        }
                        match engine_reload(&fresh) {
                            Ok(mut engine_lines) => {
                                lines.append(&mut engine_lines);
                            }
                            Err(e) => lines.push(format!("ospf3: {e} (keeping current config)")),
                        }
                        // The `[[static.route]]` tables the standalone
                        // daemon applied at startup re-apply on reload
                        // - the same diff the shared reload path runs
                        // for the BGP and Babel daemons and the
                        // supervisor, so a `--protocol ospf` (v3)
                        // daemon's static table is not a startup-only
                        // install the reload silently ignores.
                        lines.extend(crate::apply_static_routes_reload(&reload_router, &fresh));
                        lines.extend(shutdown_surface.moved_lines(
                            &crate::daemon_static_surface::ShutdownSurface::of(&fresh),
                        ));
                        lines.extend(crate::replay_logging("ospf3", &fresh));
                        // The daemon-owned surfaces the reload does not
                        // re-apply (the API socket, the metrics
                        // endpoint, the kernel mirror, the privilege
                        // drop, startup-only protocol config): one
                        // restart-required line per changed group,
                        // diffed against the startup file's own
                        // snapshot. A steady-state reload over an
                        // unedited file stays quiet.
                        if let (Some(base), Some(path)) =
                            (static_surface.as_ref(), config_path.as_deref())
                        {
                            if let Some(fresh_surface) =
                                crate::daemon_static_surface::DaemonStaticSurface::of_file(
                                    path,
                                    config_dialect.as_deref(),
                                    &identity,
                                    surface_engines,
                                )
                            {
                                lines.extend(crate::daemon_static_surface::static_surface_lines(
                                    &fresh_surface,
                                    base,
                                ));
                            }
                        }
                        lines
                    }
                }),
                router: Arc::clone(&daemon.router),
                running: Arc::new(std::sync::atomic::AtomicBool::new(true)),
                status_lines: Arc::clone(&status_lines),
                roa_len: None,
                roa_store: None,
                peer_health_table: None,
                filter_metrics: Mutex::new(None),
                session_idents: Arc::new(Mutex::new(HashMap::new())),
                engine_reloads: Arc::new(Mutex::new(Vec::new())),
                protocol_views: Arc::clone(&daemon.views),
                shutdown,
                speaker_identity: RwLock::new((cfg.local_as, cfg.router_id.clone())),
            })
        }
    };
    let running = Arc::clone(&runtime.running);
    // Standalone ticker handle - joined at shutdown so the final
    // drain's withdrawals were published before the bus closes; the
    // supervisor owns the shared ticker in embedded mode.
    let mut ticker: Option<std::thread::JoinHandle<()>> = None;
    match &host {
        None => {
            // Privileged work is done: every interface's raw OSPFv3
            // socket was bound in `resolve_interface` above. Standalone:
            // drop root, then create the management socket as the
            // reduced user. Embedded: the supervisor does the drop
            // before releasing this engine's startup gate. The drop is
            // a no-op when `--user` is unset, so unconditional invocation
            // matches the BGP, LDP, and OSPFv2 shapes - previously the
            // v3 daemon silently kept root when `--user` was passed, so
            // the flag had no effect at all (defects.txt
            // `daemon_ospf.rs:L359-L366` neighbour gap; v3 had no early
            // reject either, it just silently ignored the flag).
            if let Err(e) = crate::do_privdrop(cfg) {
                log_error!(Component::Daemon, "{e}");
                return ExitCode::from(1);
            }
            if let Err(e) = crate::spawn_api(cfg, &runtime) {
                log_warn!(Component::Daemon, "{}", e);
                return ExitCode::from(1);
            }
            if let Err(e) = crate::spawn_metrics(cfg, &runtime) {
                log_warn!(Component::Daemon, "{}", e);
                return ExitCode::from(1);
            }
            // The BGP-LS driver is not active on an OSPFv3-only daemon
            // (no BGP session to push to); the multi-protocol supervisor
            // spawns the ticker with the driver when both `bgp` and
            // `ospf` are in the protocol set. The ticker publishes the
            // events its own tick generates; the kernel-mirror thread
            // spawned with it applies the route events off the router
            // lock.
            ticker = Some(
                match crate::spawn_ticker(
                    &runtime,
                    cfg,
                    Arc::new(std::sync::atomic::AtomicUsize::new(0)),
                    Arc::new(Mutex::new(None)),
                ) {
                    Ok(handle) => handle,
                    Err(e) => return crate::daemon_policy::policy_error(e),
                },
            );
        }
        Some(h) => {
            // Embedded: every interface's raw socket is bound; report
            // readiness and wait for the supervisor's release (privilege
            // drop + API socket happen in between).
            let _ = h.report.send(EngineReport::Started);
            if h.gate.wait().is_err() {
                log_error!(Component::Daemon, "ospf3 engine startup aborted");
                return ExitCode::SUCCESS;
            }
        }
    }

    // ---- Initial self-origination per area. ----
    // RFC 5187 section 2 (1) (inherited from RFC 3623): suppressed while
    // graceful-restart recovery is live - the pre-restart instances
    // (re-received from the helping neighbours) keep describing the
    // topology until section 2.2 exits.
    if daemon.gr_recovery.is_empty() {
        let router_arc = Arc::clone(&daemon.router);
        let mut router = router_arc.write().unwrap();
        let areas: Vec<u32> = daemon.anchors.keys().copied().collect();
        for area in areas {
            daemon.reoriginate_area(&mut router, area, 0);
        }
    }

    // ---- Main loop. ----
    let start = std::time::Instant::now();
    let mut recv_buf = [0u8; 65535];
    log_info!(
        Component::Ospfv3,
        "ospf3 main loop started ({} interface(s))",
        daemon.interfaces.len()
    );
    // ---- Main loop: the engine runs on a mio event loop -
    // `ospf_engine_loop`; a readable event on an interface socket
    // wakes the pump immediately instead of up to the old 50 ms sleep
    // later. ----
    #[cfg(target_family = "unix")]
    let fds: Vec<i32> = daemon
        .interfaces
        .iter()
        .map(|i| i.transport.raw_fd())
        .collect();
    // Non-unix targets run the loop's poll-and-sleep fallback; no fd
    // registration exists there.
    #[cfg(not(target_family = "unix"))]
    let fds: Vec<i32> = Vec::new();
    // Build the loop here, not inside `run_engine_loop`, so the
    // daemon holds its registration handle before the first pump
    // pass - a reload that lands inside the loop registers its
    // new interface's fd through it.
    let built = crate::ospf_engine_loop::build_engine_loop(&fds, &running);
    daemon.poll_registry = built.as_ref().map(|l| l.registry_handle(fds.len()));
    {
        let mut pump_pass = |now_ms: u64| daemon.pump(&mut recv_buf, now_ms);
        crate::ospf_engine_loop::run_engine_loop(built, &runtime, &running, &start, &mut pump_pass);
    }
    // The loop is gone - no registration survives it, and the
    // graceful-restart flood below never reloads.
    daemon.poll_registry = None;
    // Graceful shutdown. With graceful restart enabled (RFC 5187 section 2.1,
    // inheriting RFC 3623 section 2.1) the teardown is replaced: originate a
    // Grace-LSA per interface (LS type 0x000b, Link State ID = the
    // Interface ID, retransmitted a few times via the per-neighbor
    // Link State Retransmission List, RFC 2328 section 13.6) and exit
    // *without* closing sessions, so no Loc-RIB withdrawals fire and
    // the kernel FIB the forwarding plane relies on survives the
    // restart. Between flood rounds the daemon keeps servicing the
    // protocol (see `graceful_shutdown_flood`) so peers whose LSA
    // refresh is still un-ACKed can drain their retransmission
    // lists and engage helper mode on a later round. Without it: close
    // every session so the router emits the down events, then let the
    // ticker drain them.
    if cfg.ospf_graceful_restart {
        daemon.graceful_shutdown_flood(&mut recv_buf, &start);
        let period = lr_ospf::gr::clamp_grace_period(cfg.ospf_grace_period);
        log_info!(
            Component::Ospfv3,
            "ospf3 graceful shutdown complete (neighbours asked to retain LSAs for {period}s)"
        );
        // Graceful exit keeps the LSAs (the helpers' retention) but
        // still owns the bus lifecycle: the ticker's final drain
        // published the shutdown withdrawals - wait for the kernel
        // mirror to apply them before the process exits. Standalone
        // only (the supervisor owns the shared bus in embedded mode).
        if let Some(t) = ticker.take() {
            let _ = t.join();
            runtime.shutdown_event_bus();
        }
        return ExitCode::SUCCESS;
    }
    {
        let router_arc = Arc::clone(&daemon.router);
        let mut router = router_arc.write().unwrap();
        for n in daemon.neighbors.values() {
            router.close_session(n.handle);
        }
        for anchor in daemon.anchors.values() {
            router.close_session(*anchor);
        }
        // Close sessions emit RouteWithdrawn events - publish them on
        // the bus so the kernel-mirror thread removes the routes on
        // shutdown, not leaving them dangling until the netns is torn
        // down.
        let events = router.poll_events();
        drop(router);
        crate::publish_and_log(&daemon.event_bus, events);
    }
    // Standalone: the joined ticker guarantees its final drain was
    // published; the bus handshake waits for the kernel mirror to
    // apply the shutdown withdrawals before the process exits.
    if let Some(t) = ticker.take() {
        let _ = t.join();
        runtime.shutdown_event_bus();
    }
    log_info!(Component::Daemon, "ospf3 shutdown complete");
    ExitCode::SUCCESS
}

/// Resolve one configured interface for v3: the IPv6 raw transport, the
/// link-local source address and the global prefixes. No IPv4 address
/// is needed (RFC 5340 section 3.1: OSPFv3 runs per-link, not per-subnet).
fn resolve_interface(cfg: &DaemonConfig, spec: &OspfIfSpec) -> Result<Ospf3Interface, String> {
    let name = spec.label().to_string();
    let v6addrs = interface_v6_addrs(&name).map_err(|e| e.to_string())?;
    let link_local = v6addrs
        .iter()
        .find(|a| a.is_link_local())
        .map(|a| a.addr)
        .ok_or_else(|| format!("no IPv6 link-local address on {name}"))?;
    let prefixes: Vec<(Ipv6Addr, u8)> = v6addrs
        .iter()
        .filter(|a| !a.is_link_local())
        .map(|a| (a.addr, a.prefix_len))
        .collect();
    let transport = OspfV6Transport::bind(&name, false).map_err(|e| {
        if e.is_permission_denied() {
            format!(
                "{e} (raw OSPF sockets need root or a user/network namespace \
                 - e.g. unshare -Urn)"
            )
        } else {
            e.to_string()
        }
    })?;
    transport
        .set_nonblocking(true)
        .map_err(|e| format!("set_nonblocking on {name}: {e}"))?;
    let iface_mtu = transport.mtu().unwrap_or(1500);
    let hello = spec
        .hello_interval
        .unwrap_or(cfg.ospf_hello_interval)
        .max(1);
    let dead = spec
        .dead_interval
        .unwrap_or(cfg.ospf_dead_interval)
        .max(u32::from(hello));
    // RFC 2328 Appendix B `RxmtInterval` (carried over by RFC 5340
    // section 4.2.1 for OSPFv3). BIRD/FRR expose the knob in seconds; the
    // underlying `DbExchange::poll` clock is millisecond-grained so
    // multiply by 1_000. A 0 s value is clamped to 1 ms inside
    // `DbExchange::with_rxmt_interval` (matches the
    // `SessionConfig::with_ospf_rxmt_interval` contract) so the poll
    // loop never busy-spins; the config / CLI parser rejects 0 s
    // upstream so this is defense-in-depth only.
    let rxmt_secs = spec.rxmt_interval.unwrap_or(cfg.ospf_rxmt_interval).max(1);
    let rxmt_interval_ms = u64::from(rxmt_secs) * 1_000;
    // RFC 2328 section 9.1 network type (the section 9.4 election applies only
    // on broadcast segments; RFC 5340 section 4.1.2 keeps the v2 algorithm).
    let network_type = match spec.network_type.as_deref() {
        None | Some("p2p") | Some("point-to-point") | Some("") => OspfNetworkType::PointToPoint,
        Some("broadcast") => OspfNetworkType::Broadcast,
        Some(other) => {
            return Err(format!(
                "unknown network_type '{other}' (use \"p2p\" or \"broadcast\")"
            ))
        }
    };
    let priority = spec.priority.unwrap_or(1);
    let interface_id = transport.ifindex();
    // RFC 9513 section 9.1: resolve the configured End.X SID with its
    // locator's algorithm (the finalize pass already fail-closed on
    // containment; here we only need the covering locator's
    // algorithm - 0 when the locator leaves it default).
    let end_x_sid = spec.srv6_end_x.as_deref().and_then(|text| {
        let sid: Ipv6Addr = text.parse().ok()?;
        let algorithm =
            covering_locator_algorithm(&cfg.ospf_srv6_locators, &sid.octets()).unwrap_or(0);
        Some((sid.octets(), algorithm))
    });
    // RFC 9513 section 9.2: resolve the LAN End.X derivation base - the
    // configured prefix masked to its length (host bits cleared, so
    // the derived `base | R` SIDs are pure functions of the base and
    // the neighbor's Router-ID), with the covering locator's
    // algorithm. The finalize pass already fail-closed on
    // containment and the <= /96 length.
    let end_x_lan = spec
        .srv6_end_x_lan
        .as_deref()
        .and_then(|text| mask_lan_base(text, &cfg.ospf_srv6_locators));
    Ok(Ospf3Interface {
        name,
        area: spec.area.unwrap_or(cfg.ospf_area),
        cost: spec.cost.unwrap_or(10),
        mtu: iface_mtu,
        hello_interval: hello,
        dead_interval: dead,
        rxmt_interval_ms,
        interface_id,
        link_local,
        prefixes,
        transport,
        hello_options: v3_area_hello_options(cfg, spec.area.unwrap_or(cfg.ospf_area)),
        last_hello_ms: 0,
        heard: BTreeMap::new(),
        network_type,
        end_x_sid,
        end_x_lan,
        priority,
        instance_id: spec.instance_id.unwrap_or(0),
        // section 9.3: broadcast interfaces come up in Waiting and wait
        // RouterDeadInterval before electing (p2p has no election;
        // priority-0 routers skip Waiting per section 9.4 - never eligible,
        // BIRD/FRR go straight to DR-Other too).
        if_state: if network_type == OspfNetworkType::Broadcast && priority > 0 {
            IfState::Waiting
        } else {
            IfState::DrOther
        },
        dr: 0,
        bdr: 0,
        // section 9.3: the WaitTimer runs RouterDeadInterval from ifup. The
        // main-loop clock starts right after resolve, so the deadline
        // is the dead interval itself.
        wait_deadline_ms: if network_type == OspfNetworkType::Broadcast && priority > 0 {
            u64::from(dead) * 1000
        } else {
            0
        },
        election_dirty: false,
        net_lsa_seq: None,
        net_lsa_active: false,
        net_iap_seq: None,
        net_iap_active: false,
    })
}

impl Ospf3Interface {
    /// section 10.5: fold one received Hello into the interface's neighbor
    /// table. The v3 identity inputs are the neighbor's Interface ID
    /// (Hello Interface ID field) and its link-local source address.
    /// On broadcast segments the Hello's DR/BDR claims (Router IDs)
    /// and Router Priority feed the section 9.4 election: the interface is
    /// flagged election-dirty when the neighbor became bidirectional
    /// (the elector set grew) or its DR/BDR declarations or priority
    /// changed (section 9.3 NeighborChange - BIRD hello.c parity: only
    /// declare-transitions matter, not every claim value change).
    fn track_hello(
        &mut self,
        rid: u32,
        link_local: Ipv6Addr,
        body: &HelloBody,
        our_rid: u32,
        now_ms: u64,
    ) {
        let bidirectional = body.neighbors.contains(&our_rid);
        let became_bidirectional = match self.heard.get(&rid) {
            Some(prev) => {
                if self.network_type == OspfNetworkType::Broadcast
                    && (prev.priority != body.priority
                        || (prev.stated_dr == rid) != (body.dr == rid)
                        || (prev.stated_bdr == rid) != (body.bdr == rid))
                {
                    self.election_dirty = true;
                }
                bidirectional && !prev.bidirectional
            }
            None => bidirectional,
        };
        if became_bidirectional {
            self.election_dirty = true;
        }
        let entry = self.heard.entry(rid).or_insert(HeardNeighbor {
            interface_id: body.interface_id(),
            priority: body.priority,
            link_local,
            last_ms: now_ms,
            bidirectional,
            stated_dr: body.dr,
            stated_bdr: body.bdr,
        });
        entry.interface_id = body.interface_id();
        entry.priority = body.priority;
        entry.link_local = link_local;
        entry.last_ms = now_ms;
        entry.bidirectional = bidirectional;
        entry.stated_dr = body.dr;
        entry.stated_bdr = body.bdr;
    }
}

impl Ospf3Daemon {
    /// Register a reload-added interface's fd with the engine loop's
    /// poll (unix, mio loop) - the same registration the startup fds
    /// get, so the interface's readable events wake the pump at the
    /// packet instead of the next timeout ceiling. Off the mio loop
    /// (non-unix, or the registration-failure fallback) the handle is
    /// absent and this is a no-op: the pump's own sweep still
    /// services the interface every pass.
    fn register_reload_fd(&mut self, iface: &Ospf3Interface) {
        if let Some(pr) = self.poll_registry.as_mut() {
            pr.register_interface_fd(iface_poll_fd(iface));
        }
    }

    /// Deregister a to-be-removed interface's fd - call before the
    /// transport closes it.
    fn deregister_reload_fd(&mut self, iface: &Ospf3Interface) {
        if let Some(pr) = self.poll_registry.as_mut() {
            pr.deregister_interface_fd(iface_poll_fd(iface));
        }
    }

    fn pump(&mut self, recv_buf: &mut [u8], now_ms: u64) {
        self.drain_reload_queue(now_ms);
        self.pump_inbound(recv_buf, now_ms);
        self.pump_election(now_ms);
        self.pump_adjacency(now_ms);
        self.pump_dead_timer(now_ms);
        self.pump_reoriginate(now_ms);
        self.pump_gr(now_ms);
        self.pump_hellos(now_ms);
        self.pump_outbound();
        self.publish_views(now_ms);
    }

    /// Publish the v3 interface/heard-neighbour slice for `show ospf`.
    /// Mirrors [`OspfDaemon::publish_views`](super::daemon_ospf) (the
    /// FSM state still comes from the router).
    fn publish_views(&self, now_ms: u64) {
        let interfaces = self
            .interfaces
            .iter()
            .map(|iface| {
                let heard = iface
                    .heard
                    .iter()
                    .map(|(router_id, h)| crate::proto_views::OspfHeardView {
                        router_id: *router_id,
                        address: h.link_local.to_string(),
                        priority: h.priority,
                        stated_dr: h.stated_dr,
                        stated_bdr: h.stated_bdr,
                        last_ms: h.last_ms,
                        bidirectional: h.bidirectional,
                        session: self
                            .neighbors
                            .get(&(iface.area, *router_id))
                            .map(|n| n.handle.0),
                    })
                    .collect();
                let mut addresses = vec![iface.link_local.to_string()];
                addresses.extend(
                    iface
                        .prefixes
                        .iter()
                        .map(|(addr, len)| format!("{addr}/{len}")),
                );
                crate::proto_views::OspfIfaceView {
                    name: iface.name.clone(),
                    area: iface.area,
                    state: iface.if_state.name().to_string(),
                    network_type: match iface.network_type {
                        OspfNetworkType::PointToPoint => "point-to-point".to_string(),
                        OspfNetworkType::Broadcast => "broadcast".to_string(),
                    },
                    cost: iface.cost,
                    priority: iface.priority,
                    hello_interval: iface.hello_interval,
                    dead_interval: iface.dead_interval,
                    rxmt_interval_ms: iface.rxmt_interval_ms,
                    dr: iface.dr,
                    bdr: iface.bdr,
                    addresses,
                    last_hello_ms: iface.last_hello_ms,
                    heard,
                }
            })
            .collect();
        let _ = now_ms;
        self.views.publish_ospf(crate::proto_views::OspfViews {
            present: true,
            protocol: "ospf3",
            router_id: self.router_id.as_u32(),
            now_ms,
            interfaces,
        });
    }

    /// Apply every reload plan the reload closure queued since the
    /// last pass, in order (issue #101, the v2 twin's contract). The
    /// plans were fully validated and resolved by [`plan_ospf3_reload`];
    /// this pass is infallible by construction.
    fn drain_reload_queue(&mut self, now_ms: u64) {
        for plan in self.reload_coord.take_plans() {
            self.apply_reload(plan, now_ms);
        }
    }

    /// Apply one validated reload plan. Ordering inside the pass
    /// mirrors the v2 daemon: teardowns first - flushing the MaxAge
    /// instances through the anchor and draining the wire BEFORE the
    /// sessions close, so the flushes actually reach the neighbours -
    /// then retunes, then installs, then the daemon-wide policy swaps,
    /// and finally the re-origination scheduling for every touched
    /// area (the Router-LSA / E-Router-LSA link set changed with every
    /// removal and install; the next `pump_reoriginate` pass carries
    /// it, MinLSArrival-spaced).
    fn apply_reload(&mut self, plan: Ospf3ReloadPlan, now_ms: u64) {
        let mut touched_areas: BTreeMap<u32, bool> = BTreeMap::new();
        for op in plan.ops {
            match op {
                Ospf3IfOp::Remove(name) => {
                    if let Some(area) = self.teardown_interface(&name, now_ms) {
                        touched_areas.insert(area, true);
                    }
                }
                Ospf3IfOp::Retune(name, retune) => {
                    if let Some(area) = self.retune_interface(&name, &retune, now_ms) {
                        // A cost change re-metrics the Router-LSA links
                        // and an End.X change re-shapes the E-Router
                        // sub-TLVs (LSA-relevant); timer/priority
                        // changes are wire/FSM parameters the next
                        // Hello and election pass carry. The flag
                        // merges (several retunes can hit one area in
                        // a single plan).
                        let forced = touched_areas.entry(area).or_insert(false);
                        *forced |= retune.lsa_relevant();
                    }
                }
                Ospf3IfOp::Add(mut iface) => {
                    let area = iface.area;
                    // Re-anchor the broadcast WaitTimer base to this
                    // pass: `resolve_interface` assumed the clock
                    // starts at resolution time, but the engine clock
                    // has been running since daemon start (RFC 2328
                    // section 9.3 carried over by RFC 5340 section 4.1.2: the
                    // WaitTimer runs RouterDeadInterval from ifup -
                    // ifup is now).
                    if iface.if_state == IfState::Waiting {
                        iface.wait_deadline_ms = now_ms + u64::from(iface.dead_interval) * 1000;
                    }
                    log_info!(
                        Component::Ospfv3,
                        "ospf3 interface {} area {} - ifindex {} (interface id), \
                         link-local {}, {} global prefix(es), cost {}, hello {}s dead {}s \
                         rxmt {}s, {} (reload)",
                        iface.name,
                        area_label(area),
                        iface.interface_id,
                        iface.link_local,
                        iface.prefixes.len(),
                        iface.cost,
                        iface.hello_interval,
                        iface.dead_interval,
                        iface.rxmt_interval_ms / 1_000,
                        match iface.network_type {
                            OspfNetworkType::PointToPoint => "point-to-point",
                            OspfNetworkType::Broadcast => "broadcast",
                        },
                    );
                    // Register the new fd before the interface joins the
                    // table: the mio loop's readable events then wake the
                    // pump at this pass's packet, not the next timeout
                    // ceiling.
                    self.register_reload_fd(&iface);
                    self.interfaces.push(*iface);
                    touched_areas.insert(area, true);
                }
            }
        }
        // Anchor sessions for areas that gained their first interface
        // (the defensive error keeps the engine running and names the
        // failure instead of unwinding a half-applied plan).
        {
            let router_arc = Arc::clone(&self.router);
            let mut router = router_arc.write().unwrap();
            for area in touched_areas.keys() {
                if self.anchors.contains_key(area) {
                    continue;
                }
                let mtu = self
                    .interfaces
                    .iter()
                    .find(|i| i.area == *area)
                    .map(|i| i.mtu)
                    .unwrap_or(1500);
                let rxmt_ms = self
                    .interfaces
                    .iter()
                    .find(|i| i.area == *area)
                    .map(|i| i.rxmt_interval_ms)
                    .unwrap_or(5_000);
                // A newly anchored area takes its configured kind at
                // construction - the same `[[ospf.area]]` mapping
                // startup applies, so a stub area added at reload
                // never comes up carrying the E-bit.
                let kind = plan.area_kinds.get(area).copied();
                let mut session = SessionConfig::ospfv3(self.router_id, *area).with_ospf_mtu(mtu);
                if let Some(kind) = kind {
                    session = session.with_ospf_area_type(kind);
                }
                match router.add_session(session.with_ospf_rxmt_interval(rxmt_ms)) {
                    Ok(h) => {
                        self.anchors.insert(*area, h);
                    }
                    Err(e) => {
                        log_error!(
                            Component::Ospfv3,
                            "ospf3 reload: anchor session for area {}: {e}",
                            area_label(*area)
                        );
                    }
                }
            }
        }
        // Daemon-wide policy swaps.
        if let Some(auth) = plan.auth {
            // RFC 7166 section 4.6: the per-neighbour, per-type replay
            // records and the sending sequence are runtime state, not
            // properties of the configured Security Association - a
            // crypto-to-crypto strategy swap carries them across. The
            // fresh instance restarts at zero otherwise, and every
            // peer keeps its replay records across our change, so
            // the next packets would all read as replays and the
            // adjacencies would never re-form.
            if let (OspfV3AuthState::Crypto(previous), OspfV3AuthState::Crypto(fresh)) =
                (&self.auth, &auth)
            {
                if let (Ok(previous), Ok(mut fresh)) = (previous.lock(), fresh.lock()) {
                    fresh.carry_sequence_state_from(&previous);
                }
            }
            self.auth = auth;
        }
        if let Some((enabled, cap)) = plan.gr_helper {
            self.gr_helper_enabled = enabled;
            self.gr_helper_cap = cap;
        }
        // Re-origination scheduling for every touched area (removals
        // and adds schedule immediately; a pure timer retune rides the
        // regular cadence).
        for (area, lsa_relevant) in touched_areas {
            if lsa_relevant {
                self.schedule_reoriginate(area, now_ms);
            }
        }
        // Publish whatever the teardown closed (route withdrawals) -
        // the dead-neighbor path's pattern: the kernel-mirror thread
        // applies the withdrawals, a merely-logged drain would leave
        // the kernel routes installed forever.
        let events = self.router.write().unwrap().poll_events();
        crate::publish_and_log(&self.event_bus, events);
    }

    /// The teardown half of one interface unit (the v2 twin's ordering
    /// contract): close its adjacencies, flush its Link-LSA, its
    /// Network-LSA (as a former DR) and its network-referenced
    /// Intra-Area-Prefix-LSA, drop the transport and - when it was the
    /// area's last interface - flush the area's Router-LSA, the
    /// sparse-mode E-Router-LSA companion, the router-referenced
    /// Intra-Area-Prefix-LSA and the SRv6 RI / Locator LSAs (MaxAge)
    /// and close the anchor session. Returns the affected area.
    fn teardown_interface(&mut self, name: &str, now_ms: u64) -> Option<u32> {
        let pos = self.interfaces.iter().position(|i| i.name == name)?;
        let iface = self.interfaces.remove(pos);
        let area = iface.area;
        let ifindex = iface.interface_id;
        let rid = self.router_id.as_u32();
        log_info!(
            Component::Ospfv3,
            "ospf3 interface {} removed (area {}) - closing adjacencies",
            name,
            area_label(area)
        );
        // Drop the fd's poll registration while the transport still
        // owns it - a deregister after the close has no fd to name.
        self.deregister_reload_fd(&iface);
        {
            let router_arc = Arc::clone(&self.router);
            let mut router = router_arc.write().unwrap();
            let mut flush: Vec<Lsa> = Vec::new();
            // The interface's own Link-LSA flushes with the unit
            // (section 4.4.3.9): a neighbour whose session survives on another
            // interface of the same area purges it from its LSDB when
            // the MaxAge instance is re-flooded through the anchor.
            let link_lsa_type = if self.extended_lsas {
                LS_TYPE_E_LINK
            } else {
                LS_TYPE_LINK
            };
            let link_seq = lsa_seq_floor(
                &router,
                area,
                link_lsa_type,
                ifindex,
                rid,
                self.link_lsa_seq.remove(&(area, ifindex)),
            );
            if let Some(seq) = link_seq {
                let prefixes: Vec<V3Prefix> = iface
                    .prefixes
                    .iter()
                    .map(|(addr, len)| {
                        let mut octets = [0u8; 16];
                        octets.copy_from_slice(&addr.octets());
                        V3Prefix {
                            prefix_len: *len,
                            options: 0,
                            metric: 0,
                            addr: octets,
                        }
                    })
                    .collect();
                let originated = if self.extended_lsas {
                    originate_v3_e_link_lsa(
                        rid,
                        ifindex,
                        1,
                        OSPF_V3_OPTIONS_DEFAULT,
                        iface.link_local.octets(),
                        e_prefix_tlvs(prefixes),
                        Some(seq),
                    )
                } else {
                    originate_v3_link_lsa(
                        rid,
                        ifindex,
                        1,
                        OSPF_V3_OPTIONS_DEFAULT,
                        iface.link_local.octets(),
                        prefixes,
                        Some(seq),
                    )
                };
                if let Some(mut lsa) = originated {
                    lsa.header.ls_age = lr_ospf::lsdb::MAX_AGE_SECS;
                    lsa.finalize();
                    flush.push(lsa);
                }
            }
            // A removed DR's Network-LSA and network-referenced
            // Intra-Area-Prefix-LSA flush (section 4.4.3.3 / section 4.4.3.5,
            // section 14.1 MaxAge reflood - the reoriginate_area flush shape).
            if iface.net_lsa_active {
                if let Some(seq) = iface.net_lsa_seq {
                    let originated = if self.extended_lsas {
                        originate_v3_e_network_lsa(
                            rid,
                            ifindex,
                            OSPF_V3_OPTIONS_DEFAULT,
                            &[rid],
                            Some(seq),
                        )
                    } else {
                        originate_v3_network_lsa(
                            rid,
                            ifindex,
                            OSPF_V3_OPTIONS_DEFAULT,
                            &[rid],
                            Some(seq),
                        )
                    };
                    if let Some(mut lsa) = originated {
                        lsa.header.ls_age = lr_ospf::lsdb::MAX_AGE_SECS;
                        lsa.finalize();
                        flush.push(lsa);
                    }
                }
            }
            if iface.net_iap_active {
                if let Some(seq) = iface.net_iap_seq {
                    let originated = if self.extended_lsas {
                        originate_v3_e_intra_area_prefix_lsa(
                            rid,
                            ifindex | 1 << 31,
                            LS_TYPE_E_NETWORK,
                            ifindex,
                            rid,
                            Vec::new(),
                            Some(seq),
                        )
                    } else {
                        originate_v3_intra_area_prefix_lsa(
                            rid,
                            ifindex | 1 << 31,
                            LS_TYPE_NETWORK,
                            ifindex,
                            rid,
                            Vec::new(),
                            Some(seq),
                        )
                    };
                    if let Some(mut lsa) = originated {
                        lsa.header.ls_age = lr_ospf::lsdb::MAX_AGE_SECS;
                        lsa.finalize();
                        flush.push(lsa);
                    }
                }
            }
            // The area's topology LSAs flush when this was its last
            // interface (the router leaves the area - the BIRD/FRR
            // area-removal behaviour).
            let area_emptied = !self.interfaces.iter().any(|i| i.area == area);
            if area_emptied {
                let mut area_flush: Vec<Lsa> = Vec::new();
                // Router-LSA (section 4.4.3.2): premature-age the live
                // instance; an empty-links body is fine - receivers
                // purge a MaxAge instance on sight.
                let router_lsa_type = if self.extended_lsas {
                    LS_TYPE_E_ROUTER
                } else {
                    LS_TYPE_ROUTER
                };
                let router_seq = lsa_seq_floor(
                    &router,
                    area,
                    router_lsa_type,
                    0,
                    rid,
                    self.router_lsa_seq.remove(&area),
                );
                if let Some(seq) = router_seq {
                    let originated = if self.extended_lsas {
                        originate_v3_e_router_lsa(
                            rid,
                            0,
                            OSPF_V3_OPTIONS_DEFAULT,
                            Vec::new(),
                            Some(seq),
                        )
                    } else {
                        originate_v3_router_lsa(rid, 0, OSPF_V3_OPTIONS_DEFAULT, &[], Some(seq))
                    };
                    if let Some(mut lsa) = originated {
                        lsa.header.ls_age = lr_ospf::lsdb::MAX_AGE_SECS;
                        lsa.finalize();
                        area_flush.push(lsa);
                    }
                }
                // The router-referenced Intra-Area-Prefix-LSA flushes
                // with the Router-LSA it attaches prefixes to (the
                // LS ID 1 instance; section 4.4.3.5).
                let iap_key = (area, 1u32);
                let iap_lsa_type = if self.extended_lsas {
                    LS_TYPE_E_INTRA_PREFIX
                } else {
                    LS_TYPE_INTRA_PREFIX
                };
                let iap_seq = lsa_seq_floor(
                    &router,
                    area,
                    iap_lsa_type,
                    1,
                    rid,
                    self.iap_lsa_seq.remove(&iap_key),
                );
                if let Some(seq) = iap_seq {
                    let originated = if self.extended_lsas {
                        originate_v3_e_intra_area_prefix_lsa(
                            rid,
                            1,
                            LS_TYPE_E_ROUTER,
                            0,
                            rid,
                            Vec::new(),
                            Some(seq),
                        )
                    } else {
                        originate_v3_intra_area_prefix_lsa(
                            rid,
                            1,
                            LS_TYPE_ROUTER,
                            0,
                            rid,
                            Vec::new(),
                            Some(seq),
                        )
                    };
                    if let Some(mut lsa) = originated {
                        lsa.header.ls_age = lr_ospf::lsdb::MAX_AGE_SECS;
                        lsa.finalize();
                        area_flush.push(lsa);
                    }
                }
                // The RFC 8362 section 6.2 sparse-mode E-Router-LSA companion
                // flushes when it was originated (the RFC 9513 section 9
                // End.X carrier).
                let e_seq = lsa_seq_floor(
                    &router,
                    area,
                    LS_TYPE_E_ROUTER,
                    0,
                    rid,
                    self.e_router_lsa_seq.remove(&area),
                );
                if let Some(seq) = e_seq {
                    if let Some(mut lsa) = originate_v3_e_router_lsa(
                        rid,
                        0,
                        OSPF_V3_OPTIONS_DEFAULT,
                        Vec::new(),
                        Some(seq),
                    ) {
                        lsa.header.ls_age = lr_ospf::lsdb::MAX_AGE_SECS;
                        lsa.finalize();
                        area_flush.push(lsa);
                    }
                }
                // The SRv6 RI and Locator LSAs flush with the area
                // (RFC 9513 sections 2-4/section 7 - the origination set is
                // daemon-wide, the LSAs are per-area).
                let ri_seq = lsa_seq_floor(
                    &router,
                    area,
                    LS_TYPE_V3_ROUTER_INFORMATION,
                    0,
                    rid,
                    self.ri_lsa_seq.remove(&area),
                );
                if let Some(seq) = ri_seq {
                    if let Some(mut lsa) = originate_v3_srv6_ri_lsa(rid, 0, &[], &[], Some(seq)) {
                        lsa.header.ls_age = lr_ospf::lsdb::MAX_AGE_SECS;
                        lsa.finalize();
                        area_flush.push(lsa);
                    }
                }
                let loc_seq = lsa_seq_floor(
                    &router,
                    area,
                    LS_TYPE_SRV6_LOCATOR,
                    1,
                    rid,
                    self.srv6_lsa_seq.remove(&area),
                );
                if let Some(seq) = loc_seq {
                    if let Some(mut lsa) = originate_v3_srv6_locator_lsa(rid, 1, &[], Some(seq)) {
                        lsa.header.ls_age = lr_ospf::lsdb::MAX_AGE_SECS;
                        lsa.finalize();
                        area_flush.push(lsa);
                    }
                }
                flush.append(&mut area_flush);
            }
            if !flush.is_empty() {
                if let Some(&anchor) = self.anchors.get(&area) {
                    if let Some(bytes) = v3_reload_lsu(self.router_id, area, flush) {
                        // The v3 checksum is finalized per-packet at
                        // send time; the anchor feed takes the encoded
                        // bytes as the codec produced them.
                        if let Err(e) = router.feed_input(anchor, &bytes) {
                            log_warn!(Component::Daemon, "ospf3 reload flush feed: {e}");
                        }
                    }
                }
            }
        }
        // Drain the wire BEFORE the sessions close: the flushes above
        // sit on the neighbour sessions' output queues - closing now
        // would take the datagrams with them.
        self.pump_outbound();
        // Close every adjacency heard on the removed interface. A
        // neighbour that is also heard on a surviving interface keeps
        // its (area, rid)-keyed session - pump_inbound re-anchors it
        // on the next Hello (the interface id rides the Hello, and
        // the Router-LSA re-origination below re-describes the
        // surviving link).
        {
            let router_arc = Arc::clone(&self.router);
            let mut router = router_arc.write().unwrap();
            let gone: Vec<(u32, u32)> = self
                .neighbors
                .iter()
                .filter(|((_, _), n)| n.ifindex == ifindex)
                .map(|(k, _)| *k)
                .collect();
            for key in gone {
                if let Some(n) = self.neighbors.remove(&key) {
                    router.close_session(n.handle);
                    log_info!(
                        Component::Ospfv3,
                        "ospf3 neighbor {} session closed (interface {} removed)",
                        fmt_rid(key.1),
                        name
                    );
                }
            }
            if !self.interfaces.iter().any(|i| i.area == area) {
                if let Some(anchor) = self.anchors.remove(&area) {
                    router.close_session(anchor);
                }
            }
        }
        let _ = now_ms;
        Some(area)
    }

    /// The retune half of one interface unit: in-place parameter
    /// updates with the adjacencies kept. Returns the affected area.
    fn retune_interface(&mut self, name: &str, retune: &Ospf3IfRetune, now_ms: u64) -> Option<u32> {
        let iface = self.interfaces.iter_mut().find(|i| i.name == name)?;
        let area = iface.area;
        if let Some(v) = retune.cost {
            iface.cost = v;
        }
        if let Some(v) = retune.hello_interval {
            iface.hello_interval = v;
        }
        if let Some(v) = retune.dead_interval {
            iface.dead_interval = v;
        }
        if let Some(v) = retune.rxmt_interval_ms {
            iface.rxmt_interval_ms = v;
        }
        if let Some(v) = retune.priority {
            iface.priority = v;
            // A priority change re-enters the election on broadcast
            // segments (section 9.3 NeighborChange on ourselves, carried over
            // by RFC 5340 section 4.1.2).
            iface.election_dirty = true;
        }
        if let Some(v) = retune.end_x_sid {
            iface.end_x_sid = v;
        }
        if let Some(v) = retune.end_x_lan {
            iface.end_x_lan = v;
        }
        let _ = now_ms;
        Some(area)
    }

    /// Drive the interface FSM and the DR/BDR election on broadcast segments
    /// (RFC 2328 section 9.3/section 9.4 over the RFC 5340 section 4.1.2
    /// Router-ID identity). p2p interfaces never elect (section 9.4 does not
    /// apply) and are skipped.
    fn pump_election(&mut self, now_ms: u64) {
        let mut changed_areas: Vec<u32> = Vec::new();
        let self_rid = self.router_id.as_u32();
        for iface in &mut self.interfaces {
            if iface.network_type != OspfNetworkType::Broadcast {
                continue;
            }
            let fire = match iface.if_state {
                IfState::Waiting => {
                    // section 9.3 BackupSeen: a bidirectional neighbor declared
                    // itself BDR, or declared itself DR with no BDR -
                    // track_hello flags both by dirtying the interface.
                    iface.election_dirty
                        || (iface.wait_deadline_ms != 0 && now_ms >= iface.wait_deadline_ms)
                }
                IfState::DrOther | IfState::Backup | IfState::Dr => {
                    // section 9.3 NeighborChange: the DR/BDR relationship of a
                    // neighbor (or the bidirectional set) changed.
                    iface.election_dirty
                }
                _ => false,
            };
            if fire {
                iface.wait_deadline_ms = 0;
                iface.election_dirty = false;
                if Self::run_election(iface, &mut self.neighbors, &self.router, self_rid, now_ms) {
                    // The transit-link set (section 4.4.3.2) and the
                    // Network-LSA membership (section 4.4.3.3) may have
                    // changed.
                    if !changed_areas.contains(&iface.area) {
                        changed_areas.push(iface.area);
                    }
                }
            }
        }
        let now = now_ms;
        for area in changed_areas {
            self.schedule_reoriginate(area, now);
        }
    }

    /// One section 9.4 election round on `iface`: the elector list is the
    /// bidirectional neighbors heard within the dead window plus this
    /// router itself, keyed by Router IDs (the RFC 5340 section 4.1.2
    /// identity). The result lands in the Hello DR/BDR fields (section A.3.2)
    /// and is pushed into every session on the segment, whose section 10.4
    /// adjacency gate the router re-runs (section 9.4 step 7).
    ///
    /// Returns whether the elected pair (or our role) changed.
    fn run_election(
        iface: &mut Ospf3Interface,
        neighbors: &mut BTreeMap<(u32, u32), Neighbor>,
        router: &RwLock<DefaultRouter>,
        self_rid: u32,
        now_ms: u64,
    ) -> bool {
        let dead_ms = u64::from(iface.dead_interval) * 1000;
        let mut electors: Vec<V3Elector> = iface
            .heard
            .iter()
            .filter(|(_, h)| h.bidirectional && now_ms.saturating_sub(h.last_ms) <= dead_ms)
            .map(|(&rid, h)| V3Elector {
                router_id: rid,
                priority: h.priority,
                stated_dr: h.stated_dr,
                stated_bdr: h.stated_bdr,
            })
            .collect();
        // Router X itself is on the list (section 9.4), claiming its current
        // view of the segment.
        electors.push(V3Elector {
            router_id: self_rid,
            priority: iface.priority,
            stated_dr: iface.dr,
            stated_bdr: iface.bdr,
        });
        let (dr, bdr) = elect_v3(&electors, self_rid);
        let changed = dr != iface.dr || bdr != iface.bdr;
        iface.dr = dr;
        iface.bdr = bdr;
        // section 9.4 step 5: derive our interface state from the result.
        let next_state = if self_rid == dr {
            IfState::Dr
        } else if self_rid == bdr {
            IfState::Backup
        } else {
            IfState::DrOther
        };
        let role_changed = next_state != iface.if_state;
        iface.if_state = next_state;
        // section 9.4 step 7: the AdjOK? event on every neighbor - pushed via
        // set_ospf_dr_state, which re-runs the section 10.4 decision per
        // session (advance to ExStart or demote to 2-Way).
        let mut router = router.write().unwrap();
        for ((area, _rid), n) in neighbors.iter_mut() {
            if *area != iface.area || n.ifindex != iface.interface_id {
                continue;
            }
            match router.set_ospf_dr_state(n.handle, dr, bdr) {
                Ok(_) => {}
                Err(e) => log_error!(Component::Ospfv3, "ospf3 dr state: {}", e),
            }
        }
        if changed || role_changed {
            log_info!(
                Component::Ospfv3,
                "ospf3 iface {} elected DR {} / BDR {} - we are {}",
                iface.name,
                fmt_rid(dr),
                fmt_rid(bdr),
                iface.if_state.name()
            );
        }
        changed || role_changed
    }

    /// Receive every pending datagram and feed it into the matching
    /// neighbor session, creating sessions for unknown routers. v6 raw
    /// sockets deliver the OSPF packet without the IPv6 header. The
    /// receive boundary holds three integrity gates before any
    /// protocol processing (Hello tracking, router feed_input):
    /// RFC 7166 authentication (when configured, the trailer is
    /// verified first - section 4.5), the RFC 5340 section A.4.3.3 IPv6
    /// upper-layer checksum against the pseudo-header the kernel
    /// observed, and the per-interface Hello interval agreement
    /// (Appendix C.3). A packet failing a gate is dropped with the
    /// once-per-minute warning so the operator can correlate a
    /// misconfigured or corrupting peer with the silent adjacency.
    fn pump_inbound(&mut self, recv_buf: &mut [u8], now_ms: u64) {
        let mut datagrams: Vec<(u32, u32, Vec<u8>, Ipv6Addr)> = Vec::new();
        for iface in &mut self.interfaces {
            loop {
                match iface.transport.recv_from(recv_buf) {
                    Ok(Some((n, src, dst))) => {
                        let ospf = &recv_buf[..n];
                        if ospf.len() < lr_ospf::packet::OspfHeader::LEN_V3 {
                            continue;
                        }
                        if ospf_debug_enabled() {
                            log_debug!(
                                Component::Ospfv3,
                                "dbg-recv kind={} len={} rid={:08x} src={}",
                                ospf.get(1).copied().unwrap_or(0),
                                u16::from_be_bytes([ospf[2], ospf[3]]),
                                u32::from_be_bytes([ospf[4], ospf[5], ospf[6], ospf[7]]),
                                src
                            );
                        }
                        // RFC 7166 section 4.5/section 4.6: verify the
                        // authentication trailer before any further processing
                        // (Hello tracking, router feed_input). The peer's
                        // link-local `src` is the IPv6 source embedded in Apad
                        // (section 2.3). A packet whose trailer is missing,
                        // malformed, fails the MAC check or fails the
                        // anti-replay check is dropped here - the LSDB never
                        // sees it. The verified slice excludes the trailer (the
                        // OSPF length field counts header + body only), so the
                        // session's streaming decoder never sees trailer bytes
                        // as the next frame's header - the v2 counterpart of
                        // the strip is `authenticated_ospf_packet`. The drop
                        // log mirrors the v2 daemon's pattern: the `warn` fires
                        // once per peer per minute (a misconfigured peer is an
                        // operator problem the log must name) while a spoofer
                        // at line rate cannot flood it; the `LR_OSPF_DEBUG`
                        // trace is the operator's per-packet view.
                        let Some(authed) =
                            authenticated_ospf_v3_packet(&mut self.auth, ospf, src.octets())
                        else {
                            let peer_rid = u32::from_be_bytes([ospf[4], ospf[5], ospf[6], ospf[7]]);
                            if self
                                .drop_warn_gate
                                .should_warn((iface.interface_id, peer_rid, DROP_WARN_AUTH), now_ms)
                            {
                                log_warn!(
                                    Component::Ospfv3,
                                    "ospf3 auth: dropping packet from {src} (RFC 7166 verify \
                                     failed)"
                                );
                            } else if ospf_debug_enabled() {
                                log_debug!(
                                    Component::Ospfv3,
                                    "ospf3 auth drop from {src} (RFC 7166 verify failed)"
                                );
                            }
                            continue;
                        };
                        // RFC 5340 section A.4.3.3 (carried from RFC 2328
                        // section 8.2): the OSPFv3 checksum is the standard
                        // IPv6 upper-layer checksum over the
                        // pseudo-header the kernel observed (source
                        // from the datagram, destination from the
                        // IPV6_PKTINFO report the transport arms).
                        // FRR ospf6d holds the same gate
                        // (`ospf6_packet_checksum`, with a zlog_warn
                        // per failed packet); an authenticated packet
                        // carries checksum 0 (RFC 7166 section 4.2 - the
                        // digest carries its integrity) and skips
                        // the check. A datagram without a reported
                        // destination cannot be verified and keeps
                        // the remaining receive gates only (the same
                        // degradation the LDP hop-limit check takes).
                        // The drop log follows the auth-gate pattern:
                        // once per peer per minute, with the
                        // per-packet view on LR_OSPF_DEBUG.
                        if !v3_packet_checksum_gate_ok(&self.auth, authed, src, dst) {
                            let peer_rid =
                                u32::from_be_bytes([authed[4], authed[5], authed[6], authed[7]]);
                            if self.drop_warn_gate.should_warn(
                                (iface.interface_id, peer_rid, DROP_WARN_CHECKSUM),
                                now_ms,
                            ) {
                                log_warn!(
                                    Component::Ospfv3,
                                    "ospf3 checksum: dropping packet from {src} on {} \
                                     (RFC 5340 section A.4.3.3 verify failed)",
                                    iface.name
                                );
                            } else if ospf_debug_enabled() {
                                log_debug!(
                                    Component::Ospfv3,
                                    "ospf3 checksum drop from {src} on {}",
                                    iface.name
                                );
                            }
                            continue;
                        }
                        if authed.get(1).copied() == Some(OspfPacketType::Hello as u8)
                            && authed.len() >= 12
                        {
                            let hello_rid =
                                u32::from_be_bytes([authed[4], authed[5], authed[6], authed[7]]);
                            let hello_area =
                                u32::from_be_bytes([authed[8], authed[9], authed[10], authed[11]]);
                            if hello_rid != self.router_id.as_u32() && hello_area == iface.area {
                                if let Some(body) = parse_hello_body_v3(authed) {
                                    // RFC 5340 Appendix C.3 + RFC 2328
                                    // section 10.5 (see
                                    // `v3_hello_matches_interface`): a
                                    // mismatched peer must not form an
                                    // adjacency. The warn follows the
                                    // auth-drop pattern above: once per
                                    // peer per minute, so a mismatched
                                    // (or spoofing) peer cannot flood it.
                                    if !v3_hello_matches_interface(
                                        &body,
                                        iface.hello_interval,
                                        iface.dead_interval,
                                        iface.hello_options,
                                    ) {
                                        if self.drop_warn_gate.should_warn(
                                            (iface.interface_id, hello_rid, DROP_WARN_HELLO),
                                            now_ms,
                                        ) {
                                            log_warn!(
                                                Component::Ospfv3,
                                                "ospf3 hello: dropping packet from {} on {} \
                                                 (hello interval {}s != {}s, dead interval \
                                                 {}s != {}s, or area options (E/N bit) \
                                                 mismatch)",
                                                fmt_rid(hello_rid),
                                                iface.name,
                                                body.hello_interval,
                                                iface.hello_interval,
                                                body.dead_interval,
                                                iface.dead_interval.min(u32::from(u16::MAX)),
                                            );
                                        } else if ospf_debug_enabled() {
                                            log_debug!(
                                                Component::Ospfv3,
                                                "dbg-drop hello mismatch from {} on {} \
                                                 (hello interval {}s != {}s, dead interval \
                                                 {}s != {}s, or area options (E/N bit) \
                                                 mismatch)",
                                                fmt_rid(hello_rid),
                                                iface.name,
                                                body.hello_interval,
                                                iface.hello_interval,
                                                body.dead_interval,
                                                iface.dead_interval.min(u32::from(u16::MAX)),
                                            );
                                        }
                                        continue;
                                    }
                                    iface.track_hello(
                                        hello_rid,
                                        src,
                                        &body,
                                        self.router_id.as_u32(),
                                        now_ms,
                                    );
                                    // The neighbor's link-local rides its
                                    // interface: register it for the
                                    // kernel mirror's RTA_OIF lookups.
                                    crate::nexthop_oifs()
                                        .lock()
                                        .map(|mut m| {
                                            m.insert(IpAddr::V6(src.octets()), iface.interface_id)
                                        })
                                        .ok();
                                }
                            }
                        }
                        datagrams.push((iface.interface_id, iface.area, authed.to_vec(), src));
                    }
                    Ok(None) => break,
                    Err(e) => {
                        log_warn!(Component::Daemon, "ospf recv {}: {}", iface.name, e);
                        break;
                    }
                }
            }
        }
        let mut accepted: Vec<(u32, u32, u32, usize, u16)> = Vec::new();
        for (idx, (interface_id, iface_area, bytes, _src)) in datagrams.iter().enumerate() {
            let Some((rid, area, instance, _len)) = demux_header(bytes) else {
                continue;
            };
            if area != *iface_area || rid == self.router_id.as_u32() {
                continue;
            }
            // RFC 5340 section 4.2.2/section A.3.1: a packet whose Instance ID
            // does not equal the receiving interface's is another OSPF
            // community's traffic - discarded without a log (the same silent
            // drop the area check above applies; a shared link legitimately
            // carries foreign instances). The debug trace keeps the drop
            // observable.
            let iface_instance = self
                .interfaces
                .iter()
                .find(|i| i.interface_id == *interface_id)
                .map(|i| i.instance_id)
                .unwrap_or(0);
            if instance != iface_instance {
                if ospf_debug_enabled() {
                    log_debug!(
                        Component::Ospfv3,
                        "dbg-drop instance {} != {} from {} on iface {}",
                        instance,
                        iface_instance,
                        fmt_rid(rid),
                        interface_id
                    );
                }
                continue;
            }
            let mtu = self
                .interfaces
                .iter()
                .find(|i| i.interface_id == *interface_id)
                .map(|i| i.mtu)
                .unwrap_or(1500);
            accepted.push((*interface_id, area, rid, idx, mtu));
        }
        if accepted.is_empty() {
            return;
        }
        let router_arc = Arc::clone(&self.router);
        let mut router = router_arc.write().unwrap();
        for (interface_id, area, rid, idx, mtu) in accepted {
            let key = (area, rid);
            if !self.neighbors.contains_key(&key) {
                // RFC 2328 section 8.2 (carried by RFC 5340 section 4.2): only
                // Hellos come from routers the Hello Protocol has not yet
                // introduced - every other packet type is sent/received on
                // adjacencies, and "Packets not matching any active neighbor
                // are discarded". The `heard` map is that neighbor table: a
                // DD/LSR/LSU/LSAck from an unknown router is dropped (the debug
                // trace keeps it observable), not turned into a session that
                // the dead timer - which scans `heard` - would never reap.
                let kind = datagrams[idx].2.get(1).copied().unwrap_or(0);
                let heard = self
                    .interfaces
                    .iter()
                    .find(|i| i.interface_id == interface_id)
                    .is_some_and(|i| i.heard.contains_key(&rid));
                if !datagram_may_open_session(kind, heard) {
                    if ospf_debug_enabled() {
                        log_debug!(
                            Component::Ospfv3,
                            "dbg-drop {} from {} (area {}) - not an active neighbor",
                            packet_kind_name(kind),
                            fmt_rid(rid),
                            area_label(area)
                        );
                    }
                    continue;
                }
                // Broadcast segments carry the network type and the
                // segment identities into the session: section 10.4 gates
                // adjacency on the elected DR/BDR, identified by
                // Router ID (RFC 5340 section 4.1.2 - the v3 Hello's DR/BDR
                // fields are Router IDs, section A.3.2).
                // The area's live kind rides the per-neighbor session:
                // a stub area's DD exchange must carry the E-bit-clear
                // Options word (RFC 2328 section 10.8 - the exchange driver
                // derives its Options from the session's area type).
                let area_kind_live = router
                    .ospf_area_type(area)
                    .unwrap_or(lr_router::OspfAreaType::Normal);
                let cfg_build = self
                    .interfaces
                    .iter()
                    .find(|i| i.interface_id == interface_id)
                    .map(|iface| {
                        let cfg = SessionConfig::ospfv3(self.router_id, area)
                            .with_ospf_mtu(mtu)
                            .with_ospf_network_type(iface.network_type)
                            .with_ospf_rxmt_interval(iface.rxmt_interval_ms)
                            .with_ospf_area_type(area_kind_live)
                            .with_ospf_instance_id(iface.instance_id);
                        match iface.network_type {
                            OspfNetworkType::Broadcast => cfg
                                .with_ospf_interface_ip(self.router_id.as_u32())
                                .with_ospf_neighbor_ip(rid),
                            OspfNetworkType::PointToPoint => cfg,
                        }
                    })
                    .unwrap_or_else(|| {
                        SessionConfig::ospfv3(self.router_id, area)
                            .with_ospf_area_type(area_kind_live)
                    });
                match router.add_session(cfg_build) {
                    Ok(h) => {
                        // Push the current election result so a session
                        // joining mid-life adopts the segment's DR/BDR
                        // immediately (the v2 daemon pattern).
                        if let Some(iface) = self
                            .interfaces
                            .iter()
                            .find(|i| i.interface_id == interface_id)
                        {
                            if iface.network_type == OspfNetworkType::Broadcast {
                                let _ = router.set_ospf_dr_state(h, iface.dr, iface.bdr);
                            }
                        }
                        self.neighbors.insert(
                            key,
                            Neighbor {
                                handle: h,
                                ifindex: interface_id,
                                established: false,
                                helper: HelperEntry::default(),
                            },
                        );
                        log_info!(
                            Component::Ospfv3,
                            "ospf3 neighbor {} discovered (area {}, iface {})",
                            fmt_rid(rid),
                            area_label(area),
                            self.interfaces
                                .iter()
                                .find(|i| i.interface_id == interface_id)
                                .map(|i| i.name.as_str())
                                .unwrap_or("?")
                        );
                    }
                    Err(e) => {
                        log_warn!(Component::Ospfv3, "ospf3 add_session: {e}");
                        continue;
                    }
                }
            }
            let handle = self.neighbors[&key].handle;
            if let Err(e) = router.feed_input(handle, &datagrams[idx].2) {
                log_warn!(Component::Daemon, "ospf3 feed_input: {e}");
            }
        }
        // Events are consumed (logged + kernel-mirrored) solely by the
        // ticker thread - the daemon would race it here and steal
        // RouteInstalled events before the mirror sees them.
    }

    /// Track Full transitions via session summaries (the v2 pattern)
    /// and schedule Router-LSA re-origination for the affected areas.
    /// Both directions matter: a newly Full adjacency adds a link to
    /// the Router-LSA, and a Full -> 2-Way demotion (the section 10.4 gate
    /// closing on an election change) removes it - without the
    /// downward edge the stale link lingers until the section 14.1 refresh.
    fn pump_adjacency(&mut self, now_ms: u64) {
        let mut newly_full: Vec<(u32, u32)> = Vec::new();
        let mut dropped_full: Vec<(u32, u32)> = Vec::new();
        let mut changed_areas: Vec<u32> = Vec::new();
        {
            let router_arc = Arc::clone(&self.router);
            let router = router_arc.read().unwrap();
            let summaries = router.session_summaries();
            for ((area, rid), n) in self.neighbors.iter_mut() {
                let est = summaries
                    .iter()
                    .any(|s| s.handle == n.handle && s.established);
                if est && !n.established {
                    n.established = true;
                    changed_areas.push(*area);
                    newly_full.push((*area, *rid));
                } else if !est && n.established {
                    n.established = false;
                    changed_areas.push(*area);
                    dropped_full.push((*area, *rid));
                }
            }
        }
        for area in changed_areas {
            self.schedule_reoriginate(area, now_ms);
        }
        for (area, rid) in newly_full {
            log_info!(
                Component::Ospfv3,
                "ospf3 neighbor {} Full (area {})",
                fmt_rid(rid),
                area_label(area)
            );
        }
        for (area, rid) in dropped_full {
            log_info!(
                Component::Ospfv3,
                "ospf3 neighbor {} left Full (area {}) - adjacency demoted",
                fmt_rid(rid),
                area_label(area)
            );
        }
    }

    /// Tear sessions down after RouterDeadInterval without a packet.
    /// Neighbours in graceful-restart helper mode (RFC 5187 section 3 via
    /// RFC 3623 section 3) are exempt - FRR's ospf6d resets the inactivity
    /// timer while helping (`inactivity_timer`): their `heard`
    /// entries and sessions are retained for the grace period; the
    /// helper exits re-evaluate.
    fn pump_dead_timer(&mut self, now_ms: u64) {
        // RFC 3623 section 3 retention set, computed up front so the
        // interface loop below can stay a plain mutable walk.
        let retained: std::collections::BTreeSet<(u32, u32)> = self
            .neighbors
            .iter()
            .filter(|(_, n)| n.helper.is_active())
            .map(|((area, rid), _)| (*area, *rid))
            .collect();
        let mut expired: Vec<(u32, u32)> = Vec::new();
        // Broadcast interfaces that lost a heard neighbor: the
        // bidirectional elector set shrank (section 9.3 NeighborChange).
        let mut election_dirty_ifaces: Vec<u32> = Vec::new();
        // RFC 2328 section D.5.3 (the model RFC 7166 section 4.6 inherits): a
        // dying neighbor's anti-replay record resets with the adjacency -
        // collect the sources' link-local addresses so the auth table forgets
        // them below.
        let mut dead_sources: Vec<Ipv6Addr> = Vec::new();
        for iface in &mut self.interfaces {
            let dead_ms = u64::from(iface.dead_interval) * 1000;
            let gone: Vec<u32> = iface
                .heard
                .iter()
                .filter(|(rid, h)| {
                    now_ms.saturating_sub(h.last_ms) > dead_ms
                        && !retained.contains(&(iface.area, **rid))
                })
                .map(|(rid, _)| *rid)
                .collect();
            for rid in gone {
                if let Some(h) = iface.heard.remove(&rid) {
                    dead_sources.push(h.link_local);
                }
                expired.push((iface.area, rid));
                if iface.network_type == OspfNetworkType::Broadcast {
                    election_dirty_ifaces.push(iface.interface_id);
                }
            }
        }
        self.auth.forget_peers(&dead_sources);
        if expired.is_empty() {
            return;
        }
        let router_arc = Arc::clone(&self.router);
        let mut router = router_arc.write().unwrap();
        for (area, rid) in expired {
            if let Some(n) = self.neighbors.remove(&(area, rid)) {
                router.close_session(n.handle);
                log_info!(
                    Component::Ospfv3,
                    "ospf3 neighbor {} dead (area {}) - session closed",
                    fmt_rid(rid),
                    area_label(area)
                );
            }
        }
        drop(router);
        for iface in &mut self.interfaces {
            if election_dirty_ifaces.contains(&iface.interface_id) {
                iface.election_dirty = true;
            }
        }
        let areas: Vec<u32> = self.anchors.keys().copied().collect();
        for area in areas {
            self.schedule_reoriginate(area, now_ms);
        }
    }

    /// Re-originate the Router-LSA when scheduled (adjacency changes)
    /// or when the section 14.1 refresh cadence elapses.
    fn pump_reoriginate(&mut self, now_ms: u64) {
        // ASBR transition (RFC 5340 A.4.3 E-bit, the v3 form of the
        // RFC 2328 A.4.2 rule): the first redistribution (or the last
        // withdraw) flips the router's AS boundary status - every
        // area's Router-LSA must re-originate so peers re-evaluate
        // 16.4 eligibility for the type-5 LSAs instead of waiting out
        // the 1800 s refresh.
        {
            let router_arc = Arc::clone(&self.router);
            let router = router_arc.read().unwrap();
            let asbr = router.ospf_is_asbr();
            if self.asbr_latched.map(|l| l != asbr).unwrap_or(false) {
                let areas: Vec<u32> = self.anchors.keys().copied().collect();
                for area in areas {
                    self.schedule_reoriginate(area, now_ms);
                }
            }
            self.asbr_latched = Some(asbr);
        }
        let mut due: Vec<(u32, u64)> = self
            .pending_reorig
            .iter()
            .filter(|(_, t)| **t <= now_ms)
            .map(|(a, t)| (*a, *t))
            .collect();
        for area in self.anchors.keys() {
            let needs_refresh = self
                .last_orig_ms
                .get(area)
                .map(|t| now_ms.saturating_sub(*t) >= LS_REFRESH_MS)
                .unwrap_or(false);
            if needs_refresh {
                due.push((*area, now_ms));
            }
        }
        if due.is_empty() {
            return;
        }
        due.sort_by_key(|(_, t)| *t);
        let areas: Vec<u32> = due.into_iter().map(|(a, _)| a).collect();
        let router_arc = Arc::clone(&self.router);
        let mut router = router_arc.write().unwrap();
        for area in areas {
            self.pending_reorig.remove(&area);
            self.reoriginate_area(&mut router, area, now_ms);
        }
    }

    fn schedule_reoriginate(&mut self, area: u32, now_ms: u64) {
        // No-op while graceful-restart recovery is live: RFC 5187 section 2
        // (1) (inherited from RFC 3623 section 2) - the pre-restart LSAs the
        // helpers retained keep describing the topology until section 2.2
        // exits recovery (the exit path re-origination is driven
        // directly, not through here).
        if self.gr_recovery.contains_key(&area) {
            return;
        }
        let due = now_ms + REORIGINATE_DELAY_MS;
        self.pending_reorig
            .entry(area)
            .and_modify(|t| *t = (*t).min(due))
            .or_insert(due);
    }

    /// One pump pass of the graceful-restart machines (RFC 5187,
    /// inheriting RFC 3623): the received Grace-LSA events (section 3.1
    /// helper entry / section 3.2 (1) flush exit), the section 3.2 (3)
    /// topology-change exits for helpers, the section 3.2 (2) grace
    /// timeouts, and the section 2.2 recovery evaluation for the restarting
    /// side.
    fn pump_gr(&mut self, now_ms: u64) {
        // The grace channel first: a flush event must be able to end
        // helper mode before the topology/timeout machinery below
        // re-evaluates the same neighbour.
        {
            let router_arc = Arc::clone(&self.router);
            let mut router = router_arc.write().unwrap();
            let grace_events = router.drain_ospf_grace_events();
            drop(router);
            for ev in &grace_events {
                self.on_grace_lsa_event(ev, now_ms);
            }
        }
        let mut helper_exits: Vec<(u32, u32, lr_ospf::gr::HelperExit)> = Vec::new();
        let mut gr_recovery_done: Option<lr_ospf::gr::RestartOutcome> = None;
        {
            let router_arc = Arc::clone(&self.router);
            let router = router_arc.read().unwrap();

            // section 3.2 (3): topology changes terminate helpers. Per area,
            // the poll-side counterpart of FRR ospf6d's
            // `ospf6_helper_handle_topo_chg` walk (area granularity:
            // a p2p lab's area maps 1:1 to a segment; the
            // flooding-allowed refinement of section 3.2 (3)b is future
            // work).
            for area in self.anchors.keys().copied().collect::<Vec<u32>>() {
                let version = router.ospf_area_topology_version(area).unwrap_or(0);
                let known = self.gr_topology.get(&area).copied();
                match known {
                    None => {
                        // First observation after startup - no change yet.
                        self.gr_topology.insert(area, version);
                    }
                    Some(v) if v != version => {
                        self.gr_topology.insert(area, version);
                        for ((n_area, rid), n) in self.neighbors.iter_mut() {
                            if *n_area == area && n.helper.is_active() {
                                if let Some(exit) = n.helper.on_topology_change() {
                                    helper_exits.push((*n_area, *rid, exit));
                                }
                            }
                        }
                    }
                    Some(_) => {}
                }
            }
            // section 3.2 (2): grace-period deadlines.
            for ((area, rid), n) in self.neighbors.iter_mut() {
                if let Some(exit) = n.helper.poll(now_ms) {
                    helper_exits.push((*area, *rid, exit));
                }
            }

            // section 2.2: the restarting side. Feed adjacency observations,
            // verify back-links, poll the outcome.
            if !self.gr_recovery.is_empty() {
                let our_rid = self.router_id.as_u32();
                let areas: Vec<u32> = self.gr_recovery.keys().copied().collect();
                for area in areas {
                    let Some(tracker) = self.gr_recovery.get_mut(&area) else {
                        continue;
                    };
                    // Seed the pre-restart adjacency set once our old
                    // Router-LSA (re-received from a helper through
                    // database exchange) shows up in the LSDB - the
                    // v3 section 2.2 (1) yardstick is the p2p link set
                    // (neighbor Router IDs, section A.4.3).
                    if let Some(lsa) = router.ospf_area_lsa(area, LS_TYPE_ROUTER, 0, our_rid) {
                        if let Some(body) = V3RouterLsaBody::decode(&lsa.body) {
                            let p2p: Vec<u32> = body
                                .links
                                .iter()
                                .filter(|l| l.link_type == LINK_TYPE_POINTTOPOINT)
                                .map(|l| l.neighbor_router_id)
                                .collect();
                            tracker.set_pre_restart_adjacencies(p2p);
                        }
                    }
                    // section 2.2 (1) yardstick: every listed adjacency Full.
                    let listed: Vec<u32> = tracker.adjacency_ids().collect();
                    for rid in listed {
                        let full = self.neighbors.get(&(area, rid)).map(|n| n.established);
                        tracker.observe_adjacency(rid, full);
                        // section 2.2 (2): back-link verification - a Full
                        // neighbour whose Router-LSA no longer links
                        // back to us means it never helped (or
                        // stopped). The v3 back-link is the p2p
                        // descriptor naming our Router ID (section A.4.3), or
                        // a transit link onto a segment we describe.
                        if full == Some(true) {
                            if let Some(their) = router.ospf_area_lsa(area, LS_TYPE_ROUTER, 0, rid)
                            {
                                let back =
                                    V3RouterLsaBody::decode(&their.body).is_some_and(|body| {
                                        body.links.iter().any(|l| {
                                            l.link_type == LINK_TYPE_POINTTOPOINT
                                                && l.neighbor_router_id == our_rid
                                        }) || body
                                            .links
                                            .iter()
                                            .any(|l| l.link_type == LINK_TYPE_TRANSIT)
                                    });
                                if !back {
                                    tracker.mark_inconsistent();
                                }
                            }
                        }
                    }
                    if let Some(outcome) = tracker.poll(now_ms) {
                        if outcome != lr_ospf::gr::RestartOutcome::AdjacenciesRestablished {
                            gr_recovery_done = Some(outcome);
                        }
                    }
                }
                // Global section 2.2 (1): recovery succeeds when every area's
                // tracker reports all adjacencies back.
                if gr_recovery_done.is_none()
                    && !self.gr_recovery.is_empty()
                    && self.gr_recovery.values_mut().all(|t| {
                        t.poll(now_ms).is_some_and(|o| {
                            o == lr_ospf::gr::RestartOutcome::AdjacenciesRestablished
                        })
                    })
                {
                    gr_recovery_done = Some(lr_ospf::gr::RestartOutcome::AdjacenciesRestablished);
                }
            }
        }
        for (area, rid, exit) in helper_exits {
            log_info!(
                Component::Ospfv3,
                "ospf3 neighbor {} (area {}): helper mode exited - {}",
                fmt_rid(rid),
                area_label(area),
                exit.reason()
            );
            self.after_helper_exit(area, rid, now_ms);
        }
        if let Some(outcome) = gr_recovery_done {
            self.exit_gr_recovery(outcome, now_ms);
        }
        self.refresh_gr_status(now_ms);
    }

    /// One received Grace-LSA (the router already decoded + deduped it). RFC
    /// 5187 section 2/section 3 (via RFC 3623 section 3.1): on a flush (MaxAge)
    /// exit helper mode; on a fresh instance run the entry checks against the
    /// neighbour session and the configured policy. The v3 neighbour identity
    /// is the Advertising Router - RFC 5187 section 1: OSPFv3 neighbours are
    /// always Router-ID identified, no router-address TLV indirection.
    fn on_grace_lsa_event(&mut self, ev: &OspfGraceEvent, now_ms: u64) {
        let area = ev.area;
        let rid = ev.advertising_router;
        let Some(n) = self.neighbors.get_mut(&(area, rid)) else {
            if !ev.purged {
                log_info!(
                    Component::Ospfv3,
                    "ospf3 grace-LSA from {} (area {}): no session, not helping \
                     (RFC 3623 3.1 (1) - neighbour not Full)",
                    fmt_rid(rid),
                    area_label(area)
                );
            }
            return;
        };
        if ev.purged {
            if let Some(exit) = n.helper.on_flush() {
                log_info!(
                    Component::Ospfv3,
                    "ospf3 neighbor {} (area {}): helper mode exited - {}",
                    fmt_rid(rid),
                    area_label(area),
                    exit.reason()
                );
                self.after_helper_exit(area, rid, now_ms);
            }
            return;
        }
        let body = GraceLsaBody {
            grace_period: ev.grace_period_secs,
            reason: GraceReason::from_u8(ev.reason),
            ipv4_address: ev.interface_addr_v4,
            ipv6_address: ev.interface_addr_v6,
        };
        let neighbor_full = n.established;
        let check = HelperCheck {
            neighbor_full,
            helper_enabled: self.gr_helper_enabled,
            supported_grace_cap_secs: self.gr_helper_cap,
            self_restarting: self.gr_recovery.contains_key(&area),
            lsa: &body,
            lsa_age_secs: ev.ls_age_secs,
            now_ms,
        };
        let transition = n.helper.on_grace_lsa(check);
        match transition {
            lr_ospf::gr::HelperTransition::Entered { .. } => {
                log_info!(
                    Component::Ospfv3,
                    "ospf3 neighbor {} (area {}): helper mode entered (grace {}s, \
                     reason {}) - adjacency and LSAs retained",
                    fmt_rid(rid),
                    area_label(area),
                    ev.grace_period_secs,
                    match ev.reason {
                        1 => "software restart",
                        2 => "software reload/upgrade",
                        3 => "redundant switchover",
                        _ => "unknown",
                    }
                );
            }
            lr_ospf::gr::HelperTransition::Refreshed { .. } => {}
            lr_ospf::gr::HelperTransition::Refused(why) => {
                log_info!(
                    Component::Ospfv3,
                    "ospf3 neighbor {} (area {}): not helping - {}",
                    fmt_rid(rid),
                    area_label(area),
                    why.reason()
                );
            }
        }
    }

    /// Re-evaluate a neighbour after its helper relationship ended
    /// (section 3.2, FRR ospf6d `ospf6_gr_helper_exit`): re-run the DR
    /// election inputs on broadcast segments, re-originate the area's
    /// self-described LSAs (the retained adjacency drops unless the
    /// neighbour is really back), and reap the session if it stayed
    /// silent past the dead interval.
    fn after_helper_exit(&mut self, area: u32, rid: u32, now_ms: u64) {
        if let Some(ifindex) = self.neighbors.get(&(area, rid)).map(|n| n.ifindex) {
            if let Some(iface) = self
                .interfaces
                .iter_mut()
                .find(|i| i.interface_id == ifindex)
            {
                iface.election_dirty = true;
            }
        }
        // Reap a neighbour that is still silent: without the helper
        // retention the dead timer would have removed it already.
        let still_quiet = self.interfaces.iter().any(|i| {
            i.area == area
                && i.heard.get(&rid).is_some_and(|h| {
                    now_ms.saturating_sub(h.last_ms) > u64::from(i.dead_interval) * 1_000
                })
        });
        if still_quiet {
            if let Some(n) = self.neighbors.remove(&(area, rid)) {
                let router_arc = Arc::clone(&self.router);
                let mut router = router_arc.write().unwrap();
                router.close_session(n.handle);
                // Publish the drained batch (log + bus): the
                // kernel-mirror thread applies the withdrawals - a
                // merely-logged drain would leave the kernel route
                // installed forever (the pre-wiring gap).
                let events = router.poll_events();
                drop(router);
                crate::publish_and_log(&self.event_bus, events);
            }
            for iface in self.interfaces.iter_mut() {
                if iface.area == area {
                    iface.heard.remove(&rid);
                    iface.election_dirty = true;
                }
            }
            log_info!(
                Component::Ospfv3,
                "ospf3 neighbor {} dead (area {}) - session closed",
                fmt_rid(rid),
                area_label(area)
            );
        }
        self.schedule_reoriginate(area, now_ms);
    }

    /// section 2.3: leave graceful restart (success or failure): flush the
    /// Grace-LSAs this router originated (helpers exit on the MaxAge
    /// instance), re-enable origination and re-originate the area's
    /// self-described LSAs from current state.
    fn exit_gr_recovery(&mut self, outcome: lr_ospf::gr::RestartOutcome, now_ms: u64) {
        let areas: Vec<u32> = self.gr_recovery.keys().copied().collect();
        log_info!(
            Component::Ospfv3,
            "ospf3 graceful restart recovery ended - {}",
            outcome.reason()
        );
        self.gr_recovery.clear();
        if let Some(state) = self.gr_state_file.as_deref() {
            let _ = std::fs::remove_file(state);
        }
        // section 2.3 (6): flush the Grace-LSAs - the MaxAge instances tell
        // the helpers the restart finished (section 3.2 (1)).
        self.send_grace_lsas(true);
        // section 2.3 (1)/(2): re-originate the Router-/Link-/IAP-LSAs from
        // current state - via the scheduled path so MinLSArrival
        // (RFC 2328 section 14) paces the instance the exchange just
        // delivered. The sequence floors come from the retained
        // pre-restart LSAs inside reoriginate_area.
        for area in areas {
            self.schedule_reoriginate(area, now_ms);
        }
        // A topology-observing restart exit refreshes the helper-side
        // snapshot so our own re-origination does not read as a
        // topology change (helpers for other routers on this box).
        {
            let router_arc = Arc::clone(&self.router);
            let router = router_arc.read().unwrap();
            for area in self.anchors.keys() {
                if let Some(v) = router.ospf_area_topology_version(*area) {
                    self.gr_topology.insert(*area, v);
                }
            }
        }
    }

    /// Build and (re)transmit the Grace-LSA of every interface inside
    /// one LS-Update per interface, directly on the transport (the
    /// restarting router speaks before any adjacency exists; section 2.1).
    /// `flush` selects the section 2.3 MaxAge flush form instead of the
    /// shutdown announcement. The v3 shapes: LS type 0x000b, Link
    /// State ID = the Interface ID (RFC 5187 section 2.2), no address TLV
    /// (FRR's `ospf6_gr_lsa_originate` form).
    fn send_grace_lsas(&mut self, flush: bool) {
        let period_hint = lr_ospf::gr::clamp_grace_period(self.gr_grace_period);
        let our_rid = self.router_id.as_u32();
        // Sequence derivation: strictly newer than every instance this
        // router ever sent - the wallclock base (which grows across
        // restarts) OR the persisted floor + 1, whichever is larger.
        // Each originated LSA advances the floor, so a flush followed
        // by another shutdown (or a restart) can never emit an
        // older/equal instance.
        let mut floor = self.gr_seq_floor;
        for iface in &mut self.interfaces {
            // The flush keeps a valid body (period >= 1, reason <= 3):
            // FRR ospf6d's grace-LSA extraction rejects a period of 0
            // or an unknown reason code even for the MaxAge instance
            // (ospf6_extract_grace_lsa_fields: "Wrong Grace LSA
            // packet"), and FRR's own purge (`ospf6_lsa_purge`) keeps
            // the full TLV set - only the age and sequence differ from
            // the announcement. BIRD and lr ignore the flush body, so
            // the richer shape is safe everywhere.
            let body = GraceLsaBody {
                grace_period: period_hint,
                reason: GraceReason::SoftwareRestart,
                ipv4_address: None,
                ipv6_address: None,
            };
            let seq = grace_sequence_base().max(floor.wrapping_add(1));
            floor = seq;
            let Some(mut lsa) = originate_grace_lsa_v3(
                our_rid,
                iface.interface_id,
                &body,
                Some(seq.wrapping_sub(1)),
            ) else {
                continue;
            };
            if flush {
                lsa.header.ls_age = lr_ospf::lsdb::MAX_AGE_SECS;
                lsa.finalize();
            }
            let packet = lr_ospf::packet::OspfPacket {
                header: lr_ospf::packet::OspfHeader {
                    version: lr_ospf::packet::OspfVersion::V3 as u8,
                    kind: OspfPacketType::LinkStateUpdate as u8,
                    length: 0,
                    router_id: our_rid,
                    area_id: iface.area,
                    checksum: 0,
                    // RFC 5340 section A.3.1: the grace flush rides the
                    // interface's Instance ID - the community the
                    // neighbours listen on.
                    au_type_or_instance: u16::from(iface.instance_id),
                    auth_data: 0,
                },
                body: OspfBody::LsUpdate(lr_ospf::packet::LsUpdateBody {
                    lsa_count: 1,
                    lsas: vec![lsa],
                }),
            };
            match OspfCodec::v3().encode_vec(&packet) {
                Ok(mut bytes) => {
                    // RFC 7166 section 4.2 (see `pump_outbound` for the full
                    // rationale): the authenticated path zeroes the
                    // checksum and appends the trailer; the NullAuth
                    // path finalizes the checksum with the IPv6
                    // pseudo-header. The `src` is read out of `iface`
                    // before the auth call so the borrow of
                    // `self.interfaces` (the for-loop iterator) does
                    // not extend into the `&mut self.auth` call - the
                    // disjoint-borrow rule lets the two coexist. An
                    // active config that fails to apply (the packet is
                    // shorter than the 16-byte v3 header - a defensive
                    // case the codec should never produce) skips the
                    // send rather than emit a trailer-less packet the
                    // peer would reject.
                    let src = iface.link_local.octets();
                    let auth_active = self.auth.is_active();
                    let applied = apply_ospf_v3_auth(&mut self.auth, &mut bytes, src);
                    if !applied {
                        if auth_active {
                            log_warn!(
                                Component::Ospfv3,
                                "ospf3 grace-LSA {}: auth apply failed (truncated header)",
                                iface.name
                            );
                            continue;
                        }
                        finalize_v3_packet(&mut bytes, &src, &MULTICAST_ALL_SPF);
                    }
                    if let Err(e) = iface.transport.send_multicast(&bytes) {
                        log_warn!(
                            Component::Daemon,
                            "ospf3 grace-LSA send {}: {}",
                            iface.name,
                            e
                        );
                    }
                    // RFC 2328 section 13.5 direct flooding: every
                    // bidirectional neighbour on this interface also
                    // gets a unicast copy at its link-local - the
                    // helper entry must not hinge on one multicast
                    // surviving a loaded scheduler (RFC 3623 section 2.1:
                    // retransmit until received).
                    let heard: Vec<Ipv6Addr> = iface
                        .heard
                        .values()
                        .filter(|n| n.bidirectional)
                        .map(|n| n.link_local)
                        .collect();
                    for dst in heard {
                        if let Err(e) = iface.transport.send_unicast(dst, &bytes) {
                            log_warn!(Component::Daemon, "ospf3 grace-LSA unicast {dst}: {e}");
                        }
                    }
                }
                Err(e) => log_error!(Component::Ospfv3, "ospf3 grace-LSA encode: {e}"),
            }
        }
        self.gr_seq_floor = floor;
    }

    /// The section 2.1 shutdown flood: send the Grace-LSAs on every
    /// interface, retransmitting a bounded number of times (the
    /// flood path is fire-and-forget; FRR ospf6d performs ack-tracked
    /// reliable flooding, we approximate with repeats). Also persists
    /// the grace state file so the restarted process knows to enter
    /// recovery (deadline, grace period, sequence floor) - the
    /// non-volatile-storage note of RFC 3623 section 2.1 / FRR's
    /// `ospf6_gr_nvm_update`.
    fn graceful_shutdown_flood(&mut self, recv_buf: &mut [u8], start: &std::time::Instant) {
        let period = lr_ospf::gr::clamp_grace_period(self.gr_grace_period);
        for attempt in 0..GRACE_FLOOD_REPEATS {
            self.send_grace_lsas(false);
            if attempt + 1 < GRACE_FLOOD_REPEATS {
                let next_round =
                    std::time::Instant::now() + Duration::from_millis(GRACE_FLOOD_INTERVAL_MS);
                // Service the protocol while the flood window runs: a
                // peer that just re-originated its Router-LSA (the
                // post-Full refresh) has it on its LS retransmission
                // list for us, and FRR's strict-LSA-check helper entry
                // refuses helper mode until the ACK arrives. Pumping
                // input between rounds sends that ACK, keeps our
                // Hellos flowing so the peer's neighbour state stays
                // Full (section 3.1 (1)), and lets the next round's fresh
                // Grace-LSA instance re-run the helper checks.
                while std::time::Instant::now() < next_round {
                    let now_ms = start.elapsed().as_millis() as u64;
                    self.pump_grace_quiet(recv_buf, now_ms);
                    std::thread::sleep(Duration::from_millis(GRACE_PUMP_SLICE_MS));
                }
            }
        }
        // Persist the grace state AFTER the flood so the sequence
        // floor covers every instance just sent (the deadline runs
        // from the shutdown moment).
        let deadline_unix_ms = std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .map(|d| d.as_millis() as u64)
            .unwrap_or(0)
            + u64::from(period) * 1_000;
        if let Some(state) = &self.gr_state_file {
            let line = format!("{deadline_unix_ms} {period} {}\n", self.gr_seq_floor);
            if let Err(e) = std::fs::write(state, line) {
                log_warn!(Component::Daemon, "ospf3 grace state write {state}: {e}");
            }
        }
    }

    /// Minimal protocol servicing during the graceful-shutdown flood
    /// window: receive (so in-flight peer LSAs get ACKed by the
    /// session machinery), Hellos (keep the peer's view of us Full,
    /// section 3.1 (1)), outbound. Everything that mutates the pre-restart
    /// topology - re-origination, DR election, adjacency teardown - is
    /// deliberately skipped: section 2.1 wants the router's LSAs frozen while
    /// the Grace-LSAs are announced and acknowledged.
    fn pump_grace_quiet(&mut self, recv_buf: &mut [u8], now_ms: u64) {
        self.pump_inbound(recv_buf, now_ms);
        self.pump_hellos(now_ms);
        self.pump_outbound();
    }

    /// Refresh the runtime-API status snapshot (cheap: a small vec).
    ///
    /// `now_ms` is the main-loop clock the snapshot is taken against.
    /// The "grace deadline +Xms" line carries the absolute deadline
    /// in milliseconds since daemon start (the caller-clock view an
    /// operator correlates against the daemon's other `+Xms` log
    /// lines); the per-helper "Xs grace left" line is the *remaining*
    /// grace, the deadline minus `now_ms`. A regression that drops
    /// `now_ms` from the call (the previous shape printed
    /// `last_period_secs()`, the configured period - a constant)
    /// would show "60s grace left" forever, even when only 1 s
    /// actually remains.
    fn refresh_gr_status(&self, now_ms: u64) {
        let mut lines = Vec::new();
        if let Some((_, tracker)) = self.gr_recovery.first_key_value() {
            lines.push(format!(
                "ospf3 graceful restart: recovering (grace deadline +{}ms)",
                tracker.grace_deadline_ms()
            ));
        }
        let helpers: Vec<String> = self
            .neighbors
            .iter()
            .filter(|(_, n)| n.helper.is_active())
            .map(|((area, rid), n)| {
                format!(
                    "  helper {} (area {}, {}s grace left)",
                    fmt_rid(*rid),
                    area_label(*area),
                    n.helper.grace_deadline_ms().saturating_sub(now_ms) / 1_000
                )
            })
            .collect();
        if !helpers.is_empty() {
            lines.push("ospf3 graceful restart helpers:".to_string());
            lines.extend(helpers);
        }
        if let Ok(mut s) = self.status.lock() {
            *s = lines;
        }
    }

    /// Send one v3 Hello per interface whose interval elapsed,
    /// listing the router-ids heard inside the dead window (section A.3.2).
    fn pump_hellos(&mut self, now_ms: u64) {
        for iface in self.interfaces.iter_mut() {
            let interval_ms = u64::from(iface.hello_interval) * 1000;
            if now_ms.saturating_sub(iface.last_hello_ms) < interval_ms {
                continue;
            }
            iface.last_hello_ms = now_ms;
            let dead_ms = u64::from(iface.dead_interval) * 1000;
            let neighbors: Vec<u32> = iface
                .heard
                .iter()
                .filter(|(_, h)| now_ms.saturating_sub(h.last_ms) <= dead_ms)
                .map(|(rid, _)| *rid)
                .collect();
            let hello = HelloBody {
                // v3: the network-mask slot carries the Interface ID.
                network_mask: iface.interface_id,
                hello_interval: iface.hello_interval,
                options: iface.hello_options,
                priority: iface.priority,
                dead_interval: iface.dead_interval.min(u32::from(u16::MAX)),
                // p2p segments elect no DR (section 9.4 does not apply); on
                // broadcast segments the fields carry the elected
                // Router IDs (section A.3.2, RFC 5340 section 4.1.2).
                dr: if iface.network_type == OspfNetworkType::Broadcast {
                    iface.dr
                } else {
                    0
                },
                bdr: if iface.network_type == OspfNetworkType::Broadcast {
                    iface.bdr
                } else {
                    0
                },
                neighbors,
            };
            let pkt = lr_ospf::packet::OspfPacket {
                header: lr_ospf::packet::OspfHeader {
                    version: lr_ospf::packet::OspfVersion::V3 as u8,
                    kind: OspfPacketType::Hello as u8,
                    length: 0,
                    router_id: self.router_id.as_u32(),
                    area_id: iface.area,
                    checksum: 0,
                    // RFC 5340 section A.3.1: the Hello carries the
                    // interface's Instance ID - the neighbours' section 4.2.2
                    // receive check matches against exactly this
                    // byte.
                    au_type_or_instance: u16::from(iface.instance_id),
                    auth_data: 0,
                },
                body: OspfBody::Hello(hello),
            };
            let mut bytes = match OspfCodec::v3().encode_vec(&pkt) {
                Ok(b) => b,
                Err(e) => {
                    log_warn!(Component::Daemon, "ospf3 hello encode: {e}");
                    continue;
                }
            };
            // RFC 7166 section 4.2 (see `pump_outbound` for the rationale):
            // authenticated sends leave the checksum zero and append
            // the trailer; NullAuth sends finalize the checksum. A
            // truncated-header apply failure (defensive) skips the
            // send rather than emit a trailer-less packet.
            let src = iface.link_local.octets();
            let auth_active = self.auth.is_active();
            let applied = apply_ospf_v3_auth(&mut self.auth, &mut bytes, src);
            if !applied {
                if auth_active {
                    log_warn!(
                        Component::Ospfv3,
                        "ospf3 hello {}: auth apply failed (truncated header)",
                        iface.name
                    );
                    continue;
                }
                finalize_v3_packet(&mut bytes, &src, &MULTICAST_ALL_SPF);
            }
            dbg_send_trace(&bytes);
            if let Err(e) = iface.transport.send_multicast(&bytes) {
                log_warn!(Component::Daemon, "ospf3 hello send {}: {}", iface.name, e);
            }
        }
    }

    /// Drain neighbor sessions and send every packet as its own
    /// datagram, checksum finalized for the pseudo-header this
    /// interface actually uses (source link-local, destination
    /// ff02::5 for the multicast shapes, the peer's link-local for
    /// the conversational ones). Anchor output is discarded (no wire
    /// neighbor).
    fn pump_outbound(&mut self) {
        // (ifindex, destination, datagram). RFC 2328 section 8.1 (inherited by
        // RFC 5340 section 4.2: "the IPv6 destination address is chosen from
        // among the addresses AllSPFRouters, AllDRouters, and the
        // Neighbor IP address associated with the other end of the
        // adjacency"): on broadcast networks only Hello, LSU and LSAck
        // ride multicast - the per-adjacency conversation packets (DD,
        // LSR) are unicast at the peer's link-local. Multicasting those
        // breaks segments with three or more speakers: every router
        // dispatches by header Router-ID, so the two independent
        // sequence-numbered conversations of one DR interleave in each
        // DR-Other's single session with it and the negotiation
        // deadlocks (caught by tests/interop/ospf6_e_lsa_endx_lan.sh).
        let mut outbound: Vec<(u32, [u8; 16], Vec<u8>)> = Vec::new();
        {
            let router_arc = Arc::clone(&self.router);
            let mut router = router_arc.write().unwrap();
            for ((_area, rid), n) in &self.neighbors {
                let stream = router.drain_output(n.handle);
                if stream.is_empty() {
                    continue;
                }
                // The peer's link-local (Hello source). Unknown peer -
                // fall back to multicast rather than dropping: the
                // conversation is dead either way, but a multicast DD
                // still reaches it if it lives.
                let peer_ll = self
                    .interfaces
                    .iter()
                    .find(|i| i.interface_id == n.ifindex)
                    .and_then(|i| i.heard.get(rid))
                    .map(|h| h.link_local.octets());
                let mut off = 0usize;
                while off + lr_ospf::packet::OspfHeader::LEN_V3 <= stream.len() {
                    let len = u16::from_be_bytes([stream[off + 2], stream[off + 3]]) as usize;
                    if len < lr_ospf::packet::OspfHeader::LEN_V3 || off + len > stream.len() {
                        break;
                    }
                    let kind = stream[off + 1];
                    let conversational = matches!(
                        kind,
                        k if k == OspfPacketType::DatabaseDescription as u8
                            || k == OspfPacketType::LinkStateRequest as u8
                    );
                    let dst = match (conversational, peer_ll) {
                        (true, Some(ll)) => ll,
                        _ => MULTICAST_ALL_SPF,
                    };
                    outbound.push((n.ifindex, dst, stream[off..off + len].to_vec()));
                    off += len;
                }
            }
            for anchor in self.anchors.values() {
                let _ = router.drain_output(*anchor);
            }
        }
        for (interface_id, dst, mut bytes) in outbound {
            let Some(iface) = self
                .interfaces
                .iter_mut()
                .find(|i| i.interface_id == interface_id)
            else {
                continue;
            };
            // RFC 7166 section 4.2: when the Authentication Trailer is in use
            // the OSPFv3 header checksum is omitted from the MAC
            // input AND from the wire (the receiver zeroes it before
            // verifying, so the wire value does not matter, but the
            // daemon leaves it zero on the authenticated path so an
            // observer sees a clean zero). When auth is `None`
            // (NullAuth) the codec's zero checksum is finalized with
            // the IPv6 pseudo-header as before.
            //
            // `apply_ospf_v3_auth` returns false in two cases: auth
            // is `None` (no work to do - fall through to finalize) or
            // auth is `Crypto` and the packet is too short to sign
            // (the daemon must drop the send rather than emit a
            // trailer-less packet the peer would reject). The
            // `is_active` gate distinguishes the two.
            let src = iface.link_local.octets();
            let auth_active = self.auth.is_active();
            let applied = apply_ospf_v3_auth(&mut self.auth, &mut bytes, src);
            if !applied {
                if auth_active {
                    // Crypto active but the apply failed (the packet
                    // was shorter than the 16-byte v3 header). The
                    // router's output should never produce a packet
                    // that short, so this is a defensive drop.
                    log_warn!(
                        Component::Ospfv3,
                        "ospf3 send {}: auth apply failed (truncated header)",
                        iface.name
                    );
                    continue;
                }
                finalize_v3_packet(&mut bytes, &src, &dst);
            }
            dbg_send_trace(&bytes);
            if dst == MULTICAST_ALL_SPF {
                if let Err(e) = iface.transport.send_multicast(&bytes) {
                    log_warn!(Component::Daemon, "ospf3 send {}: {}", iface.name, e);
                }
            } else if let Err(e) = iface.transport.send_unicast(Ipv6Addr::from(dst), &bytes) {
                log_error!(
                    Component::Ospfv3,
                    "ospf3 send {} unicast {}: {}",
                    iface.name,
                    Ipv6Addr::from(dst),
                    e
                );
            }
        }
    }

    /// Originate the area's self-described LSAs and feed them to the
    /// anchor session so the router floods them to every neighbor:
    /// the Router-LSA (one p2p link per Full adjacency), a Link-LSA
    /// per interface (the section 4.4.3.4 MUST) and one Intra-Area-Prefix-LSA
    /// carrying the global prefixes attached to the Router-LSA.
    fn reoriginate_area(&mut self, router: &mut DefaultRouter, area: u32, now_ms: u64) {
        let mut lsas: Vec<lr_ospf::lsa::Lsa> = Vec::new();
        // Per-interface Link-LSAs (always) and p2p links (Full only).
        for iface in &self.interfaces {
            if iface.area != area {
                continue;
            }
            let prefixes: Vec<V3Prefix> = iface
                .prefixes
                .iter()
                .map(|(addr, len)| {
                    let mut octets = [0u8; 16];
                    octets.copy_from_slice(&addr.octets());
                    V3Prefix {
                        prefix_len: *len,
                        options: 0,
                        metric: 0,
                        addr: octets,
                    }
                })
                .collect();
            let key = (area, iface.interface_id);
            let link_lsa_type = if self.extended_lsas {
                LS_TYPE_E_LINK
            } else {
                LS_TYPE_LINK
            };
            let seq = lsa_seq_floor(
                router,
                area,
                link_lsa_type,
                iface.interface_id,
                self.router_id.as_u32(),
                self.link_lsa_seq.get(&key).copied(),
            );
            let originated = if self.extended_lsas {
                originate_v3_e_link_lsa(
                    self.router_id.as_u32(),
                    iface.interface_id,
                    1,
                    OSPF_V3_OPTIONS_DEFAULT,
                    iface.link_local.octets(),
                    e_prefix_tlvs(prefixes),
                    seq,
                )
            } else {
                originate_v3_link_lsa(
                    self.router_id.as_u32(),
                    iface.interface_id,
                    1,
                    OSPF_V3_OPTIONS_DEFAULT,
                    iface.link_local.octets(),
                    prefixes,
                    seq,
                )
            };
            match originated {
                Some(lsa) => {
                    self.link_lsa_seq.insert(key, lsa.header.ls_sequence_number);
                    lsas.push(lsa);
                }
                None => log_error!(
                    Component::Ospfv3,
                    "ospf3 link-LSA sequence space exhausted on {}",
                    iface.name
                ),
            }
        }
        // Router-LSA links + the broadcast segment LSA set (section 4.4.3.2
        // transit links, section 4.4.3.3 Network-LSA, section 4.4.3.5 network
        // IAP).
        let mut links: Vec<lr_ospf::lsa::v3::V3RouterLink> = Vec::new();
        // Interfaces described as transit links: their global prefixes
        // ride the DR's network-referenced Intra-Area-Prefix-LSA, not
        // our router-referenced one (section 4.4.3.5).
        let mut transit_reported: BTreeMap<u32, ()> = BTreeMap::new();
        // The Full neighbor set per interface - the RFC 9513 section 9.2 LAN
        // End.X inputs below need it alongside the link builder.
        let mut established_by_if: BTreeMap<u32, Vec<u32>> = BTreeMap::new();
        for iface in &mut self.interfaces {
            if iface.area != area {
                continue;
            }
            let established: Vec<u32> = self
                .neighbors
                .iter()
                .filter(|((n_area, _rid), n)| {
                    *n_area == area && n.ifindex == iface.interface_id && n.established
                })
                .map(|(&(_, rid), _)| rid)
                .collect();
            established_by_if.insert(iface.interface_id, established.clone());
            match iface.network_type {
                OspfNetworkType::PointToPoint => {
                    for rid in &established {
                        let neighbor_interface_id =
                            iface.heard.get(rid).map(|h| h.interface_id).unwrap_or(0);
                        links.push(lr_ospf::lsa::v3::V3RouterLink {
                            link_type: LINK_TYPE_POINTTOPOINT,
                            metric: iface.cost,
                            interface_id: iface.interface_id,
                            neighbor_interface_id,
                            neighbor_router_id: *rid,
                        });
                    }
                }
                OspfNetworkType::Broadcast => {
                    // FRR ospf6d `ospf6_router_lsa_originate` parity: a
                    // broadcast interface is described only as a
                    // transit link, and only when this router is the
                    // DR with at least one Full adjacency, or is fully
                    // adjacent with the elected DR. Otherwise the
                    // interface is not transit yet and stays out of
                    // the Router-LSA (adjacencies cannot form before a
                    // DR exists - section 10.4 gates on the elected pair).
                    let we_are_dr =
                        iface.if_state == IfState::Dr && iface.dr == self.router_id.as_u32();
                    let dr_reachable = !we_are_dr
                        && iface.dr != 0
                        && established.contains(&iface.dr)
                        && iface.heard.get(&iface.dr).map(|h| h.interface_id).is_some();
                    let describe = (we_are_dr && !established.is_empty()) || dr_reachable;
                    if describe {
                        let (neighbor_interface_id, neighbor_router_id) = if we_are_dr {
                            // The DR describes itself: the network vertex's
                            // neighbor fields are its own (FRR keeps the
                            // self-referential shape, section A.4.3 type 2).
                            (iface.interface_id, self.router_id.as_u32())
                        } else {
                            (
                                iface
                                    .heard
                                    .get(&iface.dr)
                                    .map(|h| h.interface_id)
                                    .unwrap_or(0),
                                iface.dr,
                            )
                        };
                        links.push(lr_ospf::lsa::v3::V3RouterLink {
                            link_type: LINK_TYPE_TRANSIT,
                            metric: iface.cost,
                            interface_id: iface.interface_id,
                            neighbor_interface_id,
                            neighbor_router_id,
                        });
                        transit_reported.insert(iface.interface_id, ());
                    }
                    // section 4.4.3.3: as the DR with at least one Full
                    // adjacency, originate the Network-LSA listing
                    // every fully adjacent router (ourselves included)
                    // with the Options OR'd from the fully adjacent
                    // neighbors' Link-LSAs. Anything else flushes the
                    // instance we may still hold (section 14.1 MaxAge).
                    if we_are_dr && !established.is_empty() {
                        let mut options = OSPF_V3_OPTIONS_DEFAULT;
                        for rid in &established {
                            let Some(h) = iface.heard.get(rid) else {
                                continue;
                            };
                            if let Some(llsa) =
                                router.ospf_area_lsa(area, LS_TYPE_LINK, h.interface_id, *rid)
                            {
                                if let Some(body) = V3LinkLsaBody::decode(&llsa.body) {
                                    options |= body.options;
                                }
                            }
                        }
                        let mut attached = vec![self.router_id.as_u32()];
                        attached.extend_from_slice(&established);
                        let net_lsa_type = if self.extended_lsas {
                            LS_TYPE_E_NETWORK
                        } else {
                            LS_TYPE_NETWORK
                        };
                        let net_seq = lsa_seq_floor(
                            router,
                            area,
                            net_lsa_type,
                            iface.interface_id,
                            self.router_id.as_u32(),
                            iface.net_lsa_seq,
                        );
                        let net_originated = if self.extended_lsas {
                            originate_v3_e_network_lsa(
                                self.router_id.as_u32(),
                                iface.interface_id,
                                options,
                                &attached,
                                net_seq,
                            )
                        } else {
                            originate_v3_network_lsa(
                                self.router_id.as_u32(),
                                iface.interface_id,
                                options,
                                &attached,
                                net_seq,
                            )
                        };
                        match net_originated {
                            Some(lsa) => {
                                iface.net_lsa_seq = Some(lsa.header.ls_sequence_number);
                                iface.net_lsa_active = true;
                                lsas.push(lsa);
                            }
                            None => log_error!(
                                Component::Ospfv3,
                                "ospf3 network-LSA sequence space exhausted on {}",
                                iface.name
                            ),
                        }
                    } else if iface.net_lsa_active {
                        // A former DR flushes the Network-LSA it
                        // originated (section 14.1 MaxAge reflood, the v2
                        // daemon pattern).
                        if let Some(seq) = iface.net_lsa_seq {
                            let flushed = if self.extended_lsas {
                                originate_v3_e_network_lsa(
                                    self.router_id.as_u32(),
                                    iface.interface_id,
                                    OSPF_V3_OPTIONS_DEFAULT,
                                    &[self.router_id.as_u32()],
                                    Some(seq),
                                )
                            } else {
                                originate_v3_network_lsa(
                                    self.router_id.as_u32(),
                                    iface.interface_id,
                                    OSPF_V3_OPTIONS_DEFAULT,
                                    &[self.router_id.as_u32()],
                                    Some(seq),
                                )
                            };
                            if let Some(mut lsa) = flushed {
                                lsa.header.ls_age = lr_ospf::lsdb::MAX_AGE_SECS;
                                lsa.finalize();
                                lsas.push(lsa);
                            }
                        }
                        iface.net_lsa_active = false;
                        iface.net_lsa_seq = None;
                    }
                }
            }
        }
        // RFC 5340 section A.4.3: the router-type byte carries B/E/V/Nt -
        // there is no V6 bit in it. The IPv6 capability rides the
        // 24-bit Options word, and both E (ASBR) and B (ABR) follow
        // the actual router state - FRR `ospf6_router_lsa_originate`
        // sets E from IS_OSPF_ASBR, BIRD from `p->asbr`. Claiming E
        // unconditionally makes peers track a phantom ASBR; omitting
        // it while originating 0x4005s hides every external route
        // (the v2 wire form of this bug was caught by
        // tests/interop/redistribute_bird.sh). A stub area never
        // carries E even while the router redistributes elsewhere:
        // RFC 2328 section 3.6 keeps AS-external routing out of stub areas,
        // and the router's own `ospf_router_lsa_flags` applies the
        // same gate to v2 (FRR clears ROUTER_LSA_EXTERNAL there too).
        // B rides the same word: more than one attached v3 area.
        // A plain router sets no type bits at all (an earlier
        // revision set the V bit here believing it was the V6
        // capability - the value peers read as a virtual-link
        // endpoint, marking the area transit-capable).
        let stub_area = router.ospf_area_type(area).is_some_and(|t| t.is_stub());
        let mut bits = 0u8;
        if router.ospf_is_asbr() && !stub_area {
            bits |= ROUTER_BIT_E;
        }
        if router.ospf_router_lsa_flags(area).border {
            bits |= ROUTER_BIT_B;
        }
        // RFC 9513 section 9: the interface End.X SIDs ride the E-Router-LSA's
        // Router-Link TLV sub-TLVs - the section 9.1 form on p2p links and on
        // the broadcast DR adjacency, the section 9.2 LAN form per Full
        // BDR/DR-Other broadcast neighbor. In extended mode the
        // E-Router-LSA is the topology carrier; in legacy mode
        // (RFC 8362 section 6.2 sparse-mode) a complete E-Router-LSA companion
        // carries them alongside the legacy topology - receivers
        // ignore it for the SPF but the SRv6 database still projects
        // the SIDs.
        let end_x_by_if: BTreeMap<u32, ([u8; 16], u8)> = self
            .interfaces
            .iter()
            .filter_map(|i| i.end_x_sid.map(|sid| (i.interface_id, sid)))
            .collect();
        let lan_end_x_by_if: BTreeMap<u32, LanEndXSpec> = self
            .interfaces
            .iter()
            .filter(|i| i.area == area && i.network_type == OspfNetworkType::Broadcast)
            .filter_map(|i| {
                let established = established_by_if.get(&i.interface_id)?;
                let we_are_dr = i.if_state == IfState::Dr && i.dr == self.router_id.as_u32();
                // section 9.1 covers the DR adjacency: only a non-DR router
                // has one, and only once it is Full (the transit link
                // carrying it is described under the same conditions).
                let dr_sid = (!we_are_dr && i.dr != 0 && established.contains(&i.dr))
                    .then_some(i.end_x_sid)
                    .flatten();
                // section 9.2 covers everyone else we are Full with - the
                // BDR and the DR-Others (as the DR: every neighbor).
                let neighbors: Vec<u32> = established
                    .iter()
                    .copied()
                    .filter(|rid| *rid != i.dr)
                    .collect();
                (dr_sid.is_some() || (i.end_x_lan.is_some() && !neighbors.is_empty())).then_some((
                    i.interface_id,
                    LanEndXSpec {
                        dr_sid,
                        base: i.end_x_lan,
                        neighbors,
                    },
                ))
            })
            .collect();
        let router_lsa_type = if self.extended_lsas {
            LS_TYPE_E_ROUTER
        } else {
            LS_TYPE_ROUTER
        };
        let seq = lsa_seq_floor(
            router,
            area,
            router_lsa_type,
            0,
            self.router_id.as_u32(),
            self.router_lsa_seq.get(&area).copied(),
        );
        let router_originated = if self.extended_lsas {
            originate_v3_e_router_lsa(
                self.router_id.as_u32(),
                bits,
                OSPF_V3_OPTIONS_DEFAULT,
                e_router_links(&links, &end_x_by_if, &lan_end_x_by_if),
                seq,
            )
        } else {
            originate_v3_router_lsa(
                self.router_id.as_u32(),
                bits,
                OSPF_V3_OPTIONS_DEFAULT,
                &links,
                seq,
            )
        };
        match router_originated {
            Some(lsa) => {
                self.router_lsa_seq
                    .insert(area, lsa.header.ls_sequence_number);
                // One Intra-Area-Prefix-LSA attaching every global
                // prefix to our Router-LSA (section 4.4.3.5; skip when the
                // interfaces carry no global addresses). Interfaces
                // reported as transit links are skipped: their
                // prefixes ride the DR's network-referenced
                // Intra-Area-Prefix-LSA instead (section 4.4.3.5 - "prefixes
                // that will be included in the intra-area-prefix-LSA
                // for the link are skipped").
                let mut prefixes: Vec<V3Prefix> = Vec::new();
                for iface in &self.interfaces {
                    if iface.area != area || transit_reported.contains_key(&iface.interface_id) {
                        continue;
                    }
                    for (addr, len) in &iface.prefixes {
                        let mut octets = [0u8; 16];
                        octets.copy_from_slice(&addr.octets());
                        prefixes.push(V3Prefix {
                            prefix_len: *len,
                            options: 0,
                            metric: 0,
                            addr: octets,
                        });
                    }
                }
                if !prefixes.is_empty() {
                    let iap_key = (area, 1u32);
                    let iap_lsa_type = if self.extended_lsas {
                        LS_TYPE_E_INTRA_PREFIX
                    } else {
                        LS_TYPE_INTRA_PREFIX
                    };
                    let iap_seq = lsa_seq_floor(
                        router,
                        area,
                        iap_lsa_type,
                        1,
                        self.router_id.as_u32(),
                        self.iap_lsa_seq.get(&iap_key).copied(),
                    );
                    let iap_originated = if self.extended_lsas {
                        originate_v3_e_intra_area_prefix_lsa(
                            self.router_id.as_u32(),
                            1,
                            LS_TYPE_E_ROUTER,
                            0,
                            self.router_id.as_u32(),
                            e_prefix_tlvs(prefixes),
                            iap_seq,
                        )
                    } else {
                        originate_v3_intra_area_prefix_lsa(
                            self.router_id.as_u32(),
                            1,
                            LS_TYPE_ROUTER,
                            0,
                            self.router_id.as_u32(),
                            prefixes,
                            iap_seq,
                        )
                    };
                    if let Some(iap) = iap_originated {
                        self.iap_lsa_seq
                            .insert(iap_key, iap.header.ls_sequence_number);
                        lsas.push(iap);
                    }
                }
                lsas.push(lsa);
            }
            None => {
                log_error!(
                    Component::Ospfv3,
                    "ospf3 router-LSA sequence space exhausted for area {}",
                    area_label(area)
                );
                return;
            }
        }
        // RFC 9513 section 9 sparse-mode companion: with End.X SIDs configured
        // but extended mode off, the complete E-Router-LSA rides the
        // same LSU as the legacy topology - legacy receivers store and
        // re-flood it (U-bit) without using it for the SPF, and the
        // SRv6 database projects the adjacency SIDs from it.
        if !self.extended_lsas && (!end_x_by_if.is_empty() || !lan_end_x_by_if.is_empty()) {
            let e_seq = lsa_seq_floor(
                router,
                area,
                LS_TYPE_E_ROUTER,
                0,
                self.router_id.as_u32(),
                self.e_router_lsa_seq.get(&area).copied(),
            );
            match originate_v3_e_router_lsa(
                self.router_id.as_u32(),
                bits,
                OSPF_V3_OPTIONS_DEFAULT,
                e_router_links(&links, &end_x_by_if, &lan_end_x_by_if),
                e_seq,
            ) {
                Some(lsa) => {
                    self.e_router_lsa_seq
                        .insert(area, lsa.header.ls_sequence_number);
                    lsas.push(lsa);
                }
                None => log_error!(
                    Component::Ospfv3,
                    "ospf3 E-Router-LSA sequence space exhausted for area {}",
                    area_label(area)
                ),
            }
        }
        // section 4.4.3.5, the DR half: on every broadcast segment where this
        // router is the DR, originate the network-referenced
        // Intra-Area-Prefix-LSA carrying the segment's prefixes - the
        // union of the Link-LSA prefixes of every fully adjacent
        // neighbor (ourselves included), NU/LA-marked prefixes and
        // link-locals excluded, duplicates merged with their options
        // OR'd together. A former DR flushes its instance.
        for iface in &mut self.interfaces {
            if iface.area != area || iface.network_type != OspfNetworkType::Broadcast {
                continue;
            }
            let we_are_dr = iface.if_state == IfState::Dr && iface.dr == self.router_id.as_u32();
            let has_full = self.neighbors.iter().any(|((n_area, _), n)| {
                *n_area == area && n.ifindex == iface.interface_id && n.established
            });
            if we_are_dr && has_full {
                // Dedup keyed (prefix length, address) -> OR'd options
                // (section 4.4.3.5). BTreeMap keeps the wire order stable.
                let mut merged: BTreeMap<(u8, [u8; 16]), u8> = BTreeMap::new();
                let mut collect = |prefixes: &[V3Prefix]| {
                    for p in prefixes {
                        // section A.4.1: NU- and LA-marked prefixes are not
                        // copied; link-locals are never advertised.
                        if p.options & (PREFIX_OPT_NU | PREFIX_OPT_LA) != 0 {
                            continue;
                        }
                        if p.addr[0] == 0xfe && (p.addr[1] & 0xc0) == 0x80 {
                            continue;
                        }
                        merged
                            .entry((p.prefix_len, p.addr))
                            .and_modify(|o| *o |= p.options)
                            .or_insert(p.options);
                    }
                };
                let mut own: Vec<V3Prefix> = Vec::new();
                for (addr, len) in &iface.prefixes {
                    let mut octets = [0u8; 16];
                    octets.copy_from_slice(&addr.octets());
                    own.push(V3Prefix {
                        prefix_len: *len,
                        options: 0,
                        metric: 0,
                        addr: octets,
                    });
                }
                collect(&own);
                for ((n_area, rid), n) in self.neighbors.iter() {
                    if *n_area != area || n.ifindex != iface.interface_id || !n.established {
                        continue;
                    }
                    let Some(h) = iface.heard.get(rid) else {
                        continue;
                    };
                    if let Some(llsa) =
                        router.ospf_area_lsa(area, LS_TYPE_LINK, h.interface_id, *rid)
                    {
                        if let Some(body) = V3LinkLsaBody::decode(&llsa.body) {
                            collect(&body.prefixes);
                        }
                    }
                }
                let prefixes: Vec<V3Prefix> = merged
                    .into_iter()
                    .map(|((prefix_len, addr), options)| V3Prefix {
                        prefix_len,
                        options,
                        metric: 0,
                        addr,
                    })
                    .collect();
                // Network-referenced IAPs use a distinct Link State ID
                // space from the router-referenced one (section 4.4.3.5: "a
                // router may originate several Intra-Area-Prefix-LSAs
                // per area, disambiguated by the Link State ID"). The
                // ifindex with a marker bit keeps per-segment instances
                // apart from the router-referenced LS ID 1.
                let iap_key = (area, iface.interface_id | 1 << 31);
                let iap_lsa_type = if self.extended_lsas {
                    LS_TYPE_E_INTRA_PREFIX
                } else {
                    LS_TYPE_INTRA_PREFIX
                };
                let iap_seq = lsa_seq_floor(
                    router,
                    area,
                    iap_lsa_type,
                    iap_key.1,
                    self.router_id.as_u32(),
                    self.iap_lsa_seq.get(&iap_key).copied(),
                );
                let iap_originated = if self.extended_lsas {
                    originate_v3_e_intra_area_prefix_lsa(
                        self.router_id.as_u32(),
                        iap_key.1,
                        LS_TYPE_E_NETWORK,
                        iface.interface_id,
                        self.router_id.as_u32(),
                        e_prefix_tlvs(prefixes),
                        iap_seq,
                    )
                } else {
                    originate_v3_intra_area_prefix_lsa(
                        self.router_id.as_u32(),
                        iap_key.1,
                        LS_TYPE_NETWORK,
                        iface.interface_id,
                        self.router_id.as_u32(),
                        prefixes,
                        iap_seq,
                    )
                };
                if let Some(iap) = iap_originated {
                    self.iap_lsa_seq
                        .insert(iap_key, iap.header.ls_sequence_number);
                    iface.net_iap_seq = Some(iap.header.ls_sequence_number);
                    iface.net_iap_active = true;
                    lsas.push(iap);
                }
            } else if iface.net_iap_active {
                // No longer the DR (or no Full adjacency left): flush
                // the network-referenced IAP - the new DR advertises
                // the segment's prefixes (section 4.4.3.5).
                if let Some(seq) = iface.net_iap_seq {
                    let flushed = if self.extended_lsas {
                        originate_v3_e_intra_area_prefix_lsa(
                            self.router_id.as_u32(),
                            iface.interface_id | 1 << 31,
                            LS_TYPE_E_NETWORK,
                            iface.interface_id,
                            self.router_id.as_u32(),
                            Vec::new(),
                            Some(seq),
                        )
                    } else {
                        originate_v3_intra_area_prefix_lsa(
                            self.router_id.as_u32(),
                            iface.interface_id | 1 << 31,
                            LS_TYPE_NETWORK,
                            iface.interface_id,
                            self.router_id.as_u32(),
                            Vec::new(),
                            Some(seq),
                        )
                    };
                    if let Some(mut lsa) = flushed {
                        lsa.header.ls_age = lr_ospf::lsdb::MAX_AGE_SECS;
                        lsa.finalize();
                        lsas.push(lsa);
                    }
                }
                iface.net_iap_active = false;
                iface.net_iap_seq = None;
            }
        }
        self.last_orig_ms.insert(area, now_ms);
        // RFC 9513 slice 3: the SRv6 Router Information LSA (sections 2-4,
        // instance ID 0) and the Locator LSA (section 7, all locators, Link
        // State ID 1) ride the same LSU as the topology LSAs, so a
        // locator change refreshes through the normal re-origination
        // and section 14.1 cadences.
        if let Some(s) = &self.srv6 {
            let ri_seq = lsa_seq_floor(
                router,
                area,
                LS_TYPE_V3_ROUTER_INFORMATION,
                0,
                self.router_id.as_u32(),
                self.ri_lsa_seq.get(&area).copied(),
            );
            match originate_v3_srv6_ri_lsa(
                self.router_id.as_u32(),
                s.capabilities,
                &s.algorithms,
                &s.msds,
                ri_seq,
            ) {
                Some(ri) => {
                    self.ri_lsa_seq.insert(area, ri.header.ls_sequence_number);
                    lsas.push(ri);
                }
                None => log_error!(
                    Component::Ospfv3,
                    "ospf3 SRv6 RI-LSA sequence space exhausted for area {}",
                    area_label(area)
                ),
            }
            let loc_seq = lsa_seq_floor(
                router,
                area,
                LS_TYPE_SRV6_LOCATOR,
                1,
                self.router_id.as_u32(),
                self.srv6_lsa_seq.get(&area).copied(),
            );
            match originate_v3_srv6_locator_lsa(self.router_id.as_u32(), 1, &s.locators, loc_seq) {
                Some(loc_lsa) => {
                    self.srv6_lsa_seq
                        .insert(area, loc_lsa.header.ls_sequence_number);
                    lsas.push(loc_lsa);
                }
                None => log_error!(
                    Component::Ospfv3,
                    "ospf3 SRv6 Locator-LSA sequence space exhausted for area {}",
                    area_label(area)
                ),
            }
        }
        let Some(&anchor) = self.anchors.get(&area) else {
            return;
        };
        let packet = lr_ospf::packet::OspfPacket {
            header: lr_ospf::packet::OspfHeader {
                version: lr_ospf::packet::OspfVersion::V3 as u8,
                kind: OspfPacketType::LinkStateUpdate as u8,
                length: 0,
                router_id: self.router_id.as_u32(),
                area_id: area,
                checksum: 0,
                // 0 for the same reason as `v3_reload_lsu`: the anchor
                // feed never reaches the wire - flooding re-encodes
                // per-session with each session's own instance.
                au_type_or_instance: 0,
                auth_data: 0,
            },
            body: OspfBody::LsUpdate(lr_ospf::packet::LsUpdateBody {
                lsa_count: lsas.len() as u32,
                lsas,
            }),
        };
        match OspfCodec::v3().encode_vec(&packet) {
            Ok(bytes) => {
                if let Err(e) = router.feed_input(anchor, &bytes) {
                    log_warn!(Component::Daemon, "ospf3 self-origination feed: {e}");
                }
            }
            Err(e) => log_error!(Component::Ospfv3, "ospf3 self-origination encode: {e}"),
        }
    }
}

/// The multicast destination every v3 packet uses (slice 1 floods and
/// Hellos are multicast-only): ff02::5, AllSPFRouters.
use lr_osroute::ospf_transport::ALL_SPF_ROUTERS_V6 as MULTICAST_ALL_SPF;

/// The cached `LR_OSPF_DEBUG` gate for the wire trace.
fn ospf_debug_enabled() -> bool {
    static ENABLED: std::sync::OnceLock<bool> = std::sync::OnceLock::new();
    *ENABLED.get_or_init(|| std::env::var_os("LR_OSPF_DEBUG").is_some())
}

/// Decode a received OSPFv3 Hello body (section A.3.2). Returns `None` for
/// short, non-v3 or non-Hello packets.
fn parse_hello_body_v3(bytes: &[u8]) -> Option<HelloBody> {
    match OspfCodec::v3().decode_slice(bytes).ok()?? {
        lr_ospf::packet::OspfPacket {
            body: OspfBody::Hello(body),
            ..
        } => Some(body),
        _ => None,
    }
}

/// Parse the fixed 16-byte v3 header for demux:
/// (router-id, area, instance id, length).
fn demux_header(bytes: &[u8]) -> Option<(u32, u32, u8, u16)> {
    if bytes.len() < lr_ospf::packet::OspfHeader::LEN_V3 {
        return None;
    }
    if bytes[0] != 3 {
        return None; // only v3 on the v6 transport
    }
    let len = u16::from_be_bytes([bytes[2], bytes[3]]);
    if bytes.len() < usize::from(len) {
        return None;
    }
    Some((
        u32::from_be_bytes([bytes[4], bytes[5], bytes[6], bytes[7]]),
        u32::from_be_bytes([bytes[8], bytes[9], bytes[10], bytes[11]]),
        // RFC 5340 section A.3.1: byte 14 is the Instance ID; byte 15 is
        // reserved 0.
        bytes[14],
        len,
    ))
}

fn fmt_rid(rid: u32) -> String {
    RouterId::from_u32(rid).to_string()
}

/// The 24-bit Options word (RFC 5340 section A.2) the v3 Hello of an
/// interface in `area` carries, derived from the area's type exactly
/// the way the v2 twin `area_hello_options` derives its Options byte:
/// the E-bit mirrors the area's `ExternalRoutingCapability` (set iff
/// not a stub area - RFC 2328 section 10.5 carried over by RFC 5340's
/// Options word) and the N-bit marks an NSSA (RFC 3101 section 2.1). An
/// area without an `[[ospf.area]]` entry is a normal area - E-bit
/// set. BIRD derives its v3 Hello Options from `oa->options` with
/// the same mask (`hello.c`).
fn v3_area_hello_options(cfg: &DaemonConfig, area: u32) -> u32 {
    let base = OSPF_V3_OPT_V6 | OSPF_V3_OPT_R;
    match cfg
        .ospf_areas
        .iter()
        .find(|spec| spec.id == Some(area))
        .and_then(|spec| spec.kind.as_deref())
    {
        Some("stub") => base,
        Some("nssa") => base | OSPF_V3_OPT_N,
        _ => base | OSPF_V3_OPT_E,
    }
}

/// RFC 5340 Appendix C.3: all routers attached to a link must agree on
/// its HelloInterval and RouterDeadInterval. A mismatch drops the
/// Hello before the neighbor table or the session FSM sees it (the
/// same receive-boundary rule the v2 daemon enforces per RFC 2328
/// section 10.5; FRR ospf6d applies it on v3). The transmitted dead interval
/// is clamped to the u16 wire field, so the comparison clamps the
/// configured value the same way - an interval above 65535 s could
/// never arrive as itself.
fn v3_hello_intervals_match(body: &HelloBody, hello_interval: u16, dead_interval: u32) -> bool {
    body.hello_interval == hello_interval
        && body.dead_interval == dead_interval.min(u32::from(u16::MAX))
}

/// The full receive-side Hello gate for one interface: the intervals
/// (RFC 5340 Appendix C.3) and the area's E/N option bits - RFC 2328
/// section 10.5 carried over by the v3 Options word (RFC 5340 section A.2): two
/// routers that disagree on the area's external capability must not
/// become neighbors, so a mismatch drops the Hello before the
/// neighbor table or the session FSM sees it (BIRD `hello.c` applies
/// the same "area type mismatch" drop on v3).
fn v3_hello_matches_interface(
    body: &HelloBody,
    hello_interval: u16,
    dead_interval: u32,
    area_options: u32,
) -> bool {
    v3_hello_intervals_match(body, hello_interval, dead_interval)
        && (body.options ^ area_options) & (OSPF_V3_OPT_E | OSPF_V3_OPT_N) == 0
}

/// RFC 5340 section A.4.3.3 receive-side checksum gate: verify the IPv6
/// upper-layer checksum of a received packet against the
/// pseudo-header observed on the wire - the source the datagram
/// arrived from plus the destination the kernel's `IPV6_PKTINFO`
/// ancillary data reported.
///
/// An authenticated packet (RFC 7166) carries checksum 0 by section 4.2 - the
/// MAC carries its integrity - and passes without a checksum check
/// (FRR ospf6d gates the same way, `oi->at_data.flags == 0`). A
/// `None` destination (a transport that reported no `IPV6_PKTINFO`)
/// cannot be verified: the packet keeps the remaining receive gates
/// only, the same degradation the LDP hop-limit check takes on
/// platforms where the kernel reports no hop limit. The checksum
/// covers the OSPF length the header declares (`pkt[..ospf_len]`,
/// trailer excluded), matching the codec's framing rule.
fn v3_packet_checksum_gate_ok(
    auth: &OspfV3AuthState,
    pkt: &[u8],
    src: Ipv6Addr,
    dst: Option<Ipv6Addr>,
) -> bool {
    if !matches!(auth, OspfV3AuthState::None) {
        return true;
    }
    let Some(dst) = dst else {
        return true;
    };
    if pkt.len() < lr_ospf::packet::OspfHeader::LEN_V3 {
        return false;
    }
    let ospf_len = u16::from_be_bytes([pkt[2], pkt[3]]) as usize;
    if ospf_len < lr_ospf::packet::OspfHeader::LEN_V3 || ospf_len > pkt.len() {
        return false;
    }
    lr_ospf::origination::v3_packet_checksum_ok(&pkt[..ospf_len], &src.octets(), &dst.octets())
}

// ---------------------------------------------------------------------------
// RFC 7166 OSPFv3 authentication trailer - daemon wiring
// ---------------------------------------------------------------------------

/// Build the v3 auth state from the daemon config (RFC 7166). Returns
/// [`OspfV3AuthState::None`] for `null` (the default), and
/// [`OspfV3AuthState::Crypto`] for `crypto` (alias `md5`,
/// `message-digest`). `simple` is rejected at finalize time when
/// `ospf_version = "v3"` (RFC 5340 section A.3.1 removed the auth_data field
/// from the header, so SimplePassword is not a v3 strategy - see
/// `DaemonConfig::finalize_ospf`).
///
/// The `key_id` (1 byte, RFC 2328 section D.3.1) is widened to the v3 `sa_id`
/// (2 bytes, RFC 7166 section 4.1) - the 0..=255 range fits in a `u16`, and the
/// wire field stays 16 bits so a future configuration surface that takes a full
/// `u16` SA ID does not need to widen the OspfAuthSpec type. The algorithm
/// defaults to HMAC-SHA-256 (RFC 5709 section 2.2 - RFC 7166 section 4.5
/// inherits the same algorithm set); `algorithm = "hmac-sha1"` selects
/// HMAC-SHA-1 for legacy interop.
fn build_ospf_v3_auth(cfg: &DaemonConfig) -> OspfV3AuthState {
    if cfg.ospf_auth.effective_type() != "crypto" {
        return OspfV3AuthState::None;
    }
    let sa_id = u16::from(cfg.ospf_auth.key_id.unwrap_or(1));
    let key = cfg
        .ospf_auth
        .key
        .as_deref()
        .unwrap_or("")
        .as_bytes()
        .to_vec();
    let mut auth = lr_ospf::auth::V3Auth::new(sa_id, key);
    if cfg.ospf_auth.effective_algorithm() == "hmac-sha1" {
        auth = auth.with_sha1();
    }
    OspfV3AuthState::Crypto(Arc::new(Mutex::new(auth)))
}

/// Append the RFC 7166 authentication trailer to an outgoing OSPFv3
/// packet (the send-side counterpart of [`verify_ospf_v3_auth`]).
///
/// `bytes` is the full encoded OSPFv3 packet (header + body) as the
/// codec produced it; `source_v6` is the IPv6 source the packet will
/// be sent from (the interface's link-local). On success the trailer
/// is appended in place and `true` is returned; on failure (the
/// packet is shorter than the 16-byte v3 header, or the auth state
/// is `None`) the packet is left untouched and `false` is returned.
///
/// The OSPF length field at offset 2..4 stays at the body length
/// (RFC 7166 section 4.2: "the OSPFv3 Packet Length field MUST NOT include
/// the length of the Authentication Trailer"); the trailer sits
/// *after* the body in the wire bytes. The header checksum is zeroed
/// before signing (RFC 7166 section 4.2 omits the header checksum from the
/// MAC input when the AT is used).
fn apply_ospf_v3_auth(
    auth: &mut OspfV3AuthState,
    bytes: &mut Vec<u8>,
    source_v6: [u8; 16],
) -> bool {
    match auth {
        OspfV3AuthState::None => false,
        OspfV3AuthState::Crypto(arc) => {
            if bytes.len() < lr_ospf::packet::OspfHeader::LEN_V3 {
                return false;
            }
            let mut ca = arc.lock().unwrap();
            // RFC 7166 section 4.6: the crypto_seq is non-decreasing -
            // advance it on every packet so a receiver's anti-replay
            // window always sees a strictly larger value.
            ca.advance_seq();
            // Zero the OSPFv3 header checksum (offset 12..14) before
            // signing - RFC 7166 section 4.2 omits the header checksum from
            // the MAC input when the AT is used. The codec left it
            // zero on encode (the daemon's finalize_v3_packet call
            // patches the real checksum in for unauthenticated sends),
            // so an authenticated packet skips finalize and the
            // checksum stays zero on the wire too.
            bytes[12] = 0;
            bytes[13] = 0;
            let trailer = ca.sign_trailer_with_source(bytes, &[], source_v6);
            bytes.extend_from_slice(&trailer);
            true
        }
    }
}

/// Verify a received OSPFv3 packet's authentication trailer (RFC 7166
/// section 4.5) and return the authenticated OSPF packet - the bytes the
/// session codec must decode.
///
/// Returns the whole input under the `None` strategy (NullAuth - every
/// packet is accepted, matching RFC 5340's unauthenticated default).
/// Under `Crypto`, returns `None` when the trailer is missing,
/// malformed, the SA ID differs, the MAC mismatch, or the anti-replay
/// check fails; otherwise returns the packet without the trailer.
///
/// `bytes` is the full datagram (OSPFv3 packet + trailer) as the raw
/// socket delivered it; `source_v6` is the IPv6 source address the
/// packet arrived from (the peer's link-local, embedded in Apad per
/// RFC 7166 section 2.3/section 4.5). The OSPF length at offset 2..4 covers the
/// body only - the trailer sits *after* that length, so the split is
/// `bytes[..ospf_len]` (packet) and `bytes[ospf_len..]` (trailer).
/// The returned slice is `bytes[..ospf_len]`: the session's streaming
/// decoder reads its next-frame length from the first bytes it sees,
/// so feeding the trailer would desynchronize the frame boundary.
fn authenticated_ospf_v3_packet<'a>(
    auth: &mut OspfV3AuthState,
    bytes: &'a [u8],
    source_v6: [u8; 16],
) -> Option<&'a [u8]> {
    match auth {
        OspfV3AuthState::None => Some(bytes),
        OspfV3AuthState::Crypto(arc) => {
            if bytes.len() < lr_ospf::packet::OspfHeader::LEN_V3 {
                return None;
            }
            let ospf_len = u16::from_be_bytes([bytes[2], bytes[3]]) as usize;
            if ospf_len < lr_ospf::packet::OspfHeader::LEN_V3 || ospf_len > bytes.len() {
                return None;
            }
            let (packet, trailer) = bytes.split_at(ospf_len);
            let mut ca = arc.lock().unwrap();
            ca.verify_with_source(packet, &[], trailer, source_v6)
                .then_some(packet)
        }
    }
}

#[cfg(test)]
#[path = "daemon_ospf3_tests.rs"]
mod tests;
