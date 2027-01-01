//! OSPF protocol runtime types for the router instance.
//!
//! These types live in a sibling module so [`super::DefaultRouter`] stays
//! readable. Every field is `pub(super)` so the parent module (and its
//! test submodules) can access them without qualification. The `impl`
//! blocks live here too - Rust allows impl blocks for a type in any
//! module within the same crate.

use crate::session::{OspfAreaType, SessionHandle};
use lr_core::addr::{IpAddr, RouterId};
use lr_core::fsm::{Action, StateMachine};
use lr_core::rib::Protocol;
use lr_ospf::external::ExternalMetricType;
use lr_ospf::lsa::{Lsa, LsaTypeV2};
use lr_ospf::lsdb::Lsdb;
use lr_ospf::neighbor::{NeighborEvent, NeighborState, OspfNeighbor};
use lr_ospf::packet::{
    LsAckBody, LsUpdateBody, OspfBody, OspfHeader, OspfPacket, OspfPacketType, OspfVersion,
};
use lr_ospf::retransmit::LinkStateRetransmissionList;

/// OSPF protocol runtime for one adjacency: neighbor FSM + per-session
/// decode state.
///
/// The LSDB is *per area* (shared by every session attached to the same
/// area - LSAs flooded within an area belong to the area, not to the
/// adjacency that happened to deliver them). See [`OspfAreaState`].
///
/// The runtime drives the full RFC 2328 section 10 adjacency lifecycle: Hellos
/// advance the neighbor FSM (Init / 2-Way / ExStart / Exchange / Loading /
/// Full), DBDs negotiate the master/slave role and seed the LS-Request queue
/// (section 10.6 + section 10.7 via `DbExchange`), LS-Requests are satisfied
/// from the area LSDB (section 10.9), LS-Updates flow into the area LSDB
/// through the exchange driver (section 13), and LS-Acks drain the per-neighbor
/// Link State Retransmission List (section 13.7 - see
/// [`LinkStateRetransmissionList`]). [`OspfRuntime::handle_packet`] is the
/// dispatch point; the exchange state is owned by
/// [`lr_ospf::exchange::DbExchange`] so the codec can stream-decode the packet
/// body without holding the LSDB lock.
pub(super) struct OspfRuntime {
    pub(super) router_id: u32,
    pub(super) area_id: u32,
    pub(super) neighbor: OspfNeighbor,
    /// Protocol origin tag used when installing routes.
    pub(super) protocol: Protocol,
    /// Per-session streaming decoder (carryover must never leak between
    /// different peers' transports).
    pub(super) codec: lr_ospf::codec::OspfCodec,
    /// RFC 2328 section 7.2 database synchronization driver: DBD negotiation,
    /// header exchange and LS-Request loading up to Full.
    pub(super) exchange: lr_ospf::exchange::DbExchange,
    /// Interface MTU (kept so the exchange can be rebuilt fresh when a
    /// section 10.4 demotion resets the adjacency).
    pub(super) iface_mtu: u16,
    /// Interface network type (RFC 2328 section 9.4) - drives the section 10.4
    /// adjacency decision.
    pub(super) network_type: crate::session::OspfNetworkType,
    /// This router's own segment identity (section 10.4): the IPv4 interface
    /// address for v2 sessions (section A.3.2 - the Hello DR/BDR wire form),
    /// the Router ID for v3 sessions (RFC 5340 section 4.1.2). `0` = not
    /// supplied - treated as DR-Other.
    pub(super) our_ip: u32,
    /// The neighbor's segment identity (the v2 interface address / the
    /// v3 Router ID).
    pub(super) neighbor_ip: u32,
    /// Elected Designated Router in the segment identity - IP
    /// interface address per section A.3.2 on v2, Router ID on v3 (RFC 5340
    /// section 4.1.2). 0 = none / still Waiting. Pushed by the embedder after
    /// every election round via `DefaultRouter::set_ospf_dr_state`.
    pub(super) dr: u32,
    /// Elected Backup Designated Router (segment identity, as above).
    pub(super) bdr: u32,
    /// Per-neighbor Link State Retransmission List (RFC 2328 section 13.5).
    /// Every LSA we flood to this neighbor is recorded here; the
    /// LS-Acknowledgment handler drains it (section 13.7); the poll loop
    /// retransmits any entry that has waited `RxmtInterval` without
    /// an ack (section 13.6). Without this list a single dropped LS-Update
    /// (or LS-Ack) leaves the two LSDBs permanently out of sync.
    pub(super) retransmit: LinkStateRetransmissionList,
}

/// One configured virtual link (RFC 2328 section 15): a backbone adjacency
/// between two area border routers, riding through `transit_area`.
#[derive(Debug, Clone, Copy)]
pub(super) struct OspfVirtualLink {
    /// The backbone session materialized while the link is up. Its
    /// transport is the embedder's responsibility (tunnel the drained
    /// bytes through the transit area to the peer's virtual session).
    pub(super) session: Option<SessionHandle>,
}

/// Per-area OSPF state shared by every session attached to that area.
pub(super) struct OspfAreaState {
    pub(super) lsdb: Lsdb,
    /// Protocol version the area runs (v2 and v3 cannot mix in one area).
    pub(super) protocol: Protocol,
    /// Area type policy - stub/NSSA gating of LSA flooding and the
    /// border-router default injection (RFC 2328 section 3.6, RFC 3101).
    pub(super) kind: OspfAreaType,
    /// Monotonic counter bumped on every *content* change of a
    /// topology LSA (types 1-5, 7 - RFC 3623 section 3.2 (3); periodic
    /// refreshes, where only age/sequence move, do not bump). Embedders
    /// poll it via [`DefaultRouter::ospf_area_topology_version`] to
    /// terminate graceful-restart helper mode on topology changes.
    pub(super) topology_version: u64,
}

/// Whether an area of type `kind` accepts `lsa` (RFC 2328 section 3.6, RFC
/// 3101): stub and NSSA areas refuse type-5 AS-external and type-4 summary-ASBR
/// LSAs; `no_summary` areas refuse every type-3 summary except the default;
/// type-7 LSAs only exist inside NSSAs. The OSPFv3 shapes of the same classes
/// (0x4005 AS-external, 0x2004 inter-area-router, 0x2003 inter-area-prefix,
/// 0x2007 NSSA-external - RFC 5340 section A.4.5/section A.4.6/section A.4.7)
/// are filtered identically, and so are their RFC 8362 Extended forms (0xC025
/// E-AS-external, 0xA024 E-inter-area-router, 0xA023 E-inter-area-prefix,
/// 0xA027 E-Type-7); v2 and v3 types are distinct 16-bit values so one match
/// covers both.
pub(super) fn ospf_area_accepts(kind: &OspfAreaType, lsa: &Lsa) -> bool {
    match lsa.header.ls_type {
        t if t == LsaTypeV2::AsExternalLsa as u16
            || t == LsaTypeV2::SummaryAsbrLsa as u16
            || t == lr_ospf::lsa::v3::LS_TYPE_AS_EXTERNAL
            || t == lr_ospf::lsa::v3::LS_TYPE_INTER_ROUTER
            || t == lr_ospf::lsa::LS_TYPE_E_AS_EXTERNAL
            || t == lr_ospf::lsa::LS_TYPE_E_INTER_ROUTER =>
        {
            !kind.is_stubby()
        }
        t if t == LsaTypeV2::NssaExternalLsa as u16
            || t == lr_ospf::lsa::v3::LS_TYPE_NSSA
            || t == lr_ospf::lsa::LS_TYPE_E_TYPE_7 =>
        {
            kind.is_nssa()
        }
        t if t == LsaTypeV2::SummaryIpLsa as u16
            || t == lr_ospf::lsa::v3::LS_TYPE_INTER_PREFIX
            || t == lr_ospf::lsa::LS_TYPE_E_INTER_PREFIX =>
        {
            if !kind.no_summary() {
                true
            } else if t == LsaTypeV2::SummaryIpLsa as u16 {
                // v2: the default summary's LS ID is 0.0.0.0.
                lsa.header.link_state_id == 0
            } else if t == lr_ospf::lsa::v3::LS_TYPE_INTER_PREFIX {
                // v3 (RFC 5340 section 4.4.3.4): the LS ID has no addressing
                // semantics - the default is a zero-length prefix in
                // the body.
                lr_ospf::lsa::decode_v3_inter_area_prefix_body(&lsa.body)
                    .is_some_and(|b| b.prefix_len == 0)
            } else {
                // The E-Inter-Area-Prefix form (RFC 8362 section 4.3): the
                // default is the zero-length prefix in the TLV.
                lr_ospf::lsa::EInterAreaPrefixLsaBody::decode(&lsa.body)
                    .is_some_and(|b| b.0.prefix.prefix_len == 0)
            }
        }
        _ => true,
    }
}

/// The Options word the DD packets of a session in an area of type
/// `kind` advertise (RFC 2328 section 10.8: the E-bit is set if and only if
/// the attached area is not a stub area; RFC 3101 section 3.2 keeps the
/// N-bit Hello-only, so an NSSA's DDs differ from a stub area's DDs
/// in nothing). v2 keeps the Opaque-LSA O-bit the Grace-LSA
/// machinery rides (RFC 5250); v3 keeps the V6 and R bits every
/// speaker sets (RFC 5340 section A.2).
pub(super) fn ospf_area_dd_options(v3: bool, kind: &OspfAreaType) -> u32 {
    if v3 {
        let base = lr_ospf::lsa::OSPF_V3_OPT_V6 | lr_ospf::lsa::OSPF_V3_OPT_R;
        if kind.is_stubby() {
            base
        } else {
            base | lr_ospf::lsa::OSPF_V3_OPT_E
        }
    } else {
        let base = u32::from(lr_ospf::lsa::grace::OPTIONS_O_BIT);
        if kind.is_stubby() {
            base
        } else {
            base | 0x02
        }
    }
}

/// Is this LSA a Grace-LSA (RFC 3623 section 2.1 / RFC 5187 section 2.1)? The
/// OSPFv2 form is a type-9 (link-local opaque) LSA with Opaque Type 3 in the LS
/// ID's top octet (RFC 5250 section 3.1); the OSPFv3 form is the dedicated
/// link-scoped LS type 0x000b (LSA function code 11 - no opaque-type packing
/// exists in v3).
pub(super) fn is_grace_lsa(lsa: &Lsa) -> bool {
    lsa.header.ls_type == lr_ospf::lsa::grace::LS_TYPE_GRACE_V3
        || (lsa.header.ls_type == lr_ospf::lsa::grace::grace_lsa_type()
            && (lsa.header.link_state_id >> 24) as u8 == lr_ospf::lsa::grace::OPAQUE_TYPE_GRACE)
}

/// Whether an installed LSA instance is a *content* topology change
/// for graceful-restart purposes (RFC 3623 section 3.2 (3) - "the contents of
/// the LSA have changed; this includes LSAs with no previous instance
/// and the flushing of LSAs, but excludes periodic LSA refreshes").
/// `outcome` is the install result and `prev` the replaced instance
/// (None on `New`). Only topology LSAs count: v2 types 1-5, 7 and the
/// v3 router/network/inter-area/external/NSSA shapes (0x2001-0x2009).
pub(super) fn lsa_topology_changed(
    prev: Option<&Lsa>,
    new: &Lsa,
    outcome: lr_ospf::lsdb::InstallOutcome,
) -> bool {
    use lr_ospf::lsdb::InstallOutcome;
    let is_topology = matches!(
        new.header.ls_type,
        t if t == LsaTypeV2::RouterLsa as u16
            || t == LsaTypeV2::NetworkLsa as u16
            || t == LsaTypeV2::SummaryIpLsa as u16
            || t == LsaTypeV2::SummaryAsbrLsa as u16
            || t == LsaTypeV2::AsExternalLsa as u16
            || t == LsaTypeV2::NssaExternalLsa as u16
            || t == lr_ospf::lsa::v3::LS_TYPE_ROUTER
            || t == lr_ospf::lsa::v3::LS_TYPE_NETWORK
            || t == lr_ospf::lsa::v3::LS_TYPE_INTER_PREFIX
            || t == lr_ospf::lsa::v3::LS_TYPE_INTER_ROUTER
            || t == lr_ospf::lsa::v3::LS_TYPE_AS_EXTERNAL
            || t == lr_ospf::lsa::v3::LS_TYPE_INTRA_PREFIX
            || t == lr_ospf::lsa::LS_TYPE_E_ROUTER
            || t == lr_ospf::lsa::LS_TYPE_E_NETWORK
            || t == lr_ospf::lsa::LS_TYPE_E_INTER_PREFIX
            || t == lr_ospf::lsa::LS_TYPE_E_INTER_ROUTER
            || t == lr_ospf::lsa::LS_TYPE_E_AS_EXTERNAL
            || t == lr_ospf::lsa::LS_TYPE_E_INTRA_PREFIX
    );
    if !is_topology {
        return false;
    }
    match outcome {
        InstallOutcome::New | InstallOutcome::Purged => true,
        // Replaced: a periodic refresh (RFC 2328 section 14.1) bumps the
        // sequence and resets the age with identical body - the
        // contents did not change. Anything else (different body, or
        // an age jump with equal body from a re-originator) did.
        InstallOutcome::Replaced => match prev {
            None => true,
            Some(p) => p.body != new.body || p.header.length != new.header.length,
        },
        InstallOutcome::Ignored => false,
    }
}

/// One entry of an area's computed route table: the metric plus how the route
/// was derived. Inter-area entries remember the advertising border router - ABR
/// summary origination must never re-advertise a route whose only justification
/// is the router's own (possibly stale) summary. External entries (RFC 2328
/// section 16.4) keep the ASBR and metric type so the merged table can apply
/// the section 11 preference order.
#[derive(Debug, Clone, Copy)]
pub(super) struct OspfTableEntry {
    pub(super) metric: u64,
    pub(super) kind: OspfKind,
    /// RFC 8665 section 5 label the route resolves to (SPF-algorithm Prefix-SID
    /// of its originator), when SR reception is enabled and the mapping
    /// is usable. Intra-area and inter-area routes only - external paths
    /// forward to the ASBR / forwarding address, not the originator.
    pub(super) label: Option<u32>,
    /// The resolved first hop toward the label's originator - the
    /// gateway the RFC 8660 encap route points at. Always `Some` when
    /// `label` is.
    pub(super) label_nh: Option<IpAddr>,
    /// The route's own next hop, where the SPF resolved one (OSPFv3
    /// intra-area routes carry their neighbor's link-local; v2 routes
    /// resolve on-link and publish None).
    pub(super) next_hop: Option<IpAddr>,
    /// The 32-bit external route tag (RFC 2328 section A.4.5 bullet h / RFC
    /// 3101 section 2.3 / RFC 5340 section A.4.7 T bit / RFC 8362 section 3.6
    /// External-Prefix sub-TLV 3). `None` for intra-area and inter-area routes
    /// (the LSA carries no tag for those). For external routes the v2 form
    /// always surfaces the LSA's 4-byte tag (zero is well-formed) as
    /// `Some(tag)`; the v3 form surfaces `Some(tag)` when the T bit (or
    /// sub-TLV) is present, `None` otherwise. The OSPF route computation copies
    /// this through to `Route::tag` on the resulting RIB route so the policy
    /// DSL's `ospf.tag` accessor can surface it. The existing `SetTag` policy
    /// action overwrites `Route::tag` - the populate here is the receive-side
    /// input, the policy action is the operator-side override.
    pub(super) route_tag: Option<u32>,
    /// The 32-bit OSPF Router-ID of the router that originated the
    /// LSA this route was computed from (RFC 2328 section A.4 `Advertising
    /// Router` field / RFC 5340 section A.4 the same field on every v3 LSA).
    /// For intra-area stub routes this is the Router-LSA's
    /// advertising router; for intra-area transit routes it is the
    /// Network-LSA's advertising router (the DR); for inter-area
    /// routes it is the summary-LSA's advertising router (the ABR -
    /// the same value as [`OspfKind::Inter::border_router`]); for
    /// external routes it is the AS-external-LSA's advertising
    /// router (the ASBR - the same value as
    /// [`OspfKind::External::asbr`]). The OSPF route computation
    /// copies this through to a private `LrOspfRouterId`
    /// path-attribute tag on the resulting RIB route so the policy
    /// DSL's `ospf.router_id` accessor can surface it (mirrors
    /// BIRD's `ospf_router_id` eattr). `None` only when the
    /// originating LSA's advertising router could not be identified
    /// (a defensive fallback; the LSA header always carries an
    /// `Advertising Router` field per RFC 2328 section A.4, so all
    /// constructed entries populate this).
    pub(super) router_id: Option<u32>,
}

#[derive(Debug, Clone, Copy)]
pub(super) enum OspfKind {
    Intra,
    Inter {
        /// Advertising border router of the summary-LSA.
        border_router: u32,
    },
    External {
        metric_type: ExternalMetricType,
        /// Advertising ASBR of the type-5 LSA.
        asbr: u32,
        /// Forwarding address from the external LSA: the v2 u32 form
        /// (RFC 2328 section A.4.5, 0 = the ASBR) or the v3 global IPv6 form
        /// (RFC 5340 section A.4.7, F bit) - `None` means the ASBR itself.
        forwarding_addr: Option<IpAddr>,
        /// Internal cost to the ASBR - type-2 tie-breaker (section 16.4 (6)).
        internal_cost: u64,
    },
}

/// One OSPF protocol step's output (the router-facing twin of
/// `lr_ospf::exchange::ExchangeStep`).
#[derive(Default)]
pub(super) struct OspfStep {
    pub(super) lsas: Vec<Lsa>,
    pub(super) outbound: Vec<OspfPacket>,
    /// Neighbor-FSM actions captured while dispatching the packet (the
    /// `handle_packet` Hello/DbDesc paths and the exchange driver both
    /// step the FSM). The router instance translates
    /// `Action::EmitEvent(Event::PeerState
    /// Change { .. })` into `RouterEvent::PeerStateChange { .. }` (and
    /// the `Event::Log(..)` actions into `RouterEvent::Log(..)`) so
    /// OSPF neighbor transitions are observable to the embedder - the
    /// same surface BGP sessions already have.
    pub(super) actions: Vec<Action>,
}

/// Build one LS-Update packet for an area. `instance_id` is the
/// sending session's RFC 5340 section A.3.1 Instance ID (0 under v2 - the
/// same header slot is the auth AuType there).
pub(super) fn ospf_ls_update(
    protocol: Protocol,
    router_id: u32,
    area_id: u32,
    instance_id: u8,
    lsas: Vec<Lsa>,
) -> OspfPacket {
    OspfPacket {
        header: OspfHeader {
            version: if protocol == Protocol::Ospfv3 {
                OspfVersion::V3 as u8
            } else {
                OspfVersion::V2 as u8
            },
            kind: OspfPacketType::LinkStateUpdate as u8,
            length: 0,
            router_id,
            area_id,
            checksum: 0,
            au_type_or_instance: if protocol == Protocol::Ospfv3 {
                u16::from(instance_id)
            } else {
                0
            },
            auth_data: 0,
        },
        body: OspfBody::LsUpdate(LsUpdateBody {
            lsa_count: lsas.len() as u32,
            lsas,
        }),
    }
}

/// Build one LS-Acknowledgment packet for an area (RFC 2328 section A.3.6).
/// Used by the runtime to encode direct acks the exchange driver
/// generates (section 13.7) and by tests to forge inbound acks from peers.
#[cfg(test)]
pub(super) fn ospf_ls_ack(
    protocol: Protocol,
    router_id: u32,
    area_id: u32,
    headers: Vec<lr_ospf::lsa::LsaHeader>,
) -> OspfPacket {
    OspfPacket {
        header: OspfHeader {
            version: if protocol == Protocol::Ospfv3 {
                OspfVersion::V3 as u8
            } else {
                OspfVersion::V2 as u8
            },
            kind: OspfPacketType::LinkStateAck as u8,
            length: 0,
            router_id,
            area_id,
            checksum: 0,
            au_type_or_instance: 0,
            auth_data: 0,
        },
        body: OspfBody::LsAck(LsAckBody {
            lsa_headers: headers,
        }),
    }
}

impl OspfTableEntry {
    pub(super) fn intra(metric: u64, next_hop: Option<IpAddr>) -> Self {
        Self {
            metric,
            kind: OspfKind::Intra,
            label: None,
            label_nh: None,
            next_hop,
            // Intra-area routes carry no LSA tag (the router-LSA /
            // network-LSA bodies have no tag field). `None` here
            // means `defined(ospf.tag)` is false on the resulting
            // RIB route, mirroring BIRD's eattr absence on
            // intra-area routes.
            route_tag: None,
            // `with_router_id` populates the originating LSA's
            // advertising router after construction (the value
            // comes from the SpfRoute that drove the intra-area
            // entry - the Router-LSA / Network-LSA's advertising
            // router). `None` here is the safe default the
            // constructors in `ospf_recompute` overwrite via
            // `with_router_id`.
            router_id: None,
        }
    }

    /// An OSPFv3 intra-area entry carrying its resolved link-local next
    /// hop (RFC 5340 section 16.1 v3 form).
    pub(super) fn intra_v3(metric: u64, next_hop: Option<IpAddr>) -> Self {
        Self {
            metric,
            kind: OspfKind::Intra,
            label: None,
            label_nh: None,
            next_hop,
            route_tag: None,
            router_id: None,
        }
    }

    /// An inter-area entry (RFC 2328 section 16.2) carrying the first hop
    /// toward the border router that advertised the winning summary-LSA
    /// -- the ECMP set's first hop from the section 16.1 tree (the same shape
    /// the intra-area constructor takes). `None` when the LSDB's Link
    /// Data resolved no gateway; the Loc-RIB then installs the prefix
    /// blackhole-style.
    pub(super) fn inter(metric: u64, border_router: Option<u32>, next_hop: Option<IpAddr>) -> Self {
        Self {
            metric,
            kind: OspfKind::Inter {
                border_router: border_router.unwrap_or(0),
            },
            label: None,
            label_nh: None,
            next_hop,
            // Inter-area routes carry no LSA tag (the summary-LSA
            // body has no tag field). `None` here means
            // `defined(ospf.tag)` is false on the resulting RIB
            // route, mirroring BIRD's eattr absence on inter-area
            // routes.
            route_tag: None,
            // `with_router_id` populates the summary-LSA's
            // advertising router (the ABR - the same value as
            // `OspfKind::Inter::border_router`). `None` here is
            // the safe default `ospf_recompute` overwrites via
            // `with_router_id`.
            router_id: None,
        }
    }

    pub(super) fn external(
        metric: u64,
        metric_type: ExternalMetricType,
        asbr: u32,
        forwarding_addr: Option<IpAddr>,
        internal_cost: u64,
        next_hop: Option<IpAddr>,
    ) -> Self {
        Self {
            metric,
            kind: OspfKind::External {
                metric_type,
                asbr,
                forwarding_addr,
                internal_cost,
            },
            label: None,
            label_nh: None,
            next_hop,
            // The `external` constructor is the legacy shape that
            // predates the route-tag plumbing - the LSA tag is
            // surfaced through `with_route_tag` after construction
            // (the v2 form's tag is always present, the v3 form's
            // tag is `Option<u32>`). `None` here is the safe
            // default the constructors the v2 / v3 paths in
            // `ospf_recompute` overwrite via `with_route_tag`.
            route_tag: None,
            // The AS-external-LSA's advertising router IS the ASBR
            // - the same value `OspfKind::External::asbr` already
            // holds. `with_router_id` populates it after
            // construction (the same shape `with_route_tag` uses);
            // `None` here is the safe default `ospf_recompute`
            // overwrites via `with_router_id`.
            router_id: None,
        }
    }

    /// Builder-style setter for the external route tag (RFC 2328 section A.4.5
    /// bullet h / RFC 3101 section 2.3 / RFC 5340 section A.4.7 T bit / RFC
    /// 8362 section 3.6 External-Prefix sub-TLV 3). The OSPF route computation
    /// calls this on external entries constructed via [`Self::external`] to
    /// surface the LSA's tag through to `Route::tag` on the resulting RIB
    /// route. `Some(tag)` for the v2 form (the LSA always carries a 4-byte tag
    /// -- zero is well-formed); `Some(tag)` or `None` for the v3 form depending
    /// on the T bit / sub-TLV presence. Intra-area and inter-area entries never
    /// call this - they keep the constructor's `None` default.
    pub(super) fn with_route_tag(mut self, route_tag: Option<u32>) -> Self {
        self.route_tag = route_tag;
        self
    }

    /// Builder-style setter for the OSPF originating LSA's
    /// advertising router (RFC 2328 section A.4 `Advertising Router`
    /// field / RFC 5340 section A.4 the same field on every v3 LSA). The
    /// OSPF route computation calls this on entries constructed
    /// via [`Self::intra`], [`Self::intra_v3`], [`Self::inter`] or
    /// [`Self::external`] to surface the originating LSA's
    /// advertising router through to a private `LrOspfRouterId`
    /// path-attribute tag on the resulting RIB route (the value the
    /// policy DSL's `ospf.router_id` accessor surfaces). `Some(id)`
    /// whenever the entry's LSA carries an advertising router (the
    /// LSA header always carries the field per RFC 2328 section A.4 - the
    /// OSPF route computation populates it for all routes);
    /// `None` is a defensive fallback for synthetic test entries
    /// that bypass the LSA path.
    pub(super) fn with_router_id(mut self, router_id: Option<u32>) -> Self {
        self.router_id = router_id;
        self
    }

    pub(super) fn is_intra(&self) -> bool {
        matches!(self.kind, OspfKind::Intra)
    }

    /// Whether this entry is an inter-area route advertised by
    /// `router_id` (the router's own summary - never a summary source).
    pub(super) fn is_own_inter(&self, router_id: u32) -> bool {
        matches!(self.kind, OspfKind::Inter { border_router } if border_router == router_id)
    }

    /// section 16.2/section 16.4 preference order for identical prefixes:
    /// intra-area beats inter-area beats type-1 external beats type-2 external
    /// (RFC 2328 section 11); within one class the lower metric wins, and
    /// type-2 externals additionally compare the internal cost to the ASBR
    /// (section 16.4 (6)) before falling back to a deterministic tie-break.
    pub(super) fn beats(&self, prev: &Self) -> bool {
        match (self.kind, prev.kind) {
            (OspfKind::Intra, OspfKind::Intra) => self.metric < prev.metric,
            (OspfKind::Intra, _) => true,
            (_, OspfKind::Intra) => false,
            (OspfKind::Inter { .. }, OspfKind::Inter { .. }) => self.metric < prev.metric,
            (OspfKind::Inter { .. }, _) => true,
            (_, OspfKind::Inter { .. }) => false,
            (
                OspfKind::External {
                    metric_type: t_self,
                    internal_cost: c_self,
                    asbr: a_self,
                    ..
                },
                OspfKind::External {
                    metric_type: t_prev,
                    internal_cost: c_prev,
                    asbr: a_prev,
                    ..
                },
            ) => {
                if t_self != t_prev {
                    // Type 1 always beats type 2 (section 16.4 (6)).
                    return t_self < t_prev;
                }
                if self.metric != prev.metric {
                    return self.metric < prev.metric;
                }
                if t_self == ExternalMetricType::Type2 && c_self != c_prev {
                    return c_self < c_prev;
                }
                a_self < a_prev
            }
        }
    }

    /// The across-area merge comparator: `beats` first, then the one
    /// RFC 2328 rule that needs both candidates' area IDs - section 16.4.1's
    /// external-leg preference. When the same ASBR resolves through
    /// two areas at fully equal candidate cost, the entry associated
    /// with the **largest** area ID wins ("when there are multiple
    /// least cost routing table entries the entry whose associated
    /// area has the largest OSPF Area ID is chosen", with
    /// RFC1583Compatibility disabled - the RFC 2328 default). The
    /// distinction is not cosmetic: at an ABR whose backbone leg runs
    /// through a type-4 summary it originated itself, the self-leg
    /// resolves no first hop, while the larger non-backbone area's
    /// intra-area leg carries the ASBR's real next hop.
    pub(super) fn beats_across_areas(&self, self_area: u32, prev: &Self, prev_area: u32) -> bool {
        if entry_tie(&self.kind, &prev.kind) {
            return self_area > prev_area;
        }
        self.beats(prev)
    }
}

/// Whether two route kinds tie on every candidate-cost field (the
/// section 16.4 (6) order: metric type, metric, type-2 internal cost, ASBR)
/// so the section 16.4.1 area preference decides.
fn entry_tie(a: &OspfKind, b: &OspfKind) -> bool {
    match (a, b) {
        (
            OspfKind::External {
                metric_type: t_a,
                internal_cost: c_a,
                asbr: r_a,
                ..
            },
            OspfKind::External {
                metric_type: t_b,
                internal_cost: c_b,
                asbr: r_b,
                ..
            },
        ) => t_a == t_b && c_a == c_b && r_a == r_b,
        _ => false,
    }
}

impl OspfRuntime {
    /// Construct one OSPF runtime from a `SessionConfig`'s OSPF fields.
    ///
    /// The parameter list grew beyond clippy's default threshold once
    /// `rxmt_interval_ms` joined it (8 args vs the default 7). A struct
    /// parameter is the cleaner shape, but every call site already
    /// destructures a `SessionConfig` into the field set, so the
    /// positional form keeps the construction site readable; the
    /// `too_many_arguments` lint is suppressed here deliberately.
    #[allow(clippy::too_many_arguments)]
    pub(super) fn new(
        router_id: u32,
        area_id: u32,
        v3: bool,
        iface_mtu: u16,
        network_type: crate::session::OspfNetworkType,
        our_ip: Option<u32>,
        neighbor_ip: Option<u32>,
        rxmt_interval_ms: u64,
        area_type: OspfAreaType,
        instance_id: u8,
    ) -> Self {
        Self {
            router_id,
            area_id,
            // The neighbour's Router-ID is unknown until the first
            // Hello names it (`handle_packet` learns it from the
            // packet header). Zero is the honest placeholder: the
            // inspection view skips a session that has neither
            // heard a peer nor been configured with one, and the
            // FSM's emitted events label a pre-Hello reset with an
            // unknown peer instead of this router's own ID.
            neighbor: OspfNeighbor::new(RouterId::from_u32(0)),
            protocol: if v3 {
                Protocol::Ospfv3
            } else {
                Protocol::Ospfv2
            },
            codec: if v3 {
                lr_ospf::codec::OspfCodec::v3()
            } else {
                lr_ospf::codec::OspfCodec::v2()
            },
            exchange: lr_ospf::exchange::DbExchange::with_version(
                router_id,
                area_id,
                iface_mtu,
                if v3 {
                    lr_ospf::packet::OspfVersion::V3
                } else {
                    lr_ospf::packet::OspfVersion::V2
                },
            )
            .with_rxmt_interval(rxmt_interval_ms)
            // RFC 5340 section A.3.1: the v3 session's packets carry the
            // configured Instance ID in header byte 14 (0 for v2 -
            // the slot is the auth AuType there).
            .with_instance_id(instance_id)
            // RFC 2328 section 10.8: the DD E-bit is set if and only if the
            // attached area is not a stub area - stub and NSSA areas
            // alike refuse type-5 flooding, so both clear it. The
            // N-bit never rides a DD packet (RFC 3101 section 3.2 reserves
            // it for Hellos).
            .with_options(ospf_area_dd_options(v3, &area_type)),
            iface_mtu,
            network_type,
            our_ip: our_ip.unwrap_or(0),
            neighbor_ip: neighbor_ip.unwrap_or(0),
            dr: 0,
            bdr: 0,
            retransmit: LinkStateRetransmissionList::new(),
        }
    }

    /// RFC 2328 section 10.4 - whether we should become adjacent with this
    /// bidirectional neighbor. Point-to-point (and Point-to-MultiPoint /
    /// virtual) links always become adjacent; broadcast/NBMA segments
    /// require one side to be the elected DR or BDR. While the segment
    /// has not elected a DR (interface Waiting, section 9.4) no adjacency
    /// forms - mirroring BIRD's `can_do_adj`. The comparison runs on
    /// the segment identity: IP interface addresses on v2 (section A.3.2),
    /// Router IDs on v3 (RFC 5340 section 4.1.2) - the embedder supplies them
    /// through the session config and `set_ospf_dr_state`.
    pub(super) fn adjacency_viable(&self) -> bool {
        match self.network_type {
            crate::session::OspfNetworkType::PointToPoint => true,
            crate::session::OspfNetworkType::Broadcast => {
                if self.dr == 0 && self.bdr == 0 {
                    return false; // Waiting, or nothing elected yet
                }
                // The router itself is the DR/BDR...
                (self.our_ip != 0 && (self.our_ip == self.dr || self.our_ip == self.bdr))
                    // ...or the neighboring router is.
                    || (self.neighbor_ip != 0 && (self.neighbor_ip == self.dr || self.neighbor_ip == self.bdr))
            }
        }
    }

    /// Feed one decoded OSPF packet. Hellos advance the neighbor FSM
    /// and start the DBD exchange on adjacency; DBDs, LS-Requests,
    /// LS-Updates and LS-Acks drive the RFC 2328 section 7.2 synchronization.
    pub(super) fn handle_packet(
        &mut self,
        pkt: &OspfPacket,
        lsdb: &lr_ospf::lsdb::Lsdb,
        now_ms: u64,
    ) -> OspfStep {
        match &pkt.body {
            OspfBody::Hello(h) => {
                // The Hello's originating Router-ID names the peer
                // (section A.3.2: the packet header carries the sender's
                // Router-ID). Learn it on every Hello - the first
                // one names the neighbour, a later one catches a
                // session restarted with a new ID (the FSM restarts
                // through the inactivity path either way).
                self.neighbor.router_id = RouterId::from_u32(pkt.header.router_id);

                // RFC 2328 section 10.5: a Hello whose neighbour list omits us
                // fires `1-WayReceived` and the processing of the
                // packet stops. section 10.2: a neighbour at 2-Way or
                // greater demotes to Init, and the link state
                // retransmission list, the database summary list
                // and the link state request list are cleared. The
                // demotion must not be swallowed: keeping the stale
                // 2-Way-or-greater state while the peer silently dropped
                // us from its Hellos would leave the adjacency and every
                // LSA derived from it believing a neighbour that had long
                // demoted us.
                if !h.neighbors.contains(&self.router_id)
                    && self.neighbor.state >= NeighborState::TwoWay
                {
                    let mut step = OspfStep::default();
                    step.actions
                        .extend(self.neighbor.step(NeighborEvent::OneWay));
                    // The exchange driver owns the database summary
                    // cursor and the link state request queue; `abandon`
                    // clears them and drops the started flag, so a later
                    // 2-Way -> ExStart transition emits a fresh initial
                    // DBD (section 10.3) instead of resuming the abandoned
                    // exchange.
                    self.exchange.abandon();
                    // The retransmission list is the session's - the
                    // FSM cannot reach it, so the driver clears it here
                    // (section 10.2 `1-WayReceived` action).
                    self.retransmit.clear();
                    return step;
                }

                // If our router-id appears in the neighbor list, the remote
                // side has seen us -> 2-Way eligibility.
                let seen_us = h.neighbors.contains(&self.router_id);
                if !seen_us && self.neighbor.state != NeighborState::Down {
                    // Init + Hello that omits us: section 10.2 keeps Init
                    // (no state change, no lists to clear - the
                    // exchange has not started at Init).
                    return OspfStep::default();
                }
                let hello = || NeighborEvent::HelloSeen {
                    dr: h.dr,
                    bdr: h.bdr,
                    priority: h.priority,
                };
                let mut step = OspfStep::default();
                step.actions.extend(self.neighbor.step(hello()));
                // section 10.2 fires two events for one Hello that lists us:
                // HelloReceived (a Down -> Init move here, or the
                // restart of the inactivity timer), then
                // 2-WayReceived - "the router seeing itself in the
                // neighbor's Hello packet". A first Hello that
                // already lists us must reach 2-Way in this packet;
                // holding the move for the next HelloInterval cost
                // every cold adjacency one HelloInterval of bring-up
                // (BIRD drives INM_HELLOREC then INM_2WAYREC from the
                // same packet; FRR's NSM schedules NSM_HelloReceived
                // and NSM_TwoWayReceived from the same packet).
                if seen_us && self.neighbor.state == NeighborState::Init {
                    step.actions.extend(self.neighbor.step(hello()));
                }
                // section 10.2: 2-Way + adjacency decision -> ExStart. The
                // decision is section 10.4: ptp always adjoints; broadcast
                // segments require the DR/BDR relationship.
                if self.neighbor.state == NeighborState::TwoWay {
                    let proceed = self.adjacency_viable();
                    step.actions
                        .extend(self.neighbor.step(NeighborEvent::AdjOk { proceed }));
                }
                // Entering ExStart emits the initial DBD (section 10.3); after
                // a sequence-mismatch restart the exchange driver
                // already queued a fresh one.
                if self.neighbor.state == NeighborState::ExStart && !self.exchange.started() {
                    let seq = now_ms as u32 ^ self.router_id | 1;
                    step.outbound
                        .push(self.exchange.initial_db_desc(seq, now_ms));
                }
                step
            }
            OspfBody::DbDesc(d) => {
                let mut step = OspfStep::default();
                // A DBD proves the neighbor sees us: RFC 2328 section 10.6
                // (via BIRD's INM_2WAYREC) advances Init/2-Way to
                // ExStart before the exchange runs - the peer may have
                // completed 2-Way detection on its side first.
                if self.neighbor.state == NeighborState::Init {
                    step.actions
                        .extend(self.neighbor.step(NeighborEvent::HelloSeen {
                            dr: 0,
                            bdr: 0,
                            priority: 1,
                        }));
                }
                if self.neighbor.state == NeighborState::TwoWay {
                    let proceed = self.adjacency_viable();
                    step.actions
                        .extend(self.neighbor.step(NeighborEvent::AdjOk { proceed }));
                }
                // section 10.6: Database Description packets carry exchange
                // state only from ExStart on. A neighbor that never
                // made it past 2-Way (the section 10.4 gate is closed - on a
                // broadcast segment before the segment elected its
                // DR/BDR, section 9.4) must NOT start the exchange on a
                // peer's behalf: the peer may already be the elected
                // DR and eager to exchange (FRR fires its initial DBD
                // the moment it sees us bidirectional), and absorbing
                // it here leaves the exchange half-negotiated with no
                // one to drive it to Full. The adjacency re-opens
                // through set_ospf_dr_state (section 9.4 step 7) or the next
                // Hello, both of which emit the initial DBD. The FSM
                // actions captured above still surface to the embedder
                // (a `PeerStateChange` to `2-Way` is observable even
                // when the exchange driver has not taken over yet).
                if self.neighbor.state < NeighborState::ExStart {
                    return step;
                }
                let mut exchange = self.exchange.on_db_desc(
                    d,
                    pkt.header.router_id,
                    lsdb,
                    &mut self.neighbor,
                    now_ms,
                );
                // RFC 2328 section 13.3 step 1(d): every LSA the driver
                // transmitted as a reliable flood - the Exchange-phase
                // newer-instance answer - waits for this neighbor's
                // LS-Acknowledgment on the retransmission list, so a
                // dropped LS-Update (or dropped LS-Ack) retransmits at
                // `RxmtInterval` (section 13.6). The driver separates the two
                // LS-Update classes for us: LS-Request replies it
                // keeps off the list, exactly as section 10.7 demands.
                for lsa in exchange.flooded.drain(..) {
                    self.retransmit.record_flood(lsa, now_ms);
                }
                let mut exchange_step: OspfStep = exchange.into();
                // Prepend the actions captured above (HelloSeen / AdjOk
                // transitions) so the embedder sees them in the order
                // they were generated.
                exchange_step.actions.splice(0..0, step.actions);
                exchange_step
            }
            OspfBody::LsRequest(r) => self
                .exchange
                .on_ls_request(r, lsdb, &mut self.neighbor, now_ms)
                .into(),
            OspfBody::LsUpdate(u) => {
                // The exchange driver acks and tracks the request queue;
                // the LSAs flow to the area LSDB via the returned step.
                // The MinLSArrival receive gate (RFC 2328 section 13
                // step (5)(a)) runs inside the driver against this LSDB,
                // so a flapping originator's rapid re-instances are
                // discarded before they can reach install, flood or SPF.
                self.exchange
                    .on_ls_update(&u.lsas, lsdb, &mut self.neighbor, now_ms)
                    .into()
            }
            OspfBody::LsAck(ack) => self.on_ls_ack(ack),
            _ => OspfStep::default(),
        }
    }

    /// Process one LS-Acknowledgment packet (RFC 2328 section 13.7). For every
    /// LSA header the neighbor acknowledged, the entry for the same
    /// instance is removed from this neighbor's
    /// [`LinkStateRetransmissionList`]. Returns an `OspfStep` whose
    /// `actions` may carry one [`Action::EmitEvent`] log entry when a
    /// header did not clear an entry (section 13.7's "questionable
    /// acknowledgment" - either a stray ack for an LSA we never
    /// flooded, or an ack naming a different instance than the one
    /// pending; the log line lets the operator correlate the event
    /// with a possible session de-sync).
    ///
    /// The flood path is no longer fire-and-forget once this handler
    /// runs: the retransmit list is what stops the poll loop from
    /// re-flooding the same LSA every `RxmtInterval`. Without this
    /// drain, every flooded LSA would retransmit forever.
    fn on_ls_ack(&mut self, ack: &LsAckBody) -> OspfStep {
        let removed = self.retransmit.apply_acks(&ack.lsa_headers);
        let mut step = OspfStep::default();
        if removed != ack.lsa_headers.len() {
            // section 13.7: an ack that names no pending entry, or names a
            // different instance than the one pending, is questionable
            // but harmless - the neighbor may be re-acking a duplicate
            // while the instance we owe it is still unacknowledged.
            // Surface as a Log action so the embedder can correlate it
            // with a neighbor down event without a noisy dedicated
            // channel.
            step.actions.push(Action::EmitEvent(
                lr_core::event::Event::Log(format!(
                    "OSPF neighbor {} LS-Ack carried {} header(s), {} named no pending instance (questionable ack, retransmission continues)",
                    self.router_id,
                    ack.lsa_headers.len(),
                    ack.lsa_headers.len() - removed,
                )),
            ));
        }
        step
    }
}

impl From<lr_ospf::exchange::ExchangeStep> for OspfStep {
    fn from(step: lr_ospf::exchange::ExchangeStep) -> Self {
        Self {
            lsas: step.lsas,
            outbound: step.outbound,
            actions: step.actions,
        }
    }
}
