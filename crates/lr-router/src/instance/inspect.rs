//! Read-only operational snapshots of the protocol runtimes.
//!
//! The `show` command family in `lr-daemon` needs the live OSPF and
//! Babel state (neighbour FSM, per-neighbour routes, the area LSDB).
//! Those fields are `pub(super)` because they are owned by the router's
//! event loop; this module is the narrow public projection an embedder
//! or a management surface may read without taking a snapshot of the
//! whole router.
//!
//! Every method returns owned data. The caller keeps its own lock
//! discipline: the router's `RwLock` is held for the walk only, exactly
//! like [`DefaultRouter::session_summaries`](super::DefaultRouter::session_summaries).

use lr_babel::PeerRoute;
use lr_core::addr::{IpAddr, Prefix};
use lr_core::rib::Protocol;
use lr_ospf::neighbor::NeighborState;

use crate::session::SessionHandle;

use super::{DefaultRouter, SessionState};

/// One OSPF adjacency as the router sees it.
///
/// This is the FSM view: state, neighbour Router-ID, priority and the
/// elected DR/BDR. The daemon-side interface name is joined by the
/// management surface from its own interface snapshot, because the
/// router only owns the adjacency, not the kernel link.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct OspfNeighborInfo {
    /// Session handle carrying this adjacency.
    pub session: SessionHandle,
    /// OSPF area ID (dotted-decimal on the wire, integer here).
    pub area_id: u32,
    /// Protocol variant (`Ospfv2` or `Ospfv3`).
    pub protocol: Protocol,
    /// Neighbour Router-ID.
    pub router_id: u32,
    /// Neighbour identity on the segment (v2 interface address / v3
    /// Router-ID, RFC 2328 section A.3.2 and RFC 5340 section 4.1.2).
    pub neighbor_ip: u32,
    /// This router's identity on the segment.
    pub our_ip: u32,
    /// Neighbour FSM state (RFC 2328 section 10.1).
    pub state: NeighborState,
    /// Neighbour Router Priority (RFC 2328 section A.3.2).
    pub priority: u8,
    /// Designated Router elected on the segment.
    pub dr: u32,
    /// Backup Designated Router elected on the segment.
    pub bdr: u32,
}

/// One Babel neighbour, keyed by the source address of its datagrams.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BabelNeighborInfo {
    /// Session (one Babel session per interface).
    pub session: SessionHandle,
    /// Neighbour source address.
    pub address: IpAddr,
    /// Babel Router-ID
    /// ([RFC 8966 section 4.3](https://www.rfc-editor.org/rfc/rfc8966#section-4.3)).
    pub router_id: [u8; 8],
    /// 16-bit Hello history (recent first).
    pub hello_map: u16,
    /// Hello history window size.
    pub hello_cnt: u8,
    /// Reception cost advertised from the Hello history.
    pub rxcost: u32,
    /// Transmission cost learned from the neighbour's IHUs.
    pub txcost: u32,
    /// Last Hello received (ms on the router clock).
    pub last_hello_ms: u64,
    /// Last IHU received (ms on the router clock).
    pub last_ihu_ms: u64,
    /// Smoothed round-trip time, when BABEL-RTT produced a sample.
    pub rtt_us: Option<u32>,
    /// Whether a Hello or IHU has arrived from this source.
    pub announced: bool,
    /// Next hop advertised for IPv4 destinations, when known.
    pub next_hop_v4: Option<IpAddr>,
    /// Next hop advertised for IPv6 destinations, when known.
    pub next_hop_v6: Option<IpAddr>,
}

/// One route in a Babel interface's per-neighbour cache.
///
/// This is the protocol table, not the Loc-RIB: a destination may have
/// one entry per advertising neighbour, exactly like BIRD's
/// `babel_route` list.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BabelRouteInfo {
    /// Session (interface) that learned the route.
    pub session: SessionHandle,
    /// Destination prefix.
    pub destination: Prefix,
    /// Source-specific prefix, when the route is source-specific.
    pub source: Option<Prefix>,
    /// Advertising router's Babel Router-ID.
    pub router_id: [u8; 8],
    /// Neighbour that sent the Update.
    pub neighbor: IpAddr,
    /// Update sequence number.
    pub seqno: u16,
    /// Metric advertised by the origin.
    pub advertised_metric: u32,
    /// Metric after adding this interface's link cost.
    pub metric: u32,
    /// Next hop to use for the destination.
    pub next_hop: IpAddr,
    /// Whether the route passed the feasibility condition.
    pub feasible: bool,
    /// Update interval advertised by the origin, in centiseconds.
    pub interval_cs: u16,
}

impl DefaultRouter {
    /// The OSPF Router-ID, when any OSPFv2/v3 area is attached.
    pub fn ospf_router_id(&self) -> Option<u32> {
        self.ospf_router_id
    }

    /// The protocol version an OSPF area runs (`Ospfv2` / `Ospfv3`).
    pub fn ospf_area_protocol(&self, area_id: u32) -> Option<Protocol> {
        self.ospf_areas.get(&area_id).map(|area| area.protocol)
    }

    /// Number of LSAs in one area's LSDB.
    pub fn ospf_area_lsa_count(&self, area_id: u32) -> Option<usize> {
        self.ospf_areas.get(&area_id).map(|area| area.lsdb.len())
    }

    /// Snapshot one area's LSDB. The returned LSAs are owned clones, so
    /// the caller can walk them after the router lock is released -
    /// the `show ospf lsadb` / `topology` / `state` renderers run SPF
    /// on the snapshot.
    pub fn ospf_area_lsas(&self, area_id: u32) -> Vec<lr_ospf::lsa::Lsa> {
        self.ospf_areas
            .get(&area_id)
            .map(|area| {
                area.lsdb
                    .iter()
                    .map(|(_, entry)| entry.lsa.clone())
                    .collect()
            })
            .unwrap_or_default()
    }

    /// Every OSPF adjacency, ordered by session handle.
    pub fn ospf_neighbor_infos(&self) -> Vec<OspfNeighborInfo> {
        let mut out = Vec::new();
        for (handle, state) in &self.sessions {
            let SessionState::Ospf { runtime, .. } = state else {
                continue;
            };
            // A freshly attached session starts with a placeholder
            // neighbour (Down, no segment identity) until the first
            // Hello names a peer. It is not an adjacency an operator
            // configured or heard; skip it so `show ospf neighbors`
            // does not invent a 0.0.0.0 peer.
            if runtime.neighbor.state == NeighborState::Down && runtime.neighbor_ip == 0 {
                continue;
            }
            out.push(OspfNeighborInfo {
                session: SessionHandle(*handle),
                area_id: runtime.area_id,
                protocol: runtime.protocol,
                router_id: runtime.neighbor.router_id.as_u32(),
                neighbor_ip: runtime.neighbor_ip,
                our_ip: runtime.our_ip,
                state: runtime.neighbor.state,
                priority: runtime.neighbor.priority,
                dr: runtime.neighbor.dr,
                bdr: runtime.neighbor.bdr,
            });
        }
        out
    }

    /// Every Babel neighbour across every Babel session, ordered by
    /// session handle then source address.
    pub fn babel_neighbor_infos(&self) -> Vec<BabelNeighborInfo> {
        let mut out = Vec::new();
        for (handle, state) in &self.sessions {
            let SessionState::Babel { runtime, .. } = state else {
                continue;
            };
            for (address, peer) in &runtime.peers {
                // A source we have only received an Update from (no
                // Hello or IHU yet) is not a neighbour: BIRD's
                // `babel_find_neighbor` returns NULL for it and drops
                // the Update. Keep it out of the operational view.
                if !peer.announced {
                    continue;
                }
                let n = &peer.neighbor;
                out.push(BabelNeighborInfo {
                    session: SessionHandle(*handle),
                    address: *address,
                    router_id: peer.router_id,
                    hello_map: n.hello_map,
                    hello_cnt: n.hello_cnt,
                    rxcost: n.rxcost,
                    txcost: n.txcost,
                    last_hello_ms: n.last_hello_received_ms,
                    last_ihu_ms: n.last_ihu_received_ms,
                    rtt_us: n.rtt.and_then(|rtt| rtt.rtt_us),
                    announced: peer.announced,
                    next_hop_v4: peer.next_hop_v4,
                    next_hop_v6: peer.next_hop_v6,
                });
            }
        }
        out
    }

    /// Every route in every Babel interface's per-neighbour cache.
    pub fn babel_route_entries(&self) -> Vec<BabelRouteInfo> {
        let mut out = Vec::new();
        for (handle, state) in &self.sessions {
            let SessionState::Babel { runtime, .. } = state else {
                continue;
            };
            for route in runtime.routes.iter() {
                out.push(babel_route_info(SessionHandle(*handle), route));
            }
        }
        out
    }

    /// The best feasible route per destination on every Babel
    /// interface - the set the runtime publishes to the Loc-RIB.
    pub fn babel_best_routes(&self) -> Vec<BabelRouteInfo> {
        let mut out = Vec::new();
        for (handle, state) in &self.sessions {
            let SessionState::Babel { runtime, .. } = state else {
                continue;
            };
            for route in runtime.routes.best_routes(&runtime.selected) {
                out.push(babel_route_info(SessionHandle(*handle), &route));
            }
        }
        out
    }
}

fn babel_route_info(session: SessionHandle, route: &PeerRoute) -> BabelRouteInfo {
    BabelRouteInfo {
        session,
        destination: route.key.destination,
        source: route.key.source.as_ref().map(|source| source.prefix),
        router_id: route.key.router_id,
        neighbor: route.neighbor,
        seqno: route.seqno,
        advertised_metric: route.advert_metric,
        metric: route.metric,
        next_hop: route.next_hop,
        feasible: route.feasible,
        interval_cs: route.interval_cs,
    }
}
