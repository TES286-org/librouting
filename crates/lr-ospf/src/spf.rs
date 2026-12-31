//! SPF (Dijkstra) over the LSDB.
//!
//! Produces [`SpfResult`] entries that the router installs into Loc-RIB.
//! [`run_spf`] computes the intra-area shortest-path tree (RFC 2328 section
//! 16.1); [`summary_routes`] derives inter-area candidates from summary-LSAs on
//! top of an intra-area result (RFC 2328 section 16.2).

use std::collections::{BTreeMap, BTreeSet, BinaryHeap, HashMap};

use crate::lsa::{
    decode_summary_lsa_body, mask_to_prefix_len, LsaTypeV2, RouterLink, RouterLinkType,
};
use crate::lsdb::Lsdb;
use lr_core::addr::{IpAddr, Prefix};

/// One vertex in the SPF tree.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum VertexId {
    Router(u32),  // Router-ID
    Network(u32), // Link-state ID (DR's IP)
}

#[derive(Debug, Clone)]
pub struct SpfVertex {
    pub id: VertexId,
    pub distance: u64,
}

#[derive(Debug, Clone, Default)]
pub struct SpfResult {
    /// Best distances to each vertex.
    pub vertices: BTreeMap<VertexId, u64>,
    /// RFC 2328 section 16.1: the next hops toward each vertex - the IP
    /// interface addresses of the first-hop neighbours on the shortest
    /// path - wherever the LSDB carries them. A direct p2p neighbour
    /// contributes the Link Data of the p2p link pointing back at the
    /// root (its own address on the shared link, section 16.1.1 (5)); a router
    /// attached to a directly reachable transit network contributes its
    /// address on that network (section 16.1.1 (4)); deeper vertices inherit
    /// their parent's next hop (section 16.1.1 (2)-(3)). Vertices whose next
    /// hop the LSDB cannot resolve (unnumbered, Link Data 0) are absent.
    ///
    /// RFC 2328 section 16.1 (4) (ECMP): when several parents at the same
    /// shortest distance contribute distinct next hops, every distinct
    /// hop is recorded, in the order the relaxation discovered them -
    /// deterministic for a given LSDB because the LSDB iterates in
    /// `BTreeMap` order and the heap pops in (distance, tie-key) order,
    /// the tie-key settling network vertices before router vertices
    /// (section 16.1 (3)). Consumers that want only a single next hop should
    /// read `Vec::first`; ECMP-aware consumers (kernel FIB mirror, BGP
    /// next-hop propagation) should iterate the whole list.
    pub next_hops: BTreeMap<VertexId, Vec<IpAddr>>,
    /// Router vertices one hop from the root: a direct p2p adjacency or
    /// a router on a directly attached transit network. Segment Routing
    /// uses this for the RFC 8665 section 5 PHP rule - the penultimate hop
    /// pops when a Prefix-SID does not carry the NP flag, and a router
    /// in this set *is* the penultimate hop for its own prefix-SIDs.
    pub adjacent_routers: BTreeSet<u32>,
    /// Best next-hop IPs for each prefix reachable through a stub network.
    pub stub_routes: Vec<SpfRoute>,
    /// Best next-hop IPs for each transit network.
    pub transit_routes: Vec<SpfRoute>,
}

/// One SPF result route (a vertex-edge pair installed into the
/// area's Loc-RIB after the section 16.1 calculation).
///
/// `#[non_exhaustive]` allows new fields (e.g. `router_id`) to land
/// on `main` between releases without forcing every literal
/// `SpfRoute { ... }` site to add the new field at every minor.
/// Construct via `SpfRoute::from_locator(prefix, metric, next_hop,
/// advertising_router)` for the common case; the FFI surface and
/// downstream consumers should use the constructor rather than a
/// struct expression so future fields land without breaking call
/// sites.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SpfRoute {
    pub prefix: Prefix,
    pub metric: u64,
    /// Resolved first-hop IP(s) toward this prefix. Empty when the
    /// route is directly connected (the root owns the prefix) or when
    /// the LSDB does not carry enough information to resolve a next hop
    /// (unnumbered p2p links, missing Link-LSAs in v3). When the prefix
    /// is reachable through several ECMP paths at the same SPF
    /// distance, every distinct first hop is listed (RFC 2328 section 16.1
    /// (4)); consumers that only want a single next hop should read
    /// `Vec::first` for parity with the previous `Option<IpAddr>`
    /// surface, while ECMP-aware consumers should iterate the whole
    /// list.
    pub next_hop: Vec<IpAddr>,
    /// For inter-area routes derived from summary-LSAs: the advertising
    /// border router. `None` for intra-area routes.
    pub border_router: Option<u32>,
    /// The OSPF Router-ID of the router that originated the LSA this
    /// route was computed from (RFC 2328 section A.4 `Advertising Router`
    /// field / RFC 5340 section A.4 the same field on every v3 LSA). For
    /// intra-area stub routes this is the Router-LSA's advertising
    /// router (the router that owns the stub network); for intra-area
    /// transit routes it is the Network-LSA's advertising router (the
    /// DR); for inter-area routes it is the summary-LSA's advertising
    /// router (the ABR - the same value as `border_router`). The OSPF
    /// route computation surfaces this through to a private
    /// `LrOspfRouterId` path-attribute tag on the resulting RIB route
    /// so the policy DSL's `ospf.router_id` accessor can surface it
    /// (mirrors BIRD's `ospf_router_id` eattr).
    pub router_id: Option<u32>,
}

impl SpfRoute {
    /// Construct an `SpfRoute` from the FFI locator projection.
    ///
    /// `SpfRoute` is `#[non_exhaustive]` so the public literal form
    /// `SpfRoute { ... }` is not available across crate boundaries. The
    /// constructor is the source of truth for new fields; future
    /// additions land with a sensible default here and the FFI surface
    /// picks them up automatically.
    pub fn from_locator(
        prefix: Prefix,
        metric: u64,
        next_hop: Vec<IpAddr>,
        advertising_router: u32,
    ) -> Self {
        Self {
            prefix,
            metric,
            next_hop,
            border_router: None,
            router_id: Some(advertising_router),
        }
    }
}

impl Ord for SpfVertex {
    fn cmp(&self, other: &Self) -> core::cmp::Ordering {
        // Reverse so BinaryHeap (max-heap) behaves as min-heap on
        // distance. Among equal distances the tie-break key orders
        // network vertices before router vertices - RFC 2328
        // section 16.1 (3): "when there is a choice of vertices closest to
        // the root, network vertices must be chosen before router
        // vertices in order to necessarily find all equal-cost
        // paths" (the MOSPF-derived rule). Choosing the router first
        // would settle it through one path and skip the equal-cost
        // path the transit network would later have relaxed through
        // itself, silently narrowing the ECMP set.
        other
            .distance
            .cmp(&self.distance)
            .then(other.id.tie_key().cmp(&self.id.tie_key()))
    }
}

impl VertexId {
    /// The heap's equal-distance ordering key: network vertices sort
    /// before router vertices (RFC 2328 section 16.1 (3)), the Router-ID /
    /// Link-State-ID breaking the remaining tie inside each class so
    /// the pop order stays deterministic for a given LSDB.
    fn tie_key(&self) -> (u8, u32) {
        match *self {
            VertexId::Router(rid) => (1, rid),
            VertexId::Network(dr) => (0, dr),
        }
    }
}

impl PartialOrd for SpfVertex {
    fn partial_cmp(&self, other: &Self) -> Option<core::cmp::Ordering> {
        Some(self.cmp(other))
    }
}

impl Eq for SpfVertex {}

impl PartialEq for SpfVertex {
    fn eq(&self, other: &Self) -> bool {
        self.distance == other.distance && self.id == other.id
    }
}

/// Run Dijkstra starting at `root` (a Router vertex). Uses Router-LSAs and
/// Network-LSAs from `lsdb` to construct the shortest-path tree.
///
/// The LSDB is pre-scanned into per-type link maps once (one Router-LSA
/// per advertising router, section 12.4.1; one Network-LSA per link-state ID,
/// section 12.4.2) so the relaxation loop never re-walks the whole database per
/// popped vertex. First-instance wins for duplicate Network-LSA link-state
/// IDs - the iteration order of [`Lsdb::iter`] and `or_insert` reproduce
/// the previous first-match-in-database-order rule.
///
/// Transit edges require a reverse link in the destination's LSA
/// (RFC 2328 section 16.1 (2)(b)).
pub fn run_spf(lsdb: &Lsdb, root: u32) -> SpfResult {
    // Pre-scan the database into link maps.
    let mut router_lsas: BTreeMap<u32, Vec<RouterLink>> = BTreeMap::new();
    // Index reverse router links so traversal does not rescan a neighbor's
    // links for every incoming edge. Zero Link Data still proves a backlink.
    let mut router_backlinks = HashMap::<(u32, VertexId), u32>::new();
    // link-state ID (the DR's IP) -> (network mask, attached router IDs,
    // advertising router - the DR's Router-ID). The advertising router
    // is the Network-LSA's `Advertising Router` header field; it rides
    // alongside the (mask, attached) pair so the per-prefix
    // `SpfRoute::router_id` (the originating LSA's advertising router
    // the policy DSL's `ospf.router_id` accessor surfaces) is available
    // for intra-area transit routes without re-walking the LSDB.
    let mut network_lsas: BTreeMap<u32, (u32, Vec<u32>, u32)> = BTreeMap::new();
    for (key, entry) in lsdb.iter() {
        if key.ls_type == LsaTypeV2::RouterLsa as u16 {
            let links = decode_router_links(&entry.lsa.body);
            for link in &links {
                let target = match link.link_type {
                    x if x == RouterLinkType::PointToPoint as u8
                        || x == RouterLinkType::VirtualLink as u8 =>
                    {
                        VertexId::Router(link.link_id)
                    }
                    x if x == RouterLinkType::TransitNetwork as u8 => {
                        VertexId::Network(link.link_id)
                    }
                    _ => continue,
                };
                let data = router_backlinks
                    .entry((key.advertising_router, target))
                    .or_default();
                // Keep the first nonzero Link Data, including with parallel links.
                if *data == 0 {
                    *data = link.link_data;
                }
            }
            router_lsas
                .entry(key.advertising_router)
                .or_default()
                .extend(links);
        } else if key.ls_type == LsaTypeV2::NetworkLsa as u16 && entry.lsa.body.len() >= 4 {
            let mask = u32::from_be_bytes([
                entry.lsa.body[0],
                entry.lsa.body[1],
                entry.lsa.body[2],
                entry.lsa.body[3],
            ]);
            let mut attached = decode_network_attached_routers(&entry.lsa.body);
            attached.sort_unstable();
            // `or_insert` keeps the first Network-LSA per link-state
            // ID (the DR's IP) - the same first-match-in-database-order
            // rule the BTreeMap iteration order preserves for the
            // router_lsas map above. The advertising router is the
            // Network-LSA's `Advertising Router` header field - the
            // DR's Router-ID (RFC 2328 section A.4.3 Network-LSAs: "the
            // advertising router for a Network-LSA is the DR for that
            // network"). The first-LSA-wins rule means the value
            // matches the (mask, attached) pair the relaxation loop
            // reads from this entry.
            network_lsas.entry(key.link_state_id).or_insert((
                mask,
                attached,
                key.advertising_router,
            ));
        }
    }

    let mut result = SpfResult::default();
    let mut heap: BinaryHeap<SpfVertex> = BinaryHeap::new();
    // First parent on the shortest path - decides next-hop inheritance
    // and (indirectly, via the root check) adjacency.
    let mut parents: BTreeMap<VertexId, VertexId> = BTreeMap::new();
    let root_id = VertexId::Router(root);
    heap.push(SpfVertex {
        id: root_id,
        distance: 0,
    });
    result.vertices.insert(root_id, 0);

    while let Some(v) = heap.pop() {
        let Some(&current_dist) = result.vertices.get(&v.id) else {
            continue;
        };
        if v.distance > current_dist {
            continue;
        }
        match v.id {
            VertexId::Router(rid) => {
                // Process this router's Router-LSA links.
                for link in router_lsas.get(&rid).into_iter().flatten() {
                    match link.link_type {
                        x if x == RouterLinkType::PointToPoint as u8
                            || x == RouterLinkType::VirtualLink as u8 =>
                        {
                            // Link-ID is the neighbor's Router-ID. A
                            // virtual link (type 4, RFC 2328 section A.4.2)
                            // only appears in backbone router-LSAs and
                            // behaves as a point-to-point adjacency -
                            // its metric is the transit-area path cost
                            // the endpoint maintains (section 15).
                            let target = VertexId::Router(link.link_id);
                            let Some(&link_data) = router_backlinks.get(&(link.link_id, v.id))
                            else {
                                continue;
                            };
                            // section 16.1.1 (5): a direct neighbour's address
                            // is the Link Data of the p2p link it
                            // points back at us with. Deeper vertices
                            // inherit the parent's next-hop set - all of
                            // it, so an equal-cost parent passes every
                            // first hop on to its children (section 16.1 (4)).
                            let next_hops: Vec<IpAddr> = if rid == root {
                                (link_data != 0)
                                    .then(|| IpAddr::V4(link_data.to_be_bytes()))
                                    .into_iter()
                                    .collect()
                            } else {
                                result.next_hops.get(&v.id).cloned().unwrap_or_default()
                            };
                            relax(
                                &mut result,
                                &mut parents,
                                &mut heap,
                                v.id,
                                target,
                                current_dist + link.metric as u64,
                                next_hops,
                            );
                            if rid == root && link.link_type == RouterLinkType::PointToPoint as u8 {
                                // One hop away: the penultimate hop for
                                // this neighbour's own prefix-SIDs
                                // (RFC 8665 section 5 PHP rule).
                                result.adjacent_routers.insert(link.link_id);
                            }
                        }
                        x if x == RouterLinkType::TransitNetwork as u8 => {
                            // Link-ID is the DR's IP.
                            let Some((_, attached, _)) = network_lsas.get(&link.link_id) else {
                                continue;
                            };
                            if attached.binary_search(&rid).is_err() {
                                continue;
                            }
                            let target = VertexId::Network(link.link_id);
                            // A directly attached transit network is connected:
                            // no IP next hop toward the network itself. Deeper
                            // networks inherit the parent's full next-hop set
                            // (section 16.1 (4)).
                            let next_hops: Vec<IpAddr> = if rid == root {
                                Vec::new()
                            } else {
                                result.next_hops.get(&v.id).cloned().unwrap_or_default()
                            };
                            relax(
                                &mut result,
                                &mut parents,
                                &mut heap,
                                v.id,
                                target,
                                current_dist + link.metric as u64,
                                next_hops,
                            );
                        }
                        x if x == RouterLinkType::StubNetwork as u8 => {
                            // Stub network: link-id is the network/subnet; link-data is the mask.
                            let mask = link.link_data;
                            let pl = mask_to_pl(mask);
                            let prefix = Prefix::new_v4(link.link_id.to_be_bytes(), pl);
                            // The path toward the stub is the path
                            // toward the router advertising it - the
                            // next hop mapping-server labels ride
                            // (RFC 8661 section 3.2.2: installed exactly as
                            // if the owner advertised the SID).
                            let next_hop: Vec<IpAddr> = if rid == root {
                                Vec::new() // connected: no gateway
                            } else {
                                result
                                    .next_hops
                                    .get(&VertexId::Router(rid))
                                    .cloned()
                                    .unwrap_or_default()
                            };
                            result.stub_routes.push(SpfRoute {
                                prefix,
                                metric: current_dist + link.metric as u64,
                                next_hop,
                                border_router: None,
                                // The stub network's originating LSA is
                                // the current router's Router-LSA - the
                                // `rid` matched against the loop is the
                                // LSA's `Advertising Router` field. The
                                // SPF traversal pops routers in distance
                                // order, so this is the router that owns
                                // the stub network on the shortest path.
                                router_id: Some(rid),
                            });
                        }
                        _ => {}
                    }
                }
            }
            VertexId::Network(ls_id) => {
                // Network-LSA: list of attached routers. The transit
                // network itself is a destination: its prefix is the
                // DR's interface address masked by the network mask
                // (section 12.4.2) at the vertex distance - the broadcast
                // counterpart of a stub link, which section 12.4.1.2 no longer
                // advertises once the transit link appears (BIRD
                // spfa_process_net parity).
                if let Some((mask, attached, adv_router)) = network_lsas.get(&ls_id) {
                    let net = ls_id & *mask;
                    // The path toward the transit network is the path
                    // toward the network vertex (the same one a
                    // mapping-server label for its prefix rides).
                    let next_hop: Vec<IpAddr> = result
                        .next_hops
                        .get(&VertexId::Network(ls_id))
                        .cloned()
                        .unwrap_or_default();
                    result.transit_routes.push(SpfRoute {
                        prefix: Prefix::new_v4(net.to_be_bytes(), mask_to_pl(*mask)),
                        metric: current_dist,
                        next_hop,
                        border_router: None,
                        // The transit network's originating LSA is the
                        // Network-LSA - `adv_router` is its `Advertising
                        // Router` header field, the DR's Router-ID
                        // (RFC 2328 section A.4.3).
                        router_id: Some(*adv_router),
                    });
                    // section 16.1.1 (4): routers attached to a directly
                    // reachable transit network are one hop away -
                    // their address on that network (the Link Data of
                    // the transit link pointing at the DR) is the next
                    // hop. Routers behind a deeper network inherit it.
                    let direct_net = parents.get(&v.id) == Some(&root_id);
                    for &r in attached {
                        let Some(&link_data) = router_backlinks.get(&(r, v.id)) else {
                            continue;
                        };
                        let target = VertexId::Router(r);
                        let next_hops: Vec<IpAddr> = if direct_net {
                            (link_data != 0)
                                .then(|| IpAddr::V4(link_data.to_be_bytes()))
                                .into_iter()
                                .collect()
                        } else {
                            // A router behind a deeper network inherits
                            // the network vertex's full equal-cost
                            // next-hop set (section 16.1 (4)).
                            result.next_hops.get(&v.id).cloned().unwrap_or_default()
                        };
                        // Transit networks have zero metric (section 16.1).
                        relax(
                            &mut result,
                            &mut parents,
                            &mut heap,
                            v.id,
                            target,
                            current_dist,
                            next_hops,
                        );
                        if direct_net {
                            result.adjacent_routers.insert(r);
                        }
                    }
                }
            }
        }
    }
    result
}

/// Relax the edge `from -> target` at `new_dist` carrying `next_hops`:
/// the first hops the path resolves to - a single address for a direct
/// neighbour of the root, or the full set the parent vertex already
/// accumulated for a deeper vertex (RFC 2328 section 16.1.1 (2)-(3)).
///
/// Strictly better paths update the distance, the parent (for
/// next-hop inheritance) and replace the next-hop set with `next_hops`;
/// equal-distance paths keep the first parent but merge their hops into
/// the ECMP set (section 16.1 (4)), so the result is deterministic for a given
/// LSDB.
///
/// An empty `next_hops` on a strictly-better path *clears* the ECMP set
/// (the new parent cannot resolve a next hop). An empty set on an
/// equal-distance path is a no-op - the existing set stays.
fn relax(
    result: &mut SpfResult,
    parents: &mut BTreeMap<VertexId, VertexId>,
    heap: &mut BinaryHeap<SpfVertex>,
    from: VertexId,
    target: VertexId,
    new_dist: u64,
    next_hops: Vec<IpAddr>,
) {
    let prev = result.vertices.get(&target).copied().unwrap_or(u64::MAX);
    if new_dist < prev {
        // Strictly better path: replace the distance, parent and
        // next-hop set wholesale. An empty set means the route is
        // reachable but the LSDB cannot resolve a gateway.
        result.vertices.insert(target, new_dist);
        parents.insert(target, from);
        if next_hops.is_empty() {
            result.next_hops.remove(&target);
        } else {
            result.next_hops.insert(target, next_hops);
        }
        heap.push(SpfVertex {
            id: target,
            distance: new_dist,
        });
    } else if new_dist == prev {
        // ECMP (RFC 2328 section 16.1 (4)): an equal-distance path keeps the
        // existing parent (the first one to relax at this distance) so
        // the SPF tree shape is deterministic, but the next hops it
        // resolves to join the ECMP set. An empty set resolves nothing
        // and is silently dropped - the existing set stays.
        if !next_hops.is_empty() {
            let entry = result.next_hops.entry(target).or_default();
            for nh in next_hops {
                if !entry.contains(&nh) {
                    entry.push(nh);
                }
            }
        }
    }
}

fn mask_to_pl(mask: u32) -> u8 {
    mask_to_prefix_len(mask)
}

/// RFC 2328 section 16.2: inter-area route calculation from summary-LSAs.
///
/// Every type-3 summary-LSA whose advertising border router is reachable
/// through the intra-area tree contributes a candidate route with metric
/// `dist(border router) + summary metric`. Candidates with a metric of
/// LSInfinity (`0x00ff_ffff`) are unreachable and skipped.
///
/// ECMP (section 16.1 (4) carried into section 16.2): when several border
/// routers advertise the same prefix at the same total metric, every border
/// router's next hop is collected into one `SpfRoute` with a multi-valued
/// `next_hop`. The lowest border router ID stays in `border_router` (the
/// existing tie-break field) for the `ospf.router_id` accessor; the route's
/// full ECMP set is what an embedder installs. A later border router that beats
/// the current best metric *replaces* the candidate wholesale, just as before.
///
/// Callers must merge the result with the intra-area routes of the same
/// area so that intra-area paths always win for an identical prefix
/// (section 16.2 (b)).
pub fn summary_routes(lsdb: &Lsdb, result: &SpfResult) -> Vec<SpfRoute> {
    /// LSInfinity - a summary metric that means "unreachable" (section 16.2).
    const LS_INFINITY: u32 = 0x00ff_ffff;
    // (route, advertising border router) - the router ID breaks ties.
    let mut best: BTreeMap<Prefix, (SpfRoute, u32)> = BTreeMap::new();
    for (key, entry) in lsdb.iter() {
        if key.ls_type != LsaTypeV2::SummaryIpLsa as u16 {
            continue;
        }
        // (a) The border router must be reachable via intra-area paths.
        let Some(&dist) = result
            .vertices
            .get(&VertexId::Router(key.advertising_router))
        else {
            continue;
        };
        let Some(body) = decode_summary_lsa_body(&entry.lsa.body) else {
            continue;
        };
        let Some(metric) = body.tos0_metric() else {
            continue;
        };
        if metric >= LS_INFINITY {
            continue;
        }
        let prefix_len = mask_to_prefix_len(body.network_mask);
        let network = entry.lsa.header.link_state_id & body.network_mask;
        let prefix = Prefix::new_v4(network.to_be_bytes(), prefix_len);
        // The border router's full ECMP next-hop set - every first hop
        // the intra-area SPF recorded for it. Inter-area routes inherit
        // that set wholesale so a controller can ECMP across the same
        // first hops the intra-area tree would. Empty when the border
        // router has no resolved first hop (the LSDB cannot resolve a
        // gateway); the Loc-RIB installs it blackhole-style.
        let border_nexthops: Vec<IpAddr> = result
            .next_hops
            .get(&VertexId::Router(key.advertising_router))
            .cloned()
            .unwrap_or_default();
        let candidate_metric = dist + u64::from(metric);
        match best.get(&prefix) {
            None => {
                best.insert(
                    prefix,
                    (
                        SpfRoute {
                            prefix,
                            metric: candidate_metric,
                            next_hop: border_nexthops,
                            border_router: Some(key.advertising_router),
                            // The summary-LSA's advertising router IS
                            // the ABR that originated it (RFC 2328
                            // section A.4.3 Summary-LSAs), so the originating
                            // LSA's advertising router matches the
                            // border_router value the inter-area route
                            // computation already records.
                            router_id: Some(key.advertising_router),
                        },
                        key.advertising_router,
                    ),
                );
            }
            Some((cur, _cur_border)) => {
                if candidate_metric < cur.metric {
                    // Strictly better: replace wholesale, mirroring the
                    // previous single-hop "lower wins" rule.
                    best.insert(
                        prefix,
                        (
                            SpfRoute {
                                prefix,
                                metric: candidate_metric,
                                next_hop: border_nexthops,
                                border_router: Some(key.advertising_router),
                                router_id: Some(key.advertising_router),
                            },
                            key.advertising_router,
                        ),
                    );
                } else if candidate_metric == cur.metric {
                    // ECMP at equal cost: collect this ABR's next hops
                    // into the existing route's set. De-duplicate so a
                    // border router reachable through the same first hop
                    // as another does not double-count. The lowest
                    // border router ID stays in `border_router` /
                    // `router_id` for the `ospf.router_id` accessor -
                    // changing it would make the route's tag identity
                    // non-deterministic on LSDB insertion order.
                    //
                    // Drop the immutable borrow before the mutable
                    // one - Rust's NLL allows `cur.metric` only inside
                    // the `else if` expression's evaluation, so by
                    // reaching this block the immutable borrow is no
                    // longer live.
                    let cur = best.get_mut(&prefix).unwrap();
                    for nh in border_nexthops {
                        if !cur.0.next_hop.contains(&nh) {
                            cur.0.next_hop.push(nh);
                        }
                    }
                }
                // Otherwise (worse metric): the existing candidate
                // stays; this ABR does not contribute to the route.
            }
        }
    }
    best.into_values().map(|(route, _)| route).collect()
}

/// Decode Router-LSA links from the body. RFC 2328 section A.4.2. Public:
/// graceful-restart code (RFC 3623 section 2.2) walks the pre-restart
/// router-LSA's links to decide whether every adjacency is back.
pub fn decode_router_links(body: &[u8]) -> Vec<RouterLink> {
    let mut out = Vec::new();
    if body.len() < 4 {
        return out;
    }
    // Skip 2-byte flags + 2-byte # of links (v2).
    // Body layout: flags:2, #links:2, then per-link entries whose
    // size depends on the # TOS byte (RFC 2328 section A.4.2).
    let n = u16::from_be_bytes([body[2], body[3]]) as usize;
    let mut i = 4;
    for _ in 0..n {
        if i + 12 > body.len() {
            break;
        }
        let link_id = u32::from_be_bytes([body[i], body[i + 1], body[i + 2], body[i + 3]]);
        let link_data = u32::from_be_bytes([body[i + 4], body[i + 5], body[i + 6], body[i + 7]]);
        let link_type = body[i + 8];
        // RFC 2328 section A.4.2: byte 9 is "# TOS" - the count of *additional*
        // TOS-specific metric entries that follow the 12-byte base
        // entry (the base metric itself is the "TOS 0 metric" and is
        // not counted). Each additional entry is 4 octets:
        // `TOS:1 | 0:1 | TOS metric:2` (RFC 2328 section A.4.2).
        let num_tos = body[i + 9];
        let metric = u16::from_be_bytes([body[i + 10], body[i + 11]]);
        out.push(RouterLink {
            link_id,
            link_data,
            link_type,
            tos: num_tos,
            metric,
        });
        // Advance past the 12-byte base entry plus `num_tos * 4` octets
        // of TOS-specific metric entries. Without the second term the
        // parser would step into the TOS entries and misread them as the
        // next link's (Link ID, Link Data, Type, # TOS) header - the
        // first malformed link would silently corrupt the rest of the
        // list. Stop early on a truncated TOS section so a malformed
        // (or short) body does not overrun the buffer.
        i += 12;
        let tos_bytes = (num_tos as usize)
            .saturating_mul(4)
            .min(body.len().saturating_sub(i));
        i += tos_bytes;
        if tos_bytes < (num_tos as usize) * 4 {
            // The body was truncated inside the TOS section; the
            // advertised link count cannot be honoured.
            break;
        }
    }
    out
}

fn decode_network_attached_routers(body: &[u8]) -> Vec<u32> {
    let mut out = Vec::new();
    if body.len() < 4 {
        return out;
    }
    // Body: mask:4, then 4-byte attached router-IDs.
    let mut i = 4;
    while i + 4 <= body.len() {
        out.push(u32::from_be_bytes([
            body[i],
            body[i + 1],
            body[i + 2],
            body[i + 3],
        ]));
        i += 4;
    }
    out
}

/// Encode a router-LSA body (RFC 2328 section A.4.2): 2-byte link flags, 2-byte
/// link count, then one 12-byte block per link. Used by tests and by
/// embedders originating router-LSAs.
///
/// **Asymmetry with [`decode_router_links`]:** the encoder writes only
/// the 12-byte base entry per link. RFC 2328 section A.4.2 permits each link
/// to carry `# TOS` *additional* 4-octet TOS-specific metric entries
/// after the base; the decoder honours and skips them, but this
/// encoder does not emit them. Callers passing `RouterLink { tos: N, .. }`
/// with `N > 0` would write a `# TOS = N` byte that promises `N * 4`
/// follow-on octets that the encoder never writes - i.e. malformed
/// wire. TOS-based routing is deprecated in practice (BIRD and FRR
/// both originate router-LSAs with `# TOS = 0`), so the encoder
/// intentionally does not grow a TOS-metric surface here; callers that
/// need to originate TOS metrics must assemble the bytes themselves.
pub fn encode_router_lsa_body(flags: u16, links: Vec<RouterLink>) -> Vec<u8> {
    let mut v = Vec::with_capacity(4 + 12 * links.len());
    v.extend_from_slice(&flags.to_be_bytes());
    v.extend_from_slice(&(links.len() as u16).to_be_bytes());
    for l in links {
        v.extend_from_slice(&l.link_id.to_be_bytes());
        v.extend_from_slice(&l.link_data.to_be_bytes());
        v.push(l.link_type);
        v.push(l.tos);
        v.extend_from_slice(&l.metric.to_be_bytes());
    }
    v
}

/// Test fixture shared by sibling modules' unit tests (srdb, router
/// integration tests): a minimal Router-LSA with (link_id, link_data,
/// link_type, metric) tuples.
#[cfg(test)]
pub(crate) mod tests_util {
    use crate::lsa::{Lsa, LsaHeader, LsaTypeV2};

    pub(crate) fn router_lsa(rid: u32, links: Vec<(u32, u32, u8, u16)>) -> Lsa {
        let mut body = Vec::new();
        body.extend_from_slice(&0u16.to_be_bytes()); // flags
        body.extend_from_slice(&(links.len() as u16).to_be_bytes());
        for (lid, ldata, ltype, metric) in links {
            body.extend_from_slice(&lid.to_be_bytes());
            body.extend_from_slice(&ldata.to_be_bytes());
            body.push(ltype);
            body.push(0); // tos
            body.extend_from_slice(&metric.to_be_bytes());
        }
        Lsa {
            header: LsaHeader {
                ls_age: 0,
                options: 0,
                ls_type: LsaTypeV2::RouterLsa as u16,
                link_state_id: rid,
                advertising_router: rid,
                ls_sequence_number: 0x80000001,
                ls_checksum: 0,
                length: (LsaHeader::LEN + body.len()) as u16,
            },
            body,
        }
    }
}

#[cfg(test)]
#[path = "spf_tests.rs"]
mod tests;

// ---------------------------------------------------------------------------
// OSPFv3 SPF (RFC 5340 section 4.8)
// ---------------------------------------------------------------------------

use crate::lsa::srv6::locator_route_type;
use crate::lsa::{
    decode_v3_inter_area_prefix_body, EIntraAreaPrefixLsaBody, ELinkLsaBody, ENetworkLsaBody,
    ERouterLsaBody, V3IntraAreaPrefixBody, V3LinkLsaBody, V3NetworkLsaBody, V3Prefix,
    V3RouterLsaBody, LINK_TYPE_POINTTOPOINT, LINK_TYPE_TRANSIT, LINK_TYPE_VIRTUAL,
    LS_TYPE_E_INTER_PREFIX, LS_TYPE_E_INTRA_PREFIX, LS_TYPE_E_LINK, LS_TYPE_E_NETWORK,
    LS_TYPE_E_ROUTER, LS_TYPE_INTER_PREFIX, LS_TYPE_INTRA_PREFIX, LS_TYPE_LINK, LS_TYPE_NETWORK,
    LS_TYPE_ROUTER, OSPF_V3_OPT_R, OSPF_V3_OPT_V6, PREFIX_OPT_NU,
};

/// One vertex in the v3 SPF tree. Unlike v2, the Network vertex needs
/// the full (DR Router ID, DR Interface ID) pair: the v3 Network-LSA is
/// keyed by the DR's Interface ID as its Link State ID (section A.4.4), and
/// several transit networks may share the same DR.
#[derive(Debug, Clone, Copy, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub enum V3VertexId {
    Router(u32),
    /// (DR Router ID, DR Interface ID).
    Network(u32, u32),
}

/// A resolved IPv6 first hop: the neighbor's link-local address (the
/// only legal unicast next hop for OSPFv3, RFC 5340 section 4.2.1) plus the
/// Interface ID of *our* interface toward it - the value the kernel
/// mirror needs as the outgoing interface (RTA_OIF for a link-local
/// gateway). Interface IDs are the kernel ifindex by daemon convention.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct V3NextHop {
    pub link_local: IpAddr,
    pub interface_id: u32,
}

/// The result of the v3 intra-area calculation. `routes` reuses
/// [`SpfRoute`] - every v3 intra-area prefix is intra-area by
/// definition, so `border_router` is always `None`.
#[derive(Debug, Clone, Default)]
pub struct SpfResultV3 {
    pub vertices: BTreeMap<V3VertexId, u64>,
    /// The resolved first hops per vertex where the LSDB carries one,
    /// plus the outgoing Interface ID for each (the v3 analogue of the
    /// v2 single next hop, lifted to a list for ECMP - RFC 2328 section 16.1
    /// (4) carried into RFC 5340 section 4.8: every distinct (link-local,
    /// interface) pair that the equal-distance relaxation discovered
    /// is recorded, in the order the relaxation visited them.
    pub next_hops: BTreeMap<V3VertexId, Vec<V3NextHop>>,
    /// Routers one hop from the root (direct p2p adjacency, or routers
    /// on a directly attached transit network).
    pub adjacent_routers: BTreeSet<u32>,
    /// The 24-bit options each router's Router-LSA advertises (section A.2) -
    /// the value an ABR mirrors into a 0x2004 inter-area-router-LSA
    /// describing that router (section 4.4.3.5).
    pub router_options: BTreeMap<u32, u32>,
    /// Intra-area prefixes from Intra-Area-Prefix-LSAs (section 4.4.3.5),
    /// deduplicated per prefix keeping the lowest metric.
    pub routes: Vec<SpfRoute>,
    /// SRv6 locators (RFC 9513 section 5) reachable through their advertising
    /// router - every supported route type (intra-area, inter-area,
    /// AS-external type 1/2, NSSA type 1/2). The route type selects the
    /// reachability calculation per section 5: intra-area follows the
    /// intra-area SPF distance; inter-area, external type 1 and NSSA
    /// type 1 add the TLV metric to the SPF distance to the
    /// advertising router (the ABR / ASBR); external type 2 and NSSA
    /// type 2 use the TLV metric as the primary metric with the SPF
    /// distance to the advertising router as the tie-breaker (mirrors
    /// the section 16.4 type-2 ordering). Locators are deduplicated per
    /// locator prefix by the section 7.1 preference inside the SRv6
    /// database projection. The router layer gates these on the
    /// algorithms it supports (the receiver's algorithm set is not
    /// LSDB data) and on the section 5 preference for prefix reachability
    /// advertisements covering the same prefix.
    pub locators: Vec<SpfLocatorRoute>,
}

/// One SRv6 locator route (RFC 9513 section 5): the locator of one advertising
/// router with the SPF distance and first hop of that router.
///
/// `route_type` selects the reachability calculation per section 5 - see
/// [`crate::lsa::srv6::locator_route_type`] for the six route types
/// and the metric rules each one implies. `metric` is the
/// OSPF-comparable metric the embedder installs in the FIB:
///
/// - **Intra-area** (`INTRA_AREA`): the SPF distance to the
///   advertising router (the locator's owner). The TLV metric is
///   informational - the owner reports 0 for its own locator.
/// - **Inter-area, AS-external type 1, NSSA type 1**: the SPF
///   distance to the advertising router (the ABR or ASBR) plus the
///   TLV metric, saturating at `u64::MAX`. The TLV metric is the
///   ABR / ASBR's reported distance to the locator in the remote
///   area or the external network - the same shape as a
///   summary-LSA or type-1 external route.
/// - **AS-external type 2, NSSA type 2**: the TLV metric only - the
///   OSPF type-2 ordering rule ("the external metric dominates; the
///   AS-internal distance to the ASBR breaks ties") lives in
///   `internal_cost` so an embedder that compares locators with the
///   same prefix can apply it without recomputing the SPF distance.
///
/// `internal_cost` is the SPF distance to the advertising router
/// (zero for the root itself). It is informational for intra-area
/// and type-1 routes; for type-2 routes it is the tie-breaker the
/// section 16.4 step (6) ordering demands.
///
/// `#[non_exhaustive]` mirrors [`SpfRoute`] / [`ExternalRouteV3`] -
/// future additions (e.g. a forwarding-address field per RFC 9513
/// section 7.2 sub-TLV 1) land without forcing every literal construction
/// site to add the new field at every minor.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct SpfLocatorRoute {
    pub prefix: Prefix,
    /// The IGP algorithm the locator is bound to (0 = SPF).
    pub algorithm: u8,
    /// The OSPF-comparable metric the embedder installs in the FIB.
    /// See the struct docs for the per-`route_type` rules.
    pub metric: u64,
    /// The SPF distance to the advertising router (the ABR / ASBR for
    /// non-intra-area locators). Type-2 locators use this as the
    /// section 16.4 (6) tie-breaker; the other route types fold it into
    /// `metric` (intra-area: it *is* the metric; type 1: the TLV
    /// metric is added to it).
    pub internal_cost: u64,
    /// [`crate::lsa::srv6::locator_route_type`] value carried by the
    /// winning locator TLV (1-6). The embedder dispatches on this to
    /// apply the correct ordering across locators covering the same
    /// prefix (type 1 vs type 2, then the metric, then the
    /// `internal_cost` tie-breaker for type 2).
    pub route_type: u8,
    /// The advertising router's resolved first hop(s); empty when the
    /// router is the root itself (directly connected) or when no
    /// link-local could be resolved. Multiple entries mean the router
    /// is reachable through ECMP paths at the same SPF distance.
    pub next_hop: Vec<IpAddr>,
    pub advertising_router: u32,
}

/// The LSDB pre-scan for the v3 calculation: per-type maps built once so
/// the relaxation loop never re-walks the database.
struct V3Topology {
    /// Router-LSAs (0x2001) by advertising router. RFC 5340 section 4.4.2 lets
    /// a router originate multiple Router-LSAs per area, disambiguated
    /// by the Link State ID (the fragment number 0, 1, ...). A receiver
    /// merges all fragments into one virtual vertex: the links lists
    /// concatenate (in ascending Link State ID order - the LSDB's
    /// `BTreeMap` iteration order keeps `LsaKey` ascending, so the
    /// walker visits fragments in order); the `bits` and `options`
    /// fields come from the first fragment (section 4.4.2 mandates the same
    /// values across all fragments a router originates for the area).
    router_lsas: BTreeMap<u32, V3RouterLsaBody>,
    /// The 24-bit options each Router-LSA advertises (section A.2) - what a
    /// 0x2004 originator mirrors for that router (section 4.4.3.5).
    router_options: BTreeMap<u32, u32>,
    /// Network-LSAs (0x2002) keyed (DR Router ID, DR Interface ID).
    network_lsas: BTreeMap<(u32, u32), V3NetworkLsaBody>,
    /// Link-LSAs (0x0008) keyed (Advertising Router, Interface ID) ->
    /// the link-local address. The Interface ID is the Link State ID
    /// (section A.4.9).
    link_locals: BTreeMap<(u32, u32), [u8; 16]>,
    /// Intra-Area-Prefix-LSAs (0x2009), decoded:
    /// (ref type, ref LS ID, ref Adv Router, prefixes).
    intra_prefixes: Vec<(u16, u32, u32, Vec<V3Prefix>)>,
}

impl V3Topology {
    /// Scan the area LSDB into the per-type maps. `extended` selects
    /// the RFC 8362 reception mode: in full Extended-LSA mode a
    /// speaker's E-Router/E-Network/E-Link/E-Intra-Area-Prefix LSA
    /// overrides its legacy counterpart (section 6.1 - the topology rides the
    /// E-LSAs); a legacy-mode receiver ignores the E-LSAs for the
    /// calculation entirely (section 6.2 - it still stores and re-floods
    /// them, and the SRv6 database still projects from them).
    fn from_lsdb(lsdb: &Lsdb, extended: bool) -> Self {
        let mut t = Self {
            router_lsas: BTreeMap::new(),
            router_options: BTreeMap::new(),
            network_lsas: BTreeMap::new(),
            link_locals: BTreeMap::new(),
            intra_prefixes: Vec::new(),
        };
        if extended {
            // E-LSA pre-pass: the BTreeMap key order visits the legacy
            // types (0x2001...) before the Extended ones (0xA021...), so
            // the Extended shapes are collected first and the legacy
            // pass below defers to them.
            let mut e_routers: BTreeSet<u32> = BTreeSet::new();
            for (key, entry) in lsdb.iter() {
                match key.ls_type {
                    x if x == LS_TYPE_E_ROUTER => {
                        let Some(body) = ERouterLsaBody::decode(&entry.lsa.body) else {
                            continue;
                        };
                        // RFC 5340 section 4.4.2 (carried over by RFC 8362
                        // section 4.1 for E-Router-LSAs): multiple fragments
                        // per router merge into one virtual vertex.
                        // The first fragment (lowest Link State ID -
                        // the LSDB's BTreeMap iteration order is
                        // ascending) supplies the bits/options, and
                        // every subsequent fragment's link list is
                        // appended.
                        let mapped: Vec<crate::lsa::v3::V3RouterLink> = body
                            .links
                            .iter()
                            .map(|l| crate::lsa::v3::V3RouterLink {
                                link_type: l.link_type,
                                metric: l.metric,
                                interface_id: l.interface_id,
                                neighbor_interface_id: l.neighbor_interface_id,
                                neighbor_router_id: l.neighbor_router_id,
                            })
                            .collect();
                        if e_routers.insert(key.advertising_router) {
                            // First fragment for this router: install
                            // the merged body with the first fragment's
                            // bits/options (section 4.4.2 mandates these be
                            // identical across all fragments the
                            // router originates for the area).
                            t.router_options
                                .insert(key.advertising_router, body.options);
                            t.router_lsas.insert(
                                key.advertising_router,
                                V3RouterLsaBody {
                                    bits: body.bits,
                                    options: body.options,
                                    links: mapped,
                                },
                            );
                        } else {
                            // Subsequent fragment: append its links to
                            // the merged body. The first fragment's
                            // bits/options stay (RFC 5340 section 4.4.2).
                            if let Some(merged) = t.router_lsas.get_mut(&key.advertising_router) {
                                merged.links.extend(mapped);
                            }
                        }
                    }
                    x if x == LS_TYPE_E_NETWORK => {
                        if let Some(body) = ENetworkLsaBody::decode(&entry.lsa.body) {
                            t.network_lsas
                                .entry((key.advertising_router, key.link_state_id))
                                .or_insert(V3NetworkLsaBody {
                                    options: body.options,
                                    routers: body.routers,
                                });
                        }
                    }
                    x if x == LS_TYPE_E_LINK => {
                        if let Some(body) = ELinkLsaBody::decode(&entry.lsa.body) {
                            t.link_locals
                                .entry((key.advertising_router, key.link_state_id))
                                .or_insert(body.link_local);
                        }
                    }
                    x if x == LS_TYPE_E_INTRA_PREFIX => {
                        if let Some(body) = EIntraAreaPrefixLsaBody::decode(&entry.lsa.body) {
                            t.intra_prefixes.push((
                                body.ref_type,
                                body.ref_ls_id,
                                body.ref_adv_router,
                                body.prefixes.iter().map(|p| p.prefix.clone()).collect(),
                            ));
                        }
                    }
                    _ => {}
                }
            }
            // Legacy pass with Extended preference: a speaker that
            // also (or only) originated legacy LSAs keeps them when it
            // has no Extended counterpart.
            for (key, entry) in lsdb.iter() {
                match key.ls_type {
                    x if x == LS_TYPE_ROUTER => {
                        if e_routers.contains(&key.advertising_router) {
                            continue;
                        }
                        if let Some(body) = V3RouterLsaBody::decode(&entry.lsa.body) {
                            // RFC 5340 section 4.4.2: multiple legacy
                            // Router-LSA fragments per router merge
                            // into one virtual vertex. The first
                            // fragment (lowest Link State ID, which
                            // the LSDB's BTreeMap iteration visits
                            // first) supplies the bits/options;
                            // subsequent fragments append their link
                            // list to the merged body without cloning.
                            t.router_options
                                .entry(key.advertising_router)
                                .or_insert(body.options);
                            match t.router_lsas.entry(key.advertising_router) {
                                std::collections::btree_map::Entry::Occupied(mut e) => {
                                    e.get_mut().links.extend(body.links);
                                }
                                std::collections::btree_map::Entry::Vacant(e) => {
                                    e.insert(body);
                                }
                            }
                        }
                    }
                    x if x == LS_TYPE_NETWORK => {
                        if let Some(body) = V3NetworkLsaBody::decode(&entry.lsa.body) {
                            t.network_lsas
                                .entry((key.advertising_router, key.link_state_id))
                                .or_insert(body);
                        }
                    }
                    x if x == LS_TYPE_LINK => {
                        if let Some(body) = V3LinkLsaBody::decode(&entry.lsa.body) {
                            t.link_locals
                                .entry((key.advertising_router, key.link_state_id))
                                .or_insert(body.link_local);
                        }
                    }
                    x if x == LS_TYPE_INTRA_PREFIX => {
                        if let Some(body) = V3IntraAreaPrefixBody::decode(&entry.lsa.body) {
                            t.intra_prefixes.push((
                                body.ref_type,
                                body.ref_ls_id,
                                body.ref_adv_router,
                                body.prefixes,
                            ));
                        }
                    }
                    _ => {}
                }
            }
            return t;
        }
        for (key, entry) in lsdb.iter() {
            match key.ls_type {
                x if x == LS_TYPE_ROUTER => {
                    if let Some(body) = V3RouterLsaBody::decode(&entry.lsa.body) {
                        // RFC 5340 section 4.4.2: multiple legacy
                        // Router-LSA fragments per router merge into
                        // one virtual vertex. The first fragment
                        // (lowest Link State ID - the LSDB's
                        // BTreeMap iteration visits ascending) supplies
                        // the bits/options; subsequent fragments append
                        // their link list to the merged body without
                        // cloning.
                        t.router_options
                            .entry(key.advertising_router)
                            .or_insert(body.options);
                        match t.router_lsas.entry(key.advertising_router) {
                            std::collections::btree_map::Entry::Occupied(mut e) => {
                                e.get_mut().links.extend(body.links);
                            }
                            std::collections::btree_map::Entry::Vacant(e) => {
                                e.insert(body);
                            }
                        }
                    }
                }
                x if x == LS_TYPE_NETWORK => {
                    if let Some(body) = V3NetworkLsaBody::decode(&entry.lsa.body) {
                        t.network_lsas
                            .entry((key.advertising_router, key.link_state_id))
                            .or_insert(body);
                    }
                }
                x if x == LS_TYPE_LINK => {
                    if let Some(body) = V3LinkLsaBody::decode(&entry.lsa.body) {
                        t.link_locals
                            .entry((key.advertising_router, key.link_state_id))
                            .or_insert(body.link_local);
                    }
                }
                x if x == LS_TYPE_INTRA_PREFIX => {
                    if let Some(body) = V3IntraAreaPrefixBody::decode(&entry.lsa.body) {
                        t.intra_prefixes.push((
                            body.ref_type,
                            body.ref_ls_id,
                            body.ref_adv_router,
                            body.prefixes,
                        ));
                    }
                }
                _ => {}
            }
        }
        t
    }

    /// The neighbor's link-local on the link where it uses interface
    /// `neighbor_interface_id` (section 16.1.1 for v3: read from the
    /// neighbor's Link-LSA whose Link State ID is that Interface ID).
    fn link_local_of(&self, router: u32, interface_id: u32) -> Option<[u8; 16]> {
        self.link_locals.get(&(router, interface_id)).copied()
    }

    /// The Interface ID `router` uses on the transit network whose DR
    /// is (`dr_router`, `dr_ifid`): the Interface ID field of the
    /// transit link in `router`'s own Router-LSA pointing back at the
    /// network. The interface identifies the matching Link-LSA when
    /// an area-wide LSDB contains Link-LSAs for several interfaces.
    fn interface_on_network(&self, router: u32, dr_router: u32, dr_ifid: u32) -> Option<u32> {
        self.router_lsas.get(&router)?.links.iter().find_map(|l| {
            (l.link_type == LINK_TYPE_TRANSIT
                && l.neighbor_router_id == dr_router
                && l.neighbor_interface_id == dr_ifid)
                .then_some(l.interface_id)
        })
    }

    /// Bidirectional check (FRR `ospf6_lsdesc_backlink`): a p2p/virtual
    /// edge R->N counts only when N's Router-LSA has a p2p/virtual link
    /// back to R.
    fn has_backlink(&self, neighbor: u32, towards: u32) -> bool {
        self.router_lsas
            .get(&neighbor)
            .map(|b| {
                b.links.iter().any(|l| {
                    (l.link_type == LINK_TYPE_POINTTOPOINT || l.link_type == LINK_TYPE_VIRTUAL)
                        && l.neighbor_router_id == towards
                })
            })
            .unwrap_or(false)
    }

    /// RFC 5340 section 4.8.1: a Router-LSA whose Options word carries no
    /// V6-bit excludes the router from the IPv6 routing calculation
    /// (section A.2 "If this bit is clear, the router/link should be excluded
    /// from IPv6 routing calculations") - every transit link into it
    /// is ignored. Erratum 2078 narrows the step-2b gate to the
    /// V6-bit alone; the R-bit is handled where the router's own
    /// links are examined. A router with no merged Router-LSA fails
    /// the back-link gates instead, so it reports `true` here and
    /// those gates drop it.
    fn router_v6_capable(&self, rid: u32) -> bool {
        self.router_lsas
            .get(&rid)
            .map(|b| b.options & OSPF_V3_OPT_V6 != 0)
            .unwrap_or(true)
    }

    /// RFC 5340 section 4.8.1 (erratum 2078): a router *other than the root*
    /// whose Options word carries no R-bit keeps its place on the
    /// tree as a destination, but its links are ignored - it
    /// "can participate in OSPF topology distribution without being
    /// used to forward transit traffic" (section 2.5). The root is exempt:
    /// the local router's own R-bit never gates the calculation it
    /// originates.
    fn router_forwarding_capable(&self, rid: u32, root: u32) -> bool {
        rid == root
            || self
                .router_lsas
                .get(&rid)
                .map(|b| b.options & OSPF_V3_OPT_R != 0)
                .unwrap_or(false)
    }
}

/// Run the OSPFv3 intra-area shortest-path calculation (RFC 5340 section 4.8)
/// starting at the Router vertex `root` - legacy-LSA reception mode
/// (RFC 8362 section 6.2: Extended LSAs in the database are stored and
/// re-flooded but take no part in the calculation). See
/// [`run_spf_v3_extended`] for the full Extended-LSA mode.
///
/// The tree is built from Router-LSAs (0x2001) and Network-LSAs (0x2002)
/// exactly as in v2; the differences are the next-hop model and the
/// prefix attachment:
///
/// - the next hop of a direct p2p neighbor is the neighbor's link-local
///   address, read from its Link-LSA with Link State ID = the Neighbor
///   Interface ID of our p2p link (section 16.1.1 v3 form), and the outgoing
///   Interface ID is the Interface ID field of our own p2p link;
/// - routers on a directly attached transit network resolve their
///   link-local through their back-link: their Router-LSA transit link
///   pointing at the network carries the Interface ID they use there,
///   which indexes their Link-LSA;
/// - deeper vertices inherit their parent's next hop (section 16.1.1 (2)-(3));
/// - the prefixes themselves arrive via Intra-Area-Prefix-LSAs attached
///   to Router- or Network-LSAs (section 4.4.3.9) - only the NU bit excludes
///   prefixes from the unicast calculation (section 4.8.1).
///
/// Unresolvable next hops (missing Link-LSAs) still admit the vertex to
/// the tree but leave the route without a gateway - the embedder
/// decides whether to keep it.
pub fn run_spf_v3(lsdb: &Lsdb, root: u32) -> SpfResultV3 {
    let srv6 = crate::srv6db::Srv6Database::from_lsdb(lsdb);
    run_spf_v3_mode_with_srv6(lsdb, root, false, &srv6)
}

/// The full Extended-LSA reception mode of [`run_spf_v3`] (RFC 8362
/// section 6.1): a speaker's E-Router-LSA (0xA021) supplies its vertex links,
/// E-Network-LSAs (0xA022) the transit vertices, E-Link-LSAs (0x8028)
/// the link-local resolution and E-Intra-Area-Prefix-LSAs (0xA029) the
/// prefixes - each overriding the same speaker's legacy LSA when both
/// exist, so an area migrates router by router. Speakers without
/// Extended LSAs keep their legacy topology.
pub fn run_spf_v3_extended(lsdb: &Lsdb, root: u32) -> SpfResultV3 {
    let srv6 = crate::srv6db::Srv6Database::from_lsdb(lsdb);
    run_spf_v3_mode_with_srv6(lsdb, root, true, &srv6)
}

/// Variant of [`run_spf_v3`] that takes a pre-projected SRv6 database (RFC 9513
/// section 2/section 5). The SRv6 database is a pure projection of the LSDB's
/// Router-Information LSAs (function code 12), Locator LSAs (function code 42)
/// and E-Router-LSAs (0xA021); re-running SPF on a stable LSDB re-projects it
/// from scratch on every call. A caller that drives SPF repeatedly against the
/// same area LSDB (the daemon's [`DefaultRouter`](lr_router::DefaultRouter)
/// recompute loop) can cache the projection keyed by [`Lsdb::version`] and pass
/// the cached value in here, avoiding the O(LSDB) re-walk on every SPF run.
///
/// `srv6` **must** be derived from the same `lsdb` (no intervening
/// `install` / `remove` / `age_out` / `refresh_due` that changed the
/// body of any LSA the SRv6 database consumes). The cache owner is
/// responsible for invalidation; the function does not re-check.
pub fn run_spf_v3_with_srv6(
    lsdb: &Lsdb,
    root: u32,
    srv6: &crate::srv6db::Srv6Database,
) -> SpfResultV3 {
    run_spf_v3_mode_with_srv6(lsdb, root, false, srv6)
}

/// Variant of [`run_spf_v3_extended`] taking a pre-projected SRv6
/// database - see [`run_spf_v3_with_srv6`] for the caching contract.
pub fn run_spf_v3_extended_with_srv6(
    lsdb: &Lsdb,
    root: u32,
    srv6: &crate::srv6db::Srv6Database,
) -> SpfResultV3 {
    run_spf_v3_mode_with_srv6(lsdb, root, true, srv6)
}

fn run_spf_v3_mode_with_srv6(
    lsdb: &Lsdb,
    root: u32,
    extended: bool,
    srv6: &crate::srv6db::Srv6Database,
) -> SpfResultV3 {
    let topo = V3Topology::from_lsdb(lsdb, extended);
    let mut result = SpfResultV3 {
        router_options: topo.router_options.clone(),
        ..SpfResultV3::default()
    };
    let mut parents: BTreeMap<V3VertexId, V3VertexId> = BTreeMap::new();
    let root_id = V3VertexId::Router(root);
    // Distances keyed by the v3 vertex id.
    let mut dist: BTreeMap<V3VertexId, u64> = BTreeMap::new();
    dist.insert(root_id, 0);

    // Min-heap over (distance, vertex) pairs.
    let mut queue: BinaryHeap<(std::cmp::Reverse<u64>, V3VertexId)> = BinaryHeap::new();
    queue.push((std::cmp::Reverse(0), root_id));

    let relax = |dist: &mut BTreeMap<V3VertexId, u64>,
                 result: &mut SpfResultV3,
                 parents: &mut BTreeMap<V3VertexId, V3VertexId>,
                 queue: &mut BinaryHeap<(std::cmp::Reverse<u64>, V3VertexId)>,
                 from: V3VertexId,
                 target: V3VertexId,
                 new_dist: u64,
                 next_hops: Vec<V3NextHop>| {
        let prev = dist.get(&target).copied().unwrap_or(u64::MAX);
        if new_dist < prev {
            // Strictly better path: rebuild the distance, parent and
            // next-hop set wholesale; an empty set means the vertex is
            // reachable but no gateway resolves.
            dist.insert(target, new_dist);
            result.vertices.insert(target, new_dist);
            parents.insert(target, from);
            if next_hops.is_empty() {
                result.next_hops.remove(&target);
            } else {
                result.next_hops.insert(target, next_hops);
            }
            queue.push((std::cmp::Reverse(new_dist), target));
        } else if new_dist == prev {
            // ECMP (RFC 2328 section 16.1 (4) carried into RFC 5340 section
            // 4.8): an equal-distance path keeps the first parent (so the tree
            // shape stays deterministic) but its next hops join the ECMP set.
            // De-duplicate by (link_local, interface_id) so the same neighbour
            // reached via two transit networks does not double-count. An empty
            // set resolves nothing and is silently dropped.
            if !next_hops.is_empty() {
                let entry = result.next_hops.entry(target).or_default();
                for nh in next_hops {
                    if !entry.iter().any(|h| h == &nh) {
                        entry.push(nh);
                    }
                }
            }
        }
    };

    while let Some((_, v_id)) = queue.pop() {
        let Some(&current_dist) = dist.get(&v_id) else {
            continue;
        };
        match v_id {
            V3VertexId::Router(rid) => {
                let Some(body) = topo.router_lsas.get(&rid) else {
                    continue;
                };
                // RFC 5340 section 4.8.1 (erratum 2078): a router other than
                // the root whose R-bit is clear stays on the tree as a
                // destination - the vertex and its distance were
                // already recorded - but its links are not examined,
                // so no traffic transits through it. BIRD's
                // `spfa_process_rt` gates at the same place ("skip
                // links from non-routing nodes"); FRR pops the vertex,
                // installs it and skips its links
                // (`ospf6_router_is_stub_router`).
                if !topo.router_forwarding_capable(rid, root) {
                    continue;
                }
                for link in &body.links {
                    match link.link_type {
                        x if x == LINK_TYPE_POINTTOPOINT || x == LINK_TYPE_VIRTUAL => {
                            let target = V3VertexId::Router(link.neighbor_router_id);
                            if !topo.router_v6_capable(link.neighbor_router_id) {
                                continue;
                            }
                            if !topo.has_backlink(link.neighbor_router_id, rid) {
                                continue;
                            }
                            let next_hops: Vec<V3NextHop> = if rid == root {
                                topo.link_local_of(
                                    link.neighbor_router_id,
                                    link.neighbor_interface_id,
                                )
                                .map(|ll| V3NextHop {
                                    link_local: IpAddr::V6(ll),
                                    interface_id: link.interface_id,
                                })
                                .into_iter()
                                .collect()
                            } else {
                                // Deeper vertices inherit the parent's full
                                // equal-cost next-hop set (RFC 2328 section
                                // 16.1 (4) carried into RFC 5340 section 4.8).
                                result.next_hops.get(&v_id).cloned().unwrap_or_default()
                            };
                            relax(
                                &mut dist,
                                &mut result,
                                &mut parents,
                                &mut queue,
                                v_id,
                                target,
                                current_dist + u64::from(link.metric),
                                next_hops,
                            );
                            if rid == root && x == LINK_TYPE_POINTTOPOINT {
                                result.adjacent_routers.insert(link.neighbor_router_id);
                            }
                        }
                        x if x == LINK_TYPE_TRANSIT => {
                            let target = V3VertexId::Network(
                                link.neighbor_router_id,
                                link.neighbor_interface_id,
                            );
                            // Backlink: the Network-LSA must exist and
                            // list this router as attached (section 16.1 for
                            // v3 - bidirectional connectivity).
                            let listed = topo
                                .network_lsas
                                .get(&(link.neighbor_router_id, link.neighbor_interface_id))
                                .map(|net| net.routers.contains(&rid))
                                .unwrap_or(false);
                            if !listed {
                                continue;
                            }
                            let next_hops: Vec<V3NextHop> = if rid == root {
                                Vec::new() // directly connected
                            } else {
                                result.next_hops.get(&v_id).cloned().unwrap_or_default()
                            };
                            relax(
                                &mut dist,
                                &mut result,
                                &mut parents,
                                &mut queue,
                                v_id,
                                target,
                                current_dist + u64::from(link.metric),
                                next_hops,
                            );
                        }
                        _ => {}
                    }
                }
            }
            V3VertexId::Network(dr_rid, dr_ifid) => {
                let Some(net) = topo.network_lsas.get(&(dr_rid, dr_ifid)) else {
                    continue;
                };
                // section 4.8: transit networks cost nothing to traverse -
                // attached routers relax at the network's distance.
                let direct_net = parents.get(&v_id) == Some(&V3VertexId::Router(root));
                for &r in &net.routers {
                    // section 16.1 step (2)(b) carried into RFC 5340 section
                    // 4.8: the attached router's own Router-LSA must carry a
                    // transit link back to this network - the same
                    // bidirectional gate the v2 calculation runs for every
                    // attached router (`router_backlinks`). The router->network
                    // direction already checks that the Network-LSA lists the
                    // router; a router listed by a stale or forged Network-LSA
                    // but without its own transit link (a DR-change window, a
                    // malicious router) must not enter the tree through this
                    // edge.
                    let target = V3VertexId::Router(r);
                    // RFC 5340 section 4.8.1: a Router-LSA without the V6-bit
                    // is excluded from the IPv6 calculation - the same
                    // candidate gate the p2p arm applies (erratum 2078
                    // keeps it on the link, not on the pop).
                    if !topo.router_v6_capable(r) {
                        continue;
                    }
                    let Some(backlink) = topo.interface_on_network(r, dr_rid, dr_ifid) else {
                        continue;
                    };
                    let next_hops: Vec<V3NextHop> = if direct_net && r != root {
                        // Resolve through the back-link transit entry,
                        // then the Link-LSA (see `interface_on_network`).
                        topo.link_local_of(r, backlink)
                            .map(|ll| V3NextHop {
                                link_local: IpAddr::V6(ll),
                                // Our outgoing interface is the Interface
                                // ID of the ROOT's transit link toward
                                // this network - recovered from the
                                // root's own Router-LSA below.
                                interface_id: topo
                                    .router_lsas
                                    .get(&root)
                                    .and_then(|b| {
                                        b.links.iter().find_map(|l| {
                                            (l.link_type == LINK_TYPE_TRANSIT
                                                && l.neighbor_router_id == dr_rid
                                                && l.neighbor_interface_id == dr_ifid)
                                                .then_some(l.interface_id)
                                        })
                                    })
                                    .unwrap_or(0),
                            })
                            .into_iter()
                            .collect()
                    } else {
                        // A router behind a deeper network inherits the network
                        // vertex's full equal-cost next-hop set (RFC 2328
                        // section 16.1 (4) carried into RFC 5340 section 4.8).
                        result.next_hops.get(&v_id).cloned().unwrap_or_default()
                    };
                    relax(
                        &mut dist,
                        &mut result,
                        &mut parents,
                        &mut queue,
                        v_id,
                        target,
                        current_dist,
                        next_hops,
                    );
                    if direct_net && r != root {
                        result.adjacent_routers.insert(r);
                    }
                }
            }
        }
    }

    // Attach the Intra-Area-Prefix-LSA prefixes (section 4.8.1): the metric of
    // a prefix is the distance of its referenced vertex, deduplicated
    // per prefix keeping the lowest metric (lowest advertising router on
    // ties, for determinism).
    let mut best: BTreeMap<Prefix, (SpfRoute, u32)> = BTreeMap::new();
    for (ref_type, ref_ls_id, ref_adv, prefixes) in &topo.intra_prefixes {
        let vertex = match *ref_type {
            x if x == LS_TYPE_ROUTER || x == LS_TYPE_E_ROUTER => V3VertexId::Router(*ref_adv),
            x if x == LS_TYPE_NETWORK || x == LS_TYPE_E_NETWORK => {
                V3VertexId::Network(*ref_adv, *ref_ls_id)
            }
            _ => continue,
        };
        let Some(&d) = dist.get(&vertex) else {
            continue;
        };
        let next_hop: Vec<IpAddr> = result
            .next_hops
            .get(&vertex)
            .map(|v| v.iter().map(|nh| nh.link_local).collect())
            .unwrap_or_default();
        for p in prefixes {
            // section 4.8.1: only NU excludes a prefix from unicast
            // calculation.
            if p.options & PREFIX_OPT_NU != 0 {
                continue;
            }
            let prefix = Prefix::new_v6(p.addr, p.prefix_len);
            let route = SpfRoute {
                prefix,
                metric: d,
                next_hop: next_hop.clone(),
                border_router: None,
                // The Intra-Area-Prefix-LSA references the vertex
                // (Router-LSA or Network-LSA) whose distance the
                // prefixes inherit; `*ref_adv` is that reference's
                // advertising router - for Router references, the
                // router's own Router-ID; for Network references, the
                // DR's Router-ID (the Network-LSA's advertising
                // router, RFC 5340 section A.4.3). In both cases it is the
                // OSPF Router-ID of the LSA the prefix originated from
                // - the value the policy DSL's `ospf.router_id`
                // accessor surfaces.
                router_id: Some(*ref_adv),
            };
            let replace = match best.get(&prefix) {
                None => true,
                Some((cur, cur_adv)) => {
                    route.metric < cur.metric || (route.metric == cur.metric && *ref_adv < *cur_adv)
                }
            };
            if replace {
                best.insert(prefix, (route, *ref_adv));
            }
        }
    }
    result.routes = best.into_values().map(|(r, _)| r).collect();

    // Attach the SRv6 locators (RFC 9513 section 5). The route type in each
    // locator TLV selects the reachability calculation, mirroring the
    // OSPFv3 rules for the corresponding LSA type:
    //
    // - INTRA_AREA (1): the locator is in the same area; the
    //   advertising router is the locator's owner. The metric is the
    //   SPF distance to that router (the TLV metric is informational
    //   - the owner reports 0 for its own locator).
    // - INTER_AREA (2): the advertising router is the ABR; the
    //   metric is the SPF distance to the ABR plus the TLV metric
    //   (the ABR's reported distance to the locator in the remote
    //   area) - the same shape as a v3 inter-area summary route.
    // - AS_EXTERNAL_1 (3) / NSSA_1 (5): the advertising router is the
    //   ASBR / NSSA ASBR; the metric is the SPF distance to the ASBR
    //   plus the TLV metric (type-1 external: the external metric is
    //   added to the internal cost).
    // - AS_EXTERNAL_2 (4) / NSSA_2 (6): the metric is the TLV metric
    //   only (type-2 external: the external metric dominates). The
    //   SPF distance to the ASBR is recorded as `internal_cost` so
    //   the embedder can apply the section 16.4 (6) tie-break ("smaller
    //   external metric wins; tie-break by smaller internal cost")
    //   across locators covering the same prefix.
    //
    // Locators with the unreachable TLV metric (0xFFFFFFFF) or a
    // route type outside 1-6 never reach here - the SRv6 database
    // projection drops them. Locators whose advertising router is
    // unreachable from the root (no SPF distance) are skipped - the
    // ABR / ASBR has no first hop, so the locator's first hop is
    // undefined and the route would be uninstallable. The section 7.1
    // duplicate preference is applied inside the projection; the
    // router layer applies the section 5 preference for prefix reachability
    // advertisements covering the same prefix and gates on the
    // receiver's supported algorithms (neither is LSDB data).
    //
    // The SRv6 database is supplied by the caller (the cache owner).
    // The historical re-projection `Srv6Database::from_lsdb(lsdb)`
    // happened unconditionally on every SPF run - `from_lsdb` walks
    // the entire area LSDB. The cache keyed on `Lsdb::version`
    // invalidates only when the LSDB body changes, so a stable LSDB
    // (refresh ticks that rewrite the same body under a new sequence
    // number, age updates that don't change the body, periodic SPF
    // re-runs against the same LSDB) re-uses the prior projection
    // without re-walking every LSA.
    let mut locators = Vec::new();
    for (&adv, node) in &srv6.nodes {
        for loc in &node.locators {
            if loc.is_unreachable() {
                continue;
            }
            let vertex = V3VertexId::Router(adv);
            let Some(&internal_cost) = dist.get(&vertex) else {
                continue;
            };
            // RFC 9513 section 5 + RFC 2328 section 16.4 (type-2 ordering): the
            // route type chooses the metric shape. Type-2 routes
            // keep the TLV metric as the primary metric and let the
            // SPF distance to the ASBR break ties; the other route
            // types fold the SPF distance into the metric (intra-
            // area: it *is* the metric; type-1 / inter-area: the TLV
            // metric is added to it).
            let metric = match loc.route_type {
                locator_route_type::INTRA_AREA => internal_cost,
                locator_route_type::INTER_AREA
                | locator_route_type::AS_EXTERNAL_1
                | locator_route_type::NSSA_1 => internal_cost.saturating_add(u64::from(loc.metric)),
                locator_route_type::AS_EXTERNAL_2 | locator_route_type::NSSA_2 => {
                    u64::from(loc.metric)
                }
                // Unsupported route types never reach the projection
                // (section 7.1 ignores the TLV), so this arm is unreachable;
                // `Other` keeps the match exhaustive over `u8`.
                _ => continue,
            };
            let next_hop: Vec<IpAddr> = if adv == root {
                Vec::new()
            } else {
                result
                    .next_hops
                    .get(&vertex)
                    .map(|v| v.iter().map(|nh| nh.link_local).collect())
                    .unwrap_or_default()
            };
            locators.push(SpfLocatorRoute {
                prefix: loc.prefix,
                algorithm: loc.algorithm,
                metric,
                internal_cost,
                route_type: loc.route_type,
                next_hop,
                advertising_router: adv,
            });
        }
    }
    result.locators = locators;
    result
}

/// RFC 5340 section 4.8.3: inter-area route calculation from
/// inter-area-prefix-LSAs (0x2003) - the v3 form of RFC 2328 section 16.2 -
/// in legacy-LSA reception mode (RFC 8362 section 6.2). See
/// [`summary_routes_v3_extended`].
///
/// Every 0x2003 LSA whose advertising border router is reachable
/// through the intra-area v3 tree contributes a candidate route with
/// metric `dist(border router) + summary metric`. The v3 deviations
/// from the v2 calculation (section 4.8.3):
///
/// - the prefix travels in the LSA body (the Link State ID has lost
///   its addressing semantics);
/// - prefixes carrying the NU bit in their PrefixOptions are ignored
///   by the calculation;
/// - the LSInfinity metric (`0x00ff_ffff`) still marks unreachable.
///
/// ECMP (RFC 2328 section 16.1 (4) carried into RFC 5340 section 4.8.3): when
/// several border routers advertise the same prefix at the same total
/// metric, every border router's resolved link-local first hop is
/// collected into one `SpfRoute` with a multi-valued `next_hop`. The
/// lowest border router ID stays in `border_router` for the
/// `ospf.router_id` accessor; the route's full ECMP set is what an
/// embedder installs. A later border router that beats the current
/// best metric *replaces* the candidate wholesale. Callers must merge
/// the result with the intra-area routes of the same area so that
/// intra-area paths always win for an identical prefix (section 16.2 (b)).
pub fn summary_routes_v3(lsdb: &Lsdb, result: &SpfResultV3) -> Vec<SpfRoute> {
    summary_routes_v3_mode(lsdb, result, false)
}

/// The full Extended-LSA mode of [`summary_routes_v3`] (RFC 8362 section 6.1):
/// E-Inter-Area-Prefix-LSAs (0xA023) contribute alongside the legacy
/// 0x2003 summaries under the same best-per-prefix rule (a border
/// router advertises each prefix in exactly one form; a same-prefix
/// dual advertisement yields an identical route).
pub fn summary_routes_v3_extended(lsdb: &Lsdb, result: &SpfResultV3) -> Vec<SpfRoute> {
    summary_routes_v3_mode(lsdb, result, true)
}

pub(crate) fn summary_routes_v3_mode(
    lsdb: &Lsdb,
    result: &SpfResultV3,
    extended: bool,
) -> Vec<SpfRoute> {
    // LSInfinity - a summary metric that means "unreachable" (section 16.2,
    // section 4.8.3 carries it over). Same constant the v2 calculation uses.
    const LS_INFINITY: u32 = 0x00ff_ffff;
    let mut best: BTreeMap<Prefix, (SpfRoute, u32)> = BTreeMap::new();
    for (key, entry) in lsdb.iter() {
        let e_type = key.ls_type == LS_TYPE_E_INTER_PREFIX;
        if key.ls_type != LS_TYPE_INTER_PREFIX && !(extended && e_type) {
            continue;
        }
        // (a) The border router must be reachable via intra-area paths.
        let Some(&dist) = result
            .vertices
            .get(&V3VertexId::Router(key.advertising_router))
        else {
            continue;
        };
        let body = if e_type {
            match crate::lsa::EInterAreaPrefixLsaBody::decode(&entry.lsa.body) {
                Some(b) => (
                    b.0.metric,
                    b.0.prefix.prefix_len,
                    b.0.prefix.options,
                    b.0.prefix.addr,
                ),
                None => continue,
            }
        } else {
            match decode_v3_inter_area_prefix_body(&entry.lsa.body) {
                Some(b) => (b.metric, b.prefix_len, b.prefix_options, {
                    let mut addr = [0u8; 16];
                    let n = b.prefix_bytes.len().min(16);
                    addr[..n].copy_from_slice(&b.prefix_bytes[..n]);
                    addr
                }),
                None => continue,
            }
        };
        let (metric, prefix_len, prefix_options, addr) = body;
        if metric >= LS_INFINITY {
            continue;
        }
        // (b) section 4.8.3: NU-marked prefixes take no part in the
        // inter-area calculation.
        if prefix_options & PREFIX_OPT_NU != 0 {
            continue;
        }
        let prefix = Prefix::new_v6(addr, prefix_len);
        // The border router's full ECMP next-hop set - every link-local
        // the intra-area SPF recorded for it. Inter-area routes inherit
        // that set wholesale so a controller can ECMP across the same
        // first hops the intra-area tree would.
        let border_nexthops: Vec<IpAddr> = result
            .next_hops
            .get(&V3VertexId::Router(key.advertising_router))
            .map(|v| v.iter().map(|nh| nh.link_local).collect())
            .unwrap_or_default();
        let candidate_metric = dist + u64::from(metric);
        match best.get(&prefix) {
            None => {
                best.insert(
                    prefix,
                    (
                        SpfRoute {
                            prefix,
                            metric: candidate_metric,
                            next_hop: border_nexthops,
                            border_router: Some(key.advertising_router),
                            // The v3 inter-area-prefix-LSA's advertising
                            // router IS the ABR that originated it (RFC
                            // 5340 section A.4.3 Inter-Area-Prefix-LSA), so the
                            // originating LSA's advertising router matches
                            // the border_router value the inter-area route
                            // computation already records.
                            router_id: Some(key.advertising_router),
                        },
                        key.advertising_router,
                    ),
                );
            }
            Some((cur, _cur_border)) => {
                if candidate_metric < cur.metric {
                    best.insert(
                        prefix,
                        (
                            SpfRoute {
                                prefix,
                                metric: candidate_metric,
                                next_hop: border_nexthops,
                                border_router: Some(key.advertising_router),
                                router_id: Some(key.advertising_router),
                            },
                            key.advertising_router,
                        ),
                    );
                } else if candidate_metric == cur.metric {
                    // ECMP at equal cost - collect this ABR's next hops
                    // into the existing route's set, de-duplicated.
                    let cur = best.get_mut(&prefix).unwrap();
                    for nh in border_nexthops {
                        if !cur.0.next_hop.contains(&nh) {
                            cur.0.next_hop.push(nh);
                        }
                    }
                }
            }
        }
    }
    best.into_values().map(|(route, _)| route).collect()
}

#[cfg(test)]
#[path = "spf_v3_tests.rs"]
mod v3_tests;
