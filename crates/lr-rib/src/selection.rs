//! Route selection algorithms.
//!
//! Per-protocol comparators (BGP best-path RFC 4271 section 9.1.2, OSPF lowest
//! metric, Babel feasibility + lowest metric). A general comparator orders
//! by (admin_distance, metric, age, protocol, origin) - the embedder can
//! override.

use lr_core::rib::{Protocol, Route};

/// Per-protocol route selector. The default impl orders by admin distance,
/// then metric, then age, then origin.
pub struct RouteSelector;

impl RouteSelector {
    /// Compare two routes for best-path selection. Returns `Less` if `a` is
    /// preferred over `b`.
    pub fn compare(a: &Route, b: &Route) -> core::cmp::Ordering {
        // 1. admin distance
        let by_admin = a
            .preference
            .admin_distance
            .cmp(&b.preference.admin_distance);
        if by_admin != core::cmp::Ordering::Equal {
            return by_admin;
        }
        // 2. metric (lower is better)
        let by_metric = a.preference.metric.cmp(&b.preference.metric);
        if by_metric != core::cmp::Ordering::Equal {
            return by_metric;
        }
        // 3. age - the earlier arrival wins. `age_ms` is the arrival
        // timestamp (every re-import refreshes it), so the route that
        // entered first keeps the slot: a stable tie-break against
        // re-import churn, not a freshness preference.
        let by_age = a.age_ms.cmp(&b.age_ms);
        if by_age != core::cmp::Ordering::Equal {
            return by_age;
        }
        // 4. protocol priority
        let by_proto = proto_priority(a.protocol).cmp(&proto_priority(b.protocol));
        if by_proto != core::cmp::Ordering::Equal {
            return by_proto;
        }
        // 5. Locally-originated routes (`RouteOrigin::proto == 2` - BGP
        // network origination, aggregates, redistributed copies; static
        // routes) win over peer-learned ones at equal standing. Mirrors
        // the BGP comparator's local-route step (FRR bestpath step 3)
        // for the mixed sets the merged decision process ranks:
        // without it, a redistributed copy against an equal-distance
        // peer path fell through to insertion order.
        let local_a = a.origin.proto == 2;
        let local_b = b.origin.proto == 2;
        if local_a != local_b {
            return if local_a {
                core::cmp::Ordering::Less
            } else {
                core::cmp::Ordering::Greater
            };
        }
        core::cmp::Ordering::Equal
    }

    /// BGP best-path per RFC 4271 section 9.1.2. Returns the best route.
    ///
    /// Delegates to [`lr_bgp::best_path::BestPath`], the same decision
    /// process the router runs over a BGP-only candidate set. The
    /// default [`lr_bgp::best_path::BestPathConfig`] applies the RFC
    /// order; embedders that need non-default knobs (MED handling,
    /// multipath, IGP metric comparison) call `BestPath` directly.
    pub fn select_bgp(routes: &[Route]) -> Option<&Route> {
        lr_bgp::best_path::BestPath::select(routes, &lr_bgp::best_path::BestPathConfig::default())
    }

    /// Select the best route across a heterogeneous set.
    ///
    /// FRR's two layers, in one pass over the candidates: each
    /// protocol's paths first compete among themselves - BGP paths
    /// through the full RFC 4271 section 9.1.2 decision process (the layer
    /// `bgpd` runs before submitting its single best path to zebra,
    /// including the locally-originated step that lets a redistributed
    /// copy outrank a peer-learned path *inside* BGP), every other
    /// protocol by its intra-protocol (metric, age) order - and the
    /// per-protocol winners then arbitrate by administrative distance
    /// (the zebra layer). A flat distance-first ordering over every
    /// candidate would rank BGP paths by the AS-path-length metric
    /// instead of the decision process, and would let an eBGP-learned
    /// path (distance 20) evict a locally originated copy (distance
    /// 200) before the BGP process ever got to rank its own paths.
    pub fn select(routes: &[Route]) -> Option<&Route> {
        let bgp_cfg = lr_bgp::best_path::BestPathConfig::default();
        let mut winners: Vec<&Route> = Vec::new();
        let mut bgp_best: Option<&Route> = None;
        for r in routes {
            if r.protocol == Protocol::Bgp {
                // The BGP layer: `BestPath::compare` is the pairwise
                // form of the decision process `select_bgp` runs. A
                // tie keeps the first-seen path - the incumbent rule
                // `BestPath::select` itself applies (an `Equal` pair,
                // two Add-Path paths from one peer whose every
                // decision step matches, must not let the
                // later-iterated path take the slot, or the winner
                // depends on map iteration order and re-selects churn
                // the Adj-RIB-Out).
                bgp_best = Some(match bgp_best {
                    None => r,
                    Some(incumbent) => {
                        match lr_bgp::best_path::BestPath::compare(r, incumbent, &bgp_cfg) {
                            core::cmp::Ordering::Less => r,
                            _ => incumbent,
                        }
                    }
                });
            } else {
                match winners.iter_mut().find(|w| w.protocol == r.protocol) {
                    Some(w) => {
                        if Self::compare(r, w).is_lt() {
                            *w = r;
                        }
                    }
                    None => winners.push(r),
                }
            }
        }
        if let Some(best_bgp) = bgp_best {
            winners.push(best_bgp);
        }
        // The zebra layer: the per-protocol winners arbitrate by
        // admin distance, then metric, age, protocol and local
        // standing - [`Self::compare`].
        winners.into_iter().min_by(|a, b| Self::compare(a, b))
    }
}

fn proto_priority(p: Protocol) -> u8 {
    match p {
        Protocol::Connected => 0,
        Protocol::Static => 1,
        Protocol::Bgp => 2,
        Protocol::Ospfv2 | Protocol::Ospfv3 => 3,
        Protocol::Babel => 4,
        Protocol::Other(_) => 9,
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lr_core::addr::Prefix;
    use lr_core::nlri::NlriFamily;
    use lr_core::rib::{Preference, Protocol, Route, RouteKey, RouteOrigin};

    fn route(pref: Preference, protocol: Protocol, age: u64) -> Route {
        Route {
            key: RouteKey::new(Prefix::new_v4([10, 0, 0, 0], 8), NlriFamily::IPV4_UNICAST),
            origin: RouteOrigin { proto: 0, peer: 0 },
            protocol,
            preference: pref,
            next_hop: None,
            attributes: lr_core::attr::Attributes::new(),
            age_ms: age,
            path_id: 0,
            tag: None,
        }
    }

    #[test]
    fn lower_admin_distance_wins() {
        let routes = [
            route(Preference::new(20, 100), Protocol::Bgp, 0),
            route(Preference::new(110, 10), Protocol::Ospfv2, 0),
        ];
        assert_eq!(
            RouteSelector::select(&routes).unwrap().protocol,
            Protocol::Bgp
        );
    }

    #[test]
    fn lower_metric_wins_same_admin_distance() {
        // OSPF candidates: layer 1 ranks same-protocol candidates by
        // metric - the zebra-layer flat order never sees both.
        let routes = [
            route(Preference::new(110, 100), Protocol::Ospfv2, 0),
            route(Preference::new(110, 50), Protocol::Ospfv2, 0),
        ];
        let best = RouteSelector::select(&routes).unwrap();
        assert_eq!(best.preference.metric, 50);
    }

    #[test]
    fn younger_age_wins_on_tie() {
        // The age tiebreak lives in `RouteSelector::compare`, which
        // ranks the non-BGP protocols' winners (and the zebra layer);
        // the BGP layer runs `BestPath::compare`, whose decision
        // steps have no age. Two same-metric OSPF candidates: the
        // earlier arrival (smaller `age_ms` stamp) keeps the slot.
        let routes = [
            route(Preference::new(110, 100), Protocol::Ospfv2, 100),
            route(Preference::new(110, 100), Protocol::Ospfv2, 50),
        ];
        let best = RouteSelector::select(&routes).unwrap();
        assert_eq!(best.age_ms, 50);
    }

    #[test]
    fn bgp_tie_keeps_the_first_seen_path() {
        // Two BGP candidates whose every decision step ties (same
        // peer, same attributes, no age inside `BestPath::compare`)
        // are an `Ordering::Equal` pair. The winner must be the
        // first-seen path - the same winner `select_bgp`'s `min_by`
        // picks - not whichever path map iteration happened to visit
        // later. A tie that flipped with iteration order made every
        // re-select churn the Adj-RIB-Out for Add-Path peers.
        let first = route(Preference::new(20, 100), Protocol::Bgp, 100);
        let second = route(Preference::new(20, 100), Protocol::Bgp, 50);
        let routes = [first.clone(), second];
        assert_eq!(RouteSelector::select(&routes).unwrap().age_ms, first.age_ms);
        assert_eq!(
            RouteSelector::select_bgp(&routes).unwrap().age_ms,
            first.age_ms
        );
    }

    #[test]
    fn select_bgp_uses_rfc4271_local_pref_not_admin_metric() {
        use lr_core::attr::{AttrTag, Attribute};

        fn with_local_pref(mut r: Route, value: u32) -> Route {
            r.attributes.insert(Attribute {
                tag: AttrTag(lr_bgp::path::AttrType::LocalPref.to_u8()),
                flags: 0x40,
                value: value.to_be_bytes().to_vec(),
            });
            r
        }

        let preferred = with_local_pref(route(Preference::new(20, 100), Protocol::Bgp, 0), 200);
        let metric_better = with_local_pref(route(Preference::new(20, 50), Protocol::Bgp, 0), 100);
        let routes = [preferred, metric_better];

        // RFC 4271 section 9.1.1 sets the degree of preference from
        // LOCAL_PREF before any metric, and
        // the mixed selector runs that decision process as its BGP
        // layer - the flat admin-and-metric order is gone.
        assert_eq!(
            RouteSelector::select(&routes).unwrap().preference.metric,
            100
        );
        assert_eq!(
            RouteSelector::select_bgp(&routes)
                .unwrap()
                .preference
                .metric,
            100
        );
    }

    #[test]
    fn ibgp_distance_loses_to_ospf_ebgp_wins() {
        // FRR `distance bgp 20 200 200` over OSPF 110: the eBGP-learned
        // path (20) outranks OSPF, the iBGP-learned path (200) does
        // not - the deployment shape "iBGP backup, OSPF primary".
        let ospf = route(Preference::new(110, 10), Protocol::Ospfv2, 0);
        let ibgp = route(Preference::new(200, 10), Protocol::Bgp, 0);
        let ebgp = route(Preference::new(20, 10), Protocol::Bgp, 0);
        assert_eq!(
            RouteSelector::select(&[ospf.clone(), ibgp])
                .unwrap()
                .protocol,
            Protocol::Ospfv2,
            "an iBGP path (200) must lose to OSPF (110)"
        );
        assert_eq!(
            RouteSelector::select(&[ospf, ebgp]).unwrap().protocol,
            Protocol::Bgp,
            "an eBGP path (20) must beat OSPF (110)"
        );
    }

    #[test]
    fn locally_originated_copy_outranks_a_peer_path_inside_bgp_only() {
        // The pipe-copy shape: a locally originated BGP copy (distance
        // 200) and a peer-learned path (20). Inside the BGP layer the
        // copy wins (FRR bgpd bestpath step: locally originated beats
        // peer-learned - the weight 32768 behaviour), but once another
        // protocol contributes, the zebra layer ranks the copy at its
        // local distance: the source protocol (OSPF 110) beats it, so a
        // redistribution loop cannot feed itself on distance.
        let mut copy = route(Preference::new(200, 10), Protocol::Bgp, 0);
        copy.origin.proto = 2;
        let peer_path = route(Preference::new(20, 10), Protocol::Bgp, 0);
        let ospf = route(Preference::new(110, 10), Protocol::Ospfv2, 0);
        // BGP only: the copy is BGP's submission to the zebra layer.
        assert_eq!(
            RouteSelector::select(&[peer_path.clone(), copy.clone()])
                .unwrap()
                .origin
                .proto,
            2
        );
        // Mixed: the OSPF source outranks the local-distance copy.
        assert_eq!(
            RouteSelector::select(&[copy, peer_path, ospf])
                .unwrap()
                .protocol,
            Protocol::Ospfv2
        );
    }
}
