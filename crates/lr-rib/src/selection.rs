//! Route selection algorithms.
//!
//! Per-protocol comparators (BGP best-path RFC 4271 §9.1.2, OSPF lowest
//! metric, Babel feasibility + lowest metric). A general comparator orders
//! by (admin_distance, metric, age, protocol, origin) — the embedder can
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
        // 3. age — the earlier arrival wins. `age_ms` is the arrival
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
        // 5. Locally-originated routes (`RouteOrigin::proto == 2` — BGP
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

    /// BGP best-path per RFC 4271 §9.1.2. Returns the best route.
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
    pub fn select(routes: &[Route]) -> Option<&Route> {
        routes.iter().min_by(|a, b| Self::compare(a, b))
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
        let routes = [
            route(Preference::new(20, 100), Protocol::Bgp, 0),
            route(Preference::new(20, 50), Protocol::Bgp, 0),
        ];
        let best = RouteSelector::select(&routes).unwrap();
        assert_eq!(best.preference.metric, 50);
    }

    #[test]
    fn younger_age_wins_on_tie() {
        let routes = [
            route(Preference::new(20, 100), Protocol::Bgp, 100),
            route(Preference::new(20, 100), Protocol::Bgp, 50),
        ];
        let best = RouteSelector::select(&routes).unwrap();
        assert_eq!(best.age_ms, 50);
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

        // The mixed comparator orders by admin distance and metric.
        assert_eq!(
            RouteSelector::select(&routes).unwrap().preference.metric,
            50
        );
        // RFC 4271 §9.1.2.2 compares LOCAL_PREF before any metric.
        assert_eq!(
            RouteSelector::select_bgp(&routes)
                .unwrap()
                .preference
                .metric,
            100
        );
    }
}
