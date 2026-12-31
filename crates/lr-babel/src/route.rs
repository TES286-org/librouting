//! Babel route table (RFC 8966 section 3.2). Implements Adj-RIB-In feasibility
//! tracking per source and selects best routes per destination.

use std::collections::BTreeMap;

use crate::metric::{feasible, METRIC_INFINITY};
use crate::source::SourcePrefix;
use lr_core::addr::Prefix;

/// Key for a route in the Babel table. Includes the destination prefix and
/// optional source-specific prefix.
#[derive(Debug, Clone, PartialEq, Eq, Hash, PartialOrd, Ord)]
pub struct RouteKey {
    pub destination: Prefix,
    pub source: Option<SourcePrefix>,
    pub router_id: [u8; 8],
}

/// A single Babel route entry.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct BabelRoute {
    pub key: RouteKey,
    pub seqno: u16,
    pub metric: u32,
    pub next_hop: lr_core::addr::IpAddr,
    pub feasible: bool,
    pub installed: bool,
}

/// Route expiry bookkeeping (RFC 8966 section 3.2.5) - reception metadata the
/// route itself does not carry: the interval the origin's Update
/// announced and when its last re-announcement was seen. Kept on the
/// side so [`BabelRoute`]'s equality (the Loc-RIB diff key) stays purely
/// protocol state.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct RouteTiming {
    interval_cs: u16,
    last_seen_ms: u64,
}

/// This implementation's route hold time for an announced interval, in
/// milliseconds: `max(interval_cs x 60, 30_000)` - 6x the Update
/// interval with a 30 s floor. `interval_cs` is the Babel Update TLV's
/// interval value (centiseconds), so `interval_cs / 100` seconds x 6.
///
/// The references: RFC 8966 section 3.5.3 requires the expiry timer to reset
/// to "a small multiple of the interval value included in the update"
/// and Appendix B's suggested default is 3.5x ("Route Expiry time: 3.5
/// times the advertised update interval") - BIRD's
/// `BABEL_ROUTE_EXPIRY_FACTOR` implements exactly that; babeld goes
/// one step further at 4.5x with a 15 s floor (`MAX((4 * interval) /
/// 100 + interval / 50, 15)` in route.c). The 6x / 30 s here is a
/// deliberate margin beyond both: lr installs routes into the kernel
/// FIB directly (no separate route cache to mask a gap), and on
/// tunnel interfaces (WireGuard and friends) a single lost Update -
/// a latency spike, a brief reordering - must not expire the route
/// into a batch withdrawal + re-install cycle, the "flaky Babel"
/// symptom. RFC 8966 lets a speaker pick a larger value; the trade is
/// slower staleness detection on a silent origin.
///
/// babeld's `route_old` (the route nearing expiry) reads the same
/// horizon: past 7/8 of the hold time a route is "old" for the
/// section 3.8.2.2 seqno-request decision, which is why this function is
/// public - the router's Babel runtime needs the horizon.
pub fn hold_ms(interval_cs: u16) -> u64 {
    (u64::from(interval_cs) * 60).max(30_000)
}

/// The key naming a source whose feasibility distance the table
/// tracks: the destination prefix, the source prefix when the route
/// is source-specific, and the router-id that originated the claim
/// (RFC 8966 section 3.5.2's source is the (router-id, prefix) pair - two
/// origins announcing the same destination are two sources with
/// independent feasibility distances).
type SourceKey = (Prefix, Option<Prefix>, [u8; 8]);

/// Babel route table: tracks routes per source-prefix tuple and selects
/// feasible best routes.
#[derive(Default)]
pub struct BabelRouteTable {
    routes: BTreeMap<RouteKey, BabelRoute>,
    /// Best-known feasible (seqno, metric) per source ([`SourceKey`]).
    feasible: BTreeMap<SourceKey, (u16, u32)>,
    /// Expiry clock per route (RFC 8966 section 3.2.5).
    timing: BTreeMap<RouteKey, RouteTiming>,
}

impl BabelRouteTable {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn insert(&mut self, route: BabelRoute) {
        self.insert_timed(route, 0, 0);
    }

    /// Insert one route together with its reception time and the
    /// interval its Update announced (RFC 8966 section 3.2.5): an exact
    /// re-announcement of the same claim (same source, same seqno, same
    /// metric) is a *refresh* - it must not re-enter the feasibility
    /// machinery, but it does push the expiry deadline out (the
    /// re-announcement is what keeps the route alive).
    ///
    /// Per RFC 8966 section 3.5.2, an infeasible update MUST be ignored: it
    /// must not displace an existing feasible route. This implementation
    /// keeps the feasible entry and skips the infeasible one, so
    /// `best_routes()` and `diff()` never turn a still-reachable prefix
    /// into a withdrawal. babeld's `update_route` ignores infeasible
    /// updates entirely (and optionally sends a unicast seqno request);
    /// this mirrors that.
    ///
    /// A retraction (metric `0xFFFF`, section 3.5.5) never meets that gate: a
    /// retraction the feasibility distance rejected would leave the
    /// stale route in place forever, so retractions are always
    /// admissible (babeld's `update_feasible`: "Retractions are always
    /// feasible"). babeld's `update_source` returns early on an INFINITY
    /// metric, so a retraction does not move the feasibility distance,
    /// and `route->time` only refreshes for a finite refmetric - the
    /// retracted entry keeps the deadline its last finite announcement
    /// set and expires on it. `best_routes()` skips retracted entries:
    /// they stay in the table (reachable via `get`/`iter`) until they
    /// expire, the shape babeld keeps for its seqno-request bookkeeping.
    pub fn insert_timed(&mut self, route: BabelRoute, interval_cs: u16, now_ms: u64) {
        let retraction = route.metric >= u32::from(METRIC_INFINITY);
        if retraction {
            // babeld's `update_route` ignores a retraction for a route
            // it never saw ("Somebody's retracting a route that we've
            // never seen"): there is nothing to retract, and an entry
            // keyed by the retraction alone would carry no expiry
            // deadline for `expire` to act on.
            if !self.routes.contains_key(&route.key) {
                return;
            }
        } else if let Some(prev) = self.routes.get(&route.key) {
            let timing = RouteTiming {
                interval_cs,
                last_seen_ms: now_ms,
            };
            if prev.seqno == route.seqno && prev.metric == route.metric {
                self.timing.insert(route.key, timing);
                return;
            }
        }
        let dst = route.key.destination;
        let src = route.key.source.as_ref().map(|s| s.prefix);
        let fd_key: SourceKey = (dst, src, route.key.router_id);
        let feas = self.feasible.get(&fd_key).copied();
        let is_feasible = match feas {
            Some((fs, fm)) => retraction || feasible(route.seqno, route.metric, fs, fm),
            None => true,
        };
        // RFC 8966 section 3.5.2: an infeasible update is ignored - it must
        // not displace an existing feasible route. The feasibility
        // distance stays unchanged so a future feasible update from
        // the same source can still be accepted. The caller (the
        // router's Babel runtime) is responsible for sending a
        // unicast seqno request when the infeasible update is from
        // the same neighbour as an existing route - babeld parity.
        if !is_feasible {
            return;
        }
        let mut r = route.clone();
        r.feasible = true;
        // A retraction moves neither the feasibility distance nor the
        // expiry deadline: babeld's `update_source` returns before the
        // record update on an INFINITY metric, and `route->time`
        // refreshes only when `refmetric < INFINITY`. A retraction that
        // reset the deadline would pin a dead entry in the table for a
        // full hold interval past its last finite announcement.
        if !retraction {
            let prev = self.feasible.get(&fd_key).copied();
            if prev.is_none_or(|(fs, fm)| {
                let s_cmp = (route.seqno as i16).wrapping_sub(fs as i16);
                s_cmp > 0 || (s_cmp == 0 && route.metric < fm)
            }) {
                self.feasible.insert(fd_key, (route.seqno, route.metric));
            }
            self.timing.insert(
                route.key,
                RouteTiming {
                    interval_cs,
                    last_seen_ms: now_ms,
                },
            );
        }
        self.routes.insert(r.key.clone(), r);
    }

    pub fn withdraw(&mut self, key: &RouteKey) {
        let source = key.source.as_ref().map(|source| source.prefix);
        let selected_successor = self
            .routes
            .values()
            .filter(|route| {
                route.feasible
                    && route.key.destination == key.destination
                    && route.key.source.as_ref().map(|source| source.prefix) == source
            })
            .min_by_key(|route| route.metric)
            .is_some_and(|route| route.key == *key);
        self.routes.remove(key);
        self.timing.remove(key);
        if selected_successor {
            // RFC 8966 section 3.5.1: an update from the currently selected
            // next-hop is feasible irrespective of the feasibility
            // distance. A table instance represents one neighbor, so after
            // that successor retracts its route, forget this instance's FD
            // for the retracted claim's source; otherwise the same
            // (seqno, metric) cannot return when a link flaps and the
            // implementation spuriously starves forever. The FD belongs
            // to the source - other origins' feasibility distances are
            // not this origin's to lose.
            self.feasible
                .remove(&(key.destination, source, key.router_id));
        }
    }

    /// Expire the routes whose re-announcement hold time lapsed
    /// (RFC 8966 section 3.2.5): every Update refreshes the hold deadline of
    /// its claim; once `hold_ms(interval_cs)` elapses without a
    /// refresh, the route is withdrawn. `hold_ms` returns
    /// `max(interval_cs x 60, 30_000)` ms - see its docstring for
    /// the rationale. Returns the withdrawn keys so the caller can
    /// publish the retraction delta.
    pub fn expire(&mut self, now_ms: u64) -> Vec<RouteKey> {
        let gone: Vec<RouteKey> = self
            .timing
            .iter()
            .filter(|(_, t)| now_ms.saturating_sub(t.last_seen_ms) > hold_ms(t.interval_cs))
            .map(|(k, _)| k.clone())
            .collect();
        for k in &gone {
            self.withdraw(k);
        }
        gone
    }

    pub fn get(&self, key: &RouteKey) -> Option<&BabelRoute> {
        self.routes.get(key)
    }

    pub fn iter(&self) -> impl Iterator<Item = (&RouteKey, &BabelRoute)> {
        self.routes.iter()
    }

    /// Select the best (lowest-metric) feasible route per destination.
    /// A retracted entry (metric INFINITY) is never selected - babeld's
    /// `route_acceptable` refuses it for FIB install - but it stays in
    /// the table via `get`/`iter` until its hold time lapses.
    pub fn best_routes(&self) -> Vec<&BabelRoute> {
        let mut by_dst: BTreeMap<(Prefix, Option<Prefix>), &BabelRoute> = BTreeMap::new();
        for r in self.routes.values() {
            if !r.feasible || r.metric >= u32::from(METRIC_INFINITY) {
                continue;
            }
            let k = (r.key.destination, r.key.source.as_ref().map(|s| s.prefix));
            match by_dst.get(&k) {
                Some(prev) if prev.metric <= r.metric => continue,
                _ => {
                    by_dst.insert(k, r);
                }
            }
        }
        by_dst.into_values().collect()
    }

    pub fn len(&self) -> usize {
        self.routes.len()
    }
    pub fn is_empty(&self) -> bool {
        self.routes.is_empty()
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lr_core::addr::{IpAddr, Prefix};

    fn make_route(seqno: u16, metric: u32, rid: [u8; 8]) -> BabelRoute {
        BabelRoute {
            key: RouteKey {
                destination: Prefix::new_v4([10, 0, 0, 0], 8),
                source: None,
                router_id: rid,
            },
            seqno,
            metric,
            next_hop: IpAddr::V4([10, 0, 0, 1]),
            feasible: false,
            installed: false,
        }
    }

    #[test]
    fn feasible_route_in_table() {
        let mut t = BabelRouteTable::new();
        let r = make_route(1, 100, [1; 8]);
        t.insert(r);
        assert_eq!(t.len(), 1);
        let best = t.best_routes();
        assert_eq!(best.len(), 1);
        assert!(best[0].feasible);
    }

    #[test]
    fn older_seqno_not_feasible() {
        let mut t = BabelRouteTable::new();
        // First route with seqno 5 metric 100
        t.insert(make_route(5, 100, [1; 8]));
        // The same source re-advertises with seqno 4 (older). Per
        // RFC 8966 section 3.5.2, this infeasible update MUST be ignored -
        // it must not displace the existing feasible route nor be stored
        // in the table as infeasible (the previous behaviour caused
        // `best_routes()` to skip it, producing a spurious withdrawal
        // with the misleading "best-path displacement" reason).
        t.insert(make_route(4, 50, [1; 8]));
        let routes = t.iter().collect::<Vec<_>>();
        // Only the feasible route is retained.
        assert_eq!(routes.len(), 1);
        assert_eq!(routes[0].1.seqno, 5);
        assert!(routes[0].1.feasible);
    }

    /// RFC 8966 section 3.5.2: the feasibility distance belongs to the
    /// source - the (router-id, prefix) pair that originated the
    /// claim. Two origins announcing the same destination prefix are
    /// two sources with independent feasibility distances: a
    /// high-seqno update from origin B must not price origin A's
    /// later update infeasible, or A's route starves for up to half
    /// the seqno space (babeld keys its source table the same way).
    #[test]
    fn feasibility_distance_is_per_source_router_id() {
        let mut t = BabelRouteTable::new();
        // Origin A claims seqno 5, metric 100 - feasible, FD(A) = (5, 100).
        t.insert(make_route(5, 100, [1; 8]));
        // Origin B claims the same destination with seqno 5000 -
        // feasible (its first claim), FD(B) = (5000, 100).
        t.insert(make_route(5000, 100, [2; 8]));
        // Origin A advances to seqno 6. Measured against FD(A) = (5, 100)
        // this is feasible; against the shared FD(B) = (5000, 100) it
        // would starve.
        t.insert(make_route(6, 100, [1; 8]));

        let best = t.best_routes();
        // The best route per destination is A's newer claim (the
        // only (dst, source) bucket this table keeps in best_routes).
        assert_eq!(best.len(), 1);
        assert_eq!(best[0].key.router_id, [1; 8]);
        assert_eq!(best[0].seqno, 6);
        assert!(best[0].feasible);

        // Origin B's route is still held too - withdrawing A's claim
        // exposes it, not an empty table.
        let a_key = make_route(5, 100, [1; 8]).key;
        t.withdraw(&a_key);
        let best = t.best_routes();
        assert_eq!(best.len(), 1);
        assert_eq!(best[0].key.router_id, [2; 8]);
    }

    /// A first claim from a source the table has never seen carries no
    /// feasibility distance, so it is feasible whatever seqno other
    /// origins for the same destination have reached - including an
    /// older seqno (the source's own sequence starts wherever its
    /// first observed Update says, RFC 8966 section 3.5.2).
    #[test]
    fn a_new_sources_first_claim_is_feasible_at_any_seqno() {
        let mut t = BabelRouteTable::new();
        // Origin A has reached seqno 5000.
        t.insert(make_route(5000, 100, [1; 8]));
        // Origin B announces seqno 4 - an unknown source, so no FD
        // prices it; the claim installs.
        t.insert(make_route(4, 50, [2; 8]));
        let routes = t.iter().collect::<Vec<_>>();
        assert_eq!(routes.len(), 2, "both origins' claims are held");
        assert!(routes.iter().all(|(_, r)| r.feasible));
        // The lower metric wins the selection.
        assert_eq!(t.best_routes().len(), 1);
        assert_eq!(t.best_routes()[0].key.router_id, [2; 8]);
    }

    /// RFC 8966 section 3.5.2: an infeasible update must not displace an
    /// existing feasible route. The production report showed routes
    /// flapping - install, withdraw ("best-path displacement"),
    /// re-install - because a worse-metric update from the same
    /// neighbour overwrote the feasible route with an infeasible one.
    /// This test pins the fix: the feasible route stays, the worse
    /// update is ignored, and `best_routes()` continues to return it.
    #[test]
    fn infeasible_update_does_not_displace_feasible_route() {
        let mut t = BabelRouteTable::new();
        // Learn a feasible route: seqno 100, metric 192.
        let good = make_route(100, 192, [1; 8]);
        let key = good.key.clone();
        t.insert(good);
        assert_eq!(t.best_routes().len(), 1);
        assert!(t.best_routes()[0].feasible);

        // The neighbour re-advertises with the same seqno but a worse
        // metric (e.g. RTT cost spiked). This is infeasible per
        // RFC 8966 section 3.5.1 (seqno == FD.seqno AND metric >= FD.metric).
        let worse = BabelRoute {
            key: key.clone(),
            seqno: 100,
            metric: 44055,
            ..make_route(100, 192, [1; 8])
        };
        t.insert(worse);

        // The feasible route must still be the one in the table.
        let best = t.best_routes();
        assert_eq!(best.len(), 1, "feasible route must not be displaced");
        assert_eq!(best[0].metric, 192);
        assert!(best[0].feasible);
    }

    /// A feasible update with a strictly higher seqno DOES displace
    /// the existing route (the FD is updated, the new route is
    /// installed). This is the normal route-refresh path and must
    /// still work after the section 3.5.2 fix.
    #[test]
    fn newer_seqno_displaces_older() {
        let mut t = BabelRouteTable::new();
        t.insert(make_route(100, 192, [1; 8]));
        // Same router-id, same destination, strictly higher seqno -> feasible.
        let mut newer = make_route(101, 200, [1; 8]);
        newer.metric = 200;
        t.insert(newer);
        let best = t.best_routes();
        assert_eq!(best.len(), 1);
        assert_eq!(best[0].seqno, 101);
        assert_eq!(best[0].metric, 200);
    }

    /// RFC 8966 section 3.5.5: metric INFINITY is a retraction, and a
    /// retraction is always admissible (babeld's `update_feasible`:
    /// "Retractions are always feasible"). The C ABI surface drives
    /// this table directly - the router runtime intercepts
    /// retractions before its cache - so a retraction the feasibility
    /// distance rejected here would strand the stale route in the
    /// table forever: no `best_routes` displacement, no expiry
    /// acceleration, the destination stays advertised.
    #[test]
    fn retraction_displaces_even_when_infeasible() {
        let mut t = BabelRouteTable::new();
        let r = make_route(100, 192, [1; 8]);
        let key = r.key.clone();
        t.insert(r);
        assert_eq!(t.best_routes().len(), 1);

        // A retraction with a seqno the feasibility distance prices
        // infeasible (99 < the source's 100) must still take effect.
        let retraction = make_route(99, u32::from(METRIC_INFINITY), [1; 8]);
        t.insert(retraction);

        // The entry stays in the table (babeld keeps retracted routes
        // for its seqno-request bookkeeping) but is not selectable.
        assert!(t.get(&key).is_some(), "the retracted entry is retained");
        assert_eq!(t.get(&key).unwrap().metric, u32::from(METRIC_INFINITY));
        assert!(
            t.best_routes().is_empty(),
            "a retracted route is never selected"
        );
    }

    /// A retraction keeps the expiry deadline its last finite
    /// announcement set (babeld refreshes `route->time` only for
    /// `refmetric < INFINITY`), so the retracted entry leaves the
    /// table on the old schedule rather than being pinned for a full
    /// hold interval past the retraction.
    #[test]
    fn retraction_keeps_the_last_finite_hold_deadline() {
        let mut t = BabelRouteTable::new();
        let r = make_route(100, 192, [1; 8]);
        let key = r.key.clone();
        t.insert_timed(r, 300, 1_000);

        // The retraction arrives at t+5 s; the hold deadline stays at
        // t+30 s (300 cs x 6 = 18 s, below the 30 s floor).
        t.insert_timed(
            make_route(100, u32::from(METRIC_INFINITY), [1; 8]),
            300,
            6_000,
        );

        // Before the finite deadline: still held.
        assert!(t.expire(30_999).is_empty());
        // Past it: the retracted entry expires like any other.
        assert_eq!(t.expire(31_001), vec![key.clone()]);
        assert!(t.get(&key).is_none());
    }

    /// babeld's `update_route` ignores a retraction for a route it
    /// never saw. Storing one would strand an entry with no expiry
    /// deadline (nothing ever inserted a timing record for the key).
    #[test]
    fn retraction_of_an_unseen_route_is_ignored() {
        let mut t = BabelRouteTable::new();
        t.insert(make_route(100, u32::from(METRIC_INFINITY), [1; 8]));
        assert!(t.is_empty());
        assert!(t.best_routes().is_empty());
    }

    /// A retraction does not move the feasibility distance (babeld's
    /// `update_source` returns early on an INFINITY metric). The
    /// source's distance stays at its last finite claim, so a
    /// same-seqno worse-metric update after the retraction is still
    /// priced infeasible - and a higher-seqno update still passes.
    #[test]
    fn retraction_does_not_move_the_feasibility_distance() {
        let mut t = BabelRouteTable::new();
        let r = make_route(100, 192, [1; 8]);
        let key = r.key.clone();
        t.insert(r);
        t.insert(make_route(100, u32::from(METRIC_INFINITY), [1; 8]));

        // Same seqno, worse metric: infeasible against the (100, 192)
        // distance the retraction must not have overwritten.
        let worse = make_route(100, 300, [1; 8]);
        t.insert(worse);
        assert!(t.get(&key).is_some());
        assert_eq!(
            t.get(&key).unwrap().metric,
            u32::from(METRIC_INFINITY),
            "the infeasible update did not displace the retracted entry"
        );

        // A higher seqno passes as before.
        t.insert(make_route(101, 300, [1; 8]));
        assert_eq!(t.get(&key).unwrap().seqno, 101);
        assert_eq!(t.best_routes().len(), 1);
    }

    /// RFC 8966 section 3.2.5: a route expires when its hold time (6x the
    /// announced interval, babeld's formula) lapses without a
    /// re-announcement, and a refresh keeps it alive.
    #[test]
    fn routes_expire_without_refresh() {
        let mut t = BabelRouteTable::new();
        let r = make_route(1, 100, [1; 8]);
        let key = r.key.clone();
        // Announced interval 300 cs -> hold 30 s (the 30 s floor applies
        // since 6 x 3s = 18s < 30s).
        t.insert_timed(r, 300, 1_000);
        // Not yet: 29 999 ms of age is inside the hold.
        assert!(t.expire(1_000 + 29_999).is_empty());
        // A refresh at t+10 s pushes the deadline to t+10 s + 30 s.
        t.insert_timed(make_route(1, 100, [1; 8]), 300, 11_000);
        // One ms before the refreshed deadline: still alive.
        assert!(t.expire(11_000 + 29_999).is_empty());
        // Past the refreshed deadline (11 000 + 30 000 + 1): gone.
        let gone = t.expire(11_000 + 30_001);
        assert_eq!(gone, vec![key.clone()]);
        assert!(t.get(&key).is_none());
    }

    /// The hold time has a 30 s floor: even a zero-interval announcement
    /// (or `insert`'s default) survives short windows. The floor was
    /// raised from 15 s to 30 s to reduce route flapping on tunnel
    /// interfaces where a single lost Update packet can cause the route
    /// to expire and trigger a batch withdrawal + re-install cycle.
    #[test]
    fn hold_time_floor_is_30s() {
        let mut t = BabelRouteTable::new();
        let r = make_route(1, 100, [1; 8]);
        let key = r.key.clone();
        t.insert_timed(r, 0, 0);
        assert!(t.expire(29_999).is_empty());
        assert_eq!(t.expire(30_001), vec![key]);
    }

    #[test]
    fn selected_successor_can_return_after_retraction() {
        let mut t = BabelRouteTable::new();
        let route = make_route(7, 100, [1; 8]);
        let key = route.key.clone();
        t.insert(route.clone());
        assert_eq!(t.best_routes().len(), 1);

        t.withdraw(&key);
        t.insert(route);

        let best = t.best_routes();
        assert_eq!(best.len(), 1);
        assert!(best[0].feasible);
    }
}
