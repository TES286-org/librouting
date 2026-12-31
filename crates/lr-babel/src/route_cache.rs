//! Per-neighbour Babel route cache and best-path selection (RFC 8966 section
//! 3.5).
//!
//! BIRD keeps one `struct babel_route` per (prefix, neighbour) and picks the
//! lowest-metric feasible route for each prefix across all neighbours. FRR
//! uses the same (prefix, neighbour) shape in `babeld/route.c`. A single
//! speaker represents one interface, which normally has several neighbours,
//! so a table that stores one link cost and one next hop for the whole
//! interface cannot select routes: the last datagram heard wins.
//!
//! This module holds the per-neighbour state BIRD and FRR keep. It is
//! additive: [`BabelRouteTable`](crate::route::BabelRouteTable) and the C ABI
//! built on it keep their existing surface.
//!
//! The three indexes mirror BIRD's names:
//!
//! - `routes` - one [`PeerRoute`] per (destination, neighbour), keyed by the
//!   neighbour's source address, with the metric the receiver computed
//!   (`advertised metric + that neighbour's link cost`).
//! - `sources` - the best (seqno, advertised metric) per (destination,
//!   origin router-id), the feasibility source table of RFC 8966 section 3.5.1.
//! - the caller's `selected` map - the neighbour whose route won each
//!   destination's election, kept so a tie does not churn the next hop.

use std::collections::BTreeMap;

use lr_core::addr::{IpAddr, Prefix};

use crate::route::{hold_ms, BabelRoute, RouteKey};

/// A destination plus its optional source-specific prefix (RFC 9079).
pub type RouteDest = (Prefix, Option<Prefix>);

/// Return the destination key a route belongs to.
pub fn dest_of(key: &RouteKey) -> RouteDest {
    (key.destination, key.source.as_ref().map(|s| s.prefix))
}

/// One route learned from one neighbour. `advert_metric` is what the origin
/// advertised; `metric` adds this neighbour's link cost (RFC 8966 section
/// 3.4.3).
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct PeerRoute {
    pub key: RouteKey,
    /// Source address of the neighbour that sent the Update. This is the
    /// route's identity inside one interface, as in BIRD's `r->neigh`.
    pub neighbor: IpAddr,
    pub seqno: u16,
    pub advert_metric: u32,
    pub metric: u32,
    pub next_hop: IpAddr,
    pub feasible: bool,
    pub interval_cs: u16,
    pub last_seen_ms: u64,
}

impl PeerRoute {
    /// Project onto the embedding-facing [`BabelRoute`] type.
    pub fn to_babel_route(&self) -> BabelRoute {
        BabelRoute {
            key: self.key.clone(),
            seqno: self.seqno,
            metric: self.metric,
            next_hop: self.next_hop,
            feasible: self.feasible,
            installed: false,
        }
    }
}

#[derive(Debug, Clone, Copy, PartialEq, Eq)]
struct SourceMetric {
    seqno: u16,
    metric: u32,
    /// Wall-clock ms of the last claim heard from this origin - the
    /// freshness babeld tracks as `src->time` on the send side; here the
    /// receive-side proxy is the last Update the origin signed, because
    /// a claim arriving from any neighbour means the origin is alive.
    last_seen_ms: u64,
}

/// How long an origin's feasibility distance is kept after its last
/// claim: babeld's `SOURCE_GC_TIME` (200 s); BIRD expires source
/// entries after `BABEL_GARBAGE_INTERVAL` (300 s). Past the window the
/// record is stale - a peer that re-appears with a lower seqno (a
/// restart that lost its sequence number) must not stay infeasible
/// forever (babeld's "never mind what is probably stale data").
const SOURCE_GC_MS: u64 = 200_000;

/// Best-known feasible (seqno, advertised metric) claimed by an origin.
fn better_claim(new: &SourceMetric, old: Option<SourceMetric>) -> bool {
    old.is_none_or(|prev| {
        let s_cmp = (new.seqno as i16).wrapping_sub(prev.seqno as i16);
        s_cmp > 0 || (s_cmp == 0 && new.metric < prev.metric)
    })
}

/// RFC 8966 section 3.5.1 applied to an advertisement for a source we have
/// already heard.
///
/// The RFC's comparison is a strict `<`, and both references implement
/// exactly that against the feasibility distance *they have sent*
/// (section 3.7.3): babeld's `update_source` runs on the send path and seeds
/// new sources at INFINITY; BIRD's `babel_send_update_` refreshes the
/// source with the metric it sends. A re-advertised equal claim from a
/// second neighbour passes their `<` because the sent baseline is the
/// heard metric plus the link cost. This table records the best claim
/// *heard*, so the same outcome needs `<=` at equal seqno - the equal
/// claim from the second neighbour is an equal-cost alternate, not a
/// loop. The two models then differ only where a same-seqno metric rise
/// lands between the heard and the sent baselines: the references
/// accept it, this table rejects it, and the section 3.8.2.2 seqno request
/// that follows an infeasible update recovers the claim with a fresh
/// seqno.
fn advertisement_feasible(seqno: u16, metric: u32, fd: SourceMetric) -> bool {
    let s_cmp = (seqno as i16).wrapping_sub(fd.seqno as i16);
    s_cmp > 0 || (s_cmp == 0 && metric <= fd.metric)
}

/// Babel route cache for one interface, holding every neighbour's routes.
#[derive(Default)]
pub struct BabelRouteCache {
    routes: BTreeMap<(RouteDest, IpAddr), PeerRoute>,
    sources: BTreeMap<(RouteDest, [u8; 8]), SourceMetric>,
}

impl BabelRouteCache {
    pub fn new() -> Self {
        Self::default()
    }

    /// Insert or refresh one neighbour's claim. Returns `true` when the
    /// route set or a metric changed, so the caller can recompute the delta.
    ///
    /// RFC 8966 section 3.5.1 / section 3.5.3: an infeasible update is ignored.
    /// It never displaces a feasible route, and it does not change the source
    /// record - neither its (seqno, metric) pair nor its freshness, which
    /// babeld tracks on the send side (`src->time`) and which here marks the
    /// origins whose routes this table still holds. A stale record stops gating
    /// (babeld's `update_feasible` "never mind what is probably stale data")
    /// and is then replaced by the claim that broke through it.
    pub fn update(&mut self, route: PeerRoute) -> bool {
        let dest = dest_of(&route.key);
        let key = (dest, route.neighbor);
        let src_key = (dest, route.key.router_id);

        // An exact re-announcement is a refresh (RFC 8966 section 3.2.5).
        // Handle it before the feasibility gate: the source table holds the
        // best claim, so repeating that exact claim is not "strictly better",
        // yet it must still keep the route alive. BIRD's `babel_handle_update`
        // has the same no-change early return after stamping `expires`.
        if let Some(prev) = self.routes.get_mut(&key) {
            let same_claim = prev.seqno == route.seqno
                && prev.advert_metric == route.advert_metric
                && prev.key.router_id == route.key.router_id
                && prev.next_hop == route.next_hop
                && prev.feasible;
            if same_claim {
                prev.interval_cs = route.interval_cs;
                prev.last_seen_ms = route.last_seen_ms;
                let changed = prev.metric != route.metric;
                prev.metric = route.metric;
                // The re-announced claim keeps the route - and with it
                // the origin's record fresh: babeld refreshes
                // `src->time` every update interval while it sends the
                // route, and this is the receive-side equivalent.
                if let Some(src) = self.sources.get_mut(&src_key) {
                    src.last_seen_ms = src.last_seen_ms.max(route.last_seen_ms);
                }
                return changed;
            }
        }

        let claim = SourceMetric {
            seqno: route.seqno,
            metric: route.advert_metric,
            last_seen_ms: route.last_seen_ms,
        };
        let known = self.sources.get(&src_key).copied();
        let stale = known
            .is_some_and(|fd| route.last_seen_ms.saturating_sub(fd.last_seen_ms) > SOURCE_GC_MS);
        let admissible = known
            .is_none_or(|fd| stale || advertisement_feasible(route.seqno, route.advert_metric, fd));
        if !admissible {
            return false;
        }

        if stale || better_claim(&claim, known) {
            // A claim that broke a stale record replaces it - babeld's
            // `update_source` on a source past `SOURCE_GC_TIME` "pretends
            // that it doesn't exist and updates it unconditionally".
            self.sources.insert(src_key, claim);
        } else if let Some(src) = self.sources.get_mut(&src_key) {
            // Admissible but not better - the equal claim at equal seqno
            // that `<=` admits as a second neighbour's alternate: the
            // record's pair stands, its freshness follows the claim.
            src.last_seen_ms = src.last_seen_ms.max(route.last_seen_ms);
        }
        let mut stored = route;
        stored.feasible = true;
        let changed = self.routes.get(&key).is_none_or(|prev| {
            prev.seqno != stored.seqno
                || prev.advert_metric != stored.advert_metric
                || prev.key.router_id != stored.key.router_id
                || prev.next_hop != stored.next_hop
                || prev.metric != stored.metric
                || !prev.feasible
        });
        self.routes.insert(key, stored);
        changed
    }

    /// Recompute every route learned from `neighbor` after its link cost
    /// changed (BIRD `babel_update_cost`). Returns `true` when a metric
    /// moved, i.e. when the caller must re-run best-path selection.
    pub fn set_neighbor_cost(&mut self, neighbor: IpAddr, cost: u32) -> bool {
        let mut changed = false;
        for r in self.routes.values_mut().filter(|r| r.neighbor == neighbor) {
            // RFC 8966 section 3.5.2: 0xFFFF is INFINITY, and M(c, m) stays
            // INFINITY when either input is. Capping at 0xFFFE would
            // turn an unreachable route into a finite one and break
            // the metric's monotonicity.
            let metric = r.advert_metric.saturating_add(cost).min(0xffff);
            if r.metric != metric {
                r.metric = metric;
                changed = true;
            }
        }
        changed
    }

    /// Mark every route learned from `neighbor` as unreachable (metric =
    /// INFINITY) without removing them from the cache (BIRD
    /// `babel_update_cost` with `txcost = BABEL_INFINITY`). BIRD sets
    /// `r->metric = BABEL_INFINITY` and lets `babel_select_route` skip
    /// it; the route stays in the cache and is refreshed or expired by
    /// the normal hold timer. Immediately retracting all routes when
    /// the peer's IHU flips to INFINITY caused the production
    /// "71 routes withdrawn -> re-installed -> withdrawn" churn: the
    /// peer's IHU flips between 96 and 65535 every cycle when it
    /// briefly loses lr's Hellos, and each flip mass-withdrew and
    /// re-learned 71 routes. Returns `true` when any metric moved.
    pub fn mark_neighbor_unreachable(&mut self, neighbor: IpAddr) -> bool {
        let mut changed = false;
        for r in self.routes.values_mut().filter(|r| r.neighbor == neighbor) {
            if r.metric != 0xffff {
                r.metric = 0xffff;
                changed = true;
            }
        }
        changed
    }

    /// Retract one neighbour's claim for a destination. Returns the removed
    /// route so the caller can render a precise withdrawal reason.
    pub fn retract(&mut self, dest: RouteDest, neighbor: IpAddr) -> Option<PeerRoute> {
        let removed = self.routes.remove(&(dest, neighbor));
        if let Some(r) = &removed {
            // When the last route from an origin for a destination goes away,
            // forget its feasibility source. This lets the same claim return
            // after a link flap (RFC 8966 section 3.5.1 selected-successor
            // exception) without being starved by a stale source entry.
            if !self
                .routes
                .values()
                .any(|x| dest_of(&x.key) == dest && x.key.router_id == r.key.router_id)
            {
                self.sources.remove(&(dest, r.key.router_id));
            }
        }
        removed
    }

    /// Retract every route learned from one neighbour (RFC 8966 section 4.6.9
    /// wildcard retraction). BIRD's `babel_flush_neighbor` does the same.
    pub fn retract_all(&mut self, neighbor: IpAddr) -> Vec<PeerRoute> {
        let keys: Vec<RouteDest> = self
            .routes
            .iter()
            .filter(|(_, r)| r.neighbor == neighbor)
            .map(|((dest, _), _)| *dest)
            .collect();
        keys.into_iter()
            .filter_map(|dest| self.retract(dest, neighbor))
            .collect()
    }

    /// Drop routes whose re-announcement hold time lapsed (RFC 8966
    /// section 3.2.5), returning the ones removed. In the same sweep, source
    /// records whose last claim is older than [`SOURCE_GC_MS`] and that
    /// no live route references are dropped - babeld's
    /// `expire_sources` frees exactly those (`route_count == 0` and
    /// `src->time` past `SOURCE_GC_TIME`), and the leak it prevents is
    /// real here too: a peer that changes its router-id leaves the old
    /// origin's record behind, because the routes key on the
    /// neighbour address and are overwritten in place, so no
    /// retraction ever names the old origin.
    pub fn expire(&mut self, now_ms: u64) -> Vec<PeerRoute> {
        let gone: Vec<(RouteDest, IpAddr)> = self
            .routes
            .iter()
            .filter(|(_, r)| now_ms.saturating_sub(r.last_seen_ms) > hold_ms(r.interval_cs))
            .map(|((dest, nh), _)| (*dest, *nh))
            .collect();
        let removed = gone
            .into_iter()
            .filter_map(|(dest, nh)| self.retract(dest, nh))
            .collect();
        self.expire_sources(now_ms);
        removed
    }

    /// Collect stale source records no live route references. The
    /// cheap pre-check (a timestamp compare per record) keeps the
    /// sweep O(sources) in the steady state; only when a record is
    /// stale does it build the live (destination, origin) set, which
    /// the router-id change that caused the stale record makes rare.
    fn expire_sources(&mut self, now_ms: u64) {
        let has_stale = self
            .sources
            .values()
            .any(|src| now_ms.saturating_sub(src.last_seen_ms) > SOURCE_GC_MS);
        if !has_stale {
            return;
        }
        let live: std::collections::HashSet<(RouteDest, [u8; 8])> = self
            .routes
            .values()
            .map(|r| (dest_of(&r.key), r.key.router_id))
            .collect();
        let stale: Vec<(RouteDest, [u8; 8])> = self
            .sources
            .iter()
            .filter(|(key, src)| {
                now_ms.saturating_sub(src.last_seen_ms) > SOURCE_GC_MS && !live.contains(key)
            })
            .map(|(key, _)| *key)
            .collect();
        for key in stale {
            self.sources.remove(&key);
        }
    }

    /// Select the lowest-metric feasible route per destination across all
    /// neighbours (BIRD `babel_select_route`). On a metric tie the
    /// incumbent - the neighbour in `keep` - stays selected, matching
    /// BIRD's `babel_select_route`: it seeds `best = e->selected` and
    /// only replaces on a *strictly* lower metric, so a metric tie
    /// never displaces the incumbent. Without this pre-seed, a
    /// BTreeMap-order iteration would let the first-seen route (which
    /// is usually NOT the incumbent) become the tentative best, and
    /// the tie-check against `prev.neighbor` would fail - every
    /// re-election would pick a different neighbour, the production
    /// "babel best-path displacement (71 routes lost the best-path
    /// election)" churn where routes cycle through all peers every
    /// 20 seconds.
    pub fn best_routes(&self, keep: &BTreeMap<RouteDest, IpAddr>) -> Vec<PeerRoute> {
        let mut best: BTreeMap<RouteDest, &PeerRoute> = BTreeMap::new();
        // Pass 1: pre-seed with the incumbent. If the incumbent is
        // still feasible and in the cache with a finite metric, it
        // starts as the best and is only displaced by a strictly
        // lower metric - matching BIRD's `best = e->selected`
        // initialization. An incumbent whose metric has gone to
        // INFINITY (the peer's IHU flipped) is not admissible, so it
        // is skipped - BIRD's `if (!best || best->metric ==
        // BABEL_INFINITY) best = NULL`.
        for r in self.routes.values() {
            if !r.feasible || r.metric >= 0xffff {
                continue;
            }
            let dest = dest_of(&r.key);
            if keep.get(&dest) == Some(&r.neighbor) {
                best.insert(dest, r);
            }
        }
        // Pass 2: walk all routes. A route displaces the current best
        // only if it has a strictly lower metric. Equal metrics keep
        // the incumbent (already in `best`). Routes with INFINITY
        // metric are skipped. Destinations with no incumbent take
        // their first feasible finite-metric route - stable because
        // the BTreeMap iteration order is deterministic.
        for r in self.routes.values() {
            if !r.feasible || r.metric >= 0xffff {
                continue;
            }
            let dest = dest_of(&r.key);
            match best.get(&dest) {
                None => {
                    best.insert(dest, r);
                }
                Some(prev) if r.metric < prev.metric => {
                    best.insert(dest, r);
                }
                _ => {}
            }
        }
        best.into_values().cloned().collect()
    }

    pub fn is_empty(&self) -> bool {
        self.routes.is_empty()
    }

    pub fn len(&self) -> usize {
        self.routes.len()
    }

    /// Iterate every cached route, across every neighbour and
    /// destination. The order is `(destination, neighbour)`, matching
    /// the cache's key order, so management output is stable.
    pub fn iter(&self) -> impl Iterator<Item = &PeerRoute> {
        self.routes.values()
    }

    /// One neighbour's cached route for a destination.
    pub fn get(&self, dest: RouteDest, neighbor: IpAddr) -> Option<&PeerRoute> {
        self.routes.get(&(dest, neighbor))
    }

    /// Every neighbour's route toward `dest`, in neighbour order - the
    /// candidate set a forwarded Seqno Request picks from (RFC 8966
    /// section 3.8.1.2: the feasible route with a next hop that is not the
    /// requester, else any route with such a next hop).
    pub fn routes_for_dest(&self, dest: RouteDest) -> impl Iterator<Item = &PeerRoute> {
        // The map is keyed `(dest, neighbour)`; one destination's
        // entries are contiguous, bounded by the smallest and largest
        // `IpAddr` (V4 sorts before V6).
        let first = (dest, IpAddr::V4([0, 0, 0, 0]));
        let last = (dest, IpAddr::V6([0xff; 16]));
        self.routes.range(first..=last).map(|(_, r)| r)
    }

    /// The routing decision for one claim against the origin's record -
    /// the same verdict [`Self::update`] applies, surfaced for the
    /// section 3.8.2.2 seqno-request decision the router runs when an update
    /// lands infeasible: `Infeasible { fd_seqno }` names the seqno the
    /// request must ask for (`fd_seqno + 1`).
    pub fn claim_decision(
        &self,
        dest: RouteDest,
        router_id: [u8; 8],
        seqno: u16,
        metric: u32,
        now_ms: u64,
    ) -> ClaimDecision {
        let Some(fd) = self.sources.get(&(dest, router_id)).copied() else {
            return ClaimDecision::NoRecord;
        };
        if now_ms.saturating_sub(fd.last_seen_ms) > SOURCE_GC_MS {
            // Stale - the escape in [`Self::update`] admits the claim.
            return ClaimDecision::NoRecord;
        }
        if advertisement_feasible(seqno, metric, fd) {
            ClaimDecision::Admissible
        } else {
            ClaimDecision::Infeasible { fd_seqno: fd.seqno }
        }
    }
}

/// The verdict of [`BabelRouteCache::claim_decision`].
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum ClaimDecision {
    /// No record gates the claim - first sight of the origin, or the
    /// record is stale past the GC window.
    NoRecord,
    /// The claim is feasible against the origin's record.
    Admissible,
    /// The claim is infeasible (RFC 8966 section 3.5.2); `fd_seqno` is the
    /// record's sequence number - the section 3.8.2.2 request that follows
    /// asks the origin for `fd_seqno + 1`.
    Infeasible { fd_seqno: u16 },
}

#[cfg(test)]
mod tests {
    use super::*;

    fn v6(last: u8) -> IpAddr {
        IpAddr::V6([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, last])
    }

    fn prefix(last: u8) -> Prefix {
        Prefix::new_v6([0xfd, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, last], 64)
    }

    fn route(neighbor: IpAddr, rid: u8, metric: u32, seqno: u16) -> PeerRoute {
        let dst = prefix(1);
        PeerRoute {
            key: RouteKey {
                destination: dst,
                source: None,
                router_id: [0, 0, 0, 0, 0, 0, 0, rid],
            },
            neighbor,
            seqno,
            advert_metric: metric,
            metric: metric + 96,
            next_hop: neighbor,
            feasible: false,
            interval_cs: 300,
            last_seen_ms: 0,
        }
    }

    fn best(cache: &BabelRouteCache) -> Vec<PeerRoute> {
        cache.best_routes(&BTreeMap::new())
    }

    #[test]
    fn iter_and_get_expose_every_cached_route() {
        let mut c = BabelRouteCache::new();
        c.update(route(v6(1), 1, 10, 1));
        c.update(route(v6(2), 2, 20, 1));
        assert_eq!(c.iter().count(), 2);
        let dest = dest_of(&route(v6(1), 1, 0, 1).key);
        assert_eq!(c.get(dest, v6(1)).map(|r| r.metric), Some(106));
        assert_eq!(c.get(dest, v6(2)).map(|r| r.metric), Some(116));
        assert!(c.get(dest, v6(3)).is_none());
    }

    #[test]
    fn lower_total_metric_wins_across_neighbours() {
        let mut c = BabelRouteCache::new();
        c.update(route(v6(1), 1, 10, 1));
        c.update(route(v6(2), 2, 20, 1));
        let chosen = best(&c);
        assert_eq!(chosen.len(), 1);
        assert_eq!(chosen[0].neighbor, v6(1));
        assert_eq!(chosen[0].metric, 106);
    }

    #[test]
    fn neighbour_cost_change_reselects_without_new_update() {
        let mut c = BabelRouteCache::new();
        c.update(route(v6(1), 1, 10, 1));
        c.update(route(v6(2), 2, 20, 1));
        // Neighbour 2's link improves; its total metric now beats
        // neighbour 1's. No new Update arrives (BIRD babel_update_cost).
        assert!(c.set_neighbor_cost(v6(2), 1));
        let chosen = best(&c);
        assert_eq!(chosen.len(), 1);
        assert_eq!(chosen[0].neighbor, v6(2));
        assert_eq!(chosen[0].metric, 21);
    }

    #[test]
    fn metric_tie_keeps_the_selected_neighbour() {
        let mut c = BabelRouteCache::new();
        c.update(route(v6(3), 1, 10, 1));
        c.update(route(v6(1), 2, 10, 1));
        let mut keep = BTreeMap::new();
        keep.insert(dest_of(&route(v6(1), 1, 0, 1).key), v6(3));
        let chosen = c.best_routes(&keep);
        assert_eq!(chosen.len(), 1);
        assert_eq!(chosen[0].neighbor, v6(3));
    }

    /// Regression for the production "babel best-path displacement" churn.
    /// Four peers all advertise the same route with the same metric. The
    /// incumbent (from the previous election's `keep` map) must stay
    /// selected across successive elections - the route must NOT cycle
    /// through all four peers every BIRD Update cycle.
    #[test]
    fn four_peer_metric_tie_keeps_incumbent_across_re_elections() {
        let mut c = BabelRouteCache::new();
        // Four peers, same origin, same metric. BIRD parity: all four
        // peers re-advertise the same route (originated by a third node)
        // with metric 0 + their link cost.
        c.update(route(v6(3), 1, 0, 1));
        c.update(route(v6(4), 1, 0, 1));
        c.update(route(v6(8), 1, 0, 1));
        c.update(route(v6(15), 1, 0, 1));
        // First election with no keep map: picks one (BTreeMap order ->
        // v6(15)).
        let first = best(&c);
        assert_eq!(first.len(), 1);
        let incumbent = first[0].neighbor;
        // Seed the keep map with the first election's winner.
        let mut keep = BTreeMap::new();
        keep.insert(dest_of(&first[0].key), incumbent);
        // Second election: the incumbent must stay. Without the pre-seed
        // fix, the BTreeMap iteration would let v6(15) become the
        // tentative best, and the old tie-check (against prev.neighbor)
        // would fail, causing a different neighbour to win.
        let second = c.best_routes(&keep);
        assert_eq!(second.len(), 1);
        assert_eq!(
            second[0].neighbor, incumbent,
            "incumbent must stay selected on a metric tie"
        );
        // Third election (simulating another BIRD Update cycle): still
        // the same incumbent.
        keep.insert(dest_of(&second[0].key), second[0].neighbor);
        let third = c.best_routes(&keep);
        assert_eq!(third.len(), 1);
        assert_eq!(
            third[0].neighbor, incumbent,
            "incumbent must stay selected across multiple re-elections"
        );
    }

    /// When a peer's IHU flips to INFINITY (cost=65535), its routes are
    /// marked unreachable (metric=0xFFFF) but NOT removed from the cache.
    /// The best-path election picks a different peer, but the routes stay
    /// in the cache. When the IHU comes back, the routes' metrics are
    /// recomputed and they may win again. No mass retract -> re-learn cycle.
    #[test]
    fn ihu_infinity_marks_unreachable_without_removing() {
        let mut c = BabelRouteCache::new();
        c.update(route(v6(3), 1, 0, 1));
        c.update(route(v6(4), 1, 0, 1));
        // v6(3) is the incumbent.
        let mut keep = BTreeMap::new();
        keep.insert(dest_of(&route(v6(1), 1, 0, 1).key), v6(3));
        // v6(3)'s IHU flips to INFINITY.
        assert!(c.mark_neighbor_unreachable(v6(3)));
        // Election: v6(3)'s routes are INFINITY, so v6(4) wins.
        let chosen = c.best_routes(&keep);
        assert_eq!(chosen.len(), 1);
        assert_eq!(chosen[0].neighbor, v6(4));
        // But v6(3)'s routes are still in the cache (not retracted).
        assert_eq!(c.len(), 2, "unreachable routes stay in the cache");
        // When v6(3)'s IHU comes back, set_neighbor_cost recomputes.
        assert!(c.set_neighbor_cost(v6(3), 96));
        // Election again: both have metric 96, incumbent (v6(4)) stays.
        let mut keep2 = BTreeMap::new();
        keep2.insert(dest_of(&route(v6(1), 1, 0, 1).key), v6(4));
        let chosen2 = c.best_routes(&keep2);
        assert_eq!(chosen2.len(), 1);
        assert_eq!(chosen2[0].neighbor, v6(4), "incumbent stays after recovery");
    }

    /// RFC 8966 section 3.5.2: 0xFFFF is INFINITY and the metric composition
    /// M(c, m) must stay INFINITY when the link cost is infinite. The
    /// previous 0xFFFE clamp produced a finite metric for an
    /// unreachable neighbour and broke the strict monotonicity the
    /// feasibility condition (section 3.5.2, section 3.6) relies on.
    #[test]
    fn infinite_link_cost_stays_infinite() {
        let mut c = BabelRouteCache::new();
        c.update(route(v6(1), 1, 10, 1));
        let dest = dest_of(&route(v6(1), 1, 0, 1).key);
        assert_eq!(c.get(dest, v6(1)).map(|r| r.metric), Some(106));

        assert!(c.set_neighbor_cost(v6(1), 0xffff));
        assert_eq!(
            c.get(dest, v6(1)).map(|r| r.metric),
            Some(0xffff),
            "an infinite link cost must make the route infinite"
        );
        assert!(best(&c).is_empty(), "an infinite route is not selectable");

        // Overflowing the 16-bit metric range is also INFINITY, not a
        // wrapped or capped finite value.
        c.set_neighbor_cost(v6(1), u32::MAX);
        assert_eq!(c.get(dest, v6(1)).map(|r| r.metric), Some(0xffff));

        // And the route becomes selectable again once the link heals.
        assert!(c.set_neighbor_cost(v6(1), 96));
        assert_eq!(c.get(dest, v6(1)).map(|r| r.metric), Some(106));
        assert_eq!(best(&c).len(), 1);
    }

    #[test]
    fn retraction_is_scoped_to_one_neighbour() {
        let mut c = BabelRouteCache::new();
        c.update(route(v6(1), 1, 10, 1));
        c.update(route(v6(2), 2, 20, 1));
        assert!(c.retract((prefix(1), None), v6(1)).is_some());
        let chosen = best(&c);
        assert_eq!(chosen.len(), 1);
        assert_eq!(chosen[0].neighbor, v6(2));
    }

    #[test]
    fn wildcard_retraction_removes_only_the_senders_routes() {
        let mut c = BabelRouteCache::new();
        c.update(route(v6(1), 1, 10, 1));
        let mut other = route(v6(2), 2, 20, 1);
        other.key.destination = prefix(2);
        c.update(other);
        assert_eq!(c.retract_all(v6(1)).len(), 1);
        assert_eq!(best(&c).len(), 1);
        assert_eq!(best(&c)[0].neighbor, v6(2));
    }

    #[test]
    fn infeasible_from_same_origin_is_ignored() {
        let mut c = BabelRouteCache::new();
        c.update(route(v6(1), 1, 10, 5));
        // Same origin, same seqno, worse advertised metric: RFC 8966 section
        // 3.5.2.
        assert!(!c.update(route(v6(2), 1, 50, 5)));
        let chosen = best(&c);
        assert_eq!(chosen.len(), 1);
        assert_eq!(chosen[0].advert_metric, 10);
        assert_eq!(chosen[0].neighbor, v6(1));
    }

    #[test]
    fn same_claim_via_a_second_neighbour_stays_an_alternate() {
        let mut c = BabelRouteCache::new();
        // One origin, one seqno, one advertised metric, heard through two
        // different neighbours. RFC 8966 section 3.2.6 keys routes by
        // neighbour, so both entries must survive and the cheapest link wins.
        c.update(route(v6(1), 1, 100, 7));
        assert!(c.update(route(v6(2), 1, 100, 7)));
        assert_eq!(c.len(), 2);
        let chosen = best(&c);
        assert_eq!(chosen.len(), 1);
        assert_eq!(chosen[0].metric, 196);
    }

    #[test]
    fn distinct_origins_can_advertise_the_same_prefix() {
        let mut c = BabelRouteCache::new();
        c.update(route(v6(1), 1, 100, 5));
        // A different origin's source table is independent, so its worse
        // metric is still feasible.
        assert!(c.update(route(v6(2), 2, 150, 5)));
        assert_eq!(best(&c).len(), 1);
        assert_eq!(c.len(), 2);
    }

    #[test]
    fn expiry_is_per_route_and_refresh_pushes_the_deadline() {
        let mut c = BabelRouteCache::new();
        let mut short = route(v6(1), 1, 10, 1);
        short.interval_cs = 300; // hold 30 s
        c.update(short);
        let mut long = route(v6(2), 2, 20, 1);
        long.interval_cs = 1_000; // hold 60 s
        c.update(long);
        // A refresh keeps the short-lived route alive past its first
        // deadline; the long-lived neighbour is untouched.
        let mut refresh = route(v6(1), 1, 10, 1);
        refresh.interval_cs = 300;
        refresh.last_seen_ms = 20_000;
        c.update(refresh);
        assert!(c.expire(30_001).is_empty());
        let gone = c.expire(50_001);
        assert_eq!(gone.len(), 1);
        assert_eq!(gone[0].neighbor, v6(1));
        assert_eq!(c.expire(80_001).len(), 1);
    }

    /// A source record older than the GC window stops gating: babeld's
    /// `update_feasible` answers feasible for a source past
    /// `SOURCE_GC_TIME` ("never mind what is probably stale data"), so a
    /// peer that restarted with a lower seqno re-learns instead of
    /// starving on the record it left behind. Before the fix the record
    /// gated forever - no escape, and no expiry ever collected it.
    #[test]
    fn stale_source_record_stops_gating() {
        let mut c = BabelRouteCache::new();
        let mut first = route(v6(1), 1, 10, 5);
        first.last_seen_ms = 0;
        assert!(c.update(first));
        // Same origin, lower seqno: infeasible while the record is
        // fresh - the restarted origin's claim cannot displace it.
        let mut regressed = route(v6(1), 1, 10, 2);
        regressed.last_seen_ms = 100_000;
        assert!(!c.update(regressed), "a fresh record gates a lower seqno");
        // Past the GC window the record is stale data: the claim is
        // admissible again (babeld's escape), and its own arrival
        // replaces the record with the origin's new seqno.
        let mut recovered = route(v6(1), 1, 10, 2);
        recovered.last_seen_ms = 250_000;
        assert!(c.update(recovered), "a stale record no longer gates");
    }

    /// An infeasible claim does not keep the record fresh, and a
    /// re-announced same claim does - the freshness follows the
    /// origins whose routes this table still holds, which is what
    /// babeld's send-side `src->time` tracks. Without the distinction a
    /// restarted origin's own re-arrivals would refresh the record they
    /// are rejected against, and the staleness escape below would never
    /// fire.
    #[test]
    fn an_infeasible_claim_does_not_keep_the_record_fresh() {
        let mut c = BabelRouteCache::new();
        let mut first = route(v6(1), 1, 10, 5);
        first.last_seen_ms = 0;
        assert!(c.update(first));
        // A worse metric at the same seqno is infeasible and does not
        // refresh the record, whose freshness stays at t=0.
        let mut worse = route(v6(1), 1, 40, 5);
        worse.last_seen_ms = 150_000;
        assert!(!c.update(worse));
        // At 250 s the record is 250 s old - stale, so the restarted
        // origin's lower-seqno claim breaks through and replaces it.
        let mut regressed = route(v6(1), 1, 10, 2);
        regressed.last_seen_ms = 250_000;
        assert!(c.update(regressed), "a stale record no longer gates");
        // The replacement carries the origin's new seqno: the next
        // same-seqno claim is the same_claim refresh (it returns false -
        // nothing changed - but it refreshes the record's freshness).
        let mut reannounced = route(v6(1), 1, 10, 2);
        reannounced.last_seen_ms = 260_000;
        c.update(reannounced);
        // And a re-announced claim keeps a live record fresh: the record
        // written at 260 s is 140 s old at 400 s - still fresh, so a
        // lower-seqno claim stays infeasible there.
        let mut lower = route(v6(1), 1, 10, 1);
        lower.last_seen_ms = 400_000;
        assert!(
            !c.update(lower),
            "the re-announcement at 260 s kept the record fresh"
        );
    }

    /// A peer that changes its router-id leaves the old origin's record
    /// behind: routes key on the neighbour address and are overwritten in
    /// place, so no retraction names the old origin. The GC sweep
    /// collects the orphaned record past the window - babeld's
    /// `expire_sources` frees the same shape (`route_count == 0` and
    /// `src->time` past `SOURCE_GC_TIME`). Before the fix the record
    /// lived forever.
    #[test]
    fn a_router_id_change_does_not_leak_the_old_origin() {
        let mut c = BabelRouteCache::new();
        // Neighbour v6(1) claims dest for origin 1 at seqno 5. The
        // interval is 5 000 cs (50 s, hold 300 s) so the route itself
        // outlives the source GC window - the sweep under test must be
        // the record GC, not the route expiry.
        let mut first = route(v6(1), 1, 10, 5);
        first.last_seen_ms = 0;
        first.interval_cs = 5_000;
        assert!(c.update(first.clone()));
        // The peer restarts with a new router-id (2) and re-announces
        // the same destination: the route for (dest, v6(1)) is
        // overwritten, and origin 1's record is orphaned.
        let mut second = route(v6(1), 2, 10, 6);
        second.last_seen_ms = 50_000;
        second.interval_cs = 5_000;
        assert!(c.update(second));
        // Nothing retires origin 1 until the GC window passes.
        let gone = c.expire(100_000);
        assert!(gone.is_empty());
        assert!(
            c.get(dest_of(&first.key), v6(1)).is_some(),
            "the route under the new origin is not yet expired"
        );
        // At 250 s the orphaned record is past the window and has no
        // live route: the sweep drops it - the route under origin 2
        // survives.
        assert!(c.expire(250_000).is_empty());
        assert!(c.get(dest_of(&first.key), v6(1)).is_some());
        // The next claim for the old origin starts from no record at
        // all: a seqno BELOW the orphaned record's 5 is feasible on
        // its own merits. With the leak, the record survived the sweep
        // and this claim stayed infeasible forever.
        let mut returned = route(v6(1), 1, 10, 2);
        returned.last_seen_ms = 260_000;
        returned.interval_cs = 5_000;
        assert!(c.update(returned));
    }
}
