//! Adj-RIB-In - pre-policy routes received from peers.

use std::collections::{BTreeMap, BTreeSet};
use std::ops::RangeInclusive;

use lr_core::rib::{Route, RouteKey, RouteOrigin};

/// One entry of the key-first secondary index: the route key plus the
/// `(origin, path_id)` identity of one contributing path.
type IndexEntry = (RouteKey, RouteOrigin, u32);

/// Per-peer pre-policy RIB. Primary map keyed by
/// `(origin, route key, path_id)`, plus a key-first secondary index
/// over the same path identities.
///
/// The third key element is the RFC 7911 Add-Path identifier: a peer that
/// negotiated Add-Path may advertise several paths to the same prefix,
/// distinguished by their path identifiers. For single-path operation
/// every identifier is 0, so the map degenerates to one entry per
/// `(origin, key)` - exactly the pre-Add-Path behaviour.
///
/// The primary ordering answers session-scoped questions in one
/// `range` walk - every path of one origin is contiguous
/// ([`iter_origin`], [`mutate_origin`], [`clear_for`]). The
/// secondary index answers the prefix-scoped questions the primary
/// ordering cannot: the paths of one prefix are scattered across the
/// origin-ordered map, so re-selecting one prefix
/// ([`iter_key`]) would otherwise scan the whole table - and a
/// full-table convergence re-selects every prefix, which made the
/// whole convergence O(R^2). One index entry per path
/// (`size_of::<IndexEntry>()` bytes - RouteKey 40 + RouteOrigin 16 +
/// path id 4, padded to 64; the test module pins the number so the
/// comment cannot rot again) plus the set node's share, no per-key
/// allocation - keeps both orders without duplicating a route.
#[derive(Default)]
pub struct AdjRibIn {
    inner: BTreeMap<(RouteOrigin, RouteKey, u32), Route>,
    by_key: BTreeSet<IndexEntry>,
    /// Live path count per origin, maintained by every mutation path so
    /// [`AdjRibIn::len_for_origin`] answers a session's Adj-RIB-In size
    /// without walking the origin's whole slice - a metrics poll that
    /// counted the range visited every path of every session once per
    /// scrape.
    origin_counts: BTreeMap<RouteOrigin, usize>,
}

/// The index slot holding every contributor of `key`: the inclusive
/// `(key, origin, path_id)` range between the smallest and largest
/// possible origin, in the key-first ordering.
fn index_slot(key: &RouteKey) -> RangeInclusive<IndexEntry> {
    let first = RouteOrigin {
        proto: u32::MIN,
        peer: u64::MIN,
    };
    let last = RouteOrigin {
        proto: u32::MAX,
        peer: u64::MAX,
    };
    (key.clone(), first, u32::MIN)..=(key.clone(), last, u32::MAX)
}

/// The index entry for one `(origin, key, path_id)` path, in the
/// key-first ordering.
fn index_entry(origin: RouteOrigin, key: &RouteKey, path_id: u32) -> IndexEntry {
    (key.clone(), origin, path_id)
}

impl AdjRibIn {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn feed_pre_policy(&mut self, origin: RouteOrigin, route: Route) {
        let route_key = route.key.clone();
        let path_id = route.path_id;
        let key = (origin, route_key.clone(), path_id);
        let fresh = self.inner.insert(key, route).is_none();
        // The index entry is the same path identity in the key-first
        // ordering; a re-advertisement under the same identifier
        // re-inserts an entry the set already holds.
        self.by_key.insert(index_entry(origin, &route_key, path_id));
        if fresh {
            *self.origin_counts.entry(origin).or_insert(0) += 1;
        }
    }

    /// Remove one path: `(origin, key, path_id)`. Returns the removed
    /// route when it existed.
    pub fn withdraw(&mut self, origin: RouteOrigin, key: &RouteKey, path_id: u32) -> Option<Route> {
        let route = self.inner.remove(&(origin, key.clone(), path_id))?;
        self.by_key.remove(&index_entry(origin, key, path_id));
        self.drop_count(origin);
        Some(route)
    }

    /// Number of paths `origin` contributes, O(log n): one map lookup.
    /// The counter is maintained by every mutation path, so it stays
    /// exact across feeds, withdrawals, `mutate_origin` removals and
    /// [`AdjRibIn::clear_for`].
    pub fn len_for_origin(&self, origin: RouteOrigin) -> usize {
        self.origin_counts.get(&origin).copied().unwrap_or(0)
    }

    /// Retire one path from `origin`'s counter, dropping the entry when
    /// the origin's last path leaves.
    fn drop_count(&mut self, origin: RouteOrigin) {
        if let Some(count) = self.origin_counts.get_mut(&origin) {
            *count -= 1;
            if *count == 0 {
                self.origin_counts.remove(&origin);
            }
        }
    }

    /// Every route contributed by `origin`, across all address families.
    ///
    /// The map is keyed by `(origin, RouteKey, path_id)` with `RouteKey`'s
    /// derived `(prefix, family, source)` ordering, in which every IPv6
    /// prefix sorts above every IPv4 one. A range bounded at an
    /// IPv4-unicast ceiling would therefore hide a peer's IPv6,
    /// labelled-unicast and source-specific routes - breaking session
    /// teardown, soft reconfiguration and GR/LLGR retention for
    /// multi-family peers. Bounding with the absolute RouteKey extremes
    /// instead covers every key of the origin.
    pub fn iter_origin<'a>(&'a self, origin: RouteOrigin) -> impl Iterator<Item = &'a Route> + 'a {
        self.inner
            .range(
                (origin, crate::min_route_key(), u32::MIN)
                    ..=(origin, crate::max_route_key(), u32::MAX),
            )
            .map(|(_, r)| r)
    }

    pub fn get(&self, origin: RouteOrigin, key: &RouteKey, path_id: u32) -> Option<&Route> {
        self.inner.get(&(origin, key.clone(), path_id))
    }

    /// Every route for one route key, across every origin, in
    /// `(origin, path_id)` order - the candidate set the decision
    /// process re-selects a prefix from. Index-backed: one `range`
    /// walk over the key's slot plus a primary-map descent per path,
    /// not the whole Adj-RIB-In. The previous shape - a full
    /// `iter_all().filter(key)` scan - visited every route of every
    /// peer to re-select one prefix, which made a full-table
    /// convergence O(R^2).
    pub fn iter_key<'a>(&'a self, key: &'a RouteKey) -> impl Iterator<Item = &'a Route> + 'a {
        self.by_key
            .range(index_slot(key))
            .filter_map(move |(_, origin, path_id)| {
                self.inner.get(&(*origin, key.clone(), *path_id))
            })
    }

    /// Whether any origin contributed a path for `key` - a presence
    /// check for callers that only branch: one descent to the key's
    /// slot instead of driving [`iter_key`] to exhaustion.
    pub fn contains_key(&self, key: &RouteKey) -> bool {
        self.by_key.range(index_slot(key)).next().is_some()
    }

    /// Number of paths `origin` contributed for one route key.
    /// Range-bounded to the key's slot in the
    /// `(origin, key, path_id)` ordering, so the cost is the paths
    /// of that prefix rather than the whole Adj-RIB-In. Used by the
    /// PATHS-LIMIT ingress cap
    /// (draft-ietf-idr-addpath-paths-limit-00 section 3).
    pub fn paths_len_for(&self, origin: RouteOrigin, key: &RouteKey) -> usize {
        self.inner
            .range((origin, key.clone(), u32::MIN)..=(origin, key.clone(), u32::MAX))
            .count()
    }

    /// Mutate every route contributed by `origin`. The closure returns the
    /// replacement route, or `None` to remove it. Used by the graceful restart
    /// / LLGR retention logic to mark or purge retained routes in place (RFC
    /// 4724 section 4, RFC 9494 section 4.2). Returns the number of routes
    /// removed.
    ///
    /// The closure is contractually expected to preserve the route's
    /// `(origin, key, path_id)` identity - only the route content (its
    /// attributes, metric, age) may change. The map key tuple is rebuilt
    /// from the original `origin` parameter and the route's own
    /// `key` / `path_id`, so a closure that mutates those fields would
    /// drop the route under its old identity and re-insert it under a
    /// new one - but no current caller does that.
    ///
    /// Performance: the (origin, key, path_id) ordering keeps every
    /// key for one origin contiguous in the BTreeMap, so a single
    /// `range` walk collects exactly the matching keys. The previous
    /// `keys().filter()` implementation was O(N) over the *whole*
    /// Adj-RIB-In on every GR / LLGR pass - a full-table peer
    /// restart paid 800k iterations to find ~10k matching keys.
    pub fn mutate_origin<F>(&mut self, origin: RouteOrigin, mut f: F) -> usize
    where
        F: FnMut(Route) -> Option<Route>,
    {
        let keys: Vec<(RouteOrigin, RouteKey, u32)> = self
            .inner
            .range(
                (origin, crate::min_route_key(), u32::MIN)
                    ..=(origin, crate::max_route_key(), u32::MAX),
            )
            .map(|(k, _)| k.clone())
            .collect();
        let mut removed = 0usize;
        for k in keys {
            let route = self.inner.remove(&k).expect("key just collected");
            if let Some(r) = f(route) {
                self.inner.insert(k, r);
            } else {
                self.by_key.remove(&index_entry(k.0, &k.1, k.2));
                self.drop_count(k.0);
                removed += 1;
            }
        }
        removed
    }

    /// Iterate every route in the Adj-RIB-In across all origins.
    pub fn iter_all(&self) -> impl Iterator<Item = &Route> {
        self.inner.values()
    }

    /// Iterate each origin that contributed to a key once, in origin
    /// order. Reads the secondary index - the previous shape scanned
    /// the whole primary map (`keys().filter()`) to answer a
    /// prefix-scoped question, the same class of walk the index
    /// exists to avoid.
    pub fn origins_for<'a>(&'a self, key: &'a RouteKey) -> impl Iterator<Item = RouteOrigin> + 'a {
        // The index slot lists the `(key, origin, path_id)` entries
        // ordered by origin, so the distinct origins fall out of one
        // dedup pass.
        let mut previous = None;
        self.by_key
            .range(index_slot(key))
            .filter_map(move |&(_, origin, _)| {
                if previous != Some(origin) {
                    previous = Some(origin);
                    Some(origin)
                } else {
                    None
                }
            })
    }

    pub fn len(&self) -> usize {
        self.inner.len()
    }
    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }
    pub fn clear(&mut self) {
        self.inner.clear();
        self.by_key.clear();
        self.origin_counts.clear();
    }
    /// Drop every route `origin` contributed. Range-bounded to the
    /// origin's slot in the (origin, key, path_id) ordering - the old
    /// `keys().filter()` shape scanned the whole Adj-RIB-In to clear
    /// one peer's slice of it.
    pub fn clear_for(&mut self, origin: RouteOrigin) {
        let keys: Vec<(RouteOrigin, RouteKey, u32)> = self
            .inner
            .range(
                (origin, crate::min_route_key(), u32::MIN)
                    ..=(origin, crate::max_route_key(), u32::MAX),
            )
            .map(|(k, _)| k.clone())
            .collect();
        for k in keys {
            self.inner.remove(&k);
            self.by_key.remove(&index_entry(k.0, &k.1, k.2));
        }
        self.origin_counts.remove(&origin);
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lr_core::addr::Prefix;
    use lr_core::nlri::NlriFamily;
    use lr_core::rib::{Preference, Protocol, Route};

    #[test]
    fn index_entry_layout_matches_the_documented_footprint() {
        // The struct-level doc states the secondary index entry's
        // footprint (RouteKey 40 + RouteOrigin 16 + path id 4, padded
        // to 64 bytes). A field change that moves the number breaks
        // this test first, so the comment cannot silently rot.
        assert_eq!(std::mem::size_of::<RouteKey>(), 40);
        assert_eq!(std::mem::size_of::<RouteOrigin>(), 16);
        assert_eq!(std::mem::size_of::<IndexEntry>(), 64);
    }

    fn route(prefix: [u8; 4], pl: u8, origin: RouteOrigin, path_id: u32) -> Route {
        route_in(
            Prefix::new_v4(prefix, pl),
            NlriFamily::IPV4_UNICAST,
            origin,
            path_id,
        )
    }

    fn route_in(prefix: Prefix, family: NlriFamily, origin: RouteOrigin, path_id: u32) -> Route {
        Route {
            key: RouteKey::new(prefix, family),
            origin,
            protocol: Protocol::Bgp,
            preference: Preference::new(20, 0),
            next_hop: None,
            attributes: lr_core::attr::Attributes::new(),
            age_ms: 0,
            path_id,
            tag: None,
        }
    }

    #[test]
    fn feed_and_get() {
        let mut rib = AdjRibIn::new();
        let o = RouteOrigin { proto: 1, peer: 1 };
        rib.feed_pre_policy(o, route([10, 0, 0, 0], 8, o, 0));
        assert_eq!(rib.len(), 1);
        let k = RouteKey::new(Prefix::new_v4([10, 0, 0, 0], 8), NlriFamily::IPV4_UNICAST);
        let r = rib.get(o, &k, 0);
        assert!(r.is_some());
        rib.withdraw(o, &k, 0);
        assert_eq!(rib.len(), 0);
    }

    /// `iter_key` must return exactly the paths `iter_all().filter()`
    /// returned - the same routes, in the same `(origin, path_id)`
    /// order - across Add-Path identifiers and multiple origins.
    #[test]
    fn iter_key_matches_the_flat_map_view() {
        let mut rib = AdjRibIn::new();
        let a = RouteOrigin { proto: 0, peer: 1 };
        let b = RouteOrigin { proto: 0, peer: 2 };
        let c = RouteOrigin { proto: 1, peer: 1 };
        let prefix = [203, 0, 113, 0];
        rib.feed_pre_policy(b, route(prefix, 24, b, 0));
        rib.feed_pre_policy(a, route(prefix, 24, a, 5));
        rib.feed_pre_policy(a, route(prefix, 24, a, 1));
        rib.feed_pre_policy(c, route(prefix, 24, c, 0));
        rib.feed_pre_policy(b, route([198, 51, 100, 0], 24, b, 0));
        let k = RouteKey::new(Prefix::new_v4(prefix, 24), NlriFamily::IPV4_UNICAST);

        let flat: Vec<Route> = rib.iter_all().filter(|r| r.key == k).cloned().collect();
        let indexed: Vec<Route> = rib.iter_key(&k).cloned().collect();
        assert_eq!(indexed, flat);
        assert_eq!(indexed.len(), 4, "all four paths of the prefix");
        // (origin, path_id) order: (0,1,1), (0,1,5), (0,2,0), (1,1,0).
        let order: Vec<(RouteOrigin, u32)> =
            indexed.iter().map(|r| (r.origin, r.path_id)).collect();
        assert_eq!(
            order,
            vec![
                (RouteOrigin { proto: 0, peer: 1 }, 1),
                (RouteOrigin { proto: 0, peer: 1 }, 5),
                (RouteOrigin { proto: 0, peer: 2 }, 0),
                (RouteOrigin { proto: 1, peer: 1 }, 0),
            ]
        );
        // A key with no contributors iterates empty.
        let absent = RouteKey::new(Prefix::new_v4([192, 0, 2, 0], 24), NlriFamily::IPV4_UNICAST);
        assert_eq!(rib.iter_key(&absent).count(), 0);
    }

    /// `contains_key` tracks presence across every mutation shape:
    /// feed, withdraw (including the last contributor leaving),
    /// re-advertisement under the same identifier, and `clear_for`.
    #[test]
    fn contains_key_tracks_presence_across_mutations() {
        let mut rib = AdjRibIn::new();
        let a = RouteOrigin { proto: 0, peer: 1 };
        let b = RouteOrigin { proto: 0, peer: 2 };
        let k = RouteKey::new(
            Prefix::new_v4([203, 0, 113, 0], 24),
            NlriFamily::IPV4_UNICAST,
        );
        assert!(!rib.contains_key(&k));
        rib.feed_pre_policy(a, route([203, 0, 113, 0], 24, a, 0));
        assert!(rib.contains_key(&k));
        // A second contributor joins, then the first leaves.
        rib.feed_pre_policy(b, route([203, 0, 113, 0], 24, b, 0));
        assert!(rib.contains_key(&k));
        rib.withdraw(a, &k, 0);
        assert!(rib.contains_key(&k), "b still contributes");
        // The last contributor leaves - the key's bucket goes too.
        rib.withdraw(b, &k, 0);
        assert!(!rib.contains_key(&k));
        assert_eq!(rib.iter_key(&k).count(), 0);
        // A re-advertisement under the same identifier neither
        // duplicates the index entry nor loses presence.
        rib.feed_pre_policy(a, route([203, 0, 113, 0], 24, a, 0));
        rib.feed_pre_policy(a, route([203, 0, 113, 0], 24, a, 0));
        assert!(rib.contains_key(&k));
        assert_eq!(rib.iter_key(&k).count(), 1);
        // `clear_for` drops the origin's index entries with its paths.
        rib.feed_pre_policy(b, route([203, 0, 113, 0], 24, b, 0));
        rib.clear_for(a);
        assert!(rib.contains_key(&k), "b still contributes");
        rib.clear_for(b);
        assert!(!rib.contains_key(&k));
    }

    /// `mutate_origin` removing routes must keep the index exact -
    /// the GR / LLGR retention pass (RFC 4724 section 4, RFC 9494 section 4.2)
    /// purges one origin's stale paths through it.
    #[test]
    fn mutate_origin_removal_keeps_the_index_exact() {
        let mut rib = AdjRibIn::new();
        let a = RouteOrigin { proto: 0, peer: 1 };
        let b = RouteOrigin { proto: 0, peer: 2 };
        rib.feed_pre_policy(a, route([203, 0, 113, 0], 24, a, 0));
        rib.feed_pre_policy(b, route([203, 0, 113, 0], 24, b, 0));
        rib.feed_pre_policy(b, route([203, 0, 113, 0], 24, b, 3));
        let k = RouteKey::new(
            Prefix::new_v4([203, 0, 113, 0], 24),
            NlriFamily::IPV4_UNICAST,
        );
        // Purge a; b keeps two paths.
        assert_eq!(rib.mutate_origin(a, |_| None), 1);
        assert_eq!(rib.iter_key(&k).count(), 2);
        assert!(rib.contains_key(&k));
        // Purge b; the key empties out.
        assert_eq!(rib.mutate_origin(b, |_| None), 2);
        assert!(!rib.contains_key(&k));
        assert_eq!(rib.iter_key(&k).count(), 0);
    }

    /// A mixed mutation sequence (deterministic LCG-driven) keeps the
    /// index and the flat map in lockstep: after every step,
    /// `iter_key` returns exactly the flat `iter_all().filter()`
    /// view for every key that ever appeared, and `contains_key`
    /// agrees with whether that view is non-empty.
    #[test]
    fn index_stays_in_lockstep_with_the_flat_map() {
        let mut rib = AdjRibIn::new();
        let mut seen_keys: std::collections::BTreeSet<RouteKey> = std::collections::BTreeSet::new();
        let mut seen_origins: std::collections::BTreeSet<RouteOrigin> =
            std::collections::BTreeSet::new();
        // Deterministic LCG so a failure reproduces exactly.
        let mut state = 0x2545_f491_4f6c_dd1du64;
        let mut next = || {
            state = state
                .wrapping_mul(6364136223846793005)
                .wrapping_add(1442695040888963407);
            state >> 33
        };
        for _ in 0..300 {
            let key = RouteKey::new(
                Prefix::new_v4([10, (next() % 8) as u8, (next() % 4) as u8, 0], 24),
                NlriFamily::IPV4_UNICAST,
            );
            seen_keys.insert(key.clone());
            let origin = RouteOrigin {
                proto: (next() % 2) as u32,
                peer: 1 + next() % 4,
            };
            seen_origins.insert(origin);
            let path_id = (next() % 3) as u32;
            match next() % 4 {
                0 | 1 => {
                    let mut r = route([10, 0, 0, 0], 24, origin, path_id);
                    r.key = key.clone();
                    rib.feed_pre_policy(origin, r);
                }
                2 => {
                    rib.withdraw(origin, &key, path_id);
                }
                _ => {
                    rib.clear_for(origin);
                }
            }
            for k in &seen_keys {
                let flat: Vec<&Route> = rib.iter_all().filter(|r| &r.key == k).collect();
                let indexed: Vec<&Route> = rib.iter_key(k).collect();
                assert_eq!(indexed, flat, "key {:?} diverged", k);
                assert_eq!(
                    rib.contains_key(k),
                    !flat.is_empty(),
                    "key {:?} presence",
                    k
                );
            }
            // The per-origin counters stay exact against the range walk
            // they replace.
            for o in &seen_origins {
                assert_eq!(
                    rib.len_for_origin(*o),
                    rib.iter_origin(*o).count(),
                    "origin {:?} counter diverged",
                    o
                );
            }
        }
    }

    /// `mutate_origin` removals retire from the per-origin counters, so
    /// a GR/LLGR purge (`Some` replaced, `None` removed) leaves
    /// [`AdjRibIn::len_for_origin`] exact.
    #[test]
    fn mutate_origin_removal_retires_from_the_origin_counters() {
        let mut rib = AdjRibIn::new();
        let a = RouteOrigin { proto: 0, peer: 1 };
        let b = RouteOrigin { proto: 0, peer: 2 };
        for (origin, id) in [(a, 1u32), (a, 2), (b, 1)] {
            rib.feed_pre_policy(origin, route([203, 0, 113, 0], 24, origin, id));
        }
        assert_eq!(rib.len_for_origin(a), 2);
        assert_eq!(rib.len_for_origin(b), 1);
        // Retain a's first path, drop its second.
        assert_eq!(rib.mutate_origin(a, |r| (r.path_id == 1).then_some(r)), 1);
        assert_eq!(rib.len_for_origin(a), 1);
        // Purge b entirely: its counter entry leaves the map.
        assert_eq!(rib.mutate_origin(b, |_| None), 1);
        assert_eq!(rib.len_for_origin(b), 0);
        // `clear` resets every origin's counter.
        rib.clear();
        assert_eq!(rib.len_for_origin(a), 0);
    }

    /// RFC 7911: two paths to the same prefix from one peer coexist when
    /// their path identifiers differ; withdrawing one leaves the other.
    #[test]
    fn add_path_paths_coexist_per_identifier() {
        let mut rib = AdjRibIn::new();
        let o = RouteOrigin { proto: 0, peer: 9 };
        rib.feed_pre_policy(o, route([203, 0, 113, 0], 24, o, 1));
        rib.feed_pre_policy(o, route([203, 0, 113, 0], 24, o, 2));
        assert_eq!(rib.len(), 2);

        let k = RouteKey::new(
            Prefix::new_v4([203, 0, 113, 0], 24),
            NlriFamily::IPV4_UNICAST,
        );
        assert!(rib.withdraw(o, &k, 1).is_some());
        assert_eq!(rib.len(), 1);
        assert!(rib.get(o, &k, 2).is_some());
        // A re-advertisement under the same identifier replaces in place.
        rib.feed_pre_policy(o, route([203, 0, 113, 0], 24, o, 2));
        assert_eq!(rib.len(), 1);
    }

    #[test]
    fn origins_for_counts_each_peer_until_its_last_path_is_withdrawn() {
        let mut rib = AdjRibIn::new();
        let first = RouteOrigin { proto: 0, peer: 1 };
        let second = RouteOrigin { proto: 0, peer: 2 };
        let other = RouteOrigin { proto: 0, peer: 3 };
        let prefix = [203, 0, 113, 0];
        let key = route(prefix, 24, first, 1).key;
        rib.feed_pre_policy(second, route(prefix, 24, second, 1));
        rib.feed_pre_policy(first, route(prefix, 24, first, 2));
        rib.feed_pre_policy(first, route(prefix, 24, first, 1));
        rib.feed_pre_policy(other, route([198, 51, 100, 0], 24, other, 1));

        assert_eq!(rib.origins_for(&key).collect::<Vec<_>>(), [first, second]);
        rib.withdraw(first, &key, 1);
        assert_eq!(rib.origins_for(&key).collect::<Vec<_>>(), [first, second]);
        rib.withdraw(first, &key, 2);
        assert_eq!(rib.origins_for(&key).collect::<Vec<_>>(), [second]);
    }

    /// `paths_len_for` counts exactly one origin's paths for one key -
    /// the PATHS-LIMIT ingress cap reads it per prefix.
    #[test]
    fn paths_len_for_counts_only_the_requested_key() {
        let mut rib = AdjRibIn::new();
        let o = RouteOrigin { proto: 0, peer: 9 };
        rib.feed_pre_policy(o, route([203, 0, 113, 0], 24, o, 1));
        rib.feed_pre_policy(o, route([203, 0, 113, 0], 24, o, 2));
        rib.feed_pre_policy(o, route([198, 51, 100, 0], 24, o, 1));
        let k = RouteKey::new(
            Prefix::new_v4([203, 0, 113, 0], 24),
            NlriFamily::IPV4_UNICAST,
        );
        assert_eq!(rib.paths_len_for(o, &k), 2);
        let other = RouteKey::new(
            Prefix::new_v4([198, 51, 100, 0], 24),
            NlriFamily::IPV4_UNICAST,
        );
        assert_eq!(rib.paths_len_for(o, &other), 1);
        assert_eq!(rib.paths_len_for(RouteOrigin { proto: 0, peer: 10 }, &k), 0);
    }

    /// Same identifier from two different origins is two distinct paths
    /// (identifiers are scoped to the advertising session).
    #[test]
    fn same_identifier_different_origins_coexist() {
        let mut rib = AdjRibIn::new();
        let a = RouteOrigin { proto: 0, peer: 1 };
        let b = RouteOrigin { proto: 0, peer: 2 };
        rib.feed_pre_policy(a, route([203, 0, 113, 0], 24, a, 1));
        rib.feed_pre_policy(b, route([203, 0, 113, 0], 24, b, 1));
        assert_eq!(rib.len(), 2);
    }

    /// `iter_origin` must return every family one origin advertised.
    /// IPv6, labelled-unicast and source-specific keys sort *above* the
    /// IPv4-unicast ceiling, so a range that stops at that ceiling would
    /// miss them and break session teardown, soft-reconfig and GR/LLGR
    /// retention for multi-family peers.
    #[test]
    fn iter_origin_covers_every_family_of_the_origin() {
        let mut rib = AdjRibIn::new();
        let o = RouteOrigin { proto: 0, peer: 1 };
        // IPv4 unicast.
        rib.feed_pre_policy(o, route([203, 0, 113, 0], 24, o, 0));
        // IPv6 unicast - sorts above every IPv4 key.
        rib.feed_pre_policy(
            o,
            route_in(
                Prefix::new_v6(
                    [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                    32,
                ),
                NlriFamily::IPV6_UNICAST,
                o,
                0,
            ),
        );
        // IPv4 labelled unicast (RFC 8277 SAFI 4).
        rib.feed_pre_policy(
            o,
            route_in(
                Prefix::new_v4([198, 51, 100, 0], 24),
                NlriFamily::IPV4_LABELED_UNICAST,
                o,
                0,
            ),
        );
        // A route exactly at the old range's upper bound in a *different*
        // family must also be visible.
        rib.feed_pre_policy(
            o,
            route_in(
                Prefix::new_v4([255, 255, 255, 255], 32),
                NlriFamily::IPV4_LABELED_UNICAST,
                o,
                0,
            ),
        );
        let got: Vec<_> = rib.iter_origin(o).cloned().collect();
        assert_eq!(
            got.len(),
            4,
            "v4, v6, labelled and bound-adjacent routes all visible"
        );
        let families: std::collections::BTreeSet<NlriFamily> =
            got.iter().map(|r| r.key.family).collect();
        assert!(families.contains(&NlriFamily::IPV4_UNICAST));
        assert!(families.contains(&NlriFamily::IPV6_UNICAST));
        assert!(families.contains(&NlriFamily::IPV4_LABELED_UNICAST));
        // A different origin stays excluded.
        let other = RouteOrigin { proto: 0, peer: 2 };
        rib.feed_pre_policy(other, route([10, 0, 0, 0], 8, other, 0));
        assert_eq!(rib.iter_origin(o).count(), 4);
        assert_eq!(rib.iter_origin(other).count(), 1);
    }

    /// `mutate_origin` must touch only the routes of one origin across
    /// every family - the (origin, key, path_id) range bounds cover v4,
    /// v6 and labelled-unicast keys alike. Exercises the GR / LLGR
    /// retention path (RFC 4724 section 4, RFC 9494 section 4.2).
    #[test]
    fn mutate_origin_only_touches_one_origin_across_families() {
        let mut rib = AdjRibIn::new();
        let a = RouteOrigin { proto: 0, peer: 1 };
        let b = RouteOrigin { proto: 0, peer: 2 };
        // Three routes for `a` across three families + one for `b`.
        rib.feed_pre_policy(a, route([203, 0, 113, 0], 24, a, 0));
        rib.feed_pre_policy(
            a,
            route_in(
                Prefix::new_v6(
                    [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                    32,
                ),
                NlriFamily::IPV6_UNICAST,
                a,
                0,
            ),
        );
        rib.feed_pre_policy(
            a,
            route_in(
                Prefix::new_v4([198, 51, 100, 0], 24),
                NlriFamily::IPV4_LABELED_UNICAST,
                a,
                0,
            ),
        );
        rib.feed_pre_policy(b, route([10, 0, 0, 0], 8, b, 0));
        assert_eq!(rib.len(), 4);

        // Drop only `a`'s routes; `b`'s contribution must survive.
        let removed = rib.mutate_origin(a, |_| None);
        assert_eq!(removed, 3, "all three of a's families purged");
        assert_eq!(rib.len(), 1, "b's route untouched");
        assert_eq!(rib.iter_origin(a).count(), 0);
        assert_eq!(rib.iter_origin(b).count(), 1);

        // Rebuild `a`'s slice and verify the closure sees every family.
        rib.feed_pre_policy(a, route([203, 0, 113, 0], 24, a, 0));
        rib.feed_pre_policy(
            a,
            route_in(
                Prefix::new_v6(
                    [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                    32,
                ),
                NlriFamily::IPV6_UNICAST,
                a,
                0,
            ),
        );
        let mut seen_families = std::collections::BTreeSet::new();
        rib.mutate_origin(a, |r| {
            seen_families.insert(r.key.family);
            Some(r)
        });
        assert!(seen_families.contains(&NlriFamily::IPV4_UNICAST));
        assert!(seen_families.contains(&NlriFamily::IPV6_UNICAST));
        // `b` was never visited: its slice is intact.
        assert_eq!(rib.iter_origin(b).count(), 1, "b's route still there");
    }

    /// `clear_for` mirrors the multi-family, multi-origin contract: only
    /// the named origin's slice is dropped, every other origin keeps its
    /// routes across every family.
    #[test]
    fn clear_for_only_drops_one_origin_across_families() {
        let mut rib = AdjRibIn::new();
        let a = RouteOrigin { proto: 0, peer: 1 };
        let b = RouteOrigin { proto: 0, peer: 2 };
        rib.feed_pre_policy(a, route([203, 0, 113, 0], 24, a, 0));
        rib.feed_pre_policy(
            a,
            route_in(
                Prefix::new_v6(
                    [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                    32,
                ),
                NlriFamily::IPV6_UNICAST,
                a,
                0,
            ),
        );
        rib.feed_pre_policy(b, route([10, 0, 0, 0], 8, b, 0));
        rib.feed_pre_policy(
            b,
            route_in(
                Prefix::new_v6(
                    [0x20, 0x01, 0x0d, 0xb9, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                    32,
                ),
                NlriFamily::IPV6_UNICAST,
                b,
                0,
            ),
        );
        assert_eq!(rib.len(), 4);
        rib.clear_for(a);
        assert_eq!(rib.len(), 2, "only a's slice (v4 + v6) is gone");
        assert_eq!(rib.iter_origin(a).count(), 0);
        assert_eq!(rib.iter_origin(b).count(), 2);
    }
}
