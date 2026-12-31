//! Adj-RIB-Out - routes advertised to peers.

use std::collections::BTreeMap;

use lr_core::rib::{Route, RouteKey, RouteOrigin};

/// The advertised paths of one `(destination, route key)` slot.
///
/// Single-path operation is the common case - pre-Add-Path peers hold
/// exactly one path per prefix, and an Add-Path peer's ranked set is
/// one path for most prefixes most of the time - so the single path is
/// stored inline. A one-entry `BTreeMap` instead costs a full leaf
/// node allocation (eleven slots) per advertised prefix, which at
/// full-table scale dominated the Adj-RIB-Out footprint. The second
/// distinct transmit path identifier promotes the slot to the map;
/// dropping back to one demotes it again.
enum AdvertisedPaths {
    /// No advertised path. Occurs only inside [`AdjRibOut::suppress`],
    /// between removing the last path and the outer map dropping the
    /// slot - no method leaves a `None` slot behind.
    None,
    /// Exactly one advertised path under its transmit path identifier.
    Single((u32, Route)),
    /// Two or more, keyed by transmit path identifier.
    Multi(BTreeMap<u32, Route>),
}

impl AdvertisedPaths {
    fn insert(&mut self, tx_path_id: u32, route: &Route) {
        match self {
            AdvertisedPaths::None => *self = AdvertisedPaths::Single((tx_path_id, route.clone())),
            AdvertisedPaths::Single((id, _)) if *id == tx_path_id => {
                *self = AdvertisedPaths::Single((tx_path_id, route.clone()));
            }
            AdvertisedPaths::Single((id, existing)) => {
                let old = (*id, existing.clone());
                *self = AdvertisedPaths::Multi(BTreeMap::from([old, (tx_path_id, route.clone())]));
            }
            AdvertisedPaths::Multi(m) => {
                m.insert(tx_path_id, route.clone());
            }
        }
    }

    /// Remove one path. The slot reports emptiness so the caller drops
    /// the outer entry - the `None` variant never escapes
    /// [`AdjRibOut::suppress`].
    fn remove(&mut self, tx_path_id: u32) -> (Option<Route>, bool) {
        match self {
            AdvertisedPaths::None => (None, true),
            AdvertisedPaths::Single((id, _)) if *id == tx_path_id => {
                let AdvertisedPaths::Single((_, route)) =
                    std::mem::replace(self, AdvertisedPaths::None)
                else {
                    unreachable!("the match arm pinned the Single variant");
                };
                (Some(route), true)
            }
            AdvertisedPaths::Single((_, _)) => (None, false),
            AdvertisedPaths::Multi(m) => {
                let removed = m.remove(&tx_path_id);
                match m.len() {
                    0 => *self = AdvertisedPaths::None,
                    1 => {
                        // Demote: the single remaining path goes back
                        // inline, releasing the map's node allocation.
                        let (id, route) = m.pop_first().expect("len() said one entry");
                        *self = AdvertisedPaths::Single((id, route));
                    }
                    _ => {}
                }
                (removed, matches!(self, AdvertisedPaths::None))
            }
        }
    }

    fn len(&self) -> usize {
        match self {
            AdvertisedPaths::None => 0,
            AdvertisedPaths::Single(_) => 1,
            AdvertisedPaths::Multi(m) => m.len(),
        }
    }

    fn is_empty(&self) -> bool {
        matches!(self, AdvertisedPaths::None)
    }

    /// The transmit path identifiers, ascending.
    fn ids(&self) -> Vec<u32> {
        match self {
            AdvertisedPaths::None => Vec::new(),
            AdvertisedPaths::Single((id, _)) => vec![*id],
            AdvertisedPaths::Multi(m) => m.keys().copied().collect(),
        }
    }

    fn routes(&self) -> impl Iterator<Item = &Route> {
        // `None` and `Single` need a owned-or-borrowed iteration; both
        // arms produce `&Route` items.
        match self {
            AdvertisedPaths::None => PathsIter::None,
            AdvertisedPaths::Single((_, r)) => PathsIter::One(r),
            AdvertisedPaths::Multi(m) => PathsIter::Many(m.values()),
        }
    }
}

/// The iterator [`AdvertisedPaths::routes`] returns - `None`, one
/// borrowed route, or a map's values iterator.
enum PathsIter<'a> {
    None,
    One(&'a Route),
    Many(std::collections::btree_map::Values<'a, u32, Route>),
}

impl<'a> Iterator for PathsIter<'a> {
    type Item = &'a Route;
    fn next(&mut self) -> Option<Self::Item> {
        match self {
            PathsIter::None => None,
            PathsIter::One(r) => {
                let route: &'a Route = r;
                // Exhaust after one item.
                *self = PathsIter::None;
                Some(route)
            }
            PathsIter::Many(it) => it.next(),
        }
    }
}

/// Per-peer pre-policy RIB for outgoing advertisement.
///
/// Entries are keyed by `(destination, route key)` and, within a key, by
/// the RFC 7911 path identifier *this speaker assigned* when advertising
/// (rank slot + 1). Single-path operation uses identifier 0 exclusively,
/// which preserves the pre-Add-Path one-entry-per-key behaviour.
#[derive(Default)]
pub struct AdjRibOut {
    inner: BTreeMap<(RouteOrigin, RouteKey), AdvertisedPaths>,
}

impl AdjRibOut {
    pub fn new() -> Self {
        Self::default()
    }

    /// Record (or replace) the advertisement of one path.
    pub fn advertise(&mut self, dest: RouteOrigin, route: &Route, tx_path_id: u32) {
        self.inner
            .entry((dest, route.key.clone()))
            .or_insert(AdvertisedPaths::None)
            .insert(tx_path_id, route);
    }

    /// Remove one advertised path. Returns the withdrawn route when it
    /// existed.
    pub fn suppress(
        &mut self,
        dest: RouteOrigin,
        key: &RouteKey,
        tx_path_id: u32,
    ) -> Option<Route> {
        let slot = self.inner.get_mut(&(dest, key.clone()))?;
        let (removed, empty) = slot.remove(tx_path_id);
        if empty {
            self.inner.remove(&(dest, key.clone()));
        }
        removed
    }

    /// The path identifiers currently advertised for a key, ascending.
    pub fn tx_path_ids(&self, dest: RouteOrigin, key: &RouteKey) -> Vec<u32> {
        self.inner
            .get(&(dest, key.clone()))
            .map(AdvertisedPaths::ids)
            .unwrap_or_default()
    }

    /// Every advertised path of a key: `(tx_path_id, route)` pairs.
    pub fn paths_for(&self, dest: RouteOrigin, key: &RouteKey) -> Vec<(u32, Route)> {
        match self.inner.get(&(dest, key.clone())) {
            Some(AdvertisedPaths::Single((id, r))) => vec![(*id, r.clone())],
            Some(AdvertisedPaths::Multi(m)) => m.iter().map(|(id, r)| (*id, r.clone())).collect(),
            _ => Vec::new(),
        }
    }

    /// Every key of `dest` belonging to `family`, with its advertised
    /// path identifiers - the withdrawal bookkeeping for table refreshes.
    ///
    /// Range-bounded to the destination's slot in the `(dest, key)`
    /// ordering - the previous `iter().filter()` shape scanned the whole
    /// Adj-RIB-Out to find one peer's slice of it. Family filtering happens
    /// after the range bounds.
    pub fn advertised_keys(
        &self,
        dest: RouteOrigin,
        family: lr_core::nlri::NlriFamily,
    ) -> Vec<(RouteKey, Vec<u32>)> {
        self.inner
            .range((dest, crate::min_route_key())..=(dest, crate::max_route_key()))
            .filter(|((_, k), _)| k.family == family)
            .map(|((_, k), m)| (k.clone(), m.ids()))
            .collect()
    }

    /// Every advertised path of `dest`, across all address families.
    ///
    /// Bounding the range with the absolute RouteKey extremes (rather
    /// than an IPv4-unicast ceiling) keeps IPv6, labelled-unicast and
    /// source-specific keys visible - the old v4-only upper bound hid
    /// them, silently skipping the outbound bookkeeping for IPv6 paths.
    pub fn iter_for<'a>(&'a self, dest: RouteOrigin) -> impl Iterator<Item = &'a Route> + 'a {
        self.inner
            .range((dest, crate::min_route_key())..=(dest, crate::max_route_key()))
            .flat_map(|(_, m)| m.routes())
    }

    pub fn len(&self) -> usize {
        self.inner.values().map(AdvertisedPaths::len).sum()
    }
    pub fn is_empty(&self) -> bool {
        self.inner.values().all(AdvertisedPaths::is_empty)
    }
    pub fn clear(&mut self) {
        self.inner.clear();
    }
    /// Drop every route advertised to `dest`. Range-bounded to the
    /// destination's slot in the `(dest, key)` ordering - the old
    /// `keys().filter()` shape scanned the whole Adj-RIB-Out to clear
    /// one peer's slice of it.
    pub fn clear_for(&mut self, dest: RouteOrigin) {
        let keys: Vec<_> = self
            .inner
            .range((dest, crate::min_route_key())..=(dest, crate::max_route_key()))
            .map(|(k, _)| k.clone())
            .collect();
        for k in keys {
            self.inner.remove(&k);
        }
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lr_core::addr::Prefix;
    use lr_core::nlri::NlriFamily;
    use lr_core::rib::{Preference, Protocol, Route, RouteOrigin};

    fn route(prefix: [u8; 4], pl: u8, path_id: u32) -> Route {
        route_in(
            Prefix::new_v4(prefix, pl),
            NlriFamily::IPV4_UNICAST,
            path_id,
        )
    }

    fn route_in(prefix: Prefix, family: NlriFamily, path_id: u32) -> Route {
        Route {
            key: RouteKey::new(prefix, family),
            origin: RouteOrigin { proto: 0, peer: 7 },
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
    fn advertise_and_suppress_paths() {
        let mut rib = AdjRibOut::new();
        let dest = RouteOrigin { proto: 0, peer: 1 };
        let key = RouteKey::new(
            Prefix::new_v4([203, 0, 113, 0], 24),
            NlriFamily::IPV4_UNICAST,
        );
        rib.advertise(dest, &route([203, 0, 113, 0], 24, 0), 1);
        rib.advertise(dest, &route([203, 0, 113, 0], 24, 0), 2);
        assert_eq!(rib.len(), 2);
        assert_eq!(rib.tx_path_ids(dest, &key), vec![1, 2]);
        assert!(rib.suppress(dest, &key, 1).is_some());
        assert_eq!(rib.tx_path_ids(dest, &key), vec![2]);
        assert!(rib.suppress(dest, &key, 2).is_some());
        assert_eq!(rib.len(), 0);
    }

    #[test]
    fn clear_for_drops_every_path_of_a_session() {
        let mut rib = AdjRibOut::new();
        let a = RouteOrigin { proto: 0, peer: 1 };
        let b = RouteOrigin { proto: 0, peer: 2 };
        rib.advertise(a, &route([10, 0, 0, 0], 8, 0), 1);
        rib.advertise(a, &route([10, 0, 0, 0], 8, 0), 2);
        rib.advertise(b, &route([10, 0, 0, 0], 8, 0), 1);
        rib.clear_for(a);
        assert_eq!(rib.len(), 1);
    }

    /// Regression (audit C1): `iter_for` must cover every family
    /// advertised to a destination, including IPv6 and labelled-unicast
    /// keys that sort above the old IPv4-unicast range bound.
    #[test]
    fn iter_for_covers_every_family_of_the_destination() {
        let mut rib = AdjRibOut::new();
        let dest = RouteOrigin { proto: 0, peer: 1 };
        rib.advertise(dest, &route([203, 0, 113, 0], 24, 0), 1);
        rib.advertise(
            dest,
            &route_in(
                Prefix::new_v6(
                    [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                    32,
                ),
                NlriFamily::IPV6_UNICAST,
                0,
            ),
            1,
        );
        rib.advertise(
            dest,
            &route_in(
                Prefix::new_v4([198, 51, 100, 0], 24),
                NlriFamily::IPV4_LABELED_UNICAST,
                0,
            ),
            1,
        );
        assert_eq!(rib.iter_for(dest).count(), 3);
        assert_eq!(rib.len(), 3);
        // A different destination stays excluded.
        let other = RouteOrigin { proto: 0, peer: 2 };
        rib.advertise(other, &route([10, 0, 0, 0], 8, 0), 1);
        assert_eq!(rib.iter_for(dest).count(), 3);
    }

    /// `advertised_keys` returns exactly the keys `dest` was advertised
    /// under `family`, across every peer in the table - the range bound
    /// to the destination's slot in the `(dest, key)` ordering ensures
    /// other destinations are never visited.
    #[test]
    fn advertised_keys_filters_by_dest_and_family() {
        let mut rib = AdjRibOut::new();
        let a = RouteOrigin { proto: 0, peer: 1 };
        let b = RouteOrigin { proto: 0, peer: 2 };
        rib.advertise(a, &route([203, 0, 113, 0], 24, 0), 1);
        rib.advertise(
            a,
            &route_in(
                Prefix::new_v6(
                    [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                    32,
                ),
                NlriFamily::IPV6_UNICAST,
                0,
            ),
            1,
        );
        // Same prefix / family from `b`: must not surface in `a`'s query.
        rib.advertise(b, &route([203, 0, 113, 0], 24, 0), 1);

        let v4: Vec<_> = rib.advertised_keys(a, NlriFamily::IPV4_UNICAST);
        assert_eq!(v4.len(), 1, "one v4 key for dest a");
        assert_eq!(v4[0].1, vec![1], "one tx path id");

        let v6: Vec<_> = rib.advertised_keys(a, NlriFamily::IPV6_UNICAST);
        assert_eq!(v6.len(), 1, "one v6 key for dest a");

        let labeled: Vec<_> = rib.advertised_keys(a, NlriFamily::IPV4_LABELED_UNICAST);
        assert!(labeled.is_empty(), "a advertised nothing labelled");
    }

    /// The slot transitions between the inline single-path form and the
    /// multi-path map: a second distinct transmit path identifier
    /// promotes, and suppressing back to one path demotes - every query
    /// sees the same paths whichever form the slot is in.
    #[test]
    fn slot_promotes_and_demotes_between_single_and_multi() {
        let mut rib = AdjRibOut::new();
        let dest = RouteOrigin { proto: 0, peer: 1 };
        let key = RouteKey::new(Prefix::new_v4([192, 0, 2, 0], 24), NlriFamily::IPV4_UNICAST);

        // Single: one path inline.
        rib.advertise(dest, &route([192, 0, 2, 0], 24, 0), 1);
        assert_eq!(rib.tx_path_ids(dest, &key), vec![1]);
        assert_eq!(rib.paths_for(dest, &key).len(), 1);

        // Promote: a second identifier grows the slot to the map.
        rib.advertise(dest, &route([192, 0, 2, 0], 24, 0), 2);
        assert_eq!(rib.tx_path_ids(dest, &key), vec![1, 2]);
        assert_eq!(rib.len(), 2);

        // Demote: suppressing one of two returns the slot inline.
        assert!(rib.suppress(dest, &key, 1).is_some());
        assert_eq!(rib.tx_path_ids(dest, &key), vec![2]);
        assert_eq!(rib.len(), 1);
        assert_eq!(rib.paths_for(dest, &key).len(), 1);

        // Re-promote and empty the slot through both arms: the outer
        // entry leaves with the last path.
        rib.advertise(dest, &route([192, 0, 2, 0], 24, 0), 1);
        assert!(rib.suppress(dest, &key, 2).is_some());
        assert!(rib.suppress(dest, &key, 1).is_some());
        assert!(rib.tx_path_ids(dest, &key).is_empty());
        assert!(rib.paths_for(dest, &key).is_empty());
        assert!(rib.is_empty());
        assert_eq!(rib.len(), 0);
    }

    /// Advertising the same transmit path identifier twice replaces the
    /// stored route - the Adj-RIB-Out keeps the attributes the last
    /// advertisement carried, in either slot form.
    #[test]
    fn re_advertising_the_same_path_id_replaces() {
        let mut rib = AdjRibOut::new();
        let dest = RouteOrigin { proto: 0, peer: 1 };
        let key = RouteKey::new(
            Prefix::new_v4([198, 51, 100, 0], 24),
            NlriFamily::IPV4_UNICAST,
        );
        let mut first = route([198, 51, 100, 0], 24, 0);
        first.age_ms = 100;
        let mut second = first.clone();
        second.age_ms = 200;

        // Replace in the single-path form.
        rib.advertise(dest, &first, 1);
        rib.advertise(dest, &second, 1);
        assert_eq!(rib.len(), 1, "no duplicate slot");
        assert_eq!(rib.paths_for(dest, &key)[0].1.age_ms, 200);

        // Replace in the multi-path form.
        rib.advertise(dest, &first, 2);
        rib.advertise(dest, &second, 2);
        let paths = rib.paths_for(dest, &key);
        assert_eq!(paths.len(), 2);
        assert!(paths.iter().all(|(_, r)| r.age_ms == 200));
    }

    /// Suppressing an identifier the slot does not hold changes nothing
    /// -- in either form, and the empty slot left by a full suppress is
    /// not observable through any query.
    #[test]
    fn suppressing_an_absent_path_id_is_inert() {
        let mut rib = AdjRibOut::new();
        let dest = RouteOrigin { proto: 0, peer: 1 };
        let key = RouteKey::new(
            Prefix::new_v4([203, 0, 113, 0], 24),
            NlriFamily::IPV4_UNICAST,
        );

        rib.advertise(dest, &route([203, 0, 113, 0], 24, 0), 1);
        assert!(rib.suppress(dest, &key, 99).is_none());
        assert_eq!(rib.len(), 1);

        rib.advertise(dest, &route([203, 0, 113, 0], 24, 0), 2);
        assert!(rib.suppress(dest, &key, 99).is_none());
        assert_eq!(rib.len(), 2);
        assert_eq!(rib.tx_path_ids(dest, &key), vec![1, 2]);
    }
}
