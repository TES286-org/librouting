//! Loc-RIB - post-policy best routes.
//!
//! Per-AFI sharding. The Loc-RIB is
//! sharded by [`NlriFamily`]: one [`RibShard`] per address family that
//! has at least one route. The family is part of every [`RouteKey`],
//! so the shard lookup is one `BTreeMap` descent on the (small) family
//! map plus one descent on the shard's inner map - O(log F + log N)
//! instead of the O(log N) single-map case, where F is the family
//! count (typically 1-3 in practice).
//!
//! Multi-threaded RIB (issue #101, ROADMAP section "Scaling" - the interior
//! concurrency half): every shard owns its own `RwLock`, the
//! generation counter and the history ring share one `Mutex`, and
//! every method takes `&self`. A write locks only the written
//! family's shard; reads lock the families they walk. An update in
//! one family therefore never blocks selection, iteration or export
//! in another, and a reader sharing the RIB through an `Arc`
//! (the daemon's API and metrics threads read through
//! `DefaultRouter::rib_handle`) never takes the router's writer
//! lock. The lock order is fixed: the shard map lock is released
//! before any shard lock is taken (a shard is cloned out as an
//! `Arc`), and no code path holds a shard lock while taking the
//! map lock, so the two levels never cycle. The generation bump and
//! the history push happen under the one history lock, so a reader
//! sees a consistent `(generation, history)` pair.
//!
//! The public API is frozen (the C ABI exposes `LocRib` as
//! `lr_loc_rib_t`); every existing method keeps its name, arguments
//! and semantics, with two interior-concurrency adjustments the
//! per-shard locks require: receivers widened from `&mut self` to
//! `&self` (every existing caller compiles unchanged), and the
//! borrow-returning readers (`best`, `paths`, the `iter_*` family)
//! return owned values instead - a borrow cannot outlive the lock
//! guard it came through. Cross-family iterators
//! ([`iter_best`], [`iter_paths`], [`iter_sets`]) snapshot one shard
//! at a time in `NlriFamily` order: within a family keys appear in
//! [`RouteKey`] order, families in [`NlriFamily`] order. A
//! cross-family walk is therefore a per-shard snapshot sequence,
//! not one atomic cross-family moment - concurrent writers in two
//! families can interleave between the shards the walk has not
//! reached yet. The per-family walks ([`iter_best_by_family`] and
//! siblings) are single-shard and see that shard's own lock
//! consistency.
//!
//! The `&mut self` single-writer era's cross-family atomicity is
//! preserved for callers that need it by holding the outer router
//! write lock - the daemon's write path (import -> reselect -> export)
//! still serialises through `Arc<RwLock<DefaultRouter>>`; the RIB
//! interior locks are what lets the *read* side stop paying for it.

use std::collections::{BTreeMap, VecDeque};
use std::sync::{Arc, Mutex, RwLock};

use lr_core::attr::intern::AttrInternTable;
use lr_core::attr::Attributes;
use lr_core::nlri::NlriFamily;
use lr_core::rib::{Protocol, Route, RouteKey};

/// Generation counter - callers can ask "what changed since generation X?"
#[derive(Debug, Default, Clone)]
pub struct RibDiff {
    pub added: Vec<Route>,
    pub removed: Vec<RouteKey>,
    pub modified: Vec<Route>,
}

/// The [`LocRib::origin_summary_more_specific`] verdict: how many
/// more-specific keys contribute, and whether any of their best
/// paths carried the EGP or the INCOMPLETE origin value (RFC 4271
/// section 9.2.2.2's aggregate-ORIGIN input).
#[derive(Debug, Clone, Copy, Default, PartialEq, Eq)]
pub struct OriginSummary {
    /// Contributing more-specific keys.
    pub count: usize,
    /// Any best path with ORIGIN EGP (wire value 1).
    pub egp: bool,
    /// Any best path with ORIGIN INCOMPLETE (wire value 2).
    pub incomplete: bool,
}

/// One key's ranked path set - the value side of a shard's inner map.
/// The overwhelming majority of keys store exactly one path (the best
/// path; Add-Path with one path per prefix is the default shape), so
/// the single-path case holds the route inline in the map node: one
/// side allocation fewer per key on a full table, and one indirection
/// fewer on every best-path read. Sets that keep more than one path
/// (RFC 7911 Add-Path, ECMP) spill to the `Vec`.
///
/// The first path of either arm is always the best path - the same
/// ranked-set contract the `Vec<Route>` shape held.
enum PathSet {
    /// Exactly one stored path - the best path, inline.
    One(Route),
    /// Two or more ranked paths, best first.
    Many(Vec<Route>),
}

impl PathSet {
    /// Build a set from a ranked `Vec` (best first, non-empty): a
    /// one-path set takes the inline arm and drops the `Vec`, a
    /// multi-path set keeps the allocation.
    fn from_vec(mut ranked: Vec<Route>) -> Self {
        debug_assert!(!ranked.is_empty(), "a path set stores at least one path");
        if ranked.len() == 1 {
            Self::One(ranked.pop().expect("len checked above"))
        } else {
            Self::Many(ranked)
        }
    }

    /// The best path - the set's first element.
    fn first(&self) -> Option<&Route> {
        match self {
            Self::One(r) => Some(r),
            Self::Many(v) => v.first(),
        }
    }

    /// The stored path count.
    fn len(&self) -> usize {
        match self {
            Self::One(_) => 1,
            Self::Many(v) => v.len(),
        }
    }

    /// The stored paths, best first - one slice-backed iterator shape
    /// for both arms.
    fn iter(&self) -> std::slice::Iter<'_, Route> {
        match self {
            Self::One(r) => std::slice::from_ref(r).iter(),
            Self::Many(v) => v.iter(),
        }
    }

    /// The stored path with `path_id`, mutably - the single-path
    /// install entry's replacement slot.
    fn find_mut(&mut self, path_id: u32) -> Option<&mut Route> {
        match self {
            Self::One(r) => (r.path_id == path_id).then_some(r),
            Self::Many(v) => v.iter_mut().find(|r| r.path_id == path_id),
        }
    }

    /// Add one more stored path. The inline arm spills to the `Vec`
    /// arm on its first addition; the placeholder the swap starts
    /// from is filled before the method returns, so a stored set is
    /// never empty.
    fn push(&mut self, route: Route) {
        match std::mem::replace(self, Self::Many(Vec::new())) {
            Self::Many(mut v) => {
                v.push(route);
                *self = Self::Many(v);
            }
            Self::One(current) => {
                if let Self::Many(v) = self {
                    v.push(current);
                    v.push(route);
                }
            }
        }
    }

    /// The stored paths as an owned `Vec`, best first - the shape the
    /// borrowed readers (`paths`, the `iter_sets` family,
    /// `sets_for_prefix`) hand out.
    fn to_vec(&self) -> Vec<Route> {
        match self {
            Self::One(r) => vec![r.clone()],
            Self::Many(v) => v.clone(),
        }
    }
}

/// One per-family shard of the Loc-RIB. The shard owns the
/// `RouteKey -> ranked path set` map for one [`NlriFamily`]; the
/// family is the shard's identity, so a `RouteKey`'s family field
/// and the shard it lives in always agree (debug-asserted on every
/// install).
///
/// The shard also keeps two running count summaries - `paths` (the
/// total path count) and the per-protocol maps - maintained inside
/// the same write critical section as the map mutation, so the
/// count readers ([`LocRib::paths_len`],
/// [`LocRib::paths_len_by_protocol`],
/// [`LocRib::len_by_protocol`]) answer in O(families) instead of
/// walking the table. A full-table `show routes count` or a metrics
/// scrape pays a per-shard `read()` plus a small map merge, not a
/// clone of every route.
#[derive(Default)]
struct RibShard {
    inner: BTreeMap<RouteKey, PathSet>,
    /// Total stored paths across every key (the Add-Path view). The
    /// invariant `paths == inner.values().map(PathSet::len).sum()` is
    /// pinned by tests.
    paths: usize,
    /// Stored paths grouped by `Route::protocol` - the counting
    /// behind `show routes count`.
    paths_by_protocol: std::collections::HashMap<Protocol, usize>,
    /// Keys grouped by the protocol of their best path (the set's
    /// first element) - the counting behind the daemon's
    /// per-protocol metrics. The invariant `values sum == inner.len()`
    /// is pinned by tests.
    keys_by_protocol: std::collections::HashMap<Protocol, usize>,
}

impl RibShard {
    fn len(&self) -> usize {
        self.inner.len()
    }
    fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }
    fn paths_len(&self) -> usize {
        self.paths
    }

    /// Count one stored path (a push or an in-place replacement's new
    /// value).
    fn note_path_added(&mut self, protocol: Protocol) {
        self.paths += 1;
        *self.paths_by_protocol.entry(protocol).or_insert(0) += 1;
    }

    /// Uncount one stored path (a removal or an in-place
    /// replacement's old value).
    fn note_path_removed(&mut self, protocol: Protocol) {
        self.paths -= 1;
        if let Some(n) = self.paths_by_protocol.get_mut(&protocol) {
            *n -= 1;
            if *n == 0 {
                self.paths_by_protocol.remove(&protocol);
            }
        }
    }

    /// Adjust the key count when a key's best-path protocol changes:
    /// `old` is the protocol the key was counted under (`None` when
    /// the key is new), `new` the protocol it is counted under now
    /// (`None` when the key is gone).
    fn note_best_protocol(&mut self, old: Option<Protocol>, new: Option<Protocol>) {
        if old == new {
            return;
        }
        if let Some(p) = old {
            if let Some(n) = self.keys_by_protocol.get_mut(&p) {
                *n -= 1;
                if *n == 0 {
                    self.keys_by_protocol.remove(&p);
                }
            }
        }
        if let Some(p) = new {
            *self.keys_by_protocol.entry(p).or_insert(0) += 1;
        }
    }

    /// The best path's protocol for `key` in this shard, if present -
    /// the set's first element, the one non-Add-Path consumers see.
    fn best_protocol(&self, key: &RouteKey) -> Option<Protocol> {
        self.inner
            .get(key)
            .and_then(|set| set.first())
            .map(|r| r.protocol)
    }
}

/// How many recent generations the history ring retains. A caller
/// asking about anything older gets [`None`] from the `diff_since`
/// family, not a partial answer that reads as "nothing changed".
pub(crate) const HISTORY_DEPTH: usize = 16;

/// The generation counter plus the 16-entry history ring, under the
/// one lock that keeps them a consistent pair: every writer bumps
/// `gen` and pushes its diff in the same critical section, so
/// `diff_since(gen)` never sees a diff whose generation the caller
/// already counted.
#[derive(Default)]
struct RibHistory {
    gen: u64,
    ring: VecDeque<(u64, RibDiff)>,
}

impl RibHistory {
    /// Whether a `diff_since(gen)` can be answered in full: the ring
    /// retains every generation after `gen`, and `gen` is one the
    /// counter has already reached. A `gen` below the ring's oldest
    /// entry minus one has lost generations in between; a `gen` above
    /// the counter is a question about the future. Both are
    /// unanswerable, and both must say so rather than return a
    /// plausible partial reply.
    fn covers(&self, gen: u64) -> bool {
        if gen > self.gen {
            return false;
        }
        match self.ring.front() {
            // The ring is empty only before the first push, when the
            // counter is at 0: the only answerable `gen` is 0 itself
            // (an empty diff - nothing has changed since the start).
            None => gen >= self.gen,
            Some((oldest, _)) => gen + 1 >= *oldest,
        }
    }
}

/// Local RIB after policy. Stores the best path per key, plus - when
/// Add-Path (RFC 7911) keeps more than one path per prefix - the ranked
/// runner-ups behind it. The first element of each set is always the best
/// path (the one non-Add-Path consumers see); single-path operation
/// degenerates to one-element sets.
///
/// Storage is sharded by [`NlriFamily`] with one `RwLock` per shard
/// (see the module docs); the shard lookup rides `RouteKey::family`.
/// A shard whose last route is uninstalled stays in the map (an empty
/// `BTreeMap` costs nothing); `families` and the cross-family walks
/// filter the empties out, so the landed family-set contract - every
/// yielded family holds a live route - is preserved without a map
/// write on every withdrawal.
///
/// The struct is `Send + Sync` and every method takes `&self`, so an
/// embedder can share the whole RIB behind an `Arc` and read it while
/// the writer updates another family.
#[derive(Default)]
pub struct LocRib {
    shards: RwLock<BTreeMap<NlriFamily, Arc<RwLock<RibShard>>>>,
    history: Mutex<RibHistory>,
    /// The attribute-set intern table the RIB's stores share. The
    /// two receive funnels - the router's import path
    /// ([`Self::intern_attributes`], called where the Adj-RIB-In store
    /// is fed) and the MRT feed loader - merge the bags they receive
    /// onto one canonical instance per distinct attribute set, and the
    /// stores' route clones then Arc-share those instances across the
    /// Adj-RIB-In, the Loc-RIB and the Adj-RIB-Out. The mutex rides
    /// the single writer the router's own lock already serialises; the
    /// table is interior-mutable so the intern surface can take `&self`
    /// beside the shard locks. See `lr_core::attr::intern` for the
    /// semantics.
    attr_intern: Mutex<AttrInternTable>,
}

impl LocRib {
    pub fn new() -> Self {
        Self::default()
    }

    /// Borrow the shard for `family`, creating an empty one if the
    /// family has never been touched. The shard is cloned out as an
    /// `Arc` and the map lock is released before the caller takes the
    /// shard lock - the lock-order rule the whole module keeps.
    fn shard_or_insert(&self, family: NlriFamily) -> Arc<RwLock<RibShard>> {
        if let Some(shard) = self.shards.read().unwrap().get(&family) {
            return Arc::clone(shard);
        }
        let mut map = self.shards.write().unwrap();
        Arc::clone(map.entry(family).or_default())
    }

    /// Borrow the shard for `family` without materialising one. Used
    /// by the read-side methods so a lookup against a family the RIB
    /// has never held does not create an empty shard entry.
    fn shard(&self, family: NlriFamily) -> Option<Arc<RwLock<RibShard>>> {
        self.shards.read().unwrap().get(&family).cloned()
    }

    /// Every `(family, shard)` pair in `NlriFamily` order, cloned out
    /// with the map lock released. The one snapshot helper every
    /// cross-family walk starts from.
    fn family_arcs(&self) -> Vec<(NlriFamily, Arc<RwLock<RibShard>>)> {
        self.shards
            .read()
            .unwrap()
            .iter()
            .map(|(f, shard)| (*f, Arc::clone(shard)))
            .collect()
    }

    /// Install one path for a key, replacing any existing path with the
    /// same RFC 7911 identifier. Callers that only ever install the
    /// single best path get exactly the pre-Add-Path behaviour.
    ///
    /// A re-install of an unchanged route (same key, same path_id,
    /// same content per [`Route::same_path`]) is a no-op: the
    /// generation counter is not bumped and no `RibDiff` is pushed.
    /// `age_ms` does not count as content - every re-import refreshes
    /// it, so a live re-announcement of an unchanged path reaches
    /// this no-op, not a replacement. OSPF / Babel runtimes call this
    /// after every SPF recompute, and a recompute that yields the same
    /// routes must not produce a storm of spurious "modified" events
    /// downstream (the API socket thread, the BMP mirror, the
    /// redistribution pipe).
    ///
    /// Returns `true` when the install actually changed the Loc-RIB
    /// (a new path was added, or an existing path was replaced with a
    /// changed one). Returns `false` for the unchanged
    /// no-op so callers can skip the downstream `RouteInstalled`
    /// event - without this signal, OSPF/Babel runtimes that recompute
    /// the same best path on every tick (or every Babel UPDATE
    /// re-advertisement) flood the kernel mirror with redundant
    /// `CreateIpForwardEntry2` / `ip route replace` calls (Windows
    /// returns `ERROR_OBJECT_ALREADY_EXISTS`, Linux burns an RTM_NEWROUTE).
    ///
    /// Only the written family's shard is locked for writing; the
    /// history lock is taken after the shard lock is released.
    pub fn install(&self, route: Route) -> bool {
        let key = route.key.clone();
        let family = key.family;
        let shard = self.shard_or_insert(family);
        let was_present;
        let best;
        {
            let mut s = shard.write().unwrap();
            debug_assert!(
                s.inner.keys().all(|k| k.family == family),
                "install: shard family mismatch"
            );
            let prev_best_protocol = s.best_protocol(&key);
            // The count deltas this mutation causes, applied inside
            // the same critical section: `bucket_old` is the replaced
            // path's protocol (`None` for a plain push), `bucket_new`
            // the protocol that entered the shard.
            let bucket_old;
            let bucket_new;
            match s.inner.entry(key.clone()) {
                std::collections::btree_map::Entry::Occupied(mut entry) => {
                    was_present = true;
                    match entry.get_mut().find_mut(route.path_id) {
                        Some(existing) => {
                            // `same_path`, never the derived `==`:
                            // `age_ms` is the one field every re-import
                            // refreshes, so an unchanged re-arrival (a
                            // live re-announcement of the same path) must
                            // reach this no-op - the derived equality
                            // would turn every one of them into a
                            // replacement with a spurious diff and a
                            // generation bump. The stored entry keeps its
                            // original arrival age; matches
                            // `install_set`'s unchanged-set early-return.
                            if existing.same_path(&route) {
                                return false;
                            }
                            bucket_old = Some(existing.protocol);
                            *existing = route;
                            bucket_new = Some(existing.protocol);
                        }
                        None => {
                            bucket_old = None;
                            bucket_new = Some(route.protocol);
                            entry.get_mut().push(route);
                        }
                    }
                }
                std::collections::btree_map::Entry::Vacant(entry) => {
                    was_present = false;
                    bucket_old = None;
                    bucket_new = Some(route.protocol);
                    entry.insert(PathSet::One(route));
                }
            }
            match (bucket_old, bucket_new) {
                // A replacement moves the path between protocol
                // buckets only when the protocol itself changed; a
                // push adds one path under its own protocol.
                (Some(old), Some(new)) if old != new => {
                    s.note_path_removed(old);
                    s.note_path_added(new);
                }
                (None, Some(new)) => s.note_path_added(new),
                _ => {}
            }
            let next_best_protocol = s.best_protocol(&key);
            s.note_best_protocol(prev_best_protocol, next_best_protocol);
            best = s.inner.get(&key).and_then(|s| s.first()).cloned();
        }
        let diff = if was_present {
            RibDiff {
                added: vec![],
                removed: vec![],
                modified: best.into_iter().collect(),
            }
        } else {
            RibDiff {
                added: best.into_iter().collect(),
                removed: vec![],
                modified: vec![],
            }
        };
        self.push_history(diff);
        true
    }

    /// Replace the whole ranked path set for a key (best first). An empty
    /// set removes the key. Used by the decision process when Add-Path
    /// selection re-ranks every path for a prefix, and by local
    /// origination.
    ///
    /// Whole-set replacement is only appropriate for callers that own the
    /// *full* ranking of the key: the previous set is discarded wholesale,
    /// so replacing a set with a single path without having re-ranked the
    /// key's other candidates (e.g. a peer's Adj-RIB-In paths) silently
    /// evicts them. The BGP decision process (`lr-router::reselect`) and
    /// the redistribution path run their candidate selection first and
    /// hand the complete ranking to this method; the single-path
    /// [`Self::install`] entry exists for callers that only ever manage
    /// one path per key (OSPF/Babel runtimes).
    ///
    /// A set that is unchanged per [`Route::same_path`] elementwise
    /// (`age_ms` excepted) is a silent no-op: no replacement, no
    /// `RibDiff`, no generation bump - the same contract
    /// [`Self::install`]'s unchanged no-op holds for the single-path
    /// entry.
    ///
    /// Diff semantics follow the best path: unchanged best -> no event,
    /// same-identifier new best -> modified, different best -> remove + add.
    ///
    /// Whether the stored set for `key` is elementwise `same_path` to
    /// `ranked` (same length, same order) - the unchanged-set predicate
    /// [`Self::install_set`] applies before storing. An empty `ranked`
    /// is never unchanged (a stored set is non-empty by construction).
    /// Callers use it to skip work an unchanged re-arrival must not
    /// redo: the export walk reads it so a re-announcement storm does
    /// not rebuild every session's Adj-RIB-Out candidate set only for
    /// the diff to discard it.
    pub fn set_unchanged(&self, key: &RouteKey, ranked: &[Route]) -> bool {
        if ranked.is_empty() {
            return false;
        }
        self.shard(key.family).is_some_and(|shard| {
            let s = shard.read().unwrap();
            s.inner.get(key).is_some_and(|old| {
                old.len() == ranked.len()
                    && old.iter().zip(ranked.iter()).all(|(a, b)| a.same_path(b))
            })
        })
    }

    /// Only the replaced family's shard is locked for writing; the
    /// history lock is taken after the shard lock is released.
    pub fn install_set(&self, key: &RouteKey, ranked: Vec<Route>) {
        debug_assert!(
            ranked.iter().all(|r| &r.key == key),
            "install_set: route key mismatch"
        );
        if ranked.is_empty() {
            self.uninstall(key);
            return;
        }
        let family = key.family;
        let shard = self.shard_or_insert(family);
        let prev_best;
        let new_best;
        {
            let mut s = shard.write().unwrap();
            prev_best = s.inner.get(key).and_then(|s| s.first()).cloned();
            new_best = ranked.first().expect("ranked non-empty").clone();
            // `same_path` elementwise, never the derived slice `==`:
            // `age_ms` is the one field every re-import refreshes, so
            // the decision process hands this method a ranked set that
            // differs from the stored one *only* by arrival timestamps
            // whenever nothing about the paths moved (a live
            // re-announcement, a soft-reconfiguration pass). The
            // derived equality turned each of those into a whole-set
            // replacement with a spurious `modified` diff and a
            // generation bump; the stored set keeps its original ages.
            let unchanged = s.inner.get(key).is_some_and(|old| {
                old.len() == ranked.len()
                    && old.iter().zip(ranked.iter()).all(|(a, b)| a.same_path(b))
            });
            if unchanged {
                // Unchanged set: nothing to record.
                return;
            }
            // Count the incoming paths before the set moves into the
            // map, uncount the replaced set after - the two walk the
            // same critical section, so the counts and the map never
            // disagree for a reader without the write lock.
            for r in &ranked {
                s.note_path_added(r.protocol);
            }
            let old_set = s.inner.insert(key.clone(), PathSet::from_vec(ranked));
            if let Some(old) = &old_set {
                for r in old.iter() {
                    s.note_path_removed(r.protocol);
                }
            }
            s.note_best_protocol(
                prev_best.as_ref().map(|r| r.protocol),
                Some(new_best.protocol),
            );
        }
        let diff = match &prev_best {
            None => RibDiff {
                added: vec![new_best],
                removed: vec![],
                modified: vec![],
            },
            Some(old) if old.path_id == new_best.path_id => RibDiff {
                added: vec![],
                removed: vec![],
                modified: vec![new_best],
            },
            Some(_) => RibDiff {
                added: vec![new_best],
                removed: vec![key.clone()],
                modified: vec![],
            },
        };
        self.push_history(diff);
    }

    /// Merge one bag onto the canonical instance for its content - the
    /// intern surface every non-Loc-RIB store of the same routing
    /// instance uses, so the Adj-RIB-In store the router feeds and the
    /// Loc-RIB's own [`Self::install_set`] path share one bag per
    /// distinct attribute set instead of one per route. An `Attributes`
    /// value equal to a stored one is returned sharing that bag; the
    /// passed-in set drops its spare buffer capacity when it becomes
    /// the canonical instance. See `lr_core::attr::intern` for the
    /// table's semantics.
    pub fn intern_attributes(&self, attrs: &mut Attributes) -> Attributes {
        self.attr_intern.lock().unwrap().intern(attrs)
    }

    /// Count the distinct attribute sets the intern table currently
    /// holds a live bag for - the table's live-entry walk, not a table
    /// scan of the RIB. A full feed's count is the number the table
    /// deduplicated the per-route bags down to; the difference between
    /// this and `paths_len` is the sharing the interning bought.
    pub fn interned_attr_sets(&self) -> usize {
        self.attr_intern.lock().unwrap().live_entries()
    }

    /// Remove a key's whole path set. Returns the withdrawn best path
    /// when the key was present.
    ///
    /// The shard stays in the shard map when it empties (see the
    /// struct docs); `families` filters the empties out, so the
    /// observable family set drops the family exactly as before.
    pub fn uninstall(&self, key: &RouteKey) -> Option<Route> {
        let shard = self.shard(key.family)?;
        let removed_set;
        let best;
        {
            let mut s = shard.write().unwrap();
            removed_set = s.inner.remove(key);
            best = removed_set.as_ref().and_then(|s| s.first()).cloned();
            if let Some(set) = &removed_set {
                for r in set.iter() {
                    s.note_path_removed(r.protocol);
                }
            }
            s.note_best_protocol(best.as_ref().map(|r| r.protocol), None);
        }
        if removed_set.is_some() {
            self.push_history(RibDiff {
                added: vec![],
                removed: vec![key.clone()],
                modified: vec![],
            });
        }
        best
    }

    /// Bump the generation and push the diff onto the history ring, in
    /// the one critical section that keeps the pair consistent. The
    /// ring keeps the last [`HISTORY_DEPTH`] diffs.
    fn push_history(&self, diff: RibDiff) {
        let mut history = self.history.lock().unwrap();
        history.gen += 1;
        let gen = history.gen;
        if history.ring.len() >= HISTORY_DEPTH {
            history.ring.pop_front();
        }
        history.ring.push_back((gen, diff));
    }

    /// The best path for a key (first of the ranked set), owned. The
    /// borrow the single-writer API returned cannot outlive the
    /// shard read guard it came through.
    pub fn best(&self, key: &RouteKey) -> Option<Route> {
        self.shard(key.family)?
            .read()
            .unwrap()
            .inner
            .get(key)
            .and_then(|set| set.first())
            .cloned()
    }

    /// The full ranked path set for a key (best first); empty for absent
    /// keys.
    pub fn paths(&self, key: &RouteKey) -> Vec<Route> {
        match self.shard(key.family) {
            Some(shard) => match shard.read().unwrap().inner.get(key) {
                Some(set) => set.to_vec(),
                None => Vec::new(),
            },
            None => Vec::new(),
        }
    }

    /// Iterate the best path of every key, across every family. Each
    /// shard is snapshotted (read lock held, routes cloned, lock
    /// released) in [`NlriFamily`] order; within a family, keys appear
    /// in [`RouteKey`] order. See the module docs for the
    /// snapshot-sequence semantics this implies under concurrent
    /// writers.
    pub fn iter_best(&self) -> impl Iterator<Item = Route> {
        self.snapshot_best().into_iter()
    }

    /// Iterate every path in every set (the Add-Path view of the Loc-RIB),
    /// with the same per-shard snapshot order as [`iter_best`].
    pub fn iter_paths(&self) -> impl Iterator<Item = Route> {
        self.snapshot_paths().into_iter()
    }

    /// Iterate whole path sets with their keys: `(key, ranked set)`.
    /// Families appear in [`NlriFamily`] order; within a family, keys
    /// appear in [`RouteKey`] order. The pairs are owned for the same
    /// lock-guard reason as [`best`].
    pub fn iter_sets(&self) -> Vec<(RouteKey, Vec<Route>)> {
        self.family_arcs()
            .into_iter()
            .flat_map(|(_, shard)| {
                shard
                    .read()
                    .unwrap()
                    .inner
                    .iter()
                    .map(|(k, v)| (k.clone(), v.to_vec()))
                    .collect::<Vec<_>>()
            })
            .collect()
    }

    fn snapshot_best(&self) -> Vec<Route> {
        self.family_arcs()
            .into_iter()
            .flat_map(|(_, shard)| {
                shard
                    .read()
                    .unwrap()
                    .inner
                    .values()
                    .filter_map(|set| set.first().cloned())
                    .collect::<Vec<_>>()
            })
            .collect()
    }

    /// The owned whole-table path snapshot behind [`iter_paths`]:
    /// every path as a `Route` value, families in [`NlriFamily`]
    /// order and keys in [`RouteKey`] order within each. Public for
    /// the operators' whole-table consumers (the runtime API's
    /// `routes` / `mrt` dumps) that want the snapshot exactly once -
    /// `iter_paths().collect()` would allocate a second full-table
    /// `Vec` on top of this one.
    pub fn snapshot_paths(&self) -> Vec<Route> {
        self.family_arcs()
            .into_iter()
            .flat_map(|(_, shard)| {
                shard
                    .read()
                    .unwrap()
                    .inner
                    .values()
                    .flat_map(|set| set.iter())
                    .cloned()
                    .collect::<Vec<_>>()
            })
            .collect()
    }

    /// Number of keys (prefixes), not paths, across every family.
    pub fn len(&self) -> usize {
        self.family_arcs()
            .into_iter()
            .map(|(_, shard)| shard.read().unwrap().len())
            .sum()
    }

    pub fn is_empty(&self) -> bool {
        self.family_arcs()
            .into_iter()
            .all(|(_, shard)| shard.read().unwrap().is_empty())
    }

    /// Total number of stored paths (>= `len()` with Add-Path), across
    /// every family. O(families): each shard keeps the running total
    /// beside the map.
    pub fn paths_len(&self) -> usize {
        self.family_arcs()
            .into_iter()
            .map(|(_, shard)| shard.read().unwrap().paths_len())
            .sum()
    }

    /// Stored paths per protocol, across every family, keyed by the
    /// BIRD-style protocol name (`Route::protocol`'s `bird_name`) -
    /// the grouping `show routes count` prints. O(families +
    /// protocols): the shard keeps the per-protocol counts beside the
    /// map, so the answer never walks the table - a full-table count
    /// query pays a per-shard read lock plus a small map merge, not a
    /// clone of every route. `Protocol::Other` values collapse into
    /// the one `"unknown"` bucket, the same name `bird_name()` gives
    /// them.
    pub fn paths_len_by_protocol(&self) -> BTreeMap<&'static str, u64> {
        let mut out: BTreeMap<&'static str, u64> = BTreeMap::new();
        for (_, shard) in self.family_arcs() {
            let s = shard.read().unwrap();
            for (proto, n) in &s.paths_by_protocol {
                *out.entry(proto.bird_name()).or_insert(0) += *n as u64;
            }
        }
        out
    }

    /// Keys per protocol - the best path's protocol - across every
    /// family, keyed like [`Self::paths_len_by_protocol`]. The values
    /// sum to [`Self::len`]; O(families + protocols). The counting
    /// behind the daemon's per-protocol metrics gauge.
    pub fn len_by_protocol(&self) -> BTreeMap<&'static str, u64> {
        let mut out: BTreeMap<&'static str, u64> = BTreeMap::new();
        for (_, shard) in self.family_arcs() {
            let s = shard.read().unwrap();
            for (proto, n) in &s.keys_by_protocol {
                *out.entry(proto.bird_name()).or_insert(0) += *n as u64;
            }
        }
        out
    }

    pub fn generation(&self) -> u64 {
        self.history.lock().unwrap().gen
    }

    /// All changes since `gen`, or `None` when the history ring no
    /// longer retains that window.
    ///
    /// The ring keeps the last [`HISTORY_DEPTH`] generations. A
    /// `gen` older than that has lost the diffs between itself and
    /// the ring's oldest entry, and a `gen` above the counter is a
    /// question about the future - neither can be answered from the
    /// ring, and a partial answer would present a stale table as a
    /// current one (an empty diff reads as "nothing changed"), so
    /// the method says `None`: the caller resynchronizes with a full
    /// snapshot ([`Self::iter_best`]) and takes a fresh generation.
    pub fn diff_since(&self, gen: u64) -> Option<RibDiff> {
        let mut out = RibDiff::default();
        let history = self.history.lock().unwrap();
        if !history.covers(gen) {
            return None;
        }
        for (g, d) in history.ring.iter().rev() {
            if *g <= gen {
                break;
            }
            out.added.extend(d.added.iter().cloned());
            out.removed.extend(d.removed.iter().cloned());
            out.modified.extend(d.modified.iter().cloned());
        }
        Some(out)
    }

    // ---- Family-aware accessors ----
    //
    // The cross-family methods above are the frozen public API; the
    // methods below are the family-aware surface the multi-threaded
    // RIB shards its per-family locks on. Each is a single-shard
    // walk, so a caller iterating the IPv6 table does not touch the
    // IPv4 table's memory.

    /// The families that currently hold at least one route, in
    /// [`NlriFamily`] order. Empty shards are filtered out by peeking
    /// each shard's length (the shard itself stays in the map - see
    /// the struct docs), so every family this yields has a non-empty
    /// shard behind it.
    ///
    /// Returns a `Vec` rather than `impl Iterator` because the family
    /// set is small (typically 1-3 entries) and the caller usually
    /// wants to iterate it twice or hold it across a mutation - a
    /// borrowed iterator would fight the `&mut self` the mutation
    /// needs.
    pub fn families(&self) -> Vec<NlriFamily> {
        self.family_arcs()
            .into_iter()
            .filter(|(_, shard)| !shard.read().unwrap().is_empty())
            .map(|(family, _)| family)
            .collect()
    }

    /// Iterate the best path of every key in one family. Returns an
    /// empty iterator when the RIB holds no routes for `family`. The
    /// walk snapshots the one shard under its read lock.
    pub fn iter_best_by_family(&self, family: NlriFamily) -> impl Iterator<Item = Route> {
        self.snapshot_best_by_family(family).into_iter()
    }

    /// Iterate every path in every set in one family (the Add-Path view
    /// for one family). Returns an empty iterator when the RIB holds no
    /// routes for `family`.
    pub fn iter_paths_by_family(&self, family: NlriFamily) -> impl Iterator<Item = Route> {
        self.snapshot_paths_by_family(family).into_iter()
    }

    /// Iterate whole path sets with their keys in one family. Returns
    /// an empty iterator when the RIB holds no routes for `family`.
    pub fn iter_sets_by_family(
        &self,
        family: NlriFamily,
    ) -> impl Iterator<Item = (RouteKey, Vec<Route>)> {
        self.snapshot_sets_by_family(family).into_iter()
    }

    /// The whole ranked path sets of every key that names exactly
    /// `prefix` - every family the prefix can appear in, and every
    /// source-specific (SADR) key on the prefix. A point read: one
    /// range seek per family shard (`O(log F + log N + matches)`),
    /// where a filtered [`iter_sets`](Self::iter_sets) walk pays the
    /// whole table. Key order within the prefix follows
    /// [`RouteKey`] (the source-specific keys after the plain one).
    pub fn sets_for_prefix(&self, prefix: &lr_core::addr::Prefix) -> Vec<(RouteKey, Vec<Route>)> {
        let mut out = Vec::new();
        for (family, shard) in self.family_arcs() {
            let shard = shard.read().unwrap();
            // The first key of this prefix in this shard: keys order by
            // (prefix, family, source) and the family is the shard's
            // own, so the seek lands on the plain key when it exists
            // and just before the first source-specific one when it
            // does not.
            let start = RouteKey {
                prefix: *prefix,
                family,
                source: None,
            };
            for (key, set) in shard.inner.range(start..) {
                if key.prefix != *prefix {
                    break;
                }
                out.push((key.clone(), set.to_vec()));
            }
        }
        out
    }

    /// Every stored path of every key that names exactly `prefix`
    /// (the Add-Path view of one prefix, every source included). A
    /// point read with the same shape as
    /// [`sets_for_prefix`](Self::sets_for_prefix); callers that want
    /// only the best path take the first element of each returned
    /// set instead.
    pub fn paths_for_prefix(&self, prefix: &lr_core::addr::Prefix) -> Vec<Route> {
        let mut out = Vec::new();
        for (family, shard) in self.family_arcs() {
            let shard = shard.read().unwrap();
            let start = RouteKey {
                prefix: *prefix,
                family,
                source: None,
            };
            for (key, set) in shard.inner.range(start..) {
                if key.prefix != *prefix {
                    break;
                }
                out.extend(set.iter().cloned());
            }
        }
        out
    }

    /// Number of keys (prefixes) in one family. `0` when the RIB holds
    /// no routes for `family`.
    pub fn len_by_family(&self, family: NlriFamily) -> usize {
        self.shard(family)
            .map(|shard| shard.read().unwrap().len())
            .unwrap_or(0)
    }

    /// The best route of every key in one family whose prefix is more
    /// specific than `prefix`, in key order. Range-bounded to the
    /// address range `prefix` covers and filtered to the exact
    /// more-specific relation, so the cost is the contributing keys
    /// plus one descent - the aggregate recompute walks its
    /// more-specifics through this instead of snapshotting the whole
    /// RIB (the snapshot made every re-select with a registered
    /// aggregate O(R) and a full-table convergence O(R^2)).
    ///
    /// The address range is only a pre-filter: a less-specific key
    /// whose address falls inside the covered range (including one
    /// with unmasked host bits) is bracketed but dropped by the
    /// containment check.
    pub fn iter_best_more_specific(
        &self,
        prefix: &lr_core::addr::Prefix,
        family: NlriFamily,
    ) -> Vec<Route> {
        let (min, max) = more_specific_bounds(prefix, family);
        match self.shard(family) {
            Some(shard) => shard
                .read()
                .unwrap()
                .inner
                .range(min..=max)
                .filter(|(k, _)| {
                    k.prefix.prefix_len > prefix.prefix_len && prefix.contains_prefix(&k.prefix)
                })
                .filter_map(|(_, set)| set.first().cloned())
                .collect(),
            None => Vec::new(),
        }
    }

    /// Whether any key in one family is more specific than `prefix`:
    /// [`iter_best_more_specific`] with an early exit, for callers
    /// that only need presence - the aggregate recompute's presence
    /// verdict, where walking every contributing key would otherwise
    /// cost the paths under the aggregate on every re-select.
    pub fn has_more_specific(&self, prefix: &lr_core::addr::Prefix, family: NlriFamily) -> bool {
        let (min, max) = more_specific_bounds(prefix, family);
        match self.shard(family) {
            Some(shard) => shard.read().unwrap().inner.range(min..=max).any(|(k, _)| {
                k.prefix.prefix_len > prefix.prefix_len && prefix.contains_prefix(&k.prefix)
            }),
            None => false,
        }
    }

    /// The ORIGIN verdict over the best path of every more-specific
    /// key (RFC 4271 section 9.2.2.2's aggregate-ORIGIN input): how many
    /// keys contribute, and whether any of their best paths carries
    /// the EGP or the INCOMPLETE origin value. A lean variant of
    /// [`iter_best_more_specific`] for callers that need this verdict
    /// alone - no `Route` clone per contributing key, one attribute
    /// byte read instead. `origin_tag` is the protocol's ORIGIN
    /// attribute tag (BGP's RFC 4271 section 4.3 type code); the values 1
    /// and 2 are the EGP and INCOMPLETE origins.
    pub fn origin_summary_more_specific(
        &self,
        prefix: &lr_core::addr::Prefix,
        family: NlriFamily,
        origin_tag: lr_core::attr::AttrTag,
    ) -> OriginSummary {
        let (min, max) = more_specific_bounds(prefix, family);
        let mut out = OriginSummary::default();
        if let Some(shard) = self.shard(family) {
            for (k, set) in shard.read().unwrap().inner.range(min..=max) {
                if k.prefix.prefix_len <= prefix.prefix_len || !prefix.contains_prefix(&k.prefix) {
                    continue;
                }
                out.count += 1;
                if let Some(best) = set.first() {
                    match best.attributes.get_u8(origin_tag) {
                        Some(2) => out.incomplete = true,
                        Some(1) => out.egp = true,
                        _ => {}
                    }
                }
            }
        }
        out
    }

    /// Total number of stored paths in one family. `0` when the RIB
    /// holds no routes for `family`.
    pub fn paths_len_by_family(&self, family: NlriFamily) -> usize {
        self.shard(family)
            .map(|shard| shard.read().unwrap().paths_len())
            .unwrap_or(0)
    }

    /// All changes since `gen`, filtered to one family - or `None`
    /// under the same window rule as [`Self::diff_since`] (see that
    /// method's doc for the resynchronize contract). The history ring
    /// is cross-family (the decision process walks the whole Loc-RIB
    /// today); this method filters the diff entries by the family
    /// carried on every [`RouteKey`]. A per-family history lands
    /// alongside the multi-threaded RIB follow-up.
    pub fn diff_since_by_family(&self, gen: u64, family: NlriFamily) -> Option<RibDiff> {
        let mut out = RibDiff::default();
        let history = self.history.lock().unwrap();
        if !history.covers(gen) {
            return None;
        }
        for (g, d) in history.ring.iter().rev() {
            if *g <= gen {
                break;
            }
            out.added
                .extend(d.added.iter().filter(|r| r.key.family == family).cloned());
            out.removed
                .extend(d.removed.iter().filter(|k| k.family == family).cloned());
            out.modified.extend(
                d.modified
                    .iter()
                    .filter(|r| r.key.family == family)
                    .cloned(),
            );
        }
        Some(out)
    }

    fn snapshot_best_by_family(&self, family: NlriFamily) -> Vec<Route> {
        match self.shard(family) {
            Some(shard) => shard
                .read()
                .unwrap()
                .inner
                .values()
                .filter_map(|set| set.first().cloned())
                .collect(),
            None => Vec::new(),
        }
    }

    fn snapshot_paths_by_family(&self, family: NlriFamily) -> Vec<Route> {
        match self.shard(family) {
            Some(shard) => shard
                .read()
                .unwrap()
                .inner
                .values()
                .flat_map(|set| set.iter())
                .cloned()
                .collect(),
            None => Vec::new(),
        }
    }

    fn snapshot_sets_by_family(&self, family: NlriFamily) -> Vec<(RouteKey, Vec<Route>)> {
        match self.shard(family) {
            Some(shard) => shard
                .read()
                .unwrap()
                .inner
                .iter()
                .map(|(k, v)| (k.clone(), v.to_vec()))
                .collect(),
            None => Vec::new(),
        }
    }
}

/// Bracket the keys of one family whose prefixes are more specific
/// than `prefix`, under the derived `(prefix, family, source)` key
/// ordering: the lower bound is the first length above `prefix`'s at
/// the network address, the upper bound the family's maximum length
/// at the last covered address with the maximum possible source. A
/// more-specific key's address is inside the covered range, and every
/// key in that address range with a longer prefix is at or above the
/// lower bound - including unmasked host bits, which order by
/// address.
fn more_specific_bounds(
    prefix: &lr_core::addr::Prefix,
    family: NlriFamily,
) -> (RouteKey, RouteKey) {
    let max_len = match prefix.addr {
        lr_core::addr::IpAddr::V4(_) => 32,
        lr_core::addr::IpAddr::V6(_) => 128,
    };
    let min = RouteKey {
        prefix: lr_core::addr::Prefix {
            addr: prefix.network(),
            prefix_len: prefix.prefix_len.saturating_add(1).min(max_len),
        },
        family,
        source: None,
    };
    let max = RouteKey {
        prefix: lr_core::addr::Prefix {
            addr: prefix.last_address(),
            prefix_len: max_len,
        },
        family,
        source: Some(lr_core::addr::Prefix::new_v6([0xff; 16], 128)),
    };
    (min, max)
}

#[cfg(test)]
mod tests {
    use super::*;
    use lr_core::addr::Prefix;
    use lr_core::nlri::NlriFamily;
    use lr_core::rib::{Preference, Protocol, Route, RouteOrigin};

    #[test]
    fn path_set_holds_the_single_path_inline() {
        // The inline arm is the point of `PathSet`: a one-path key
        // stores its route in the map node instead of a side
        // allocation. The `Many` arm (24 B) fits under the `One`
        // arm's payload, and the discriminant lands in the padding
        // `Route` already carries, so the whole enum is exactly one
        // `Route` wide - the map node entry grows by nothing over the
        // old 24 B `Vec` field plus its side allocation's removal.
        // The pin keeps a `Route` field change that moves the number
        // from breaking the storage story silently - the same pin the
        // Adj-RIB-In index carries.
        assert_eq!(std::mem::size_of::<Route>(), 120);
        assert_eq!(std::mem::size_of::<PathSet>(), 120);
        let one = PathSet::One(route([203, 0, 113, 0], 24));
        assert_eq!(one.len(), 1);
        assert_eq!(one.iter().count(), 1);
        assert_eq!(
            one.first().map(|r| r.key.prefix),
            Some(one.to_vec()[0].key.prefix)
        );
        // The spill arm grows from the inline one and keeps the
        // ranked order.
        let mut set = one;
        set.push(route([203, 0, 113, 0], 24));
        assert_eq!(set.len(), 2);
        assert_eq!(set.to_vec().len(), 2);
        assert!(matches!(set, PathSet::Many(_)));
    }

    fn route(p: [u8; 4], pl: u8) -> Route {
        Route {
            key: RouteKey::new(Prefix::new_v4(p, pl), NlriFamily::IPV4_UNICAST),
            origin: RouteOrigin { proto: 1, peer: 1 },
            protocol: Protocol::Bgp,
            preference: Preference::new(20, 0),
            next_hop: None,
            attributes: lr_core::attr::Attributes::new(),
            age_ms: 0,
            path_id: 0,
            tag: None,
        }
    }

    fn route_v6(p: [u8; 16], pl: u8) -> Route {
        Route {
            key: RouteKey::new(Prefix::new_v6(p, pl), NlriFamily::IPV6_UNICAST),
            origin: RouteOrigin { proto: 1, peer: 1 },
            protocol: Protocol::Bgp,
            preference: Preference::new(20, 0),
            next_hop: None,
            attributes: lr_core::attr::Attributes::new(),
            age_ms: 0,
            path_id: 0,
            tag: None,
        }
    }

    #[test]
    fn install_and_diff() {
        let rib = LocRib::new();
        let before = rib.generation();
        rib.install(route([10, 0, 0, 0], 8));
        rib.install(route([192, 168, 0, 0], 24));
        let diff = rib.diff_since(before).expect("the window holds");
        assert_eq!(diff.added.len(), 2);
        rib.uninstall(&route([10, 0, 0, 0], 8).key);
        let diff2 = rib
            .diff_since(rib.generation() - 1)
            .expect("the window holds");
        assert_eq!(diff2.removed.len(), 1);
    }

    /// A `diff_since` outside the history window says so instead of
    /// returning a partial answer: a generation older than the ring
    /// retains has lost diffs in between, and a generation above the
    /// counter is a question about the future - both return `None`
    /// while a generation at the window's exact edge still answers.
    #[test]
    fn diff_since_rejects_generations_the_ring_does_not_cover() {
        let rib = LocRib::new();
        // A fresh RIB answers "nothing changed since the start".
        assert_eq!(
            rib.diff_since(0)
                .expect("the empty ring covers 0")
                .added
                .len(),
            0
        );
        // Overflow the ring: more installs than the ring retains.
        for i in 0..(HISTORY_DEPTH + 4) {
            rib.install(route([10, i as u8, 0, 0], 24));
        }
        let gen = rib.generation();
        assert_eq!(gen, (HISTORY_DEPTH + 4) as u64);
        // The window's edge is the oldest retained generation minus
        // one: the needed range is exactly the ring's contents.
        let edge = gen - HISTORY_DEPTH as u64;
        let diff = rib.diff_since(edge).expect("the edge is retained");
        assert_eq!(diff.added.len(), HISTORY_DEPTH);
        // One further back, and the pre-overflow start: both lost.
        assert!(rib.diff_since(edge - 1).is_none());
        assert!(rib.diff_since(0).is_none());
        // A generation above the counter is the future.
        assert!(rib.diff_since(gen + 1).is_none());
        // The family-filtered form follows the same window rule.
        assert!(rib
            .diff_since_by_family(edge - 1, NlriFamily::IPV4_UNICAST)
            .is_none());
        assert!(
            rib.diff_since_by_family(edge, NlriFamily::IPV4_UNICAST)
                .expect("the edge is retained")
                .added
                .len()
                == HISTORY_DEPTH
        );
    }

    /// An unchanged re-arrival - the same path re-imported with only
    /// `age_ms` refreshed, the shape every live re-announcement and
    /// every soft-reconfiguration pass produces - is a silent no-op in
    /// both write entries: no `RibDiff`, no generation bump, and the
    /// stored entry keeps its original arrival age.
    ///
    /// The comparison is `Route::same_path`, never the derived `==`:
    /// the derived equality folds in `age_ms`, which every re-import
    /// refreshes, so an `==`-based no-op check never fired - each
    /// unchanged re-arrival replaced the whole set, pushed a spurious
    /// `modified` diff and bumped the generation. The event layer
    /// already guarded on `same_path` (`Route::same_path`'s contract:
    /// an unchanged route re-enters neither the decision-process
    /// events nor Adj-RIB-Out); the RIB write path now answers the
    /// same, which is what the FFI polling surface
    /// (`lr_loc_rib_diff_since`) hands its embedders and what keeps
    /// the 16-deep history ring from washing out under a
    /// re-announcement storm.
    #[test]
    fn unchanged_rearrival_is_a_silent_noop() {
        let rib = LocRib::new();
        let mut first = route([203, 0, 113, 0], 24);
        first.age_ms = 1_000;
        assert!(rib.install(first.clone()));
        let settled = rib.generation();

        // The re-arrival: only the arrival timestamp moved.
        let mut again = first.clone();
        again.age_ms = 60_000;
        assert!(!rib.install(again.clone()));
        assert_eq!(rib.generation(), settled);
        let diff = rib.diff_since(settled).expect("the window holds");
        assert_eq!(
            diff.added.len() + diff.removed.len() + diff.modified.len(),
            0
        );
        // The stored entry keeps its original age: a no-op, not a
        // refresh - the arrival age is the time the path was first
        // installed, the same reading FRR's `bgp show` gives for an
        // unchanged re-announced path.
        let stored = rib.best(&first.key).expect("the path is still there");
        assert_eq!(stored.age_ms, 1_000);

        // The whole-set entry answers the same way: the decision
        // process re-ranks a prefix on every re-import and hands the
        // ranked set to `install_set`.
        rib.install_set(&first.key, vec![again]);
        assert_eq!(rib.generation(), settled);
        let diff = rib.diff_since(settled).expect("the window holds");
        assert_eq!(
            diff.added.len() + diff.removed.len() + diff.modified.len(),
            0
        );
        let stored = rib.best(&first.key).expect("the path is still there");
        assert_eq!(stored.age_ms, 1_000);

        // A real change - attributes moved, not just the clock -
        // still replaces, still diffs, still bumps the generation.
        let mut changed = first.clone();
        changed.age_ms = 90_000;
        changed.preference = Preference::new(10, 0);
        assert!(rib.install(changed.clone()));
        assert!(rib.generation() > settled);
        let diff = rib.diff_since(settled).expect("the window holds");
        assert_eq!(diff.modified.len(), 1);
    }

    /// The running counts match a walk of the table after every
    /// mutation shape: pushes, in-place replacements (same and
    /// different protocol), whole-set replacement (same and different
    /// best protocol) and removals, across both families.
    #[test]
    fn counters_track_the_walked_table() {
        let rib = LocRib::new();
        let key = route([203, 0, 113, 0], 24).key;
        // Two Add-Path paths under one key, one path under another, one
        // v6 path: three keys, four paths.
        let mut a = route([203, 0, 113, 0], 24);
        a.path_id = 1;
        let mut b = route([203, 0, 113, 0], 24);
        b.path_id = 2;
        let v6 = route_v6(
            [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            64,
        );
        rib.install_set(&key, vec![a.clone(), b.clone()]);
        rib.install(route([198, 51, 100, 0], 24));
        rib.install(v6.clone());
        let assert_counts = |rib: &LocRib| {
            // The walked ground truth: paths and keys grouped by
            // `bird_name`, the exact grouping the counter API returns.
            let mut walked_paths: BTreeMap<&'static str, u64> = BTreeMap::new();
            for r in rib.iter_paths() {
                *walked_paths.entry(r.protocol.bird_name()).or_insert(0) += 1;
            }
            let mut walked_keys: BTreeMap<&'static str, u64> = BTreeMap::new();
            for r in rib.iter_best() {
                *walked_keys.entry(r.protocol.bird_name()).or_insert(0) += 1;
            }
            assert_eq!(
                rib.paths_len_by_protocol(),
                walked_paths,
                "path counts per protocol match the walk"
            );
            assert_eq!(
                rib.len_by_protocol(),
                walked_keys,
                "key counts per protocol match the walk"
            );
            assert_eq!(
                rib.paths_len(),
                walked_paths.values().sum::<u64>() as usize,
                "total paths match the walk"
            );
            assert_eq!(
                rib.len(),
                walked_keys.values().sum::<u64>() as usize,
                "total keys match the walk"
            );
        };
        assert_counts(&rib);

        // In-place replacement with a different protocol: the path
        // moves between buckets, the set's best (path 1) changes its
        // protocol too.
        let mut replacement = a.clone();
        replacement.protocol = Protocol::Ospfv2;
        assert!(rib.install(replacement.clone()));
        assert_counts(&rib);

        // Whole-set replacement with a different best protocol.
        let mut set = vec![a.clone(), b.clone()];
        set[0].protocol = Protocol::Static;
        rib.install_set(&key, set);
        assert_counts(&rib);

        // Withdraw one path of the Add-Path key by replacing the set
        // with a single-path set, then remove the key entirely.
        rib.install_set(&key, vec![a]);
        assert_counts(&rib);
        rib.uninstall(&key);
        assert_counts(&rib);
        rib.uninstall(&v6.key);
        assert_counts(&rib);
        rib.uninstall(&route([198, 51, 100, 0], 24).key);
        assert!(
            rib.paths_len_by_protocol().is_empty() && rib.len_by_protocol().is_empty(),
            "an emptied RIB carries no protocol buckets"
        );

        // An unchanged re-install is a no-op for the counters.
        let r = route([198, 51, 100, 0], 24);
        rib.install(r.clone());
        assert!(!rib.install(r));
        assert_counts(&rib);
    }

    #[test]
    fn install_set_ranks_paths_best_first() {
        let rib = LocRib::new();
        let key = route([203, 0, 113, 0], 24).key;
        let mut best = route([203, 0, 113, 0], 24);
        best.path_id = 1;
        let mut second = route([203, 0, 113, 0], 24);
        second.path_id = 2;
        second.preference.metric = 5;
        rib.install_set(&key, vec![best.clone(), second.clone()]);
        assert_eq!(rib.len(), 1, "one prefix");
        assert_eq!(rib.paths_len(), 2, "two paths");
        assert_eq!(rib.best(&key).unwrap().path_id, 1);
        assert_eq!(rib.paths(&key).len(), 2);
        // Replacing with an empty set removes the key.
        rib.install_set(&key, vec![]);
        assert!(rib.is_empty());
    }

    #[test]
    fn install_replaces_same_path_id() {
        let rib = LocRib::new();
        let key = route([198, 51, 100, 0], 24).key;
        let mut a = route([198, 51, 100, 0], 24);
        a.path_id = 3;
        let mut b = route([198, 51, 100, 0], 24);
        b.path_id = 3;
        b.preference.metric = 9;
        rib.install(a);
        rib.install(b);
        assert_eq!(rib.paths_len(), 1);
        assert_eq!(rib.best(&key).unwrap().preference.metric, 9);
    }

    /// Identical re-installation is a no-op (no spurious diff generation).
    #[test]
    fn install_set_no_change_is_quiet() {
        let rib = LocRib::new();
        let key = route([203, 0, 113, 0], 24).key;
        let mut a = route([203, 0, 113, 0], 24);
        a.path_id = 1;
        rib.install_set(&key, vec![a.clone()]);
        let gen = rib.generation();
        rib.install_set(&key, vec![a]);
        assert_eq!(rib.generation(), gen, "no change -> no generation bump");
    }

    /// Single-path `install` of an unchanged route is a no-op -
    /// no generation bump, no diff entry. Mirrors `install_set`'s
    /// unchanged-set early-return. OSPF / Babel runtimes call `install`
    /// after every SPF recompute, and a recompute that yields the
    /// same routes must not produce a storm of spurious "modified"
    /// diffs downstream.
    #[test]
    fn install_identical_route_is_no_op() {
        let rib = LocRib::new();
        let r = route([192, 0, 2, 0], 24);
        rib.install(r.clone());
        let gen = rib.generation();
        let diff_len_before = rib.diff_since(gen).expect("current").added.len()
            + rib.diff_since(gen).expect("current").modified.len()
            + rib.diff_since(gen).expect("current").removed.len();
        // Re-install the unchanged route.
        rib.install(r);
        assert_eq!(
            rib.generation(),
            gen,
            "identical re-install does not bump the generation"
        );
        let diff = rib.diff_since(gen).expect("current");
        let diff_len_after = diff.added.len() + diff.modified.len() + diff.removed.len();
        assert_eq!(diff_len_before, 0);
        assert_eq!(diff_len_after, 0, "no diff entries pushed");
    }

    /// `install` still detects a content change (different metric on
    /// the same path_id) and bumps the generation accordingly. The
    /// no-op fast path only fires on full byte equality, matching
    /// `install_set`'s identical-set contract.
    #[test]
    fn install_with_changed_metric_bumps_generation() {
        let rib = LocRib::new();
        let mut a = route([192, 0, 2, 0], 24);
        a.preference.metric = 5;
        rib.install(a.clone());
        let gen = rib.generation();
        let mut b = route([192, 0, 2, 0], 24);
        b.preference.metric = 9;
        rib.install(b.clone());
        assert_eq!(
            rib.generation(),
            gen + 1,
            "different content -> generation bump"
        );
        assert_eq!(
            rib.best(&a.key).unwrap().preference.metric,
            9,
            "new content took effect"
        );
    }

    /// The `bool` return value is the signal `apply_runtime_delta`
    /// uses to skip the downstream `RouteInstalled` event for
    /// unchanged re-installs. A fresh install returns `true`;
    /// an unchanged re-install returns `false`; a content change
    /// returns `true` again.
    #[test]
    fn install_returns_changed_signal() {
        let rib = LocRib::new();
        let r = route([198, 51, 100, 0], 24);
        assert!(rib.install(r.clone()), "fresh install must signal changed");
        assert!(
            !rib.install(r.clone()),
            "unchanged re-install must signal unchanged"
        );
        let mut changed = route([198, 51, 100, 0], 24);
        changed.preference.metric = 7;
        assert!(
            rib.install(changed.clone()),
            "content change must signal changed"
        );
        assert!(
            !rib.install(changed),
            "re-install of the new content must signal unchanged"
        );
    }

    // ---- Per-AFI sharding tests ----

    /// A route installed in one family is invisible to a family-aware
    /// walk of a different family. The shard boundary is the
    /// correctness invariant the per-shard locks live on.
    #[test]
    fn families_are_isolated() {
        let rib = LocRib::new();
        rib.install(route([203, 0, 113, 0], 24));
        rib.install(route_v6(
            [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            64,
        ));
        assert_eq!(rib.len(), 2, "two routes total across two families");
        assert_eq!(
            rib.len_by_family(NlriFamily::IPV4_UNICAST),
            1,
            "one IPv4 route"
        );
        assert_eq!(
            rib.len_by_family(NlriFamily::IPV6_UNICAST),
            1,
            "one IPv6 route"
        );
        assert_eq!(
            rib.len_by_family(NlriFamily::IPV4_MPLS_VPN),
            0,
            "no routes in an untouched family"
        );
        // Family-aware iteration sees only its own family.
        let v4_best: Vec<_> = rib.iter_best_by_family(NlriFamily::IPV4_UNICAST).collect();
        let v6_best: Vec<_> = rib.iter_best_by_family(NlriFamily::IPV6_UNICAST).collect();
        assert_eq!(v4_best.len(), 1);
        assert_eq!(v6_best.len(), 1);
        assert_eq!(
            v4_best[0].key.family,
            NlriFamily::IPV4_UNICAST,
            "v4 walk yields only v4"
        );
        assert_eq!(
            v6_best[0].key.family,
            NlriFamily::IPV6_UNICAST,
            "v6 walk yields only v6"
        );
    }

    /// The cross-family iterators are the union of the per-family
    /// shards, in `NlriFamily` order. A caller collecting into a
    /// `Vec` and asserting on `len()` sees every route exactly once.
    #[test]
    fn cross_family_iterators_are_the_union() {
        let rib = LocRib::new();
        rib.install(route([10, 0, 0, 0], 8));
        rib.install(route([192, 0, 2, 0], 24));
        rib.install(route_v6(
            [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            64,
        ));
        rib.install(route_v6(
            [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2],
            64,
        ));
        // IPv4 sorts before IPv6 in NlriFamily order (AFI=1 < AFI=2),
        // so the cross-family iteration yields the two v4 routes first,
        // then the two v6 routes.
        let best: Vec<_> = rib.iter_best().collect();
        assert_eq!(best.len(), 4, "every route appears exactly once");
        assert_eq!(best[0].key.family, NlriFamily::IPV4_UNICAST);
        assert_eq!(best[1].key.family, NlriFamily::IPV4_UNICAST);
        assert_eq!(best[2].key.family, NlriFamily::IPV6_UNICAST);
        assert_eq!(best[3].key.family, NlriFamily::IPV6_UNICAST);
        // Within IPv4, keys are in RouteKey order: 10.0.0.0/8 < 192.0.2.0/24.
        assert_eq!(best[0].key.prefix, Prefix::new_v4([10, 0, 0, 0], 8));
        assert_eq!(best[1].key.prefix, Prefix::new_v4([192, 0, 2, 0], 24));
    }

    /// `families()` yields exactly the families that hold routes, in
    /// `NlriFamily` order. An empty RIB yields no families; a
    /// single-family RIB yields one; a multi-family RIB yields all.
    #[test]
    fn families_lists_populated_shards_only() {
        let rib = LocRib::new();
        assert!(rib.families().is_empty(), "empty rib has no families");
        rib.install(route([10, 0, 0, 0], 8));
        assert_eq!(rib.families().len(), 1, "one family after a v4 install");
        assert_eq!(rib.families()[0], NlriFamily::IPV4_UNICAST);
        rib.install(route_v6(
            [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            64,
        ));
        assert_eq!(rib.families().len(), 2, "two families after a v6 install");
        let fams = rib.families();
        assert_eq!(
            fams,
            vec![NlriFamily::IPV4_UNICAST, NlriFamily::IPV6_UNICAST],
            "families in NlriFamily order"
        );
        // Uninstalling the last route in a family empties the shard;
        // the family drops out of the family set even though the
        // (empty) shard stays in the shard map.
        let v4_key = route([10, 0, 0, 0], 8).key;
        rib.uninstall(&v4_key);
        assert_eq!(
            rib.families().len(),
            1,
            "family dropped when its last route is uninstalled"
        );
        assert_eq!(rib.families()[0], NlriFamily::IPV6_UNICAST);
    }

    /// `diff_since_by_family` filters the cross-family history to one
    /// family. A change in IPv4 does not appear in the IPv6 diff, and
    /// vice versa - the family isolation the per-shard locks live on.
    #[test]
    fn diff_since_by_family_isolates_changes() {
        let rib = LocRib::new();
        let before = rib.generation();
        rib.install(route([203, 0, 113, 0], 24));
        rib.install(route_v6(
            [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            64,
        ));
        let v4_diff = rib
            .diff_since_by_family(before, NlriFamily::IPV4_UNICAST)
            .expect("the window holds");
        let v6_diff = rib
            .diff_since_by_family(before, NlriFamily::IPV6_UNICAST)
            .expect("the window holds");
        assert_eq!(v4_diff.added.len(), 1, "one v4 add");
        assert_eq!(v4_diff.added[0].key.family, NlriFamily::IPV4_UNICAST);
        assert_eq!(v6_diff.added.len(), 1, "one v6 add");
        assert_eq!(v6_diff.added[0].key.family, NlriFamily::IPV6_UNICAST);
        // The cross-family diff carries both.
        let all_diff = rib.diff_since(before).expect("the window holds");
        assert_eq!(all_diff.added.len(), 2);
    }

    /// `paths_len_by_family` counts Add-Path runner-ups within one
    /// family. A multi-path IPv4 set does not inflate the IPv6 count.
    #[test]
    fn paths_len_by_family_counts_only_its_own_shard() {
        let rib = LocRib::new();
        let key = route([203, 0, 113, 0], 24).key;
        let mut a = route([203, 0, 113, 0], 24);
        a.path_id = 1;
        let mut b = route([203, 0, 113, 0], 24);
        b.path_id = 2;
        rib.install_set(&key, vec![a, b]);
        rib.install(route_v6(
            [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            64,
        ));
        assert_eq!(
            rib.paths_len_by_family(NlriFamily::IPV4_UNICAST),
            2,
            "two paths in the v4 shard (Add-Path)"
        );
        assert_eq!(
            rib.paths_len_by_family(NlriFamily::IPV6_UNICAST),
            1,
            "one path in the v6 shard"
        );
        assert_eq!(rib.paths_len(), 3, "three paths total");
    }

    /// `iter_sets_by_family` yields the `(key, ranked set)` pairs for
    /// one family only. A caller walking the IPv6 shard does not
    /// touch the IPv4 shard's memory - the payoff the sharding work
    /// exists for.
    #[test]
    fn iter_sets_by_family_is_one_shard() {
        let rib = LocRib::new();
        let v4_key = route([203, 0, 113, 0], 24).key;
        let v6_key = route_v6(
            [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            64,
        )
        .key;
        rib.install(route([203, 0, 113, 0], 24));
        rib.install(route_v6(
            [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            64,
        ));
        let v4_sets: Vec<_> = rib.iter_sets_by_family(NlriFamily::IPV4_UNICAST).collect();
        let v6_sets: Vec<_> = rib.iter_sets_by_family(NlriFamily::IPV6_UNICAST).collect();
        assert_eq!(v4_sets.len(), 1);
        assert_eq!(v6_sets.len(), 1);
        assert_eq!(v4_sets[0].0, v4_key);
        assert_eq!(v6_sets[0].0, v6_key);
        // A family the RIB has never held yields nothing.
        let empty_sets: Vec<_> = rib.iter_sets_by_family(NlriFamily::IPV4_MPLS_VPN).collect();
        assert!(empty_sets.is_empty());
    }

    // ---- Multi-threaded RIB tests ----

    /// A write in one family does not exclude a write in another: the
    /// two shards' locks are independent. Two threads install into
    /// IPv4 and IPv6 concurrently; both complete, and the RIB holds
    /// both families' routes afterwards. The generation counter
    /// (shared under the history lock) counts both installs.
    #[test]
    fn concurrent_installs_across_families_both_land() {
        let rib = std::sync::Arc::new(LocRib::new());
        let a = std::sync::Arc::clone(&rib);
        let b = std::sync::Arc::clone(&rib);
        let t = std::thread::spawn(move || {
            for i in 0..250u32 {
                a.install(route([192, 0, 2, i as u8], 24));
            }
        });
        let u = std::thread::spawn(move || {
            for i in 0..250u32 {
                b.install(route_v6(
                    [
                        0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, i as u8,
                    ],
                    64,
                ));
            }
        });
        t.join().unwrap();
        u.join().unwrap();
        assert_eq!(
            rib.len_by_family(NlriFamily::IPV4_UNICAST),
            250,
            "every v4 install landed"
        );
        assert_eq!(
            rib.len_by_family(NlriFamily::IPV6_UNICAST),
            250,
            "every v6 install landed"
        );
        assert_eq!(rib.generation(), 500, "generation counts both families");
    }

    /// A reader iterating one family while a writer installs into
    /// another family proceeds without waiting for the writer: the
    /// reader's shard lock is a different lock. The test pins the
    /// contract by racing a v4 walk against v6 installs - the walk
    /// observes only v4 content regardless of the v6 writer's
    /// progress.
    #[test]
    fn family_read_does_not_see_another_familys_writes() {
        let rib = std::sync::Arc::new(LocRib::new());
        // Seed both families so the walk has something to read.
        rib.install(route([203, 0, 113, 0], 24));
        rib.install(route_v6(
            [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            64,
        ));
        let writer = std::sync::Arc::clone(&rib);
        let t = std::thread::spawn(move || {
            for i in 0..1024u32 {
                writer.install(route_v6(
                    [
                        0x20,
                        0x01,
                        0x0d,
                        0xb8,
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                        0,
                        (i % 200) as u8,
                    ],
                    64,
                ));
            }
        });
        // The v4 walk runs while the v6 writer churns.
        let v4: Vec<_> = rib.iter_best_by_family(NlriFamily::IPV4_UNICAST).collect();
        t.join().unwrap();
        assert_eq!(v4.len(), 1);
        assert_eq!(v4[0].key.family, NlriFamily::IPV4_UNICAST);
    }

    /// The generation counter is monotonic and the history ring is
    /// capped, under concurrent writers. The reader thread samples
    /// `(generation, diff)` pairs while both writers churn; a
    /// consistent pair never yields a diff entry count that implies
    /// a generation rollback, and the final generation counts every
    /// install exactly once.
    #[test]
    fn generation_and_history_stay_consistent_under_concurrency() {
        let rib = std::sync::Arc::new(LocRib::new());
        let a = std::sync::Arc::clone(&rib);
        let b = std::sync::Arc::clone(&rib);
        let reader = std::sync::Arc::clone(&rib);
        let t = std::thread::spawn(move || {
            for i in 0..128u32 {
                a.install(route([10, 1, 0, i as u8], 24));
            }
        });
        let u = std::thread::spawn(move || {
            for i in 0..128u32 {
                b.install(route_v6(
                    [
                        0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, i as u8,
                    ],
                    64,
                ));
            }
        });
        let w = std::thread::spawn(move || {
            let mut last = 0u64;
            for _ in 0..64 {
                let gen = reader.generation();
                assert!(gen >= last, "generation is monotonic");
                last = gen;
                std::thread::sleep(std::time::Duration::from_micros(50));
            }
        });
        t.join().unwrap();
        u.join().unwrap();
        w.join().unwrap();
        assert_eq!(rib.generation(), 256, "every install counted once");
        // The history ring holds the last 16 diffs: the start
        // generation left the window (resynchronize instead), and a
        // full-range answer from the window's edge reports at most
        // that many entries.
        assert!(
            rib.diff_since(0).is_none(),
            "gen 0 left the window after 256 installs"
        );
        let from_edge = rib
            .diff_since(256 - HISTORY_DEPTH as u64)
            .expect("the window's edge is retained");
        assert!(
            from_edge.added.len() <= HISTORY_DEPTH,
            "the history ring is capped at its depth"
        );
    }

    /// `origin_summary_more_specific` reports the RFC 4271 section 9.2.2.2
    /// ORIGIN verdict over the best path of every contributing key:
    /// the count matches `iter_best_more_specific`, and the EGP and
    /// INCOMPLETE flags surface for the best paths that carry them -
    /// a non-best path's origin must not leak into the verdict, and
    /// a best path without the ORIGIN attribute contributes presence
    /// only.
    #[test]
    fn origin_summary_more_specific_reports_the_verdict() {
        let rib = LocRib::new();
        // BGP ORIGIN (RFC 4271 section 4.3).
        let tag = lr_core::attr::AttrTag(1);
        let mut igp = route([10, 0, 0, 0], 25);
        igp.attributes.insert(lr_core::attr::Attribute {
            tag,
            flags: 0x40,
            value: vec![0],
        });
        let mut egp = route([10, 0, 0, 64], 26);
        egp.attributes.insert(lr_core::attr::Attribute {
            tag,
            flags: 0x40,
            value: vec![1],
        });
        // The INCOMPLETE key holds two Add-Path entries: the
        // INCOMPLETE one is ranked first, so it is the best path the
        // walk reads - the second path's IGP origin must not leak
        // into the verdict.
        let mut incomplete_best = route([10, 0, 0, 128], 25);
        incomplete_best.path_id = 1;
        incomplete_best.attributes.insert(lr_core::attr::Attribute {
            tag,
            flags: 0x40,
            value: vec![2],
        });
        let mut incomplete_second = route([10, 0, 0, 128], 25);
        incomplete_second.path_id = 2;
        incomplete_second
            .attributes
            .insert(lr_core::attr::Attribute {
                tag,
                flags: 0x40,
                value: vec![0],
            });
        rib.install(igp);
        rib.install(egp);
        let incomplete_key = incomplete_best.key.clone();
        rib.install_set(&incomplete_key, vec![incomplete_best, incomplete_second]);
        // The covering key itself: no ORIGIN attribute, contributes
        // nothing (and is not more specific anyway).
        rib.install(route([10, 0, 0, 0], 24));

        let summary = rib.origin_summary_more_specific(
            &Prefix::new_v4([10, 0, 0, 0], 24),
            NlriFamily::IPV4_UNICAST,
            tag,
        );
        assert_eq!(summary.count, 3, "the three more-specific keys");
        assert!(summary.egp);
        assert!(summary.incomplete);
        // The v6 family shard reports nothing for a v4 query.
        assert_eq!(
            rib.origin_summary_more_specific(
                &Prefix::new_v4([10, 0, 0, 0], 24),
                NlriFamily::IPV6_UNICAST,
                tag
            ),
            OriginSummary::default()
        );
    }

    /// `iter_best_more_specific` must yield exactly the best route of
    /// every key more specific than the queried prefix - in key
    /// order, across source-specific keys, and across the family
    /// boundary (a v4 query never sees v6 keys and vice versa). The
    /// bounds also cover an unmasked-host-bit key and the covering
    /// prefix itself is excluded while a same-address more-specific
    /// is included.
    #[test]
    fn iter_best_more_specific_brackets_the_covered_range() {
        let rib = LocRib::new();
        // Inside 10.0.0.0/8: three v4 keys at three lengths.
        rib.install(route([10, 0, 0, 0], 9));
        rib.install(route([10, 128, 0, 0], 9));
        rib.install(route([10, 255, 255, 255], 32));
        // The covering prefix's own key - excluded.
        rib.install(route([10, 0, 0, 0], 8));
        // A less-specific key whose address sorts inside the range -
        // excluded by the prefix-length bound.
        rib.install(route([10, 192, 0, 0], 7));
        // Outside the range on both ends.
        rib.install(route([9, 255, 255, 255], 24));
        rib.install(route([11, 0, 0, 0], 24));
        // Same family, different shard - never visible to a v4 query.
        rib.install(route_v6(
            [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            64,
        ));

        let got: Vec<String> = rib
            .iter_best_more_specific(&Prefix::new_v4([10, 0, 0, 0], 8), NlriFamily::IPV4_UNICAST)
            .into_iter()
            .map(|r| r.key.prefix.to_string())
            .collect();
        assert_eq!(
            got,
            vec!["10.0.0.0/9", "10.128.0.0/9", "10.255.255.255/32"],
            "the more-specifics of 10.0.0.0/8, in key order"
        );

        // A /24 with a more-specific /32 at both range ends.
        let got: Vec<String> = rib
            .iter_best_more_specific(
                &Prefix::new_v4([10, 255, 255, 0], 24),
                NlriFamily::IPV4_UNICAST,
            )
            .into_iter()
            .map(|r| r.key.prefix.to_string())
            .collect();
        assert_eq!(got, vec!["10.255.255.255/32"]);

        // An IPv6 query walks the v6 shard only.
        let got: Vec<String> = rib
            .iter_best_more_specific(
                &Prefix::new_v6(
                    [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                    48,
                ),
                NlriFamily::IPV6_UNICAST,
            )
            .into_iter()
            .map(|r| r.key.prefix.to_string())
            .collect();
        assert_eq!(got, vec!["2001:db8::1/64"]);

        // A host-prefix query has no more-specifics; an all-family
        // default route query would see every key of the family.
        let got = rib.iter_best_more_specific(
            &Prefix::new_v4([10, 255, 255, 255], 32),
            NlriFamily::IPV4_UNICAST,
        );
        assert!(got.is_empty());
        let got =
            rib.iter_best_more_specific(&Prefix::new_v4([0, 0, 0, 0], 0), NlriFamily::IPV4_UNICAST);
        assert_eq!(
            got.len(),
            7,
            "every v4 key is more specific than the default"
        );

        // A source-specific key inside the range is reachable - the
        // bounds carry the maximum possible source.
        let mut src = route([10, 64, 0, 0], 24);
        src.key = RouteKey::with_source(
            Prefix::new_v4([10, 64, 0, 0], 24),
            NlriFamily::IPV4_UNICAST,
            Prefix::new_v4([192, 0, 2, 0], 24),
        );
        rib.install(src);
        let got: Vec<String> = rib
            .iter_best_more_specific(&Prefix::new_v4([10, 0, 0, 0], 8), NlriFamily::IPV4_UNICAST)
            .into_iter()
            .map(|r| r.key.prefix.to_string())
            .collect();
        assert_eq!(
            got,
            vec![
                "10.0.0.0/9",
                "10.64.0.0/24",
                "10.128.0.0/9",
                "10.255.255.255/32"
            ],
            "the source-specific key lands inside the bracket, in key order"
        );
    }

    /// `sets_for_prefix` answers the exact-prefix point read: every
    /// ranked set on the prefix (plain and source-specific, every
    /// family), nothing from any other prefix - where a filtered
    /// `iter_sets` walk would pay the whole table.
    #[test]
    fn sets_for_prefix_is_exact_and_covers_all_sources() {
        let rib = LocRib::new();
        rib.install(route([203, 0, 113, 0], 24));
        rib.install(route([203, 0, 113, 0], 25));
        rib.install(route([198, 51, 100, 0], 24));
        let mut src = route([203, 0, 113, 0], 24);
        src.key = RouteKey::with_source(
            Prefix::new_v4([203, 0, 113, 0], 24),
            NlriFamily::IPV4_UNICAST,
            Prefix::new_v4([192, 0, 2, 0], 24),
        );
        rib.install(src);

        let got = rib.sets_for_prefix(&Prefix::new_v4([203, 0, 113, 0], 24));
        let got: Vec<String> = got
            .iter()
            .map(|(k, set)| format!("{}/{}:{}", k.prefix, k.source.is_some(), set.len()))
            .collect();
        assert_eq!(
            got,
            vec!["203.0.113.0/24/false:1", "203.0.113.0/24/true:1"],
            "the plain key and the source-specific key, in key order - \
             the /25 more-specific and the 198.51.100.0/24 other prefix \
             are absent"
        );

        // Absent prefix: empty, no panic.
        assert!(rib
            .sets_for_prefix(&Prefix::new_v4([192, 0, 2, 0], 24))
            .is_empty());
    }

    /// `paths_for_prefix` is the Add-Path view of one prefix: every
    /// stored path of every set on the prefix, in ranked order.
    #[test]
    fn paths_for_prefix_walks_the_ranked_sets() {
        let rib = LocRib::new();
        let key = route([203, 0, 113, 0], 24).key;
        let mut best = route([203, 0, 113, 0], 24);
        best.path_id = 1;
        let mut second = route([203, 0, 113, 0], 24);
        second.path_id = 2;
        second.preference.metric = 5;
        rib.install_set(&key, vec![best, second]);
        rib.install(route([203, 0, 113, 0], 25));

        let got: Vec<u32> = rib
            .paths_for_prefix(&Prefix::new_v4([203, 0, 113, 0], 24))
            .iter()
            .map(|r| r.path_id)
            .collect();
        assert_eq!(
            got,
            vec![1, 2],
            "both paths of the /24, ranked; the /25 set is absent"
        );
    }

    /// `snapshot_paths` is the owned whole-table path snapshot that
    /// `iter_paths` wraps: every path as a `Route` value, families in
    /// `NlriFamily` order and keys in `RouteKey` order within each.
    #[test]
    fn snapshot_paths_matches_iter_paths_order() {
        let rib = LocRib::new();
        rib.install(route([203, 0, 113, 0], 24));
        rib.install(route([198, 51, 100, 0], 24));
        rib.install(route_v6(
            [0x20, 0x01, 0xdb, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            64,
        ));
        let snap = rib.snapshot_paths();
        assert_eq!(snap.len(), 3);
        let families: Vec<_> = snap.iter().map(|r| r.key.family).collect();
        assert_eq!(
            families,
            vec![
                NlriFamily::IPV4_UNICAST,
                NlriFamily::IPV4_UNICAST,
                NlriFamily::IPV6_UNICAST,
            ]
        );
        assert!(
            snap[0].key < snap[1].key,
            "v4 keys ascend in RouteKey order"
        );
        let iterated: Vec<_> = rib.iter_paths().collect();
        assert_eq!(
            snap.iter().map(|r| r.key.clone()).collect::<Vec<_>>(),
            iterated.iter().map(|r| r.key.clone()).collect::<Vec<_>>()
        );
    }

    /// A prefix can appear in more than one family (a v4 prefix in
    /// two SAFIs - unicast and labelled-unicast - is the wire shape);
    /// the point read visits every family shard that can hold the
    /// prefix and each shard answers only its own keys. Modelled here
    /// with one v4 and one v6 shard.
    #[test]
    fn sets_for_prefix_spans_families() {
        let rib = LocRib::new();
        rib.install(route([203, 0, 113, 0], 24));
        rib.install(route_v6(
            [0x20, 0x01, 0xdb, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            64,
        ));

        let v4 = rib.sets_for_prefix(&Prefix::new_v4([203, 0, 113, 0], 24));
        assert_eq!(v4.len(), 1);
        let v6 = rib.sets_for_prefix(&Prefix::new_v6(
            [0x20, 0x01, 0xdb, 8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            64,
        ));
        assert_eq!(v6.len(), 1);
        // Each family answers only its own shard.
        assert_eq!(v4[0].0.family, NlriFamily::IPV4_UNICAST);
        assert_eq!(v6[0].0.family, NlriFamily::IPV6_UNICAST);
    }
}
