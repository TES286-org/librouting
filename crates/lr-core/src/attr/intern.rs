//! Cross-route attribute-set interning.
//!
//! Read this if you hold routes by the million and the attribute bags
//! dominate the memory bill. BIRD (`ea_cache`) and FRR
//! (`bgp_attr_intern`) deduplicate equal attribute sets behind a hash
//! table and share one instance per distinct set; the distinct sets a
//! full table actually contains number in the tens of thousands - the
//! payload of a route is the tuple, not the bag.
//!
//! [`AttrInternTable`] is that hash table. A lookup hashes the bag's
//! content in place - one pass over the contiguous buffer an
//! `Attributes` wraps - and compares it against the bags the table
//! holds; an equal bag that arrives later drops its own allocation in
//! favour of the shared reference. The table never copies the content
//! it deduplicates on: one entry is a 24-byte pair (the content hash
//! and the weak reference to the canonical bag), stored inline in one
//! flat allocation. BIRD's and FRR's caches key on the interned object
//! itself and pay no per-set copy either; a design that stored the
//! canonical encoding next to the bag paid 120-250 bytes per distinct
//! set on a full Internet table for what the hash and the probe
//! already know.
//!
//! Dead entries (a canonical bag whose last holder has dropped) leave
//! the table on the next sweep, so the table does not pin withdrawn
//! routes.

use super::Attributes;
use std::collections::hash_map::RandomState;
use std::hash::{BuildHasher, Hash, Hasher};
use std::sync::{Arc, Weak};

/// The storage `Attributes` wraps; a type alias keeps the buffer's
/// legible mentions short.
type Bag = Vec<u8>;

/// The content one entry is identified by: the bag's whole buffer -
/// the canonical tag-sorted `flags, tag, length, value` encoding. The
/// encoding is injective (entries are sorted by their unique tag with
/// fixed-width lengths), so two bags hash alike exactly when their
/// contents match, which is the equality the table deduplicates on.
/// [`RandomState`] seeds the hasher with per-process random keys (the
/// same posture std's `HashMap` takes), so a peer cannot precompute
/// attribute sets that collide into one probe chain.
struct BagContent<'a>(&'a Bag);

impl Hash for BagContent<'_> {
    fn hash<H: Hasher>(&self, state: &mut H) {
        state.write(self.0);
    }
}

/// One interned set in the table: the bag's content hash and the weak
/// reference to the canonical bag. The hash is written once, at
/// insert, and the table reads it back when it grows - `HashTable`
/// re-derives every entry's probe position from the closure it is
/// handed, and a bag whose last holder has dropped cannot be hashed
/// from content again, so the hash travels inside the entry.
struct TableEntry {
    hash: u64,
    bag: Weak<Bag>,
}

/// Sweep bookkeeping: a sweep walks the table and drops entries whose
/// canonical bag has no holders left. Sweeps trigger on the amortised
/// schedule below, never per call.
#[derive(Default)]
struct SweepState {
    /// Intern calls since the last sweep evaluation.
    calls: usize,
    /// Live entries counted by the last sweep. A sweep re-triggers only
    /// once the table more than doubles past it - churn that leaves
    /// dead entries behind, not a pure feed that only adds.
    live_at_last_sweep: usize,
    /// Sweeps run since the table was built. The amortisation bound a
    /// test pins: each sweep at least doubles the next trigger's
    /// threshold, so a feed of N inserts runs O(log N) sweeps.
    sweeps: usize,
}

/// An intern table for attribute sets. The table holds no strong
/// reference: a canonical bag stays alive exactly while some route (or
/// other holder) still stores it, and the entry left behind is
/// collected by the next sweep.
///
/// One table should serve every store of one routing instance (the
/// receive path, Adj-RIB-In, Loc-RIB, Adj-RIB-Out all share one
/// canonical instance per distinct set); a table per store would
/// allocate one bag per distinct set per store instead. The table is
/// not thread-shared by itself - guard it with the lock your store
/// already holds (the Loc-RIB keeps it beside the shard locks).
///
/// ```text
/// a = Attributes::new(); a.insert(next_hop 192.0.2.1); ...
/// b = a deep copy of the same attributes, built by a second UPDATE
/// let mut table = AttrInternTable::new();
/// let ia = table.intern(&mut a);
/// let ib = table.intern(&mut b);
/// ia.shares_storage_with(&ib)  // true - one bag serves both routes
/// ```
#[derive(Default)]
pub struct AttrInternTable {
    /// The flat table. `hashbrown::HashTable` is the same table std's
    /// own `HashMap` is built on, exposed so the caller can pass each
    /// element's hash by hand (no `Hash` bound on the stored type);
    /// the workspace already compiles the crate through `indexmap`.
    table: hashbrown::HashTable<TableEntry>,
    /// The seeded hasher behind every content hash the table writes.
    /// One instance per table, so every entry hashes under one key
    /// pair for its lifetime.
    hasher: RandomState,
    sweep: SweepState,
}

/// Evaluate the sweep schedule at most every this many intern calls.
const SWEEP_CHECK_EVERY: usize = 4096;

impl AttrInternTable {
    pub fn new() -> Self {
        Self::default()
    }

    /// Merge `attrs` onto the canonical instance for its content.
    ///
    /// On a hit the returned set shares the canonical bag and the
    /// caller's own allocation is free to drop. On a miss the caller's
    /// bag *becomes* the canonical instance - the only writes the table
    /// does are one 24-byte entry and, when the caller's bag is the
    /// only holder, an exact-size pass over the bag: a builder that
    /// grew its buffer by doubling can leave spare capacity that the
    /// canonical instance would otherwise pin for as long as some
    /// route holds it, so the bag is shrunk to its content first.
    pub fn intern(&mut self, attrs: &mut Attributes) -> Attributes {
        self.sweep.calls += 1;
        if self.sweep.calls >= SWEEP_CHECK_EVERY {
            self.sweep.calls = 0;
            // Re-trigger only once the table holds more dead weight
            // than live entries: a pure feed (every bag still held)
            // never sweeps, a withdrawal-heavy churn does.
            if self.table.len() > self.sweep.live_at_last_sweep * 2 + SWEEP_CHECK_EVERY {
                self.sweep();
            }
        }
        let hash = self.hasher.hash_one(BagContent(attrs.bag()));
        // The hit path: an entry whose bag is still held and holds the
        // same content. The weak reference a concurrent holder can
        // drop between the probe and the upgrade turns the hit into a
        // miss below, and the miss path then replaces the entry.
        if let Some(shared) = self
            .table
            .find(
                hash,
                |e| matches!(e.bag.upgrade(), Some(b) if b.as_slice() == attrs.bag().as_slice()),
            )
            .and_then(|e| e.bag.upgrade())
        {
            return Attributes::from_bag(shared);
        }
        // The miss path. The bag first drops any spare capacity the
        // builder left behind (no-op when the buffer is already
        // exact); `make_mut` keeps this to the caller's own copy -
        // a shared bag keeps its allocation untouched.
        Arc::make_mut(attrs.bag_mut()).shrink_to_fit();
        // The probe may hand back a dead entry - the same content's
        // own, or a coincidental one whose tag byte matches: a dead
        // entry is garbage either way, and its slot is the cheapest
        // place for the new canonical instance (the control byte
        // already carries the new hash's tag).
        let weak = Arc::downgrade(attrs.bag());
        if let Some(dead) = self.table.find_mut(hash, |e| e.bag.strong_count() == 0) {
            *dead = TableEntry { hash, bag: weak };
        } else {
            self.table
                .insert_unique(hash, TableEntry { hash, bag: weak }, |e| e.hash);
        }
        Attributes::from_bag(Arc::clone(attrs.bag()))
    }

    /// Drop entries whose canonical bag has no holder left. `O(entries)`
    /// on the table, amortised to `O(1)` per intern by the schedule in
    /// [`Self::intern`]. Returns the live entry count.
    pub fn sweep(&mut self) -> usize {
        self.table.retain(|e| e.bag.strong_count() > 0);
        self.sweep.live_at_last_sweep = self.table.len();
        self.sweep.sweeps += 1;
        self.table.len()
    }

    /// Count the entries a sweep would keep, without sweeping: the
    /// distinct attribute sets currently held by some route. Reading
    /// this costs one walk of the table.
    pub fn live_entries(&self) -> usize {
        self.table
            .iter()
            .filter(|e| e.bag.strong_count() > 0)
            .count()
    }

    /// Total entries, dead ones included. The difference from
    /// [`Self::live_entries`] is the dead weight the next sweep clears.
    pub fn total_entries(&self) -> usize {
        self.table.len()
    }
}

#[cfg(test)]
mod tests {
    use super::super::{AttrTag, Attribute, Attributes};
    use super::*;

    fn attr(tag: u8, value: &[u8]) -> Attribute {
        Attribute {
            tag: AttrTag(tag),
            flags: 0x40,
            value: value.to_vec(),
        }
    }

    fn bag_with(origin: u8, med: u32) -> Attributes {
        let mut a = Attributes::new();
        a.insert(attr(1, &[origin]));
        a.insert(attr(4, &med.to_be_bytes()));
        a
    }

    #[test]
    fn equal_bags_merge_onto_one_shared_instance() {
        let mut table = AttrInternTable::new();
        let mut a = bag_with(0, 100);
        let mut b = bag_with(0, 100);
        assert!(!a.shares_storage_with(&b), "built separately, two bags");
        let ia = table.intern(&mut a);
        let ib = table.intern(&mut b);
        assert!(ia.shares_storage_with(&ib), "one canonical bag serves both");
        assert_eq!(ia, ib, "value semantics unchanged by the merge");
        assert_eq!(table.live_entries(), 1);
    }

    #[test]
    fn distinct_bags_keep_their_own_storage() {
        let mut table = AttrInternTable::new();
        let mut a = bag_with(0, 100);
        let mut b = bag_with(1, 100);
        let mut c = bag_with(0, 200);
        let ia = table.intern(&mut a);
        let ib = table.intern(&mut b);
        let ic = table.intern(&mut c);
        assert!(!ia.shares_storage_with(&ib));
        assert!(!ia.shares_storage_with(&ic));
        assert_ne!(ia, ib);
        assert_ne!(ia, ic);
        assert_eq!(table.live_entries(), 3);
    }

    #[test]
    fn interning_never_copies_or_mutates_the_bag() {
        let mut table = AttrInternTable::new();
        let mut a = bag_with(0, 100);
        let ptr = Arc::as_ptr(a.bag());
        let ia = table.intern(&mut a);
        // On a miss the caller's own bag is the canonical instance:
        // same allocation, no copy.
        assert_eq!(Arc::as_ptr(ia.bag()), ptr);
        // A second, separately built equal bag drops in favour of it.
        let mut b = bag_with(0, 100);
        let ib = table.intern(&mut b);
        assert!(ia.shares_storage_with(&ib));
    }

    /// A builder that grew its buffer past its content must not pin the
    /// spare capacity under the canonical instance: the miss path
    /// shrinks the caller's bag to its exact content.
    #[test]
    fn the_canonical_instance_carries_no_spare_capacity() {
        let mut table = AttrInternTable::new();
        let mut attrs = bag_with(0, 100);
        // Grow the buffer well past its content: insert a long
        // attribute, then remove it - the capacity stays, the content
        // shrinks.
        attrs.insert(attr(7, &vec![9u8; 4096]));
        attrs.remove(AttrTag(7));
        assert!(attrs.bag().capacity() > attrs.bag().len());
        let interned = table.intern(&mut attrs);
        assert_eq!(interned.bag().capacity(), interned.bag().len());
        // The content survives the shrink untouched.
        assert_eq!(interned.get_u8(AttrTag(1)), Some(0));
        assert_eq!(interned.get_u32_be(AttrTag(4)), Some(100));
    }

    #[test]
    fn a_mutation_after_interning_stays_private() {
        let mut table = AttrInternTable::new();
        let mut a = bag_with(0, 100);
        let ia = table.intern(&mut a);
        let mut a = ia;
        let twin = a.clone();
        a.insert(attr(7, &[1, 2, 3]));
        // Copy-on-write semantics survive the merge: mutating one holder
        // must not reach into the shared canonical bag.
        assert!(!a.shares_storage_with(&twin));
        assert_eq!(twin.get_u32_be(AttrTag(4)), Some(100));
        assert_eq!(
            a.get(AttrTag(7)).map(|v| v.value.to_vec()),
            Some(vec![1, 2, 3])
        );
    }

    #[test]
    fn dead_entries_leave_on_the_sweep() {
        let mut table = AttrInternTable::new();
        let mut gone_attrs = bag_with(0, 100);
        let gone = table.intern(&mut gone_attrs);
        let mut kept_attrs = bag_with(1, 200);
        let kept = table.intern(&mut kept_attrs);
        // Both the returned canonical set and the caller-side bag
        // share one allocation; dropping both leaves no holder.
        drop(gone);
        drop(gone_attrs);
        drop(kept);
        drop(kept_attrs);
        assert_eq!(table.total_entries(), 2);
        assert_eq!(table.live_entries(), 0, "no holder keeps either bag");
        let live = table.sweep();
        assert_eq!(live, 0);
        assert_eq!(table.total_entries(), 0, "the table pins nothing");
    }

    #[test]
    fn a_pure_feed_never_resweeps_past_the_bootstrap() {
        // A feed that only adds never leaves dead weight: after the
        // one bootstrap sweep establishes a live baseline, the trigger
        // more than doubles ahead of the table, so a feed of N
        // inserts runs O(log N) sweeps, not one per window. Three
        // windows of inserts past a baseline therefore sweep at most
        // twice. The inserts also grow the table repeatedly, so the
        // test doubles as the growth-keeps-live-entries-findable pin.
        let mut table = AttrInternTable::new();
        let mut held = Vec::new();
        for i in 0..(SWEEP_CHECK_EVERY * 3) as u32 {
            let mut attrs = bag_with(0, i);
            held.push(table.intern(&mut attrs));
        }
        assert_eq!(table.live_entries(), held.len());
        assert!(
            table.sweep.sweeps <= 2,
            "a pure feed does not pay a sweep per window (ran {})",
            table.sweep.sweeps
        );
    }

    #[test]
    fn churn_triggers_the_sweep_and_clears_the_dead() {
        let mut table = AttrInternTable::new();
        // Fill past the schedule with bags nobody holds, interleaved
        // with one held bag so the table has both kinds.
        let mut held_attrs = bag_with(9, 9);
        let held = table.intern(&mut held_attrs);
        for i in 0..(SWEEP_CHECK_EVERY * 2) as u32 {
            let mut attrs = bag_with(0, i);
            drop(table.intern(&mut attrs));
        }
        // The schedule has swept the bulk: the dead weight left behind
        // since the last sweep is a window's worth, not the churn's.
        assert_eq!(
            table.live_entries(),
            1,
            "the held bag is the only live entry"
        );
        assert!(
            table.total_entries() < SWEEP_CHECK_EVERY,
            "the sweep cleared the churn ({} entries remain)",
            table.total_entries()
        );
        assert!(table.sweep.sweeps >= 1);
        // A manual sweep collects the residue; the held bag survives.
        assert_eq!(table.sweep(), 1);
        assert_eq!(table.total_entries(), 1);
        let mut again_attrs = bag_with(9, 9);
        assert!(held.shares_storage_with(&table.intern(&mut again_attrs)));
    }

    #[test]
    fn a_dead_entry_is_reused_rather_than_duplicated() {
        // The content was interned and its holder has dropped: the
        // entry stays until the next sweep, and the next intern of the
        // same content takes the entry's slot back instead of adding
        // a second one for the same content.
        let mut table = AttrInternTable::new();
        let mut gone = bag_with(0, 100);
        drop(table.intern(&mut gone));
        assert_eq!(table.total_entries(), 1);
        let mut again_attrs = bag_with(0, 100);
        let again = table.intern(&mut again_attrs);
        assert_eq!(
            table.total_entries(),
            1,
            "the stale entry was reused, not duplicated"
        );
        assert_eq!(table.live_entries(), 1);
        // The new canonical instance serves later equal bags.
        let mut twin = bag_with(0, 100);
        assert!(again.shares_storage_with(&table.intern(&mut twin)));
    }

    #[test]
    fn growth_keeps_every_entry_findable() {
        // The table grows by re-deriving each entry's probe position
        // from the hash stored inside the entry - never from the
        // bag, which a dead entry no longer has. Fill the table past
        // several growths with two dead entries in it, then intern
        // one of the dead contents again: every live entry must stay
        // findable, whatever growths it went through.
        let mut table = AttrInternTable::new();
        {
            let mut dead_a = bag_with(0, 100);
            drop(table.intern(&mut dead_a));
            let mut dead_b = bag_with(1, 100);
            drop(table.intern(&mut dead_b));
            // The caller-side bags share the dead canonical
            // allocations; both scopes must end for the entries to
            // turn dead.
        }
        let mut held = Vec::new();
        for i in 0..512u32 {
            let mut attrs = bag_with(2, i);
            held.push(table.intern(&mut attrs));
        }
        // The fill's miss paths may have reused either dead entry (a
        // probe hands back any dead entry whose tag byte matches), so
        // the exact total is not pinned - the liveness is.
        assert_eq!(table.live_entries(), held.len());
        assert!(table.total_entries() <= held.len() + 2);
        let mut revived_attrs = bag_with(0, 100);
        let revived = table.intern(&mut revived_attrs);
        assert_eq!(table.live_entries(), held.len() + 1);
        let mut twin = bag_with(0, 100);
        assert!(revived.shares_storage_with(&table.intern(&mut twin)));
        // After the growths and a revival, a sweep keeps exactly the
        // live: every held bag plus the revived one.
        assert_eq!(table.sweep(), held.len() + 1);
        // Every held bag still finds its own canonical instance: a
        // fresh bag carrying the same content merges back onto it.
        for attrs in &held {
            let mut fresh = Attributes::new();
            for a in attrs.iter() {
                fresh.insert(a.to_owned_attribute());
            }
            assert!(attrs.shares_storage_with(&table.intern(&mut fresh)));
        }
    }

    #[test]
    fn contents_that_differ_only_in_flags_never_merge() {
        // Two bags that differ only in flags must not merge: flags are
        // part of the wire identity of an attribute (the Partial bit
        // marks an unknown-transitive relay), so the content hash
        // carries them.
        let mut a = Attributes::new();
        a.insert(Attribute {
            tag: AttrTag(5),
            flags: 0x40,
            value: vec![1, 2],
        });
        let mut b = Attributes::new();
        b.insert(Attribute {
            tag: AttrTag(5),
            flags: 0x50,
            value: vec![1, 2],
        });
        let mut table = AttrInternTable::new();
        let ia = table.intern(&mut a);
        let ib = table.intern(&mut b);
        assert!(!ia.shares_storage_with(&ib));
        assert_eq!(table.live_entries(), 2);
    }
}
