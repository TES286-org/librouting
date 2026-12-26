//! Cross-route attribute-set interning.
//!
//! Read this if you hold routes by the million and the attribute bags
//! dominate the memory bill. BIRD (`ea_cache`) and FRR
//! (`bgp_attr_intern`) deduplicate equal attribute sets behind a hash
//! table and share one instance per distinct set; an `Attributes` bag
//! cloned per route costs roughly 700 bytes for the six-to-eight
//! attributes a typical Internet route carries, while the distinct
//! sets a full table actually contains number in the tens of
//! thousands — the payload of a route is the tuple, not the bag.
//!
//! [`AttrInternTable`] is that hash table. A lookup keys on the bag's
//! canonical encoding and returns an [`Attributes`] sharing the
//! canonical instance; the first bag to arrive with an encoding
//! becomes the canonical one, and every equal bag that arrives later
//! drops its own allocation in favour of the shared reference. Dead
//! entries (a canonical bag whose last holder has dropped) leave the
//! table on the next sweep, so the table does not pin withdrawn routes.

use super::{Attribute, Attributes};
use std::collections::HashMap;
use std::sync::{Arc, Weak};

/// The canonical encoding one bag keys on: every entry of the map, in
/// tag order, as `flags, tag, length (u32 big-endian), value`. The map
/// is keyed by tag and never holds two entries with one tag, so the
/// encoding is injective — two bags encode alike exactly when their
/// contents match, which is the equality the table deduplicates on.
fn intern_key(attrs: &Attributes) -> Vec<u8> {
    let mut key = Vec::new();
    for a in attrs.iter() {
        key.push(a.flags);
        key.push(a.tag.0);
        key.extend_from_slice(&(a.value.len() as u32).to_be_bytes());
        key.extend_from_slice(&a.value);
    }
    key
}

/// Sweep bookkeeping: a sweep walks the table and drops entries whose
/// canonical bag has no holders left. Sweeps trigger on the amortised
/// schedule below, never per call.
#[derive(Default)]
struct SweepState {
    /// Intern calls since the last sweep evaluation.
    calls: usize,
    /// Live entries counted by the last sweep. A sweep re-triggers only
    /// once the table more than doubles past it — churn that leaves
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
/// not thread-shared by itself — guard it with the lock your store
/// already holds (the Loc-RIB keeps it beside the shard locks).
///
/// ```text
/// a = Attributes::new(); a.insert(next_hop 192.0.2.1); ...
/// b = a deep copy of the same attributes, built by a second UPDATE
/// let mut table = AttrInternTable::new();
/// let ia = table.intern(&a);
/// let ib = table.intern(&b);
/// ia.shares_storage_with(&ib)  // true — one bag serves both routes
/// ```
#[derive(Default)]
pub struct AttrInternTable {
    map: HashMap<Box<[u8]>, Weak<Bag>>,
    sweep: SweepState,
}

/// The storage `Attributes` wraps; a type alias keeps the map's value
/// legible.
type Bag = std::collections::BTreeMap<u8, Attribute>;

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
    /// bag *becomes* the canonical instance — no copy is made on either
    /// path, the table only registers the bag it was handed.
    pub fn intern(&mut self, attrs: &Attributes) -> Attributes {
        self.sweep.calls += 1;
        if self.sweep.calls >= SWEEP_CHECK_EVERY {
            self.sweep.calls = 0;
            // Re-trigger only once the table holds more dead weight
            // than live entries: a pure feed (every bag still held)
            // never sweeps, a withdrawal-heavy churn does.
            if self.map.len() > self.sweep.live_at_last_sweep * 2 + SWEEP_CHECK_EVERY {
                self.sweep();
            }
        }
        let key = intern_key(attrs);
        if let Some(found) = self.map.get(key.as_slice()) {
            if let Some(shared) = found.upgrade() {
                return Attributes::from_bag(shared);
            }
            // The canonical bag died with its last holder — fall
            // through and let the entry replace the dead reference.
        }
        let bag = Arc::clone(attrs.bag());
        self.map
            .insert(key.into_boxed_slice(), Arc::downgrade(&bag));
        Attributes::from_bag(bag)
    }

    /// Drop entries whose canonical bag has no holder left. `O(entries)`
    /// on the table, amortised to `O(1)` per intern by the schedule in
    /// [`Self::intern`]. Returns the live entry count.
    pub fn sweep(&mut self) -> usize {
        self.map.retain(|_, weak| weak.strong_count() > 0);
        self.sweep.live_at_last_sweep = self.map.len();
        self.sweep.sweeps += 1;
        self.map.len()
    }

    /// Count the entries a sweep would keep, without sweeping: the
    /// distinct attribute sets currently held by some route. Reading
    /// this costs one walk of the table.
    pub fn live_entries(&self) -> usize {
        self.map.values().filter(|w| w.strong_count() > 0).count()
    }

    /// Total entries, dead ones included. The difference from
    /// [`Self::live_entries`] is the dead weight the next sweep clears.
    pub fn total_entries(&self) -> usize {
        self.map.len()
    }
}

#[cfg(test)]
mod tests {
    use super::super::{AttrTag, Attribute};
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
        let a = bag_with(0, 100);
        let b = bag_with(0, 100);
        assert!(!a.shares_storage_with(&b), "built separately, two bags");
        let ia = table.intern(&a);
        let ib = table.intern(&b);
        assert!(ia.shares_storage_with(&ib), "one canonical bag serves both");
        assert_eq!(ia, ib, "value semantics unchanged by the merge");
        assert_eq!(table.live_entries(), 1);
    }

    #[test]
    fn distinct_bags_keep_their_own_storage() {
        let mut table = AttrInternTable::new();
        let a = table.intern(&bag_with(0, 100));
        let b = table.intern(&bag_with(1, 100));
        let c = table.intern(&bag_with(0, 200));
        assert!(!a.shares_storage_with(&b));
        assert!(!a.shares_storage_with(&c));
        assert_ne!(a, b);
        assert_ne!(a, c);
        assert_eq!(table.live_entries(), 3);
    }

    #[test]
    fn interning_never_copies_or_mutates_the_bag() {
        let mut table = AttrInternTable::new();
        let a = bag_with(0, 100);
        let ptr = Arc::as_ptr(a.bag());
        let ia = table.intern(&a);
        // On a miss the caller's own bag is the canonical instance:
        // same allocation, no copy.
        assert_eq!(Arc::as_ptr(ia.bag()), ptr);
        // A second, separately built equal bag drops in favour of it.
        let ib = table.intern(&bag_with(0, 100));
        assert!(ia.shares_storage_with(&ib));
    }

    #[test]
    fn a_mutation_after_interning_stays_private() {
        let mut table = AttrInternTable::new();
        let mut a = table.intern(&bag_with(0, 100));
        let twin = a.clone();
        a.insert(attr(7, &[1, 2, 3]));
        // Copy-on-write semantics survive the merge: mutating one holder
        // must not reach into the shared canonical bag.
        assert!(!a.shares_storage_with(&twin));
        assert_eq!(twin.get_u32_be(AttrTag(4)), Some(100));
        assert_eq!(
            a.get(AttrTag(7)).map(|v| v.value.as_slice()),
            Some(&[1, 2, 3][..])
        );
    }

    #[test]
    fn dead_entries_leave_on_the_sweep() {
        let mut table = AttrInternTable::new();
        let gone = table.intern(&bag_with(0, 100));
        let kept = table.intern(&bag_with(1, 200));
        drop(gone);
        drop(kept);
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
        // twice.
        let mut table = AttrInternTable::new();
        let mut held = Vec::new();
        for i in 0..(SWEEP_CHECK_EVERY * 3) as u32 {
            held.push(table.intern(&bag_with(0, i)));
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
        let held = table.intern(&bag_with(9, 9));
        for i in 0..(SWEEP_CHECK_EVERY * 2) as u32 {
            let attrs = bag_with(0, i);
            drop(table.intern(&attrs));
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
        assert!(held.shares_storage_with(&table.intern(&bag_with(9, 9))));
    }

    #[test]
    fn the_encoding_separates_every_field_of_every_entry() {
        // Two bags that differ only in flags must not merge: flags are
        // part of the wire identity of an attribute (the Partial bit
        // marks an unknown-transitive relay), so the key carries them.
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
        let ia = table.intern(&a);
        let ib = table.intern(&b);
        assert!(!ia.shares_storage_with(&ib));
        assert_eq!(table.live_entries(), 2);
    }
}
