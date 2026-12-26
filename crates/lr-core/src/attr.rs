//! Tagged-attribute container used by path-attribute-style protocols (BGP)
//! and as a generic "extra metadata" carrier for OSPF/Babel.

#[cfg(not(feature = "std"))]
extern crate alloc;
#[cfg(not(feature = "std"))]
use alloc::collections::BTreeMap;
#[cfg(not(feature = "std"))]
use alloc::sync::Arc;
#[cfg(not(feature = "std"))]
use alloc::vec::Vec;
#[cfg(feature = "std")]
use std::collections::BTreeMap;
#[cfg(feature = "std")]
use std::sync::Arc;

/// A tag identifying a path attribute. Tags are protocol-specific; we keep
/// them as a small enum that BGP extends.
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord, Hash)]
pub struct AttrTag(pub u8);

impl AttrTag {
    pub const fn raw(v: u8) -> Self {
        Self(v)
    }
}

/// A path attribute container. Each protocol populates `tag` and `value`.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attribute {
    pub tag: AttrTag,
    pub flags: u8,
    pub value: Vec<u8>,
}

/// Ordered attribute set keyed by tag.
///
/// The map lives behind a reference-counted pointer, so cloning a
/// set copies one pointer instead of the whole bag: every route a
/// RIB layer stores (Adj-RIB-In, Loc-RIB, Adj-RIB-Out, the ranked
/// candidate list a re-selection walks) is a clone of the route the
/// protocol layer produced, and each copy previously held its own
/// `BTreeMap` plus one heap allocation per attribute — roughly
/// 700 bytes for the six-to-eight attributes a typical Internet
/// route carries. The copies are read-only in practice, so they
/// share one bag; the first mutation after a clone copies the map
/// (copy-on-write via [`Arc::make_mut`]), which keeps the value
/// semantics identical to a deep clone: mutating a copy never
/// changes the original, and two sets compare equal exactly when
/// their contents do. The reference count makes the shared bag
/// drop when its last holder drops.
///
/// A set is thread-safe (`Send + Sync`) because the wrapped map is;
/// the count itself is the only interior state and `Arc` maintains
/// it atomically.
#[derive(Debug, Clone, Default, Eq)]
pub struct Attributes {
    inner: Arc<BTreeMap<u8, Attribute>>,
}

/// Two sets are equal when their contents are. When an interning table
/// (see [`intern::AttrInternTable`]) has already merged both sides onto
/// one shared bag, the comparison is one pointer check — the fast path
/// a re-install's byte-identical check and a selection comparison both
/// hit on every route a full table carries.
impl PartialEq for Attributes {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.inner, &other.inner) || self.inner == other.inner
    }
}

impl Attributes {
    pub fn new() -> Self {
        Self::default()
    }

    /// Insert (or replace) one attribute. On a set whose bag is
    /// shared with clones this copies the map first (see the type
    /// docs); on a uniquely-owned set it mutates in place.
    pub fn insert(&mut self, a: Attribute) {
        Arc::make_mut(&mut self.inner).insert(a.tag.0, a);
    }

    pub fn get(&self, tag: AttrTag) -> Option<&Attribute> {
        self.inner.get(&tag.0)
    }

    /// Read a 4-byte big-endian unsigned integer attribute in place
    /// — no `Vec<u8>` clone, no `Attribute` struct dereference beyond
    /// the BTreeMap lookup. Used by the filter DSL's integer fast
    /// paths (LOCAL_PREF / MED): this method reads the 4 bytes
    /// directly off the stored slice instead of cloning a `Vec<u8>`
    /// per attribute read on the hot path.
    ///
    /// Returns `None` when the tag is absent or the value is not
    /// exactly 4 bytes long (the BGP wire format for LOCAL_PREF and
    /// MED is always 4 bytes per RFC 4271 §5.1.5 / §4.2.4, so a
    /// length mismatch indicates a malformed attribute and is
    /// treated as "absent" — the caller's `unwrap_or(0)` default
    /// applies).
    pub fn get_u32_be(&self, tag: AttrTag) -> Option<u32> {
        let a = self.inner.get(&tag.0)?;
        let b = a.value.as_slice().try_into().ok()?;
        Some(u32::from_be_bytes(b))
    }

    /// Read an 8-byte big-endian unsigned integer attribute in place
    /// — the 64-bit-width sibling of [`Self::get_u32_be`]. Used by
    /// the filter DSL's `babel.router_id` integer fast path: the
    /// 64-bit Babel Router-ID (RFC 8966 §4.6.8) lives in the
    /// `LrBabelRouterId` private path-attribute tag (8-byte
    /// big-endian). Reads the 8 bytes directly off the stored slice
    /// — no allocation.
    ///
    /// Returns `None` when the tag is absent or the value is not
    /// exactly 8 bytes long (a length mismatch indicates a
    /// malformed attribute and is treated as "absent" — the
    /// caller's `unwrap_or(0)` default applies; the corresponding
    /// `has_*` predicate reports physical presence for the
    /// `defined(babel.router_id)` distinction).
    pub fn get_u64_be(&self, tag: AttrTag) -> Option<u64> {
        let a = self.inner.get(&tag.0)?;
        let b = a.value.as_slice().try_into().ok()?;
        Some(u64::from_be_bytes(b))
    }

    /// Read a 1-byte unsigned integer attribute in place. Used by
    /// the filter DSL's `bgp.origin` fast path.
    /// Returns `None` when the tag is absent or the value is not
    /// exactly 1 byte long (the BGP wire format for ORIGIN is always
    /// 1 byte per RFC 4271 §4.2.1 — a longer value is malformed and
    /// read as absent rather than silently truncating to its first
    /// octet).
    pub fn get_u8(&self, tag: AttrTag) -> Option<u8> {
        let a = self.inner.get(&tag.0)?;
        let b: [u8; 1] = a.value.as_slice().try_into().ok()?;
        Some(b[0])
    }

    /// Remove one attribute. The copy-on-write contract matches
    /// [`Self::insert`].
    pub fn remove(&mut self, tag: AttrTag) -> Option<Attribute> {
        Arc::make_mut(&mut self.inner).remove(&tag.0)
    }

    pub fn iter(&self) -> impl Iterator<Item = &Attribute> {
        self.inner.values()
    }

    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    pub fn len(&self) -> usize {
        self.inner.len()
    }

    /// Report whether two sets share one bag. Interning merges equal
    /// sets onto one shared instance (see [`intern::AttrInternTable`]);
    /// this is the observation surface for that sharing — a test, an
    /// example or an embedder can tell a deduplicated table from a
    /// per-route bag without reaching into the type's storage.
    pub fn shares_storage_with(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.inner, &other.inner)
    }

    /// The shared bag behind the set. Interning (see
    /// [`intern::AttrInternTable`]) keys the table on the bag's content
    /// and hands one reference to every equal set; these two accessors
    /// are the plumbing between the set and the table. The intern
    /// table is `std`-only, and so are they.
    #[cfg(feature = "std")]
    pub(crate) fn bag(&self) -> &Arc<std::collections::BTreeMap<u8, Attribute>> {
        &self.inner
    }

    /// Wrap a shared bag — the intern table's return form.
    #[cfg(feature = "std")]
    pub(crate) fn from_bag(bag: Arc<std::collections::BTreeMap<u8, Attribute>>) -> Self {
        Self { inner: bag }
    }
}

#[cfg(feature = "std")]
pub mod intern;

#[cfg(test)]
mod tests {
    use super::*;

    fn origin(value: u8) -> Attribute {
        Attribute {
            tag: AttrTag(1),
            flags: 0x40,
            value: vec![value],
        }
    }

    #[test]
    fn get_u8_reads_only_an_exactly_one_byte_value() {
        let mut attrs = Attributes::new();
        attrs.insert(Attribute {
            tag: AttrTag(11),
            flags: 0x40,
            value: vec![2],
        });
        assert_eq!(attrs.get_u8(AttrTag(11)), Some(2));

        // A malformed longer value is absent, not silently
        // truncated to its first octet.
        attrs.insert(Attribute {
            tag: AttrTag(12),
            flags: 0x40,
            value: vec![1, 2],
        });
        assert_eq!(attrs.get_u8(AttrTag(12)), None);

        // An absent tag stays absent.
        assert_eq!(attrs.get_u8(AttrTag(13)), None);
    }

    #[test]
    fn a_clone_shares_the_bag_until_a_mutation_copies_it() {
        let mut attrs = Attributes::new();
        attrs.insert(origin(0));
        let twin = attrs.clone();
        // Read-only clones stay shared: one bag serves both holders.
        assert!(Arc::ptr_eq(&attrs.inner, &twin.inner));
        assert_eq!(attrs, twin);

        // Mutating one holder copies the bag, so the other keeps the
        // value it held — the same observable behaviour a deep clone
        // gives.
        attrs.insert(origin(1));
        assert!(!Arc::ptr_eq(&attrs.inner, &twin.inner));
        assert_eq!(twin.get_u8(AttrTag(1)), Some(0));
        assert_eq!(attrs.get_u8(AttrTag(1)), Some(1));
        assert_ne!(attrs, twin);
    }

    #[test]
    fn a_unique_set_mutates_in_place() {
        let mut attrs = Attributes::new();
        attrs.insert(origin(0));
        let before = Arc::as_ptr(&attrs.inner) as usize;
        // No clone exists, so insert neither copies nor reallocates
        // the bag — the Arc header address is stable.
        attrs.insert(Attribute {
            tag: AttrTag(2),
            flags: 0x40,
            value: vec![7, 7, 0, 0],
        });
        let after = Arc::as_ptr(&attrs.inner) as usize;
        assert_eq!(before, after);
        assert_eq!(attrs.len(), 2);
        assert_eq!(attrs.get_u32_be(AttrTag(2)), Some(0x0707_0000));
    }

    #[test]
    fn removal_follows_the_same_copy_on_write_contract() {
        let mut attrs = Attributes::new();
        attrs.insert(origin(0));
        let twin = attrs.clone();
        assert_eq!(attrs.remove(AttrTag(1)).map(|a| a.value), Some(vec![0]));
        assert!(attrs.is_empty());
        // The twin kept its entry: the remove copied before touching
        // the shared map.
        assert_eq!(twin.get_u8(AttrTag(1)), Some(0));
    }
}
