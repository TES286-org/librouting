//! Tagged-attribute container used by path-attribute-style protocols (BGP)
//! and as a generic "extra metadata" carrier for OSPF/Babel.

#[cfg(not(feature = "std"))]
extern crate alloc;
#[cfg(not(feature = "std"))]
use alloc::sync::Arc;
#[cfg(not(feature = "std"))]
use alloc::vec::Vec;
#[cfg(feature = "std")]
use std::sync::Arc;

use core::fmt;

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
///
/// This is the owned, by-value form - the input an [`Attributes::insert`]
/// takes and the output an [`Attributes::remove`] hands back. A stored
/// attribute is read through the borrowing [`AttributeView`] instead,
/// which carries the value as a slice of the bag's buffer rather than
/// its own allocation.
#[derive(Debug, Clone, PartialEq, Eq)]
pub struct Attribute {
    pub tag: AttrTag,
    pub flags: u8,
    pub value: Vec<u8>,
}

/// One stored attribute as a borrow of the bag that holds it: the value is
/// a slice of the bag's buffer, so reading an attribute never allocates.
///
/// [`AttributeView::to_owned_attribute`] rebuilds the by-value form when a
/// caller needs to keep or reinsert the content.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AttributeView<'a> {
    pub tag: AttrTag,
    pub flags: u8,
    pub value: &'a [u8],
}

impl AttributeView<'_> {
    /// The by-value form of this attribute: the value is copied out of the
    /// bag into its own `Vec`.
    pub fn to_owned_attribute(&self) -> Attribute {
        Attribute {
            tag: self.tag,
            flags: self.flags,
            value: self.value.to_vec(),
        }
    }
}

impl From<AttributeView<'_>> for Attribute {
    fn from(v: AttributeView<'_>) -> Self {
        v.to_owned_attribute()
    }
}

/// One encoded entry of the bag: `flags`, `tag`, then the value length as a
/// little-endian `u32`, then the value bytes. Six octets of overhead per
/// attribute.
const ENTRY_HEADER: usize = 6;

/// One entry of the bag's encoding, decoded in place: the header fields,
/// the value as a slice of the buffer, and the offset the next entry
/// starts at. `None` past the buffer's end - including at a truncated
/// header or a length that runs past the end, so no caller-supplied
/// or fuzzed buffer can make the walk panic.
struct Entry<'a> {
    flags: u8,
    tag: u8,
    value: &'a [u8],
    /// The offset just past this entry - where the next one starts.
    next: usize,
}

/// Decode the entry that starts at `pos`.
fn entry_at(buf: &[u8], pos: usize) -> Option<Entry<'_>> {
    let header_end = pos.checked_add(ENTRY_HEADER)?;
    if header_end > buf.len() {
        return None;
    }
    let flags = buf[pos];
    let tag = buf[pos + 1];
    let len_bytes: [u8; 4] = buf[pos + 2..header_end].try_into().ok()?;
    let len = u32::from_le_bytes(len_bytes) as usize;
    let value_end = header_end.checked_add(len)?;
    if value_end > buf.len() {
        return None;
    }
    Some(Entry {
        flags,
        tag,
        value: &buf[header_end..value_end],
        next: value_end,
    })
}

/// The encoded bytes of one attribute, as an iterator the splice-based
/// insert can write straight into the bag's buffer.
fn entry_bytes(a: &Attribute) -> impl Iterator<Item = u8> + '_ {
    // A single attribute value longer than the 32-bit length field cannot
    // occur from any wire that feeds this container (RFC 8654 caps a
    // whole UPDATE at 65535 octets); the assert keeps a fabricated
    // oversized one from encoding a corrupt entry instead.
    assert!(a.value.len() <= u32::MAX as usize);
    let len = a.value.len() as u32;
    core::iter::once(a.flags)
        .chain(core::iter::once(a.tag.0))
        .chain(len.to_le_bytes())
        .chain(a.value.iter().copied())
}

/// Ordered attribute set keyed by tag.
///
/// The set is one contiguous, tag-sorted buffer behind a reference-counted
/// pointer: each attribute is a six-octet header (`flags`, `tag`, value
/// length) followed by its value bytes, entries sorted by tag, tags
/// unique. Cloning a set copies one pointer instead of the bag, and the
/// buffer lives behind the `Arc` the interning table
/// ([`intern::AttrInternTable`]) shares across every equal set, so a
/// full table pays one allocation per *distinct* attribute set rather
/// than one per route.
///
/// The previous shape - a `BTreeMap` of `Attribute` structs, one heap
/// `Vec` per attribute value - paid one tree node plus six to eight
/// small allocations per set, roughly 700 bytes for the attributes a
/// typical Internet route carries. The contiguous bag pays one
/// allocation of the wire content plus six octets per attribute. The
/// bag is also what the hot paths read: an equality check is one slice
/// compare once the interning table has not already merged both sides
/// onto one pointer, the intern content hash is one pass over the
/// buffer instead of a pointer-chasing walk per attribute, and the
/// value reads (`get`, `get_u32_be`, ...) scan the handful of entries
/// inline rather than descending a tree per lookup.
///
/// Mutating an `Attributes` whose bag is shared with clones copies the
/// buffer first (copy-on-write via [`Arc::make_mut`]), which keeps the
/// value semantics of a deep clone: mutating a copy never changes the
/// original, and two sets compare equal exactly when their contents
/// do.
///
/// A set is thread-safe (`Send + Sync`) because the buffer it wraps is;
/// the count is the only interior state and `Arc` maintains it
/// atomically.
#[derive(Clone, Default, Eq)]
pub struct Attributes {
    inner: Arc<Vec<u8>>,
}

/// Two sets are equal when their contents are. The encoding is canonical
/// -- entries sorted by tag, tags unique, lengths fixed-width - so two
/// bags of equal content are the same byte sequence, and the comparison
/// is one pointer check followed by one slice compare. When an
/// interning table (see [`intern::AttrInternTable`]) has already merged
/// both sides onto one shared bag, the pointer check alone answers.
impl PartialEq for Attributes {
    fn eq(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.inner, &other.inner) || self.inner.as_slice() == other.inner.as_slice()
    }
}

/// The set as its tag-sorted entries - the same shape the previous
/// map-based debug print carried, minus the tree noise.
impl fmt::Debug for Attributes {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        f.debug_list().entries(self.iter()).finish()
    }
}

/// The bag's entry iterator: walks the buffer, decoding one
/// [`AttributeView`] per entry. Never allocates.
#[derive(Clone)]
pub struct Iter<'a> {
    buf: &'a [u8],
    pos: usize,
}

impl<'a> Iterator for Iter<'a> {
    type Item = AttributeView<'a>;

    fn next(&mut self) -> Option<AttributeView<'a>> {
        let e = entry_at(self.buf, self.pos)?;
        self.pos = e.next;
        Some(AttributeView {
            tag: AttrTag(e.tag),
            flags: e.flags,
            value: e.value,
        })
    }
}

impl Attributes {
    pub fn new() -> Self {
        Self::default()
    }

    /// Insert (or replace) one attribute. On a set whose bag is shared
    /// with clones this copies the buffer first (see the type docs); on
    /// a uniquely-owned set it splices the entry in place.
    pub fn insert(&mut self, a: Attribute) {
        let buf = Arc::make_mut(&mut self.inner);
        let tag = a.tag.0;
        let mut pos = 0;
        loop {
            match entry_at(buf, pos) {
                // Past the last entry: the new tag is the highest so
                // far, so the entry appends.
                None => {
                    buf.extend(entry_bytes(&a));
                    return;
                }
                // Same tag: the entry replaces the stored one.
                Some(e) if e.tag == tag => {
                    buf.splice(pos..e.next, entry_bytes(&a));
                    return;
                }
                // A higher tag follows: the entry inserts before it,
                // keeping the buffer tag-sorted.
                Some(e) if e.tag > tag => {
                    buf.splice(pos..pos, entry_bytes(&a));
                    return;
                }
                Some(e) => pos = e.next,
            }
        }
    }

    /// The attribute stored under `tag`, borrowed from the bag - no
    /// allocation, no copy of the value.
    pub fn get(&self, tag: AttrTag) -> Option<AttributeView<'_>> {
        let buf = self.inner.as_slice();
        let mut pos = 0;
        while let Some(e) = entry_at(buf, pos) {
            if e.tag == tag.0 {
                return Some(AttributeView {
                    tag: AttrTag(e.tag),
                    flags: e.flags,
                    value: e.value,
                });
            }
            // Entries are tag-sorted; a later tag means the tag is
            // absent.
            if e.tag > tag.0 {
                return None;
            }
            pos = e.next;
        }
        None
    }

    /// Read a 4-byte big-endian unsigned integer attribute in place
    /// -- no `Vec<u8>` clone, no allocation. Used by the filter DSL's
    /// integer fast paths (LOCAL_PREF / MED): this method reads the 4
    /// bytes directly off the bag's buffer instead of cloning a
    /// `Vec<u8>` per attribute read on the hot path.
    ///
    /// Returns `None` when the tag is absent or the value is not
    /// exactly 4 bytes long (the BGP wire format for LOCAL_PREF and
    /// MED is always 4 bytes per RFC 4271 section 5.1.5 / section 4.2.4, so a
    /// length mismatch indicates a malformed attribute and is
    /// treated as "absent" - the caller's `unwrap_or(0)` default
    /// applies).
    pub fn get_u32_be(&self, tag: AttrTag) -> Option<u32> {
        let b: [u8; 4] = self.get(tag)?.value.try_into().ok()?;
        Some(u32::from_be_bytes(b))
    }

    /// Read an 8-byte big-endian unsigned integer attribute in place
    /// -- the 64-bit-width sibling of [`Self::get_u32_be`]. Used by
    /// the filter DSL's `babel.router_id` integer fast path: the
    /// 64-bit Babel Router-ID (RFC 8966 section 4.6.8) lives in the
    /// `LrBabelRouterId` private path-attribute tag (8-byte
    /// big-endian). Reads the 8 bytes directly off the bag's buffer
    /// -- no allocation.
    ///
    /// Returns `None` when the tag is absent or the value is not
    /// exactly 8 bytes long (a length mismatch indicates a
    /// malformed attribute and is treated as absent - the caller's
    /// `unwrap_or(0)` default applies; the corresponding
    /// `has_*` predicate reports physical presence for the
    /// `defined(babel.router_id)` distinction).
    pub fn get_u64_be(&self, tag: AttrTag) -> Option<u64> {
        let b: [u8; 8] = self.get(tag)?.value.try_into().ok()?;
        Some(u64::from_be_bytes(b))
    }

    /// Read a 1-byte unsigned integer attribute in place. Used by
    /// the filter DSL's `bgp.origin` fast path.
    /// Returns `None` when the tag is absent or the value is not
    /// exactly 1 byte long (the BGP wire format for ORIGIN is always
    /// 1 byte per RFC 4271 section 4.2.1 - a longer value is malformed and
    /// read as absent rather than silently truncating to its first
    /// octet).
    pub fn get_u8(&self, tag: AttrTag) -> Option<u8> {
        let b: [u8; 1] = self.get(tag)?.value.try_into().ok()?;
        Some(b[0])
    }

    /// Remove one attribute, returning its by-value form. The
    /// copy-on-write contract matches [`Self::insert`].
    pub fn remove(&mut self, tag: AttrTag) -> Option<Attribute> {
        let buf = Arc::make_mut(&mut self.inner);
        let mut pos = 0;
        while let Some(e) = entry_at(buf, pos) {
            if e.tag == tag.0 {
                let owned = Attribute {
                    tag,
                    flags: e.flags,
                    value: e.value.to_vec(),
                };
                buf.drain(pos..e.next);
                return Some(owned);
            }
            if e.tag > tag.0 {
                return None;
            }
            pos = e.next;
        }
        None
    }

    /// The stored attributes in tag order, each borrowed from the bag.
    pub fn iter(&self) -> Iter<'_> {
        Iter {
            buf: self.inner.as_slice(),
            pos: 0,
        }
    }

    pub fn is_empty(&self) -> bool {
        self.inner.is_empty()
    }

    /// The number of stored attributes. Walks the entries - a handful
    /// per set - rather than keeping a count header the buffer's other
    /// readers would have to step over.
    pub fn len(&self) -> usize {
        let mut n = 0;
        let mut pos = 0;
        while let Some(e) = entry_at(&self.inner, pos) {
            n += 1;
            pos = e.next;
        }
        n
    }

    /// Report whether two sets share one bag. Interning merges equal
    /// sets onto one shared instance (see [`intern::AttrInternTable`]);
    /// this is the observation surface for that sharing - a test, an
    /// example or an embedder can tell a deduplicated table from a
    /// per-route bag without reaching into the type's storage.
    pub fn shares_storage_with(&self, other: &Self) -> bool {
        Arc::ptr_eq(&self.inner, &other.inner)
    }

    /// The shared bag behind the set. Interning (see
    /// [`intern::AttrInternTable`]) keys the table on the bag's content
    /// and hands one reference to every equal set; these accessors
    /// are the plumbing between the set and the table. The intern
    /// table is `std`-only, and so are they.
    #[cfg(feature = "std")]
    pub(crate) fn bag(&self) -> &Arc<Vec<u8>> {
        &self.inner
    }

    /// The shared bag behind the set, mutably - the intern table's
    /// exact-size pass on the canonical instance. Copy-on-write
    /// applies: a bag shared with clones is copied, so the mutation
    /// cannot reach them.
    #[cfg(feature = "std")]
    pub(crate) fn bag_mut(&mut self) -> &mut Arc<Vec<u8>> {
        &mut self.inner
    }

    /// Wrap a shared bag - the intern table's return form.
    #[cfg(feature = "std")]
    pub(crate) fn from_bag(bag: Arc<Vec<u8>>) -> Self {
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
        // value it held - the same observable behaviour a deep clone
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
        // the bag - the Arc header address is stable.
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
        // the shared bag.
        assert_eq!(twin.get_u8(AttrTag(1)), Some(0));
    }

    /// The bag's insert keeps every observable map semantic: same-tag
    /// replaces, iteration is tag-sorted, and a re-insert after removal
    /// keeps the sorted order - the properties the contiguous encoding
    /// exists to preserve.
    #[test]
    fn insert_replace_and_iter_walk_the_map_semantics() {
        let mut attrs = Attributes::new();
        // Insert out of tag order.
        attrs.insert(Attribute {
            tag: AttrTag(4),
            flags: 0x40,
            value: vec![4, 4],
        });
        attrs.insert(origin(1));
        attrs.insert(Attribute {
            tag: AttrTag(2),
            flags: 0x40,
            value: vec![2],
        });
        // Iteration is tag order.
        let tags: Vec<u8> = attrs.iter().map(|a| a.tag.0).collect();
        assert_eq!(tags, vec![1, 2, 4]);
        // Same-tag insert replaces the stored entry, in place in the
        // sorted position.
        attrs.insert(Attribute {
            tag: AttrTag(2),
            flags: 0x80,
            value: vec![9],
        });
        let two = attrs.get(AttrTag(2)).unwrap();
        assert_eq!((two.flags, two.value), (0x80, &[9][..]));
        assert_eq!(attrs.len(), 3);
        // Removal of a middle entry leaves the rest walkable and
        // sorted.
        let removed = attrs.remove(AttrTag(2)).unwrap();
        assert_eq!((removed.flags, removed.value), (0x80, vec![9]));
        let tags: Vec<u8> = attrs.iter().map(|a| a.tag.0).collect();
        assert_eq!(tags, vec![1, 4]);
        // A removed tag answers `get` with None; re-inserting puts it
        // back in sorted position.
        assert!(attrs.get(AttrTag(2)).is_none());
        attrs.insert(Attribute {
            tag: AttrTag(2),
            flags: 0x40,
            value: vec![0],
        });
        let tags: Vec<u8> = attrs.iter().map(|a| a.tag.0).collect();
        assert_eq!(tags, vec![1, 2, 4]);
    }

    /// Two sets built in different insertion orders but carrying the
    /// same content are equal and encode identically - the canonical
    /// encoding the interning table and the equality both rely on.
    #[test]
    fn insertion_order_never_reaches_the_encoding() {
        let mut a = Attributes::new();
        a.insert(Attribute {
            tag: AttrTag(1),
            flags: 0x40,
            value: vec![1],
        });
        a.insert(Attribute {
            tag: AttrTag(5),
            flags: 0x40,
            value: vec![5, 5, 5, 5],
        });
        let mut b = Attributes::new();
        b.insert(Attribute {
            tag: AttrTag(5),
            flags: 0x40,
            value: vec![5, 5, 5, 5],
        });
        b.insert(Attribute {
            tag: AttrTag(1),
            flags: 0x40,
            value: vec![1],
        });
        assert_eq!(a, b);
        assert!(!a.shares_storage_with(&b));
        assert_eq!(a.inner, b.inner);
    }

    /// The view borrows the bag: reading never copies, and the owned
    /// rebuild carries the same content back.
    #[test]
    fn views_borrow_and_rebuild_without_losing_content() {
        let mut attrs = Attributes::new();
        attrs.insert(Attribute {
            tag: AttrTag(9),
            flags: 0xc0,
            value: vec![1, 2, 3, 4, 5],
        });
        let view = attrs.get(AttrTag(9)).unwrap();
        assert_eq!(view.tag, AttrTag(9));
        assert_eq!(view.flags, 0xc0);
        assert_eq!(view.value, &[1, 2, 3, 4, 5][..]);
        let rebuilt = view.to_owned_attribute();
        assert_eq!(rebuilt.tag, AttrTag(9));
        assert_eq!(rebuilt.flags, 0xc0);
        assert_eq!(rebuilt.value, vec![1, 2, 3, 4, 5]);
        assert_eq!(Attribute::from(view), rebuilt);
    }

    /// A value length at the extremes - the fixed-width length field
    /// holds the maximum BGP attribute size and an empty one.
    #[test]
    fn long_and_empty_values_round_trip() {
        let mut attrs = Attributes::new();
        let long = vec![7u8; 2048];
        attrs.insert(Attribute {
            tag: AttrTag(3),
            flags: 0x40,
            value: long.clone(),
        });
        attrs.insert(Attribute {
            tag: AttrTag(4),
            flags: 0x40,
            value: vec![],
        });
        assert_eq!(attrs.get(AttrTag(3)).unwrap().value, &long[..]);
        assert_eq!(attrs.get(AttrTag(4)).unwrap().value, &[][..]);
        assert_eq!(attrs.len(), 2);
    }
}
