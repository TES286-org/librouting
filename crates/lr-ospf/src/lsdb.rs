//! Link-state database (per area). Stores LSAs keyed by (type, ls_id, adv).

use core::fmt;
use std::collections::BTreeMap;

use crate::abr::{next_sequence, INITIAL_SEQUENCE_NUMBER, MAX_SEQUENCE_NUMBER};
use crate::lsa::{Lsa, LsaHeader, LsaKey};

/// RFC 2328 section 14: LSAs are refreshed before they reach MaxAge.
pub const MAX_AGE_SECS: u16 = 3_600;
/// RFC 2328 section 14.1: default self-originated LSA refresh interval.
pub const LS_REFRESH_TIME_SECS: u16 = 1_800;
/// RFC 2328 Appendix B: for any particular LSA, the minimum time that
/// must elapse between reception of new LSA instances during
/// flooding - "LSA instances received at higher frequencies are
/// discarded", the receive-side companion of `MinLSInterval` on the
/// origination side. The value the RFC sets is 1 second. The
/// receive gate itself lives in the exchange driver's
/// `on_ls_update` (section 13 step (5)(a)); this constant is the
/// window it throttles to.
pub const MIN_LS_ARRIVAL_MS: u64 = 1_000;

/// Whether an LSA sequence number is inside the usable space
/// `0x80000001..=0x7fffffff` (RFC 2328 section 12.1.2). `0x80000000` is
/// reserved and must never be used. Values in the low half of the
/// circular space (`0x00000000..=0x7ffffffe`) cannot be produced by
/// legitimate origination - LSAs are started at `0x80000001` and
/// flushed rather than wrapped past `0x7fffffff` - so they are treated
/// as malformed instead of being compared (an instance such as
/// `0x00000001` would otherwise compare "newer" than a stored
/// `0x80000001` and poison the watermark).
pub(crate) fn sequence_in_range(seq: u32) -> bool {
    seq >= INITIAL_SEQUENCE_NUMBER || seq == MAX_SEQUENCE_NUMBER
}

/// RFC 2328 section 13.1's tie-break magnitude: two instances whose
/// sequence numbers and checksums match but whose ages differ by
/// more than this are not duplicates - the younger one is the more
/// recent (Appendix A, MaxAgeDiff).
pub const MAX_AGE_DIFF_SECS: u16 = 15 * 60;

/// RFC 2328 section 13.1 - which of two instances of the same LSA is more
/// recent. `stored_age` is the stored instance's age at comparison
/// time (its header age plus whatever it has aged in the database
/// since install - see [`effective_age_secs`]), because section 13.1
/// compares the ages as they are now, not as they were at install.
///
/// The order is the RFC's own:
///
/// 1. the newer sequence number (the signed space of section 12.1.1).
/// 2. with equal sequence numbers, the **larger checksum** - the
///    checksum excludes the age field (section C.4), so instances that
///    differ only in age compare equal here and fall through to the
///    age rules, while instances that differ in content are ordered
///    by the checksum alone, whatever their ages.
/// 3. with equal sequence numbers and checksums, the instance that
///    is MaxAge when the other is not (the flush case).
/// 4. with equal sequence numbers and checksums and neither (or both)
///    MaxAge, the **younger** instance when the ages differ by more
///    than [`MAX_AGE_DIFF_SECS`] - the clock-skew rule, which keeps a
///    copy that only sat in the database from reaching MaxAge early
///    by age inflation.
/// 5. anything else is an identical duplicate.
///
/// Ages take part with the DoNotAge bit masked off (RFC 1793 section 2.2).
///
/// section 13.1's own note: the comparison serves both the receive-install
/// path and the Database Exchange procedure - the two call sites
/// share this function, or adjacency bring-up and steady-state
/// install would disagree about which instance wins.
pub(crate) fn compare_lsa_instances(
    incoming: &LsaHeader,
    stored: &LsaHeader,
    stored_age: u16,
) -> std::cmp::Ordering {
    use std::cmp::Ordering;
    match (incoming.ls_sequence_number as i32).cmp(&(stored.ls_sequence_number as i32)) {
        Ordering::Equal => {}
        other => return other,
    }
    match incoming.ls_checksum.cmp(&stored.ls_checksum) {
        Ordering::Equal => {}
        other => return other,
    }
    let incoming_age = incoming.age_seconds();
    let incoming_max = incoming_age >= MAX_AGE_SECS;
    let stored_max = stored_age >= MAX_AGE_SECS;
    match (incoming_max, stored_max) {
        (true, false) => return Ordering::Greater,
        (false, true) => return Ordering::Less,
        _ => {}
    }
    if incoming_age.abs_diff(stored_age) > MAX_AGE_DIFF_SECS {
        // The younger instance is the more recent.
        return stored_age.cmp(&incoming_age);
    }
    Ordering::Equal
}

/// The stored instance's age at `now_ms`: the header age plus the
/// time the instance has aged locally since install. A DoNotAge
/// instance does not age while held (RFC 1793 section 2.2), and the sum
/// saturates at MaxAge - an instance whose age crosses MaxAge
/// between two age-out passes reads as MaxAge, the value the age-out
/// path assigns it.
pub(crate) fn effective_age_secs(entry: &LsaEntry, now_ms: u64) -> u16 {
    if entry.lsa.header.do_not_age() {
        return entry.lsa.header.age_seconds();
    }
    let aged = u64::from(entry.lsa.header.age_seconds())
        .saturating_add(now_ms.saturating_sub(entry.installed_ms) / 1000);
    u16::try_from(aged.min(u64::from(MAX_AGE_SECS))).unwrap_or(MAX_AGE_SECS)
}

/// Outcome of installing one LSA instance (RFC 2328 section 13).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub enum InstallOutcome {
    /// No previous instance existed; the LSA was added.
    New,
    /// The instance was newer and replaced the previous one.
    Replaced,
    /// Duplicate or older instance; the database is unchanged.
    Ignored,
    /// A MaxAge instance purged the previous entry from the database.
    Purged,
}

impl InstallOutcome {
    /// Whether the install changed the database (and thus whether the LSA
    /// should be flooded onward and routes recomputed).
    pub fn changed(self) -> bool {
        !matches!(self, InstallOutcome::Ignored)
    }
}

/// An LSA entry in the LSDB. Carries the LSA itself + an installation age.
#[derive(Debug, Clone)]
pub struct LsaEntry {
    pub lsa: Lsa,
    /// Wallclock time at install, in milliseconds (caller-provided clock).
    pub installed_ms: u64,
}

/// One area's LSDB.
#[derive(Default)]
pub struct Lsdb {
    entries: BTreeMap<LsaKey, LsaEntry>,
    /// Sequence number watermark - used to detect newer instances.
    seq_watermark: BTreeMap<LsaKey, u32>,
    /// Monotonic content revision counter, bumped on every install or
    /// removal that changes the database. Reads of derived projections
    /// (the SRv6 database, the BGP-LS projection, ...) use it as a
    /// cheap invalidation token: instead of re-walking the LSDB on
    /// every SPF run, the caller caches the projection keyed by
    /// `(lsdb_pointer, version)` and recomputes only when the version
    /// moves. The counter is bumped exactly when
    /// [`InstallOutcome::changed`] is true for an [`install`](Self::install)
    /// and when [`remove`](Self::remove) returns `Some` - refresh
    /// re-writes and `Ignored` installs leave it untouched so a pure
    /// refresh tick (RFC 2328 section 14.1) does not invalidate caches built
    /// from the previous content.
    version: u64,
}

impl Lsdb {
    pub fn new() -> Self {
        Self::default()
    }

    pub fn len(&self) -> usize {
        self.entries.len()
    }

    pub fn is_empty(&self) -> bool {
        self.entries.is_empty()
    }

    /// Monotonic content revision counter - bumped on every
    /// [`install`](Self::install) or [`remove`](Self::remove) that
    /// changes the database. A caller that maintains a derived
    /// projection (for example the SRv6 database in
    /// [`crate::srv6db::Srv6Database::from_lsdb`]) reads it before and
    /// after the rebuild and reuses the cached projection whenever the
    /// value has not moved.
    ///
    /// The counter never wraps in practice: at the OSPF maximum LSA
    /// arrival rate of one content-changing install per millisecond it
    /// would take ~584 million years to overflow `u64`.
    pub fn version(&self) -> u64 {
        self.version
    }

    /// Install one LSA instance (RFC 2328 section 13): newer instances replace
    /// the stored copy, duplicates and older instances are ignored, and an
    /// instance aged to MaxAge purges the LSA from the database.
    ///
    /// The [`version`](Self::version) counter is bumped exactly when the
    /// install changes the database ([`InstallOutcome::changed`] is
    /// true). `Ignored` installs leave the counter - and every cache
    /// keyed on it - untouched.
    pub fn install(&mut self, lsa: Lsa, now_ms: u64) -> InstallOutcome {
        let key = lsa.key();
        // Reject out-of-range sequence numbers (the reserved 0x80000000
        // and the unreachable wrap region) outright - never compared,
        // so a malformed instance cannot be treated as newer than a
        // valid one or poison the watermark (section 12.1.2).
        if !sequence_in_range(lsa.header.ls_sequence_number) {
            return InstallOutcome::Ignored;
        }
        // RFC 2328 section 13 steps (5)/(7)/(8) with section 13.1's comparison
        // in between (see [`compare_lsa_instances`] for the full rule order -
        // sequence number, then checksum, then MaxAge, then the MaxAgeDiff
        // tie-break): only an instance MORE RECENT than the stored copy may
        // replace it, and the MaxAge flush rides the same comparison. A MaxAge
        // instance whose sequence number is not newer than the stored copy is
        // section 13 step (8)'s "database copy is more recent" case - the
        // router discards it (and sends the database copy back, the caller's
        // exchange layer) - so a stale or forged MaxAge flush (e.g. a replayed
        // early 0x80000001 instance) can no longer wash a newer live LSA out of
        // the LSDB. With no stored copy, step (5)'s "no database copy" arm
        // installs any in-range instance; a MaxAge instance with no stored copy
        // is step (4)'s ack-and-discard case, observable here as `Ignored`.
        let more_recent = match self.entries.get(&key) {
            None => true,
            Some(entry) => {
                let stored_age = effective_age_secs(entry, now_ms);
                compare_lsa_instances(&lsa.header, &entry.lsa.header, stored_age)
                    == std::cmp::Ordering::Greater
            }
        };
        if !more_recent {
            return InstallOutcome::Ignored;
        }
        if lsa.header.age_seconds() >= MAX_AGE_SECS {
            // section 13 step (5)(d) with a more-recent MaxAge instance: the
            // aged-out LSA is flushed (and its watermark removed so
            // re-origination may restart at the initial sequence
            // number).
            if self.entries.remove(&key).is_some() {
                self.seq_watermark.remove(&key);
                self.version = self.version.wrapping_add(1);
                return InstallOutcome::Purged;
            }
            // section 13 step (4): MaxAge with no stored instance and no
            // Exchange/Loading neighbours - nothing to flush.
            return InstallOutcome::Ignored;
        }
        self.seq_watermark
            .insert(key, lsa.header.ls_sequence_number);
        let outcome = if self.entries.contains_key(&key) {
            InstallOutcome::Replaced
        } else {
            InstallOutcome::New
        };
        self.entries.insert(
            key,
            LsaEntry {
                lsa,
                installed_ms: now_ms,
            },
        );
        self.version = self.version.wrapping_add(1);
        outcome
    }

    /// Remove one LSA. Bumps [`version`](Self::version) when an entry
    /// was actually removed (the `Some` arm).
    pub fn remove(&mut self, key: &LsaKey) -> Option<LsaEntry> {
        self.seq_watermark.remove(key);
        if let Some(entry) = self.entries.remove(key) {
            self.version = self.version.wrapping_add(1);
            Some(entry)
        } else {
            None
        }
    }

    pub fn get(&self, key: &LsaKey) -> Option<&LsaEntry> {
        self.entries.get(key)
    }

    pub fn iter(&self) -> impl Iterator<Item = (&LsaKey, &LsaEntry)> {
        self.entries.iter()
    }

    /// Return self-originated LSAs due for RFC 2328 section 14.1 refresh.
    ///
    /// Each returned LSA has its sequence number incremented, age reset to
    /// zero, and checksum cleared for the egress encoder to recompute. The
    /// refreshed instance replaces the installed copy atomically.
    ///
    /// LSAs carrying the DoNotAge bit are never due: RFC 1793 section 2.2 -
    /// such LSAs "are not aged while they are held in the link state
    /// database, which means that they do not have to be refreshed".
    ///
    /// The [`version`](Self::version) counter is **not** bumped: a refresh
    /// rewrites the same LSA body under a new sequence number and reset
    /// age, so derived projections that depend only on the body (the
    /// SRv6 database, the BGP-LS projection, ...) stay valid. Caches
    /// keyed on `version` therefore survive a refresh tick.
    pub fn refresh_due(&mut self, advertising_router: u32, now_ms: u64) -> Vec<Lsa> {
        let due: Vec<LsaKey> = self
            .entries
            .iter()
            .filter(|(_, entry)| {
                !entry.lsa.header.do_not_age()
                    && entry.lsa.header.advertising_router == advertising_router
                    && now_ms.saturating_sub(entry.installed_ms)
                        + u64::from(entry.lsa.header.age_seconds()) * 1_000
                        >= u64::from(LS_REFRESH_TIME_SECS) * 1_000
            })
            .map(|(key, _)| *key)
            .collect();
        let mut refreshed = Vec::with_capacity(due.len());
        for key in due {
            let Some(entry) = self.entries.get(&key) else {
                continue;
            };
            let mut lsa = entry.lsa.clone();
            let Some(sequence) = next_sequence(Some(lsa.header.ls_sequence_number)) else {
                // section 14.1: the advance refuses to leave the usable
                // space (section 12.1.2) - at MAX_SEQUENCE_NUMBER and at the
                // 0xffffffff wrap edge the successor falls in the
                // wrap region the in-range gate rejects. Either way
                // the LSA skips this refresh round and leaves via the
                // age-out flush path instead (aged to MaxAge and
                // flooded).
                continue;
            };
            lsa.header.ls_sequence_number = sequence;
            lsa.header.ls_age = 0;
            // Length + section C.4 checksum cover the new instance.
            lsa.finalize();
            self.seq_watermark.insert(key, sequence);
            self.entries.insert(
                key,
                LsaEntry {
                    lsa: lsa.clone(),
                    installed_ms: now_ms,
                },
            );
            refreshed.push(lsa);
        }
        refreshed
    }

    /// Aging - LSAs whose age exceeds MAX_AGE (3600s) are removed.
    ///
    /// RFC 2328 section 14: "the router must attempt to flush the LSA from
    /// the routing domain. This is done simply by reflooding the
    /// MaxAge LSA just as if it was a newly originated LSA". The
    /// returned instances carry `LS age = MaxAge` with the sequence
    /// number and checksum left alone (section 14.1 - the Fletcher checksum
    /// excludes the age field, section C.4, so rewriting it is wire-legal);
    /// the caller floods them through the normal path, which also
    /// places each on the neighbours' retransmission lists (section 13.3).
    /// Discarding them instead lets a late retransmission from a
    /// neighbour re-introduce the expired instance as if it were new.
    ///
    /// Bumps [`version`](Self::version) once for every LSA actually
    /// removed (the body of the LSDB shrinks, so every projection that
    /// depends on its contents is invalidated).
    ///
    /// LSAs carrying the DoNotAge bit are never aged out locally
    /// (RFC 1793 section 2.2: they "are not aged while they are held in the
    /// link state database"). A DoNotAge LSA still leaves through a
    /// received MaxAge instance - `DoNotAge+MaxAge` and `MaxAge`
    /// purge at [`install`](Self::install).
    pub fn age_out(&mut self, now_ms: u64) -> Vec<Lsa> {
        const MAX_AGE: u64 = MAX_AGE_SECS as u64 * 1000;
        let mut removed = Vec::new();
        let keys: Vec<LsaKey> = self
            .entries
            .iter()
            .filter(|(_, e)| {
                !e.lsa.header.do_not_age() && {
                    let age = u64::from(e.lsa.header.age_seconds()) * 1000;
                    now_ms.saturating_sub(e.installed_ms) + age >= MAX_AGE
                }
            })
            .map(|(k, _)| *k)
            .collect();
        for k in keys {
            if let Some(mut e) = self.entries.remove(&k) {
                self.seq_watermark.remove(&k);
                self.version = self.version.wrapping_add(1);
                e.lsa.header.ls_age = MAX_AGE_SECS;
                removed.push(e.lsa);
            }
        }
        removed
    }

    /// Get the headers of all installed LSAs (used in DB-Description exchange).
    pub fn headers(&self) -> Vec<LsaHeader> {
        self.entries.values().map(|e| e.lsa.header).collect()
    }
}

impl fmt::Display for Lsdb {
    fn fmt(&self, f: &mut fmt::Formatter<'_>) -> fmt::Result {
        write!(f, "Lsdb({} entries)", self.entries.len())
    }
}

#[cfg(test)]
mod tests {
    use super::*;

    fn make_lsa(ls_id: u32, adv: u32, seq: u32) -> Lsa {
        Lsa {
            header: LsaHeader {
                ls_age: 0,
                options: 0,
                ls_type: 1,
                link_state_id: ls_id,
                advertising_router: adv,
                ls_sequence_number: seq,
                ls_checksum: 0,
                length: LsaHeader::LEN as u16,
            },
            body: Vec::new(),
        }
    }

    #[test]
    fn install_and_lookup() {
        let mut db = Lsdb::new();
        let lsa = make_lsa(1, 0x01020304, 0x80000001);
        assert_eq!(db.install(lsa.clone(), 0), InstallOutcome::New);
        assert_eq!(db.len(), 1);
        let e = db.get(&lsa.key()).unwrap();
        assert_eq!(e.lsa.header.ls_sequence_number, 0x80000001);
    }

    #[test]
    fn older_ignored() {
        let mut db = Lsdb::new();
        let l1 = make_lsa(1, 2, 0x80000005);
        let l2 = make_lsa(1, 2, 0x80000003);
        assert_eq!(db.install(l1, 0), InstallOutcome::New);
        assert_eq!(db.install(l2, 1), InstallOutcome::Ignored); // older
        assert_eq!(db.len(), 1);
        let e = db.get(&make_lsa(1, 2, 0).key()).unwrap();
        assert_eq!(e.lsa.header.ls_sequence_number, 0x80000005);
    }

    #[test]
    fn newer_replaces() {
        let mut db = Lsdb::new();
        assert_eq!(
            db.install(make_lsa(1, 2, 0x80000001), 0),
            InstallOutcome::New
        );
        assert_eq!(
            db.install(make_lsa(1, 2, 0x80000002), 5),
            InstallOutcome::Replaced
        );
        let e = db.get(&make_lsa(1, 2, 0).key()).unwrap();
        assert_eq!(e.installed_ms, 5);
        assert_eq!(e.lsa.header.ls_sequence_number, 0x80000002);
    }

    #[test]
    fn max_age_instance_purges() {
        let mut db = Lsdb::new();
        assert_eq!(
            db.install(make_lsa(1, 2, 0x80000001), 0),
            InstallOutcome::New
        );
        let mut flush = make_lsa(1, 2, 0x80000002);
        flush.header.ls_age = MAX_AGE_SECS;
        assert_eq!(db.install(flush, 10), InstallOutcome::Purged);
        assert!(db.is_empty());
        // A second MaxAge instance for the purged LSA is a no-op.
        let mut again = make_lsa(1, 2, 0x80000003);
        again.header.ls_age = MAX_AGE_SECS;
        assert_eq!(db.install(again, 11), InstallOutcome::Ignored);
    }

    /// RFC 2328 section 13 step (8): a MaxAge instance that is NOT more
    /// recent than the stored copy is discarded; it must not flush the
    /// newer live LSA out of the LSDB. A replayed or forged flush with
    /// an old sequence number (e.g. a 0x80000001 instance against a
    /// stored 0x80000005) must not wash the live entry away before any
    /// sequence comparison runs.
    #[test]
    fn stale_max_age_instance_does_not_purge() {
        let mut db = Lsdb::new();
        assert_eq!(
            db.install(make_lsa(1, 2, 0x80000005), 0),
            InstallOutcome::New
        );
        // An older MaxAge instance: not more recent -> section 13 step (8).
        let mut stale_flush = make_lsa(1, 2, 0x80000001);
        stale_flush.header.ls_age = MAX_AGE_SECS;
        assert_eq!(db.install(stale_flush, 5), InstallOutcome::Ignored);
        assert_eq!(db.len(), 1, "the live instance must survive");
        let e = db.get(&make_lsa(1, 2, 0).key()).unwrap();
        assert_eq!(e.lsa.header.ls_sequence_number, 0x80000005);
        // section 13.1: an equal-sequence MaxAge instance IS the more recent
        // one - the MaxAge tiebreaker makes it a genuine flush.
        let mut tiebreak_flush = make_lsa(1, 2, 0x80000005);
        tiebreak_flush.header.ls_age = MAX_AGE_SECS;
        assert_eq!(db.install(tiebreak_flush, 6), InstallOutcome::Purged);
        assert!(db.is_empty());
    }

    /// An out-of-range sequence number must not reach the MaxAge flush
    /// either - the malformed-instance rejection (section 12.1.2
    /// hardening) runs before every comparison.
    #[test]
    fn max_age_with_out_of_range_sequence_is_ignored() {
        let mut db = Lsdb::new();
        assert_eq!(
            db.install(make_lsa(1, 2, 0x80000002), 0),
            InstallOutcome::New
        );
        let mut forged = make_lsa(1, 2, 0x00000001);
        forged.header.ls_age = MAX_AGE_SECS;
        assert_eq!(db.install(forged, 5), InstallOutcome::Ignored);
        assert_eq!(db.len(), 1, "out-of-range flush must not purge");
    }

    #[test]
    fn re_origination_after_flush_starts_at_initial_sequence() {
        let mut db = Lsdb::new();
        assert_eq!(
            db.install(make_lsa(1, 2, 0x80000009), 0),
            InstallOutcome::New
        );
        let mut flush = make_lsa(1, 2, 0x8000000a);
        flush.header.ls_age = MAX_AGE_SECS;
        assert_eq!(db.install(flush, 10), InstallOutcome::Purged);
        // The watermark was cleared with the entry, so a fresh instance at
        // the initial sequence number is accepted again.
        assert_eq!(
            db.install(make_lsa(1, 2, 0x80000001), 12),
            InstallOutcome::New
        );
    }

    #[test]
    fn refresh_due_reoriginates_self_lsa() {
        let mut db = Lsdb::new();
        let lsa = make_lsa(1, 2, 0x80000001);
        db.install(lsa, 0);
        assert!(db.refresh_due(2, 1_799_999).is_empty());
        let refreshed = db.refresh_due(2, 1_800_000);
        assert_eq!(refreshed.len(), 1);
        assert_eq!(refreshed[0].header.ls_age, 0);
        assert_eq!(refreshed[0].header.ls_sequence_number, 0x80000002);
        let entry = db.get(&refreshed[0].key()).unwrap();
        assert_eq!(entry.installed_ms, 1_800_000);
    }

    #[test]
    fn refresh_skips_non_self_lsa() {
        let mut db = Lsdb::new();
        db.install(make_lsa(1, 2, 0x80000001), 0);
        assert!(db.refresh_due(3, 1_800_000).is_empty());
    }

    #[test]
    fn age_out_max_age() {
        let mut db = Lsdb::new();
        // Installed at age 0; after 3600 s of wallclock it ages out.
        // (Instances that *arrive* at MaxAge are purged at install time -
        // see `max_age_instance_purges`.)
        db.install(make_lsa(1, 2, 0x80000001), 0);
        assert_eq!(db.len(), 1);
        assert!(db.age_out(3_599_999).is_empty());
        let removed = db.age_out(3_600_000);
        assert_eq!(removed.len(), 1);
        assert!(db.is_empty());
        // RFC 2328 section 14: the removed instance leaves as the MaxAge
        // flush - age rewritten to MaxAge, sequence number and
        // checksum left alone (section 14.1) so a neighbour compares it as
        // the genuine successor of its stored copy.
        assert_eq!(removed[0].header.ls_age, MAX_AGE_SECS);
        assert_eq!(removed[0].header.ls_sequence_number, 0x80000001);
        assert_eq!(removed[0].header.ls_checksum, 0);
    }

    /// RFC 1793 section 2.2: an LSA whose LS age carries the DoNotAge
    /// bit is not aged while it is held in the link state database. It
    /// installs like any other instance and survives both the aging
    /// sweep and the refresh sweep, however much wallclock passes.
    /// Reading a DoNotAge instance as `ls_age >= MaxAge` would flush it
    /// at install (or age it out one tick later), so the database could
    /// never hold a DoNotAge LSA a flooding-reduction peer (RFC 4136)
    /// sent.
    #[test]
    fn do_not_age_lsa_installs_and_never_ages_out() {
        let mut db = Lsdb::new();
        let mut dna = make_lsa(1, 2, 0x80000001);
        dna.header.ls_age = LsaHeader::DO_NOT_AGE; // DoNotAge+0
        assert_eq!(db.install(dna.clone(), 0), InstallOutcome::New);
        // Far past MaxAge in wallclock - the sweep must not touch it.
        assert!(db.age_out(60 * 60 * 1000 * 8).is_empty());
        assert_eq!(db.len(), 1);
        // The refresh sweep must not touch it either (RFC 1793 section 2.2:
        // DoNotAge LSAs "do not have to be refreshed").
        assert!(db.refresh_due(2, 60 * 60 * 1000 * 8).is_empty());
        // A newer plain instance still replaces it.
        assert_eq!(
            db.install(make_lsa(1, 2, 0x80000002), 8),
            InstallOutcome::Replaced
        );
        let e = db.get(&dna.key()).unwrap();
        assert!(!e.lsa.header.do_not_age());
    }

    /// RFC 1793 section 2.2: `DoNotAge+MaxAge` is equivalent to `MaxAge` -
    /// a more-recent instance carrying both flushes the stored entry,
    /// and an equal-sequence instance wins the section 13.1 tiebreak.
    #[test]
    fn do_not_age_plus_max_age_instance_purges() {
        let mut db = Lsdb::new();
        assert_eq!(
            db.install(make_lsa(1, 2, 0x80000005), 0),
            InstallOutcome::New
        );
        let mut flush = make_lsa(1, 2, 0x80000006);
        flush.header.ls_age = LsaHeader::DO_NOT_AGE | MAX_AGE_SECS;
        assert_eq!(db.install(flush, 5), InstallOutcome::Purged);
        assert!(db.is_empty());
        // The equal-sequence tiebreak also recognises DoNotAge+MaxAge
        // (the ages compare with the bit masked off, section 2.2).
        assert_eq!(
            db.install(make_lsa(1, 2, 0x80000009), 6),
            InstallOutcome::New
        );
        let mut tiebreak = make_lsa(1, 2, 0x80000009);
        tiebreak.header.ls_age = LsaHeader::DO_NOT_AGE | MAX_AGE_SECS;
        assert_eq!(db.install(tiebreak, 7), InstallOutcome::Purged);
        assert!(db.is_empty());
    }

    /// RFC 1793 section 2.2: "Any LS age field not falling into these two
    /// ranges should be considered to be equal to MaxAge" - a plain
    /// age between MaxAge and DoNotAge (3601..0x7fff) is an invalid
    /// spelling that flushes like MaxAge rather than sitting in the
    /// database unageable.
    #[test]
    fn out_of_range_plain_age_is_treated_as_max_age() {
        let mut db = Lsdb::new();
        assert_eq!(
            db.install(make_lsa(1, 2, 0x80000001), 0),
            InstallOutcome::New
        );
        let mut invalid = make_lsa(1, 2, 0x80000002);
        invalid.header.ls_age = 4_000;
        assert_eq!(db.install(invalid, 5), InstallOutcome::Purged);
        assert!(db.is_empty());
    }

    /// The header accessors: `age_seconds` masks the DoNotAge bit and
    /// clamps out-of-range values to MaxAge; `do_not_age` reports the
    /// bit itself.
    #[test]
    fn lsa_header_age_accessors() {
        let mut h = LsaHeader {
            ls_age: 0,
            options: 0,
            ls_type: 1,
            link_state_id: 1,
            advertising_router: 2,
            ls_sequence_number: 0x8000_0001,
            ls_checksum: 0,
            length: LsaHeader::LEN as u16,
        };
        assert!(!h.do_not_age());
        assert_eq!(h.age_seconds(), 0);
        h.ls_age = 1_800;
        assert_eq!(h.age_seconds(), 1_800);
        h.ls_age = LsaHeader::DO_NOT_AGE | 1_800;
        assert!(h.do_not_age());
        assert_eq!(h.age_seconds(), 1_800, "the bit is masked off");
        h.ls_age = MAX_AGE_SECS;
        assert_eq!(h.age_seconds(), MAX_AGE_SECS);
        h.ls_age = LsaHeader::DO_NOT_AGE | MAX_AGE_SECS;
        assert_eq!(h.age_seconds(), MAX_AGE_SECS, "DoNotAge+MaxAge is MaxAge");
        h.ls_age = 4_000;
        assert_eq!(
            h.age_seconds(),
            MAX_AGE_SECS,
            "an out-of-range age reads as MaxAge"
        );
    }

    #[test]
    fn equal_sequence_larger_checksum_wins() {
        // RFC 2328 section 13.1 rule 2: with equal sequence numbers, the
        // instance with the larger checksum is more recent - the
        // checksum covers the body (section C.4 excludes the age), so this
        // is the "re-originated at the same sequence" case and the
        // content with the larger digest value supersedes, whatever
        // the ages.
        let mut smaller = make_lsa(1, 2, 0x80000001);
        smaller.header.ls_checksum = 0x0102;
        let mut larger = make_lsa(1, 2, 0x80000001);
        larger.header.ls_checksum = 0x0304;
        let mut db = Lsdb::new();
        db.install(smaller, 0);
        assert_eq!(db.install(larger, 10), InstallOutcome::Replaced);
        // The smaller one no longer washes the larger one out.
        let mut stale = make_lsa(1, 2, 0x80000001);
        stale.header.ls_checksum = 0x0102;
        assert_eq!(db.install(stale, 20), InstallOutcome::Ignored);
    }

    #[test]
    fn equal_sequence_and_checksum_younger_by_more_than_max_age_diff_wins() {
        // RFC 2328 section 13.1 rule 4: with equal sequence numbers and
        // checksums (the same content), a copy whose age differs from
        // the stored one by more than MaxAgeDiff (15 minutes) makes
        // the YOUNGER instance more recent - the clock-skew rule that
        // keeps a locally aged copy from reaching MaxAge early.
        let mut db = Lsdb::new();
        let first = make_lsa(1, 2, 0x80000001);
        db.install(first, 0);
        // The stored copy has aged 1000 s when the fresh duplicate
        // (age 0) arrives: 1000 > 900, so the fresh one installs and
        // the aging clock restarts.
        let fresh = make_lsa(1, 2, 0x80000001);
        assert_eq!(db.install(fresh, 1_000_000), InstallOutcome::Replaced);
        let entry = db.get(&make_lsa(1, 2, 0x80000001).key()).unwrap();
        assert_eq!(entry.installed_ms, 1_000_000);
    }

    #[test]
    fn equal_sequence_and_checksum_within_max_age_diff_is_a_duplicate() {
        // section 13.1 rule 5: the same content within MaxAgeDiff of the
        // stored age is an identical duplicate - it neither replaces
        // nor purges.
        let mut db = Lsdb::new();
        db.install(make_lsa(1, 2, 0x80000001), 0);
        // The stored copy has aged 500 s (< 900): the duplicate at
        // age 0 is not the more recent instance.
        assert_eq!(
            db.install(make_lsa(1, 2, 0x80000001), 500_000),
            InstallOutcome::Ignored
        );
    }

    #[test]
    fn a_max_age_flush_needs_the_stored_checksum() {
        // section 13.1's rule order puts the checksum ahead of the MaxAge
        // flush: a MaxAge instance at an equal sequence number but a
        // SMALLER checksum does not wash the live copy out, and the
        // same-checksum MaxAge instance does.
        let mut live = make_lsa(1, 2, 0x80000002);
        live.header.ls_checksum = 0x0304;
        let mut flush = make_lsa(1, 2, 0x80000002);
        flush.header.ls_age = MAX_AGE_SECS;
        flush.header.ls_checksum = 0x0102;
        let mut db = Lsdb::new();
        db.install(live, 0);
        // Smaller checksum: not more recent, no purge.
        assert_eq!(db.install(flush, 10), InstallOutcome::Ignored);
        let mut genuine = make_lsa(1, 2, 0x80000002);
        genuine.header.ls_age = MAX_AGE_SECS;
        genuine.header.ls_checksum = 0x0304;
        assert_eq!(db.install(genuine, 20), InstallOutcome::Purged);
    }

    #[test]
    fn out_of_range_sequence_rejected() {
        let mut db = Lsdb::new();
        assert_eq!(
            db.install(make_lsa(1, 2, 0x80000001), 0),
            InstallOutcome::New
        );
        // The reserved sequence number (RFC 2328 section 12.1.2) is rejected.
        assert_eq!(
            db.install(make_lsa(1, 2, 0x80000000), 5),
            InstallOutcome::Ignored
        );
        // An instance from the unreachable wrap region must not compare
        // "newer" than a stored 0x80000001 - it is rejected
        // outright so the watermark cannot be poisoned.
        assert_eq!(
            db.install(make_lsa(1, 2, 0x00000001), 6),
            InstallOutcome::Ignored
        );
        // The legitimate instance after the stored one still installs.
        assert_eq!(
            db.install(make_lsa(1, 2, 0x80000002), 7),
            InstallOutcome::Replaced
        );
    }

    #[test]
    fn max_sequence_number_is_accepted_but_not_refreshed() {
        let mut db = Lsdb::new();
        // 0x7fffffff is the legitimate maximum (RFC 2328 section 12.1.2).
        assert_eq!(
            db.install(make_lsa(1, 2, 0x7fffffff), 0),
            InstallOutcome::New
        );
        // Refreshing it would produce the reserved 0x80000000 - the
        // refresh is skipped instead (the LSA must be flushed, section 14.1).
        assert!(db.refresh_due(2, 1_800_000).is_empty());
    }

    #[test]
    fn version_starts_at_zero() {
        let db = Lsdb::new();
        assert_eq!(db.version(), 0);
    }

    #[test]
    fn version_bumps_on_install_replace_and_purge() {
        let mut db = Lsdb::new();
        assert_eq!(db.version(), 0);

        // New install bumps.
        assert_eq!(
            db.install(make_lsa(1, 2, 0x80000001), 0),
            InstallOutcome::New
        );
        assert_eq!(db.version(), 1);

        // Replacement bumps again.
        assert_eq!(
            db.install(make_lsa(1, 2, 0x80000002), 5),
            InstallOutcome::Replaced
        );
        assert_eq!(db.version(), 2);

        // MaxAge instance purges - bumps.
        let mut flush = make_lsa(1, 2, 0x80000003);
        flush.header.ls_age = MAX_AGE_SECS;
        assert_eq!(db.install(flush, 10), InstallOutcome::Purged);
        assert_eq!(db.version(), 3);
    }

    #[test]
    fn version_ignored_install_leaves_counter_untouched() {
        let mut db = Lsdb::new();
        assert_eq!(
            db.install(make_lsa(1, 2, 0x80000005), 0),
            InstallOutcome::New
        );
        assert_eq!(db.version(), 1);

        // Older instance - ignored, version does not move.
        assert_eq!(
            db.install(make_lsa(1, 2, 0x80000003), 1),
            InstallOutcome::Ignored
        );
        assert_eq!(db.version(), 1);

        // Reserved sequence number - ignored.
        assert_eq!(
            db.install(make_lsa(1, 2, 0x80000000), 2),
            InstallOutcome::Ignored
        );
        assert_eq!(db.version(), 1);

        // Out-of-range (wrap-region) sequence - ignored.
        assert_eq!(
            db.install(make_lsa(1, 2, 0x00000001), 3),
            InstallOutcome::Ignored
        );
        assert_eq!(db.version(), 1);

        // A MaxAge instance for a non-existent LSA is also ignored.
        let mut flush = make_lsa(7, 2, 0x80000002);
        flush.header.ls_age = MAX_AGE_SECS;
        assert_eq!(db.install(flush, 4), InstallOutcome::Ignored);
        assert_eq!(db.version(), 1);
    }

    #[test]
    fn version_remove_bumps_only_when_something_was_removed() {
        let mut db = Lsdb::new();
        let lsa = make_lsa(1, 2, 0x80000001);
        db.install(lsa.clone(), 0);
        assert_eq!(db.version(), 1);

        // Removing an unknown key leaves the counter untouched.
        let other_key = make_lsa(2, 2, 0x80000001).key();
        assert!(db.remove(&other_key).is_none());
        assert_eq!(db.version(), 1);

        // Removing a real entry bumps.
        assert!(db.remove(&lsa.key()).is_some());
        assert_eq!(db.version(), 2);
    }

    #[test]
    fn version_age_out_bumps_per_removed_lsa() {
        let mut db = Lsdb::new();
        db.install(make_lsa(1, 2, 0x80000001), 0);
        db.install(make_lsa(2, 2, 0x80000001), 0);
        db.install(make_lsa(3, 2, 0x80000001), 0);
        assert_eq!(db.version(), 3);

        // Before MaxAge - nothing removed, version untouched.
        assert!(db.age_out(3_599_999).is_empty());
        assert_eq!(db.version(), 3);

        // At MaxAge - every entry removed, version bumps per LSA.
        let removed = db.age_out(3_600_000);
        assert_eq!(removed.len(), 3);
        assert_eq!(db.version(), 6);
        assert!(db.is_empty());
    }

    #[test]
    fn version_refresh_does_not_bump() {
        let mut db = Lsdb::new();
        let lsa = make_lsa(1, 2, 0x80000001);
        db.install(lsa, 0);
        assert_eq!(db.version(), 1);

        // A refresh re-writes the same body under a new sequence
        // number - the SRv6 / BGP-LS projections that depend on the
        // body stay valid, so the version counter does not move.
        let refreshed = db.refresh_due(2, 1_800_000);
        assert_eq!(refreshed.len(), 1);
        assert_eq!(db.version(), 1);
    }
}
