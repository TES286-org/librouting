//! Best-path selection (RFC 4271 section 9.1.2 + RFC 5004 / RFC 7911 /
//! multipath
//! + RFC 8326 graceful shutdown).
//!
//! The BGP decision process is a deterministic 14-step comparison. The
//! implementation here mirrors the canonical order used by FRRouting, BIRD
//! and OpenBGPD, and is also parameterized via a [`BestPathConfig`] so an
//! operator can opt out of any step (e.g. `always_compare_med` to compare
//! MED across AS boundaries, which is *non-default* and a frequent knob).
//! Locally originated paths (network origination, aggregates,
//! redistribution copies) are preferred over learned ones right after
//! LOCAL_PREF - FRR's bestpath step 3; BIRD's architecture never lets a
//! locally originated route into the peer comparison, so the step only
//! exists in the FRR-shaped model lr implements.
//!
//! Two properties hold of the selection entry points:
//!
//! - **Stability.** A path that ties through every step never displaces
//!   the incumbent: [`BestPath::select`] replaces its winner only on a
//!   strict win, the ranking entry points insert before the first ranked
//!   path a candidate strictly beats, and ties keep input order. This is
//!   the incumbent rule FRR's `bgp_best_selection` and BIRD's
//!   `rte_recalculate` apply per arrival - the stability RFC 5004 asks
//!   for.
//! - **Tiebreaks, not arrival time.** A tie between comparable paths is
//!   broken by ORIGINATOR_ID / BGP Identifier (step 10), CLUSTER_LIST
//!   length (step 11) and the peer's transport address (step 12), so
//!   the outcome does not depend on which path happened to arrive
//!   first *among comparable paths*. Paths from different neighbor ASes
//!   are not MED-comparable (RFC 4271 section 9.1.2.2 (c)), so the pairwise
//!   comparator is deliberately not a total order across candidates -
//!   the latitude that RFC 3345 turns into oscillation under route
//!   reflection, and that FRR's `bgp deterministic-med` exists to
//!   remove. `docs/research/BGP-DEFECTS.md` section 7 records the analysis.
//!   Because of it, the ranking entry points order candidates with
//!   [`BestPath::stable_rank`] (FRR's list-maintenance shape) and never
//!   hand the comparator to `sort_by`, which Rust aborts on once it
//!   detects an inconsistent comparator.
//!
//! Two public entry points:
//!
//! - [`BestPath::select`] - pure function over a slice of routes.
//! - [`BestPath::multipath`] - equal-cost multipath extraction.

use core::cmp::Ordering;

use lr_core::addr::{Asn, IpAddr};
use lr_core::attr::{AttrTag, Attributes};
use lr_core::rib::Route;

use crate::path::{AttrType, Community, LocalPref, Med, Origin};

/// Zero-allocation bag reads for the decision process.
///
/// Every step of [`BestPath::compare`] reads a scalar out of the
/// route's [`Attributes`]; the previous shape rebuilt a
/// `PathAttributes` - one `Vec` allocation per attribute of the bag
/// -- for each side of each pair compared, so ranking a candidate
/// set paid one bag per pair. `stable_rank` compares each candidate
/// against the ranked prefix once per insert, and a full-table
/// convergence runs one ranking per imported route, which put the
/// conversion at the centre of the selection hot path. The readers
/// below decode the value bytes in place - the same fixed-width
/// decodes the typed accessors run - and walk the AS_PATH segment
/// headers directly (the route bag holds the canonical 4-byte form;
/// the FSM's normalize step merges AS4_PATH into AS_PATH before the
/// route reaches the RIB).
mod read {
    use super::*;

    /// The raw value bytes of one attribute, absent when the route
    /// does not carry it.
    fn value(attrs: &Attributes, ty: AttrType) -> Option<&[u8]> {
        attrs.get(AttrTag(ty.to_u8())).map(|a| a.value)
    }

    /// A big-endian `u32` attribute whose wire form is exactly four
    /// octets.
    fn u32_value(attrs: &Attributes, ty: AttrType) -> Option<u32> {
        let v = value(attrs, ty)?;
        let b: [u8; 4] = v.try_into().ok()?;
        Some(u32::from_be_bytes(b))
    }

    /// True when the COMMUNITIES attribute contains `c`. Walks the
    /// 4-octet communities in place; a trailing partial community is
    /// ignored, the same tolerant decode [`Community::decode_set`]
    /// performs.
    pub(super) fn has_community(attrs: &Attributes, c: Community) -> bool {
        value(attrs, AttrType::Communities).is_some_and(|v| {
            v.as_chunks::<4>()
                .0
                .iter()
                .any(|ch| u32::from_be_bytes(*ch) == c.0)
        })
    }

    pub(super) fn local_pref(attrs: &Attributes) -> Option<u32> {
        value(attrs, AttrType::LocalPref)
            .and_then(LocalPref::decode)
            .map(|p| p.0)
    }

    pub(super) fn med(attrs: &Attributes) -> Option<u32> {
        value(attrs, AttrType::MultiExitDisc)
            .and_then(Med::decode)
            .map(|m| m.0)
    }

    pub(super) fn origin(attrs: &Attributes) -> Option<u8> {
        value(attrs, AttrType::Origin)
            .and_then(Origin::decode)
            .map(|o| o.0 as u8)
    }

    /// The AS_PATH length per RFC 4271 section 9.1.2.2(a): every member of an
    /// AS_SEQUENCE counts one, an AS_SET counts one, confederation
    /// segments count only under
    /// [`BestPathConfig::count_confed_in_path_len`] (RFC 5065 section 5.3).
    /// A malformed segment makes the whole path read as absent
    /// (length 0) - the same `unwrap_or(0)` a failed
    /// [`AsPath::decode_4`] took.
    pub(super) fn as_path_len(attrs: &Attributes, count_confed: bool) -> usize {
        let Some(v) = value(attrs, AttrType::AsPath) else {
            return 0;
        };
        let mut i = 0usize;
        let mut len = 0usize;
        while i < v.len() {
            // The segment header and its members must fit - the same
            // validation `AsPath::decode_4` runs, and a Path Segment
            // Length of zero is malformed (RFC 7606 section 7.2).
            if i + 2 > v.len() {
                return 0;
            }
            let kind = v[i];
            let count = v[i + 1] as usize;
            i += 2;
            if count == 0 || i + count * 4 > v.len() || !matches!(kind, 1..=4) {
                return 0;
            }
            i += count * 4;
            len += match (kind, count_confed) {
                (2, _) => count,    // AS_SEQUENCE: every member counts
                (1, _) => 1,        // AS_SET: the set counts as one
                (3, true) => count, // AS_CONFED_SEQUENCE, counted
                (4, true) => 1,     // AS_CONFED_SET, counted as one
                _ => 0,             // confederation segments, not counted
            };
        }
        len
    }

    /// The first AS of the first segment - `same_neighbor`'s notion of
    /// the neighboring AS (FRR's `aspath_cmp_left`). A path without
    /// an AS_PATH, or with a malformed one, has no first AS.
    pub(super) fn as_path_first_as(attrs: &Attributes) -> Option<Asn> {
        let v = value(attrs, AttrType::AsPath)?;
        if v.len() < 6 || !matches!(v[0], 1..=4) || v[1] == 0 {
            return None;
        }
        let count = v[1] as usize;
        if 2 + count * 4 > v.len() {
            return None;
        }
        Some(Asn(u32::from_be_bytes([v[2], v[3], v[4], v[5]])))
    }

    /// The private `LrIgpMetric` tag: absent or malformed reads as
    /// `None` so the comparator's step 7 falls back to `u32::MAX`.
    pub(super) fn igp_metric(attrs: &Attributes) -> Option<u32> {
        u32_value(attrs, AttrType::LrIgpMetric)
    }

    /// The private `LrPeerSourceAddress` tag: 4 octets for an IPv4
    /// address, 16 for an IPv6 address.
    pub(super) fn peer_source_address(attrs: &Attributes) -> Option<IpAddr> {
        let v = value(attrs, AttrType::LrPeerSourceAddress)?;
        match v.len() {
            4 => {
                let mut b = [0u8; 4];
                b.copy_from_slice(v);
                Some(IpAddr::V4(b))
            }
            16 => {
                let mut b = [0u8; 16];
                b.copy_from_slice(v);
                Some(IpAddr::V6(b))
            }
            _ => None,
        }
    }

    /// The route's identifier for the step-10 tiebreak (RFC 5004
    /// deterministic mode, RFC 4456 section 9): the ORIGINATOR_ID when the
    /// route carries one, otherwise the advertising peer's BGP
    /// Identifier, otherwise 0.
    pub(super) fn originator_id(attrs: &Attributes) -> u32 {
        u32_value(attrs, AttrType::OriginatorId)
            .or_else(|| u32_value(attrs, AttrType::LrPeerBgpId))
            .unwrap_or(0)
    }

    /// CLUSTER_LIST length in cluster IDs (RFC 4456): the value's
    /// octet length over four.
    pub(super) fn cluster_list_len(attrs: &Attributes) -> usize {
        value(attrs, AttrType::ClusterList).map_or(0, |v| v.len() / 4)
    }

    /// The private `LrPeerHealthTier` tag, clamped to `0..=3`.
    pub(super) fn peer_health_tier(attrs: &Attributes) -> Option<u8> {
        let v = value(attrs, AttrType::LrPeerHealthTier)?;
        if v.is_empty() {
            return Some(0);
        }
        Some(v[0].min(3))
    }

    /// The private `LrPeerHealthStale` tag: false when absent or
    /// fresh.
    pub(super) fn peer_health_stale(attrs: &Attributes) -> bool {
        value(attrs, AttrType::LrPeerHealthStale).is_some_and(|v| !v.is_empty() && v[0] != 0)
    }
}

/// Knobs that control the best-path algorithm.
///
/// `#[non_exhaustive]` allows new knobs (e.g. `compare_igp_metric`,
/// `prefer_next_hop_self`) to land on `main` between releases without
/// forcing every existing literal `BestPathConfig { ... }` site to add
/// the new field at every minor. The `Default` impl stays the source
/// of truth for new fields; the FFI surface constructs via
/// `BestPathConfig { ..Default::default() }` so unknown fields pick
/// up the documented default.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct BestPathConfig {
    /// Compare MED across AS boundaries (default false; RFC 4271
    /// section 9.1.2.2 (c) restricts the comparison to the same
    /// neighboring AS).
    pub always_compare_med: bool,
    /// Treat missing MED as infinity (default false - missing MED is treated
    /// as 0). Setting this avoids preferring paths that suppress MED.
    pub missing_med_as_infinity: bool,
    /// Compare router-id to break ties (RFC 5004). Default true; disabling it
    /// falls back to "first arrived wins" which is non-deterministic.
    pub deterministic_router_id: bool,
    /// Prefer externally-learned routes over iBGP routes when everything else
    /// is equal (default true; aligns with FRR's "external route preference").
    pub prefer_externals: bool,
    /// Count AS_CONFED_SEQUENCE / AS_CONFED_SET members in the AS_PATH
    /// length (default false - RFC 5065 section 5.3(3) says they SHOULD NOT be
    /// counted; FRR's `bgp bestpath as-path confed` opts in).
    pub count_confed_in_path_len: bool,
    /// Whether multipath load-balancing is enabled and how many equal-cost
    /// paths may be installed. Default 1 (no multipath).
    pub multipath: u32,
    /// Whether multipath may include paths from different neighboring ASes.
    /// Default false, which is the conservative reading of RFC 4271 section
    /// 9.1.2.2: two paths to the same prefix are only comparable when they were
    /// learned from the same neighbor AS. FRR exposes the relaxation as
    /// `bgp bestpath as-path multipath-relax`; there is no RFC for it.
    pub multipath_relax: bool,
    /// RFC 8326 section 4: a route carrying the `GRACEFUL_SHUTDOWN` community
    /// (`0xFFFF:0000`) is the least preferred amongst all other routes
    /// for the same prefix. Default true - the community's whole purpose
    /// is to signal "de-preference me before the session goes away", so
    /// an untagged path always beats a tagged one while two tagged paths
    /// fall back to the normal tiebreakers. Disabling this restores the
    /// plain RFC 4271 decision process (the community is then inert for
    /// selection, and the operator is expected to implement RFC 8326
    /// section 4.1 as an explicit inbound policy instead).
    pub graceful_shutdown_least_preferred: bool,
    /// RFC 4271 section 9.1.2.2 step (e): the path with the lowest interior
    /// cost to the NEXT_HOP wins. The metric is read from the route's
    /// private [`crate::path::AttrType::LrIgpMetric`] tag (the embedder
    /// injects it at route learn time from its IGP RIB - the daemon's
    /// `lr-osroute` FIB lookup, or an out-of-band OSPF/Babel route
    /// table walk). Absent tag is treated as `u32::MAX` (worst), so a
    /// route with no IGP metric never beats a route with a real metric.
    /// Default true - the RFC mandates the step; operators can disable
    /// it for test scenarios without an IGP (e.g. an FFI-driven
    /// two-router test that does not run OSPF/Babel and so cannot
    /// supply the metric).
    pub compare_igp_metric: bool,
    /// Prefer the path whose NEXT_HOP equals the peer's source
    /// address - lr's own tiebreak, past the RFC 4271 section 9.1.2.2
    /// (a)-(g) list: a route whose NEXT_HOP is
    /// the peer's own transport source is the route the peer
    /// originated (interior cost zero by construction), winning over a
    /// route the peer re-advertises (NEXT_HOP points elsewhere). The
    /// peer source is read from the route's private
    /// [`crate::path::AttrType::LrPeerSourceAddress`] tag (the daemon
    /// injects it at route learn time from the session's transport
    /// address; FFI sessions without a configured peer address leave
    /// it absent). Default true; operators can disable it for test
    /// scenarios where the peer transport address is not known.
    pub prefer_next_hop_self: bool,
}

impl Default for BestPathConfig {
    fn default() -> Self {
        Self {
            always_compare_med: false,
            missing_med_as_infinity: false,
            deterministic_router_id: true,
            prefer_externals: true,
            count_confed_in_path_len: false,
            multipath: 1,
            multipath_relax: false,
            graceful_shutdown_least_preferred: true,
            compare_igp_metric: true,
            prefer_next_hop_self: true,
        }
    }
}

/// Best-path algorithm entry point.
pub struct BestPath;

impl BestPath {
    /// Select the best route among `routes`. Returns `None` for empty input.
    ///
    /// A later path takes the slot only when it strictly beats the
    /// incumbent (`compare` returns `Ordering::Less`); a path that ties
    /// through every step loses to the one already holding it. This
    /// is the incumbent rule FRR's `bgp_best_selection` and BIRD's
    /// `rte_recalculate` apply as each path arrives, and the stability
    /// RFC 5004 asks for (keep the existing route on a tie).
    /// `min_by` would return the *last* of the equally-best paths -
    /// making the winner depend on iteration order - so the scan is
    /// explicit.
    pub fn select<'a>(routes: &'a [Route], cfg: &BestPathConfig) -> Option<&'a Route> {
        let mut best = routes.first()?;
        for r in &routes[1..] {
            if Self::compare(r, best, cfg) == Ordering::Less {
                best = r;
            }
        }
        Some(best)
    }

    /// Rank every route best-first. This is the Add-Path selection
    /// primitive (RFC 7911): the top-N entries are the paths an
    /// Add-Path speaker advertises. Ties beyond the last tiebreaker
    /// keep insertion order, which makes the ranking deterministic
    /// for a given Adj-RIB-In state.
    ///
    /// The ranking is insertion-based ([`Self::stable_rank`]), not a
    /// `sort_by` call: the pairwise comparator is not a total order
    /// across candidates (the same-neighbor MED rule of RFC 4271
    /// section 9.1.2.2 (c) skips the MED step for paths from different
    /// neighbor ASes, so a three-path set can compare A < B, B < C,
    /// C < A), and Rust's `sort_by` aborts on inconsistent
    /// comparators. `stable_rank` is the list maintenance FRR's
    /// `bgp_best_selection` performs per arrival, and its head is
    /// always the path [`Self::select`] picks.
    pub fn rank<'a>(routes: &'a [Route], cfg: &BestPathConfig) -> Vec<&'a Route> {
        let mut ranked: Vec<&Route> = routes.iter().collect();
        Self::stable_rank(&mut ranked, |a, b| Self::compare(a, b, cfg));
        ranked
    }

    /// Rank `items` best-first with `better`, a pairwise comparator
    /// that is allowed to violate a total order.
    ///
    /// Each item, in input order, is inserted before the first ranked
    /// item it strictly beats and appended after all the rest - the
    /// insertion FRR's `bgp_best_selection` performs for each arriving
    /// path. Two items the comparator calls equal keep their input
    /// order (the same stability `Vec::sort_by` guarantees, without
    /// the total-order requirement). A `sort_by` call must never see
    /// this kind of comparator: the same-neighbor MED rule of
    /// RFC 4271 section 9.1.2.2 (c) makes [`Self::compare`] non-total across
    /// candidates (A < B, B < C, C < A is reachable with three paths
    /// from two neighbor ASes), and Rust's `sort_by` aborts once it
    /// detects an inconsistent comparator - which is why the ranking
    /// entry points all route through this helper instead.
    pub fn stable_rank<T, F>(items: &mut [T], mut better: F)
    where
        F: FnMut(&T, &T) -> Ordering,
    {
        for i in 1..items.len() {
            // Walk the ranked prefix from its head and place the item
            // before the first entry it strictly beats - FRR's
            // `bgp_best_selection` insertion. An item beats no ranked
            // entry only when nothing before it loses, which is
            // exactly the append case; the rotation preserves the
            // relative order of the entries the item does not beat.
            let mut pos = i;
            for j in 0..i {
                if better(&items[i], &items[j]) == Ordering::Less {
                    pos = j;
                    break;
                }
            }
            if pos < i {
                items[pos..=i].rotate_right(1);
            }
        }
    }

    /// Select the best route and all equal-cost paths up to `cfg.multipath`.
    /// "Equal cost" means the decision steps through the cluster-list tie
    /// (LOCAL_PREF, local origination, AS_PATH length, ORIGIN, MED,
    /// eBGP/iBGP, IGP metric, NEXT_HOP self, cluster-list) - FRR's
    /// `paths_eq` determination, which its route
    /// selection computes at the maximum-path step (its step 12) while the
    /// router-id and peer-address steps run after and only ORDER the
    /// candidates. Both of those last tiebreakers are therefore allowed to
    /// differ: two different peers by definition have different
    /// peer-ids, and two different advertising routers have different
    /// BGP Identifiers - neither difference may deny multipath
    /// eligibility or eBGP ECMP would never form across a dual-homed
    /// pair.
    ///
    /// The members come back **best-first** - the same full `compare`
    /// order [`rank`](Self::rank) produces - and the first member is
    /// always the path [`select`](Self::select) picks. The members tie
    /// on every multipath step, so the order is decided by the
    /// tiebreakers that survive them (ORIGINATOR_ID, CLUSTER_LIST,
    /// peer id) - a consumer that installs, exports or just displays
    /// the set may treat the first member as the best path without
    /// re-running the selection. This mirrors FRR's multipath walk:
    /// its path list is kept best-first and `bgp_maximum_pathes`
    /// collects the first `maximum-paths` eligible members starting
    /// from the best, so the selected best path is always in (and
    /// first of) the set.
    pub fn multipath<'a>(routes: &'a [Route], cfg: &BestPathConfig) -> Option<Vec<&'a Route>> {
        let best = Self::select(routes, cfg)?;
        if cfg.multipath <= 1 {
            return Some(vec![best]);
        }
        // Collect every equal-cost member first, then order and cap.
        // Collecting under the cap could stop the walk before `best`
        // itself was reached - the input order is arbitrary, and `best`
        // is only guaranteed to be *somewhere* in it - so the capped
        // set could miss the very path `select` picked and install an
        // inferior member in its place.
        let mut out: Vec<&Route> = Vec::new();
        for r in routes {
            if Self::compare_multipath(r, best, cfg) == Ordering::Equal
                && (cfg.multipath_relax || Self::same_neighbor(r, best))
            {
                out.push(r);
            }
        }
        if out.is_empty() {
            out.push(best);
        }
        // Best-first: the collection pass walks the input order, and
        // nothing in it tracks the selection order. `compare` is not
        // a total order (the same-neighbor MED rule of RFC 4271
        // section 9.1.2.2 (c) can make three collected members cycle -
        // `multipath_relax` admits paths from different neighbor
        // ASes), so the ordering goes through `stable_rank`, never
        // `sort_by`: the first member is the same route `select`
        // picked, and the cap keeps the best members rather than
        // whichever tied first in input order.
        Self::stable_rank(&mut out, |a, b| Self::compare(a, b, cfg));
        out.truncate(cfg.multipath as usize);
        Some(out)
    }

    /// The lowest health tier present in `routes` (L0 when empty -
    /// the tier restriction is a no-op then). Routes without a tier
    /// attribute are treated as L0.
    fn min_health_tier(routes: &[Route]) -> u8 {
        routes
            .iter()
            .map(|r| read::peer_health_tier(&r.attributes).unwrap_or(0))
            .min()
            .unwrap_or(0)
    }

    /// Pre-best-path candidate tiering. Restrict the
    /// candidate set to the highest non-empty health tier (lowest
    /// `LrPeerHealthTier` value present). Fall back to **all**
    /// candidates if every path is degraded. Routes without a tier
    /// attribute are treated as L0.
    pub fn tiered_candidates(routes: &[Route]) -> Vec<&Route> {
        if Self::min_health_tier(routes) == 0 {
            routes
                .iter()
                .filter(|r| read::peer_health_tier(&r.attributes).unwrap_or(0) == 0)
                .collect()
        } else {
            routes.iter().collect()
        }
    }

    /// [`Self::tiered_candidates`](Self::tiered_candidates) for an
    /// owned candidate set, in place: the routes above the lowest
    /// non-empty health tier leave the `Vec` itself instead of a
    /// borrowed view being handed back. A caller that ranks the
    /// survivors next and installs them after (the decision process
    /// reselects every prefix this way) then moves the set forward
    /// without cloning the survivors out of it.
    pub fn tiered_retain(routes: &mut Vec<Route>) {
        if Self::min_health_tier(routes) == 0 {
            routes.retain(|r| read::peer_health_tier(&r.attributes).unwrap_or(0) == 0);
        }
    }

    /// Rank every route best-first, after pre-best-path candidate
    /// tiering.
    pub fn rank_tiered<'a>(routes: &'a [Route], cfg: &BestPathConfig) -> Vec<&'a Route> {
        let candidates = Self::tiered_candidates(routes);
        let mut ranked: Vec<&Route> = candidates.into_iter().collect();
        Self::stable_rank(&mut ranked, |a, b| Self::compare(a, b, cfg));
        ranked
    }

    /// Select the best route, after pre-best-path candidate tiering.
    /// The incumbent rule of [`Self::select`] applies: a later path
    /// takes the slot only when it strictly beats the incumbent.
    pub fn select_tiered<'a>(routes: &'a [Route], cfg: &BestPathConfig) -> Option<&'a Route> {
        let candidates = Self::tiered_candidates(routes);
        let mut best = *candidates.first()?;
        for r in &candidates[1..] {
            if Self::compare(r, best, cfg) == Ordering::Less {
                best = r;
            }
        }
        Some(best)
    }

    /// Multipath with tiering and stale exclusion (issue #99 section Recovery:
    /// 'Stale paths are excluded from ECMP until re-admitted').
    /// The members come back best-first like [`Self::multipath`]; a
    /// stale best path is excluded from the walk, so the first member
    /// is the best of the non-stale eligible paths.
    pub fn multipath_tiered<'a>(
        routes: &'a [Route],
        cfg: &BestPathConfig,
    ) -> Option<Vec<&'a Route>> {
        let best = Self::select_tiered(routes, cfg)?;
        if cfg.multipath <= 1 {
            return Some(vec![best]);
        }
        // Collect every non-stale equal-cost member first, then order
        // and cap - same shape as [`Self::multipath`], so the cap
        // keeps the best members rather than whichever tied first in
        // input order.
        let mut out: Vec<&Route> = Vec::new();
        for r in routes {
            if read::peer_health_stale(&r.attributes) {
                continue;
            }
            if Self::compare_multipath(r, best, cfg) == Ordering::Equal
                && (cfg.multipath_relax || Self::same_neighbor(r, best))
            {
                out.push(r);
            }
        }
        if out.is_empty() {
            out.push(best);
        }
        // Best-first: the collection pass walks the input order, and
        // nothing in it tracks the selection order. `compare` is not a
        // total order (see [`Self::multipath`]'s ordering note), so
        // the ordering goes through `stable_rank`, never `sort_by`:
        // the first member is the best of the collected set.
        Self::stable_rank(&mut out, |a, b| Self::compare(a, b, cfg));
        out.truncate(cfg.multipath as usize);
        Some(out)
    }

    /// Like [`Self::compare`] but stops before the peer-address and
    /// router-id tiebreakers: two paths from the same peer are the same
    /// path, and FRR's multipath equality is decided before its router-id
    /// step (its step 12 sets `paths_eq`; steps 14-17 only order), so a
    /// BGP-Identifier difference must not deny multipath candidacy either -
    /// every learned route carries the advertising peer's identifier under
    /// the private `LrPeerBgpId` tag, and two different peers have different
    /// identifiers by construction.
    pub fn compare_multipath(a: &Route, b: &Route, cfg: &BestPathConfig) -> Ordering {
        // RFC 9494 section 4.4 applies ahead of every multipath-eligible step.
        let stale_a = read::has_community(&a.attributes, Community::LLGR_STALE);
        let stale_b = read::has_community(&b.attributes, Community::LLGR_STALE);
        if stale_a != stale_b {
            return if stale_a {
                Ordering::Greater
            } else {
                Ordering::Less
            };
        }

        // RFC 8326 section 4: the same least-preferred treatment for paths
        // carrying the GRACEFUL_SHUTDOWN community.
        if cfg.graceful_shutdown_least_preferred {
            let gshut_a = read::has_community(&a.attributes, Community::GRACEFUL_SHUTDOWN);
            let gshut_b = read::has_community(&b.attributes, Community::GRACEFUL_SHUTDOWN);
            if gshut_a != gshut_b {
                return if gshut_a {
                    Ordering::Greater
                } else {
                    Ordering::Less
                };
            }
        }

        let internal_a = a.protocol == lr_core::rib::Protocol::Bgp && a.origin.proto == 1;
        let internal_b = b.protocol == lr_core::rib::Protocol::Bgp && b.origin.proto == 1;
        // 2. LOCAL_PREF (higher wins) - compared for EVERY route, with
        //    100 as the value only when the attribute is absent.
        //    RFC 4271 section 9.1.1 does not gate the degree of preference
        //    on where the route was learned: an eBGP route defaults to
        //    100 (FRR's bgp_default_local_pref, BIRD's equivalent)
        //    and an inbound `set local-pref` policy overrides it, so
        //    pinning eBGP routes at 100 ignored the attribute and
        //    made `set local-pref 50` on an eBGP neighbor a no-op.
        let p_a = read::local_pref(&a.attributes).unwrap_or(100);
        let p_b = read::local_pref(&b.attributes).unwrap_or(100);
        let cmp = p_b.cmp(&p_a);
        if cmp != Ordering::Equal {
            return cmp;
        }

        // 2b. Locally originated paths win over learned paths (FRR
        //     bestpath step 3: BGP_ROUTE_STATIC / BGP_ROUTE_AGGREGATE
        //     / BGP_ROUTE_REDISTRIBUTE). lr marks them with
        //     `RouteOrigin::proto == 2` - network origination,
        //     aggregation and redistribution copies. Without this
        //     step a local route whose route-map prepended an AS_PATH,
        //     or an aggregate carrying an AS_SET (path length 1),
        //     lost to a shorter learned path; LOCAL_PREF stays ahead
        //     of it, matching FRR's order.
        let local_a = a.protocol == lr_core::rib::Protocol::Bgp && a.origin.proto == 2;
        let local_b = b.protocol == lr_core::rib::Protocol::Bgp && b.origin.proto == 2;
        if local_a != local_b {
            return if local_a {
                Ordering::Less
            } else {
                Ordering::Greater
            };
        }

        let len_a = read::as_path_len(&a.attributes, cfg.count_confed_in_path_len);
        let len_b = read::as_path_len(&b.attributes, cfg.count_confed_in_path_len);
        let cmp = len_a.cmp(&len_b);
        if cmp != Ordering::Equal {
            return cmp;
        }

        let o_a = read::origin(&a.attributes).unwrap_or(2);
        let o_b = read::origin(&b.attributes).unwrap_or(2);
        let cmp = o_a.cmp(&o_b);
        if cmp != Ordering::Equal {
            return cmp;
        }

        let med_a = read::med(&a.attributes);
        let med_b = read::med(&b.attributes);
        let same_neighbor = cfg.always_compare_med || Self::same_neighbor(a, b);
        if same_neighbor {
            let ma = med_a.unwrap_or(if cfg.missing_med_as_infinity {
                u32::MAX
            } else {
                0
            });
            let mb = med_b.unwrap_or(if cfg.missing_med_as_infinity {
                u32::MAX
            } else {
                0
            });
            let cmp = ma.cmp(&mb);
            if cmp != Ordering::Equal {
                return cmp;
            }
        }

        if cfg.prefer_externals {
            let e_a = internal_a;
            let e_b = internal_b;
            if e_a != e_b {
                return if e_a {
                    Ordering::Greater
                } else {
                    Ordering::Less
                };
            }
        }

        // RFC 4271 section 9.1.2.2 step (e) - interior cost to NEXT_HOP. Same
        // shape as `compare`'s step 7; see that step for the rationale.
        if cfg.compare_igp_metric {
            let igp_a = read::igp_metric(&a.attributes).unwrap_or(u32::MAX);
            let igp_b = read::igp_metric(&b.attributes).unwrap_or(u32::MAX);
            let cmp = igp_a.cmp(&igp_b);
            if cmp != Ordering::Equal {
                return cmp;
            }
        }

        // NEXT_HOP equals peer's source - `compare`'s step 8, lr's
        // own tiebreak past the RFC 4271 section 9.1.2.2 (a)-(g) list.
        if cfg.prefer_next_hop_self {
            let nh_a_matches = a
                .next_hop
                .is_some_and(|nh| read::peer_source_address(&a.attributes) == Some(nh));
            let nh_b_matches = b
                .next_hop
                .is_some_and(|nh| read::peer_source_address(&b.attributes) == Some(nh));
            if nh_a_matches != nh_b_matches {
                return if nh_a_matches {
                    Ordering::Less
                } else {
                    Ordering::Greater
                };
            }
        }

        // No router-id comparison here: FRR's multipath equality
        // (`paths_eq`) is set at its maximum-path step and the router-id
        // step (15) runs after it, ordering candidates without denying
        // multipath eligibility. Including it here - with the
        // `LrPeerBgpId` fallback every learned route carries - reduced
        // eBGP ECMP across two peers to a single path.
        let cl_a = read::cluster_list_len(&a.attributes);
        let cl_b = read::cluster_list_len(&b.attributes);
        let cmp = cl_a.cmp(&cl_b);
        if cmp != Ordering::Equal {
            return cmp;
        }

        Ordering::Equal
    }

    /// Compare two routes per the configured decision process. Returns
    /// `Ordering::Less` if `a` is preferred over `b`.
    pub fn compare(a: &Route, b: &Route, cfg: &BestPathConfig) -> Ordering {
        // 0. RFC 9494 section 4.4: a route marked LLGR_STALE is the least
        //    preferred - any non-stale route beats it; between two stale
        //    routes the normal tiebreakers below apply.
        let stale_a = read::has_community(&a.attributes, Community::LLGR_STALE);
        let stale_b = read::has_community(&b.attributes, Community::LLGR_STALE);
        if stale_a != stale_b {
            return if stale_a {
                Ordering::Greater
            } else {
                Ordering::Less
            };
        }

        // 0b. RFC 8326 section 4: a route carrying the GRACEFUL_SHUTDOWN
        //     community is likewise the least preferred - the sender
        //     attached it precisely so receivers move traffic onto
        //     alternatives before the session goes away. Step 2 below
        //     compares LOCAL_PREF unconditionally (absent = 100), so an
        //     RFC section 4.1 low-LOCAL_PREF inbound policy on the tagged eBGP
        //     path also de-preferences it; the explicit step ahead of
        //     LOCAL_PREF keeps an untagged-policy deployment working
        //     (FRR keeps the same belt-and-braces shape).
        if cfg.graceful_shutdown_least_preferred {
            let gshut_a = read::has_community(&a.attributes, Community::GRACEFUL_SHUTDOWN);
            let gshut_b = read::has_community(&b.attributes, Community::GRACEFUL_SHUTDOWN);
            if gshut_a != gshut_b {
                return if gshut_a {
                    Ordering::Greater
                } else {
                    Ordering::Less
                };
            }
        }

        // 1. Weight (vendor-specific; treated as 0; embedder injects via policy).
        // 2. LOCAL_PREF (higher wins) - compared for every route, with
        //    100 only as the absent-attribute default. RFC 4271
        //    section 9.1.1 does not gate the degree of preference on where
        //    the route was learned; FRR and BIRD compare LOCAL_PREF for
        //    eBGP routes too (default 100, overridable by an inbound
        //    `set local-pref` policy), so pinning eBGP routes at 100
        //    silently ignored the policy.
        let internal_a = a.protocol == lr_core::rib::Protocol::Bgp && a.origin.proto == 1;
        let internal_b = b.protocol == lr_core::rib::Protocol::Bgp && b.origin.proto == 1;
        let p_a = read::local_pref(&a.attributes).unwrap_or(100);
        let p_b = read::local_pref(&b.attributes).unwrap_or(100);
        let cmp = p_b.cmp(&p_a); // higher LOCAL_PREF is better
        if cmp != Ordering::Equal {
            return cmp;
        }

        // 2b. Locally originated paths win over learned paths - FRR
        //     bestpath step 3 (`bgp_path_info_cmp`: network,
        //     redistribute, aggregate). The marker is
        //     `RouteOrigin::proto == 2`: network origination,
        //     aggregates and redistribution copies. A local path
        //     whose route-map prepended AS numbers, or an aggregate
        //     whose AS_SET gives it path length 1, must still beat a
        //     learned path - before AS_PATH length can demote it.
        //     LOCAL_PREF stays ahead, matching FRR's order.
        let local_a = a.protocol == lr_core::rib::Protocol::Bgp && a.origin.proto == 2;
        let local_b = b.protocol == lr_core::rib::Protocol::Bgp && b.origin.proto == 2;
        if local_a != local_b {
            return if local_a {
                Ordering::Less
            } else {
                Ordering::Greater
            };
        }

        // 3. AS_PATH length (shorter wins).
        let len_a = read::as_path_len(&a.attributes, cfg.count_confed_in_path_len);
        let len_b = read::as_path_len(&b.attributes, cfg.count_confed_in_path_len);
        let cmp = len_a.cmp(&len_b);
        if cmp != Ordering::Equal {
            return cmp;
        }

        // 4. ORIGIN (IGP=0 < EGP=1 < INCOMPLETE=2).
        let o_a = read::origin(&a.attributes).unwrap_or(2);
        let o_b = read::origin(&b.attributes).unwrap_or(2);
        let cmp = o_a.cmp(&o_b);
        if cmp != Ordering::Equal {
            return cmp;
        }

        // 5. MED (lower wins) - only when AS paths' first hop matches,
        //    unless `always_compare_med` is set.
        let med_a = read::med(&a.attributes);
        let med_b = read::med(&b.attributes);
        let same_neighbor = cfg.always_compare_med || Self::same_neighbor(a, b);
        if same_neighbor {
            let ma = med_a.unwrap_or(if cfg.missing_med_as_infinity {
                u32::MAX
            } else {
                0
            });
            let mb = med_b.unwrap_or(if cfg.missing_med_as_infinity {
                u32::MAX
            } else {
                0
            });
            let cmp = ma.cmp(&mb);
            if cmp != Ordering::Equal {
                return cmp;
            }
        }

        // 6. eBGP over iBGP (external paths preferred).
        if cfg.prefer_externals {
            let e_a = internal_a;
            let e_b = internal_b;
            if e_a != e_b {
                return if e_a {
                    Ordering::Greater
                } else {
                    Ordering::Less
                };
            }
        }

        // 7. Lowest IGP metric to NEXT_HOP (RFC 4271 section 9.1.2.2 step (e)).
        //    The metric is the embedder's IGP RIB distance to the
        //    route's NEXT_HOP, stored under the private `LrIgpMetric`
        //    tag. An absent tag is treated as `u32::MAX` (worst) so a
        //    route with no IGP metric never beats a route with a real
        //    metric - when both are absent they tie through to step 8.
        if cfg.compare_igp_metric {
            let igp_a = read::igp_metric(&a.attributes).unwrap_or(u32::MAX);
            let igp_b = read::igp_metric(&b.attributes).unwrap_or(u32::MAX);
            let cmp = igp_a.cmp(&igp_b);
            if cmp != Ordering::Equal {
                return cmp;
            }
        }

        // 8. Prefer paths where NEXT_HOP equals the peer's source
        //    address - lr's tiebreak past the RFC 4271 section 9.1.2.2
        //    (a)-(g) list. The peer's transport
        //    source is stored under the private `LrPeerSourceAddress`
        //    tag - a route whose `next_hop` matches its peer's source
        //    is the route the peer originated (IGP cost zero by
        //    construction), winning over a route the peer re-advertises
        //    (NEXT_HOP points elsewhere). The asymmetry (`true > false`
        //    for "matched wins") makes the matched path `Ordering::Less`.
        if cfg.prefer_next_hop_self {
            let nh_a_matches = a
                .next_hop
                .is_some_and(|nh| read::peer_source_address(&a.attributes) == Some(nh));
            let nh_b_matches = b
                .next_hop
                .is_some_and(|nh| read::peer_source_address(&b.attributes) == Some(nh));
            if nh_a_matches != nh_b_matches {
                return if nh_a_matches {
                    Ordering::Less
                } else {
                    Ordering::Greater
                };
            }
        }

        // 9. Oldest route wins - disabled when deterministic_router_id is on
        //    (RFC 5004 deterministic comparison replaces it).

        // 10. Lower ORIGINATOR_ID wins (RFC 4456 + RFC 5004).
        if cfg.deterministic_router_id {
            let rid_a = read::originator_id(&a.attributes);
            let rid_b = read::originator_id(&b.attributes);
            let cmp = rid_a.cmp(&rid_b);
            if cmp != Ordering::Equal {
                return cmp;
            }
        } else {
            let cmp = a.age_ms.cmp(&b.age_ms);
            if cmp != Ordering::Equal {
                return cmp;
            }
        }

        // 11. Shortest CLUSTER_LIST wins (RFC 4456).
        let cl_a = read::cluster_list_len(&a.attributes);
        let cl_b = read::cluster_list_len(&b.attributes);
        let cmp = cl_a.cmp(&cl_b);
        if cmp != Ordering::Equal {
            return cmp;
        }

        // 12. Lowest peer address / lowest peer-id wins (last resort).
        //    RFC 4271 section 9.1.2.2 (g) prefers the route received from
        //    the lowest peer address: the peer's transport source,
        //    which the daemon stamps on every learned route under the
        //    private `LrPeerSourceAddress` tag. FRR's
        //    `bgp_path_info_cmp` compares the neighbor address the
        //    same way, as its final tiebreak. A route without the
        //    tag (FFI-constructed, redistributed copies) falls
        //    back to the session handle - stable within one process
        //    run, unlike the address, but the fallback never applies
        //    to a pair of daemon-learned routes.
        let pa = read::peer_source_address(&a.attributes);
        let pb = read::peer_source_address(&b.attributes);
        if let (Some(x), Some(y)) = (pa, pb) {
            let cmp = x.cmp(&y);
            if cmp != Ordering::Equal {
                return cmp;
            }
        }
        let cmp = a.origin.peer.cmp(&b.origin.peer);
        if cmp != Ordering::Equal {
            return cmp;
        }

        Ordering::Equal
    }

    /// Whether two paths were learned from the same neighboring AS -
    /// RFC 4271 section 9.1.2.2 (c) compares MED only then. The neighbor is
    /// the leftmost AS of each path's AS_PATH (FRR's `aspath_cmp_left`).
    /// Two paths with no AS_PATH at all (iBGP-learned, or
    /// FFI/embedder-constructed) count as the same neighbor: FRR's
    /// `internal_as_route` clause (`bgp_route.c` - both paths have
    /// zero AS-path hops) compares MED between two such paths for the
    /// same reason, and a path with an AS_PATH never compares against
    /// one without (the leftmost ASes differ).
    fn same_neighbor(a: &Route, b: &Route) -> bool {
        let first_a = read::as_path_first_as(&a.attributes);
        let first_b = read::as_path_first_as(&b.attributes);
        first_a == first_b
    }
}

#[cfg(test)]
mod tests {
    use super::*;
    use lr_core::addr::Prefix;
    use lr_core::attr::{Attribute, Attributes};
    use lr_core::nlri::NlriFamily;
    use lr_core::rib::{Preference, Protocol, RouteKey, RouteOrigin};

    // ===== zero-allocation bag reads =====

    /// Differential check: the wire-walking `read::as_path_len` must
    /// agree with the decoded `AsPath::length()` /
    /// `AsPath::length_with_confed()` on every segment shape, with and
    /// without the confederation-counting knob.
    #[test]
    fn read_as_path_len_matches_the_decoded_length() {
        use crate::path::{AsPath, AsPathSegment, AsPathType};
        let shapes: Vec<AsPath> = vec![
            AsPath::from_sequence([Asn(64500), Asn(64501), Asn(64502)]),
            AsPath::from_sequence([Asn(64500)]),
            {
                // A set beside a sequence.
                let mut p = AsPath::new();
                p.segments.push(AsPathSegment {
                    kind: AsPathType::Set,
                    ases: vec![Asn(64510), Asn(64511)],
                });
                p.segments.push(AsPathSegment {
                    kind: AsPathType::Sequence,
                    ases: vec![Asn(64500)],
                });
                p
            },
            {
                // Confederation segments beside a sequence: not
                // counted by default (RFC 5065 section 5.3(3)), counted when
                // the operator opts in.
                let mut p = AsPath::new();
                p.segments.push(AsPathSegment {
                    kind: AsPathType::ConfedSequence,
                    ases: vec![Asn(64512), Asn(64513)],
                });
                p.segments.push(AsPathSegment {
                    kind: AsPathType::ConfedSet,
                    ases: vec![Asn(64514), Asn(64515), Asn(64516)],
                });
                p.segments.push(AsPathSegment {
                    kind: AsPathType::Sequence,
                    ases: vec![Asn(64500)],
                });
                p
            },
        ];
        for path in &shapes {
            let route = route_with_attr(2, path.encode_4(), 1);
            for count_confed in [false, true] {
                let decoded = if count_confed {
                    path.length_with_confed()
                } else {
                    path.length()
                };
                assert_eq!(
                    read::as_path_len(&route.attributes, count_confed),
                    decoded,
                    "wire walk disagrees with the decoded length                      (confed counted: {count_confed})"
                );
            }
        }
    }

    /// A malformed AS_PATH - truncated members, an unknown segment
    /// type, a zero Path Segment Length - reads as absent (length 0),
    /// the same failure a failed `AsPath::decode_4` produced.
    #[test]
    fn read_as_path_len_reads_malformed_as_absent() {
        // Header promises two members, one fits.
        let route = route_with_attr(2, vec![2, 2, 0, 0, 0, 10], 1);
        assert_eq!(read::as_path_len(&route.attributes, false), 0);
        // Unknown segment kind (RFC 9072 reuses none of 1..=4 here).
        let route = route_with_attr(2, vec![9, 1, 0, 0, 0, 10], 1);
        assert_eq!(read::as_path_len(&route.attributes, false), 0);
        // Zero member count (RFC 7606 section 7.2 malformed).
        let route = route_with_attr(2, vec![2, 0], 1);
        assert_eq!(read::as_path_len(&route.attributes, false), 0);
        // Truncated header.
        let route = route_with_attr(2, vec![2], 1);
        assert_eq!(read::as_path_len(&route.attributes, false), 0);
        // No AS_PATH at all.
        let route = route_with_attr(1, vec![0], 1);
        assert_eq!(read::as_path_len(&route.attributes, false), 0);
    }

    /// `read::as_path_first_as` returns the first AS of the first
    /// segment, and nothing for a malformed or absent path.
    #[test]
    fn read_as_path_first_as_reads_the_leading_as() {
        use crate::path::AsPath;
        let path = AsPath::from_sequence([Asn(64501), Asn(64502)]);
        let route = route_with_attr(2, path.encode_4(), 1);
        assert_eq!(read::as_path_first_as(&route.attributes), Some(Asn(64501)));
        // Truncated past the first member.
        let route = route_with_attr(2, vec![2, 2, 0, 0, 0, 10], 1);
        assert_eq!(read::as_path_first_as(&route.attributes), None);
        // No path: no neighbor AS.
        let route = route_with_attr(1, vec![0], 1);
        assert_eq!(read::as_path_first_as(&route.attributes), None);
    }

    /// Differential check: `read::has_community` walks the same
    /// 4-octet communities the decoded set holds, and a trailing
    /// partial community is ignored.
    #[test]
    fn read_has_community_matches_the_decoded_set() {
        let set = [
            Community::GRACEFUL_SHUTDOWN,
            Community::LLGR_STALE,
            Community(42),
        ];
        let value = Community::encode_set(&set);
        let route = route_with_attr(8, value.clone(), 1);
        for c in [
            Community::GRACEFUL_SHUTDOWN,
            Community::LLGR_STALE,
            Community(42),
            Community::NO_EXPORT,
        ] {
            let decoded = Community::decode_set(&value).contains(&c);
            assert_eq!(read::has_community(&route.attributes, c), decoded);
        }
    }

    /// The fixed-width reads take exactly the wire width - LOCAL_PREF,
    /// MED and ORIGIN of another length read as absent, matching the
    /// typed decoders.
    #[test]
    fn read_fixed_width_attributes_reject_other_widths() {
        let route = route_with_attr(5, vec![0, 0, 0, 100], 1);
        assert_eq!(read::local_pref(&route.attributes), Some(100));
        let route = route_with_attr(5, vec![0, 0, 100], 1);
        assert_eq!(read::local_pref(&route.attributes), None);
        let route = route_with_attr(4, vec![0, 0, 0, 20], 1);
        assert_eq!(read::med(&route.attributes), Some(20));
        let route = route_with_attr(4, vec![0, 0, 20], 1);
        assert_eq!(read::med(&route.attributes), None);
        let route = route_with_attr(1, vec![1], 1);
        assert_eq!(read::origin(&route.attributes), Some(1));
        let route = route_with_attr(1, vec![1, 1], 1);
        assert_eq!(read::origin(&route.attributes), None);
    }

    fn route_with_attr(attr_type: u8, value: Vec<u8>, peer: u64) -> Route {
        let mut attrs = Attributes::new();
        attrs.insert(Attribute {
            tag: lr_core::attr::AttrTag(attr_type),
            flags: 0,
            value,
        });
        Route {
            key: RouteKey::new(Prefix::new_v4([10, 0, 0, 0], 8), NlriFamily::IPV4_UNICAST),
            origin: RouteOrigin { proto: 0, peer },
            protocol: Protocol::Bgp,
            preference: Preference::new(20, 0),
            next_hop: None,
            attributes: attrs,
            age_ms: 0,
            path_id: 0,
            tag: None,
        }
    }

    fn route_with_attrs_many(attrs: &[(u8, Vec<u8>)], peer: u64) -> Route {
        let mut a = Attributes::new();
        for (t, v) in attrs {
            a.insert(Attribute {
                tag: lr_core::attr::AttrTag(*t),
                flags: 0,
                value: v.clone(),
            });
        }
        Route {
            key: RouteKey::new(Prefix::new_v4([10, 0, 0, 0], 8), NlriFamily::IPV4_UNICAST),
            origin: RouteOrigin { proto: 0, peer },
            protocol: Protocol::Bgp,
            preference: Preference::new(20, 0),
            next_hop: None,
            attributes: a,
            age_ms: 0,
            path_id: 0,
            tag: None,
        }
    }

    #[test]
    fn shorter_as_path_wins() {
        let short = route_with_attr(2, vec![2, 1, 0, 0, 100], 1); // 1 AS
        let long = route_with_attr(2, vec![2, 3, 0, 0, 100, 0, 0, 200, 0, 0], 2); // 3 AS
        let cfg = BestPathConfig::default();
        let routes = [short, long];
        let best = BestPath::select(&routes, &cfg).unwrap();
        assert_eq!(best.origin.peer, 1);
    }

    fn locally_originated_with_attrs(attrs: &[(u8, Vec<u8>)], peer: u64) -> Route {
        let mut r = route_with_attrs_many(attrs, peer);
        r.origin = RouteOrigin { proto: 2, peer };
        r
    }

    /// FRR bestpath step 3 (`bgp_path_info_cmp` "Local route check"):
    /// a locally originated path - network origination, an aggregate, a
    /// redistribution copy, all marked `RouteOrigin::proto == 2` - is
    /// preferred over a learned path. Before the step existed, a local
    /// route whose route-map prepended AS numbers lost to any shorter
    /// learned path: the empty-AS_PATH side effect of most originated
    /// routes was the only thing keeping them ahead.
    #[test]
    fn locally_originated_beats_shorter_learned_path() {
        // The local route carries a 3-AS prepended path (route-map
        // `set as-path prepend` at origination); the learned path has
        // a single AS.
        let local =
            locally_originated_with_attrs(&[(2, vec![2, 3, 0, 0, 100, 0, 0, 200, 0, 0, 250])], 2);
        let learned = route_with_attrs_many(&[(2, vec![2, 1, 0, 0, 100])], 1);
        let cfg = BestPathConfig::default();
        let routes = [learned.clone(), local.clone()];
        let best = BestPath::select(&routes, &cfg).unwrap();
        assert_eq!(
            best.origin.proto, 2,
            "the locally originated path must win despite its longer AS_PATH"
        );
        // Insertion order must not matter.
        let routes = [local, learned];
        let best = BestPath::select(&routes, &cfg).unwrap();
        assert_eq!(best.origin.proto, 2);
    }

    /// LOCAL_PREF stays ahead of the locally-originated step (FRR's
    /// order): a learned route carrying LOCAL_PREF 200 beats a locally
    /// originated route at the absent-attribute default of 100.
    #[test]
    fn local_pref_ranks_ahead_of_local_origination() {
        let local = locally_originated_with_attrs(&[(2, vec![2, 1, 0, 0, 100])], 2);
        let boosted =
            route_with_attrs_many(&[(2, vec![2, 1, 0, 0, 100]), (5, vec![0, 0, 0, 200])], 1);
        let cfg = BestPathConfig::default();
        let routes = [local, boosted];
        let best = BestPath::select(&routes, &cfg).unwrap();
        assert_eq!(
            best.origin.proto, 0,
            "LOCAL_PREF 200 on a learned route must beat the local default of 100"
        );
    }

    /// An aggregate's AS_SET gives it path length 1 - the same length
    /// as a single-AS learned path. The locally-originated step decides
    /// the winner, not the peer-id tiebreaker that the old comparator
    /// fell through to (the redistributed-copy shape keeps the source
    /// peer, so the local route can carry the higher peer id).
    #[test]
    fn locally_originated_as_set_beats_same_length_learned_path() {
        // AS_SET {100, 200} (segment type 1) - length 1 by the
        // AS_SET-counts-as-1 rule, RFC 4271 section 9.1.2.2(a).
        let local = locally_originated_with_attrs(&[(2, vec![1, 2, 0, 0, 100, 0, 0, 200])], 2);
        let learned = route_with_attrs_many(&[(2, vec![2, 1, 0, 0, 100])], 1);
        let cfg = BestPathConfig::default();
        let routes = [local, learned];
        let best = BestPath::select(&routes, &cfg).unwrap();
        assert_eq!(
            best.origin.proto, 2,
            "the aggregate wins at equal path length, not by peer id"
        );
    }

    /// A locally originated path is never multipath-equal to a learned
    /// path: the local step runs inside `compare_multipath`, so an
    /// originated route and a learned route with otherwise identical
    /// attributes no longer join one ECMP set.
    #[test]
    fn locally_originated_is_not_multipath_equal_with_learned() {
        let local = locally_originated_with_attrs(&[(2, vec![2, 1, 0, 0, 100])], 2);
        let learned = route_with_attrs_many(&[(2, vec![2, 1, 0, 0, 100])], 1);
        let cfg = BestPathConfig {
            multipath: 4,
            multipath_relax: true,
            ..BestPathConfig::default()
        };
        let routes = [local.clone(), learned.clone()];
        let paths = BestPath::multipath(&routes, &cfg).unwrap();
        assert_eq!(
            paths.len(),
            1,
            "a locally originated path must not ECMP with a learned path"
        );
        assert_eq!(paths[0].origin.proto, 2);
        // Two learned paths with the same shape still ECMP - the
        // exclusion comes from the local step, not from the
        // multipath plumbing.
        let other = route_with_attrs_many(&[(2, vec![2, 1, 0, 0, 100])], 3);
        let routes = [learned.clone(), other];
        let paths = BestPath::multipath(&routes, &cfg).unwrap();
        assert_eq!(paths.len(), 2);
    }

    /// The multipath set comes back best-first: the members tie on
    /// every multipath step, and the surviving tiebreakers (peer id
    /// here) order them the same way `select` picks the winner. The
    /// collection pass used to return the input order, so a consumer
    /// that treated the first member as the best path (the natural
    /// reading, and what `rank` and `select` both guarantee) got an
    /// arbitrary member instead.
    #[test]
    fn multipath_members_come_back_best_first() {
        let cfg = BestPathConfig {
            multipath: 8,
            multipath_relax: true,
            ..BestPathConfig::default()
        };
        // Three equal-cost learned paths from peers 3, 1 and 2 - the
        // input order is deliberately not the selection order.
        let routes = [
            route_with_attrs_many(&[(2, vec![2, 1, 0, 0, 100])], 3),
            route_with_attrs_many(&[(2, vec![2, 1, 0, 0, 100])], 1),
            route_with_attrs_many(&[(2, vec![2, 1, 0, 0, 100])], 2),
        ];
        let best = BestPath::select(&routes, &cfg).unwrap();
        assert_eq!(best.origin.peer, 1, "lowest peer id wins the tie");
        let mp = BestPath::multipath(&routes, &cfg).unwrap();
        assert_eq!(mp.len(), 3);
        let peers: Vec<u64> = mp.iter().map(|r| r.origin.peer).collect();
        assert_eq!(peers, vec![1, 2, 3], "members are best-first");
        assert_eq!(
            mp[0].key, best.key,
            "the first member is the route select() picked"
        );
        assert_eq!(mp[0].origin.peer, best.origin.peer);
    }

    /// The multipath cap keeps the best members, not whichever tied
    /// first in input order: with more equal-cost paths than the
    /// `multipath` budget and the selection winner late in the input,
    /// the collection walk used to fill the budget before reaching it
    /// and the returned set missed the very path `select` picked.
    /// FRR's walk starts at the best path of its best-first ordered
    /// list, so the selected winner is always in (and first of) the
    /// capped set.
    #[test]
    fn multipath_cap_keeps_the_selected_best() {
        let cfg = BestPathConfig {
            multipath: 2,
            multipath_relax: true,
            ..BestPathConfig::default()
        };
        // Four equal-cost paths; the selection winner (lowest peer id)
        // is deliberately last in the input.
        let routes = [
            route_with_attrs_many(&[(2, vec![2, 1, 0, 0, 100])], 4),
            route_with_attrs_many(&[(2, vec![2, 1, 0, 0, 100])], 3),
            route_with_attrs_many(&[(2, vec![2, 1, 0, 0, 100])], 2),
            route_with_attrs_many(&[(2, vec![2, 1, 0, 0, 100])], 1),
        ];
        let best = BestPath::select(&routes, &cfg).unwrap();
        assert_eq!(best.origin.peer, 1);
        let mp = BestPath::multipath(&routes, &cfg).unwrap();
        assert_eq!(mp.len(), 2, "the set is capped at the budget");
        let peers: Vec<u64> = mp.iter().map(|r| r.origin.peer).collect();
        assert_eq!(
            peers,
            vec![1, 2],
            "the cap keeps the selected best and the next-best tie"
        );
    }

    /// RFC 4271 section 9.1.1: the degree of preference comes from
    /// LOCAL_PREF for every route, not only iBGP-learned ones. An
    /// eBGP route that carries the
    /// attribute (an inbound `set local-pref` policy attaches it) wins
    /// over the absent-attribute default of 100 - the comparator used
    /// to pin eBGP routes at 100 and silently ignore the policy.
    #[test]
    fn local_pref_compares_for_ebgp_routes() {
        // Two eBGP routes (origin.proto 0), identical AS_PATH; peer 2's
        // carries LOCAL_PREF 200 (attribute 5, 4-byte value).
        let plain = route_with_attrs_many(&[(2, vec![2, 1, 0, 0, 100])], 1);
        let boosted =
            route_with_attrs_many(&[(2, vec![2, 1, 0, 0, 100]), (5, vec![0, 0, 0, 200])], 2);
        let cfg = BestPathConfig::default();
        let routes = [plain, boosted];
        let best = BestPath::select(&routes, &cfg).unwrap();
        assert_eq!(
            best.origin.peer, 2,
            "LOCAL_PREF 200 on an eBGP route must beat the 100 default"
        );

        // Symmetrically, an inbound policy that LOWERS LOCAL_PREF below
        // the default loses against an untouched eBGP route.
        let demoted =
            route_with_attrs_many(&[(2, vec![2, 1, 0, 0, 100]), (5, vec![0, 0, 0, 50])], 1);
        let untouched = route_with_attrs_many(&[(2, vec![2, 1, 0, 0, 100])], 2);
        let routes = [demoted, untouched];
        let best = BestPath::select(&routes, &cfg).unwrap();
        assert_eq!(
            best.origin.peer, 2,
            "LOCAL_PREF 50 on an eBGP route must lose to the 100 default"
        );
    }

    #[test]
    fn igp_origin_beats_incomplete() {
        let igp = route_with_attr(1, vec![0], 1); // IGP=0
        let inc = route_with_attr(1, vec![2], 2); // INCOMPLETE=2
        let cfg = BestPathConfig::default();
        let routes = [igp, inc];
        let best = BestPath::select(&routes, &cfg).unwrap();
        assert_eq!(best.origin.peer, 1);
    }

    #[test]
    fn deterministic_originator_id_breaks_tie() {
        let a = route_with_attrs_many(&[(2, vec![2, 1, 0, 0, 100]), (9, vec![0, 0, 0, 1])], 1);
        let b = route_with_attrs_many(&[(2, vec![2, 1, 0, 0, 100]), (9, vec![0, 0, 0, 2])], 2);
        let cfg = BestPathConfig::default();
        let routes = [a, b];
        let best = BestPath::select(&routes, &cfg).unwrap();
        assert_eq!(best.origin.peer, 1);
    }

    /// RFC 4456 section 9 / RFC 5004 step 10: a route without ORIGINATOR_ID
    /// compares on the advertising peer's BGP Identifier (the
    /// FRR/BIRD substitution, carried as the `LrPeerBgpId` private
    /// tag). Without the substitution every such route compared as
    /// identifier 0 and beat every real router id.
    #[test]
    fn deterministic_step10_substitutes_peer_bgp_id_without_originator() {
        // Two eBGP-shaped routes (no ORIGINATOR_ID), different peer
        // BGP ids: the lower id wins regardless of insertion order.
        let a = route_with_attrs_many(
            &[
                (2, vec![2, 1, 0, 0, 100]),
                (247, 0x0b00_0002u32.to_be_bytes().to_vec()),
            ],
            1,
        );
        let b = route_with_attrs_many(
            &[
                (2, vec![2, 1, 0, 0, 100]),
                (247, 0x0a00_0001u32.to_be_bytes().to_vec()),
            ],
            2,
        );
        let cfg = BestPathConfig::default();
        let routes = [a.clone(), b.clone()];
        let best = BestPath::select(&routes, &cfg).unwrap();
        assert_eq!(best.origin.peer, 2, "the lower peer BGP Identifier wins");
        let routes = [b, a];
        let best = BestPath::select(&routes, &cfg).unwrap();
        assert_eq!(best.origin.peer, 2, "insertion order does not matter");

        // ORIGINATOR_ID still takes precedence over the substitute.
        let reflected = route_with_attrs_many(
            &[
                (2, vec![2, 1, 0, 0, 100]),
                (9, vec![0, 0, 0, 9]),
                (247, 0x0c00_0000u32.to_be_bytes().to_vec()),
            ],
            3,
        );
        let plain = route_with_attrs_many(
            &[
                (2, vec![2, 1, 0, 0, 100]),
                (247, 0x0a00_0001u32.to_be_bytes().to_vec()),
            ],
            4,
        );
        let routes = [reflected, plain];
        let best = BestPath::select(&routes, &cfg).unwrap();
        assert_eq!(
            best.origin.peer, 3,
            "ORIGINATOR_ID 9 beats the lower substitute id"
        );
    }

    #[test]
    fn rank_is_stable_across_insertion_order() {
        let a = route_with_attr(2, vec![2, 1, 0, 0, 100], 1);
        let b = route_with_attr(2, vec![2, 1, 0, 0, 100], 2);
        let cfg = BestPathConfig::default();
        let set_one = [a.clone(), b.clone()];
        let set_two = [b, a];
        let one = BestPath::rank(&set_one, &cfg);
        let two = BestPath::rank(&set_two, &cfg);
        assert_eq!(
            one.iter().map(|r| r.origin.peer).collect::<Vec<_>>(),
            two.iter().map(|r| r.origin.peer).collect::<Vec<_>>()
        );
    }

    /// Add-Path ranking: the first entry is always `select`'s winner.
    #[test]
    fn rank_head_equals_select() {
        let a = route_with_attr(2, vec![2, 3, 0, 0, 100, 0, 0, 200, 0, 0], 1);
        let b = route_with_attr(2, vec![2, 1, 0, 0, 100], 2);
        let cfg = BestPathConfig::default();
        let set = [a, b];
        let ranked = BestPath::rank(&set, &cfg);
        let owned: Vec<Route> = ranked.into_iter().cloned().collect();
        assert_eq!(
            ranked_head_peer(&owned, &cfg),
            BestPath::select(&set, &cfg).unwrap().origin.peer
        );
        assert_eq!(owned.len(), 2);
    }

    fn ranked_head_peer(routes: &[Route], cfg: &BestPathConfig) -> u64 {
        BestPath::select(routes, cfg).unwrap().origin.peer
    }

    /// The MED triangle: three paths from two neighbor ASes whose
    /// pairwise comparisons cycle. A and C share neighbor AS 1 (their
    /// MEDs compare - C wins), B comes from AS 2 (its MED never
    /// compares against A or C, so the peer tiebreak orders both
    /// pairs), and the handle order makes A < B and B < C while
    /// C < A. RFC 4271 section 9.1.2.2 (c) allows exactly this shape, so the
    /// comparator stays as-is - but `sort_by` aborts on inconsistent
    /// comparators, which is why `rank` orders through `stable_rank`.
    /// This test pins the cycle (so a future change that breaks the
    /// same-neighbor rule can't silently pass) and proves the ranking
    /// entry points survive every permutation of it.
    #[test]
    fn med_triangle_cycles_but_rank_survives_every_permutation() {
        let cfg = BestPathConfig::default();
        // AS_PATH = AS_SEQUENCE [AS 1] / [AS 2]; MED = 30/20/10.
        // (The AS segment is 2 header octets + 4 octets per 4-byte AS.)
        let a = route_with_attrs_many(&[(2, vec![2, 1, 0, 0, 0, 1]), (4, vec![0, 0, 0, 30])], 1);
        let b = route_with_attrs_many(&[(2, vec![2, 1, 0, 0, 0, 2]), (4, vec![0, 0, 0, 20])], 2);
        let c = route_with_attrs_many(&[(2, vec![2, 1, 0, 0, 0, 1]), (4, vec![0, 0, 0, 10])], 3);
        // Pin the cycle itself: the same-neighbor pair resolves on
        // MED, the cross-neighbor pairs fall through to the peer
        // tiebreak.
        assert_eq!(BestPath::compare(&a, &b, &cfg), Ordering::Less);
        assert_eq!(BestPath::compare(&b, &c, &cfg), Ordering::Less);
        assert_eq!(BestPath::compare(&c, &a, &cfg), Ordering::Less);
        // Every permutation must rank (a `sort_by` fed this comparator
        // aborts) and agree with `select` on the winner - the
        // insertion walk keeps the head equal to the incumbent scan.
        for set in [
            [a.clone(), b.clone(), c.clone()],
            [a.clone(), c.clone(), b.clone()],
            [b.clone(), a.clone(), c.clone()],
            [b.clone(), c.clone(), a.clone()],
            [c.clone(), a.clone(), b.clone()],
            [c.clone(), b.clone(), a.clone()],
        ] {
            let ranked = BestPath::rank(&set, &cfg);
            assert_eq!(ranked.len(), 3);
            assert_eq!(
                ranked[0].origin.peer,
                BestPath::select(&set, &cfg).unwrap().origin.peer,
                "rank head must be select's winner for input {:?}",
                set.iter().map(|r| r.origin.peer).collect::<Vec<_>>()
            );
        }
    }

    /// `select` keeps the incumbent on a full tie: two Add-Path paths
    /// from one peer that tie through every step compare `Equal`, and
    /// the first-seen path keeps the slot (RFC 5004 stability - the
    /// existing route wins). `min_by` returned the *last* of the
    /// equally-best paths, flipping the winner with iteration order.
    #[test]
    fn select_keeps_the_incumbent_on_a_full_tie() {
        let cfg = BestPathConfig::default();
        let mut first = route_with_attrs_many(&[(2, vec![2, 1, 0, 0, 100])], 1);
        first.path_id = 41;
        let mut second = route_with_attrs_many(&[(2, vec![2, 1, 0, 0, 100])], 1);
        second.path_id = 7;
        assert_eq!(BestPath::compare(&first, &second, &cfg), Ordering::Equal);
        let set = [first, second];
        assert_eq!(BestPath::select(&set, &cfg).unwrap().path_id, 41);
        // The same rule orders the ranking: ties keep input order.
        let ranked = BestPath::rank(&set, &cfg);
        assert_eq!(ranked[0].path_id, 41);
        assert_eq!(ranked[1].path_id, 7);
    }

    /// Step 12 breaks the final tie on the peer's transport source
    /// address (RFC 4271 section 9.1.2.2 (g)'s last resort), not on the session
    /// handle - a per-run counter whose order depends on which
    /// session was configured first. Two paths identical through
    /// every other step: the lower address wins regardless of handle
    /// order and regardless of input order.
    #[test]
    fn lowest_peer_address_breaks_the_final_tie() {
        let cfg = BestPathConfig::default();
        let low_addr_high_handle = route_with_peer_source(
            vec![2, 1, 0, 0, 1],
            None,
            Some(lr_core::addr::IpAddr::V4([1, 2, 3, 4])),
            9,
        );
        let high_addr_low_handle = route_with_peer_source(
            vec![2, 1, 0, 0, 1],
            None,
            Some(lr_core::addr::IpAddr::V4([10, 0, 0, 1])),
            2,
        );
        let set = [low_addr_high_handle.clone(), high_addr_low_handle.clone()];
        assert_eq!(BestPath::select(&set, &cfg).unwrap().origin.peer, 9);
        let reversed = [high_addr_low_handle, low_addr_high_handle];
        assert_eq!(BestPath::select(&reversed, &cfg).unwrap().origin.peer, 9);
        // The pairwise form: the address decides, not the handle.
        assert_eq!(BestPath::compare(&set[0], &set[1], &cfg), Ordering::Less);
    }

    #[test]
    fn multipath_returns_one_by_default() {
        let a = route_with_attr(2, vec![2, 1, 0, 0, 100], 1);
        let b = route_with_attr(2, vec![2, 1, 0, 0, 100], 2);
        let cfg = BestPathConfig::default();
        let routes = [a, b];
        let mp = BestPath::multipath(&routes, &cfg).unwrap();
        assert_eq!(mp.len(), 1);
    }

    #[test]
    fn multipath_returns_more_when_enabled() {
        let a = route_with_attr(2, vec![2, 1, 0, 0, 100], 1);
        let b = route_with_attr(2, vec![2, 1, 0, 0, 100], 2);
        let cfg = BestPathConfig {
            multipath: 8,
            ..Default::default()
        };
        let routes = [a, b];
        let mp = BestPath::multipath(&routes, &cfg).unwrap();
        assert_eq!(mp.len(), 2);
    }

    /// Production shape: every learned route carries the advertising
    /// peer's BGP Identifier under the private `LrPeerBgpId` tag, so two
    /// peers always present different identifiers. The router-id step
    /// orders the best-path selection but never gates multipath
    /// eligibility (FRR's `paths_eq` is set at its maximum-path step,
    /// before its router-id step 15) - otherwise eBGP ECMP across a
    /// dual-homed pair could never form. The two routes below carry the
    /// same AS_PATH, origin and (absent) MED with different peer BGP
    /// Identifiers; both must join the multipath set.
    #[test]
    fn multipath_survives_different_peer_bgp_ids() {
        let a = route_with_attrs_many(
            &[
                (2, vec![2, 1, 0, 0, 100]),
                (247, 0x0a000001u32.to_be_bytes().to_vec()),
            ],
            1,
        );
        let b = route_with_attrs_many(
            &[
                (2, vec![2, 1, 0, 0, 100]),
                (247, 0x0a000002u32.to_be_bytes().to_vec()),
            ],
            2,
        );
        let cfg = BestPathConfig {
            multipath: 8,
            ..Default::default()
        };
        let routes = [a, b];
        let mp = BestPath::multipath(&routes, &cfg).unwrap();
        assert_eq!(
            mp.len(),
            2,
            "a BGP-Identifier difference must not deny ECMP"
        );
        // The full comparison still orders the two (router-id step):
        // the lower identifier is the best path.
        let ranked = BestPath::rank(&routes, &cfg);
        assert_eq!(ranked[0].origin.peer, 1, "lower peer BGP id wins best-path");
    }

    /// Two reflected routes with different CLUSTER_LIST lengths stay
    /// non-equal for multipath (the documented lr contract, FRR's
    /// same-cluster-length mode): the cluster list stands in for the
    /// reflection distance.
    #[test]
    fn multipath_still_requires_equal_cluster_lists() {
        // CLUSTER_LIST attribute (type 10): one vs two cluster ids.
        let a = route_with_attrs_many(
            &[
                (2, vec![2, 1, 0, 0, 100]),
                (10, vec![0, 0, 0, 1]),
                (247, 0x0a000001u32.to_be_bytes().to_vec()),
            ],
            1,
        );
        let b = route_with_attrs_many(
            &[
                (2, vec![2, 1, 0, 0, 100]),
                (10, vec![0, 0, 0, 1, 0, 0, 0, 2]),
                (247, 0x0a000002u32.to_be_bytes().to_vec()),
            ],
            2,
        );
        let cfg = BestPathConfig {
            multipath: 8,
            ..Default::default()
        };
        let routes = [a, b];
        let mp = BestPath::multipath(&routes, &cfg).unwrap();
        assert_eq!(mp.len(), 1, "cluster-list length still gates multipath");
    }

    /// RFC 9494 section 4.4: an LLGR_STALE route is least preferred - it loses
    /// to any non-stale candidate regardless of the other attributes, and only
    /// survives selection when no fresh route exists.
    #[test]
    fn llgr_stale_route_is_least_preferred() {
        let llgr_stale = Community::LLGR_STALE.0.to_be_bytes().to_vec();
        let path_2as = vec![2, 2, 0, 0, 0, 100, 0, 0, 0, 200]; // sequence: AS100, AS200
        let path_1as = vec![2, 1, 0, 0, 0, 100]; // sequence: AS100

        // The stale route has a *shorter* AS path; without section 4.4 it would
        // win. The fresh route must still be selected.
        let fresh = route_with_attrs_many(&[(2, path_2as.clone())], 1);
        let stale = route_with_attrs_many(&[(2, path_1as.clone()), (8, llgr_stale)], 2);
        let cfg = BestPathConfig::default();
        let fresh_set = [fresh, stale];
        let best = BestPath::select(&fresh_set, &cfg).unwrap();
        assert_eq!(best.origin.peer, 1, "fresh route must beat the stale one");

        // Only stale candidates remain: the normal tiebreakers (shorter AS
        // path) decide between them.
        let stale_long = route_with_attrs_many(
            &[
                (2, path_2as),
                (8, Community::LLGR_STALE.0.to_be_bytes().to_vec()),
            ],
            2,
        );
        let stale_short = route_with_attrs_many(
            &[
                (2, path_1as),
                (8, Community::LLGR_STALE.0.to_be_bytes().to_vec()),
            ],
            3,
        );
        let stale_set = [stale_long, stale_short];
        let best = BestPath::select(&stale_set, &cfg).unwrap();
        assert_eq!(best.origin.peer, 3);
    }

    /// RFC 8326 section 4: a route carrying GRACEFUL_SHUTDOWN is the least
    /// preferred - it loses to any untagged candidate regardless of the
    /// other attributes, and only survives selection when every
    /// candidate carries the community (the normal tiebreakers then
    /// decide between them).
    #[test]
    fn graceful_shutdown_route_is_least_preferred() {
        let gshut = Community::GRACEFUL_SHUTDOWN.0.to_be_bytes().to_vec();
        let path_2as = vec![2, 2, 0, 0, 0, 100, 0, 0, 0, 200]; // sequence: AS100, AS200
        let path_1as = vec![2, 1, 0, 0, 0, 100]; // sequence: AS100

        // The shutdown route has a *shorter* AS path; without the section 4
        // step it would win. The fresh route must be selected.
        let fresh = route_with_attrs_many(&[(2, path_2as.clone())], 1);
        let shutdown = route_with_attrs_many(&[(2, path_1as.clone()), (8, gshut.clone())], 2);
        let cfg = BestPathConfig::default();
        let fresh_set = [fresh, shutdown];
        let best = BestPath::select(&fresh_set, &cfg).unwrap();
        assert_eq!(
            best.origin.peer, 1,
            "fresh route must beat the shutdown one"
        );

        // Only shutdown candidates remain: the normal tiebreakers
        // (shorter AS path) decide between them.
        let shutdown_long = route_with_attrs_many(
            &[
                (2, path_2as),
                (8, Community::GRACEFUL_SHUTDOWN.0.to_be_bytes().to_vec()),
            ],
            2,
        );
        let shutdown_short = route_with_attrs_many(&[(2, path_1as), (8, gshut)], 3);
        let shutdown_set = [shutdown_long, shutdown_short];
        let best = BestPath::select(&shutdown_set, &cfg).unwrap();
        assert_eq!(best.origin.peer, 3);
    }

    /// RFC 8326 section 4 de-preference is a SHOULD: `BestPathConfig` lets an
    /// embedder opt out, restoring the plain RFC 4271 decision process
    /// where the community is inert for selection.
    #[test]
    fn graceful_shutdown_de_preference_can_be_disabled() {
        let gshut = Community::GRACEFUL_SHUTDOWN.0.to_be_bytes().to_vec();
        let fresh = route_with_attr(2, vec![2, 2, 0, 0, 0, 100, 0, 0, 0, 200], 1); // 2 AS
        let shutdown = route_with_attrs_many(&[(2, vec![2, 1, 0, 0, 0, 100]), (8, gshut)], 2); // 1 AS
        let cfg = BestPathConfig {
            graceful_shutdown_least_preferred: false,
            ..Default::default()
        };
        let routes = [fresh, shutdown];
        let best = BestPath::select(&routes, &cfg).unwrap();
        assert_eq!(
            best.origin.peer, 2,
            "with the step disabled the shorter AS path wins even though it carries GS"
        );
    }

    /// RFC 8326 section 4 in the multipath comparator: a GS-tagged path never
    /// joins an equal-cost set alongside a fresh path (it only ties with
    /// another GS-tagged path when `multipath_relax` bridges the neighbor
    /// check).
    #[test]
    fn graceful_shutdown_excluded_from_multipath() {
        let gshut = Community::GRACEFUL_SHUTDOWN.0.to_be_bytes().to_vec();
        let a = route_with_attr(2, vec![2, 1, 0, 0, 100], 1);
        let b = route_with_attrs_many(&[(2, vec![2, 1, 0, 0, 100]), (8, gshut)], 2);
        let cfg = BestPathConfig {
            multipath: 8,
            multipath_relax: true,
            ..Default::default()
        };
        let routes = [a, b];
        let mp = BestPath::multipath(&routes, &cfg).unwrap();
        assert_eq!(mp.len(), 1, "the GS-tagged path must stay out of the set");
        assert_eq!(mp[0].origin.peer, 1);
    }

    // ===========================================================================
    // Step 7 - Lowest IGP metric to NEXT_HOP (RFC 4271 section 9.1.2.2 step
    // (e))
    // ===========================================================================

    /// Helper: build a route carrying the same AS_PATH but a different
    /// private `LrIgpMetric` tag. The metric is encoded as a 4-byte
    /// big-endian u32 (matching `PathAttributes::set_igp_metric`'s wire
    /// shape - the test goes through the same `Attributes` insert so
    /// `PathAttributes::igp_metric()` decodes it back symmetrically).
    fn route_with_igp_metric(as_path: Vec<u8>, metric: Option<u32>, peer: u64) -> Route {
        let mut attrs = Attributes::new();
        attrs.insert(Attribute {
            tag: lr_core::attr::AttrTag(2),
            flags: 0,
            value: as_path,
        });
        if let Some(m) = metric {
            attrs.insert(Attribute {
                tag: lr_core::attr::AttrTag(AttrType::LrIgpMetric.to_u8()),
                flags: 0,
                value: m.to_be_bytes().to_vec(),
            });
        }
        Route {
            key: RouteKey::new(Prefix::new_v4([10, 0, 0, 0], 8), NlriFamily::IPV4_UNICAST),
            origin: RouteOrigin { proto: 0, peer },
            protocol: Protocol::Bgp,
            preference: Preference::new(20, 0),
            next_hop: None,
            attributes: attrs,
            age_ms: 0,
            path_id: 0,
            tag: None,
        }
    }

    /// RFC 4271 section 9.1.2.2 step (e): a path whose IGP metric to NEXT_HOP
    /// is lower wins over one whose metric is higher. Both routes carry
    /// the same AS_PATH so the upstream steps (LOCAL_PREF / AS_PATH
    /// length / ORIGIN / MED / eBGP-over-iBGP) all tie; step 7 is the
    /// deciding factor.
    #[test]
    fn lower_igp_metric_wins() {
        let near = route_with_igp_metric(vec![2, 1, 0, 0, 100], Some(50), 1);
        let far = route_with_igp_metric(vec![2, 1, 0, 0, 100], Some(500), 2);
        let cfg = BestPathConfig::default();
        let routes = [near, far];
        let best = BestPath::select(&routes, &cfg).unwrap();
        assert_eq!(
            best.origin.peer, 1,
            "lower IGP metric to NEXT_HOP wins at step 7"
        );
    }

    /// An absent `LrIgpMetric` tag is treated as `u32::MAX` (worst), so
    /// a route with no metric loses to one with a real metric; both
    /// absent ties through to step 8.
    #[test]
    fn absent_igp_metric_is_treated_as_worst() {
        let with_metric = route_with_igp_metric(vec![2, 1, 0, 0, 100], Some(99), 1);
        let no_metric = route_with_igp_metric(vec![2, 1, 0, 0, 100], None, 2);
        let cfg = BestPathConfig::default();
        let routes = [with_metric, no_metric];
        let best = BestPath::select(&routes, &cfg).unwrap();
        assert_eq!(
            best.origin.peer, 1,
            "an absent IGP metric (u32::MAX) loses to any real metric"
        );
    }

    /// Disabling `compare_igp_metric` skips the step entirely - both
    /// routes tie at step 7 and fall through to step 8 and beyond; the
    /// tiebreaker (router-id / peer-id) picks the lower peer-id (peer 1).
    /// This mirrors FRR's `bgp bestpath as-path ignore-igp-metric` knob
    /// (there is no RFC for the skip - the RFC mandates the step, the
    /// skip is a test-scenario opt-out).
    #[test]
    fn compare_igp_metric_can_be_disabled() {
        let near = route_with_igp_metric(vec![2, 1, 0, 0, 100], Some(50), 2);
        let far = route_with_igp_metric(vec![2, 1, 0, 0, 100], Some(500), 1);
        let cfg = BestPathConfig {
            compare_igp_metric: false,
            ..Default::default()
        };
        let routes = [near, far];
        let best = BestPath::select(&routes, &cfg).unwrap();
        assert_eq!(
            best.origin.peer, 1,
            "step 7 skipped - lower peer-id wins via step 12's tiebreaker"
        );
    }

    // ===========================================================================
    // Step 8 - Prefer paths whose NEXT_HOP equals the peer's source address
    // (lr's tiebreak past the RFC 4271 section 9.1.2.2 (a)-(g) list)
    // ===========================================================================

    /// Helper: build a route with the same AS_PATH but a different
    /// private `LrPeerSourceAddress` tag and `next_hop`. The peer source
    /// is encoded as a 4-byte (IPv4) or 16-byte (IPv6) raw `IpAddr` -
    /// matching `PathAttributes::set_peer_source_address`'s wire shape.
    fn route_with_peer_source(
        as_path: Vec<u8>,
        next_hop: Option<lr_core::addr::IpAddr>,
        peer_source: Option<lr_core::addr::IpAddr>,
        peer: u64,
    ) -> Route {
        let mut attrs = Attributes::new();
        attrs.insert(Attribute {
            tag: lr_core::attr::AttrTag(2),
            flags: 0,
            value: as_path,
        });
        if let Some(src) = peer_source {
            let value: Vec<u8> = match src {
                lr_core::addr::IpAddr::V4(b) => b.to_vec(),
                lr_core::addr::IpAddr::V6(b) => b.to_vec(),
            };
            attrs.insert(Attribute {
                tag: lr_core::attr::AttrTag(AttrType::LrPeerSourceAddress.to_u8()),
                flags: 0,
                value,
            });
        }
        Route {
            key: RouteKey::new(Prefix::new_v4([10, 0, 0, 0], 8), NlriFamily::IPV4_UNICAST),
            origin: RouteOrigin { proto: 0, peer },
            protocol: Protocol::Bgp,
            preference: Preference::new(20, 0),
            next_hop,
            attributes: attrs,
            age_ms: 0,
            path_id: 0,
            tag: None,
        }
    }

    /// lr's step-8 tiebreak (past the RFC list): a path whose NEXT_HOP
    /// equals its peer's source address wins over one whose NEXT_HOP
    /// points elsewhere - the matched path is the route the peer
    /// originated (interior cost zero by construction); the unmatched
    /// path is one the peer re-advertises.
    #[test]
    fn next_hop_equal_to_peer_source_wins() {
        // Peer 1's transport source is 192.0.2.1; the route's NEXT_HOP
        // matches it - peer 1 originated the route.
        let originated = route_with_peer_source(
            vec![2, 1, 0, 0, 100],
            Some(lr_core::addr::IpAddr::V4([192, 0, 2, 1])),
            Some(lr_core::addr::IpAddr::V4([192, 0, 2, 1])),
            1,
        );
        // Peer 2's transport source is 192.0.2.2; the route's NEXT_HOP
        // is 192.0.2.254 - peer 2 re-advertises a route whose NEXT_HOP
        // points at a different router.
        let re_advertised = route_with_peer_source(
            vec![2, 1, 0, 0, 100],
            Some(lr_core::addr::IpAddr::V4([192, 0, 2, 254])),
            Some(lr_core::addr::IpAddr::V4([192, 0, 2, 2])),
            2,
        );
        let cfg = BestPathConfig::default();
        let routes = [originated, re_advertised];
        let best = BestPath::select(&routes, &cfg).unwrap();
        assert_eq!(
            best.origin.peer, 1,
            "a route whose NEXT_HOP equals its peer's source address wins at step 8"
        );
    }

    /// Step 8 also fires for IPv6 next-hops: a route whose NEXT_HOP is
    /// the IPv6 peer source wins over one whose NEXT_HOP differs.
    #[test]
    fn next_hop_equal_to_peer_source_wins_ipv6() {
        let v6_originated = route_with_peer_source(
            vec![2, 1, 0, 0, 100],
            Some(lr_core::addr::IpAddr::V6([
                0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
            ])),
            Some(lr_core::addr::IpAddr::V6([
                0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
            ])),
            1,
        );
        let v6_re_advertised = route_with_peer_source(
            vec![2, 1, 0, 0, 100],
            Some(lr_core::addr::IpAddr::V6([
                0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0xfe,
            ])),
            Some(lr_core::addr::IpAddr::V6([
                0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2,
            ])),
            2,
        );
        let cfg = BestPathConfig::default();
        let routes = [v6_originated, v6_re_advertised];
        let best = BestPath::select(&routes, &cfg).unwrap();
        assert_eq!(
            best.origin.peer, 1,
            "IPv6 NEXT_HOP matching the IPv6 peer source wins at step 8"
        );
    }

    /// An absent `LrPeerSourceAddress` tag makes the match check
    /// false for both routes - neither matches, so step 8 ties
    /// through to the remaining tiebreakers. The lower peer-id (peer
    /// 1) wins via step 12's last-resort tiebreaker.
    #[test]
    fn absent_peer_source_skips_step_8() {
        let a = route_with_peer_source(
            vec![2, 1, 0, 0, 100],
            Some(lr_core::addr::IpAddr::V4([192, 0, 2, 1])),
            None,
            2,
        );
        let b = route_with_peer_source(
            vec![2, 1, 0, 0, 100],
            Some(lr_core::addr::IpAddr::V4([192, 0, 2, 1])),
            None,
            1,
        );
        let cfg = BestPathConfig::default();
        let routes = [a, b];
        let best = BestPath::select(&routes, &cfg).unwrap();
        assert_eq!(
            best.origin.peer, 1,
            "absent peer source on both routes - step 8 ties; lower peer-id wins"
        );
    }

    /// Disabling `prefer_next_hop_self` skips step 8 entirely - both
    /// routes tie at step 8 and fall through to step 9+, where the
    /// lower peer-id wins (peer 1).
    #[test]
    fn prefer_next_hop_self_can_be_disabled() {
        let matched = route_with_peer_source(
            vec![2, 1, 0, 0, 100],
            Some(lr_core::addr::IpAddr::V4([192, 0, 2, 1])),
            Some(lr_core::addr::IpAddr::V4([192, 0, 2, 1])),
            2,
        );
        let unmatched = route_with_peer_source(
            vec![2, 1, 0, 0, 100],
            Some(lr_core::addr::IpAddr::V4([192, 0, 2, 254])),
            Some(lr_core::addr::IpAddr::V4([192, 0, 2, 2])),
            1,
        );
        let cfg = BestPathConfig {
            prefer_next_hop_self: false,
            ..Default::default()
        };
        let routes = [matched, unmatched];
        let best = BestPath::select(&routes, &cfg).unwrap();
        assert_eq!(
            best.origin.peer, 2,
            "step 8 disabled - the tie falls to step 12, and the lower \
             peer address (192.0.2.1 on the matched path) outranks the \
             lower session handle"
        );
    }

    /// Step 8 in the multipath comparator: a path whose NEXT_HOP does
    /// not match its peer source cannot join an equal-cost set with one
    /// that does. The matched path wins outright at step 8, so the
    /// unmatched one stays out of the multipath group.
    #[test]
    fn next_hop_self_excludes_unmatched_from_multipath() {
        let matched = route_with_peer_source(
            vec![2, 1, 0, 0, 100],
            Some(lr_core::addr::IpAddr::V4([192, 0, 2, 1])),
            Some(lr_core::addr::IpAddr::V4([192, 0, 2, 1])),
            1,
        );
        let unmatched = route_with_peer_source(
            vec![2, 1, 0, 0, 100],
            Some(lr_core::addr::IpAddr::V4([192, 0, 2, 254])),
            Some(lr_core::addr::IpAddr::V4([192, 0, 2, 2])),
            2,
        );
        let cfg = BestPathConfig {
            multipath: 8,
            multipath_relax: true,
            ..Default::default()
        };
        let routes = [matched, unmatched];
        let mp = BestPath::multipath(&routes, &cfg).unwrap();
        assert_eq!(mp.len(), 1, "the unmatched path stays out of the set");
        assert_eq!(mp[0].origin.peer, 1);
    }

    // ===== issue #99 - peer-health tiering =====

    fn route_with_tier(tier: Option<u8>, peer: u64) -> Route {
        let mut attrs = Attributes::new();
        attrs.insert(Attribute {
            tag: lr_core::attr::AttrTag(2),
            flags: 0,
            value: vec![2, 1, 0, 0, 100],
        });
        if let Some(t) = tier {
            attrs.insert(Attribute {
                tag: lr_core::attr::AttrTag(244),
                flags: 0,
                value: vec![t],
            });
        }
        Route {
            key: RouteKey::new(Prefix::new_v4([10, 0, 0, 0], 8), NlriFamily::IPV4_UNICAST),
            origin: RouteOrigin { proto: 0, peer },
            protocol: Protocol::Bgp,
            preference: Preference::new(20, 0),
            next_hop: None,
            attributes: attrs,
            age_ms: 0,
            path_id: 0,
            tag: None,
        }
    }

    fn route_with_tier_and_stale(tier: u8, stale: bool, peer: u64) -> Route {
        let mut attrs = Attributes::new();
        attrs.insert(Attribute {
            tag: lr_core::attr::AttrTag(2),
            flags: 0,
            value: vec![2, 1, 0, 0, 100],
        });
        attrs.insert(Attribute {
            tag: lr_core::attr::AttrTag(244),
            flags: 0,
            value: vec![tier],
        });
        attrs.insert(Attribute {
            tag: lr_core::attr::AttrTag(243),
            flags: 0,
            value: vec![if stale { 1 } else { 0 }],
        });
        Route {
            key: RouteKey::new(Prefix::new_v4([10, 0, 0, 0], 8), NlriFamily::IPV4_UNICAST),
            origin: RouteOrigin { proto: 0, peer },
            protocol: Protocol::Bgp,
            preference: Preference::new(20, 0),
            next_hop: None,
            attributes: attrs,
            age_ms: 0,
            path_id: 0,
            tag: None,
        }
    }

    #[test]
    fn tiered_candidates_prefers_l0() {
        let l0 = route_with_tier(None, 1);
        let l1 = route_with_tier(Some(1), 2);
        let routes = [l0, l1];
        let cfg = BestPathConfig::default();
        let best = BestPath::select_tiered(&routes, &cfg).unwrap();
        assert_eq!(best.origin.peer, 1, "L0 candidate wins over L1");
    }

    #[test]
    fn tiered_candidates_falls_back_when_all_degraded() {
        let a = route_with_tier(Some(2), 1);
        let b = route_with_tier(Some(2), 2);
        let routes = [a, b];
        let cfg = BestPathConfig::default();
        let best = BestPath::select_tiered(&routes, &cfg).unwrap();
        assert_eq!(best.origin.peer, 1, "fall-back picks the lower peer-id");
    }

    #[test]
    fn rank_tiered_excludes_degraded_when_l0_present() {
        let l0 = route_with_tier(None, 1);
        let l1 = route_with_tier(Some(1), 2);
        let routes = [l0, l1];
        let cfg = BestPathConfig::default();
        let ranked = BestPath::rank_tiered(&routes, &cfg);
        assert_eq!(ranked.len(), 1);
        assert_eq!(ranked[0].origin.peer, 1);
    }

    /// `tiered_retain` answers exactly the set `tiered_candidates`
    /// does - the in-place and borrowed forms of one restriction.
    #[test]
    fn tiered_retain_matches_tiered_candidates() {
        let routes = vec![
            route_with_tier(None, 1),
            route_with_tier(Some(1), 2),
            route_with_tier(Some(2), 3),
        ];
        let borrowed = BestPath::tiered_candidates(&routes);
        let mut owned = routes.clone();
        BestPath::tiered_retain(&mut owned);
        assert_eq!(owned.len(), borrowed.len());
        assert_eq!(
            owned.iter().map(|r| r.origin.peer).collect::<Vec<_>>(),
            borrowed.iter().map(|r| r.origin.peer).collect::<Vec<_>>()
        );
        // The all-degraded fallback keeps every candidate.
        let mut all_degraded = vec![route_with_tier(Some(2), 1), route_with_tier(Some(3), 2)];
        BestPath::tiered_retain(&mut all_degraded);
        assert_eq!(all_degraded.len(), 2, "all candidates kept in the fallback");
    }

    #[test]
    fn multipath_tiered_excludes_stale_paths() {
        let fresh1 = route_with_tier_and_stale(0, false, 1);
        let stale = route_with_tier_and_stale(0, true, 2);
        let fresh2 = route_with_tier_and_stale(0, false, 3);
        let routes = [fresh1, stale, fresh2];
        let cfg = BestPathConfig {
            multipath: 8,
            multipath_relax: true,
            ..Default::default()
        };
        let mp = BestPath::multipath_tiered(&routes, &cfg).unwrap();
        assert_eq!(mp.len(), 2, "stale path excluded from ECMP");
        assert!(mp.iter().all(|r| r.origin.peer != 2));
    }

    #[test]
    fn multipath_tiered_keeps_stale_best_when_sole_candidate() {
        let stale = route_with_tier_and_stale(0, true, 1);
        let routes = [stale];
        let cfg = BestPathConfig {
            multipath: 8,
            multipath_relax: true,
            ..Default::default()
        };
        let mp = BestPath::multipath_tiered(&routes, &cfg).unwrap();
        assert_eq!(mp.len(), 1);
        assert_eq!(mp[0].origin.peer, 1);
    }
}
