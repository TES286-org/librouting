//! AS-external LSA origination and the external route calculation
//! (RFC 2328 section 12.4.3, section 16.4, section 16.5).
//!
//! An AS boundary router (ASBR) advertises routes learned from outside
//! OSPF by originating type-5 AS-external-LSAs. Unlike area-scoped LSAs,
//! type-5s flood across the whole AS: ABRs re-flood them into every
//! attached (non-stub) area. Their link-state ID is the external
//! destination's network address, with the RFC 2328 Appendix E
//! collision-remapping applied when two destinations share the network
//! address with different lengths - the same semantics as summary-LSAs
//! (see [`crate::abr`] and [`assign_external_lsa_ids`]).
//!
//! [`external_routes`] implements section 16.4 for one area: for every type-5
//! LSA it resolves the cost to the advertising ASBR - intra-area from the
//! section 16.1 SPF tree, inter-area from type-4 summary-ASBR-LSAs (section
//! 16.4 (b)) - validates the forwarding address against the section
//! 16.1/section 16.2 routing table (section 16.4 (c)) and produces
//! [`ExternalRoute`] candidates with type-1/type-2 metric semantics.
//!
//! All helpers target OSPFv2 LSA encodings (RFC 2328 section A.4.5 bodies).

use std::collections::BTreeMap;

use crate::abr::next_sequence;
use crate::lsa::{
    decode_as_external_body, decode_summary_lsa_body, encode_as_external_body,
    encode_summary_lsa_body, mask_to_prefix_len, prefix_len_to_mask, AsExternalEntry, Lsa,
    LsaHeader, LsaTypeV2,
};
use crate::lsdb::Lsdb;
use crate::spf::{summary_routes, SpfResult, VertexId};
use lr_core::addr::{IpAddr, Prefix};

/// LSInfinity - an external metric that means "unreachable" (section 16.4 (1)).
pub(crate) const LS_INFINITY: u32 = 0x00ff_ffff;

/// External metric type (RFC 2328 section 2.3).
///
/// Type 1 metrics are comparable with internal OSPF costs: the route cost
/// is the sum of the path to the ASBR and the external metric. Type 2
/// metrics (E-bit set) are considered "much greater" than any intra-AS
/// path - only the external metric counts, and the cost to the ASBR is a
/// tie-breaker. Type 1 routes always win over type 2 (section 16.4 (6)).
#[derive(Debug, Clone, Copy, PartialEq, Eq, PartialOrd, Ord)]
pub enum ExternalMetricType {
    /// Type 1: added to the internal cost (E-bit clear).
    Type1,
    /// Type 2: fixed external cost, larger than any internal path (E-bit set).
    Type2,
}

impl ExternalMetricType {
    /// Whether the E-bit (RFC 2328 section A.4.5) must be set for this type.
    pub fn e_bit(self) -> bool {
        self == Self::Type2
    }

    pub fn from_e_bit(e: bool) -> Self {
        if e {
            Self::Type2
        } else {
            Self::Type1
        }
    }
}

/// One externally redistributed destination (RFC 2328 section 12.4.3).
///
/// The metric is capped just below LSInfinity (`0x00ff_ffff`), which is
/// reserved to mean "unreachable". A forwarding address of `0.0.0.0`
/// routes traffic to the ASBR itself; otherwise traffic is forwarded to
/// that address, which must be reachable through OSPF (section 16.4 (c)).
///
/// `p_bit` only matters when the destination is redistributed into an
/// NSSA as a type-7 LSA (RFC 3101 section 2.4): set means the originator asks
/// border routers to translate the LSA into a type-5 - which then
/// requires a non-zero `forwarding_addr` (section 2.3).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct ExternalDestination {
    pub prefix: Prefix,
    pub metric: u32,
    pub metric_type: ExternalMetricType,
    /// 0 means "forward to the ASBR".
    pub forwarding_addr: u32,
    pub route_tag: u32,
    /// Ask NSSA border routers to translate the type-7 into a type-5
    /// (RFC 3101 section 2.4). Ignored for type-5 origination.
    pub p_bit: bool,
}

impl ExternalDestination {
    pub fn new(prefix: Prefix, metric: u32, metric_type: ExternalMetricType) -> Self {
        Self {
            prefix,
            metric: metric.min(0x00ff_fffe),
            metric_type,
            forwarding_addr: 0,
            route_tag: 0,
            p_bit: true,
        }
    }
}

/// Originate a type-5 AS-external-LSA with an explicit Link State ID
/// (RFC 2328 section 12.4.3 + Appendix E).
///
/// `link_state_id` is the 32-bit LS-ID the caller chose via
/// [`assign_external_lsa_ids`] (or the destination's network address when
/// no collision is possible - see [`originate_external_lsa`]). The body's
/// `network_mask` field still carries the destination's mask so peers can
/// disambiguate colliding LS-IDs (the destination is `ls_id & mask`,
/// RFC 2328 section 16.4).
///
/// `prev_seq` carries the sequence number of the router's current instance for
/// this link-state ID (if any): the new LSA continues the sequence space,
/// otherwise it starts at sequence number (RFC 2328 section 12.1.2). The
/// returned LSA is finalized - length fixed, RFC 2328 section C.4 checksum
/// computed.
///
/// Returns `None` for non-IPv4 destinations or when the sequence space is
/// exhausted (the caller must flush the LSA and re-originate, section 12.1.2).
pub fn originate_external_lsa_with_id(
    router_id: u32,
    link_state_id: u32,
    dest: &ExternalDestination,
    prev_seq: Option<u32>,
) -> Option<Lsa> {
    if !matches!(dest.prefix.addr, IpAddr::V4(_)) {
        return None; // v2 link-state IDs are 32-bit IPv4 networks
    }
    let seq = next_sequence(prev_seq)?;
    let mask = prefix_len_to_mask(dest.prefix.prefix_len);
    let metric_word = if dest.metric_type.e_bit() {
        0x8000_0000
    } else {
        0
    } | (dest.metric & LS_INFINITY);
    let body = encode_as_external_body(&AsExternalEntry {
        network_mask: mask,
        metric: metric_word,
        forwarding_addr: dest.forwarding_addr,
        route_tag: dest.route_tag,
    });
    let mut lsa = Lsa {
        header: LsaHeader {
            ls_age: 0,
            options: 0x02,
            ls_type: LsaTypeV2::AsExternalLsa as u16,
            link_state_id,
            advertising_router: router_id,
            ls_sequence_number: seq,
            ls_checksum: 0,
            length: 0,
        },
        body,
    };
    lsa.finalize();
    Some(lsa)
}

/// Originate a type-5 AS-external-LSA for `dest` (RFC 2328 section 12.4.3).
///
/// This entry point uses the destination's network address (network
/// bits only) as the Link State ID. When the ASBR redistributes
/// overlapping prefixes (different lengths sharing the same network
/// address), the caller MUST instead compute the LS-ID via
/// [`assign_external_lsa_ids`] and call [`originate_external_lsa_with_id`];
/// otherwise the second LSA overwrites the first under the same
/// `(ls_type, ls_id, advertising_router)` LSDB key (RFC 2328 section
/// 12.1.6, Appendix E).
///
/// `prev_seq` carries the sequence number of the router's current instance for
/// this link-state ID (if any): the new LSA continues the sequence space,
/// otherwise it starts at sequence number (RFC 2328 section 12.1.2). The
/// returned LSA is finalized - length fixed, RFC 2328 section C.4 checksum
/// computed.
///
/// Returns `None` for non-IPv4 destinations or when the sequence space is
/// exhausted (the caller must flush the LSA and re-originate, section 12.1.2).
pub fn originate_external_lsa(
    router_id: u32,
    dest: &ExternalDestination,
    prev_seq: Option<u32>,
) -> Option<Lsa> {
    let IpAddr::V4(octets) = dest.prefix.addr else {
        return None; // v2 link-state IDs are 32-bit IPv4 networks
    };
    let mask = prefix_len_to_mask(dest.prefix.prefix_len);
    let network = u32::from_be_bytes(octets) & mask;
    originate_external_lsa_with_id(router_id, network, dest, prev_seq)
}

/// Assign unique Link State IDs to a batch of type-5 AS-external-LSA (or
/// area-scoped type-7) destinations, applying the RFC 2328 Appendix E
/// collision-remapping algorithm to prefixes whose network addresses
/// coincide with different lengths.
///
/// This is the external-LSA counterpart of
/// [`crate::abr::assign_summary_lsa_ids`]: `existing_lsas` carries the
/// router's already-installed LSAs of the same type in the target area
/// (LS-ID -> LSA), so refreshes keep their LS-ID and a new LSA cannot
/// silently overwrite a prior LSA that happens to share the same network
/// address but a different mask - the LSDB key `(ls_type, ls_id,
/// advertising_router)` would otherwise collapse the two (RFC 2328
/// section 12.1.6, Appendix E).
///
/// Returns one entry per input destination (in input order):
///
/// - `(dest, Some(ls_id))` - originate (or refresh) the LSA under this
///   LS-ID via [`originate_external_lsa_with_id`] (or
///   [`crate::nssa::originate_nssa_lsa_with_id`] for type-7s). `ls_id`
///   is `None` for non-IPv4 destinations or when the LS-ID collides
///   unsolvably with another LSA of the same type in the area (RFC 2328
///   Appendix E has no automatic resolution for that case). In the
///   `None` case the caller MUST NOT install an LSA; the prior LSA, if
///   any, stays in the LSDB until the operator fixes the configuration.
///
/// The caller derives its flush-set from the `Some(ls_id)` entries -
/// every existing LS-ID *not* in that set has disappeared (or moved, if
/// the assignment remapped it) and should be flushed or refreshed.
pub fn assign_external_lsa_ids<'a, I>(
    destinations: I,
    existing_lsas: &BTreeMap<u32, Lsa>,
) -> Vec<(ExternalDestination, Option<u32>)>
where
    I: IntoIterator<Item = &'a ExternalDestination>,
{
    let destinations: Vec<ExternalDestination> = destinations.into_iter().copied().collect();
    // The already-installed LSAs as (LS-ID, prefix length) pairs, the
    // body's network mask carrying the length (RFC 2328 section A.4.5).
    let existing: Vec<(u32, u8)> = existing_lsas
        .iter()
        .filter_map(|(lsid, lsa)| {
            decode_as_external_body(&lsa.body)
                .map(|body| (*lsid, mask_to_prefix_len(body.network_mask)))
        })
        .collect();
    let assigned = crate::abr::assign_appendix_e_lsa_ids(
        &destinations.iter().map(|d| d.prefix).collect::<Vec<_>>(),
        &existing,
    );
    destinations.into_iter().zip(assigned).collect()
}

/// Build the MaxAge instance that flushes a type-5 LSA from all databases
/// (RFC 2328 section 14.1). Delegates to [`Lsa::maxage_flush`].
pub fn flush_external_lsa(existing: &Lsa) -> Option<Lsa> {
    existing.maxage_flush()
}

/// An ASBR whose location an ABR advertises into another area via a
/// type-4 summary-ASBR-LSA (RFC 2328 section 12.4.3): the ASBR's router ID plus
/// the metric of the path to it.
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct AsbrDestination {
    pub asbr: u32,
    pub metric: u32,
}

impl AsbrDestination {
    pub fn new(asbr: u32, metric: u32) -> Self {
        Self {
            asbr,
            metric: metric.min(0x00ff_fffe),
        }
    }
}

/// Originate a type-4 summary-ASBR-LSA (RFC 2328 section 12.4.3). ABRs
/// originate one per reachable ASBR into each area that cannot reach the
/// ASBR intra-area, so that routers elsewhere in the AS can resolve the
/// ASBR's location (section 16.4 (b)). The body uses the summary-LSA format
/// with a zero mask; the link-state ID is the ASBR's router ID.
pub fn originate_summary_asbr_lsa(
    router_id: u32,
    dest: &AsbrDestination,
    prev_seq: Option<u32>,
) -> Option<Lsa> {
    let seq = next_sequence(prev_seq)?;
    let body = encode_summary_lsa_body(0, dest.metric);
    let mut lsa = Lsa {
        header: LsaHeader {
            ls_age: 0,
            options: 0x02,
            ls_type: LsaTypeV2::SummaryAsbrLsa as u16,
            link_state_id: dest.asbr,
            advertising_router: router_id,
            ls_sequence_number: seq,
            ls_checksum: 0,
            length: 0,
        },
        body,
    };
    lsa.finalize();
    Some(lsa)
}

/// One external route candidate produced by the section 16.4 calculation.
///
/// `#[non_exhaustive]` allows new fields (e.g. `route_tag`) to land
/// on `main` between releases without forcing every literal
/// `ExternalRoute { ... }` site to add the new field at every minor.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ExternalRoute {
    pub prefix: Prefix,
    /// Type 1: cost-to-ASBR + external metric. Type 2: external metric
    /// only (`internal_cost` breaks ties).
    pub metric: u64,
    pub metric_type: ExternalMetricType,
    /// The cost of the internal path to the ASBR (or forwarding address).
    pub internal_cost: u64,
    /// Advertising router of the winning type-5 LSA.
    pub asbr: u32,
    /// Advertising border router when the ASBR was found through a
    /// type-4 summary-ASBR-LSA (section 16.4 (b)); `None` for intra-area paths.
    pub border_router: Option<u32>,
    /// Forwarding address from the type-5 LSA (0 = ASBR itself).
    pub forwarding_addr: u32,
    /// The resolved IPv4 first hop toward the route's internal leg:
    /// with no forwarding address, the next hop along the path to the
    /// ASBR (the border router's for an inter-area type-4 leg, section 16.4
    /// (b); the ASBR's own for an intra-area leg); with a forwarding
    /// address, the covering route's next hop toward that address,
    /// falling back to the forwarding address itself when the covering
    /// route is connected (section 16.4 (c) - the same resolution FRR's
    /// `ospf_ase_calculate_new_route` plus `ospf_ase_complete_direct_
    /// routes` perform). `None` when the SPF tree recorded no first
    /// hop for the internal leg (a synthetic LSDB without usable Link
    /// Data) - the route then installs blackhole-style.
    pub next_hop: Option<IpAddr>,
    /// External route tag carried in the type-5 / type-7 LSA body (RFC 2328
    /// section A.4.5 bullet h / RFC 3101 section 2.3). The v2 LSA body always
    /// carries a 4-byte tag field (zero is well-formed), so this is a plain
    /// `u32` - `Some(tag)` at the route-computation layer becomes
    /// `Route::tag = Some(route_tag)` on the resulting RIB route. The OSPF
    /// daemon is the only producer for received externals; the policy `SetTag`
    /// action overwrites it for originated externals.
    pub route_tag: u32,
}

impl ExternalRoute {
    /// section 16.4 (6) candidate preference for identical prefixes: type 1
    /// beats type 2, then the lowest metric, then (type 2) the lowest
    /// internal cost, then the lowest ASBR router ID for determinism.
    pub(crate) fn beats(&self, prev: &Self) -> bool {
        match self.metric_type.cmp(&prev.metric_type) {
            core::cmp::Ordering::Less => return true,
            core::cmp::Ordering::Greater => return false,
            core::cmp::Ordering::Equal => {}
        }
        if self.metric != prev.metric {
            return self.metric < prev.metric;
        }
        if self.metric_type == ExternalMetricType::Type2 && self.internal_cost != prev.internal_cost
        {
            return self.internal_cost < prev.internal_cost;
        }
        self.asbr < prev.asbr
    }
}

/// The resolved internal leg of an external route: cost to the ASBR plus
/// the border router that advertised it, when reached inter-area.
struct AsbrLeg {
    cost: u64,
    border_router: Option<u32>,
}

/// RFC 2328 section 16.4: compute the external route candidates for one area.
///
/// For every type-5 LSA in `lsdb`:
///
/// 1. skip metrics of LSInfinity (section 16.4 (1));
/// 2. resolve the cost to the advertising ASBR - intra-area from the
///    section 16.1 `spf_result`, else inter-area via type-4 summary-ASBR-LSAs
///    whose border router is intra-area reachable (section 16.4 (b));
/// 3. when the LSA carries a forwarding address, it must be covered by an
///    intra-area route or a type-3 summary route (section 16.4 (c)) - the
///    covering route's metric becomes the internal leg;
/// 4. build the candidate metric from the metric type (section 2.3) and keep
///    the best candidate per prefix (section 16.4 (6)).
///
/// This legacy entry point does not filter self-originated LSAs: the
/// local router's own type-5 entries remain visible. Callers with a
/// local Router-ID should use
/// [`external_routes_excluding_self`] to apply section 16.4 (2).
pub fn external_routes(lsdb: &Lsdb, spf_result: &SpfResult) -> Vec<ExternalRoute> {
    external_routes_mode(lsdb, spf_result, None)
}

/// RFC 2328 section 16.4 (2): compute external route candidates like
/// [`external_routes`], skipping type-5 LSAs originated by
/// `local_router_id`. The intra-area routing table already carries
/// the local router's redistributed prefixes, so re-installing the
/// self-originated external would duplicate the route and let the
/// external metric shadow the internal one (BIRD's `ospf_ext_spf` and
/// FRR's `ospf_ase_calculate_route` both skip self-originated LSAs).
pub fn external_routes_excluding_self(
    lsdb: &Lsdb,
    spf_result: &SpfResult,
    local_router_id: u32,
) -> Vec<ExternalRoute> {
    external_routes_mode(lsdb, spf_result, Some(local_router_id))
}

fn external_routes_mode(
    lsdb: &Lsdb,
    spf_result: &SpfResult,
    exclude_router: Option<u32>,
) -> Vec<ExternalRoute> {
    // Fast path: areas without any type-5/type-4 LSAs skip the covering
    // table construction entirely (summary routes are not needed).
    let has_externals = lsdb.iter().any(|(key, _)| {
        key.ls_type == LsaTypeV2::AsExternalLsa as u16
            || key.ls_type == LsaTypeV2::SummaryAsbrLsa as u16
    });
    if !has_externals {
        return Vec::new();
    }

    // section 16.4 (b): inter-area ASBR legs from type-4 summary-ASBR-LSAs.
    let mut asbr_legs: BTreeMap<u32, AsbrLeg> = BTreeMap::new();
    for (key, entry) in lsdb.iter() {
        if key.ls_type != LsaTypeV2::SummaryAsbrLsa as u16 {
            continue;
        }
        let Some(&dist) = spf_result
            .vertices
            .get(&VertexId::Router(key.advertising_router))
        else {
            continue; // border router itself unreachable
        };
        let Some(body) = decode_summary_lsa_body(&entry.lsa.body) else {
            continue;
        };
        let Some(metric) = body.tos0_metric() else {
            continue;
        };
        if metric >= LS_INFINITY {
            continue;
        }
        let candidate = AsbrLeg {
            cost: dist + u64::from(metric),
            border_router: Some(key.advertising_router),
        };
        let not_better = matches!(
            asbr_legs.get(&key.link_state_id),
            Some(prev) if prev.cost <= candidate.cost
        );
        if !not_better {
            asbr_legs.insert(key.link_state_id, candidate);
        }
    }

    // section 16.4 (c): forwarding-address validation needs the section
    // 16.1/section 16.2 routing table - intra-area prefixes plus type-3 summary
    // routes, each entry carrying its next hop so the FA leg resolves a gateway
    // (RFC 2328 section 16.4 (c); FRR looks the forwarding address up in the
    // routing table and takes the covering route's next hops the same way in
    // `ospf_ase_calculate_route`).
    let mut covering: Vec<(Prefix, u64, Option<IpAddr>)> = spf_result
        .stub_routes
        .iter()
        .chain(spf_result.transit_routes.iter())
        .map(|r| (r.prefix, r.metric, r.next_hop.first().copied()))
        .collect();
    for r in summary_routes(lsdb, spf_result) {
        covering.push((r.prefix, r.metric, r.next_hop.first().copied()));
    }

    let mut best: BTreeMap<Prefix, ExternalRoute> = BTreeMap::new();
    for (key, entry) in lsdb.iter() {
        if key.ls_type != LsaTypeV2::AsExternalLsa as u16 {
            continue;
        }
        // section 16.4 (2): a type-5 originated by the calculating router is
        // not installed as an external route.
        if exclude_router == Some(key.advertising_router) {
            continue;
        }
        let Some(body) = decode_as_external_body(&entry.lsa.body) else {
            continue;
        };
        let metric_type = ExternalMetricType::from_e_bit(body.external_type2());
        let external_metric = body.metric_value();
        if external_metric >= LS_INFINITY {
            continue; // section 16.4 (1)
        }

        // (2) Locate the ASBR (or the forwarding address) and its cost,
        // and resolve the first hop toward that internal leg.
        let (internal_cost, border_router, next_hop) = if body.forwarding_addr != 0 {
            // section 16.4 (c): the forwarding address must be covered by an
            // intra-area or summary route; the covering route's metric
            // is the internal leg. The next hop follows the covering
            // route - the forwarding address itself when the covering
            // route is connected (no gateway to inherit).
            let Some((_, cost, covering_nh)) =
                longest_covering_nh(&covering, fa_prefix(body.forwarding_addr))
            else {
                continue; // forwarding address unreachable
            };
            (
                cost,
                None,
                covering_nh.or(Some(IpAddr::V4(body.forwarding_addr.to_be_bytes()))),
            )
        } else {
            // (a) An intra-area path counts only when the advertising
            // router's Router-LSA carries the section A.4.2 E bit: a
            // router that does not claim ASBR status does not carry
            // its type-5s into the computation (BIRD `ORTA_ASBR`,
            // FRR "Originating router is not an ASBR"). The leg falls
            // through to the inter-area type-4 when an ABR advertised
            // one, the same way BIRD keeps scanning the ASBR's other
            // routing-table entries.
            let intra = spf_result
                .vertices
                .get(&VertexId::Router(key.advertising_router))
                .filter(|_| router_lsa_marks_asbr(lsdb, key.advertising_router));
            match (intra, asbr_legs.get(&key.advertising_router)) {
                // (a) Intra-area path to the ASBR wins.
                (Some(&dist), _) => (
                    dist,
                    None,
                    router_next_hop(spf_result, key.advertising_router),
                ),
                // (b) Inter-area path via a type-4 summary-ASBR-LSA: the
                // first hop is toward the border router that advertised
                // the leg (section 16.4 (b)).
                (None, Some(leg)) => (
                    leg.cost,
                    leg.border_router,
                    leg.border_router
                        .and_then(|br| router_next_hop(spf_result, br)),
                ),
                // ASBR unreachable through OSPF.
                _ => continue,
            }
        };

        let metric = match metric_type {
            ExternalMetricType::Type1 => internal_cost + u64::from(external_metric),
            ExternalMetricType::Type2 => u64::from(external_metric),
        };
        let prefix_len = mask_to_prefix_len(body.network_mask);
        let network = entry.lsa.header.link_state_id & body.network_mask;
        let prefix = Prefix::new_v4(network.to_be_bytes(), prefix_len);
        let candidate = ExternalRoute {
            prefix,
            metric,
            metric_type,
            internal_cost,
            asbr: key.advertising_router,
            border_router,
            forwarding_addr: body.forwarding_addr,
            next_hop,
            // RFC 2328 section A.4.5 bullet h: the 32-bit external route tag
            // carried in the type-5 LSA body. The v2 LSA body always
            // carries a 4-byte tag field (zero is well-formed), so the
            // OSPF route computation always surfaces it for externals -
            // `Route::tag = Some(route_tag)` on the resulting RIB route,
            // and the policy DSL's `ospf.tag` field reads it via the
            // `lr_policy::ospf::tag` accessor.
            route_tag: body.route_tag,
        };
        let replace = match best.get(&prefix) {
            None => true,
            Some(prev) => candidate.beats(prev),
        };
        if replace {
            best.insert(prefix, candidate);
        }
    }
    best.into_values().collect()
}

/// `/32` prefix around a forwarding address.
pub(crate) fn fa_prefix(addr: u32) -> Prefix {
    Prefix::new_v4(addr.to_be_bytes(), 32)
}

/// `/128` prefix around an IPv6 forwarding address.
pub(crate) fn fa_prefix_v6(addr: [u8; 16]) -> Prefix {
    Prefix::new_v6(addr, 128)
}

/// Longest-prefix match of `prefix` against `table`. Returns the covering
/// entry (prefix length, metric) or `None`.
pub(crate) fn longest_covering(table: &[(Prefix, u64)], prefix: Prefix) -> Option<(u8, u64)> {
    let mut best: Option<(u8, u64)> = None;
    for (candidate, metric) in table {
        if candidate.prefix_len <= prefix.prefix_len
            && candidate.contains_prefix(&prefix)
            && best.is_none_or(|(len, _)| candidate.prefix_len > len)
        {
            best = Some((candidate.prefix_len, *metric));
        }
    }
    best
}

/// Longest-prefix match that also returns the covering route's first
/// next hop (`None` for a connected route). The v2 external paths use
/// this to resolve the gateway toward a forwarding address - the
/// covering route's next hop, with the forwarding address itself left
/// to the caller as the connected fallback (RFC 2328 section 16.4 (c)).
pub(crate) fn longest_covering_nh(
    table: &[(Prefix, u64, Option<IpAddr>)],
    prefix: Prefix,
) -> Option<(u8, u64, Option<IpAddr>)> {
    let mut best: Option<(u8, u64, Option<IpAddr>)> = None;
    for (candidate, metric, next_hop) in table {
        if candidate.prefix_len <= prefix.prefix_len
            && candidate.contains_prefix(&prefix)
            && best.is_none_or(|(len, _, _)| candidate.prefix_len > len)
        {
            best = Some((candidate.prefix_len, *metric, *next_hop));
        }
    }
    best
}

/// The first hop the section 16.1 SPF tree recorded toward `router` - the
/// next hop an external route's internal leg inherits when it runs
/// through that router (the ASBR for an intra-area leg, the border
/// router for a type-4 inter-area leg).
fn router_next_hop(spf_result: &SpfResult, router: u32) -> Option<IpAddr> {
    spf_result
        .next_hops
        .get(&VertexId::Router(router))
        .and_then(|v| v.first().copied())
}

/// Whether `router`'s Router-LSA claims AS boundary router status - the
/// section A.4.2 E bit. External-route eligibility keys on it: a type-5
/// LSA whose advertising router's Router-LSA lacks the bit computes to
/// nothing, because the router is announcing that it is not an ASBR.
/// BIRD's `ospf_ext_spf` skips an ASBR entry without `ORTA_ASBR`; only
/// E/B-flagged routers enter the per-area router table through
/// `spfa_process_rt`. FRR's `ospf_ase_calculate_route` logs
/// "Originating router is not an ASBR" and returns. A Router-LSA that
/// is absent or undecodable does not claim the status.
fn router_lsa_marks_asbr(lsdb: &Lsdb, router: u32) -> bool {
    lsdb.iter().any(|(key, entry)| {
        key.ls_type == LsaTypeV2::RouterLsa as u16
            && key.link_state_id == router
            && key.advertising_router == router
            && entry.lsa.body.len() >= 2
            && crate::origination::RouterLsaFlags::from_word(u16::from_be_bytes([
                entry.lsa.body[0],
                entry.lsa.body[1],
            ]))
            .asbr
    })
}

// ---------------------------------------------------------------------------
// OSPFv3 AS-external route calculation (RFC 5340 section 4.8.5)
// ---------------------------------------------------------------------------

use crate::lsa::v3::{
    V3AsExternalBody, LS_TYPE_AS_EXTERNAL, LS_TYPE_INTER_ROUTER, LS_TYPE_ROUTER, PREFIX_OPT_NU,
    ROUTER_BIT_E,
};
use crate::lsa::{LS_TYPE_E_AS_EXTERNAL, LS_TYPE_E_INTER_ROUTER, LS_TYPE_E_ROUTER};
use crate::spf::{SpfResultV3, V3VertexId};

/// The v3 form of [`router_lsa_marks_asbr`]: the Router-LSA's leading
/// flags byte carries the E bit per RFC 5340 section A.4.3, and the
/// RFC 8362 E-Router-LSA keeps the same leading byte per section 4.1.
/// Either LSA form claims the status - a migration-period network can
/// carry both. A router may fragment its Router-LSAs: section 4.4.2
/// merges several Link State IDs into one vertex, so every fragment is
/// consulted. The bit on any fragment claims the status, the same
/// per-LSA read BIRD's `spfa_process_rt` does.
fn router_lsa_marks_asbr_v3(lsdb: &Lsdb, router: u32) -> bool {
    lsdb.iter().any(|(key, entry)| {
        (key.ls_type == LS_TYPE_ROUTER || key.ls_type == LS_TYPE_E_ROUTER)
            && key.advertising_router == router
            && entry
                .lsa
                .body
                .first()
                .is_some_and(|&bits| bits & ROUTER_BIT_E != 0)
    })
}

/// One external route candidate produced by the v3 section 4.8.5 calculation.
/// The v3 mirror of [`ExternalRoute`]: the forwarding address is a full
/// IPv6 address gated by the F bit (section A.4.7) instead of a 0.0.0.0
/// sentinel.
///
/// `#[non_exhaustive]` mirrors `ExternalRoute` - new fields (e.g.
/// `route_tag`) land without forcing every literal site to add the
/// new field at every minor.
#[derive(Debug, Clone, PartialEq, Eq)]
#[non_exhaustive]
pub struct ExternalRouteV3 {
    pub prefix: Prefix,
    /// Type 1: cost-to-ASBR + external metric. Type 2: external metric
    /// only (`internal_cost` breaks ties).
    pub metric: u64,
    pub metric_type: ExternalMetricType,
    /// The cost of the internal path to the ASBR (or forwarding address).
    pub internal_cost: u64,
    /// Advertising router of the winning 0x4005 LSA.
    pub asbr: u32,
    /// Advertising border router when the ASBR was found through an
    /// inter-area-router-LSA (0x2004, section 4.8.5 - the section 16.4 (b) v3
    /// form); `None` for intra-area paths.
    pub border_router: Option<u32>,
    /// The global IPv6 forwarding address (F bit); `None` forwards to
    /// the ASBR.
    pub forwarding_addr: Option<IpAddr>,
    /// The resolved link-local first hop along the ASBR path - the
    /// border router's for inter-area legs, else the ASBR's own (the
    /// v3 next-hop model). Installers override it with the forwarding
    /// address when the F bit is set (a global address needs no
    /// interface disambiguation).
    pub next_hop: Option<IpAddr>,
    /// External route tag (RFC 5340 section A.4.7 T bit / RFC 8362 section 3.6
    /// External-Prefix sub-TLV 3). `None` when the LSA carries no
    /// tag (the v3 T bit is clear, or the Extended-LSA External-Prefix
    /// TLV carries no Route Tag sub-TLV) - `Route::tag = None` on the
    /// resulting RIB route so `defined(ospf.tag)` is false. `Some(t)`
    /// when the LSA carries a tag - `Route::tag = Some(t)` so the
    /// policy DSL's `ospf.tag` accessor surfaces it. Unlike the v2
    /// form (which always carries a 4-byte tag field, zero being
    /// well-formed), the v3 form treats a missing tag and a tag of
    /// zero as different states, mirroring BIRD's `ea_ospf_tag`
    /// absence-handling for OSPFv3 externals.
    pub route_tag: Option<u32>,
}

impl ExternalRouteV3 {
    /// section 16.4 (6) candidate preference for identical prefixes - the same
    /// order the v2 [`ExternalRoute::beats`] encodes: type 1 beats
    /// type 2, then the lowest metric, then (type 2) the lowest
    /// internal cost, then the lowest ASBR router ID for determinism.
    pub(crate) fn beats(&self, prev: &Self) -> bool {
        match self.metric_type.cmp(&prev.metric_type) {
            core::cmp::Ordering::Less => return true,
            core::cmp::Ordering::Greater => return false,
            core::cmp::Ordering::Equal => {}
        }
        if self.metric != prev.metric {
            return self.metric < prev.metric;
        }
        if self.metric_type == ExternalMetricType::Type2 && self.internal_cost != prev.internal_cost
        {
            return self.internal_cost < prev.internal_cost;
        }
        self.asbr < prev.asbr
    }
}

/// The resolved internal leg toward one ASBR: cost plus the border
/// router that advertised it, when reached inter-area.
struct AsbrLegV3 {
    cost: u64,
    border_router: Option<u32>,
}

/// The calculation-relevant projection of one external LSA body - the
/// legacy 0x4005 shape (RFC 5340 section A.4.7) and the E-AS-External
/// External-Prefix TLV (RFC 8362 section 3.6) decode into this common form.
struct ExternalBodyV3 {
    /// 24-bit external metric (already masked).
    metric: u32,
    e_bit: bool,
    prefix: crate::lsa::v3::V3Prefix,
    /// The global IPv6 forwarding address (F bit / sub-TLV 1).
    forwarding_addr: Option<[u8; 16]>,
    /// External route tag (RFC 5340 section A.4.7 T bit / RFC 8362 section 3.6
    /// External-Prefix sub-TLV 3). `None` when the LSA carries no
    /// tag.
    route_tag: Option<u32>,
}

/// RFC 5340 section 4.8.5: compute the external route candidates for one area
/// -- the v3 form of RFC 2328 section 16.4.
///
/// For every 0x4005 LSA in `lsdb`:
///
/// 1. skip metrics of LSInfinity and NU-marked prefixes (section 4.8.5; FRR
///    `ospf6_asbr_lsa_add` parity);
/// 2. resolve the cost to the advertising ASBR - intra-area from the
///    section 4.8.1 v3 tree, else inter-area via 0x2004 inter-area-router-LSAs
///    whose border router is intra-area reachable (section 16.4 (b) v3 form:
///    the destination ASBR travels in the 0x2004 body, not the LS ID);
/// 3. when the F bit is set, the global forwarding address must be
///    covered by an intra-area route or a 0x2003 summary route
///    (section 16.4 (c) v3 form) - the covering route's metric becomes the
///    internal leg;
/// 4. build the candidate metric from the metric type (section 2.3) and keep
///    the best candidate per prefix (section 16.4 (6)).
///
/// The destination ASBR's Router ID travels in the 0x2004 body; the LS
/// ID has lost its addressing semantics (section 4.4.3.5), so the ASBR legs
/// are keyed by the body field.
pub fn external_routes_v3(lsdb: &Lsdb, spf_result: &SpfResultV3) -> Vec<ExternalRouteV3> {
    external_routes_v3_mode(lsdb, spf_result, false, None)
}

/// RFC 5340 section 4.8.5 / RFC 2328 section 16.4 (2) form of
/// [`external_routes_v3`]: skip external LSAs originated by `local_router_id`.
pub fn external_routes_v3_excluding_self(
    lsdb: &Lsdb,
    spf_result: &SpfResultV3,
    local_router_id: u32,
) -> Vec<ExternalRouteV3> {
    external_routes_v3_mode(lsdb, spf_result, false, Some(local_router_id))
}

/// The full Extended-LSA mode of [`external_routes_v3`] (RFC 8362
/// section 6.1): E-AS-External-LSAs (0xC025) contribute external prefixes
/// alongside the legacy 0x4005s, E-Inter-Area-Router-LSAs (0xA024)
/// inter-area ASBR legs alongside the 0x2004s, and the
/// forwarding-address covering table admits E-Inter-Area-Prefix
/// summaries (0xA023).
pub fn external_routes_v3_extended(lsdb: &Lsdb, spf_result: &SpfResultV3) -> Vec<ExternalRouteV3> {
    external_routes_v3_mode(lsdb, spf_result, true, None)
}

/// The [`external_routes_v3_extended`] mode with the section 16.4 (2)
/// self-originated external filter for `local_router_id`.
pub fn external_routes_v3_extended_excluding_self(
    lsdb: &Lsdb,
    spf_result: &SpfResultV3,
    local_router_id: u32,
) -> Vec<ExternalRouteV3> {
    external_routes_v3_mode(lsdb, spf_result, true, Some(local_router_id))
}

fn external_routes_v3_mode(
    lsdb: &Lsdb,
    spf_result: &SpfResultV3,
    extended: bool,
    exclude_router: Option<u32>,
) -> Vec<ExternalRouteV3> {
    // Fast path: areas without any external/ASBR-leg LSA skip the
    // covering table construction entirely (summary routes are not
    // needed).
    let has_externals = lsdb.iter().any(|(key, _)| {
        key.ls_type == LS_TYPE_AS_EXTERNAL
            || key.ls_type == LS_TYPE_INTER_ROUTER
            || (extended
                && (key.ls_type == LS_TYPE_E_AS_EXTERNAL || key.ls_type == LS_TYPE_E_INTER_ROUTER))
    });
    if !has_externals {
        return Vec::new();
    }

    // section 16.4 (b) v3 form: inter-area ASBR legs from 0x2004
    // inter-area-router-LSAs, keyed by the destination Router ID in the
    // body. The best (lowest-cost) leg per ASBR wins.
    let mut asbr_legs: BTreeMap<u32, AsbrLegV3> = BTreeMap::new();
    for (key, entry) in lsdb.iter() {
        let e_iar = key.ls_type == LS_TYPE_E_INTER_ROUTER;
        if key.ls_type != LS_TYPE_INTER_ROUTER && !(extended && e_iar) {
            continue;
        }
        let Some(&dist) = spf_result
            .vertices
            .get(&V3VertexId::Router(key.advertising_router))
        else {
            continue; // border router itself unreachable
        };
        let leg = if e_iar {
            match crate::lsa::EInterAreaRouterLsaBody::decode(&entry.lsa.body) {
                Some(b) => (b.0.options, b.0.metric, b.0.dest_router_id),
                None => continue,
            }
        } else {
            match crate::lsa::v3::V3InterAreaRouterBody::decode(&entry.lsa.body) {
                Some(b) => (b.options, b.metric, b.dest_router_id),
                None => continue,
            }
        };
        let (_, metric, dest_router_id) = leg;
        if metric >= LS_INFINITY {
            continue;
        }
        let candidate = AsbrLegV3 {
            cost: dist + u64::from(metric),
            border_router: Some(key.advertising_router),
        };
        let not_better = matches!(
            asbr_legs.get(&dest_router_id),
            Some(prev) if prev.cost <= candidate.cost
        );
        if !not_better {
            asbr_legs.insert(dest_router_id, candidate);
        }
    }

    // section 16.4 (c) v3 form: forwarding-address validation needs the section
    // 4.8.1/section 4.8.3 routing table - intra-area prefixes plus 0x2003
    // summary routes.
    let mut covering: Vec<(Prefix, u64)> = spf_result
        .routes
        .iter()
        .map(|r| (r.prefix, r.metric))
        .collect();
    for r in crate::spf::summary_routes_v3_mode(lsdb, spf_result, extended) {
        covering.push((r.prefix, r.metric));
    }

    let mut best: BTreeMap<Prefix, ExternalRouteV3> = BTreeMap::new();
    for (key, entry) in lsdb.iter() {
        let e_ext = key.ls_type == LS_TYPE_E_AS_EXTERNAL;
        if key.ls_type != LS_TYPE_AS_EXTERNAL && !(extended && e_ext) {
            continue;
        }
        // section 16.4 (2) / section 4.8.5: skip self-originated external LSAs.
        if exclude_router == Some(key.advertising_router) {
            continue;
        }
        let body = if e_ext {
            match crate::lsa::EAsExternalLsaBody::decode(&entry.lsa.body) {
                Some(b) => ExternalBodyV3 {
                    metric: b.0.metric,
                    e_bit: b.0.e_bit,
                    prefix: b.0.prefix,
                    forwarding_addr: b.0.ipv6_fwd_addr,
                    // RFC 8362 section 3.6 External-Prefix sub-TLV 3 -
                    // the Extended-LSA form of the external route
                    // tag. `None` when the sub-TLV is absent (the
                    // originator did not attach a tag).
                    route_tag: b.0.route_tag,
                },
                None => continue,
            }
        } else {
            match V3AsExternalBody::decode(&entry.lsa.body) {
                Some(b) => ExternalBodyV3 {
                    metric: b.metric & crate::lsa::v3::AS_EXT_METRIC_MASK,
                    e_bit: b.e_bit,
                    prefix: b.prefix,
                    forwarding_addr: b.forwarding_addr,
                    // RFC 5340 section A.4.7 T bit - the legacy v3 form
                    // of the external route tag. `None` when the
                    // T bit is clear (the originator did not attach
                    // a tag).
                    route_tag: b.route_tag,
                },
                None => continue,
            }
        };
        if body.metric >= LS_INFINITY {
            continue; // section 16.4 (1)
        }
        // section 4.8.5: NU-marked prefixes are ignored (FRR
        // `ospf6_asbr_lsa_add` parity).
        if body.prefix.options & PREFIX_OPT_NU != 0 {
            continue;
        }
        let metric_type = ExternalMetricType::from_e_bit(body.e_bit);
        let external_metric = u64::from(body.metric);

        // (2) Locate the ASBR (or the forwarding address) and its cost.
        let (internal_cost, border_router, asbr) = if let Some(fa) = body.forwarding_addr {
            // Unspecified and link-local forwarding addresses are
            // illegal (section A.4.7) - treat them as no forwarding address
            // data rather than a crash/loop source.
            let unusable = fa == [0u8; 16] || (fa[0] == 0xfe && (fa[1] & 0xc0) == 0x80);
            if unusable {
                continue;
            }
            // section 16.4 (c): the forwarding address must be covered by an
            // intra-area or summary route; the covering route's metric
            // is the internal leg.
            let Some((_, cost)) = longest_covering(&covering, fa_prefix_v6(fa)) else {
                continue; // forwarding address unreachable
            };
            (cost, None, key.advertising_router)
        } else {
            // (a) gated on the Router-LSA's E bit, the v3 form of the
            // section A.4.2 rule - see [`router_lsa_marks_asbr`].
            let intra = spf_result
                .vertices
                .get(&V3VertexId::Router(key.advertising_router))
                .filter(|_| router_lsa_marks_asbr_v3(lsdb, key.advertising_router));
            match (intra, asbr_legs.get(&key.advertising_router)) {
                // (a) Intra-area path to the ASBR wins.
                (Some(&dist), _) => (dist, None, key.advertising_router),
                // (b) Inter-area path via a 0x2004 inter-area-router-LSA.
                (None, Some(leg)) => (leg.cost, leg.border_router, key.advertising_router),
                // ASBR unreachable through OSPF.
                _ => continue,
            }
        };

        let metric = match metric_type {
            ExternalMetricType::Type1 => internal_cost + external_metric,
            ExternalMetricType::Type2 => external_metric,
        };
        let prefix = Prefix::new_v6(body.prefix.addr, body.prefix.prefix_len);
        // The next hop follows the ASBR path: the border router for an
        // inter-area leg, else the ASBR itself.
        let nh_router = border_router.unwrap_or(key.advertising_router);
        let next_hop = spf_result
            .next_hops
            .get(&V3VertexId::Router(nh_router))
            .and_then(|v| v.first())
            .map(|nh| nh.link_local);
        let candidate = ExternalRouteV3 {
            prefix,
            metric,
            metric_type,
            internal_cost,
            asbr,
            border_router,
            forwarding_addr: body.forwarding_addr.map(IpAddr::V6),
            next_hop,
            // RFC 5340 section A.4.7 T bit / RFC 8362 section 3.6
            // External-Prefix sub-TLV 3 - the v3 external route tag. `None`
            // when the LSA carries no tag; `Some(t)` when it does. The OSPF
            // route computation copies this through to `Route::tag` on the
            // resulting RIB route so the policy DSL's `ospf.tag` accessor
            // surfaces it. Unlike the v2 form, a missing v3 tag stays `None` -
            // the v3 T bit distinguishes "no tag" from "tag of zero".
            route_tag: body.route_tag,
        };
        let replace = match best.get(&prefix) {
            None => true,
            Some(prev) => candidate.beats(prev),
        };
        if replace {
            best.insert(prefix, candidate);
        }
    }
    best.into_values().collect()
}

#[cfg(test)]
#[path = "external_tests.rs"]
mod tests;

// ---------------------------------------------------------------------------
// OSPFv3 section 4.8.5 tests
// ---------------------------------------------------------------------------

#[cfg(test)]
#[path = "external_v3_tests.rs"]
mod v3_tests;
