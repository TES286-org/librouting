//! Not-So-Stubby Area (NSSA) support - RFC 3101.
//!
//! An NSSA is a stub area (no type-5 AS-external-LSAs and no type-4
//! summary-ASBR-LSAs enter it) whose internal AS boundary routers may
//! still redistribute externals *into* the area as type-7 AS-external
//! LSAs. Type-7s are area-scoped: they flood within their NSSA only.
//! Border routers translate selected type-7s into regular type-5s that
//! then flood the whole AS (section 3.2).
//!
//! Wire format notes (RFC 3101 Appendix A/C):
//!
//! - The type-7 body is byte-identical to the type-5 body - mask,
//!   E-bit + 24-bit metric, forwarding address, route tag - so the
//!   [`crate::lsa`] type-5 codec is reused verbatim.
//! - The P-bit ("propagate") lives in the LSA header's options field at
//!   the same position as the Hello/DBD N-bit (bit 3, `0x08`).
//!
//! Selection rules implemented here:
//!
//! - [`originate_nssa_lsa`] enforces section 2.3/section 2.4: a P-bit-set
//!   type-7 must carry a non-zero forwarding address (otherwise it is not
//!   originated), and the type-7 default (`0.0.0.0/0`) originated by a border
//!   router always has the P-bit clear.
//! - [`nssa_routes`] computes the area's type-7 external candidates
//!   (section 2.5): the ASBR - or the forwarding address - must be reachable
//!   through the NSSA itself; a non-zero forwarding address must be
//!   covered by an *intra-area* path within the NSSA (stricter than the
//!   type-5 rule, which also accepts inter-area cover).
//! - [`is_elected_translator`] implements the section 3.1 election: among the
//!   area's border routers (B-bit in their router-LSAs, plus the caller
//!   itself) the highest router ID translates; a router with the Nt-bit
//!   set always wins (RFC 3101 Appendix B). The section 3.1 "reachable as an
//!   ASBR over the AS's transit topology" qualifier is opt-in via the
//!   [`is_elected_translator_with_reachability`] variant, which takes
//!   the set of router IDs reachable through the local AS's regular
//!   areas (the union of every non-stubby, non-NSSA area's intra-area
//!   SPF). The plain [`is_elected_translator`] form keeps the legacy
//!   behaviour (NSSA reachability only) for backward compatibility;
//!   embedders that want full RFC 3101 section 3.1 compliance compute the
//!   set once per LSDB change and pass it through.

use std::collections::{BTreeMap, HashSet};

use crate::abr::next_sequence;
use crate::external::{
    fa_prefix, fa_prefix_v6, longest_covering, longest_covering_nh, ExternalDestination,
    ExternalMetricType, ExternalRoute, ExternalRouteV3, LS_INFINITY,
};
use crate::lsa::v3::{V3AsExternalBody, V3Prefix};
use crate::lsa::{
    decode_as_external_body, encode_as_external_body, prefix_len_to_mask, router_lsa_flags,
    AsExternalEntry, EAsExternalLsaBody, Lsa, LsaHeader, LsaTypeV2, LS_TYPE_E_TYPE_7, LS_TYPE_NSSA,
    PREFIX_OPT_NU, PREFIX_OPT_P,
};
use crate::lsdb::Lsdb;
use crate::spf::{SpfResult, SpfResultV3, V3VertexId, VertexId};
use lr_core::addr::{IpAddr, Prefix};

/// The N/P-bit (RFC 3101 Appendix A): options bit 3 (`0x08`). It is the
/// N-bit in Hello/Database Description packets (NSSA capability) and the
/// P-bit in type-7 LSA headers (translation request).
pub const N_P_BIT: u8 = 0x08;

/// Whether a type-7 LSA header carries the P-bit (RFC 3101 section 2.4).
pub fn p_bit_set(lsa: &Lsa) -> bool {
    lsa.header.options & N_P_BIT != 0
}

/// One candidate default route an NSSA border router injects into its
/// NSSA (RFC 3101 section 2.4): the metric of the default destination.
///
/// With summaries imported (the default, section 2.7) the default is advertised
/// as a type-7 LSA with the P-bit clear; when summaries are suppressed
/// the caller originates a plain type-3 summary default instead (see
/// [`crate::abr::SummaryDestination`]).
#[derive(Debug, Clone, Copy, PartialEq, Eq)]
pub struct NssaDefault {
    pub metric: u32,
}

impl NssaDefault {
    pub fn new(metric: u32) -> Self {
        Self {
            metric: metric.min(LS_INFINITY.saturating_sub(1)),
        }
    }
}

/// Originate a type-7 AS-external-LSA with an explicit Link State ID
/// (RFC 3101 section 2.4 + RFC 2328 Appendix E).
///
/// `link_state_id` is the 32-bit LS-ID the caller chose via
/// [`crate::external::assign_external_lsa_ids`] (or the destination's
/// network address when no collision is possible - see
/// [`originate_nssa_lsa`]). The body's `network_mask` field still
/// carries the destination's mask so the destination reads back as
/// `ls_id & mask` (RFC 3101 section 2.6).
///
/// The LSA is area-scoped: install it only into the originating NSSA's
/// LSDB. The P-bit is taken from [`ExternalDestination::p_bit`].
///
/// Returns `None` for non-IPv4 destinations, when the sequence space is
/// exhausted (section 12.1.2), or when the P-bit is set but the forwarding
/// address is zero - section 2.3: such a type-7 is not originated at all.
pub fn originate_nssa_lsa_with_id(
    router_id: u32,
    link_state_id: u32,
    dest: &ExternalDestination,
    prev_seq: Option<u32>,
) -> Option<Lsa> {
    if !matches!(dest.prefix.addr, IpAddr::V4(_)) {
        return None; // v2 link-state IDs are 32-bit IPv4 networks
    }
    // section 2.3: "If the P-bit is set, the forwarding address must be
    // non-zero" - otherwise the type-7 is not originated.
    if dest.p_bit && dest.forwarding_addr == 0 {
        return None;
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
            options: if dest.p_bit { N_P_BIT } else { 0 },
            ls_type: LsaTypeV2::NssaExternalLsa as u16,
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

/// Originate a type-7 AS-external-LSA for `dest` (RFC 3101 section 2.4).
///
/// This entry point uses the destination's network address (network
/// bits only) as the Link State ID. When the ASBR redistributes
/// overlapping prefixes into one NSSA (different lengths sharing the
/// same network address), the caller MUST instead compute the LS-ID via
/// [`crate::external::assign_external_lsa_ids`] and call
/// [`originate_nssa_lsa_with_id`]; otherwise the second LSA overwrites
/// the first under the same `(ls_type, ls_id, advertising_router)` LSDB
/// key (RFC 2328 section 12.1.6, Appendix E).
///
/// The LSA is area-scoped: install it only into the originating NSSA's
/// LSDB. The P-bit is taken from [`ExternalDestination::p_bit`]. The
/// default destination (`0.0.0.0/0`) may carry the P-bit only when
/// originated by an internal NSSA ASBR (section 2.4) - border routers use
/// [`originate_nssa_default_lsa`], which forces it clear. Defaults are
/// never translated regardless (section 3.2 step (1)).
///
/// Returns `None` for non-IPv4 destinations, when the sequence space is
/// exhausted (section 12.1.2), or when the P-bit is set but the forwarding
/// address is zero - section 2.3: such a type-7 is not originated at all.
pub fn originate_nssa_lsa(
    router_id: u32,
    dest: &ExternalDestination,
    prev_seq: Option<u32>,
) -> Option<Lsa> {
    let IpAddr::V4(octets) = dest.prefix.addr else {
        return None; // v2 link-state IDs are 32-bit IPv4 networks
    };
    let mask = prefix_len_to_mask(dest.prefix.prefix_len);
    let network = u32::from_be_bytes(octets) & mask;
    originate_nssa_lsa_with_id(router_id, network, dest, prev_seq)
}

/// Build the MaxAge instance that flushes a type-7 LSA from the NSSA
/// (RFC 2328 section 14.1 via [`Lsa::maxage_flush`]).
pub fn flush_nssa_lsa(existing: &Lsa) -> Option<Lsa> {
    existing.maxage_flush()
}

/// Originate the NSSA default type-7 LSA (RFC 3101 section 2.4): a type-7 for
/// `0.0.0.0/0` with the P-bit clear, a zero forwarding address (traffic
/// follows the border router that originated it) and the configured
/// metric.
pub fn originate_nssa_default_lsa(
    router_id: u32,
    default: &NssaDefault,
    prev_seq: Option<u32>,
) -> Option<Lsa> {
    let mut dest = ExternalDestination::new(
        Prefix::new_v4([0, 0, 0, 0], 0),
        default.metric,
        ExternalMetricType::Type2,
    );
    // Section 2.4: border-router defaults are never translated.
    dest.p_bit = false;
    originate_nssa_lsa(router_id, &dest, prev_seq)
}

/// The NSSA-side inputs of [`nssa_routes`].
#[derive(Debug, Clone, Copy, Default)]
pub struct NssaCalcOpts {
    /// Whether the calculating router is a border router of the NSSA.
    /// Border routers skip type-7 defaults they would not install
    /// (section 2.5 step (3): P-bit clear defaults, and all type-7 defaults
    /// when summary import is suppressed).
    pub border_router: bool,
    /// Whether the NSSA suppresses type-3 summary import ("no-summary"
    /// mode). Border routers then ignore type-7 defaults entirely -
    /// the area's default comes from their own type-3 default (section 2.7).
    pub summaries_suppressed: bool,
}

/// RFC 3101 section 2.5: compute the type-7 external route candidates for one
/// NSSA. This is the type-7 counterpart of
/// [`crate::external::external_routes`]:
///
/// 1. skip metrics of LSInfinity (section 16.4 (1) applies via section 2.5);
/// 2. type-7 defaults that the calculating border router must not
///    install are skipped (section 2.5 step (3) [NSSA]);
/// 3. the internal leg: with a non-zero forwarding address it must be
///    covered by an **intra-area** path of the NSSA (stricter than
///    type-5's section 16.4 (c), which also accepts inter-area cover); with a
///    zero forwarding address the ASBR must be reachable within the
///    NSSA (type-4 legs never exist there);
/// 4. candidates carry section 16.4 metric semantics - type 1 adds the
///    internal cost, type 2 uses the external metric only - and the
///    best candidate per prefix is kept (section 16.4 (6); type-5 and type-7
///    metrics are directly comparable, section 2.5 preamble).
///
/// This legacy entry point does not filter self-originated LSAs: the
/// local router's own type-7 entries remain visible. Callers with a
/// local Router-ID should use
/// [`nssa_routes_excluding_self`] to apply RFC 3101 section 2.5 step (2).
pub fn nssa_routes(lsdb: &Lsdb, spf_result: &SpfResult, opts: NssaCalcOpts) -> Vec<ExternalRoute> {
    nssa_routes_mode(lsdb, spf_result, opts, None)
}

/// RFC 3101 section 2.5 step (2): compute type-7 route candidates skipping
/// NSSA-LSAs originated by `local_router_id` (the intra-area routing
/// table already carries the local router's redistributed prefixes).
pub fn nssa_routes_excluding_self(
    lsdb: &Lsdb,
    spf_result: &SpfResult,
    opts: NssaCalcOpts,
    local_router_id: u32,
) -> Vec<ExternalRoute> {
    nssa_routes_mode(lsdb, spf_result, opts, Some(local_router_id))
}

fn nssa_routes_mode(
    lsdb: &Lsdb,
    spf_result: &SpfResult,
    opts: NssaCalcOpts,
    exclude_router: Option<u32>,
) -> Vec<ExternalRoute> {
    // Fast path: areas without any type-7 LSAs skip the covering table
    // construction entirely.
    if !lsdb
        .iter()
        .any(|(key, _)| key.ls_type == LsaTypeV2::NssaExternalLsa as u16)
    {
        return Vec::new();
    }

    // section 2.5 step (3): a type-7's forwarding address must be covered by an
    // intra-area path of the NSSA - unlike type-5s, summaries do not
    // qualify. Each entry carries its next hop so the FA leg resolves a
    // gateway (RFC 3101 section 2.5 step (3), the section 16.4 (c) form).
    let covering: Vec<(Prefix, u64, Option<IpAddr>)> = spf_result
        .stub_routes
        .iter()
        .chain(spf_result.transit_routes.iter())
        .map(|r| (r.prefix, r.metric, r.next_hop.first().copied()))
        .collect();

    let mut best: BTreeMap<Prefix, ExternalRoute> = BTreeMap::new();
    for (key, entry) in lsdb.iter() {
        if key.ls_type != LsaTypeV2::NssaExternalLsa as u16 {
            continue;
        }
        // section 2.5 step (2): ignore self-originated type-7 LSAs.
        if exclude_router == Some(key.advertising_router) {
            continue;
        }
        let Some(body) = decode_as_external_body(&entry.lsa.body) else {
            continue;
        };
        let metric_type = ExternalMetricType::from_e_bit(body.external_type2());
        let external_metric = body.metric_value();
        if external_metric >= LS_INFINITY {
            continue; // section 16.4 (1) via section 2.5 step (1)
        }
        let prefix_len = crate::lsa::mask_to_prefix_len(body.network_mask);
        let network = entry.lsa.header.link_state_id & body.network_mask;
        let is_default = prefix_len == 0 && network == 0;
        if is_default && opts.border_router && (opts.summaries_suppressed || !p_bit_set(&entry.lsa))
        {
            // section 2.5 step (3) [NSSA]: border routers only install type-7
            // defaults with the P-bit set, and none at all when summary
            // import is suppressed (their own default wins then).
            continue;
        }

        // Internal leg (section 2.5 step (3)). The next hop follows the same
        // resolution the type-5 path uses: the covering route's first
        // hop toward the forwarding address (the FA itself when the
        // covering route is connected), else the ASBR's first hop
        // within the NSSA.
        let (internal_cost, next_hop) = if body.forwarding_addr != 0 {
            let Some((_, cost, covering_nh)) =
                longest_covering_nh(&covering, fa_prefix(body.forwarding_addr))
            else {
                continue; // forwarding address not intra-area reachable in the NSSA
            };
            (
                cost,
                covering_nh.or(Some(IpAddr::V4(body.forwarding_addr.to_be_bytes()))),
            )
        } else {
            match spf_result
                .vertices
                .get(&VertexId::Router(key.advertising_router))
            {
                // The ASBR must be reachable over the NSSA itself.
                Some(&dist) => (
                    dist,
                    spf_result
                        .next_hops
                        .get(&VertexId::Router(key.advertising_router))
                        .and_then(|v| v.first().copied()),
                ),
                None => continue,
            }
        };

        let metric = match metric_type {
            ExternalMetricType::Type1 => internal_cost + u64::from(external_metric),
            ExternalMetricType::Type2 => u64::from(external_metric),
        };
        let prefix = Prefix::new_v4(network.to_be_bytes(), prefix_len);
        let candidate = ExternalRoute {
            prefix,
            metric,
            metric_type,
            internal_cost,
            asbr: key.advertising_router,
            border_router: None,
            forwarding_addr: body.forwarding_addr,
            next_hop,
            // RFC 3101 section 2.3: the 32-bit external route tag carried in
            // the type-7 LSA body (the body is byte-identical to the
            // type-5 body, RFC 3101 Appendix A). The v2 LSA body
            // always carries a 4-byte tag field (zero is
            // well-formed), so the OSPF route computation always
            // surfaces it for type-7 externals - `Route::tag =
            // Some(route_tag)` on the resulting RIB route, and the
            // policy DSL's `ospf.tag` field reads it via the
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

/// RFC 3101 section 3.1 translator election (legacy form): among the NSSA's
/// border routers - every router whose router-LSA in the area carries
/// the B-bit, plus `router_id` (the caller, a border router by
/// construction) - the highest router ID performs type-7 -> type-5
/// translation; a router advertising the Nt-bit (unconditional
/// translator, RFC 3101 Appendix B) beats a merely higher router ID.
///
/// This is the legacy form: it considers NSSA reachability only and
/// omits the section 3.1 "reachable as an ASBR over the AS's transit topology"
/// qualifier, which matches single-backbone deployments and is the
/// common FRR/BIRD configuration. Embedders that want full RFC 3101
/// section 3.1 compliance - typically multi-area deployments where a border
/// router visible in the NSSA's LSDB may not actually be reachable
/// through the AS's regular areas - should call
/// [`is_elected_translator_with_reachability`] with the set of router
/// IDs the local AS's SPF marked reachable.
pub fn is_elected_translator(lsdb: &Lsdb, router_id: u32) -> bool {
    is_elected_translator_with_reachability(lsdb, router_id, None)
}

/// RFC 3101 section 3.1 translator election with the full reachability
/// qualifier. Behaves like [`is_elected_translator`] when
/// `reachable` is `None` (NSSA reachability only). When `reachable`
/// is `Some(set)`, candidates - border routers and Nt-bit
/// unconditional translators - must additionally appear in `set`,
/// i.e. they must be reachable from the local router through the
/// AS's regular (non-stubby, non-NSSA) areas' intra-area SPF. A
/// candidate that is in the NSSA's LSDB but unreachable across the
/// AS is dropped, so a stale or partitioned NSSA border router
/// cannot steal the translator role from a reachable one.
///
/// `set` is typically the union of every reachable `VertexId::Router(_)`
/// across the local router's regular-area SPF runs; `router_id`
/// (the local router) is always considered reachable so a single-
/// area deployment elects itself. An empty `Some(set)` returns
/// `false` because no candidate - not even the local router - is
/// reachable, matching the RFC 3101 section 3.1 rule that translation is
/// disabled when no border router is reachable across the AS.
pub fn is_elected_translator_with_reachability(
    lsdb: &Lsdb,
    router_id: u32,
    reachable: Option<&HashSet<u32>>,
) -> bool {
    // The local router is always a candidate (the caller is a border
    // router by construction); when a reachability filter is supplied,
    // the local router must be in it, otherwise no candidate is
    // reachable and translation is disabled (section 3.1).
    if let Some(set) = reachable {
        if !set.contains(&router_id) {
            return false;
        }
    }
    for (key, entry) in lsdb.iter() {
        if key.ls_type != LsaTypeV2::RouterLsa as u16 || key.advertising_router == router_id {
            continue;
        }
        let Some(flags) = crate::lsa::router_lsa_flags_byte(&entry.lsa.body) else {
            continue;
        };
        if flags & router_lsa_flags::B == 0 {
            continue; // not a border router
        }
        // section 3.1 reachability qualifier: a candidate that is not
        // reachable through the AS's regular areas cannot be elected.
        if let Some(set) = reachable {
            if !set.contains(&key.advertising_router) {
                continue;
            }
        }
        // section 3.1: disabled "if there exists another border router ...
        // whose router-LSA has bit Nt set or who has a higher router ID".
        if flags & router_lsa_flags::NT != 0 || key.advertising_router > router_id {
            return false;
        }
    }
    true
}

// ---------------------------------------------------------------------------
// OSPFv3 NSSA route calculation (RFC 5340 section 4.4.3.6 / RFC 3101 section
// 2.5)
// ---------------------------------------------------------------------------
//
// The v3 NSSA-LSA (0x2007) shares its body shape with the v3
// AS-External-LSA (0x4005) - [`V3AsExternalBody`] decodes both - so the
// v3 type-7 calculation mirrors [`crate::external::external_routes_v3`]
// with two protocol-mandated deviations from the type-5 path:
//
//   1. **The forwarding address must be covered by an intra-area path of
//      the NSSA itself** (RFC 3101 section 2.5 step (3)). The type-5 v3
//      calculation admits summary routes (0x2003 / 0xA023) into its
//      covering table; the type-7 path does not - type-7 LSAs never
//      propagate beyond the area, so a type-3 summary reaching the NSSA
//      from outside would not stay within scope. We restrict the
//      covering table to `spf_result.routes` (the section 4.8.1 intra-area
//      routes).
//
//   2. **The ASBR must be reachable within the NSSA** - there is no
//      "inter-area-router-LSA leg" fallback for type-7 routes. In v2 the
//      equivalent rule falls out of the area being a stub: type-4
//      summary-ASBR-LSAs do not flood into NSSAs. In v3 the same applies:
//      0x2004 / 0xA024 inter-area-router-LSAs do not flood into NSSAs,
//      so the `asbr_legs` table the v3 type-5 path builds is empty here.
//      We therefore consult only `spf_result.vertices` (the section 4.8.1 SPF
//      tree) for ASBR reachability, mirroring the v2 path's
//      `spf_result.vertices.get(&VertexId::Router(...))` lookup.
//
// The default-route install rules from section 2.5 step (3) [NSSA] also apply
// in the v3 form: a border router skips type-7 defaults whose P-bit is clear
// and skips all type-7 defaults when summary import is suppressed. The v3 P-bit
// lives in the prefix-options byte (the [`PREFIX_OPT_P`] bit), since v3 LSA
// headers carry no options byte (RFC 5340 section A.4.2) - the prefix's P-bit
// is the IANA-registered "Propagate" bit (RFC 5340 section A.4.1.1) and carries
// the section 2.4 semantics "this prefix should be propagated across area
// boundaries".

/// Whether a v3 NSSA-LSA's prefix carries the propagate (P) bit set in the
/// prefix-options byte (RFC 5340 section A.4.1.1 + RFC 3101 section 2.4). The
/// v3 LSA header carries no options byte (RFC 5340 section A.4.2), so the
/// propagate marker travels in the prefix-options field - the same bit the
/// section 4.8.x intra-area route computation checks for inter-area
/// propagation.
fn v3_p_bit_set(prefix: &V3Prefix) -> bool {
    prefix.options & PREFIX_OPT_P != 0
}

/// The v3 form of the [`nssa_routes`] selection: type-7 candidates from
/// 0x2007 NSSA-LSAs (RFC 5340 section 4.4.3.6) for one NSSA. Returns
/// [`ExternalRouteV3`] entries (the body shape is identical to the
/// type-5 form, so the v3 external route type carries every field a
/// type-7 needs). The two protocol deviations above - intra-area-only
/// FA cover and intra-area-only ASBR reachability - are baked in; the
/// default-route install rules from section 2.5 step (3) [NSSA] honour
/// [`NssaCalcOpts`].
pub fn nssa_routes_v3(
    lsdb: &Lsdb,
    spf_result: &SpfResultV3,
    opts: NssaCalcOpts,
) -> Vec<ExternalRouteV3> {
    nssa_routes_v3_mode(lsdb, spf_result, opts, false, None)
}

/// RFC 3101 section 2.5 step (2) form of [`nssa_routes_v3`]: skip type-7
/// LSAs originated by `local_router_id`.
pub fn nssa_routes_v3_excluding_self(
    lsdb: &Lsdb,
    spf_result: &SpfResultV3,
    opts: NssaCalcOpts,
    local_router_id: u32,
) -> Vec<ExternalRouteV3> {
    nssa_routes_v3_mode(lsdb, spf_result, opts, false, Some(local_router_id))
}

/// The Extended-LSA mode of [`nssa_routes_v3`] (RFC 8362 section 4.6):
/// E-Type-7-LSAs (0xA027) contribute external prefixes alongside the
/// legacy 0x2007s. The body decoding uses [`EAsExternalLsaBody`]
/// (the same Extended-Prefix TLV shape the E-AS-External path uses),
/// and the selection rules mirror [`nssa_routes_v3`].
pub fn nssa_routes_v3_extended(
    lsdb: &Lsdb,
    spf_result: &SpfResultV3,
    opts: NssaCalcOpts,
) -> Vec<ExternalRouteV3> {
    nssa_routes_v3_mode(lsdb, spf_result, opts, true, None)
}

/// The [`nssa_routes_v3_extended`] mode with the section 2.5 step (2)
/// self-originated type-7 filter for `local_router_id`.
pub fn nssa_routes_v3_extended_excluding_self(
    lsdb: &Lsdb,
    spf_result: &SpfResultV3,
    opts: NssaCalcOpts,
    local_router_id: u32,
) -> Vec<ExternalRouteV3> {
    nssa_routes_v3_mode(lsdb, spf_result, opts, true, Some(local_router_id))
}

fn nssa_routes_v3_mode(
    lsdb: &Lsdb,
    spf_result: &SpfResultV3,
    opts: NssaCalcOpts,
    extended: bool,
    exclude_router: Option<u32>,
) -> Vec<ExternalRouteV3> {
    // Fast path: areas without any type-7 LSAs skip the covering-table
    // construction entirely.
    let has_nssa = lsdb.iter().any(|(key, _)| {
        key.ls_type == LS_TYPE_NSSA || (extended && key.ls_type == LS_TYPE_E_TYPE_7)
    });
    if !has_nssa {
        return Vec::new();
    }

    // section 2.5 step (3): a type-7's forwarding address must be covered by
    // an *intra-area* path of the NSSA. Unlike the type-5 v3 path,
    // summary routes (0x2003 / 0xA023) are NOT admitted here - type-7
    // LSAs do not leave the NSSA, so a summary's reachability crosses
    // the area boundary the type-7 was confined to.
    let covering: Vec<(Prefix, u64)> = spf_result
        .routes
        .iter()
        .map(|r| (r.prefix, r.metric))
        .collect();

    let mut best: BTreeMap<Prefix, ExternalRouteV3> = BTreeMap::new();
    for (key, entry) in lsdb.iter() {
        let e_t7 = key.ls_type == LS_TYPE_E_TYPE_7;
        if key.ls_type != LS_TYPE_NSSA && !(extended && e_t7) {
            continue;
        }
        // section 2.5 step (2): ignore self-originated type-7 LSAs.
        if exclude_router == Some(key.advertising_router) {
            continue;
        }
        // Both LSA forms decode into the same shape - the body is
        // byte-identical to the v3 AS-External-LSA body (RFC 5340
        // section A.4.7 / RFC 8362 section 3.6), so the projection mirrors the
        // type-5 v3 path.
        let body = if e_t7 {
            match EAsExternalLsaBody::decode(&entry.lsa.body) {
                Some(b) => V3NssaBody {
                    metric: b.0.metric,
                    e_bit: b.0.e_bit,
                    prefix: b.0.prefix.clone(),
                    forwarding_addr: b.0.ipv6_fwd_addr,
                    route_tag: b.0.route_tag,
                },
                None => continue,
            }
        } else {
            match V3AsExternalBody::decode(&entry.lsa.body) {
                Some(b) => V3NssaBody {
                    metric: b.metric,
                    e_bit: b.e_bit,
                    prefix: b.prefix.clone(),
                    forwarding_addr: b.forwarding_addr,
                    route_tag: b.route_tag,
                },
                None => continue,
            }
        };
        if body.metric >= LS_INFINITY {
            continue; // section 16.4 (1) via section 2.5 step (1)
        }
        // section 4.8.5: NU-marked prefixes are skipped (FRR
        // `ospf6_asbr_lsa_add` parity). The P-bit lives in the same
        // prefix-options byte, so we keep reading it before the NU check
        // returns.
        if body.prefix.options & PREFIX_OPT_NU != 0 {
            continue;
        }
        let metric_type = ExternalMetricType::from_e_bit(body.e_bit);
        let external_metric = u64::from(body.metric);
        let is_default = body.prefix.prefix_len == 0;
        if is_default
            && opts.border_router
            && (opts.summaries_suppressed || !v3_p_bit_set(&body.prefix))
        {
            // section 2.5 step (3) [NSSA]: border routers only install type-7
            // defaults whose P-bit (the prefix-options Propagate bit)
            // is set, and none at all when summary import is suppressed
            // (their own type-3 default wins then).
            continue;
        }

        // Internal leg (section 2.5 step (3)).
        let (internal_cost, border_router, asbr) = if let Some(fa) = body.forwarding_addr {
            // Unspecified and link-local forwarding addresses are
            // illegal (RFC 5340 section A.4.7) - treat them as no usable
            // forwarding address rather than a crash/loop source.
            let unusable = fa == [0u8; 16] || (fa[0] == 0xfe && (fa[1] & 0xc0) == 0x80);
            if unusable {
                continue;
            }
            // The FA MUST be covered by an intra-area route of the
            // NSSA itself - summary routes do not qualify.
            let Some((_, cost)) = longest_covering(&covering, fa_prefix_v6(fa)) else {
                continue; // forwarding address not intra-area reachable in the NSSA
            };
            (cost, None, key.advertising_router)
        } else {
            // Zero FA: the ASBR itself is the internal leg - and the
            // ASBR must be reachable *within* the NSSA. Type-4
            // inter-area-router-LSAs do not flood into NSSAs, so there
            // is no inter-area fallback (the v3 type-5 path's
            // `asbr_legs` table stays empty here).
            match spf_result
                .vertices
                .get(&V3VertexId::Router(key.advertising_router))
            {
                Some(&dist) => (dist, None, key.advertising_router),
                None => continue, // ASBR unreachable through the NSSA
            }
        };

        let metric = match metric_type {
            ExternalMetricType::Type1 => internal_cost + external_metric,
            ExternalMetricType::Type2 => external_metric,
        };
        let prefix = Prefix::new_v6(body.prefix.addr, body.prefix.prefix_len);
        // The next hop is the ASBR's link-local address from the SPF
        // tree (zero-FA case) or the global forwarding address itself
        // (the FA is a global IPv6 address and needs no interface
        // disambiguation). For the zero-FA case we mirror the v3
        // type-5 path: the ASBR's link-local next hop from the SPF
        // result.
        let next_hop = spf_result
            .next_hops
            .get(&V3VertexId::Router(asbr))
            .and_then(|v| v.first())
            .map(|nh| nh.link_local)
            .or_else(|| body.forwarding_addr.map(IpAddr::V6));
        let candidate = ExternalRouteV3 {
            prefix,
            metric,
            metric_type,
            internal_cost,
            asbr,
            border_router,
            forwarding_addr: body.forwarding_addr.map(IpAddr::V6),
            next_hop,
            // RFC 3101 section 2.3 / RFC 8362 section 3.6 External-Prefix
            // sub-TLV 3
            // - the type-7 LSA's external route tag. `None` when the
            // LSA carries no tag (the v3 T bit is clear, or the
            // Extended-LSA External-Prefix TLV carries no Route Tag
            // sub-TLV); `Some(t)` when it does. The OSPF route
            // computation surfaces it through `Route::tag` so the
            // policy DSL's `ospf.tag` accessor reads it, mirroring the
            // type-5 v3 path.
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

/// The calculation-relevant projection of one v3 NSSA-LSA body - the
/// legacy 0x2007 form (RFC 5340 section A.4.7) and the E-Type-7 form
/// (RFC 8362 section 3.6 External-Prefix TLV) decode into this common shape.
struct V3NssaBody {
    metric: u32,
    e_bit: bool,
    prefix: V3Prefix,
    forwarding_addr: Option<[u8; 16]>,
    route_tag: Option<u32>,
}

#[cfg(test)]
#[path = "nssa_tests.rs"]
mod tests;

#[cfg(test)]
#[path = "nssa_v3_tests.rs"]
mod v3_tests;
