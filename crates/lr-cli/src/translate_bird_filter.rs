//! BIRD 2 filter-language translation to the lr filter DSL
//!.
//!
//! # Source of truth
//!
//! The mapping below was verified against BIRD's grammar and lexer
//! first-hand (`filter/config.Y` + `conf/cf-lex.l`, CZ-NIC sources):
//!
//! * Boolean operators are **only** the symbolic `&&` / `||` / `!` -
//!   there are no `and` / `or` / `not` keywords in BIRD 2 (the
//!   `CF_KEYWORDS` block in `filter/config.Y` does not declare them).
//!   BIRD 2 has ONE `=` operator and no `:=` token: inside a term it
//!   is equality (`term '=' term`), and as a statement it is an
//!   assignment (`dynamic_attr '=' term ';'`, `static_attr '=' term
//!   ';'`, `symbol_known '=' term ';'`). lr spells equality `==` and
//!   assignment `=`, so the translator rewrites positionally: a
//!   statement-position `=` stays `=` (the same character), every
//!   other `=` becomes `==`; a `:=` that BIRD 2 would reject is
//!   tolerated as a legacy assignment spelling. `~` / `!=` / `<=` /
//!   `>=` are shared.
//! * BGP attributes are `bgp_path`, `bgp_local_pref`, `bgp_med`,
//!   `bgp_next_hop`, `bgp_origin`, `bgp_community`,
//!   `bgp_ext_community`, `bgp_large_community`; lr spells them
//!   `bgp.as_path`, `bgp.local_pref`, ... - a word-level rename.
//! * Variables are typed (`int x = 5;`, `int x;`); lr's `let` is
//!   untyped.
//! * `roa_check(table)` returns `ROA_VALID` / `ROA_UNKNOWN` /
//!   `ROA_INVALID`; lr exposes the merged store as `roa.state`
//!   compared against `"valid"` / `"not-found"` / `"invalid"`.
//! * `define NAME = value;` is BIRD's constant machinery - lr has
//!   none, so constants are substituted textually before translation.
//! * `function name(int a, ...) { ... }` - lr's user functions (D3.1)
//!   take untyped parameters, so parameter types are stripped.
//! * A BIRD prefix set (`'[' fprefix_set ']'`, a `T_PREFIX_SET`
//!   constant) reads its item semantics from the `fprefix` grammar:
//!   a plain item is exact (`lo = hi = pxlen`), `P/L+` covers the
//!   prefix and every more-specific, `P/L-` covers the prefixes that
//!   cover it. lr's own plain item covers every more-specific, so a
//!   translated plain item is pinned to `{len,len}`, `P/L+` maps to
//!   lr's plain item and `P/L-` has no lr spelling (reported, not
//!   approximated). A bare prefix on the `~` RHS is `net_in_netX` in
//!   BIRD - the same net-in-net read as lr's plain item - so it
//!   passes through. See `rewrite_prefix_sets`.
//! * `case x { ... }` has a structured translation: the arm separator
//!   `:` becomes `=>`, `else:` becomes `default =>` and a
//!   multi-statement arm body is wrapped in a block; a range arm
//!   (`a .. b:`) has no lr equivalent and is reported.
//!
//! # Fail-closed translation
//!
//! BIRD filters are behaviour-critical. When a body contains ANY
//! construct without a faithful lr mapping (`print`, BIRD route
//! attributes lr does not model - `from`, `gw`, `ifname`, ..., `proto`
//! comparisons (BIRD's `proto` is the protocol *instance* name while
//! lr's is the protocol *type*), as-path accessors beyond the method
//! calls, multi-table `roa_check`, a `case` range arm, a super-prefix
//! set item, ...) the filter is **not emitted at all** and the
//! offending constructs are reported. A silently re-filtered policy
//! would be worse than a visible conversion gap. Every emitted body
//! is additionally validated by running it through
//! `lr_policy::filter::compile`, so an emitted filter is always a
//! filter the lr daemon can actually load.

use lr_policy::filter;
use lr_policy::filter::ast::{Expr, Filter, Stmt};

/// One faithfully translated filter: the BIRD name plus the lr DSL
/// body (functions it depends on are embedded ahead of the body).
#[derive(Debug, Clone)]
pub(super) struct FilterRow {
    pub name: String,
    pub body: String,
}

/// One `roa` entry captured from a BIRD `roa table` block.
#[derive(Debug, Clone)]
pub(super) struct RoaRow {
    pub prefix: String,
    pub max_length: Option<u8>,
    pub asn: u32,
}

/// Raw BIRD captures handed over by `translate.rs` after its
/// line-based scan: define constants, function and filter bodies
/// (verbatim, comments already stripped), ROA table entries.
#[derive(Debug, Default)]
pub(super) struct BirdFilterSource {
    /// `(name, value_text)` in source order.
    pub defines: Vec<(String, String)>,
    /// `(name, header_and_body)` - everything from the `function`
    /// header line through the closing brace.
    pub functions: Vec<(String, String)>,
    /// `(name, body_lines)` - the inside of `filter NAME { ... }`.
    pub filters: Vec<(String, Vec<String>)>,
    /// Per-`roa table` entry lists, in source order.
    pub roa_tables: Vec<Vec<RoaRow>>,
}

/// Result of translating the captured filter set.
#[derive(Debug, Default)]
pub(super) struct TranslatedFilters {
    /// Filters that translated faithfully, in source order.
    pub ok: Vec<FilterRow>,
    /// Filters that could not be translated faithfully:
    /// `(bird name, per-construct notes)`.
    pub failed: Vec<(String, Vec<String>)>,
}

/// Translate the whole captured filter set. Returns the emitted
/// filters plus the ROA rows extracted from `roa table` blocks (the
/// entries carry over regardless of filter outcomes - they feed the
/// daemon's `[[roa]]` tables).
pub(super) fn translate(src: &BirdFilterSource) -> (TranslatedFilters, Vec<RoaRow>) {
    let mut roa_rows: Vec<RoaRow> = Vec::new();
    for table in &src.roa_tables {
        roa_rows.extend(table.iter().cloned());
    }
    let ctx = Ctx {
        defines: src.defines.clone(),
        roa_tables: src.roa_tables.len(),
    };
    let mut out = TranslatedFilters::default();

    // Functions first (filters embed the ones they call).
    let mut clean_functions: Vec<(String, String)> = Vec::new();
    let mut failed_functions: Vec<String> = Vec::new();
    for (name, text) in &src.functions {
        match translate_function(text, &ctx) {
            Ok(decl) => clean_functions.push((name.clone(), decl)),
            Err(notes) => {
                failed_functions.push(name.clone());
                out.failed.push((
                    name.clone(),
                    notes
                        .iter()
                        .map(|n| format!("function {name}: {n}"))
                        .collect(),
                ));
            }
        }
    }

    for (name, lines) in &src.filters {
        let body = lines.join("\n");
        // Functions this filter calls, transitively.
        let mut needed: Vec<String> = Vec::new();
        let mut frontier = called_functions(&body, &clean_functions);
        while let Some(f) = frontier.pop() {
            if needed.contains(&f) {
                continue;
            }
            needed.push(f.clone());
            if let Some((_, text)) = clean_functions.iter().find(|(n, _)| *n == f) {
                for dep in called_functions(text, &clean_functions) {
                    if !needed.contains(&dep) {
                        frontier.push(dep);
                    }
                }
            }
        }
        if needed.iter().any(|f| failed_functions.contains(f)) {
            out.failed.push((
                name.clone(),
                vec!["filter calls a function that has no faithful lr translation".to_string()],
            ));
            continue;
        }

        match translate_body(&body, &ctx) {
            Ok(translated) => {
                let mut full = String::new();
                for f in &needed {
                    let decl = &clean_functions
                        .iter()
                        .find(|(n, _)| n == f)
                        .expect("needed function recorded")
                        .1;
                    full.push_str(decl);
                    full.push('\n');
                }
                full.push_str(&translated);
                // Backstop: an emitted filter must compile in lr, and
                // compile() does not check variable references - a leftover
                // BIRD constant or attribute word would only fail at
                // route-eval time. One `compile` call feeds both checks
                // (the previous shape called `compile` twice and the
                // implicit `else` arm was an `unreachable!` that would
                // fire the moment `compile` ever became impure).
                match filter::compile(name, &full) {
                    Err(e) => out.failed.push((
                        name.clone(),
                        vec![format!(
                            "translated body does not compile in the lr filter DSL: {e}"
                        )],
                    )),
                    Ok(parsed) => {
                        // Walk the AST and reject bodies referencing
                        // names nothing introduced.
                        let unknown = verify_vars(&parsed);
                        if unknown.is_empty() {
                            out.ok.push(FilterRow {
                                name: name.clone(),
                                body: full,
                            });
                        } else {
                            out.failed.push((name.clone(), unknown));
                        }
                    }
                }
            }
            Err(notes) => out.failed.push((name.clone(), notes)),
        }
    }
    (out, roa_rows)
}

/// Translate `import where EXPR` / `export where EXPR`: BIRD's
/// semantics are "accept iff EXPR holds", so the lr body wraps the
/// translated expression in `if ... then accept; reject;`. Returns the
/// lr body or the unfaithful-construct notes.
pub(super) fn translate_where(expr: &str, src: &BirdFilterSource) -> Result<String, Vec<String>> {
    let ctx = Ctx {
        defines: src.defines.clone(),
        roa_tables: src.roa_tables.len(),
    };
    let translated = {
        // A `where` clause is one term: every `=` inside it is the
        // term-level equality - a body-opening `net = 10.0.0.0/8` is
        // an equality test, never an assignment.
        let (out, notes) = translate_body_inner(expr, &ctx, BodyKind::Term);
        if !notes.is_empty() {
            return Err(notes);
        }
        out
    };
    let body = format!("if {translated} then accept;\nreject;");
    // The wrapper only adds statements around a validated expression;
    // compile once to keep the "emitted filters always compile"
    // guarantee uniform.
    match filter::compile("where", &body) {
        Ok(_) => Ok(body),
        Err(e) => Err(vec![format!(
            "translated `where` expression does not compile in the lr filter DSL: {e}"
        )]),
    }
}

// ---------------------------------------------------------------------------
// Translation context
// ---------------------------------------------------------------------------

struct Ctx {
    defines: Vec<(String, String)>,
    roa_tables: usize,
}

/// BIRD type keywords for variable declarations. `ip prefix` and
/// friends are two-word types.
const TYPE_WORDS: &[&str] = &[
    "int",
    "bool",
    "ip",
    "prefix",
    "pair",
    "quad",
    "ec",
    "lc",
    "string",
    "bytestring",
    "bgppath",
    "bgpmask",
    "clist",
    "eclist",
    "lclist",
    "enum",
    "rd",
    "mac",
];

/// BIRD route attributes (and friends) with no faithful lr meaning -
/// any occurrence marks the filter unfaithful. `proto` is listed for
/// a different reason: BIRD's `proto` is the protocol *instance*
/// name while lr's `proto` is the protocol *type*, so a comparison
/// would silently change meaning. `case` is NOT listed here - it has
/// a structural translation handled by `rewrite_cases` below.
const UNMAPPABLE_WORDS: &[&str] = &[
    "from",
    "gw",
    "scope",
    "dest",
    "ifname",
    "ifindex",
    "weight",
    "preference",
    "proto",
    "print",
    "printn",
    "putn",
    "eval",
    "bt_assert",
    "bt_test_suite",
    "bt_test_same",
    "bt_check_assign",
    // OSPF and Babel per-route attributes BIRD exposes that
    // lr's filter DSL now surfaces. `ospf_metric1`,
    // `ospf_metric2`, `ospf_tag` and `ospf_router_id` are
    // supported (the BIRD translator renames them to
    // `ospf.metric1`, `ospf.metric2`, `ospf.tag` and
    // `ospf.router_id`). `babel_metric`, `babel_router_id`
    // and `babel_seqno` are also supported (the BIRD
    // translator renames them to `babel.metric`,
    // `babel.router_id` and `babel.seqno`). With this release
    // every BIRD per-route filter attribute the BIRD 2 grammar
    // declares under the `ospf_*` / `babel_*` prefixes has a
    // faithful lr-DSL spelling; the remaining unmappable
    // per-route attributes are the BIRD route-source enum
    // literals (RTS_BGP, RTS_STATIC, ...) and the kernel /
    // RIP / static / direct / device / pipe / aggregated
    // per-protocol attributes, gated by the `*_` prefixes in
    // [`UNMAPPABLE_PREFIXES`] below.
];

/// BIRD attribute-word prefixes with no lr equivalent (per-protocol attributes:
/// `krt_source`, ...). `ospf_` is intentionally NOT in this list - the lr DSL
/// now exposes `ospf.metric1` (RFC 2328 section 16 / RFC 5340 section 4.1),
/// `ospf.metric2` (RFC 2328 section 16.4 / RFC 5340 section 4.8.5), `ospf.tag`
/// (RFC 2328 section A.4.5 bullet h / RFC 3101 section 2.3 / RFC 5340 section
/// A.4.7 T bit / RFC 8362 section 3.6 External-Prefix sub-TLV 3) and
/// `ospf.router_id` (RFC 2328 section A.4 `Advertising Router` field / RFC 5340
/// section A.4 the same field on every v3 LSA), and the BIRD translator renames
/// `ospf_metric1` to `ospf.metric1`, `ospf_metric2` to `ospf.metric2`,
/// `ospf_tag` to `ospf.tag`, and `ospf_router_id` to `ospf.router_id`. `babel_`
/// is intentionally NOT in this list either - the lr DSL now exposes
/// `babel.metric` (RFC 8966 section 3.2 + section 3.4.3), `babel.seqno` (RFC
/// 8966 section 3.2 + section 4.6.9) and `babel.router_id` (RFC 8966 section
/// 3.2 + section 4.6.8), and the BIRD translator renames `babel_metric` to
/// `babel.metric`, `babel_seqno` to `babel.seqno`, and `babel_router_id` to
/// `babel.router_id`. With this release every BIRD per-route filter attribute
/// the BIRD 2 grammar declares under the `ospf_*` / `babel_*` prefixes has a
/// faithful lr-DSL spelling; the remaining unmappable per-route attributes are
/// the BIRD route-source enum literals (RTS_BGP, RTS_STATIC, ...) and the
/// kernel / RIP / static / direct / device / pipe / aggregated per-protocol
/// attributes, gated by the `*_` prefixes below.
const UNMAPPABLE_PREFIXES: &[&str] = &[
    "krt_",
    "rip_",
    "static_",
    "direct_",
    "device_",
    "pipe_",
    "aggregated_",
    // BIRD route-source enum literals (RTS_BGP, RTS_STATIC, ...).
    "RTS_",
];

/// BIRD attribute renames -> lr DSL spellings.
const RENAMES: &[(&str, &str)] = &[
    ("bgp_path", "bgp.as_path"),
    ("bgp_local_pref", "bgp.local_pref"),
    ("bgp_med", "bgp.med"),
    ("bgp_next_hop", "bgp.next_hop"),
    ("bgp_origin", "bgp.origin"),
    ("bgp_community", "bgp.communities"),
    ("bgp_ext_community", "bgp.ext_communities"),
    ("bgp_large_community", "bgp.large_communities"),
    // RFC 4271 section 5.1.6 + RFC 4456 section 8 - read-only attributes the lr
    // DSL now exposes (see RouteFieldKind::{BgpAtomicAggregate,
    // BgpOriginatorId, BgpClusterList}). BIRD's filter language
    // treats `bgp_atomic_aggregate` as a boolean, `bgp_originator_id`
    // as an `ip`, and `bgp_cluster_list` as a `clist` of IPv4-typed
    // entries; lr's DSL matches each shape exactly (Bool, Ip, Set of
    // Ip), so the rename is faithful with no semantic shim needed.
    ("bgp_atomic_aggregate", "bgp.atomic_aggregate"),
    ("bgp_originator_id", "bgp.originator_id"),
    ("bgp_cluster_list", "bgp.cluster_list"),
    // RFC 9234 section 3.1 - OTC ("Only To Customer") is a 4-byte AS
    // number surfaced as an integer (0 = absent or set to zero).
    // BIRD's filter language spells it `bgp_otc`; lr's DSL matches
    // the integer shape exactly, so the rename is faithful.
    ("bgp_otc", "bgp.otc"),
    // RFC 7311 - AIGP ("Accumulated IGP Metric") is an 8-byte
    // accumulated metric surfaced as an integer (0 = absent or set
    // to zero). BIRD's filter language spells it `bgp_aigp`; lr's
    // DSL matches the integer shape exactly, so the rename is
    // faithful.
    ("bgp_aigp", "bgp.aigp"),
    // RFC 4271 section 5.1.7 - AGGREGATOR is a structured (asn, speaker)
    // pair. BIRD's filter language spells it `bgp_aggregator` (an
    // egroup value); lr's DSL decomposes the pair into two fields
    // (`bgp.aggregator.asn`, `bgp.aggregator.speaker`). The canonical
    // BIRD idiom is `defined(bgp_aggregator)` ("was this route
    // aggregated?"); the rename maps it to `defined(bgp.aggregator.asn)`,
    // which is faithful because both components are present together
    // or absent together. A bare `bgp_aggregator` reference (e.g. in
    // a comparison or print) maps to the AS number - the component an
    // operator most often matches against.
    ("bgp_aggregator", "bgp.aggregator.asn"),
    // RFC 6514 section 5 - PMSI Tunnel is an opaque bytestring in BIRD's
    // filter language (`EAF_TYPE_OPAQUE` + `T_ENUM_EMPTY`); the
    // only meaningful operation is `defined(bgp_pmsi_tunnel)`
    // ("does the route carry a PMSI Tunnel binding - i.e. is it
    // an MVPN A-D route?"). lr's DSL mirrors that surface as a
    // read-only `Bool` field `bgp.pmsi_tunnel` (`true` when
    // present, `false` when absent), so the canonical idiom
    // `if defined(bgp_pmsi_tunnel) then reject;` translates
    // faithfully to `if defined(bgp.pmsi_tunnel) then reject;`.
    ("bgp_pmsi_tunnel", "bgp.pmsi_tunnel"),
    // RFC 2328 section 16 / RFC 5340 section 4.1 - `ospf_metric1` is the
    // primary OSPF metric (the SPF cost for intra-area and inter-area routes;
    // the cost-plus-external-metric for type-1 external routes; the cost alone
    // for type-2 external routes). lr's DSL spells it `ospf.metric1` (read-only
    // `Int`, `0` when the route is not OSPF, mirroring BIRD's eattr default for
    // an unattached `ospf_metric1` reference). The canonical idiom
    // `if ospf_metric1 > 100 then reject;` translates faithfully to
    // `if ospf.metric1 > 100 then reject;`.
    ("ospf_metric1", "ospf.metric1"),
    // RFC 2328 section 16.4 / RFC 5340 section 4.8.5 - `ospf_metric2` is the
    // type-2 external OSPF metric (the E-bit-set LSA metric the
    // section 16.4 (6) type-2 preference ranks against - alone; the cost
    // to the ASBR breaks the tie, and that cost lives in
    // `ospf.metric1` for type-2 externals in lr's
    // `preference.metric` model). lr's DSL spells it `ospf.metric2`
    // (read-only `Int`, `0` when the route is not a type-2
    // external - i.e. a non-OSPF route, an OSPF intra-area /
    // inter-area route, or an OSPF type-1 external route -
    // mirroring BIRD's eattr default for an unattached
    // `ospf_metric2` reference). The canonical idiom `if
    // defined(ospf_metric2) && ospf_metric2 > 100 then reject;`
    // translates faithfully to `if defined(ospf.metric2) &&
    // ospf.metric2 > 100 then reject;` (the `defined()` arm
    // distinguishes "not a type-2 external" from "type-2 external
    // with metric 0").
    ("ospf_metric2", "ospf.metric2"),
    // RFC 2328 section A.4.5 bullet h / RFC 3101 section 2.3 / RFC 5340 section
    // A.4.7 T bit / RFC 8362 section 3.6 External-Prefix sub-TLV 3 - `ospf_tag`
    // is the 32-bit external route tag carried in type-5 / type-7
    // AS-external-LSA bodies. lr's DSL spells it `ospf.tag` (read-only `Int`,
    // `0` when the route carries no tag - a non-OSPF route, an OSPF intra-area
    // / inter-area route, or a v3 external without the T bit set - mirroring
    // BIRD's eattr default for an unattached `ospf_tag` reference). The
    // canonical idiom
    // `if defined(ospf_tag) && ospf_tag == 0xdead_beef then accept;` translates
    // faithfully to
    // `if defined(ospf.tag) && ospf.tag == 0xdead_beef then accept;` (the
    // `defined()` arm distinguishes "no tag" from "tag of zero": the v2 LSA
    // body always carries a 4-byte tag field, zero being well-formed per RFC
    // 2328 section A.4.5, so a v2 external always surfaces `Some(t)` and
    // `defined(ospf.tag)` is true even when the tag is zero; the v3 form's T
    // bit distinguishes "no tag" (T bit clear) from "tag of zero" (T bit set,
    // value 0)).
    ("ospf_tag", "ospf.tag"),
    // RFC 2328 section A.4 `Advertising Router` field / RFC 5340 section A.4
    // the same field on every v3 LSA - `ospf_router_id` is the
    // 32-bit OSPF Router-ID of the router that originated the LSA
    // the route was computed from (the Router-LSA's advertising
    // router for intra-area stub routes; the Network-LSA's
    // advertising router - the DR - for intra-area transit routes;
    // the summary-LSA's advertising router - the ABR - for
    // inter-area routes; the AS-external-LSA's advertising router
    // - the ASBR - for external routes). lr's DSL spells it
    // `ospf.router_id` (read-only `Int`, `0` when the route
    // carries no OSPF router-id attribute - a non-OSPF route, or
    // an OSPF route whose computation could not identify the
    // originating LSA's advertising router - mirroring BIRD's
    // eattr default for an unattached `ospf_router_id` reference).
    // The canonical idiom `if defined(ospf_router_id) &&
    // ospf_router_id == 192.0.2.1 then accept;` translates
    // faithfully to `if defined(ospf.router_id) && ospf.router_id
    // == 192.0.2.1 then accept;` (the `defined()` arm
    // distinguishes "no attribute" from "attribute present but
    // zero": RFC 2328 section 3.1.b recommends a non-zero Router-ID but
    // does not forbid 0.0.0.0, so an OSPF route with Router-ID
    // 0.0.0.0 reads as `0` for `ospf.router_id == 0` and
    // `defined(ospf.router_id)` is true).
    ("ospf_router_id", "ospf.router_id"),
    // RFC 8966 section 3.2 + section 3.4.3 - `babel_metric` is the route's
    // primary Babel metric (the value the Update TLV advertised,
    // folded into `route.preference.metric` by the Babel route
    // computation after applying the receiver-side link cost -
    // the field the decision process ranks against, lowest-
    // metric feasible route wins per RFC 8966 section 3.5.1). lr's DSL
    // spells it `babel.metric` (read-only `Int`, `0` when the
    // route is not Babel, mirroring BIRD's eattr default for an
    // unattached `babel_metric` reference). The canonical idiom
    // `if babel_metric > 100 then reject;` translates faithfully
    // to `if babel.metric > 100 then reject;`.
    ("babel_metric", "babel.metric"),
    // RFC 8966 section 3.2 + section 4.6.9 - `babel_seqno` is the route's
    // 16-bit unsigned Babel sequence number (the source's
    // sequence number the feasibility machinery ranks against
    // per RFC 8966 section 3.4.2). lr's DSL spells it `babel.seqno`
    // (read-only `Int`, `0` when the route is not Babel,
    // mirroring BIRD's eattr default for an unattached
    // `babel_seqno` reference). The canonical idiom `if
    // defined(babel_seqno) && babel_seqno > 100 then reject;`
    // translates faithfully to `if defined(babel.seqno) &&
    // babel.seqno > 100 then reject;` (the `defined()` arm
    // distinguishes "non-Babel route" from "Babel route with
    // seqno 0" - RFC 8966 section 3.1 treats 0 as a valid sequence
    // number).
    ("babel_seqno", "babel.seqno"),
    // RFC 8966 section 3.2 + section 4.6.8 - `babel_router_id` is the route's
    // 64-bit Babel Router-ID (the EUI-64-style value the
    // route's source claims; carried in every Update TLV's
    // Router-Id TLV so the receiver pairs the route with its
    // source). lr's DSL spells it `babel.router_id` (read-only
    // `Int`, `0` when the route is not Babel, mirroring BIRD's
    // eattr default for an unattached `babel_router_id`
    // reference - though BIRD stores the value as an opaque
    // 8-byte bytestring under `EAF_TYPE_OPAQUE`, lr's DSL
    // exposes it as a 64-bit `Int` for the canonical
    // `defined(babel_router_id)` idiom and for direct equality
    // against the route's i64-form literal). The canonical
    // idiom `if defined(babel_router_id) then accept;`
    // translates faithfully to `if defined(babel.router_id)
    // then accept;` (the `defined()` arm distinguishes "no
    // attribute" from "attribute present but zero": RFC 8966
    // section 3.1 does not forbid Router-ID 0, so a Babel route with
    // Router-ID 0 reads as `0` for `babel.router_id == 0` and
    // `defined(babel.router_id)` is true).
    ("babel_router_id", "babel.router_id"),
    // RFC 6811 outcome literals -> lr's roa.state strings.
    ("ROA_VALID", "\"valid\""),
    ("ROA_UNKNOWN", "\"not-found\""),
    ("ROA_INVALID", "\"invalid\""),
    // BIRD ORIGIN_* enums are lr integers (0 = IGP, 1 = EGP, 2 = INCOMPLETE).
    ("ORIGIN_IGP", "0"),
    ("ORIGIN_EGP", "1"),
    ("ORIGIN_INCOMPLETE", "2"),
];

/// BIRD words that legitimately continue an attribute/method chain.
const CHAIN_METHODS: &[&str] = &["prepend", "delete", "filter", "add"];

// ---------------------------------------------------------------------------
// Token machinery
// ---------------------------------------------------------------------------

#[derive(Debug, Clone, PartialEq)]
enum Tok {
    /// `[A-Za-z_][A-Za-z0-9_]*`
    Word(String),
    /// A `"..."` string literal (verbatim, quotes included).
    Str(String),
    /// One punctuation token; multi-char operators (`&&`, `||`, `!=`,
    /// `!~`, `==`, `<=`, `>=`, `:=`) stay together, everything else
    /// splits per character.
    Sym(String),
}

#[derive(Debug)]
struct Token {
    tok: Tok,
    start: usize,
    end: usize,
}

fn tokenize(text: &str) -> Vec<Token> {
    let bytes = text.as_bytes();
    let mut toks = Vec::new();
    let mut i = 0;
    while i < bytes.len() {
        let c = bytes[i];
        match c {
            b'"' => {
                let start = i;
                i += 1;
                while i < bytes.len() {
                    if bytes[i] == b'\\' && i + 1 < bytes.len() {
                        i += 2;
                        continue;
                    }
                    if bytes[i] == b'"' {
                        i += 1;
                        break;
                    }
                    i += 1;
                }
                toks.push(Token {
                    tok: Tok::Str(text[start..i.min(text.len())].to_string()),
                    start,
                    end: i.min(text.len()),
                });
            }
            c if c.is_ascii_alphabetic() || c == b'_' => {
                let start = i;
                while i < bytes.len() && (bytes[i].is_ascii_alphanumeric() || bytes[i] == b'_') {
                    i += 1;
                }
                toks.push(Token {
                    tok: Tok::Word(text[start..i].to_string()),
                    start,
                    end: i,
                });
            }
            c if c.is_ascii_whitespace() => i += 1,
            _ => {
                let start = i;
                // Two-byte operators are ASCII: a multi-byte UTF-8
                // character's lead byte never begins one. Match on the
                // raw bytes and only slice a two-byte token when `i`
                // and `i + 2` are both char boundaries - slicing at
                // `i + 2` past a multi-byte character can land
                // mid-character and panic.
                let two_byte_operator = i + 2 <= bytes.len()
                    && text.is_char_boundary(i + 2)
                    && matches!(
                        &bytes[i..i + 2],
                        b"&&"
                            | b"||"
                            | b"!="
                            | b"!~"
                            | b"=="
                            | b"<="
                            | b">="
                            | b"->"
                            | b"++"
                            | b":="
                            | b".."
                    );
                let end = if two_byte_operator {
                    i + 2
                } else {
                    // Advance one whole character: a lone ASCII byte
                    // falls through here as one byte, and a multi-byte
                    // character consumes all of its bytes so the Sym
                    // token's `text[start..end]` slice stays valid. The
                    // untranslatable character rides along verbatim and
                    // the fail-closed pass below reports it.
                    i + text[i..].chars().next().map_or(1, char::len_utf8)
                };
                i = end;
                toks.push(Token {
                    tok: Tok::Sym(text[start..end].to_string()),
                    start,
                    end,
                });
            }
        }
    }
    toks
}

/// Rebuild text from tokens: verbatim gaps preserved, rewritten
/// tokens substituted, dropped tokens (empty replacement) elided.
fn emit(text: &str, toks: &[Token], rewritten: &[Option<String>]) -> String {
    let mut out = String::new();
    let mut pos = 0usize;
    for (idx, t) in toks.iter().enumerate() {
        let gap = &text[pos..t.start];
        let repl = rewritten.get(idx).and_then(|r| r.as_deref());
        // A dropped token takes its leading gap with it, so elided
        // type words leave no stray runs (a replacement token that
        // needs its own spacing carries it inside the replacement).
        let keep_gap = !(repl == Some(""));
        if keep_gap {
            out.push_str(gap);
        }
        match repl {
            Some("") => {}
            Some(repl) => out.push_str(repl),
            None => out.push_str(&text[t.start..t.end]),
        }
        pos = t.end;
    }
    out.push_str(&text[pos..]);
    out
}

/// Words a token scan should consult a function table for: `name(`
/// call shapes.
fn called_functions(body: &str, known: &[(String, String)]) -> Vec<String> {
    let toks = tokenize(body);
    let mut out = Vec::new();
    for (i, t) in toks.iter().enumerate() {
        if let Tok::Word(w) = &t.tok {
            let next_is_paren = matches!(
                toks.get(i + 1).map(|n| &n.tok),
                Some(Tok::Sym(s)) if s == "("
            );
            if next_is_paren && known.iter().any(|(n, _)| n == w) && !out.contains(w) {
                out.push(w.clone());
            }
        }
    }
    out
}

// ---------------------------------------------------------------------------
// Body translation
// ---------------------------------------------------------------------------

/// Translate one BIRD filter/function body. Errors carry the
/// unfaithful-construct notes.
fn translate_body(body: &str, ctx: &Ctx) -> Result<String, Vec<String>> {
    let (out, notes) = translate_body_inner(body, ctx, BodyKind::Commands);
    if notes.is_empty() {
        Ok(out)
    } else {
        Err(notes)
    }
}

/// Translate a `function name(types...) { ... }` capture: strip the
/// parameter types, translate the body, rebuild the lr declaration.
fn translate_function(text: &str, ctx: &Ctx) -> Result<String, Vec<String>> {
    // Split header from body at the first `{`.
    let Some(brace) = text.find('{') else {
        return Err(vec!["function has no body".to_string()]);
    };
    let header = &text[..brace];
    let rest = &text[brace..];
    // Body ends at the LAST `}` - BIRD function captures carry the
    // full brace-matched block, so the final `}` closes the function.
    let trimmed = rest.trim_end();
    let Some(close_rel) = trimmed.rfind('}') else {
        return Err(vec!["function body is not brace-terminated".to_string()]);
    };
    let body = &trimmed[..close_rel];
    let tail = &trimmed[close_rel..];

    let toks = tokenize(header);
    // Rewrite `function f(int a, ip prefix b)` -> `function f(a, b)`:
    // type words before a parameter name are dropped.
    let mut rewritten: Vec<Option<String>> = vec![None; toks.len()];
    let mut i = 0;
    while i < toks.len() {
        if matches!(&toks[i].tok, Tok::Word(w) if w == "function") {
            i += 1;
            continue;
        }
        // Parameter type run: 1-2 type words followed by a param name.
        if matches!(&toks[i].tok, Tok::Word(_)) {
            let mut j = i;
            let mut words = 0;
            while j < toks.len() {
                match &toks[j].tok {
                    Tok::Word(w2) if TYPE_WORDS.contains(&w2.as_str()) && words < 2 => {
                        j += 1;
                        words += 1;
                    }
                    _ => break,
                }
            }
            if words > 0 {
                if let Some(Tok::Word(name)) = toks.get(j).map(|t| &t.tok) {
                    // `j` is the parameter name - it moves into the
                    // first type word's slot (keeping the type run's
                    // leading gap), everything else in the run drops.
                    rewritten[i] = Some(name.clone());
                    for slot in rewritten.iter_mut().take(j + 1).skip(i + 1) {
                        *slot = Some(String::new());
                    }
                    i = j + 1;
                    continue;
                }
            }
        }
        i += 1;
    }
    let header_lr = emit(header, &toks, &rewritten);
    let (body_lr, notes) = translate_body_inner(body, ctx, BodyKind::Commands);
    if !notes.is_empty() {
        return Err(notes);
    }
    Ok(format!("{} {body_lr}{tail}", header_lr.trim_end()))
}

// ---------------------------------------------------------------------------
// Prefix-set item semantics
// ---------------------------------------------------------------------------

/// What one bracketed set item rewrites into. BIRD's `fprefix`
/// grammar (verified against `filter/config.Y`, v2.17): a plain item
/// is exact (`lo = hi = pxlen`), `P/L+` covers the prefix and every
/// more-specific, `P/L-` covers the prefixes that cover it,
/// `P/L{A,B}` is the length range. lr's own item semantics differ by
/// design (a plain item covers every more-specific - see
/// `docs/filter_dsl_grammar.md` section 3.4), so a translated plain BIRD
/// item must pin its length or the ported filter would admit routes
/// BIRD never admitted: BIRD `if net ~ [ 10.0.0.0/8 ] then accept;`
/// accepts one /8, the verbatim lr spelling accepts the whole 10/8
/// space.
enum PrefixItem {
    /// BIRD `P/L` - exact in BIRD, pinned to `P/L{L,L}` in lr.
    Exact,
    /// BIRD `P/L+` - covering; lr's plain item carries the same
    /// meaning, so the item keeps its `P/L` spelling.
    Cover,
    /// BIRD `P/L-` - the prefixes that cover `P/L`. lr's
    /// `prefix_set_matches` clamps the lower bound at the item's own
    /// length, so the form has no lr spelling.
    Super,
    /// BIRD `P/L{A,B}` - the length range; lr spells and reads the
    /// range identically, so the item passes through verbatim.
    Range,
}

/// Parse one BIRD prefix-set item (already trimmed): its kind, the
/// `ADDR` before the `/` and the length. `None` when the text is not
/// a prefix item - the caller then treats the whole set as a
/// non-prefix set and leaves it verbatim.
fn parse_prefix_item(item: &str) -> Option<(PrefixItem, &str, u16)> {
    let slash = item.find('/')?;
    let (addr, rest) = item.split_at(slash);
    if !valid_bird_address(addr) {
        return None;
    }
    let family_max = if addr.contains('.') { 32 } else { 128 };
    // The length runs from just past the `/` to the suffix start
    // (`+`, `-`, `{` or the item's end).
    let len_end = rest[1..]
        .find(|c: char| !c.is_ascii_digit())
        .map_or(rest.len(), |n| n + 1);
    let len_str = &rest[1..len_end];
    if len_str.is_empty() {
        return None;
    }
    let len: u16 = len_str.parse().ok()?;
    if len > family_max {
        return None;
    }
    let suffix = &rest[len_end..];
    let kind = match suffix {
        "" => PrefixItem::Exact,
        "+" => PrefixItem::Cover,
        "-" => PrefixItem::Super,
        _ if suffix.starts_with('{') && suffix.ends_with('}') => {
            // `P/L{A,B}`: both bounds are plain integers in BIRD's
            // grammar (`'{' NUM ',' NUM '}'`); anything else is not a
            // prefix item and the set stays verbatim.
            let inner = &suffix[1..suffix.len() - 1];
            let (lo, hi) = inner.split_once(',')?;
            if lo.trim().is_empty()
                || !lo.trim().bytes().all(|b| b.is_ascii_digit())
                || hi.trim().is_empty()
                || !hi.trim().bytes().all(|b| b.is_ascii_digit())
            {
                return None;
            }
            PrefixItem::Range
        }
        _ => return None,
    };
    Some((kind, addr, len))
}

/// A BIRD `net_ip_` address: four dotted decimal octets for IPv4, or
/// an IPv6 literal (hex digits, colons and dots - the permissiveness
/// is deliberate: an invalid literal the translator misclassifies
/// still fails the `compile` backstop, so no invalid filter gets
/// through).
fn valid_bird_address(addr: &str) -> bool {
    let parts: Vec<&str> = addr.split('.').collect();
    if parts.len() == 4 {
        return parts.iter().all(|p| {
            !p.is_empty()
                && p.len() <= 3
                && p.bytes().all(|b| b.is_ascii_digit())
                && p.parse::<u16>().is_ok_and(|n| n <= 255)
        });
    }
    // IPv6: at least one colon, every character a hex digit, colon or
    // dot (a v4-mapped tail carries dots).
    addr.contains(':')
        && addr
            .chars()
            .all(|c| c.is_ascii_hexdigit() || c == ':' || c == '.')
}

/// Rewrite the items of every prefix-set literal to lr's own item
/// semantics. BIRD's `fprefix_set` only ever appears bracketed
/// (`'[' fprefix_set ']'`, a `T_PREFIX_SET` constant), so the pass
/// recognises a bracketed literal whose every top-level item parses
/// as a prefix item and leaves every other bracket shape verbatim -
/// an AS-path set (`[ 65000 65001 ]`), a community set
/// (`[ (1,2) ]`) or a mixed literal keeps its spelling. A bare
/// prefix after `~` is not bracketed and needs no rewrite: BIRD
/// reads it as `net_in_netX` (the net inside the range), which is
/// lr's plain item's meaning too.
///
/// A `P/L-` (super-prefix) item has no lr equivalent: the note it
/// pushes marks the whole filter unfaithful, the fail-closed posture
/// every other untranslatable construct takes.
fn rewrite_prefix_sets(body: &str, notes: &mut Vec<String>) -> String {
    let bytes = body.as_bytes();
    let mut out = String::with_capacity(body.len());
    let mut i = 0;
    while i < body.len() {
        match bytes[i] {
            b'"' => {
                // A string literal passes through untouched, escapes
                // included - a quoted `[ ... ]` must not be rewritten.
                let start = i;
                i += 1;
                while i < body.len() {
                    if bytes[i] == b'\\' && i + 1 < body.len() {
                        i += 2;
                        continue;
                    }
                    if bytes[i] == b'"' {
                        i += 1;
                        break;
                    }
                    i += 1;
                }
                out.push_str(&body[start..i]);
            }
            b'[' => {
                let start = i;
                let mut j = i + 1;
                let mut closed = None;
                while j < body.len() {
                    match bytes[j] {
                        b'"' => {
                            // Skip a nested string (the same escape
                            // rule).
                            j += 1;
                            while j < body.len() {
                                if bytes[j] == b'\\' && j + 1 < body.len() {
                                    j += 2;
                                    continue;
                                }
                                if bytes[j] == b'"' {
                                    break;
                                }
                                j += 1;
                            }
                        }
                        b']' => {
                            closed = Some(j);
                            break;
                        }
                        _ => {}
                    }
                    j += 1;
                }
                let Some(close) = closed else {
                    // No closing bracket: the rest is emitted
                    // verbatim.
                    out.push_str(&body[start..]);
                    return out;
                };
                let content = &body[start + 1..close];
                match rewrite_set_content(content, notes) {
                    Some(new_content) => {
                        out.push('[');
                        out.push_str(&new_content);
                        out.push(']');
                    }
                    None => out.push_str(&body[start..=close]),
                }
                i = close + 1;
            }
            _ => {
                // Copy one whole character (a multi-byte character
                // consumes all of its bytes so the slices stay valid).
                let end = i + body[i..].chars().next().map_or(1, char::len_utf8);
                out.push_str(&body[i..end]);
                i = end;
            }
        }
    }
    out
}

/// Rewrite the items of one bracketed literal. `Some` carries the new
/// content; `None` leaves the literal verbatim - either it is not a
/// prefix set, or one of its items is a super-prefix form the caller
/// already reported as unfaithful.
fn rewrite_set_content(content: &str, notes: &mut Vec<String>) -> Option<String> {
    if content.trim().is_empty() {
        return None;
    }
    // Split at the top-level commas (a `{A,B}` range or a `(rt,1,2)`
    // community raises the depth, so its comma is not a separator).
    let mut segments: Vec<&str> = Vec::new();
    let mut depth = 0i32;
    let mut start = 0usize;
    for (k, b) in content.bytes().enumerate() {
        match b {
            b'(' | b'{' => depth += 1,
            b')' | b'}' => depth -= 1,
            b',' if depth == 0 => {
                segments.push(&content[start..k]);
                start = k + 1;
            }
            _ => {}
        }
    }
    segments.push(&content[start..]);
    // Every segment must be a prefix item, or the literal is not a
    // BIRD `fprefix_set`.
    let mut replacements: Vec<(usize, usize, String)> = Vec::new();
    for segment in &segments {
        let trimmed = segment.trim();
        let (item, addr, len) = parse_prefix_item(trimmed)?;
        let item_start = segment.len() - segment.trim_start().len();
        let span_start = segment.as_ptr() as usize - content.as_ptr() as usize + item_start;
        let span_len = trimmed.len();
        let replacement = match item {
            PrefixItem::Exact => format!("{addr}/{len}{{{len},{len}}}"),
            PrefixItem::Cover => format!("{addr}/{len}"),
            PrefixItem::Range => continue,
            PrefixItem::Super => {
                notes.push(format!(
                    "BIRD super-prefix set item `{trimmed}` (the prefixes that \
                     cover it) has no lr equivalent - lr's prefix-set lower \
                     bound never drops below the item's own length"
                ));
                return None;
            }
        };
        replacements.push((span_start, span_start + span_len, replacement));
    }
    // Replace each item's span in place; the gaps (whitespace, the
    // commas) keep their original bytes.
    let mut out = String::with_capacity(content.len() + replacements.len() * 4);
    let mut pos = 0usize;
    for (start, end, text) in &replacements {
        out.push_str(&content[pos..*start]);
        out.push_str(text);
        pos = *end;
    }
    out.push_str(&content[pos..]);
    Some(out)
}

// ---------------------------------------------------------------------------
// Case-statement structural rewrite
// ---------------------------------------------------------------------------

/// The current replacement text for token `idx` (or its original
/// source slice when no replacement is set). Used by the case-rewrite
/// pass to prepend/append bracket characters to a token's replacement.
fn token_text(body: &str, toks: &[Token], rewritten: &[Option<String>], idx: usize) -> String {
    match &rewritten[idx] {
        Some(s) => s.clone(),
        None => body[toks[idx].start..toks[idx].end].to_string(),
    }
}

/// Ensure `replacement` begins with a space when the source gap
/// before token `idx` is empty. BIRD writes `pat:body` (no space
/// before `:`); lr's `=>` needs a separator so it does not glue to
/// the preceding pattern. When the gap already contains whitespace
/// the `emit` pass preserves it, so we return `replacement` as-is.
fn with_leading_space(body: &str, toks: &[Token], idx: usize, replacement: &str) -> String {
    let prev_char = toks[idx]
        .start
        .checked_sub(1)
        .and_then(|p| body.as_bytes().get(p).copied());
    match prev_char {
        Some(c) if c.is_ascii_whitespace() => replacement.to_string(),
        _ => format!(" {replacement}"),
    }
}

/// Pre-pass: rewrite every BIRD `case ... { ... }` block in the token
/// stream into lr DSL syntax. BIRD (verified against `filter/config.Y`
/// section `switch_body`) spells an arm as `switch_items ':' cmds_scoped`
/// and the default arm as `ELSECOL cmds_scoped` (where `ELSECOL` is
/// the lexer's `else:` token); lr DSL spells them `pat => stmt` and
/// `default => stmt` (commit `f1fc747`'s D14.1 audit trail). The
/// shape diverges in three places the regular token-rewriting pass
/// cannot handle:
///
/// 1. The arm separator `:` (at the top of the case body, depth 1)
///    becomes `=>`. A `:` inside `()` / `[]` / `{}` is a pair or
///    set literal and is left alone - depth tracking distinguishes
///    the two.
/// 2. `else :` (two tokens in lr's tokenizer; BIRD's lexer collapses
///    them to `ELSECOL`) becomes `default =>`.
/// 3. lr DSL case arm bodies are a single statement (which may be a
///    `Block`); BIRD arm bodies are a `cmds_scoped` list. A bare
///    `pat: cmd1; cmd2;` in BIRD (multi-statement, no braces) would
///    parse wrongly in lr (the second `cmd2;` would be read as the
///    start of a new arm). The rewrite wraps every non-block arm
///    body in `{ ... }` so the body always parses as one `Block`.
///
/// Range arms (`a .. b:`) have no lr equivalent - lr case arms match
/// exact values only - and are reported as unfaithful. Nested cases
/// are handled recursively.
fn rewrite_cases(
    body: &str,
    toks: &[Token],
    rewritten: &mut [Option<String>],
    notes: &mut Vec<String>,
) {
    let mut i = 0;
    while i < toks.len() {
        if let Tok::Word(w) = &toks[i].tok {
            if w == "case" {
                i = rewrite_one_case(body, toks, rewritten, notes, i);
                continue;
            }
        }
        i += 1;
    }
}

/// Rewrite one `case` block starting at `start` (pointing at the
/// `case` keyword). Returns the index after the closing `}` of the
/// case body.
fn rewrite_one_case(
    body: &str,
    toks: &[Token],
    rewritten: &mut [Option<String>],
    notes: &mut Vec<String>,
    start: usize,
) -> usize {
    // Find the opening `{` of the case body, skipping the scrutinee
    // expression. Track `()` / `[]` so a `{` inside a parenthesised
    // scrutinee is not mistaken for the case body open.
    let mut j = start + 1;
    let mut paren_depth: i32 = 0;
    while j < toks.len() {
        match &toks[j].tok {
            Tok::Sym(s) if s == "{" && paren_depth == 0 => break,
            Tok::Sym(s) if s == "(" || s == "[" => paren_depth += 1,
            Tok::Sym(s) if s == ")" || s == "]" => paren_depth -= 1,
            _ => {}
        }
        j += 1;
    }
    if j >= toks.len() {
        return start + 1; // Malformed - let the regular pass report.
    }
    // `j` is the `{` opening the case body. Step inside.
    let mut depth: i32 = 1;
    j += 1;

    #[derive(PartialEq)]
    enum State {
        Pattern,
        Body,
    }
    let mut state = State::Pattern;
    // True when the current arm body is a `{ cmds }` block (BIRD
    // already braces it) - we do not inject an extra `{`.
    let mut arm_body_is_block = false;
    // True when we injected a `{` to wrap a non-block arm body.
    let mut arm_body_open = false;

    while j < toks.len() {
        let tok = &toks[j].tok;
        match (tok, &state) {
            // --- Pattern state: scanning arm patterns ---------------
            (Tok::Word(w), State::Pattern) if w == "else" && depth == 1 => {
                // `else :` -> `default =>`. The `:` is the next token.
                if let Some(arm) = start_arm_body(body, toks, rewritten, j, false) {
                    arm_body_open = arm.open;
                    arm_body_is_block = arm.is_block;
                    state = State::Body;
                    j = arm.next;
                    continue;
                }
                // Malformed `else` without `:` - leave as-is.
            }
            (Tok::Word(w), State::Pattern) if w == "case" => {
                // Nested case inside the scrutinee or pattern (rare).
                j = rewrite_one_case(body, toks, rewritten, notes, j);
                continue;
            }
            (Tok::Sym(s), State::Pattern) if s == ":" && depth == 1 => {
                // Arm separator `:` -> `=>`. Wrap the arm body if it
                // is not already a `{ cmds }` block. Use
                // `with_leading_space` so `100:` (no space before
                // `:`) becomes `100 =>` not `100=>`.
                rewritten[j] = Some(with_leading_space(body, toks, j, "=>"));
                if let Some(arm) = start_arm_body(body, toks, rewritten, j + 1, false) {
                    arm_body_open = arm.open;
                    arm_body_is_block = arm.is_block;
                    state = State::Body;
                    j = arm.next;
                    continue;
                }
                state = State::Body;
            }
            (Tok::Sym(s), State::Pattern) if s == ".." && depth == 1 => {
                notes.push(
                    "case arm range (`a .. b`) has no lr equivalent - \
                     lr case arms match exact values only"
                        .to_string(),
                );
            }
            (Tok::Sym(s), State::Pattern) if s == "{" => depth += 1,
            (Tok::Sym(s), State::Pattern) if s == "}" => {
                depth -= 1;
                if depth == 0 {
                    return j + 1;
                }
            }
            (Tok::Sym(s), State::Pattern) if s == "(" || s == "[" => depth += 1,
            (Tok::Sym(s), State::Pattern) if s == ")" || s == "]" => depth -= 1,

            // --- Body state: scanning an arm body --------------------
            (Tok::Word(w), State::Body) if w == "case" => {
                // Nested case as a cmd in the arm body.
                j = rewrite_one_case(body, toks, rewritten, notes, j);
                continue;
            }
            (Tok::Word(w), State::Body) if w == "else" && depth == 1 => {
                // The arm body ends without a `;` (e.g. it was a
                // nested case). Close the injected `{` first, then
                // process `else :` as `default =>`.
                if let Some(arm) = start_arm_body(body, toks, rewritten, j, arm_body_open) {
                    arm_body_open = arm.open;
                    arm_body_is_block = arm.is_block;
                    state = State::Body;
                    j = arm.next;
                    continue;
                }
            }
            (Tok::Sym(s), State::Body) if s == ";" && depth == 1 => {
                if arm_body_open {
                    let t = token_text(body, toks, rewritten, j);
                    rewritten[j] = Some(format!("{t} }}"));
                    arm_body_open = false;
                }
                state = State::Pattern;
            }
            (Tok::Sym(s), State::Body) if s == "{" => depth += 1,
            (Tok::Sym(s), State::Body) if s == "}" => {
                depth -= 1;
                if depth == 0 {
                    // End of case body. Close any open arm body.
                    if arm_body_open {
                        let t = token_text(body, toks, rewritten, j);
                        rewritten[j] = Some(format!("}} {t}"));
                    }
                    return j + 1;
                }
                if depth == 1 && arm_body_is_block {
                    // This `}` closes the `{ cmds }` block that was
                    // the arm body. Back to Pattern state.
                    arm_body_is_block = false;
                    state = State::Pattern;
                }
            }
            (Tok::Sym(s), State::Body) if s == "(" || s == "[" => depth += 1,
            (Tok::Sym(s), State::Body) if s == ")" || s == "]" => depth -= 1,
            _ => {}
        }
        j += 1;
    }
    j
}

/// Result of [`start_arm_body`]: how the arm body was opened and
/// where to resume scanning.
struct ArmBody {
    /// `true` when we injected a `{` to wrap a non-block arm body.
    open: bool,
    /// `true` when the arm body is a `{ cmds }` block (BIRD already
    /// braces it) and we did not inject an extra `{`.
    is_block: bool,
    /// Token index to resume at (just past the `=>` / injected `{`).
    next: usize,
}

/// Common logic for opening an arm body after rewriting the separator
/// to `=>`. Handles two shapes:
///
/// * `pat : { cmds }` - the arm body is already a block. We leave it
///   alone (`is_block = true`, `open = false`).
/// * `pat : cmd;` - the arm body is a bare command. We inject a `{`
///   before the command token (`open = true`); the matching `}` is
///   appended by the Body-state scan when it hits `;` or `}`.
///
/// `at` points at the token that will become `default` (for the
/// `else` shape) or the token after `:` (for the `:` shape). When
/// `close_prev_arm` is true, a `} ` prefix is prepended to close a
/// still-open injected `{` from the previous arm (the arm body ended
/// without a `;`, e.g. a nested case).
fn start_arm_body(
    body: &str,
    toks: &[Token],
    rewritten: &mut [Option<String>],
    at: usize,
    close_prev_arm: bool,
) -> Option<ArmBody> {
    let prefix = if close_prev_arm { "} " } else { "" };

    // Peek the next significant token to decide the body shape.
    // `at` is either the `else` keyword (followed by `:`) or the
    // token after `:`. Detect which by looking at `toks[at]`.
    let (name_idx, colon_idx, body_idx) = match &toks.get(at)?.tok {
        Tok::Word(w) if w == "else" => {
            // `else : <body>` - the `:` is at `at + 1`.
            let colon = at + 1;
            if !matches!(&toks.get(colon)?.tok, Tok::Sym(s) if s == ":") {
                return None;
            }
            (at, colon, colon + 1)
        }
        _ => {
            // Already past the `:`; `at` is the first body token.
            (at, at, at)
        }
    };

    // Rewrite `else` -> `default` (with prefix) and `:` -> `=>`.
    if name_idx != colon_idx {
        let name_repl = format!("{prefix}default");
        rewritten[name_idx] = Some(with_leading_space(body, toks, name_idx, &name_repl));
        rewritten[colon_idx] = Some(with_leading_space(body, toks, colon_idx, "=>"));
    }

    let after = toks.get(body_idx)?;
    let is_block = matches!(&after.tok, Tok::Sym(s) if s == "{");
    if is_block {
        Some(ArmBody {
            open: false,
            is_block: true,
            next: body_idx,
        })
    } else {
        let t = token_text(body, toks, rewritten, body_idx);
        rewritten[body_idx] = Some(format!("{{ {t}"));
        Some(ArmBody {
            open: true,
            is_block: false,
            next: body_idx,
        })
    }
}

/// What BIRD grammar the translated text is - decides how the `=`
/// operator is read. BIRD 2 has one `=` token (`filter/config.Y`):
/// inside a term it is equality (`term '=' term`), and as a
/// statement it is an assignment (`dynamic_attr '=' term ';'`,
/// `static_attr '=' term ';'`, `symbol_known '=' term ';'`).
/// Command lists (filter and function bodies) may open a statement
/// with an assignment; a `where` clause is a single term, so every
/// `=` inside it is the equality.
#[derive(Clone, Copy, PartialEq)]
enum BodyKind {
    /// A `cmds` list - statements may open with an assignment.
    Commands,
    /// A single term (BIRD `where` clauses) - never an assignment.
    Term,
}

/// Core token-stream rewrite. Errors carry the unfaithful-construct
/// notes; the result is only meaningful when they are empty.
fn translate_body_inner(body: &str, ctx: &Ctx, kind: BodyKind) -> (String, Vec<String>) {
    let toks = tokenize(body);
    let mut rewritten: Vec<Option<String>> = vec![None; toks.len()];
    let mut notes: Vec<String> = Vec::new();

    // Structural pre-pass: rewrite BIRD `case ... { ... }` blocks into
    // lr DSL syntax (`:` -> `=>`, `else:` -> `default =>`, multi-stmt
    // arm bodies wrapped in `{ ... }`). See `rewrite_cases`.
    rewrite_cases(body, &toks, &mut rewritten, &mut notes);

    let mut prev_significant: Option<&Tok> = None;
    let mut i = 0;
    while i < toks.len() {
        let tok = &toks[i].tok;
        match tok {
            Tok::Str(_) => {}
            Tok::Sym(s) => {
                // `!~` now passes through verbatim: lr's filter DSL
                // gained `!~` (BinaryOp::NotMatch) as a peer of `~`
                // in commit 1b09aa7, sharing Match precedence (4)
                // with BIRD's `filter/config.Y` rule layering. No
                // re-parenthesisation needed - BIRD spells both
                // forms identically.
                // Operator spelling: BIRD 2 has ONE `=` token and no
                // `:=` (verified against `filter/config.Y`): as a
                // statement it is an assignment (`dynamic_attr '='
                // term ';'`, `static_attr '=' term ';'`, `symbol_known
                // '=' term ';'`), inside a term it is equality
                // (`term '=' term`). lr spells assignment `=` and
                // equality `==`, so the rewrite is positional: a
                // statement-position `=` stays verbatim (lr's
                // assignment spelling is the same character), every
                // other `=` becomes `==`. `:=` is not in BIRD 2's
                // grammar; it is tolerated as a legacy assignment
                // spelling for configs written against lr's older
                // translation notes.
                if s == "=" {
                    if assignment_position(&toks, i, kind) {
                        // Statement-position assignment - lr spells it
                        // `=` too: no rewrite.
                    } else {
                        rewritten[i] = Some("==".to_string());
                    }
                } else if s == ":=" {
                    rewritten[i] = Some("=".to_string());
                }
                prev_significant = Some(tok);
                i += 1;
                continue;
            }
            Tok::Word(w) => {
                // 1. Constant substitution (BIRD `define`).
                if let Some((_, value)) = ctx.defines.iter().find(|(n, _)| n == w) {
                    rewritten[i] = Some(value.clone());
                    prev_significant = Some(tok);
                    i += 1;
                    continue;
                }
                // 2. BIRD attributes / constructs lr cannot express.
                if UNMAPPABLE_WORDS.contains(&w.as_str())
                    || UNMAPPABLE_PREFIXES.iter().any(|p| w.starts_with(p))
                {
                    notes.push(format!(
                        "BIRD route attribute or statement `{w}` has no faithful lr mapping"
                    ));
                    prev_significant = Some(tok);
                    i += 1;
                    continue;
                }
                // 3. `roa_check(table)` - maps to `roa.state` only for
                //    the single-table zero-argument form.
                if w == "roa_check" {
                    match parse_roa_check(&toks, i) {
                        Some((end, table_arg)) if table_arg.is_none() && ctx.roa_tables == 1 => {
                            rewritten[i] = Some("roa.state".to_string());
                            for slot in rewritten.iter_mut().take(end + 1).skip(i + 1) {
                                *slot = Some(String::new());
                            }
                            i = end + 1;
                            continue;
                        }
                        Some(_) => notes.push(format!(
                            "`roa_check` with explicit arguments or multiple ROA tables \
                             ({} tables in the config) has no single-store lr equivalent",
                            ctx.roa_tables
                        )),
                        None => notes.push("malformed `roa_check` call".to_string()),
                    }
                    prev_significant = Some(tok);
                    i += 1;
                    continue;
                }
                // 4. Typed variable declarations -> `let name = ...;`.
                if let Some((name_idx, eq_idx, is_init)) = parse_decl(&toks, i) {
                    // `int x = 5;` -> `let x = 5;`; `int x;` -> a typed
                    // zero value (lr has no undefined).
                    let name = match &toks[name_idx].tok {
                        Tok::Word(n) => n.clone(),
                        _ => unreachable!("parse_decl guarantees a name"),
                    };
                    rewritten[i] = Some("let".to_string());
                    // Two-word types (`ip prefix p`): drop the tail.
                    for slot in rewritten.iter_mut().take(name_idx).skip(i + 1) {
                        *slot = Some(String::new());
                    }
                    if !is_init {
                        let zero = match &toks[i].tok {
                            Tok::Word(t) if t == "int" || t == "enum" => "0".to_string(),
                            Tok::Word(t) if t == "bool" => "false".to_string(),
                            Tok::Word(t) if t == "string" => "\"\"".to_string(),
                            other => {
                                let ty = match other {
                                    Tok::Word(t) => t.clone(),
                                    _ => String::new(),
                                };
                                notes.push(format!(
                                    "BIRD variable `{name}` of type `{ty}` has no lr default - \
                                     initialize it explicitly in the source filter"
                                ));
                                String::new()
                            }
                        };
                        if !zero.is_empty() {
                            rewritten[name_idx] = Some(format!("{name} = {zero}"));
                        }
                    }
                    // An initialised declaration's separator is an
                    // assignment: pin it to lr's `=` here and resume
                    // past it - the positional `=` rule would see the
                    // name preceded by the type word (not a statement
                    // boundary) and rewrite it to `==`.
                    if is_init {
                        rewritten[eq_idx] = Some("=".to_string());
                        i = eq_idx + 1;
                    } else {
                        // `TYPE name;` - resume at the `;` (verbatim).
                        i = eq_idx;
                    }
                    prev_significant = Some(&toks[name_idx].tok);
                    continue;
                }
                // 5. Attribute chains: `bgp_path.first`, `net.len`,
                //    `set.empty` etc. have no lr equivalent; the method
                //    calls that DO map pass through. Name the receiver
                //    in the note (the word two tokens back).
                if prev_significant.and_then(|t| t.as_sym()) == Some(".")
                    && !CHAIN_METHODS.contains(&w.as_str())
                {
                    let receiver = match i.checked_sub(2).and_then(|k| toks.get(k)) {
                        Some(Token {
                            tok: Tok::Word(r), ..
                        }) => format!("{r}."),
                        _ => String::new(),
                    };
                    notes.push(format!(
                        "attribute accessor `{receiver}{w}` has no lr equivalent"
                    ));
                }
                // 6. Plain renames.
                if let Some((_, lr)) = RENAMES.iter().find(|(b, _)| b == w) {
                    rewritten[i] = Some((*lr).to_string());
                }
            }
        }
        prev_significant = Some(tok);
        i += 1;
    }
    // Final pass: rewrite BIRD prefix-set items to lr's own item
    // semantics (BIRD: plain = exact, `+` = covering; lr: plain =
    // covering). Runs on the emitted text so a `define` whose value
    // is a prefix set (`net ~ CUST_NETS`) is already substituted.
    // See `rewrite_prefix_sets`.
    let emitted = emit(body, &toks, &rewritten);
    (rewrite_prefix_sets(&emitted, &mut notes), notes)
}

/// Recognise a variable declaration starting at `idx` (a type word).
/// Returns `(name_index, separator_index, is_initialised)` - the
/// caller rewrites the type word to `let` and, for bare declarations,
/// splices a zero value into the name token.
fn parse_decl(toks: &[Token], idx: usize) -> Option<(usize, usize, bool)> {
    let type_word = match &toks.get(idx)?.tok {
        Tok::Word(w) if TYPE_WORDS.contains(&w.as_str()) => w.clone(),
        _ => return None,
    };
    let mut j = idx + 1;
    // Two-word types (`ip prefix`, `ip pair`, ...).
    if type_word == "ip" {
        if let Some(Tok::Word(w2)) = toks.get(j).map(|t| &t.tok) {
            if ["prefix", "pair", "quad", "ec", "lc"].contains(&w2.as_str()) {
                j += 1;
            }
        }
    }
    // The variable name must be an identifier.
    if !matches!(toks.get(j).map(|t| &t.tok), Some(Tok::Word(_))) {
        return None;
    }
    match toks.get(j + 1).map(|t| &t.tok) {
        // `TYPE name = ...` - BIRD 2's initialised declaration (the
        // grammar's `type symbol '=' term ';'`, no `:=` token exists).
        Some(Tok::Sym(s)) if s == "=" => Some((j, j + 1, true)),
        // `:=` is tolerated as a legacy initialised-declaration
        // spelling for configs written against lr's older notes -
        // BIRD 2 itself never emits it.
        Some(Tok::Sym(s)) if s == ":=" => Some((j, j + 1, true)),
        // `TYPE name;` - bare declaration.
        Some(Tok::Sym(s)) if s == ";" => Some((j, j + 1, false)),
        _ => None,
    }
}

/// Decide whether the `=` at token index `idx` is BIRD's
/// statement-level assignment rather than the term-level equality.
/// The `=` is an assignment iff it directly follows the lvalue word
/// that opens a statement - the token before the lvalue is a
/// statement boundary (`;`, `{`, `}`, BIRD's case-arm separator `:`),
/// or one of the single-statement body openers (`then`, `else`,
/// `do`), or the lvalue is the body's first token (command lists
/// only - a `where` term starting `net = 10.0.0.0/8` is an
/// equality). Every other `=` sits inside a term (`if a = b then`,
/// `print a = b`, `return a = b`, parenthesised comparisons) where
/// BIRD parses equality.
fn assignment_position(toks: &[Token], idx: usize, kind: BodyKind) -> bool {
    if idx == 0 {
        return false;
    }
    // The lvalue must be the word immediately before the `=`.
    if !matches!(&toks[idx - 1].tok, Tok::Word(_)) {
        return false;
    }
    if idx == 1 {
        // The lvalue opens the body: an assignment in a command
        // list, an equality when the whole body is a `where` term.
        return kind == BodyKind::Commands;
    }
    match &toks[idx - 2].tok {
        // The lvalue opens the statement: after the previous `;`,
        // after an enclosing `{`, after a closing `}`, or after
        // BIRD's case-arm `:` (which opens the arm's command list).
        Tok::Sym(s) => matches!(s.as_str(), ";" | "{" | "}" | ":"),
        // `if cond then cmd`, `... then cmd else cmd` and
        // `for var in term do cmd` carry single-statement bodies
        // that may open with an assignment.
        Tok::Word(w) => matches!(w.as_str(), "then" | "else" | "do"),
        _ => false,
    }
}

/// Recognise `roa_check ( table )` at `idx`. Returns the index of the
/// closing `)` plus the table argument when extra arguments were
/// present (`roa_check(t, net, asn)` - the explicit-argument form).
fn parse_roa_check(toks: &[Token], idx: usize) -> Option<(usize, Option<String>)> {
    if !matches!(toks.get(idx + 1).map(|t| &t.tok), Some(Tok::Sym(s)) if s == "(") {
        return None;
    }
    let table = match toks.get(idx + 2).map(|t| &t.tok) {
        Some(Tok::Word(w)) => w.clone(),
        _ => return None,
    };
    match toks.get(idx + 3).map(|t| &t.tok) {
        Some(Tok::Sym(s)) if s == ")" => Some((idx + 3, None)),
        Some(Tok::Sym(s)) if s == "," => {
            // Explicit (prefix, asn) arguments: find the closing paren.
            let mut k = idx + 4;
            while k < toks.len() {
                if matches!(&toks[k].tok, Tok::Sym(s) if s == ")") {
                    return Some((k, Some(table)));
                }
                k += 1;
            }
            None
        }
        _ => None,
    }
}

impl Tok {
    fn as_sym(&self) -> Option<&str> {
        match self {
            Tok::Sym(s) => Some(s.as_str()),
            _ => None,
        }
    }
}

// ---------------------------------------------------------------------------
// Variable-verification backstop
// ---------------------------------------------------------------------------

/// Collect every variable reference the parsed filter makes that no
/// `let` or function parameter introduced. lr's compiler does not
/// check variable names (they resolve at eval time), so a leftover
/// BIRD constant or attribute word would only surface as a per-route
/// evaluation error - fail the translation instead.
fn verify_vars(filter: &Filter) -> Vec<String> {
    let mut unknown: Vec<String> = Vec::new();
    let mut scope: Vec<String> = Vec::new();
    for f in &filter.functions {
        // Each function is a fresh scope frame (D3.1): its parameters
        // and lets never leak into the next function or the body.
        let base = scope.len();
        scope.extend(f.params.iter().cloned());
        for stmt in &f.body.stmts {
            walk_stmt(stmt, &mut scope, &mut unknown);
        }
        scope.truncate(base);
    }
    for stmt in &filter.body.stmts {
        walk_stmt(stmt, &mut scope, &mut unknown);
    }
    unknown.sort();
    unknown.dedup();
    unknown
}

fn walk_expr(e: &Expr, scope: &mut Vec<String>, unknown: &mut Vec<String>) {
    match e {
        Expr::Lit(..) => {}
        Expr::Var(name, _) => {
            if !scope.iter().any(|s| s == name) {
                unknown.push(format!(
                    "variable or constant `{name}` is never introduced - a BIRD \
                     `define`/local that did not translate"
                ));
            }
        }
        Expr::RouteField(..) => {}
        Expr::Call { args, .. } => {
            for a in args {
                walk_expr(a, scope, unknown);
            }
        }
        Expr::Defined(inner, _) => walk_expr(inner, scope, unknown),
        Expr::Method { receiver, args, .. } => {
            walk_expr(receiver, scope, unknown);
            for a in args {
                walk_expr(a, scope, unknown);
            }
        }
        Expr::Binary { lhs, rhs, .. } => {
            walk_expr(lhs, scope, unknown);
            walk_expr(rhs, scope, unknown);
        }
        Expr::Unary { expr, .. } => walk_expr(expr, scope, unknown),
        Expr::Set(items, _) => {
            for it in items {
                walk_expr(it, scope, unknown);
            }
        }
        _ => {}
    }
}

fn walk_stmt(stmt: &Stmt, scope: &mut Vec<String>, unknown: &mut Vec<String>) {
    match stmt {
        Stmt::If {
            cond, then, els, ..
        } => {
            walk_expr(cond, scope, unknown);
            walk_stmt(then, scope, unknown);
            if let Some(e) = els {
                walk_stmt(e, scope, unknown);
            }
        }
        Stmt::Case {
            scrutinee, arms, ..
        } => {
            walk_expr(scrutinee, scope, unknown);
            for arm in arms {
                for pat in &arm.patterns {
                    walk_expr(pat, scope, unknown);
                }
                for s in &arm.body {
                    walk_stmt(s, scope, unknown);
                }
            }
        }
        Stmt::Let { name, value, .. } => {
            walk_expr(value, scope, unknown);
            scope.push(name.clone());
        }
        Stmt::Assign { name, value, .. } => {
            walk_expr(value, scope, unknown);
            if !scope.iter().any(|s| s == name) {
                unknown.push(format!(
                    "assignment to `{name}` which nothing introduced - a BIRD \
                     `define`/local that did not translate"
                ));
            }
        }
        Stmt::AssignRouteField { value, .. } | Stmt::AppendRouteField { value, .. } => {
            walk_expr(value, scope, unknown);
        }
        Stmt::Expr(e, _) => walk_expr(e, scope, unknown),
        Stmt::Block(stmts, _) => {
            let base = scope.len();
            for s in stmts {
                walk_stmt(s, scope, unknown);
            }
            scope.truncate(base);
        }
        Stmt::Return(Some(e), _) => walk_expr(e, scope, unknown),
        Stmt::Return(None, _) | Stmt::Accept(_) | Stmt::Reject(None, _) => {}
        Stmt::Reject(Some(e), _) => walk_expr(e, scope, unknown),
    }
}

#[cfg(test)]
#[path = "translate_bird_filter_tests.rs"]
mod tests;
