use super::*;

fn ctx(defines: &[(&str, &str)], roa_tables: usize) -> Ctx {
    Ctx {
        defines: defines
            .iter()
            .map(|(a, b)| (a.to_string(), b.to_string()))
            .collect(),
        roa_tables,
    }
}

fn body_ok(body: &str, c: &Ctx) -> String {
    translate_body(body, c).expect("translation succeeds")
}

fn body_fails(body: &str, c: &Ctx) -> Vec<String> {
    translate_body(body, c).expect_err("translation fails")
}

#[test]
fn empty_body_translates_to_empty() {
    // Placeholder guard: the module must stay importable.
    let c = ctx(&[], 0);
    let (out, notes) = translate_body_inner("", &c, BodyKind::Commands);
    assert!(out.is_empty());
    assert!(notes.is_empty());
}

#[test]
fn boolean_operators_pass_through_symbols_only() {
    // BIRD 2 has no and/or/not keywords (verified against
    // filter/config.Y) - the symbols are shared with lr. BIRD `=`
    // is equality and becomes lr's `==`.
    let c = ctx(&[], 0);
    let out = body_ok("if 1 = 1 && 2 = 2 || !false then accept;", &c);
    assert_eq!(out, "if 1 == 1 && 2 == 2 || !false then accept;");
}

#[test]
fn bird_assignment_spelling_is_positional() {
    // BIRD 2's ONE `=` token is an assignment as a statement and an
    // equality inside a term (filter/config.Y: `dynamic_attr '=' term
    // ';'`, `static_attr '=' term ';'`, `symbol_known '=' term ';'`,
    // `term '=' term`). Both spellings occur in real BIRD filters; the
    // emitted lr body must carry the set action as an assignment and
    // the if-condition as an equality - the previous blanket `=` ->
    // `==` rewrite silently turned every attribute assignment into a
    // no-op expression statement.
    let c = ctx(&[], 0);
    let out = body_ok(
        "bgp_local_pref = 200; if bgp_local_pref = 200 then accept;",
        &c,
    );
    assert!(out.contains("bgp.local_pref = 200;"), "{out}");
    assert!(out.contains("bgp.local_pref == 200"), "{out}");
}

#[test]
fn bird_assignment_positions_cover_statement_bodies() {
    // The assignment positions BIRD's `cmd:` grammar allows: body
    // start, after `;`/`{`/`}`, inside an if's single-statement
    // `then`/`else` arm, and inside a case arm opened by `:`.
    let c = ctx(&[], 0);
    let out = body_ok(
        "bgp_local_pref = 10; bgp_med = 20; \
         if net ~ 10.0.0.0/8 then bgp_local_pref = 30; \
         else bgp_local_pref = 40;",
        &c,
    );
    for expected in [
        "bgp.local_pref = 10;",
        "bgp.med = 20;",
        "bgp.local_pref = 30;",
        "bgp.local_pref = 40;",
    ] {
        assert!(out.contains(expected), "missing {expected}: {out}");
    }
    // An equality nested in the if's term stays an equality.
    assert!(out.contains("net ~ 10.0.0.0/8"), "{out}");
}

#[test]
fn bird_variable_assignment_is_statement_positioned() {
    // `symbol_known '=' term ';'` after a declaration - the
    // assignment follows the declaration's `;`, so it stays an
    // assignment in lr (a variable reassignment, not a bare term).
    let c = ctx(&[], 0);
    let out = body_ok("int x = 5; x = x + 1; if x = 6 then accept;", &c);
    assert!(out.contains("let x = 5;"), "{out}");
    assert!(out.contains("x = x + 1;"), "{out}");
    assert!(out.contains("x == 6"), "{out}");
}

#[test]
fn bird_where_clause_equality_is_never_an_assignment() {
    // A `where` clause is one term (grammar: `WHERE term`), so a
    // body-opening `net = 10.0.0.0/8` is an equality test.
    let (out, notes) = translate_body_inner("net = 10.0.0.0/8", &ctx(&[], 0), BodyKind::Term);
    assert!(notes.is_empty(), "{notes:?}");
    assert!(out.contains("net == 10.0.0.0/8"), "{out}");
    // The full `where` path emits the accept/reject wrapper.
    let src = BirdFilterSource::default();
    let body = translate_where("net = 10.0.0.0/8", &src).expect("where translates");
    assert!(body.contains("net == 10.0.0.0/8"), "{body}");
}

#[test]
fn legacy_colon_equals_assignment_still_translates() {
    // `:=` is not in BIRD 2's grammar; configs written against lr's
    // older translation notes keep translating as assignments.
    let c = ctx(&[], 0);
    let out = body_ok("bgp_local_pref := 200; int x := 5; x := x + 1;", &c);
    assert!(out.contains("bgp.local_pref = 200;"), "{out}");
    assert!(out.contains("let x = 5;"), "{out}");
    assert!(out.contains("x = x + 1;"), "{out}");
}

#[test]
fn bgp_attribute_renames() {
    let c = ctx(&[], 0);
    let out = body_ok("bgp_local_pref = 200; bgp_med = 10;", &c);
    assert!(out.contains("bgp.local_pref = 200;"));
    assert!(out.contains("bgp.med = 10;"));
}

#[test]
fn path_method_calls_rename() {
    let c = ctx(&[], 0);
    let out = body_ok("bgp_path.prepend(64512);", &c);
    assert!(out.contains("bgp.as_path.prepend(64512);"));
}

#[test]
fn path_accessors_are_unfaithful() {
    let c = ctx(&[], 0);
    let notes = body_fails("if bgp_path.first = 64512 then accept;", &c);
    assert!(notes.iter().any(|n| n.contains("bgp_path.first")));
}

#[test]
fn prefix_sets_pin_birds_exact_lengths() {
    // BIRD's plain set item is an exact-length match (fprefix:
    // lo = hi = pxlen); lr's plain item covers every more-specific.
    // The translator pins the length instead of passing the item
    // through, or a BIRD filter that accepted one /8 would admit the
    // whole 10/8 space after translation.
    let c = ctx(&[], 0);
    let out = body_ok("if net ~ [ 10.0.0.0/8, 192.0.2.0/24 ] then accept;", &c);
    assert!(out.contains("net ~ [ 10.0.0.0/8{8,8}, 192.0.2.0/24{24,24} ]"));
}

#[test]
fn prefix_set_plus_item_keeps_its_covering_spelling() {
    // BIRD `P/L+` covers the prefix and every more-specific - which
    // is lr's plain item's own meaning, so the item drops its `+`
    // and keeps the covering semantics.
    let c = ctx(&[], 0);
    let out = body_ok("if net ~ [ 10.0.0.0/8+, 192.0.2.0/24 ] then accept;", &c);
    assert!(out.contains("net ~ [ 10.0.0.0/8, 192.0.2.0/24{24,24} ]"));
}

#[test]
fn prefix_set_range_item_passes_through() {
    // BIRD `P/L{A,B}` and lr's spelling read identically; the item
    // keeps its own range.
    let c = ctx(&[], 0);
    let out = body_ok(
        "if net ~ [ 10.0.0.0/8{16,24}, 192.0.2.0/24 ] then accept;",
        &c,
    );
    assert!(out.contains("net ~ [ 10.0.0.0/8{16,24}, 192.0.2.0/24{24,24} ]"));
}

#[test]
fn prefix_set_ipv6_items_pin_their_lengths() {
    let c = ctx(&[], 0);
    let out = body_ok(
        "if net ~ [ 2001:db8::/32, 2001:db8:aa::/48 ] then accept;",
        &c,
    );
    assert!(out.contains("net ~ [ 2001:db8::/32{32,32}, 2001:db8:aa::/48{48,48} ]"));
}

#[test]
fn prefix_set_super_item_is_unfaithful() {
    // BIRD `P/L-` covers the prefixes that cover `P/L`; lr's
    // prefix-set lower bound never drops below the item's own
    // length, so there is no lr spelling - fail closed with a note.
    let c = ctx(&[], 0);
    let notes = body_fails("if net ~ [ 10.0.0.0/8- ] then accept;", &c);
    assert!(
        notes.iter().any(|n| n.contains("10.0.0.0/8-")),
        "expected a super-prefix note, got: {notes:?}"
    );
}

#[test]
fn non_prefix_sets_keep_their_spelling() {
    // An AS-path set of bare numbers is not a prefix set: it passes
    // through verbatim, as it always did.
    let c = ctx(&[], 0);
    let out = body_ok("if bgp_path ~ [ 65000, 65001 ] then accept;", &c);
    assert!(out.contains("bgp.as_path ~ [ 65000, 65001 ]"));
}

#[test]
fn a_mixed_set_is_not_a_prefix_set() {
    // A set with a non-prefix item is left verbatim - the compile
    // backstop decides what it becomes, and the prefix semantics
    // rewrite must not touch it.
    let c = ctx(&[], 0);
    let out = body_ok("if net ~ [ 10.0.0.0/8, MY_NET ] then accept;", &c);
    assert!(out.contains("net ~ [ 10.0.0.0/8, MY_NET ]"));
}

#[test]
fn prefix_set_edge_shapes() {
    let c = ctx(&[], 0);
    // No-space brackets, a /0 item, a spaced range item and an
    // AS-path set without commas all survive the pass correctly.
    let out = body_ok("if net ~ [10.0.0.0/8] then accept; reject;", &c);
    assert!(out.contains("net ~ [10.0.0.0/8{8,8}]"));
    let out = body_ok(
        "if net ~ [ 0.0.0.0/0, 10.0.0.0/8 ] then accept; reject;",
        &c,
    );
    assert!(out.contains("[ 0.0.0.0/0{0,0}, 10.0.0.0/8{8,8} ]"));
    // A spaced range item stays verbatim (lr's parser reads the
    // whitespace-separated range the same way BIRD does).
    let out = body_ok("if net ~ [ 10.0.0.0/8 {16, 24} ] then accept; reject;", &c);
    assert!(out.contains("10.0.0.0/8 {16, 24}"));
    // An AS-path set without commas is not a prefix set.
    let out = body_ok("if bgp_path ~ [ 65000 65001 ] then accept;", &c);
    assert!(out.contains("bgp.as_path ~ [ 65000 65001 ]"));
}

#[test]
fn prefix_set_inside_a_string_is_untouched() {
    // The rewrite skips string literals: a reject reason quoting a
    // set keeps its original text while the real set outside is
    // pinned.
    let c = ctx(&[], 0);
    let out = body_ok(
        "if net ~ [ 10.0.0.0/8 ] then reject \"outside [ 10.0.0.0/8 ]\"; accept;",
        &c,
    );
    assert!(out.contains("net ~ [ 10.0.0.0/8{8,8} ]"));
    assert!(out.contains("\"outside [ 10.0.0.0/8 ]\""));
}

#[test]
fn community_literals_keep_colons() {
    let c = ctx(&[], 0);
    let out = body_ok("bgp_community.add(64512:100);", &c);
    assert!(out.contains("bgp.communities.add(64512:100);"));
}

#[test]
fn typed_declarations_become_let() {
    // BIRD 2 writes `type symbol '=' term ';'` for initialised
    // declarations (filter/config.Y) - the `=` is BIRD's own spelling.
    let c = ctx(&[], 0);
    let out = body_ok("int x = 5; x = x + 1;", &c);
    assert!(out.contains("let x = 5;"));
    assert!(out.contains("x = x + 1;"));
    // Bare declaration: typed zero value.
    let out = body_ok("bool flag; flag = true;", &c);
    assert!(out.contains("let flag = false;"));
    // Two-word type.
    let out = body_ok("ip prefix p = 10.0.0.0/8;", &c);
    assert!(out.contains("let p = 10.0.0.0/8;"));
}

#[test]
fn uninitialised_non_scalar_is_unfaithful() {
    let c = ctx(&[], 0);
    let notes = body_fails("clist l; l = -empty-;", &c);
    assert!(notes
        .iter()
        .any(|n| n.contains("has no lr default") && n.contains("`l`")));
}

#[test]
fn proto_comparisons_are_unfaithful() {
    // BIRD's proto is the protocol instance name; lr's is the
    // protocol type - a comparison would silently change meaning.
    let c = ctx(&[], 0);
    let notes = body_fails("if proto = \"uplink\" then accept;", &c);
    assert!(notes.iter().any(|n| n.contains("`proto`")));
}

#[test]
fn bird_only_attributes_are_unfaithful() {
    let c = ctx(&[], 0);
    for snippet in [
        "if from = 192.0.2.9 then accept;",
        "if gw = 192.0.2.1 then accept;",
        "if ifname = \"eth0\" then accept;",
        "if preference = 100 then accept;",
        // OSPF and Babel per-route attributes are all supported
        // now (the BIRD translator renames them to `ospf.*` and
        // `babel.*` - see `ospf_metric1_renames_to_dotted_field`,
        // `ospf_metric2_renames_to_dotted_field`,
        // `ospf_tag_renames_to_dotted_field`,
        // `ospf_router_id_renames_to_dotted_field`,
        // `babel_metric_renames_to_dotted_field`,
        // `babel_seqno_renames_to_dotted_field`,
        // `babel_router_id_renames_to_dotted_field`). The remaining
        // unmappable per-route attributes are the BIRD route-source
        // enum literals (RTS_BGP, RTS_STATIC, ...) and the kernel
        // / RIP / static / direct / device / pipe / aggregated
        // per-protocol attributes (`krt_source`, ...).
        "if krt_source = 0 then accept;",
        "if source = RTS_BGP then accept;",
    ] {
        let notes = body_fails(snippet, &c);
        assert!(
            notes.iter().any(|n| n.contains("no faithful lr mapping")),
            "{snippet} should be unfaithful"
        );
    }
}

#[test]
fn ospf_metric1_renames_to_dotted_field() {
    // RFC 2328 section 16 / RFC 5340 section 4.1 - `ospf_metric1` is the
    // primary OSPF metric. The BIRD translator renames it to `ospf.metric1`;
    // the canonical idiom `if ospf_metric1 > 100 then reject;` translates
    // faithfully.
    let c = ctx(&[], 0);
    let out = body_ok("if ospf_metric1 > 100 then reject; accept;", &c);
    assert!(
        out.contains("if ospf.metric1 > 100 then reject;"),
        "expected `ospf.metric1` in output, got: {out}"
    );
    assert!(
        !out.contains("ospf_metric1"),
        "expected `ospf_metric1` to be renamed, got: {out}"
    );
}

#[test]
fn ospf_metric1_defined_predicate_translates() {
    // The `defined()` presence probe distinguishes "non-OSPF route"
    // from "OSPF route with metric 0". The BIRD translator renames
    // `ospf_metric1` inside `defined()` too - the rename applies
    // to any reference, not just comparisons.
    let c = ctx(&[], 0);
    let out = body_ok(
        "if defined(ospf_metric1) && ospf_metric1 = 0 then accept;",
        &c,
    );
    assert!(
        out.contains("defined(ospf.metric1)"),
        "expected `defined(ospf.metric1)` in output, got: {out}"
    );
    assert!(
        out.contains("ospf.metric1 == 0"),
        "expected `ospf.metric1 == 0` in output, got: {out}"
    );
}

#[test]
fn ospf_metric2_renames_to_dotted_field() {
    // RFC 2328 section 16.4 / RFC 5340 section 4.8.5 - `ospf_metric2` is the
    // type-2 external OSPF metric. The BIRD translator renames it
    // to `ospf.metric2`; the canonical idiom `if
    // defined(ospf_metric2) && ospf_metric2 > 100 then reject;`
    // translates faithfully.
    let c = ctx(&[], 0);
    let out = body_ok(
        "if defined(ospf_metric2) && ospf_metric2 > 100 then reject; accept;",
        &c,
    );
    assert!(
        out.contains("defined(ospf.metric2)"),
        "expected `defined(ospf.metric2)` in output, got: {out}"
    );
    assert!(
        out.contains("ospf.metric2 > 100"),
        "expected `ospf.metric2 > 100` in output, got: {out}"
    );
    assert!(
        !out.contains("ospf_metric2"),
        "expected `ospf_metric2` to be renamed, got: {out}"
    );
}

#[test]
fn ospf_metric2_defined_predicate_translates() {
    // The `defined()` presence probe distinguishes "not a type-2
    // external" from "type-2 external with metric 0". The BIRD
    // translator renames `ospf_metric2` inside `defined()` too -
    // the rename applies to any reference, not just comparisons.
    let c = ctx(&[], 0);
    let out = body_ok(
        "if defined(ospf_metric2) && ospf_metric2 = 0 then accept;",
        &c,
    );
    assert!(
        out.contains("defined(ospf.metric2)"),
        "expected `defined(ospf.metric2)` in output, got: {out}"
    );
    assert!(
        out.contains("ospf.metric2 == 0"),
        "expected `ospf.metric2 == 0` in output, got: {out}"
    );
}

#[test]
fn ospf_tag_renames_to_dotted_field() {
    // RFC 2328 section A.4.5 bullet h / RFC 3101 section 2.3 / RFC 5340 section
    // A.4.7 T bit / RFC 8362 section 3.6 External-Prefix sub-TLV 3 - `ospf_tag`
    // is the 32-bit external route tag. The BIRD translator renames it to
    // `ospf.tag`; the canonical idiom
    // `if defined(ospf_tag) && ospf_tag == 3735928559 then accept;` translates
    // faithfully.
    let c = ctx(&[], 0);
    let out = body_ok(
        "if defined(ospf_tag) && ospf_tag = 3735928559 then accept; reject;",
        &c,
    );
    assert!(
        out.contains("defined(ospf.tag)"),
        "expected `defined(ospf.tag)` in output, got: {out}"
    );
    assert!(
        out.contains("ospf.tag == 3735928559"),
        "expected `ospf.tag == 3735928559` in output, got: {out}"
    );
    assert!(
        !out.contains("ospf_tag"),
        "expected `ospf_tag` to be renamed, got: {out}"
    );
}

#[test]
fn ospf_tag_defined_predicate_translates() {
    // The `defined()` presence probe distinguishes "no tag" from
    // "tag of zero": the v2 LSA body always carries a 4-byte tag
    // field (zero being well-formed per RFC 2328 section A.4.5), so a v2
    // external surfaces `Some(t)` and `defined(ospf.tag)` is true
    // even when the tag is zero; the v3 form's T bit distinguishes
    // "no tag" (T bit clear) from "tag of zero" (T bit set, value
    // 0). The BIRD translator renames `ospf_tag` inside
    // `defined()` too - the rename applies to any reference, not
    // just comparisons.
    let c = ctx(&[], 0);
    let out = body_ok("if defined(ospf_tag) && ospf_tag = 0 then accept;", &c);
    assert!(
        out.contains("defined(ospf.tag)"),
        "expected `defined(ospf.tag)` in output, got: {out}"
    );
    assert!(
        out.contains("ospf.tag == 0"),
        "expected `ospf.tag == 0` in output, got: {out}"
    );
}

#[test]
fn ospf_router_id_renames_to_dotted_field() {
    // RFC 2328 section A.4 `Advertising Router` field / RFC 5340 section A.4
    // the same field on every v3 LSA - `ospf_router_id` is the 32-bit OSPF
    // Router-ID of the router that originated the LSA the route was computed
    // from. The BIRD translator renames it to `ospf.router_id`; the canonical
    // idiom
    // `if defined(ospf_router_id) && ospf_router_id == 3221225985 then accept;`
    // (3221225985 = 0xc000_0201 = 192.0.2.1) translates faithfully.
    let c = ctx(&[], 0);
    let out = body_ok(
        "if defined(ospf_router_id) && ospf_router_id = 3221225985 then accept; reject;",
        &c,
    );
    assert!(
        out.contains("defined(ospf.router_id)"),
        "expected `defined(ospf.router_id)` in output, got: {out}"
    );
    assert!(
        out.contains("ospf.router_id == 3221225985"),
        "expected `ospf.router_id == 3221225985` in output, got: {out}"
    );
    assert!(
        !out.contains("ospf_router_id"),
        "expected `ospf_router_id` to be renamed, got: {out}"
    );
}

#[test]
fn ospf_router_id_defined_predicate_translates() {
    // The `defined()` presence probe distinguishes "no attribute"
    // (a non-OSPF route, or an OSPF route whose computation could
    // not identify the originating LSA's advertising router) from
    // "attribute present but zero" (a router carrying Router-ID
    // 0.0.0.0 - RFC 2328 section 3.1.b recommends non-zero but does not
    // forbid it). The BIRD translator renames `ospf_router_id`
    // inside `defined()` too - the rename applies to any reference,
    // not just comparisons.
    let c = ctx(&[], 0);
    let out = body_ok(
        "if defined(ospf_router_id) && ospf_router_id = 0 then accept;",
        &c,
    );
    assert!(
        out.contains("defined(ospf.router_id)"),
        "expected `defined(ospf.router_id)` in output, got: {out}"
    );
    assert!(
        out.contains("ospf.router_id == 0"),
        "expected `ospf.router_id == 0` in output, got: {out}"
    );
}

#[test]
fn babel_metric_renames_to_dotted_field() {
    let c = ctx(&[], 0);
    let out = body_ok("if babel_metric > 100 then reject; accept;", &c);
    assert!(
        out.contains("if babel.metric > 100 then reject;"),
        "expected `babel.metric` in output, got: {out}"
    );
    assert!(
        !out.contains("babel_metric"),
        "expected `babel_metric` to be renamed, got: {out}"
    );
}

#[test]
fn babel_metric_defined_predicate_translates() {
    let c = ctx(&[], 0);
    let out = body_ok(
        "if defined(babel_metric) && babel_metric = 0 then accept;",
        &c,
    );
    assert!(
        out.contains("defined(babel.metric)"),
        "expected `defined(babel.metric)` in output, got: {out}"
    );
    assert!(
        out.contains("babel.metric == 0"),
        "expected `babel.metric == 0` in output, got: {out}"
    );
}

#[test]
fn babel_seqno_renames_to_dotted_field() {
    let c = ctx(&[], 0);
    let out = body_ok(
        "if defined(babel_seqno) && babel_seqno > 100 then reject; accept;",
        &c,
    );
    assert!(
        out.contains("defined(babel.seqno)"),
        "expected `defined(babel.seqno)` in output, got: {out}"
    );
    assert!(
        out.contains("babel.seqno > 100"),
        "expected `babel.seqno > 100` in output, got: {out}"
    );
    assert!(
        !out.contains("babel_seqno"),
        "expected `babel_seqno` to be renamed, got: {out}"
    );
}

#[test]
fn babel_seqno_defined_predicate_translates() {
    let c = ctx(&[], 0);
    let out = body_ok(
        "if defined(babel_seqno) && babel_seqno = 0 then accept;",
        &c,
    );
    assert!(
        out.contains("defined(babel.seqno)"),
        "expected `defined(babel.seqno)` in output, got: {out}"
    );
    assert!(
        out.contains("babel.seqno == 0"),
        "expected `babel.seqno == 0` in output, got: {out}"
    );
}

#[test]
fn babel_router_id_renames_to_dotted_field() {
    let c = ctx(&[], 0);
    let out = body_ok("if defined(babel_router_id) then accept; reject;", &c);
    assert!(
        out.contains("defined(babel.router_id)"),
        "expected `defined(babel.router_id)` in output, got: {out}"
    );
    assert!(
        !out.contains("babel_router_id"),
        "expected `babel_router_id` to be renamed, got: {out}"
    );
}

#[test]
fn babel_router_id_defined_predicate_translates() {
    let c = ctx(&[], 0);
    let out = body_ok(
        "if defined(babel_router_id) && babel_router_id = 0 then accept;",
        &c,
    );
    assert!(
        out.contains("defined(babel.router_id)"),
        "expected `defined(babel.router_id)` in output, got: {out}"
    );
    assert!(
        out.contains("babel.router_id == 0"),
        "expected `babel.router_id == 0` in output, got: {out}"
    );
}

#[test]
fn print_remains_unfaithful_but_case_translates() {
    // `print` is still unfaithful - lr has no side-effecting
    // print statement. `case` now translates (the structural
    // rewrite pass converts `:` -> `=>` and `else:` ->
    // `default =>`), so it must NOT appear in the unfaithful
    // set anymore.
    let c = ctx(&[], 0);
    assert!(body_fails("print \"x\";", &c)
        .iter()
        .any(|n| n.contains("`print`")));
    let out = body_ok("case net { 10.0.0.0/8: accept; else: reject; }", &c);
    assert!(out.contains("case net {"));
    assert!(out.contains("=>"));
    assert!(out.contains("default"));
}

#[test]
fn not_match_passes_through() {
    // `!~` now passes through verbatim - lr's filter DSL gained
    // `!~` (BinaryOp::NotMatch) as a peer of `~` in commit
    // 1b09aa7. BIRD and lr spell it identically.
    let c = ctx(&[], 0);
    let out = body_ok("if net !~ 10.0.0.0/8 then accept;", &c);
    assert!(out.contains("!~"), "expected `!~` in output, got: {out}");
}

#[test]
fn defines_are_substituted() {
    let c = ctx(&[("MY_ASN", "64512"), ("CUST_NETS", "[ 10.0.0.0/8 ]")], 0);
    let out = body_ok(
        "bgp_path.prepend(MY_ASN); if net ~ CUST_NETS then accept;",
        &c,
    );
    assert!(out.contains("bgp.as_path.prepend(64512);"));
    // The define's value is a prefix set, so it is substituted first
    // and then pinned the same way an inline set would be - the
    // prefix-set pass runs on the emitted text for exactly this
    // shape.
    assert!(out.contains("if net ~ [ 10.0.0.0/8{8,8} ] then accept;"));
}

#[test]
fn single_table_roa_check_maps() {
    let c = ctx(&[], 1);
    let out = body_ok("if roa_check(t4) = ROA_INVALID then reject; accept;", &c);
    assert!(out.contains("if roa.state == \"invalid\" then reject;"));
}

#[test]
fn multi_table_roa_check_is_unfaithful() {
    let c = ctx(&[], 2);
    let notes = body_fails("if roa_check(t4) = ROA_INVALID then reject;", &c);
    assert!(notes.iter().any(|n| n.contains("roa_check")));
}

#[test]
fn explicit_arg_roa_check_is_unfaithful() {
    let c = ctx(&[], 1);
    let notes = body_fails(
        "if roa_check(t4, net, 64512) = ROA_INVALID then reject;",
        &c,
    );
    assert!(notes.iter().any(|n| n.contains("roa_check")));
}

#[test]
fn origin_literals_map_to_integers() {
    let c = ctx(&[], 0);
    let out = body_ok("if bgp_origin = ORIGIN_IGP then accept;", &c);
    assert!(out.contains("if bgp.origin == 0 then accept;"));
}

#[test]
fn reject_reason_strings_pass_through() {
    let c = ctx(&[], 0);
    let out = body_ok("reject \"policy says no\";", &c);
    assert!(out.contains("reject \"policy says no\";"));
}

#[test]
fn functions_strip_parameter_types() {
    let c = ctx(&[], 0);
    let decl = translate_function(
        "function tag_routes(int cost, ip prefix p) { bgp_med = cost; return true; }",
        &c,
    )
    .expect("function translates");
    assert!(decl.starts_with("function tag_routes(cost, p)"));
    assert!(decl.contains("bgp.med = cost;"));
}

#[test]
fn where_expressions_wrap_into_accept_reject() {
    let src = BirdFilterSource::default();
    let body = translate_where("net ~ 10.0.0.0/8", &src).expect("where translates");
    assert_eq!(body, "if net ~ 10.0.0.0/8 then accept;\nreject;");
}

#[test]
fn full_pipeline_emits_compiling_filters() {
    let src = BirdFilterSource {
        defines: vec![("MY_ASN".into(), "64512".into())],
        functions: vec![(
            "set_pref".into(),
            "function set_pref(int p) { bgp_local_pref = p; return true; }".into(),
        )],
        filters: vec![(
            "export_to_lr".into(),
            vec![
                "if net ~ [ 10.0.0.0/8 ] then {".to_string(),
                "    bgp_path.prepend(MY_ASN);".to_string(),
                "    set_pref(200);".to_string(),
                "    accept;".to_string(),
                "}".to_string(),
                "reject;".to_string(),
            ],
        )],
        roa_tables: vec![vec![RoaRow {
            prefix: "203.0.113.0/24".into(),
            max_length: Some(24),
            asn: 64512,
        }]],
    };
    let (out, roas) = translate(&src);
    assert_eq!(roas.len(), 1);
    assert_eq!(out.ok.len(), 1, "failed: {:?}", out.failed);
    let f = &out.ok[0];
    assert_eq!(f.name, "export_to_lr");
    assert!(f.body.contains("function set_pref(p)"));
    assert!(f.body.contains("bgp.as_path.prepend(64512);"));
    assert!(f.body.contains("set_pref(200);"));
}

#[test]
fn unfaithful_function_blocks_the_filter() {
    let src = BirdFilterSource {
        defines: vec![],
        functions: vec![("debug".into(), "function debug() { print \"hi\"; }".into())],
        filters: vec![("f".into(), vec!["debug(); accept;".to_string()])],
        roa_tables: vec![],
    };
    let (out, _) = translate(&src);
    assert!(out.ok.is_empty());
    assert!(out.failed.iter().any(|(n, _)| n == "f" || n == "debug"));
}

// --- D14.5/D14.6: case + !~ translation ------------------------
//
// BIRD's `case` syntax (`pat: body; else: body;`) and `!~`
// operator now translate faithfully. These tests pin the
// mapping verified against BIRD's `filter/config.Y` section `switch_body`
// and `conf/cf-lex.l` (the `else:` ELSECOL token).

#[test]
fn case_with_single_stmt_arms_translates() {
    let c = ctx(&[], 0);
    let out = body_ok(
        "case bgp_local_pref { 100: accept; 200: reject; else: accept; }",
        &c,
    );
    // Every arm separator became `=>`; the default arm became
    // `default =>`. The bare-stmt arm bodies are wrapped in `{ ... }`
    // because lr DSL case arm bodies parse a single statement.
    assert!(out.contains("100 => { accept; }"));
    assert!(out.contains("200 => { reject; }"));
    assert!(out.contains("default => { accept; }"));
}

#[test]
fn case_with_block_arms_translates() {
    let c = ctx(&[], 0);
    let out = body_ok(
        "case bgp_local_pref {\
             \n  100: { bgp_local_pref = 200; accept; }\
             \n  else: { reject; }\
             \n}",
        &c,
    );
    // Block arm bodies are left as `{ ... }` (no double-wrapping).
    // `bgp_local_pref = 200` becomes `bgp.local_pref = 200`.
    assert!(out.contains("100 => { bgp.local_pref = 200; accept; }"));
    assert!(out.contains("default => { reject; }"));
}

#[test]
fn case_with_parenthesised_pattern_translates() {
    // BIRD's `filter/test.conf` uses `(2+2):` as a pattern -
    // parenthesised expressions are valid arm patterns.
    let c = ctx(&[], 0);
    let out = body_ok("case bgp_local_pref { (2+2): accept; else: reject; }", &c);
    assert!(out.contains("(2+2) => { accept; }"));
    assert!(out.contains("default => { reject; }"));
}

#[test]
fn case_with_multiple_patterns_translates() {
    // `1, 2, 3: body;` - comma-separated patterns share one arm.
    let c = ctx(&[], 0);
    let out = body_ok("case bgp_local_pref { 1, 2, 3: accept; else: reject; }", &c);
    assert!(out.contains("1, 2, 3 => { accept; }"));
}

#[test]
fn case_range_arm_is_unfaithful() {
    // `1 .. 5:` - lr DSL case arms match exact values only;
    // there is no range-arm equivalent.
    let c = ctx(&[], 0);
    let notes = body_fails("case bgp_local_pref { 1 .. 5: accept; else: reject; }", &c);
    assert!(
        notes.iter().any(|n| n.contains("case arm range")),
        "expected range-arm note, got: {notes:?}"
    );
}

#[test]
fn not_match_in_complex_expression_translates() {
    let c = ctx(&[], 0);
    let out = body_ok(
        "if net ~ 10.0.0.0/8 && net !~ 10.1.0.0/16 then accept; reject;",
        &c,
    );
    assert!(out.contains("net ~ 10.0.0.0/8"));
    assert!(out.contains("net !~ 10.1.0.0/16"));
}

#[test]
fn not_match_against_set_translates() {
    let c = ctx(&[], 0);
    let out = body_ok(
        "if net !~ [ 10.0.0.0/8, 192.168.0.0/16 ] then accept; reject;",
        &c,
    );
    // The `!~` direction carries the same set semantics as `~`, so
    // the plain items are pinned: an over-broad deny is as wrong as
    // an over-broad accept.
    assert!(out.contains("net !~ [ 10.0.0.0/8{8,8}, 192.168.0.0/16{16,16} ]"));
}

#[test]
fn case_and_not_match_together_compile() {
    // End-to-end: a filter mixing `case` and `!~` must compile
    // in the lr DSL (the `translate` backstop runs `compile`).
    let src = BirdFilterSource {
        defines: vec![],
        functions: vec![],
        filters: vec![(
            "classify".into(),
            vec![
                "case bgp_local_pref {".to_string(),
                "  100: accept;".to_string(),
                "  200: { bgp_med = 50; accept; }".to_string(),
                "  else: reject;".to_string(),
                "}".to_string(),
                "if net !~ 10.0.0.0/8 then reject;".to_string(),
                "accept;".to_string(),
            ],
        )],
        roa_tables: vec![],
    };
    let (out, _) = translate(&src);
    assert_eq!(out.ok.len(), 1, "failed: {:?}", out.failed);
    let f = &out.ok[0];
    assert!(f.body.contains("case bgp.local_pref {"));
    assert!(f.body.contains("=> { accept; }"));
    assert!(f.body.contains("default => { reject; }"));
    assert!(f.body.contains("net !~ 10.0.0.0/8"));
}

/// A BIRD config pasted from a word processor can carry smart quotes,
/// em-dashes or CJK text outside the `#` comment strip. The tokenizer
/// used to slice a two-byte operator probe at `text[i..i+2]`, which
/// panics when `i` starts a multi-byte UTF-8 character - a non-ASCII
/// body crashed the daemon at startup instead of failing closed. Each
/// body below must survive tokenization (any Err outcome is fine; a
/// panic is not).
#[test]
fn non_ascii_input_never_panics_the_tokenizer() {
    let c = ctx(&[], 0);
    for body in [
        "if net ~ [10.0.0.0/8{16,24}] then accept; \u{2014} done",
        "if 1 = 1 && \u{201c}quoted\u{201d} then accept;",
        "if bgp.next_hop = 192.0.2.1\u{2026} then accept;",
        "\u{4e2d}\u{6587}\u{8fc7}\u{6ee4}\u{5668};",
        "if 1 = 1 then accept; && \u{4e2d}",
    ] {
        let _ = translate_body(body, &c);
    }
}

/// The operator table must still match when the bytes around it are
/// non-ASCII: the two-byte probe is a byte comparison, and a multi-
/// byte character consumes all of its bytes before the scan resumes.
#[test]
fn two_byte_operators_tokenize_around_non_ascii() {
    let c = ctx(&[], 0);
    let out = body_ok("if 1 = 1 && \u{4e2d} <= 2 || 1 != 2 then accept;", &c);
    assert_eq!(out, "if 1 == 1 && \u{4e2d} <= 2 || 1 != 2 then accept;");
}
