use super::*;
use crate::daemon_config::parse_toml_subset;
use crate::daemon_config::DaemonConfig;
use lr_policy::ImportHook;

fn parse(text: &str) -> DaemonConfig {
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset(text, &mut cfg).unwrap();
    cfg
}

#[test]
fn community_syntaxes() {
    assert_eq!(parse_community("64512:100"), Ok(0xFC00_0064));
    assert_eq!(parse_community("4224"), Ok(4224));
    assert_eq!(parse_community("no-export"), Ok(0xFFFFFF01));
    assert!(parse_community("70000:1").is_err());
    assert!(parse_community("garbage").is_err());
}

/// Every well-known name pins its library constant, so the config
/// layer cannot drift from the codec again: `llgr-stale` once mapped
/// onto `GRACEFUL_SHUTDOWN` (RFC 8326 section 4) and `no-peer` onto
/// `NO_EXPORT_SUBCONFED` - the opposite communities of what an
/// operator writing those names means.
#[test]
fn well_known_community_names_carry_their_iana_values() {
    use lr_bgp::path::communities::Community;
    assert_eq!(
        parse_community("no-export"),
        Ok(Community::NO_EXPORT.as_u32())
    );
    assert_eq!(
        parse_community("no-advertise"),
        Ok(Community::NO_ADVERTISE.as_u32())
    );
    assert_eq!(parse_community("no-peer"), Ok(Community::NOPEER.as_u32()));
    assert_eq!(
        parse_community("llgr-stale"),
        Ok(Community::LLGR_STALE.as_u32())
    );
    assert_eq!(parse_community("no-llgr"), Ok(Community::NO_LLGR.as_u32()));
    // The registry values themselves, spelled out once so a change
    // to the constants cannot pass unnoticed either (RFC 1997 section 5,
    // RFC 9494 section 3.2/section 3.3).
    assert_eq!(Community::NO_EXPORT.as_u32(), 0xFFFF_FF01);
    assert_eq!(Community::NO_ADVERTISE.as_u32(), 0xFFFF_FF02);
    assert_eq!(Community::NO_EXPORT_SUBCONFED.as_u32(), 0xFFFF_FF03);
    assert_eq!(Community::NOPEER.as_u32(), 0xFFFF_FF04);
    assert_eq!(Community::LLGR_STALE.as_u32(), 0xFFFF_0006);
    assert_eq!(Community::NO_LLGR.as_u32(), 0xFFFF_0007);
    // The two communities a mis-mapped `llgr-stale` / `no-llgr` used
    // to hand out instead (GRACEFUL_SHUTDOWN, ACCEPT_OWN) must stay
    // distinct values, so the wrong mapping can never silently
    // reappear as "correct".
    assert_ne!(
        Community::LLGR_STALE.as_u32(),
        Community::GRACEFUL_SHUTDOWN.as_u32()
    );
    assert_ne!(Community::NO_LLGR.as_u32(), 0xFFFF_0001);
}

#[test]
fn policy_tables_compile() {
    let cfg = parse(
        "[[prefix-list]]\nname = \"doc\"\nprefix = \"198.51.100.0/24\"\n\n\
             [[route-map]]\nname = \"in\"\nentry = 10\nmatch_prefix = \"doc\"\npermit = false\n\n\
             [[route-map]]\nname = \"in\"\nentry = 20\nset_local_pref = 250\npermit = true\n",
    );
    assert_eq!(cfg.prefix_lists.len(), 1);
    assert_eq!(cfg.route_maps.len(), 2);
    let set = build_policy_set(&cfg).unwrap();
    assert!(set.route_map("in").is_some());
}

#[test]
fn unknown_references_fail_closed() {
    let cfg = parse("[[route-map]]\nname = \"x\"\nmatch_prefix = \"ghost\"\npermit = true\n");
    let err = build_policy_set(&cfg).err().expect("must fail");
    assert!(err.contains("unknown prefix-list 'ghost'"), "{err}");

    let mut cfg2 = DaemonConfig::with_defaults();
    cfg2.peers.push(crate::daemon_config::PeerSpec {
        import: Some("ghost-map".into()),
        ..Default::default()
    });
    let err = build_live_policy_state(&cfg2, None, None, |i| Some((1 + i as u64, None)))
        .err()
        .expect("must fail");
    assert!(err.contains("unknown route-map 'ghost-map'"), "{err}");
}

#[test]
fn route_map_entries_apply_in_entry_order() {
    let cfg = parse(
        "[[route-map]]\nname = \"m\"\nentry = 20\npermit = true\n\n\
             [[route-map]]\nname = \"m\"\nentry = 10\npermit = false\n",
    );
    let set = build_policy_set(&cfg).unwrap();
    // Entry 10 (deny) must be first regardless of file order.
    let map = set.route_map("m").unwrap();
    assert_eq!(map.entries.len(), 2);
    assert_eq!(map.entries[0].verdict, Some(false));
}

#[test]
fn roa_table_builds_from_config() {
    let cfg = parse(
        "[[roa]]\nprefix = \"203.0.113.0/24\"\nasn = 64512\n\n\
             [[roa]]\nprefix = \"198.51.100.0/24\"\nmax_length = 26\nasn = 64513\n",
    );
    let t = build_roa_table(&cfg).unwrap();
    assert_eq!(t.len(), 2);
}

#[test]
fn roa_table_rejects_bad_config() {
    let cfg = parse("[[roa]]\nprefix = \"203.0.113.0/24\"\nmax_length = 23\nasn = 64512\n");
    let err = build_roa_table(&cfg).unwrap_err();
    assert!(err.contains("max_length"), "{err}");
}

#[test]
fn filters_compile() {
    let cfg = parse(
            "[[filter]]\nname = \"customer-in\"\nbody = \"if net ~ 203.0.113.0/24 then accept; reject;\"\n",
        );
    let filters = build_filters(&cfg).unwrap();
    assert_eq!(filters.len(), 1);
    assert_eq!(filters[0].0, "customer-in");
}

#[test]
fn filter_duplicate_name_fails() {
    let cfg = parse(
        "[[filter]]\nname = \"dup\"\nbody = \"accept;\"\n\n\
             [[filter]]\nname = \"dup\"\nbody = \"reject;\"\n",
    );
    let err = build_filters(&cfg).unwrap_err();
    assert!(err.contains("declared twice"), "{err}");
}

#[test]
fn filter_parse_error_fails() {
    let cfg = parse("[[filter]]\nname = \"bad\"\nbody = \"if net ~ then accept;\"\n");
    let err = build_filters(&cfg).unwrap_err();
    assert!(err.contains("filter 'bad'"), "{err}");
}

#[test]
fn filter_with_variables_and_arithmetic_compiles() {
    // A non-trivial BIRD-style filter: variable bindings,
    // arithmetic, prefix-set range, method call, append.
    let cfg = parse(
            "[[filter]]\nname = \"complex\"\nbody = \"let p = 100; let q = p * 2; if bgp.local_pref < q && net ~ [ 10.0.0.0/8{16,24} ] then { bgp.local_pref = q; bgp.communities += [ 64512:100 ]; accept; } reject;\"\n",
        );
    let filters = build_filters(&cfg).unwrap();
    assert_eq!(filters.len(), 1);
}

/// The D12.4 hook timing: a hook built with a histogram records
/// one observation per evaluation (count and sum both move), and
/// the verdict is unchanged by the timing wrapper.
#[test]
fn filter_hook_records_latency() {
    use lr_core::rib::Route;
    use lr_policy::hooks::{HookVerdict, ImportHook};

    let f = dsl::compile("timed", "if net ~ [ 192.0.2.0/24 ] then accept; reject;").unwrap();
    let ctx = std::sync::Arc::new(DaemonFilterContext::new(std::sync::Arc::new(
        lr_bgp::RoaStore::new(),
    )));
    let stats = std::sync::Arc::new(crate::metrics::FilterStats::new());
    let hook = FilterImportHook {
        compiled: lr_policy::filter::bytecode::compile(&f),
        filter: f,
        ctx,
        stats: Some(std::sync::Arc::clone(&stats)),
        sessions: None,
    };

    let mut route = Route {
        key: lr_core::rib::RouteKey::new(
            lr_core::addr::Prefix::new_v4([192, 0, 2, 0], 24),
            lr_core::nlri::NlriFamily::IPV4_UNICAST,
        ),
        origin: lr_core::rib::RouteOrigin { proto: 0, peer: 1 },
        protocol: lr_core::rib::Protocol::Bgp,
        preference: lr_core::rib::Preference::new(20, 100),
        next_hop: None,
        attributes: lr_core::attr::Attributes::new(),
        age_ms: 0,
        path_id: 0,
        tag: None,
    };
    assert!(matches!(hook.on_import(&mut route), HookVerdict::Keep));
    assert_eq!(stats.hist.count(), 1, "one evaluation recorded");
    assert_eq!(stats.rejects(), 0, "the accepted verdict counts no reject");

    let mut other = route.clone();
    other.key.prefix = lr_core::addr::Prefix::new_v4([198, 51, 100, 0], 24);
    assert!(matches!(hook.on_import(&mut other), HookVerdict::Drop));
    assert_eq!(stats.hist.count(), 2, "second evaluation recorded");
    assert_eq!(stats.rejects(), 1, "the Drop verdict counts the reject");
    // The one-time warn slot already fired: further rejections count
    // without another sample line.
    assert!(!stats.claim_reject_warn_slot(), "the warn slot is spent");
    let mut third = route.clone();
    third.key.prefix = lr_core::addr::Prefix::new_v4([198, 51, 100, 0], 24);
    assert!(matches!(hook.on_import(&mut third), HookVerdict::Drop));
    assert_eq!(
        stats.rejects(),
        2,
        "the counter keeps counting past the warn"
    );
}

/// One test route owned by `peer`.
fn scoped_route(peer: u64, prefix: [u8; 4]) -> lr_core::rib::Route {
    lr_core::rib::Route {
        key: lr_core::rib::RouteKey::new(
            lr_core::addr::Prefix::new_v4(prefix, 24),
            lr_core::nlri::NlriFamily::IPV4_UNICAST,
        ),
        origin: lr_core::rib::RouteOrigin { proto: 0, peer },
        protocol: lr_core::rib::Protocol::Bgp,
        preference: lr_core::rib::Preference::new(20, 100),
        next_hop: None,
        attributes: lr_core::attr::Attributes::new(),
        age_ms: 0,
        path_id: 0,
        tag: None,
    }
}

/// A per-peer import filter runs only on routes from that peer's
/// sessions. The regression this guards against: a receive-only
/// neighbor's `reject;` filter used to be installed globally and
/// dropped every route learned from every other neighbor.
#[test]
fn import_filter_is_scoped_to_its_peer_sessions() {
    use lr_policy::hooks::{HookVerdict, ImportHook};

    let f = dsl::compile("receive-only", "reject;").unwrap();
    let ctx = std::sync::Arc::new(DaemonFilterContext::new(std::sync::Arc::new(
        lr_bgp::RoaStore::new(),
    )));
    let hook = FilterImportHook {
        compiled: lr_policy::filter::bytecode::compile(&f),
        filter: f,
        ctx,
        stats: None,
        sessions: Some(std::collections::BTreeSet::from([7u64])),
    };

    let mut from_bound = scoped_route(7, [192, 0, 2, 0]);
    assert!(matches!(hook.on_import(&mut from_bound), HookVerdict::Drop));
    let mut from_other = scoped_route(8, [198, 51, 100, 0]);
    assert!(matches!(hook.on_import(&mut from_other), HookVerdict::Keep));
}

/// A per-peer export filter runs only for egress to that peer's
/// sessions. The router dispatches with the destination session id;
/// other destinations must not inherit the filter's verdict.
#[test]
fn export_filter_is_scoped_to_its_peer_sessions() {
    use lr_policy::hooks::{ExportHook, HookVerdict};

    // The live dispatch shape: the per-session export filter rides
    // the swap boundary, keyed by destination session id.
    let mut cfg = DaemonConfig::with_defaults();
    cfg.peers.push(crate::daemon_config::PeerSpec {
        export_filter: Some("receive-only".into()),
        ..Default::default()
    });
    cfg.filters.push(crate::daemon_config::FilterSpec {
        name: Some("receive-only".into()),
        body: Some("reject;".into()),
        ..Default::default()
    });
    let shared: SharedPolicyState =
        std::sync::Arc::new(std::sync::RwLock::new(std::sync::Arc::new(
            build_live_policy_state(&cfg, None, None, |_| Some((7, None))).unwrap(),
        )));
    let hook = LiveFilterDispatch::new(
        std::sync::Arc::clone(&shared),
        std::sync::Arc::new(DaemonFilterContext::new(std::sync::Arc::new(
            lr_bgp::RoaStore::new(),
        ))),
    );

    let mut to_bound = scoped_route(1, [203, 0, 113, 0]);
    assert!(matches!(
        hook.on_export_to(&mut to_bound, 7),
        HookVerdict::Drop
    ));
    let mut to_other = scoped_route(1, [203, 0, 113, 0]);
    assert!(matches!(
        hook.on_export_to(&mut to_other, 8),
        HookVerdict::Keep
    ));
    // Destination-agnostic dispatch cannot identify a bound peer, so
    // the hook stays out of the way instead of guessing.
    let mut unknown = scoped_route(1, [203, 0, 113, 0]);
    assert!(matches!(hook.on_export(&mut unknown), HookVerdict::Keep));
}

/// Babel filter lookup: a named filter declared in `[[filter]]`
/// blocks resolves to a compiled BabelFilter; an unknown name
/// fails closed.
#[test]
fn babel_filter_builds_from_named_filter() {
    let cfg = parse(
            "[[filter]]\nname = \"babel-in\"\nbody = \"if net ~ [ 10.0.0.0/8 ] then accept; reject;\"\n",
        );
    let roa = std::sync::Arc::new(lr_bgp::RoaStore::new());
    let f = build_babel_filter(&cfg, &Some("babel-in".into()), &roa)
        .expect("filter must compile")
        .expect("filter must be found");
    assert_eq!(f.name, "babel-in");
}

/// Unknown babel filter name -> startup error (typo protection;
/// the daemon must not silently run with no filter).
#[test]
fn babel_filter_unknown_name_fails() {
    let cfg = parse("[[filter]]\nname = \"babel-in\"\nbody = \"accept;\"\n");
    let roa = std::sync::Arc::new(lr_bgp::RoaStore::new());
    let err = build_babel_filter(&cfg, &Some("ghost".into()), &roa).unwrap_err();
    assert!(err.contains("unknown filter 'ghost'"), "{err}");
}

/// `None` filter name -> no filter (the historical accept-all
/// behaviour). This is the path every existing config takes.
#[test]
fn babel_filter_none_when_unconfigured() {
    let cfg = DaemonConfig::with_defaults();
    let roa = std::sync::Arc::new(lr_bgp::RoaStore::new());
    let f = build_babel_filter(&cfg, &None, &roa).unwrap();
    assert!(f.is_none(), "no filter name -> no filter");
}

/// The BabelFilterImportHook only runs the DSL against
/// `Protocol::Babel` routes; BGP/OSPF/connected routes pass
/// through unchanged (the operator's filter body does not need
/// to scope itself with `if proto == "babel"`).
#[test]
fn babel_import_hook_skips_non_babel_routes() {
    use lr_core::rib::Route;
    use lr_policy::hooks::{HookVerdict, ImportHook};

    // The filter rejects everything - but the hook must only
    // apply to Babel routes, so a BGP route passing through this
    // hook should still be kept (it never reaches the DSL).
    let cfg = parse("[[filter]]\nname = \"drop-all\"\nbody = \"reject;\"\n");
    let roa = std::sync::Arc::new(lr_bgp::RoaStore::new());
    let f = build_babel_filter(&cfg, &Some("drop-all".into()), &roa)
        .unwrap()
        .unwrap();
    let hook = BabelFilterImportHook {
        inner: BabelFilter {
            name: f.name.clone(),
            compiled: f.compiled.clone(),
            ctx: f.ctx.clone(),
        },
        stats: None,
    };

    // A BGP route: must pass through unchanged.
    let mut bgp_route = Route {
        key: lr_core::rib::RouteKey::new(
            lr_core::addr::Prefix::new_v4([192, 0, 2, 0], 24),
            lr_core::nlri::NlriFamily::IPV4_UNICAST,
        ),
        origin: lr_core::rib::RouteOrigin { proto: 0, peer: 1 },
        protocol: lr_core::rib::Protocol::Bgp,
        preference: lr_core::rib::Preference::new(20, 100),
        next_hop: None,
        attributes: lr_core::attr::Attributes::new(),
        age_ms: 0,
        path_id: 0,
        tag: None,
    };
    assert!(
        matches!(hook.on_import(&mut bgp_route), HookVerdict::Keep),
        "BGP route must bypass the babel filter"
    );

    // A Babel route: must be dropped by the `reject;` body.
    let mut babel_route = bgp_route.clone();
    babel_route.protocol = lr_core::rib::Protocol::Babel;
    assert!(
        matches!(hook.on_import(&mut babel_route), HookVerdict::Drop),
        "Babel route must hit the filter and be dropped"
    );
}

/// A filter that hits a runtime error must drop the route through the
/// daemon hook - the fail-closed verdict (BIRD: "If there is a runtime
/// error in filter, the route is rejected"). Before the fix the error
/// mapped to Fallthrough and `map_verdict` turned that into Keep: a
/// filter with a typo on a taken branch was a permit-all.
#[test]
fn babel_import_hook_runtime_error_drops_route() {
    use lr_core::rib::Route;
    use lr_policy::hooks::{HookVerdict, ImportHook};

    let cfg = parse(
        "[[filter]]\nname = \"broken\"\nbody = \"if undefined_var > 0 then accept; accept;\"\n",
    );
    let roa = std::sync::Arc::new(lr_bgp::RoaStore::new());
    let f = build_babel_filter(&cfg, &Some("broken".into()), &roa)
        .unwrap()
        .unwrap();
    let hook = BabelFilterImportHook {
        inner: BabelFilter {
            name: f.name.clone(),
            compiled: f.compiled.clone(),
            ctx: f.ctx.clone(),
        },
        stats: None,
    };

    let mut babel_route = Route {
        key: lr_core::rib::RouteKey::new(
            lr_core::addr::Prefix::new_v4([192, 0, 2, 0], 24),
            lr_core::nlri::NlriFamily::IPV4_UNICAST,
        ),
        origin: lr_core::rib::RouteOrigin { proto: 0, peer: 1 },
        protocol: lr_core::rib::Protocol::Babel,
        preference: lr_core::rib::Preference::new(20, 100),
        next_hop: None,
        attributes: lr_core::attr::Attributes::new(),
        age_ms: 0,
        path_id: 0,
        tag: None,
    };
    assert!(
        matches!(hook.on_import(&mut babel_route), HookVerdict::Drop),
        "a runtime error must drop the route, not keep it"
    );
}

/// The export-side `BabelFilter::accepts` mirrors the import-side
/// verdict: accept -> true, reject and fall-through -> false.
#[test]
fn babel_export_filter_accepts_routes() {
    let cfg = parse(
        "[[filter]]\nname = \"out\"\nbody = \"if net ~ [ 10.0.0.0/8 ] then accept; reject;\"\n",
    );
    let roa = std::sync::Arc::new(lr_bgp::RoaStore::new());
    let f = build_babel_filter(&cfg, &Some("out".into()), &roa)
        .unwrap()
        .unwrap();

    let mut route = lr_core::rib::Route {
        key: lr_core::rib::RouteKey::new(
            lr_core::addr::Prefix::new_v4([10, 0, 0, 0], 8),
            lr_core::nlri::NlriFamily::IPV4_UNICAST,
        ),
        origin: lr_core::rib::RouteOrigin { proto: 0, peer: 0 },
        protocol: lr_core::rib::Protocol::Bgp,
        preference: lr_core::rib::Preference::new(20, 0),
        next_hop: None,
        attributes: lr_core::attr::Attributes::new(),
        age_ms: 0,
        path_id: 0,
        tag: None,
    };
    assert!(f.accepts(&route), "10.0.0.0/8 matches -> accept");

    route.key.prefix = lr_core::addr::Prefix::new_v4([192, 0, 2, 0], 24);
    assert!(!f.accepts(&route), "192.0.2.0/24 does not match -> reject");
}

#[test]
fn shared_filter_function_is_callable_from_filter() {
    // A `[[filter_function]]` is prepended to every filter body,
    // so a filter can call it by name.
    let cfg = parse(
        "[[filter_function]]\n\
             name = \"tag_customer\"\n\
             params = [\"lp\"]\n\
             body = \"bgp.local_pref = lp; return true;\"\n\
             [[filter]]\n\
             name = \"in\"\n\
             body = \"tag_customer(200); accept;\"\n",
    );
    let filters = build_filters(&cfg).expect("filter must compile");
    assert_eq!(filters.len(), 1);
    assert_eq!(filters[0].0, "in");
    // The shared function lands in the compiled filter's function table.
    assert_eq!(filters[0].1.functions.len(), 1);
    assert_eq!(filters[0].1.functions[0].name, "tag_customer");
}

#[test]
fn shared_filter_function_with_return_type_compiles() {
    // The preamble renders the `=> type` annotation the DSL
    // grammar expects (TokenKind::Arrow - the lexer's `=` + `>`
    // form); a `->` rendering lexes as `Minus` + `Gt` and failed
    // to parse.
    let cfg = parse(
        "[[filter_function]]\n\
             name = \"is_big\"\n\
             params = [\"lp\"]\n\
             return_type = \"int\"\n\
             body = \"return lp;\"\n\
             [[filter]]\n\
             name = \"in\"\n\
             body = \"is_big(200); accept;\"\n",
    );
    let filters = build_filters(&cfg).expect("filter must compile");
    assert_eq!(filters[0].1.functions.len(), 1);
}

#[test]
fn shared_filter_function_detects_duplicate_names() {
    // Two `[[filter_function]]` blocks with the same name fail at
    // preamble render time, before the DSL parser sees them.
    let cfg = parse(
        "[[filter_function]]\n\
             name = \"dup\"\n\
             body = \"return true;\"\n\
             [[filter_function]]\n\
             name = \"dup\"\n\
             body = \"return false;\"\n\
             [[filter]]\n\
             name = \"in\"\n\
             body = \"accept;\"\n",
    );
    let err = build_filters(&cfg).unwrap_err();
    assert!(
        err.contains("filter function 'dup' declared twice"),
        "{err}"
    );
}

#[test]
fn shared_filter_function_can_call_another_shared_function() {
    // A later shared function can call an earlier one (the preamble
    // is emitted in config order).
    let cfg = parse(
        "[[filter_function]]\n\
             name = \"base\"\n\
             body = \"return true;\"\n\
             [[filter_function]]\n\
             name = \"wrapper\"\n\
             body = \"return base();\"\n\
             [[filter]]\n\
             name = \"in\"\n\
             body = \"if wrapper() then accept; reject;\"\n",
    );
    let filters = build_filters(&cfg).expect("filter must compile");
    assert_eq!(filters[0].1.functions.len(), 2);
}

#[test]
fn shared_filter_function_missing_name_fails() {
    let cfg = parse(
        "[[filter_function]]\n\
             body = \"return true;\"\n\
             [[filter]]\n\
             name = \"in\"\n\
             body = \"accept;\"\n",
    );
    let err = build_filters(&cfg).unwrap_err();
    assert!(err.contains("missing its 'name'"), "{err}");
}

#[test]
fn prefix_list_defaults_to_exact_match() {
    // No ge/le: the entry matches the prefix length exactly (FRR
    // `ip prefix-list` semantics). It used to admit every longer
    // prefix under the covering space.
    let cfg = parse(
        "[[prefix-list]]\nname = \"doc\"\nprefix = \"198.51.100.0/24\"\n\n\
             [[route-map]]\nname = \"in\"\nentry = 10\nmatch_prefix = \"doc\"\npermit = true\n\n\
             [[route-map]]\nname = \"in\"\nentry = 20\npermit = false\n",
    );
    let mut set = build_policy_set(&cfg).unwrap();
    set.bind_import(7, "in");
    let hooks = set.hooks();

    let key = |len: u8, last: u8| {
        lr_core::rib::RouteKey::new(
            lr_core::addr::Prefix::new_v4([198, 51, 100, last], len),
            lr_core::nlri::NlriFamily::IPV4_UNICAST,
        )
    };
    let route = |len: u8, last: u8| lr_core::rib::Route {
        key: key(len, last),
        origin: lr_core::rib::RouteOrigin { proto: 0, peer: 7 },
        protocol: lr_core::rib::Protocol::Bgp,
        preference: lr_core::rib::Preference::new(20, 100),
        next_hop: None,
        attributes: lr_core::attr::Attributes::new(),
        age_ms: 0,
        path_id: 0,
        tag: None,
    };

    // The exact /24 is permitted.
    let mut r = route(24, 0);
    assert!(matches!(
        hooks.on_import(&mut r),
        lr_policy::hooks::HookVerdict::Keep
    ));
    // A /25 under the /24 is NOT (the entry is exact-match).
    let mut r = route(25, 128);
    assert!(matches!(
        hooks.on_import(&mut r),
        lr_policy::hooks::HookVerdict::Drop
    ));
    // A /23 covering the /24 is not either.
    let mut r = route(23, 0);
    assert!(matches!(
        hooks.on_import(&mut r),
        lr_policy::hooks::HookVerdict::Drop
    ));
}

#[test]
fn prefix_list_ge_alone_widens_to_family_max() {
    // `ge` without `le`: the window is [ge, 32] - FRR semantics.
    let cfg = parse(
        "[[prefix-list]]\nname = \"w\"\nprefix = \"198.51.100.0/24\"\nge = 26\n\n\
             [[route-map]]\nname = \"in\"\nentry = 10\nmatch_prefix = \"w\"\npermit = true\n\n\
             [[route-map]]\nname = \"in\"\nentry = 20\npermit = false\n",
    );
    let mut set = build_policy_set(&cfg).unwrap();
    set.bind_import(7, "in");
    let hooks = set.hooks();

    let route = |len: u8| lr_core::rib::Route {
        key: lr_core::rib::RouteKey::new(
            lr_core::addr::Prefix::new_v4([198, 51, 100, 0], len),
            lr_core::nlri::NlriFamily::IPV4_UNICAST,
        ),
        origin: lr_core::rib::RouteOrigin { proto: 0, peer: 7 },
        protocol: lr_core::rib::Protocol::Bgp,
        preference: lr_core::rib::Preference::new(20, 100),
        next_hop: None,
        attributes: lr_core::attr::Attributes::new(),
        age_ms: 0,
        path_id: 0,
        tag: None,
    };

    let mut r = route(24);
    assert!(matches!(
        hooks.on_import(&mut r),
        lr_policy::hooks::HookVerdict::Drop
    ));
    let mut r = route(25);
    assert!(matches!(
        hooks.on_import(&mut r),
        lr_policy::hooks::HookVerdict::Drop
    ));
    let mut r = route(26);
    assert!(matches!(
        hooks.on_import(&mut r),
        lr_policy::hooks::HookVerdict::Keep
    ));
    let mut r = route(32);
    assert!(matches!(
        hooks.on_import(&mut r),
        lr_policy::hooks::HookVerdict::Keep
    ));
}

#[test]
fn prefix_list_impossible_windows_fail_closed() {
    // le below the prefix length.
    let cfg = parse("[[prefix-list]]\nname = \"x\"\nprefix = \"10.0.0.0/8\"\nle = 4\n");
    let err = build_policy_set(&cfg).err().expect("must fail");
    assert!(err.contains("below the prefix length"), "{err}");
    // le above the family maximum (the old `le = 255` default).
    let cfg = parse("[[prefix-list]]\nname = \"x\"\nprefix = \"10.0.0.0/8\"\nle = 255\n");
    let err = build_policy_set(&cfg).err().expect("must fail");
    assert!(err.contains("exceeds the 32-bit family maximum"), "{err}");
    // ge below the prefix length.
    let cfg = parse("[[prefix-list]]\nname = \"x\"\nprefix = \"10.0.0.0/8\"\nge = 4\n");
    let err = build_policy_set(&cfg).err().expect("must fail");
    assert!(err.contains("below the prefix length"), "{err}");
    // ge greater than le.
    let cfg = parse("[[prefix-list]]\nname = \"x\"\nprefix = \"10.0.0.0/8\"\nge = 20\nle = 16\n");
    let err = build_policy_set(&cfg).err().expect("must fail");
    assert!(err.contains("greater than le"), "{err}");
    // IPv6: the family maximum is 128, so le = 200 is the error.
    let cfg = parse("[[prefix-list]]\nname = \"x\"\nprefix = \"2001:db8::/32\"\nle = 200\n");
    let err = build_policy_set(&cfg).err().expect("must fail");
    assert!(err.contains("exceeds the 128-bit family maximum"), "{err}");
}

/// FRR applies same-named `ip prefix-list` lines as entries of one
/// list (the `seq` order is the file order here), and the converter
/// emits one row per FRR line. The rows must merge instead of each
/// re-binding the name: with the last-row-wins binding, every prefix
/// of the earlier rows silently stopped matching - the in-tree
/// corpus golden (`tests/corpus/frr/bgp-policy.expected.lr`) carries
/// exactly this two-row `CUSTOMERS` shape.
#[test]
fn same_named_prefix_list_rows_merge_into_one_list() {
    let cfg = parse(
        "[[prefix-list]]\nname = \"customers\"\nprefix = \"203.0.113.0/24\"\npermit = true\n\n\
             [[prefix-list]]\nname = \"customers\"\nprefix = \"198.51.100.0/24\"\npermit = true\n\n\
             [[route-map]]\nname = \"in\"\nentry = 10\nmatch_prefix = \"customers\"\npermit = true\n\n\
             [[route-map]]\nname = \"in\"\nentry = 20\npermit = false\n",
    );
    let mut set = build_policy_set(&cfg).unwrap();
    set.bind_import(7, "in");
    let hooks = set.hooks();

    let route = |octets: [u8; 4]| lr_core::rib::Route {
        key: lr_core::rib::RouteKey::new(
            lr_core::addr::Prefix::new_v4(octets, 24),
            lr_core::nlri::NlriFamily::IPV4_UNICAST,
        ),
        origin: lr_core::rib::RouteOrigin { proto: 0, peer: 7 },
        protocol: lr_core::rib::Protocol::Bgp,
        preference: lr_core::rib::Preference::new(20, 100),
        next_hop: None,
        attributes: lr_core::attr::Attributes::new(),
        age_ms: 0,
        path_id: 0,
        tag: None,
    };

    // Both rows of the same-named list match.
    for octets in [[203, 0, 113, 0], [198, 51, 100, 0]] {
        let mut r = route(octets);
        assert!(
            matches!(hooks.on_import(&mut r), lr_policy::hooks::HookVerdict::Keep),
            "{octets:?} must match the merged list"
        );
    }
    // A prefix neither row covers falls to the deny entry.
    let mut r = route([192, 0, 2, 0]);
    assert!(matches!(
        hooks.on_import(&mut r),
        lr_policy::hooks::HookVerdict::Drop
    ));
}

/// The `bgp as-path access-list` sibling of the prefix-list merge:
/// same-named rows are entries of one pattern list.
#[test]
fn same_named_as_path_list_rows_merge_into_one_list() {
    let cfg = parse(
        "[[as-path-list]]\nname = \"peers\"\npattern = \"^100_\"\npermit = true\n\n\
             [[as-path-list]]\nname = \"peers\"\npattern = \"_200$\"\npermit = true\n\n\
             [[route-map]]\nname = \"in\"\nentry = 10\nmatch_as_path = \"peers\"\npermit = true\n\n\
             [[route-map]]\nname = \"in\"\nentry = 20\npermit = false\n",
    );
    let mut set = build_policy_set(&cfg).unwrap();
    set.bind_import(7, "in");
    let hooks = set.hooks();

    // AS_PATH (type 2 = AS_SEQUENCE, two 4-byte ASNs).
    let as_path_of = |ases: &[u32]| {
        let mut v = vec![2, ases.len() as u8];
        for a in ases {
            v.extend_from_slice(&a.to_be_bytes());
        }
        lr_core::attr::Attribute {
            tag: lr_core::attr::AttrTag::raw(2),
            flags: 0x40,
            value: v,
        }
    };
    let route = |ases: &[u32]| lr_core::rib::Route {
        key: lr_core::rib::RouteKey::new(
            lr_core::addr::Prefix::new_v4([203, 0, 113, 0], 24),
            lr_core::nlri::NlriFamily::IPV4_UNICAST,
        ),
        origin: lr_core::rib::RouteOrigin { proto: 0, peer: 7 },
        protocol: lr_core::rib::Protocol::Bgp,
        preference: lr_core::rib::Preference::new(20, 100),
        next_hop: None,
        attributes: {
            let mut a = lr_core::attr::Attributes::new();
            a.insert(as_path_of(ases));
            a
        },
        age_ms: 0,
        path_id: 0,
        tag: None,
    };

    // The first row matches an origin walk through 100; the second row
    // one ending in 200. Both resolve through the merged list.
    for path in [&[100u32, 300][..], &[300u32, 200][..]] {
        let mut r = route(path);
        assert!(
            matches!(hooks.on_import(&mut r), lr_policy::hooks::HookVerdict::Keep),
            "{path:?} must match the merged list"
        );
    }
    // A path neither pattern covers falls to the deny entry.
    let mut r = route(&[300, 400]);
    assert!(matches!(
        hooks.on_import(&mut r),
        lr_policy::hooks::HookVerdict::Drop
    ));
}

/// The `bgp community-list` sibling of the prefix-list merge:
/// same-named rows are entries of one community list.
#[test]
fn same_named_community_list_rows_merge_into_one_list() {
    let cfg = parse(
        "[[community-list]]\nname = \"marks\"\ncommunities = [\"64512:100\"]\npermit = true\n\n\
             [[community-list]]\nname = \"marks\"\ncommunities = [\"64512:200\"]\npermit = true\n\n\
             [[route-map]]\nname = \"in\"\nentry = 10\nmatch_community = \"marks\"\npermit = true\n\n\
             [[route-map]]\nname = \"in\"\nentry = 20\npermit = false\n",
    );
    let mut set = build_policy_set(&cfg).unwrap();
    set.bind_import(7, "in");
    let hooks = set.hooks();

    // COMMUNITIES (type 8), one 4-byte value per row of the list.
    let route = |comm: u32| lr_core::rib::Route {
        key: lr_core::rib::RouteKey::new(
            lr_core::addr::Prefix::new_v4([203, 0, 113, 0], 24),
            lr_core::nlri::NlriFamily::IPV4_UNICAST,
        ),
        origin: lr_core::rib::RouteOrigin { proto: 0, peer: 7 },
        protocol: lr_core::rib::Protocol::Bgp,
        preference: lr_core::rib::Preference::new(20, 100),
        next_hop: None,
        attributes: {
            let mut a = lr_core::attr::Attributes::new();
            a.insert(lr_core::attr::Attribute {
                tag: lr_core::attr::AttrTag::raw(8),
                flags: 0xC0,
                value: comm.to_be_bytes().to_vec(),
            });
            a
        },
        age_ms: 0,
        path_id: 0,
        tag: None,
    };

    // Each row's community resolves through the merged list.
    for comm in [64512 << 16 | 100, 64512 << 16 | 200] {
        let mut r = route(comm);
        assert!(
            matches!(hooks.on_import(&mut r), lr_policy::hooks::HookVerdict::Keep),
            "{comm:#x} must match the merged list"
        );
    }
    // A community neither row carries falls to the deny entry.
    let mut r = route(64512 << 16 | 999);
    assert!(matches!(
        hooks.on_import(&mut r),
        lr_policy::hooks::HookVerdict::Drop
    ));
}

/// FRR `set tag` parity: the `set_tag` key lands in the compiled
/// route-map entry as the cross-protocol `SetTag` action (the route
/// tag the OSPF external-LSA origination path reads). The reference
/// document's `[[bgp.network_route_map]]` section documents the key,
/// so the compile must accept it.
#[test]
fn route_map_set_tag_compiles() {
    let cfg = parse("[[route-map]]\nname = \"mark\"\nentry = 10\nset_tag = 4278\npermit = true\n");
    assert_eq!(cfg.route_maps[0].set_tag, Some(4278));
    let set = build_policy_set(&cfg).unwrap();
    let rm = set.route_map("mark").expect("route-map compiles");
    let entry = &rm.entries[0];
    assert!(
        entry
            .sets
            .iter()
            .any(|s| matches!(s, lr_policy::action::SetAction::SetTag(4278))),
        "set_tag must compile to the SetTag action: {:?}",
        entry.sets
    );
}

/// The route-map `set_*` value family fails closed on a bad value:
/// the silent `.ok()` predecessor turned `set_local_pref = "2x5"`
/// into no action at all, which is exactly the typo the section's
/// own "policy fails closed" banner promises to refuse.
#[test]
fn route_map_set_value_typo_fails_closed() {
    for key in ["set_local_pref", "set_med", "set_metric", "set_tag"] {
        let mut cfg = DaemonConfig::with_defaults();
        let err = parse_toml_subset(
            &format!("[[route-map]]\nname = \"x\"\n{key} = \"2x5\"\n"),
            &mut cfg,
        )
        .expect_err("a non-integer set value must fail the load");
        assert!(
            err.contains(&format!("bad route-map.{key}")),
            "{key}: error must name the key: {err}"
        );
    }
}

/// An AS-path access-list pattern outside the supported dialect
/// (anchors, separators, decimal AS numbers) fails the load with the
/// pattern named, instead of installing a filter that silently never
/// matches (FRR regexes like `_6500[0-9]_` are not translatable).
#[test]
fn as_path_list_pattern_outside_the_dialect_fails_the_load() {
    let cfg = parse("[[as-path-list]]\nname = \"only-ours\"\npattern = \"_6500[0-9]_\"\n");
    let err = build_policy_set(&cfg)
        .err()
        .expect("the pattern is rejected");
    assert!(err.contains("as-path-list 'only-ours'"), "{err}");
    assert!(err.contains("_6500[0-9]_"), "{err}");

    // The dialect itself still loads.
    let cfg = parse("[[as-path-list]]\nname = \"only-ours\"\npattern = \"^65001$\"\n");
    build_policy_set(&cfg).unwrap();
}

/// A body that ends without a terminal statement drops the route -
/// BIRD's implicit verdict (a BIRD filter that falls off the end
/// rejects), and the same fail-closed posture the route-map path
/// takes (an entry that matches nothing is an implicit deny). Before
/// the fix a fall-through kept the route, so a mutation-only filter
/// was a silent permit-all and a ported BIRD filter inverted the
/// fall-through case.
#[test]
fn filter_fallthrough_drops_the_route() {
    use lr_policy::hooks::{HookVerdict, ImportHook};

    // A mutation-only body: no terminal statement on any path.
    let cfg = parse("[[filter]]\nname = \"mutate\"\nbody = \"bgp.local_pref = 200;\"\n");
    let roa = std::sync::Arc::new(lr_bgp::RoaStore::new());
    let f = build_babel_filter(&cfg, &Some("mutate".into()), &roa)
        .unwrap()
        .unwrap();
    let hook = BabelFilterImportHook {
        inner: BabelFilter {
            name: f.name.clone(),
            compiled: f.compiled.clone(),
            ctx: f.ctx.clone(),
        },
        stats: None,
    };
    let mut route = lr_core::rib::Route {
        key: lr_core::rib::RouteKey::new(
            lr_core::addr::Prefix::new_v4([192, 0, 2, 0], 24),
            lr_core::nlri::NlriFamily::IPV4_UNICAST,
        ),
        origin: lr_core::rib::RouteOrigin { proto: 0, peer: 1 },
        protocol: lr_core::rib::Protocol::Babel,
        preference: lr_core::rib::Preference::new(20, 100),
        next_hop: None,
        attributes: lr_core::attr::Attributes::new(),
        age_ms: 0,
        path_id: 0,
        tag: None,
    };
    assert!(
        matches!(hook.on_import(&mut route), HookVerdict::Drop),
        "a fall-through must drop the route (BIRD's implicit verdict)"
    );

    // The export path agrees: a fall-through is not accepted.
    assert!(
        !f.accepts(&route),
        "the export verdict matches the import one"
    );

    // A conditional body whose `accept` sits inside an unmatched
    // branch falls through too, and drops.
    let cfg = parse("[[filter]]\nname = \"cond\"\nbody = \"if net ~ 10.0.0.0/8 then accept;\"\n");
    let f = build_babel_filter(&cfg, &Some("cond".into()), &roa)
        .unwrap()
        .unwrap();
    assert!(
        !f.accepts(&route),
        "192.0.2.0/24 does not match the branch and the fall-through drops it"
    );
    route.key.prefix = lr_core::addr::Prefix::new_v4([10, 0, 0, 0], 8);
    assert!(
        f.accepts(&route),
        "the matched branch's accept still accepts"
    );
}

/// The `roa_invalid_action = "warn"` arm of the built-in ROA
/// validation: an Invalid route is kept, and one warning names the
/// prefix and the origin AS. The regression this guards against: the
/// arm compiled to a plain `accept;` - behaviourally identical to
/// `"accept"`, no warning ever fired, and the operator who picked
/// `warn` had no signal at all.
#[test]
fn roa_warn_hook_accepts_and_logs_the_invalid_route() {
    use lr_bgp::roa::RoaEntry;
    use lr_bgp::RoaStore;
    use lr_core::attr::{AttrTag, Attribute};
    use lr_core::rib::Route;
    use lr_policy::hooks::{HookVerdict, ImportHook};

    let _guard = crate::daemon_logger::LOGGER_TEST_GUARD.lock().unwrap();

    // A ROA authorizes 203.0.113.0/24 for AS 64512; the route below
    // arrives with origin AS 64513 - RFC 6811 section 2's Invalid shape.
    let store = std::sync::Arc::new(RoaStore::new());
    store.add_static(RoaEntry::exact(
        lr_core::addr::Prefix::new_v4([203, 0, 113, 0], 24),
        lr_core::addr::Asn(64512),
    ));
    let ctx = std::sync::Arc::new(DaemonFilterContext::new(std::sync::Arc::clone(&store)));
    let stats = std::sync::Arc::new(crate::metrics::FilterStats::new());
    let hook = RoaWarnImportHook {
        ctx,
        stats: Some(std::sync::Arc::clone(&stats)),
    };

    // A route for the ROA'd prefix whose AS_PATH ends in AS 64513.
    let mut route = Route {
        key: lr_core::rib::RouteKey::new(
            lr_core::addr::Prefix::new_v4([203, 0, 113, 0], 24),
            lr_core::nlri::NlriFamily::IPV4_UNICAST,
        ),
        origin: lr_core::rib::RouteOrigin { proto: 0, peer: 1 },
        protocol: lr_core::rib::Protocol::Bgp,
        preference: lr_core::rib::Preference::new(20, 100),
        next_hop: None,
        attributes: {
            let mut attrs = lr_core::attr::Attributes::new();
            let mut path = vec![2u8, 1];
            path.extend_from_slice(&64513u32.to_be_bytes());
            attrs.insert(Attribute {
                tag: AttrTag::raw(2),
                flags: 0x40,
                value: path,
            });
            attrs
        },
        age_ms: 0,
        path_id: 0,
        tag: None,
    };

    // Capture the file destination the warn line lands on.
    let path = std::env::temp_dir().join(format!(
        "lr-roa-warn-test-{}-{}.log",
        std::process::id(),
        std::time::SystemTime::now()
            .duration_since(std::time::UNIX_EPOCH)
            .unwrap()
            .as_nanos(),
    ));
    let _ = std::fs::remove_file(&path);
    crate::daemon_logger::init_logger(crate::daemon_logger::LogConfig {
        default_level: crate::daemon_logger::Severity::Info,
        file: Some(path.clone()),
        ..Default::default()
    })
    .expect("logger installs the file destination");

    // The verdict the warn arm promises: the Invalid route is kept.
    assert!(matches!(hook.on_import(&mut route), HookVerdict::Keep));

    // Reset before reading: the record is written synchronously, and
    // the reset closes the fd so no later test writes into it.
    let _ = crate::daemon_logger::init_logger(crate::daemon_logger::LogConfig::default());
    let logged = std::fs::read_to_string(&path).unwrap_or_default();
    let _ = std::fs::remove_file(&path);
    assert!(
        logged.contains("203.0.113.0/24") && logged.contains("AS 64513"),
        "the warning names the prefix and the origin AS: {logged}"
    );
    assert!(
        logged.contains("INVALID"),
        "the warning names the RFC 6811 outcome: {logged}"
    );

    // The validation cost still lands in the histogram the metrics
    // endpoint scrapes under `__roa_validate`.
    assert_eq!(stats.hist.count(), 1, "one evaluation recorded");

    // A Valid route (origin AS 64512) stays quiet: the arm warns on
    // Invalid only.
    crate::daemon_logger::init_logger(crate::daemon_logger::LogConfig {
        default_level: crate::daemon_logger::Severity::Info,
        file: Some(path.clone()),
        ..Default::default()
    })
    .expect("logger re-installs");
    let mut valid = route.clone();
    // Rewrite the AS_PATH with the authorized origin AS 64512.
    let mut as_path = vec![2u8, 1];
    as_path.extend_from_slice(&64512u32.to_be_bytes());
    valid.attributes.insert(Attribute {
        tag: AttrTag::raw(2),
        flags: 0x40,
        value: as_path,
    });
    assert!(matches!(hook.on_import(&mut valid), HookVerdict::Keep));
    let _ = crate::daemon_logger::init_logger(crate::daemon_logger::LogConfig::default());
    let logged = std::fs::read_to_string(&path).unwrap_or_default();
    let _ = std::fs::remove_file(&path);
    assert!(
        !logged.contains("INVALID"),
        "a Valid route produces no warning: {logged}"
    );
    assert_eq!(stats.hist.count(), 2, "the second evaluation recorded");
}
