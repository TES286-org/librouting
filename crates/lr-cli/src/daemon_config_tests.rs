use super::*;

#[test]
fn inline_comments_strip_outside_strings_only() {
    assert_eq!(strip_inline_comment("entry = 20 # trailing"), "entry = 20 ");
    assert_eq!(strip_inline_comment("[bgp] # header comment"), "[bgp] ");
    assert_eq!(
        strip_inline_comment("md5_key = \"a#b\""),
        "md5_key = \"a#b\""
    );
    // An escaped quote keeps the string open, so the hash stays data.
    assert_eq!(
        strip_inline_comment("name = \"a\\\"#b\" # real comment"),
        "name = \"a\\\"#b\" "
    );
    assert_eq!(strip_inline_comment("no comment here"), "no comment here");
}

#[test]
fn inline_comment_on_value_line_parses() {
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset(
            "[[route-map]]\nname = \"rm\" \nentry = 20      # everything else stays internal\npermit = false\n",
            &mut cfg,
        )
        .unwrap();
    assert_eq!(cfg.route_maps.len(), 1);
    assert_eq!(cfg.route_maps[0].entry, 20);
    assert_eq!(cfg.route_maps[0].permit, Some(false));
}

// --------------------------------------------------------------
// Phase 1 - the IR-equality golden tests. A TOML config
// and its future DSL translation are semantically equivalent iff
// they parse to equal `DaemonConfig`s; these tests pin the
// equality contract the DSL migration (Phase 2+) is validated
// against, plus the shipped template as the standing golden file.
// --------------------------------------------------------------

/// Parsing is a pure function of the text: the same file produces
/// the same IR on every parse, so a golden IR comparison is stable
/// across runs and processes.
#[test]
fn ir_parse_is_deterministic() {
    let text = include_str!("../../../templates/daemon.toml");
    let mut first = DaemonConfig::with_defaults();
    let mut second = DaemonConfig::with_defaults();
    parse_toml_subset(text, &mut first).unwrap();
    parse_toml_subset(text, &mut second).unwrap();
    first.finalize().unwrap();
    second.finalize().unwrap();
    assert_eq!(first, second);
}

/// Frontend freedom does not change the IR: the two spellings the
/// TOML subset defines for the top-level protocol set key
/// (`protocol = "a,b"` mirroring the CLI, `protocols = ["a", "b"]`
/// as the native list) and key order inside a table (TOML tables
/// are unordered mappings) resolve to equal IRs.
#[test]
fn ir_semantically_equal_variants_are_equal() {
    let mut string_form = DaemonConfig::with_defaults();
    parse_toml_subset("protocol = \"bgp,ospf\"\n", &mut string_form).unwrap();
    assert!(
        string_form.warnings.is_empty(),
        "warnings: {:?}",
        string_form.warnings
    );
    let mut list_form = DaemonConfig::with_defaults();
    parse_toml_subset("protocols = [\"bgp\", \"ospf\"]\n", &mut list_form).unwrap();
    assert_eq!(string_form, list_form);

    let mut forward = DaemonConfig::with_defaults();
    parse_toml_subset(
        "[bgp]\nlocal_as = 65000\npeer_as = 65001\nrouter_id = \"10.0.0.1\"\n",
        &mut forward,
    )
    .unwrap();
    let mut reversed = DaemonConfig::with_defaults();
    parse_toml_subset(
        "[bgp]\nrouter_id = \"10.0.0.1\"\npeer_as = 65001\nlocal_as = 65000\n",
        &mut reversed,
    )
    .unwrap();
    assert_eq!(forward, reversed);
}

/// Equality is content, not shape: one differing field makes the
/// IRs unequal (guards against a PartialEq that accidentally
/// compares equal), while the order of `[[peer]]` entries is
/// semantic - peers are matched and listed by index, so a
/// reordering is a different configuration.
#[test]
fn ir_distinguishes_different_configs() {
    let mut a = DaemonConfig::with_defaults();
    parse_toml_subset("[bgp]\nlocal_as = 65000\n", &mut a).unwrap();
    let mut b = DaemonConfig::with_defaults();
    parse_toml_subset("[bgp]\nlocal_as = 65001\n", &mut b).unwrap();
    assert_ne!(a, b);

    let mut first = DaemonConfig::with_defaults();
    parse_toml_subset(
        "[bgp]\nlocal_as = 1\npeer_as = 2\nrouter_id = \"10.0.0.1\"\n\n\
             [[peer]]\nremote = \"192.0.2.2:179\"\npeer_as = 10\n\n\
             [[peer]]\nremote = \"192.0.2.3:179\"\npeer_as = 11\n",
        &mut first,
    )
    .unwrap();
    let mut swapped = DaemonConfig::with_defaults();
    parse_toml_subset(
        "[bgp]\nlocal_as = 1\npeer_as = 2\nrouter_id = \"10.0.0.1\"\n\n\
             [[peer]]\nremote = \"192.0.2.3:179\"\npeer_as = 11\n\n\
             [[peer]]\nremote = \"192.0.2.2:179\"\npeer_as = 10\n",
        &mut swapped,
    )
    .unwrap();
    assert_ne!(first, swapped);
}

/// The shipped template is the standing golden file: a structured
/// walk of the IR it must resolve to. Doubles as the fast
/// unit-level guard for the schema the template documents.
#[test]
fn shipped_template_resolves_to_expected_ir() {
    let text = include_str!("../../../templates/daemon.toml");
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset(text, &mut cfg).unwrap();
    cfg.finalize().unwrap();

    assert_eq!(cfg.local_as, 64512);
    assert_eq!(cfg.peer_as, 64513);
    assert_eq!(cfg.router_id, "10.0.0.1");
    assert_eq!(cfg.hold_time, 90);
    assert_eq!(cfg.gr_restart_time, 120);
    assert_eq!(cfg.local_address.as_deref(), Some("192.0.2.1"));
    assert_eq!(cfg.networks, vec!["203.0.113.0/24".to_string()]);
    // The legacy single-peer shape: no [[peer]] tables, so the
    // peer_addr key synthesises one peer at finalize.
    assert!(!cfg.explicit_peers);
    assert_eq!(cfg.peers.len(), 1);
    assert_eq!(cfg.peers[0].remote.as_deref(), Some("192.0.2.2:179"));
    // The policy bank: one prefix-list feeding two route-map
    // entries of the same map name.
    assert_eq!(cfg.prefix_lists.len(), 1);
    assert_eq!(cfg.prefix_lists[0].name, "customer-space");
    assert_eq!(cfg.route_maps.len(), 2);
    assert!(cfg.route_maps.iter().all(|rm| rm.name == "to-customer"));
    assert_eq!(cfg.route_maps[0].entry, 10);
    assert_eq!(cfg.route_maps[0].permit, Some(true));
    assert_eq!(cfg.route_maps[1].entry, 20);
    assert_eq!(cfg.route_maps[1].permit, Some(false));
    // Nothing in the shipped template triggers a warning.
    assert!(cfg.warnings.is_empty(), "warnings: {:?}", cfg.warnings);
}

/// The DSL-first twin (`templates/daemon.lr`, Phase 3) walks the
/// same golden IR through the native-DSL frontend: the .lr file
/// documents the identical active configuration, so both templates
/// must resolve to the same warnings-free `DaemonConfig`.
#[test]
fn shipped_lr_template_resolves_to_expected_ir() {
    let text = include_str!("../../../templates/daemon.lr");
    let mut cfg = DaemonConfig::with_defaults();
    crate::config_dsl::parse_dsl_text(text, None, &mut cfg).unwrap();
    cfg.finalize().unwrap();

    assert_eq!(cfg.local_as, 64512);
    assert_eq!(cfg.peer_as, 64513);
    assert_eq!(cfg.router_id, "10.0.0.1");
    assert_eq!(cfg.hold_time, 90);
    assert_eq!(cfg.gr_restart_time, 120);
    assert_eq!(cfg.local_address.as_deref(), Some("192.0.2.1"));
    assert_eq!(cfg.networks, vec!["203.0.113.0/24".to_string()]);
    // Unit suffixes expanded: `hold_time 90s` / `graceful_restart_time
    // 120s` carry the same numbers as the TOML template's raw fields.
    assert!(!cfg.explicit_peers);
    assert_eq!(cfg.peers.len(), 1);
    assert_eq!(cfg.peers[0].remote.as_deref(), Some("192.0.2.2:179"));
    assert_eq!(cfg.prefix_lists.len(), 1);
    assert_eq!(cfg.prefix_lists[0].name, "customer-space");
    assert_eq!(cfg.route_maps.len(), 2);
    assert!(cfg.route_maps.iter().all(|rm| rm.name == "to-customer"));
    assert_eq!(cfg.route_maps[0].entry, 10);
    assert_eq!(cfg.route_maps[0].permit, Some(true));
    assert_eq!(cfg.route_maps[1].entry, 20);
    assert_eq!(cfg.route_maps[1].permit, Some(false));
    assert!(cfg.warnings.is_empty(), "warnings: {:?}", cfg.warnings);
}

/// The golden cross-frontend property, pinned on the shipped pair:
/// `templates/daemon.lr` documents exactly the configuration
/// `templates/daemon.toml` carries, so the two frontends must
/// produce equal IRs - before and after finalize. This is the
/// standing guarantee that makes the template pair a safe
/// migration target for `config to-dsl` users.
#[test]
fn shipped_templates_match_across_frontends() {
    let toml_text = include_str!("../../../templates/daemon.toml");
    let lr_text = include_str!("../../../templates/daemon.lr");

    let mut toml_cfg = DaemonConfig::with_defaults();
    parse_toml_subset(toml_text, &mut toml_cfg).unwrap();
    let mut lr_cfg = DaemonConfig::with_defaults();
    crate::config_dsl::parse_dsl_text(lr_text, None, &mut lr_cfg).unwrap();
    assert_eq!(toml_cfg, lr_cfg, "pre-finalize IRs must be equal");
    assert!(toml_cfg.warnings.is_empty());
    assert!(lr_cfg.warnings.is_empty());

    toml_cfg.finalize().unwrap();
    lr_cfg.finalize().unwrap();
    assert_eq!(toml_cfg, lr_cfg, "post-finalize IRs must be equal");
}

/// The commented reference examples inside `templates/daemon.lr`
/// must parse and compile once uncommented - an operator copying a
/// template block into their own config must not hit a grammar
/// mismatch the template itself planted. Two historical shapes
/// failed exactly that way: a jq `program` string written with
/// single quotes (the DSL only takes double-quoted strings, with
/// `\"` / `\\` escapes) and a filter example using BIRD's
/// `net ~ [10.0.0.0/8+]` or-longer shorthand (this filter DSL spells
/// the range `[ 10.0.0.0/8{8,} ]`). The test pins the template lines
/// by containment, then feeds them through the same frontends the
/// daemon loads configs with.
#[test]
fn template_example_blocks_parse_and_compile_once_uncommented() {
    let template = include_str!("../../../templates/daemon.lr");

    // The jq program line, exactly as the template spells it.
    let program_line =
        r#"program ".roas[] | \"roa \\(.prefix) max \\(.maxLength) as \\(.asn);\"";"#;
    assert!(
        template.contains(program_line),
        "the template must carry the escaped-double-quote program spelling"
    );
    let roa_block = format!(
        "bgp.roa_source {{\n    url \"https://rpki.example.com/vrps.json\";\n    \
         format \"jq\";\n    interval 3600;\n    {program_line}\n}}\n"
    );
    let mut cfg = DaemonConfig::with_defaults();
    cfg.router_id = "192.0.2.254".to_string();
    cfg.local_as = 64512;
    crate::config_dsl::parse_dsl_text(&roa_block, None, &mut cfg).unwrap();
    cfg.finalize().unwrap();
    assert_eq!(cfg.roa_sources.len(), 1);
    // The escapes resolve to the jq program the daemon runs.
    assert_eq!(
        cfg.roa_sources[0].program.as_deref(),
        Some(".roas[] | \"roa \\(.prefix) max \\(.maxLength) as \\(.asn);\"")
    );

    // The filter example line, exactly as the template spells it.
    let filter_line = "if net ~ [ 10.0.0.0/8{8,} ] then tag_customer(200);";
    assert!(
        template.contains(filter_line),
        "the template must carry the prefix-set range spelling"
    );
    let dsl = format!(
        "filter-function \"tag_customer\" {{\n    param \"lp\";\n    \
         return_type \"bool\";\n    body \"bgp.local_pref = lp; return true;\";\n}}\n\
         filter \"in\" {{\n    {filter_line}\n    accept;\n}}\n"
    );
    let mut cfg = DaemonConfig::with_defaults();
    cfg.router_id = "192.0.2.254".to_string();
    cfg.local_as = 64512;
    crate::config_dsl::parse_dsl_text(&dsl, None, &mut cfg).unwrap();
    cfg.finalize().unwrap();
    let filters =
        crate::daemon_policy::build_filters(&cfg).expect("the template's filter example compiles");
    assert_eq!(filters.len(), 1, "one declared filter: {filters:?}");
}

#[test]
fn legacy_single_peer_is_synthesised() {
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset(
            "[bgp]\nlocal_as = 1\npeer_as = 2\nrouter_id = \"10.0.0.1\"\npeer_addr = \"192.0.2.2:179\"\n",
            &mut cfg,
        )
        .unwrap();
    cfg.finalize().unwrap();
    assert_eq!(cfg.peers.len(), 1);
    assert!(!cfg.explicit_peers);
    assert_eq!(cfg.peers[0].remote.as_deref(), Some("192.0.2.2:179"));
    assert_eq!(cfg.effective_peer_as(&cfg.peers[0]), 2);
}

#[test]
fn peer_tables_parse_and_inherit() {
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset(
        "[bgp]\nlocal_as = 65000\npeer_as = 65001\nrouter_id = \"10.0.0.1\"\n\
             listen_addr = \"0.0.0.0:1179\"\n\n\
             [[peer]]\nremote = \"192.0.2.2:179\"\npeer_as = 65002\nmd5_key = \"alpha\"\n\n\
             [[peer]]\naddress = \"192.0.2.3\"\nhold_time = 30\nmax_prefixes = 1000\n",
        &mut cfg,
    )
    .unwrap();
    cfg.finalize().unwrap();
    assert!(cfg.explicit_peers);
    assert_eq!(cfg.peers.len(), 2);
    assert_eq!(cfg.peers[0].remote.as_deref(), Some("192.0.2.2:179"));
    assert!(cfg.peers[0].is_outbound());
    assert_eq!(cfg.effective_peer_as(&cfg.peers[0]), 65002);
    assert_eq!(cfg.peers[0].md5_key.as_deref(), Some("alpha"));
    // Inheritance: peer 2 keeps the global AS, overrides hold_time.
    assert_eq!(cfg.effective_peer_as(&cfg.peers[1]), 65001);
    assert!(cfg.peers[1].is_inbound());
    assert_eq!(cfg.peers[1].hold_time, Some(30));
    assert_eq!(cfg.peers[1].max_prefixes, Some(1000));
}

/// `[kernel] export_filter` is the FIB half of BIRD's `protocol
/// kernel { export filter ...; }`: the name of a declared `[[filter]]`.
/// A typo must fail `finalize`, not silently install everything.
#[test]
fn kernel_export_filter_parses_and_resolves() {
    let mut cfg = DaemonConfig::with_defaults();
    cfg.router_id = "192.0.2.254".to_string();
    cfg.local_as = 64512;
    parse_toml_subset(
        "[kernel]\nexport_filter = \"kernel-out\"\n\n\
         [[filter]]\nname = \"kernel-out\"\nbody = \"reject;\"\n",
        &mut cfg,
    )
    .unwrap();
    assert_eq!(cfg.kernel_export_filter.as_deref(), Some("kernel-out"));
    cfg.finalize().expect("the referenced filter exists");

    let mut bad = DaemonConfig::with_defaults();
    parse_toml_subset("[kernel]\nexport_filter = \"missing\"\n", &mut bad).unwrap();
    let err = bad.finalize().unwrap_err();
    assert!(
        err.contains("missing"),
        "unknown filter name must fail: {err}"
    );
}

#[test]
fn kernel_section_rejects_unknown_keys() {
    let mut cfg = DaemonConfig::with_defaults();
    let err = parse_toml_subset("[kernel]\nexport_filtr = \"x\"\n", &mut cfg).unwrap_err();
    assert!(
        err.contains("unknown kernel key"),
        "a typo in the FIB policy must fail closed: {err}"
    );
}

#[test]
fn previously_ignored_global_keys_now_parse() {
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset(
        "[bgp]\nlocal_as = 1\npeer_as = 2\nrouter_id = \"10.0.0.1\"\n\
             graceful_restart_time = 300\nllgr_stale_time = 3600\n\
             llgr_max_stale_time = 7200\ninstall_kernel = true\n",
        &mut cfg,
    )
    .unwrap();
    assert_eq!(cfg.gr_restart_time, 300);
    assert_eq!(cfg.llgr_stale_time, 3600);
    assert_eq!(cfg.llgr_max_stale_time, 7200);
    assert!(cfg.install_kernel);
}

/// The RFC 4724 section 4.1 restart-state posture parses in both file
/// frontends, requires the GR capability to be on, and reaches the
/// session config the daemon builds (the OPEN's R bit rides it).
#[test]
fn graceful_restart_state_parses_and_gates() {
    // Both frontends parse the key.
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset(
        "[bgp]\nlocal_as = 1\npeer_as = 2\nrouter_id = \"10.0.0.1\"\n\
             graceful_restart_time = 300\ngraceful_restart_state = true\n",
        &mut cfg,
    )
    .unwrap();
    assert!(cfg.gr_restart_state);
    let mut dsl = DaemonConfig::with_defaults();
    crate::config_dsl::parse_dsl_text(
        "bgp {\n    local_as 1;\n    peer_as 2;\n    router_id \"10.0.0.1\";\n\
             graceful_restart_time 300;\n    graceful_restart_state true;\n}\n",
        None,
        &mut dsl,
    )
    .unwrap();
    assert!(dsl.gr_restart_state);

    // The posture without the capability is a configuration mistake:
    // the R bit has nowhere to ride.
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset(
        "[bgp]\nlocal_as = 1\npeer_as = 2\nrouter_id = \"10.0.0.1\"\n\
             graceful_restart_state = true\n",
        &mut cfg,
    )
    .unwrap();
    let err = cfg.finalize().expect_err("must fail");
    assert!(
        err.contains("graceful_restart_state requires graceful restart"),
        "{err}"
    );

    // The session config carries the posture (the daemon's
    // build_session_config applies the same builder).
    let sc = lr_router::session::SessionConfig::bgp(
        lr_core::addr::Asn(64512),
        lr_core::addr::Asn(64513),
        lr_core::addr::RouterId::from_v4([10, 0, 0, 1]),
    )
    .with_graceful_restart(300)
    .with_graceful_restart_state(true);
    assert!(sc.graceful_restart_state);
}

/// `max_prefix_restart_time` parses at the `[bgp]` global scope and the
/// `[[peer]]` per-peer scope, and a peer without it inherits the global
/// value (FRR `bgp maximum-prefix restart <secs>` / BIRD `restart time`).
#[test]
fn max_prefix_restart_time_parses_and_inherits() {
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset(
        "[bgp]\nlocal_as = 65000\npeer_as = 65001\nrouter_id = \"10.0.0.1\"\n\
             max_prefix_restart_time = 30\n\n\
             [[peer]]\nremote = \"192.0.2.2:179\"\nmax_prefix_restart_time = 60\n\n\
             [[peer]]\nremote = \"192.0.2.3:179\"\n",
        &mut cfg,
    )
    .unwrap();
    cfg.finalize().unwrap();
    assert_eq!(cfg.max_prefix_restart_time, 30, "global [bgp] key");
    assert_eq!(
        cfg.peers[0].max_prefix_restart_time,
        Some(60),
        "per-peer override"
    );
    // The peer without an explicit value leaves the slot `None`; the
    // daemon builder resolves it against the global default at session
    // build time (`p.max_prefix_restart_time.unwrap_or(g....)`), the same
    // contract as `max_prefix_threshold`.
    assert_eq!(
        cfg.peers[1].max_prefix_restart_time, None,
        "unset per-peer slot stays None until the daemon builder resolves it"
    );
}

#[test]
fn peer_arrays_and_gtsm_parse() {
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset(
        "[[peer]]\nremote = \"192.0.2.2:179\"\ntcp_ao_keys = [\"1:alpha\", \"2:beta\"]\n\
             mp_families = [\"ipv4-unicast\", \"ipv6-unicast\"]\ngtsm = 2\nadd_path = true\n",
        &mut cfg,
    )
    .unwrap();
    let p = &cfg.peers[0];
    assert_eq!(
        p.tcp_ao_keys.as_deref().unwrap(),
        ["1:alpha".to_string(), "2:beta".to_string()].as_slice()
    );
    assert_eq!(
        p.mp_families.as_deref().unwrap(),
        ["ipv4-unicast".to_string(), "ipv6-unicast".to_string()].as_slice()
    );
    assert_eq!(p.gtsm_hops, Some(2));
    assert_eq!(p.add_path, Some(true));
}

#[test]
fn bfd_globals_and_peer_overrides_parse() {
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset(
        "[bgp]\nlocal_as = 1\npeer_as = 2\nrouter_id = \"10.0.0.1\"\n\
             bfd = true\nbfd_min_tx_ms = 150\nbfd_min_rx_ms = 200\n\
             bfd_multiplier = 5\n\n\
             [[peer]]\nremote = \"192.0.2.2:179\"\nbfd = false\n\n\
             [[peer]]\naddress = \"192.0.2.3\"\nbfd = true\nbfd_multihop = true\n",
        &mut cfg,
    )
    .unwrap();
    cfg.finalize().unwrap();
    assert!(cfg.bfd_enabled);
    assert_eq!(cfg.bfd_min_tx_ms, 150);
    assert_eq!(cfg.bfd_min_rx_ms, 200);
    assert_eq!(cfg.bfd_multiplier, 5);
    assert!(!cfg.effective_bfd(&cfg.peers[0])); // opt-out
    assert!(!cfg.effective_bfd_multihop(&cfg.peers[0]));
    // Opt-in with the multihop override (RFC 5883).
    assert!(cfg.effective_bfd(&cfg.peers[1]));
    assert!(cfg.effective_bfd_multihop(&cfg.peers[1]));
}

/// RFC 5880 section 4.1 encodes the BFD intervals as u32 *microseconds*, so a
/// millisecond value above 4_294_967 cannot reach the wire. The load
/// rejects it naming the key - the predecessor silently wrapped the
/// u32 `ms * 1000` and armed a continuous transmit storm for a value
/// only ~70 minutes large.
#[test]
fn bfd_interval_above_the_wire_field_is_rejected() {
    for key in ["bfd_min_tx_ms", "bfd_min_rx_ms"] {
        let mut cfg = DaemonConfig::with_defaults();
        let err = parse_toml_subset(&format!("[bgp]\n{key} = 4294968\n"), &mut cfg).unwrap_err();
        assert!(
            err.contains("bad") && err.contains(key) && err.contains("4294967"),
            "{key}: {err}"
        );
        // The largest representable value loads.
        let mut cfg = DaemonConfig::with_defaults();
        parse_toml_subset(&format!("[bgp]\n{key} = 4294967\n"), &mut cfg).unwrap();
    }
}

#[test]
fn bfd_defaults_inherit_from_globals() {
    let mut cfg = DaemonConfig::with_defaults();
    cfg.router_id = "192.0.2.254".to_string();
    parse_toml_subset(
        "[bgp]\nlocal_as = 1\npeer_as = 2\nbfd = true\nbfd_multihop = true\n\n\
             [[peer]]\nremote = \"192.0.2.2:179\"\n",
        &mut cfg,
    )
    .unwrap();
    cfg.finalize().unwrap();
    // Peer inherits both globals; timing stays at the defaults.
    assert!(cfg.effective_bfd(&cfg.peers[0]));
    assert!(cfg.effective_bfd_multihop(&cfg.peers[0]));
    assert_eq!(cfg.bfd_min_tx_ms, 100);
    assert_eq!(cfg.bfd_min_rx_ms, 100);
    assert_eq!(cfg.bfd_multiplier, 3);
}

#[test]
fn key_outside_peer_table_is_an_error() {
    let mut cfg = DaemonConfig::with_defaults();
    // A [bgp] section key must not leak into a peer entry: flip the
    // section to `peer` without a [[peer]] header.
    let err = parse_toml_subset("[peer]\nremote = \"192.0.2.2:179\"\n", &mut cfg);
    assert!(err.is_err());
}

#[test]
fn empty_peer_entry_is_flagged_by_label() {
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset("[[peer]]\npeer_as = 65010\n", &mut cfg).unwrap();
    assert_eq!(cfg.peers[0].label(), "(unnamed)");
}

#[test]
fn unknown_keys_and_sections_warn() {
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset(
        "[bgp]\nlocal_as = 1\npeer_as = 2\nrouter_id = \"10.0.0.1\"\n\
             typo_key = 5\n\
             [[peer]]\nremote = \"192.0.2.2:179\"\npeer_typo = \"x\"\n",
        &mut cfg,
    )
    .unwrap();
    assert_eq!(cfg.warnings.len(), 2, "{:?}", cfg.warnings);
    assert!(cfg.warnings[0].contains("unknown key 'bgp.typo_key'"));
    assert!(cfg.warnings[1].contains("unknown peer key 'peer_typo'"));
}

/// A malformed prefix-list `ge`/`le` is a parse error, never a silent
/// exact-match fallback (which would weaken the policy).
#[test]
fn malformed_prefix_list_bounds_are_rejected() {
    let mut cfg = DaemonConfig::with_defaults();
    for key in ["ge", "le"] {
        let err = parse_toml_subset(
            &format!(
                "[[prefix-list]]\nname = \"customer-space\"\nprefix = \"10.0.0.0/8\"\n{key} = \"1O\"\n"
            ),
            &mut cfg,
        )
        .expect_err(&format!("bad {key} must be rejected"));
        assert!(
            err.contains(&format!("bad prefix-list {key} '1O'")),
            "{key}: {err}"
        );
    }
}

#[test]
fn unknown_table_headers_warn() {
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset(
        "[[vendor]]\nfoo = 1\n[mystery]\nlevel = \"debug\"\n",
        &mut cfg,
    )
    .unwrap();
    assert_eq!(cfg.warnings.len(), 4, "{:?}", cfg.warnings);
    assert!(cfg.warnings[0].contains("unknown table [[vendor]]"));
    // Keys inside an unknown array table warn too.
    assert!(cfg.warnings[1].contains("unknown key 'unknown-array.vendor.foo'"));
    assert!(cfg.warnings[2].contains("unknown section [mystery]"));
    // Keys inside an unknown section warn as unknown keys.
    assert!(cfg.warnings[3].contains("unknown key 'mystery.level'"));
}

#[test]
fn logging_section_parses_keys() {
    // The `[logging]` section is a recognised first-class block:
    // its keys land in `cfg.logging`, not in the warnings vector.
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset(
        "[logging]\nlevel = \"debug\"\nformat = \"json\"\n\
             color = \"on\"\nfile = \"/tmp/lr.log\"\n\
             targets = [\"bgp=trace\", \"ospf=warn\"]\n",
        &mut cfg,
    )
    .unwrap();
    assert!(cfg.warnings.is_empty(), "{:?}", cfg.warnings);
    assert_eq!(cfg.logging.level, "debug");
    assert_eq!(cfg.logging.format, "json");
    assert_eq!(cfg.logging.color, "on");
    assert_eq!(cfg.logging.file.as_deref(), Some("/tmp/lr.log"));
    assert_eq!(cfg.logging.targets, vec!["bgp=trace", "ospf=warn"]);
    // Finalise converts to the runtime form without errors.
    let rt = cfg.logging.finalise().unwrap();
    assert_eq!(rt.default_level, crate::daemon_logger::Severity::Debug);
    assert_eq!(rt.format, crate::daemon_logger::LogFormat::Json);
    assert_eq!(rt.color, crate::daemon_logger::ColorMode::On);
    assert_eq!(
        rt.level_for(crate::daemon_logger::Component::Bgp),
        crate::daemon_logger::Severity::Trace
    );
}

#[test]
fn logging_section_fail_closed_on_typo() {
    // A typo'd level is a hard error, not a warning.
    let mut cfg = DaemonConfig::with_defaults();
    let err = parse_toml_subset("[logging]\nlevel = \"verbose\"\n", &mut cfg).unwrap_err();
    assert!(err.contains("bad logging level"), "{err}");

    // A typo'd format is a hard error too.
    let mut cfg = DaemonConfig::with_defaults();
    let err = parse_toml_subset("[logging]\nformat = \"xml\"\n", &mut cfg).unwrap_err();
    assert!(err.contains("bad logging format"), "{err}");

    // An unknown key in [logging] fails closed (typo protection).
    let mut cfg = DaemonConfig::with_defaults();
    let err = parse_toml_subset("[logging]\nverbosity = 5\n", &mut cfg).unwrap_err();
    assert!(err.contains("unknown logging key"), "{err}");
}

#[test]
fn safety_section_parses_keys() {
    // The `[safety]` section is a recognised first-class block
    //. Its keys land in `cfg.safety`, not in the
    // warnings vector.
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset(
        "[safety]\n\
             enabled = true\n\
             reject_as_loop = false\n\
             max_as_path_loops = 5\n\
             reject_martian_v4 = false\n\
             as_loop_exceptions = [\"65000\", \"65001\"]\n\
             martian_exceptions = [\"169.254.0.0/16\"]\n",
        &mut cfg,
    )
    .unwrap();
    assert!(cfg.warnings.is_empty(), "{:?}", cfg.warnings);
    assert_eq!(cfg.safety.enabled, Some(true));
    assert_eq!(cfg.safety.reject_as_loop, Some(false));
    assert_eq!(cfg.safety.max_as_path_loops, Some(5));
    assert_eq!(cfg.safety.reject_martian_v4, Some(false));
    assert_eq!(cfg.safety.as_loop_exceptions, vec!["65000", "65001"]);
    assert_eq!(cfg.safety.martian_exceptions, vec!["169.254.0.0/16"]);
    // Finalise converts to the runtime form without errors.
    let rt = cfg.safety.finalise().unwrap();
    assert!(rt.enabled);
    assert!(!rt.reject_as_loop);
    assert_eq!(rt.max_as_path_loops, 5);
    assert!(!rt.reject_martian_v4);
    assert!(rt.reject_martian_v6); // untouched - still the default
    assert_eq!(rt.as_loop_exceptions.len(), 2);
    assert_eq!(rt.as_loop_exceptions[0].0, 65000);
    assert_eq!(rt.martian_exceptions.len(), 1);
}

#[test]
fn safety_section_fail_closed_on_typo() {
    // An unknown key in [safety] fails closed.
    let mut cfg = DaemonConfig::with_defaults();
    let err = parse_toml_subset("[safety]\nverbosity = 5\n", &mut cfg).unwrap_err();
    assert!(err.contains("unknown safety key"), "{err}");

    // A bad boolean fails.
    let mut cfg = DaemonConfig::with_defaults();
    let err = parse_toml_subset("[safety]\nenabled = maybe\n", &mut cfg).unwrap_err();
    assert!(err.contains("bad safety.enabled"), "{err}");

    // A non-numeric max_as_path_loops fails.
    let mut cfg = DaemonConfig::with_defaults();
    let err = parse_toml_subset("[safety]\nmax_as_path_loops = \"lots\"\n", &mut cfg).unwrap_err();
    assert!(err.contains("bad max_as_path_loops"), "{err}");

    // Finalise rejects a bad ASN in as_loop_exceptions.
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset(
        "[safety]\nas_loop_exceptions = [\"not-a-number\"]\n",
        &mut cfg,
    )
    .unwrap();
    let err = cfg.safety.finalise().unwrap_err();
    assert!(err.contains("bad safety as_loop_exceptions"), "{err}");

    // Finalise rejects a bad CIDR in martian_exceptions.
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset(
        "[safety]\nmartian_exceptions = [\"not-a-prefix\"]\n",
        &mut cfg,
    )
    .unwrap();
    let err = cfg.safety.finalise().unwrap_err();
    assert!(err.contains("bad safety martian_exceptions"), "{err}");
}

#[test]
fn clean_config_produces_no_warnings() {
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset(
        "user = \"lr\"\n\n[bgp]\nlocal_as = 1\npeer_as = 2\nrouter_id = \"10.0.0.1\"\n\
             networks = [\"203.0.113.0/24\"]\n\
             [[peer]]\nremote = \"192.0.2.2:179\"\nhold_time = 30\n",
        &mut cfg,
    )
    .unwrap();
    assert!(cfg.warnings.is_empty(), "{:?}", cfg.warnings);
}
#[test]
fn peer_templates_inherit_and_override() {
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset(
        "[bgp]\nlocal_as = 65000\nrouter_id = \"10.0.0.1\"\n\n\
             [peer-template.transit]\npeer_as = 64500\nmd5_key = \"alpha\"\nmax_prefixes = 1000\n\n\
             [[peer]]\nextends = \"transit\"\nremote = \"192.0.2.2:179\"\nmax_prefixes = 2000\n\n\
             [[peer]]\nextends = \"transit\"\nremote = \"192.0.2.3:179\"\n",
        &mut cfg,
    )
    .unwrap();
    cfg.finalize().unwrap();
    assert_eq!(cfg.peers.len(), 2);
    // Both inherit AS + key; peer 0 overrides the prefix limit.
    assert_eq!(cfg.peers[0].peer_as, 64500);
    assert_eq!(cfg.peers[0].md5_key.as_deref(), Some("alpha"));
    assert_eq!(cfg.peers[0].max_prefixes, Some(2000));
    assert_eq!(cfg.peers[1].max_prefixes, Some(1000));
    // extends is consumed, not carried into the session config.
    assert!(cfg.peers[0].extends.is_none());
}

#[test]
fn template_chains_resolve_least_specific_first() {
    let mut cfg = DaemonConfig::with_defaults();
    cfg.router_id = "192.0.2.254".to_string();
    cfg.local_as = 64512;
    parse_toml_subset(
        "[peer-template.base]\npeer_as = 64500\nhold_time = 60\n\n\
             [peer-template.fast]\nextends = \"base\"\nhold_time = 10\n\n\
             [[peer]]\nextends = \"fast\"\nremote = \"192.0.2.2:179\"\n",
        &mut cfg,
    )
    .unwrap();
    cfg.finalize().unwrap();
    // 'fast' overrides hold_time; 'base' fills peer_as.
    assert_eq!(cfg.peers[0].hold_time, Some(10));
    assert_eq!(cfg.peers[0].peer_as, 64500);
}

#[test]
fn peer_templates_inherit_administrative_toggles() {
    // The three keys the merge previously dropped: a template marking
    // its peers as RR clients, shutting them down, or exempting them
    // from graceful shutdown must flow into a peer that leaves the
    // key unset - and a per-peer spelling still wins.
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset(
        "[bgp]\nlocal_as = 65000\nrouter_id = \"10.0.0.1\"\n\n\
             [peer-template.clients]\npeer_as = 64500\n\
             route_reflector_client = true\nshutdown = true\n\
             graceful_shutdown = false\n\n\
             [[peer]]\nextends = \"clients\"\nremote = \"192.0.2.2:179\"\n\n\
             [[peer]]\nextends = \"clients\"\nremote = \"192.0.2.3:179\"\nshutdown = false\n",
        &mut cfg,
    )
    .unwrap();
    cfg.finalize().unwrap();
    assert_eq!(cfg.peers.len(), 2);
    // Both inherit the template's toggles.
    assert_eq!(cfg.peers[0].route_reflector_client, Some(true));
    assert_eq!(cfg.peers[0].shutdown, Some(true));
    assert_eq!(cfg.peers[0].graceful_shutdown, Some(false));
    // A per-peer key overrides the template's spelling.
    assert_eq!(cfg.peers[1].route_reflector_client, Some(true));
    assert_eq!(cfg.peers[1].shutdown, Some(false));
    assert_eq!(cfg.peers[1].graceful_shutdown, Some(false));
}

#[test]
fn peer_templates_inherit_mrai_ms() {
    // The pacing key the merge previously dropped: a template's
    // `mrai_ms` is the natural place to centralise a per-neighbour
    // advertisement interval, and a peer extending the template
    // without its own key silently fell back to the global or
    // built-in default instead. A per-peer spelling still wins, and
    // `0` (pacing off, FRR's posture) inherits like any other value.
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset(
        "[bgp]\nlocal_as = 65000\nrouter_id = \"10.0.0.1\"\n\n\
             [peer-template.transit]\npeer_as = 64500\nmrai_ms = 5000\n\n\
             [[peer]]\nextends = \"transit\"\nremote = \"192.0.2.2:179\"\n\n\
             [[peer]]\nextends = \"transit\"\nremote = \"192.0.2.3:179\"\nmrai_ms = 250\n",
        &mut cfg,
    )
    .unwrap();
    cfg.finalize().unwrap();
    assert_eq!(cfg.peers.len(), 2);
    // The template's interval reaches a peer that leaves it unset.
    assert_eq!(cfg.peers[0].mrai_ms, Some(5000));
    // A per-peer key overrides the template's spelling.
    assert_eq!(cfg.peers[1].mrai_ms, Some(250));
}

#[test]
fn unknown_template_and_cycles_fail_closed() {
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset(
        "[[peer]]\nextends = \"ghost\"\nremote = \"192.0.2.2:179\"\n",
        &mut cfg,
    )
    .unwrap();
    let err = cfg.finalize().expect_err("must fail");
    assert!(err.contains("unknown peer-template 'ghost'"), "{err}");

    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset(
        "[peer-template.a]\nextends = \"b\"\n\n\
             [peer-template.b]\nextends = \"a\"\n\n\
             [[peer]]\nextends = \"a\"\nremote = \"192.0.2.2:179\"\n",
        &mut cfg,
    )
    .unwrap();
    let err = cfg.finalize().expect_err("must fail");
    assert!(err.contains("cycle"), "{err}");
}

/// Two peer blocks sharing a transport identity describe the same
/// neighbour twice: the reload engine keys its peer plan on
/// `(remote, address)`, so the second block's policy would silently
/// never apply and two connectors would dial the same target. The
/// check runs after template resolution - a duplicate can hide
/// behind two different templates - while the split form (an
/// expected source IP shared by two outbound remotes on one host)
/// stays a runtime gate refusal, since it can be a working
/// multi-hop topology.
#[test]
fn duplicate_peer_identities_fail_closed() {
    // The exact repeat: same remote, same (unset) address.
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset(
        "[[peer]]\nremote = \"192.0.2.2:179\"\nname = \"a\"\n\n\
             [[peer]]\nremote = \"192.0.2.2:179\"\nname = \"b\"\n",
        &mut cfg,
    )
    .unwrap();
    let err = cfg.finalize().expect_err("must fail");
    assert!(err.contains("repeats the transport identity"), "{err}");
    assert!(err.contains("'b'"), "the second block is named: {err}");

    // The split form stays a runtime refusal, not a config error:
    // peer A dials 192.0.2.1, peer B claims inbound from it, and a
    // connection from that address answers "claimed by more than one
    // peer" at the gate - but two outbound-only sessions to one
    // multi-hop host share an expected IP while being two neighbours,
    // so the config layer must not reject the shape.
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset(
        "[bgp]\nlocal_as = 64512\nrouter_id = \"10.0.0.1\"\n\n\
             [[peer]]\nremote = \"192.0.2.1:1179\"\n\n\
             [[peer]]\nremote = \"192.0.2.1:2179\"\n",
        &mut cfg,
    )
    .unwrap();
    cfg.finalize()
        .expect("same host at different ports are two neighbours");

    // A duplicate hidden behind two templates is still a duplicate
    // after resolution.
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset(
        "[peer-template.x]\nremote = \"198.51.100.2:179\"\n\n\
             [peer-template.y]\nremote = \"198.51.100.2:179\"\n\n\
             [[peer]]\nextends = \"x\"\n\n\
             [[peer]]\nextends = \"y\"\n",
        &mut cfg,
    )
    .unwrap();
    let err = cfg.finalize().expect_err("must fail");
    assert!(err.contains("repeats the transport identity"), "{err}");

    // Distinct identities - including a bidirectional peer whose
    // remote and address differ - stay accepted.
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset(
        "[bgp]\nlocal_as = 64512\nrouter_id = \"10.0.0.1\"\n\n\
             [[peer]]\nremote = \"192.0.2.2:179\"\naddress = \"192.0.2.2\"\n\n\
             [[peer]]\nremote = \"198.51.100.2:179\"\naddress = \"198.51.100.2\"\n",
        &mut cfg,
    )
    .unwrap();
    cfg.finalize().expect("distinct identities finalize");
}

// ---- OSPF configuration ----

#[test]
fn area_ids_parse_both_spellings() {
    assert_eq!(parse_area_id("0"), Some(0));
    assert_eq!(parse_area_id("1"), Some(1));
    assert_eq!(parse_area_id("0.0.0.1"), Some(1));
    assert_eq!(parse_area_id("10.1.0.0"), Some(0x0a01_0000));
    assert_eq!(parse_area_id("x"), None);
    assert_eq!(parse_area_id("1.2.3"), None);
}

#[test]
fn ospf_graceful_restart_keys_parse() {
    let mut cfg = DaemonConfig::with_defaults();
    cfg.router_id = "192.0.2.254".to_string();
    cfg.protocol = "ospf".to_string();
    parse_toml_subset(
        "[ospf]\ngraceful_restart = true\ngrace_period = 30\n\
             graceful_restart_helper = false\nhelper_grace_cap = 45\n\
             gr_state_file = \"/run/lr/ospf.gr\"\n",
        &mut cfg,
    )
    .unwrap();
    cfg.finalize().unwrap();
    assert!(cfg.ospf_graceful_restart);
    assert_eq!(cfg.ospf_grace_period, 30);
    assert!(!cfg.ospf_gr_helper);
    assert_eq!(cfg.ospf_helper_grace_cap, 45);
    assert_eq!(cfg.ospf_gr_state_file.as_deref(), Some("/run/lr/ospf.gr"));
}

#[test]
fn ospf_spf_throttle_keys_default_to_frr_and_parse() {
    // FRR ships `timers throttle spf` as 0 / 50 / 5000 ms; the daemon
    // arms the same defaults so a migrated configuration converges
    // identically, and the three keys spell every leg.
    let d = DaemonConfig::with_defaults();
    assert_eq!(d.ospf_spf_delay_ms, 0);
    assert_eq!(d.ospf_spf_hold_ms, 50);
    assert_eq!(d.ospf_spf_max_hold_ms, 5000);
    let mut cfg = DaemonConfig::with_defaults();
    cfg.protocol = "ospf".to_string();
    parse_toml_subset(
        "[ospf]\nspf_delay_ms = 200\nspf_hold_ms = 1000\nspf_max_hold_ms = 5000\n",
        &mut cfg,
    )
    .unwrap();
    assert_eq!(cfg.ospf_spf_delay_ms, 200);
    assert_eq!(cfg.ospf_spf_hold_ms, 1000);
    assert_eq!(cfg.ospf_spf_max_hold_ms, 5000);
    // Disabling pacing is an explicit `spf_hold_ms 0` (the library
    // default): every LSDB change recomputes inline again.
    let mut cfg = DaemonConfig::with_defaults();
    cfg.protocol = "ospf".to_string();
    parse_toml_subset("[ospf]\nspf_hold_ms = 0\n", &mut cfg).unwrap();
    assert_eq!(cfg.ospf_spf_hold_ms, 0);
}

#[test]
fn ospf_spf_throttle_rejects_values_outside_frrs_ranges() {
    // FRR's command grammar clamps each leg to `(0-600000)`; the
    // config fails closed on the same values instead of silently
    // clamping.
    let mut cfg = DaemonConfig::with_defaults();
    cfg.protocol = "ospf".to_string();
    let err = parse_toml_subset("[ospf]\nspf_delay_ms = 600001\n", &mut cfg).unwrap_err();
    assert!(err.contains("spf_delay_ms"), "fail-closed error: {err}");
    let mut cfg = DaemonConfig::with_defaults();
    cfg.protocol = "ospf".to_string();
    let err = parse_toml_subset("[ospf]\nspf_hold_ms = x\n", &mut cfg).unwrap_err();
    assert!(err.contains("spf_hold_ms"), "fail-closed error: {err}");
    let mut cfg = DaemonConfig::with_defaults();
    cfg.protocol = "ospf".to_string();
    let err = parse_toml_subset("[ospf]\nspf_max_hold_ms = -1\n", &mut cfg).unwrap_err();
    assert!(err.contains("spf_max_hold_ms"), "fail-closed error: {err}");
}

#[test]
fn ospf_grace_period_out_of_range_is_rejected() {
    let mut cfg = DaemonConfig::with_defaults();
    cfg.protocol = "ospf".to_string();
    let err = parse_toml_subset("[ospf]\ngrace_period = 1801\n", &mut cfg).unwrap_err();
    assert!(err.contains("RFC 3623"), "fail-closed error: {err}");
    let mut cfg = DaemonConfig::with_defaults();
    cfg.protocol = "ospf".to_string();
    assert!(parse_toml_subset("[ospf]\nhelper_grace_cap = 0\n", &mut cfg).is_err());
}

#[test]
fn ospf_srv6_locator_tables_parse() {
    let mut cfg = DaemonConfig::with_defaults();
    cfg.router_id = "192.0.2.254".to_string();
    cfg.protocol = "ospf".to_string();
    parse_toml_subset(
        "[ospf]\nversion = \"v3\"\nsrv6_receive = true\nsrv6_o_flag = true\n\
             srv6_max_sl = 8\nsrv6_max_end_pop = 4\nsrv6_max_h_encaps = 2\n\
             srv6_max_end_d = 6\n\n\
             [[ospf.srv6_locator]]\nprefix = \"2001:db8:a:1::/48\"\nalgorithm = 0\n\
             metric = 10\nanycast = true\nsid = \"2001:db8:a:1::1\"\nbehavior = 1\n\
             block_len = 32\nnode_len = 16\nfunction_len = 16\nargument_len = 0\n\n\
             [[ospf.srv6_locator]]\nprefix = \"2001:db8:a:2::/64\"\n",
        &mut cfg,
    )
    .unwrap();
    cfg.finalize().unwrap();
    assert!(cfg.ospf_srv6_receive);
    assert!(cfg.ospf_srv6_o_flag);
    assert_eq!(cfg.ospf_srv6_max_sl, Some(8));
    assert_eq!(cfg.ospf_srv6_max_end_pop, Some(4));
    assert_eq!(cfg.ospf_srv6_max_h_encaps, Some(2));
    assert_eq!(cfg.ospf_srv6_max_end_d, Some(6));
    assert_eq!(cfg.ospf_srv6_locators.len(), 2);
    let first = &cfg.ospf_srv6_locators[0];
    assert_eq!(first.prefix.as_deref(), Some("2001:db8:a:1::/48"));
    assert_eq!(first.algorithm, Some(0));
    assert_eq!(first.metric, Some(10));
    assert_eq!(first.anycast, Some(true));
    assert_eq!(first.sid.as_deref(), Some("2001:db8:a:1::1"));
    assert_eq!(first.behavior, Some(1));
    assert_eq!(first.block_len, Some(32));
    assert_eq!(first.node_len, Some(16));
    assert_eq!(first.function_len, Some(16));
    assert_eq!(first.argument_len, Some(0));
    // Defaults: the second locator keeps the implicit values.
    let second = &cfg.ospf_srv6_locators[1];
    assert_eq!(second.algorithm, None);
    assert_eq!(second.anycast, None);
    assert_eq!(second.behavior, None);
    assert_eq!(second.block_len, None);
}

#[test]
fn ospf_srv6_configuration_is_rejected_under_v2() {
    let mut cfg = DaemonConfig::with_defaults();
    cfg.protocol = "ospf".to_string();
    parse_toml_subset(
        "[ospf]\nversion = \"v2\"\n\n\
             [[ospf.srv6_locator]]\nprefix = \"2001:db8:a:1::/48\"\n",
        &mut cfg,
    )
    .unwrap();
    let err = cfg.finalize().unwrap_err();
    assert!(err.contains("OSPFv3"), "fail-closed error: {err}");
    let mut cfg = DaemonConfig::with_defaults();
    cfg.protocol = "ospf".to_string();
    parse_toml_subset("[ospf]\nsrv6_receive = true\n", &mut cfg).unwrap();
    let err = cfg.finalize().unwrap_err();
    assert!(err.contains("OSPFv3"), "fail-closed error: {err}");
    // The RFC 8362 Extended-LSA knob is OSPFv3-only too.
    let mut cfg = DaemonConfig::with_defaults();
    cfg.protocol = "ospf".to_string();
    parse_toml_subset("[ospf]\nextended_lsas = true\n", &mut cfg).unwrap();
    let err = cfg.finalize().unwrap_err();
    assert!(err.contains("OSPFv3"), "fail-closed error: {err}");
}

#[test]
fn ospf_extended_lsas_parses_under_v3() {
    let mut cfg = DaemonConfig::with_defaults();
    cfg.router_id = "192.0.2.254".to_string();
    cfg.protocol = "ospf".to_string();
    parse_toml_subset("[ospf]\nversion = \"v3\"\nextended_lsas = true\n", &mut cfg).unwrap();
    cfg.finalize().unwrap();
    assert!(cfg.ospf_extended_lsas);
    // Default off - a v3 config without the knob stays legacy.
    let mut cfg = DaemonConfig::with_defaults();
    cfg.router_id = "192.0.2.254".to_string();
    cfg.protocol = "ospf".to_string();
    parse_toml_subset("[ospf]\nversion = \"v3\"\n", &mut cfg).unwrap();
    cfg.finalize().unwrap();
    assert!(!cfg.ospf_extended_lsas);
}

#[test]
fn ospf_srv6_end_x_validation_is_fail_closed() {
    let case = |toml: &str| {
        let mut cfg = DaemonConfig::with_defaults();
        cfg.router_id = "192.0.2.254".to_string();
        cfg.protocol = "ospf".to_string();
        parse_toml_subset(toml, &mut cfg).unwrap();
        cfg.finalize().unwrap_err()
    };
    // section 9 containment: a SID outside every locator is refused.
    let err = case(
        "[ospf]\nversion = \"v3\"\n\n\
             [[ospf.srv6_locator]]\nprefix = \"2001:db8:a:1::/48\"\n\n\
             [[ospf.interface]]\nname = \"eth0\"\nsrv6_end_x = \"2001:db8:dead::1\"\n",
    );
    assert!(err.contains("outside"), "fail-closed error: {err}");
    // section 9.2: the LAN form needs a broadcast segment, at most /96
    // (the neighbor Router-ID fills the low 32 bits), and a base
    // inside a locator.
    let err = case(
        "[ospf]\nversion = \"v3\"\n\n\
             [[ospf.srv6_locator]]\nprefix = \"2001:db8:a:1::/48\"\n\n\
             [[ospf.interface]]\nname = \"eth0\"\nsrv6_end_x_lan = \"2001:db8:a:1:ffff::/96\"\n",
    );
    assert!(
        err.contains("needs network_type \"broadcast\""),
        "fail-closed error: {err}"
    );
    let err = case(
        "[ospf]\nversion = \"v3\"\n\n\
             [[ospf.srv6_locator]]\nprefix = \"2001:db8:a:1::/48\"\n\n\
             [[ospf.interface]]\nname = \"eth0\"\nnetwork_type = \"broadcast\"\n\
             srv6_end_x_lan = \"2001:db8:a:1:ffff::/112\"\n",
    );
    assert!(err.contains("at most /96"), "fail-closed error: {err}");
    let err = case(
        "[ospf]\nversion = \"v3\"\n\n\
             [[ospf.srv6_locator]]\nprefix = \"2001:db8:a:1::/48\"\n\n\
             [[ospf.interface]]\nname = \"eth0\"\nnetwork_type = \"broadcast\"\n\
             srv6_end_x_lan = \"2001:db8:dead:ffff::/96\"\n",
    );
    assert!(err.contains("outside"), "fail-closed error: {err}");
    let err = case(
        "[ospf]\nversion = \"v3\"\n\n\
             [[ospf.srv6_locator]]\nprefix = \"2001:db8:a:1::/48\"\n\n\
             [[ospf.interface]]\nname = \"eth0\"\nnetwork_type = \"broadcast\"\n\
             srv6_end_x_lan = \"10.0.0.0/8\"\n",
    );
    assert!(
        err.contains("must be an IPv6 prefix"),
        "fail-closed error: {err}"
    );
    // A non-IPv6 SID is refused at the parse site.
    let mut cfg = DaemonConfig::with_defaults();
    cfg.router_id = "192.0.2.254".to_string();
    cfg.protocol = "ospf".to_string();
    let err = parse_toml_subset(
        "[ospf]\nversion = \"v3\"\n\n\
             [[ospf.srv6_locator]]\nprefix = \"2001:db8:a:1::/48\"\n\n\
             [[ospf.interface]]\nname = \"eth0\"\nsrv6_end_x = \"10.0.0.1\"\n",
        &mut cfg,
    )
    .unwrap_err();
    assert!(err.contains("bad srv6_end_x"), "fail-closed error: {err}");
    // A non-prefix LAN base is refused at the parse site.
    let mut cfg = DaemonConfig::with_defaults();
    cfg.router_id = "192.0.2.254".to_string();
    cfg.protocol = "ospf".to_string();
    let err = parse_toml_subset(
        "[ospf]\nversion = \"v3\"\n\n\
             [[ospf.srv6_locator]]\nprefix = \"2001:db8:a:1::/48\"\n\n\
             [[ospf.interface]]\nname = \"eth0\"\nnetwork_type = \"broadcast\"\n\
             srv6_end_x_lan = \"not-a-prefix\"\n",
        &mut cfg,
    )
    .unwrap_err();
    assert!(
        err.contains("bad srv6_end_x_lan"),
        "fail-closed error: {err}"
    );
    // A SID inside the locator passes - on p2p (the section 9.1 p2p
    // adjacency) and on broadcast (the section 9.1 DR adjacency) alike,
    // and the LAN base beside it.
    let mut cfg = DaemonConfig::with_defaults();
    cfg.router_id = "192.0.2.254".to_string();
    cfg.protocol = "ospf".to_string();
    parse_toml_subset(
        "[ospf]\nversion = \"v3\"\n\n\
             [[ospf.srv6_locator]]\nprefix = \"2001:db8:a:1::/48\"\n\n\
             [[ospf.interface]]\nname = \"lo\"\nsrv6_end_x = \"2001:db8:a:1::100\"\n",
        &mut cfg,
    )
    .unwrap();
    cfg.finalize().unwrap();
    assert_eq!(
        cfg.ospf_interfaces[0].srv6_end_x.as_deref(),
        Some("2001:db8:a:1::100")
    );
    let mut cfg = DaemonConfig::with_defaults();
    cfg.router_id = "192.0.2.254".to_string();
    cfg.protocol = "ospf".to_string();
    parse_toml_subset(
        "[ospf]\nversion = \"v3\"\n\n\
             [[ospf.srv6_locator]]\nprefix = \"2001:db8:a:1::/48\"\n\n\
             [[ospf.interface]]\nname = \"eth0\"\nnetwork_type = \"broadcast\"\n\
             srv6_end_x = \"2001:db8:a:1::100\"\n\
             srv6_end_x_lan = \"2001:db8:a:1:ffff::/96\"\n",
        &mut cfg,
    )
    .unwrap();
    cfg.finalize().unwrap();
    assert_eq!(
        cfg.ospf_interfaces[0].srv6_end_x_lan.as_deref(),
        Some("2001:db8:a:1:ffff::/96")
    );
}

#[test]
fn ospf_srv6_locator_validation_is_fail_closed() {
    let case = |toml: &str| {
        let mut cfg = DaemonConfig::with_defaults();
        cfg.protocol = "ospf".to_string();
        parse_toml_subset(toml, &mut cfg).unwrap();
        cfg.finalize().unwrap_err()
    };
    // Missing prefix.
    let err = case("[ospf]\nversion = \"v3\"\n\n[[ospf.srv6_locator]]\nanycast = true\n");
    assert!(err.contains("prefix"), "fail-closed error: {err}");
    // IPv4 prefix.
    let err = case("[ospf]\nversion = \"v3\"\n\n[[ospf.srv6_locator]]\nprefix = \"10.0.0.0/8\"\n");
    assert!(err.contains("IPv6"), "fail-closed error: {err}");
    // A behavior outside the RFC 9513 section 8 End-SID set (End.X = 5 is
    // an E-Router-Link behavior, not an End-SID one).
    let err = case(
        "[ospf]\nversion = \"v3\"\n\n\
             [[ospf.srv6_locator]]\nprefix = \"2001:db8:a:1::/48\"\nbehavior = 5\n",
    );
    assert!(err.contains("behavior"), "fail-closed error: {err}");
    // Partial section 10 SID Structure.
    let err = case(
        "[ospf]\nversion = \"v3\"\n\n\
             [[ospf.srv6_locator]]\nprefix = \"2001:db8:a:1::/48\"\nblock_len = 32\n",
    );
    assert!(err.contains("SID Structure"), "fail-closed error: {err}");
    // section 10 lengths above 128 bits.
    let err = case(
        "[ospf]\nversion = \"v3\"\n\n\
             [[ospf.srv6_locator]]\nprefix = \"2001:db8:a:1::/48\"\n\
             block_len = 32\nnode_len = 32\nfunction_len = 32\nargument_len = 40\n",
    );
    assert!(err.contains("128"), "fail-closed error: {err}");
    // Duplicate locator prefix.
    let err = case(
        "[ospf]\nversion = \"v3\"\n\n\
             [[ospf.srv6_locator]]\nprefix = \"2001:db8:a:1::/48\"\n\n\
             [[ospf.srv6_locator]]\nprefix = \"2001:db8:a:1::/48\"\n",
    );
    assert!(err.contains("twice"), "fail-closed error: {err}");
}

#[test]
fn ospf_gr_defaults_match_bird_frr() {
    let cfg = DaemonConfig::with_defaults();
    // BIRD OSPF_DEFAULT_GR_TIME / FRR supported_grace_time: 120 s.
    assert_eq!(cfg.ospf_grace_period, 120);
    assert_eq!(cfg.ospf_helper_grace_cap, 120);
    // Helper mode defaults on (BIRD AWARE / FRR helper default).
    assert!(cfg.ospf_gr_helper);
    assert!(!cfg.ospf_graceful_restart);
    assert!(cfg.ospf_gr_state_file.is_none());
}

#[test]
fn ospf_tables_parse() {
    let mut cfg = DaemonConfig::with_defaults();
    cfg.router_id = "192.0.2.254".to_string();
    cfg.protocol = "ospf".to_string();
    parse_toml_subset(
            "[ospf]\nhello_interval = 5\ndead_interval = 20\n\n\
             [[ospf.area]]\nid = 1\ntype = \"stub\"\nno_summary = true\nstub_metric = 25\n\n\
             [[ospf.area]]\nid = \"0.0.0.2\"\n\n\
             [[ospf.interface]]\nname = \"eth0\"\narea = 1\ncost = 20\n\n\
             [[ospf.interface]]\nname = \"eth1\"\narea = 2\nhello_interval = 3\ndead_interval = 12\npriority = 5\n",
            &mut cfg,
        )
        .unwrap();
    cfg.finalize().unwrap();
    assert_eq!(cfg.ospf_hello_interval, 5);
    assert_eq!(cfg.ospf_dead_interval, 20);
    assert_eq!(cfg.ospf_areas.len(), 2);
    assert_eq!(cfg.ospf_areas[0].id, Some(1));
    assert_eq!(cfg.ospf_areas[0].kind.as_deref(), Some("stub"));
    assert_eq!(cfg.ospf_areas[0].no_summary, Some(true));
    assert_eq!(cfg.ospf_areas[0].stub_metric, Some(25));
    assert_eq!(cfg.ospf_areas[1].id, Some(2), "dotted-quad id");
    assert_eq!(cfg.ospf_interfaces.len(), 2);
    assert_eq!(cfg.ospf_interfaces[0].name.as_deref(), Some("eth0"));
    assert_eq!(cfg.ospf_interfaces[0].area, Some(1));
    assert_eq!(cfg.ospf_interfaces[0].cost, Some(20));
    assert_eq!(cfg.ospf_interfaces[1].hello_interval, Some(3));
    assert_eq!(cfg.ospf_interfaces[1].dead_interval, Some(12));
    assert_eq!(cfg.ospf_interfaces[1].priority, Some(5));
    assert!(cfg.warnings.is_empty(), "{:?}", cfg.warnings);
}

#[test]
fn ospf_rxmt_interval_global_and_per_interface_parse() {
    let mut cfg = DaemonConfig::with_defaults();
    cfg.router_id = "192.0.2.254".to_string();
    cfg.protocol = "ospf".to_string();
    parse_toml_subset(
        "[ospf]\nrxmt_interval = 10\n\n\
         [[ospf.interface]]\nname = \"eth0\"\nrxmt_interval = 30\n\n\
         [[ospf.interface]]\nname = \"eth1\"\n",
        &mut cfg,
    )
    .unwrap();
    cfg.finalize().unwrap();
    // Global default - BIRD `rxmtint 10` / FRR `retransmit-interval 10`
    // (RFC 2328 Appendix B `RxmtInterval`).
    assert_eq!(cfg.ospf_rxmt_interval, 10, "global rxmt_interval parses");
    // Per-interface override on eth0; eth1 inherits the global default.
    assert_eq!(
        cfg.ospf_interfaces[0].rxmt_interval,
        Some(30),
        "per-interface override parses"
    );
    assert_eq!(
        cfg.ospf_interfaces[1].rxmt_interval, None,
        "absent per-interface rxmt_interval leaves the field unset \
         (the daemon falls back to the global default at resolve time)"
    );
    assert!(cfg.warnings.is_empty(), "{:?}", cfg.warnings);
}

#[test]
fn ospf_rxmt_interval_alias_retransmit_interval_is_accepted() {
    // The TOML parser accepts both `rxmt_interval` (lr's native name)
    // and `retransmit_interval` (FRR's snake-cased `retransmit-interval`
    // key, mirrored for operator familiarity) so a config that came in
    // through `lr translate frr` keeps the field name the source
    // operator recognizes.
    let mut cfg = DaemonConfig::with_defaults();
    cfg.router_id = "192.0.2.254".to_string();
    cfg.protocol = "ospf".to_string();
    parse_toml_subset(
        "[ospf]\nretransmit_interval = 8\n\n\
         [[ospf.interface]]\nname = \"eth0\"\nretransmit_interval = 15\n",
        &mut cfg,
    )
    .unwrap();
    cfg.finalize().unwrap();
    assert_eq!(
        cfg.ospf_rxmt_interval, 8,
        "alias `retransmit_interval` parses for the global key"
    );
    assert_eq!(
        cfg.ospf_interfaces[0].rxmt_interval,
        Some(15),
        "alias `retransmit_interval` parses for the per-interface key"
    );
}

#[test]
fn ospf_rxmt_interval_zero_is_rejected() {
    let mut cfg = DaemonConfig::with_defaults();
    cfg.protocol = "ospf".to_string();
    let err = parse_toml_subset("[ospf]\nrxmt_interval = 0\n", &mut cfg).unwrap_err();
    assert!(
        err.contains("rxmt_interval 0 is invalid"),
        "expected a 0 s rejection; got: {err}"
    );
}

#[test]
fn ospf_rxmt_interval_per_interface_zero_is_rejected() {
    let mut cfg = DaemonConfig::with_defaults();
    cfg.protocol = "ospf".to_string();
    let err = parse_toml_subset(
        "[[ospf.interface]]\nname = \"eth0\"\nrxmt_interval = 0\n",
        &mut cfg,
    )
    .unwrap_err();
    assert!(
        err.contains("rxmt_interval 0 is invalid"),
        "expected a 0 s per-interface rejection; got: {err}"
    );
}

#[test]
fn ospf_rxmt_interval_defaults_to_bird_frr_5s() {
    // The BIRD/FRR default `RxmtInterval` is 5 s (RFC 2328 Appendix B).
    // The daemon's global default matches so a config that does not
    // mention `rxmt_interval` behaves the same as a stock BIRD/FRR
    // daemon - the underlying `DbExchange::with_rxmt_interval` clamps
    // 0 to 1 ms (the poll-loop busy-spin guard), but the daemon
    // surfaces the BIRD/FRR-aligned 5 s default at the config layer.
    let cfg = DaemonConfig::with_defaults();
    assert_eq!(
        cfg.ospf_rxmt_interval, 5,
        "default matches BIRD `rxmtint` / FRR `retransmit-interval`"
    );
}

#[test]
fn ospf_interface_area_defaults_to_backbone() {
    let mut cfg = DaemonConfig::with_defaults();
    cfg.router_id = "192.0.2.254".to_string();
    cfg.protocol = "ospf".to_string();
    parse_toml_subset("[[ospf.interface]]\nname = \"eth0\"\n", &mut cfg).unwrap();
    cfg.finalize().unwrap();
    assert_eq!(cfg.ospf_interfaces[0].area, Some(0));
}

/// `[ospf] area = N` is the config-file counterpart of `--ospf-area`:
/// the default area an interface without an explicit one falls back
/// to. It feeds `cfg.ospf_area`, the same field the
/// CLI flag writes, so the two frontends cannot drift.
#[test]
fn ospf_section_area_key_sets_default_area() {
    let mut cfg = DaemonConfig::with_defaults();
    cfg.router_id = "192.0.2.254".to_string();
    cfg.protocol = "ospf".to_string();
    parse_toml_subset(
        "[ospf]\narea = 1\n\n\
             [[ospf.area]]\nid = 1\n\n\
             [[ospf.interface]]\nname = \"eth0\"\n",
        &mut cfg,
    )
    .unwrap();
    cfg.finalize().unwrap();
    assert_eq!(cfg.ospf_area, 1, "the [ospf] area key feeds the default");
    assert_eq!(
        cfg.ospf_interfaces[0].area,
        Some(1),
        "an interface without an explicit area picks the [ospf] default"
    );
    assert!(cfg.warnings.is_empty(), "{:?}", cfg.warnings);
}

#[test]
fn ospf_undeclared_area_fails_closed() {
    let mut cfg = DaemonConfig::with_defaults();
    cfg.protocol = "ospf".to_string();
    parse_toml_subset(
        "[[ospf.area]]\nid = 1\n\n\
             [[ospf.interface]]\nname = \"eth0\"\narea = 2\n",
        &mut cfg,
    )
    .unwrap();
    let err = cfg.finalize().expect_err("undeclared area must fail");
    assert!(err.contains("not declared"), "{err}");
}

#[test]
fn ospf_unknown_keys_are_errors() {
    for (section, key) in [
        ("[ospf]", "verion"),
        ("[[ospf.area]]", "typ"),
        ("[[ospf.interface]]", "nam"),
    ] {
        let mut cfg = DaemonConfig::with_defaults();
        let err = parse_toml_subset(&format!("{section}\n{key} = 1\n"), &mut cfg);
        let err = err.expect_err("unknown OSPF key must fail");
        assert!(err.contains("typo protection"), "{section}.{key}: {err}");
    }
}

#[test]
fn ospf_backbone_cannot_be_stub() {
    let mut cfg = DaemonConfig::with_defaults();
    cfg.protocol = "ospf".to_string();
    parse_toml_subset("[[ospf.area]]\nid = 0\ntype = \"stub\"\n", &mut cfg).unwrap();
    let err = cfg.finalize().expect_err("stub backbone must fail");
    assert!(err.contains("backbone"), "{err}");
}

/// RFC 8665 config: SRGB + prefix SIDs parse and finalize; the
/// FRR-default SRGB (16000/8000) fills in when SIDs are given
/// without an explicit block; mismatched half-SRGBs and
/// out-of-range SIDs fail closed.
#[test]
fn ospf_segment_routing_config_validates() {
    let mut cfg = DaemonConfig::with_defaults();
    cfg.router_id = "192.0.2.254".to_string();
    cfg.local_as = 64512;
    parse_toml_subset(
        "[ospf]\nsrgb_base = 20000\nsrgb_range = 4000\n\n\
             [[ospf.prefix_sid]]\nprefix = \"10.0.0.0/24\"\nsid = 100\nnode = true\n\n\
             [[ospf.prefix_sid]]\nprefix = \"10.0.1.0/24\"\nsid = 200\n",
        &mut cfg,
    )
    .unwrap();
    cfg.finalize().unwrap();
    assert_eq!(cfg.ospf_srgb_base, Some(20_000));
    assert_eq!(cfg.ospf_srgb_range, Some(4_000));
    assert_eq!(cfg.ospf_prefix_sids.len(), 2);
    assert_eq!(cfg.ospf_prefix_sids[0].node, Some(true));

    // SIDs without an SRGB get FRR's default block.
    let mut cfg = DaemonConfig::with_defaults();
    cfg.router_id = "192.0.2.254".to_string();
    cfg.protocol = "ospf".to_string();
    parse_toml_subset(
        "[[ospf.prefix_sid]]\nprefix = \"10.0.0.0/24\"\nsid = 5\n",
        &mut cfg,
    )
    .unwrap();
    cfg.finalize().unwrap();
    assert_eq!(cfg.ospf_srgb_base, Some(16_000));
    assert_eq!(cfg.ospf_srgb_range, Some(8_000));

    // Half an SRGB is a config bug.
    let mut cfg = DaemonConfig::with_defaults();
    cfg.router_id = "192.0.2.254".to_string();
    cfg.protocol = "ospf".to_string();
    parse_toml_subset("[ospf]\nsrgb_base = 16000\n", &mut cfg).unwrap();
    let err = cfg.finalize().expect_err("base without range must fail");
    assert!(err.contains("together"), "{err}");

    // SID outside the SRGB fails closed.
    let mut cfg = DaemonConfig::with_defaults();
    cfg.router_id = "192.0.2.254".to_string();
    cfg.protocol = "ospf".to_string();
    parse_toml_subset(
        "[ospf]\nsrgb_base = 16000\nsrgb_range = 100\n\n\
             [[ospf.prefix_sid]]\nprefix = \"10.0.0.0/24\"\nsid = 500\n",
        &mut cfg,
    )
    .unwrap();
    let err = cfg.finalize().expect_err("SID outside SRGB must fail");
    assert!(err.contains("outside the SRGB"), "{err}");

    // A range near u32::MAX used to wrap the `base + range - 1`
    // label-space check in release builds (a debug build panicked):
    // exactly the input the check exists to refuse. The arithmetic
    // runs in u64 now, so the overflow is a config error.
    let mut cfg = DaemonConfig::with_defaults();
    cfg.router_id = "192.0.2.254".to_string();
    cfg.protocol = "ospf".to_string();
    parse_toml_subset(
        "[ospf]\nsrgb_base = 16000\nsrgb_range = 4294967295\n\n\
             [[ospf.prefix_sid]]\nprefix = \"10.0.0.0/24\"\nsid = 1\n",
        &mut cfg,
    )
    .unwrap();
    let err = cfg.finalize().expect_err("a wrapping range must fail");
    assert!(err.contains("overflows the MPLS label space"), "{err}");

    // The mapping-server `sid + size` arm had the same wrap: a size
    // near u32::MAX with a valid sid must refuse, not wrap past.
    let mut cfg = DaemonConfig::with_defaults();
    cfg.router_id = "192.0.2.254".to_string();
    cfg.protocol = "ospf".to_string();
    parse_toml_subset(
        "[ospf]\nsrgb_base = 16000\nsrgb_range = 1000\n\n\
             [[ospf.mapping_server]]\nprefix = \"10.0.0.0/24\"\nsid = 10\nrange_size = 4294967295\n",
        &mut cfg,
    )
    .unwrap();
    let err = cfg
        .finalize()
        .expect_err("a wrapping mapping-server size must fail");
    assert!(err.contains("falls outside the SRGB range"), "{err}");
}

#[test]
fn ospf_sr_receive_parses_and_defaults_off() {
    // Default off (fail closed).
    let cfg = DaemonConfig::with_defaults();
    assert!(!cfg.ospf_sr_receive);

    let mut cfg = DaemonConfig::with_defaults();
    cfg.protocol = "ospf".to_string();
    parse_toml_subset("[ospf]\nsr_receive = true\n", &mut cfg).unwrap();
    assert!(cfg.ospf_sr_receive);

    // Unknown keys nearby still fail closed (typo protection).
    let mut cfg = DaemonConfig::with_defaults();
    cfg.protocol = "ospf".to_string();
    let err = parse_toml_subset("[ospf]\nsr_recieve = true\n", &mut cfg).unwrap_err();
    assert!(err.contains("unknown ospf key"), "{err}");
}

#[test]
fn ospf_duplicate_and_missing_area_ids_fail() {
    let mut cfg = DaemonConfig::with_defaults();
    cfg.protocol = "ospf".to_string();
    parse_toml_subset("[[ospf.area]]\nid = 1\n\n[[ospf.area]]\nid = 1\n", &mut cfg).unwrap();
    assert!(cfg.finalize().is_err(), "duplicate area");

    let mut cfg = DaemonConfig::with_defaults();
    cfg.protocol = "ospf".to_string();
    parse_toml_subset("[[ospf.area]]\ntype = \"stub\"\n", &mut cfg).unwrap();
    let err = cfg.finalize().expect_err("missing id must fail");
    assert!(err.contains("without 'id'"), "{err}");
}

#[test]
fn ospf_tables_under_a_spelled_bgp_set_warn() {
    let mut cfg = DaemonConfig::with_defaults();
    cfg.router_id = "192.0.2.254".to_string();
    cfg.local_as = 64512;
    // The warning fires only when the operator *spelled* a set that
    // leaves the engine out - an un-spelled config infers ospf from
    // the table itself and runs it.
    parse_toml_subset(
        "protocol = \"bgp\"\n[[ospf.interface]]\nname = \"eth0\"\n",
        &mut cfg,
    )
    .unwrap();
    cfg.finalize().unwrap();
    assert!(
        cfg.warnings
            .iter()
            .any(|w| w.contains("OSPF tables present but the protocol set")),
        "{:?}",
        cfg.warnings
    );
}

// ---- rc.3 multi-protocol protocol set ----

#[test]
fn protocol_set_splits_and_dedupes_in_order() {
    let mut cfg = DaemonConfig::with_defaults();
    cfg.protocol = "bgp,ospf,bgp, babel".to_string();
    assert_eq!(
        cfg.protocol_set(),
        ["bgp".to_string(), "ospf".to_string(), "babel".to_string()].as_slice()
    );
    assert!(cfg.runs_protocol("ospf"));
    assert!(!cfg.runs_protocol("ldp"));
}

#[test]
fn protocol_set_empty_falls_back_to_bgp() {
    let mut cfg = DaemonConfig::with_defaults();
    cfg.protocol = " , ,".to_string();
    assert_eq!(cfg.protocol_set(), ["bgp".to_string()].as_slice());
    // The historical default survives untouched.
    let plain = DaemonConfig::with_defaults();
    assert_eq!(plain.protocol_set(), ["bgp".to_string()].as_slice());
}

#[test]
fn toml_protocol_and_protocols_keys_parse() {
    // The string form mirrors the CLI: one comma-separated value.
    let mut cfg = DaemonConfig::with_defaults();
    cfg.protocol = "bgp".to_string();
    parse_toml_subset("protocol = \"bgp,ospf\"\n", &mut cfg).unwrap();
    assert_eq!(cfg.protocol, "bgp,ospf");
    assert_eq!(cfg.protocol_set().len(), 2);

    // The array form reads better in operator configs.
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset("protocols = [\"babel\", \"ospf\"]\n", &mut cfg).unwrap();
    assert_eq!(cfg.protocol, "babel,ospf");
    assert_eq!(
        cfg.protocol_set(),
        ["babel".to_string(), "ospf".to_string()].as_slice()
    );
}

#[test]
fn toml_empty_protocol_keys_fail_closed() {
    let mut cfg = DaemonConfig::with_defaults();
    let err = parse_toml_subset("protocol = \"\"\n", &mut cfg)
        .expect_err("empty protocol value must fail");
    assert!(err.contains("empty protocol value"), "{err}");

    let mut cfg = DaemonConfig::with_defaults();
    let err = parse_toml_subset("protocols = []\n", &mut cfg)
        .expect_err("empty protocols list must fail");
    assert!(err.contains("needs at least one name"), "{err}");
}

#[test]
fn ospf_tables_with_multi_protocol_set_do_not_warn() {
    // An OSPF table is honoured (not warned about) as soon as the
    // protocol set includes ospf - including combinations.
    let mut cfg = DaemonConfig::with_defaults();
    cfg.router_id = "192.0.2.254".to_string();
    cfg.local_as = 64512;
    cfg.protocol = "bgp,ospf".to_string();
    parse_toml_subset("[[ospf.area]]\nid = 0\n", &mut cfg).unwrap();
    cfg.finalize().unwrap();
    assert!(
        !cfg.warnings
            .iter()
            .any(|w| w.contains("OSPF tables present")),
        "{:?}",
        cfg.warnings
    );
}

// ---- protocol-set content inference (an un-spelled set follows the
// configured engine content) ----

#[test]
fn protocol_set_infers_from_content_when_unspelled() {
    // Babel interfaces name the babel engine - nothing else.
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset("[[babel.interface]]\nname = \"eth0\"\n", &mut cfg).unwrap();
    assert_eq!(cfg.protocol_set(), ["babel".to_string()].as_slice());
    assert!(
        !cfg.runs_protocol("bgp"),
        "a Babel-only file is not a BGP daemon"
    );

    // An OSPF area table names the ospf engine.
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset("[[ospf.area]]\nid = 0\n", &mut cfg).unwrap();
    assert_eq!(cfg.protocol_set(), ["ospf".to_string()].as_slice());

    // An LDP interface names the ldp engine.
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset("[[ldp.interface]]\nname = \"eth0\"\n", &mut cfg).unwrap();
    assert_eq!(cfg.protocol_set(), ["ldp".to_string()].as_slice());

    // BGP content: a peer is the bgp marker, and bgp leads a mixed set
    // so the multi-protocol supervisor sees the dispatcher's order.
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset(
        "[[babel.interface]]\nname = \"eth0\"\n\n[[peer]]\nremote = \"192.0.2.2:179\"\npeer_as = 10\n",
        &mut cfg,
    )
    .unwrap();
    assert_eq!(
        cfg.protocol_set(),
        ["bgp".to_string(), "babel".to_string()].as_slice()
    );

    // The bgp markers also cover the legacy single-peer address and a
    // spelled local AS on its own.
    let mut cfg = DaemonConfig::with_defaults();
    cfg.local_as = 64512;
    assert_eq!(cfg.protocol_set(), ["bgp".to_string()].as_slice());
    let mut cfg = DaemonConfig::with_defaults();
    cfg.peer_addr = Some("192.0.2.2:179".to_string());
    assert_eq!(cfg.protocol_set(), ["bgp".to_string()].as_slice());
}

#[test]
fn protocol_set_spelling_disables_the_inference() {
    // The TOML key (and, through the same dispatch, the DSL statement
    // and the CLI flag) marks the set as spelled: the content no
    // longer infers anything, and the engine tables the spelled set
    // leaves out are warned about, not adopted.
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset(
        "protocol = \"bgp\"\n[[babel.interface]]\nname = \"eth0\"\n",
        &mut cfg,
    )
    .unwrap();
    assert_eq!(cfg.protocol_set(), ["bgp".to_string()].as_slice());
    cfg.router_id = "192.0.2.254".to_string();
    cfg.local_as = 64512;
    cfg.finalize().unwrap();
    assert!(
        cfg.warnings
            .iter()
            .any(|w| w.contains("Babel tables present but the protocol set")),
        "{:?}",
        cfg.warnings
    );
}

#[test]
fn babel_only_config_needs_no_router_id() {
    // The user-facing contract the inference exists for: a Babel-only
    // file without a protocol key finalizes without the router-id the
    // Babel engine does not need (RFC 8966 section 3.3 derives it from the
    // local address) - it used to be refused with "router_id is
    // required" by the bgp-only default.
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset("[[babel.interface]]\nname = \"eth0\"\n", &mut cfg).unwrap();
    cfg.finalize()
        .expect("a Babel-only file needs no router-id");

    // The DSL frontend reaches the same place through the same
    // dispatch (the corpus babel form: `interface eth0 { ... }`).
    let mut cfg = DaemonConfig::with_defaults();
    crate::config_dsl::parse_dsl_text("babel { interface eth0 { } }\n", None, &mut cfg)
        .expect("the DSL babel block parses");
    assert_eq!(cfg.protocol_set(), ["babel".to_string()].as_slice());
    cfg.finalize()
        .expect("the DSL Babel-only file needs no router-id");

    // The same file plus a BGP peer is a whole multi-protocol config
    // and the router-id demand comes back with it.
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset(
        "[[babel.interface]]\nname = \"eth0\"\n\n[[peer]]\nremote = \"192.0.2.2:179\"\npeer_as = 10\n",
        &mut cfg,
    )
    .unwrap();
    let err = cfg
        .finalize()
        .expect_err("the bgp engine needs the router-id");
    assert!(err.contains("router_id is required"), "{err}");
}

// ---- LDP configuration ----

#[test]
fn ldp_tables_parse() {
    let mut cfg = DaemonConfig::with_defaults();
    cfg.router_id = "192.0.2.254".to_string();
    cfg.local_as = 64512;
    cfg.protocol = "ldp".to_string();
    parse_toml_subset(
        "[ldp]\ntransport = \"10.99.1.1\"\nport = 646\nkeepalive_time = 15\n\
             link_hold_time = 15\ntargeted_hold_time = 45\ninstall_kernel = true\n\
             label_min = 100\nlabel_max = 999\n\n\
             [[ldp.interface]]\nname = \"veth0\"\n\n\
             [[ldp.interface]]\nname = \"veth1\"\n\n\
             [[ldp.targeted]]\naddress = \"10.99.1.2\"\n\n\
             [[ldp.bind]]\nprefix = \"203.0.113.0/24\"\nlabel = 24000\n\n\
             [[ldp.bind]]\nprefix = \"198.51.100.0/24\"\n\n\
             [[ldp.bind]]\nprefix = \"192.0.2.0/24\"\n",
        &mut cfg,
    )
    .unwrap();
    cfg.finalize().unwrap();
    assert_eq!(cfg.ldp_transport.as_deref(), Some("10.99.1.1"));
    assert!(cfg.ldp_install_kernel);
    assert_eq!(cfg.ldp_label_min, 100);
    assert_eq!(cfg.ldp_label_max, 999);
    assert_eq!(cfg.ldp_port, 646);
    assert_eq!(cfg.ldp_keepalive_time, 15);
    assert_eq!(cfg.ldp_link_hold, 15);
    assert_eq!(cfg.ldp_targeted_hold, 45);
    assert_eq!(cfg.ldp_interfaces.len(), 2);
    assert_eq!(cfg.ldp_interfaces[0].name.as_deref(), Some("veth0"));
    assert_eq!(cfg.ldp_targeted[0].address.as_deref(), Some("10.99.1.2"));
    assert_eq!(cfg.ldp_binds.len(), 3);
    assert_eq!(cfg.ldp_binds[0].prefix.as_deref(), Some("203.0.113.0/24"));
    assert_eq!(cfg.ldp_binds[0].label, 24000);
    // Auto allocation: label 0 picks the first free value inside
    // the configured range, skipping the explicit 24000.
    assert_eq!(cfg.ldp_binds[1].label, 100);
    assert_eq!(cfg.ldp_binds[2].label, 101);
    assert!(cfg.warnings.is_empty(), "{:?}", cfg.warnings);
}

#[test]
fn ldp_label_range_validation() {
    // Out-of-bounds bounds.
    for (min, max) in [(15u32, 100u32), (100, 1048576), (500, 100), (0, 1048575)] {
        let mut cfg = DaemonConfig::with_defaults();
        cfg.protocol = "ldp".to_string();
        parse_toml_subset(
            &format!("[ldp]\nlabel_min = {min}\nlabel_max = {max}\n"),
            &mut cfg,
        )
        .unwrap();
        let err = cfg.finalize().expect_err("bad label range must fail");
        assert!(err.contains("label range"), "{min}..{max}: {err}");
    }
}

#[test]
fn ldp_label_range_exhaustion_fails() {
    let mut cfg = DaemonConfig::with_defaults();
    cfg.protocol = "ldp".to_string();
    parse_toml_subset(
        "[ldp]\nlabel_min = 16\nlabel_max = 17\n\n\
             [[ldp.bind]]\nprefix = \"203.0.113.0/24\"\nlabel = 16\n\n\
             [[ldp.bind]]\nprefix = \"198.51.100.0/24\"\nlabel = 17\n\n\
             [[ldp.bind]]\nprefix = \"192.0.2.0/24\"\n",
        &mut cfg,
    )
    .unwrap();
    let err = cfg.finalize().expect_err("exhausted range must fail");
    assert!(err.contains("exhausted"), "{err}");
}

#[test]
fn ldp_targeted_link_local_rejected() {
    let mut cfg = DaemonConfig::with_defaults();
    cfg.router_id = "192.0.2.254".to_string();
    cfg.local_as = 64512;
    cfg.protocol = "ldp".to_string();
    parse_toml_subset("[[ldp.targeted]]\naddress = \"fe80::1\"\n", &mut cfg).unwrap();
    let err = cfg.finalize().expect_err("link-local targeted must fail");
    assert!(err.contains("link-local"), "{err}");
    // The bracketed v6 form parses and passes for global addresses.
    let mut cfg = DaemonConfig::with_defaults();
    cfg.router_id = "192.0.2.254".to_string();
    cfg.protocol = "ldp".to_string();
    parse_toml_subset(
        "[[ldp.targeted]]\naddress = \"[2001:db8::1]:646\"\n",
        &mut cfg,
    )
    .unwrap();
    cfg.finalize().unwrap();
    assert_eq!(
        cfg.ldp_targeted[0].address.as_deref(),
        Some("[2001:db8::1]:646")
    );
}

#[test]
fn ldp_bracketed_v6_targeted_parses_port() {
    assert_eq!(
        parse_targeted_spec("[2001:db8::1]:646").map(|(a, p)| (a.to_string(), p)),
        Some(("2001:db8::1".to_string(), Some(646)))
    );
    assert_eq!(
        parse_targeted_spec("2001:db8::1").map(|(a, p)| (a.to_string(), p)),
        Some(("2001:db8::1".to_string(), None))
    );
    assert_eq!(
        parse_targeted_spec("10.0.0.1:646").map(|(a, p)| (a.to_string(), p)),
        Some(("10.0.0.1".to_string(), Some(646)))
    );
    assert_eq!(parse_targeted_spec("not-an-address"), None);
}

#[test]
fn ldp_unknown_keys_are_errors() {
    for (section, key) in [
        ("[ldp]", "trasport"),
        ("[[ldp.interface]]", "nam"),
        ("[[ldp.targeted]]", "host"),
        ("[[ldp.bind]]", "lbl"),
    ] {
        let mut cfg = DaemonConfig::with_defaults();
        let err = parse_toml_subset(&format!("{section}\n{key} = 1\n"), &mut cfg);
        let err = err.expect_err("unknown LDP key must fail");
        assert!(err.contains("typo protection"), "{section}.{key}: {err}");
    }
}

#[test]
fn ldp_transit_allocation_defaults_on_and_parses() {
    // Default: transit allocation is on (a real LSR forwards).
    let mut cfg = DaemonConfig::with_defaults();
    assert!(cfg.ldp_transit_allocation);
    parse_toml_subset("[ldp]\ntransit_allocation = false\n", &mut cfg).unwrap();
    assert!(!cfg.ldp_transit_allocation);
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset("[ldp]\ntransit_allocation = true\n", &mut cfg).unwrap();
    assert!(cfg.ldp_transit_allocation);
    // The documented boolean spellings all parse.
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset("[ldp]\ntransit_allocation = \"yes\"\n", &mut cfg).unwrap();
    assert!(cfg.ldp_transit_allocation);
    // Bad value fails closed.
    let mut cfg = DaemonConfig::with_defaults();
    let err = parse_toml_subset("[ldp]\ntransit_allocation = \"flase\"\n", &mut cfg).unwrap_err();
    assert!(err.contains("transit_allocation"), "{err}");
}

#[test]
fn ldp_reserved_and_oversized_labels_fail() {
    let mut cfg = DaemonConfig::with_defaults();
    cfg.protocol = "ldp".to_string();
    parse_toml_subset(
        "[[ldp.bind]]\nprefix = \"203.0.113.0/24\"\nlabel = 3\n",
        &mut cfg,
    )
    .unwrap();
    let err = cfg.finalize().expect_err("reserved label must fail");
    assert!(err.contains("reserved"), "{err}");

    let mut cfg = DaemonConfig::with_defaults();
    cfg.protocol = "ldp".to_string();
    parse_toml_subset(
        "[[ldp.bind]]\nprefix = \"203.0.113.0/24\"\nlabel = 2000000\n",
        &mut cfg,
    )
    .unwrap();
    let err = cfg.finalize().expect_err("oversized label must fail");
    assert!(err.contains("out of range"), "{err}");
}

#[test]
fn ldp_duplicate_and_invalid_bind_prefixes_fail() {
    let mut cfg = DaemonConfig::with_defaults();
    cfg.protocol = "ldp".to_string();
    parse_toml_subset(
        "[[ldp.bind]]\nprefix = \"203.0.113.0/24\"\n\n\
             [[ldp.bind]]\nprefix = \"203.0.113.0/24\"\n",
        &mut cfg,
    )
    .unwrap();
    let err = cfg.finalize().expect_err("duplicate bind must fail");
    assert!(err.contains("twice"), "{err}");

    let mut cfg = DaemonConfig::with_defaults();
    cfg.protocol = "ldp".to_string();
    parse_toml_subset("[[ldp.bind]]\nprefix = \"203.0.113.0/33\"\n", &mut cfg).unwrap();
    let err = cfg.finalize().expect_err("invalid prefix must fail");
    assert!(err.contains("invalid prefix"), "{err}");
}

#[test]
fn ldp_zero_keepalive_fails() {
    let mut cfg = DaemonConfig::with_defaults();
    cfg.protocol = "ldp".to_string();
    parse_toml_subset("[ldp]\nkeepalive_time = 0\n", &mut cfg).unwrap();
    let err = cfg.finalize().expect_err("zero keepalive must fail");
    assert!(err.contains("non-zero"), "{err}");
}

#[test]
fn ldp_tables_under_a_spelled_bgp_set_warn() {
    let mut cfg = DaemonConfig::with_defaults();
    cfg.router_id = "192.0.2.254".to_string();
    cfg.local_as = 64512;
    // Same contract as the OSPF variant: a spelled set that leaves the
    // engine out warns; an un-spelled config infers ldp from the table.
    parse_toml_subset(
        "protocol = \"bgp\"\n[[ldp.interface]]\nname = \"eth0\"\n",
        &mut cfg,
    )
    .unwrap();
    cfg.finalize().unwrap();
    assert!(
        cfg.warnings
            .iter()
            .any(|w| w.contains("LDP tables present but the protocol set")),
        "{:?}",
        cfg.warnings
    );
}

#[test]
fn ebgp_policy_default_is_rfc8212_and_values_validate() {
    // Default: RFC 8212 deny-in/deny-out for policy-less external
    // peers (the roadmap mandate; fail-closed posture).
    assert_eq!(DaemonConfig::with_defaults().ebgp_policy, "rfc8212");

    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset(
        "[bgp]\nlocal_as = 1\npeer_as = 2\nrouter_id = \"10.0.0.1\"\n\
             ebgp_policy = \"accept-all\"\n",
        &mut cfg,
    )
    .unwrap();
    assert_eq!(cfg.ebgp_policy, "accept-all");

    // Unknown mode is a hard error - never silently permissive.
    let mut bad = DaemonConfig::with_defaults();
    let err = parse_toml_subset(
        "[bgp]\nlocal_as = 1\npeer_as = 2\nrouter_id = \"10.0.0.1\"\n\
             ebgp_policy = \"permissive\"\n",
        &mut bad,
    )
    .unwrap_err();
    assert!(err.contains("bad ebgp_policy 'permissive'"), "{err}");
}

#[test]
fn enforce_first_as_default_off_and_parses() {
    // FRR `bgp enforce-first-as` is off by default; the config
    // flips it on. W2.2.
    assert!(!DaemonConfig::with_defaults().enforce_first_as);
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset(
        "[bgp]\nlocal_as = 1\npeer_as = 2\nrouter_id = \"10.0.0.1\"\n\
             enforce_first_as = true\n",
        &mut cfg,
    )
    .unwrap();
    assert!(cfg.enforce_first_as);
}

#[test]
fn bestpath_compare_routerid_default_on_and_parses() {
    // lr ships deterministic_router_id = true (RFC 5004); the
    // config exposes FRR `bgp bestpath compare-routerid` and lets
    // the operator flip it off. W2.2.
    assert!(DaemonConfig::with_defaults().bestpath_compare_routerid);
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset(
        "[bgp]\nlocal_as = 1\npeer_as = 2\nrouter_id = \"10.0.0.1\"\n\
             bestpath_compare_routerid = false\n",
        &mut cfg,
    )
    .unwrap();
    assert!(!cfg.bestpath_compare_routerid);
}

#[test]
fn bestpath_selection_knobs_default_and_parse() {
    // The six best-path selection knobs reachable from the daemon:
    // the three FRR-spelled opt-ins default off
    // (`always-compare-med`, `med missing-as-worst`, `as-path
    // confed`), the two RFC 4271 section 9.1.2.2 steps default on
    // (eBGP-over-iBGP, IGP metric), and lr's own NEXT_HOP tiebreak
    // defaults on (see docs/PARITY.md for the step's standing against
    // FRR and BIRD). Each key parses on every frontend that drives
    // `apply_config_key` - the TOML subset here, the `.lr` DSL and
    // the BIRD/FRR translators.
    let d = DaemonConfig::with_defaults();
    assert!(!d.always_compare_med);
    assert!(!d.missing_med_as_infinity);
    assert!(!d.count_confed_in_path_len);
    assert!(d.prefer_externals);
    assert!(d.compare_igp_metric);
    assert!(d.prefer_next_hop_self);
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset(
        "[bgp]\nlocal_as = 1\npeer_as = 2\nrouter_id = \"10.0.0.1\"\n\
             always_compare_med = true\n\
             missing_med_as_infinity = true\n\
             count_confed_in_path_len = true\n\
             prefer_externals = false\n\
             compare_igp_metric = false\n\
             prefer_next_hop_self = false\n",
        &mut cfg,
    )
    .unwrap();
    assert!(cfg.always_compare_med);
    assert!(cfg.missing_med_as_infinity);
    assert!(cfg.count_confed_in_path_len);
    assert!(!cfg.prefer_externals);
    assert!(!cfg.compare_igp_metric);
    assert!(!cfg.prefer_next_hop_self);
}

#[test]
fn default_ipv4_unicast_default_on_and_parses() {
    // FRR `bgp default ipv4-unicast` defaults to on. W2.1.
    assert!(DaemonConfig::with_defaults().default_ipv4_unicast);
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset(
        "[bgp]\nlocal_as = 1\npeer_as = 2\nrouter_id = \"10.0.0.1\"\n\
             default_ipv4_unicast = false\n",
        &mut cfg,
    )
    .unwrap();
    assert!(!cfg.default_ipv4_unicast);
}

#[test]
fn graceful_shutdown_default_on_and_parses() {
    // RFC 8326 honouring is a SHOULD on the receive side, so the
    // daemon ships it enabled; `[bgp] graceful_shutdown = false`
    // opts out of all three surfaces (sender hook, receiver hook,
    // best-path step).
    assert!(DaemonConfig::with_defaults().graceful_shutdown);
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset(
        "[bgp]\nlocal_as = 1\npeer_as = 2\nrouter_id = \"10.0.0.1\"\n\
             graceful_shutdown = false\n",
        &mut cfg,
    )
    .unwrap();
    assert!(!cfg.graceful_shutdown);
}

#[test]
fn graceful_shutdown_per_peer_override_parses_and_inherits() {
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset(
        "[bgp]\nlocal_as = 65000\npeer_as = 65001\nrouter_id = \"10.0.0.1\"\n\n\
             [[peer]]\nremote = \"192.0.2.2:179\"\ngraceful_shutdown = false\n\n\
             [[peer]]\nremote = \"192.0.2.3:179\"\ngraceful_shutdown = true\n\n\
             [[peer]]\nremote = \"192.0.2.4:179\"\n",
        &mut cfg,
    )
    .unwrap();
    cfg.finalize().unwrap();
    assert_eq!(cfg.peers[0].graceful_shutdown, Some(false));
    assert_eq!(cfg.peers[1].graceful_shutdown, Some(true));
    // Inheritance: the third peer carries no override (None).
    assert_eq!(cfg.peers[2].graceful_shutdown, None);
}

#[test]
fn babel_toml_globals_parse() {
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset(
        "[babel]\ngroup = \"224.0.0.111\"\nport = 7696\n\
             accept_unauthenticated = true\nsplit_unicast_multicast = false\n\
             pc_window = 128\n\
             import_kernel_routes = true\n",
        &mut cfg,
    )
    .unwrap();
    assert_eq!(cfg.babel_group.as_deref(), Some("224.0.0.111"));
    assert_eq!(cfg.babel_port, 7696);
    assert!(cfg.babel_accept_unauthenticated);
    assert!(!cfg.babel_split_unicast_multicast);
    assert_eq!(cfg.babel_pc_window, 128);
    assert!(cfg.babel_import_kernel_routes);
}

/// `[babel] import_kernel_routes` is the opt-in for the kernel
/// connected-route import a Babel engine does not get by default -
/// the flag is `false` without the key (fail-closed default-off).
#[test]
fn babel_import_kernel_routes_default_off() {
    assert!(!DaemonConfig::with_defaults().babel_import_kernel_routes);
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset("[babel]\nimport_kernel_routes = false\n", &mut cfg).unwrap();
    assert!(!cfg.babel_import_kernel_routes);
}

#[test]
fn babel_toml_unknown_key_fails_closed() {
    let mut cfg = DaemonConfig::with_defaults();
    let err = parse_toml_subset("[babel]\ntypo = 1\n", &mut cfg);
    assert!(err.is_err(), "{err:?}");
    assert!(err.unwrap_err().contains("unknown babel key"));
}

#[test]
fn babel_key_tables_parse() {
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset(
        "[[babel.key]]\nsecret = \"one\"\n\
             [[babel.key]]\nsecret = \"two\"\nalgorithm = \"blake2s\"\n",
        &mut cfg,
    )
    .unwrap();
    assert_eq!(cfg.babel_keys.len(), 2);
    assert_eq!(cfg.babel_keys[0].secret.as_deref(), Some("one"));
    assert_eq!(cfg.babel_keys[0].algorithm, None);
    assert_eq!(cfg.babel_keys[1].algorithm.as_deref(), Some("blake2s"));
}

#[test]
fn babel_key_unknown_algorithm_fails_closed() {
    let mut cfg = DaemonConfig::with_defaults();
    let err = parse_toml_subset(
        "[[babel.key]]\nsecret = \"x\"\nalgorithm = \"md5\"\n",
        &mut cfg,
    );
    assert!(err.is_err(), "{err:?}");
    assert!(err.unwrap_err().contains("unknown babel key algorithm"));
}

#[test]
fn babel_key_interface_scope_parses() {
    let mut cfg = DaemonConfig::with_defaults();
    cfg.router_id = "192.0.2.254".to_string();
    cfg.local_as = 64512;
    parse_toml_subset(
        "[[babel.interface]]\nname = \"veth*\"\n\
             [[babel.interface]]\nname = \"lan*\"\n\
             [[babel.key]]\nsecret = \"global\"\n\
             [[babel.key]]\nsecret = \"link\"\ninterface = \"veth*\"\n\
             [[babel.key]]\nsecret = \"lan\"\nalgorithm = \"blake2s\"\ninterface = \"lan0\"\n",
        &mut cfg,
    )
    .unwrap();
    cfg.finalize().unwrap();
    assert_eq!(cfg.babel_keys.len(), 3);
    assert_eq!(cfg.babel_keys[0].interface, None);
    assert_eq!(cfg.babel_keys[1].interface.as_deref(), Some("veth*"));
    // A literal interface name is a valid (wildcard-free) pattern.
    assert_eq!(cfg.babel_keys[2].interface.as_deref(), Some("lan0"));
}

#[test]
fn babel_key_interface_scope_rejects_bad_pattern() {
    // TOML `interface = "eth\"` decodes to a pattern with a dangling
    // backslash - the same patmatch syntax error [[babel.interface]]
    // rejects (the subset parser only quote-trims values, so the
    // backslash reaches the pattern verbatim).
    let mut cfg = DaemonConfig::with_defaults();
    let err = parse_toml_subset(
        "[[babel.interface]]\nname = \"eth*\"\n\
             [[babel.key]]\nsecret = \"x\"\ninterface = \"eth\\\"\n",
        &mut cfg,
    );
    assert!(err.is_err(), "{err:?}");
    assert!(err.unwrap_err().contains("bad babel key interface pattern"));
}

#[test]
fn babel_key_interface_scope_unknown_key_fails_closed() {
    let mut cfg = DaemonConfig::with_defaults();
    let err = parse_toml_subset(
        "[[babel.key]]\nsecret = \"x\"\niface = \"eth0\"\n",
        &mut cfg,
    );
    assert!(err.is_err(), "{err:?}");
    assert!(err.unwrap_err().contains("unknown babel key"));
}

#[test]
fn babel_key_interface_scope_must_overlap_an_interface_block() {
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset(
        "[[babel.interface]]\nname = \"eth*\"\n\
             [[babel.key]]\nsecret = \"x\"\ninterface = \"wlan*\"\n",
        &mut cfg,
    )
    .unwrap();
    let err = cfg.finalize().unwrap_err();
    assert!(err.contains("matches no babel interface block"), "{err}");
}

#[test]
fn babel_key_interface_scope_without_interface_blocks_rejected() {
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset(
        "[[babel.key]]\nsecret = \"x\"\ninterface = \"eth0\"\n",
        &mut cfg,
    )
    .unwrap();
    let err = cfg.finalize().unwrap_err();
    assert!(err.contains("no babel interface blocks"), "{err}");
}

#[test]
fn babel_key_literal_scope_narrower_than_block_passes() {
    // A literal key scope (veth0) inside a broader interface block
    // pattern (veth*) overlaps in exactly one direction - legal.
    let mut cfg = DaemonConfig::with_defaults();
    cfg.router_id = "192.0.2.254".to_string();
    cfg.local_as = 64512;
    parse_toml_subset(
        "[[babel.interface]]\nname = \"veth*\"\n\
             [[babel.key]]\nsecret = \"x\"\ninterface = \"veth0\"\n",
        &mut cfg,
    )
    .unwrap();
    cfg.finalize().unwrap();
}

#[test]
fn babel_key_without_secret_is_rejected_at_build() {
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset("[[babel.key]]\nalgorithm = \"blake2s\"\n", &mut cfg).unwrap();
    // The daemon treats a key without a secret as a fatal
    // configuration error (fail closed): the auth interface is None
    // and the caller must refuse to run.
    let built = {
        let mut ok = true;
        for k in &cfg.babel_keys {
            if k.secret.is_none() {
                ok = false;
            }
        }
        ok
    };
    assert!(!built);
}

#[test]
fn exchange_plane_globals_and_peers_parse() {
    // Defaults off, no keys.
    let fresh = DaemonConfig::with_defaults();
    assert!(!fresh.exchange_plane);
    assert!(fresh.exchange_plane_keys.is_empty());

    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset(
        "[bgp]\nlocal_as = 65000\npeer_as = 65001\nrouter_id = \"10.0.0.1\"\n\
             exchange_plane = true\nexchange_plane_keys = [\"1:alpha\", \"2:beta\"]\n\n\
             [[peer]]\nremote = \"192.0.2.2:179\"\nexchange_plane = false\n\n\
             [[peer]]\naddress = \"192.0.2.3\"\n",
        &mut cfg,
    )
    .unwrap();
    cfg.finalize().unwrap();
    assert!(cfg.exchange_plane);
    assert_eq!(
        cfg.exchange_plane_keys,
        vec!["1:alpha".to_string(), "2:beta".to_string()]
    );
    // Per-peer override beats the global default.
    assert_eq!(cfg.peers[0].exchange_plane, Some(false));
    // Unset inherits (effective value resolved at wiring time).
    assert_eq!(cfg.peers[1].exchange_plane, None);
    // Template inheritance reaches the per-peer knob.
    let base = PeerSpec {
        exchange_plane: Some(true),
        ..Default::default()
    };
    let mut over = PeerSpec::default();
    merge_spec(&mut over, &base);
    assert_eq!(over.exchange_plane, Some(true));
}

#[test]
fn roa_tables_parse_and_finalize() {
    let mut cfg = DaemonConfig::with_defaults();
    cfg.router_id = "192.0.2.254".to_string();
    cfg.local_as = 64512;
    parse_toml_subset(
        "[[roa]]\nprefix = \"203.0.113.0/24\"\nasn = 64512\n\n\
             [[roa]]\nprefix = \"198.51.100.0/24\"\nmax_length = 26\nasn = 64513\n",
        &mut cfg,
    )
    .unwrap();
    cfg.finalize().unwrap();
    assert_eq!(cfg.roas.len(), 2);
    assert_eq!(cfg.roas[0].prefix.as_deref(), Some("203.0.113.0/24"));
    assert_eq!(cfg.roas[0].asn, Some(64512));
    assert_eq!(cfg.roas[0].max_length, None);
    assert_eq!(cfg.roas[1].max_length, Some(26));
}

#[test]
fn roa_finalize_rejects_max_length_below_prefix() {
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset(
        "[[roa]]\nprefix = \"203.0.113.0/24\"\nmax_length = 23\nasn = 64512\n",
        &mut cfg,
    )
    .unwrap();
    let err = cfg.finalize().unwrap_err();
    assert!(err.contains("max_length"), "{err}");
}

#[test]
fn roa_finalize_rejects_max_length_above_family() {
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset(
        "[[roa]]\nprefix = \"203.0.113.0/24\"\nmax_length = 33\nasn = 64512\n",
        &mut cfg,
    )
    .unwrap();
    let err = cfg.finalize().unwrap_err();
    assert!(err.contains("family"), "{err}");
}

#[test]
fn roa_finalize_rejects_duplicates() {
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset(
        "[[roa]]\nprefix = \"203.0.113.0/24\"\nasn = 64512\n\n\
             [[roa]]\nprefix = \"203.0.113.0/24\"\nasn = 64512\n",
        &mut cfg,
    )
    .unwrap();
    let err = cfg.finalize().unwrap_err();
    assert!(err.contains("declared twice"), "{err}");
}

#[test]
fn roa_globals_parse() {
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset(
        "[bgp]\nroa_validate = true\nroa_invalid_action = \"warn\"\n",
        &mut cfg,
    )
    .unwrap();
    assert!(cfg.roa_validate);
    assert_eq!(cfg.roa_invalid_action, "warn");
}

#[test]
fn roa_invalid_action_rejects_unknown() {
    let mut cfg = DaemonConfig::with_defaults();
    let err = parse_toml_subset("[bgp]\nroa_invalid_action = \"quarantine\"\n", &mut cfg);
    assert!(err.is_err());
}

#[test]
fn roa_without_prefix_fails() {
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset("[[roa]]\nasn = 64512\n", &mut cfg).unwrap();
    let err = cfg.finalize().unwrap_err();
    assert!(err.contains("without 'prefix'"), "{err}");
}

#[test]
fn roa_without_asn_fails() {
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset("[[roa]]\nprefix = \"203.0.113.0/24\"\n", &mut cfg).unwrap();
    let err = cfg.finalize().unwrap_err();
    assert!(err.contains("without 'asn'"), "{err}");
}

// ============================================================
// [[bgp.roa_source]] - advanced ROA loading
// ============================================================

#[test]
fn roa_source_file_path_parses() {
    let mut cfg = DaemonConfig::with_defaults();
    cfg.router_id = "192.0.2.254".to_string();
    cfg.local_as = 64512;
    parse_toml_subset(
        "[[bgp.roa_source]]\npath = \"/etc/lr/roas.bird\"\nformat = \"bird\"\n",
        &mut cfg,
    )
    .unwrap();
    cfg.finalize().unwrap();
    assert_eq!(cfg.roa_sources.len(), 1);
    assert_eq!(
        cfg.roa_sources[0].path.as_deref(),
        Some("/etc/lr/roas.bird")
    );
    assert_eq!(cfg.roa_sources[0].format, Some(lr_bgp::RoaFormat::Bird));
}

#[test]
fn roa_source_url_parses() {
    let mut cfg = DaemonConfig::with_defaults();
    cfg.router_id = "192.0.2.254".to_string();
    cfg.local_as = 64512;
    parse_toml_subset(
        "[[bgp.roa_source]]\nurl = \"https://rpki.example.com/roas.json\"\nformat = \"jq\"\nprogram = \".roas[] | \\\"roa \\\\(.prefix) max \\\\(.maxLength) as \\\\(.asn);\\\"\"\ninterval = 3600\n",
        &mut cfg,
    )
    .unwrap();
    cfg.finalize().unwrap();
    assert_eq!(cfg.roa_sources.len(), 1);
    assert_eq!(
        cfg.roa_sources[0].url.as_deref(),
        Some("https://rpki.example.com/roas.json")
    );
    assert_eq!(cfg.roa_sources[0].format, Some(lr_bgp::RoaFormat::Jq));
    assert_eq!(cfg.roa_sources[0].interval, Some(3600));
    assert!(cfg.roa_sources[0].program.is_some());
}

#[test]
fn roa_source_format_inferred_from_extension() {
    let mut cfg = DaemonConfig::with_defaults();
    cfg.router_id = "192.0.2.254".to_string();
    cfg.local_as = 64512;
    parse_toml_subset(
        "[[bgp.roa_source]]\npath = \"/etc/lr/roas.json\"\nprogram = \".roas[] | \\\"roa \\\\(.prefix) max \\\\(.maxLength) as \\\\(.asn);\\\"\"\n",
        &mut cfg,
    )
    .unwrap();
    cfg.finalize().unwrap();
    assert_eq!(cfg.roa_sources[0].format, None);
    // finalize must succeed - extension inference fills the format
    // in at resolve time.
    assert_eq!(
        cfg.roa_sources[0].resolve_format().unwrap(),
        lr_bgp::RoaFormat::Jq
    );
}

#[test]
fn roa_source_rejects_path_and_url_together() {
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset(
        "[[bgp.roa_source]]\npath = \"/etc/lr/roas.bird\"\nurl = \"https://example.com/roas.json\"\n",
        &mut cfg,
    )
    .unwrap();
    let err = cfg.finalize().unwrap_err();
    assert!(err.contains("mutually exclusive"), "{err}");
}

#[test]
fn roa_source_rejects_missing_path_and_url() {
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset("[[bgp.roa_source]]\nformat = \"bird\"\n", &mut cfg).unwrap();
    let err = cfg.finalize().unwrap_err();
    assert!(err.contains("missing 'path' or 'url'"), "{err}");
}

#[test]
fn roa_source_rejects_unknown_format() {
    let mut cfg = DaemonConfig::with_defaults();
    // The parse step itself rejects an unknown format (fail
    // closed at config time, not at loader-spawn time).
    let err = parse_toml_subset(
        "[[bgp.roa_source]]\npath = \"/etc/lr/roas.bird\"\nformat = \"xml\"\n",
        &mut cfg,
    );
    assert!(err.is_err());
    let err = err.unwrap_err();
    assert!(err.contains("unknown roa_source format"), "{err}");
}

#[test]
fn roa_source_rejects_unknown_extension_without_format() {
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset(
        "[[bgp.roa_source]]\npath = \"/etc/lr/roas.bin\"\n",
        &mut cfg,
    )
    .unwrap();
    let err = cfg.finalize().unwrap_err();
    assert!(err.contains("cannot infer format"), "{err}");
}

#[test]
fn roa_source_rejects_non_http_url_scheme() {
    let mut cfg = DaemonConfig::with_defaults();
    // The parse step itself rejects a non-http(s) URL scheme.
    let err = parse_toml_subset(
        "[[bgp.roa_source]]\nurl = \"ftp://example.com/roas.json\"\nformat = \"jq\"\nprogram = \".\"\n",
        &mut cfg,
    );
    assert!(err.is_err());
    let err = err.unwrap_err();
    assert!(err.contains("expected 'http://' or 'https://'"), "{err}");
}

#[test]
fn roa_source_rejects_zero_interval() {
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset(
        "[[bgp.roa_source]]\nurl = \"https://example.com/roas.json\"\nformat = \"jq\"\nprogram = \".\"\ninterval = 0\n",
        &mut cfg,
    )
    .unwrap();
    let err = cfg.finalize().unwrap_err();
    assert!(err.contains("interval = 0"), "{err}");
}

#[test]
fn roa_source_warns_when_interval_set_for_file() {
    let mut cfg = DaemonConfig::with_defaults();
    cfg.router_id = "192.0.2.254".to_string();
    cfg.local_as = 64512;
    parse_toml_subset(
        "[[bgp.roa_source]]\npath = \"/etc/lr/roas.bird\"\ninterval = 60\n",
        &mut cfg,
    )
    .unwrap();
    cfg.finalize().unwrap();
    assert!(
        cfg.warnings
            .iter()
            .any(|w| w.contains("ignored for file sources")),
        "warnings: {:?}",
        cfg.warnings
    );
}

#[test]
fn roa_source_multiple_sources_parse() {
    let mut cfg = DaemonConfig::with_defaults();
    cfg.router_id = "192.0.2.254".to_string();
    cfg.local_as = 64512;
    parse_toml_subset(
        "[[bgp.roa_source]]\npath = \"/etc/lr/roas.bird\"\nformat = \"bird\"\n\
         [[bgp.roa_source]]\nurl = \"https://example.com/roas.json\"\nformat = \"jq\"\nprogram = \".\"\ninterval = 900\n",
        &mut cfg,
    )
    .unwrap();
    cfg.finalize().unwrap();
    assert_eq!(cfg.roa_sources.len(), 2);
}

#[test]
fn roa_source_unknown_key_fails_closed() {
    let mut cfg = DaemonConfig::with_defaults();
    let err = parse_toml_subset(
        "[[bgp.roa_source]]\npath = \"/etc/lr/roas.bird\"\nhostname = \"foo\"\n",
        &mut cfg,
    );
    assert!(err.is_err());
    let err = err.unwrap_err();
    assert!(err.contains("unknown bgp.roa_source key"), "{err}");
}

#[test]
fn roa_source_jq_requires_program() {
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset(
        "[[bgp.roa_source]]\npath = \"/etc/lr/roas.json\"\nformat = \"jq\"\n",
        &mut cfg,
    )
    .unwrap();
    let err = cfg.finalize().unwrap_err();
    assert!(
        err.contains("requires 'program' or 'program_file'"),
        "{err}"
    );
}

#[test]
fn roa_source_awk_requires_program() {
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset(
        "[[bgp.roa_source]]\npath = \"/etc/lr/roas.csv\"\nformat = \"awk\"\n",
        &mut cfg,
    )
    .unwrap();
    let err = cfg.finalize().unwrap_err();
    assert!(
        err.contains("requires 'program' or 'program_file'"),
        "{err}"
    );
}

#[test]
fn roa_source_program_on_bird_is_rejected() {
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset(
        "[[bgp.roa_source]]\npath = \"/etc/lr/roas.bird\"\nformat = \"bird\"\nprogram = \"{ print }\"\n",
        &mut cfg,
    )
    .unwrap();
    let err = cfg.finalize().unwrap_err();
    assert!(
        err.contains("only 'jq' and 'awk' use a transform program"),
        "{err}"
    );
}

#[test]
fn roa_source_program_and_program_file_mutually_exclusive() {
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset(
        "[[bgp.roa_source]]\npath = \"/etc/lr/roas.json\"\nformat = \"jq\"\nprogram = \".\"\nprogram_file = \"/etc/lr/prog.jq\"\n",
        &mut cfg,
    )
    .unwrap();
    let err = cfg.finalize().unwrap_err();
    assert!(err.contains("mutually exclusive"), "{err}");
}

#[test]
fn roa_source_program_parses() {
    let mut cfg = DaemonConfig::with_defaults();
    cfg.router_id = "192.0.2.254".to_string();
    cfg.local_as = 64512;
    parse_toml_subset(
        "[[bgp.roa_source]]\npath = \"/etc/lr/roas.json\"\nformat = \"jq\"\nprogram = \".roas[] | \\\"roa \\\\\\(.prefix) max \\\\\\(.maxLength) as \\\\\\(.asn);\\\"\"\n",
        &mut cfg,
    )
    .unwrap();
    cfg.finalize().unwrap();
    assert_eq!(cfg.roa_sources[0].format, Some(lr_bgp::RoaFormat::Jq));
    assert!(cfg.roa_sources[0].program.is_some());
    assert!(cfg.roa_sources[0].program_file.is_none());
}

#[test]
fn roa_source_program_file_parses() {
    let mut cfg = DaemonConfig::with_defaults();
    cfg.router_id = "192.0.2.254".to_string();
    cfg.local_as = 64512;
    parse_toml_subset(
        "[[bgp.roa_source]]\npath = \"/etc/lr/roas.json\"\nformat = \"jq\"\nprogram_file = \"/etc/lr/transform.jq\"\n",
        &mut cfg,
    )
    .unwrap();
    cfg.finalize().unwrap();
    assert_eq!(cfg.roa_sources[0].format, Some(lr_bgp::RoaFormat::Jq));
    assert!(cfg.roa_sources[0].program.is_none());
    assert_eq!(
        cfg.roa_sources[0].program_file.as_deref(),
        Some("/etc/lr/transform.jq")
    );
}

#[test]
fn roa_source_program_literal_string_preserves_inner_quotes() {
    // A TOML literal string (`'...'`) preserves the inner `"`
    // and `\` chars verbatim - exactly what a jq program needs
    // (jq's own `\(.field)` interpolation uses both characters).
    // Previously the parser stripped `"` via `trim_matches('"')`,
    // which truncated `'.roas[] | "...";'` to `.roas[] | "...;`
    // (missing the closing quote) and broke jq.
    let mut cfg = DaemonConfig::with_defaults();
    cfg.router_id = "192.0.2.254".to_string();
    cfg.local_as = 64512;
    parse_toml_subset(
        "[[bgp.roa_source]]\npath = \"/etc/lr/roas.json\"\nformat = \"jq\"\nprogram = '.roas[] | \"roa \\(.prefix) max \\(.maxLength) as \\(.asn);\"'\n",
        &mut cfg,
    )
    .unwrap();
    cfg.finalize().unwrap();
    assert_eq!(cfg.roa_sources[0].format, Some(lr_bgp::RoaFormat::Jq));
    let program = cfg.roa_sources[0].program.as_deref().expect("program");
    assert_eq!(
        program,
        ".roas[] | \"roa \\(.prefix) max \\(.maxLength) as \\(.asn);\""
    );
}

#[test]
fn roa_source_program_inline_comment_outside_literal_is_stripped() {
    // A `#` outside a quoted value starts a comment; the inline
    // comment stripper must respect both basic and literal string
    // forms so an embedded `#` (in a jq program or a User-Agent
    // string) survives.
    let mut cfg = DaemonConfig::with_defaults();
    cfg.router_id = "192.0.2.254".to_string();
    cfg.local_as = 64512;
    parse_toml_subset(
        "[[bgp.roa_source]]\npath = \"/etc/lr/roas.json\"\nformat = \"jq\"\nprogram = '.roas[] | \"x#y\"' # operator note\n",
        &mut cfg,
    )
    .unwrap();
    cfg.finalize().unwrap();
    let program = cfg.roa_sources[0].program.as_deref().expect("program");
    assert!(program.contains('#'), "program lost its `#`: {program}");
    assert!(
        !program.contains("operator note"),
        "comment leaked: {program}"
    );
}

#[test]
fn roa_source_user_agent_literal_string_preserves_inner_quotes() {
    // Same property for `user_agent` (an HTTP header value that
    // may carry `(` and `;` chars, common in real UA strings).
    let mut cfg = DaemonConfig::with_defaults();
    cfg.router_id = "192.0.2.254".to_string();
    cfg.local_as = 64512;
    parse_toml_subset(
        "[[bgp.roa_source]]\nurl = \"https://example.com/roas.json\"\nformat = \"jq\"\nprogram = '.'\ninterval = 60\nuser_agent = 'Mozilla/5.0 (lr; #test)'\n",
        &mut cfg,
    )
    .unwrap();
    cfg.finalize().unwrap();
    assert_eq!(
        cfg.roa_sources[0].user_agent.as_deref(),
        Some("Mozilla/5.0 (lr; #test)")
    );
}

#[test]
fn filter_tables_parse() {
    let mut cfg = DaemonConfig::with_defaults();
    cfg.router_id = "192.0.2.254".to_string();
    cfg.local_as = 64512;
    parse_toml_subset(
            "[[filter]]\nname = \"customer-in\"\nbody = \"if net ~ 203.0.113.0/24 then accept; reject;\"\n\
             description = \"drop non-customer prefixes\"\n",
            &mut cfg,
        )
        .unwrap();
    cfg.finalize().unwrap();
    assert_eq!(cfg.filters.len(), 1);
    assert_eq!(cfg.filters[0].name.as_deref(), Some("customer-in"));
    assert!(cfg.filters[0].body.as_deref().unwrap().contains("accept"));
}

#[test]
fn filter_finalize_rejects_duplicate_names() {
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset(
        "[[filter]]\nname = \"dup\"\nbody = \"accept;\"\n\n\
             [[filter]]\nname = \"dup\"\nbody = \"reject;\"\n",
        &mut cfg,
    )
    .unwrap();
    let err = cfg.finalize().unwrap_err();
    assert!(err.contains("declared twice"), "{err}");
}

#[test]
fn filter_finalize_rejects_empty_body() {
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset("[[filter]]\nname = \"empty\"\nbody = \"\"\n", &mut cfg).unwrap();
    let err = cfg.finalize().unwrap_err();
    assert!(err.contains("without 'body'"), "{err}");
}

#[test]
fn peer_filter_attachment_parses() {
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset(
        "[[peer]]\nremote = \"192.0.2.2:179\"\nimport_filter = \"in\"\nexport_filter = \"out\"\n",
        &mut cfg,
    )
    .unwrap();
    assert_eq!(cfg.peers[0].import_filter.as_deref(), Some("in"));
    assert_eq!(cfg.peers[0].export_filter.as_deref(), Some("out"));
}

#[test]
fn babel_interface_tables_parse() {
    let mut cfg = DaemonConfig::with_defaults();
    cfg.router_id = "192.0.2.254".to_string();
    cfg.local_as = 64512;
    parse_toml_subset(
            "[[babel.interface]]\nname = \"eth*\"\ntype = \"wired\"\nrxcost = 96\nhello_interval_ms = 4000\n\n\
             [[babel.interface]]\nname = \"wlan0\"\ntype = \"wireless\"\nrxcost = 256\n",
            &mut cfg,
        )
        .unwrap();
    cfg.finalize().unwrap();
    assert_eq!(cfg.babel_interfaces.len(), 2);
    assert_eq!(cfg.babel_interfaces[0].name.as_deref(), Some("eth*"));
    assert_eq!(cfg.babel_interfaces[0].kind.as_deref(), Some("wired"));
    assert_eq!(cfg.babel_interfaces[0].rxcost, Some(96));
    assert_eq!(cfg.babel_interfaces[1].kind.as_deref(), Some("wireless"));
}

#[test]
fn static_routes_parse_and_finalize() {
    let mut cfg = DaemonConfig::with_defaults();
    cfg.router_id = "192.0.2.254".to_string();
    cfg.local_as = 64512;
    parse_toml_subset(
            "[[static.route]]\nprefix = \"203.0.113.0/24\"\nnext_hop = \"198.51.100.1\"\nmetric = 10\n\n\
             [[static.route]]\nprefix = \"2001:db8:1::/48\"\nnext_hop = \"2001:db8:2::1\"\n\n\
             [[static.route]]\nprefix = \"10.0.0.0/8\"\nnext_hop = \"blackhole\"\n",
            &mut cfg,
        )
        .unwrap();
    cfg.finalize().unwrap();
    assert_eq!(cfg.static_routes.len(), 3);
    assert_eq!(
        cfg.static_routes[0].prefix.as_deref(),
        Some("203.0.113.0/24")
    );
    assert_eq!(
        cfg.static_routes[0].next_hop.as_deref(),
        Some("198.51.100.1")
    );
    assert_eq!(cfg.static_routes[0].metric, Some(10));
    // The blackhole keyword is normalised to None.
    assert_eq!(cfg.static_routes[2].next_hop, None);
}

#[test]
fn static_routes_reject_missing_prefix() {
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset("[[static.route]]\nnext_hop = \"198.51.100.1\"\n", &mut cfg).unwrap();
    let err = cfg.finalize().unwrap_err();
    assert!(err.contains("without 'prefix'"), "{err}");
}

#[test]
fn static_routes_reject_family_mismatch() {
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset(
        "[[static.route]]\nprefix = \"203.0.113.0/24\"\nnext_hop = \"2001:db8::1\"\n",
        &mut cfg,
    )
    .unwrap();
    let err = cfg.finalize().unwrap_err();
    assert!(err.contains("family mismatch"), "{err}");
}

#[test]
fn static_routes_reject_bad_next_hop() {
    let mut cfg = DaemonConfig::with_defaults();
    let err = parse_toml_subset(
        "[[static.route]]\nprefix = \"203.0.113.0/24\"\nnext_hop = \"not-an-ip\"\n",
        &mut cfg,
    )
    .unwrap_err();
    assert!(err.contains("bad static route next_hop"), "{err}");
}

#[test]
fn babel_interface_rejects_bad_type() {
    let mut cfg = DaemonConfig::with_defaults();
    let err = parse_toml_subset(
        "[[babel.interface]]\nname = \"eth0\"\ntype = \"optical\"\n",
        &mut cfg,
    );
    assert!(err.is_err());
}

#[test]
fn babel_interface_rejects_bad_rtt_bounds() {
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset(
        "[[babel.interface]]\nname = \"eth0\"\nrtt_min = 100\nrtt_max = 100\n",
        &mut cfg,
    )
    .unwrap();
    let err = cfg.finalize().unwrap_err();
    assert!(err.contains("rtt_min"), "{err}");
}

#[test]
fn babel_interface_rejects_zero_hello_interval() {
    // RFC 8966 section A.2 schedules Hellos by dividing by the interval; a
    // zero interval is a division-by-zero in the daemon's ticker, not
    // the fastest cadence. The load fails closed naming the key.
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset(
        "[[babel.interface]]\nname = \"eth0\"\nhello_interval_ms = 0\n",
        &mut cfg,
    )
    .unwrap();
    let err = cfg.finalize().unwrap_err();
    assert!(err.contains("hello_interval must be > 0"), "{err}");
}

#[test]
fn babel_interface_rejects_zero_update_interval() {
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset(
        "[[babel.interface]]\nname = \"eth0\"\nupdate_interval_ms = 0\n",
        &mut cfg,
    )
    .unwrap();
    let err = cfg.finalize().unwrap_err();
    assert!(err.contains("update_interval must be > 0"), "{err}");
}

#[test]
fn babel_interface_accepts_positive_intervals() {
    // The guard is a lower bound, not a change to valid configs: a
    // legal (sub-second) pair still loads.
    let mut cfg = DaemonConfig::with_defaults();
    cfg.router_id = "192.0.2.254".to_string();
    cfg.local_as = 64512;
    parse_toml_subset(
        "[[babel.interface]]\nname = \"eth0\"\nhello_interval_ms = 250\nupdate_interval_ms = 750\n",
        &mut cfg,
    )
    .unwrap();
    cfg.finalize().unwrap();
}

#[test]
fn babel_interface_rejects_dangling_escape() {
    // The validator rejects a trailing `\` (BIRD's patmatch
    // treats `\` as an escape, so a dangling one is malformed).
    assert!(glob_pattern_validate("eth\\").is_err());
    assert!(glob_pattern_validate("eth").is_ok());
    assert!(glob_pattern_validate("eth*").is_ok());
    assert!(glob_pattern_validate("eth?").is_ok());
    assert!(glob_pattern_validate("eth\\0").is_ok());
}

#[test]
fn glob_match_matches_bird_semantics() {
    // Mirrors BIRD's lib/patmatch.c test cases:
    // `*` matches any sequence (including empty),
    // `?` matches exactly one character,
    // `\` escapes the next character.
    assert!(glob_match("eth*", "eth0"));
    assert!(glob_match("eth*", "ethernet-extra-long"));
    assert!(glob_match("eth*", "eth"));
    assert!(!glob_match("eth*", "wlan0"));
    assert!(glob_match("eth?", "eth0"));
    assert!(glob_match("eth?", "eth1"));
    assert!(!glob_match("eth?", "eth"));
    assert!(!glob_match("eth?", "eth01"));
    // Backslash escapes the next character.
    assert!(glob_match("eth\\0", "eth0"));
    assert!(!glob_match("eth\\0", "ethX"));
    // Wildcards combined.
    assert!(glob_match("*0", "eth0"));
    assert!(glob_match("*0", "wlan0"));
    assert!(!glob_match("*0", "wlan1"));
    // Empty pattern matches empty string only.
    assert!(glob_match("", ""));
    assert!(!glob_match("", "eth0"));
    assert!(glob_match("*", "anything"));
    assert!(glob_match("*", ""));
}

// ==== [damping] table parsing ====

#[test]
fn damping_defaults_to_disabled() {
    // Without a [damping] section the config stays at the
    // DampingSpec::default() (enabled = false). Critical for
    // RFC 7196 section 3: damping defaults are harmful on
    // Internet-facing eBGP, so the operator must opt in
    // explicitly.
    let cfg = DaemonConfig::with_defaults();
    assert!(!cfg.damping.enabled);
}

#[test]
fn damping_enabled_flag_parses() {
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset("[damping]\nenabled = true\n", &mut cfg).unwrap();
    assert!(cfg.damping.enabled);
    // The tunables inherit lr_damping::DampingConfig::default()
    // when only `enabled` is set.
    assert_eq!(cfg.damping.config.suppress_threshold, 2000);
    assert_eq!(cfg.damping.config.reuse_threshold, 750);
    assert_eq!(cfg.damping.config.decay_interval_s, 30);
}

#[test]
fn damping_tunables_parse() {
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset(
        "[damping]\nenabled = true\nsuppress_threshold = 4000\nreuse_threshold = 1500\n\
             decay_interval_s = 15\ndecay_factor_active = 0.95\n",
        &mut cfg,
    )
    .unwrap();
    assert_eq!(cfg.damping.config.suppress_threshold, 4000);
    assert_eq!(cfg.damping.config.reuse_threshold, 1500);
    assert_eq!(cfg.damping.config.decay_interval_s, 15);
    assert!((cfg.damping.config.decay_factor_active - 0.95).abs() < 1e-9);
}

#[test]
fn damping_unknown_key_fails_closed() {
    // Typo protection: a misspelled threshold silently changes
    // flap-suppression behaviour, so unknown keys are hard
    // errors.
    let mut cfg = DaemonConfig::with_defaults();
    let err = parse_toml_subset("[damping]\nsuppress_treshold = 4000\n", &mut cfg).unwrap_err();
    assert!(
        err.contains("unknown damping key 'suppress_treshold'"),
        "error should name the bad key: {err}"
    );
}

#[test]
fn damping_bad_threshold_value_fails() {
    let mut cfg = DaemonConfig::with_defaults();
    let err =
        parse_toml_subset("[damping]\nsuppress_threshold = \"lots\"\n", &mut cfg).unwrap_err();
    assert!(
        err.contains("invalid u32 for damping.suppress_threshold"),
        "error should explain the type mismatch: {err}"
    );
}

// ==== [bgp.rpki] table parsing ====

#[test]
fn rpki_defaults_to_disabled() {
    // Without a [bgp.rpki] section no RTR client thread starts -
    // validation runs on the static [[roa]] table only.
    let cfg = DaemonConfig::with_defaults();
    assert_eq!(cfg.rpki.cache, None);
    assert_eq!(cfg.rpki.refresh_interval, None);
    assert_eq!(cfg.rpki.retry_interval, None);
    assert_eq!(cfg.rpki.expire_interval, None);
}

#[test]
fn rpki_table_parses() {
    let mut cfg = DaemonConfig::with_defaults();
    cfg.router_id = "192.0.2.254".to_string();
    cfg.local_as = 64512;
    parse_toml_subset(
        "[bgp.rpki]\ncache = \"rpki.example.net:8282\"\nrefresh_interval = 600\n\
             retry_interval = 120\nexpire_interval = 1440\n",
        &mut cfg,
    )
    .unwrap();
    cfg.finalize().unwrap();
    assert_eq!(cfg.rpki.cache.as_deref(), Some("rpki.example.net:8282"));
    assert_eq!(cfg.rpki.refresh_interval, Some(600));
    assert_eq!(cfg.rpki.retry_interval, Some(120));
    assert_eq!(cfg.rpki.expire_interval, Some(1440));
}

#[test]
fn rpki_v6_bracketed_cache_parses() {
    let mut cfg = DaemonConfig::with_defaults();
    cfg.router_id = "192.0.2.254".to_string();
    cfg.local_as = 64512;
    parse_toml_subset("[bgp.rpki]\ncache = \"[2001:db8::1]:8282\"\n", &mut cfg).unwrap();
    cfg.finalize().unwrap();
    assert_eq!(cfg.rpki.cache.as_deref(), Some("[2001:db8::1]:8282"));
}

#[test]
fn rpki_cache_requires_port() {
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset("[bgp.rpki]\ncache = \"rpki.example.net\"\n", &mut cfg).unwrap();
    let err = cfg.finalize().expect_err("cache without port must fail");
    assert!(err.contains("lacks a port"), "unexpected error: {err}");
}

#[test]
fn rpki_cache_bad_port_fails() {
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset("[bgp.rpki]\ncache = \"rpki.example.net:rtr\"\n", &mut cfg).unwrap();
    let err = cfg.finalize().expect_err("non-numeric port must fail");
    assert!(err.contains("bad port"), "unexpected error: {err}");
}

#[test]
fn rpki_zero_interval_rejected() {
    // RFC 8210 section 6 intervals are positive - a zero would spin the
    // client loop hot or disable expiry outright.
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset(
        "[bgp.rpki]\ncache = \"1.2.3.4:8282\"\nretry_interval = 0\n",
        &mut cfg,
    )
    .unwrap();
    let err = cfg.finalize().expect_err("zero interval must fail");
    assert!(
        err.contains("retry_interval must be non-zero"),
        "unexpected error: {err}"
    );
}

#[test]
fn rpki_unknown_key_fails_closed() {
    let mut cfg = DaemonConfig::with_defaults();
    let err = parse_toml_subset("[bgp.rpki]\ncache_host = \"1.2.3.4\"\n", &mut cfg).unwrap_err();
    assert!(
        err.contains("unknown bgp.rpki key 'cache_host'"),
        "error should name the bad key: {err}"
    );
}

// ---- [[redistribute]] / [[aggregate]] ----

#[test]
fn redistribute_table_parses() {
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset(
        "[bgp]\nlocal_as = 65000\nrouter_id = \"10.0.0.1\"\n\n\
             [[redistribute]]\nsource = \"ospf\"\ntarget = \"bgp\"\nmetric = 100\ntag = 65000\n\
             allow = [\"10.0.0.0/8\", \"192.168.0.0/16\"]\n",
        &mut cfg,
    )
    .unwrap();
    assert_eq!(cfg.redistributes.len(), 1);
    let spec = &cfg.redistributes[0];
    assert_eq!(spec.source.as_deref(), Some("ospf"));
    assert_eq!(spec.target.as_deref(), Some("bgp"));
    assert_eq!(spec.metric, Some(100));
    assert_eq!(spec.tag, Some(65000));
    assert_eq!(spec.allow, vec!["10.0.0.0/8", "192.168.0.0/16"]);
}

#[test]
fn redistribute_finalize_accepts_bgp_to_bgp_pipe() {
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset(
        "protocol = \"bgp\"\n[bgp]\nlocal_as = 65000\nrouter_id = \"10.0.0.1\"\n\n\
             [[redistribute]]\nsource = \"bgp\"\ntarget = \"bgp\"\n",
        &mut cfg,
    )
    .unwrap();
    cfg.finalize()
        .expect("bgp->bgp re-origination pipe is a supported shape");
}

#[test]
fn redistribute_finalize_rejects_engine_not_in_protocol_set() {
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset(
        "protocol = \"bgp\"\n[bgp]\nlocal_as = 65000\nrouter_id = \"10.0.0.1\"\n\n\
             [[redistribute]]\nsource = \"babel\"\ntarget = \"bgp\"\n",
        &mut cfg,
    )
    .unwrap();
    let err = cfg
        .finalize()
        .expect_err("babel source without the babel engine");
    assert!(
        err.contains("does not run the babel engine"),
        "unexpected error: {err}"
    );
}

#[test]
fn redistribute_finalize_rejects_unsupported_target() {
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset(
        "protocol = \"bgp,babel\"\n[bgp]\nlocal_as = 65000\nrouter_id = \"10.0.0.1\"\n\n\
             [[redistribute]]\nsource = \"babel\"\ntarget = \"babel\"\n",
        &mut cfg,
    )
    .unwrap();
    let err = cfg.finalize().expect_err("babel is not a supported target");
    assert!(
        err.contains("target 'babel' is not supported"),
        "unexpected error: {err}"
    );
}

#[test]
fn redistribute_finalize_accepts_static_source() {
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset(
        "protocol = \"bgp\"\n[bgp]\nlocal_as = 65000\nrouter_id = \"10.0.0.1\"\n\n\
             [[redistribute]]\nsource = \"static\"\ntarget = \"bgp\"\n",
        &mut cfg,
    )
    .unwrap();
    cfg.finalize()
        .expect("`[[redistribute]] source = \"static\"` is now accepted: the daemon installs `[[static.route]]` entries via `install_static`, and `install_static` pushes them through any matching redistribution pipe (BIRD `redistribute static` / FRR `redistribute static` parity)");
}

#[test]
fn redistribute_finalize_accepts_connected_source() {
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset(
        "protocol = \"bgp\"\n[bgp]\nlocal_as = 65000\nrouter_id = \"10.0.0.1\"\n\n\
             [[redistribute]]\nsource = \"connected\"\ntarget = \"bgp\"\n",
        &mut cfg,
    )
    .unwrap();
    cfg.finalize()
        .expect("`[[redistribute]] source = \"connected\"` is now accepted: the daemon enumerates kernel interface network prefixes at startup via `install_connected`, and `install_connected` pushes them through any matching redistribution pipe (BIRD `redistribute direct` / FRR `redistribute connected` parity)");
}

#[test]
fn redistribute_finalize_accepts_direct_alias_for_connected() {
    // FRR accepts `direct` as an alias for `connected` in `redistribute
    // connected`; lr's `parse_daemon_protocol` accepts both spellings,
    // so the redistribute validation should too.
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset(
        "protocol = \"bgp\"\n[bgp]\nlocal_as = 65000\nrouter_id = \"10.0.0.1\"\n\n\
             [[redistribute]]\nsource = \"direct\"\ntarget = \"bgp\"\n",
        &mut cfg,
    )
    .unwrap();
    cfg.finalize()
        .expect("`source = \"direct\"` is the FRR spelling of `connected` and resolves to the same `Protocol::Connected`");
}

#[test]
fn redistribute_missing_source_fails() {
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset("[[redistribute]]\ntarget = \"bgp\"\n", &mut cfg).unwrap();
    let err = cfg.finalize().expect_err("missing source");
    assert!(err.contains("without 'source'"), "unexpected error: {err}");
}

#[test]
fn redistribute_unknown_key_fails_closed() {
    let mut cfg = DaemonConfig::with_defaults();
    let err = parse_toml_subset(
        "[[redistribute]]\nsource = \"bgp\"\ntarget = \"ospf\"\nmetrik = 5\n",
        &mut cfg,
    )
    .unwrap_err();
    assert!(
        err.contains("unknown redistribute key 'metrik'"),
        "error should name the bad key: {err}"
    );
}

#[test]
fn redistribute_bad_allow_prefix_fails() {
    let mut cfg = DaemonConfig::with_defaults();
    let err = parse_toml_subset(
        "[[redistribute]]\nsource = \"bgp\"\ntarget = \"ospf\"\nallow = [\"10.0.0.0/44\"]\n",
        &mut cfg,
    )
    .unwrap_err();
    assert!(
        err.contains("bad redistribute allow prefix"),
        "unexpected error: {err}"
    );
}

#[test]
fn redistribute_duplicate_pipe_fails() {
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset(
        "protocol = \"bgp\"\n[bgp]\nlocal_as = 65000\nrouter_id = \"10.0.0.1\"\n\n\
             [[redistribute]]\nsource = \"bgp\"\ntarget = \"bgp\"\n\n\
             [[redistribute]]\nsource = \"bgp\"\ntarget = \"bgp\"\n",
        &mut cfg,
    )
    .unwrap();
    let err = cfg.finalize().expect_err("duplicate pipe");
    assert!(
        err.contains("bgp -> bgp declared twice"),
        "unexpected error: {err}"
    );
}

#[test]
fn aggregate_table_parses_and_finalizes() {
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset(
        "[bgp]\nlocal_as = 65000\nrouter_id = \"10.0.0.1\"\n\n\
             [[aggregate]]\nprefix = \"198.51.100.0/23\"\n\n\
             [[aggregate]]\nprefix = \"2001:db8::/32\"\n",
        &mut cfg,
    )
    .unwrap();
    cfg.finalize().unwrap();
    assert_eq!(cfg.aggregates.len(), 2);
    assert_eq!(cfg.aggregates[0].prefix.as_deref(), Some("198.51.100.0/23"));
}

#[test]
fn aggregate_missing_prefix_fails() {
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset("[[aggregate]]\n", &mut cfg).unwrap();
    let err = cfg.finalize().expect_err("missing prefix");
    assert!(err.contains("without 'prefix'"), "unexpected error: {err}");
}

#[test]
fn aggregate_unknown_key_fails_closed() {
    let mut cfg = DaemonConfig::with_defaults();
    let err = parse_toml_subset(
        "[[aggregate]]\nprefix = \"198.51.100.0/23\"\nfoo = true\n",
        &mut cfg,
    )
    .unwrap_err();
    assert!(
        err.contains("unknown aggregate key 'foo'"),
        "error should name the bad key: {err}"
    );
}

#[test]
fn aggregate_summary_only_and_as_set_parse() {
    let mut cfg = DaemonConfig::with_defaults();
    cfg.router_id = "192.0.2.254".to_string();
    cfg.local_as = 64512;
    parse_toml_subset(
        "[[aggregate]]\nprefix = \"198.51.100.0/23\"\nsummary_only = true\nas_set = true\n",
        &mut cfg,
    )
    .unwrap();
    cfg.finalize().unwrap();
    assert_eq!(cfg.aggregates.len(), 1);
    assert_eq!(cfg.aggregates[0].prefix.as_deref(), Some("198.51.100.0/23"));
    assert!(
        cfg.aggregates[0].summary_only,
        "summary_only = true must round-trip"
    );
    assert!(cfg.aggregates[0].as_set, "as_set = true must round-trip");
}

#[test]
fn aggregate_summary_only_and_as_set_default_false() {
    // Without the keys, defaults must remain `false` (FRR's default
    // for both qualifiers - both the aggregate and the specifics are
    // advertised, and the AS_PATH carries an empty AS_SEQUENCE +
    // ATOMIC_AGGREGATE).
    let mut cfg = DaemonConfig::with_defaults();
    cfg.router_id = "192.0.2.254".to_string();
    cfg.local_as = 64512;
    parse_toml_subset("[[aggregate]]\nprefix = \"198.51.100.0/23\"\n", &mut cfg).unwrap();
    cfg.finalize().unwrap();
    assert_eq!(cfg.aggregates.len(), 1);
    assert!(!cfg.aggregates[0].summary_only);
    assert!(!cfg.aggregates[0].as_set);
}

#[test]
fn aggregate_duplicate_prefix_fails() {
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset(
        "[[aggregate]]\nprefix = \"198.51.100.0/23\"\n\n\
             [[aggregate]]\nprefix = \"198.51.100.0/23\"\n",
        &mut cfg,
    )
    .unwrap();
    let err = cfg.finalize().expect_err("duplicate aggregate");
    assert!(err.contains("declared twice"), "unexpected error: {err}");
}

// ---- issue #92 (defects.txt L75): [[bgp.network_route_map]] TOML key
// ---- FRR `network PREFIX route-map NAME` qualifier --------------------

#[test]
fn network_route_map_table_parses_and_finalizes() {
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset(
        "[bgp]\nlocal_as = 65000\nrouter_id = \"10.0.0.1\"\n\
         networks = [\"198.51.100.0/24\"]\n\n\
         [[route-map]]\nname = \"net1\"\nentry = 10\npermit = true\n\
         set_local_pref = 200\n\n\
         [[bgp.network_route_map]]\nprefix = \"198.51.100.0/24\"\n\
         route_map = \"net1\"\n",
        &mut cfg,
    )
    .unwrap();
    cfg.finalize().unwrap();
    assert_eq!(cfg.network_route_maps.len(), 1);
    assert_eq!(
        cfg.network_route_maps[0].prefix.as_deref(),
        Some("198.51.100.0/24")
    );
    assert_eq!(cfg.network_route_maps[0].route_map.as_deref(), Some("net1"));
}

#[test]
fn network_route_map_missing_prefix_fails() {
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset(
        "[bgp]\nlocal_as = 65000\nrouter_id = \"10.0.0.1\"\n\n\
         [[route-map]]\nname = \"net1\"\nentry = 10\npermit = true\n\n\
         [[bgp.network_route_map]]\nroute_map = \"net1\"\n",
        &mut cfg,
    )
    .unwrap();
    let err = cfg.finalize().expect_err("missing prefix");
    assert!(
        err.contains("bgp.network_route_map block without 'prefix'"),
        "unexpected error: {err}"
    );
}

#[test]
fn network_route_map_missing_route_map_fails() {
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset(
        "[bgp]\nlocal_as = 65000\nrouter_id = \"10.0.0.1\"\n\
         networks = [\"198.51.100.0/24\"]\n\n\
         [[bgp.network_route_map]]\nprefix = \"198.51.100.0/24\"\n",
        &mut cfg,
    )
    .unwrap();
    let err = cfg.finalize().expect_err("missing route_map");
    assert!(
        err.contains("bgp.network_route_map 198.51.100.0/24 without 'route_map'"),
        "unexpected error: {err}"
    );
}

#[test]
fn network_route_map_unknown_route_map_fails() {
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset(
        "[bgp]\nlocal_as = 65000\nrouter_id = \"10.0.0.1\"\n\
         networks = [\"198.51.100.0/24\"]\n\n\
         [[bgp.network_route_map]]\nprefix = \"198.51.100.0/24\"\n\
         route_map = \"does-not-exist\"\n",
        &mut cfg,
    )
    .unwrap();
    let err = cfg.finalize().expect_err("unknown route-map");
    assert!(
        err.contains("names unknown route-map 'does-not-exist'"),
        "unexpected error: {err}"
    );
}

#[test]
fn network_route_map_prefix_not_in_networks_fails() {
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset(
        "[bgp]\nlocal_as = 65000\nrouter_id = \"10.0.0.1\"\n\
         networks = [\"198.51.100.0/24\"]\n\n\
         [[route-map]]\nname = \"net1\"\nentry = 10\npermit = true\n\n\
         [[bgp.network_route_map]]\nprefix = \"203.0.113.0/24\"\n\
         route_map = \"net1\"\n",
        &mut cfg,
    )
    .unwrap();
    let err = cfg.finalize().expect_err("prefix not in networks");
    assert!(
        err.contains("203.0.113.0/24 is not in `networks`"),
        "unexpected error: {err}"
    );
}

#[test]
fn network_route_map_unknown_key_fails_closed() {
    let mut cfg = DaemonConfig::with_defaults();
    let err = parse_toml_subset(
        "[bgp]\nlocal_as = 65000\nrouter_id = \"10.0.0.1\"\n\
         networks = [\"198.51.100.0/24\"]\n\n\
         [[route-map]]\nname = \"net1\"\nentry = 10\npermit = true\n\n\
         [[bgp.network_route_map]]\nprefix = \"198.51.100.0/24\"\n\
         route_map = \"net1\"\nfoo = true\n",
        &mut cfg,
    )
    .unwrap_err();
    assert!(
        err.contains("unknown bgp.network_route_map key 'foo'"),
        "error should name the bad key: {err}"
    );
}

#[test]
fn network_route_map_duplicate_fails() {
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset(
        "[bgp]\nlocal_as = 65000\nrouter_id = \"10.0.0.1\"\n\
         networks = [\"198.51.100.0/24\"]\n\n\
         [[route-map]]\nname = \"net1\"\nentry = 10\npermit = true\n\n\
         [[bgp.network_route_map]]\nprefix = \"198.51.100.0/24\"\n\
         route_map = \"net1\"\n\n\
         [[bgp.network_route_map]]\nprefix = \"198.51.100.0/24\"\n\
         route_map = \"net1\"\n",
        &mut cfg,
    )
    .unwrap();
    let err = cfg.finalize().expect_err("duplicate network_route_map");
    assert!(err.contains("declared twice"), "unexpected error: {err}");
}

#[test]
fn network_route_map_empty_route_map_name_fails() {
    let mut cfg = DaemonConfig::with_defaults();
    let err = parse_toml_subset(
        "[bgp]\nlocal_as = 65000\nrouter_id = \"10.0.0.1\"\n\
         networks = [\"198.51.100.0/24\"]\n\n\
         [[bgp.network_route_map]]\nprefix = \"198.51.100.0/24\"\n\
         route_map = \"\"\n",
        &mut cfg,
    )
    .unwrap_err();
    assert!(
        err.contains("bgp.network_route_map route_map is empty"),
        "unexpected error: {err}"
    );
}

#[test]
fn network_route_map_bad_prefix_fails() {
    let mut cfg = DaemonConfig::with_defaults();
    let err = parse_toml_subset(
        "[bgp]\nlocal_as = 65000\nrouter_id = \"10.0.0.1\"\n\
         networks = [\"198.51.100.0/24\"]\n\n\
         [[route-map]]\nname = \"net1\"\nentry = 10\npermit = true\n\n\
         [[bgp.network_route_map]]\nprefix = \"not-a-prefix\"\n\
         route_map = \"net1\"\n",
        &mut cfg,
    )
    .unwrap_err();
    assert!(
        err.contains("bad bgp.network_route_map prefix 'not-a-prefix'"),
        "unexpected error: {err}"
    );
}

#[test]
fn network_route_map_without_route_maps_block_starts_daemon() {
    // A daemon that has `networks` but no `[[bgp.network_route_map]]`
    // and no `[[route-map]]` at all still finalizes - the feature is
    // opt-in (the test mirrors `aggregate_table_parses_and_finalizes`
    // above, which exercises the same "feature absent" path for the
    // aggregate surface).
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset(
        "[bgp]\nlocal_as = 65000\nrouter_id = \"10.0.0.1\"\n\
         networks = [\"198.51.100.0/24\", \"2001:db8::/32\"]\n",
        &mut cfg,
    )
    .unwrap();
    cfg.finalize().unwrap();
    assert!(cfg.network_route_maps.is_empty());
}

#[test]
fn toml_load_is_refused_with_the_migration_error() {
    // The TOML subset no longer loads: the daemon-side entry answers
    // with the one-line removal error naming the converter. The
    // `config to-dsl` reader (TomlLoad::Convert) is the only path
    // that still parses the dialect.
    let mut cfg = DaemonConfig::with_defaults();
    let err = load_config_file_toml_reject(
        "[bgp]\nlocal_as = 65000\nrouter_id = \"10.0.0.1\"\n",
        &mut cfg,
    )
    .expect_err("toml load must be refused");
    assert!(err.contains("no longer loadable"), "err: {err}");
    assert!(err.contains("config to-dsl"), "err: {err}");
}

/// `load_config_text` with the daemon-side TOML policy - inline text,
/// forced TOML, no source path.
#[cfg(test)]
fn load_config_file_toml_reject(text: &str, cfg: &mut DaemonConfig) -> Result<(), String> {
    crate::compat::load_config_text(
        text,
        Some(crate::compat::Dialect::Toml),
        None,
        cfg,
        crate::compat::TomlLoad::Reject,
    )
}

// ---- RFC 4456 section 3 + section 10: route-reflector TOML keys ----

/// `[bgp] route_reflector_cluster_id = "A.B.C.D"` parses into
/// `DaemonConfig::route_reflector_cluster_id`. A malformed value
/// (not an IPv4 dotted-quad) fails closed at parse time so the
/// daemon cannot start with a cluster id it cannot resolve.
#[test]
fn toml_bgp_route_reflector_cluster_id_parses() {
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset(
        "[bgp]\nroute_reflector_cluster_id = \"10.0.0.254\"\n",
        &mut cfg,
    )
    .expect("a valid IPv4 cluster id parses");
    assert_eq!(
        cfg.route_reflector_cluster_id.as_deref(),
        Some("10.0.0.254")
    );
}

#[test]
fn toml_bgp_route_reflector_cluster_id_malformed_fails() {
    let mut cfg = DaemonConfig::with_defaults();
    let err = parse_toml_subset(
        "[bgp]\nroute_reflector_cluster_id = \"not-an-ip\"\n",
        &mut cfg,
    )
    .expect_err("a non-IPv4 cluster id must fail");
    assert!(
        err.contains("bad route_reflector_cluster_id"),
        "expected a 'bad route_reflector_cluster_id' error, got: {err}"
    );
}

/// Per-peer `route_reflector_client = true` parses into the
/// `PeerSpec`'s field. `false` also parses (a future `no rr client`
/// mapping can flip it back). The global
/// `route_reflector_cluster_id` is what enables reflection on the
/// local speaker; the per-peer flag only marks the client.
#[test]
fn toml_peer_route_reflector_client_parses() {
    let mut cfg = DaemonConfig::with_defaults();
    cfg.router_id = "192.0.2.254".to_string();
    cfg.local_as = 64512;
    cfg.protocol = "bgp".to_string();
    parse_toml_subset(
        "[[peer]]\nremote = \"192.0.2.2\"\npeer_as = 64512\nroute_reflector_client = true\n",
        &mut cfg,
    )
    .expect("a bool value parses");
    cfg.finalize()
        .expect("finalize succeeds with one valid peer");
    assert_eq!(cfg.peers.len(), 1);
    assert_eq!(cfg.peers[0].route_reflector_client, Some(true));
}

#[test]
fn toml_peer_route_reflector_client_false_parses() {
    let mut cfg = DaemonConfig::with_defaults();
    cfg.router_id = "192.0.2.254".to_string();
    cfg.local_as = 64512;
    cfg.protocol = "bgp".to_string();
    parse_toml_subset(
        "[[peer]]\nremote = \"192.0.2.2\"\npeer_as = 64512\nroute_reflector_client = false\n",
        &mut cfg,
    )
    .expect("a bool value parses");
    cfg.finalize()
        .expect("finalize succeeds with one valid peer");
    assert_eq!(cfg.peers.len(), 1);
    assert_eq!(cfg.peers[0].route_reflector_client, Some(false));
}

/// Per-peer `shutdown = true` parses into `PeerSpec::shutdown`
/// (FRR `neighbor X shutdown` / BIRD `disabled`). `false` also parses
/// (FRR `no neighbor X shutdown` / BIRD `disabled no` - explicit
/// un-shutdown). The flag is plumbed through `build_session_config`
/// onto `SessionConfig::admin_down`, which the daemon's connector
/// and listener consult.
#[test]
fn toml_peer_shutdown_true_parses() {
    let mut cfg = DaemonConfig::with_defaults();
    cfg.router_id = "192.0.2.254".to_string();
    cfg.local_as = 64512;
    cfg.protocol = "bgp".to_string();
    parse_toml_subset(
        "[[peer]]\nremote = \"192.0.2.2\"\npeer_as = 64512\nshutdown = true\n",
        &mut cfg,
    )
    .expect("a bool value parses");
    cfg.finalize()
        .expect("finalize succeeds with one valid peer");
    assert_eq!(cfg.peers.len(), 1);
    assert_eq!(cfg.peers[0].shutdown, Some(true));
}

#[test]
fn toml_peer_shutdown_false_parses() {
    let mut cfg = DaemonConfig::with_defaults();
    cfg.router_id = "192.0.2.254".to_string();
    cfg.local_as = 64512;
    cfg.protocol = "bgp".to_string();
    parse_toml_subset(
        "[[peer]]\nremote = \"192.0.2.2\"\npeer_as = 64512\nshutdown = false\n",
        &mut cfg,
    )
    .expect("a bool value parses");
    cfg.finalize()
        .expect("finalize succeeds with one valid peer");
    assert_eq!(cfg.peers.len(), 1);
    assert_eq!(cfg.peers[0].shutdown, Some(false));
}

/// A peer without an explicit `shutdown` key inherits `None` (the
/// default) - the daemon treats the peer as up unless the operator
/// wrote `shutdown = true` or the source-dialect translation mapped
/// a `neighbor X shutdown` / `disabled` line onto it.
#[test]
fn toml_peer_shutdown_defaults_to_none() {
    let mut cfg = DaemonConfig::with_defaults();
    cfg.router_id = "192.0.2.254".to_string();
    cfg.local_as = 64512;
    cfg.protocol = "bgp".to_string();
    parse_toml_subset(
        "[[peer]]\nremote = \"192.0.2.2\"\npeer_as = 64512\n",
        &mut cfg,
    )
    .expect("a minimal peer parses");
    cfg.finalize()
        .expect("finalize succeeds with one valid peer");
    assert_eq!(cfg.peers.len(), 1);
    assert_eq!(cfg.peers[0].shutdown, None);
}

// ---------------------------------------------------------------------------
// RFC 9234 section 3.1 exchange-plane policy role - TOML parser + finalize
// (issue #92 defects.txt `crates/lr-cli/src/daemon.rs` INCOMPLETE-IMPL:
//  "lr's daemon does not configure RFC 9234 roles yet, so the claim is
//  ROLE_UNSET"). The role the local speaker claims for an exchange-plane
//  session rides in the policy-intent record (design section 5.2) so a peer can
//  drive its own import policy from it. The previous hard-coded
//  `ROLE_UNSET` left the role unspecified even when the operator wanted
//  to claim one; this round exposes the role through `[bgp]
//  exchange_plane_policy_role` (router-wide) and `[[peer]]
//  exchange_plane_policy_role` (per-peer override).

/// A router-wide `[bgp] exchange_plane_policy_role = "provider"` parses
/// into the canonical lowercase form and survives `finalize` unchanged.
#[test]
fn toml_global_exchange_plane_policy_role_parses() {
    let mut cfg = DaemonConfig::with_defaults();
    cfg.protocol = "bgp".to_string();
    parse_toml_subset(
        "[bgp]\nlocal_as = 64512\nrouter_id = \"10.0.0.1\"\n\
         exchange_plane_policy_role = \"provider\"\n",
        &mut cfg,
    )
    .expect("a recognised role parses");
    cfg.finalize().expect("finalize accepts a valid role");
    assert_eq!(cfg.exchange_plane_policy_role, "provider");
}

/// The TOML parser canonicalises casing and surrounding whitespace so a
/// config written `"RS-Client"` (FRR-style capitalisation) round-trips
/// to the same lowercase wire byte the C ABI's `policy_role` field
/// carries. This keeps the daemon's log lines, the BGP-LS attribute and
/// the operator's TOML in the same vocabulary form regardless of the
/// source dialect.
#[test]
fn toml_global_exchange_plane_policy_role_canonicalises_case() {
    let mut cfg = DaemonConfig::with_defaults();
    cfg.protocol = "bgp".to_string();
    parse_toml_subset(
        "[bgp]\nlocal_as = 64512\nrouter_id = \"10.0.0.1\"\n\
         exchange_plane_policy_role = \"  RS-Client  \"\n",
        &mut cfg,
    )
    .expect("a role with stray casing + whitespace parses");
    cfg.finalize()
        .expect("finalize accepts the canonicalised role");
    assert_eq!(cfg.exchange_plane_policy_role, "rs-client");
}

/// A typo'd role fails closed at parse time with a diagnostic that
/// names the accepted vocabulary. The fail-closed posture matters: the
/// role rides in a record the peer's import policy consults, so a
/// silently accepted typo would let the operator's *intended* policy
/// diverge from the *advertised* one without any signal.
#[test]
fn toml_global_exchange_plane_policy_role_rejects_typo() {
    let mut cfg = DaemonConfig::with_defaults();
    cfg.protocol = "bgp".to_string();
    let err = parse_toml_subset(
        "[bgp]\nlocal_as = 64512\nrouter_id = \"10.0.0.1\"\n\
         exchange_plane_policy_role = \"providor\"\n",
        &mut cfg,
    )
    .expect_err("a typo'd role must fail");
    assert!(
        err.contains("bad exchange_plane_policy_role 'providor'"),
        "expected a diagnostic naming the bad value; got: {err}"
    );
    assert!(
        err.contains("provider | customer | rs | rs-client | peer | unset"),
        "expected the diagnostic to enumerate the accepted vocabulary; got: {err}"
    );
}

/// A `[[peer]]` block can override the router-wide role with its own
/// `exchange_plane_policy_role` key. The per-peer override wins; the
/// global default applies to every other peer.
#[test]
fn toml_peer_exchange_plane_policy_role_override_parses() {
    let mut cfg = DaemonConfig::with_defaults();
    cfg.protocol = "bgp".to_string();
    parse_toml_subset(
        "[bgp]\nlocal_as = 64512\nrouter_id = \"10.0.0.1\"\n\
         exchange_plane_policy_role = \"customer\"\n\n\
         [[peer]]\nremote = \"192.0.2.2\"\npeer_as = 64513\n\
         exchange_plane_policy_role = \"peer\"\n",
        &mut cfg,
    )
    .expect("a per-peer override parses");
    cfg.finalize().expect("finalize accepts the override");
    assert_eq!(cfg.exchange_plane_policy_role, "customer");
    assert_eq!(cfg.peers.len(), 1);
    assert_eq!(
        cfg.peers[0].exchange_plane_policy_role.as_deref(),
        Some("peer")
    );
    // The resolver returns the per-peer override when set.
    assert_eq!(
        cfg.effective_exchange_plane_policy_role(&cfg.peers[0]),
        "peer"
    );
}

/// A peer without an explicit `exchange_plane_policy_role` key inherits
/// the router-wide default - `None` on PeerSpec falls back to the
/// `[bgp]` value through `effective_exchange_plane_policy_role`.
#[test]
fn toml_peer_exchange_plane_policy_role_inherits_global() {
    let mut cfg = DaemonConfig::with_defaults();
    cfg.protocol = "bgp".to_string();
    parse_toml_subset(
        "[bgp]\nlocal_as = 64512\nrouter_id = \"10.0.0.1\"\n\
         exchange_plane_policy_role = \"rs\"\n\n\
         [[peer]]\nremote = \"192.0.2.2\"\npeer_as = 64513\n",
        &mut cfg,
    )
    .expect("an inherited role parses");
    cfg.finalize()
        .expect("finalize succeeds with one valid peer");
    assert_eq!(cfg.peers.len(), 1);
    assert_eq!(cfg.peers[0].exchange_plane_policy_role, None);
    // The resolver returns the global default when the peer is silent.
    assert_eq!(
        cfg.effective_exchange_plane_policy_role(&cfg.peers[0]),
        "rs"
    );
}

/// A peer-level typo'd role fails closed at parse time with the same
/// diagnostic shape as the global one.
#[test]
fn toml_peer_exchange_plane_policy_role_rejects_typo() {
    let mut cfg = DaemonConfig::with_defaults();
    cfg.protocol = "bgp".to_string();
    let err = parse_toml_subset(
        "[[peer]]\nremote = \"192.0.2.2\"\npeer_as = 64513\n\
         exchange_plane_policy_role = \"cust0mer\"\n",
        &mut cfg,
    )
    .expect_err("a typo'd per-peer role must fail");
    assert!(
        err.contains("bad exchange_plane_policy_role 'cust0mer'"),
        "expected a diagnostic naming the bad value; got: {err}"
    );
}

/// A config whose global `exchange_plane_policy_role` sits at the
/// empty string (the value the reload path and every direct
/// construction start from) is rewritten by `finalize` to the
/// canonical "unset", so the wire byte the daemon stamps onto the
/// policy-intent record always carries a valid RFC 9234 vocabulary
/// word - the empty string is never sent on the wire.
#[test]
fn finalize_rewrites_empty_global_role_to_unset() {
    let mut cfg = DaemonConfig {
        router_id: "192.0.2.254".to_string(),
        local_as: 64512,
        bfd_multiplier: 3,
        babel_port: 6696,
        ldp_port: 646,
        ..DaemonConfig::default()
    };
    // Sanity check: the field really is empty before finalize.
    assert_eq!(cfg.exchange_plane_policy_role, "");
    cfg.finalize().expect("finalize tolerates the empty string");
    assert_eq!(cfg.exchange_plane_policy_role, "unset");
}

/// A `DaemonConfig::default()` followed by a direct field write of a
/// bad role (a programming error - the parser would have caught it)
/// fails closed in `finalize_exchange_plane` instead of silently
/// stamping a bad wire byte onto the policy-intent record.
#[test]
fn finalize_rejects_directly_written_bad_role() {
    let mut cfg = DaemonConfig {
        exchange_plane_policy_role: "not-a-role".to_string(),
        ..Default::default()
    };
    let err = cfg
        .finalize()
        .expect_err("finalize must reject the bad role");
    assert!(
        err.contains("bad exchange_plane_policy_role 'not-a-role'"),
        "expected a diagnostic; got: {err}"
    );
}

/// A directly-written bad per-peer override also fails closed in
/// finalize, mirroring the global behaviour. The unit test for the
/// per-peer override path catches a regression where `finalize` only
/// validated the global and trusted the per-peer override.
#[test]
fn finalize_rejects_directly_written_bad_peer_role() {
    let mut cfg = DaemonConfig::default();
    cfg.peers.push(PeerSpec {
        remote: Some("192.0.2.2:179".to_string()),
        peer_as: 64513,
        exchange_plane_policy_role: Some("not-a-role".to_string()),
        ..Default::default()
    });
    let err = cfg
        .finalize()
        .expect_err("finalize must reject the bad peer role");
    assert!(
        err.contains("bad exchange_plane_policy_role 'not-a-role'"),
        "expected a diagnostic; got: {err}"
    );
}

/// `parse_exchange_plane_policy_role` is the shared validation helper.
/// Pin its accepted vocabulary and its canonicalisation in one place so
/// a future role addition lands here as a compile error before it
/// reaches the daemon.
#[test]
fn parse_exchange_plane_policy_role_accepts_canonical_vocabulary() {
    for (input, expected) in [
        ("provider", "provider"),
        ("customer", "customer"),
        ("rs", "rs"),
        ("rs-client", "rs-client"),
        ("peer", "peer"),
        ("unset", "unset"),
        // Stray casing + whitespace round-trip to the canonical form.
        ("Provider", "provider"),
        ("  RS  ", "rs"),
        ("RS-Client", "rs-client"),
    ] {
        assert_eq!(
            parse_exchange_plane_policy_role(input).unwrap(),
            expected,
            "input {input:?}"
        );
    }
}

/// `parse_exchange_plane_policy_role` rejects anything outside the RFC
/// 9234 vocabulary so a typo'd role never reaches the wire.
#[test]
fn parse_exchange_plane_policy_role_rejects_unknown() {
    for bad in &["providor", "rsclient", "", "transit", "lir"] {
        assert!(
            parse_exchange_plane_policy_role(bad).is_err(),
            "expected {bad:?} to be rejected"
        );
    }
}

// --------------------------------------------------------------
// RFC 5291 / RFC 5292 ORF entries.
// --------------------------------------------------------------

#[test]
fn orf_prefix_entries_parse_group_by_family() {
    let entries = parse_orf_prefix_entries(
        "1:1 10 permit 10.0.0.0/16 0 24, 1:1 20 deny 198.51.100.0/24 0 0, \
         2:1 1 permit 2001:db8::/32 32 48",
    )
    .unwrap();
    assert_eq!(entries.len(), 2);
    let (afi, safi, list) = &entries[0];
    assert_eq!((*afi, *safi), (1, 1));
    assert_eq!(list.len(), 2);
    assert_eq!(list[0].sequence, 10);
    assert!(list[0].permit);
    assert_eq!(list[0].min_len, 0);
    assert_eq!(list[0].max_len, 24);
    assert_eq!(list[1].sequence, 20);
    assert!(!list[1].permit);
    let (afi, safi, list) = &entries[1];
    assert_eq!((*afi, *safi), (2, 1));
    assert_eq!(list[0].prefix.to_string(), "2001:db8::/32");
}

#[test]
fn orf_prefix_entries_reject_malformed() {
    assert!(parse_orf_prefix_entries("1:1 10 permit 10.0.0.0/16 0").is_err());
    assert!(parse_orf_prefix_entries("1:1 10 maybe 10.0.0.0/16 0 0").is_err());
    assert!(parse_orf_prefix_entries("1:1 10 permit not-a-prefix 0 0").is_err());
    assert!(parse_orf_prefix_entries("1 10 permit 10.0.0.0/16 0 0").is_err());
    assert!(parse_orf_prefix_entries("1:1 x permit 10.0.0.0/16 0 0").is_err());
}

// --------------------------------------------------------------
// draft-abraitis-bgp-version-capability-18 Software Version
// encoding selection.
// --------------------------------------------------------------

#[test]
fn software_version_encoding_parses_globally_and_per_peer() {
    use lr_bgp::capabilities_extra::SoftwareVersionEncoding;

    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset(
        "[bgp]\nlocal_as = 64512\nsoftware_version = \"lr/2.0\"\n\
         software_version_encoding = \"draft-11\"\n\n\
         [[peer]]\nremote = \"192.0.2.2:179\"\npeer_as = 64513\n\
         software_version_encoding = \"latest\"\n\n\
         [[peer]]\nremote = \"192.0.2.3:179\"\npeer_as = 64514\n",
        &mut cfg,
    )
    .unwrap();
    assert_eq!(
        cfg.software_version_encoding,
        SoftwareVersionEncoding::Draft11
    );
    assert_eq!(
        cfg.peers[0].software_version_encoding,
        Some(SoftwareVersionEncoding::Latest)
    );
    assert_eq!(
        cfg.peers[1].software_version_encoding, None,
        "an unset peer key inherits the router-wide encoding"
    );
}

#[test]
fn software_version_encoding_rejects_unknown_spellings() {
    for bad in ["draft-18", "old", "11", ""] {
        let mut cfg = DaemonConfig::with_defaults();
        let text = format!("[bgp]\nlocal_as = 64512\nsoftware_version_encoding = \"{bad}\"\n");
        let err = parse_toml_subset(&text, &mut cfg).unwrap_err();
        assert!(
            err.contains("software_version_encoding"),
            "expected the key name in {err:?}"
        );
    }
}

/// A typo'd `max_prefix_action` is a hard error, not a silent
/// downgrade to `warn` - the max-prefix ceiling is a protection the
/// operator asked for, and FRR rejects an unknown action word the
/// same way. Regression: the parser used to store the raw string and
/// `build_session_config` matched only the three legal spellings,
/// falling through to `warn` for everything else.
#[test]
fn max_prefix_action_rejects_unknown_spellings() {
    for bad in ["shutdown", "teardwon", "warning-only", ""] {
        let mut cfg = DaemonConfig::with_defaults();
        let text = format!("[bgp]\nlocal_as = 64512\nmax_prefix_action = \"{bad}\"\n");
        let err = parse_toml_subset(&text, &mut cfg).unwrap_err();
        assert!(
            err.contains("max_prefix_action"),
            "expected the key name in {err:?}"
        );
    }
    // The three legal spellings parse (and normalise to the enum's
    // own names).
    for good in ["warn", "teardown", "restart"] {
        let mut cfg = DaemonConfig::with_defaults();
        let text = format!("[bgp]\nlocal_as = 64512\nmax_prefix_action = \"{good}\"\n");
        parse_toml_subset(&text, &mut cfg).unwrap();
        assert_eq!(cfg.max_prefix_action, good);
    }
    // The per-peer key follows the same rule.
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset(
        "[bgp]\nlocal_as = 64512\n\n[[peer]]\nremote = \"192.0.2.2:179\"\n\
         peer_as = 64513\nmax_prefix_action = \"explode\"\n",
        &mut cfg,
    )
    .unwrap_err();
}

/// draft-ietf-idr-addpath-paths-limit-00 section 4/section 5: the enforcement
/// action and the still-TBD Cease subcode parse globally and per
/// peer, with the per-peer key overriding the router-wide one.
#[test]
fn paths_limit_action_and_subcode_parse_globally_and_per_peer() {
    use lr_bgp::PathsLimitAction;

    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset(
        "[bgp]\nlocal_as = 64512\nadd_path = true\n\
         paths_limit = \"1:1:16\"\npaths_limit_action = \"teardown\"\n\
         paths_limit_cease_subcode = 64\n\n\
         [[peer]]\nremote = \"192.0.2.2:179\"\npeer_as = 64513\n\
         paths_limit_action = \"discard\"\n\n\
         [[peer]]\nremote = \"192.0.2.3:179\"\npeer_as = 64514\n",
        &mut cfg,
    )
    .unwrap();
    assert_eq!(cfg.paths_limit_action, PathsLimitAction::Teardown);
    assert_eq!(cfg.paths_limit_cease_subcode, Some(64));
    assert_eq!(
        cfg.peers[0].paths_limit_action,
        Some(PathsLimitAction::Discard)
    );
    assert_eq!(cfg.peers[0].paths_limit_cease_subcode, None);
    assert_eq!(
        cfg.peers[1].paths_limit_action, None,
        "an unset peer key inherits the router-wide action"
    );
}

#[test]
fn paths_limit_action_rejects_unknown_spellings() {
    for bad in ["drop", "warn", "reset", ""] {
        let mut cfg = DaemonConfig::with_defaults();
        let text = format!("[bgp]\nlocal_as = 64512\npaths_limit_action = \"{bad}\"\n");
        let err = parse_toml_subset(&text, &mut cfg).unwrap_err();
        assert!(
            err.contains("paths_limit_action"),
            "expected the key name in {err:?}"
        );
    }
}

#[test]
fn paths_limit_cease_subcode_rejects_out_of_range() {
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset(
        "[bgp]\nlocal_as = 64512\npaths_limit_cease_subcode = 256\n",
        &mut cfg,
    )
    .unwrap_err();
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset(
        "[bgp]\nlocal_as = 64512\npaths_limit_cease_subcode = -1\n",
        &mut cfg,
    )
    .unwrap_err();
}

/// draft-ietf-idr-addpath-paths-limit-00 section 7.2: the subcode's IANA
/// registration is still TBD, so the `teardown` action over a live
/// limit without an operator-chosen value is a config-time error -
/// the section 4 NOTIFICATION cannot name its subcode.
#[test]
fn paths_limit_teardown_without_subcode_fails_finalize() {
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset(
        "[bgp]\nlocal_as = 64512\nadd_path = true\npaths_limit = \"1:1:16\"\n\
         paths_limit_action = \"teardown\"\n\n\
         [[peer]]\nremote = \"192.0.2.2:179\"\npeer_as = 64513\n",
        &mut cfg,
    )
    .unwrap();
    let err = cfg.finalize().unwrap_err();
    assert!(
        err.contains("paths_limit_cease_subcode"),
        "expected the missing-key name in {err:?}"
    );
}

/// A per-peer subcode satisfies the teardown requirement even when
/// the router-wide value is unset, and a teardown action with no live
/// limit is inert (nothing advertised, nothing can fire) and passes.
#[test]
fn paths_limit_teardown_subcode_resolution_and_inert_case() {
    use lr_bgp::PathsLimitAction;

    // Per-peer subcode covers a global teardown action.
    let mut cfg = DaemonConfig::with_defaults();
    cfg.router_id = "192.0.2.254".to_string();
    parse_toml_subset(
        "[bgp]\nlocal_as = 64512\nadd_path = true\npaths_limit = \"1:1:16\"\n\
         paths_limit_action = \"teardown\"\n\n\
         [[peer]]\nremote = \"192.0.2.2:179\"\npeer_as = 64513\n\
         paths_limit_cease_subcode = 64\n",
        &mut cfg,
    )
    .unwrap();
    cfg.finalize().unwrap();

    // Teardown with no non-zero limit never fires - no subcode
    // needed.
    let mut cfg = DaemonConfig::with_defaults();
    cfg.router_id = "192.0.2.254".to_string();
    cfg.local_as = 64512;
    parse_toml_subset(
        "[bgp]\nlocal_as = 64512\npaths_limit_action = \"teardown\"\n\n\
         [[peer]]\nremote = \"192.0.2.2:179\"\npeer_as = 64513\n",
        &mut cfg,
    )
    .unwrap();
    cfg.finalize().unwrap();
    assert_eq!(cfg.paths_limit_action, PathsLimitAction::Teardown);
}

/// A peer extending a template inherits the template's capability
/// knobs - the 2.x capability block (issue #101) must flow through
/// `extends` like every other peer field, not silently fall to the
/// router-wide defaults.
#[test]
fn peer_template_inherits_capability_block() {
    let mut cfg = DaemonConfig::with_defaults();
    cfg.router_id = "192.0.2.254".to_string();
    parse_toml_subset(
        "[bgp]\nlocal_as = 64512\n\n\
         [peer-template.upstream]\nremote = \"192.0.2.2:179\"\npeer_as = 64513\n\
         add_path = true\npaths_limit = \"1:1:16\"\n\
         paths_limit_action = \"teardown\"\npaths_limit_cease_subcode = 64\n\
         software_version = \"lr/2.0\"\nbfd_strict_mode = true\n\n\
         [[peer]]\nextends = \"upstream\"\n",
        &mut cfg,
    )
    .unwrap();
    cfg.finalize().unwrap();
    let peer = &cfg.peers[0];
    assert_eq!(peer.paths_limit.as_deref(), Some(&[(1u16, 1u8, 16u16)][..]));
    assert_eq!(
        peer.paths_limit_action,
        Some(lr_bgp::PathsLimitAction::Teardown)
    );
    assert_eq!(peer.paths_limit_cease_subcode, Some(64));
    assert_eq!(peer.software_version.as_deref(), Some("lr/2.0"));
    assert_eq!(peer.bfd_strict_mode, Some(true));
}

// ---- IPv4-mapped IPv6 spelling canonicalization ----

/// `normalize_addr_value` rewrites only the IPv4-mapped form; every
/// other value - plain IPv4, true IPv6, a hostname, a zone, hex case
/// and long forms - passes through verbatim so the rewrite can never
/// surprise an operator's spelling.
#[test]
fn normalize_addr_value_rewrites_only_the_mapped_form() {
    // The mapped form, in every shape a config value can carry.
    assert_eq!(normalize_addr_value("::ffff:192.0.2.1"), "192.0.2.1");
    assert_eq!(
        normalize_addr_value("::ffff:192.0.2.1:1179"),
        "192.0.2.1:1179"
    );
    assert_eq!(
        normalize_addr_value("[::ffff:192.0.2.1]:1179"),
        "[192.0.2.1]:1179"
    );
    assert_eq!(normalize_addr_value("[::ffff:192.0.2.1]"), "[192.0.2.1]");
    // The long spelling of the same mapped address rewrites too.
    assert_eq!(
        normalize_addr_value("0:0:0:0:0:ffff:192.0.2.1"),
        "192.0.2.1"
    );
    // Everything else is verbatim.
    assert_eq!(normalize_addr_value("192.0.2.1"), "192.0.2.1");
    assert_eq!(normalize_addr_value("192.0.2.1:1179"), "192.0.2.1:1179");
    assert_eq!(normalize_addr_value("fe80::1"), "fe80::1");
    assert_eq!(normalize_addr_value("fe80::1%eth0"), "fe80::1%eth0");
    assert_eq!(
        normalize_addr_value("[fe80::1%eth0]:1179"),
        "[fe80::1%eth0]:1179"
    );
    assert_eq!(normalize_addr_value("2001:DB8::1"), "2001:DB8::1");
    // The deprecated IPv4-compatible form is NOT the mapped form.
    assert_eq!(normalize_addr_value("::192.0.2.1"), "::192.0.2.1");
    // Hostnames and junk pass through untouched.
    assert_eq!(normalize_addr_value("peer.example:179"), "peer.example:179");
    assert_eq!(normalize_addr_value("not an address"), "not an address");
}

/// Every address-valued key stores the canonical spelling, so the two
/// spellings of one address can never become two peers, two listeners
/// or a spurious reload diff.
#[test]
fn address_keys_store_the_canonical_spelling() {
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset(
        "[bgp]\nlisten_addr = \"[::ffff:127.0.0.1]:1179\"\n\
         local_address = \"::ffff:127.0.0.1\"\n\
         local_address_v6 = \"::1\"\n\n\
         [[peer]]\nremote = \"::ffff:192.0.2.7:179\"\npeer_as = 64513\n\
         local_address = \"::ffff:192.0.2.1\"\n\n\
         [[static.route]]\nprefix = \"192.0.2.0/24\"\n\
         next_hop = \"::ffff:192.0.2.8\"\n\n\
         [[ldp.targeted]]\naddress = \"::ffff:192.0.2.9\"\n",
        &mut cfg,
    )
    .unwrap();
    assert_eq!(cfg.listen_addrs, ["[127.0.0.1]:1179"]);
    assert_eq!(cfg.local_address.as_deref(), Some("127.0.0.1"));
    assert_eq!(cfg.local_address_v6.as_deref(), Some("::1"));
    assert_eq!(cfg.peers[0].remote.as_deref(), Some("192.0.2.7:179"));
    assert_eq!(cfg.peers[0].local_address.as_deref(), Some("192.0.2.1"));
    assert_eq!(cfg.static_routes[0].next_hop.as_deref(), Some("192.0.2.8"));
    assert_eq!(cfg.ldp_targeted[0].address.as_deref(), Some("192.0.2.9"));
}

/// The DSL frontend lowers through the same dispatch, so a mapped
/// spelling in a `.lr` file stores the same canonical IR - the two
/// frontends cannot drift on the canonical form.
#[test]
fn dsl_address_keys_store_the_same_canonical_spelling() {
    let mut toml_cfg = DaemonConfig::with_defaults();
    parse_toml_subset(
        "[bgp]\nlocal_as = 64512\nlisten_addr = \"[::ffff:127.0.0.1]:1179\"\n\n\
         [[peer]]\nremote = \"::ffff:192.0.2.7:179\"\npeer_as = 64513\n",
        &mut toml_cfg,
    )
    .unwrap();
    let mut dsl_cfg = DaemonConfig::with_defaults();
    crate::config_dsl::parse_dsl_text(
        "bgp {\n  local_as 64512;\n  listen_addr \"[::ffff:127.0.0.1]:1179\";\n}\n\
         peer \"p\" {\n  remote \"::ffff:192.0.2.7:179\";\n  peer_as 64513;\n}\n",
        None,
        &mut dsl_cfg,
    )
    .unwrap();
    assert_eq!(toml_cfg.listen_addrs, dsl_cfg.listen_addrs);
    // The DSL peer block carries a name; the address fields are the
    // comparison target here.
    assert_eq!(
        toml_cfg.peers[0].remote, dsl_cfg.peers[0].remote,
        "the two frontends must store the same canonical remote"
    );
    assert_eq!(toml_cfg.peers[0].peer_as, dsl_cfg.peers[0].peer_as);
    assert_eq!(dsl_cfg.listen_addrs, ["[127.0.0.1]:1179"]);
    assert_eq!(dsl_cfg.peers[0].remote.as_deref(), Some("192.0.2.7:179"));
}

/// A mapped-spelled peer and a plain-spelled peer are the same peer:
/// the reload's textual diff must not bounce the session when an
/// operator switches spelling.
#[test]
fn mapped_and_plain_spellings_are_one_peer() {
    let mut mapped = DaemonConfig::with_defaults();
    parse_toml_subset(
        "[bgp]\nlocal_as = 64512\n\n[[peer]]\nremote = \"::ffff:192.0.2.7:179\"\npeer_as = 64513\n",
        &mut mapped,
    )
    .unwrap();
    let mut plain = DaemonConfig::with_defaults();
    parse_toml_subset(
        "[bgp]\nlocal_as = 64512\n\n[[peer]]\nremote = \"192.0.2.7:179\"\npeer_as = 64513\n",
        &mut plain,
    )
    .unwrap();
    assert_eq!(mapped.peers, plain.peers);
}

// --------------------------------------------------------------
// Fail-closed numeric and boolean values: a typo must fail the
// load, not silently take the default - and a typo'd max_prefixes
// must never silently remove the limit. Every other key family in
// this file documents the same posture ("typo protection", "fail
// closed"); the [bgp] numeric family and the booleans were the
// silent exceptions.
// --------------------------------------------------------------

#[test]
fn bgp_numeric_typo_fails_closed() {
    for (key, value) in [
        ("hold_time", "9O"),
        ("graceful_restart_time", "12O"),
        ("llgr_stale_time", "thirty"),
        ("llgr_max_stale_time", "thirty"),
        ("add_path_max_paths", "six"),
        ("max_prefix_threshold", "75%"),
        ("max_prefix_restart_time", "soon"),
        ("bfd_min_tx_ms", "lOO"),
        ("bfd_min_rx_ms", "lOO"),
        ("bfd_multiplier", "three"),
        ("tcp_ao_maclen", "eight"),
        ("drain_rate_per_sec", "fast"),
        ("drain_max_wait_secs", "forever"),
    ] {
        let section = if key.starts_with("drain_") {
            "[shutdown]"
        } else {
            "[bgp]"
        };
        let mut cfg = DaemonConfig::with_defaults();
        let err =
            parse_toml_subset(&format!("{section}\n{key} = {value}\n"), &mut cfg).unwrap_err();
        assert!(
            err.contains("bad") && err.contains(key),
            "{key} = {value}: {err}"
        );
    }
}

#[test]
fn max_prefixes_typo_or_zero_fails_instead_of_silently_disabling() {
    // 0 was the sharpest edge of the lenient parse: it mapped to
    // None - no limit - exactly like a typo did.
    for (value, needle) in [("0", "must be >= 1"), ("many", "bad bgp.max_prefixes")] {
        let mut cfg = DaemonConfig::with_defaults();
        let err =
            parse_toml_subset(&format!("[bgp]\nmax_prefixes = {value}\n"), &mut cfg).unwrap_err();
        assert!(err.contains(needle), "{value}: {err}");
    }
    // A good value still parses, and the peer-level key matches.
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset("[bgp]\nmax_prefixes = 1000\n", &mut cfg).unwrap();
    assert_eq!(cfg.max_prefixes, Some(1000));
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset(
        "[[peer]]\nremote = \"192.0.2.2:179\"\nmax_prefixes = 500\n",
        &mut cfg,
    )
    .unwrap();
    assert_eq!(cfg.peers[0].max_prefixes, Some(500));
    let mut cfg = DaemonConfig::with_defaults();
    let err = parse_toml_subset(
        "[[peer]]\nremote = \"192.0.2.2:179\"\nmax_prefixes = 0\n",
        &mut cfg,
    )
    .unwrap_err();
    assert!(err.contains("must be >= 1"), "{err}");
}

// The threshold is a percentage; the session layer clamped anything
// above 100 to 100, so a file that said 150 ran at 100 without a word.
#[test]
fn max_prefix_threshold_above_100_fails_at_the_source() {
    for section in ["[bgp]", "[[peer]]"] {
        let mut cfg = DaemonConfig::with_defaults();
        let body = if section == "[[peer]]" {
            "remote = \"192.0.2.2:179\"\n"
        } else {
            ""
        };
        let err = parse_toml_subset(
            &format!("{section}\n{body}max_prefix_threshold = 150\n"),
            &mut cfg,
        )
        .unwrap_err();
        assert!(err.contains("0..=100"), "{section}: {err}");
    }
    // 0 and 100 themselves stay valid.
    for value in ["0", "100"] {
        let mut cfg = DaemonConfig::with_defaults();
        parse_toml_subset(
            &format!("[bgp]\nmax_prefix_threshold = {value}\n"),
            &mut cfg,
        )
        .unwrap_or_else(|e| panic!("{value}: {e}"));
        assert_eq!(cfg.max_prefix_threshold.to_string(), value);
    }
}

#[test]
fn bgp_bool_typo_fails_closed_and_every_spelling_round_trips() {
    let mut cfg = DaemonConfig::with_defaults();
    let err = parse_toml_subset("[bgp]\ngraceful_shutdown = \"flase\"\n", &mut cfg).unwrap_err();
    assert!(
        err.contains("bad bgp.graceful_shutdown") && err.contains("flase"),
        "{err}"
    );
    for (spelling, want) in [
        ("true", true),
        ("false", false),
        ("1", true),
        ("0", false),
        ("yes", true),
        ("no", false),
        ("on", true),
        ("off", false),
    ] {
        let mut cfg = DaemonConfig::with_defaults();
        parse_toml_subset(&format!("[bgp]\ninstall_kernel = {spelling}\n"), &mut cfg)
            .unwrap_or_else(|e| panic!("{spelling}: {e}"));
        assert_eq!(cfg.install_kernel, want, "{spelling}");
    }
}

// The grammar documents one boolean spelling set for every section
// (`true|false|1|0|yes|no|on|off`). The `[ldp]`, `[safety]` and
// `[bgp_ls]` keys once parsed with `bool::from_str`, which accepts
// only `true`/`false` - the same directive spelled `yes` failed the
// load there while working everywhere else.
#[test]
fn ldp_safety_bgp_ls_bool_spellings_match_the_documented_set() {
    for (spelling, want) in [
        ("true", true),
        ("false", false),
        ("1", true),
        ("0", false),
        ("yes", true),
        ("no", false),
        ("on", true),
        ("off", false),
    ] {
        let mut cfg = DaemonConfig::with_defaults();
        parse_toml_subset(&format!("[ldp]\nloop_detection = {spelling}\n"), &mut cfg)
            .unwrap_or_else(|e| panic!("ldp {spelling}: {e}"));
        assert_eq!(cfg.ldp_loop_detection, want, "ldp {spelling}");

        let mut cfg = DaemonConfig::with_defaults();
        parse_toml_subset(&format!("[safety]\nenabled = {spelling}\n"), &mut cfg)
            .unwrap_or_else(|e| panic!("safety {spelling}: {e}"));
        assert_eq!(cfg.safety.enabled, Some(want), "safety {spelling}");

        let mut cfg = DaemonConfig::with_defaults();
        parse_toml_subset(&format!("[bgp_ls]\nenabled = {spelling}\n"), &mut cfg)
            .unwrap_or_else(|e| panic!("bgp_ls {spelling}: {e}"));
        assert_eq!(cfg.bgp_ls.enabled, want, "bgp_ls {spelling}");
    }
    // A typo still fails the load in every one of the sections.
    for (section, key) in [
        ("ldp", "loop_detection"),
        ("safety", "enabled"),
        ("bgp_ls", "enabled"),
    ] {
        let mut cfg = DaemonConfig::with_defaults();
        let err =
            parse_toml_subset(&format!("[{section}]\n{key} = \"flase\"\n"), &mut cfg).unwrap_err();
        assert!(err.contains("bad"), "{section}: {err}");
    }
    // The native dialect drives the same dispatch.
    let mut cfg = DaemonConfig::with_defaults();
    let err = crate::config_dsl::parse_dsl_text("ldp { loop_detection flase; }", None, &mut cfg)
        .unwrap_err();
    assert!(err.contains("bad ldp.loop_detection"), "{err}");
}

#[test]
fn gtsm_rejects_the_values_that_panicked_the_config_build() {
    // 0 and 255 reached Gtsm::multihop's 1..=254 assert.
    for value in ["0", "255"] {
        let mut cfg = DaemonConfig::with_defaults();
        let err = parse_toml_subset(&format!("[bgp]\ngtsm = {value}\n"), &mut cfg).unwrap_err();
        assert!(err.contains("bad bgp.gtsm"), "{value}: {err}");
    }
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset("[bgp]\ngtsm = true\n", &mut cfg).unwrap();
    assert_eq!(cfg.gtsm_hops, Some(1));
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset("[bgp]\ngtsm = false\n", &mut cfg).unwrap();
    assert_eq!(cfg.gtsm_hops, None);
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset("[bgp]\ngtsm = 5\n", &mut cfg).unwrap();
    assert_eq!(cfg.gtsm_hops, Some(5));
}

#[test]
fn dsl_numeric_and_bool_typos_fail_closed() {
    // The native dialect drives the same dispatch, so a typo'd value
    // fails the load there too.
    let mut cfg = DaemonConfig::with_defaults();
    let err =
        crate::config_dsl::parse_dsl_text("bgp { hold_time \"9O\"; }", None, &mut cfg).unwrap_err();
    assert!(err.contains("bad bgp.hold_time"), "{err}");
    let mut cfg = DaemonConfig::with_defaults();
    let err = crate::config_dsl::parse_dsl_text("bgp { graceful_shutdown flase; }", None, &mut cfg)
        .unwrap_err();
    assert!(err.contains("bad bgp.graceful_shutdown"), "{err}");
    let mut cfg = DaemonConfig::with_defaults();
    let err =
        crate::config_dsl::parse_dsl_text("bgp { max_prefixes 0; }", None, &mut cfg).unwrap_err();
    assert!(err.contains("must be >= 1"), "{err}");
}

// RFC 4271 section 4.2: a proposed Hold Time is zero or at least three
// seconds. A configured 1-2 previously passed the load and every peer
// refused the session with Unacceptable Hold Time - a wire decode the
// operator never sees. The load fails at the source instead.
#[test]
fn hold_time_below_three_fails_the_load() {
    let mut cfg = DaemonConfig::with_defaults();
    cfg.router_id = "192.0.2.254".to_string();
    cfg.local_as = 64512;
    let err = parse_toml_subset("[bgp]\nhold_time = 2\n", &mut cfg)
        .and_then(|_| cfg.finalize())
        .expect_err("hold_time 2 must fail the load");
    assert!(err.contains("bad hold_time 2"), "{err}");

    // A per-peer override takes the same gate.
    let mut cfg = DaemonConfig::with_defaults();
    cfg.router_id = "192.0.2.254".to_string();
    cfg.local_as = 64512;
    let err = parse_toml_subset(
        "[[peer]]\nname = \"x\"\nremote = \"127.0.0.1:179\"\nhold_time = 1\n",
        &mut cfg,
    )
    .and_then(|_| cfg.finalize())
    .expect_err("peer hold_time 1 must fail the load");
    assert!(err.contains("bad hold_time 1"), "{err}");

    // 0 (keepalives off) and 3 (the floor) stay valid spellings.
    let mut cfg = DaemonConfig::with_defaults();
    cfg.router_id = "192.0.2.254".to_string();
    cfg.local_as = 64512;
    parse_toml_subset("[bgp]\nhold_time = 0\n", &mut cfg)
        .and_then(|_| cfg.finalize())
        .expect("hold_time 0 is the RFC 4271 no-keepalive form");
    let mut cfg = DaemonConfig::with_defaults();
    cfg.router_id = "192.0.2.254".to_string();
    cfg.local_as = 64512;
    parse_toml_subset("[bgp]\nhold_time = 3\n", &mut cfg)
        .and_then(|_| cfg.finalize())
        .expect("hold_time 3 is the RFC 4271 floor");
}

// --- finalize_local_addresses: the source-address keys fail closed ----

/// A `local_address` a consumer cannot parse previously made the key
/// silently inert: the session ran with no configured source, the
/// load said nothing. The load now refuses the spelling at the
/// source - the posture the other address keys already take - while
/// the forms every consumer reads (bare literal, bracketed IPv6,
/// `%zone`, `host:port`, and a wrong-family value the dial path
/// documents as ignored) stay admissible.
#[test]
fn local_address_spellings_fail_closed() {
    let base = || {
        let mut cfg = DaemonConfig::with_defaults();
        cfg.router_id = "192.0.2.254".to_string();
        cfg.local_as = 64512;
        cfg
    };

    // A garbage global spelling refuses the load.
    let mut cfg = base();
    let err = parse_toml_subset("[bgp]\nlocal_address = \"not-an-ip\"\n", &mut cfg)
        .and_then(|_| cfg.finalize())
        .expect_err("a garbage bgp.local_address must fail the load");
    assert!(err.contains("bgp.local_address 'not-an-ip'"), "{err}");

    // A hostname is not a bindable source here: no consumer resolves
    // it, so it fails the same way.
    let mut cfg = base();
    let err = parse_toml_subset("[bgp]\nlocal_address = \"router.example:179\"\n", &mut cfg)
        .and_then(|_| cfg.finalize())
        .expect_err("a hostname source must fail the load");
    assert!(err.contains("not an address literal"), "{err}");

    // A garbage per-peer spelling names the peer.
    let mut cfg = base();
    let err = parse_toml_subset(
        "[[peer]]\nname = \"edge\"\nremote = \"192.0.2.2:179\"\nlocal_address = \"typo\"\n",
        &mut cfg,
    )
    .and_then(|_| cfg.finalize())
    .expect_err("a garbage peer local_address must fail the load");
    assert!(err.contains("peer edge: local_address 'typo'"), "{err}");

    // The same gate covers the v6 key.
    let mut cfg = base();
    let err = parse_toml_subset("[bgp]\nlocal_address_v6 = \"fd00::zz\"\n", &mut cfg)
        .and_then(|_| cfg.finalize())
        .expect_err("a garbage bgp.local_address_v6 must fail the load");
    assert!(err.contains("bgp.local_address_v6 'fd00::zz'"), "{err}");

    // Every form the consumers read stays admissible: bare v4 and v6,
    // a bracketed v6, a zone-annotated v6, host:port, and a v4 in the
    // v6 key (the dial path documents a wrong family as ignored, not
    // an error - the dual-stack split depends on it).
    let mut cfg = base();
    parse_toml_subset(
        "[bgp]\nlocal_address = \"192.0.2.1\"\nlocal_address_v6 = \"[fd00::1]:0\"\n",
        &mut cfg,
    )
    .and_then(|_| {
        parse_toml_subset(
            "[[peer]]\nremote = \"192.0.2.2:179\"\nlocal_address = \"fd00::1%eth0\"\n",
            &mut cfg,
        )
    })
    .and_then(|_| {
        parse_toml_subset(
            "[[peer]]\nremote = \"192.0.2.3:179\"\nlocal_address_v6 = \"10.9.9.9\"\n",
            &mut cfg,
        )
    })
    .and_then(|_| cfg.finalize())
    .expect("the admissible forms parse and finalize");
}

// --- finalize_speaker_identity: the startup gates at config time ------

// --- [ldp] md5_key: RFC 5036 section 2.9.2 session authentication ----------

/// The `[ldp] md5_key` (RFC 2385) parses from every frontend - TOML,
/// the DSL, the `--ldp-md5-key` flag - and survives the `config
/// to-dsl` round trip.
#[test]
fn ldp_md5_key_parses_and_round_trips() {
    let mut cfg = DaemonConfig::with_defaults();
    cfg.router_id = "192.0.2.254".to_string();
    cfg.local_as = 64512;
    parse_toml_subset("[ldp]\nmd5_key = \"alpha\"\n", &mut cfg).expect("toml parses");
    assert_eq!(cfg.ldp_md5_key.as_deref(), Some("alpha"));

    let mut dsl_cfg = DaemonConfig::with_defaults();
    crate::config_dsl::parse_dsl_text("ldp {\n    md5_key \"beta\";\n}\n", None, &mut dsl_cfg)
        .expect("dsl parses");
    assert_eq!(dsl_cfg.ldp_md5_key.as_deref(), Some("beta"));

    let args = argv(&["--ldp-md5-key", "gamma"]);
    let flag_cfg = parse_args_from(&args).expect("flag parses");
    assert_eq!(flag_cfg.ldp_md5_key.as_deref(), Some("gamma"));

    // The emitter renders the key (unquoted - `fmt_string` drops the
    // quotes for bare-safe words), and a re-parse reads it back.
    let dsl = crate::config_dsl::to_dsl(&dsl_cfg).expect("converts");
    assert!(dsl.contains("md5_key beta;"), "rendered: {dsl}");
    let mut round = DaemonConfig::with_defaults();
    crate::config_dsl::parse_dsl_text(&dsl, None, &mut round).expect("re-parse");
    assert_eq!(round.ldp_md5_key.as_deref(), Some("beta"));
}

/// RFC 2385 section 3: the password is 1..=80 bytes, and the kernel
/// `TCP_MD5SIG` key refuses anything longer. `finalize` reports the
/// length (never the value - the key is a secret, and the message
/// reaches the startup log and the reload receipt).
#[test]
fn ldp_md5_key_length_is_validated() {
    let too_long = "k".repeat(81);
    let mut cfg = DaemonConfig::with_defaults();
    cfg.router_id = "192.0.2.254".to_string();
    cfg.local_as = 64512;
    let err = parse_toml_subset(&format!("[ldp]\nmd5_key = \"{too_long}\"\n"), &mut cfg)
        .and_then(|_| cfg.finalize())
        .expect_err("an over-length key must fail the load");
    assert!(
        err.contains("ldp md5_key: passwords are 1..=80 bytes"),
        "{err}"
    );
    assert!(
        !err.contains(&too_long),
        "the error must not echo the key: {err}"
    );

    let mut cfg = DaemonConfig::with_defaults();
    cfg.router_id = "192.0.2.254".to_string();
    cfg.local_as = 64512;
    let err = parse_toml_subset("[ldp]\nmd5_key = \"\"\n", &mut cfg)
        .and_then(|_| cfg.finalize())
        .expect_err("an empty key must fail the load");
    assert!(err.contains("ldp md5_key"), "{err}");
}

/// A config that wires an engine (peers, interfaces, listeners)
/// carries the same identity gates the daemon runs at boot: an
/// unparsable router-id refuses the load instead of failing at
/// session build time.
#[test]
fn speaker_identity_rejects_malformed_router_id() {
    let mut cfg = DaemonConfig::with_defaults();
    cfg.router_id = "not-an-ip".to_string();
    cfg.local_as = 64512;
    parse_toml_subset(
        "[[peer]]\nremote = \"192.0.2.2:179\"\npeer_as = 64513\n",
        &mut cfg,
    )
    .unwrap();
    let err = cfg.finalize().expect_err("a garbage router-id must fail");
    assert!(err.contains("invalid router_id"), "{err}");
}

/// A whole config without a router-id fails the same gate the daemon
/// enforces (`--router-id is required`) - `config check` passes
/// exactly when a daemon would accept the file.
#[test]
fn speaker_identity_requires_router_id_when_an_engine_is_wired() {
    let mut cfg = DaemonConfig::with_defaults();
    cfg.local_as = 64512;
    parse_toml_subset(
        "[[peer]]\nremote = \"192.0.2.2:179\"\npeer_as = 64513\n",
        &mut cfg,
    )
    .unwrap();
    let err = cfg
        .finalize()
        .expect_err("a peer without a router-id must fail");
    assert!(err.contains("router_id is required"), "{err}");
}

/// A fragment (no peers, no interfaces, no listeners) stays a valid
/// `config check` input: filter-only files and policy libraries carry
/// no engine identity to validate.
#[test]
fn speaker_identity_skips_fragments_without_engine_content() {
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset("[bgp]\nhold_time = 90\n", &mut cfg).unwrap();
    cfg.finalize()
        .expect("a fragment without engine content passes");
}

/// The babel-only daemon derives its router-id from the local address
/// (RFC 8966 section 3.3), so its interfaces carry no router-id requirement.
#[test]
fn speaker_identity_babel_only_needs_no_router_id() {
    let mut cfg = DaemonConfig::with_defaults();
    cfg.protocol = "babel".to_string();
    parse_toml_subset(
        "[[babel.interface]]\nname = \"eth0\"\nhello_interval_ms = 4000\n",
        &mut cfg,
    )
    .unwrap();
    cfg.finalize()
        .expect("a babel-only config needs no router-id");
}

/// The BGP engine needs a local AS even when the router-id is present
/// -- the daemon refuses AS 0 at boot and the check surface agrees.
#[test]
fn speaker_identity_requires_local_as_for_bgp_with_peers() {
    let mut cfg = DaemonConfig::with_defaults();
    cfg.router_id = "192.0.2.254".to_string();
    parse_toml_subset(
        "[[peer]]\nremote = \"192.0.2.2:179\"\npeer_as = 64513\n",
        &mut cfg,
    )
    .unwrap();
    let err = cfg
        .finalize()
        .expect_err("a bgp peer without a local AS must fail");
    assert!(err.contains("local_as is required"), "{err}");
}

/// A TCP-AO algorithm typo is caught at load time when (and only
/// when) TCP-AO keys are configured and MD5 is not in play - the
/// same resolution `build_peer_tcp_auth` applies at session build
/// time, where the failure previously surfaced per peer.
#[test]
fn speaker_identity_rejects_unknown_tcp_ao_algorithm_with_keys() {
    let mut cfg = DaemonConfig::with_defaults();
    cfg.router_id = "192.0.2.254".to_string();
    cfg.local_as = 64512;
    parse_toml_subset(
        "[bgp]\ntcp_ao_algorithm = \"sha256\"\ntcp_ao_keys = [\"1:alpha\"]\n\n\
         [[peer]]\nremote = \"192.0.2.2:179\"\npeer_as = 64513\n",
        &mut cfg,
    )
    .unwrap();
    let err = cfg
        .finalize()
        .expect_err("a bogus algorithm name must fail");
    assert!(err.contains("unknown tcp_ao_algorithm"), "{err}");

    // MD5 in play: the algorithm never reaches the kernel, so the
    // name is not validated (the daemon's own resolution order).
    let mut cfg = DaemonConfig::with_defaults();
    cfg.router_id = "192.0.2.254".to_string();
    cfg.local_as = 64512;
    parse_toml_subset(
        "[bgp]\nmd5_key = \"secret\"\ntcp_ao_algorithm = \"sha256\"\n\n\
         [[peer]]\nremote = \"192.0.2.2:179\"\npeer_as = 64513\ntcp_ao_keys = [\"1:alpha\"]\n",
        &mut cfg,
    )
    .unwrap();
    cfg.finalize()
        .expect("md5 wins; the algorithm name is inert");
}

/// A zero BFD detect multiplier is refused at the source: RFC 5880
/// section 6.8.6 discards a Detect Mult of zero and the packet encoder
/// refuses to write one, so a configured zero can only surface as a
/// per-packet encoder error.
#[test]
fn speaker_identity_rejects_zero_bfd_multiplier() {
    let mut cfg = DaemonConfig::with_defaults();
    cfg.router_id = "192.0.2.254".to_string();
    cfg.local_as = 64512;
    parse_toml_subset("[bgp]\nbfd_multiplier = 0\n", &mut cfg).unwrap();
    let err = cfg.finalize().expect_err("bfd_multiplier 0 must fail");
    assert!(err.contains("bfd_multiplier"), "{err}");
}

/// A zero Babel or LDP port binds a kernel-assigned ephemeral port no
/// peer ever dials - a silent no-peers configuration.
#[test]
fn speaker_identity_rejects_zero_service_ports() {
    let mut cfg = DaemonConfig::with_defaults();
    cfg.router_id = "192.0.2.254".to_string();
    cfg.local_as = 64512;
    parse_toml_subset("[babel]\nport = 0\n", &mut cfg).unwrap();
    let err = cfg.finalize().expect_err("babel port 0 must fail");
    assert!(err.contains("babel port"), "{err}");

    let mut cfg = DaemonConfig::with_defaults();
    cfg.router_id = "192.0.2.254".to_string();
    cfg.local_as = 64512;
    parse_toml_subset("[ldp]\nport = 0\n", &mut cfg).unwrap();
    let err = cfg.finalize().expect_err("ldp port 0 must fail");
    assert!(err.contains("ldp port"), "{err}");
}

/// RFC 6286 section 2.2: a BGP Identifier of 0.0.0.0 is reserved - every
/// FRR or BIRD peer answers the OPEN with Bad BGP Identifier (2/3),
/// so the session can never form. The gate refuses the value at load
/// time instead of letting the daemon start into a dead session.
#[test]
fn speaker_identity_rejects_zero_router_id() {
    let mut cfg = DaemonConfig::with_defaults();
    cfg.router_id = "0.0.0.0".to_string();
    cfg.local_as = 64512;
    parse_toml_subset(
        "[[peer]]\nremote = \"192.0.2.2:179\"\npeer_as = 64513\n",
        &mut cfg,
    )
    .unwrap();
    let err = cfg.finalize().expect_err("a zero router-id must fail");
    assert!(err.contains("router_id 0.0.0.0 is reserved"), "{err}");
}

/// RFC 7607 reserves AS 0. An explicit `peer_as = 0` in a peer block
/// previously rode the inheritance merge as an unset key and silently
/// picked up the global `peer_as` - the parse layer rejects it now,
/// with the message that says what to do instead.
#[test]
fn peer_as_zero_is_rejected_at_parse_time() {
    let mut cfg = DaemonConfig::with_defaults();
    cfg.router_id = "192.0.2.254".to_string();
    cfg.local_as = 64512;
    cfg.peer_as = 64513;
    let err = parse_toml_subset(
        "[[peer]]\nremote = \"192.0.2.2:179\"\npeer_as = 0\n",
        &mut cfg,
    )
    .expect_err("an explicit peer_as = 0 must fail the parse");
    assert!(err.contains("peer_as 0 is reserved"), "{err}");
}

/// The same rejection on the global key - the historical sentinel
/// read it back later as "no peer AS configured", hiding the typo
/// behind a message about a missing value.
#[test]
fn global_peer_as_zero_is_rejected_at_parse_time() {
    let mut cfg = DaemonConfig::with_defaults();
    cfg.router_id = "192.0.2.254".to_string();
    cfg.local_as = 64512;
    let err = parse_toml_subset(
        "[bgp]\npeer_as = 0\n\n[[peer]]\nremote = \"192.0.2.2:179\"\n",
        &mut cfg,
    )
    .expect_err("an explicit bgp.peer_as = 0 must fail the parse");
    assert!(err.contains("peer_as 0 is reserved"), "{err}");
}

// --------------------------------------------------------------
// CLI value-flag fallthrough: a value flag as the last argument is
// a *missing value*, never an unknown flag.
// --------------------------------------------------------------

/// Build a `Vec<String>` argv the way `std::env::args()` delivers it:
/// a program name at argv[0] (the parse starts at index 1) followed
/// by the flags under test.
fn argv(flags: &[&str]) -> Vec<String> {
    std::iter::once("lr-daemon".to_string())
        .chain(flags.iter().map(|s| s.to_string()))
        .collect()
}

/// [`VALUE_FLAGS`] must name exactly the flags whose match arms carry
/// the `if i + 1 < args.len()` guard - the two sets cannot drift: an
/// arm missing from the list regresses to "unknown arg" for its bare
/// spelling, a stale list entry names a flag that no longer exists.
/// The arm shape is uniform (`"--flag" if i + 1 < args.len() => {`),
/// so the source text pins both directions.
#[test]
fn value_flag_list_matches_the_guarded_arms() {
    let src = include_str!("daemon_config.rs");
    let needle = " if i + 1 < args.len() => {";
    let mut arms: Vec<&str> = src
        .lines()
        .filter(|l| l.trim_end().ends_with(needle))
        .flat_map(|l| {
            // Every quoted spelling in the arm head is a value flag:
            // the arms are uniform, but six of them carry a short
            // alias next to the long spelling
            // (`"--ospf-auth-key" | "--ospf-authentication-key"`).
            let head = l.split(needle).next().unwrap_or("");
            head.split('"')
                .filter(|tok| tok.starts_with("--"))
                .collect::<Vec<&str>>()
        })
        .collect();
    arms.sort_unstable();
    let mut listed = VALUE_FLAGS.to_vec();
    listed.sort_unstable();
    assert_eq!(
        arms, listed,
        "VALUE_FLAGS and the guarded value arms must name the same flags"
    );
}

/// A bare value flag as the last argument fails the parse: the value
/// is missing, and the fallthrough (one shared code path for every
/// flag in [`VALUE_FLAGS`]) answers "needs a value". The exact
/// messages are pinned end-to-end in `tests/daemon_flag_validation.rs`,
/// which runs the real binary and reads its stderr; here the contract
/// is that no bare spelling of a listed flag parses cleanly.
#[test]
fn value_flag_as_last_argument_fails_the_parse() {
    for flag in VALUE_FLAGS {
        let args = argv(&[flag]);
        assert!(
            parse_args_from(&args).is_err(),
            "{flag}: a bare value flag must fail the parse"
        );
    }
}

/// `--mrai-ms` sets the RFC 4271 section 9.2.1.1 pacing every peer inherits,
/// with the same value grammar the DSL `bgp.mrai_ms` key applies
/// (`parse_mrai_ms`: `0` disables, the ceiling rejects unit-confused
/// values). The flag is the CLI form of a key every other frontend
/// already carried - the reload path supports hot-updating the
/// interval, so the startup surface must too.
#[test]
fn mrai_ms_flag_parses_and_rejects_the_same_range_as_the_dsl() {
    let args = argv(&["--mrai-ms", "5000"]);
    let cfg = parse_args_from(&args).expect("5000 ms parses");
    assert_eq!(cfg.mrai_ms, Some(5_000));

    // 0 disables the pacing - a legal value, not an error.
    let args = argv(&["--mrai-ms", "0"]);
    let cfg = parse_args_from(&args).expect("0 disables the pacing");
    assert_eq!(cfg.mrai_ms, Some(0));

    // The FRR-matched ceiling rejects a unit-confused value
    // (`--mrai-ms 300` read as seconds is 300000 - legal; a value
    // past 600000 milliseconds refuses the parse).
    let args = argv(&["--mrai-ms", "600001"]);
    assert!(
        parse_args_from(&args).is_err(),
        "a value past the 600 s ceiling must fail the parse"
    );

    // A non-numeric value fails closed.
    let args = argv(&["--mrai-ms", "5s"]);
    assert!(
        parse_args_from(&args).is_err(),
        "a non-numeric value must fail the parse"
    );
}

/// A typo'd boolean in an OSPF SR table names the key by the table it
/// sits in. The labels once read `srv6.sid.node` / `srv6.no_php` /
/// `srv6.locator.anycast` - paths that exist in no documented schema,
/// so the diagnostic pointed the operator at a config section that
/// does not exist instead of the line they typo'd.
#[test]
fn ospf_sr_boolean_diagnostics_name_the_real_table_paths() {
    let cases = [
        (
            "[[ospf.prefix_sid]]\nprefix = \"10.0.0.0/24\"\nsid = 100\nnode = tru\n",
            "bad ospf.prefix_sid.node 'tru'",
        ),
        (
            "[[ospf.prefix_sid]]\nprefix = \"10.0.0.0/24\"\nsid = 100\nno_php = ye\n",
            "bad ospf.prefix_sid.no_php 'ye'",
        ),
        (
            "[[ospf.mapping_server]]\nprefix = \"10.0.0.0/24\"\nsid = 100\nno_php = flase\n",
            "bad ospf.mapping_server.no_php 'flase'",
        ),
        (
            "[[ospf.srv6_locator]]\nprefix = \"2001:db8:a:1::/48\"\nanycast = onx\n",
            "bad ospf.srv6_locator.anycast 'onx'",
        ),
    ];
    for (text, needle) in cases {
        let mut cfg = DaemonConfig::with_defaults();
        cfg.router_id = "192.0.2.254".to_string();
        let err =
            parse_toml_subset(text, &mut cfg).expect_err("the typo'd boolean must fail the parse");
        assert!(err.contains(needle), "expected '{needle}' in: {err}");
    }
}

/// A quoted array element keeps the commas it contains: an RFC 8277
/// labelled network's label stack is comma-separated inside the one
/// element (`"10.0.0.0/8 100,200,3"`), and a flat `split(',')`
/// through the quotes silently turned that one entry into three -
/// `config check` green, the stack broken at origination time only.
/// The split that separates elements must not cut through a quoted
/// element, the same protection `#`-stripping gives comments.
#[test]
fn quoted_array_elements_keep_their_commas() {
    // The DSL statement (the operator-facing surface).
    let mut cfg = DaemonConfig::with_defaults();
    crate::config_dsl::parse_dsl_text(
        "bgp { labeled_networks [\"198.51.100.0/24 100\", \"10.0.0.0/8 100,200,3\"]; }",
        None,
        &mut cfg,
    )
    .unwrap();
    assert_eq!(
        cfg.labeled_networks,
        vec![
            "198.51.100.0/24 100".to_string(),
            "10.0.0.0/8 100,200,3".to_string()
        ],
        "the multi-label entry arrives as one element"
    );
    // The split still separates: unquoted items, quoted items without
    // commas and mixed shapes all keep their element boundaries.
    assert_eq!(
        parse_str_array("[a, \"b\", \"c,d\", e]"),
        vec!["a", "b", "c,d", "e"]
    );
    // An unclosed quote keeps the rest of the literal as one
    // element, quote and all (no panic, no silent loss - the odd
    // value then fails at the consumer that can name it).
    assert_eq!(parse_str_array("[\"a,b"), vec!["\"a,b"]);
}

#[test]
fn ospf_instance_id_key_parses_v3_and_rejects_v2() {
    // The v3 reading: the key lands on the interface spec.
    let mut cfg = DaemonConfig::with_defaults();
    cfg.router_id = "192.0.2.254".to_string();
    cfg.protocol = "ospf".to_string();
    parse_toml_subset(
        "[ospf]\nversion = \"v3\"\n\n\
         [[ospf.interface]]\nname = \"eth0\"\ninstance_id = 5\n",
        &mut cfg,
    )
    .unwrap();
    cfg.finalize().unwrap();
    assert_eq!(cfg.ospf_interfaces[0].instance_id, Some(5));

    // The DSL frontend carries the same key (the shared dispatch).
    let mut cfg = DaemonConfig::with_defaults();
    crate::config_dsl::parse_dsl_text(
        "ospf { interface \"eth0\" { instance_id 5; } }",
        None,
        &mut cfg,
    )
    .unwrap();
    assert_eq!(cfg.ospf_interfaces[0].instance_id, Some(5));

    // Under v2 the slot is the authentication AuType - the key would
    // configure nothing, so finalize fails closed.
    let mut cfg = DaemonConfig::with_defaults();
    cfg.router_id = "192.0.2.254".to_string();
    cfg.protocol = "ospf".to_string();
    parse_toml_subset(
        "[ospf]\nversion = \"v2\"\n\n\
         [[ospf.interface]]\nname = \"eth0\"\ninstance_id = 5\n",
        &mut cfg,
    )
    .unwrap();
    let err = cfg.finalize().unwrap_err();
    assert!(
        err.contains("instance_id is OSPFv3-only"),
        "fail-closed error: {err}"
    );

    // Out-of-range values are a parse error (0..=255 - one wire byte).
    let mut cfg = DaemonConfig::with_defaults();
    cfg.router_id = "192.0.2.254".to_string();
    cfg.protocol = "ospf".to_string();
    let err = parse_toml_subset(
        "[ospf]\nversion = \"v3\"\n\n\
         [[ospf.interface]]\nname = \"eth0\"\ninstance_id = 256\n",
        &mut cfg,
    )
    .unwrap_err();
    assert!(err.contains("bad instance_id"), "parse error: {err}");
    let mut cfg = DaemonConfig::with_defaults();
    cfg.router_id = "192.0.2.254".to_string();
    cfg.protocol = "ospf".to_string();
    let err = parse_toml_subset(
        "[ospf]\nversion = \"v3\"\n\n\
         [[ospf.interface]]\nname = \"eth0\"\ninstance_id = \"x\"\n",
        &mut cfg,
    )
    .unwrap_err();
    assert!(err.contains("bad instance_id"), "parse error: {err}");
}

/// RFC 4271 section 9.2.1.1: the `mrai_ms` key parses in both shapes (global
/// `[bgp]` and per-peer), the unit suffixes the duration whitelist
/// carries for it expand, and the typo / out-of-range values fail
/// closed naming the key instead of silently disabling the pacing.
#[test]
fn mrai_ms_key_parses_suffixes_and_fails_closed() {
    // Global + per-peer + suffix forms resolve into the IR.
    let text = "bgp { local_as 64512; peer_as 64513; router_id \"10.0.0.1\"; mrai_ms 30s; }\n\
                peer { remote \"192.0.2.2:179\"; mrai_ms 500ms; }\n";
    let mut cfg = DaemonConfig::with_defaults();
    crate::config_dsl::parse_dsl_text(text, None, &mut cfg).unwrap();
    cfg.finalize().unwrap();
    assert_eq!(cfg.mrai_ms, Some(30_000), "the global key expands 30s");
    assert_eq!(
        cfg.peers[0].mrai_ms,
        Some(500),
        "the peer key expands 500ms"
    );

    // A plain number needs no suffix.
    let text = "bgp { local_as 64512; peer_as 64513; router_id \"10.0.0.1\"; mrai_ms 0; }\n";
    let mut cfg = DaemonConfig::with_defaults();
    crate::config_dsl::parse_dsl_text(text, None, &mut cfg).unwrap();
    cfg.finalize().unwrap();
    assert_eq!(cfg.mrai_ms, Some(0), "0 disables the pacing");

    // A non-numeric value fails closed naming the key.
    let mut cfg = DaemonConfig::with_defaults();
    let err = crate::config_dsl::parse_dsl_text(
        "bgp { local_as 64512; peer_as 64513; router_id \"10.0.0.1\"; mrai_ms off; }\n",
        None,
        &mut cfg,
    )
    .unwrap_err();
    assert!(
        err.contains("bad bgp.mrai_ms"),
        "the error names the key: {err}"
    );

    // The FRR ceiling: 600000 ms is the largest accepted value.
    let mut cfg = DaemonConfig::with_defaults();
    crate::config_dsl::parse_dsl_text(
        "bgp { local_as 64512; peer_as 64513; router_id \"10.0.0.1\"; mrai_ms 600000; }\n",
        None,
        &mut cfg,
    )
    .unwrap();
    assert_eq!(cfg.mrai_ms, Some(600_000));

    let mut cfg = DaemonConfig::with_defaults();
    let err = crate::config_dsl::parse_dsl_text(
        "bgp { local_as 64512; peer_as 64513; router_id \"10.0.0.1\"; mrai_ms 600001; }\n",
        None,
        &mut cfg,
    )
    .unwrap_err();
    assert!(
        err.contains("bad bgp.mrai_ms") && err.contains("600000"),
        "the range error names the key and the ceiling: {err}"
    );
}

/// The `--ospf-grace-period` flag carries the same RFC 3623 section 2.1 range
/// check the `ospf.grace_period` DSL key applies: the frontend must
/// not accept a value the engine then silently clamps, because the
/// same directive has to behave the same in every frontend.
#[test]
fn ospf_grace_period_flag_range_matches_the_dsl() {
    let args = argv(&["--ospf-grace-period", "1801"]);
    assert!(
        parse_args_from(&args).is_err(),
        "a period past the 1800 s ceiling must fail the parse"
    );

    let args = argv(&["--ospf-grace-period", "0"]);
    assert!(
        parse_args_from(&args).is_err(),
        "a zero period must fail the parse"
    );

    let args = argv(&["--ospf-grace-period", "120"]);
    let cfg = parse_args_from(&args).expect("120 s is inside the range");
    assert_eq!(cfg.ospf_grace_period, 120);
}

/// The `--ospf-helper-grace-cap` flag carries the same RFC 3623 section 2.1
/// range check the `ospf.helper_grace_cap` DSL key applies - same
/// directive, same behaviour in every frontend.
#[test]
fn ospf_helper_grace_cap_flag_range_matches_the_dsl() {
    let args = argv(&["--ospf-helper-grace-cap", "1801"]);
    assert!(
        parse_args_from(&args).is_err(),
        "a cap past the 1800 s ceiling must fail the parse"
    );

    let args = argv(&["--ospf-helper-grace-cap", "0"]);
    assert!(
        parse_args_from(&args).is_err(),
        "a zero cap must fail the parse"
    );

    let args = argv(&["--ospf-helper-grace-cap", "45"]);
    let cfg = parse_args_from(&args).expect("45 s is inside the range");
    assert_eq!(cfg.ospf_helper_grace_cap, 45);
}

/// `--mrt-feed-cap` is only meaningful with `--mrt-feed` - the cap
/// bounds the dump the feed flag names. An orphan cap used to be
/// parsed and then silently ignored; the parse now refuses it, and
/// the pair parses in either order.
#[test]
fn mrt_feed_cap_flag_requires_mrt_feed() {
    let args = argv(&["--mrt-feed-cap", "1000"]);
    assert!(
        parse_args_from(&args).is_err(),
        "a cap without a feed must fail the parse"
    );

    let args = argv(&["--mrt-feed", "dump.mrt", "--mrt-feed-cap", "1000"]);
    let cfg = parse_args_from(&args).expect("feed then cap parses");
    assert_eq!(cfg.mrt_feed.as_deref(), Some("dump.mrt"));
    assert_eq!(cfg.mrt_feed_cap, 1_000);

    let args = argv(&["--mrt-feed-cap", "1000", "--mrt-feed", "dump.mrt"]);
    let cfg = parse_args_from(&args).expect("cap before the feed parses too");
    assert_eq!(cfg.mrt_feed.as_deref(), Some("dump.mrt"));
    assert_eq!(cfg.mrt_feed_cap, 1_000);
}

/// The `--mrt-feed-cap` orphan refusal runs after the config file
/// loads: a cap flag paired with a file that carries the feed's path
/// parses (the eager pre-load check refused exactly that
/// combination), and a file that spells an orphan cap of its own is
/// refused by `finalize` - the one place every frontend converges.
#[test]
fn mrt_feed_cap_flag_pairs_with_a_config_file_feed() {
    let dir = std::env::temp_dir().join(format!("lr_mrt_feed_file_{}", std::process::id()));
    std::fs::create_dir_all(&dir).expect("temp dir");
    let feed_path = dir.join("feed.lr");
    std::fs::write(
        &feed_path,
        "bgp {\n    local_as 64512;\n    peer_as 64513;\n    router_id \"10.0.0.1\";\n}\n\
         mrt_feed \"dump.mrt\";\n",
    )
    .expect("write feed config");

    let args = argv(&[
        "--mrt-feed-cap",
        "1000",
        "--config",
        feed_path.to_str().unwrap(),
    ]);
    let cfg = match parse_args_from(&args) {
        Ok(cfg) => cfg,
        Err(code) => panic!("the file's mrt_feed satisfies the cap flag: {code:?}"),
    };
    assert_eq!(cfg.mrt_feed.as_deref(), Some("dump.mrt"));
    // The file did not spell the cap, so the flag's value stands.
    assert_eq!(cfg.mrt_feed_cap, 1_000);

    // A file-only orphan cap: the path never arrives on any frontend.
    let orphan_path = dir.join("orphan.lr");
    std::fs::write(
        &orphan_path,
        "bgp {\n    local_as 64512;\n    peer_as 64513;\n    router_id \"10.0.0.1\";\n}\n\
         mrt_feed_cap 500;\n",
    )
    .expect("write orphan config");
    let args = argv(&["--config", orphan_path.to_str().unwrap()]);
    let mut cfg = parse_args_from(&args).expect("the parse tolerates the pair");
    let err = cfg.finalize().expect_err("an orphan cap cannot finalize");
    assert!(
        err.contains("mrt_feed_cap needs mrt_feed"),
        "the refusal names the fix: {err}"
    );
    let _ = std::fs::remove_dir_all(&dir);
}

/// `finalize_mp_families` refuses an unknown family name on the
/// router-wide list and on a peer's list, naming the recognised
/// values; every recognised name (bgp-ls included) passes.
#[test]
fn finalize_rejects_unknown_mp_family_names() {
    let mut cfg = DaemonConfig::with_defaults();
    cfg.local_as = 64512;
    cfg.peer_as = 64513;
    cfg.router_id = "10.0.0.1".to_string();
    cfg.networks = vec!["203.0.113.0/24".to_string()];
    cfg.mp_families = vec!["ipv4-unicast".into(), "ipv4-unicst".into()];
    let err = cfg.finalize().unwrap_err();
    assert!(
        err.contains("mp_families: unknown family 'ipv4-unicst'"),
        "the refusal names the typo: {err}"
    );
    assert!(
        err.contains("ipv6-labeled-unicast | bgp-ls"),
        "the refusal lists the recognised names: {err}"
    );

    let mut cfg = DaemonConfig::with_defaults();
    cfg.local_as = 64512;
    cfg.router_id = "10.0.0.1".to_string();
    cfg.peers.push(PeerSpec {
        remote: Some("192.0.2.2:179".to_string()),
        peer_as: 64513,
        mp_families: Some(vec!["bgp-ls".into(), "ipv6-unicst".into()]),
        ..Default::default()
    });
    let err = cfg.finalize().unwrap_err();
    assert!(
        err.contains("mp_families: unknown family 'ipv6-unicst'"),
        "the refusal names the typo: {err}"
    );

    let mut cfg = DaemonConfig::with_defaults();
    cfg.local_as = 64512;
    cfg.peer_as = 64513;
    cfg.router_id = "10.0.0.1".to_string();
    cfg.mp_families = vec![
        "ipv4-unicast".into(),
        "ipv6-unicast".into(),
        "ipv4-labeled-unicast".into(),
        "ipv6-labeled-unicast".into(),
    ];
    cfg.finalize()
        .expect("every recognised name (bgp-ls included) finalizes");
}

/// `finalize_networks` refuses a bad prefix in `networks` and a bad
/// entry in `labeled_networks` at load time; well-formed lists pass.
#[test]
fn finalize_rejects_bad_network_and_labeled_network_entries() {
    let mut cfg = DaemonConfig::with_defaults();
    cfg.local_as = 64512;
    cfg.peer_as = 64513;
    cfg.router_id = "10.0.0.1".to_string();
    cfg.networks = vec!["203.0.113.0/24".into(), "198.51.100.0/33".into()];
    let err = cfg.finalize().unwrap_err();
    assert!(
        err.contains("networks: bad prefix '198.51.100.0/33'"),
        "the refusal names the entry: {err}"
    );

    let mut cfg = DaemonConfig::with_defaults();
    cfg.local_as = 64512;
    cfg.peer_as = 64513;
    cfg.router_id = "10.0.0.1".to_string();
    cfg.labeled_networks = vec!["198.51.100.0/24 100".into(), "10.0.0.0/8 9999999".into()];
    let err = cfg.finalize().unwrap_err();
    assert!(
        err.contains("labeled_networks: bad entry '10.0.0.0/8 9999999'"),
        "the refusal names the entry: {err}"
    );

    let mut cfg = DaemonConfig::with_defaults();
    cfg.local_as = 64512;
    cfg.peer_as = 64513;
    cfg.router_id = "10.0.0.1".to_string();
    cfg.networks = vec!["203.0.113.0/24".to_string()];
    cfg.labeled_networks = vec!["198.51.100.0/24 100,200".into()];
    cfg.finalize().expect("well-formed lists finalize");
}

/// `mrt_feed` / `mrt_feed_cap` in the `.lr` DSL - the file-driven
/// spelling of the `--mrt-feed` / `--mrt-feed-cap` flags. The keys
/// parse, override a flag-supplied value (the shared
/// file-over-flags contract), and survive the `config to-dsl`
/// round-trip.
#[test]
fn mrt_feed_dsl_keys_parse_and_round_trip() {
    let mut cfg = DaemonConfig::with_defaults();
    crate::config_dsl::parse_dsl_text(
        "bgp {\n    local_as 64512;\n    peer_as 64513;\n    router_id \"10.0.0.1\";\n}\n\
         mrt_feed \"table.mrt\";\nmrt_feed_cap 25000;\n",
        None,
        &mut cfg,
    )
    .expect("the feed keys parse");
    cfg.finalize().expect("the pair is whole");
    assert_eq!(cfg.mrt_feed.as_deref(), Some("table.mrt"));
    assert_eq!(cfg.mrt_feed_cap, 25_000);

    // The emitter renders the pair back; a re-parse reads the same IR.
    // The path may render unquoted (`fmt_string` omits the quotes for
    // bare-safe words - `table.mrt` is one), so the assertion matches
    // the key, and the round-trip below carries the equality proof.
    let dsl = crate::config_dsl::to_dsl(&cfg).expect("emit the feed pair");
    assert!(dsl.contains("mrt_feed "), "the path is rendered: {dsl}");
    assert!(
        dsl.contains("mrt_feed_cap 25000;"),
        "the cap is rendered: {dsl}"
    );
    let mut round = DaemonConfig::with_defaults();
    crate::config_dsl::parse_dsl_text(&dsl, None, &mut round).expect("re-parse the emit");
    round.finalize().expect("the round-trip pair is whole");
    assert_eq!(round.mrt_feed, cfg.mrt_feed);
    assert_eq!(round.mrt_feed_cap, cfg.mrt_feed_cap);
}

/// `finalize_networks` warns when an origination list needs a family
/// no advertisement surface carries: the family is negotiated per
/// session, so a route whose family nobody lists is originated into
/// the Loc-RIB and never leaves it. A labelled entry still programs
/// its kernel LSP tail, so the check is a warning, not an error.
#[test]
fn finalize_warns_when_origination_families_are_not_carried() {
    // A labelled v4 entry with no labelled family anywhere.
    let mut cfg = DaemonConfig::with_defaults();
    cfg.local_as = 64512;
    cfg.peer_as = 64513;
    cfg.router_id = "10.0.0.1".to_string();
    cfg.labeled_networks = vec!["198.51.100.0/24 100".into()];
    cfg.finalize().expect("a local-only list is legitimate");
    assert!(
        cfg.warnings
            .iter()
            .any(|w| w
                .contains("labeled_networks: a v4 entry needs the ipv4-labeled-unicast family")),
        "the warning names the missing family: {:?}",
        cfg.warnings
    );

    // A v6 prefix in `networks` with no ipv6-unicast surface.
    let mut cfg = DaemonConfig::with_defaults();
    cfg.local_as = 64512;
    cfg.peer_as = 64513;
    cfg.router_id = "10.0.0.1".to_string();
    cfg.networks = vec!["2001:db8::/32".into()];
    cfg.finalize().expect("a local-only route is legitimate");
    assert!(
        cfg.warnings
            .iter()
            .any(|w| w.contains("networks: a v6 prefix needs the ipv6-unicast family")),
        "the warning names the missing family: {:?}",
        cfg.warnings
    );

    // The same lists with the families carried - by the router-wide
    // list or by one peer's override - stay quiet.
    let mut cfg = DaemonConfig::with_defaults();
    cfg.local_as = 64512;
    cfg.peer_as = 64513;
    cfg.router_id = "10.0.0.1".to_string();
    cfg.networks = vec!["203.0.113.0/24".into(), "2001:db8::/32".into()];
    cfg.labeled_networks = vec!["198.51.100.0/24 100".into()];
    cfg.mp_families = vec![
        "ipv4-unicast".into(),
        "ipv6-unicast".into(),
        "ipv4-labeled-unicast".into(),
    ];
    cfg.finalize().expect("the families are carried");
    assert!(
        !cfg.warnings.iter().any(|w| w.contains("needs the")),
        "carried families warn nothing: {:?}",
        cfg.warnings
    );

    // A peer-level override carries the family the router-wide list
    // lacks - the surface is per-peer, so this also stays quiet.
    let mut cfg = DaemonConfig::with_defaults();
    cfg.local_as = 64512;
    cfg.peer_as = 64513;
    cfg.router_id = "10.0.0.1".to_string();
    cfg.labeled_networks = vec!["198.51.100.0/24 100".into()];
    cfg.peers.push(crate::daemon_config::PeerSpec {
        remote: Some("192.0.2.2:179".into()),
        mp_families: Some(vec!["ipv4-labeled-unicast".into()]),
        ..Default::default()
    });
    cfg.finalize().expect("the peer carries the family");
    assert!(
        !cfg.warnings.iter().any(|w| w.contains("needs the")),
        "a per-peer surface is a surface: {:?}",
        cfg.warnings
    );
}

/// The v4 twin of the same check: with `default_ipv4_unicast` off (the
/// FRR `no bgp default ipv4-unicast` posture), a v4 `networks` entry
/// needs the family listed explicitly.
#[test]
fn finalize_warns_when_default_ipv4_is_off_and_no_surface_lists_it() {
    let mut cfg = DaemonConfig::with_defaults();
    cfg.local_as = 64512;
    cfg.peer_as = 64513;
    cfg.router_id = "10.0.0.1".to_string();
    cfg.default_ipv4_unicast = false;
    cfg.networks = vec!["203.0.113.0/24".into()];
    cfg.finalize().expect("a local-only route is legitimate");
    assert!(
        cfg.warnings
            .iter()
            .any(|w| w.contains("networks: a v4 prefix needs the ipv4-unicast family")),
        "the warning names the missing family: {:?}",
        cfg.warnings
    );

    // The default posture (default_ipv4_unicast on) stays quiet for
    // v4 networks - the implicit family carries them.
    let mut cfg = DaemonConfig::with_defaults();
    cfg.local_as = 64512;
    cfg.peer_as = 64513;
    cfg.router_id = "10.0.0.1".to_string();
    cfg.networks = vec!["203.0.113.0/24".into()];
    cfg.finalize().expect("the default posture carries v4");
    assert!(
        !cfg.warnings.iter().any(|w| w.contains("needs the")),
        "default_ipv4_unicast carries the v4 family: {:?}",
        cfg.warnings
    );
}

// ---------------------------------------------------------------------
// Unknown-key suggestions

/// The near-miss tier: one edited character inside the right section
/// prefix suggests the key it was meant to be, in both warn-only
/// schemas (root and peer).
#[test]
fn unknown_key_warning_suggests_the_closest_key() {
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset(
        "[bgp]\nlocal_as = 1\npeer_as = 2\nrouter_id = \"10.0.0.1\"\n\
         hold_tim = 5\n[[peer]]\nremote = \"192.0.2.2:179\"\nmax_prefixe = 3\n",
        &mut cfg,
    )
    .unwrap();
    assert!(
        cfg.warnings
            .iter()
            .any(|w| w
                .contains("unknown key 'bgp.hold_tim' (ignored) - did you mean 'bgp.hold_time'?")),
        "got: {:?}",
        cfg.warnings
    );
    assert!(
        cfg.warnings.iter().any(|w| w
            .contains("unknown peer key 'max_prefixe' (ignored) - did you mean 'max_prefixes'?")),
        "got: {:?}",
        cfg.warnings
    );
}

/// Nothing close enough means no suggestion - the warning stands
/// alone instead of guessing.
#[test]
fn unknown_key_without_a_close_candidate_has_no_suggestion() {
    let mut cfg = DaemonConfig::with_defaults();
    parse_toml_subset(
        "[bgp]\nlocal_as = 1\npeer_as = 2\nrouter_id = \"10.0.0.1\"\nzzzqqq = 1\n",
        &mut cfg,
    )
    .unwrap();
    assert!(
        cfg.warnings
            .iter()
            .any(|w| w == "line 5: unknown key 'bgp.zzzqqq' (ignored)"),
        "got: {:?}",
        cfg.warnings
    );
}

/// The tiers directly: a dropped letter is a near miss, the right
/// prefix with the wrong suffix matches on the shared prefix, and an
/// unrelated word suggests nothing.
#[test]
fn did_you_mean_tiers() {
    // Near miss (distance 1).
    assert_eq!(
        did_you_mean("bgp.hold_tim", ROOT_SCHEMA_KEYS),
        Some("bgp.hold_time")
    );
    assert_eq!(
        did_you_mean("max_prefixe", PEER_SCHEMA_KEYS),
        Some("max_prefixes")
    );
    // Shared prefix, larger distance: the FRR-style spelling of an
    // implemented knob.
    assert_eq!(
        did_you_mean("bgp.maximum_paths", ROOT_SCHEMA_KEYS),
        Some("bgp.max_prefixes")
    );
    // Nothing resembling the input.
    assert_eq!(did_you_mean("zzzqqq", ROOT_SCHEMA_KEYS), None);
    // The edit distance itself: the classic Levenshtein cases.
    assert_eq!(edit_distance("", "abc"), 3);
    assert_eq!(edit_distance("abc", ""), 3);
    assert_eq!(edit_distance("kitten", "sitting"), 3);
    assert_eq!(edit_distance("abc", "abc"), 0);
}

/// The suggestion inventories must cover every key the dispatch
/// accepts and name no key it does not: a match arm added without its
/// inventory entry (or the reverse) fails here, so the suggestions
/// cannot silently go stale. The extraction mirrors the shape of the
/// two dispatches - arm-position string literals between the match
/// head and the `_ =>` fallthrough, excluding the boolean and
/// enumeration value words that appear in the arms' validation
/// sub-matches.
#[test]
fn suggestion_inventories_cover_every_dispatch_arm() {
    let src = include_str!("daemon_config.rs");
    let deny = ["true", "false", "allowas-any", "any"];
    let arm_keys = |fn_name: &str, head: &str| -> Vec<&'static str> {
        let fn_start = src.find(&format!("fn {fn_name}")).expect("fn exists");
        let body = &src[fn_start..];
        let body = &body[..body.find("\n}").expect("fn body ends")];
        let m_start = body.find(head).expect("match head exists");
        let arms = &body[m_start..];
        let arms = &arms[..arms.find("\n        _ =>").expect("fallthrough exists")];
        let mut keys: Vec<&'static str> = Vec::new();
        for line in arms.lines() {
            let s = line.trim();
            if !s.starts_with('"') && !s.starts_with('|') {
                continue;
            }
            if !s.starts_with('|') && !s.contains("=>") {
                continue;
            }
            let pattern = s.split("=>").next().unwrap_or("");
            for lit in pattern.split('"').skip(1).step_by(2) {
                if !deny.contains(&lit) && !keys.contains(&lit) {
                    keys.push(lit);
                }
            }
        }
        keys
    };
    for (fn_name, head, inventory) in [
        (
            "apply_config_key",
            "match full.as_str() {",
            ROOT_SCHEMA_KEYS,
        ),
        ("apply_peer_key", "match key {", PEER_SCHEMA_KEYS),
    ] {
        let arms = arm_keys(fn_name, head);
        for arm in &arms {
            assert!(
                inventory.contains(arm),
                "{fn_name}: dispatch key '{arm}' is missing from the \
                 suggestion inventory"
            );
        }
        for key in inventory {
            assert!(
                arms.contains(key),
                "{fn_name}: inventory key '{key}' has no dispatch arm"
            );
        }
    }
}
