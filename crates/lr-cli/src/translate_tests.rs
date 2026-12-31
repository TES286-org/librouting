use super::*;
use crate::daemon_config::DaemonConfig;

/// Render through the converter (the same `render_dsl` the CLI and
/// compat mode call) - panics on a render failure instead of
/// propagating a Result through every assertion.
fn render(out: super::ConfigOut) -> String {
    super::render_dsl(&out).expect("render_dsl")
}

fn roundtrip(dsl: &str) -> DaemonConfig {
    let mut cfg = DaemonConfig::with_defaults();
    cfg.protocol = "bgp".to_string();
    // The seed marks the choice as spelled, exactly as an operator
    // picking the set would.
    cfg.protocol_explicit = true;
    // The speaker identity a daemon would hold from its flags: the
    // translated snippets under test carry policy, not identity, and
    // `finalize` requires a non-empty router-id / local AS for the
    // bgp engine exactly like the daemon's startup gates.
    cfg.router_id = "192.0.2.254".to_string();
    cfg.local_as = 64512;
    crate::config_dsl::parse_dsl_text(dsl, None, &mut cfg).expect("generated DSL must load");
    cfg.finalize().expect("generated DSL must finalize");
    cfg
}

/// Round-trip a translation through the daemon loader with the OSPF
/// protocol flag set, so the OSPF tables are validated by `finalize`
/// instead of warned about. Mirrors [`roundtrip`] for the OSPF path.
fn roundtrip_ospf(dsl: &str) -> DaemonConfig {
    let mut cfg = DaemonConfig::with_defaults();
    cfg.protocol = "ospf".to_string();
    cfg.protocol_explicit = true;
    cfg.router_id = "192.0.2.254".to_string();
    // A redistribution target makes the converter emit a multi-engine
    // protocol set ("bgp,ospf"), which overrides the seed above and
    // needs the local AS the bgp engine's gate requires.
    cfg.local_as = 64512;
    crate::config_dsl::parse_dsl_text(dsl, None, &mut cfg).expect("generated DSL must load");
    cfg.finalize().expect("generated DSL must finalize");
    cfg
}

#[test]
fn bird_single_peer() {
    let dsl = render(translate_bird(
        r#"
router id 10.0.0.1;
protocol bgp uplink {
    local as 64512;
    neighbor 192.168.1.2 as 64513;
    local address 10.99.1.1;
    password "s3cret";
    hold time 90;
    multihop 2;
    ipv4 {
        import all;
        export all;
    };
}
"#,
    ));
    let cfg = roundtrip(&dsl);
    assert_eq!(cfg.router_id, "10.0.0.1");
    assert_eq!(cfg.local_as, 64512);
    assert_eq!(cfg.peers.len(), 1);
    let peer = &cfg.peers[0];
    assert_eq!(peer.remote.as_deref(), Some("192.168.1.2"));
    assert_eq!(peer.peer_as, 64513);
    assert_eq!(peer.local_address.as_deref(), Some("10.99.1.1"));
    assert_eq!(peer.md5_key.as_deref(), Some("s3cret"));
    assert_eq!(peer.hold_time, Some(90));
    // `import all / export all` is what the emitted
    // `ebgp_policy = "accept-all"` already means: no maps attached.
    assert!(peer.import.is_none() && peer.export.is_none());
    assert!(dsl.contains("ebgp_policy accept-all;"));
    // `multihop 2` has no lr equivalent: kept as an UNMAPPED note.
    assert!(dsl.contains("# UNMAPPED: peer uplink: multihop 2;"));
}

/// BIRD `bfd off;` - the explicit disable. BIRD's tokenizer leaves
/// the trailing `;` on the value token, so the comparison must trim
/// it: untrimmed, `off;` != `off` and a disabled session converted
/// to *enabled* - a BFD responder outage would then tear the BGP
/// session the source config had deliberately decoupled.
#[test]
fn bird_bfd_off_maps_to_bfd_disabled() {
    let out = translate_bird(
        r#"
router id 10.0.0.1;
protocol bgp p1 {
    local as 64512;
    neighbor 192.0.2.2 as 64513;
    bfd off;
}
"#,
    );
    assert_eq!(out.peers[0].bfd, Some(false));
    let dsl = render(out);
    let cfg = roundtrip(&dsl);
    assert_eq!(cfg.peers[0].bfd, Some(false));
    assert!(dsl.contains("bfd false;"), "got:\n{dsl}");
    // The on-spellings stay enabled, with or without the semicolon.
    for src in ["bfd on;", "bfd yes;", "bfd true;"] {
        let out = translate_bird(&format!(
            "router id 10.0.0.1;\nprotocol bgp p1 {{\n local as 64512;\n neighbor 192.0.2.2 as 64513;\n {src}\n}}\n"
        ));
        assert_eq!(out.peers[0].bfd, Some(true), "source: {src}");
    }
}

#[test]
fn bird_import_none_gets_deny_all() {
    let dsl = render(translate_bird(
        r#"
router id 10.0.0.1;
protocol bgp p1 {
    local as 64512;
    neighbor 192.168.1.2 as 64513;
    ipv4 {
        import none;
        export all;
    };
}
"#,
    ));
    let cfg = roundtrip(&dsl);
    assert_eq!(
        cfg.peers[0].import.as_deref(),
        Some("translate-import-deny")
    );
    // `export all` needs no map under the emitted accept-all mode.
    assert!(cfg.peers[0].export.is_none());
    assert!(cfg
        .route_maps
        .iter()
        .any(|m| m.name == "translate-import-deny" && m.permit == Some(false)));
    assert!(!cfg
        .route_maps
        .iter()
        .any(|m| m.name.starts_with("translate-export")));
}

#[test]
fn frr_single_peer_with_policy() {
    let dsl = render(translate_frr(
        r#"
frr version 10
frr defaults traditional
hostname r1
!
router bgp 64512
 bgp router-id 10.0.0.1
 neighbor 192.168.1.2 remote-as 64513
 neighbor 192.168.1.2 password 0 s3cret
 neighbor 192.168.1.2 update-source 10.99.1.1
 neighbor 192.168.1.2 ebgp-multihop 2
 neighbor 192.168.1.2 route-map FILTER-IN in
 neighbor 192.168.1.2 bfd
!
ip prefix-list ONLY-DEFAULT seq 10 permit 0.0.0.0/0
!
route-map FILTER-IN permit 10
 match ip address prefix-list ONLY-DEFAULT
!
"#,
    ));
    let cfg = roundtrip(&dsl);
    assert_eq!(cfg.local_as, 64512);
    assert_eq!(cfg.router_id, "10.0.0.1");
    assert_eq!(cfg.peers.len(), 1);
    let peer = &cfg.peers[0];
    assert_eq!(peer.remote.as_deref(), Some("192.168.1.2"));
    assert_eq!(peer.peer_as, 64513);
    assert_eq!(peer.md5_key.as_deref(), Some("s3cret"));
    assert_eq!(peer.local_address.as_deref(), Some("10.99.1.1"));
    assert_eq!(peer.bfd, Some(true));
    assert_eq!(peer.import.as_deref(), Some("FILTER-IN"));
    assert_eq!(cfg.prefix_lists.len(), 1);
    assert_eq!(cfg.route_maps.len(), 1);
    assert_eq!(
        cfg.route_maps[0].match_prefix.as_deref(),
        Some("ONLY-DEFAULT")
    );
    assert!(
        dsl.contains("# UNMAPPED: peer neighbor-192.168.1.2: neighbor 192.168.1.2 ebgp-multihop 2")
    );
}

#[test]
fn frr_no_activate_maps_to_default_off() {
    let out = translate_frr(
        "router bgp 64512\n neighbor 10.0.0.2 remote-as 64513\n\
             address-family ipv4 unicast\n  no neighbor 10.0.0.2 activate\n",
    );
    assert_eq!(out.peers[0].default_ipv4_unicast, Some(false));
}

/// FRR `neighbor X shutdown` - the peer is administratively down.
/// Maps onto the per-peer `shutdown = true` key (RFC 4486 section 3 +
/// RFC 8203 section 2); the daemon's connector stays passive and the
/// listener refuses inbound SYNs from this peer's address.
#[test]
fn frr_neighbor_shutdown_maps_to_peer_shutdown_true() {
    let dsl = render(translate_frr(
        "router bgp 64512\n bgp router-id 10.0.0.1\n\
         neighbor 10.0.0.2 remote-as 64513\n\
         neighbor 10.0.0.2 shutdown\n",
    ));
    let cfg = roundtrip(&dsl);
    assert_eq!(cfg.peers.len(), 1);
    assert_eq!(cfg.peers[0].shutdown, Some(true));
    assert!(dsl.contains("shutdown true;"));
    // No UNMAPPED note - the line is fully mapped now.
    assert!(!dsl.contains("# UNMAPPED: neighbor 10.0.0.2 shutdown"));
}

/// FRR `no neighbor X shutdown` - the explicit un-shutdown form
/// (RFC 4486 section 3 - re-enable a peer that was administratively down).
/// Maps onto `shutdown = false` so the operator's explicit
/// re-enable survives a `lr translate` round-trip (a future reload
/// that flips the source back to `neighbor X shutdown` lands as
/// `true` rather than the implicit `None`).
#[test]
fn frr_no_neighbor_shutdown_maps_to_peer_shutdown_false() {
    let dsl = render(translate_frr(
        "router bgp 64512\n bgp router-id 10.0.0.1\n\
         neighbor 10.0.0.2 remote-as 64513\n\
         no neighbor 10.0.0.2 shutdown\n",
    ));
    let cfg = roundtrip(&dsl);
    assert_eq!(cfg.peers.len(), 1);
    assert_eq!(cfg.peers[0].shutdown, Some(false));
    assert!(dsl.contains("shutdown false;"));
}

/// FRR `neighbor X shutdown message MSG...` (RFC 8203 section 2 shutdown
/// communication) - the message is accepted but not modelled, and
/// the converter still maps the `shutdown` flag. The message
/// qualifier is silently stripped (a follow-up can surface it as a
/// `lr:` directive).
#[test]
fn frr_neighbor_shutdown_with_message_still_maps() {
    let out = translate_frr(
        "router bgp 64512\n bgp router-id 10.0.0.1\n\
         neighbor 10.0.0.2 remote-as 64513\n\
         neighbor 10.0.0.2 shutdown message \"maintenance window\"\n",
    );
    assert_eq!(out.peers.len(), 1);
    assert_eq!(out.peers[0].shutdown, Some(true));
}

/// A peer without `neighbor X shutdown` carries `shutdown = None`
/// (the default) - the daemon treats the peer as up.
#[test]
fn frr_peer_without_shutdown_defaults_to_none() {
    let out = translate_frr(
        "router bgp 64512\n bgp router-id 10.0.0.1\n\
         neighbor 10.0.0.2 remote-as 64513\n",
    );
    assert_eq!(out.peers.len(), 1);
    assert_eq!(out.peers[0].shutdown, None);
}

/// BIRD `disabled;` (the bare form, which BIRD treats as `yes`) -
/// the peer is administratively down. Maps onto `shutdown = true`
/// in the rendered DSL.
#[test]
fn bird_disabled_bare_maps_to_peer_shutdown_true() {
    let dsl = render(translate_bird(
        r#"
router id 10.0.0.1;
protocol bgp p1 {
    local as 64512;
    neighbor 192.168.1.2 as 64513;
    disabled;
}
"#,
    ));
    let cfg = roundtrip(&dsl);
    assert_eq!(cfg.peers.len(), 1);
    assert_eq!(cfg.peers[0].shutdown, Some(true));
    assert!(dsl.contains("shutdown true;"));
}

/// BIRD `disabled yes;` - the explicit form. Same mapping as the
/// bare form: `shutdown = true`.
#[test]
fn bird_disabled_yes_maps_to_peer_shutdown_true() {
    let dsl = render(translate_bird(
        r#"
router id 10.0.0.1;
protocol bgp p1 {
    local as 64512;
    neighbor 192.168.1.2 as 64513;
    disabled yes;
}
"#,
    ));
    let cfg = roundtrip(&dsl);
    assert_eq!(cfg.peers[0].shutdown, Some(true));
}

/// BIRD `disabled no;` - the explicit un-shutdown (lr's default).
/// Maps onto `shutdown = false` so the operator's explicit
/// re-enable survives the round-trip.
#[test]
fn bird_disabled_no_maps_to_peer_shutdown_false() {
    let dsl = render(translate_bird(
        r#"
router id 10.0.0.1;
protocol bgp p1 {
    local as 64512;
    neighbor 192.168.1.2 as 64513;
    disabled no;
}
"#,
    ));
    let cfg = roundtrip(&dsl);
    assert_eq!(cfg.peers[0].shutdown, Some(false));
    assert!(dsl.contains("shutdown false;"));
}

/// BIRD `disabled "reason string";` (RFC 8203 shutdown
/// communication) - the message is accepted but not modelled, and
/// the converter still maps the `shutdown` flag.
#[test]
fn bird_disabled_with_reason_string_still_maps() {
    let dsl = render(translate_bird(
        r#"
router id 10.0.0.1;
protocol bgp p1 {
    local as 64512;
    neighbor 192.168.1.2 as 64513;
    disabled "maintenance window";
}
"#,
    ));
    let cfg = roundtrip(&dsl);
    assert_eq!(cfg.peers[0].shutdown, Some(true));
}

/// A BIRD BGP stanza without `disabled` carries `shutdown = None`
/// (the default) - the daemon treats the peer as up.
#[test]
fn bird_peer_without_disabled_defaults_to_none() {
    let out = translate_bird(
        r#"
router id 10.0.0.1;
protocol bgp p1 {
    local as 64512;
    neighbor 192.168.1.2 as 64513;
}
"#,
    );
    assert_eq!(out.peers.len(), 1);
    assert_eq!(out.peers[0].shutdown, None);
}

/// `remote-as` combined with other attributes on one line - the
/// e2e compat test surfaced this hand-written shape, where the
/// old first-token-only dispatch silently dropped the peer AS.
#[test]
fn frr_combined_neighbor_line_keeps_remote_as() {
    let out = translate_frr("router bgp 64512\n neighbor 10.0.0.2 port 1179 remote-as 64513\n");
    assert_eq!(out.peers.len(), 1);
    assert_eq!(out.peers[0].peer_as, Some(64513));
    assert_eq!(out.peers[0].remote.as_deref(), Some("10.0.0.2"));
    assert_eq!(out.peers[0].remote_port.as_deref(), Some("1179"));
}

/// FRR dialect defaults: `router bgp` implies FRR's documented
/// `bgp enforce-first-as` default (on); BIRD keeps lr's default (off).
#[test]
fn frr_enforce_first_as_default_is_on() {
    let out = translate_frr("router bgp 64512\n neighbor 10.0.0.2 remote-as 64513\n");
    assert_eq!(out.enforce_first_as, Some(true));
    let bird = translate_bird("router id 10.0.0.1\n");
    assert_eq!(bird.enforce_first_as, None);
}

/// Both `key value` and `key = value` directive spellings work -
/// the latter is the natural TOML-shaped habit.
#[test]
fn directives_accept_assignment_form() {
    let mut cfg = crate::daemon_config::DaemonConfig::with_defaults();
    crate::compat::load_config_text(
        "router bgp 64512\n\
             neighbor 10.0.0.2 remote-as 64513\n\
             # lr: graceful_restart = 240\n\
             # lr: install-kernel\n",
        Some(crate::compat::Dialect::Frr),
        None,
        &mut cfg,
        crate::compat::TomlLoad::Reject,
    )
    .unwrap();
    assert_eq!(cfg.gr_restart_time, 240);
    assert!(cfg.install_kernel);
}

#[test]
fn bird_ipv6_only_channel_disables_v4() {
    let dsl = render(translate_bird(
        r#"
router id 10.0.0.1;
protocol bgp v6peer {
    local as 64512;
    neighbor 2001:db8::2 as 64513;
    ipv6 {
        import all;
        export all;
    };
}
"#,
    ));
    let cfg = roundtrip(&dsl);
    let peer = &cfg.peers[0];
    // BIRD would never exchange IPv4 NLRI with this peer - the
    // implicit v4 activation must be switched off and v6 listed.
    assert_eq!(peer.default_ipv4_unicast, Some(false));
    assert_eq!(
        peer.mp_families.as_deref(),
        Some(["ipv6-unicast".to_string()].as_slice())
    );
}

#[test]
fn bird_dual_channel_lists_both_families() {
    let out = translate_bird(
        r#"
protocol bgp dual {
    local as 64512;
    neighbor 192.168.1.2 as 64513;
    ipv4 { import all; export all; };
    ipv6 { import all; export all; };
}
"#,
    );
    assert_eq!(out.peers[0].families, vec!["ipv4-unicast", "ipv6-unicast"]);
}

#[test]
fn bird_unknown_lines_inside_stanza_become_unmapped() {
    let dsl = render(translate_bird(
        r#"
protocol bgp p1 {
    local as 64512;
    neighbor 192.168.1.2 as 64513;
    description "uplink to transit";
    ipv4 {
        import all;
        export all;
        missing lladdr drop;
    };
}
"#,
    ));
    // Unmapped content stays visible; brace punctuation does not
    // leak into the notes and the stanza still closes.
    assert!(dsl.contains("# UNMAPPED: peer p1: description \"uplink to transit\";"));
    assert!(dsl.contains("# UNMAPPED: peer p1: missing lladdr drop;"));
    assert!(!dsl.contains("# UNMAPPED: }"));
    assert!(!dsl.contains("# UNMAPPED: {"));
}

#[test]
fn frr_attributes_before_remote_as_survive() {
    let dsl = render(translate_frr(
        "router bgp 64512\n\
             neighbor 192.168.1.2 password 0 s3cret\n\
             neighbor 192.168.1.2 update-source 10.99.1.1\n\
             neighbor 192.168.1.2 remote-as 64513\n",
    ));
    let cfg = roundtrip(&dsl);
    assert_eq!(cfg.peers.len(), 1);
    let peer = &cfg.peers[0];
    assert_eq!(peer.peer_as, 64513);
    assert_eq!(peer.md5_key.as_deref(), Some("s3cret"));
    assert_eq!(peer.local_address.as_deref(), Some("10.99.1.1"));
}

#[test]
fn frr_ipv6_activate_adds_family() {
    let dsl = render(translate_frr(
        "router bgp 64512\n\
             neighbor 2001:db8::2 remote-as 64513\n\
             address-family ipv6 unicast\n\
              neighbor 2001:db8::2 activate\n\
             exit-address-family\n",
    ));
    let cfg = roundtrip(&dsl);
    assert_eq!(
        cfg.peers[0].mp_families.as_deref(),
        Some(["ipv6-unicast".to_string()].as_slice())
    );
}

#[test]
fn frr_stub_without_remote_as_is_dropped_with_note() {
    let dsl = render(translate_frr("router bgp 64512\n neighbor 10.0.0.2 bfd\n"));
    // The peer cannot start without an AS - dropped, with the
    // reason surfaced as a global UNMAPPED comment. The eBGP policy
    // stays at lr's `rfc8212` default: FRR's traditional profile
    // (what a config without `frr defaults` runs) keeps the
    // requires-policy gate on.
    assert!(dsl.contains(
        "# UNMAPPED: neighbor 10.0.0.2: no `remote-as` line found (own or peer-group), peer dropped"
    ));
    assert!(!dsl.contains("\npeer "));
    assert!(!dsl.contains("ebgp_policy accept-all;"));
}

// ---- FRR peer-groups: `neighbor WORD peer-group` ----

/// The mainstream FRR deployment shape: a group carries the shared
/// settings (remote-as, password, update-source), members join with
/// `neighbor ADDR peer-group WORD`. Before the mapping the group
/// lines materialised a stub peer named after the group (dropped at
/// the remote-as pass with a note) and every group-level setting was
/// lost - members ran bare. The group is now a `peer-template`
/// block, members reference it through `extends`, and the daemon's
/// finalize merge resolves the inheritance: every member starts with
/// the group's AS and keys.
#[test]
fn frr_peer_group_members_inherit_the_group_settings() {
    let dsl = render(translate_frr(
        "router bgp 64512\n\
             neighbor INTERNAL peer-group\n\
             neighbor INTERNAL remote-as 64512\n\
             neighbor INTERNAL password 0 s3cret\n\
             neighbor INTERNAL update-source 10.99.1.1\n\
             neighbor 192.0.2.10 peer-group INTERNAL\n\
             neighbor 192.0.2.10 remote-as 64512\n\
             neighbor 192.0.2.11 peer-group INTERNAL\n",
    ));
    // The rendered DSL must load, and the members must carry the
    // group's settings after the daemon's extends merge.
    let cfg = roundtrip(&dsl);
    assert_eq!(cfg.peers.len(), 2, "both members survive: {dsl}");
    for peer in &cfg.peers {
        assert_eq!(peer.peer_as, 64512);
        assert_eq!(peer.md5_key.as_deref(), Some("s3cret"));
        assert_eq!(peer.local_address.as_deref(), Some("10.99.1.1"));
    }
    // The group itself is a template, not a peer.
    assert!(dsl.contains("peer-template INTERNAL"), "{dsl}");
    assert!(!dsl.contains("peer \"INTERNAL\""), "{dsl}");
}

/// A member's own line wins over the group's (the most-specific-wins
/// merge FRR itself applies): the member with its own `remote-as`
/// keeps it, the one without inherits the group's.
#[test]
fn frr_peer_group_member_key_beats_the_group_key() {
    let dsl = render(translate_frr(
        "router bgp 64512\n\
             neighbor MIXED peer-group\n\
             neighbor MIXED remote-as 64512\n\
             neighbor 192.0.2.10 peer-group MIXED\n\
             neighbor 192.0.2.10 remote-as 64520\n\
             neighbor 192.0.2.11 peer-group MIXED\n",
    ));
    let cfg = roundtrip(&dsl);
    assert_eq!(cfg.peers.len(), 2);
    let by_as: Vec<u32> = {
        let mut v: Vec<u32> = cfg.peers.iter().map(|p| p.peer_as).collect();
        v.sort_unstable();
        v
    };
    assert_eq!(
        by_as,
        vec![64512, 64520],
        "own line wins, the other inherits"
    );
}

/// A group may join another group (FRR nested peer-groups); the
/// inheritance chains through both levels.
#[test]
fn frr_nested_peer_groups_chain() {
    let dsl = render(translate_frr(
        "router bgp 64512\n\
             neighbor OUTER peer-group\n\
             neighbor OUTER remote-as 64512\n\
             neighbor INNER peer-group\n\
             neighbor INNER peer-group OUTER\n\
             neighbor INNER password 0 inner-key\n\
             neighbor 192.0.2.10 peer-group INNER\n",
    ));
    let cfg = roundtrip(&dsl);
    assert_eq!(cfg.peers.len(), 1);
    // The AS chains from OUTER through INNER; the password comes from
    // INNER (the closer level).
    assert_eq!(cfg.peers[0].peer_as, 64512);
    assert_eq!(cfg.peers[0].md5_key.as_deref(), Some("inner-key"));
}

/// Group-scoped `address-family` settings (the FRR way to enable v6
/// for a whole group) reach the members through the same merge.
#[test]
fn frr_peer_group_activate_reaches_the_members() {
    let dsl = render(translate_frr(
        "router bgp 64512\n\
             neighbor V6 peer-group\n\
             neighbor V6 remote-as 64520\n\
             neighbor 192.0.2.10 peer-group V6\n\
             address-family ipv6 unicast\n\
              neighbor V6 activate\n\
             exit-address-family\n",
    ));
    let cfg = roundtrip(&dsl);
    assert_eq!(cfg.peers.len(), 1);
    assert_eq!(
        cfg.peers[0].mp_families.as_deref(),
        Some(["ipv6-unicast".to_string()].as_slice()),
        "the group's activate inherits to the member: {dsl}"
    );
}

/// `no neighbor X peer-group` removes the membership: the peer stops
/// inheriting (FRR semantics), and - with no `remote-as` of its own -
/// it is dropped with the note instead of silently running on the
/// group's AS.
#[test]
fn frr_no_peer_group_removes_the_membership() {
    let dsl = render(translate_frr(
        "router bgp 64512\n\
             neighbor INTERNAL peer-group\n\
             neighbor INTERNAL remote-as 64512\n\
             neighbor 192.0.2.10 peer-group INTERNAL\n\
             no neighbor 192.0.2.10 peer-group\n",
    ));
    let cfg = roundtrip(&dsl);
    assert!(
        cfg.peers.is_empty(),
        "the membership is gone and the peer has no AS of its own: {dsl}"
    );
    assert!(
        dsl.contains(
            "# UNMAPPED: neighbor 192.0.2.10: no `remote-as` line found (own or peer-group), peer dropped"
        ),
        "the drop names the reason: {dsl}"
    );
}

/// A membership naming a group the file never declared, and a pair of
/// groups extending each other: both edges cannot be rendered (the
/// daemon's finalize fails closed on unknown peer-templates and
/// extends cycles), so each drops with a note and the DSL still loads.
#[test]
fn frr_dangling_membership_and_group_cycle_stay_loadable() {
    let dsl = render(translate_frr(
        "router bgp 64512\n\
             neighbor 192.0.2.10 peer-group NEVER-DECLARED\n\
             neighbor 192.0.2.10 remote-as 64520\n\
             neighbor A peer-group\n\
             neighbor A remote-as 64512\n\
             neighbor B peer-group\n\
             neighbor B remote-as 64512\n\
             neighbor A peer-group B\n\
             neighbor B peer-group A\n",
    ));
    assert!(
        dsl.contains(
            "peer-group NEVER-DECLARED (referenced but never declared; membership dropped)"
        ),
        "the dangling membership is visible: {dsl}"
    );
    assert!(
        dsl.contains("the extends chain reaches itself; membership dropped"),
        "the cycle is visible: {dsl}"
    );
    let cfg = roundtrip(&dsl);
    // The dangling member keeps its own AS; the cycle's groups carry
    // their own ASes - everything loads.
    assert_eq!(cfg.peers.len(), 1);
    assert_eq!(cfg.peers[0].peer_as, 64520);
}

/// `no bgp default ipv4-unicast` turns the implicit IPv4 activation
/// off - but a member whose group carries an explicit
/// `neighbor PG activate` inherits the group's decision; the per-peer
/// implicit-off the post-pass inserts would shadow it.
#[test]
fn frr_no_default_ipv4_respects_a_group_activate() {
    let dsl = render(translate_frr(
        "router bgp 64512\n\
             no bgp default ipv4-unicast\n\
             neighbor ACTIVATED peer-group\n\
             neighbor ACTIVATED remote-as 64520\n\
             neighbor 192.0.2.10 peer-group ACTIVATED\n\
             address-family ipv4 unicast\n\
              neighbor ACTIVATED activate\n\
             exit-address-family\n\
             neighbor 192.0.2.11 remote-as 64521\n",
    ));
    let cfg = roundtrip(&dsl);
    assert_eq!(cfg.peers.len(), 2);
    let activated = cfg
        .peers
        .iter()
        .find(|p| {
            p.remote
                .as_deref()
                .is_some_and(|r| r.starts_with("192.0.2.10"))
        })
        .expect("the group member survived");
    let plain = cfg
        .peers
        .iter()
        .find(|p| {
            p.remote
                .as_deref()
                .is_some_and(|r| r.starts_with("192.0.2.11"))
        })
        .expect("the standalone peer survived");
    assert_eq!(
        activated.default_ipv4_unicast,
        Some(true),
        "the group's explicit activate inherits: {dsl}"
    );
    assert_eq!(
        plain.default_ipv4_unicast,
        Some(false),
        "the standalone peer takes the implicit off"
    );
}

/// A group whose declaration arrives after its settings (hand-written
/// order, not vtysh's): the already-materialised peer converts into
/// the group's template with every key it carried.
#[test]
fn frr_late_peer_group_declaration_converts_the_stub() {
    let dsl = render(translate_frr(
        "router bgp 64512\n\
             neighbor INTERNAL remote-as 64512\n\
             neighbor INTERNAL password 0 s3cret\n\
             neighbor INTERNAL peer-group\n\
             neighbor 192.0.2.10 peer-group INTERNAL\n",
    ));
    let cfg = roundtrip(&dsl);
    assert_eq!(cfg.peers.len(), 1);
    assert_eq!(cfg.peers[0].peer_as, 64512);
    assert_eq!(cfg.peers[0].md5_key.as_deref(), Some("s3cret"));
    assert!(dsl.contains("peer-template INTERNAL"), "{dsl}");
}

// ---- D14.1: BIRD filter translation through the public path ----

#[test]
fn bird_named_filter_translates_and_attaches() {
    let dsl = render(translate_bird(
        r#"
router id 10.0.0.1;

filter export_only_cust {
    if net ~ [ 10.0.0.0/8{16,24}, 192.0.2.0/24 ] then {
        bgp_local_pref = 200;
        bgp_path.prepend(64512);
        accept;
    }
    reject;
}

protocol bgp uplink {
    local as 64512;
    neighbor 192.0.2.2 as 64513;
    ipv4 {
        import all;
        export filter export_only_cust;
    };
}
"#,
    ));
    let cfg = roundtrip(&dsl);
    // The filter body landed as a [[filter]] table and compiled
    // at finalize time (roundtrip would have failed otherwise).
    assert_eq!(cfg.filters.len(), 1);
    assert_eq!(cfg.filters[0].name.as_deref(), Some("export_only_cust"));
    assert!(cfg.filters[0]
        .body
        .as_deref()
        .unwrap_or("")
        .contains("bgp.local_pref = 200"));
    assert!(cfg.filters[0]
        .body
        .as_deref()
        .unwrap_or("")
        .contains("bgp.as_path.prepend(64512)"));
    assert!(cfg.filters[0]
        .body
        .as_deref()
        .unwrap_or("")
        .contains("10.0.0.0/8{16,24}"));
    assert!(!cfg.filters[0]
        .body
        .as_deref()
        .unwrap_or("")
        .contains("bgp_path"));
    // The peer references it.
    assert_eq!(cfg.peers.len(), 1);
    assert_eq!(
        cfg.peers[0].export_filter.as_deref(),
        Some("export_only_cust")
    );
}

#[test]
fn bird_unnamed_protocol_keeps_its_filter_attachments() {
    // BIRD accepts an unnamed `protocol bgp { ... }` and gives it a
    // generated bgpN name (conf/cf-lex.l cf_default_name with BGP's
    // "bgp%d" template). The conversion used to leave the peer
    // unnamed, so the deferred `import filter` attachment found no
    // peer and dropped the filter silently - the peer ran accept-all
    // where BIRD filtered. The generated name is referenceable the
    // same way BIRD's is.
    let dsl = render(translate_bird(
        r#"
router id 10.0.0.1;
filter from_customer {
    if net ~ [ 10.0.0.0/8{16,24} ] then accept;
    reject;
}
protocol bgp {
    local as 64512;
    neighbor 192.0.2.2 as 64513;
    ipv4 { import filter from_customer; export all; };
}
"#,
    ));
    let cfg = roundtrip(&dsl);
    assert_eq!(cfg.peers.len(), 1);
    assert_eq!(cfg.peers[0].name.as_deref(), Some("bgp1"));
    assert_eq!(
        cfg.peers[0].import_filter.as_deref(),
        Some("from_customer"),
        "the named filter must attach to the generated peer name"
    );
}

#[test]
fn bird_unnamed_protocol_generated_name_skips_taken_names() {
    // BIRD's cf_default_name bumps its counter until the generated
    // name is free; a config that names one peer "bgp1" before an
    // unnamed stanza gets bgp2 for the unnamed one.
    let dsl = render(translate_bird(
        r#"
router id 10.0.0.1;
protocol bgp bgp1 {
    local as 64512;
    neighbor 192.0.2.2 as 64513;
}
protocol bgp {
    local as 64512;
    neighbor 192.0.2.3 as 64514;
}
"#,
    ));
    let cfg = roundtrip(&dsl);
    assert_eq!(cfg.peers.len(), 2);
    assert_eq!(cfg.peers[0].name.as_deref(), Some("bgp1"));
    assert_eq!(cfg.peers[1].name.as_deref(), Some("bgp2"));
}

#[test]
fn bird_where_expression_becomes_generated_filter() {
    let dsl = render(translate_bird(
        r#"
router id 10.0.0.1;
protocol bgp uplink {
    local as 64512;
    neighbor 192.0.2.2 as 64513;
    ipv4 { import where net ~ 10.0.0.0/8; export all; };
}
"#,
    ));
    let cfg = roundtrip(&dsl);
    assert_eq!(cfg.filters.len(), 1);
    assert_eq!(cfg.filters[0].name.as_deref(), Some("bird-import-uplink"));
    // `import where EXPR` = accept iff EXPR. The body rides the IR
    // verbatim now (the DSL emitter writes filter bodies between
    // braces byte-exact), so the accept arm and the reject tail both
    // appear in the stored body.
    let body = cfg.filters[0].body.as_deref().unwrap_or("");
    assert!(
        body.starts_with("if net ~ 10.0.0.0/8 then accept;"),
        "body: {body:?}"
    );
    assert!(body.contains("reject;"), "body: {body:?}");
    assert_eq!(
        cfg.peers[0].import_filter.as_deref(),
        Some("bird-import-uplink")
    );
}

#[test]
fn bird_unfaithful_filter_is_not_attached() {
    // `proto` compares the BIRD instance name - no faithful lr
    // translation exists, so the filter must NOT attach.
    let dsl = render(translate_bird(
        r#"
router id 10.0.0.1;
filter from_customer {
    if proto = "cust_bgp" then accept;
    reject;
}
protocol bgp cust {
    local as 64512;
    neighbor 192.0.2.9 as 64513;
    ipv4 { import filter from_customer; export all; };
}
"#,
    ));
    let cfg = roundtrip(&dsl);
    assert!(cfg.filters.is_empty(), "unfaithful filter must not emit");
    assert!(dsl.contains(
        "filter from_customer: filter NOT attached - BIRD route attribute or statement `proto`"
    ));
    assert_eq!(cfg.peers[0].import_filter, None);
}

#[test]
fn bird_roa_table_and_roa_check_translate() {
    let dsl = render(translate_bird(
        r#"
router id 10.0.0.1;
roa table roa_v4 {
    roa 198.51.100.0/24 max 24 as 64513;
    roa 203.0.113.0/24 as 65000;
}
filter roa_guard {
    if roa_check(roa_v4) = ROA_INVALID then reject;
    if roa_check(roa_v4) = ROA_UNKNOWN then accept;
    reject;
}
protocol bgp uplink {
    local as 64512;
    neighbor 192.0.2.2 as 64513;
    ipv4 { import filter roa_guard; export all; };
}
"#,
    ));
    let cfg = roundtrip(&dsl);
    assert_eq!(cfg.roas.len(), 2);
    assert_eq!(cfg.roas[0].prefix.as_deref(), Some("198.51.100.0/24"));
    assert_eq!(cfg.roas[0].max_length, Some(24));
    assert_eq!(cfg.roas[0].asn, Some(64513));
    assert_eq!(cfg.roas[1].max_length, None);
    assert_eq!(cfg.roas[1].asn, Some(65000));
    assert_eq!(cfg.filters.len(), 1);
    assert!(cfg.filters[0]
        .body
        .as_deref()
        .unwrap_or("")
        .contains("roa.state == \"invalid\""));
    assert!(cfg.filters[0]
        .body
        .as_deref()
        .unwrap_or("")
        .contains("roa.state == \"not-found\""));
    assert!(!cfg.filters[0]
        .body
        .as_deref()
        .unwrap_or("")
        .contains("roa_check"));
    assert_eq!(cfg.peers[0].import_filter.as_deref(), Some("roa_guard"));
}

#[test]
fn bird_defines_substitute_into_filters() {
    let dsl = render(translate_bird(
        r#"
router id 10.0.0.1;
define MY_AS = 64512;
define CUST_NETS = [ 10.0.0.0/8, 192.0.2.0/24 ];
filter tag_cust {
    if net ~ CUST_NETS then {
        bgp_path.prepend(MY_AS);
        accept;
    }
    reject;
}
protocol bgp uplink {
    local as 64512;
    neighbor 192.0.2.2 as 64513;
    ipv4 { export filter tag_cust; import all; };
}
"#,
    ));
    let cfg = roundtrip(&dsl);
    assert_eq!(cfg.filters.len(), 1);
    assert!(cfg.filters[0]
        .body
        .as_deref()
        .unwrap_or("")
        .contains("bgp.as_path.prepend(64512)"));
    // The define's value is a BIRD prefix set; the translator pins
    // its plain items to lr's exact-length form, so the ported
    // filter keeps the exact-match behaviour it had on BIRD.
    assert!(cfg.filters[0]
        .body
        .as_deref()
        .unwrap_or("")
        .contains("[ 10.0.0.0/8{8,8}, 192.0.2.0/24{24,24} ]"));
    assert!(!cfg.filters[0]
        .body
        .as_deref()
        .unwrap_or("")
        .contains("CUST_NETS"));
    assert!(!cfg.filters[0]
        .body
        .as_deref()
        .unwrap_or("")
        .contains("MY_AS"));
}

#[test]
fn bird_function_used_by_filter_is_embedded() {
    let dsl = render(translate_bird(
        r#"
router id 10.0.0.1;
function set_pref(int p) {
    bgp_local_pref = p;
    return true;
}
filter export_up {
    if net ~ 10.0.0.0/8 then {
        set_pref(200);
        accept;
    }
    reject;
}
protocol bgp uplink {
    local as 64512;
    neighbor 192.0.2.2 as 64513;
    ipv4 { export filter export_up; import all; };
}
"#,
    ));
    let cfg = roundtrip(&dsl);
    assert_eq!(cfg.filters.len(), 1);
    // The function declaration precedes the body and survives
    // compilation (roundtrip finalizes the filter).
    assert!(cfg.filters[0]
        .body
        .as_deref()
        .unwrap_or("")
        .starts_with("function set_pref(p)"));
    assert!(cfg.filters[0]
        .body
        .as_deref()
        .unwrap_or("")
        .contains("set_pref(200);"));
    assert!(cfg.filters[0]
        .body
        .as_deref()
        .unwrap_or("")
        .contains("bgp.local_pref = p;"));
}

#[test]
fn bird_babel_protocol_maps_interfaces() {
    let dsl = render(translate_bird(
        r#"
router id 10.0.0.1;
protocol babel babel_core {
    interface "eth0" {
        type wired;
        rxcost 8;
        hello interval 4 s;
        update interval 30 s;
        rtt cost 42;
        rtt min 10 ms;
        rtt max 120 ms;
        check link yes;
    };
    interface "wg*";
    next hop ipv4 192.0.2.1;
    next hop ipv6 2001:db8::1;
}
protocol bgp uplink {
    local as 64512;
    neighbor 192.0.2.2 as 64513;
}
"#,
    ));
    let cfg = roundtrip(&dsl);
    // The BGP peer still converts; the Babel interfaces carry over
    // as [[babel.interface]] tables.
    assert_eq!(cfg.peers.len(), 1);
    assert_eq!(cfg.babel_interfaces.len(), 2);
    let eth0 = &cfg.babel_interfaces[0];
    assert_eq!(eth0.name.as_deref(), Some("eth0"));
    assert_eq!(eth0.kind.as_deref(), Some("wired"));
    assert_eq!(eth0.rxcost, Some(8));
    assert_eq!(eth0.hello_interval_ms, Some(4000));
    assert_eq!(eth0.update_interval_ms, Some(30000));
    assert_eq!(eth0.rtt_cost, Some(42));
    assert_eq!(eth0.rtt_min_us, Some(10_000));
    assert_eq!(eth0.rtt_max_us, Some(120_000));
    assert_eq!(eth0.check_link, Some(true));
    // Protocol-level next hops apply to interfaces without their own.
    assert_eq!(eth0.next_hop_ipv4.as_deref(), Some("192.0.2.1"));
    assert_eq!(eth0.next_hop_ipv6.as_deref(), Some("2001:db8::1"));
    // The bare interface inherits the protocol-level next hops only.
    let wg = &cfg.babel_interfaces[1];
    assert_eq!(wg.name.as_deref(), Some("wg*"));
    assert_eq!(wg.kind, None);
    assert_eq!(wg.next_hop_ipv4.as_deref(), Some("192.0.2.1"));
    // The converter names the carry-over and the content inference
    // instead of silently switching the protocol key.
    assert!(dsl.contains("infers the protocol set from its content"));
}

#[test]
fn bird_neighbor_and_local_with_ports() {
    // The shape the interop lab actually deploys: non-default
    // ports on both ends of the eBGP session.
    let dsl = render(translate_bird(
        r#"
router id 10.0.0.2;
protocol bgp lr {
    local port 17992 as 64513;
    neighbor 127.0.0.1 port 17990 as 64512;
    multihop 2;
    ipv4 {
        import all;
        export filter export_to_lr;
        next hop address 192.0.2.10;
    };
}
"#,
    ));
    let cfg = roundtrip(&dsl);
    assert_eq!(cfg.local_as, 64513);
    assert_eq!(cfg.peers.len(), 1);
    let peer = &cfg.peers[0];
    // The connect port rides `remote` as ADDR:PORT; the local
    // listen port has no per-peer lr equivalent (noted instead).
    assert_eq!(peer.remote.as_deref(), Some("127.0.0.1:17990"));
    assert_eq!(peer.peer_as, 64512);
    assert!(dsl.contains(
        "# UNMAPPED: peer lr: local port 17992 (lr listens on the daemon's global listener)"
    ));
    // The filter is referenced but never defined in the source -
    // reported, and nothing attaches.
    assert!(dsl.contains(
        "# UNMAPPED: peer lr: export filter export_to_lr: filter NOT attached - filter is not defined"
    ));
}

#[test]
fn frr_neighbor_port_merges_into_remote() {
    let dsl = render(translate_frr(
        "router bgp 64512\n\
             neighbor 127.0.0.1 remote-as 64513\n\
             neighbor 127.0.0.1 port 17990\n",
    ));
    let cfg = roundtrip(&dsl);
    assert_eq!(cfg.peers[0].remote.as_deref(), Some("127.0.0.1:17990"));
}

#[test]
fn frr_network_and_route_map_set_clauses() {
    let dsl = render(translate_frr(
        "router bgp 64512\n\
             neighbor 192.168.1.2 remote-as 64513\n\
             address-family ipv4 unicast\n\
              network 198.51.100.0/24\n\
             exit-address-family\n\
             route-map SET-OUT permit 10\n\
              set ip next-hop 192.0.2.20\n\
              set local-preference 200\n\
              set metric 50\n\
              set tag 4278\n\
              set as-path prepend 65001 65001\n\
              set community 65000:1 additive\n\
             !\n",
    ));
    let cfg = roundtrip(&dsl);
    // FRR `network` = lr `networks` (locally originated).
    assert_eq!(cfg.networks, vec!["198.51.100.0/24".to_string()]);
    let map = &cfg.route_maps[0];
    assert_eq!(map.set_next_hop.as_deref(), Some("192.0.2.20"));
    assert_eq!(map.set_local_pref, Some(200));
    assert_eq!(map.set_med, Some(50));
    assert_eq!(map.set_tag, Some(4278), "FRR set tag must map to set_tag");
    assert_eq!(map.prepend.as_deref(), Some("65001 65001"));
    assert_eq!(map.add_community.as_deref(), Some("65000:1"));
}

#[test]
fn frr_ip_route_address_gateway_maps_to_static_route() {
    let dsl = render(translate_frr(
        "router bgp 64512\n\
             neighbor 192.168.1.2 remote-as 64513\n\
             ip route 10.0.0.0/8 192.0.2.1\n\
             ipv6 route 2001:db8:1::/48 2001:db8::2\n",
    ));
    let cfg = roundtrip(&dsl);
    assert_eq!(cfg.static_routes.len(), 2);
    assert_eq!(cfg.static_routes[0].prefix.as_deref(), Some("10.0.0.0/8"));
    assert_eq!(cfg.static_routes[0].next_hop.as_deref(), Some("192.0.2.1"));
    assert_eq!(
        cfg.static_routes[1].prefix.as_deref(),
        Some("2001:db8:1::/48")
    );
    assert_eq!(
        cfg.static_routes[1].next_hop.as_deref(),
        Some("2001:db8::2")
    );
    // The emitted DSL spells the rows the operator can re-check.
    assert!(dsl.contains("route \"10.0.0.0/8\""), "got:\n{dsl}");
    assert!(dsl.contains("next_hop \"192.0.2.1\""), "got:\n{dsl}");
}

#[test]
fn frr_ip_route_null0_and_blackhole_map_to_missing_next_hop() {
    let dsl = render(translate_frr(
        "ip route 10.0.0.0/8 Null0\n\
             ip route 192.0.2.0/24 blackhole\n",
    ));
    let cfg = roundtrip(&dsl);
    assert_eq!(cfg.static_routes.len(), 2);
    assert!(cfg.static_routes.iter().all(|r| r.next_hop.is_none()));
}

#[test]
fn frr_ip_route_tag_and_distance_map_onto_tag_and_metric() {
    let dsl = render(translate_frr(
        "ip route 203.0.113.0/24 198.51.100.1 tag 99 200\n",
    ));
    let cfg = roundtrip(&dsl);
    assert_eq!(cfg.static_routes.len(), 1);
    assert_eq!(cfg.static_routes[0].tag, Some(99));
    assert_eq!(cfg.static_routes[0].metric, Some(200));
    // The distance->metric approximation is named, not silent.
    assert!(
        dsl.contains("distance 200 maps onto metric 200"),
        "the approximation note must appear: {dsl}"
    );
}

#[test]
fn frr_ip_route_dotted_mask_form_folds_to_cidr() {
    let dsl = render(translate_frr("ip route 10.1.2.3 255.255.255.0 192.0.2.1\n"));
    let cfg = roundtrip(&dsl);
    assert_eq!(
        cfg.static_routes[0].prefix.as_deref(),
        Some("10.1.2.0/24"),
        "the mask folds into the network address: {dsl}"
    );
    assert_eq!(cfg.static_routes[0].next_hop.as_deref(), Some("192.0.2.1"));
}

#[test]
fn frr_ip_route_interface_gateway_and_reject_carry_notes() {
    let dsl = render(translate_frr(
        "ip route 10.0.0.0/8 eth0\n\
             ip route 192.0.2.0/24 reject\n",
    ));
    // Neither row converts: an interface gateway would blackhole, and
    // `reject` loses the ICMP unreachable. Both stay visible instead
    // of silently dropping.
    assert!(dsl.contains("interface-form gateway 'eth0'"), "{dsl}");
    assert!(dsl.contains("'reject' blackholes"), "{dsl}");
    let cfg = roundtrip(&dsl);
    // The `reject` row still installs as a blackhole (the closest
    // behaviour, with its loss named above); the interface row does
    // not convert at all.
    assert_eq!(cfg.static_routes.len(), 1);
    assert_eq!(cfg.static_routes[0].prefix.as_deref(), Some("192.0.2.0/24"));
    assert!(cfg.static_routes[0].next_hop.is_none());
}

#[test]
fn frr_ip_route_second_gateway_line_notes_the_multipath_loss() {
    let dsl = render(translate_frr(
        "ip route 10.0.0.0/8 192.0.2.1\n\
             ip route 10.0.0.0/8 192.0.2.2\n",
    ));
    let cfg = roundtrip(&dsl);
    assert_eq!(cfg.static_routes.len(), 1);
    assert_eq!(
        cfg.static_routes[0].next_hop.as_deref(),
        Some("192.0.2.1"),
        "the first gateway converts, the rest is noted: {dsl}"
    );
    assert!(
        dsl.contains("a second next hop for 10.0.0.0/8"),
        "the multipath loss must be visible: {dsl}"
    );
}

#[test]
fn frr_no_ip_route_carries_a_note() {
    let dsl = render(translate_frr("no ip route 10.0.0.0/8 192.0.2.1\n"));
    assert!(
        dsl.contains("static-route removal cannot carry"),
        "the removal form stays visible: {dsl}"
    );
    let cfg = roundtrip(&dsl);
    assert!(cfg.static_routes.is_empty());
}

#[test]
fn frr_ip_route_unmapped_qualifiers_are_noted() {
    let dsl = render(translate_frr(
        "ip route 10.0.0.0/8 192.0.2.1 vrf CUSTOMERS table 100\n\
             ipv6 route 2001:db8:1::/48 from 2001:db8::/64 2001:db8::2\n",
    ));
    assert!(dsl.contains("'vrf CUSTOMERS'"), "{dsl}");
    assert!(dsl.contains("'table 100'"), "{dsl}");
    assert!(dsl.contains("'from' prefix"), "{dsl}");
    // The routes themselves still convert.
    let cfg = roundtrip(&dsl);
    assert_eq!(cfg.static_routes.len(), 2);
}

#[test]
fn frr_as_path_regex_pattern_carries_an_unmapped_note() {
    // An FRR as-path regex (`_6500[0-9]_`) cannot be expressed in the
    // lr dialect (anchors, separators, decimal AS numbers only): the
    // row is dropped from the rendering with a note naming it, instead
    // of installing a filter that would silently never match.
    let dsl = render(translate_frr(
        "router bgp 64512\n\
             bgp as-path access-list ONLY-OURS permit _6500[0-9]_\n\
             neighbor 192.168.1.2 remote-as 64513\n!",
    ));
    assert!(
        dsl.contains("UNMAPPED"),
        "the regex pattern is named in a note: {dsl}"
    );
    assert!(
        dsl.contains("_6500[0-9]_"),
        "the note quotes the pattern: {dsl}"
    );
    let cfg = roundtrip(&dsl);
    assert!(
        cfg.as_path_lists.is_empty(),
        "the unmappable row is not rendered"
    );
}

#[test]
fn frr_as_path_and_community_lists_resolve() {
    let dsl = render(translate_frr(
        "router bgp 64512\n\
             neighbor 192.168.1.2 remote-as 64513\n\
             bgp as-path access-list ONLY-OURS permit ^65001$\n\
             bgp community-list standard TRUSTED permit 65000:42\n\
             route-map POLICY permit 10\n\
              match as-path ONLY-OURS\n\
              match community TRUSTED\n\
             !\n",
    ));
    let cfg = roundtrip(&dsl);
    assert_eq!(cfg.as_path_lists.len(), 1);
    assert_eq!(cfg.as_path_lists[0].pattern, "^65001$");
    assert_eq!(cfg.community_lists.len(), 1);
    assert_eq!(
        cfg.community_lists[0].communities,
        vec!["65000:42".to_string()]
    );
    assert_eq!(
        cfg.route_maps[0].match_as_path.as_deref(),
        Some("ONLY-OURS")
    );
    assert_eq!(
        cfg.route_maps[0].match_community.as_deref(),
        Some("TRUSTED")
    );
}

#[test]
fn frr_dangling_match_is_noted_and_cleared() {
    let dsl = render(translate_frr(
        "router bgp 64512\n\
             neighbor 192.168.1.2 remote-as 64513\n\
             route-map POLICY permit 10\n\
              match as-path GHOST\n\
             !\n",
    ));
    // The daemon's policy compiler fails startup on unknown list
    // names - the reference is dropped with a visible note so the
    // generated TOML still loads.
    assert!(dsl.contains("no such as-path access-list"));
    assert!(!dsl.contains("match_as_path"));
}

#[test]
fn bird_static_routes_become_networks() {
    let dsl = render(translate_bird(
        r#"
router id 10.0.0.1;
protocol static static_routes {
    ipv4;
    route 198.51.100.0/24 blackhole;
    route 203.0.113.0/24 via 10.0.0.9;
}
protocol bgp p1 {
    local as 64512;
    neighbor 192.168.1.2 as 64513;
}
"#,
    ));
    let cfg = roundtrip(&dsl);
    assert_eq!(
        cfg.networks,
        vec!["198.51.100.0/24".to_string(), "203.0.113.0/24".to_string()]
    );
}

// ---------------------------------------------------------------------------
// OSPF translation (BIRD `protocol ospf` and FRR `router ospf` /
// `interface IFNAME` blocks) - RFC 2328 section C / RFC 5340 section A.4.
// ---------------------------------------------------------------------------

#[test]
fn bird_ospf_protocol_maps_areas_and_interfaces() {
    // The shape the BIRD-users mailing list actually deploys: an area
    // block with one or more interface blocks inside, each carrying
    // the common RFC 2328 section C.1 parameters.
    let dsl = render(translate_bird(
        r#"
router id 10.0.0.1;
protocol ospf my_ospf {
    area 0.0.0.0 {
        interface "eth0" {
            cost 10;
            hello 5;
            dead interval 20;
            priority 100;
            type broadcast;
        };
        interface "eth1" {
            type pointopoint;
        };
    };
    area 0.0.0.1 {
        stub yes;
        summary no;
        default cost 25;
        interface "eth2";
    };
}
protocol bgp p1 {
    local as 64512;
    neighbor 192.168.1.2 as 64513;
}
"#,
    ));
    let cfg = roundtrip_ospf(&dsl);
    // The BGP peer still converts.
    assert_eq!(cfg.peers.len(), 1);
    // Two areas: 0.0.0.0 (backbone) and 0.0.0.1 (stub, no-summary).
    assert_eq!(cfg.ospf_areas.len(), 2);
    assert_eq!(cfg.ospf_areas[0].id, Some(0));
    assert_eq!(cfg.ospf_areas[0].kind, None, "backbone stays normal");
    assert_eq!(cfg.ospf_areas[1].id, Some(1));
    assert_eq!(cfg.ospf_areas[1].kind.as_deref(), Some("stub"));
    assert_eq!(cfg.ospf_areas[1].no_summary, Some(true));
    assert_eq!(cfg.ospf_areas[1].stub_metric, Some(25));
    // Three interfaces across the two areas.
    assert_eq!(cfg.ospf_interfaces.len(), 3);
    let eth0 = &cfg.ospf_interfaces[0];
    assert_eq!(eth0.name.as_deref(), Some("eth0"));
    assert_eq!(eth0.area, Some(0));
    assert_eq!(eth0.cost, Some(10));
    assert_eq!(eth0.hello_interval, Some(5));
    assert_eq!(eth0.dead_interval, Some(20));
    assert_eq!(eth0.priority, Some(100));
    assert_eq!(eth0.network_type.as_deref(), Some("broadcast"));
    let eth1 = &cfg.ospf_interfaces[1];
    assert_eq!(eth1.name.as_deref(), Some("eth1"));
    assert_eq!(eth1.area, Some(0));
    assert_eq!(eth1.network_type.as_deref(), Some("p2p"));
    let eth2 = &cfg.ospf_interfaces[2];
    assert_eq!(eth2.name.as_deref(), Some("eth2"));
    assert_eq!(eth2.area, Some(1));
    // The converter names the carry-over and the content inference -
    // same shape as the Babel note.
    assert!(dsl.contains("infers the protocol set from its content"));
}

#[test]
fn bird_ospf_dead_count_becomes_unmapped_note() {
    // BIRD's legacy `dead count N;` (dead interval = N * hello) has
    // no direct lr equivalent - lr uses an explicit `dead_interval`
    // in seconds. The converter notes the gap instead of dropping it.
    let dsl = render(translate_bird(
        r#"
router id 10.0.0.1;
protocol ospf my_ospf {
    area 0 {
        interface "eth0" {
            hello 10;
            dead count 4;
        };
    };
}
"#,
    ));
    assert!(dsl.contains("dead count"));
    assert!(dsl.contains("lr uses dead_interval"));
    // The hello parameter still converts.
    let cfg = roundtrip_ospf(&dsl);
    assert_eq!(cfg.ospf_interfaces[0].hello_interval, Some(10));
}

#[test]
fn bird_ospf_unmapped_interface_parameters_stay_visible() {
    // transmit delay, wait, authentication, password - all noted
    // per-interface so the operator sees the gap. `retransmit 5;` is
    // now mapped onto [[ospf.interface]] rxmt_interval = 5 (RFC 2328
    // Appendix B `RxmtInterval`, BIRD `rxmtint` parity - the previous
    // unmapped note is gone); the rest of the BIRD OSPF interface
    // parameters with no lr equivalent still surface as `# UNMAPPED:`
    // comments so a gap is visible instead of silent.
    let dsl = render(translate_bird(
        r#"
router id 10.0.0.1;
protocol ospf my_ospf {
    area 0 {
        interface "eth0" {
            retransmit 5;
            transmit delay 1;
            wait 40;
            authentication cryptographic;
            password "abc";
        };
    };
}
"#,
    ));
    // retransmit 5 now lands in the rendered DSL as a real key, not
    // as an unmapped note.
    assert!(
        dsl.contains("rxmt_interval 5;"),
        "expected `rxmt_interval 5;` in rendered DSL; got:\n{dsl}"
    );
    assert!(!dsl.contains("UNMAPPED: retransmit"));
    assert!(dsl.contains("transmit delay"));
    assert!(dsl.contains("wait"));
    assert!(dsl.contains("authentication"));
    assert!(dsl.contains("password"));
}

#[test]
fn bird_ospf_retransmit_maps_onto_rxmt_interval() {
    // BIRD `retransmit N;` (RFC 2328 Appendix B `RxmtInterval`)
    // carries through to `[[ospf.interface]] rxmt_interval = N`.
    let cfg = roundtrip_ospf(&render(translate_bird(
        r#"
router id 10.0.0.1;
protocol ospf my_ospf {
    area 0 {
        interface "eth0" {
            retransmit 30;
        };
    };
}
"#,
    )));
    assert_eq!(cfg.ospf_interfaces.len(), 1);
    assert_eq!(
        cfg.ospf_interfaces[0].rxmt_interval,
        Some(30),
        "BIRD `retransmit 30;` maps onto rxmt_interval = 30"
    );
}

#[test]
fn bird_ospf_retransmit_zero_carries_unmapped_note() {
    // BIRD `retransmit 0;` is a typo (RFC 2328 Appendix B `RxmtInterval`
    // is the gap between retransmits; 0 s would busy-spin the poll loop).
    // lr's TOML parser rejects 0 s, so the converter surfaces the gap
    // as an unmapped note instead of silently emitting a config the
    // daemon would reject at parse time.
    let dsl = render(translate_bird(
        r#"
router id 10.0.0.1;
protocol ospf my_ospf {
    area 0 {
        interface "eth0" {
            retransmit 0;
        };
    };
}
"#,
    ));
    assert!(
        dsl.contains("retransmit 0 - lr rejects 0 s; use a positive value"),
        "expected an unmapped note for `retransmit 0;`; got:\n{dsl}"
    );
    assert!(
        !dsl.contains("rxmt_interval = 0"),
        "no `rxmt_interval = 0` should land in the rendered DSL"
    );
}

#[test]
fn bird_ospf_retransmit_non_numeric_carries_unmapped_note() {
    // A non-numeric `retransmit` value is a typo; the converter surfaces
    // it as an unmapped note so the operator sees the gap.
    let dsl = render(translate_bird(
        r#"
router id 10.0.0.1;
protocol ospf my_ospf {
    area 0 {
        interface "eth0" {
            retransmit oops;
        };
    };
}
"#,
    ));
    assert!(
        dsl.contains("retransmit oops - not a whole-seconds value"),
        "expected an unmapped note for the non-numeric retransmit; got:\n{dsl}"
    );
}

#[test]
fn frr_ospf_retransmit_interval_maps_onto_rxmt_interval() {
    // FRR `ip ospf retransmit-interval N` (RFC 2328 Appendix B
    // `RxmtInterval`) carries through to `[[ospf.interface]]
    // rxmt_interval = N`.
    let cfg = roundtrip_ospf(&render(translate_frr(
        r#"
interface eth0
 ip ospf retransmit-interval 30
!
router ospf
 network 10.0.0.0/24 area 0
"#,
    )));
    let eth0 = cfg
        .ospf_interfaces
        .iter()
        .find(|i| i.name.as_deref() == Some("eth0"))
        .expect("eth0 should be in the rendered DSL");
    assert_eq!(
        eth0.rxmt_interval,
        Some(30),
        "FRR `ip ospf retransmit-interval 30` maps onto rxmt_interval = 30"
    );
}

#[test]
fn frr_ospf_retransmit_interval_zero_carries_unmapped_note() {
    let dsl = render(translate_frr(
        r#"
interface eth0
 ip ospf retransmit-interval 0
!
router ospf
 network 10.0.0.0/24 area 0
"#,
    ));
    assert!(
        dsl.contains("retransmit-interval 0 - lr rejects 0 s; use a positive value"),
        "expected an unmapped note for `ip ospf retransmit-interval 0`; got:\n{dsl}"
    );
}

#[test]
fn bird_ospf_protocol_level_statement_is_noted() {
    // `rfc1583 yes;` has no lr equivalent - noted at protocol level.
    let dsl = render(translate_bird(
        r#"
router id 10.0.0.1;
protocol ospf my_ospf {
    rfc1583 yes;
    area 0 { interface "eth0"; };
}
"#,
    ));
    assert!(dsl.contains("protocol-level ospf statement `rfc1583`"));
}

#[test]
fn frr_ospf_router_block_maps_areas_and_router_id() {
    // FRR `router ospf` with area policy + `router-id`, plus a
    // top-level `interface IFNAME` block with `ip ospf ...` directives.
    let dsl = render(translate_frr(
        "router ospf\n\
         router-id 1.1.1.1\n\
         area 0.0.0.1 stub no-summary\n\
         area 0.0.0.1 default-cost 25\n\
         area 0.0.0.2 nssa\n\
         !\n\
         interface eth0\n\
         ip ospf cost 10\n\
         ip ospf hello-interval 5\n\
         ip ospf dead-interval 20\n\
         ip ospf priority 100\n\
         ip ospf network broadcast\n\
         ip ospf area 0\n\
         !\n\
         interface eth1\n\
         ip ospf network point-to-point\n\
         ip ospf area 1\n\
         !\n\
         router bgp 64512\n\
         neighbor 192.0.2.2 remote-as 64513\n",
    ));
    let cfg = roundtrip_ospf(&dsl);
    // The router-id carries over (FRR form: bare `router-id` inside
    // `router ospf`).
    assert_eq!(cfg.router_id.as_str(), "1.1.1.1");
    // Two areas: 0.0.0.1 stub no-summary with default-cost, 0.0.0.2
    // nssa.
    assert_eq!(cfg.ospf_areas.len(), 2);
    assert_eq!(cfg.ospf_areas[0].id, Some(1));
    assert_eq!(cfg.ospf_areas[0].kind.as_deref(), Some("stub"));
    assert_eq!(cfg.ospf_areas[0].no_summary, Some(true));
    assert_eq!(cfg.ospf_areas[0].stub_metric, Some(25));
    assert_eq!(cfg.ospf_areas[1].id, Some(2));
    assert_eq!(cfg.ospf_areas[1].kind.as_deref(), Some("nssa"));
    // Two interfaces with their per-interface parameters.
    assert_eq!(cfg.ospf_interfaces.len(), 2);
    let eth0 = &cfg.ospf_interfaces[0];
    assert_eq!(eth0.name.as_deref(), Some("eth0"));
    assert_eq!(eth0.area, Some(0));
    assert_eq!(eth0.cost, Some(10));
    assert_eq!(eth0.hello_interval, Some(5));
    assert_eq!(eth0.dead_interval, Some(20));
    assert_eq!(eth0.priority, Some(100));
    assert_eq!(eth0.network_type.as_deref(), Some("broadcast"));
    let eth1 = &cfg.ospf_interfaces[1];
    assert_eq!(eth1.name.as_deref(), Some("eth1"));
    assert_eq!(eth1.area, Some(1));
    assert_eq!(eth1.network_type.as_deref(), Some("p2p"));
    // The BGP peer still converts alongside the OSPF config.
    assert_eq!(cfg.peers.len(), 1);
}

#[test]
fn frr_ospf_network_area_is_noted_as_unmapped() {
    // FRR `network PREFIX area N` cannot map mechanically (lr keys
    // interfaces by name); the converter notes the gap with a hint
    // instead of silently dropping.
    let dsl = render(translate_frr(
        "router ospf\n\
         network 10.0.0.0/24 area 0\n\
         !\n",
    ));
    assert!(dsl.contains("network 10.0.0.0/24 area 0"));
    assert!(dsl.contains("map the matching interface manually"));
}

/// `ospf router-id A.B.C.D` - the spelling current FRR writes
/// inside `router ospf` (ospfd/ospf_vty.c `ospf_router_id_cmd`; the
/// bare `router-id` form is DEFUN_HIDDEN legacy). Before the arm
/// existed the line was dropped silently and the rendered config
/// reached the daemon without any router-id - the corpus round-trip
/// masked the loss by seeding one.
#[test]
fn frr_ospf_prefixed_router_id_maps_onto_the_identity() {
    let dsl = render(translate_frr(
        "router ospf\n\
         ospf router-id 10.0.0.1\n\
         !\n",
    ));
    let cfg = roundtrip_ospf(&dsl);
    assert_eq!(cfg.router_id.as_str(), "10.0.0.1", "got:\n{dsl}");
    // The legacy bare spelling still maps (first writer wins).
    let legacy = render(translate_frr(
        "router ospf\n router-id 10.0.0.2\n ospf router-id 10.0.0.3\n !\n",
    ));
    let legacy_cfg = roundtrip_ospf(&legacy);
    assert_eq!(legacy_cfg.router_id.as_str(), "10.0.0.2", "got:\n{legacy}");
}

/// An FRR `router ...` statement with no lr mapping must surface as an
/// UNMAPPED note, not vanish: `timers bgp`, `maximum-paths` and
/// `distance bgp` change routing behaviour in the source, and a
/// silent drop would change the converted config's behaviour without
/// the operator ever seeing it. Top-level housekeeping (`hostname`,
/// `log ...`, `end`) stays silent - it configures the box, not the
/// routing.
#[test]
fn frr_unmapped_router_statements_are_noted() {
    let dsl = render(translate_frr(
        "hostname r1\n\
         frr version 10\n\
         log file /var/log/frr/frr.log\n\
         end\n\
         router bgp 64512\n\
          timers bgp 3 9\n\
          maximum-paths 4\n\
          distance bgp 20 200 200\n\
         !\n",
    ));
    for statement in [
        "timers bgp 3 9",
        "maximum-paths 4",
        "distance bgp 20 200 200",
    ] {
        assert!(
            dsl.contains(&format!("# UNMAPPED: {statement}")),
            "{statement} must be noted, got:\n{dsl}"
        );
    }
    // Housekeeping outside the router stanza stays silent.
    assert!(!dsl.contains("hostname r1"));
    assert!(!dsl.contains("log file"));
    assert!(!dsl.contains("end"));
}

/// `no bgp network import-check` is lr's own origination behaviour
/// (the daemon injects every `networks` entry without a RIB
/// presence check), so the statement is consumed silently - a note
/// would be noise.
#[test]
fn frr_no_bgp_network_import_check_is_consumed_silently() {
    let dsl = render(translate_frr(
        "router bgp 64512\n\
         no bgp network import-check\n\
         network 203.0.113.0/24\n\
         !\n",
    ));
    let cfg = roundtrip(&dsl);
    assert_eq!(cfg.networks, vec!["203.0.113.0/24".to_string()]);
    assert!(
        !dsl.contains("import-check"),
        "the statement must not appear as an UNMAPPED note, got:\n{dsl}"
    );
}

/// `no bgp default ipv4-unicast` - the dual-stack idiom: IPv4 unicast
/// is not auto-activated for peers, each family is enabled explicitly.
/// lr's per-peer knob carries exactly that, applied to every peer
/// without an explicit activation of its own.
#[test]
fn frr_no_bgp_default_ipv4_unicast_maps_to_the_peer_key() {
    let dsl = render(translate_frr(
        "router bgp 64512\n\
         no bgp default ipv4-unicast\n\
         neighbor 192.0.2.2 remote-as 64513\n\
         address-family ipv4 unicast\n\
          neighbor 192.0.2.2 activate\n\
         exit-address-family\n\
         neighbor 192.0.2.3 remote-as 64514\n\
         !\n",
    ));
    let cfg = roundtrip(&dsl);
    // The explicitly activated peer keeps the family.
    assert_eq!(cfg.peers[0].default_ipv4_unicast, Some(true), "got:\n{dsl}");
    // The policy-less peer does not.
    assert_eq!(
        cfg.peers[1].default_ipv4_unicast,
        Some(false),
        "got:\n{dsl}"
    );
    assert!(dsl.contains("default_ipv4_unicast false;"));
    // The flag may also precede the peers - the post-pass order is
    // position-independent.
    let early = render(translate_frr(
        "router bgp 64512\n no bgp default ipv4-unicast\n neighbor 192.0.2.2 remote-as 64513\n !\n",
    ));
    let early_cfg = roundtrip(&early);
    assert_eq!(early_cfg.peers[0].default_ipv4_unicast, Some(false));
}

#[test]
fn frr_ospf_interface_without_ospf_directives_produces_no_row() {
    // A plain `interface IFNAME` block with only `ip address ...` lines
    // should not produce an empty `[[ospf.interface]]` table.
    let dsl = render(translate_frr(
        "interface eth0\n\
         ip address 10.0.0.1/24\n\
         no ip ospf\n\
         !\n",
    ));
    assert!(
        !dsl.contains("[[ospf.interface]]"),
        "plain interface block must not produce an OSPF row: {dsl}"
    );
}

#[test]
fn frr_ospf_unmapped_area_options_are_noted() {
    // `area N range PREFIX` and `area N export-list NAME` have no lr
    // equivalent - noted on the area row.
    let dsl = render(translate_frr(
        "router ospf\n\
         area 0.0.0.1 range 10.0.0.0/8\n\
         area 0.0.0.1 export-list OUT\n\
         !\n",
    ));
    assert!(dsl.contains("area 1 range 10.0.0.0/8"));
    assert!(dsl.contains("no area-range knob"));
    assert!(dsl.contains("area 1 export-list"));
    assert!(dsl.contains("no area-list knob"));
}

#[test]
fn frr_ospfv3_router_block_sets_the_version_key() {
    // `router ospfv3` maps onto the daemon's OSPF wire-version key
    // directly - the converted config runs OSPFv3 without a manual
    // `ospf_version` edit (the note the converter used to print told
    // the operator to set the key by hand).
    let dsl = render(translate_frr(
        "router ospfv3\n\
         router-id 1.1.1.1\n\
         !\n",
    ));
    assert!(
        dsl.contains("version v3;"),
        "the ospf block carries the v3 wire version: {dsl}"
    );
    let cfg = roundtrip_ospf(&dsl);
    assert_eq!(cfg.ospf_version, "v3");
}

#[test]
fn frr_ospf_and_ospfv3_in_one_config_note_the_conflict() {
    // lr runs one OSPF engine per process: the first version wins,
    // the other stanza is noted so the operator knows to split the
    // daemon instead of trusting the merged interfaces.
    let dsl = render(translate_frr(
        "router ospf\n\
         router-id 1.1.1.1\n\
         !\n\
         router ospfv3\n\
         router-id 1.1.1.1\n\
         !\n",
    ));
    assert!(
        dsl.contains("both OSPF wire versions"),
        "the conflict is visible: {dsl}"
    );
    assert!(
        !dsl.contains("version v3;"),
        "the v2 engine (first stanza) wins: {dsl}"
    );
}

#[test]
fn frr_ospfv3_router_id_maps() {
    // `ospfv3 router-id A.B.C.D` inside `router ospfv3` maps onto the
    // same `router_id` field the v2 `ospf router-id` form fills.
    let dsl = render(translate_frr(
        "router ospfv3\n\
         ospfv3 router-id 10.0.0.7\n\
         !\n",
    ));
    let cfg = roundtrip_ospf(&dsl);
    assert_eq!(cfg.router_id, "10.0.0.7");
}

#[test]
fn frr_ospfv3_interface_directives_map() {
    // The `ospfv3 cost|hello-interval|dead-interval|priority|network|
    // area N` directives inside an `interface IFNAME` block map onto
    // the same `[[ospf.interface]]` row the v2 `ip ospf ...` directives
    // produce (RFC 5340 section A.4, FRR `ospf6d`).
    let dsl = render(translate_frr(
        "router ospfv3\n\
         ospfv3 router-id 10.0.0.1\n\
         area 1 stub\n\
         !\n\
         interface eth0\n\
         ospfv3 cost 10\n\
         ospfv3 hello-interval 5\n\
         ospfv3 dead-interval 20\n\
         ospfv3 priority 100\n\
         ospfv3 network broadcast\n\
         ospfv3 area 1\n\
         !\n\
         interface eth1\n\
         ospfv3 network point-to-point\n\
         ospfv3 area 1\n\
         !\n",
    ));
    let cfg = roundtrip_ospf(&dsl);
    assert_eq!(cfg.router_id, "10.0.0.1");
    assert_eq!(cfg.ospf_interfaces.len(), 2);
    let eth0 = &cfg.ospf_interfaces[0];
    assert_eq!(eth0.name.as_deref(), Some("eth0"));
    assert_eq!(eth0.area, Some(1));
    assert_eq!(eth0.cost, Some(10));
    assert_eq!(eth0.hello_interval, Some(5));
    assert_eq!(eth0.dead_interval, Some(20));
    assert_eq!(eth0.priority, Some(100));
    assert_eq!(eth0.network_type.as_deref(), Some("broadcast"));
    let eth1 = &cfg.ospf_interfaces[1];
    assert_eq!(eth1.name.as_deref(), Some("eth1"));
    assert_eq!(eth1.area, Some(1));
    assert_eq!(eth1.network_type.as_deref(), Some("p2p"));
}

#[test]
fn frr_ospfv3_instance_id_maps() {
    // `ospfv3 instance-id N` (RFC 5340 section A.3.1) maps onto the
    // per-interface `instance_id`; the v2 `ip ospf instance-id`
    // (RFC 6549 multi-instance) stays a note.
    let dsl = render(translate_frr(
        "router ospfv3\n\
         area 1 stub\n\
         !\n\
         interface eth0\n\
         ospfv3 area 1\n\
         ospfv3 instance-id 7\n\
         !\n",
    ));
    let cfg = roundtrip_ospf(&dsl);
    assert_eq!(cfg.ospf_interfaces.len(), 1);
    assert_eq!(cfg.ospf_interfaces[0].instance_id, Some(7));
    assert!(!dsl.contains("no lr equivalent"), "the v3 key maps: {dsl}");

    // The v2 spelling has no mapping - RFC 6549 multi-instance is out
    // of scope - and the note says so on the matching row.
    let dsl = render(translate_frr(
        "router ospf\n\
         area 1 stub\n\
         !\n\
         interface eth0\n\
         ip ospf instance-id 7\n\
         !\n",
    ));
    assert!(dsl.contains("no lr equivalent (RFC 6549"));

    // A non-numeric value is a typo the note surfaces instead of a
    // silently dropped key.
    let dsl = render(translate_frr(
        "router ospfv3\n\
         !\n\
         interface eth0\n\
         ospfv3 instance-id x\n\
         !\n",
    ));
    assert!(dsl.contains("not a value in 0..=255"));
}

#[test]
fn frr_ospfv3_prefixed_area_policy_maps() {
    // `ospfv3 area N stub|nssa|default-cost M` inside `router ospfv3`
    // - the v3 spelling of the area policy. Same shape as the bare v2
    // `area N ...` form; routes through the same handler.
    let dsl = render(translate_frr(
        "router ospfv3\n\
         ospfv3 router-id 10.0.0.1\n\
         ospfv3 area 2 stub no-summary\n\
         ospfv3 area 2 default-cost 25\n\
         !\n",
    ));
    let cfg = roundtrip_ospf(&dsl);
    assert_eq!(cfg.router_id, "10.0.0.1");
    assert_eq!(cfg.ospf_areas.len(), 1);
    assert_eq!(cfg.ospf_areas[0].id, Some(2));
    assert_eq!(cfg.ospf_areas[0].kind.as_deref(), Some("stub"));
    assert_eq!(cfg.ospf_areas[0].no_summary, Some(true));
    assert_eq!(cfg.ospf_areas[0].stub_metric, Some(25));
}

#[test]
fn frr_ospfv3_network_area_is_noted_as_unmapped() {
    // `ospfv3 network PREFIX area N` (the v3 spelling of the v2 `network
    // PREFIX area N`) cannot map mechanically - lr keys interfaces by
    // name, not prefix (same gap as v2). The converter notes the gap
    // with a hint instead of silently dropping.
    let dsl = render(translate_frr(
        "router ospfv3\n\
         ospfv3 network 2001:db8::/32 area 2\n\
         !\n",
    ));
    assert!(dsl.contains("ospfv3 network 2001:db8::/32 area 2"));
    assert!(dsl.contains("map the matching interface manually"));
}

#[test]
fn frr_ospfv3_router_level_unknown_directive_is_noted() {
    // `ospfv3 abr-type ...`, `ospfv3 log-adjacency-changes`, ... have no lr
    // equivalent. The converter surfaces the gap as an UNMAPPED note
    // instead of silently dropping the directive.
    let dsl = render(translate_frr(
        "router ospfv3\n\
         ospfv3 abr-type shortcut\n\
         ospfv3 log-adjacency-changes\n\
         !\n",
    ));
    assert!(dsl.contains("ospfv3 abr-type shortcut"));
    assert!(dsl.contains("no lr equivalent (FRR OSPFv3 router-level directive)"));
}

#[test]
fn frr_ospfv3_interface_directives_work_outside_router_ospfv3() {
    // FRR accepts `ospfv3 cost ...` inside a top-level `interface IFNAME`
    // block - the block does not have to be nested inside `router
    // ospfv3`. The converter routes these the same way as the nested
    // form (matches the v2 `ip ospf ...` behaviour, which also works at
    // top-level interface blocks).
    let dsl = render(translate_frr(
        "interface eth0\n\
         ospfv3 cost 5\n\
         !\n",
    ));
    assert!(dsl.contains("\nospf {"));
    assert!(dsl.contains("interface eth0 {"));
    assert!(dsl.contains("cost 5;"));
}

#[test]
fn bird_ospf_nssa_area_maps_kind() {
    let dsl = render(translate_bird(
        r#"
router id 10.0.0.1;
protocol ospf my_ospf {
    area 0.0.0.5 {
        nssa yes;
        default cost 10;
        interface "eth0";
    };
}
"#,
    ));
    let cfg = roundtrip_ospf(&dsl);
    assert_eq!(cfg.ospf_areas[0].id, Some(5));
    assert_eq!(cfg.ospf_areas[0].kind.as_deref(), Some("nssa"));
    assert_eq!(cfg.ospf_areas[0].stub_metric, Some(10));
}

// ---- FRR address-family state: aggregate-address & redistribute ----

#[test]
fn frr_aggregate_address_maps_to_aggregate_table() {
    let dsl = render(translate_frr(
        "router bgp 64512\n\
             bgp router-id 10.0.0.1\n\
             address-family ipv4 unicast\n\
              aggregate-address 192.0.2.0/24\n\
             exit-address-family\n\
             !\n",
    ));
    let cfg = roundtrip(&dsl);
    assert_eq!(cfg.aggregates.len(), 1);
    assert_eq!(cfg.aggregates[0].prefix.as_deref(), Some("192.0.2.0/24"));
}

#[test]
fn frr_aggregate_address_summary_only_carries_through() {
    let dsl = render(translate_frr(
        "router bgp 64512\n\
             address-family ipv4 unicast\n\
              aggregate-address 192.0.2.0/24 summary-only\n\
             exit-address-family\n\
             !\n",
    ));
    let cfg = roundtrip(&dsl);
    assert_eq!(cfg.aggregates.len(), 1);
    assert_eq!(cfg.aggregates[0].prefix.as_deref(), Some("192.0.2.0/24"));
    assert!(
        cfg.aggregates[0].summary_only,
        "summary-only must round-trip to the [[aggregate]] summary_only key"
    );
    assert!(
        !cfg.aggregates[0].as_set,
        "summary-only alone must not set as_set"
    );
    assert!(
        dsl.contains("summary_only true;"),
        "rendered DSL must carry summary_only true"
    );
    assert!(
        !dsl.contains("# UNMAPPED: aggregate-address 192.0.2.0/24 - summary-only"),
        "summary-only is no longer unmapped"
    );
}

#[test]
fn frr_aggregate_address_as_set_carries_through() {
    let dsl = render(translate_frr(
        "router bgp 64512\n\
             address-family ipv4 unicast\n\
              aggregate-address 192.0.2.0/24 as-set\n\
             exit-address-family\n\
             !\n",
    ));
    let cfg = roundtrip(&dsl);
    assert_eq!(cfg.aggregates.len(), 1);
    assert_eq!(cfg.aggregates[0].prefix.as_deref(), Some("192.0.2.0/24"));
    assert!(
        cfg.aggregates[0].as_set,
        "as-set must round-trip to the [[aggregate]] as_set key"
    );
    assert!(
        !cfg.aggregates[0].summary_only,
        "as-set alone must not set summary_only"
    );
    assert!(
        dsl.contains("as_set true;"),
        "rendered DSL must carry as_set true"
    );
    assert!(
        !dsl.contains("# UNMAPPED: aggregate-address 192.0.2.0/24 - as-set"),
        "as-set is no longer unmapped"
    );
}

#[test]
fn frr_aggregate_address_summary_only_and_as_set_combine() {
    let dsl = render(translate_frr(
        "router bgp 64512\n\
             address-family ipv4 unicast\n\
              aggregate-address 192.0.2.0/24 summary-only as-set\n\
             exit-address-family\n\
             !\n",
    ));
    let cfg = roundtrip(&dsl);
    assert_eq!(cfg.aggregates.len(), 1);
    assert_eq!(cfg.aggregates[0].prefix.as_deref(), Some("192.0.2.0/24"));
    assert!(cfg.aggregates[0].summary_only);
    assert!(cfg.aggregates[0].as_set);
    assert!(dsl.contains("summary_only true;"));
    assert!(dsl.contains("as_set true;"));
}

#[test]
fn frr_aggregate_address_route_map_carries_unmapped_note() {
    let dsl = render(translate_frr(
        "router bgp 64512\n\
             address-family ipv4 unicast\n\
              aggregate-address 192.0.2.0/24 as-set route-map RM-AGG\n\
             exit-address-family\n\
             !\n",
    ));
    let cfg = roundtrip(&dsl);
    assert_eq!(cfg.aggregates.len(), 1);
    assert_eq!(cfg.aggregates[0].prefix.as_deref(), Some("192.0.2.0/24"));
    assert!(cfg.aggregates[0].as_set);
    // `route-map NAME` carries an unmapped note - lr's [[aggregate]]
    // has no per-aggregate route-map surface today.
    assert!(
        dsl.contains("route-map RM-AGG - lr's aggregate block has no per-aggregate attribute hook"),
        "route-map NAME must surface its own UNMAPPED note"
    );
    // The summary-only/as-set qualifiers are mapped (no UNMAPPED note
    // for them); only the route-map is unmapped.
    assert!(
        !dsl.contains("# UNMAPPED: aggregate-address 192.0.2.0/24 - as-set"),
        "as-set is no longer unmapped; only route-map is"
    );
}

#[test]
fn frr_aggregate_address_outside_router_bgp_is_dropped() {
    // `aggregate-address` outside `router bgp` (e.g. at the top level)
    // is a config error in FRR. The converter must not emit a
    // [[aggregate]] row from such a line - silently dropping it
    // matches the catch-all for other top-level noise.
    let out = translate_frr("aggregate-address 192.0.2.0/24\n");
    assert!(out.aggregates.is_empty());
}

#[test]
fn frr_redistribute_ospf_into_bgp_emits_pipe_and_engines() {
    let dsl = render(translate_frr(
        "router bgp 64512\n\
             address-family ipv4 unicast\n\
              redistribute ospf metric 100\n\
             exit-address-family\n\
             !\n",
    ));
    let cfg = roundtrip(&dsl);
    assert_eq!(cfg.redistributes.len(), 1);
    let rd = &cfg.redistributes[0];
    assert_eq!(rd.source.as_deref(), Some("ospf"));
    assert_eq!(rd.target.as_deref(), Some("bgp"));
    assert_eq!(rd.metric, Some(100));
    // The pipe needs the ospf engine running - the converter emits
    // `protocol "bgp,ospf"` so finalize accepts the pipe.
    assert!(
        dsl.contains("protocol \"bgp,ospf\";"),
        "expected the protocol key listing the ospf engine, got:\n{dsl}"
    );
}

#[test]
fn frr_redistribute_babel_into_bgp_emits_babel_engine() {
    let dsl = render(translate_frr(
        "router bgp 64512\n\
             address-family ipv4 unicast\n\
              redistribute babel\n\
             exit-address-family\n\
             !\n",
    ));
    let cfg = roundtrip(&dsl);
    assert_eq!(cfg.redistributes.len(), 1);
    assert_eq!(cfg.redistributes[0].source.as_deref(), Some("babel"));
    assert_eq!(cfg.redistributes[0].target.as_deref(), Some("bgp"));
    assert!(
        dsl.contains("protocol \"bgp,babel\";"),
        "expected the protocol key listing the babel engine, got:\n{dsl}"
    );
}

#[test]
fn frr_redistribute_bgp_into_bgp_no_extra_engine() {
    // A bgp->bgp pipe (FRR's `redistribute bgp` inside `router bgp`)
    // re-originates BGP routes as locally-originated - lr supports it
    // without an extra engine, so no `protocols = [...]` line.
    let dsl = render(translate_frr(
        "router bgp 64512\n\
             address-family ipv4 unicast\n\
              redistribute bgp\n\
             exit-address-family\n\
             !\n",
    ));
    let cfg = roundtrip(&dsl);
    assert_eq!(cfg.redistributes.len(), 1);
    assert_eq!(cfg.redistributes[0].source.as_deref(), Some("bgp"));
    assert_eq!(cfg.redistributes[0].target.as_deref(), Some("bgp"));
    assert!(
        !dsl.contains("protocols = "),
        "bgp->bgp pipe must not emit a protocols line"
    );
}

#[test]
fn frr_redistribute_connected_maps_to_connected_source() {
    // FRR `redistribute connected` (in `router bgp` -> address-family
    // ipv4 unicast) now maps onto lr's `[[redistribute]] source =
    // "connected" target = "bgp"` pipe - the daemon enumerates
    // kernel interface network prefixes at startup via
    // `install_connected` and pushes them through any matching
    // pipe (BIRD `redistribute direct` / FRR `redistribute connected`
    // parity). Previously this was unmapped because the daemon had
    // no `install_connected` surface.
    let dsl = render(translate_frr(
        "router bgp 64512\n\
             address-family ipv4 unicast\n\
              redistribute connected\n\
             exit-address-family\n\
             !\n",
    ));
    let cfg = roundtrip(&dsl);
    assert_eq!(
        cfg.redistributes.len(),
        1,
        "connected source must produce exactly one [[redistribute]] row, got: {dsl}"
    );
    assert_eq!(cfg.redistributes[0].source.as_deref(), Some("connected"));
    assert_eq!(cfg.redistributes[0].target.as_deref(), Some("bgp"));
}

#[test]
fn frr_redistribute_static_maps_to_static_source() {
    // FRR `redistribute static` (in `router bgp` -> address-family
    // ipv4 unicast) now maps onto lr's `[[redistribute]] source =
    // "static" target = "bgp"` pipe - the daemon installs
    // operator-configured `[[static.route]]` entries via
    // `install_static` and pushes them through any matching pipe
    // (BIRD `redistribute static` / FRR `redistribute static` parity).
    let dsl = render(translate_frr(
        "router bgp 64512\n\
             address-family ipv4 unicast\n\
              redistribute static\n\
             exit-address-family\n\
             !\n",
    ));
    let cfg = roundtrip(&dsl);
    assert_eq!(
        cfg.redistributes.len(),
        1,
        "static source must produce exactly one [[redistribute]] row, got: {dsl}"
    );
    assert_eq!(cfg.redistributes[0].source.as_deref(), Some("static"));
    assert_eq!(cfg.redistributes[0].target.as_deref(), Some("bgp"));
}

#[test]
fn frr_redistribute_kernel_is_still_unmapped() {
    // FRR `redistribute kernel` (the kernel RIB - routes installed
    // by another daemon or by `ip route add`) is a distinct concept
    // that lr does not have an injection surface for; the converter
    // still leaves it as an unmapped note so the operator sees the
    // gap and converts manually (e.g. by adding `[[static.route]]`
    // entries for the routes they would have had the kernel feed in).
    let dsl = render(translate_frr(
        "router bgp 64512\n\
             address-family ipv4 unicast\n\
              redistribute kernel\n\
             exit-address-family\n\
             !\n",
    ));
    let cfg = roundtrip(&dsl);
    assert!(
        cfg.redistributes.is_empty(),
        "kernel source must not produce a [[redistribute]] row"
    );
    assert!(
        dsl.contains("no daemon injection surface for source 'kernel'"),
        "expected unmapped note for kernel, got:\n{dsl}"
    );
}

#[test]
fn frr_redistribute_route_map_is_unmapped() {
    // A `redistribute ... route-map NAME` whose NAME is not defined
    // anywhere in the source config: the resolver cannot look the
    // route-map up, so it carries an unmapped note that says so
    // (and the redistribute row still lands - with an empty allow
    // list, which means "redistribute everything").
    let dsl = render(translate_frr(
        "router bgp 64512\n\
             address-family ipv4 unicast\n\
              redistribute ospf route-map RM-REDIST\n\
             exit-address-family\n\
             !\n",
    ));
    let cfg = roundtrip(&dsl);
    assert_eq!(cfg.redistributes.len(), 1);
    assert_eq!(cfg.redistributes[0].source.as_deref(), Some("ospf"));
    assert!(
        dsl.contains("route-map RM-REDIST not defined"),
        "expected route-map-not-defined note, got:\n{dsl}"
    );
}

#[test]
fn frr_redistribute_route_map_translates_to_allow_list() {
    // The happy path: `redistribute connected route-map RM-REDIST`
    // where RM-REDIST is a single permit entry whose only match is
    // `match ip address prefix-list PL-ALLOWED`, and PL-ALLOWED is a
    // pure all-permit prefix-list whose every row carries `le 32`
    // (i.e. "any prefix inside this network"). The FRR semantics is
    // exactly `RedistributionPipe::matches`'s bit-level containment
    // check, so the converter copies the prefixes onto the pipe's
    // `allow` list. FRR permits the prefix-list to be defined after
    // the `redistribute` line (forward reference) - the resolver
    // runs only after the whole file has been scanned.
    let dsl = render(translate_frr(
        "router bgp 64512\n\
             address-family ipv4 unicast\n\
              redistribute connected route-map RM-REDIST\n\
             exit-address-family\n\
             !\n\
             route-map RM-REDIST permit 10\n\
              match ip address prefix-list PL-ALLOWED\n\
             !\n\
             ip prefix-list PL-ALLOWED permit 10.0.0.0/8 le 32\n\
             ip prefix-list PL-ALLOWED permit 192.168.0.0/16 le 32\n",
    ));
    let cfg = roundtrip(&dsl);
    assert_eq!(cfg.redistributes.len(), 1);
    let rd = &cfg.redistributes[0];
    assert_eq!(rd.source.as_deref(), Some("connected"));
    assert_eq!(rd.target.as_deref(), Some("bgp"));
    assert_eq!(
        rd.allow,
        vec!["10.0.0.0/8", "192.168.0.0/16"],
        "route-map RM-REDIST must translate to allow list with both prefix-list entries"
    );
    // No `# UNMAPPED:` line should mention RM-REDIST on the happy
    // path (the route-map definition itself legitimately contains
    // RM-REDIST, but it is not an unmapped note). The header comment
    // about UNMAPPED comments does not count.
    let unmapped_mentions_rm = dsl
        .lines()
        .filter(|l| l.starts_with("# UNMAPPED:"))
        .any(|l| l.contains("RM-REDIST"));
    assert!(
        !unmapped_mentions_rm,
        "no unmapped note for RM-REDIST on the happy path, got:\n{dsl}"
    );
}

#[test]
fn frr_redistribute_route_map_translates_v6_le_128() {
    // IPv6 variant of the happy path: `le 128` is the v6 containment
    // marker (any prefix inside the network). The resolver must pick
    // the family's max plen, not a hard-coded 32.
    let dsl = render(translate_frr(
        "router bgp 64512\n\
             address-family ipv6 unicast\n\
              redistribute connected route-map RM-V6\n\
             exit-address-family\n\
             !\n\
             route-map RM-V6 permit 10\n\
              match ip address prefix-list PL-V6\n\
             !\n\
             ipv6 prefix-list PL-V6 permit 2001:db8::/32 le 128\n",
    ));
    let cfg = roundtrip(&dsl);
    assert_eq!(cfg.redistributes.len(), 1);
    assert_eq!(
        cfg.redistributes[0].allow,
        vec!["2001:db8::/32"],
        "v6 route-map with le 128 must translate to allow list"
    );
}

#[test]
fn frr_redistribute_route_map_with_deny_entry_is_unmapped() {
    // A route-map with a `deny` entry cannot be flattened onto the
    // pipe's `allow` list (allow is a pure union of permit prefixes,
    // with no exclusion mechanism). The converter emits an unmapped
    // note describing the gap and leaves the allow list empty.
    let dsl = render(translate_frr(
        "router bgp 64512\n\
             address-family ipv4 unicast\n\
              redistribute ospf route-map RM-DENY\n\
             exit-address-family\n\
             !\n\
             route-map RM-DENY deny 10\n\
              match ip address prefix-list PL-ALLOWED\n\
             !\n\
             ip prefix-list PL-ALLOWED permit 10.0.0.0/8 le 32\n",
    ));
    let cfg = roundtrip(&dsl);
    assert_eq!(cfg.redistributes.len(), 1);
    assert!(
        cfg.redistributes[0].allow.is_empty(),
        "deny route-map must NOT populate allow list"
    );
    assert!(
        dsl.contains("route-map RM-DENY cannot be translated") && dsl.contains("deny entries"),
        "expected deny-entry unmapped note, got:\n{dsl}"
    );
}

#[test]
fn frr_redistribute_route_map_with_set_clauses_is_unmapped() {
    // A route-map with set clauses (local-preference, MED, next-hop,
    // prepend, community) carries attribute-rewrite semantics that
    // `allow` cannot express; the converter notes the gap.
    let dsl = render(translate_frr(
        "router bgp 64512\n\
             address-family ipv4 unicast\n\
              redistribute ospf route-map RM-SET\n\
             exit-address-family\n\
             !\n\
             route-map RM-SET permit 10\n\
              match ip address prefix-list PL-ALLOWED\n\
              set local-preference 200\n\
             !\n\
             ip prefix-list PL-ALLOWED permit 10.0.0.0/8 le 32\n",
    ));
    let cfg = roundtrip(&dsl);
    assert_eq!(cfg.redistributes.len(), 1);
    assert!(cfg.redistributes[0].allow.is_empty());
    assert!(
        dsl.contains("route-map RM-SET cannot be translated") && dsl.contains("set clauses"),
        "expected set-clauses unmapped note, got:\n{dsl}"
    );
}

#[test]
fn frr_redistribute_route_map_with_set_tag_is_unmapped() {
    // `set tag N` is a set clause too: the tag action would be
    // silently dropped by an allow-list flattening, so the converter
    // must refuse the translation the same way it refuses
    // local-preference / MED / next-hop rewrites.
    let dsl = render(translate_frr(
        "router bgp 64512\n\
             address-family ipv4 unicast\n\
              redistribute ospf route-map RM-TAG\n\
             exit-address-family\n\
             !\n\
             route-map RM-TAG permit 10\n\
              match ip address prefix-list PL-ALLOWED\n\
              set tag 42\n\
             !\n\
             ip prefix-list PL-ALLOWED permit 10.0.0.0/8 le 32\n",
    ));
    let cfg = roundtrip(&dsl);
    assert_eq!(cfg.redistributes.len(), 1);
    assert!(
        cfg.redistributes[0].allow.is_empty(),
        "a set-tag route-map must NOT populate the allow list"
    );
    assert!(
        dsl.contains("route-map RM-TAG cannot be translated") && dsl.contains("set clauses"),
        "expected the set-clauses unmapped note for set tag, got:\n{dsl}"
    );
}

#[test]
fn frr_redistribute_route_map_with_ge_qualifier_is_unmapped() {
    // FRR's `permit PREFIX ge G` is a stricter-than-containment match
    // (prefix length >= G AND inside the network). Flattening it onto
    // `allow` (which is pure containment) would silently admit more
    // routes, so the converter refuses the translation and notes the
    // gap.
    let dsl = render(translate_frr(
        "router bgp 64512\n\
             address-family ipv4 unicast\n\
              redistribute ospf route-map RM-GE\n\
             exit-address-family\n\
             !\n\
             route-map RM-GE permit 10\n\
              match ip address prefix-list PL-GE\n\
             !\n\
             ip prefix-list PL-GE permit 10.0.0.0/8 ge 16 le 32\n",
    ));
    let cfg = roundtrip(&dsl);
    assert_eq!(cfg.redistributes.len(), 1);
    assert!(
        cfg.redistributes[0].allow.is_empty(),
        "ge-qualified prefix-list must NOT populate allow list"
    );
    assert!(
        dsl.contains("prefix-list PL-GE has ge/le qualifier"),
        "expected ge-qualifier unmapped note, got:\n{dsl}"
    );
}

#[test]
fn frr_redistribute_route_map_with_exact_match_is_unmapped() {
    // FRR's bare `permit PREFIX` (no `le`) is exact-match (ge=plen,
    // le=plen), which is stricter than `allow`'s containment. The
    // converter refuses the translation to avoid silently widening
    // the match.
    let dsl = render(translate_frr(
        "router bgp 64512\n\
             address-family ipv4 unicast\n\
              redistribute ospf route-map RM-EXACT\n\
             exit-address-family\n\
             !\n\
             route-map RM-EXACT permit 10\n\
              match ip address prefix-list PL-EXACT\n\
             !\n\
             ip prefix-list PL-EXACT permit 10.0.0.0/8\n",
    ));
    let cfg = roundtrip(&dsl);
    assert_eq!(cfg.redistributes.len(), 1);
    assert!(
        cfg.redistributes[0].allow.is_empty(),
        "exact-match prefix-list must NOT populate allow list"
    );
    assert!(
        dsl.contains("prefix-list PL-EXACT has ge/le qualifier"),
        "expected exact-match unmapped note, got:\n{dsl}"
    );
}

#[test]
fn frr_redistribute_route_map_with_prefix_list_deny_is_unmapped() {
    // A prefix-list with a `deny` entry cannot be flattened onto the
    // pipe's `allow` list (allow has no exclusion mechanism).
    let dsl = render(translate_frr(
        "router bgp 64512\n\
             address-family ipv4 unicast\n\
              redistribute ospf route-map RM-PL-DENY\n\
             exit-address-family\n\
             !\n\
             route-map RM-PL-DENY permit 10\n\
              match ip address prefix-list PL-MIXED\n\
             !\n\
             ip prefix-list PL-MIXED permit 10.0.0.0/8 le 32\n\
             ip prefix-list PL-MIXED deny 10.1.0.0/16 le 32\n",
    ));
    let cfg = roundtrip(&dsl);
    assert_eq!(cfg.redistributes.len(), 1);
    assert!(
        cfg.redistributes[0].allow.is_empty(),
        "prefix-list with deny entries must NOT populate allow list"
    );
    assert!(
        dsl.contains("prefix-list PL-MIXED has deny entries"),
        "expected prefix-list-deny unmapped note, got:\n{dsl}"
    );
}

#[test]
fn frr_redistribute_route_map_undefined_prefix_list_is_unmapped() {
    // A route-map references a prefix-list that is never defined.
    // The existing route-map reference-validation pass clears the
    // dangling `match_prefix` (pushing an unmapped note onto the
    // route-map row), and our resolver then sees the route-map has
    // no `match_prefix` (and an unmapped clause) - both surface as
    // reasons in the redistribute's unmapped note.
    let dsl = render(translate_frr(
        "router bgp 64512\n\
             address-family ipv4 unicast\n\
              redistribute ospf route-map RM-UNDEF\n\
             exit-address-family\n\
             !\n\
             route-map RM-UNDEF permit 10\n\
              match ip address prefix-list PL-NEVER\n",
    ));
    let cfg = roundtrip(&dsl);
    assert_eq!(cfg.redistributes.len(), 1);
    assert!(
        cfg.redistributes[0].allow.is_empty(),
        "route-map referencing an undefined prefix-list must NOT populate allow list"
    );
    assert!(
        dsl.contains("route-map RM-UNDEF cannot be translated")
            && dsl.contains("no such prefix-list"),
        "expected undefined-prefix-list unmapped note, got:\n{dsl}"
    );
}

#[test]
fn frr_redistribute_route_map_multiple_entries_merge() {
    // A route-map with multiple permit entries, each referencing a
    // different prefix-list, merges all the prefixes onto the pipe's
    // allow list (deduplicated). This mirrors FRR's "any matching
    // permit entry allows the route" semantics.
    let dsl = render(translate_frr(
        "router bgp 64512\n\
             address-family ipv4 unicast\n\
              redistribute connected route-map RM-MULTI\n\
             exit-address-family\n\
             !\n\
             route-map RM-MULTI permit 10\n\
              match ip address prefix-list PL-A\n\
             route-map RM-MULTI permit 20\n\
              match ip address prefix-list PL-B\n\
             !\n\
             ip prefix-list PL-A permit 10.0.0.0/8 le 32\n\
             ip prefix-list PL-B permit 192.168.0.0/16 le 32\n",
    ));
    let cfg = roundtrip(&dsl);
    assert_eq!(cfg.redistributes.len(), 1);
    let mut allow = cfg.redistributes[0].allow.clone();
    allow.sort();
    assert_eq!(
        allow,
        vec!["10.0.0.0/8", "192.168.0.0/16"],
        "multiple permit entries must merge their prefix-lists onto allow"
    );
}

#[test]
fn frr_redistribute_route_map_deduplicates_prefixes() {
    // The same prefix may legitimately appear in multiple prefix-list
    // rows or in two different prefix-lists referenced by the same
    // route-map. `allow` is a set-membership check, so the dedup
    // keeps the rendered DSL clean and avoids a confusing double
    // entry in the daemon config.
    let dsl = render(translate_frr(
        "router bgp 64512\n\
             address-family ipv4 unicast\n\
              redistribute connected route-map RM-DUP\n\
             exit-address-family\n\
             !\n\
             route-map RM-DUP permit 10\n\
              match ip address prefix-list PL-DUP\n\
             !\n\
             ip prefix-list PL-DUP permit 10.0.0.0/8 le 32\n\
             ip prefix-list PL-DUP permit 10.0.0.0/8 le 32\n",
    ));
    let cfg = roundtrip(&dsl);
    assert_eq!(cfg.redistributes.len(), 1);
    assert_eq!(
        cfg.redistributes[0].allow,
        vec!["10.0.0.0/8"],
        "duplicated prefix-list rows must collapse to one allow entry"
    );
}

#[test]
fn frr_redistribute_route_map_preserves_metric() {
    // `metric M` and `route-map NAME` are independent qualifiers on
    // the same `redistribute` line: the metric override carries
    // through unchanged while the route-map is resolved onto the
    // allow list. Round-trip both through the daemon parser.
    let dsl = render(translate_frr(
        "router bgp 64512\n\
             address-family ipv4 unicast\n\
              redistribute connected metric 100 route-map RM-METRIC\n\
             exit-address-family\n\
             !\n\
             route-map RM-METRIC permit 10\n\
              match ip address prefix-list PL-ALLOWED\n\
             !\n\
             ip prefix-list PL-ALLOWED permit 10.0.0.0/8 le 32\n",
    ));
    let cfg = roundtrip(&dsl);
    assert_eq!(cfg.redistributes.len(), 1);
    let rd = &cfg.redistributes[0];
    assert_eq!(rd.metric, Some(100), "metric override carries through");
    assert_eq!(
        rd.allow,
        vec!["10.0.0.0/8"],
        "route-map translates to allow"
    );
}

#[test]
fn frr_redistribute_route_map_into_ospf_target_translates() {
    // The route-map translation works for OSPF targets too - the
    // resolver is target-agnostic (it only inspects the route-map
    // and prefix-list tables).
    let dsl = render(translate_frr(
        "router ospf\n\
             redistribute bgp route-map RM-INTO-OSPF\n\
             !\n\
             route-map RM-INTO-OSPF permit 10\n\
              match ip address prefix-list PL-ALLOWED\n\
             !\n\
             ip prefix-list PL-ALLOWED permit 10.0.0.0/8 le 32\n",
    ));
    let cfg = roundtrip_ospf(&dsl);
    assert_eq!(cfg.redistributes.len(), 1);
    let rd = &cfg.redistributes[0];
    assert_eq!(rd.source.as_deref(), Some("bgp"));
    assert_eq!(rd.target.as_deref(), Some("ospf"));
    assert_eq!(rd.allow, vec!["10.0.0.0/8"]);
}

#[test]
fn frr_redistribute_into_ospf_targets_ospf() {
    let dsl = render(translate_frr(
        "router ospf\n\
             redistribute bgp metric 50\n\
             !\n",
    ));
    // OSPF target - round-trip with protocol=ospf (per corpus
    // convention) but the converter still emits the bgp engine in
    // the protocols list.
    let cfg = roundtrip_ospf(&dsl);
    assert_eq!(cfg.redistributes.len(), 1);
    assert_eq!(cfg.redistributes[0].source.as_deref(), Some("bgp"));
    assert_eq!(cfg.redistributes[0].target.as_deref(), Some("ospf"));
    assert_eq!(cfg.redistributes[0].metric, Some(50));
    // The pipe needs both bgp (source) and ospf (target) engines.
    assert!(
        dsl.contains("protocol \"bgp,ospf\";"),
        "expected the protocol key listing both engines, got:\n{dsl}"
    );
}

#[test]
fn frr_no_redistribute_is_silently_consumed() {
    let dsl = render(translate_frr(
        "router bgp 64512\n\
             address-family ipv4 unicast\n\
              no redistribute ospf\n\
             exit-address-family\n\
             !\n",
    ));
    let cfg = roundtrip(&dsl);
    assert!(
        cfg.redistributes.is_empty(),
        "no redistribute must not produce a [[redistribute]] row"
    );
    assert!(
        !dsl.to_lowercase().contains("no redistribute"),
        "no redistribute line must not appear in the rendered DSL"
    );
}

#[test]
fn frr_no_bgp_ebgp_requires_policy_is_silently_consumed() {
    let dsl = render(translate_frr(
        "router bgp 64512\n\
             no bgp ebgp-requires-policy\n\
             !\n",
    ));
    let cfg = roundtrip(&dsl);
    // `no bgp ebgp-requires-policy` opts the config out of FRR's
    // traditional-profile default-deny, which is lr's
    // `ebgp_policy = "accept-all"` mode. The FRR directive must not
    // appear as an UNMAPPED note - that would be noise, the rendered
    // config carries exactly its intent.
    assert!(
        !dsl.to_lowercase().contains("ebgp-requires-policy"),
        "no bgp ebgp-requires-policy must not appear in rendered DSL, got:\n{dsl}"
    );
    assert_eq!(
        cfg.ebgp_policy, "accept-all",
        "no bgp ebgp-requires-policy must arm accept-all, got:\n{dsl}"
    );
    assert_eq!(cfg.local_as, 64512, "router bgp N must still set local_as");
}

/// FRR's traditional profile (the default, and what a config without
/// `frr defaults` runs) keeps `bgp ebgp-requires-policy` on - a
/// policy-less eBGP peer exchanges nothing, per direction, which is
/// lr's own `rfc8212` default. The conversion must not loosen the
/// source's default (bgpd/bgp_vty.c
/// `FRR_CFG_DEFAULT_BOOL(BGP_EBGP_REQUIRES_POLICY, ...)`).
#[test]
fn frr_traditional_default_keeps_rfc8212_deny() {
    let dsl = render(translate_frr(
        "frr version 10\n\
             frr defaults traditional\n\
             router bgp 64512\n\
              bgp router-id 10.0.0.1\n\
              neighbor 192.0.2.2 remote-as 64513\n\
             !\n",
    ));
    let cfg = roundtrip(&dsl);
    assert_eq!(
        cfg.ebgp_policy, "rfc8212",
        "the traditional profile must keep the default-deny, got:\n{dsl}"
    );
    assert!(!dsl.contains("ebgp_policy accept-all;"));
}

/// The explicit on-form of the gate is consumed silently: lr's
/// default already denies, so an override would change nothing.
#[test]
fn frr_explicit_bgp_ebgp_requires_policy_is_consumed() {
    let dsl = render(translate_frr(
        "frr defaults datacenter\n\
             router bgp 64512\n\
              bgp ebgp-requires-policy\n\
             !\n",
    ));
    let cfg = roundtrip(&dsl);
    assert_eq!(
        cfg.ebgp_policy, "rfc8212",
        "bgp ebgp-requires-policy re-arms the gate over the datacenter profile, got:\n{dsl}"
    );
    assert!(
        !dsl.to_lowercase().contains("ebgp-requires-policy"),
        "the directive itself must not appear as an UNMAPPED note, got:\n{dsl}"
    );
}

/// `frr defaults datacenter` runs without the requires-policy gate
/// (FRR's own default for the profile), so the conversion carries
/// lr's `accept-all` mode.
#[test]
fn frr_defaults_datacenter_switches_to_accept_all() {
    let dsl = render(translate_frr(
        "frr defaults datacenter\n\
             router bgp 64512\n\
              neighbor 192.0.2.2 remote-as 64513\n\
             !\n",
    ));
    let cfg = roundtrip(&dsl);
    assert_eq!(cfg.ebgp_policy, "accept-all");
    assert!(dsl.contains("ebgp_policy accept-all;"));
}

/// An unknown profile name is a conversion gap, not a silent
/// guess - the note names the statement.
#[test]
fn frr_unknown_defaults_profile_is_noted() {
    let out = translate_frr("frr defaults lab\n");
    assert!(
        out.unmapped_global
            .iter()
            .any(|n| n.contains("frr defaults lab")),
        "unknown profile must be noted, got {:?}",
        out.unmapped_global
    );
}

/// `no bgp enforce-first-as` must win over the `router bgp` stanza's
/// FRR default (on) - without the arm the converted config enforced
/// the exact check the source disabled (last line wins, as in FRR).
#[test]
fn frr_no_bgp_enforce_first_as_overrides_the_dialect_default() {
    let dsl = render(translate_frr(
        "router bgp 64512\n\
             bgp enforce-first-as\n\
             no bgp enforce-first-as\n\
             neighbor 192.0.2.2 remote-as 64513\n\
             !\n",
    ));
    let cfg = roundtrip(&dsl);
    assert!(!cfg.enforce_first_as, "the no-form must win, got:\n{dsl}");
    assert!(!dsl.contains("enforce_first_as"));
    // The explicit on-form still arms it when nothing disables it.
    let on = roundtrip(&render(translate_frr(
        "router bgp 64512\n bgp enforce-first-as\n !\n",
    )));
    assert!(on.enforce_first_as);
    assert!(render(translate_frr(
        "router bgp 64512\n bgp enforce-first-as\n !\n",
    ))
    .contains("enforce_first_as true;"));
}

#[test]
fn frr_network_with_route_map_emits_bgp_network_route_map_table() {
    // (defects.txt L75): FRR `network PREFIX route-map NAME`
    // now maps onto a `[[bgp.network_route_map]]` row + the prefix
    // joining `networks` - the daemon applies the route-map at
    // origination (RFC 4271 section 9.1.2.1). The previous shape noted the
    // route-map as unmapped; the unmapped note is gone. The route-map
    // is defined in the source so the roundtrip's finalize passes.
    let dsl = render(translate_frr(
        "router bgp 64512\n\
             address-family ipv4 unicast\n\
              network 203.0.113.0/24 route-map RM-NET\n\
              route-map RM-NET permit 10\n\
             exit-address-family\n\
             !\n",
    ));
    let cfg = roundtrip(&dsl);
    assert_eq!(cfg.networks, vec!["203.0.113.0/24".to_string()]);
    assert_eq!(cfg.network_route_maps.len(), 1);
    assert_eq!(
        cfg.network_route_maps[0].prefix.as_deref(),
        Some("203.0.113.0/24")
    );
    assert_eq!(
        cfg.network_route_maps[0].route_map.as_deref(),
        Some("RM-NET")
    );
    assert!(
        !dsl.contains("# UNMAPPED: network 203.0.113.0/24 route-map RM-NET"),
        "the route-map is no longer unmapped, got:\n{dsl}"
    );
    assert!(
        dsl.contains("bgp.network_route_map {"),
        "rendered DSL must emit the bgp.network_route_map block, got:\n{dsl}"
    );
}

#[test]
fn frr_network_with_route_map_missing_name_notes_unmapped() {
    // `network PREFIX route-map` without a name - the converter notes
    // the missing name instead of emitting a `[[bgp.network_route_map]]`
    // row whose `route_map` is empty (the daemon's finalize would
    // reject the empty name anyway, but surfacing it at translate time
    // keeps the diagnostic close to the offending line).
    let dsl = render(translate_frr(
        "router bgp 64512\n\
             address-family ipv4 unicast\n\
              network 203.0.113.0/24 route-map\n\
             exit-address-family\n\
             !\n",
    ));
    let cfg = roundtrip(&dsl);
    assert_eq!(cfg.networks, vec!["203.0.113.0/24".to_string()]);
    assert!(
        cfg.network_route_maps.is_empty(),
        "no row emitted for a route-map with no name"
    );
    assert!(
        dsl.contains("network 203.0.113.0/24 route-map - missing name"),
        "expected unmapped note for the missing name, got:\n{dsl}"
    );
}

#[test]
fn frr_network_without_route_map_still_emits_just_networks() {
    // A plain `network PREFIX` (no `route-map` qualifier) still
    // joins `networks` and emits no `[[bgp.network_route_map]]` row -
    // the historical behaviour is unchanged.
    let dsl = render(translate_frr(
        "router bgp 64512\n\
             address-family ipv4 unicast\n\
              network 203.0.113.0/24\n\
             exit-address-family\n\
             !\n",
    ));
    let cfg = roundtrip(&dsl);
    assert_eq!(cfg.networks, vec!["203.0.113.0/24".to_string()]);
    assert!(
        cfg.network_route_maps.is_empty(),
        "plain `network PREFIX` must not emit a [[bgp.network_route_map]] row"
    );
    assert!(
        !dsl.contains("[[bgp.network_route_map]]"),
        "rendered DSL must not emit the [[bgp.network_route_map]] table for a plain network, got:\n{dsl}"
    );
}

#[test]
fn frr_network_route_map_with_route_map_definition_round_trips() {
    // `network PREFIX route-map NAME` + the route-map definition
    // itself round-trip into a config that the daemon's finalize
    // accepts (the route-map name resolves, the prefix is in
    // `networks`).
    let dsl = render(translate_frr(
        "router bgp 64512\n\
             address-family ipv4 unicast\n\
              network 203.0.113.0/24 route-map RM-NET\n\
              route-map RM-NET permit 10\n\
               set local-preference 200\n\
             exit-address-family\n\
             !\n",
    ));
    let mut cfg = roundtrip(&dsl);
    assert_eq!(cfg.networks, vec!["203.0.113.0/24".to_string()]);
    assert_eq!(cfg.network_route_maps.len(), 1);
    assert_eq!(
        cfg.network_route_maps[0].route_map.as_deref(),
        Some("RM-NET")
    );
    // The route-map definition lands on `cfg.route_maps` (the daemon
    // parser accepts `[[route-map]]` rows). The finalize step
    // succeeds - pin that.
    cfg.finalize()
        .expect("finalize accepts the round-tripped config");
}

// ---- RFC 4271 section 5.1.6 + RFC 4456 section 8: BIRD attribute renames ----

/// BIRD's `bgp_atomic_aggregate`, `bgp_originator_id` and
/// `bgp_cluster_list` attributes rename to lr's dotted spellings and
/// the body compiles in the lr filter DSL. The three arms mirror the
/// canonical route-reflector loop-detection idioms: reject routes
/// whose CLUSTER_LIST contains the local cluster id, reject routes
/// whose ORIGINATOR_ID is the local BGP identifier, and optionally
/// reject ATOMIC_AGGREGATE routes.
#[test]
fn bird_filter_renames_rr_loop_attributes() {
    let dsl = render(translate_bird(
        r#"
router id 10.0.0.1;

filter import_rr {
    if defined(bgp_cluster_list) && 10.0.0.1 ~ bgp_cluster_list then reject;
    if bgp_originator_id = 10.0.0.1 then reject;
    if bgp_atomic_aggregate then reject;
    accept;
}

protocol bgp rr_client {
    local as 64512;
    neighbor 192.0.2.2 as 64513;
    ipv4 {
        import filter import_rr;
        export all;
    };
}
"#,
    ));
    let cfg = roundtrip(&dsl);
    assert_eq!(cfg.filters.len(), 1);
    let body = cfg.filters[0].body.as_deref().unwrap_or("");
    // BIRD spelling is gone.
    assert!(!body.contains("bgp_atomic_aggregate"));
    assert!(!body.contains("bgp_originator_id"));
    assert!(!body.contains("bgp_cluster_list"));
    // lr spelling is present.
    assert!(body.contains("bgp.atomic_aggregate"), "body: {body}");
    assert!(body.contains("bgp.originator_id"), "body: {body}");
    assert!(body.contains("bgp.cluster_list"), "body: {body}");
    // BIRD `=` for equality swapped to lr `==`.
    assert!(
        body.contains("bgp.originator_id == 10.0.0.1"),
        "body: {body}"
    );
    // `defined()` and `~` survive verbatim - they share spelling
    // between BIRD and lr.
    assert!(body.contains("defined(bgp.cluster_list)"), "body: {body}");
    assert!(body.contains("10.0.0.1 ~ bgp.cluster_list"), "body: {body}");
}

// ---- RFC 9234 section 3.1: BIRD attribute rename for OTC ----

/// BIRD's `bgp_otc` attribute renames to lr's `bgp.otc` and the body
/// compiles in the lr filter DSL. The two arms mirror the canonical
/// RFC 9234 leak-detection idioms: reject routes that carry OTC on
/// import from a peer/provider (the route is "customer-only" and
/// must not transit upstream), and `defined(bgp_otc)` to distinguish
/// "absent" from "set to zero".
#[test]
fn bird_filter_renames_otc_attribute() {
    let dsl = render(translate_bird(
        r#"
router id 10.0.0.1;

filter import_otc {
    if defined(bgp_otc) && bgp_otc != 0 then reject;
    if bgp_otc = 0 then accept;
    reject;
}

protocol bgp customer {
    local as 64512;
    neighbor 192.0.2.2 as 64513;
    ipv4 {
        import filter import_otc;
        export all;
    };
}
"#,
    ));
    let cfg = roundtrip(&dsl);
    assert_eq!(cfg.filters.len(), 1);
    let body = cfg.filters[0].body.as_deref().unwrap_or("");
    // BIRD spelling is gone.
    assert!(!body.contains("bgp_otc"), "body: {body}");
    // lr spelling is present.
    assert!(body.contains("bgp.otc"), "body: {body}");
    // BIRD `=` for equality swapped to lr `==`.
    assert!(body.contains("bgp.otc == 0"), "body: {body}");
    assert!(body.contains("bgp.otc != 0"), "body: {body}");
    // `defined()` survives verbatim - it shares spelling between
    // BIRD and lr.
    assert!(body.contains("defined(bgp.otc)"), "body: {body}");
}

/// RFC 7311 AIGP metric-comparison idioms: prefer lower-metric paths
/// and `defined(bgp_aigp)` to distinguish "absent" from "set to zero".
#[test]
fn bird_filter_renames_aigp_attribute() {
    let dsl = render(translate_bird(
        r#"
router id 10.0.0.1;

filter import_aigp {
    if defined(bgp_aigp) && bgp_aigp < 100 then accept;
    if bgp_aigp = 0 then accept;
    reject;
}

protocol bgp customer {
    local as 64512;
    neighbor 192.0.2.2 as 64513;
    ipv4 {
        import filter import_aigp;
        export all;
    };
}
"#,
    ));
    let cfg = roundtrip(&dsl);
    assert_eq!(cfg.filters.len(), 1);
    let body = cfg.filters[0].body.as_deref().unwrap_or("");
    // BIRD spelling is gone.
    assert!(!body.contains("bgp_aigp"), "body: {body}");
    // lr spelling is present.
    assert!(body.contains("bgp.aigp"), "body: {body}");
    // BIRD `=` for equality swapped to lr `==`.
    assert!(body.contains("bgp.aigp == 0"), "body: {body}");
    assert!(body.contains("bgp.aigp < 100"), "body: {body}");
    // `defined()` survives verbatim - it shares spelling between
    // BIRD and lr.
    assert!(body.contains("defined(bgp.aigp)"), "body: {body}");
}

// ---- RFC 4271 section 5.1.7: BIRD attribute rename for AGGREGATOR ----

/// BIRD's `bgp_aggregator` attribute renames to lr's
/// `bgp.aggregator.asn` and the body compiles in the lr filter DSL.
/// The canonical BIRD idiom is `defined(bgp_aggregator)` ("was this
/// route aggregated?"); the rename maps it to
/// `defined(bgp.aggregator.asn)`, which is faithful because the AS
/// and speaker are present together or absent together. A bare
/// comparison on the aggregator value (`bgp_aggregator = 0`) maps to
/// the AS-number component.
#[test]
fn bird_filter_renames_aggregator_attribute() {
    let dsl = render(translate_bird(
        r#"
router id 10.0.0.1;

filter import_aggregator {
    if defined(bgp_aggregator) then accept;
    if bgp_aggregator = 0 then accept;
    reject;
}

protocol bgp customer {
    local as 64512;
    neighbor 192.0.2.2 as 64513;
    ipv4 {
        import filter import_aggregator;
        export all;
    };
}
"#,
    ));
    let cfg = roundtrip(&dsl);
    assert_eq!(cfg.filters.len(), 1);
    let body = cfg.filters[0].body.as_deref().unwrap_or("");
    // BIRD spelling is gone.
    assert!(!body.contains("bgp_aggregator"), "body: {body}");
    // lr spelling is present - the canonical probe for `defined()`.
    assert!(body.contains("bgp.aggregator.asn"), "body: {body}");
    // BIRD `=` for equality swapped to lr `==`.
    assert!(body.contains("bgp.aggregator.asn == 0"), "body: {body}");
    // `defined()` survives verbatim - it shares spelling between
    // BIRD and lr.
    assert!(body.contains("defined(bgp.aggregator.asn)"), "body: {body}");
}

// ---- RFC 6514 section 5: BIRD attribute rename for PMSI Tunnel ----

/// BIRD's `bgp_pmsi_tunnel` attribute renames to lr's
/// `bgp.pmsi_tunnel` and the body compiles in the lr filter DSL.
/// The canonical BIRD idiom is `defined(bgp_pmsi_tunnel)` ("does
/// the route carry a PMSI Tunnel binding - i.e. is it an MVPN
/// A-D route?"); the rename maps it to `defined(bgp.pmsi_tunnel)`,
/// which is faithful because BIRD exposes the attribute as an
/// opaque bytestring (`EAF_TYPE_OPAQUE` + `T_ENUM_EMPTY`) and lr's
/// DSL mirrors that surface as a read-only `Bool` field.
#[test]
fn bird_filter_renames_pmsi_tunnel_attribute() {
    let dsl = render(translate_bird(
        r#"
router id 10.0.0.1;

filter import_pmsi {
    if defined(bgp_pmsi_tunnel) then reject;
    if !defined(bgp_pmsi_tunnel) then accept;
    reject;
}

protocol bgp customer {
    local as 64512;
    neighbor 192.0.2.2 as 64513;
    ipv4 {
        import filter import_pmsi;
        export all;
    };
}
"#,
    ));
    let cfg = roundtrip(&dsl);
    assert_eq!(cfg.filters.len(), 1);
    let body = cfg.filters[0].body.as_deref().unwrap_or("");
    // BIRD spelling is gone.
    assert!(!body.contains("bgp_pmsi_tunnel"), "body: {body}");
    // lr spelling is present.
    assert!(body.contains("bgp.pmsi_tunnel"), "body: {body}");
    // `defined()` survives verbatim - it shares spelling between
    // BIRD and lr.
    assert!(body.contains("defined(bgp.pmsi_tunnel)"), "body: {body}");
    assert!(body.contains("!defined(bgp.pmsi_tunnel)"), "body: {body}");
}

// ---- RFC 4456 section 3 + section 10: route-reflector wiring (BIRD + FRR)
// ----

/// BIRD's `rr client;` directive (RFC 4456 section 3) maps onto the per-peer
/// `route_reflector_client = true` TOML key. Without it the converter
/// would push the line to `# UNMAPPED:`, forcing the operator to
/// hand-migrate every RR-client peer; with it a BIRD config carrying
/// the directive runs unchanged.
#[test]
fn bird_rr_client_maps_to_peer_route_reflector_client() {
    let dsl = render(translate_bird(
        r#"
router id 10.0.0.1;

protocol bgp rr_client_a {
    local as 64512;
    neighbor 192.0.2.2 as 64512;
    rr client;
    ipv4 {
        import all;
        export all;
    };
}

protocol bgp non_client {
    local as 64512;
    neighbor 192.0.2.3 as 64512;
    ipv4 {
        import all;
        export all;
    };
}
"#,
    ));
    let cfg = roundtrip(&dsl);
    // The first peer (rr_client_a) carries the directive; the
    // second (non_client) does not. Both peers should round-trip.
    assert_eq!(cfg.peers.len(), 2);
    let rr = cfg
        .peers
        .iter()
        .find(|p| p.name.as_deref() == Some("rr_client_a"))
        .expect("rr_client_a peer survived round-trip");
    assert_eq!(
        rr.route_reflector_client,
        Some(true),
        "rr client maps to route_reflector_client = true"
    );
    let non = cfg
        .peers
        .iter()
        .find(|p| p.name.as_deref() == Some("non_client"))
        .expect("non_client peer survived round-trip");
    assert_eq!(
        non.route_reflector_client, None,
        "no rr client = no route_reflector_client key"
    );
    // The rendered DSL must carry the key for the RR client peer
    // and not carry it for the non-client peer.
    assert!(
        dsl.contains("route_reflector_client true;"),
        "expected `route_reflector_client true;` in rendered DSL:\n{dsl}"
    );
    // The unmapped list must NOT keep the original `rr client;`
    // line as a fallback note - the directive mapped successfully.
    assert!(
        !dsl.contains("# UNMAPPED: rr client"),
        "rr client should not appear as UNMAPPED:\n{dsl}"
    );
}

/// BIRD's `route reflector cluster_id A.B.C.D;` (RFC 4456 section 10) maps
/// onto the router-wide `[bgp] route_reflector_cluster_id` key. The
/// directive appears inside a `protocol bgp` stanza in BIRD, but lr
/// keys it off the `[bgp]` global - last write wins when the source
/// has multiple RR-client peers, mirroring BIRD's own router-wide
/// effective cluster id. `cluster_id 0.0.0.0` is BIRD's spelling for
/// "use the local router id", which is lr's default fall-through too;
/// it is silently dropped so the generated config stays minimal.
#[test]
fn bird_route_reflector_cluster_id_maps_to_global() {
    let dsl = render(translate_bird(
        r#"
router id 10.0.0.1;

protocol bgp rr_client_a {
    local as 64512;
    neighbor 192.0.2.2 as 64512;
    rr client;
    route reflector cluster_id 10.0.0.254;
    ipv4 {
        import all;
        export all;
    };
}
"#,
    ));
    let cfg = roundtrip(&dsl);
    assert_eq!(
        cfg.route_reflector_cluster_id.as_deref(),
        Some("10.0.0.254"),
        "route reflector cluster_id maps to [bgp] route_reflector_cluster_id"
    );
    assert!(
        dsl.contains("route_reflector_cluster_id \"10.0.0.254\";"),
        "expected `route_reflector_cluster_id \"10.0.0.254\";` in rendered DSL:\n{dsl}"
    );
}

#[test]
fn bird_route_reflector_cluster_id_zero_drops_silently() {
    let dsl = render(translate_bird(
        r#"
router id 10.0.0.1;

protocol bgp rr_client_a {
    local as 64512;
    neighbor 192.0.2.2 as 64512;
    rr client;
    route reflector cluster_id 0.0.0.0;
    ipv4 {
        import all;
        export all;
    };
}
"#,
    ));
    let cfg = roundtrip(&dsl);
    // 0.0.0.0 is BIRD's "fall back to the local router id" spelling,
    // which is also lr's default - no key needs to be emitted.
    assert_eq!(
        cfg.route_reflector_cluster_id, None,
        "cluster_id 0.0.0.0 must not be emitted as a key"
    );
    assert!(
        !dsl.contains("route_reflector_cluster_id"),
        "expected no `route_reflector_cluster_id` key in rendered DSL:\n{dsl}"
    );
}

/// FRR's `bgp cluster-id A.B.C.D` (RFC 4456 section 10) maps onto the
/// router-wide `[bgp] route_reflector_cluster_id` key. The integer
/// form FRR also accepts (`bgp cluster-id 16843009`) does not map -
/// lr keeps the IPv4-dotted-quad spelling and surfaces the original
/// line as `# UNMAPPED:` so the operator can convert it manually.
#[test]
fn frr_bgp_cluster_id_maps_to_global() {
    let dsl = render(translate_frr(
        r#"
router bgp 64512
 bgp router-id 10.0.0.1
 bgp cluster-id 10.0.0.254
 neighbor 192.0.2.2 remote-as 64512
!
 address-family ipv4 unicast
  neighbor 192.0.2.2 route-reflector-client
 exit-address-family
!
"#,
    ));
    let cfg = roundtrip(&dsl);
    assert_eq!(
        cfg.route_reflector_cluster_id.as_deref(),
        Some("10.0.0.254"),
        "FRR bgp cluster-id maps to [bgp] route_reflector_cluster_id"
    );
    assert!(
        dsl.contains("route_reflector_cluster_id \"10.0.0.254\";"),
        "expected `route_reflector_cluster_id \"10.0.0.254\";` in rendered DSL:\n{dsl}"
    );
}

#[test]
fn frr_bgp_cluster_id_integer_form_is_unmapped() {
    let dsl = render(translate_frr(
        r#"
router bgp 64512
 bgp router-id 10.0.0.1
 bgp cluster-id 16843009
 neighbor 192.0.2.2 remote-as 64512
!
"#,
    ));
    // The integer form (1.1.1.1 in dotted-quad) does not parse as
    // `ClusterId` (the parser requires an IPv4 dotted-quad), so the
    // converter surfaces the original line as `# UNMAPPED:` instead
    // of silently producing a config the daemon would refuse to
    // load. The rendered DSL must not carry `route_reflector_cluster_id`.
    assert!(
        dsl.contains("integer cluster-id form not mapped"),
        "expected an UNMAPPED note for the integer cluster id:\n{dsl}"
    );
    assert!(
        !dsl.contains("route_reflector_cluster_id"),
        "expected no `route_reflector_cluster_id` key for integer form:\n{dsl}"
    );
}

/// FRR's `neighbor ADDR route-reflector-client` (RFC 4456 section 3), which
/// FRR only allows inside an `address-family` block, maps onto the
/// per-peer `route_reflector_client = true` config key. Without it
/// the directive would land in `# UNMAPPED:` like the `bgp cluster-id`
/// integer form above; with it an FRR config carrying the directive
/// runs unchanged.
#[test]
fn frr_neighbor_route_reflector_client_maps_per_peer() {
    let dsl = render(translate_frr(
        r#"
router bgp 64512
 bgp router-id 10.0.0.1
 bgp cluster-id 10.0.0.254
 neighbor 192.0.2.2 remote-as 64512
 neighbor 192.0.2.3 remote-as 64512
!
 address-family ipv4 unicast
  neighbor 192.0.2.2 route-reflector-client
 exit-address-family
!
"#,
    ));
    let cfg = roundtrip(&dsl);
    assert_eq!(cfg.peers.len(), 2);
    let rr = cfg
        .peers
        .iter()
        .find(|p| p.remote.as_deref() == Some("192.0.2.2"))
        .expect("RR client peer survived round-trip");
    assert_eq!(
        rr.route_reflector_client,
        Some(true),
        "neighbor X route-reflector-client maps to route_reflector_client = true"
    );
    let non = cfg
        .peers
        .iter()
        .find(|p| p.remote.as_deref() == Some("192.0.2.3"))
        .expect("non-client peer survived round-trip");
    assert_eq!(
        non.route_reflector_client, None,
        "peer without route-reflector-client stays unset"
    );
    // The rendered DSL must carry the key for the RR client peer
    // and not carry an UNMAPPED note for the directive.
    assert!(
        dsl.contains("route_reflector_client true;"),
        "expected `route_reflector_client true;` in rendered DSL:\n{dsl}"
    );
    assert!(
        !dsl.contains("# UNMAPPED: neighbor 192.0.2.2 route-reflector-client"),
        "route-reflector-client should not appear as UNMAPPED:\n{dsl}"
    );
}

// ---- the IR-completeness pin -----------------------------

/// The completeness oracle: the converter's rendered DSL must parse
/// back to the exact IR [`super::to_daemon_config`] built. `to_dsl`
/// once dropped five converter-reachable fields
/// (`route_reflector_cluster_id`, `route_reflector_client`,
/// `shutdown`, `summary_only`, `as_set`) and the loader-level
/// round-trips never noticed - they only check "loads and finalizes".
/// This pins field-level IR equality: a dropped key fails here with
/// a struct diff, so compat mode can never silently run a degraded
/// config relative to what `lr translate` prints.
fn assert_dsl_is_ir_complete(out: &super::ConfigOut) {
    let (built, notes) = super::to_daemon_config(out).expect("to_daemon_config");
    let dsl = super::render_dsl(out).expect("render_dsl");
    // The same seed `to_daemon_config` builds on - the emitter omits
    // keys equal to the shipped defaults, so the re-parse must start
    // from those defaults for the omitted keys to land back on the
    // built values.
    let mut parsed = DaemonConfig::with_defaults();
    crate::config_dsl::parse_dsl_text(&dsl, None, &mut parsed)
        .unwrap_or_else(|e| panic!("generated DSL must parse: {e}\n---\n{dsl}"));
    assert_eq!(built, parsed, "IR must survive ConfigOut -> DSL -> IR");
    // The rendered banner carries every note exactly once.
    for note in &notes {
        let needle = format!("# UNMAPPED: {note}");
        assert!(
            dsl.contains(&needle),
            "note missing from the banner: {needle}"
        );
    }
}

#[test]
fn bird_kitchen_sink_dsl_is_ir_complete() {
    let out = translate_bird(
        r#"
router id 10.0.0.1;

protocol static seed {
    ipv4;
    route 203.0.113.0/24 blackhole;
}

filter customer_in {
    if net ~ [203.0.113.0/24+] then accept;
    else reject;
}

roa table my_roas {
    roa 203.0.113.0/24 max 24 as 64512;
}

protocol bgp uplink {
    local as 64512;
    neighbor 192.0.2.2 as 64513;
    local address 192.0.2.1;
    password "s3cret";
    hold time 45;
    bfd off;
    rr client;
    ipv4 {
        import filter customer_in;
        export none;
    };
    ipv6 {
        import all;
        export all;
    };
    # lr: max-prefixes 5000
    # lr: gtsm 2
}

protocol ospf my_ospf {
    area 0 {
        interface "eth0" {
            cost 10;
            hello 5;
            retransmit 8;
            priority 3;
        };
    };
}

protocol babel my_babel {
    interface "eth1" {
        hello 4;
        rxcost 96;
    };
}

# lr: api-socket /tmp/lr-api.sock
# lr: install-kernel
"#,
    );
    assert_dsl_is_ir_complete(&out);
}

#[test]
fn frr_kitchen_sink_dsl_is_ir_complete() {
    let out = translate_frr(
        "frr version 10\n\
         !\n\
         router bgp 64512\n\
          bgp router-id 10.0.0.1\n\
          bgp cluster-id 10.0.0.254\n\
          neighbor 192.0.2.2 remote-as 64513\n\
          neighbor 192.0.2.2 password 0 s3cret\n\
          neighbor 192.0.2.2 update-source 192.0.2.1\n\
          neighbor 192.0.2.2 shutdown\n\
          neighbor 192.0.2.3 remote-as 64514\n\
          neighbor 192.0.2.3 route-reflector-client\n\
          address-family ipv4 unicast\n\
           network 203.0.113.0/24\n\
           network 198.51.100.0/24 route-map RM-NET\n\
           aggregate-address 192.0.2.0/24 summary-only as-set\n\
           redistribute ospf metric 100\n\
          exit-address-family\n\
          address-family ipv6 unicast\n\
           neighbor 192.0.2.2 activate\n\
          exit-address-family\n\
         !\n\
         ip prefix-list CUSTOMERS seq 5 permit 203.0.113.0/24\n\
         route-map RM-NET permit 10\n\
          match ip address prefix-list CUSTOMERS\n\
          set local-preference 200\n\
         !\n\
         router ospf\n\
          interface eth0\n\
           ip ospf cost 10\n\
           ip ospf retransmit-interval 8\n\
          !\n\
         !\n\
         # lr: graceful-restart 300\n",
    );
    assert_dsl_is_ir_complete(&out);
}

#[test]
fn hold_time_past_the_u16_ceiling_fails_the_conversion() {
    // RFC 4271 section 4.2 caps the Hold Time at 65535 seconds; a source
    // value past the ceiling cannot be honoured, and the daemon's
    // loader would reject the equivalent key the same way. The
    // conversion fails loudly naming the peer instead of silently
    // substituting the default timer.
    let err = super::render_dsl(&translate_bird(
        "router id 10.0.0.1;\n\
         protocol bgp uplink {\n\
             local as 64512;\n\
             neighbor 192.0.2.2 as 64513;\n\
             hold time 70000;\n\
         }\n",
    ))
    .expect_err("hold time 70000 must fail");
    assert!(
        err.contains("hold time 70000 exceeds the 65535-second ceiling"),
        "err: {err}"
    );
    assert!(err.contains("uplink"), "err names the peer: {err}");
}

/// The global `# lr: max-prefix-threshold` directive maps to
/// `[bgp] max_prefix_threshold`. COMPAT.md documents it alongside
/// max-prefixes and max-prefix-action in the global table; the
/// directive resolver previously carried only the per-peer arm, so the
/// documented global spelling died as "unknown global directive".
#[test]
fn global_max_prefix_threshold_directive_maps() {
    let mut cfg = crate::daemon_config::DaemonConfig::with_defaults();
    crate::compat::load_config_text(
        "router bgp 64512\n\
             neighbor 10.0.0.2 remote-as 64513\n\
             # lr: max-prefixes 5000\n\
             # lr: max-prefix-threshold 80\n",
        Some(crate::compat::Dialect::Frr),
        None,
        &mut cfg,
        crate::compat::TomlLoad::Reject,
    )
    .unwrap();
    assert_eq!(cfg.max_prefixes, Some(5000));
    assert_eq!(cfg.max_prefix_threshold, 80);
}

// ---- FRR `neighbor X next-hop-self [force]` / BIRD `next hop self` ----

#[test]
fn frr_neighbor_next_hop_self_maps_to_the_policy_key() {
    let dsl = render(translate_frr(
        "router bgp 64512\n\
             neighbor 10.0.0.2 remote-as 64513\n\
             neighbor 10.0.0.2 next-hop-self\n",
    ));
    let cfg = roundtrip(&dsl);
    assert_eq!(cfg.peers[0].next_hop_self, Some(true));
    assert_eq!(cfg.peers[0].next_hop_self_force, None);
    assert_eq!(cfg.peers[0].next_hop_preserve, None);
}

#[test]
fn frr_neighbor_next_hop_self_force_sets_both_keys() {
    let dsl = render(translate_frr(
        "router bgp 64512\n\
             neighbor 10.0.0.2 remote-as 64512\n\
             neighbor 10.0.0.2 next-hop-self force\n",
    ));
    let cfg = roundtrip(&dsl);
    // `force` implies self: the daemon's finalize fails closed on
    // force without self, so the converter emits both.
    assert_eq!(cfg.peers[0].next_hop_self, Some(true));
    assert_eq!(cfg.peers[0].next_hop_self_force, Some(true));
}

#[test]
fn frr_no_neighbor_next_hop_self_is_the_explicit_unset() {
    let dsl = render(translate_frr(
        "router bgp 64512\n\
             neighbor 10.0.0.2 remote-as 64513\n\
             neighbor 10.0.0.2 next-hop-self\n\
             no neighbor 10.0.0.2 next-hop-self\n",
    ));
    let cfg = roundtrip(&dsl);
    assert_eq!(cfg.peers[0].next_hop_self, Some(false));
    assert_eq!(cfg.peers[0].next_hop_self_force, Some(false));
}

#[test]
fn frr_attribute_unchanged_next_hop_maps_to_preserve() {
    let dsl = render(translate_frr(
        "router bgp 64512\n\
             neighbor 10.0.0.2 remote-as 64513\n\
             neighbor 10.0.0.2 attribute-unchanged next-hop\n",
    ));
    let cfg = roundtrip(&dsl);
    assert_eq!(cfg.peers[0].next_hop_preserve, Some(true));
}

#[test]
fn frr_attribute_unchanged_with_as_path_stays_visible() {
    let dsl = render(translate_frr(
        "router bgp 64512\n\
             neighbor 10.0.0.2 remote-as 64513\n\
             neighbor 10.0.0.2 attribute-unchanged as-path next-hop\n",
    ));
    // as-path freezing has no lr equivalent - the line stays visible
    // as an UNMAPPED note instead of being narrowed to the
    // next-hop half.
    assert!(
        dsl.contains("neighbor 10.0.0.2 attribute-unchanged as-path next-hop (only the next-hop"),
        "got: {dsl}"
    );
}

#[test]
fn bird_next_hop_self_maps_to_the_policy_key() {
    let dsl = render(translate_bird(
        "router id 10.0.0.1;\n\
         protocol bgp uplink {\n\
         local as 64512;\n\
         neighbor 192.0.2.2 as 64512;\n\
         next hop self;\n\
         }\n",
    ));
    let cfg = roundtrip(&dsl);
    assert_eq!(cfg.peers[0].next_hop_self, Some(true));
}

#[test]
fn bird_next_hop_self_off_is_the_explicit_unset() {
    let dsl = render(translate_bird(
        "router id 10.0.0.1;\n\
         protocol bgp uplink {\n\
         local as 64512;\n\
         neighbor 192.0.2.2 as 64512;\n\
         next hop self off;\n\
         }\n",
    ));
    let cfg = roundtrip(&dsl);
    assert_eq!(cfg.peers[0].next_hop_self, Some(false));
}

#[test]
fn bird_next_hop_keep_maps_to_preserve() {
    let dsl = render(translate_bird(
        "router id 10.0.0.1;\n\
         protocol bgp uplink {\n\
         local as 64512;\n\
         neighbor 192.0.2.2 as 64513;\n\
         next hop keep;\n\
         }\n",
    ));
    let cfg = roundtrip(&dsl);
    assert_eq!(cfg.peers[0].next_hop_preserve, Some(true));
}

#[test]
fn bird_next_hop_preserve_is_the_newer_spelling_of_keep() {
    let dsl = render(translate_bird(
        "router id 10.0.0.1;\n\
         protocol bgp uplink {\n\
         local as 64512;\n\
         neighbor 192.0.2.2 as 64513;\n\
         next hop preserve;\n\
         }\n",
    ));
    let cfg = roundtrip(&dsl);
    assert_eq!(cfg.peers[0].next_hop_preserve, Some(true));
}

// -----------------------------------------------------------------------
// BIRD include expansion (the reference implementation resolves the
// directive lexically, before any parsing - conf/cf-lex.l)
// -----------------------------------------------------------------------

/// A scratch directory the test fills with BIRD include files; the
/// `TempDir`-style guard removes it when the test ends.
struct IncludeLab {
    dir: std::path::PathBuf,
}

impl IncludeLab {
    fn new(tag: &str) -> Self {
        let dir = std::env::temp_dir().join(format!(
            "lr-include-lab-{tag}-{}-{}",
            std::process::id(),
            std::time::SystemTime::now()
                .duration_since(std::time::UNIX_EPOCH)
                .unwrap()
                .as_nanos()
        ));
        std::fs::create_dir_all(&dir).expect("mkdir lab");
        Self { dir }
    }

    fn write(&self, rel: &str, body: &str) -> std::path::PathBuf {
        let path = self.dir.join(rel);
        if let Some(parent) = path.parent() {
            std::fs::create_dir_all(parent).expect("mkdir include parent");
        }
        std::fs::write(&path, body).expect("write include file");
        path
    }
}

impl Drop for IncludeLab {
    fn drop(&mut self) {
        let _ = std::fs::remove_dir_all(&self.dir);
    }
}

#[test]
fn bird_include_splices_the_referenced_files_at_the_directive() {
    // The standing BIRD deployment shape: a top-level config that
    // pulls its whole peer table from `include "peers/*.conf"` -
    // alphabetical order, exactly as BIRD's glob(3) call delivers.
    let lab = IncludeLab::new("glob");
    lab.write(
        "peers/b-second.conf",
        "protocol bgp beta {\n neighbor 192.0.2.2 as 64513;\n}\n",
    );
    lab.write(
        "peers/a-first.conf",
        "protocol bgp alpha {\n neighbor 192.0.2.1 as 64513;\n}\n",
    );
    let main = lab.write(
        "bird.conf",
        "router id 10.0.0.1;\ninclude \"peers/*.conf\";\n",
    );
    let text = std::fs::read_to_string(&main).expect("read main");
    let expanded = expand_bird_includes_source(&text, &lab.dir).expect("expand");
    let cfg = roundtrip(&render(translate_bird(&expanded)));
    // The glob's alphabetic order carries into the peer table.
    assert_eq!(cfg.peers.len(), 2);
    assert_eq!(cfg.peers[0].name.as_deref(), Some("alpha"));
    assert_eq!(cfg.peers[1].name.as_deref(), Some("beta"));
}

#[test]
fn bird_include_resolves_relative_to_the_including_file() {
    // A nested include inside a subdirectory resolves against *that*
    // file's directory (the BIRD lexer joins the including file's
    // dirname), not against the top-level config's.
    let lab = IncludeLab::new("nested");
    lab.write(
        "downstream/inner.conf",
        "protocol bgp inner {\n neighbor 198.51.100.1 as 64515;\n}\n",
    );
    lab.write("downstream/peers.conf", "include \"inner.conf\";\n");
    lab.write("bird.conf", "include \"downstream/peers.conf\";\n");
    let text = std::fs::read_to_string(lab.dir.join("bird.conf")).expect("read");
    let expanded = expand_bird_includes_source(&text, &lab.dir).expect("expand");
    let cfg = roundtrip(&render(translate_bird(&expanded)));
    assert_eq!(cfg.peers.len(), 1);
    assert_eq!(cfg.peers[0].name.as_deref(), Some("inner"));
}

#[test]
fn bird_include_missing_plain_file_is_an_error() {
    // BIRD answers an unreadable non-glob include with a
    // configuration error - the conversion must refuse rather than
    // silently produce a daemon missing the included peers.
    let lab = IncludeLab::new("missing");
    let err = expand_bird_includes_source("include \"not-there.conf\";\n", &lab.dir)
        .expect_err("missing plain include must fail");
    assert!(err.contains("not-there.conf"), "names the file: {err}");
}

#[test]
fn bird_include_glob_matching_nothing_stays_silent() {
    // A glob with no matches is not an error in BIRD (the glob(3)
    // path returns without complaint) - the conversion must keep
    // loading, with nothing from the empty pattern.
    let lab = IncludeLab::new("empty-glob");
    lab.write(
        "bird.conf",
        "router id 10.0.0.1;\ninclude \"none/*.conf\";\n",
    );
    let text = std::fs::read_to_string(lab.dir.join("bird.conf")).expect("read");
    let expanded = expand_bird_includes_source(&text, &lab.dir).expect("expand");
    let cfg = roundtrip(&render(translate_bird(&expanded)));
    assert!(cfg.peers.is_empty());
}

#[test]
fn bird_include_cycle_is_an_error_at_the_depth_cap() {
    let lab = IncludeLab::new("cycle");
    lab.write("a.conf", "include \"b.conf\";\n");
    lab.write("b.conf", "include \"a.conf\";\n");
    let err = expand_bird_includes_source("include \"a.conf\";\n", &lab.dir)
        .expect_err("an include cycle must fail, not hang");
    assert!(
        err.contains("depth"),
        "the error names the depth cap: {err}"
    );
}

#[test]
fn bird_include_without_a_source_note_is_visible() {
    // Inline text (no file to resolve against): the include line
    // stays in the parse and surfaces as an unmapped note instead of
    // vanishing - the operator must see that referenced content is
    // absent from the conversion.
    let dsl = render(translate_bird(
        "router id 10.0.0.1;\ninclude \"peers/*.conf\";\n",
    ));
    assert!(
        dsl.contains("include \"peers/*.conf\" - not expanded"),
        "the note names the include: {dsl}"
    );
}

#[test]
fn bird_include_inside_a_stanza_notes_on_the_peer() {
    // BIRD allows the directive anywhere a line starts, inside
    // stanzas included. Without a source the per-peer note keeps the
    // gap visible on the affected peer.
    let dsl = render(translate_bird(
        "protocol bgp uplink {\n\
         local as 64512;\n\
         include \"common.conf\";\n\
         neighbor 192.0.2.2 as 64513;\n\
         }\n",
    ));
    assert!(
        dsl.contains("peer uplink: include \"common.conf\" - not expanded"),
        "the note lands on the peer: {dsl}"
    );
}

#[test]
fn bird_include_ignores_comment_and_separator_noise() {
    // The directive line needs its semicolon (the lexer rule ends in
    // `;`). Comments are stripped before the pattern is read - the
    // same `strip_comments` pass the expansion runs - so a comment
    // before the semicolon leaves the directive unterminated, exactly
    // as in BIRD's lexer.
    assert_eq!(
        parse_bird_include_line("include \"a.conf\";"),
        Some("a.conf")
    );
    // The caller passes the trimmed line (strip_comments + trim);
    // leading whitespace is gone before the pattern is read.
    assert_eq!(
        parse_bird_include_line("  include \"a.conf\";".trim()),
        Some("a.conf")
    );
    assert_eq!(
        parse_bird_include_line("include \"a.conf\" # comment ;"),
        None,
        "a comment between the quote and the semicolon is not the \
         lexer's shape (BIRD: Unterminated include)"
    );
    assert_eq!(
        parse_bird_include_line(strip_comments("include \"a.conf\"; # done")),
        Some("a.conf"),
        "a trailing comment after the semicolon is stripped first"
    );
    assert_eq!(
        parse_bird_include_line("include \"a.conf\""),
        None,
        "the semicolon is mandatory"
    );
    assert_eq!(
        parse_bird_include_line("include;"),
        None,
        "no quoted pattern"
    );
    assert_eq!(parse_bird_include_line("x include \"a.conf\";"), None);
}

#[test]
fn bird_glob_matcher_covers_the_wildcard_shapes() {
    // The glob(3) surface BIRD's include uses: `*`, `?`, classes
    // with ranges and negation, no escapes, and the dot-file rule.
    assert!(glob_match_bird("*.conf", "peers.conf"));
    assert!(!glob_match_bird("*.conf", "peers.cfg"));
    assert!(glob_match_bird("peer-?.conf", "peer-1.conf"));
    assert!(!glob_match_bird("peer-?.conf", "peer-10.conf"));
    assert!(glob_match_bird("peer-[0-9].conf", "peer-7.conf"));
    assert!(!glob_match_bird("peer-[0-9].conf", "peer-x.conf"));
    assert!(glob_match_bird("peer-[!0-9].conf", "peer-x.conf"));
    assert!(!glob_match_bird("*.conf", ".hidden.conf"));
    assert!(glob_match_bird(".*", ".hidden.conf"));
    assert!(glob_match_bird("a*b*c", "abc"));
    assert!(glob_match_bird("a*b*c", "axxbyyc"));
    assert!(!glob_match_bird("a*b*c", "axy"));
}

// -----------------------------------------------------------------------
// BIRD template bgp / from inheritance (nest/proto/config.Y)
// -----------------------------------------------------------------------

#[test]
fn bird_template_bpg_maps_to_peer_template_and_extends() {
    // The standing BIRD idiom for many similarly configured peers:
    // common keys in a `template bgp`, per-peer overrides in each
    // `protocol bgp NAME from TEMPLATE`. The conversion keeps the
    // structure - `peer-template` + `extends` - and the daemon's
    // finalize performs the same most-specific-wins merge BIRD's
    // proto_copy_config does.
    let dsl = render(translate_bird(
        "router id 10.0.0.1;\n\
         template bgp customer {\n\
         local as 64512;\n\
         hold time 30;\n\
         next hop self;\n\
         }\n\
         protocol bgp cust-a from customer {\n\
         neighbor 198.51.100.2 as 64514;\n\
         }\n\
         protocol bgp cust-b from customer {\n\
         neighbor 198.51.100.3 as 64514;\n\
         hold time 120;\n\
         }\n",
    ));
    assert!(
        dsl.contains("peer-template customer"),
        "the template renders as a peer-template block: {dsl}"
    );
    assert!(
        dsl.matches("extends customer;").count() == 2,
        "both peers reference the template: {dsl}"
    );
    let cfg = roundtrip(&dsl);
    assert_eq!(cfg.peers.len(), 2);
    for peer in &cfg.peers {
        // The template's NEXT_HOP policy flows into both peers at
        // finalize - the same merge BIRD's instantiation performs -
        // and the inheritance is resolved away.
        assert_eq!(peer.next_hop_self, Some(true));
        assert_eq!(peer.extends, None, "finalize resolves the inheritance");
    }
    let cust_a = cfg
        .peers
        .iter()
        .find(|p| p.name.as_deref() == Some("cust-a"))
        .expect("cust-a present");
    // The template's timer fills the unset peer.
    assert_eq!(cust_a.hold_time, Some(30));
    let cust_b = cfg
        .peers
        .iter()
        .find(|p| p.name.as_deref() == Some("cust-b"))
        .expect("cust-b present");
    // The per-peer override survives the merge.
    assert_eq!(cust_b.hold_time, Some(120));
}

#[test]
fn bird_template_from_template_chains() {
    let dsl = render(translate_bird(
        "template bgp base {\n\
         hold time 30;\n\
         }\n\
         template bgp derived from base {\n\
         next hop self;\n\
         }\n\
         protocol bgp p from derived {\n\
         local as 64512;\n\
         neighbor 192.0.2.2 as 64513;\n\
         }\n",
    ));
    let cfg = roundtrip(&dsl);
    assert_eq!(cfg.peers.len(), 1);
    assert_eq!(cfg.peers[0].next_hop_self, Some(true));
    // The base template's timer flowed through the chain at
    // finalize; a template default and an unset per-peer key merge
    // into `hold_time 30` in the IR.
    assert_eq!(cfg.peers[0].hold_time, Some(30));
}

#[test]
fn bird_unnamed_template_carries_an_ignored_note() {
    // `template bgp { ... }` without a name gets a BIRD-generated name
    // nothing in the file can reference - the conversion notes it
    // instead of emitting a peer-template no peer can extend.
    let dsl = render(translate_bird("template bgp {\n hold time 30;\n }\n"));
    assert!(
        dsl.contains("template bgp (unnamed"),
        "the unnamed template is visible: {dsl}"
    );
    assert!(
        !dsl.contains("peer-template"),
        "no peer-template block for the unreferencable stanza: {dsl}"
    );
}

#[test]
fn bird_template_of_another_protocol_is_noted() {
    let dsl = render(translate_bird("template rip rip-common {\n}\n"));
    assert!(
        dsl.contains("template rip rip-common"),
        "the unsupported template is visible: {dsl}"
    );
}

#[test]
fn bird_from_reference_that_is_not_a_template_is_noted() {
    // `from` may only name a mapped template in the conversion: a
    // reference to anything else drops its extends (the generated
    // DSL must stay loadable - finalize fails on unknown names) and
    // notes the loss.
    let dsl = render(translate_bird(
        "protocol bgp weird from nowhere {\n\
         local as 64512;\n\
         neighbor 192.0.2.2 as 64513;\n\
         }\n",
    ));
    assert!(
        dsl.contains("from nowhere (not a mapped template)"),
        "the dangling reference is visible: {dsl}"
    );
    // And the output still loads.
    let cfg = roundtrip(&dsl);
    assert_eq!(cfg.peers.len(), 1);
    assert_eq!(cfg.peers[0].extends, None);
}

// -----------------------------------------------------------------------
// BIRD protocol ospf v3 (proto/ospf/config.Y: `ospf_variant:
// OSPF | OSPF V2 | OSPF V3`)
// -----------------------------------------------------------------------

#[test]
fn bird_ospf_v3_header_sets_the_wire_version_key() {
    // `protocol ospf v3` runs OSPFv3 in BIRD; the conversion sets
    // the daemon's `ospf_version = "v3"` key directly instead of
    // leaving the operator to set it by hand.
    let dsl = render(translate_bird(
        "protocol ospf v3 {\n\
         area 0 {\n\
         interface \"eth0\";\n\
         };\n\
         }\n",
    ));
    assert!(
        dsl.contains("version v3;"),
        "the ospf block carries the v3 wire version: {dsl}"
    );
    let cfg = roundtrip_ospf(&dsl);
    assert_eq!(cfg.ospf_version, "v3");
}

#[test]
fn bird_ospf_v2_marker_and_plain_form_stay_on_v2() {
    let plain = render(translate_bird("protocol ospf {\n}\n"));
    assert!(
        !plain.contains("version v3;"),
        "the unmarked form is BIRD's v2: {plain}"
    );
    let marked = render(translate_bird("protocol ospf v2 {\n}\n"));
    assert!(
        !marked.contains("version v3;"),
        "the explicit v2 marker stays on v2: {marked}"
    );
}

#[test]
fn bird_ospf_v3_and_v2_in_one_config_note_the_conflict() {
    // lr runs one OSPF engine per process: the first version wins
    // and the mixed config is noted - the operator must split the
    // daemon rather than trust the merged interface tables.
    let dsl = render(translate_bird(
        "protocol ospf v3 {\n}\nprotocol ospf v2 {\n}\n",
    ));
    assert!(
        dsl.contains("both OSPF wire versions"),
        "the conflict is visible: {dsl}"
    );
    assert!(dsl.contains("version v3;"), "the first stanza's v3 wins");
}

#[test]
fn bird_ospf_instance_id_maps_per_interface_and_default() {
    // BIRD's per-interface `interface "eth0" instance 5 { }` suffix
    // and the protocol-level `instance id 3;` default both map onto
    // the v3 `[[ospf.interface]] instance_id` (RFC 5340 section A.3.1 - the
    // per-interface suffix wins over the protocol-level default).
    let dsl = render(translate_bird(
        r#"
protocol ospf v3 backbone {
    instance id 3;
    area 0 {
        interface "eth0" instance 5 { };
        interface "eth1" { };
    };
}
"#,
    ));
    let cfg = roundtrip_ospf(&dsl);
    assert_eq!(cfg.ospf_version, "v3", "the v3 marker maps the stanza");
    assert_eq!(cfg.ospf_interfaces.len(), 2);
    let eth0 = cfg
        .ospf_interfaces
        .iter()
        .find(|i| i.name.as_deref() == Some("eth0"))
        .expect("eth0 row");
    assert_eq!(
        eth0.instance_id,
        Some(5),
        "the suffix overrides the default"
    );
    let eth1 = cfg
        .ospf_interfaces
        .iter()
        .find(|i| i.name.as_deref() == Some("eth1"))
        .expect("eth1 row");
    assert_eq!(
        eth1.instance_id,
        Some(3),
        "the protocol default fills unset interfaces"
    );
    assert!(!dsl.contains("no lr equivalent"), "nothing noted: {dsl}");

    // A v2 stanza's `instance id` is the RFC 6549 multi-instance
    // reading - out of scope, noted instead of silently dropped.
    let dsl = render(translate_bird(
        r#"
protocol ospf v2 internal {
    instance id 3;
    area 0 {
        interface "eth0" instance 5 { };
    };
}
"#,
    ));
    assert!(
        dsl.contains("RFC 6549 OSPFv2 multi-instance is out of scope"),
        "{dsl}"
    );
    // The rendered config carries no instance key (a v2 daemon would
    // reject it at finalize).
    let cfg = roundtrip_ospf(&dsl);
    assert_eq!(cfg.ospf_interfaces[0].instance_id, None);
}
