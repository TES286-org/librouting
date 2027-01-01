// Re-export the daemon crate root so the nested test modules can write
// `use super::*;` (referring to `daemon_tests`) and still see every item
// the daemon binary brings into scope - types like `DefaultRouter`,
// `SessionConfig`, the log macros, the helper fns, etc. The items that
// live in their own modules since the daemon split (the Babel engine,
// the BGP session builders, the kernel mirror) join the same namespace
// here so the tests keep one flat surface.
use super::*;
use crate::daemon_babel::BABEL_SOCK_TABLE_DEAD;
use crate::daemon_babel::{
    babel_iface_from_spec, babel_iface_manual, babel_missed_hello_periods, babel_router_id_for,
    babel_router_id_from_config, babel_update_interval_ms, build_babel_announcement,
    manual_iface_link_state, plan_babel_reload, BabelIfEffective, BabelIfOp, BabelIface,
    BabelReloadCoord, BabelTransport,
};
use crate::daemon_bgp::{
    diagnose_source_address, match_inbound_peer, peer_local_address, zone_link_local_source,
};
use crate::daemon_config::PeerSpec;
use crate::kernel_mirror::{
    lsp_decision, nexthop_oif, KernelMirror, KernelPrefsrc, LspDecision, LR_MPLS_LABEL_STACK_TAG,
};
use std::collections::HashMap;
use std::sync::atomic::{AtomicBool, AtomicU64, Ordering};
use std::sync::{Arc, Mutex, RwLock};

use lr_core::addr::{IpAddr, Prefix, RouterId};
use lr_core::nlri::NlriFamily;
use lr_osroute::gtsm::Gtsm;
use lr_osroute::tcp_auth::TcpAuth;
use lr_router::{DefaultRouter, RouterEvent, RouterInstance, SessionConfig, SessionHandle};

/// The log macros evaluate their arguments only when the record will
/// emit: a filtered `log_debug!` costs one level lookup and never the
/// `to_string()` its arguments carry. The side-effect counter proves
/// the argument expression never ran while the level filter rejects
/// it, and ran once when admitted.
#[test]
fn filtered_log_macro_arguments_are_not_evaluated() {
    let _guard = crate::daemon_logger::LOGGER_TEST_GUARD.lock().unwrap();
    let _ = crate::daemon_logger::init_logger(crate::daemon_logger::LogConfig {
        default_level: crate::daemon_logger::Severity::Info,
        ..Default::default()
    });
    use std::sync::atomic::AtomicUsize;
    static EVALS: AtomicUsize = AtomicUsize::new(0);
    let bump = || -> String {
        EVALS.fetch_add(1, Ordering::Relaxed);
        "evaluated".to_string()
    };
    log_debug!(Component::Daemon, "{}", bump());
    assert_eq!(
        EVALS.load(Ordering::Relaxed),
        0,
        "the filtered record never evaluated its arguments"
    );
    log_info!(Component::Daemon, "{}", bump());
    assert_eq!(
        EVALS.load(Ordering::Relaxed),
        1,
        "the admitted record evaluated its arguments once"
    );
}

#[cfg(test)]
mod lsp_tests {
    use super::*;

    /// The private tag is a magic byte by necessity (const context);
    /// this pins it to the lr-bgp definition so a renumbering breaks
    /// the build's tests, not the dataplane.
    #[test]
    fn label_stack_tag_matches_lr_bgp() {
        assert_eq!(
            LR_MPLS_LABEL_STACK_TAG,
            lr_bgp::path::AttrType::LrMplsLabelStack.to_u8()
        );
    }

    /// Build a best route shaped like the router pipeline emits it:
    /// `proto` 2 = locally originated (FRR local distance 200),
    /// anything else = peer-learned (the eBGP arm of the split).
    fn route(
        origin_proto: u32,
        next_hop: Option<IpAddr>,
        stack: Option<&lr_mpls::LabelStack>,
    ) -> lr_core::rib::Route {
        let mut attrs = lr_core::attr::Attributes::new();
        if let Some(s) = stack {
            attrs.insert(lr_core::attr::Attribute {
                tag: lr_core::attr::AttrTag(LR_MPLS_LABEL_STACK_TAG),
                flags: 0x20, // optional (matches PathAttribute::set_label_stack)
                value: s.encode_4octet(),
            });
        }
        lr_core::rib::Route {
            key: lr_core::rib::RouteKey::new(
                "198.51.100.0/24".parse().unwrap(),
                NlriFamily::IPV4_LABELED_UNICAST,
            ),
            origin: lr_core::rib::RouteOrigin {
                proto: origin_proto,
                peer: 0,
            },
            protocol: lr_core::rib::Protocol::Bgp,
            preference: lr_core::rib::Preference::new(
                if origin_proto == 2 {
                    lr_core::rib::BGP_ADMIN_DISTANCE_LOCAL
                } else {
                    lr_core::rib::BGP_ADMIN_DISTANCE_EBGP
                },
                0,
            ),
            next_hop,
            attributes: attrs,
            age_ms: 0,
            path_id: 0,
            tag: None,
        }
    }

    #[test]
    fn plain_when_no_label_stack() {
        let r = route(0, Some(IpAddr::V4([192, 0, 2, 1])), None);
        assert_eq!(lsp_decision(&r), LspDecision::Plain);
    }

    #[test]
    fn push_for_received_labelled_route() {
        let stack = lr_mpls::LabelStack::from_values([100]);
        let r = route(0, Some(IpAddr::V4([192, 0, 2, 1])), Some(&stack));
        assert_eq!(lsp_decision(&r), LspDecision::Push(stack));
    }

    #[test]
    fn pop_local_for_originated_labelled_route() {
        let stack = lr_mpls::LabelStack::from_values([100]);
        let r = route(2, None, Some(&stack));
        assert_eq!(
            lsp_decision(&r),
            LspDecision::PopLocal(lr_mpls::Label::new_value(100))
        );
    }

    #[test]
    fn plain_for_implicit_null_top_label() {
        // PHP: the tail advertises implicit null, the head must not push.
        let stack = lr_mpls::LabelStack::from_values([lr_mpls::Label::IMPLICIT_NULL.value]);
        let r = route(0, Some(IpAddr::V4([192, 0, 2, 1])), Some(&stack));
        assert_eq!(lsp_decision(&r), LspDecision::Plain);
    }

    #[test]
    fn plain_when_received_route_has_no_next_hop() {
        let stack = lr_mpls::LabelStack::from_values([100]);
        let r = route(0, None, Some(&stack));
        assert_eq!(lsp_decision(&r), LspDecision::Plain);
    }

    #[test]
    fn garbled_stack_attribute_is_ignored() {
        let mut r = route(0, Some(IpAddr::V4([192, 0, 2, 1])), None);
        r.attributes.insert(lr_core::attr::Attribute {
            tag: lr_core::attr::AttrTag(LR_MPLS_LABEL_STACK_TAG),
            flags: 0x20,
            value: vec![0xff; 3], // not a multiple of 4 -> decode failure
        });
        assert_eq!(lsp_decision(&r), LspDecision::Plain);
    }

    #[test]
    fn multi_label_stack_round_trips() {
        let stack = lr_mpls::LabelStack::from_values([100, 200]);
        let r = route(0, Some(IpAddr::V4([192, 0, 2, 1])), Some(&stack));
        match lsp_decision(&r) {
            LspDecision::Push(s) => {
                assert_eq!(
                    s.labels().iter().map(|l| l.value).collect::<Vec<_>>(),
                    [100, 200]
                );
            }
            other => panic!("expected Push, got {:?}", other),
        }
    }
}

#[cfg(test)]
mod babel_router_id_tests {
    use super::*;
    use crate::daemon_config::DaemonConfig;

    fn boot() -> [u8; 8] {
        // Deterministic nonce so the fallback path tests are
        // reproducible.
        [0x11, 0x22, 0x33, 0x44, 0x55, 0x66, 0x77, 0x88]
    }

    /// The configured IPv4 router-id becomes the 8-octet Babel
    /// router-id BIRD puts on the wire: zero-padded to 8 bytes,
    /// network-byte order. `172.23.10.102` =>
    /// `00:00:00:00:ac:17:0a:66`.
    #[test]
    fn configured_router_id_zero_pads_to_eight_bytes_bird_style() {
        let rid = babel_router_id_for(
            std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
            boot(),
            Some(std::net::Ipv4Addr::new(172, 23, 10, 102)),
        );
        assert_eq!(rid, [0, 0, 0, 0, 172, 23, 10, 102]);
    }

    /// The configured router-id wins regardless of the transport
    /// family - a v6 link-local transport (the Babel default on
    /// Ethernet) still advertises the operator's chosen router-id,
    /// not a random EUI-64.
    #[test]
    fn configured_router_id_overrides_v6_random_fallback() {
        let ll = std::net::IpAddr::V6("fe80::1".parse().unwrap());
        let with_cfg = babel_router_id_for(ll, boot(), Some(std::net::Ipv4Addr::new(10, 0, 0, 1)));
        assert_eq!(with_cfg, [0, 0, 0, 0, 10, 0, 0, 1]);
        // Without a configured router-id, the v6 transport falls back
        // to the per-boot nonce - that path is unchanged so a
        // router-id-less embedder keeps the historical behaviour.
        let without_cfg = babel_router_id_for(ll, boot(), None);
        assert_eq!(without_cfg, boot());
    }

    /// A v4 transport without a configured router-id keeps the
    /// historical mix (IPv4 in the *low* four octets, per-boot nonce
    /// in the *high* four). This is the only path RFC 8966 section 3.3
    /// actually requires uniqueness for, so a regression here
    /// would re-introduce router-id collisions on dual-stack
    /// embedders without a router-id.
    #[test]
    fn v4_fallback_keeps_mix_when_no_router_id_configured() {
        let rid = babel_router_id_for(
            std::net::IpAddr::V4(std::net::Ipv4Addr::new(192, 0, 2, 1)),
            boot(),
            None,
        );
        // The IPv4 occupies the low four octets (the
        // network-byte-order value BIRD's `proto_get_router_id`
        // would zero-extend in the other direction); the per-boot
        // nonce fills the remaining four so two daemons on the same
        // link with the same IPv4 do not collide.
        assert_eq!(rid, [192, 0, 2, 1, 0x55, 0x66, 0x77, 0x88]);
    }

    /// `babel_router_id_from_config` parses the daemon's
    /// `router_id` string tolerantly: `host:port` legacy forms and
    /// stray whitespace must not fool it. Empty / unset router-ids
    /// surface as `None`, which the caller turns into the per-boot
    /// fallback path.
    #[test]
    fn router_id_from_config_parses_ipv4_and_rejects_garbage() {
        let mut cfg = DaemonConfig::with_defaults();
        cfg.router_id = "172.23.10.102".to_string();
        assert_eq!(
            babel_router_id_from_config(&cfg),
            Some(std::net::Ipv4Addr::new(172, 23, 10, 102))
        );
        // A `host:port` form should still parse (the legacy single-peer
        // daemon sometimes configures the router-id alongside the
        // listen address this way).
        cfg.router_id = "172.23.10.102:179".to_string();
        assert_eq!(
            babel_router_id_from_config(&cfg),
            Some(std::net::Ipv4Addr::new(172, 23, 10, 102))
        );
        cfg.router_id = String::new();
        assert_eq!(babel_router_id_from_config(&cfg), None);
        cfg.router_id = "not-an-ip".to_string();
        assert_eq!(babel_router_id_from_config(&cfg), None);
    }

    /// `babel_iface_manual` plumbs the configured router-id into the
    /// `BabelIface.router_id` field on the manual single-socket path
    /// -- the same value `build_babel_announcement` later pushes as
    /// the Router-Id TLV on the wire. The loopback address lets the
    /// test run on any Linux/macOS CI container without a dedicated
    /// adapter; the assertion is on the router-id wiring, not on the
    /// socket binding (which `babel_transport_new` exercises
    /// separately).
    #[test]
    fn babel_iface_manual_uses_configured_router_id() {
        let mut cfg = DaemonConfig::with_defaults();
        cfg.router_id = "172.23.10.102".to_string();
        cfg.babel_port = 0; // ephemeral - port collisions across tests
        let iface = babel_iface_manual(&cfg, "127.0.0.1", boot()).unwrap();
        assert_eq!(iface.router_id, [0, 0, 0, 0, 172, 23, 10, 102]);
        // Without a configured router-id, the manual path keeps the
        // per-boot nonce - compatibility for embedders that ship
        // without `--router-id`.
        cfg.router_id = String::new();
        let iface = babel_iface_manual(&cfg, "127.0.0.1", boot()).unwrap();
        assert_eq!(iface.router_id, [127, 0, 0, 1, 0x55, 0x66, 0x77, 0x88]);
    }

    /// The daemon-global `--babel-group` / `[babel] group` knob used
    /// to be parsed, DSL-round-tripped and reload-diffed but never
    /// wired: the manual path hardcoded the family default, so a
    /// configured custom group silently never applied. The transport
    /// now joins the configured group; the family mismatch a
    /// v6-group-on-v4-transport would be is a load error, and an
    /// unset group keeps the family default.
    #[test]
    fn babel_iface_manual_joins_the_configured_group() {
        let mut cfg = DaemonConfig::with_defaults();
        cfg.babel_port = 0; // ephemeral - port collisions across tests
        let iface = babel_iface_manual(&cfg, "127.0.0.1", boot()).unwrap();
        assert_eq!(
            iface.transports[0].group,
            "224.0.0.111".parse::<std::net::IpAddr>().unwrap(),
            "an unset group keeps the IPv4 family default"
        );

        cfg.babel_group = Some("224.0.0.250".to_string());
        let iface = babel_iface_manual(&cfg, "127.0.0.1", boot()).unwrap();
        assert_eq!(
            iface.transports[0].group,
            "224.0.0.250".parse::<std::net::IpAddr>().unwrap(),
            "the manual transport joins the configured group"
        );

        // A v6 group on a v4 local address is refused at load, not
        // silently defaulted.
        cfg.babel_group = Some("ff02::1:6".to_string());
        let err = match babel_iface_manual(&cfg, "127.0.0.1", boot()) {
            Err(e) => e,
            Ok(_) => panic!("a v6 group on a v4 transport must be a load error"),
        };
        assert!(err.contains("families differ"), "got: {err}");

        // An unparseable group address is a load error.
        cfg.babel_group = Some("not-an-address".to_string());
        assert!(babel_iface_manual(&cfg, "127.0.0.1", boot()).is_err());
    }

    /// The manual-path interface built from a loopback address (which
    /// resolves to `lo`/`lo0` on every Unix) carries the `manual`
    /// marker and resolves `check_link: true` from the device, matching
    /// BIRD `check link` parity. The startup logger relies
    /// on `manual` (not `name.is_empty()`) to keep the single-socket
    /// log line, so the two assertions together pin both halves of the
    /// fix.
    #[test]
    fn babel_iface_manual_sets_manual_marker_and_check_link() {
        let mut cfg = DaemonConfig::with_defaults();
        cfg.babel_port = 0; // ephemeral - port collisions across tests
        let iface = babel_iface_manual(&cfg, "127.0.0.1", boot()).unwrap();
        assert!(iface.manual, "manual-path interface must carry manual=true");
        assert!(
            !iface.name.is_empty(),
            "loopback must resolve to a named interface (got {:?})",
            iface.name
        );
        assert!(
            iface.check_link,
            "manual path with a resolved device must poll the link (check_link=true)"
        );
        assert!(
            iface.if_index > 0,
            "loopback must resolve to a non-zero kernel index (got {})",
            iface.if_index
        );
    }
}

#[cfg(test)]
mod manual_iface_link_state_tests {
    use super::manual_iface_link_state;
    use std::net::IpAddr;

    /// A loopback address resolves to the system loopback interface
    /// on every platform the project targets - the resolved outcome.
    /// The name is platform-dependent (`lo` on Linux, `lo0` on
    /// macOS/BSDs) so the assertion is on the shape, not the string.
    #[test]
    fn loopback_address_resolves() {
        let local: IpAddr = "127.0.0.1".parse().unwrap();
        let (name, check_link, if_index) = manual_iface_link_state(local);
        assert!(
            !name.is_empty(),
            "loopback must resolve to a named interface"
        );
        assert!(
            check_link,
            "a resolved device must enable the check-link poll"
        );
        assert!(
            if_index > 0,
            "loopback must resolve to a non-zero kernel index (got {if_index})"
        );
    }

    /// An address in TEST-NET-2 (RFC 5737) is guaranteed not to be on
    /// any system interface - the unresolved outcome, which must keep
    /// the historical fallback shape so the manual-path daemon still
    /// runs without a device to poll.
    #[test]
    fn unassigned_address_yields_historical_fallback() {
        let local: IpAddr = "198.51.100.250".parse().unwrap();
        let (name, check_link, if_index) = manual_iface_link_state(local);
        assert!(
            name.is_empty(),
            "an unassigned address must not resolve to a name (got {name:?})"
        );
        assert!(
            !check_link,
            "an unassigned address must not enable the check-link poll"
        );
        assert_eq!(if_index, 0, "an unassigned address must not seed if_index");
    }

    /// A v6 loopback (`::1`) resolves the same way on every platform -
    /// the resolved outcome for the v6 transport path. Guards against
    /// a v4-only implementation of the matcher.
    #[test]
    fn ipv6_loopback_resolves() {
        let local: IpAddr = "::1".parse().unwrap();
        let (name, check_link, if_index) = manual_iface_link_state(local);
        assert!(!name.is_empty(), "::1 must resolve to a named interface");
        assert!(
            check_link,
            "a resolved v6 device must enable the check-link poll"
        );
        assert!(if_index > 0, "::1 must resolve to a non-zero kernel index");
    }

    /// The helper is pure with respect to its inputs - calling it twice
    /// with the same address yields the same triple. This is a
    /// belt-and-braces guard against an accidental mutation of the
    /// system interface list (the helper takes it by value).
    #[test]
    fn repeated_calls_are_stable() {
        let local: IpAddr = "127.0.0.1".parse().unwrap();
        let first = manual_iface_link_state(local);
        let second = manual_iface_link_state(local);
        assert_eq!(first, second);
    }
}

#[cfg(test)]
mod peer_local_address_tests {
    use super::*;
    use crate::daemon_config::{DaemonConfig, PeerSpec};

    /// When the operator did not set `local_address`, the daemon's
    /// `router-id` is the next-best source IP for outbound BGP - it
    /// is a real IPv4 on the host (BGP requires it as the
    /// BGP-IDENTIFIER) and sourcing from it makes the peer's
    /// source-IP match succeed instead of the kernel picking another
    /// interface's source IP.
    #[test]
    fn router_id_is_default_source_when_local_address_unset() {
        let mut cfg = DaemonConfig::with_defaults();
        cfg.router_id = "172.23.10.102".to_string();
        let peer = PeerSpec::default();
        assert_eq!(
            peer_local_address(&cfg, &peer),
            Some(IpAddr::V4([172, 23, 10, 102]))
        );
    }

    /// An explicit `local_address` always wins over the router-id
    /// default - operators with a loopback-anycast source need to
    /// override the inferred value.
    #[test]
    fn explicit_local_address_wins_over_router_id_default() {
        let mut cfg = DaemonConfig::with_defaults();
        cfg.router_id = "172.23.10.102".to_string();
        cfg.local_address = Some("10.0.0.1".to_string());
        let peer = PeerSpec::default();
        assert_eq!(
            peer_local_address(&cfg, &peer),
            Some(IpAddr::V4([10, 0, 0, 1]))
        );
    }

    /// Per-peer `local_address` overrides the per-protocol value,
    /// which overrides the router-id default.
    #[test]
    fn per_peer_local_address_wins_over_protocol_value() {
        let mut cfg = DaemonConfig::with_defaults();
        cfg.router_id = "172.23.10.102".to_string();
        cfg.local_address = Some("10.0.0.1".to_string());
        let peer = PeerSpec {
            local_address: Some("10.0.0.2".to_string()),
            ..PeerSpec::default()
        };
        assert_eq!(
            peer_local_address(&cfg, &peer),
            Some(IpAddr::V4([10, 0, 0, 2]))
        );
    }

    /// `host:port` legacy form still parses out the host portion so
    /// the router-id default survives a config that writes the
    /// listen address into the router-id slot by mistake.
    #[test]
    fn router_id_with_port_suffix_still_parses() {
        let mut cfg = DaemonConfig::with_defaults();
        cfg.router_id = "172.23.10.102:179".to_string();
        let peer = PeerSpec::default();
        assert_eq!(
            peer_local_address(&cfg, &peer),
            Some(IpAddr::V4([172, 23, 10, 102]))
        );
    }

    /// When neither `local_address` nor a usable router-id is
    /// configured, the function falls through to the historical
    /// listen_addr path - no regression for embedders that ship a
    /// bare `--listen` config without `--router-id`.
    #[test]
    fn falls_back_to_listen_addr_when_no_router_id() {
        let mut cfg = DaemonConfig::with_defaults();
        cfg.router_id = String::new();
        cfg.listen_addrs = vec!["0.0.0.0:179".to_string()];
        let peer = PeerSpec::default();
        assert_eq!(
            peer_local_address(&cfg, &peer),
            Some(IpAddr::V4([0, 0, 0, 0]))
        );
    }

    /// An IPv6 dial must use `local_address_v6`, never the IPv4
    /// `local_address`: binding a v4 source on a v6 socket fails with
    /// EINVAL, which the live daemon reported as "local and peer
    /// address families differ" for sessions that never came up.
    #[test]
    fn v6_dial_prefers_local_address_v6() {
        let mut cfg = DaemonConfig::with_defaults();
        cfg.router_id = "172.23.10.102".to_string();
        cfg.local_address = Some("172.23.10.102".to_string());
        cfg.local_address_v6 = Some("fd00:286:11e:2::1".to_string());
        let peer = PeerSpec::default();
        assert_eq!(
            dial_local_address(&cfg, &peer, true),
            Some("fd00:286:11e:2::1".parse::<IpAddr>().unwrap())
        );
        // The v4 transport keeps the v4 source.
        assert_eq!(
            dial_local_address(&cfg, &peer, false),
            Some(IpAddr::V4([172, 23, 10, 102]))
        );
    }

    /// A wrong-family value must be skipped rather than bound. Both
    /// the per-peer and the global slot are checked, for both
    /// transport families.
    #[test]
    fn wrong_family_source_is_ignored() {
        let mut cfg = DaemonConfig::with_defaults();
        cfg.router_id = "172.23.10.102".to_string();
        // Global v4 in the v6 slot: unusable for either family.
        cfg.local_address_v6 = Some("10.9.9.9".to_string());
        let peer = PeerSpec {
            local_address: Some("10.0.0.2".to_string()),
            local_address_v6: Some("10.0.0.3".to_string()),
            ..PeerSpec::default()
        };
        assert_eq!(
            dial_local_address(&cfg, &peer, true),
            None,
            "a v4 value in local_address_v6 must not reach a v6 bind()"
        );
        assert_eq!(
            dial_local_address(&cfg, &peer, false),
            Some(IpAddr::V4([10, 0, 0, 2]))
        );
    }

    /// Legacy configs write the only available source into
    /// `local_address`; a v6 value there is accepted for a v6 dial
    /// and ignored for a v4 one (the transport family decides).
    #[test]
    fn legacy_local_address_is_family_checked() {
        let mut cfg = DaemonConfig::with_defaults();
        cfg.router_id = "172.23.10.102".to_string();
        cfg.local_address = Some("fd00:286:11e:2::1".to_string());
        let peer = PeerSpec::default();
        assert_eq!(
            dial_local_address(&cfg, &peer, true),
            Some("fd00:286:11e:2::1".parse::<IpAddr>().unwrap())
        );
        assert_eq!(
            dial_local_address(&cfg, &peer, false),
            Some(IpAddr::V4([172, 23, 10, 102])),
            "the v6 value is unusable for v4, so the v4 fallback chain applies"
        );
    }

    /// A dual-stack peer with only an IPv4 router-id configured has
    /// no v6 source; returning `None` lets the kernel choose, which
    /// is correct (a router-id is a BGP identifier, not a v6 host
    /// address).
    #[test]
    fn v6_dial_without_v6_source_defers_to_the_kernel() {
        let mut cfg = DaemonConfig::with_defaults();
        cfg.router_id = "172.23.10.102".to_string();
        cfg.local_address = Some("172.23.10.102".to_string());
        cfg.listen_addrs = vec!["0.0.0.0:179".to_string()];
        let peer = PeerSpec::default();
        assert_eq!(dial_local_address(&cfg, &peer, true), None);
    }

    /// Per-peer `local_address_v6` overrides the global value, and
    /// the legacy `host:port` form still parses.
    #[test]
    fn per_peer_v6_source_wins_and_parses_port_form() {
        let mut cfg = DaemonConfig::with_defaults();
        cfg.local_address_v6 = Some("fd00:286:11e:2::1".to_string());
        let peer = PeerSpec {
            local_address_v6: Some("[fd00:286:11e:2::2]:1790".to_string()),
            ..PeerSpec::default()
        };
        assert_eq!(
            dial_local_address(&cfg, &peer, true),
            Some("fd00:286:11e:2::2".parse::<IpAddr>().unwrap())
        );
    }
}

#[cfg(test)]
mod kernel_mirror_tests {
    use super::*;
    use lr_core::attr::Attributes;
    use lr_core::rib::{Preference, Protocol, Route, RouteKey, RouteOrigin};
    use lr_osroute::{KernelRoute, OsRouteError, OsRouteTable, ResolvedNexthop};

    #[derive(Debug, Clone, PartialEq, Eq)]
    enum Operation {
        Add(Prefix, IpAddr, u32, Option<IpAddr>),
        AddBlackhole(Prefix, Option<IpAddr>),
        Delete(Prefix),
    }

    struct RecordingTable {
        operations: Arc<Mutex<Vec<Operation>>>,
    }

    impl OsRouteTable for RecordingTable {
        type Error = OsRouteError;

        fn add_route(
            &mut self,
            prefix: Prefix,
            next_hop: IpAddr,
            if_index: u32,
        ) -> Result<(), Self::Error> {
            self.operations
                .lock()
                .unwrap()
                .push(Operation::Add(prefix, next_hop, if_index, None));
            Ok(())
        }

        fn add_route_tagged_prefsrc(
            &mut self,
            prefix: Prefix,
            next_hop: IpAddr,
            if_index: u32,
            protocol: Protocol,
            prefsrc: Option<IpAddr>,
        ) -> Result<(), Self::Error> {
            let _ = protocol;
            self.operations
                .lock()
                .unwrap()
                .push(Operation::Add(prefix, next_hop, if_index, prefsrc));
            Ok(())
        }

        fn add_blackhole_route(&mut self, prefix: Prefix) -> Result<(), Self::Error> {
            self.add_blackhole_route_prefsrc(prefix, None)
        }

        fn add_blackhole_route_prefsrc(
            &mut self,
            prefix: Prefix,
            prefsrc: Option<IpAddr>,
        ) -> Result<(), Self::Error> {
            self.operations
                .lock()
                .unwrap()
                .push(Operation::AddBlackhole(prefix, prefsrc));
            Ok(())
        }

        fn delete_route(&mut self, prefix: Prefix) -> Result<(), Self::Error> {
            self.operations
                .lock()
                .unwrap()
                .push(Operation::Delete(prefix));
            Ok(())
        }

        fn list_routes(&mut self) -> Result<Vec<KernelRoute>, Self::Error> {
            Ok(Vec::new())
        }
    }

    fn route(protocol: Protocol, octet: u8) -> Route {
        let prefix = Prefix::new_v4([10, octet, 0, 0], 16);
        Route {
            key: RouteKey::new(prefix, NlriFamily::IPV4_UNICAST),
            origin: RouteOrigin {
                proto: u32::from(octet) + 10,
                peer: 1,
            },
            protocol,
            preference: Preference::new(protocol.default_admin_distance(), 10),
            next_hop: Some(IpAddr::V4([192, 0, 2, octet])),
            attributes: Attributes::new(),
            age_ms: 0,
            path_id: 0,
            tag: None,
        }
    }

    #[test]
    fn every_routing_protocol_uses_the_kernel_mirror() {
        let operations = Arc::new(Mutex::new(Vec::new()));
        let mut mirror = KernelMirror::with_ip_table(Box::new(RecordingTable {
            operations: Arc::clone(&operations),
        }));
        let routes = [
            route(Protocol::Bgp, 1),
            route(Protocol::Ospfv2, 2),
            route(Protocol::Ospfv3, 3),
            route(Protocol::Babel, 4),
        ];

        let mut events: Vec<_> = routes
            .iter()
            .cloned()
            .map(RouterEvent::RouteInstalled)
            .collect();
        events.extend(
            routes
                .iter()
                .map(|route| RouterEvent::RouteWithdrawn(route.key.clone())),
        );
        mirror.apply(&events);

        let operations = operations.lock().unwrap();
        assert_eq!(operations.len(), 8);
        for (index, route) in routes.iter().enumerate() {
            assert_eq!(
                operations[index],
                Operation::Add(route.key.prefix, route.next_hop.unwrap(), 0, None)
            );
            assert_eq!(
                operations[index + routes.len()],
                Operation::Delete(route.key.prefix)
            );
        }
    }

    /// A recursive next hop that the FIB cannot resolve yet is parked
    /// and retried; once the underlay route exists the install goes
    /// through the resolved gateway/interface. This is the BGP-full-
    /// table-before-Babel startup race.
    #[test]
    fn unresolved_next_hop_is_deferred_and_retried() {
        struct RetryTable {
            operations: Arc<Mutex<Vec<Operation>>>,
            calls: Arc<std::sync::atomic::AtomicUsize>,
        }
        impl OsRouteTable for RetryTable {
            type Error = OsRouteError;
            fn resolves_nexthops(&self) -> bool {
                true
            }
            fn resolve_nexthop(
                &mut self,
                _addr: IpAddr,
            ) -> Result<Option<ResolvedNexthop>, Self::Error> {
                // First lookup: the underlay is not there yet.
                if self
                    .calls
                    .fetch_add(1, std::sync::atomic::Ordering::Relaxed)
                    == 0
                {
                    return Ok(None);
                }
                Ok(Some(ResolvedNexthop {
                    if_index: 7,
                    gateway: Some(IpAddr::V6([
                        0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 4,
                    ])),
                }))
            }
            fn add_route(
                &mut self,
                prefix: Prefix,
                next_hop: IpAddr,
                if_index: u32,
            ) -> Result<(), Self::Error> {
                self.add_route_tagged_prefsrc(prefix, next_hop, if_index, Protocol::Bgp, None)
            }
            fn add_route_tagged_prefsrc(
                &mut self,
                prefix: Prefix,
                next_hop: IpAddr,
                if_index: u32,
                _protocol: Protocol,
                prefsrc: Option<IpAddr>,
            ) -> Result<(), Self::Error> {
                self.operations
                    .lock()
                    .unwrap()
                    .push(Operation::Add(prefix, next_hop, if_index, prefsrc));
                Ok(())
            }
            fn add_blackhole_route(&mut self, _prefix: Prefix) -> Result<(), Self::Error> {
                Ok(())
            }
            fn delete_route(&mut self, _prefix: Prefix) -> Result<(), Self::Error> {
                Ok(())
            }
            fn list_routes(&mut self) -> Result<Vec<KernelRoute>, Self::Error> {
                Ok(Vec::new())
            }
        }

        let operations = Arc::new(Mutex::new(Vec::new()));
        let calls = Arc::new(std::sync::atomic::AtomicUsize::new(0));
        let mut mirror = KernelMirror::with_ip_table(Box::new(RetryTable {
            operations: Arc::clone(&operations),
            calls: Arc::clone(&calls),
        }));
        let route = route(Protocol::Bgp, 1);
        let prefix = route.key.prefix;
        mirror.apply(&[RouterEvent::RouteInstalled(route)]);
        assert!(
            operations.lock().unwrap().is_empty(),
            "unresolved next hop must not reach add_route"
        );
        assert_eq!(mirror.pending.len(), 1);

        mirror.retry_pending();
        let ops = operations.lock().unwrap();
        assert_eq!(ops.len(), 1);
        assert_eq!(
            ops[0],
            Operation::Add(
                prefix,
                IpAddr::V6([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 4]),
                7,
                None
            )
        );
        assert!(mirror.pending.is_empty());
    }

    /// A withdrawal cancels a deferred install - the prefix must not
    /// reappear in the FIB when the underlay later converges.
    #[test]
    fn withdrawal_cancels_a_deferred_install() {
        struct NeverResolves {
            adds: Arc<Mutex<usize>>,
        }
        impl OsRouteTable for NeverResolves {
            type Error = OsRouteError;
            fn resolves_nexthops(&self) -> bool {
                true
            }
            fn resolve_nexthop(
                &mut self,
                _addr: IpAddr,
            ) -> Result<Option<ResolvedNexthop>, Self::Error> {
                Ok(None)
            }
            fn add_route(
                &mut self,
                _prefix: Prefix,
                _next_hop: IpAddr,
                _if_index: u32,
            ) -> Result<(), Self::Error> {
                *self.adds.lock().unwrap() += 1;
                Ok(())
            }
            fn add_blackhole_route(&mut self, _prefix: Prefix) -> Result<(), Self::Error> {
                Ok(())
            }
            fn delete_route(&mut self, _prefix: Prefix) -> Result<(), Self::Error> {
                Ok(())
            }
            fn list_routes(&mut self) -> Result<Vec<KernelRoute>, Self::Error> {
                Ok(Vec::new())
            }
        }

        let adds = Arc::new(Mutex::new(0usize));
        let mut mirror = KernelMirror::with_ip_table(Box::new(NeverResolves {
            adds: Arc::clone(&adds),
        }));
        let route = route(Protocol::Bgp, 1);
        let key = route.key.clone();
        mirror.apply(&[RouterEvent::RouteInstalled(route)]);
        assert_eq!(mirror.pending.len(), 1);
        mirror.apply(&[RouterEvent::RouteWithdrawn(key)]);
        assert!(mirror.pending.is_empty());
        mirror.retry_pending();
        assert_eq!(*adds.lock().unwrap(), 0);
    }

    /// A blackhole static route (next_hop = None, protocol = Static)
    /// reaches the kernel via `add_blackhole_route` - not via
    /// `add_route(None, ...)`: the daemon's KernelMirror::apply must have
    /// a blackhole path instead of skipping every None-next-hop route
    /// (which would silently drop the static discard).
    #[test]
    fn blackhole_static_routes_use_add_blackhole_route() {
        let operations: Arc<Mutex<Vec<Operation>>> = Arc::new(Mutex::new(Vec::new()));
        let mut mirror = KernelMirror::with_ip_table(Box::new(RecordingTable {
            operations: Arc::clone(&operations),
        }));
        let prefix = Prefix::new_v4([192, 0, 2, 0], 24);
        let route = Route {
            key: RouteKey::new(prefix, NlriFamily::IPV4_UNICAST),
            origin: RouteOrigin { proto: 2, peer: 0 },
            protocol: Protocol::Static,
            preference: Preference::new(1, 10),
            next_hop: None,
            attributes: Attributes::new(),
            age_ms: 0,
            path_id: 0,
            tag: None,
        };
        mirror.apply(&[RouterEvent::RouteInstalled(route)]);
        let ops = operations.lock().unwrap();
        assert_eq!(ops.len(), 1);
        assert_eq!(ops[0], Operation::AddBlackhole(prefix, None));
    }

    /// A connected route (next_hop = None, protocol = Connected) must
    /// NOT reach the kernel - the kernel already has it from the
    /// interface assignment; installing every None-next-hop route as
    /// blackhole would break OSPF HELLO reception on the interface's
    /// own prefix.
    #[test]
    fn connected_routes_with_none_next_hop_are_skipped() {
        let operations: Arc<Mutex<Vec<Operation>>> = Arc::new(Mutex::new(Vec::new()));
        let mut mirror = KernelMirror::with_ip_table(Box::new(RecordingTable {
            operations: Arc::clone(&operations),
        }));
        let prefix = Prefix::new_v4([10, 99, 1, 0], 24);
        let route = Route {
            key: RouteKey::new(prefix, NlriFamily::IPV4_UNICAST),
            origin: RouteOrigin { proto: 0, peer: 0 },
            protocol: Protocol::Connected,
            preference: Preference::new(0, 0),
            next_hop: None,
            attributes: Attributes::new(),
            age_ms: 0,
            path_id: 0,
            tag: None,
        };
        mirror.apply(&[RouterEvent::RouteInstalled(route)]);
        let ops = operations.lock().unwrap();
        assert!(
            ops.is_empty(),
            "connected route must not be installed or blackholed, got: {ops:?}"
        );
    }

    /// A connected route that *does* carry a next hop (the shape
    /// `install_connected` produces) must be skipped as well: a
    /// gateway route whose next hop equals its destination prefix is
    /// rejected by the kernel with EINVAL. This is the live failure -
    /// every IPv6 link prefix produced `route install failed for
    /// fd00:286:11e:19::/64 via fd00:286:11e:19:: oif 0: error -22`.
    #[test]
    fn connected_routes_with_a_gateway_are_skipped() {
        let operations: Arc<Mutex<Vec<Operation>>> = Arc::new(Mutex::new(Vec::new()));
        let mut mirror = KernelMirror::with_ip_table(Box::new(RecordingTable {
            operations: Arc::clone(&operations),
        }));
        let prefix: Prefix = "fd00:286:11e:19::/64".parse().unwrap();
        let route = Route {
            key: RouteKey::new(prefix, NlriFamily::IPV6_UNICAST),
            origin: RouteOrigin { proto: 0, peer: 0 },
            protocol: Protocol::Connected,
            preference: Preference::new(0, 0),
            next_hop: Some("fd00:286:11e:19::".parse::<IpAddr>().unwrap()),
            attributes: Attributes::new(),
            age_ms: 0,
            path_id: 0,
            tag: None,
        };
        mirror.apply(&[RouterEvent::RouteInstalled(route.clone())]);
        mirror.apply(&[RouterEvent::RouteWithdrawn(route.key)]);
        let ops = operations.lock().unwrap();
        assert!(
            ops.is_empty(),
            "connected routes own the kernel row; the mirror must not \
             install or delete them, got: {ops:?}"
        );
    }

    /// `[kernel] export_filter` keeps a route in the Loc-RIB (for BGP
    /// export) while refusing its FIB install - BIRD's `protocol
    /// kernel { export filter { if proto = "static" then reject; } }`.
    /// The live use is a static blackhole anchor that covers a peer's
    /// transport address: installing it makes `connect()` fail with
    /// EINVAL on Linux.
    #[test]
    fn kernel_export_filter_blocks_the_fib_install() {
        let cfg = DaemonConfig {
            filters: vec![crate::daemon_config::FilterSpec {
                name: Some("kernel-out".into()),
                body: Some(r#"if proto == "static" then reject; accept;"#.into()),
                description: None,
            }],
            kernel_export_filter: Some("kernel-out".into()),
            ..DaemonConfig::default()
        };
        let roa = std::sync::Arc::new(lr_bgp::RoaStore::new());
        let filter = crate::daemon_policy::build_kernel_filter(&cfg, &roa)
            .expect("the filter compiles")
            .expect("a filter is configured");

        let operations = Arc::new(Mutex::new(Vec::new()));
        let mut mirror = KernelMirror::with_ip_table_and_filter(
            Box::new(RecordingTable {
                operations: Arc::clone(&operations),
            }),
            Some(filter),
        );
        // A blackhole static route: rejected before add_blackhole_route.
        let mut static_route = route(Protocol::Static, 7);
        static_route.next_hop = None;
        mirror.apply(&[RouterEvent::RouteInstalled(static_route)]);
        assert!(
            operations.lock().unwrap().is_empty(),
            "the static anchor must not reach the FIB"
        );
        // A BGP route with the same filter in place still installs.
        let bgp_route = route(Protocol::Bgp, 8);
        mirror.apply(&[RouterEvent::RouteInstalled(bgp_route.clone())]);
        let ops = operations.lock().unwrap();
        assert_eq!(ops.len(), 1, "got: {ops:?}");
        assert_eq!(
            ops[0],
            Operation::Add(bgp_route.key.prefix, bgp_route.next_hop.unwrap(), 0, None)
        );
    }

    /// A filtered route never reaches the FIB, so a later withdrawal
    /// must not issue a blind delete for it.
    #[test]
    fn filtered_route_withdrawal_does_not_delete() {
        let cfg = DaemonConfig {
            filters: vec![crate::daemon_config::FilterSpec {
                name: Some("kernel-out".into()),
                body: Some("reject;".into()),
                description: None,
            }],
            kernel_export_filter: Some("kernel-out".into()),
            ..DaemonConfig::default()
        };
        let roa = std::sync::Arc::new(lr_bgp::RoaStore::new());
        let filter = crate::daemon_policy::build_kernel_filter(&cfg, &roa)
            .unwrap()
            .unwrap();
        let operations = Arc::new(Mutex::new(Vec::new()));
        let mut mirror = KernelMirror::with_ip_table_and_filter(
            Box::new(RecordingTable {
                operations: Arc::clone(&operations),
            }),
            Some(filter),
        );
        let r = route(Protocol::Bgp, 9);
        mirror.apply(&[RouterEvent::RouteInstalled(r.clone())]);
        mirror.apply(&[RouterEvent::RouteWithdrawn(r.key)]);
        assert!(
            operations.lock().unwrap().is_empty(),
            "no install means no delete"
        );
    }

    /// A registered v4 next hop pins the egress interface of the
    /// install - the rc.4 Windows production defect: a Babel route
    /// learned over a tunnel whose v4-in-v6 next hop (the AE 1
    /// NextHop TLV value) was resolved by the kernel's longest-prefix
    /// against an APIPA 169.254.0.0/16 connected route on an
    /// unrelated adapter, so every learned route egressed the wrong
    /// interface and the BGP sessions above them never connected. The
    /// mirror must consult the registry for v4 gateways too instead of
    /// passing `oif 0` and deferring to that wrong resolution.
    #[test]
    fn registered_v4_nexthop_pins_the_egress_interface() {
        let operations: Arc<Mutex<Vec<Operation>>> = Arc::new(Mutex::new(Vec::new()));
        let mut mirror = KernelMirror::with_ip_table(Box::new(RecordingTable {
            operations: Arc::clone(&operations),
        }));
        let next_hop = IpAddr::V4([169, 254, 1, 6]); // the peer's v4 on the babel link
        register_nexthop_oif(next_hop, 58); // the tunnel's ifindex
        let prefix = Prefix::new_v4([172, 23, 10, 98], 32);
        let route = Route {
            key: RouteKey::new(prefix, NlriFamily::IPV4_UNICAST),
            origin: RouteOrigin { proto: 4, peer: 6 },
            protocol: Protocol::Babel,
            preference: Preference::new(120, 256),
            next_hop: Some(next_hop),
            attributes: Attributes::new(),
            age_ms: 0,
            path_id: 0,
            tag: None,
        };
        mirror.apply(&[RouterEvent::RouteInstalled(route)]);
        let ops = operations.lock().unwrap();
        assert_eq!(ops.len(), 1, "got: {ops:?}");
        assert_eq!(
            ops[0],
            Operation::Add(prefix, next_hop, 58, None),
            "the install must carry the session's egress interface, not oif 0"
        );
        // Cleanup: the registry is process-global.
        nexthop_oifs().lock().unwrap().remove(&next_hop);
    }

    /// An unregistered v4 next hop keeps `oif 0` - the kernel's own
    /// recursive resolution is correct for ordinary BGP gateways.
    #[test]
    fn unregistered_v4_nexthop_leaves_egress_to_the_kernel() {
        let operations: Arc<Mutex<Vec<Operation>>> = Arc::new(Mutex::new(Vec::new()));
        let mut mirror = KernelMirror::with_ip_table(Box::new(RecordingTable {
            operations: Arc::clone(&operations),
        }));
        let next_hop = IpAddr::V4([172, 23, 10, 98]);
        let prefix = Prefix::new_v4([172, 23, 10, 104], 32);
        let route = Route {
            key: RouteKey::new(prefix, NlriFamily::IPV4_UNICAST),
            origin: RouteOrigin { proto: 0, peer: 1 },
            protocol: Protocol::Bgp,
            preference: Preference::new(20, 0),
            next_hop: Some(next_hop),
            attributes: Attributes::new(),
            age_ms: 0,
            path_id: 0,
            tag: None,
        };
        mirror.apply(&[RouterEvent::RouteInstalled(route)]);
        let ops = operations.lock().unwrap();
        assert_eq!(ops.len(), 1, "got: {ops:?}");
        assert_eq!(ops[0], Operation::Add(prefix, next_hop, 0, None));
    }

    // ---- Preferred-source (BIRD `krt_prefsrc`) plumbing ------------------

    /// The mirror stamps the configured local address as the preferred
    /// source of every FIB row, family-matched: `local_address` for the
    /// v4 rows (including Babel's v4-over-v6 next-hop shape),
    /// `local_address_v6` for the v6 rows.
    #[test]
    fn mirror_stamps_per_family_prefsrc_on_installs() {
        let operations: Arc<Mutex<Vec<Operation>>> = Arc::new(Mutex::new(Vec::new()));
        let mut mirror = KernelMirror::with_ip_table_and_prefsrc(
            Box::new(RecordingTable {
                operations: Arc::clone(&operations),
            }),
            KernelPrefsrc {
                v4: Some(IpAddr::V4([172, 23, 10, 115])),
                v6: Some(IpAddr::V6([
                    0xfd, 0, 0, 0x11, 0x9e, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x19,
                ])),
            },
        );
        let v4_prefix = Prefix::new_v4([10, 9, 0, 0], 16);
        let v6_prefix: Prefix = "fd00:286:11e:19::/64".parse().unwrap();
        let v4_nh = IpAddr::V6([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 8]);
        let v6_nh = IpAddr::V6([0xfd, 0, 0, 0x11, 0x9e, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 3]);
        let route_for = |prefix: Prefix, nh: IpAddr| Route {
            key: RouteKey::new(
                prefix,
                if prefix.is_ipv6() {
                    NlriFamily::IPV6_UNICAST
                } else {
                    NlriFamily::IPV4_UNICAST
                },
            ),
            origin: RouteOrigin { proto: 0, peer: 0 },
            protocol: Protocol::Bgp,
            preference: Preference::new(20, 0),
            next_hop: Some(nh),
            attributes: Attributes::new(),
            age_ms: 0,
            path_id: 0,
            tag: None,
        };
        mirror.apply(&[
            RouterEvent::RouteInstalled(route_for(v4_prefix, v4_nh)),
            RouterEvent::RouteInstalled(route_for(v6_prefix, v6_nh)),
        ]);
        let ops = operations.lock().unwrap();
        assert_eq!(
            ops.as_slice(),
            &[
                Operation::Add(v4_prefix, v4_nh, 0, Some(IpAddr::V4([172, 23, 10, 115])),),
                Operation::Add(
                    v6_prefix,
                    v6_nh,
                    0,
                    Some(IpAddr::V6([
                        0xfd, 0, 0, 0x11, 0x9e, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x19,
                    ])),
                ),
            ],
            "the v4 row carries local_address, the v6 row carries local_address_v6"
        );
    }

    /// With no configured `local_address` a FIB row installs with no
    /// preferred source - the kernel picks one, as BIRD does when the
    /// export filter leaves `krt_prefsrc` unset.
    #[test]
    fn mirror_installs_without_prefsrc_when_unconfigured() {
        let operations: Arc<Mutex<Vec<Operation>>> = Arc::new(Mutex::new(Vec::new()));
        let mut mirror = KernelMirror::with_ip_table_and_prefsrc(
            Box::new(RecordingTable {
                operations: Arc::clone(&operations),
            }),
            KernelPrefsrc::default(),
        );
        let r = route(Protocol::Bgp, 1);
        mirror.apply(&[RouterEvent::RouteInstalled(r.clone())]);
        let ops = operations.lock().unwrap();
        assert_eq!(
            ops.as_slice(),
            &[Operation::Add(r.key.prefix, r.next_hop.unwrap(), 0, None)]
        );
    }

    /// `KernelPrefsrc::from_config` keeps the value family-matched: the
    /// kernel requires the preferred source to be same-family as the
    /// FIB row, so a v4 `local_address` configured for v6-only rows is
    /// dropped rather than stamped on a v6 row.
    #[test]
    fn kernel_prefsrc_from_config_is_family_matched() {
        let v4 = "172.23.10.115";
        let v6 = "fd00:286:11e:19::";
        let cases = [
            // (local_address, local_address_v6, expected v4, expected v6)
            (Some(v4), Some(v6), Some(v4), Some(v6)),
            (None, Some(v6), None, Some(v6)),
            (Some(v4), None, Some(v4), None),
            // A v6 `local_address` is the fallback for v6 rows when
            // `local_address_v6` is unset, but not for v4 rows.
            (Some(v6), None, None, Some(v6)),
            (None, None, None, None),
        ];
        for (addr, addr_v6, want_v4, want_v6) in cases {
            let cfg = DaemonConfig {
                local_address: addr.map(str::to_string),
                local_address_v6: addr_v6.map(str::to_string),
                ..DaemonConfig::default()
            };
            let got = KernelPrefsrc::from_config(&cfg);
            let parse = |a: Option<&str>| a.and_then(|s| s.parse::<IpAddr>().ok());
            assert_eq!(got.v4, parse(want_v4), "local_address = {addr:?}");
            assert_eq!(got.v6, parse(want_v6), "local_address_v6 = {addr_v6:?}");
        }
    }

    /// The registry API never pins a zero interface (the "unresolved"
    /// sentinel) and overwrites stale mappings.
    #[test]
    fn registry_never_pins_zero_and_overwrites() {
        let nh = IpAddr::V4([169, 254, 200, 1]);
        register_nexthop_oif(nh, 0);
        assert_eq!(nexthop_oif(&nh), 0);
        register_nexthop_oif(nh, 9);
        assert_eq!(nexthop_oif(&nh), 9);
        register_nexthop_oif(nh, 10);
        assert_eq!(nexthop_oif(&nh), 10);
        nexthop_oifs().lock().unwrap().remove(&nh);
    }
    /// An LSP head (a prefix this mirror installed through
    /// `add_encap_route`) withdraws through the encap arm: the plain
    /// row was never installed for it, so the withdrawal must not
    /// spend the plain delete either - it records nothing in the
    /// mock table and clears the head marker. A prefix the mirror
    /// installed plainly still withdraws through the plain delete.
    /// The kernel call itself needs a live MPLS socket, so the test
    /// pins the arm dispatch and the bookkeeping (the
    /// `tests/interop/mpls_lsp.sh` phase-2c lab pins the live delete
    /// against the real netlink).
    #[cfg(target_os = "linux")]
    #[test]
    fn lsp_head_withdrawal_takes_the_encap_arm() {
        let operations = Arc::new(Mutex::new(Vec::new()));
        let mut mirror = KernelMirror::with_ip_table(Box::new(RecordingTable {
            operations: Arc::clone(&operations),
        }));
        let encap_prefix: Prefix = "203.0.113.0/24".parse().unwrap();
        let plain_prefix: Prefix = "198.51.100.0/24".parse().unwrap();
        mirror.heads.insert(encap_prefix);
        mirror.installed.insert(plain_prefix);

        mirror.apply(&[
            RouterEvent::RouteWithdrawn(RouteKey::new(encap_prefix, NlriFamily::IPV4_UNICAST)),
            RouterEvent::RouteWithdrawn(RouteKey::new(plain_prefix, NlriFamily::IPV4_UNICAST)),
        ]);

        assert!(
            !mirror.heads.contains(&encap_prefix),
            "the withdrawal consumed the head marker"
        );
        assert!(!mirror.installed.contains(&plain_prefix));
        let ops = operations.lock().unwrap();
        let plain_deletes: Vec<Prefix> = ops
            .iter()
            .filter_map(|op| match op {
                Operation::Delete(p) => Some(*p),
                _ => None,
            })
            .collect();
        assert_eq!(
            plain_deletes,
            vec![plain_prefix],
            "the encap-shape prefix owes no plain delete"
        );
    }

    /// A plain or blackhole install over a prefix that previously held
    /// an LSP head clears the stale encap marker: the kernel row the
    /// plain install replaced was the encap route (NLM_F_REPLACE), so
    /// a later withdrawal must spend the plain delete, not an encap
    /// one.
    #[cfg(target_os = "linux")]
    #[test]
    fn plain_install_transitions_away_from_the_lsp_head_marker() {
        let operations = Arc::new(Mutex::new(Vec::new()));
        let mut mirror = KernelMirror::with_ip_table(Box::new(RecordingTable {
            operations: Arc::clone(&operations),
        }));
        let prefix: Prefix = "203.0.113.0/24".parse().unwrap();
        mirror.heads.insert(prefix);

        let r = Route {
            key: RouteKey::new(prefix, NlriFamily::IPV4_UNICAST),
            origin: RouteOrigin { proto: 2, peer: 1 },
            protocol: Protocol::Bgp,
            preference: Preference::new(lr_core::rib::BGP_ADMIN_DISTANCE_LOCAL, 10),
            next_hop: Some(IpAddr::V4([192, 0, 2, 9])),
            attributes: Attributes::new(),
            age_ms: 0,
            path_id: 0,
            tag: None,
        };
        // No MPLS socket is attached, so the Push classification falls
        // through to the plain install - the same replace semantics the
        // kernel applies when both shapes exist.
        mirror.apply(&[RouterEvent::RouteInstalled(r)]);

        assert!(
            !mirror.heads.contains(&prefix),
            "the plain install retired the encap marker"
        );
        assert!(mirror.installed.contains(&prefix));
        mirror.apply(&[RouterEvent::RouteWithdrawn(RouteKey::new(
            prefix,
            NlriFamily::IPV4_UNICAST,
        ))]);
        let ops = operations.lock().unwrap();
        assert!(
            ops.iter()
                .any(|op| matches!(op, Operation::Delete(p) if *p == prefix)),
            "the withdrawal after the shape transition spends the plain delete"
        );
    }
    /// The reconciliation pass re-applies the Loc-RIB's best paths
    /// through the same install arm, so a route whose re-advertisement
    /// the bus dropped is repaired (a replace-shaped re-install with
    /// the fresh next hop) and a route whose install was dropped
    /// entirely lands. BIRD's krt runs this diff periodically; lr runs
    /// it when the drop counter rises.
    #[test]
    fn reconcile_repairs_a_stale_next_hop_and_installs_a_missed_route() {
        let operations: Arc<Mutex<Vec<Operation>>> = Arc::new(Mutex::new(Vec::new()));
        let mut mirror = KernelMirror::with_ip_table(Box::new(RecordingTable {
            operations: Arc::clone(&operations),
        }));
        let original = route(Protocol::Bgp, 1);
        mirror.apply(&[RouterEvent::RouteInstalled(original.clone())]);
        // The bus then dropped the re-advertisement (next hop moved)
        // and a fresh prefix altogether.
        let mut moved = original.clone();
        moved.next_hop = Some(IpAddr::V4([192, 0, 2, 200]));
        let fresh = route(Protocol::Ospfv2, 2);
        let rib = lr_rib::LocRib::new();
        assert!(rib.install(moved.clone()));
        assert!(rib.install(fresh.clone()));

        mirror.reconcile(&rib);

        let ops = operations.lock().unwrap();
        assert_eq!(
            ops.as_slice(),
            &[
                Operation::Add(original.key.prefix, original.next_hop.unwrap(), 0, None),
                Operation::Add(moved.key.prefix, moved.next_hop.unwrap(), 0, None),
                Operation::Add(fresh.key.prefix, fresh.next_hop.unwrap(), 0, None),
            ],
            "the stale row re-applies with the fresh next hop and the \
             missed route installs"
        );
    }

    /// The other half of the diff: a prefix the mirror installed whose
    /// Loc-RIB entry is gone (its withdrawal was the dropped event)
    /// is deleted through the same withdraw arm - only rows the mirror
    /// owns, never the kernel's connected rows.
    #[test]
    fn reconcile_withdraws_rows_the_rib_no_longer_holds() {
        let operations: Arc<Mutex<Vec<Operation>>> = Arc::new(Mutex::new(Vec::new()));
        let mut mirror = KernelMirror::with_ip_table(Box::new(RecordingTable {
            operations: Arc::clone(&operations),
        }));
        let gone_a = route(Protocol::Bgp, 1);
        let gone_b = route(Protocol::Bgp, 2);
        mirror.apply(&[
            RouterEvent::RouteInstalled(gone_a.clone()),
            RouterEvent::RouteInstalled(gone_b.clone()),
        ]);
        let survivor = route(Protocol::Ospfv2, 3);
        let rib = lr_rib::LocRib::new();
        assert!(rib.install(survivor.clone()));

        mirror.reconcile(&rib);

        let ops = operations.lock().unwrap();
        // The survivor's install precedes the stale withdrawals (the
        // desired set is applied first), and the two withdrawals land
        // in the mirror-held iteration order - compare as a set.
        let add_at = ops
            .iter()
            .position(|op| {
                *op == Operation::Add(survivor.key.prefix, survivor.next_hop.unwrap(), 0, None)
            })
            .expect("the survivor installs");
        let deletes: Vec<Prefix> = ops
            .iter()
            .filter_map(|op| match op {
                Operation::Delete(p) => Some(*p),
                _ => None,
            })
            .collect();
        assert_eq!(
            deletes.len(),
            2,
            "both dropped withdrawals are replayed, got: {ops:?}"
        );
        assert!(deletes.contains(&gone_a.key.prefix));
        assert!(deletes.contains(&gone_b.key.prefix));
        assert!(
            ops.iter()
                .position(|op| matches!(op, Operation::Delete(_)))
                .unwrap()
                > add_at,
            "the installs run before the withdrawals"
        );
        assert_eq!(ops.len(), 5, "exactly two adds, one re-add and two deletes");
    }

    /// The reconciliation keeps the two guards a live event enjoys: a
    /// learned route for a prefix the kernel holds as connected never
    /// replaces the on-link row, and a Connected-protocol route never
    /// reaches the kernel at all.
    #[test]
    fn reconcile_never_touches_kernel_owned_rows() {
        let operations: Arc<Mutex<Vec<Operation>>> = Arc::new(Mutex::new(Vec::new()));
        let mut mirror = KernelMirror::with_ip_table(Box::new(RecordingTable {
            operations: Arc::clone(&operations),
        }));
        mirror.connected.insert(Prefix::new_v4([10, 9, 0, 0], 16));
        let learned = route(Protocol::Bgp, 9);
        let connected = route(Protocol::Connected, 8);
        let rib = lr_rib::LocRib::new();
        assert!(rib.install(learned));
        assert!(rib.install(connected));

        mirror.reconcile(&rib);

        let ops = operations.lock().unwrap();
        assert!(
            ops.is_empty(),
            "no kernel-owned row is replaced and no connected route \
             installs, got: {ops:?}"
        );
    }

    /// Without `[kernel] install` the mirror holds no table: the
    /// reconciliation is inert instead of panicking on the empty half.
    #[test]
    fn reconcile_is_inert_without_a_kernel_table() {
        let mut mirror = KernelMirror::new(false, None, KernelPrefsrc::default());
        let rib = lr_rib::LocRib::new();
        assert!(rib.install(route(Protocol::Bgp, 1)));
        mirror.reconcile(&rib); // must not panic
        assert!(mirror.installed.is_empty());
    }
}

#[cfg(test)]
mod source_diagnostic_tests {
    use super::*;

    /// `diagnose_source_address` must not panic when the peer has no
    /// `local_address` configured - the diagnostic is a no-op in that
    /// case. This pins the "hint, not a gate" contract: the daemon
    /// runs unconditionally, the diagnostic only adds information.
    #[test]
    fn diagnose_source_address_no_local_is_no_op() {
        let cfg = DaemonConfig {
            local_as: 64512,
            router_id: "10.0.0.1".into(),
            ..DaemonConfig::default()
        };
        // No local_address configured anywhere - the diagnostic must
        // return without panicking.
        let spec = PeerSpec {
            remote: Some("127.0.0.1:179".into()),
            ..PeerSpec::default()
        };
        let auth = TcpAuth::default();
        let gtsm = Gtsm::default();
        let entry = PeerEntry {
            spec,
            handle: SessionHandle(0),
            handle_in: None,
            auth,
            gtsm,
            bfd: None,
            busy: Arc::new(AtomicBool::new(false)),
            stop: std::sync::Arc::new(std::sync::atomic::AtomicBool::new(false)),
            connector_gen: std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0)),
            connector_exited: std::sync::Arc::new(std::sync::atomic::AtomicU64::new(0)),
            outbound_lost_collision: Arc::new(AtomicBool::new(false)),
            admin_down: false,
            bfd_strict_mode: false,
        };
        // The function returns (); the test is that it does not panic.
        diagnose_source_address(&cfg, &entry);
    }
}

#[cfg(test)]
mod babel_retraction_tests {
    use super::*;
    use lr_babel::message::{Hello, Ihu, NextHop, RouterId as RouterIdTlv, Update};
    use lr_babel::tlv::{Tlv, TlvType};

    /// A peer frame announcing `prefix` (24) on behalf of `router_id`:
    /// Hello + IHU (the peer's rxcost toward us - no IHU, no accepted
    /// Update) + Router-Id + Next Hop + Update, the daemon wire shape.
    fn peer_frame(router_id: [u8; 8], prefix: [u8; 3], seqno: u16, metric: u16) -> Vec<u8> {
        let mut frame = lr_babel::BabelFrame::empty();
        frame
            .body
            .push(Tlv::new(TlvType::Hello, Hello::new(seqno, 100).encode()));
        frame
            .body
            .push(Tlv::new(TlvType::Ihu, Ihu::new(96, 300).encode()));
        frame.body.push(Tlv::new(
            TlvType::RouterId,
            RouterIdTlv { id: router_id }.encode().to_vec(),
        ));
        frame.body.push(Tlv::new(
            TlvType::NextHop,
            NextHop {
                ae: 1,
                address: IpAddr::V4([127, 0, 0, 1]),
            }
            .encode(),
        ));
        frame.body.push(Tlv::new(
            TlvType::Update,
            Update {
                ae: 1,
                flags: 0,
                prefix_len: 24,
                omitted: 0,
                interval_cs: 300,
                seqno,
                metric,
                prefix: prefix.to_vec(),
                src_prefix_len: 0,
                src_prefix: Vec::new(),
            }
            .encode(),
        ));
        lr_babel::BabelCodec::new().encode_vec(&frame).unwrap()
    }

    /// A v4-transport interface on loopback: a real unicast socket (the
    /// struct embeds one), no multicast, no auth, `next_hop_v4` set -
    /// the shape `babel_iface_manual` builds for a v4 local address.
    /// Bound to 127.0.0.1 (not 127.0.0.2): macOS only configures
    /// 127.0.0.1 on loopback, while Linux covers the whole 127/8.
    fn loopback_iface(session: SessionHandle, port: u16) -> BabelIface {
        let uc = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
        BabelIface {
            name: "lo0".into(),
            manual: false,
            transports: vec![BabelTransport {
                local: std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 1)),
                scope_id: 0,
                port,
                group: std::net::IpAddr::V4(std::net::Ipv4Addr::new(224, 0, 0, 111)),
                uc,
                mc: None,
            }],
            port,
            hello_interval_ms: 1_000,
            update_interval_ms: 3_000,
            rxcost: 96,
            rtt_cost: 0,
            rtt_send: false,
            rtt_min_us: 10_000,
            rtt_max_us: 120_000,
            check_link: false,
            next_hop_v4: Some(std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 1))),
            next_hop_v6: None,
            extended_next_hop: false,
            session,
            if_index: 0,
            auth: None,
            auth_debug_line: String::new(),
            router_id: [1, 2, 3, 4, 5, 6, 7, 8],
            hello_seqno: 0,
            seqno: 0,
            last_sig: String::new(),
            advertised: std::collections::BTreeMap::new(),
            last_announce_ms: 0,
            last_gc_ms: 0,
            link_up: true,
        }
    }

    /// A v6-transport interface with no v4 address: IPv4 destinations
    /// ride the v6 next hop as AE 4 (RFC 9229 section 2.4) when
    /// `extended_next_hop` is on. Bound to `::1` so the test works
    /// without a configured v6 device.
    fn v6_loopback_iface(session: SessionHandle, port: u16) -> BabelIface {
        let uc = std::net::UdpSocket::bind("[::1]:0").unwrap();
        BabelIface {
            name: "lo".into(),
            manual: false,
            transports: vec![BabelTransport {
                local: std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
                scope_id: 0,
                port,
                group: std::net::IpAddr::V6(std::net::Ipv6Addr::new(0xff02, 0, 0, 0, 0, 0, 1, 6)),
                uc,
                mc: None,
            }],
            port,
            hello_interval_ms: 1_000,
            update_interval_ms: 3_000,
            rxcost: 96,
            rtt_cost: 0,
            rtt_send: false,
            rtt_min_us: 10_000,
            rtt_max_us: 120_000,
            check_link: false,
            next_hop_v4: None,
            next_hop_v6: Some(std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST)),
            extended_next_hop: true,
            session,
            if_index: 0,
            auth: None,
            auth_debug_line: String::new(),
            router_id: [1, 2, 3, 4, 5, 6, 7, 8],
            hello_seqno: 0,
            seqno: 0,
            last_sig: String::new(),
            advertised: std::collections::BTreeMap::new(),
            last_announce_ms: 0,
            last_gc_ms: 0,
            link_up: true,
        }
    }

    /// Updates and retractions across one or more encoded packets, as
    /// `(metric, prefix-octets)` pairs in wire order.
    ///
    /// `build_babel_announcement` returns `Vec<Vec<u8>>` since the
    /// multi-packet split landed: one logical announcement may span
    /// several UDP datagrams (RFC 8966 section 4 caps each at 1496 body
    /// octets). This helper walks every packet so a retraction that
    /// landed in a trailing frame is still counted.
    fn update_metrics(packets: &[Vec<u8>]) -> Vec<(u16, Vec<u8>)> {
        let mut out = Vec::new();
        for pkt in packets {
            let decoded = match lr_babel::BabelCodec::new().decode_slice(pkt) {
                Ok(Some(f)) => f,
                _ => continue,
            };
            for tlv in &decoded.body {
                if tlv.kind == TlvType::Update && tlv.value.len() >= 10 {
                    let metric = u16::from_be_bytes([tlv.value[8], tlv.value[9]]);
                    let plen = tlv.value[2] as usize;
                    let pl = plen.div_ceil(8);
                    out.push((metric, tlv.value[10..10 + pl].to_vec()));
                }
            }
        }
        out
    }

    const ORIGIN: [u8; 8] = [8, 8, 8, 8, 0, 0, 0, 1];
    const PFX: [u8; 3] = [10, 99, 1];

    /// RFC 8966 section 3.5.5 wire contract (the babel_multihop.sh e2e
    /// shape): when the session a claim was learned on goes down, the
    /// NEXT announcement on the other interfaces must carry the
    /// infinity-metric retraction immediately. The carriage gate must
    /// not share `want_v4`/`want_v6` with fresh announcements, since
    /// those collapse to false the moment the family's last route
    /// vanishes and would drop the retraction, leaving peers with the
    /// stale route until its hold time lapses.
    #[test]
    fn link_down_flush_retracts_the_lost_claim_on_the_wire() {
        let mut r = DefaultRouter::new();
        // S0: the interface the claim was learned on (veth0b shape).
        let s0 = r
            .add_session(SessionConfig::babel(IpAddr::V4([127, 0, 0, 2])))
            .unwrap();
        r.start_session(s0).unwrap();
        // S1: the announcing interface (veth1b shape).
        let s1 = r
            .add_session(SessionConfig::babel(IpAddr::V4([127, 0, 1, 2])))
            .unwrap();
        r.start_session(s1).unwrap();

        r.feed_input(s0, &peer_frame(ORIGIN, PFX, 7, 96))
            .expect("a well-formed daemon-shaped frame");
        assert_eq!(r.babel_reachable(s1).len(), 1, "the claim is reachable");

        let mut iface = loopback_iface(s1, 16_696);
        // Seed the bookkeeping the way a previous announcement did.
        iface.advertised = r
            .babel_reachable(s1)
            .into_iter()
            .map(|route| (route.key, route.seqno))
            .collect();

        // Steady state: the claim is announced with its real metric and
        // NOT retracted.
        let steady = build_babel_announcement(
            &r,
            &mut iface,
            std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 1)),
            0,
            None,
            None,
        );
        let ups = update_metrics(&steady);
        // The re-advertised metric folds in the reception-side link cost
        // (advertised 96 + the IHU's txcost 96) - babeld parity.
        assert!(
            ups.contains(&(192, PFX.to_vec())),
            "the claim is announced: {ups:?}"
        );
        assert!(
            !ups.iter().any(|(m, _)| *m == 0xFFFF),
            "no retraction while the claim is alive: {ups:?}"
        );

        // The learned-on session dies (check-link flush).
        r.babel_flush_session(s0);
        assert!(r.babel_reachable(s1).is_empty());

        // The next announcement must retract the lost claim immediately
        // (metric=infinity under the origin's Router-Id), so the peers
        // drop it instead of timing it out.
        let retraction = build_babel_announcement(
            &r,
            &mut iface,
            std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 1)),
            0,
            None,
            None,
        );
        let ups = update_metrics(&retraction);
        assert!(
            ups.contains(&(0xFFFF, PFX.to_vec())),
            "the lost claim is retracted on the wire: {ups:?}"
        );
        // And the retraction is sent once - the bookkeeping must not
        // re-retract the claim on the following announcement.
        let followup = build_babel_announcement(
            &r,
            &mut iface,
            std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 1)),
            0,
            None,
            None,
        );
        assert!(
            !update_metrics(&followup)
                .iter()
                .any(|(m, p)| *m == 0xFFFF && p.as_slice() == PFX),
            "the retraction is not repeated forever: {:?}",
            update_metrics(&followup)
        );
    }

    /// A v6-only transport with `extended_next_hop` advertises an IPv4
    /// destination as an AE 4 Update. The NextHop TLV must be the v6
    /// one even when the announcement contains no IPv6 destination at
    /// all: `need_v6_nh` must not be gated on `v6_ok`, or an AE 4
    /// Update with no NextHop makes BIRD abort the datagram ("Update
    /// must have next hop").
    #[test]
    fn ae4_ipv4_over_v6_carries_a_v6_next_hop() {
        let mut r = DefaultRouter::new();
        let s0 = r
            .add_session(SessionConfig::babel(IpAddr::V4([127, 0, 0, 2])))
            .unwrap();
        r.start_session(s0).unwrap();
        let s1 = r
            .add_session(SessionConfig::babel(IpAddr::V6([
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
            ])))
            .unwrap();
        r.start_session(s1).unwrap();
        r.feed_input(s0, &peer_frame(ORIGIN, PFX, 7, 96))
            .expect("a well-formed daemon-shaped frame");

        let mut iface = v6_loopback_iface(s1, 16_696);
        let packets = build_babel_announcement(
            &r,
            &mut iface,
            std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
            0,
            None,
            None,
        );
        let mut saw_v6_next_hop = false;
        let mut saw_ae4_update = false;
        for pkt in &packets {
            let Some(decoded) = lr_babel::BabelCodec::new()
                .decode_slice(pkt)
                .expect("the announcement decodes")
            else {
                continue;
            };
            for tlv in &decoded.body {
                match tlv.kind {
                    TlvType::NextHop if tlv.value.first() == Some(&2) => saw_v6_next_hop = true,
                    TlvType::Update if tlv.value.first() == Some(&4) => saw_ae4_update = true,
                    _ => {}
                }
            }
        }
        assert!(saw_ae4_update, "the v4 route is advertised as AE 4");
        assert!(
            saw_v6_next_hop,
            "the AE 4 Update carries the v6 NextHop it needs"
        );
    }

    /// Every announcement datagram must fit the IPv6 minimum MTU so
    /// the first frame (Hello/IHU + originated routes) is never
    /// fragmented on a 1420-octet tunnel. The production failure: a
    /// 1490-octet first frame was fragmented, the fragments were lost,
    /// BIRD's Hello history expired (IHU rxcost 65535) and BIRD sent
    /// Route Requests for lr's own prefixes while the small trailing
    /// frames kept arriving.
    #[test]
    fn large_announcement_stays_under_the_ipv6_minimum_mtu() {
        let mut r = DefaultRouter::new();
        let s0 = r
            .add_session(SessionConfig::babel(IpAddr::V4([127, 0, 0, 2])))
            .unwrap();
        r.start_session(s0).unwrap();
        let s1 = r
            .add_session(SessionConfig::babel(IpAddr::V6([
                0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
            ])))
            .unwrap();
        r.start_session(s1).unwrap();
        for i in 0..200u16 {
            r.feed_input(
                s0,
                &peer_frame(ORIGIN, [10, 99, i as u8], i.wrapping_add(1), 96),
            )
            .expect("a well-formed daemon-shaped frame");
        }
        assert_eq!(r.babel_reachable(s1).len(), 200);

        let mut iface = v6_loopback_iface(s1, 16_696);
        let packets = build_babel_announcement(
            &r,
            &mut iface,
            std::net::IpAddr::V6(std::net::Ipv6Addr::LOCALHOST),
            0,
            None,
            None,
        );
        assert!(
            packets.len() > 1,
            "200 routes must split across multiple datagrams"
        );
        for (idx, pkt) in packets.iter().enumerate() {
            // 1280 (IPv6 minimum MTU) = 40 (IPv6) + 8 (UDP) + 4
            // (Babel header) + 1228 (body). The encoder returns the
            // Babel datagram (4-byte header + body), so the bound is
            // 1280 - 48 = 1232.
            assert!(
                pkt.len() <= 1232,
                "packet {idx} is {} bytes; the first frame must not fragment",
                pkt.len()
            );
        }
        let first = lr_babel::BabelCodec::new()
            .decode_slice(&packets[0])
            .expect("the first packet decodes")
            .expect("one whole frame");
        assert!(
            first.body.iter().any(|t| t.kind == TlvType::Hello),
            "the first datagram carries the Hello"
        );
        assert!(
            first.body.iter().any(|t| t.kind == TlvType::Ihu),
            "the first datagram carries the IHU"
        );
        // No packet may strand an Update without the Router-Id that
        // owns it.
        for (idx, pkt) in packets.iter().enumerate() {
            let decoded = lr_babel::BabelCodec::new()
                .decode_slice(pkt)
                .expect("a packet decodes")
                .expect("one whole frame");
            let mut have_router_id = false;
            for tlv in &decoded.body {
                match tlv.kind {
                    TlvType::RouterId => have_router_id = true,
                    TlvType::Update => assert!(
                        have_router_id,
                        "packet {idx}: Update without a preceding Router-Id"
                    ),
                    _ => {}
                }
            }
        }
    }
}

/// `rtt_send` (BIRD `rtt send yes` / FRR `babel enable-timestamps`)
/// controls whether the interface attaches BABEL-RTT timestamp
/// sub-TLVs to its Hellos and echoes them in its IHUs. `rtt_cost > 0`
/// is the metric penalty; before this split, the daemon conflated the
/// two and an operator who set `rtt_cost > 0` got timestamps whether
/// they wanted them or not, while an operator who set neither got
/// `rtt 0.000 ms` against a BIRD peer that DID send timestamps - the
/// production complaint that "rtt is 0 even though the peer is
/// sending timestamped Hellos".
#[cfg(test)]
mod babel_rtt_send_tests {
    use super::*;
    use crate::daemon_config::{BabelInterfaceSpec, DaemonConfig};
    use lr_core::addr::IpAddr;
    use lr_osroute::ospf_transport::InterfaceEntry;

    /// Build a minimal `BabelIface` from a spec + entry, exercising
    /// the same `babel_iface_from_spec` path the daemon uses at
    /// startup. The entry uses 127.0.0.1 so the transport binds on
    /// every platform without needing a configured veth pair.
    fn iface_from_spec(spec: &BabelInterfaceSpec) -> BabelIface {
        let mut cfg = DaemonConfig::with_defaults();
        // Ephemeral ports, matching `babel_router_id_tests`: the
        // sibling tests in this module each build a full transport
        // (a specific-address uc socket plus a wildcard mc socket),
        // and nextest runs them as parallel processes. On Linux
        // SO_REUSEADDR tolerates the wildcard/specific overlap across
        // processes; on macOS it does not, and one test's uc bind
        // raced another's live mc wildcard bind into
        // `Address already in use` (the Native macos-latest flake).
        // Port 0 gives every socket its own ephemeral port, so no
        // cross-process bind can collide on any platform.
        cfg.babel_port = 0;
        cfg.babel_interfaces.push(spec.clone());
        let _ = cfg.finalize();
        let entry = InterfaceEntry {
            name: "lo".into(),
            v4: vec![std::net::Ipv4Addr::new(127, 0, 0, 1)],
            v6: vec![],
            up: true,
            running: true,
        };
        babel_iface_from_spec(&cfg, spec, &entry, [1, 2, 3, 4, 5, 6, 7, 8])
            .expect("a well-formed spec resolves")
    }

    /// Every transport socket a `[[babel.interface]]` unit builds is
    /// non-blocking from birth: the mio loop's drain terminates on
    /// WouldBlock, so a blocking socket parks the whole Babel loop inside
    /// `recv_from` on its first readable event - starving every other
    /// interface and every timer until another datagram lands on that one
    /// socket. Flipping the sockets after resolving would leave
    /// reload-added units (the same builder, registered without the
    /// flip) blocking.
    #[test]
    fn interface_sockets_are_non_blocking_from_birth() {
        // The probe runs on its own thread with a deadline: a regression
        // makes the receive park forever (the very defect), and a parked
        // main thread would hang the test instead of failing it.
        fn empty_receive_is_would_block(sock: &std::net::UdpSocket, what: &str) {
            let sock = sock.try_clone().expect("clone the probe socket");
            let (tx, rx) = std::sync::mpsc::channel();
            std::thread::spawn(move || {
                let mut buf = [0u8; 64];
                let _ = tx.send(sock.recv_from(&mut buf));
            });
            match rx.recv_timeout(std::time::Duration::from_secs(5)) {
                Ok(Err(e)) if e.kind() == std::io::ErrorKind::WouldBlock => {}
                Ok(other) => panic!("the {what} socket must be empty: {other:?}"),
                Err(_) => panic!(
                    "the {what} socket's empty receive parks - it is blocking, \
                 and the Babel loop would stall inside recv_from"
                ),
            }
        }

        let spec = BabelInterfaceSpec {
            name: Some("lo".into()),
            ..Default::default()
        };
        let iface = iface_from_spec(&spec);
        assert!(!iface.transports.is_empty(), "a v4 entry binds a transport");
        for t in &iface.transports {
            empty_receive_is_would_block(&t.uc, "unicast");
            if let Some(mc) = &t.mc {
                empty_receive_is_would_block(mc, "multicast");
            }
        }
    }

    fn spec() -> BabelInterfaceSpec {
        BabelInterfaceSpec {
            name: Some("lo".into()),
            kind: Some("wired".into()),
            ..Default::default()
        }
    }

    /// Default: `rtt_cost` unset (0) and `rtt_send` unset ->
    /// `rtt_send` resolves to false. No timestamps on the wire.
    #[test]
    fn rtt_send_defaults_off_when_rtt_cost_unset() {
        let iface = iface_from_spec(&spec());
        assert_eq!(iface.rtt_cost, 0);
        assert!(
            !iface.rtt_send,
            "rtt_send stays off when neither flag is set"
        );
    }

    /// `rtt_cost > 0` implies `rtt_send = true`. A config that only
    /// sets the penalty must not also need to set the send flag to
    /// get measurements.
    #[test]
    fn rtt_cost_implies_rtt_send() {
        let mut s = spec();
        s.rtt_cost = Some(96);
        let iface = iface_from_spec(&s);
        assert_eq!(iface.rtt_cost, 96);
        assert!(
            iface.rtt_send,
            "rtt_cost > 0 must imply rtt_send so the penalty has a measurement to work on"
        );
    }

    /// `rtt_send = true` alone enables timestamps without applying a
    /// metric penalty - the operator wants to *measure* RTT (e.g. for
    /// monitoring) without making it influence route selection. This
    /// matches BIRD's `rtt send yes` with `rtt cost 0`.
    #[test]
    fn rtt_send_true_enables_timestamps_without_metric_penalty() {
        let mut s = spec();
        s.rtt_send = Some(true);
        let iface = iface_from_spec(&s);
        assert_eq!(iface.rtt_cost, 0);
        assert!(iface.rtt_send, "rtt_send = true enables timestamps");
    }

    /// `rtt_send = false` with `rtt_cost > 0` overrides the implicit
    /// enable. The operator explicitly does not want timestamps even
    /// though a penalty is configured (unusual but supported).
    #[test]
    fn rtt_send_false_overrides_rtt_cost_implicit_enable() {
        let mut s = spec();
        s.rtt_cost = Some(96);
        s.rtt_send = Some(false);
        let iface = iface_from_spec(&s);
        assert_eq!(iface.rtt_cost, 96);
        assert!(
            !iface.rtt_send,
            "explicit rtt_send = false overrides rtt_cost's implicit enable"
        );
    }

    /// `build_babel_announcement` honours `rtt_send` (not
    /// `rtt_cost > 0`) for the Hello timestamp sub-TLV. An interface
    /// with `rtt_send = true` and `rtt_cost = 0` still attaches the
    /// sub-TLV.
    #[test]
    fn build_announcement_attaches_hello_timestamp_when_rtt_send() {
        let mut s = spec();
        s.rtt_send = Some(true);
        let mut iface = iface_from_spec(&s);
        iface.hello_seqno = 7;
        let r = DefaultRouter::new();
        let packets = build_babel_announcement(
            &r,
            &mut iface,
            std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 1)),
            0x1234_5678,
            None,
            None,
        );
        assert!(!packets.is_empty());
        let decoded = lr_babel::BabelCodec::new()
            .decode_slice(&packets[0])
            .unwrap()
            .expect("a whole frame");
        let hello_tlv = decoded
            .body
            .iter()
            .find(|t| t.kind == lr_babel::tlv::TlvType::Hello)
            .expect("a Hello TLV in the first packet");
        let hello = lr_babel::message::Hello::decode(&hello_tlv.value).unwrap();
        assert_eq!(
            hello.timestamp,
            Some(0x1234_5678),
            "rtt_send attaches the BABEL-RTT timestamp sub-TLV to the Hello"
        );
    }

    /// `build_babel_announcement` does NOT attach the Hello timestamp
    /// when `rtt_send` is false, even if `rtt_cost > 0` would have
    /// triggered it under the old conflated gating.
    #[test]
    fn build_announcement_omits_hello_timestamp_when_rtt_send_off() {
        let mut s = spec();
        s.rtt_cost = Some(96);
        s.rtt_send = Some(false);
        let mut iface = iface_from_spec(&s);
        iface.hello_seqno = 7;
        let r = DefaultRouter::new();
        let packets = build_babel_announcement(
            &r,
            &mut iface,
            std::net::IpAddr::V4(std::net::Ipv4Addr::new(127, 0, 0, 1)),
            0x1234_5678,
            None,
            None,
        );
        assert!(!packets.is_empty());
        let decoded = lr_babel::BabelCodec::new()
            .decode_slice(&packets[0])
            .unwrap()
            .expect("a whole frame");
        let hello_tlv = decoded
            .body
            .iter()
            .find(|t| t.kind == lr_babel::tlv::TlvType::Hello)
            .expect("a Hello TLV in the first packet");
        let hello = lr_babel::message::Hello::decode(&hello_tlv.value).unwrap();
        assert_eq!(
            hello.timestamp, None,
            "rtt_send = false suppresses the timestamp sub-TLV"
        );
    }

    /// Suppress an unused-import warning for `IpAddr` - it is used by
    /// `babel_iface_from_spec` callers elsewhere but not directly in
    /// this module's tests yet.
    #[allow(dead_code)]
    fn _ip_addr_anchor() -> IpAddr {
        IpAddr::V4([0; 4])
    }
}

/// RFC 4456 section 3 + section 10: end-to-end test that the daemon's
/// `build_session_config` wires the route-reflector config keys
/// (`bgp { route_reflector_cluster_id }` and
/// `peer { route_reflector_client }`) into the underlying
/// `lr_router::SessionConfig`'s route-reflector fields. The
/// translation tests verify the BIRD/FRR -> DSL leg; this test
/// verifies the DSL -> SessionConfig leg, closing the loop.
mod route_reflector_wiring_tests {
    use super::*;
    use crate::daemon_config::{DaemonConfig, PeerSpec};
    use lr_core::addr::RouterId;

    /// A peer whose TOML sets `route_reflector_client = true` and
    /// whose `[bgp] route_reflector_cluster_id` is "10.0.0.254"
    /// becomes a session with `route_reflector.enabled = true`,
    /// `route_reflector.cluster_id = 10.0.0.254` and
    /// `route_reflector_client = true`. All three fields must agree
    /// for the daemon's reflection path to stamp CLUSTER_LIST and
    /// ORIGINATOR_ID on reflected UPDATEs.
    #[test]
    fn build_session_config_wires_rr_client_and_cluster_id() {
        let mut g = DaemonConfig::with_defaults();
        g.local_as = 64512;
        g.route_reflector_cluster_id = Some("10.0.0.254".to_string());
        let p = PeerSpec {
            remote: Some("192.0.2.2".to_string()),
            peer_as: 64512,
            route_reflector_client: Some(true),
            ..PeerSpec::default()
        };
        let rid = RouterId::from_v4([10, 0, 0, 1]);
        let sc = build_session_config(&g, &p, rid);
        assert!(
            sc.route_reflector.enabled,
            "global route_reflector_cluster_id enables route_reflector.enabled"
        );
        assert_eq!(
            sc.route_reflector.cluster_id,
            lr_bgp::role::ClusterId::from_v4([10, 0, 0, 254]),
            "cluster_id parsed from the global route_reflector_cluster_id"
        );
        assert!(
            sc.route_reflector_client,
            "per-peer route_reflector_client = true sets sc.route_reflector_client"
        );
    }

    /// RFC 4271 section 9.2.1.1: the session's MRAI resolves per-peer
    /// override over `[bgp]` global over the default 0 (off) - the
    /// same chain the reload pass applies in place.
    #[test]
    fn build_session_config_resolves_mrai_peer_over_global_over_default() {
        let rid = RouterId::from_v4([10, 0, 0, 1]);
        let peer = |peer_as: u32, mrai: Option<u64>| PeerSpec {
            remote: Some("192.0.2.2".to_string()),
            peer_as,
            mrai_ms: mrai,
            ..PeerSpec::default()
        };
        // The unset default is 0 - the posture FRR ships and BIRD's
        // only option, since it has no MRAI. The RFC's 30 s / 5 s are
        // suggestions neither reference implements as a default.
        let mut g = DaemonConfig::with_defaults();
        g.local_as = 64512;
        assert_eq!(build_session_config(&g, &peer(64513, None), rid).mrai_ms, 0);
        assert_eq!(build_session_config(&g, &peer(64512, None), rid).mrai_ms, 0);
        // The global restores the pacing for every peer that leaves
        // the key unset...
        g.mrai_ms = Some(30_000);
        assert_eq!(
            build_session_config(&g, &peer(64513, None), rid).mrai_ms,
            30_000
        );
        assert_eq!(
            build_session_config(&g, &peer(64512, None), rid).mrai_ms,
            30_000
        );
        // ...0 is a legal explicit value, not "unset"...
        g.mrai_ms = Some(0);
        assert_eq!(build_session_config(&g, &peer(64513, None), rid).mrai_ms, 0);
        // ...and the per-peer key wins over the global.
        assert_eq!(
            build_session_config(&g, &peer(64513, Some(7_500)), rid).mrai_ms,
            7_500
        );
    }

    /// A peer flagged as an RR client without a global cluster id
    /// still enables reflection on the local speaker - the cluster
    /// id then falls back to the local BGP identifier (RFC 4456
    /// section 10), which the SessionConfig represents as the default
    /// `ClusterId(0)` value (`effective_cluster_id(bgp_id)` resolves
    /// it at reflect time).
    #[test]
    fn build_session_config_rr_client_without_cluster_id_uses_bgp_id_default() {
        let mut g = DaemonConfig::with_defaults();
        g.local_as = 64512;
        // No `route_reflector_cluster_id` - the global is `None`.
        let p = PeerSpec {
            remote: Some("192.0.2.2".to_string()),
            peer_as: 64512,
            route_reflector_client: Some(true),
            ..PeerSpec::default()
        };
        let rid = RouterId::from_v4([10, 0, 0, 1]);
        let sc = build_session_config(&g, &p, rid);
        assert!(
            sc.route_reflector.enabled,
            "per-peer route_reflector_client alone enables route_reflector.enabled"
        );
        assert_eq!(
            sc.route_reflector.cluster_id,
            lr_bgp::role::ClusterId::default(),
            "cluster_id stays at the default (0) - the router uses bgp_id at reflect time"
        );
        assert!(sc.route_reflector_client);
    }

    /// A peer without `route_reflector_client` and no global cluster
    /// id is a plain iBGP session - neither route-reflector flag is
    /// set. This is the regression guard for any future refactor
    /// that accidentally enables reflection unconditionally.
    #[test]
    fn build_session_config_without_rr_keys_leaves_reflection_off() {
        let mut g = DaemonConfig::with_defaults();
        g.local_as = 64512;
        let p = PeerSpec {
            remote: Some("192.0.2.2".to_string()),
            peer_as: 64512,
            ..PeerSpec::default()
        };
        let rid = RouterId::from_v4([10, 0, 0, 1]);
        let sc = build_session_config(&g, &p, rid);
        assert!(
            !sc.route_reflector.enabled,
            "no RR keys set - route_reflector.enabled stays off"
        );
        assert!(
            !sc.route_reflector_client,
            "no per-peer RR client flag - sc.route_reflector_client stays off"
        );
    }

    /// A global `route_reflector_cluster_id` without any per-peer
    /// `route_reflector_client = true` still enables the local
    /// speaker as a route reflector (the local speaker is still a
    /// reflector for the configured cluster id; the per-peer flag
    /// only decides who is a client). This mirrors FRR's behaviour
    /// where `bgp cluster-id` alone does not require every peer to
    /// be flagged.
    #[test]
    fn build_session_config_cluster_id_alone_enables_reflector() {
        let mut g = DaemonConfig::with_defaults();
        g.local_as = 64512;
        g.route_reflector_cluster_id = Some("10.0.0.254".to_string());
        let p = PeerSpec {
            remote: Some("192.0.2.2".to_string()),
            peer_as: 64512,
            // No per-peer route_reflector_client.
            ..PeerSpec::default()
        };
        let rid = RouterId::from_v4([10, 0, 0, 1]);
        let sc = build_session_config(&g, &p, rid);
        assert!(
            sc.route_reflector.enabled,
            "global route_reflector_cluster_id alone enables route_reflector.enabled"
        );
        assert!(
            !sc.route_reflector_client,
            "no per-peer RR client flag - sc.route_reflector_client stays off"
        );
    }

    /// A malformed global `route_reflector_cluster_id` is logged and
    /// ignored - the session continues with reflection disabled
    /// (no panic, no startup failure). The user-facing parse
    /// failure surfaces at TOML load time via the `parse_toml_subset`
    /// error path; this test pins the defensive `build_session_config`
    /// behaviour for the case where a config-reload code path
    /// circumvents that gate.
    #[test]
    fn build_session_config_malformed_cluster_id_is_ignored() {
        let mut g = DaemonConfig::with_defaults();
        g.local_as = 64512;
        // The TOML parser rejects this string at load time; the
        // `build_session_config` defensive path mirrors that contract.
        g.route_reflector_cluster_id = Some("not-an-ip".to_string());
        let p = PeerSpec {
            remote: Some("192.0.2.2".to_string()),
            peer_as: 64512,
            ..PeerSpec::default()
        };
        let rid = RouterId::from_v4([10, 0, 0, 1]);
        let sc = build_session_config(&g, &p, rid);
        assert!(
            !sc.route_reflector.enabled,
            "malformed cluster_id must not enable reflection - it would not have a valid cluster id"
        );
    }
}

/// `reload_config`'s SIGHUP-driven damping toggle (
/// follow-up). The standalone BGP daemon installs a
/// `DampingImportHook` at startup when `[damping] enabled = true`;
/// the hook carries a shared `enabled` flag the reload path flips
/// in-place. These tests exercise the toggle's four transitions
/// (off->off, off->on, on->off, on->on) through the real
/// `reload_config` entry point so the daemon's SIGHUP path stays
/// wired to the hook's enabled flag.
#[cfg(test)]
mod damping_reload_toggle_tests {
    use super::*;
    use lr_damping::{DampingConfig, DampingTable};
    use lr_policy::hooks::DampingImportHook;
    use lr_router::DefaultRouter;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex, RwLock};

    /// The running identity a reload seeds; the test configs carry
    /// their own local_as/router_id so the defaults are enough.
    fn reload_identity() -> crate::daemon_config::ReloadIdentity {
        crate::daemon_config::ReloadIdentity::from_config(&DaemonConfig::with_defaults())
    }

    /// Write a minimal `.lr` config with the `damping` block's
    /// `enabled` line set to the supplied bool. The BGP essentials
    /// (local_as, peer_as, router_id) keep `load_config_file` happy.
    fn write_config(path: &std::path::Path, damping_enabled: bool) {
        let contents = format!(
            "bgp {{\n    local_as 64512;\n    peer_as 64513;\n    router_id \"10.0.0.1\";\n}}\n\
             damping {{\n    enabled {damping_enabled};\n}}\n"
        );
        std::fs::write(path, contents).expect("write temp config");
    }

    /// Build a unique temp config path so parallel test runs do not
    /// collide. The file is removed at the end of the test.
    fn temp_config_path(tag: &str) -> std::path::PathBuf {
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = SEQ.fetch_add(1, Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "lr-daemon-damping-{tag}-{}-{n}.lr",
            std::process::id()
        ))
    }

    /// Set up a router + damping state mirroring the daemon's
    /// startup install. The hook is installed on the import chain
    /// with the shared `enabled` flag at `initial_enabled`.
    #[allow(clippy::type_complexity)] // 3-Arc tuple is the natural shape here
    fn setup(
        initial_enabled: bool,
    ) -> (
        Arc<RwLock<DefaultRouter>>,
        Arc<Mutex<super::NetworkReloadState>>,
        Arc<Mutex<Option<DampingController>>>,
    ) {
        let router = Arc::new(RwLock::new(DefaultRouter::new()));
        let current_networks = Arc::new(Mutex::new(super::network_reload_state(
            &DaemonConfig::default(),
        )));
        let damping_state: Arc<Mutex<Option<DampingController>>> = Arc::new(Mutex::new(None));
        if initial_enabled {
            let table = Arc::new(Mutex::new(
                DampingTable::new(DampingConfig::default()).unwrap(),
            ));
            let enabled = Arc::new(AtomicBool::new(true));
            let decay_stop = Arc::new(AtomicBool::new(false));
            let hook = DampingImportHook::with_enabled(Arc::clone(&table), Arc::clone(&enabled));
            let held = hook.held_routes();
            {
                let mut r = router.write().unwrap();
                r.hooks_mut().import.push(Box::new(hook));
            }
            spawn_damping_decay_thread(
                Arc::clone(&table),
                Arc::clone(&held),
                Arc::clone(&decay_stop),
                DampingConfig::default().decay_interval_s,
                Arc::clone(&router),
            );
            *damping_state.lock().unwrap() = Some(DampingController {
                enabled,
                decay_stop,
                table,
                held,
            });
        }
        (router, current_networks, damping_state)
    }

    /// off -> on: a fresh daemon with no damping installed at startup
    /// (the operator started with `[damping] enabled = false`) toggles
    /// damping on via SIGHUP. The reload installs a new hook on the
    /// router and populates the `DampingController`.
    #[test]
    fn reload_enables_damping_from_off() {
        let _logger_guard = crate::daemon_logger::LOGGER_TEST_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let cfg_path = temp_config_path("on");
        write_config(&cfg_path, true);
        let (router, current_networks, damping_state) = setup(false);

        let lines = reload_config(
            Some(cfg_path.to_str().unwrap()),
            None,
            &reload_identity(),
            &router,
            &current_networks,
            None,
            None,
            None,
            &[],
            Some(&damping_state),
            PeerHealthReload::Table(None),
            &[],
        );
        // The reload reports the enable.
        assert!(
            lines.iter().any(|l| l.contains("damping enabled")),
            "reload should report damping enabled: {lines:?}"
        );
        // The controller is now populated.
        assert!(
            damping_state.lock().unwrap().is_some(),
            "damping_state should be Some after off->on reload"
        );
        let _ = std::fs::remove_file(&cfg_path);
    }

    /// on -> off: the daemon started with damping enabled (the
    /// operator opted in via `[damping] enabled = true`); a SIGHUP
    /// with damping disabled flips the hook to pass-through and
    /// signals the decay thread to exit.
    #[test]
    fn reload_disables_damping_from_on() {
        let _logger_guard = crate::daemon_logger::LOGGER_TEST_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let cfg_path = temp_config_path("off");
        write_config(&cfg_path, false);
        let (router, current_networks, damping_state) = setup(true);

        // Snapshot the controller's flags before the reload so we
        // can verify they were flipped after.
        let (enabled_flag, decay_stop_flag) = {
            let state = damping_state.lock().unwrap();
            let controller = state.as_ref().expect("setup installed the controller");
            (
                Arc::clone(&controller.enabled),
                Arc::clone(&controller.decay_stop),
            )
        };
        assert!(enabled_flag.load(Ordering::Relaxed), "flag starts enabled");
        assert!(
            !decay_stop_flag.load(Ordering::Relaxed),
            "decay_stop starts clear"
        );

        let lines = reload_config(
            Some(cfg_path.to_str().unwrap()),
            None,
            &reload_identity(),
            &router,
            &current_networks,
            None,
            None,
            None,
            &[],
            Some(&damping_state),
            PeerHealthReload::Table(None),
            &[],
        );
        assert!(
            lines.iter().any(|l| l.contains("damping disabled")),
            "reload should report damping disabled: {lines:?}"
        );
        assert!(
            damping_state.lock().unwrap().is_none(),
            "damping_state should be None after on->off reload"
        );
        // The hook's enabled flag is now false (the hook is still on
        // the import chain but pass-throughs), and the decay thread's
        // stop flag is now true (the thread exits at its next
        // iteration).
        assert!(
            !enabled_flag.load(Ordering::Relaxed),
            "enabled flag must be false after on->off reload"
        );
        assert!(
            decay_stop_flag.load(Ordering::Relaxed),
            "decay_stop flag must be true after on->off reload"
        );
        let _ = std::fs::remove_file(&cfg_path);
    }

    /// An invalid `[damping]` block on an off->on reload must not
    /// half-apply the reload: damping stays off with a report line,
    /// and the sections after the damping block (the peer-health
    /// rollout re-sync) still run rather than returning from the whole
    /// reload out of the damping arm.
    #[test]
    fn reload_invalid_damping_still_applies_the_rest() {
        let _logger_guard = crate::daemon_logger::LOGGER_TEST_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let cfg_path = temp_config_path("invalid");
        // reuse_threshold > suppress_threshold violates the
        // RFC 2439 section 4.2 constraint `DampingTable::new` enforces; the
        // parse layer accepts both values individually, so the
        // failure surfaces only in the reload's damping arm.
        std::fs::write(
            &cfg_path,
            "bgp {\n    local_as 64512;\n    peer_as 64513;\n    router_id \"10.0.0.1\";\n\
             peer-health {\n        rollout observe;\n    }\n}\n\
             damping {\n    enabled true;\n    suppress_threshold 2000;\n    reuse_threshold 3000;\n}\n",
        )
        .expect("write temp config");
        let (router, current_networks, damping_state) = setup(false);
        // A live peer-health table in the default `off` mode - the
        // daemon installed it at startup; the fresh config flips it
        // to `observe`.
        let table = Arc::new(Mutex::new(lr_peer_health::PeerHealthTable::new(
            lr_peer_health::PeerHealthConfig::default(),
        )));

        let lines = reload_config(
            Some(cfg_path.to_str().unwrap()),
            None,
            &reload_identity(),
            &router,
            &current_networks,
            None,
            None,
            None,
            &[],
            Some(&damping_state),
            PeerHealthReload::Table(Some(&table)),
            &[],
        );
        assert!(
            lines.iter().any(|l| l.contains("damping config invalid")),
            "the invalid damping block is reported: {lines:?}"
        );
        assert!(
            damping_state.lock().unwrap().is_none(),
            "damping must stay off after an invalid off->on attempt"
        );
        assert!(
            lines
                .iter()
                .any(|l| l.contains("peer-health rollout off -> observe")),
            "the peer-health re-sync must still run after the damping arm: {lines:?}"
        );
        assert_eq!(
            table.lock().unwrap().config().rollout,
            lr_peer_health::RolloutMode::Observe,
            "the rollout flip applied despite the damping failure"
        );
        let _ = std::fs::remove_file(&cfg_path);
    }

    /// on -> off with held routes: the disable re-imports the
    /// announcements the hook dropped while their prefixes were
    /// suppressed - with the hook passing through they are admitted,
    /// and no peer re-announce is coming to recover them otherwise
    /// (RFC 2439 section 4.8.7).
    #[test]
    fn reload_disable_reimports_held_routes() {
        let _logger_guard = crate::daemon_logger::LOGGER_TEST_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let cfg_path = temp_config_path("held");
        write_config(&cfg_path, false);
        let (router, current_networks, damping_state) = setup(true);

        // Suppress a prefix through the controller's table (three
        // rapid withdraws cross the 2000 threshold) and stage the
        // announcement the hook would have held.
        let prefix: lr_core::addr::Prefix = "198.51.100.0/24".parse().unwrap();
        let key = lr_core::rib::RouteKey::new(prefix, lr_core::nlri::NlriFamily::IPV4_UNICAST);
        let held_route = lr_core::rib::Route {
            key: key.clone(),
            origin: lr_core::rib::RouteOrigin { proto: 0, peer: 1 },
            protocol: lr_core::rib::Protocol::Bgp,
            preference: lr_core::rib::Preference::new(20, 100),
            next_hop: Some("192.0.2.254".parse().unwrap()),
            attributes: Default::default(),
            age_ms: 1_000,
            path_id: 0,
            tag: None,
        };
        {
            let state = damping_state.lock().unwrap();
            let controller = state.as_ref().expect("setup installed the controller");
            {
                let mut table = controller.table.lock().unwrap();
                table.on_withdraw(&prefix, 0);
                table.on_announce(&prefix, 0);
                table.on_withdraw(&prefix, 0);
                table.on_announce(&prefix, 0);
                assert!(table.on_withdraw(&prefix, 0), "third flap suppresses");
            }
            controller
                .held
                .lock()
                .unwrap()
                .insert(prefix, vec![held_route]);
        }

        let lines = reload_config(
            Some(cfg_path.to_str().unwrap()),
            None,
            &reload_identity(),
            &router,
            &current_networks,
            None,
            None,
            None,
            &[],
            Some(&damping_state),
            PeerHealthReload::Table(None),
            &[],
        );
        assert!(
            lines.iter().any(|l| l.contains("re-imported 1 held route")),
            "reload should report the held-route re-import: {lines:?}"
        );
        assert_eq!(router.read().unwrap().rib_len(), 1);
        let _ = std::fs::remove_file(&cfg_path);
    }

    /// on -> on: a SIGHUP that keeps damping enabled respawns the
    /// decay ticker so a tuned `decay_interval_s` takes effect
    /// immediately. Other `DampingConfig` fields stay baked into the
    /// `DampingTable` (a restart is needed to change them).
    #[test]
    fn reload_on_to_on_respawns_decay_thread() {
        let _logger_guard = crate::daemon_logger::LOGGER_TEST_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let cfg_path = temp_config_path("on-on");
        write_config(&cfg_path, true);
        let (router, current_networks, damping_state) = setup(true);

        // Snapshot the original decay_stop flag - the reload signals
        // it to true so the old ticker exits at its next iteration.
        let original_decay_stop = {
            let state = damping_state.lock().unwrap();
            Arc::clone(&state.as_ref().unwrap().decay_stop)
        };

        let lines = reload_config(
            Some(cfg_path.to_str().unwrap()),
            None,
            &reload_identity(),
            &router,
            &current_networks,
            None,
            None,
            None,
            &[],
            Some(&damping_state),
            PeerHealthReload::Table(None),
            &[],
        );
        assert!(
            lines
                .iter()
                .any(|l| l.contains("damping decay interval") || l.contains("damping")),
            "reload should report damping on->on: {lines:?}"
        );
        // The controller is still Some (the table persists, the
        // enabled flag stays true).
        let state = damping_state.lock().unwrap();
        let controller = state
            .as_ref()
            .expect("controller still present after on->on");
        assert!(
            controller.enabled.load(Ordering::Relaxed),
            "enabled flag must stay true after on->on reload"
        );
        // The old decay_stop is now true; the old ticker exits.
        assert!(
            original_decay_stop.load(Ordering::Relaxed),
            "old decay_stop must be true after on->on reload (old ticker exits)"
        );
        // The new decay_stop is fresh (false).
        assert!(
            !controller.decay_stop.load(Ordering::Relaxed),
            "new decay_stop must be false (fresh ticker)"
        );
        let _ = std::fs::remove_file(&cfg_path);
    }

    /// on -> on with a re-tuned `[damping]` block: the live table
    /// re-points to the fresh parameters through
    /// `DampingTable::update_config` - the figure-of-merit history
    /// survives (a re-tune, not a reset) and every future
    /// computation reads the fresh thresholds. The reload reports
    /// the re-tune.
    #[test]
    fn reload_on_to_on_re_tunes_live_table() {
        let _logger_guard = crate::daemon_logger::LOGGER_TEST_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let cfg_path = temp_config_path("on-on-tuned");
        // A tuned block: a raised suppress threshold and a shorter
        // decay interval.
        std::fs::write(
            &cfg_path,
            "bgp {\n    local_as 64512;\n    peer_as 64513;\n    router_id \"10.0.0.1\";\n}\n\
             damping {\n    enabled true;\n    suppress_threshold 8000;\n    decay_interval_s 15;\n}\n",
        )
        .expect("write temp config");
        let (router, current_networks, damping_state) = setup(true);

        // Seed figure-of-merit history on the live table so the
        // "history preserved" half of the contract is observable:
        // three flaps under the default tuning (FoM 3000).
        {
            let state = damping_state.lock().unwrap();
            let controller = state.as_ref().expect("setup installed the controller");
            let mut table = controller.table.lock().unwrap();
            let prefix = "203.0.113.0/24".parse().unwrap();
            table.on_withdraw(&prefix, 0);
            table.on_announce(&prefix, 0);
            table.on_withdraw(&prefix, 0);
            table.on_announce(&prefix, 0);
            table.on_withdraw(&prefix, 0);
        }

        let lines = reload_config(
            Some(cfg_path.to_str().unwrap()),
            None,
            &reload_identity(),
            &router,
            &current_networks,
            None,
            None,
            None,
            &[],
            Some(&damping_state),
            PeerHealthReload::Table(None),
            &[],
        );
        assert!(
            lines.iter().any(|l| l.contains("damping re-tuned")),
            "reload should report the re-tune: {lines:?}"
        );
        // The live table carries the fresh parameters AND the
        // seeded history.
        let state = damping_state.lock().unwrap();
        let controller = state.as_ref().expect("controller survives on->on");
        let table = controller.table.lock().unwrap();
        assert_eq!(table.config().suppress_threshold, 8_000);
        assert_eq!(table.config().decay_interval_s, 15);
        let prefix: lr_core::addr::Prefix = "203.0.113.0/24".parse().unwrap();
        let entry = table
            .entries()
            .find(|e| e.prefix == prefix)
            .expect("the seeded entry survives the re-tune");
        assert_eq!(entry.flap_count, 3, "FoM history is preserved");
        let _ = std::fs::remove_file(&cfg_path);
    }

    /// off -> off: a SIGHUP that keeps damping disabled is a no-op.
    /// The damping_state stays `None` and the reload does not
    /// mention damping.
    #[test]
    fn reload_off_to_off_is_noop() {
        let _logger_guard = crate::daemon_logger::LOGGER_TEST_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let cfg_path = temp_config_path("off-off");
        write_config(&cfg_path, false);
        let (router, current_networks, damping_state) = setup(false);

        let lines = reload_config(
            Some(cfg_path.to_str().unwrap()),
            None,
            &reload_identity(),
            &router,
            &current_networks,
            None,
            None,
            None,
            &[],
            Some(&damping_state),
            PeerHealthReload::Table(None),
            &[],
        );
        assert!(
            !lines.iter().any(|l| l.to_lowercase().contains("damping")),
            "off->off should not mention damping: {lines:?}"
        );
        assert!(
            damping_state.lock().unwrap().is_none(),
            "damping_state should still be None after off->off reload"
        );
        let _ = std::fs::remove_file(&cfg_path);
    }

    /// End-to-end: starting from a disabled damping, two SIGHUPs
    /// (off -> on -> off) leave the daemon in a clean disabled state -
    /// the controller is gone and the disabled hook is no longer
    /// on the chain (no leak from the off->on install). The router's
    /// import chain returns the empty list after the second reload.
    #[test]
    fn reload_off_on_off_cycle_clears_controller() {
        let _logger_guard = crate::daemon_logger::LOGGER_TEST_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let cfg_on = temp_config_path("cycle-on");
        let cfg_off = temp_config_path("cycle-off");
        write_config(&cfg_on, true);
        write_config(&cfg_off, false);
        let (router, current_networks, damping_state) = setup(false);

        // off -> on: install hook + populate controller.
        reload_config(
            Some(cfg_on.to_str().unwrap()),
            None,
            &reload_identity(),
            &router,
            &current_networks,
            None,
            None,
            None,
            &[],
            Some(&damping_state),
            PeerHealthReload::Table(None),
            &[],
        );
        assert!(damping_state.lock().unwrap().is_some());

        // on -> off: flip enabled, stop decay, drop controller.
        reload_config(
            Some(cfg_off.to_str().unwrap()),
            None,
            &reload_identity(),
            &router,
            &current_networks,
            None,
            None,
            None,
            &[],
            Some(&damping_state),
            PeerHealthReload::Table(None),
            &[],
        );
        assert!(damping_state.lock().unwrap().is_none());

        let _ = std::fs::remove_file(&cfg_on);
        let _ = std::fs::remove_file(&cfg_off);
    }

    /// End-to-end hook behaviour through the reload. The router's
    /// hook chain dispatches to every installed hook on every
    /// import; the damping hook returns `Drop` when the prefix's
    /// FoM is at/above the suppress threshold. This test exercises
    /// the toggle's user-visible effect: a flap-suppressed prefix is
    /// dropped while damping is on, kept while damping is off, and
    /// dropped again after an on->on reload (the FoM table persists
    /// across on->on reloads, so the suppression survives the
    /// decay-thread respawn).
    #[test]
    fn reload_toggle_visibility_through_hook_chain() {
        let _logger_guard = crate::daemon_logger::LOGGER_TEST_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let cfg_on = temp_config_path("vis-on");
        let cfg_off = temp_config_path("vis-off");
        write_config(&cfg_on, true);
        write_config(&cfg_off, false);
        let (router, current_networks, damping_state) = setup(true);
        let prefix = lr_core::addr::Prefix::new_v4([203, 0, 113, 0], 24);
        let key = lr_core::rib::RouteKey::new(prefix, lr_core::nlri::NlriFamily::IPV4_UNICAST);

        // Suppress the prefix through three flaps run through the
        // router's hook chain - a flap is the reachable ->
        // unreachable transition (RFC 2439 section 5), so each withdraw is
        // paired with the re-announce import pass that runs the
        // section 4.8.3 bookkeeping. After three flaps the FoM is 3000 >=
        // the 2000 suppress threshold, so the prefix is suppressed.
        {
            let mut r = router.write().unwrap();
            let origin = lr_core::rib::RouteOrigin { proto: 0, peer: 1 };
            for _ in 0..3 {
                r.hooks_mut()
                    .run_import_withdraw_with_origin(origin, &key, 0);
                let mut announce = lr_core::rib::Route {
                    key: key.clone(),
                    origin: lr_core::rib::RouteOrigin { proto: 0, peer: 1 },
                    protocol: lr_core::rib::Protocol::Bgp,
                    preference: lr_core::rib::Preference::new(20, 100),
                    next_hop: Some("192.0.2.254".parse().unwrap()),
                    attributes: Default::default(),
                    age_ms: 0,
                    path_id: 0,
                    tag: None,
                };
                let _ = r.hooks_mut().run_import(&mut announce);
            }
        }
        // Sanity: the FoM table records the prefix and marks it
        // suppressed (the hook chain dispatched the flaps).
        {
            let state = damping_state.lock().unwrap();
            let controller = state.as_ref().expect("controller still present");
            assert!(
                controller.table.lock().unwrap().is_suppressed(&prefix),
                "prefix must be suppressed after three flaps"
            );
        }

        // A route for the suppressed prefix is dropped by the
        // damping hook, where FoM >= suppress_threshold gives a Drop verdict.
        let mut route = lr_core::rib::Route {
            key: lr_core::rib::RouteKey::new(prefix, lr_core::nlri::NlriFamily::IPV4_UNICAST),
            origin: lr_core::rib::RouteOrigin { proto: 0, peer: 1 },
            protocol: lr_core::rib::Protocol::Bgp,
            preference: lr_core::rib::Preference::new(20, 100),
            next_hop: Some(IpAddr::V4([192, 0, 2, 1])),
            attributes: lr_core::attr::Attributes::new(),
            age_ms: 1_000,
            path_id: 0,
            tag: None,
        };
        {
            let mut r = router.write().unwrap();
            let verdict = r.hooks_mut().run_import(&mut route);
            assert!(
                matches!(verdict, lr_policy::hooks::HookVerdict::Drop),
                "suppressed prefix must be dropped while damping is on"
            );
        }

        // SIGHUP with `enabled = false`: the hook's enabled flag is
        // flipped to false (pass-through), the decay thread is
        // signaled to stop, and the controller is dropped.
        reload_config(
            Some(cfg_off.to_str().unwrap()),
            None,
            &reload_identity(),
            &router,
            &current_networks,
            None,
            None,
            None,
            &[],
            Some(&damping_state),
            PeerHealthReload::Table(None),
            &[],
        );

        // The hook is still installed but pass-throughs: a route
        // for the (still-suppressed) prefix now flows through
        // unchanged.
        {
            let mut r = router.write().unwrap();
            let verdict = r.hooks_mut().run_import(&mut route);
            assert!(
                matches!(verdict, lr_policy::hooks::HookVerdict::Keep),
                "suppressed prefix must be kept while damping is off (pass-through)"
            );
        }

        // SIGHUP back to `enabled = true` (on->on would not apply
        // because the controller is gone; this is the off->on arm
        // that installs a fresh hook + creates a fresh FoM table).
        reload_config(
            Some(cfg_on.to_str().unwrap()),
            None,
            &reload_identity(),
            &router,
            &current_networks,
            None,
            None,
            None,
            &[],
            Some(&damping_state),
            PeerHealthReload::Table(None),
            &[],
        );
        // The fresh FoM table is empty - the prefix is no longer
        // suppressed - so the route flows through. This is the
        // documented behavior: off->on creates a fresh FoM (no
        // history survives a disable->enable cycle that crosses a
        // daemon start; here it crosses a SIGHUP, but the FoM does
        // not carry over because the new hook gets a new table).
        {
            let mut r = router.write().unwrap();
            let verdict = r.hooks_mut().run_import(&mut route);
            assert!(
                matches!(verdict, lr_policy::hooks::HookVerdict::Keep),
                "fresh FoM table after off->on must keep the route (no suppression history)"
            );
        }

        let _ = std::fs::remove_file(&cfg_on);
        let _ = std::fs::remove_file(&cfg_off);
    }
}

mod event_bus_wiring_tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;
    use std::sync::mpsc::RecvTimeoutError;
    use std::time::Duration;

    /// A `Runtime` with a fresh router, built the way the standalone
    /// daemon builds it - every wiring test below drives the real
    /// `spawn_ticker` / `shutdown_event_bus` pair on it.
    fn wiring_runtime() -> Arc<Runtime> {
        Arc::new(Runtime {
            reload_gate: Arc::new(Mutex::new(())),
            reload_in_flight: Arc::new(AtomicBool::new(false)),
            reload: Arc::new(Vec::new),
            router: Arc::new(RwLock::new(DefaultRouter::new())),
            event_bus: lr_router::event_bus::EventBus::new(),
            kernel_mirror: std::sync::OnceLock::new(),
            running: Arc::new(std::sync::atomic::AtomicBool::new(true)),
            status_lines: Arc::new(Vec::new),
            roa_len: None,
            roa_store: None,
            peer_health_table: None,
            filter_metrics: Mutex::new(None),
            session_idents: Arc::new(Mutex::new(HashMap::new())),
            engine_reloads: Arc::new(Mutex::new(Vec::new())),
            protocol_views: Arc::new(crate::proto_views::ProtoViews::new()),
            shutdown: None,
            // The wiring tests exercise the event-bus contract, not the
            // speaker identity; a neutral default keeps the struct
            // literal complete.
            speaker_identity: RwLock::new((0, String::new())),
        })
    }

    /// Bounded wait for the next event on a subscriber's queue; the
    /// ticker publishes on a 50 ms cadence, so seconds are generous.
    fn next_event(rx: &lr_router::event_bus::EventSubscriber) -> RouterEvent {
        rx.recv_timeout(Duration::from_secs(5))
            .expect("an event within the deadline")
    }

    /// The wiring contract, end to end: the ticker publishes every
    /// event it drains (`originate` -> `RouteInstalled`), the
    /// per-subscriber FIFO preserves order across the install and the
    /// shutdown withdrawal, and `shutdown_event_bus` returns only after
    /// the subscriber drained everything it was ever accepted (the
    /// `Disconnected` handshake).
    #[test]
    fn ticker_publishes_and_close_drains_every_subscriber() {
        let rt = wiring_runtime();
        // Subscribe BEFORE the first drain: the router holds events in
        // `pending_events` until `poll_events`, so an early subscriber
        // sees everything from the first drain on.
        let rx = rt.event_bus.subscribe();
        // No kernel install: the mirror thread runs but no-ops.
        let mut cfg = DaemonConfig::with_defaults();
        cfg.install_kernel = false;
        let ticker = spawn_ticker(
            &rt,
            &cfg,
            Arc::new(AtomicUsize::new(0)),
            std::sync::Arc::new(std::sync::Mutex::new(None)),
        )
        .expect("the default config carries no kernel filter");

        // An originated route queues a RouteInstalled; the ticker's
        // next pass drains and publishes it.
        let prefix: Prefix = "203.0.113.0/24".parse().unwrap();
        {
            let mut r = rt.router.write().unwrap();
            r.originate_family(prefix, NlriFamily::IPV4_UNICAST, None);
        }
        match next_event(&rx) {
            RouterEvent::RouteInstalled(route) => {
                assert_eq!(route.key.prefix, prefix, "the install we caused");
            }
            other => panic!("expected RouteInstalled, got {other:?}"),
        }

        // Shutdown: the ticker's final drain publishes the withdrawal
        // (flush_rib_for_shutdown), THEN the handshake closes the bus.
        rt.running.store(false, Ordering::Relaxed);
        match next_event(&rx) {
            RouterEvent::RouteWithdrawn(key) => {
                assert_eq!(key.prefix, prefix, "the shutdown withdrawal");
            }
            other => panic!("expected RouteWithdrawn, got {other:?}"),
        }
        // The bus was still open when the withdrawal landed: the close
        // happens after the ticker joined, in the handshake below.
        assert!(!rt.event_bus.is_closed());
        let _ = ticker.join();
        rt.shutdown_event_bus();
        // Drained and closed: the subscriber observes Disconnected.
        assert!(matches!(
            rx.recv_timeout(Duration::from_secs(5)),
            Err(RecvTimeoutError::Disconnected)
        ));
        // A publish after close is refused.
        assert_eq!(rt.event_bus.publish(RouterEvent::Log("late".into())), 0);
    }

    /// The multi-threaded RIB read path: the shared Loc-RIB handle's
    /// reads (and even installs - the shard locks are independent of
    /// the router's `RwLock`) proceed while the router's writer lock
    /// is held by someone else. This is the property that lets the
    /// API socket and the metrics endpoint dump routes without ever
    /// waiting behind the writer's tick.
    #[test]
    fn rib_handle_reads_proceed_while_the_router_writer_lock_is_held() {
        let rt = wiring_runtime();
        let rib = rt.router.read().unwrap().rib_handle();
        // Hold the router's writer lock for the whole block.
        let _writer = rt.router.write().unwrap();
        // Reads through the handle work.
        assert_eq!(rib.len(), 0);
        // Installs through the handle work too: the per-family shard
        // lock is a different lock from the router's `RwLock`.
        let prefix: Prefix = "198.51.100.0/24".parse().unwrap();
        let route = lr_core::rib::Route {
            key: lr_core::rib::RouteKey::new(prefix, NlriFamily::IPV4_UNICAST),
            origin: lr_core::rib::RouteOrigin { proto: 2, peer: 0 },
            protocol: lr_core::rib::Protocol::Bgp,
            preference: lr_core::rib::Preference::new(20, 0),
            next_hop: None,
            attributes: lr_core::attr::Attributes::new(),
            age_ms: 0,
            path_id: 0,
            tag: None,
        };
        assert!(rib.install(route), "fresh install signals changed");
        assert_eq!(rib.len(), 1, "the install landed under the writer lock");
        assert_eq!(
            rib.best(&lr_core::rib::RouteKey::new(
                prefix,
                NlriFamily::IPV4_UNICAST
            ))
            .unwrap()
            .key
            .prefix,
            prefix
        );
    }
}

/// The reload gate: a reload plans against a snapshot of
/// the live state before applying the plan to that state, so two
/// overlapping reloads would apply one reload's plan to a registry the
/// other had already reordered. Both reload entry paths - SIGHUP on
/// the main loop and the runtime API's `reload` command on a
/// per-connection thread - go through `Runtime::run_reload`, and these
/// tests pin that contract.
mod reload_gate_tests {
    use super::*;

    /// A `Runtime` carrying the given gate and reload closure, built
    /// the way the daemon modes build theirs.
    fn gated_runtime(
        gate: Arc<Mutex<()>>,
        reload: Arc<dyn Fn() -> Vec<String> + Send + Sync>,
    ) -> Arc<Runtime> {
        Arc::new(Runtime {
            reload_gate: gate,
            reload_in_flight: Arc::new(std::sync::atomic::AtomicBool::new(false)),
            reload,
            router: Arc::new(RwLock::new(DefaultRouter::new())),
            event_bus: lr_router::event_bus::EventBus::new(),
            kernel_mirror: std::sync::OnceLock::new(),
            running: Arc::new(std::sync::atomic::AtomicBool::new(true)),
            status_lines: Arc::new(Vec::new),
            roa_len: None,
            roa_store: None,
            peer_health_table: None,
            filter_metrics: Mutex::new(None),
            session_idents: Arc::new(Mutex::new(std::collections::HashMap::new())),
            engine_reloads: Arc::new(Mutex::new(Vec::new())),
            protocol_views: Arc::new(crate::proto_views::ProtoViews::new()),
            shutdown: None,
            speaker_identity: RwLock::new((0, String::new())),
        })
    }

    /// Concurrent `run_reload` calls never overlap: the gate holds
    /// each reload for its whole execution, so a slow reload blocks
    /// the next one instead of interleaving with it. Four threads
    /// drive a closure that sleeps mid-reload and counts its own
    /// residency; any overlap fails the test.
    #[test]
    fn run_reload_serializes_concurrent_reloads() {
        use std::sync::atomic::{AtomicUsize, Ordering};

        let active = Arc::new(AtomicUsize::new(0));
        let overlaps = Arc::new(AtomicUsize::new(0));
        let rt = gated_runtime(Arc::new(Mutex::new(())), {
            let active = Arc::clone(&active);
            let overlaps = Arc::clone(&overlaps);
            Arc::new(move || {
                if active.fetch_add(1, Ordering::SeqCst) != 0 {
                    overlaps.fetch_add(1, Ordering::SeqCst);
                }
                std::thread::sleep(std::time::Duration::from_millis(50));
                active.fetch_sub(1, Ordering::SeqCst);
                Vec::new()
            })
        });

        let handles: Vec<_> = (0..4)
            .map(|_| {
                let rt = Arc::clone(&rt);
                std::thread::spawn(move || rt.run_reload())
            })
            .collect();
        for h in handles {
            h.join().expect("the reload threads must not panic");
        }
        assert_eq!(
            overlaps.load(Ordering::SeqCst),
            0,
            "run_reload must serialize reload executions"
        );
    }

    /// A poisoned gate - a reload that panicked midway - still admits
    /// the next reload: reloading is an operator's recovery action, so
    /// one panicked reload must not retire the daemon's ability to
    /// reconfigure itself. The first runtime's closure panics under
    /// the gate; a second runtime sharing that gate runs a healthy
    /// reload through `run_reload` without panicking.
    #[test]
    fn run_reload_survives_a_poisoned_gate() {
        use std::sync::atomic::{AtomicBool, Ordering};

        let gate = Arc::new(Mutex::new(()));
        let first = gated_runtime(gate.clone(), Arc::new(|| panic!("a reload dies midway")));
        let poisoned = std::thread::spawn(move || first.run_reload()).join();
        assert!(poisoned.is_err(), "the first reload must panic");

        let ran = Arc::new(AtomicBool::new(false));
        let second = gated_runtime(
            gate,
            Arc::new({
                let ran = Arc::clone(&ran);
                move || {
                    ran.store(true, Ordering::SeqCst);
                    vec!["ok".into()]
                }
            }),
        );
        let lines = second.run_reload();
        assert_eq!(lines, vec!["ok".to_string()]);
        assert!(
            ran.load(Ordering::SeqCst),
            "a poisoned reload gate must still admit the next reload"
        );
    }
}

#[cfg(test)]
mod babel_reload_tests {
    use super::*;
    use crate::daemon_config::{BabelInterfaceSpec, DaemonConfig};
    use std::sync::Mutex;

    /// A startup-shaped per-interface config: one spec matching the
    /// loopback interface (by its real name - see [`real_lo_entry`]).
    fn babel_cfg() -> DaemonConfig {
        let mut cfg = DaemonConfig::with_defaults();
        cfg.babel_port = 0; // ephemeral
        cfg.babel_interfaces.push(BabelInterfaceSpec {
            name: Some(lo_name()),
            ..Default::default()
        });
        cfg
    }

    /// The manual single-socket posture: no `[[babel.interface]]`
    /// blocks, so the planner walks the manual-identity comparison.
    fn babel_manual_cfg() -> DaemonConfig {
        let mut cfg = DaemonConfig::with_defaults();
        cfg.babel_port = 0; // ephemeral
        cfg
    }

    /// A coord whose target table carries one resolved loopback unit -
    /// the shape `BabelReloadCoord::new` produces for a live daemon
    /// running that interface. Built directly (the live unit set needs
    /// bound sockets, which the pure planner tests do not exercise)
    /// from the REAL enumerated loopback entry - the planner enumerates
    /// the system itself, so both diff sides must see the same
    /// addresses under the same name.
    fn coord_with_lo(cfg: &DaemonConfig) -> BabelReloadCoord {
        let entry = real_lo_entry();
        let eff = BabelIfEffective::resolve(cfg, &entry);
        BabelReloadCoord {
            target: Mutex::new(std::collections::BTreeMap::from([(entry.name, eff)])),
            target_manual: Mutex::new(false),
            manual_identity: super::daemon_babel::BabelManualIdentity {
                local_address: None,
                port: 6696,
                group: None,
                keys: Vec::new(),
                auth: (false, false, 0),
            },
            configured_router_id: babel_router_id_from_config(cfg),
            queue: Mutex::new(Vec::new()),
        }
    }

    /// The real enumerated loopback entry (Linux names it `lo`, macOS
    /// and the BSDs `lo0`, Windows "Loopback Pseudo-Interface 1"; the
    /// final fallback addresses it - the loopback owns 127.0.0.1). The
    /// planner's pure paths re-enumerate the same set.
    fn real_lo_entry() -> lr_osroute::ospf_transport::InterfaceEntry {
        use std::net::Ipv4Addr;
        let entries = lr_osroute::ospf_transport::list_interfaces()
            .expect("interface enumeration works unprivileged");
        entries
            .iter()
            .find(|e| e.name == "lo" || e.name == "lo0")
            .or_else(|| {
                entries
                    .iter()
                    .find(|e| e.name.to_ascii_lowercase().contains("loopback"))
            })
            .or_else(|| entries.iter().find(|e| e.v4.contains(&Ipv4Addr::LOCALHOST)))
            .cloned()
            .expect("a loopback interface exists in the test environment")
    }

    /// The loopback unit's name (see [`real_lo_entry`]).
    fn lo_name() -> String {
        real_lo_entry().name
    }

    /// A hello-interval retune is one unit: the kept interface's
    /// parameter diff lands in a Retune op and the report names it.
    #[test]
    fn babel_reload_plan_retunes_a_kept_interface() {
        let lo = lo_name();
        let cfg = babel_cfg();
        let coord = coord_with_lo(&cfg);
        let mut fresh = cfg.clone();
        fresh.babel_interfaces[0].hello_interval_ms = Some(4_000);
        let lines = plan_babel_reload(&fresh, &coord).expect("valid fresh config");
        assert!(
            lines.iter().any(|l| {
                l.contains(&format!("{lo} re-tuned (hello -> 4000ms"))
                    // The update interval derives from the hello
                    // interval (3x) - it rides the same retune.
                    && l.contains("update -> 12000ms")
            }),
            "the retune line names the interface and the fields: {lines:?}"
        );
        let plans = coord.take_plans();
        assert_eq!(plans.len(), 1, "one plan queued");
        assert!(
            matches!(&plans[0].ops[0], BabelIfOp::Retune(name, retune)
                if name == &lo && retune.hello_interval_ms == Some(4_000)),
            "the op is a hello retune on the loopback unit"
        );
    }

    /// An rxcost-only change re-points the session's link-cost model:
    /// the retune carries the nominal receive cost, the report names
    /// it, and the apply pass re-runs `set_babel_link_cost_params` so
    /// the live neighbours' rxcost follows immediately (previously the
    /// reload log announced `rxcost -> N` while only the advertised
    /// IHU changed - the local cost computation kept the old value).
    #[test]
    fn babel_reload_plan_retunes_the_nominal_rxcost() {
        let lo = lo_name();
        let cfg = babel_cfg();
        let coord = coord_with_lo(&cfg);
        let mut fresh = cfg.clone();
        fresh.babel_interfaces[0].rxcost = Some(192);
        let lines = plan_babel_reload(&fresh, &coord).expect("valid fresh config");
        assert!(
            lines
                .iter()
                .any(|l| l.contains(&format!("{lo} re-tuned (rxcost -> 192"))),
            "the retune line names the new nominal receive cost: {lines:?}"
        );
        let plans = coord.take_plans();
        assert_eq!(plans.len(), 1, "one plan queued");
        assert!(
            matches!(&plans[0].ops[0], BabelIfOp::Retune(name, retune)
                if name == &lo && retune.rxcost == Some(192)),
            "the op retunes the loopback unit's nominal receive cost"
        );
    }

    /// An interface dropped from the fresh configuration (the pattern
    /// no longer matches) tears its unit down.
    #[test]
    fn babel_reload_plan_removes_a_dropped_interface() {
        let lo = lo_name();
        let cfg = babel_cfg();
        let coord = coord_with_lo(&cfg);
        let mut fresh = cfg.clone();
        fresh.babel_interfaces[0].name = Some("eth9".to_string());
        let lines = plan_babel_reload(&fresh, &coord).expect("valid fresh config");
        assert!(
            lines
                .iter()
                .any(|l| l.contains(&format!("{lo} removed (session flushed, routes withdrawn)"))),
            "the removal line names the interface: {lines:?}"
        );
        let plans = coord.take_plans();
        assert_eq!(plans.len(), 1);
        assert!(
            matches!(&plans[0].ops[0], BabelIfOp::Remove(name) if name == &lo),
            "the op is a teardown of the loopback unit"
        );
    }

    /// An interface-scoped key set change swaps the RFC 8967 auth
    /// state in place - the retune carries the freshly built
    /// interface and the report says fresh keys.
    #[test]
    fn babel_reload_plan_swaps_auth_in_place() {
        let lo = lo_name();
        let cfg = babel_cfg();
        let coord = coord_with_lo(&cfg);
        let mut fresh = cfg.clone();
        fresh.babel_keys.push(crate::daemon_config::BabelKeySpec {
            secret: Some("a-thirty-two-octet-secret-for-hmac".to_string()),
            algorithm: Some("hmac-sha256".to_string()),
            interface: Some(lo.clone()),
        });
        let lines = plan_babel_reload(&fresh, &coord).expect("valid fresh config");
        assert!(
            lines.iter().any(
                |l| l.contains(&format!("{lo} re-tuned (")) && l.contains("auth -> fresh keys")
            ),
            "the retune line carries the auth swap: {lines:?}"
        );
        let plans = coord.take_plans();
        assert_eq!(plans.len(), 1);
        assert!(
            matches!(&plans[0].ops[0], BabelIfOp::Retune(_, retune)
                if retune.auth.is_some() && retune.auth.as_ref().unwrap().0.is_some()),
            "the retune carries the freshly built auth interface"
        );
    }

    /// A SIGHUP on the manual single-socket path that edits an auth
    /// global (`accept_unauthenticated`, `split_unicast_multicast`,
    /// `pc_window`) keeps the startup-built auth posture - the
    /// interface path re-tunes those per unit, the manual path builds
    /// them once - so the receipt names the group, and an unchanged
    /// triple stays quiet.
    #[test]
    fn babel_reload_manual_reports_auth_global_changes() {
        let cfg = babel_manual_cfg();
        let coord = BabelReloadCoord {
            target: Mutex::new(std::collections::BTreeMap::new()),
            target_manual: Mutex::new(true),
            manual_identity: super::daemon_babel::BabelManualIdentity::of(&cfg),
            configured_router_id: babel_router_id_from_config(&cfg),
            queue: Mutex::new(Vec::new()),
        };
        let mut fresh = cfg.clone();
        fresh.babel_accept_unauthenticated = true;
        fresh.babel_pc_window = 32;
        let lines = plan_babel_reload(&fresh, &coord).expect("valid fresh config");
        assert!(
            lines
                .iter()
                .any(|l| l.contains("auth-global changes require a restart on the manual path")),
            "the receipt names the auth globals: {lines:?}"
        );
        let lines = plan_babel_reload(&cfg, &coord).expect("valid fresh config");
        assert!(
            !lines.iter().any(|l| l.contains("auth-global")),
            "an unchanged triple stays quiet: {lines:?}"
        );
    }

    /// A configured router-id change re-seeds every session's source
    /// identity (RFC 8966 section 3.3): reported as requiring a restart, no
    /// unit ops queued by itself.
    #[test]
    fn babel_reload_plan_reports_router_id_restart() {
        let mut cfg = babel_cfg();
        cfg.router_id = "172.23.10.102".to_string();
        let coord = coord_with_lo(&cfg);
        let mut fresh = cfg.clone();
        fresh.router_id = "172.23.10.103".to_string();
        let lines = plan_babel_reload(&fresh, &coord).expect("valid fresh config");
        assert!(
            lines
                .iter()
                .any(|l| l.contains("router-id change requires a restart")),
            "the restart-required line is reported: {lines:?}"
        );
        assert!(
            coord.take_plans().is_empty(),
            "no unit ops for a restart-required surface"
        );
    }

    /// Switching the interface mode (manual single-socket <->
    /// `[[babel.interface]]` blocks) reshapes the whole daemon:
    /// reported as requiring a restart, no unit ops.
    #[test]
    fn babel_reload_plan_mode_switch_requires_restart() {
        let cfg = babel_cfg();
        let coord = coord_with_lo(&cfg);
        *coord.target_manual.lock().unwrap() = true; // live daemon is manual
        let fresh = cfg.clone();
        let lines = plan_babel_reload(&fresh, &coord).expect("valid fresh config");
        assert!(
            lines
                .iter()
                .any(|l| l.contains("interface mode change") && l.contains("requires a restart")),
            "the mode-switch line is reported: {lines:?}"
        );
        assert!(
            coord.take_plans().is_empty(),
            "no unit ops on a mode switch"
        );
    }

    /// `[babel] group` is the default each interface inherits (the
    /// same hierarchy `port` uses); a per-interface override wins,
    /// an unparseable global is rejected by the builder, and a
    /// daemon-global group change restarts the inheriting kept unit.
    #[test]
    fn babel_group_inherits_global_and_restarts_the_interface() {
        use lr_osroute::ospf_transport::InterfaceEntry;
        let lo = lo_name();
        let cfg = babel_cfg();
        let coord = coord_with_lo(&cfg);
        let entry = real_lo_entry();
        assert_eq!(
            BabelIfEffective::resolve(&cfg, &entry).group,
            None,
            "an unset group resolves to the family default"
        );

        let mut fresh = cfg.clone();
        fresh.babel_group = Some("224.0.0.250".to_string());
        assert_eq!(
            BabelIfEffective::resolve(&fresh, &entry).group,
            Some("224.0.0.250".parse().unwrap()),
            "the effective snapshot inherits [babel] group"
        );
        // The builder joins the inherited group on a v4-only interface
        // (a v6-only address with the same group is a family mismatch
        // and is skipped by the candidate loop).
        let v4_entry = InterfaceEntry {
            name: "lo".into(),
            v4: vec![std::net::Ipv4Addr::new(127, 0, 0, 1)],
            v6: vec![],
            up: true,
            running: true,
        };
        let iface = babel_iface_from_spec(&fresh, &fresh.babel_interfaces[0], &v4_entry, [1; 8])
            .expect("the inherited group binds on a v4 interface");
        assert_eq!(
            iface.transports[0].group,
            "224.0.0.250".parse::<std::net::IpAddr>().unwrap()
        );

        // Per-interface group wins over the daemon-global default.
        let mut overridden = fresh.clone();
        overridden.babel_interfaces[0].group = Some("224.0.0.251".to_string());
        assert_eq!(
            BabelIfEffective::resolve(&overridden, &entry).group,
            Some("224.0.0.251".parse().unwrap())
        );
        let iface = babel_iface_from_spec(
            &overridden,
            &overridden.babel_interfaces[0],
            &v4_entry,
            [1; 8],
        )
        .expect("the per-interface group binds on a v4 interface");
        assert_eq!(
            iface.transports[0].group,
            "224.0.0.251".parse::<std::net::IpAddr>().unwrap()
        );

        // An unparseable global group is a build error.
        let mut bad = fresh.clone();
        bad.babel_group = Some("not-an-address".to_string());
        let err = match babel_iface_from_spec(&bad, &bad.babel_interfaces[0], &v4_entry, [1; 8]) {
            Err(e) => e,
            Ok(_) => panic!("an unparseable global group must fail the build"),
        };
        assert!(err.contains("invalid babel group address"), "got: {err}");

        // A group change on a kept interface is an identity change:
        // the reload plan restarts (Remove + Add) the loopback unit.
        let lines = plan_babel_reload(&fresh, &coord).expect("valid fresh config");
        assert!(
            lines.iter().any(|l| {
                l.contains(&format!("{lo} restarted (transport identity change"))
                    && l.contains("port/group")
            }),
            "the group change restarts the unit: {lines:?}"
        );
        let plans = coord.take_plans();
        assert_eq!(plans.len(), 1);
        assert!(matches!(&plans[0].ops[0], BabelIfOp::Remove(name) if name == &lo));
        assert!(matches!(&plans[0].ops[1], BabelIfOp::Add(_)));
    }

    /// A manual-path surface change (the `[babel]` port) is reported
    /// as requiring a restart - the transport binds it.
    #[test]
    fn babel_reload_plan_manual_surface_changes() {
        let cfg = babel_cfg();
        let coord = coord_with_lo(&cfg);
        // The live daemon is manual; the fresh config stays manual.
        *coord.target_manual.lock().unwrap() = true;
        coord.target.lock().unwrap().clear();
        let mut fresh = DaemonConfig::with_defaults();
        fresh.babel_port = 6697;
        let lines = plan_babel_reload(&fresh, &coord).expect("valid fresh config");
        assert!(
            lines
                .iter()
                .any(|l| l.contains("babel port change requires a restart")),
            "the port line is reported: {lines:?}"
        );
        assert!(
            coord.take_plans().is_empty(),
            "no unit ops on the manual path"
        );
    }

    /// Consecutive reloads chain: the target table advances at queue
    /// time, so a second SIGHUP with the same configuration is a
    /// no-op (the OSPF/LDP contract).
    #[test]
    fn babel_reload_plan_chains_targets_so_a_repeat_is_a_noop() {
        let cfg = babel_cfg();
        let coord = coord_with_lo(&cfg);
        let mut fresh = cfg.clone();
        fresh.babel_interfaces[0].hello_interval_ms = Some(4_000);
        plan_babel_reload(&fresh, &coord).expect("first reload queues");
        assert_eq!(coord.take_plans().len(), 1);
        let lines = plan_babel_reload(&fresh, &coord).expect("second reload");
        assert!(
            !lines.iter().any(|l| l.contains("queued")),
            "nothing queued on the repeat: {lines:?}"
        );
        assert!(coord.take_plans().is_empty());
    }

    /// The socket-table rewrite contract: removing the unit at
    /// position `p` kills its slots and shifts the later units'
    /// indices down - the demux stays correct without re-registering
    /// any socket. Exercised through the op sequence the drain runs,
    /// on a synthetic table.
    #[test]
    fn babel_reload_sock_table_rewrite_shifts_indices() {
        // Three units, two transports each (uc + mc), the standard
        // table shape: slots ordered unit-major, transport-minor.
        let mut sock_table: Vec<(usize, usize, bool)> = Vec::new();
        let mut registered: Vec<Option<mio::net::UdpSocket>> = Vec::new();
        for unit in 0..3usize {
            for ti in 0..2usize {
                // Real (ephemeral, loopback-bound) sockets for the
                // clones, so "kept" and "dropped" are distinguishable.
                for is_mc in [false, true] {
                    let std_sock = std::net::UdpSocket::bind("127.0.0.1:0").unwrap();
                    registered.push(Some(mio::net::UdpSocket::from_std(std_sock)));
                    sock_table.push((unit, ti, is_mc));
                }
            }
        }
        // Remove unit 1 (position 1): its four slots die; unit 2's
        // shift down to 1.
        let pos = 1usize;
        for (idx, entry) in sock_table.iter_mut().enumerate() {
            if entry.0 == pos {
                *entry = (BABEL_SOCK_TABLE_DEAD, usize::MAX, false);
                registered[idx] = None;
            } else if entry.0 != BABEL_SOCK_TABLE_DEAD && entry.0 > pos {
                entry.0 -= 1;
            }
        }
        let dead: Vec<usize> = sock_table
            .iter()
            .enumerate()
            .filter(|(_, e)| e.0 == BABEL_SOCK_TABLE_DEAD)
            .map(|(i, _)| i)
            .collect();
        assert_eq!(dead, vec![4, 5, 6, 7], "the removed unit's four slots die");
        assert!(
            sock_table[..4].iter().all(|e| e.0 == 0),
            "the unit before the removal keeps its index and tokens"
        );
        assert!(
            sock_table[8..].iter().all(|e| e.0 == 1),
            "the unit after the removal shifted down one"
        );
        assert!(
            registered[..4].iter().all(|r| r.is_some())
                && registered[8..].iter().all(|r| r.is_some()),
            "the live slots' clones kept (before and after the removal point)"
        );
        assert!(
            registered[4..8].iter().all(|r| r.is_none()),
            "the dead slots' clones dropped"
        );
    }
}

/// The decay ticker's RFC 2439 section 4.8.7 reuse step: a reactivated
/// prefix's held announcement must actually come back through the
/// import chain. Holding the damping table's `MutexGuard` across
/// `reimport_damped` would deadlock: the re-import re-enters
/// `DampingImportHook::on_import`, which takes the same non-reentrant
/// lock, while the ticker also holds the router write lock. These tests
/// pin the wiring without FRR: suppress a prefix, hold the announcement,
/// spawn the daemon's real decay ticker, and require the route back
/// in the Loc-RIB within a bounded window - a deadlock fails the
/// test instead of hanging it.
#[cfg(test)]
mod damping_reuse_reimport_tests {
    use super::*;
    use lr_core::addr::Prefix;
    use lr_core::nlri::NlriFamily;
    use lr_core::rib::{Route, RouteKey, RouteOrigin};
    use lr_damping::{DampingConfig, DampingTable};
    use lr_policy::hooks::{DampingImportHook, HookVerdict, ImportHook};
    use lr_router::DefaultRouter;
    use std::sync::atomic::{AtomicBool, Ordering};
    use std::sync::{Arc, Mutex, RwLock};
    use std::time::{Duration, Instant};

    /// Suppress after two flaps, decay far below the reuse threshold
    /// on the first 1-second tick - the whole reuse cycle lands
    /// inside a bounded window without any sleeping beyond the
    /// ticker's own interval.
    fn fast_config() -> DampingConfig {
        DampingConfig {
            additive_incr: 1000,
            suppress_threshold: 2000,
            reuse_threshold: 750,
            upper_limit: 12000,
            decay_interval_s: 1,
            decay_factor_active: 0.001,
            decay_factor_withdrawn: 0.001,
        }
    }

    fn held_route(peer: u64) -> Route {
        Route {
            key: RouteKey::new(
                Prefix::new_v4([203, 0, 113, 0], 24),
                NlriFamily::IPV4_UNICAST,
            ),
            origin: RouteOrigin { proto: 0, peer },
            protocol: lr_core::rib::Protocol::Bgp,
            preference: lr_core::rib::Preference::new(20, 100),
            next_hop: None,
            attributes: lr_core::attr::Attributes::new(),
            age_ms: 0,
            path_id: 0,
            tag: None,
        }
    }

    #[test]
    fn decay_ticker_reimports_held_route_without_deadlock() {
        let table = Arc::new(Mutex::new(DampingTable::new(fast_config()).unwrap()));
        let hook = DampingImportHook::new(Arc::clone(&table));
        let held = hook.held_routes();
        let decay_stop = Arc::new(AtomicBool::new(false));
        let router = Arc::new(RwLock::new(DefaultRouter::new()));
        // The Loc-RIB handle takes per-family shard locks only, so
        // the polling below never blocks on the router's writer -
        // exactly why the daemon hands this same handle to its API
        // readers. Grab it before the ticker exists so a deadlocked
        // writer cannot stall the test's own read path either.
        let rib = { router.read().unwrap().rib_handle() };
        {
            let mut r = router.write().unwrap();
            r.hooks_mut().import.push(Box::new(hook.clone()));
        }
        let route = held_route(1);
        let key = route.key.clone();
        let origin = RouteOrigin { proto: 0, peer: 1 };
        // Two flaps - each withdraw paired with the re-announce
        // import pass - cross the suppress threshold
        // (2 x 1000 >= 2000) with no decay interval elapsing in
        // between.
        hook.on_withdraw_with_origin(origin, &key, 0);
        let mut r_announce = held_route(1);
        let _ = hook.on_import(&mut r_announce);
        hook.on_withdraw_with_origin(origin, &key, 0);
        assert!(
            table.lock().unwrap().is_suppressed(&key.prefix),
            "two rapid flaps must suppress the prefix"
        );
        // The re-announcement is dropped and held for the reuse step.
        let mut r = route;
        assert!(
            matches!(hook.on_import(&mut r), HookVerdict::Drop),
            "a suppressed prefix's announcement must be dropped"
        );
        assert!(
            held.lock().unwrap().len() == 1,
            "the drop stashed the route"
        );
        assert!(rib.best(&key).is_none(), "nothing in Loc-RIB yet");

        spawn_damping_decay_thread(
            Arc::clone(&table),
            Arc::clone(&held),
            Arc::clone(&decay_stop),
            1,
            Arc::clone(&router),
        );

        // The first tick (1 s) decays the FoM (3000 x 0.001) far
        // below the reuse threshold, the prefix reactivates and the
        // held route must come back through the import chain. The
        // 15 s ceiling turns a deadlock (which would otherwise hang
        // forever holding the router write lock) into a clean test
        // failure.
        let deadline = Instant::now() + Duration::from_secs(15);
        while Instant::now() < deadline {
            if rib.best(&key).is_some() {
                decay_stop.store(true, Ordering::Relaxed);
                assert!(
                    held.lock().unwrap().is_empty(),
                    "the reuse step must drain the held cache"
                );
                assert!(
                    !table.lock().unwrap().is_suppressed(&key.prefix),
                    "the prefix is no longer suppressed after reuse"
                );
                return;
            }
            std::thread::sleep(Duration::from_millis(50));
        }
        panic!(
            "the decay ticker never re-imported the held route within 15 s - \
             the damping table lock is probably held across reimport_damped \
             again (self-deadlock; see tests/interop/damping_frr.sh)"
        );
    }
}

/// draft-abraitis-bgp-version-capability-18: the router-wide
/// `[bgp] software_version_encoding` is the default every peer
/// inherits; a per-peer value overrides it. The wire selection must
/// reach `lr_router::SessionConfig` so `lr_bgp::PeerConfig` emits the
/// chosen draft encoding.
#[test]
fn build_session_config_inherits_and_overrides_software_version_encoding() {
    use lr_bgp::capabilities_extra::SoftwareVersionEncoding;

    let mut g = DaemonConfig::with_defaults();
    g.local_as = 64512;
    g.software_version = Some("lr/2.0".to_string());
    g.software_version_encoding = SoftwareVersionEncoding::Draft11;
    let rid = RouterId::from_v4([10, 0, 0, 1]);

    let inherit = PeerSpec {
        remote: Some("192.0.2.2:179".to_string()),
        peer_as: 64513,
        ..PeerSpec::default()
    };
    let sc = build_session_config(&g, &inherit, rid);
    assert_eq!(sc.software_version.as_deref(), Some("lr/2.0"));
    assert_eq!(
        sc.software_version_encoding,
        SoftwareVersionEncoding::Draft11,
        "an unset peer key inherits the router-wide encoding"
    );

    let override_latest = PeerSpec {
        software_version_encoding: Some(SoftwareVersionEncoding::Latest),
        ..inherit
    };
    let sc = build_session_config(&g, &override_latest, rid);
    assert_eq!(
        sc.software_version_encoding,
        SoftwareVersionEncoding::Latest,
        "the per-peer key overrides the router-wide encoding"
    );
}

#[cfg(test)]
mod inbound_peer_match_tests {
    use super::*;

    fn entry(remote: Option<&str>, address: Option<&str>) -> PeerEntry {
        PeerEntry {
            spec: PeerSpec {
                remote: remote.map(str::to_string),
                address: address.map(str::to_string),
                ..PeerSpec::default()
            },
            handle: SessionHandle(1),
            handle_in: None,
            auth: TcpAuth::None,
            gtsm: Gtsm::default(),
            bfd: None,
            busy: Arc::new(AtomicBool::new(false)),
            stop: Arc::new(AtomicBool::new(false)),
            connector_gen: Arc::new(AtomicU64::new(0)),
            connector_exited: Arc::new(AtomicU64::new(0)),
            outbound_lost_collision: Arc::new(AtomicBool::new(false)),
            admin_down: false,
            bfd_strict_mode: false,
        }
    }

    fn v6(s: &str) -> std::net::IpAddr {
        std::net::IpAddr::V6(s.parse().unwrap())
    }

    /// `transport_ip` must accept a bare IPv6 literal (the last colon is
    /// part of the address, not a port separator) and ignore a `%zone`
    /// suffix; otherwise `expected_peer_ip` skips the peer and every
    /// inbound link-local is rejected with "no configured peer matches".
    #[test]
    fn transport_ip_parses_bare_and_scoped_ipv6() {
        let expected = "fe80::1".parse::<IpAddr>().unwrap();
        assert_eq!(transport_ip("fe80::1"), Some(expected));
        assert_eq!(transport_ip("fe80::1%eth0"), Some(expected));
        assert_eq!(transport_ip("[fe80::1]:179"), Some(expected));
        assert_eq!(transport_ip("[fe80::1%eth0]:179"), Some(expected));
    }

    /// The IPv4 and hostname paths are unchanged: `host:port` still
    /// splits at the last colon, and a non-literal host stays `None`.
    #[test]
    fn transport_ip_keeps_the_ipv4_and_hostname_paths() {
        let expected = "192.0.2.1".parse::<IpAddr>().unwrap();
        assert_eq!(transport_ip("192.0.2.1"), Some(expected));
        assert_eq!(transport_ip("192.0.2.1:179"), Some(expected));
        assert_eq!(transport_ip("peer.example:179"), None);
    }

    /// An `address` holding the bare link-local and a `remote` carrying
    /// the zone must both claim the inbound source. The gate binds the
    /// accepted connection to exactly that peer.
    #[test]
    fn link_local_inbound_matches_bare_address_and_scoped_remote() {
        let entries = vec![entry(Some("[fe80::1%eth0]:179"), Some("fe80::1"))];
        let matched = match_inbound_peer(&entries, v6("fe80::1"))
            .expect("the configured peer must claim fe80::1");
        assert_eq!(matched.label(), "[fe80::1%eth0]:179");
    }

    /// A bidirectional peer that configures only `remote` must also
    /// match inbound connections: `expected_peer_ip` falls back to the
    /// host part of `remote`, zone suffix included.
    #[test]
    fn scoped_remote_alone_matches_inbound_source() {
        let entries = vec![entry(Some("[fe80::1%eth0]:179"), None)];
        let matched = match_inbound_peer(&entries, v6("fe80::1"))
            .expect("the remote host must claim fe80::1");
        assert_eq!(matched.label(), "[fe80::1%eth0]:179");
    }

    /// A dual-stack IPv6 listener reports IPv4 endpoints in the
    /// IPv4-mapped form; the canonicalized source must match a peer
    /// configured as the plain IPv4 address, or the gate refuses the
    /// connection.
    #[test]
    fn mapped_ipv4_source_matches_plain_ipv4_peer() {
        let entries = vec![entry(Some("192.0.2.7:179"), None)];
        let mapped = std::net::IpAddr::V6("::ffff:192.0.2.7".parse().unwrap());
        let matched = match_inbound_peer(&entries, mapped)
            .expect("a mapped IPv4 source must claim the plain IPv4 peer");
        assert_eq!(matched.label(), "192.0.2.7:179");
    }

    /// A peer spelled in the mapped form still matches through
    /// `expected_peer_ip`: the expected address canonicalizes just
    /// like the source, so both spellings of one address claim each
    /// other's connections. A true IPv6 source stays a different
    /// address and claims nothing.
    #[test]
    fn mapped_spelled_peer_matches_through_canonical_expected() {
        let entries = vec![entry(Some("::ffff:192.0.2.7"), None)];
        let plain = std::net::IpAddr::V4("192.0.2.7".parse().unwrap());
        let matched = match_inbound_peer(&entries, plain)
            .expect("the canonicalized expected address must claim the plain source");
        assert_eq!(matched.label(), "::ffff:192.0.2.7");
        assert!(
            match_inbound_peer(&entries, v6("2001:db8::7")).is_err(),
            "a true IPv6 source is a different address"
        );
    }
}

/// `strict_inbound`: whether the listener's inbound gate matches
/// connections by source address or keeps the historical accept-any
/// posture. The gate is strict for every configuration that names
/// who may connect; only a listener with no known peer address at
/// all stays accept-any.
#[cfg(test)]
mod strict_inbound_tests {
    use crate::daemon_bgp::strict_inbound;
    use crate::daemon_config::{DaemonConfig, PeerSpec};

    fn config(peers: Vec<PeerSpec>, explicit: bool) -> DaemonConfig {
        let mut cfg = DaemonConfig::with_defaults();
        cfg.peers = peers;
        cfg.explicit_peers = explicit;
        cfg
    }

    fn peer(remote: Option<&str>, address: Option<&str>) -> PeerSpec {
        PeerSpec {
            remote: remote.map(str::to_string),
            address: address.map(str::to_string),
            ..PeerSpec::default()
        }
    }

    /// The forms that were always strict stay strict: an explicit
    /// `[[peer]]` table and any multi-peer configuration.
    #[test]
    fn explicit_and_multi_peer_forms_are_strict() {
        assert!(strict_inbound(&config(
            vec![peer(Some("peer.example:179"), None)],
            true
        )));
        assert!(strict_inbound(&config(
            vec![
                peer(Some("peer.example:179"), None),
                peer(None, Some("192.0.2.9"))
            ],
            false
        )));
    }

    /// A legacy single peer whose transport address is a known IP
    /// literal is strict: the listener has no reason to accept a
    /// connection from any other source, and the accepted connection
    /// would be bound to the peer's session before the OPEN's AS and
    /// router-id checks run.
    #[test]
    fn legacy_single_known_address_peer_is_strict() {
        assert!(strict_inbound(&config(
            vec![peer(Some("192.0.2.7:179"), None)],
            false
        )));
        assert!(strict_inbound(&config(
            vec![peer(None, Some("fe80::1"))],
            false
        )));
    }

    /// The accept-any posture remains only where no address is known:
    /// a hostname remote cannot be matched without resolving it, and
    /// the bare `--listen` form (no peer address at all) asked for a
    /// listener without naming who may connect.
    #[test]
    fn hostname_and_bare_listen_stay_accept_any() {
        assert!(!strict_inbound(&config(
            vec![peer(Some("peer.example:179"), None)],
            false
        )));
        assert!(!strict_inbound(&config(Vec::new(), false)));
    }
}

/// `zone_link_local_source`: the connect path's source-bind zone
/// derivation for link-local sessions. A zone-less link-local source
/// and a scoped link-local peer yield the source with the peer's
/// zone; every other shape passes through unchanged.
mod zone_link_local_source_tests {
    use super::*;

    fn sa6(addr: &str, scope: u32) -> std::net::SocketAddr {
        std::net::SocketAddr::V6(std::net::SocketAddrV6::new(
            addr.parse().unwrap(),
            179,
            0,
            scope,
        ))
    }

    /// The one shape the helper exists for: a zone-less link-local
    /// source plus a scoped link-local peer adopts the peer's zone -
    /// `bind(2)` refuses the zone-less form with EINVAL, so without
    /// the derivation a configured link-local source never dials.
    #[test]
    fn zone_less_link_local_source_adopts_the_scoped_peer_zone() {
        let out = zone_link_local_source(sa6("fe80::78", 0), sa6("fe80::1812", 42));
        assert_eq!(out, sa6("fe80::78", 42));
    }

    /// A source that already carries a zone keeps it - the operator's
    /// spelling is never overwritten.
    #[test]
    fn scoped_source_keeps_its_own_zone() {
        let out = zone_link_local_source(sa6("fe80::78", 7), sa6("fe80::1812", 42));
        assert_eq!(out, sa6("fe80::78", 7));
    }

    /// A zone-less peer (a platform that does not report one) leaves
    /// the source untouched - a zone is never guessed from a zone-less
    /// destination.
    #[test]
    fn zone_less_peer_leaves_the_source_alone() {
        let out = zone_link_local_source(sa6("fe80::78", 0), sa6("fe80::1812", 0));
        assert_eq!(out, sa6("fe80::78", 0));
    }

    /// A non-link-local source (the ordinary global case) is returned
    /// unchanged whatever the peer is.
    #[test]
    fn global_source_passes_through() {
        let out = zone_link_local_source(sa6("2001:db8::1", 0), sa6("fe80::1812", 42));
        assert_eq!(out, sa6("2001:db8::1", 0));
    }

    /// A global peer never rewrites the source: the scope of a
    /// routable destination names nothing about the source's link.
    #[test]
    fn global_peer_leaves_the_source_alone() {
        let out = zone_link_local_source(sa6("fe80::78", 0), sa6("2001:db8::2", 0));
        assert_eq!(out, sa6("fe80::78", 0));
    }

    /// The IPv4 shapes pass through untouched.
    #[test]
    fn ipv4_shapes_pass_through() {
        let v4: std::net::SocketAddr = "192.0.2.9:179".parse().unwrap();
        assert_eq!(zone_link_local_source(v4, sa6("fe80::1812", 42)), v4);
        assert_eq!(
            zone_link_local_source(sa6("fe80::78", 0), v4),
            sa6("fe80::78", 0)
        );
    }
}

mod tcp_auth_secret_tests {
    use super::*;

    /// A malformed or out-of-range TCP-AO key must fail without
    /// echoing the key's secret: the error reaches the startup log
    /// and the SIGHUP/API reload validation receipt, neither of which
    /// is a place for key material. The parsed key id is not secret
    /// and stays in the message.
    #[test]
    fn tcp_ao_key_errors_never_echo_the_secret() {
        let mut g = DaemonConfig::with_defaults();
        g.tcp_ao_keys = vec!["300:s3cret-key-material".to_string()];
        let p = crate::daemon_config::PeerSpec::default();
        let err = build_peer_tcp_auth(&g, &p).unwrap_err();
        assert!(err.contains("300"), "the key id stays: {err}");
        assert!(!err.contains("s3cret"), "the secret never echoes: {err}");

        // A value with no colon carries at most a bare secret: the
        // error drops the value entirely.
        let mut g = DaemonConfig::with_defaults();
        g.tcp_ao_keys = vec!["bare-secret".to_string()];
        let err = build_peer_tcp_auth(&g, &p).unwrap_err();
        assert!(
            !err.contains("bare-secret"),
            "the value never echoes: {err}"
        );
    }
}

/// FRR `neighbor X next-hop-self [force]` / BIRD `next hop self` /
/// `next hop keep`: the daemon's `build_session_config` resolves the
/// per-peer bits over the router-wide `[bgp]` defaults into the
/// single policy enum the advertise path reads, and `finalize`
/// fails closed on the contradictory combinations.
mod next_hop_policy_wiring_tests {
    use super::*;
    use crate::daemon_config::{DaemonConfig, PeerSpec};
    use lr_core::addr::RouterId;

    fn peer_with(extra: PeerSpec) -> PeerSpec {
        PeerSpec {
            remote: Some("192.0.2.2".to_string()),
            peer_as: 64512,
            ..extra
        }
    }

    /// Per-peer keys win over the router-wide defaults; every bit on
    /// becomes `Force`, `SelfAddress` alone is the plain form.
    #[test]
    fn build_session_config_resolves_the_next_hop_policy() {
        let mut g = DaemonConfig::with_defaults();
        g.local_as = 64512;
        // Router-wide default off -> Role.
        let sc = build_session_config(
            &g,
            &peer_with(PeerSpec::default()),
            RouterId::from_v4([10, 0, 0, 1]),
        );
        assert_eq!(sc.next_hop_policy, lr_bgp::NextHopPolicy::Role);

        // Per-peer `next_hop_self` -> SelfAddress.
        let p = peer_with(PeerSpec {
            next_hop_self: Some(true),
            ..PeerSpec::default()
        });
        let sc = build_session_config(&g, &p, RouterId::from_v4([10, 0, 0, 1]));
        assert_eq!(sc.next_hop_policy, lr_bgp::NextHopPolicy::SelfAddress);

        // Per-peer force (with self) -> Force.
        let p = peer_with(PeerSpec {
            next_hop_self: Some(true),
            next_hop_self_force: Some(true),
            ..PeerSpec::default()
        });
        let sc = build_session_config(&g, &p, RouterId::from_v4([10, 0, 0, 1]));
        assert_eq!(sc.next_hop_policy, lr_bgp::NextHopPolicy::Force);

        // Per-peer preserve -> Preserve, even with a router-wide
        // self default (the peer overrides the global).
        let mut g2 = DaemonConfig::with_defaults();
        g2.local_as = 64512;
        g2.next_hop_self = true;
        let p = peer_with(PeerSpec {
            next_hop_preserve: Some(true),
            ..PeerSpec::default()
        });
        let sc = build_session_config(&g2, &p, RouterId::from_v4([10, 0, 0, 1]));
        assert_eq!(sc.next_hop_policy, lr_bgp::NextHopPolicy::Preserve);

        // Router-wide self alone -> SelfAddress for a peer that
        // sets nothing.
        let mut g3 = DaemonConfig::with_defaults();
        g3.local_as = 64512;
        g3.next_hop_self = true;
        let sc = build_session_config(
            &g3,
            &peer_with(PeerSpec::default()),
            RouterId::from_v4([10, 0, 0, 1]),
        );
        assert_eq!(sc.next_hop_policy, lr_bgp::NextHopPolicy::SelfAddress);
    }

    /// `finalize` rejects preserve + self on the same peer, force
    /// without self, and the router-wide equivalents.
    #[test]
    fn finalize_rejects_contradictory_next_hop_policies() {
        let mut g = DaemonConfig::with_defaults();
        g.local_as = 64512;
        g.next_hop_self = true;
        g.next_hop_preserve = true;
        let err = g.finalize().unwrap_err();
        assert!(
            err.contains("next_hop_preserve and next_hop_self contradict"),
            "got: {err}"
        );

        let mut g = DaemonConfig::with_defaults();
        g.local_as = 64512;
        g.next_hop_self_force = true;
        let err = g.finalize().unwrap_err();
        assert!(
            err.contains("next_hop_self_force without next_hop_self"),
            "got: {err}"
        );

        let mut g = DaemonConfig::with_defaults();
        g.local_as = 64512;
        g.peers = vec![peer_with(PeerSpec {
            next_hop_self: Some(true),
            next_hop_preserve: Some(true),
            ..PeerSpec::default()
        })];
        let err = g.finalize().unwrap_err();
        assert!(
            err.contains("peer 192.0.2.2") && err.contains("contradict"),
            "got: {err}"
        );

        // A consistent config stays loadable (the router-id gate below
        // the policy check needs the speaker identity set).
        let mut g = DaemonConfig::with_defaults();
        g.local_as = 64512;
        g.router_id = "10.0.0.1".to_string();
        g.peers = vec![peer_with(PeerSpec {
            next_hop_self: Some(true),
            next_hop_self_force: Some(true),
            ..PeerSpec::default()
        })];
        g.finalize().unwrap();
    }

    /// The TOML subset and the `.lr` DSL share `apply_config_key`,
    /// so both parse the new keys with the same schema: a bad value
    /// is refused instead of silently ignored.
    #[test]
    fn peer_next_hop_keys_parse_in_both_dialects() {
        // TOML subset.
        let mut cfg = DaemonConfig::default();
        crate::daemon_config::parse_toml_subset(
            "[[peer]]\nremote = \"192.0.2.2\"\npeer_as = 64512\nnext_hop_self = true\nnext_hop_self_force = true\n",
            &mut cfg,
        )
        .unwrap();
        assert_eq!(cfg.peers[0].next_hop_self, Some(true));
        assert_eq!(cfg.peers[0].next_hop_self_force, Some(true));
        assert_eq!(cfg.peers[0].next_hop_preserve, None);

        // A typo'd value fails closed.
        let mut cfg = DaemonConfig::default();
        let err = crate::daemon_config::parse_toml_subset(
            "[[peer]]\nremote = \"192.0.2.2\"\nnext_hop_self = maybe\n",
            &mut cfg,
        )
        .unwrap_err();
        assert!(err.contains("bad next_hop_self"), "got: {err}");

        // Unknown peer key: warned, not fatal (the [[peer]] schema).
        let mut cfg = DaemonConfig::default();
        crate::daemon_config::parse_toml_subset(
            "[[peer]]\nremote = \"192.0.2.2\"\nnext_hop = true\n",
            &mut cfg,
        )
        .unwrap();
        assert!(cfg
            .warnings
            .iter()
            .any(|w| w.contains("unknown peer key 'next_hop'")));
    }
}

/// The RFC 8966 section A.2 update-interval derivation: three times the
/// hello interval, in the u64 the engine keeps.
mod babel_interval_tests {
    use super::*;

    /// RFC 8966 section A.2 derives the update interval from the hello
    /// interval when the operator does not spell one: three times the
    /// hello. The product belongs to the u64 the engine keeps - the
    /// u32 predecessor panicked in a debug build for a hello above
    /// 1_431_655_766 ms and wrapped to ~0 ms in a release build,
    /// collapsing the announce loop into a continuous stream.
    #[test]
    fn babel_update_interval_derivation_does_not_wrap() {
        assert_eq!(babel_update_interval_ms(1_000, None), 3_000);
        assert_eq!(babel_update_interval_ms(1_000, Some(5_000)), 5_000);
        // The derivation is pure: the config layer already rejects a
        // zero hello (RFC 8966 section A.2), so the helper stays arithmetic
        // only.
        assert_eq!(babel_update_interval_ms(0, None), 0);
        // The maximal hello multiplies through instead of wrapping.
        assert_eq!(
            babel_update_interval_ms(u32::MAX, None),
            3 * u64::from(u32::MAX)
        );
    }

    /// The catch-up Hello advance keeps the schedule on the epoch:
    /// the deadline moves by whole periods, never to `now_ms`. A
    /// loop that resets the deadline to the observation time instead
    /// drifts forward by its own lateness every period, and BIRD's
    /// receiver-side Hello expiry (1.5x interval) eventually fires
    /// between two of lr's Hellos - with `limit 2` it sees at most
    /// one bit in the window and declares the neighbour unreachable.
    #[test]
    fn babel_hello_epoch_stays_aligned_under_late_polls() {
        let period = 1_000u64;
        // Current period still running: nothing to catch up.
        assert_eq!(babel_missed_hello_periods(0, period, 999), 0);
        assert_eq!(babel_missed_hello_periods(0, period, 1_000), 1);
        // 350 ms late: exactly one missed period. The advance lands
        // the deadline on 1_000 - the epoch multiple, in the past -
        // so the next Hello fires at 2_000, not 1_350 + 1_000.
        assert_eq!(babel_missed_hello_periods(0, period, 1_350), 1);
        assert_eq!(babel_missed_hello_periods(0, period, 1_350) * period, 1_000);
        // Two and a half periods late still lands on the epoch.
        assert_eq!(babel_missed_hello_periods(1_000, period, 4_500), 3);
        assert_eq!(1_000 + 3 * period, 4_000);
        // Degenerate interval: pure arithmetic, no division by zero.
        assert_eq!(babel_missed_hello_periods(0, 0, 1_000), 0);

        // A steady history of 100 ms lateness never accumulates drift:
        // after every advance the deadline is an epoch multiple, never
        // in the future, and the next fire stays within one period.
        // The reset-to-now schedule would sit at 12 x 1_100 = 13_200
        // by the end - a full period past the epoch.
        let mut deadline = 0u64;
        let mut now = 0u64;
        for _ in 0..12 {
            now += period + 100;
            let missed = babel_missed_hello_periods(deadline, period, now);
            if missed > 0 {
                deadline += missed * period;
            }
            assert_eq!(deadline % period, 0);
            assert!(deadline <= now);
            assert!(now - deadline < period);
        }
        assert_eq!(deadline, 13 * period);
        // Reset-to-now would have drifted to `now` itself.
        assert_eq!(now, 13_200);
    }
}

/// The daemon-level reload re-syncs the embedded BGP engine owns on
/// a multi-protocol daemon - the damping controller, the ROA surface
/// and the peer-health table (`resync_damping_reload`,
/// `resync_roa_reload`, `resync_peer_health_reload`). The engine's
/// reload closure calls these with the handles the standalone daemon
/// passes to `reload_config` as arguments; these tests pin the
/// helpers' contracts directly so the two call shapes cannot drift.
#[cfg(test)]
mod engine_daemon_level_resync_tests {
    use super::*;
    use std::sync::{Arc, Mutex, RwLock};

    fn write_config(path: &std::path::Path, roa_blocks: bool, damping_enabled: bool) {
        let roa = if roa_blocks {
            "roa {\n    prefix \"203.0.113.0/24\";\n    asn 64512;\n}\n"
        } else {
            ""
        };
        let contents = format!(
            "bgp {{\n    local_as 64512;\n    peer_as 64513;\n    router_id \"10.0.0.1\";\n}}\n\
             {roa}damping {{\n    enabled {damping_enabled};\n}}\n"
        );
        std::fs::write(path, contents).expect("write temp config");
    }

    fn temp_config_path(tag: &str) -> std::path::PathBuf {
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "lr-daemon-resync-{tag}-{}-{n}.lr",
            std::process::id()
        ))
    }

    fn load(path: &std::path::Path) -> DaemonConfig {
        let mut cfg = DaemonConfig::with_defaults();
        crate::daemon_config::load_config_file(
            path.to_str().unwrap(),
            None,
            &mut cfg,
            crate::compat::TomlLoad::Reject,
        )
        .expect("load config");
        cfg.finalize().expect("finalize config");
        cfg
    }

    /// The ROA re-sync replaces the inline layer without clobbering
    /// a loader thread's contribution: the registry's union (inline +
    /// every source) is what lands in the store, so an edited
    /// `roa { ... }` block on a multi-protocol daemon reaches the
    /// import filters with the loader entries intact - the supervisor
    /// previously skipped the re-sync entirely (its `reload_config`
    /// call passes `None` for the handles), so the edit was silent.
    #[test]
    fn roa_resync_replaces_inline_and_keeps_loader_layers() {
        let cfg_path = temp_config_path("roa");
        write_config(&cfg_path, true, false);
        let fresh = load(&cfg_path);
        let _ = std::fs::remove_file(&cfg_path);

        let store = Arc::new(lr_bgp::RoaStore::new());
        let registry = Arc::new(Mutex::new(crate::daemon_roa_loader::RoaLayerRegistry::new()));
        // One loader source contributes an entry the inline block
        // does not name.
        let loader_entry: lr_bgp::RoaEntry = lr_bgp::RoaEntry::exact(
            "198.51.100.0/24".parse().unwrap(),
            lr_core::addr::Asn(64512),
        );
        registry
            .lock()
            .unwrap()
            .replace("file:/roas.json".into(), vec![loader_entry], &store);
        assert_eq!(store.len(), 1, "the loader layer is live");

        let lines = resync_roa_reload(&fresh, &store, Some(&registry), &[], None);
        assert!(
            lines.iter().any(|l| l.contains("roa table")),
            "the re-sync reports the applied table: {lines:?}"
        );
        // The union: the loader's entry plus the fresh inline entry.
        assert_eq!(store.len(), 2, "inline replaced, loader kept");
        assert_eq!(registry.lock().unwrap().len(), 2);

        // A second pass with the same config is idempotent.
        let lines = resync_roa_reload(&fresh, &store, Some(&registry), &[], None);
        assert_eq!(store.len(), 2);
        assert!(
            !lines.iter().any(|l| l.contains("roa table")),
            "an unchanged table stays quiet: {lines:?}"
        );

        // Removing the inline block withdraws its layer only.
        let cfg_path = temp_config_path("roa-empty");
        write_config(&cfg_path, false, false);
        let fresh = load(&cfg_path);
        let _ = std::fs::remove_file(&cfg_path);
        resync_roa_reload(&fresh, &store, Some(&registry), &[], None);
        assert_eq!(
            store.len(),
            1,
            "the loader entry survives the inline removal"
        );
    }

    /// A reload that adds an `[bgp.rpki] cache` to a daemon started
    /// without one cannot start the RTR thread mid-run - the receipt
    /// says so instead of letting the reload look applied while
    /// validation keeps running on the static `[[roa]]` table alone.
    /// The roa-source branch reports the same shape for a loader
    /// thread it cannot spawn; this pins the RTR twin.
    #[test]
    fn rpki_reload_reports_a_cache_added_without_a_live_thread() {
        let cfg_path = temp_config_path("rpki-add");
        write_config(&cfg_path, false, false);
        let mut fresh = load(&cfg_path);
        let _ = std::fs::remove_file(&cfg_path);
        fresh.rpki.cache = Some("127.0.0.1:8282".into());

        let store = Arc::new(lr_bgp::RoaStore::new());
        let lines = resync_roa_reload(&fresh, &store, None, &[], None);
        assert!(
            lines
                .iter()
                .any(|l| l.contains("rpki cache '127.0.0.1:8282' added")
                    && l.contains("restart the daemon to start the RTR thread")),
            "the added cache answers with a restart receipt: {lines:?}"
        );

        // A config that adds no cache stays quiet - the receipt is
        // the diff of the RPKI surface, not an unconditional banner.
        fresh.rpki.cache = None;
        let lines = resync_roa_reload(&fresh, &store, None, &[], None);
        assert!(
            !lines.iter().any(|l| l.contains("rpki cache")),
            "no cache, no receipt: {lines:?}"
        );
    }

    /// The peer-health re-sync flips the rollout mode on a live
    /// table, stays quiet when the mode did not change, and reports
    /// the restart line when no table was installed at startup.
    #[test]
    fn peer_health_resync_flips_quiets_and_reports() {
        let cfg_path = temp_config_path("ph");
        write_config(&cfg_path, false, false);
        let mut fresh = load(&cfg_path);
        let _ = std::fs::remove_file(&cfg_path);
        fresh.peer_health.rollout = String::from("observe");

        // No table at startup + enabled in the fresh config: the
        // restart line (the standalone daemon and a multi-protocol
        // daemon without BGP both report this shape).
        let lines = resync_peer_health_reload(None, &fresh);
        assert!(
            lines
                .iter()
                .any(|l| l.contains("peer-health enabled in config but not running")),
            "the restart requirement is named: {lines:?}"
        );

        // A live table flips.
        let table = Arc::new(Mutex::new(lr_peer_health::PeerHealthTable::new(
            lr_peer_health::PeerHealthConfig::default(),
        )));
        let lines = resync_peer_health_reload(Some(&table), &fresh);
        assert!(
            lines
                .iter()
                .any(|l| l.contains("peer-health rollout off -> observe")),
            "the flip is reported: {lines:?}"
        );
        assert_eq!(
            table.lock().unwrap().config().rollout,
            lr_peer_health::RolloutMode::Observe
        );

        // The same mode again stays quiet.
        let lines = resync_peer_health_reload(Some(&table), &fresh);
        assert!(
            lines.is_empty(),
            "an unchanged rollout mode is not re-reported: {lines:?}"
        );
    }

    /// A live table plus a fresh config that re-tunes a window or
    /// budget knob: the receipt names the restart the table's
    /// contract promises ("online parameters stay stable during
    /// comparison windows"), and the live tuning is
    /// verifiably untouched. An unchanged tuning with a rolled-out
    /// table stays quiet.
    #[test]
    fn peer_health_resync_reports_a_re_tune_without_applying_it() {
        let table = Arc::new(Mutex::new(lr_peer_health::PeerHealthTable::new(
            lr_peer_health::PeerHealthConfig::default(),
        )));
        let mut fresh = DaemonConfig::with_defaults();
        fresh.peer_health.config.max_backoff = 32;
        let lines = resync_peer_health_reload(Some(&table), &fresh);
        assert!(
            lines.iter().any(|l| {
                l.contains("peer-health tuning changed")
                    && l.contains("a restart is required to re-tune")
            }),
            "the re-tune names its restart: {lines:?}"
        );
        // The live table keeps its tuning - only the receipt moved.
        assert_eq!(
            table.lock().unwrap().config().max_backoff,
            lr_peer_health::PeerHealthConfig::default().max_backoff
        );
        // An unchanged config against the same table reports nothing.
        let same = DaemonConfig::with_defaults();
        let lines = resync_peer_health_reload(Some(&table), &same);
        assert!(
            lines.is_empty(),
            "an unchanged tuning and mode stay quiet: {lines:?}"
        );
    }

    /// The damping re-sync's standalone transitions are already
    /// pinned by `damping_reload_toggle_tests` through
    /// `reload_config`; what this test adds is the embedded shape:
    /// a controller the engine owns (installed at startup), a fresh
    /// config that re-tunes it, and the `resync_damping_reload` call
    /// the embedded engine closure makes - the on->on arm must
    /// re-tune the live table and preserve the FoM history, which is
    /// exactly what a multi-protocol daemon's SIGHUP needs.
    #[test]
    fn damping_resync_retunes_the_engine_owned_controller() {
        let cfg_path = temp_config_path("damp");
        write_config(&cfg_path, false, true);
        let mut fresh = load(&cfg_path);
        let _ = std::fs::remove_file(&cfg_path);
        fresh.damping.config.suppress_threshold = 4000;

        let router = Arc::new(RwLock::new(lr_router::DefaultRouter::new()));
        let damping_state: Arc<Mutex<Option<DampingController>>> = Arc::new(Mutex::new(None));
        // Startup installed the controller with the default tuning.
        let table = Arc::new(Mutex::new(
            lr_damping::DampingTable::new(lr_damping::DampingConfig::default()).unwrap(),
        ));
        let enabled = Arc::new(std::sync::atomic::AtomicBool::new(true));
        let decay_stop = Arc::new(std::sync::atomic::AtomicBool::new(false));
        let hook = lr_policy::hooks::DampingImportHook::with_enabled(
            Arc::clone(&table),
            Arc::clone(&enabled),
        );
        router
            .write()
            .unwrap()
            .hooks_mut()
            .import
            .push(Box::new(hook));
        *damping_state.lock().unwrap() = Some(DampingController {
            enabled: Arc::clone(&enabled),
            decay_stop,
            table: Arc::clone(&table),
            held: Arc::new(Mutex::new(Default::default())),
        });

        let lines = resync_damping_reload(&damping_state, &fresh, &router);
        assert!(
            lines
                .iter()
                .any(|l| l.contains("damping re-tuned") && l.contains("FoM history preserved")),
            "the re-tune is reported: {lines:?}"
        );
        assert_eq!(
            table.lock().unwrap().config().suppress_threshold,
            4000,
            "the live table reads the fresh tuning"
        );
    }
}

#[cfg(test)]
mod reload_identity_seed_tests {
    use super::*;
    use crate::daemon_config::ReloadIdentity;

    /// A config file that omits the identity flags the daemon booted
    /// with still reloads: the fresh parse seeds the running
    /// router-id, local AS and protocol set before `finalize`, so a
    /// partial file does not fail the speaker-identity gate.
    #[test]
    fn reload_config_seeds_the_running_identity() {
        let _logger_guard = crate::daemon_logger::LOGGER_TEST_GUARD
            .lock()
            .unwrap_or_else(|e| e.into_inner());
        let path = std::env::temp_dir().join(format!("lr-reload-seed-{}.lr", std::process::id()));
        let text = concat!(
            "peer \"p\" {\n",
            "    remote \"192.0.2.2:179\";\n",
            "    peer_as 64513;\n",
            "}\n",
        );
        std::fs::write(&path, text).expect("write temp config");
        let identity = ReloadIdentity {
            protocol: "bgp".into(),
            router_id: "192.0.2.1".into(),
            local_as: 64512,
            ospf_version: "v2".into(),
            labeled_networks: Vec::new(),
            mrt_feed: None,
            mrt_feed_cap: 0,
            shutdown_mode: "immediate".into(),
            shutdown_drain_rate_per_sec: 50,
            shutdown_drain_max_wait_secs: 600,
        };
        // Without the seed the file fails the speaker-identity gate.
        let mut bare = DaemonConfig::with_defaults();
        crate::daemon_config::load_config_file(
            path.to_str().unwrap(),
            None,
            &mut bare,
            crate::compat::TomlLoad::Reject,
        )
        .expect("the file parses");
        let err = bare.finalize().expect_err("unseeded identity fails");
        assert!(err.contains("router_id is required"), "{err}");

        let router = Arc::new(RwLock::new(DefaultRouter::new()));
        let current_networks = Arc::new(Mutex::new(network_reload_state(
            &DaemonConfig::with_defaults(),
        )));
        let lines = reload_config(
            Some(path.to_str().unwrap()),
            None,
            &identity,
            &router,
            &current_networks,
            None,
            None,
            None,
            &[],
            None,
            PeerHealthReload::Table(None),
            &[],
        );
        assert!(
            !lines.iter().any(|l| l.contains("keeping current config")),
            "the seeded reload succeeds: {lines:?}"
        );
        let _ = std::fs::remove_file(&path);
    }
}

/// The MRT feed is a startup-only install: a reload that changes the
/// pair must say so (the receipt names the restart) instead of
/// silently keeping the running feed, and a reload whose file leaves
/// the pair alone must stay quiet.
#[cfg(test)]
mod mrt_feed_reload_receipt_tests {
    use super::*;

    fn temp_config_path(tag: &str) -> std::path::PathBuf {
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "lr-daemon-mrt-reload-{tag}-{}-{n}.lr",
            std::process::id()
        ))
    }

    fn write_config(path: &std::path::Path, mrt_feed: Option<&str>) {
        let feed_line = match mrt_feed {
            Some(path) => format!("mrt_feed \"{path}\";\n"),
            None => String::new(),
        };
        let contents = format!(
            "bgp {{\n    local_as 64512;\n    peer_as 64513;\n    router_id \"10.0.0.1\";\n}}\n\
             {feed_line}"
        );
        std::fs::write(path, contents).expect("write temp config");
    }

    fn reload(path: &std::path::Path, startup: &DaemonConfig) -> Vec<String> {
        let identity = crate::daemon_config::ReloadIdentity::from_config(startup);
        let router = Arc::new(RwLock::new(DefaultRouter::new()));
        let current_networks = Arc::new(Mutex::new(network_reload_state(startup)));
        reload_config(
            Some(path.to_str().unwrap()),
            None,
            &identity,
            &router,
            &current_networks,
            None,
            None,
            None,
            &[],
            None,
            PeerHealthReload::Table(None),
            &[],
        )
    }

    #[test]
    fn changed_feed_reports_the_restart() {
        let cfg_path = temp_config_path("changed");
        write_config(&cfg_path, Some("new-table.mrt"));
        let mut startup = DaemonConfig::with_defaults();
        startup.mrt_feed = Some("old-table.mrt".into());
        let lines = reload(&cfg_path, &startup);
        assert!(
            lines.iter().any(|l| {
                l.contains("mrt-feed old-table.mrt (cap 0) -> new-table.mrt (cap 0)")
                    && l.contains("restart required")
            }),
            "a changed feed names the restart: {lines:?}"
        );
        let _ = std::fs::remove_file(&cfg_path);
    }

    #[test]
    fn unchanged_feed_stays_quiet() {
        // The file carries the same feed the daemon started with:
        // no receipt (nothing changed, nothing to report).
        let cfg_path = temp_config_path("same");
        write_config(&cfg_path, Some("table.mrt"));
        let mut startup = DaemonConfig::with_defaults();
        startup.mrt_feed = Some("table.mrt".into());
        let lines = reload(&cfg_path, &startup);
        assert!(
            !lines.iter().any(|l| l.contains("mrt-feed")),
            "an unchanged feed reports nothing: {lines:?}"
        );
        let _ = std::fs::remove_file(&cfg_path);
    }

    #[test]
    fn omitted_keys_keep_the_running_feed_quiet() {
        // The daemon started with a feed; the reloaded file drops
        // the keys. The seed carries the running pair into the fresh
        // parse, so the omission reads as "unchanged" - by design: a
        // flag-started daemon must not report a feed change on every
        // SIGHUP of a file that never mentioned the feed. The
        // changed-feed test covers the spelled difference; here the
        // omission is not a removal.
        let cfg_path = temp_config_path("omitted");
        write_config(&cfg_path, None);
        let mut startup = DaemonConfig::with_defaults();
        startup.mrt_feed = Some("table.mrt".into());
        let lines = reload(&cfg_path, &startup);
        assert!(
            !lines.iter().any(|l| l.contains("mrt-feed")),
            "omitting the keys keeps the running feed (the seed): {lines:?}"
        );
        let _ = std::fs::remove_file(&cfg_path);
    }

    #[test]
    fn cap_only_change_reports_the_restart() {
        // The path stays; the cap moves. The pair compare catches it.
        let cfg_path = temp_config_path("cap");
        std::fs::write(
            &cfg_path,
            "bgp {\n    local_as 64512;\n    peer_as 64513;\n    router_id \"10.0.0.1\";\n}\n\
             mrt_feed \"table.mrt\";\nmrt_feed_cap 500;\n",
        )
        .expect("write temp config");
        let mut startup = DaemonConfig::with_defaults();
        startup.mrt_feed = Some("table.mrt".into());
        let lines = reload(&cfg_path, &startup);
        assert!(
            lines.iter().any(|l| {
                l.contains("mrt-feed table.mrt (cap 0) -> table.mrt (cap 500)")
                    && l.contains("restart required")
            }),
            "a cap-only change still names the restart: {lines:?}"
        );
        let _ = std::fs::remove_file(&cfg_path);
    }
}

/// The `[shutdown]` block's reload receipt: the drain controller and
/// its front-of-chain import gate are a startup-only install, so a
/// changed block reports the restart instead of applying nothing in
/// silence with a "no network changes" reload.
mod shutdown_reload_receipt_tests {
    use super::*;

    fn temp_config_path(tag: &str) -> std::path::PathBuf {
        static SEQ: std::sync::atomic::AtomicU64 = std::sync::atomic::AtomicU64::new(0);
        let n = SEQ.fetch_add(1, std::sync::atomic::Ordering::Relaxed);
        std::env::temp_dir().join(format!(
            "lr-daemon-shutdown-reload-{tag}-{}-{n}.lr",
            std::process::id()
        ))
    }

    /// A config with a `[shutdown]` block carrying the given keys.
    fn write_config(path: &std::path::Path, mode: &str, rate: u32) {
        let contents = format!(
            "bgp {{\n    local_as 64512;\n    peer_as 64513;\n    router_id \"10.0.0.1\";\n}}\n\
             shutdown {{\n    mode \"{mode}\";\n    drain_rate_per_sec {rate};\n}}\n"
        );
        std::fs::write(path, contents).expect("write temp config");
    }

    fn reload(path: &std::path::Path, startup: &DaemonConfig) -> Vec<String> {
        let identity = crate::daemon_config::ReloadIdentity::from_config(startup);
        let router = Arc::new(RwLock::new(DefaultRouter::new()));
        let current_networks = Arc::new(Mutex::new(network_reload_state(startup)));
        reload_config(
            Some(path.to_str().unwrap()),
            None,
            &identity,
            &router,
            &current_networks,
            None,
            None,
            None,
            &[],
            None,
            PeerHealthReload::Table(None),
            &[],
        )
    }

    #[test]
    fn changed_block_reports_the_restart_with_each_moved_key() {
        // The daemon started on the defaults (immediate, 50/s); the
        // file switches to drain at 75/s. Both moved keys appear in
        // the one receipt line.
        let cfg_path = temp_config_path("changed");
        write_config(&cfg_path, "drain", 75);
        let startup = DaemonConfig::with_defaults();
        let lines = reload(&cfg_path, &startup);
        assert!(
            lines.iter().any(|l| {
                l.contains("shutdown mode immediate -> drain")
                    && l.contains("drain-rate 50/s -> 75/s")
                    && l.contains("restart required to apply")
            }),
            "each moved key is named in the receipt: {lines:?}"
        );
        let _ = std::fs::remove_file(&cfg_path);
    }

    #[test]
    fn a_block_equal_to_the_startup_stays_quiet() {
        // The file spells exactly what the daemon started with
        // (defaults): no receipt, nothing changed.
        let cfg_path = temp_config_path("same");
        write_config(&cfg_path, "immediate", 50);
        let startup = DaemonConfig::with_defaults();
        let lines = reload(&cfg_path, &startup);
        assert!(
            !lines.iter().any(|l| l.contains("shutdown ")),
            "an unchanged block reports nothing: {lines:?}"
        );
        let _ = std::fs::remove_file(&cfg_path);
    }

    #[test]
    fn an_omitted_block_keeps_the_running_posture_quiet() {
        // The daemon started in drain mode; the reloaded file drops
        // the block entirely. The seed carries the running values
        // into the fresh parse, so the omission is not a change (a
        // flag-started daemon must not report a shutdown change on
        // every SIGHUP of a file that never mentioned the block).
        let cfg_path = temp_config_path("omitted");
        std::fs::write(
            &cfg_path,
            "bgp {\n    local_as 64512;\n    peer_as 64513;\n    router_id \"10.0.0.1\";\n}\n",
        )
        .expect("write temp config");
        let mut startup = DaemonConfig::with_defaults();
        startup.shutdown_mode = "drain".into();
        startup.shutdown_drain_rate_per_sec = 75;
        let lines = reload(&cfg_path, &startup);
        assert!(
            !lines.iter().any(|l| l.contains("shutdown ")),
            "omitting the block keeps the running posture (the seed): {lines:?}"
        );
        let _ = std::fs::remove_file(&cfg_path);
    }
}

/// The off-thread SIGHUP dispatch: the reload closure runs on the
/// `lr-reload` helper (never the dispatching thread), a SIGHUP that
/// arrives while one still runs is coalesced into it, and the
/// single-flight flag retires when the reload finishes so the next
/// SIGHUP runs again. The helper holds the same gate
/// [`Runtime::run_reload`] holds, so a synchronous reload and a
/// dispatched one serialize rather than interleave.
mod off_thread_reload_tests {
    use super::*;
    use std::sync::atomic::AtomicUsize;

    fn gated_runtime(reload: Arc<dyn Fn() -> Vec<String> + Send + Sync>) -> Arc<Runtime> {
        Arc::new(Runtime {
            reload_gate: Arc::new(Mutex::new(())),
            reload_in_flight: Arc::new(AtomicBool::new(false)),
            reload,
            router: Arc::new(RwLock::new(DefaultRouter::new())),
            event_bus: lr_router::event_bus::EventBus::new(),
            kernel_mirror: std::sync::OnceLock::new(),
            running: Arc::new(AtomicBool::new(true)),
            status_lines: Arc::new(Vec::new),
            roa_len: None,
            roa_store: None,
            peer_health_table: None,
            filter_metrics: Mutex::new(None),
            session_idents: Arc::new(Mutex::new(std::collections::HashMap::new())),
            engine_reloads: Arc::new(Mutex::new(Vec::new())),
            protocol_views: Arc::new(crate::proto_views::ProtoViews::new()),
            shutdown: None,
            speaker_identity: RwLock::new((0, String::new())),
        })
    }

    /// Bounded wait for `flag` to reach `want`.
    fn wait_for(flag: &Arc<AtomicUsize>, want: usize) {
        for _ in 0..200 {
            if flag.load(Ordering::SeqCst) == want {
                return;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        panic!(
            "flag never reached {want} (now {})",
            flag.load(Ordering::SeqCst)
        );
    }

    /// Two SIGHUP dispatches with the first reload still running: the
    /// closure runs once (the second is coalesced into the first), the
    /// receipt lines come back through the helper, and the flag
    /// retires so a third SIGHUP after completion runs the closure
    /// again.
    #[test]
    fn a_sighup_while_one_runs_coalesces_into_it() {
        let started = Arc::new(AtomicUsize::new(0));
        let done = Arc::new(AtomicUsize::new(0));
        let rt = gated_runtime({
            let started = Arc::clone(&started);
            let done = Arc::clone(&done);
            Arc::new(move || {
                started.fetch_add(1, Ordering::SeqCst);
                // Hold the reload open until the test has fired its
                // second SIGHUP.
                while done.load(Ordering::SeqCst) == 0 {
                    std::thread::sleep(Duration::from_millis(5));
                }
                vec!["reload receipt line".to_string()]
            })
        });

        run_reload_off_thread(&rt);
        wait_for(&started, 1);
        // The first reload holds the gate open; the second SIGHUP
        // coalesces instead of queueing a second closure run.
        run_reload_off_thread(&rt);
        assert_eq!(
            started.load(Ordering::SeqCst),
            1,
            "the second SIGHUP must not start a second reload"
        );
        done.store(1, Ordering::SeqCst);
        // The flag retires when the reload finishes; a third SIGHUP
        // runs the closure again.
        while rt.reload_in_flight.load(Ordering::SeqCst) {
            std::thread::sleep(Duration::from_millis(5));
        }
        run_reload_off_thread(&rt);
        wait_for(&started, 2);
        done.store(2, Ordering::SeqCst);
    }

    /// A panic inside the reload closure dies with the helper thread;
    /// the single-flight flag retires as the panic unwinds through
    /// [`ReloadInFlightGuard`], so the next SIGHUP dispatches a fresh
    /// reload instead of coalescing into a flag no thread will clear.
    #[test]
    fn a_panicking_reload_retires_the_single_flight_flag() {
        let started = Arc::new(AtomicUsize::new(0));
        let rt = gated_runtime({
            let started = Arc::clone(&started);
            Arc::new(move || {
                started.fetch_add(1, Ordering::SeqCst);
                panic!("reload blew up");
            })
        });

        run_reload_off_thread(&rt);
        wait_for(&started, 1);
        // The panicked helper must leave the flag down - the guard's
        // Drop ran during the unwind - so a second SIGHUP runs the
        // closure again instead of reporting a coalesced reload.
        for _ in 0..200 {
            if !rt.reload_in_flight.load(Ordering::SeqCst) {
                break;
            }
            std::thread::sleep(Duration::from_millis(10));
        }
        assert!(
            !rt.reload_in_flight.load(Ordering::SeqCst),
            "the flag must retire after the panicked reload"
        );
        run_reload_off_thread(&rt);
        wait_for(&started, 2);
    }

    /// The dispatched reload and a synchronous
    /// ([`Runtime::run_reload`]) one serialize on the gate: the
    /// helper holds the gate for its whole execution, so the closure
    /// bodies never interleave.
    #[test]
    fn a_dispatched_reload_serializes_with_a_synchronous_one() {
        let active = Arc::new(AtomicUsize::new(0));
        let overlaps = Arc::new(AtomicUsize::new(0));
        let run = |active: &Arc<AtomicUsize>, overlaps: &Arc<AtomicUsize>| {
            let active = Arc::clone(active);
            let overlaps = Arc::clone(overlaps);
            Arc::new(move || {
                if active.fetch_add(1, Ordering::SeqCst) != 0 {
                    overlaps.fetch_add(1, Ordering::SeqCst);
                }
                std::thread::sleep(Duration::from_millis(50));
                active.fetch_sub(1, Ordering::SeqCst);
                Vec::new() as Vec<String>
            })
        };
        let rt = gated_runtime(run(&active, &overlaps));

        // The helper runs one reload; two synchronous reloads race
        // it for the gate.
        run_reload_off_thread(&rt);
        let a = {
            let rt = Arc::clone(&rt);
            std::thread::spawn(move || rt.run_reload())
        };
        let _ = rt.run_reload();
        let _ = a.join();
        assert_eq!(
            overlaps.load(Ordering::SeqCst),
            0,
            "the dispatched and synchronous reloads must serialize"
        );
    }
}
