//! End-to-end tests for the cross-protocol redistribution engine.
//!
//! The redistribution engine bridges routes between protocols:
//! - BGP → OSPF (via type-5 AS-external LSAs)
//! - OSPF → BGP (re-originated as locally originated BGP routes)
//! - Babel → BGP
//! - Metric policy (inherit / fixed / add)
//! - Prefix-list filtering
//!
//! These tests use the in-process byte pump — the same pattern as
//! `route_propagation.rs` and `bgp_session_modes.rs`.

use lr_core::addr::{Asn, IpAddr, Prefix, RouterId};
use lr_core::nlri::NlriFamily;
use lr_core::rib::Protocol;
use lr_router::{
    DefaultRouter, MetricPolicy, RedistributionPipe, RouterEvent, RouterInstance, SessionConfig,
    SessionHandle,
};

/// Pump bytes between two routers' sessions until no output remains.
fn pump(a: &mut DefaultRouter, ha: SessionHandle, b: &mut DefaultRouter, hb: SessionHandle) {
    for _ in 0..32 {
        let out_a = a.drain_output(ha);
        if !out_a.is_empty() {
            b.feed_input(hb, &out_a).unwrap();
        }
        let out_b = b.drain_output(hb);
        if !out_b.is_empty() {
            a.feed_input(ha, &out_b).unwrap();
        }
        if out_a.is_empty() && out_b.is_empty() {
            let late_a = a.drain_output(ha);
            if !late_a.is_empty() {
                b.feed_input(hb, &late_a).unwrap();
                continue;
            }
            return;
        }
    }
}

const V4_A: RouterId = RouterId::from_v4([10, 0, 0, 1]);
const V4_B: RouterId = RouterId::from_v4([10, 0, 0, 2]);

// ===========================================================================
// BGP → BGP redistribution (re-originate)
// ===========================================================================

/// A pipe from BGP to BGP re-originates learned routes as locally
/// originated. This is the simplest case — the route's protocol stays
/// BGP, but `origin.proto` becomes 2 (locally originated).
#[test]
fn bgp_to_bgp_redistribution_re_originates() {
    let mut a = DefaultRouter::new();
    let mut b = DefaultRouter::new();
    let ha = a
        .add_session(
            SessionConfig::bgp(Asn(64512), Asn(64513), V4_A)
                .with_local_address(IpAddr::V4([192, 0, 2, 1])),
        )
        .unwrap();
    let hb = b
        .add_session(
            SessionConfig::bgp(Asn(64513), Asn(64512), V4_B)
                .with_local_address(IpAddr::V4([192, 0, 2, 2])),
        )
        .unwrap();
    a.start_session(ha).unwrap();
    b.start_session(hb).unwrap();
    pump(&mut a, ha, &mut b, hb);

    // Add a BGP → BGP pipe before the route arrives.
    a.add_redistribution_pipe(RedistributionPipe::new(Protocol::Bgp, Protocol::Bgp));

    // B originates a route; A learns it via BGP.
    b.originate(
        Prefix::new_v4([203, 0, 113, 0], 24),
        Some(IpAddr::V4([192, 0, 2, 2])),
    );
    pump(&mut a, ha, &mut b, hb);

    // A's Loc-RIB must have the route.
    let snap = a.rib_snapshot();
    assert_eq!(snap.len(), 1, "A must have the BGP route");
    assert_eq!(snap[0].key.prefix, Prefix::new_v4([203, 0, 113, 0], 24));

    // The redistribute log event must fire.
    let events = a.poll_events();
    let redistributed = events.iter().any(|e| {
        matches!(
            e,
            RouterEvent::Log(msg) if msg.contains("redistribute")
        )
    });
    assert!(redistributed, "redistribute log event must fire");
}

// ===========================================================================
// Metric policy: fixed
// ===========================================================================

/// A BGP → BGP pipe with `MetricPolicy::Fixed(100)` overrides the
/// route's metric to 100.
#[test]
fn redistribution_fixed_metric() {
    let mut a = DefaultRouter::new();
    let mut b = DefaultRouter::new();
    let ha = a
        .add_session(
            SessionConfig::bgp(Asn(64512), Asn(64513), V4_A)
                .with_local_address(IpAddr::V4([192, 0, 2, 1])),
        )
        .unwrap();
    let hb = b
        .add_session(
            SessionConfig::bgp(Asn(64513), Asn(64512), V4_B)
                .with_local_address(IpAddr::V4([192, 0, 2, 2])),
        )
        .unwrap();
    a.start_session(ha).unwrap();
    b.start_session(hb).unwrap();
    pump(&mut a, ha, &mut b, hb);

    a.add_redistribution_pipe(
        RedistributionPipe::new(Protocol::Bgp, Protocol::Bgp).with_metric(MetricPolicy::Fixed(100)),
    );

    b.originate(
        Prefix::new_v4([203, 0, 113, 0], 24),
        Some(IpAddr::V4([192, 0, 2, 2])),
    );
    pump(&mut a, ha, &mut b, hb);

    let snap = a.rib_snapshot();
    assert_eq!(snap.len(), 1);
    // The redistributed route's metric should be 100 (fixed).
    assert_eq!(
        snap[0].preference.metric, 100,
        "metric must be fixed at 100"
    );
}

// ===========================================================================
// Prefix-list filter
// ===========================================================================

/// A BGP → BGP pipe with an allow-list only redistributes matching
/// prefixes. Non-matching prefixes pass through unchanged.
#[test]
fn redistribution_prefix_filter() {
    let mut a = DefaultRouter::new();
    let mut b = DefaultRouter::new();
    let ha = a
        .add_session(
            SessionConfig::bgp(Asn(64512), Asn(64513), V4_A)
                .with_local_address(IpAddr::V4([192, 0, 2, 1])),
        )
        .unwrap();
    let hb = b
        .add_session(
            SessionConfig::bgp(Asn(64513), Asn(64512), V4_B)
                .with_local_address(IpAddr::V4([192, 0, 2, 2])),
        )
        .unwrap();
    a.start_session(ha).unwrap();
    b.start_session(hb).unwrap();
    pump(&mut a, ha, &mut b, hb);

    // Only redistribute 203.0.113.0/24, not 198.51.100.0/24.
    a.add_redistribution_pipe(
        RedistributionPipe::new(Protocol::Bgp, Protocol::Bgp)
            .with_allow_prefixes(vec![Prefix::new_v4([203, 0, 113, 0], 24)]),
    );

    b.originate(
        Prefix::new_v4([203, 0, 113, 0], 24),
        Some(IpAddr::V4([192, 0, 2, 2])),
    );
    b.originate(
        Prefix::new_v4([198, 51, 100, 0], 24),
        Some(IpAddr::V4([192, 0, 2, 2])),
    );
    pump(&mut a, ha, &mut b, hb);

    let events = a.poll_events();
    // Only 203.0.113.0/24 should trigger a redistribute log.
    let redistribute_count = events
        .iter()
        .filter(|e| matches!(e, RouterEvent::Log(msg) if msg.contains("redistribute")))
        .count();
    assert_eq!(
        redistribute_count, 1,
        "only the matching prefix triggers redistribution"
    );
}

// ===========================================================================
// Withdrawal propagation
// ===========================================================================

/// When the source route is withdrawn, the redistributed route is also
/// withdrawn.
#[test]
fn redistribution_withdraw_propagates() {
    let mut a = DefaultRouter::new();
    let mut b = DefaultRouter::new();
    let ha = a
        .add_session(
            SessionConfig::bgp(Asn(64512), Asn(64513), V4_A)
                .with_local_address(IpAddr::V4([192, 0, 2, 1])),
        )
        .unwrap();
    let hb = b
        .add_session(
            SessionConfig::bgp(Asn(64513), Asn(64512), V4_B)
                .with_local_address(IpAddr::V4([192, 0, 2, 2])),
        )
        .unwrap();
    a.start_session(ha).unwrap();
    b.start_session(hb).unwrap();
    pump(&mut a, ha, &mut b, hb);

    a.add_redistribution_pipe(RedistributionPipe::new(Protocol::Bgp, Protocol::Bgp));

    let key = b.originate(
        Prefix::new_v4([203, 0, 113, 0], 24),
        Some(IpAddr::V4([192, 0, 2, 2])),
    );
    pump(&mut a, ha, &mut b, hb);
    assert_eq!(a.rib_snapshot().len(), 1);

    // B withdraws the route; A's redistributed copy must disappear.
    b.unoriginate(&key);
    pump(&mut a, ha, &mut b, hb);

    // A's Loc-RIB should now be empty (the route was withdrawn and the
    // redistributed copy was cleaned up).
    let snap = a.rib_snapshot();
    assert!(
        snap.is_empty()
            || snap
                .iter()
                .all(|r| r.key.prefix != Prefix::new_v4([203, 0, 113, 0], 24)),
        "redistributed route must be withdrawn when source disappears"
    );

    let events = a.poll_events();
    let withdraw_log = events.iter().any(|e| {
        matches!(
            e,
            RouterEvent::Log(msg) if msg.contains("redistribute: withdraw")
        )
    });
    assert!(withdraw_log, "withdraw log must fire");
}

// ===========================================================================
// Pipe removal
// ===========================================================================

/// `remove_redistribution_pipe` removes matching pipes and returns the
/// count.
#[test]
fn remove_redistribution_pipe() {
    let mut a = DefaultRouter::new();
    a.add_redistribution_pipe(RedistributionPipe::new(Protocol::Bgp, Protocol::Bgp));
    a.add_redistribution_pipe(RedistributionPipe::new(Protocol::Bgp, Protocol::Ospfv2));
    a.add_redistribution_pipe(RedistributionPipe::new(Protocol::Ospfv2, Protocol::Bgp));

    let removed = a.remove_redistribution_pipe(Protocol::Bgp, Protocol::Bgp);
    assert_eq!(removed, 1);

    let removed = a.remove_redistribution_pipe(Protocol::Bgp, Protocol::Bgp);
    assert_eq!(removed, 0, "already removed");
}

// ===========================================================================
// Metric policy: add
// ===========================================================================

/// `MetricPolicy::Add(N)` adds N to the source metric.
#[test]
fn redistribution_add_metric() {
    let mut a = DefaultRouter::new();
    let mut b = DefaultRouter::new();
    let ha = a
        .add_session(
            SessionConfig::bgp(Asn(64512), Asn(64513), V4_A)
                .with_local_address(IpAddr::V4([192, 0, 2, 1])),
        )
        .unwrap();
    let hb = b
        .add_session(
            SessionConfig::bgp(Asn(64513), Asn(64512), V4_B)
                .with_local_address(IpAddr::V4([192, 0, 2, 2])),
        )
        .unwrap();
    a.start_session(ha).unwrap();
    b.start_session(hb).unwrap();
    pump(&mut a, ha, &mut b, hb);

    a.add_redistribution_pipe(
        RedistributionPipe::new(Protocol::Bgp, Protocol::Bgp).with_metric(MetricPolicy::Add(50)),
    );

    // B originates with AS_PATH length 1 (metric = 1 from AS_PATH).
    b.originate(
        Prefix::new_v4([203, 0, 113, 0], 24),
        Some(IpAddr::V4([192, 0, 2, 2])),
    );
    pump(&mut a, ha, &mut b, hb);

    let snap = a.rib_snapshot();
    assert_eq!(snap.len(), 1);
    // The source metric for a locally originated route with empty AS_PATH
    // is 1 (AS_PATH length); Add(50) → metric = 51.
    assert_eq!(snap[0].preference.metric, 51, "metric must be 1 + 50 = 51");
}

// ===========================================================================
// IPv6 redistribution
// ===========================================================================

/// BGP → BGP redistribution works for IPv6 prefixes too.
#[test]
fn redistribution_ipv6() {
    let mut a = DefaultRouter::new();
    let mut b = DefaultRouter::new();
    let ha = a
        .add_session(
            SessionConfig::bgp(Asn(64512), Asn(64513), V4_A)
                .with_mp_families(vec![NlriFamily::IPV4_UNICAST, NlriFamily::IPV6_UNICAST])
                .with_local_address(IpAddr::V6([
                    0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
                ])),
        )
        .unwrap();
    let hb = b
        .add_session(
            SessionConfig::bgp(Asn(64513), Asn(64512), V4_B)
                .with_mp_families(vec![NlriFamily::IPV4_UNICAST, NlriFamily::IPV6_UNICAST])
                .with_local_address(IpAddr::V6([
                    0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2,
                ])),
        )
        .unwrap();
    a.start_session(ha).unwrap();
    b.start_session(hb).unwrap();
    pump(&mut a, ha, &mut b, hb);

    a.add_redistribution_pipe(RedistributionPipe::new(Protocol::Bgp, Protocol::Bgp));

    b.originate_family(
        Prefix::new_v6(
            [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            64,
        ),
        NlriFamily::IPV6_UNICAST,
        Some(IpAddr::V6([
            0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2,
        ])),
    );
    pump(&mut a, ha, &mut b, hb);

    let snap = a.rib_snapshot();
    assert_eq!(snap.len(), 1, "A must have the IPv6 route");
    assert_eq!(snap[0].key.family, NlriFamily::IPV6_UNICAST);

    let events = a.poll_events();
    let redistributed = events.iter().any(|e| {
        matches!(
            e,
            RouterEvent::Log(msg) if msg.contains("redistribute")
        )
    });
    assert!(redistributed, "IPv6 redistribute must fire");
}

// ===========================================================================
// Tag propagation: pipe.tag → redistributed route's tag slot
// ===========================================================================

/// A BGP → BGP pipe with `with_tag(N)` propagates N to the redistributed
/// BGP route's `tag` slot. The route struct carries the tag verbatim —
/// a BGP `bgp.tag` filter-DSL accessor does not yet exist, so the value
/// is only observable via the route struct today (embedders reading the
/// Loc-RIB programmatically). Mirrors how the OSPF paths feed `pipe.tag`
/// into the type-5 / type-7 LSA's `external_route_tag` field.
#[test]
fn bgp_to_bgp_redistribution_applies_nonzero_tag() {
    let mut a = DefaultRouter::new();
    let mut b = DefaultRouter::new();
    let ha = a
        .add_session(
            SessionConfig::bgp(Asn(64512), Asn(64513), V4_A)
                .with_local_address(IpAddr::V4([192, 0, 2, 1])),
        )
        .unwrap();
    let hb = b
        .add_session(
            SessionConfig::bgp(Asn(64513), Asn(64512), V4_B)
                .with_local_address(IpAddr::V4([192, 0, 2, 2])),
        )
        .unwrap();
    a.start_session(ha).unwrap();
    b.start_session(hb).unwrap();
    pump(&mut a, ha, &mut b, hb);

    a.add_redistribution_pipe(
        RedistributionPipe::new(Protocol::Bgp, Protocol::Bgp).with_tag(0xdead_beef),
    );

    b.originate(
        Prefix::new_v4([203, 0, 113, 0], 24),
        Some(IpAddr::V4([192, 0, 2, 2])),
    );
    pump(&mut a, ha, &mut b, hb);

    let snap = a.rib_snapshot();
    assert_eq!(snap.len(), 1, "A must have the redistributed route");
    assert_eq!(
        snap[0].tag,
        Some(0xdead_beef),
        "pipe.tag must propagate to the redistributed BGP route's tag slot",
    );
}

/// `pipe.tag == 0` collapses to `None` on the redistributed BGP route.
/// This keeps the absence-of-tag and tag-zero cases distinct — an OSPF
/// route with no `route_tag` reads as `defined(ospf.tag) == false`, the
/// same shape the BGP side adopts here.
#[test]
fn bgp_to_bgp_redistribution_zero_tag_collapses_to_none() {
    let mut a = DefaultRouter::new();
    let mut b = DefaultRouter::new();
    let ha = a
        .add_session(
            SessionConfig::bgp(Asn(64512), Asn(64513), V4_A)
                .with_local_address(IpAddr::V4([192, 0, 2, 1])),
        )
        .unwrap();
    let hb = b
        .add_session(
            SessionConfig::bgp(Asn(64513), Asn(64512), V4_B)
                .with_local_address(IpAddr::V4([192, 0, 2, 2])),
        )
        .unwrap();
    a.start_session(ha).unwrap();
    b.start_session(hb).unwrap();
    pump(&mut a, ha, &mut b, hb);

    // Default-constructed pipe carries `tag = 0` — the same shape
    // `with_tag(0)` would produce.
    a.add_redistribution_pipe(RedistributionPipe::new(Protocol::Bgp, Protocol::Bgp));

    b.originate(
        Prefix::new_v4([203, 0, 113, 0], 24),
        Some(IpAddr::V4([192, 0, 2, 2])),
    );
    pump(&mut a, ha, &mut b, hb);

    let snap = a.rib_snapshot();
    assert_eq!(snap.len(), 1);
    assert_eq!(
        snap[0].tag, None,
        "pipe.tag == 0 must collapse to None on the redistributed route",
    );
}

// ===========================================================================
// BGP → OSPF withdrawal propagation
// ===========================================================================

/// A BGP → OSPFv2 pipe originates a type-5 LSA for a learned prefix,
/// and the source route's withdrawal MaxAge-flushes it: without the
/// pipe-fed tracking the type-5 kept flooding forever after its source
/// left the Loc-RIB (FRR runs `ospf_external_info_delete` on the same
/// event).
#[test]
fn bgp_to_ospf_redistribution_withdraw_propagates() {
    let mut a = DefaultRouter::new();
    let mut b = DefaultRouter::new();
    let ha = a
        .add_session(
            SessionConfig::bgp(Asn(64512), Asn(64513), V4_A)
                .with_local_address(IpAddr::V4([192, 0, 2, 1])),
        )
        .unwrap();
    let hb = b
        .add_session(
            SessionConfig::bgp(Asn(64513), Asn(64512), V4_B)
                .with_local_address(IpAddr::V4([192, 0, 2, 2])),
        )
        .unwrap();
    // The OSPF session sets the router id and attaches area 0 — the
    // plane the type-5 originates into.
    let _hospf = a
        .add_session(SessionConfig::ospfv2(V4_A, 0).with_ospf_mtu(1500))
        .unwrap();
    a.start_session(ha).unwrap();
    b.start_session(hb).unwrap();
    pump(&mut a, ha, &mut b, hb);

    a.add_redistribution_pipe(RedistributionPipe::new(Protocol::Bgp, Protocol::Ospfv2));

    let key = b.originate(
        Prefix::new_v4([203, 0, 113, 0], 24),
        Some(IpAddr::V4([192, 0, 2, 2])),
    );
    pump(&mut a, ha, &mut b, hb);

    // The type-5's link-state ID is the masked network.
    let network = u32::from_be_bytes([203, 0, 113, 0]);
    let router_id = u32::from_be_bytes([10, 0, 0, 1]);
    let ls_type = lr_ospf::lsa::LsaTypeV2::AsExternalLsa as u16;
    assert!(
        a.ospf_area_lsa(0, ls_type, network, router_id).is_some(),
        "the pipe must originate a type-5 for the learned prefix"
    );

    // B withdraws the route; the type-5 must leave the LSDB.
    b.unoriginate(&key);
    pump(&mut a, ha, &mut b, hb);
    assert!(
        a.ospf_area_lsa(0, ls_type, network, router_id).is_none(),
        "the type-5 must be MaxAge-flushed when its source disappears"
    );

    let events = a.poll_events();
    assert!(
        events.iter().any(|e| matches!(
            e,
            RouterEvent::Log(msg) if msg.contains("redistribute: withdraw 203.0.113.0/24 from OSPF")
        )),
        "the OSPF withdrawal must log, got: {events:?}"
    );
}

/// The same pipe shape on the OSPFv3 plane: a learned v6 prefix
/// originates a 0x4005 and its withdrawal flushes it.
#[test]
fn bgp_to_ospfv3_redistribution_withdraw_propagates() {
    let mut a = DefaultRouter::new();
    let mut b = DefaultRouter::new();
    let ha = a
        .add_session(
            SessionConfig::bgp(Asn(64512), Asn(64513), V4_A)
                .with_local_address(IpAddr::V6([
                    0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
                ]))
                .with_mp_families(vec![NlriFamily::IPV4_UNICAST, NlriFamily::IPV6_UNICAST]),
        )
        .unwrap();
    let hb = b
        .add_session(
            SessionConfig::bgp(Asn(64513), Asn(64512), V4_B)
                .with_local_address(IpAddr::V6([
                    0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2,
                ]))
                .with_mp_families(vec![NlriFamily::IPV4_UNICAST, NlriFamily::IPV6_UNICAST]),
        )
        .unwrap();
    let _hospf = a
        .add_session(SessionConfig::ospfv3(V4_A, 0).with_ospf_mtu(1500))
        .unwrap();
    a.start_session(ha).unwrap();
    b.start_session(hb).unwrap();
    pump(&mut a, ha, &mut b, hb);

    a.add_redistribution_pipe(RedistributionPipe::new(Protocol::Bgp, Protocol::Ospfv3));

    let p = Prefix::new_v6(
        [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
        64,
    );
    let key = b.originate_family(
        p,
        NlriFamily::IPV6_UNICAST,
        Some(IpAddr::V6([
            0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2,
        ])),
    );
    pump(&mut a, ha, &mut b, hb);

    let router_id = u32::from_be_bytes([10, 0, 0, 1]);
    let ls_type = lr_ospf::lsa::v3::LS_TYPE_AS_EXTERNAL;
    // The 0x4005's LS ID is stable per prefix; find it by scanning the
    // area's self-originated externals rather than predicting it.
    let found = (1..=8).find_map(|ls_id| a.ospf_area_lsa(0, ls_type, ls_id, router_id));
    assert!(found.is_some(), "the pipe must originate a 0x4005");

    b.unoriginate(&key);
    pump(&mut a, ha, &mut b, hb);
    let still = (1..=8).any(|ls_id| a.ospf_area_lsa(0, ls_type, ls_id, router_id).is_some());
    assert!(
        !still,
        "the 0x4005 must be MaxAge-flushed when its source disappears"
    );
}

/// Removing an OSPF-target pipe flushes the externals it fed; a pipe
/// with another source into the same plane keeps its own entries.
#[test]
fn ospf_pipe_removal_flushes_fed_externals() {
    let mut a = DefaultRouter::new();
    let mut b = DefaultRouter::new();
    let ha = a
        .add_session(
            SessionConfig::bgp(Asn(64512), Asn(64513), V4_A)
                .with_local_address(IpAddr::V4([192, 0, 2, 1])),
        )
        .unwrap();
    let hb = b
        .add_session(
            SessionConfig::bgp(Asn(64513), Asn(64512), V4_B)
                .with_local_address(IpAddr::V4([192, 0, 2, 2])),
        )
        .unwrap();
    let _hospf = a
        .add_session(SessionConfig::ospfv2(V4_A, 0).with_ospf_mtu(1500))
        .unwrap();
    a.start_session(ha).unwrap();
    b.start_session(hb).unwrap();
    pump(&mut a, ha, &mut b, hb);

    a.add_redistribution_pipe(RedistributionPipe::new(Protocol::Bgp, Protocol::Ospfv2));
    // A second pipe with a different source into the same plane: its
    // entries must survive the first pipe's removal.
    a.add_redistribution_pipe(RedistributionPipe::new(Protocol::Static, Protocol::Ospfv2));

    b.originate(
        Prefix::new_v4([203, 0, 113, 0], 24),
        Some(IpAddr::V4([192, 0, 2, 2])),
    );
    pump(&mut a, ha, &mut b, hb);

    let network = u32::from_be_bytes([203, 0, 113, 0]);
    let router_id = u32::from_be_bytes([10, 0, 0, 1]);
    let ls_type = lr_ospf::lsa::LsaTypeV2::AsExternalLsa as u16;
    assert!(a.ospf_area_lsa(0, ls_type, network, router_id).is_some());

    // Removing the BGP → OSPFv2 pipe flushes the BGP-fed external.
    let removed = a.remove_redistribution_pipe(Protocol::Bgp, Protocol::Ospfv2);
    assert_eq!(removed, 1);
    assert!(
        a.ospf_area_lsa(0, ls_type, network, router_id).is_none(),
        "the BGP-fed type-5 must flush with its pipe"
    );
}

/// A route originated after a pipe was configured — with no peer path
/// competing for the key — still reaches the pipe: the origination
/// fast path runs the same redistribution pass the decision process
/// runs (the daemon's `--network` on a fresh daemon).
#[test]
fn originate_after_pipe_reaches_the_pipe() {
    let mut a = DefaultRouter::new();
    // No sessions at all: the origination takes the no-competitor fast
    // path, the shape that skipped the pipe before the fix.
    a.add_redistribution_pipe(RedistributionPipe::new(Protocol::Bgp, Protocol::Bgp));
    let _ = a.originate(
        Prefix::new_v4([203, 0, 113, 0], 24),
        Some(IpAddr::V4([192, 0, 2, 1])),
    );
    let events = a.poll_events();
    assert!(
        events.iter().any(|e| matches!(
            e,
            RouterEvent::Log(msg) if msg.contains("redistribute: 203.0.113.0/24 -> BGP")
        )),
        "the originated route must flow through the pipe, got: {events:?}"
    );
}

/// Removing an OSPFv2 pipe flushes only the v2 plane's pipe-fed
/// externals: a v6 entry the still-configured OSPFv3 pipe fed survives
/// — the stale scan reads the entry's plane (a v4 prefix rides v2, a
/// v6 one v3) and not just its source protocol.
#[test]
fn ospf_pipe_removal_is_per_plane() {
    let mut a = DefaultRouter::new();
    let mut b = DefaultRouter::new();
    let ha = a
        .add_session(
            SessionConfig::bgp(Asn(64512), Asn(64513), V4_A)
                .with_local_address(IpAddr::V6([
                    0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
                ]))
                .with_mp_families(vec![NlriFamily::IPV4_UNICAST, NlriFamily::IPV6_UNICAST]),
        )
        .unwrap();
    let hb = b
        .add_session(
            SessionConfig::bgp(Asn(64513), Asn(64512), V4_B)
                .with_local_address(IpAddr::V6([
                    0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2,
                ]))
                .with_mp_families(vec![NlriFamily::IPV4_UNICAST, NlriFamily::IPV6_UNICAST]),
        )
        .unwrap();
    let _h2 = a
        .add_session(SessionConfig::ospfv2(V4_A, 0).with_ospf_mtu(1500))
        .unwrap();
    let _h3 = a
        .add_session(SessionConfig::ospfv3(V4_A, 1).with_ospf_mtu(1500))
        .unwrap();
    a.start_session(ha).unwrap();
    b.start_session(hb).unwrap();
    pump(&mut a, ha, &mut b, hb);

    a.add_redistribution_pipe(RedistributionPipe::new(Protocol::Bgp, Protocol::Ospfv2));
    a.add_redistribution_pipe(RedistributionPipe::new(Protocol::Bgp, Protocol::Ospfv3));

    b.originate(
        Prefix::new_v4([203, 0, 113, 0], 24),
        Some(IpAddr::V4([192, 0, 2, 2])),
    );
    b.originate_family(
        Prefix::new_v6(
            [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1],
            64,
        ),
        NlriFamily::IPV6_UNICAST,
        Some(IpAddr::V6([
            0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2,
        ])),
    );
    pump(&mut a, ha, &mut b, hb);

    let network = u32::from_be_bytes([203, 0, 113, 0]);
    let router_id = u32::from_be_bytes([10, 0, 0, 1]);
    let ls5 = lr_ospf::lsa::LsaTypeV2::AsExternalLsa as u16;
    let ls4005 = lr_ospf::lsa::v3::LS_TYPE_AS_EXTERNAL;
    assert!(a.ospf_area_lsa(0, ls5, network, router_id).is_some());
    assert!(
        (1..=8).any(|ls_id| a.ospf_area_lsa(1, ls4005, ls_id, router_id).is_some()),
        "the v3 pipe must originate a 0x4005"
    );

    // Removing the v2 pipe flushes the type-5 and leaves the 0x4005.
    let removed = a.remove_redistribution_pipe(Protocol::Bgp, Protocol::Ospfv2);
    assert_eq!(removed, 1);
    assert!(
        a.ospf_area_lsa(0, ls5, network, router_id).is_none(),
        "the v2-fed type-5 must flush with its pipe"
    );
    assert!(
        (1..=8).any(|ls_id| a.ospf_area_lsa(1, ls4005, ls_id, router_id).is_some()),
        "the v3-fed 0x4005 must survive the v2 pipe's removal"
    );
}
