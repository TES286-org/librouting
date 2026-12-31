//! End-to-end tests for the cross-protocol redistribution engine.
//!
//! The redistribution engine bridges routes between protocols:
//! - BGP -> OSPF (via type-5 AS-external LSAs)
//! - OSPF -> BGP (re-originated as locally originated BGP routes)
//! - Babel -> BGP
//! - Metric policy (inherit / fixed / add)
//! - Prefix-list filtering
//!
//! These tests use the in-process byte pump - the same pattern as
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
// BGP -> BGP redistribution (re-originate)
// ===========================================================================

/// A pipe from BGP to BGP re-originates learned routes as locally
/// originated. This is the simplest case - the route's protocol stays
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

    // Add a BGP -> BGP pipe before the route arrives.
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

/// A BGP -> BGP pipe with `MetricPolicy::Fixed(100)` overrides the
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

/// A BGP -> BGP pipe with an allow-list only redistributes matching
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
    // is 1 (AS_PATH length); Add(50) -> metric = 51.
    assert_eq!(snap[0].preference.metric, 51, "metric must be 1 + 50 = 51");
}

// ===========================================================================
// IPv6 redistribution
// ===========================================================================

/// BGP -> BGP redistribution works for IPv6 prefixes too.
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
// Tag propagation: pipe.tag -> redistributed route's tag slot
// ===========================================================================

/// A BGP -> BGP pipe with `with_tag(N)` propagates N to the redistributed
/// BGP route's `tag` slot. The route struct carries the tag verbatim -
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
/// This keeps the absence-of-tag and tag-zero cases distinct - an OSPF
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

    // Default-constructed pipe carries `tag = 0` - the same shape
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
// BGP -> OSPF withdrawal propagation (RFC 2328 section 12.4.3)
// ===========================================================================

/// One BGP feed peer plus one OSPF area on the redistributing router
/// (`rid`, area 0) - the minimum a `bgp -> ospf` pipe needs to originate
/// a type-5 into an LSDB. Returns `(feed router, feed session handle,
/// redistributing session handle)`; the caller drives both routers.
fn ospf_redistribution_topology(
    r: &mut DefaultRouter,
    rid: u32,
) -> (DefaultRouter, SessionHandle, SessionHandle) {
    let mut peer = DefaultRouter::new();
    let ha = r
        .add_session(
            SessionConfig::bgp(Asn(64512), Asn(64513), V4_A)
                .with_local_address(IpAddr::V4([192, 0, 2, 1])),
        )
        .unwrap();
    let hb = peer
        .add_session(
            SessionConfig::bgp(Asn(64513), Asn(64512), V4_B)
                .with_local_address(IpAddr::V4([192, 0, 2, 2])),
        )
        .unwrap();
    r.add_session(SessionConfig::ospfv2(RouterId::from_u32(rid), 0))
        .unwrap();
    r.start_session(ha).unwrap();
    peer.start_session(hb).unwrap();
    pump(r, ha, &mut peer, hb);
    (peer, hb, ha)
}

/// The type-5 AS-external LSA one of these tests' routers originates
/// for `203.0.113.0/24` - present while the pipe's source route holds,
/// absent once the withdrawal flushes it.
fn type5_lsa(r: &DefaultRouter, rid: u32) -> Option<lr_ospf::lsa::Lsa> {
    let net = u32::from_be_bytes([203, 0, 113, 0]);
    r.ospf_area_lsa(0, lr_ospf::lsa::LsaTypeV2::AsExternalLsa as u16, net, rid)
}

/// When the BGP route a `bgp -> ospf` pipe redistributed disappears,
/// the type-5 AS-external LSA the pipe originated is withdrawn from
/// the OSPF LSDB - the LSA must not outlive the route that fed the
/// pipe (RFC 2328 section 12.4.3: the externals a router advertises are the
/// externals its redistribution sources hold).
#[test]
fn bgp_to_ospf_withdrawal_flushes_the_type5() {
    const RID: u32 = 0x0101_0101;
    let mut a = DefaultRouter::new();
    let (mut b, hb, ha) = ospf_redistribution_topology(&mut a, RID);

    a.add_redistribution_pipe(RedistributionPipe::new(Protocol::Bgp, Protocol::Ospfv2));

    let key = b.originate(
        Prefix::new_v4([203, 0, 113, 0], 24),
        Some(IpAddr::V4([192, 0, 2, 2])),
    );
    pump(&mut a, ha, &mut b, hb);
    assert!(
        type5_lsa(&a, RID).is_some(),
        "the pipe originates the type-5 for the BGP route"
    );

    // B withdraws the route; the type-5 must leave the LSDB.
    b.unoriginate(&key);
    pump(&mut a, ha, &mut b, hb);
    assert!(
        type5_lsa(&a, RID).is_none(),
        "the type-5 must be flushed when its source route disappears"
    );

    let events = a.poll_events();
    assert!(
        events.iter().any(|e| matches!(
            e,
            RouterEvent::Log(msg) if msg.contains("withdraw 203.0.113.0/24 from OSPF")
        )),
        "the OSPF withdrawal must be logged"
    );
}

/// Removing an OSPF-target pipe flushes the type-5s it produced: the
/// LSAs are the pipe's own output, not Loc-RIB candidates, so they go
/// with the pipe (a still-configured pipe from another source protocol
/// re-feeds the key on its next source change).
#[test]
fn removing_an_ospf_target_pipe_flushes_the_type5() {
    const RID: u32 = 0x0202_0202;
    let mut a = DefaultRouter::new();
    let (mut b, hb, ha) = ospf_redistribution_topology(&mut a, RID);

    a.add_redistribution_pipe(RedistributionPipe::new(Protocol::Bgp, Protocol::Ospfv2));
    b.originate(
        Prefix::new_v4([203, 0, 113, 0], 24),
        Some(IpAddr::V4([192, 0, 2, 2])),
    );
    pump(&mut a, ha, &mut b, hb);
    assert!(type5_lsa(&a, RID).is_some());

    let removed = a.remove_redistribution_pipe(Protocol::Bgp, Protocol::Ospfv2);
    assert_eq!(removed, 1);
    assert!(
        type5_lsa(&a, RID).is_none(),
        "removing the pipe must flush the type-5 it originated"
    );
    // A second removal finds nothing to flush.
    assert_eq!(
        a.remove_redistribution_pipe(Protocol::Bgp, Protocol::Ospfv2),
        0
    );
}

/// A type-5 fed by a *different* source protocol outlives one source's
/// disappearance: with `bgp -> ospf` and `static -> ospf` pipes on the
/// same prefix, the BGP route's withdrawal re-ranks the static and the
/// reselect re-feeds it through its own pipe - the LSA stays (with the
/// static's metric), the same attribution discipline the BGP copies
/// follow.
#[test]
fn a_static_fed_type5_survives_a_bgp_withdrawal() {
    const RID: u32 = 0x0303_0303;
    let mut a = DefaultRouter::new();
    let (mut b, hb, ha) = ospf_redistribution_topology(&mut a, RID);

    a.add_redistribution_pipe(RedistributionPipe::new(Protocol::Bgp, Protocol::Ospfv2));
    a.add_redistribution_pipe(RedistributionPipe::new(Protocol::Static, Protocol::Ospfv2));

    // The static contribution for the same prefix (metric 5).
    a.install_static(
        Prefix::new_v4([203, 0, 113, 0], 24),
        NlriFamily::IPV4_UNICAST,
        Some(IpAddr::V4([192, 0, 2, 1])),
        5,
        None,
    );

    let key = b.originate(
        Prefix::new_v4([203, 0, 113, 0], 24),
        Some(IpAddr::V4([192, 0, 2, 2])),
    );
    pump(&mut a, ha, &mut b, hb);
    assert!(type5_lsa(&a, RID).is_some());

    // B withdraws the BGP route: the static survives, re-ranks and
    // re-feeds its own pipe - the type-5 must still stand.
    b.unoriginate(&key);
    pump(&mut a, ha, &mut b, hb);
    assert!(
        type5_lsa(&a, RID).is_some(),
        "the static-fed type-5 must survive the BGP source's withdrawal"
    );
}

/// Removing an OSPFv2 pipe flushes only the v2 plane's pipe-fed
/// externals: a v6 entry the still-configured OSPFv3 pipe fed survives,
/// because the stale scan reads the entry's plane (a v4 prefix rides
/// the v2 external plane, a v6 one the v3 plane) and not just its
/// source protocol. The source-only filter flushed both planes'
/// entries whenever the removed pipe's source matched - the v6
/// external went with it even though its own pipe stayed configured.
#[test]
fn removing_a_v2_pipe_spares_the_v3_fed_externals() {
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
    // One area per OSPF version: an area id runs exactly one of them.
    const RID: u32 = 0x0404_0404;
    let _h2 = a
        .add_session(SessionConfig::ospfv2(RouterId::from_u32(RID), 0))
        .unwrap();
    let _h3 = a
        .add_session(SessionConfig::ospfv3(RouterId::from_u32(RID), 1))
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

    let ls4005 = lr_ospf::lsa::v3::LS_TYPE_AS_EXTERNAL;
    assert!(
        type5_lsa(&a, RID).is_some(),
        "the v2 pipe originates the type-5"
    );
    assert!(
        (1..=8).any(|ls_id| a.ospf_area_lsa(1, ls4005, ls_id, RID).is_some()),
        "the v3 pipe originates the 0x4005"
    );

    // Removing the v2 pipe flushes the type-5 and leaves the 0x4005.
    let removed = a.remove_redistribution_pipe(Protocol::Bgp, Protocol::Ospfv2);
    assert_eq!(removed, 1);
    assert!(
        type5_lsa(&a, RID).is_none(),
        "the v2-fed type-5 must flush with its pipe"
    );
    assert!(
        (1..=8).any(|ls_id| a.ospf_area_lsa(1, ls4005, ls_id, RID).is_some()),
        "the v3-fed 0x4005 must survive the v2 pipe's removal"
    );
}

/// A route originated after a pipe was configured - with no peer path
/// competing for the key - still reaches the pipe: the origination
/// fast path runs the same redistribution pass the decision process
/// runs (the daemon's `--network` on a fresh daemon takes exactly this
/// path, and before the fix the route sat in the Loc-RIB without ever
/// being re-originated into the target protocol).
#[test]
fn an_origination_without_competitors_reaches_a_configured_pipe() {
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
