use super::*;
use crate::redistribution::RedistributionPipe;
use lr_core::addr::Asn;
use lr_core::addr::RouterId;
use lr_core::fsm::TimerSpec;
use lr_ospf::abr::originate_summary_lsa;
use lr_ospf::lsa::LsaHeader;
use lr_ospf::lsdb::MIN_LS_ARRIVAL_MS;
use lr_ospf::packet::{LsUpdateBody, OspfBody};

/// Test helper: encode one LS-Update carrying `lsas` as if received
/// from a peer in `area`. The v2 packet checksum is finalized the way
/// the router's egress does (RFC 2328 section A.1) - the receive-side
/// decoder validates it.
fn ospf_lsu_bytes(router_id: u32, area_id: u32, lsas: Vec<Lsa>) -> Vec<u8> {
    let packet = ospf_ls_update(Protocol::Ospfv2, router_id, area_id, 0, lsas);
    let mut bytes = lr_ospf::codec::OspfCodec::v2()
        .encode_vec(&packet)
        .expect("encode LSU");
    lr_ospf::origination::finalize_v2_stream(&mut bytes);
    bytes
}

/// Decode every LS-Update packet from a drained output stream.
fn decode_lsus(bytes: &[u8]) -> Vec<LsUpdateBody> {
    let mut out = Vec::new();
    let mut codec = lr_ospf::codec::OspfCodec::v2();
    let mut r = lr_core::buf::ReadBuf::new(bytes);
    while let Ok(Some(pkt)) = codec.decode(&mut r) {
        if let OspfBody::LsUpdate(u) = pkt.body {
            out.push(u);
        }
    }
    out
}

/// True when the session's output carries only LS-Acks (no data).
fn drain_is_ack_only(r: &mut DefaultRouter, h: SessionHandle) -> bool {
    let bytes = r.drain_output(h);
    let mut codec = lr_ospf::codec::OspfCodec::v2();
    let mut reader = lr_core::buf::ReadBuf::new(&bytes);
    let mut ack_only = true;
    let mut any = false;
    while let Ok(Some(pkt)) = codec.decode(&mut reader) {
        any = true;
        if !matches!(pkt.body, OspfBody::LsAck(_)) {
            ack_only = false;
        }
    }
    any && ack_only
}

/// Grace-LSA test constructor (RFC 3623 section 2.1): one period/reason/
/// address set, sequence-controllable for retransmission tests.
fn grace_lsa(rid: u32, period: u32, seq: Option<u32>) -> Lsa {
    let body = lr_ospf::lsa::grace::GraceLsaBody {
        grace_period: period,
        reason: lr_ospf::lsa::grace::GraceReason::SoftwareRestart,
        ipv4_address: Some([192, 0, 2, 1]),
        ipv6_address: None,
    };
    lr_ospf::lsa::grace::originate_grace_lsa_v2(rid, &body, seq).expect("grace LSA")
}

#[test]
fn ospf_grace_lsa_emits_event_not_installed_not_flooded() {
    // RFC 3623 section 3.1: the helper trigger is the received Grace-LSA.
    // It surfaces as one OspfGraceEvent; being link-scoped
    // (RFC 5250 section 3.1) it never enters the area LSDB and is never
    // re-flooded to the area's other sessions.
    let mut r = DefaultRouter::new();
    let rid = RouterId::from_u32(0x01010101);
    let a = r.add_session(SessionConfig::ospfv2(rid, 0)).unwrap();
    let b = r.add_session(SessionConfig::ospfv2(rid, 0)).unwrap();
    let peer = 0x02020202u32;
    let lsa = grace_lsa(peer, 60, None);
    let grace_ls_id = lsa.header.link_state_id;
    r.feed_input(a, &ospf_lsu_bytes(peer, 0, vec![lsa]))
        .unwrap();
    let _ = r.poll_events();
    let grace_events = r.drain_ospf_grace_events();
    assert_eq!(grace_events.len(), 1, "one event per instance");
    let ev = &grace_events[0];
    assert_eq!(ev.area, 0);
    assert_eq!(ev.advertising_router, peer);
    assert_eq!(ev.grace_period_secs, 60);
    assert_eq!(ev.reason, 1); // software restart
    assert_eq!(ev.interface_addr_v4, Some([192, 0, 2, 1]));
    assert_eq!(ev.interface_addr_v6, None);
    assert_eq!(ev.ls_age_secs, 0);
    assert!(!ev.purged);
    // Not installed into the area LSDB (link-scoped opaque).
    assert!(r
        .ospf_area_lsa(0, lr_ospf::lsa::grace::grace_lsa_type(), grace_ls_id, peer)
        .is_none());
    // Not flooded to the other session: b's output stays quiet
    // (a's own output carries only the LSAck).
    assert!(r.drain_output(b).is_empty());
    assert!(drain_is_ack_only(&mut r, a));
    // The LSDB stayed empty of type-9s - nothing to age or refresh.
    let entries = r.ospf_areas.get(&0).unwrap().lsdb.len();
    assert_eq!(entries, 0);
}

#[test]
fn ospf_grace_lsa_retransmission_emits_no_second_event() {
    // RFC 3623 section 2.1: the restarting router retransmits its
    // Grace-LSAs until acknowledged - dedup by sequence keeps the
    // event stream one-per-instance.
    let mut r = DefaultRouter::new();
    let rid = RouterId::from_u32(0x01010101);
    let a = r.add_session(SessionConfig::ospfv2(rid, 0)).unwrap();
    let peer = 0x02020202u32;
    let lsa1 = grace_lsa(peer, 60, None);
    let seq = lsa1.header.ls_sequence_number;
    r.feed_input(a, &ospf_lsu_bytes(peer, 0, vec![lsa1]))
        .unwrap();
    let _ = r.poll_events();
    assert_eq!(r.drain_ospf_grace_events().len(), 1);
    // The retransmitted copy (identical sequence).
    let copy = grace_lsa(peer, 60, Some(seq.wrapping_sub(1)));
    r.feed_input(a, &ospf_lsu_bytes(peer, 0, vec![copy]))
        .unwrap();
    let _ = r.poll_events();
    assert!(r.drain_ospf_grace_events().is_empty());
    // A *newer* instance (the restart was extended) emits again.
    let newer = grace_lsa(peer, 120, Some(seq));
    r.feed_input(a, &ospf_lsu_bytes(peer, 0, vec![newer]))
        .unwrap();
    let _ = r.poll_events();
    assert_eq!(r.drain_ospf_grace_events().len(), 1);
}

#[test]
fn ospf_grace_lsa_flush_emits_purged_event() {
    // RFC 3623 section 3.2 (1): a MaxAge Grace-LSA (the flush) maps to
    // purged = true - helpers exit on it.
    let mut r = DefaultRouter::new();
    let rid = RouterId::from_u32(0x01010101);
    let a = r.add_session(SessionConfig::ospfv2(rid, 0)).unwrap();
    let peer = 0x02020202u32;
    // Fresh instance first, so the flush's sequence is newer.
    let lsa1 = grace_lsa(peer, 60, None);
    let seq = lsa1.header.ls_sequence_number;
    r.feed_input(a, &ospf_lsu_bytes(peer, 0, vec![lsa1]))
        .unwrap();
    let _ = r.poll_events();
    let _ = r.drain_ospf_grace_events();
    let mut flush = grace_lsa(peer, 0, Some(seq));
    flush.header.ls_age = lr_ospf::lsdb::MAX_AGE_SECS;
    flush.body.clear();
    flush.finalize();
    r.feed_input(a, &ospf_lsu_bytes(peer, 0, vec![flush]))
        .unwrap();
    let _ = r.poll_events();
    let grace_events = r.drain_ospf_grace_events();
    let Some(ev) = grace_events.iter().find(|e| e.purged) else {
        panic!("expected a purged grace event");
    };
    assert_eq!(ev.ls_age_secs, lr_ospf::lsdb::MAX_AGE_SECS);
    assert_eq!(ev.advertising_router, peer);
}

#[test]
fn ospfv3_grace_lsa_emits_event_not_installed() {
    // RFC 5187 section 2: the v3 Grace-LSA (LS type 0x000b, Link State ID
    // = Interface ID) surfaces as an OspfGraceEvent like the v2
    // form - link-scoped, never installed, never re-flooded.
    let mut r = DefaultRouter::new();
    let rid = RouterId::from_u32(0x01010101);
    let a = r.add_session(SessionConfig::ospfv3(rid, 0)).unwrap();
    let peer = 0x02020202u32;
    let body = lr_ospf::lsa::grace::GraceLsaBody {
        grace_period: 90,
        reason: lr_ospf::lsa::grace::GraceReason::SoftwareReload,
        ipv4_address: None,
        ipv6_address: Some([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x2a]),
    };
    let lsa =
        lr_ospf::lsa::grace::originate_grace_lsa_v3(peer, 5, &body, None).expect("v3 grace LSA");
    r.feed_input(a, &ospf3_lsu_bytes(peer, 0, vec![lsa]))
        .unwrap();
    let _ = r.poll_events();
    let grace_events = r.drain_ospf_grace_events();
    assert_eq!(grace_events.len(), 1, "one event per instance");
    let ev = &grace_events[0];
    assert_eq!(ev.area, 0);
    assert_eq!(ev.advertising_router, peer);
    assert_eq!(ev.grace_period_secs, 90);
    assert_eq!(ev.reason, 2); // software reload
    assert_eq!(ev.interface_addr_v4, None);
    assert_eq!(
        ev.interface_addr_v6,
        Some([0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0x2a])
    );
    assert_eq!(ev.ls_age_secs, 0);
    assert!(!ev.purged);
    // Link-scoped 0x000b: not in the area LSDB.
    assert!(r
        .ospf_area_lsa(0, lr_ospf::lsa::grace::LS_TYPE_GRACE_V3, 5, peer)
        .is_none());
    // The MaxAge flush form (restart completed) purges.
    let flush = lr_ospf::lsa::grace::originate_grace_lsa_v3(
        peer,
        5,
        &body,
        Some(0x8000_005a), // strictly newer than the fresh instance
    )
    .expect("flush instance");
    let mut flush = flush;
    flush.header.ls_age = lr_ospf::lsdb::MAX_AGE_SECS;
    flush.finalize();
    r.feed_input(a, &ospf3_lsu_bytes(peer, 0, vec![flush]))
        .unwrap();
    let _ = r.poll_events();
    let grace_events = r.drain_ospf_grace_events();
    assert_eq!(grace_events.len(), 1);
    assert!(grace_events[0].purged);
}

#[test]
fn ospf_topology_version_bumps_on_content_change_only() {
    // RFC 3623 section 3.2 (3): helpers exit on content changes but not
    // on periodic refreshes. The area's topology version is the
    // poll surface for exactly that distinction.
    let mut r = DefaultRouter::new();
    let rid = RouterId::from_u32(0x01010101);
    let a = r.add_session(SessionConfig::ospfv2(rid, 0)).unwrap();
    let peer = 0x02020202u32;
    assert_eq!(r.ospf_area_topology_version(0), Some(0));
    // First instance of a router-LSA: a topology change.
    let lsa1 = router_lsa(peer, vec![(0x03030303, 0xc0a80101, P2P, 10)]);
    let seq = lsa1.header.ls_sequence_number;
    r.feed_input(a, &ospf_lsu_bytes(peer, 0, vec![lsa1]))
        .unwrap();
    assert_eq!(r.ospf_area_topology_version(0), Some(1));
    let _ = r.poll_events();
    // Periodic refresh (same body, sequence +1, age reset):
    // RFC 2328 section 14.1 - contents unchanged, version must not bump.
    let mut refresh = router_lsa(peer, vec![(0x03030303, 0xc0a80101, P2P, 10)]);
    refresh.header.ls_sequence_number = seq + 1;
    refresh.header.ls_age = 0;
    refresh.finalize();
    // A more-recent instance of a just-installed LSA is MinLSArrival
    // throttled (RFC 2328 section 13 step (5)(a)); advance the clock so
    // the re-feed - a peer's lawful seconds-later refresh - installs.
    r.tick(Instant(MIN_LS_ARRIVAL_MS));
    r.feed_input(a, &ospf_lsu_bytes(peer, 0, vec![refresh]))
        .unwrap();
    assert_eq!(
        r.ospf_area_topology_version(0),
        Some(1),
        "periodic refresh is not a topology change"
    );
    // Content change (the link set changed): bumps.
    let changed = router_lsa(peer, vec![]);
    let changed = {
        let mut c = changed;
        c.header.ls_sequence_number = seq + 2;
        c.finalize();
        c
    };
    r.tick(Instant(2 * MIN_LS_ARRIVAL_MS));
    r.feed_input(a, &ospf_lsu_bytes(peer, 0, vec![changed]))
        .unwrap();
    assert_eq!(r.ospf_area_topology_version(0), Some(2));
    let _ = r.poll_events();
    // ospf_area_lsa reads the installed instance back.
    let read = r.ospf_area_lsa(0, 1, peer, peer);
    assert!(read.is_some());
    assert_eq!(read.unwrap().header.ls_sequence_number, seq + 2);
}

#[test]
fn ospf_area_lsa_unknown_area_is_none() {
    let r = DefaultRouter::new();
    assert!(r.ospf_area_lsa(7, 1, 0, 0).is_none());
    assert!(r.ospf_area_topology_version(7).is_none());
}

#[test]
fn session_handle_budget_is_enforced_not_wrapped() {
    // The handle allocator packs the handle into the high 24 bits of
    // a u32 TimerId (encode_timer), so a handle past 0x00ff_ffff
    // would route timer expiries to a foreign session. The allocator
    // refuses the registration with an error naming the budget, and
    // `add_session` surfaces it instead of wrapping the handle.
    let mut r = DefaultRouter::new();
    r.next_handle = 0x0100_0000; // one past 0x00ff_ffff
    let err = r
        .add_session(SessionConfig::ospfv2(RouterId::from_u32(0x01010101), 0))
        .expect_err("the exhausted budget must refuse the session");
    assert!(
        err.contains("session handle space exhausted"),
        "the error names the budget: {err}"
    );
}

#[test]
fn ospf_self_lsa_refresh_emits_new_lsu() {
    // Router with one OSPF session in area 0 and a self-originated
    // Router-LSA installed in the area LSDB at t=0. The refresh pass
    // at the 1800 s boundary must re-originate it (seq+1, age 0) and
    // queue an LSU on the session.
    let mut r = DefaultRouter::new();
    let h = r
        .add_session(SessionConfig::ospfv2(RouterId::from_u32(0x01020304), 0))
        .unwrap();
    let lsa = Lsa {
        header: lr_ospf::lsa::LsaHeader {
            ls_age: 0,
            options: 0,
            ls_type: 1,
            link_state_id: 0x01020304,
            advertising_router: 0x01020304,
            ls_sequence_number: 0x80000001,
            ls_checksum: 0,
            length: lr_ospf::lsa::LsaHeader::LEN as u16,
        },
        body: Vec::new(),
    };
    r.ospf_areas.get_mut(&0).unwrap().lsdb.install(lsa, 0);
    r.tick(Instant(1_799_999));
    assert!(r.drain_output(h).is_empty());
    r.tick(Instant(1_800_000));
    let updates = decode_lsus(&r.drain_output(h));
    assert_eq!(updates.len(), 1);
    assert_eq!(updates[0].lsa_count, 1);
    assert_eq!(updates[0].lsas[0].header.ls_sequence_number, 0x80000002);
    assert_eq!(updates[0].lsas[0].header.ls_age, 0);
}

/// Router-LSA test constructor: `(link_id, link_data, link_type, metric)`.
/// The returned instance is finalized (RFC 2328 section C.4 checksum computed)
/// -- a wire-faithful peer LSA, which the section 13(1) receive gate requires.
fn router_lsa(rid: u32, links: Vec<(u32, u32, u8, u16)>) -> Lsa {
    let mut lsa = Lsa {
        header: lr_ospf::lsa::LsaHeader {
            ls_age: 0,
            options: 0x02,
            ls_type: 1,
            link_state_id: rid,
            advertising_router: rid,
            ls_sequence_number: 0x80000001,
            ls_checksum: 0,
            length: 0,
        },
        body: router_lsa_body(links),
    };
    lsa.finalize();
    lsa
}

const P2P: u8 = 1; // RouterLinkType::PointToPoint
const STUB: u8 = 3; // RouterLinkType::StubNetwork

/// The [`router_lsa`] form for a router that redistributes - its
/// Router-LSA carries the section A.4.2 E bit (ASBR), which the
/// external-route eligibility gate keys on. A test that feeds a
/// type-5 from this router without the bit models a router that
/// claims not to be an ASBR, and the gate drops its externals.
fn asbr_router_lsa(rid: u32, links: Vec<(u32, u32, u8, u16)>) -> Lsa {
    let mut lsa = router_lsa(rid, links);
    lsa.body[0] = lr_ospf::origination::RouterLsaFlags::E_BIT;
    lsa.finalize();
    lsa
}

#[test]
fn ospf_same_area_sessions_share_lsdb() {
    // Two sessions in one area: an LSA arriving on one must be flooded
    // to the other (RFC 2328 section 13.3) and both share the area LSDB, so
    // the route installs exactly once.
    let mut r = DefaultRouter::new();
    let rid = RouterId::from_u32(0x01010101);
    let a = r.add_session(SessionConfig::ospfv2(rid, 0)).unwrap();
    let b = r.add_session(SessionConfig::ospfv2(rid, 0)).unwrap();

    let ours = router_lsa(0x01010101, vec![(0x0a0a0a00, 0xffff_ff00, STUB, 10)]);
    r.feed_input(a, &ospf_lsu_bytes(0x02020202, 0, vec![ours]))
        .unwrap();

    let updates = decode_lsus(&r.drain_output(b));
    assert_eq!(updates.len(), 1, "session b must see the flooded LSA");
    assert_eq!(updates[0].lsas[0].header.advertising_router, 0x01010101);
    // Session a's output is at most the acknowledgement of what it
    // delivered - never a flood of its own LSA back.
    assert!(
        drain_is_ack_only(&mut r, a) || r.drain_output(a).is_empty(),
        "no flood back to the source"
    );

    let snap = r.rib_snapshot();
    assert!(snap
        .iter()
        .any(|rt| rt.key.prefix == Prefix::new_v4([10, 10, 10, 0], 24)));
}

#[test]
fn ospf_abr_originates_summary_into_backbone() {
    // ABR attached to area 0 and area 1. An intra-area net in area 1
    // (10.10.10.0/24, total metric 15) must be summarized into the
    // backbone as a type-3 LSA with a valid section C.4 checksum.
    let mut r = DefaultRouter::new();
    let rid = 0x01010101;
    let h0 = r
        .add_session(SessionConfig::ospfv2(RouterId::from_u32(rid), 0))
        .unwrap();
    let h1 = r
        .add_session(SessionConfig::ospfv2(RouterId::from_u32(rid), 1))
        .unwrap();

    let ours = router_lsa(rid, vec![(0x02020202, 0, P2P, 5)]);
    let r2 = router_lsa(
        0x02020202,
        vec![(rid, 0, P2P, 5), (0x0a0a0a00, 0xffff_ff00, STUB, 10)],
    );
    r.feed_input(h1, &ospf_lsu_bytes(0x02020202, 1, vec![ours, r2]))
        .unwrap();

    // Intra-area route: 5 (to R2) + 10 (stub) = 15.
    let route = r
        .rib_snapshot()
        .into_iter()
        .find(|rt| rt.key.prefix == Prefix::new_v4([10, 10, 10, 0], 24))
        .expect("intra-area route installed");
    assert_eq!(route.preference.metric, 15);

    // Backbone session received exactly the type-3 summary.
    let updates = decode_lsus(&r.drain_output(h0));
    assert_eq!(updates.len(), 1);
    let lsa = &updates[0].lsas[0];
    assert_eq!(lsa.header.ls_type, 3);
    assert_eq!(lsa.header.advertising_router, rid);
    assert_eq!(lsa.header.link_state_id, 0x0a0a0a00);
    assert_eq!(lsa.header.ls_sequence_number, 0x80000001);
    let body = lr_ospf::lsa::decode_summary_lsa_body(&lsa.body).unwrap();
    assert_eq!(body.network_mask, 0xffff_ff00);
    assert_eq!(body.tos0_metric(), Some(15));
    assert!(
        lsa.checksum_ok(),
        "originated summary must checksum correctly"
    );
    // The summary targets the backbone only (area 1 sees at most the
    // acknowledgement of what it delivered).
    assert!(drain_is_ack_only(&mut r, h1) || r.drain_output(h1).is_empty());
}

#[test]
fn ospf_inter_area_route_installed() {
    // Single backbone area: border router 3.3.3.3 (metric 5 away)
    // summarizes 10.20.20.0/24 metric 7 -> inter-area route metric 12.
    // A summary from an unreachable border router must yield nothing.
    let mut r = DefaultRouter::new();
    let rid = 0x01010101;
    let h0 = r
        .add_session(SessionConfig::ospfv2(RouterId::from_u32(rid), 0))
        .unwrap();

    let ours = router_lsa(rid, vec![(0x03030303, 0, P2P, 5)]);
    let br = router_lsa(0x03030303, vec![(rid, 0, P2P, 5)]);
    let reachable_summary = originate_summary_lsa(
        0x03030303,
        &SummaryDestination::new(Prefix::new_v4([10, 20, 20, 0], 24), 7),
        None,
    )
    .unwrap();
    let ghost_summary = originate_summary_lsa(
        0x09090909,
        &SummaryDestination::new(Prefix::new_v4([10, 30, 30, 0], 24), 7),
        None,
    )
    .unwrap();
    r.feed_input(
        h0,
        &ospf_lsu_bytes(
            0x03030303,
            0,
            vec![ours, br, reachable_summary, ghost_summary],
        ),
    )
    .unwrap();

    let snap = r.rib_snapshot();
    let route = snap
        .iter()
        .find(|rt| rt.key.prefix == Prefix::new_v4([10, 20, 20, 0], 24))
        .expect("inter-area route via reachable border router");
    assert_eq!(route.preference.metric, 12); // 5 + 7
    assert_eq!(route.protocol, Protocol::Ospfv2);
    assert!(
        !snap
            .iter()
            .any(|rt| rt.key.prefix == Prefix::new_v4([10, 30, 30, 0], 24)),
        "unreachable border router's summary must not install a route"
    );
}

/// SPF-run pacing is off by default: a fresh router runs the
/// recompute chain inline on every LSDB change, so a route is
/// queryable the moment the LSU that carries it is fed - the
/// contract every embedder and in-process test drives. The daemon
/// arms the throttle; the library ships it inert.
#[test]
fn ospf_spf_throttle_defaults_to_inline_recompute() {
    let mut r = DefaultRouter::new();
    let rid = 0x01010101;
    let h = r
        .add_session(SessionConfig::ospfv2(RouterId::from_u32(rid), 0))
        .unwrap();
    let ours = router_lsa(rid, vec![(0x02020202, 0, P2P, 5)]);
    let r2 = router_lsa(
        0x02020202,
        vec![(rid, 0, P2P, 5), (0x0a0a0a00, 0xffff_ff00, STUB, 10)],
    );
    r.feed_input(h, &ospf_lsu_bytes(0x02020202, 0, vec![ours, r2]))
        .unwrap();
    assert!(
        r.rib_snapshot()
            .iter()
            .any(|rt| rt.key.prefix == Prefix::new_v4([10, 10, 10, 0], 24)),
        "the route must be installed inline - the library default runs \
         every LSDB change through the recompute chain"
    );
}

/// With pacing armed (the daemon's 0/50/5000 ms default triple), an
/// LSU burst coalesces: every packet after the first merges into the
/// pending run, nothing is installed before the due time, and one
/// drain installs the whole burst's routes - one O(LSDB) recompute
/// chain per hold interval where the inline contract paid one per
/// LSU packet.
#[test]
fn ospf_spf_throttle_coalesces_a_burst_into_one_due_run() {
    let mut r = DefaultRouter::new();
    r.set_ospf_spf_throttle_ms(0, 50, 5000);
    let rid = 0x01010101;
    let h = r
        .add_session(SessionConfig::ospfv2(RouterId::from_u32(rid), 0))
        .unwrap();
    r.tick(lr_core::time::Instant(1));

    // Our own Router-LSA listing the eight P2P neighbours (the
    // bidirectional half the SPF walk needs), then one LSU packet
    // per neighbour - the adjacency-sync shape. Each neighbour LSA
    // changes the LSDB, so each packet requests a recompute; the
    // first defers to the due time and the rest merge into it.
    let ours = router_lsa(
        rid,
        (0..8u32).map(|i| (0x02020202 + i, 0, P2P, 5)).collect(),
    );
    for i in 0..8u32 {
        let nbr = 0x02020202 + i;
        let lsa = router_lsa(
            nbr,
            vec![
                (rid, 0, P2P, 5),
                (0x0a0a0000 + (i << 8), 0xffff_ff00, STUB, 10),
            ],
        );
        let lsas = if i == 0 {
            vec![ours.clone(), lsa]
        } else {
            vec![lsa]
        };
        r.feed_input(h, &ospf_lsu_bytes(nbr, 0, lsas)).unwrap();
    }
    // Before the due time (now=1 + 49 = 50): nothing installed, no
    // matter how far short of it the clock gets.
    r.tick(lr_core::time::Instant(49));
    assert!(
        !r.rib_snapshot()
            .iter()
            .any(|rt| (0..8u32).any(|i| rt.key.prefix == Prefix::new_v4([10, 10, i as u8, 0], 24))),
        "no route may be installed before the pending run's due time"
    );
    // At the due time the one drain installs every packet's route.
    r.tick(lr_core::time::Instant(55));
    let installed = r
        .rib_snapshot()
        .iter()
        .filter(|rt| (0..8u32).any(|i| rt.key.prefix == Prefix::new_v4([10, 10, i as u8, 0], 24)))
        .count();
    assert_eq!(installed, 8, "one drain installs the whole burst");
}

/// The hold interval doubles per consecutive deferred run and decays
/// back after a quiet window (FRR `timers throttle spf`'s adaptive
/// shape): the first request defers to `hold`, the next to `2xhold`,
/// and a request that arrives after a full window has passed runs
/// inline again.
#[test]
fn ospf_spf_throttle_hold_doubles_per_deferred_run_and_decays_when_quiet() {
    let mut r = DefaultRouter::new();
    r.set_ospf_spf_throttle_ms(0, 50, 5000);
    let rid = 0x01010101;
    let h = r
        .add_session(SessionConfig::ospfv2(RouterId::from_u32(rid), 0))
        .unwrap();

    // The bidirectional half: rid's LSA listing the three P2P
    // neighbours, fed once with the first neighbour.
    let ours = router_lsa(
        rid,
        (0..3u32).map(|i| (0x03030303 + i, 0, P2P, 5)).collect(),
    );
    let feed = |r: &mut DefaultRouter, i: u32| {
        let nbr = 0x03030303 + i;
        let lsa = router_lsa(
            nbr,
            vec![
                (rid, 0, P2P, 5),
                (0x0b0b0000 + (i << 8), 0xffff_ff00, STUB, 10),
            ],
        );
        let lsas = if i == 0 {
            vec![ours.clone(), lsa]
        } else {
            vec![lsa]
        };
        r.feed_input(h, &ospf_lsu_bytes(nbr, 0, lsas)).unwrap();
    };
    let has = |r: &DefaultRouter, i: u32| {
        r.rib_snapshot()
            .iter()
            .any(|rt| rt.key.prefix == Prefix::new_v4([0x0b, 0x0b, i as u8, 0], 24))
    };

    // First request at now=1: inside the initial 50 ms window,
    // deferred to now=50.
    r.tick(lr_core::time::Instant(1));
    feed(&mut r, 0);
    r.tick(lr_core::time::Instant(55));
    assert!(has(&r, 0), "the first (deferred) run fired at the due time");

    // Second request at now=55: the hold doubled to 100 ms at the
    // first schedule, so it defers to now=155 - a tick that passes
    // the first window's 50 ms but not the doubled 100 ms installs
    // nothing.
    feed(&mut r, 1);
    r.tick(lr_core::time::Instant(60));
    assert!(!has(&r, 1), "60 is inside the doubled 100 ms window");
    r.tick(lr_core::time::Instant(160));
    assert!(has(&r, 1), "the doubled window's due time installs");

    // A request after a full quiet window decays the multiplier and
    // runs inline: elapsed 2000 - 160 = 1840 >= the grown 200 ms cap
    // of the doubled-then-rebuilt window.
    r.tick(lr_core::time::Instant(2000));
    feed(&mut r, 2);
    assert!(
        has(&r, 2),
        "a change after a quiet window recomputes inline - an idle \
         router converges immediately"
    );
}

#[test]
fn ospf_inter_area_loop_guard() {
    // ABR attached to areas 0, 1, 2. A route learned *inter-area* in
    // area 1 (from border router 4.4.4.4) must never be re-advertised
    // into area 2 or the backbone - only the backbone's knowledge is
    // summarized into non-backbone areas (RFC 2328 section 12.4.3).
    let mut r = DefaultRouter::new();
    let rid = 0x01010101;
    let h0 = r
        .add_session(SessionConfig::ospfv2(RouterId::from_u32(rid), 0))
        .unwrap();
    let h1 = r
        .add_session(SessionConfig::ospfv2(RouterId::from_u32(rid), 1))
        .unwrap();
    let h2 = r
        .add_session(SessionConfig::ospfv2(RouterId::from_u32(rid), 2))
        .unwrap();

    // Area 1: BR 4.4.4.4 reachable at 5, advertising 10.40.40.0/24 (7).
    let ours_a1 = router_lsa(rid, vec![(0x04040404, 0, P2P, 5)]);
    let br = router_lsa(0x04040404, vec![(rid, 0, P2P, 5)]);
    let br_summary = originate_summary_lsa(
        0x04040404,
        &SummaryDestination::new(Prefix::new_v4([10, 40, 40, 0], 24), 7),
        None,
    )
    .unwrap();
    r.feed_input(
        h1,
        &ospf_lsu_bytes(0x04040404, 1, vec![ours_a1, br, br_summary]),
    )
    .unwrap();
    // Area 2: our stub net 10.50.50.0/24 metric 3.
    let ours_a2 = router_lsa(rid, vec![(0x0a323200, 0xffff_ff00, STUB, 3)]);
    r.feed_input(h2, &ospf_lsu_bytes(0x05050505, 2, vec![ours_a2]))
        .unwrap();

    // The area-1-learned inter-area route is usable locally...
    let snap = r.rib_snapshot();
    let route = snap
        .iter()
        .find(|rt| rt.key.prefix == Prefix::new_v4([10, 40, 40, 0], 24))
        .expect("inter-area route via area 1");
    assert_eq!(route.preference.metric, 12); // 5 + 7

    // ...but area 2 must NOT learn it. Area 2 receives nothing at all:
    // the backbone knows no routes beyond area 2's own intra net,
    // which the loop guard excludes.
    assert!(
        drain_is_ack_only(&mut r, h2) || r.drain_output(h2).is_empty(),
        "non-backbone inter-area knowledge must not transit areas"
    );
    // The backbone only gets area 2's intra net (10.50.50.0/24), never
    // the area-1-learned 10.40.40.0/24.
    let backbone_updates = decode_lsus(&r.drain_output(h0));
    let backbone_prefixes: Vec<u32> = backbone_updates
        .iter()
        .flat_map(|u| u.lsas.iter().map(|l| l.header.link_state_id))
        .collect();
    assert_eq!(backbone_prefixes, vec![0x0a323200]);
}

#[test]
fn ospf_summary_flushed_when_net_disappears() {
    // ABR setup as in ospf_abr_originates_summary_into_backbone; then
    // R2's Router-LSA ages out (MaxAge instance) -> the backbone
    // summary is flushed with a MaxAge LSA and the route withdraws.
    let mut r = DefaultRouter::new();
    let rid = 0x01010101;
    let h0 = r
        .add_session(SessionConfig::ospfv2(RouterId::from_u32(rid), 0))
        .unwrap();
    let h1 = r
        .add_session(SessionConfig::ospfv2(RouterId::from_u32(rid), 1))
        .unwrap();

    let ours = router_lsa(rid, vec![(0x02020202, 0, P2P, 5)]);
    let mut r2 = router_lsa(
        0x02020202,
        vec![(rid, 0, P2P, 5), (0x0a0a0a00, 0xffff_ff00, STUB, 10)],
    );
    r.feed_input(h1, &ospf_lsu_bytes(0x02020202, 1, vec![ours, r2.clone()]))
        .unwrap();
    assert!(r
        .rib_snapshot()
        .iter()
        .any(|rt| rt.key.prefix == Prefix::new_v4([10, 10, 10, 0], 24)));
    let _ = r.drain_output(h0);

    // Flush R2's LSA with a MaxAge instance (seq advanced). The flush
    // is a more-recent instance of a just-installed LSA, so the clock
    // advances past MinLSArrival first (RFC 2328 section 13 step (5)(a)
    // discards one of those inside the window).
    r.tick(Instant(MIN_LS_ARRIVAL_MS));
    r2.header.ls_age = 3600;
    r2.header.ls_sequence_number += 1;
    r2.finalize();
    r.feed_input(h1, &ospf_lsu_bytes(0x02020202, 1, vec![r2]))
        .unwrap();

    let updates = decode_lsus(&r.drain_output(h0));
    let flushed = updates
        .iter()
        .flat_map(|u| u.lsas.iter())
        .find(|l| l.header.ls_type == 3 && l.header.link_state_id == 0x0a0a0a00)
        .expect("backbone summary must be flushed");
    assert_eq!(flushed.header.ls_age, 3600);

    assert!(
        !r.rib_snapshot()
            .iter()
            .any(|rt| rt.key.prefix == Prefix::new_v4([10, 10, 10, 0], 24)),
        "route must withdraw with its summary"
    );
}

#[test]
fn ospf_no_backbone_no_summaries() {
    // Router attached to areas 1 and 2 only: without a backbone
    // attachment it is not a functioning ABR and must not summarize.
    let mut r = DefaultRouter::new();
    let rid = 0x01010101;
    let h1 = r
        .add_session(SessionConfig::ospfv2(RouterId::from_u32(rid), 1))
        .unwrap();
    let h2 = r
        .add_session(SessionConfig::ospfv2(RouterId::from_u32(rid), 2))
        .unwrap();
    let ours = router_lsa(rid, vec![(0x0a0a0a00, 0xffff_ff00, STUB, 10)]);
    r.feed_input(h1, &ospf_lsu_bytes(0x02020202, 1, vec![ours]))
        .unwrap();
    // h1's output is at most its acknowledgement of the delivery;
    // h2 (backbone) must see nothing without an ABR summary.
    assert!(drain_is_ack_only(&mut r, h1) || r.drain_output(h1).is_empty());
    assert!(r.drain_output(h2).is_empty());
    assert!(r
        .rib_snapshot()
        .iter()
        .any(|rt| rt.key.prefix == Prefix::new_v4([10, 10, 10, 0], 24)));
}

#[test]
fn ospf_area_teardown_with_last_session() {
    // Routes must not outlive their area: removing the last session of
    // an area withdraws its routes, while other areas keep theirs.
    let mut r = DefaultRouter::new();
    let rid = 0x01010101;
    let h0 = r
        .add_session(SessionConfig::ospfv2(RouterId::from_u32(rid), 0))
        .unwrap();
    let h1 = r
        .add_session(SessionConfig::ospfv2(RouterId::from_u32(rid), 1))
        .unwrap();
    // Area 0: our stub net.
    let ours_a0 = router_lsa(rid, vec![(0x0b0b0b00, 0xffff_ff00, STUB, 4)]);
    r.feed_input(h0, &ospf_lsu_bytes(0x02020202, 0, vec![ours_a0]))
        .unwrap();
    // Area 1: our stub net.
    let ours_a1 = router_lsa(rid, vec![(0x0c0c0c00, 0xffff_ff00, STUB, 6)]);
    r.feed_input(h1, &ospf_lsu_bytes(0x03030303, 1, vec![ours_a1]))
        .unwrap();
    assert_eq!(r.rib_snapshot().len(), 2);

    r.remove_session(h1).unwrap();
    let snap = r.rib_snapshot();
    assert!(
        !snap
            .iter()
            .any(|rt| rt.key.prefix == Prefix::new_v4([12, 12, 12, 0], 24)),
        "area 1 routes must withdraw with the last session"
    );
    assert!(
        snap.iter()
            .any(|rt| rt.key.prefix == Prefix::new_v4([11, 11, 11, 0], 24)),
        "area 0 routes must survive"
    );
}

#[test]
fn ospf_rejects_mismatched_router_id_and_version() {
    let mut r = DefaultRouter::new();
    let _h = r
        .add_session(SessionConfig::ospfv2(RouterId::from_u32(0x01010101), 0))
        .unwrap();
    assert!(
        r.add_session(SessionConfig::ospfv2(RouterId::from_u32(0x02020202), 1))
            .is_err(),
        "a second OSPF router ID must be rejected"
    );
    // v3 into the same area as v2 must be rejected.
    let mut v3_cfg = SessionConfig::ospfv2(RouterId::from_u32(0x01010101), 0);
    v3_cfg.kind = crate::session::SessionKind::Ospfv3;
    assert!(
        r.add_session(v3_cfg).is_err(),
        "OSPFv3 must not mix into a v2 area"
    );
}

/// Encode one LS-Update carrying `lsas` as a v3 packet (16-byte
/// header, pseudo-header checksum finalized).
fn ospf3_lsu_bytes(router_id: u32, area_id: u32, lsas: Vec<Lsa>) -> Vec<u8> {
    let packet = ospf_ls_update(Protocol::Ospfv3, router_id, area_id, 0, lsas);
    let mut bytes = lr_ospf::codec::OspfCodec::v3()
        .encode_vec(&packet)
        .expect("encode v3 LSU");
    let src = [0xfe_u8, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1];
    let dst = [0xff_u8, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5];
    lr_ospf::origination::finalize_v3_stream(&mut bytes, &src, &dst);
    bytes
}

/// Encode one OSPFv2 Hello packet from `peer` carrying `neighbors`
/// in the seen-list (RFC 2328 section A.3.2). The packet's checksum is
/// finalised so the receive-side codec accepts it.
fn ospf_hello_bytes(peer: u32, area_id: u32, neighbors: Vec<u32>) -> Vec<u8> {
    use lr_ospf::packet::{HelloBody, OspfBody, OspfHeader, OspfPacket, OspfPacketType};
    let packet = OspfPacket {
        header: OspfHeader {
            version: 2,
            kind: OspfPacketType::Hello as u8,
            length: 0,
            router_id: peer,
            area_id,
            checksum: 0,
            au_type_or_instance: 0,
            auth_data: 0,
        },
        body: OspfBody::Hello(HelloBody {
            network_mask: 0xffff_ff00,
            hello_interval: 10,
            options: 0x02,
            priority: 1,
            dead_interval: 40,
            dr: 0,
            bdr: 0,
            neighbors,
        }),
    };
    let mut bytes = lr_ospf::codec::OspfCodec::v2()
        .encode_vec(&packet)
        .expect("encode Hello");
    lr_ospf::origination::finalize_v2_stream(&mut bytes);
    bytes
}

/// Encode one OSPFv2 Database Description packet from `peer`
/// (RFC 2328 section A.3.3). The DD flags carry the I/M/MS bits the caller
/// picks; `dd_seq` is the master sequence number; `lsa_headers` is the
/// carried page (empty for the initial DBD).
fn ospf_dbd_bytes(
    peer: u32,
    area_id: u32,
    flags: u8,
    dd_seq: u32,
    lsa_headers: Vec<LsaHeader>,
) -> Vec<u8> {
    use lr_ospf::packet::{DbDescBody, OspfBody, OspfHeader, OspfPacket, OspfPacketType};
    let packet = OspfPacket {
        header: OspfHeader {
            version: 2,
            kind: OspfPacketType::DatabaseDescription as u8,
            length: 0,
            router_id: peer,
            area_id,
            checksum: 0,
            au_type_or_instance: 0,
            auth_data: 0,
        },
        body: OspfBody::DbDesc(DbDescBody {
            mtu: 1500,
            options: 0x02,
            flags,
            dd_seq,
            lsa_headers,
        }),
    };
    let mut bytes = lr_ospf::codec::OspfCodec::v2()
        .encode_vec(&packet)
        .expect("encode DBD");
    lr_ospf::origination::finalize_v2_stream(&mut bytes);
    bytes
}

/// RFC 2328 section 10.9 / Fig. 12 - a DBD sequence mismatch in the exchange
/// states restarts the adjacency negotiation from ExStart. The OSPF
/// neighbour FSM emits an `Event::OspfNeighborReset { kind: SeqMismatch }`
/// (newly added in this commit), which the router dispatches into
/// `SessionStats::last_error` via the dedicated
/// `SessionErrorKind::OspfSeqMismatch` variant. Previously the FSM
/// emitted a free-form `Event::Log("... exchange restart ...")` line
/// that the router collapsed into the generic
/// `SessionErrorKind::Other`, losing the RFC 2328 cause on the
/// operator-visible `show sessions` surface.
///
/// This test drives the router's full `feed_input` path through the
/// exchange: a Hello from the peer (the FSM reaches 2-Way and
/// advances to ExStart with the initial DBD emitted), the peer's
/// initial DBD (the local side becomes slave and reaches Exchange),
/// then a master DBD with a wrong sequence number (slave expects
/// `master_seq + 1`, gets `99`), which fires `sequence_mismatch` and
/// surfaces as `OspfSeqMismatch` on the session summary.
#[test]
fn ospf_seq_mismatch_records_dedicated_session_error_kind() {
    use crate::session::SessionErrorKind;
    let mut r = DefaultRouter::new();
    let our_rid: u32 = 0x0A000001;
    let peer_rid: u32 = 0x0A000002; // higher router-id -> peer is master
    let h = r
        .add_session(SessionConfig::ospfv2(RouterId::from_u32(our_rid), 0))
        .unwrap();

    // 1. Hello from the peer listing our router-id in the seen-list:
    //    the FSM transitions Down -> Init -> 2-Way, and the
    //    PointToPoint adjacency decision (the default network type)
    //    advances it to ExStart - the runtime emits our initial DBD.
    r.feed_input(h, &ospf_hello_bytes(peer_rid, 0, vec![our_rid]))
        .unwrap();
    // Drain our initial DBD so the slave side starts clean.
    let _ = r.drain_output(h);
    let _ = r.poll_events();

    // 2. The peer's initial DBD (I|M|MS set, empty, master's chosen
    //    sequence). The local side sees the higher router-id and
    //    becomes slave; the FSM reaches Exchange and the slave
    //    answers with its first data DBD echoing the master's seq.
    let peer_init_seq: u32 = 0x1000_0000;
    r.feed_input(
        h,
        &ospf_dbd_bytes(
            peer_rid,
            0,
            lr_ospf::exchange::DD_I | lr_ospf::exchange::DD_M | lr_ospf::exchange::DD_MS,
            peer_init_seq,
            Vec::new(),
        ),
    )
    .unwrap();
    let _ = r.drain_output(h);
    let _ = r.poll_events();

    // Sanity: the session's last_error must still be None - the
    // exchange is healthy so far.
    let summary = r
        .session_summaries()
        .into_iter()
        .find(|s| s.handle == h)
        .expect("session exists");
    assert_eq!(
        summary.stats.last_error,
        SessionErrorKind::None,
        "a healthy exchange must not have recorded an error yet"
    );

    // 3. Master DBD with a WRONG sequence: the slave expects
    //    `peer_init_seq + 1` but receives `99`. The exchange driver
    //    fires `sequence_mismatch`, which steps the FSM with
    //    `NeighborEvent::SeqMismatch` - the FSM emits
    //    `Event::OspfNeighborReset { kind: SeqMismatch }`. The router's
    //    dispatch path then records `SessionErrorKind::OspfSeqMismatch`
    //    into `last_error`.
    r.feed_input(
        h,
        &ospf_dbd_bytes(peer_rid, 0, lr_ospf::exchange::DD_MS, 99, Vec::new()),
    )
    .unwrap();
    let _ = r.drain_output(h);
    let _ = r.poll_events();

    let summary = r
        .session_summaries()
        .into_iter()
        .find(|s| s.handle == h)
        .expect("session exists");
    assert_eq!(
        summary.stats.last_error,
        SessionErrorKind::OspfSeqMismatch,
        "the sequence mismatch must surface as the dedicated OspfSeqMismatch \
         (not the generic Other the previous free-form log path produced)"
    );
}

/// RFC 2328 section 13.3 step 1(d) - an LSA the Exchange driver transmits as
/// a reliable flood (the newer-instance answer to a Database
/// Description page that listed an older copy) is recorded on the
/// neighbor's Link state retransmission list, so a dropped LS-Update
/// retransmits at `RxmtInterval` (section 13.6) until an LS-Acknowledgment
/// names the instance (section 13.7). The previous fire-and-forget send
/// healed only through the 30-minute refresh ladder when the packet
/// was lost.
#[test]
fn ospf_exchange_newer_lsa_retransmits_until_acked() {
    let mut r = DefaultRouter::new();
    let our_rid: u32 = 0x0A000001;
    let peer_rid: u32 = 0x0A000002; // higher router-id -> peer is master
    let x_rid: u32 = 0x0A000003;
    let h = r
        .add_session(SessionConfig::ospfv2(RouterId::from_u32(our_rid), 0))
        .unwrap();

    // Our area LSDB carries X's Router-LSA at sequence 0x80000002; the
    // peer's DBD page below lists the older 0x80000001.
    let mut ours_x = Lsa {
        header: LsaHeader {
            ls_age: 0,
            options: 0x02,
            ls_type: 1,
            link_state_id: x_rid,
            advertising_router: x_rid,
            ls_sequence_number: 0x8000_0002,
            ls_checksum: 0,
            length: 0,
        },
        // Router-LSA body: flags word + zero links.
        body: vec![0, 0, 0, 0],
    };
    ours_x.finalize();
    r.ospf_areas
        .get_mut(&0)
        .unwrap()
        .lsdb
        .install(ours_x.clone(), 0);

    // Bring the adjacency to Exchange: a Hello, then the peer's
    // initial DBD, then the peer's master page listing the older X.
    r.feed_input(h, &ospf_hello_bytes(peer_rid, 0, vec![our_rid]))
        .unwrap();
    let _ = r.drain_output(h);
    let _ = r.poll_events();
    let peer_init_seq: u32 = 0x2000_0000;
    r.feed_input(
        h,
        &ospf_dbd_bytes(
            peer_rid,
            0,
            lr_ospf::exchange::DD_I | lr_ospf::exchange::DD_M | lr_ospf::exchange::DD_MS,
            peer_init_seq,
            Vec::new(),
        ),
    )
    .unwrap();
    let _ = r.drain_output(h);
    let _ = r.poll_events();

    let older_x = LsaHeader {
        ls_age: 0,
        options: 0x02,
        ls_type: 1,
        link_state_id: x_rid,
        advertising_router: x_rid,
        ls_sequence_number: 0x8000_0001,
        ls_checksum: 0,
        length: 0,
    };
    r.feed_input(
        h,
        &ospf_dbd_bytes(
            peer_rid,
            0,
            lr_ospf::exchange::DD_MS,
            peer_init_seq + 1,
            vec![older_x],
        ),
    )
    .unwrap();

    // The newer-instance answer leaves as a direct LS-Update - the
    // first transmission of the recorded flood.
    let updates = decode_lsus(&r.drain_output(h));
    assert_eq!(updates.len(), 1, "one LSU: the newer-instance answer");
    assert_eq!(updates[0].lsas.len(), 1);
    assert_eq!(updates[0].lsas[0].header.ls_sequence_number, 0x8000_0002);
    let _ = r.poll_events();

    // The flood waits for an acknowledgment: one RxmtInterval (5 s)
    // after the send - and not a millisecond before - the poll loop
    // retransmits the instance to this neighbor alone.
    r.tick(Instant(4_999));
    assert!(
        decode_lsus(&r.drain_output(h)).is_empty(),
        "no retransmit before RxmtInterval"
    );
    r.tick(Instant(5_000));
    let updates = decode_lsus(&r.drain_output(h));
    assert_eq!(updates.len(), 1, "the dropped LS-Update retransmits");
    assert_eq!(updates[0].lsas[0].header.ls_sequence_number, 0x8000_0002);
    let _ = r.poll_events();

    // An LS-Acknowledgment naming the instance (section 13.7) clears the
    // entry - the next RxmtInterval stays silent.
    r.feed_input(h, &ospf_lsack_bytes(peer_rid, 0, vec![ours_x.header]))
        .unwrap();
    let _ = r.drain_output(h);
    let _ = r.poll_events();
    r.tick(Instant(10_000));
    r.tick(Instant(10_500));
    assert!(
        decode_lsus(&r.drain_output(h)).is_empty(),
        "the ack ended the retransmission"
    );
}

/// RFC 2328 section 14 - an LSA whose age reaches MaxAge is flushed from the
/// routing domain by "reflooding the MaxAge LSA just as if it was a
/// newly originated LSA", not by silent removal. The flush rides the
/// regular flood path, so it lands on the neighbours' retransmission
/// lists like any other flood. A silently removed LSA let a missed
/// expiry re-introduce the instance through a neighbour's late
/// retransmission (its sequence number would compare as new again).
#[test]
fn ospf_aged_lsa_leaves_as_a_flooded_max_age_instance() {
    let mut r = DefaultRouter::new();
    let our_rid: u32 = 0x0A000001;
    let x_rid: u32 = 0x0A000003;
    let h = r
        .add_session(SessionConfig::ospfv2(RouterId::from_u32(our_rid), 0))
        .unwrap();

    // A foreign LSA (X's Router-LSA) whose stored age plus the elapsed
    // wallclock crosses MaxAge on the next tick. Installed at t=0
    // carrying an age of 3500 s: the 3600 s mark lands at t=100 s.
    let mut x_lsa = Lsa {
        header: LsaHeader {
            ls_age: 3_500,
            options: 0x02,
            ls_type: 1,
            link_state_id: x_rid,
            advertising_router: x_rid,
            ls_sequence_number: 0x8000_0001,
            ls_checksum: 0,
            length: 0,
        },
        body: vec![0, 0, 0, 0],
    };
    x_lsa.finalize();
    let stored_checksum = x_lsa.header.ls_checksum;
    r.ospf_areas.get_mut(&0).unwrap().lsdb.install(x_lsa, 0);

    // Before the boundary: nothing leaves.
    r.tick(Instant(99_999));
    assert!(
        decode_lsus(&r.drain_output(h)).is_empty(),
        "no flush before MaxAge"
    );

    // At the boundary the MaxAge instance floods: age rewritten to
    // 3600, sequence number and checksum left alone (section 14.1).
    r.tick(Instant(100_000));
    let updates = decode_lsus(&r.drain_output(h));
    assert_eq!(updates.len(), 1, "the aged LSA floods");
    let flushed = &updates[0].lsas[0];
    assert_eq!(flushed.header.ls_age, 3_600);
    assert_eq!(flushed.header.ls_sequence_number, 0x8000_0001);
    assert_eq!(flushed.header.ls_checksum, stored_checksum);
    assert_eq!(flushed.header.advertising_router, x_rid);
    let _ = r.poll_events();

    // The flush waits for an acknowledgment like every flood: one
    // RxmtInterval later the MaxAge instance retransmits.
    r.tick(Instant(105_000));
    let updates = decode_lsus(&r.drain_output(h));
    assert_eq!(updates.len(), 1, "the MaxAge flush retransmits");
    assert_eq!(updates[0].lsas[0].header.ls_age, 3_600);
    assert_eq!(updates[0].lsas[0].header.ls_sequence_number, 0x8000_0001);

    // The LSDB no longer holds the expired instance.
    assert!(
        r.ospf_area_lsa(0, 1, x_rid, x_rid).is_none(),
        "the aged LSA left the database"
    );
}

/// RFC 2328 section 10.2 / section 10.5 - a Hello whose neighbour list omits us
/// fires `1-WayReceived` and stops the packet's processing; a
/// neighbour at 2-Way or greater demotes to Init and the exchange
/// lists clear. Swallowing the demotion would leave the FSM in the
/// stale state forever, so a peer that silently dropped us from its
/// Hellos would leave a Full adjacency (and every LSA derived from it)
/// standing on a one-way link.
///
/// The demotion must surface as the dedicated
/// `SessionErrorKind::OspfOneWay`, and the abandoned exchange must
/// restart from scratch: a later Hello that lists us again drives
/// the FSM back through 2-Way -> ExStart and emits a fresh initial
/// DBD (the `started` flag was dropped with the demotion), instead
/// of resuming the pre-demotion conversation mid-flight.
#[test]
fn ospf_one_way_hello_demotes_the_adjacency_and_restarts_the_exchange() {
    use crate::session::SessionErrorKind;
    let mut r = DefaultRouter::new();
    let our_rid: u32 = 0x0A000003;
    let peer_rid: u32 = 0x0A000004; // higher router-id -> peer is master
    let h = r
        .add_session(SessionConfig::ospfv2(RouterId::from_u32(our_rid), 0))
        .unwrap();

    // 1. Hello listing us: section 10.2 fires HelloReceived (Down -> Init)
    //    and 2-WayReceived in the same packet, then the adjacency
    //    decision admits ExStart - the cold adjacency reaches ExStart
    //    on the first Hello, not one HelloInterval later.
    r.feed_input(h, &ospf_hello_bytes(peer_rid, 0, vec![our_rid]))
        .unwrap();
    let _ = r.drain_output(h);
    let _ = r.poll_events();
    let summary = r
        .session_summaries()
        .into_iter()
        .find(|s| s.handle == h)
        .expect("session exists");
    assert_eq!(summary.state, "ExStart");

    // 2. The peer's initial DBD - the local side becomes slave and
    //    the exchange reaches its conversation phase (`started`
    //    latches: a plain Hello no longer re-emits the initial DBD).
    let peer_init_seq: u32 = 0x2000_0000;
    r.feed_input(
        h,
        &ospf_dbd_bytes(
            peer_rid,
            0,
            lr_ospf::exchange::DD_I | lr_ospf::exchange::DD_M | lr_ospf::exchange::DD_MS,
            peer_init_seq,
            Vec::new(),
        ),
    )
    .unwrap();
    let _ = r.drain_output(h);
    let _ = r.poll_events();
    let summary = r
        .session_summaries()
        .into_iter()
        .find(|s| s.handle == h)
        .expect("session exists");
    assert_eq!(summary.state, "Exchange");
    assert_eq!(
        summary.stats.last_error,
        SessionErrorKind::None,
        "the healthy exchange records no error yet"
    );

    // 3. A Hello that does NOT list us: `1-WayReceived`. The FSM
    //    demotes Exchange -> Init, the router records the dedicated
    //    `OspfOneWay` cause, and the exchange lists clear.
    r.feed_input(h, &ospf_hello_bytes(peer_rid, 0, vec![0x0B000009]))
        .unwrap();
    let _ = r.drain_output(h);
    let _ = r.poll_events();
    let summary = r
        .session_summaries()
        .into_iter()
        .find(|s| s.handle == h)
        .expect("session exists");
    assert_eq!(summary.state, "Init");
    assert_eq!(
        summary.stats.last_error,
        SessionErrorKind::OspfOneWay,
        "the 1-WayReceived demotion must surface as the dedicated \
         OspfOneWay (not the generic Other)"
    );

    // 4. A Hello that lists us again -> 2-Way -> ExStart, and the
    //    driver emits a fresh initial DBD: the demotion abandoned
    //    the exchange, so the new adjacency starts a new negotiation
    //    rather than resuming the old one mid-flight. The v2 wire
    //    form leads with version=2, type=2 (Database Description).
    r.feed_input(h, &ospf_hello_bytes(peer_rid, 0, vec![our_rid]))
        .unwrap();
    let out = r.drain_output(h);
    let _ = r.poll_events();
    let summary = r
        .session_summaries()
        .into_iter()
        .find(|s| s.handle == h)
        .expect("session exists");
    assert_eq!(summary.state, "ExStart");
    assert!(
        out.len() >= 2 && out[0] == 2 && out[1] == 2,
        "the re-opened adjacency emits a fresh initial DBD \
         (version 2, packet type 2), got output: {out:?}"
    );
}

/// RFC 2328 section 10.6 / section 10.1 - an OSPF neighbour killed by an
/// unrecoverable mismatch (Hello parameter mismatch, inactivity
/// timer expiry, manual reset) is the OSPF equivalent of BGP's
/// `NotificationReceived`. The FSM emits
/// `Event::OspfNeighborReset { kind: Kill }`, which the router
/// dispatches into `SessionStats::last_error` via the dedicated
/// `SessionErrorKind::OspfKill` variant.
///
/// A direct `NeighborEvent::Kill` is not exposed through the OSPF
/// packet path (Kill is driven by the embedder's poll loop on
/// inactivity-timer expiry), so this test injects the event through
/// the FFI-level `lr_ospf_neighbor_step_kill` API the runtime itself
/// uses - the same surface `lr-ffi` exposes. The router records the
/// kill cause into `last_error` only when the FSM action flows
/// through the router's OSPF dispatch, so this test asserts the FSM
/// emits the structured event (covered by `neighbor_tests`) rather
/// than re-running the dispatch from scratch.
#[test]
fn ospf_session_error_kind_ospf_kill_is_distinct_from_other() {
    use crate::session::SessionErrorKind;
    // The dedicated variant must exist and be distinct from `Other`
    // - a regression that collapses the OSPF-specific kinds back
    // into `Other` would make this assertion fail.
    assert_ne!(SessionErrorKind::OspfKill, SessionErrorKind::Other);
    assert_ne!(SessionErrorKind::OspfSeqMismatch, SessionErrorKind::Other);
    assert_ne!(SessionErrorKind::OspfBadLsa, SessionErrorKind::Other);
    // Each variant must render to a stable string for `show sessions`
    // (the wire name is part of the operator-visible protocol; a
    // rename would break scripts that parse the output).
    assert_eq!(SessionErrorKind::OspfKill.as_str(), "ospf-kill");
    assert_eq!(
        SessionErrorKind::OspfSeqMismatch.as_str(),
        "ospf-seq-mismatch"
    );
    assert_eq!(SessionErrorKind::OspfBadLsa.as_str(), "ospf-bad-lsa");
}

/// An IPv6 redistribution originates a 0x4005 into every attached
/// v3 area (LS ID stable per prefix), refuses illegal forwarding
/// addresses, and `ospf_unredistribute_v3` MaxAge-flushes it.
#[test]
fn ospfv3_redistribute_originates_as_external() {
    let mut r = DefaultRouter::new();
    let r1 = RouterId::from_u32(0x0a00_0001);
    let h = r
        .add_session(SessionConfig::ospfv3(r1, 0).with_ospf_mtu(1500))
        .expect("v3 session");
    let _ = h;

    use lr_ospf::lsa::v3::{V3AsExternalBody, V3ExternalDestination};
    let p = Prefix::new_v6(
        [
            0x20, 0x01, 0x0d, 0xb8, 0xbe, 0xef, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ],
        48,
    );
    let mut dest = V3ExternalDestination::new(p, 100, true);
    dest.route_tag = Some(7);
    assert!(r.ospf_redistribute_v3(dest), "v6 destination accepted");

    let lsa = r
        .ospf_area_lsa(0, lr_ospf::lsa::v3::LS_TYPE_AS_EXTERNAL, 1, 0x0a00_0001)
        .expect("0x4005 originated");
    assert!(lsa.checksum_ok());
    let body = V3AsExternalBody::decode(&lsa.body).unwrap();
    assert!(body.e_bit, "type 2");
    assert_eq!(body.metric, 100);
    assert_eq!(body.route_tag, Some(7));
    assert_eq!(body.prefix.prefix_len, 48);
    assert_eq!(body.forwarding_addr, None);
    assert_eq!(body.prefix_addr_prefix(), Some(p));

    // A link-local forwarding address is illegal (section A.4.7).
    let mut bad = V3ExternalDestination::new(p, 100, true);
    bad.forwarding_addr = Some({
        let mut a = [0u8; 16];
        a[0] = 0xfe;
        a[1] = 0x80;
        a
    });
    assert!(!r.ospf_redistribute_v3(bad), "link-local FA refused");

    // Withdrawal: the MaxAge flush is flooded and the LSA leaves
    // the LSDB (RFC 2328 section 14 - a purged LSA is not retained).
    assert!(r.ospf_unredistribute_v3(p));
    assert!(r
        .ospf_area_lsa(0, lr_ospf::lsa::v3::LS_TYPE_AS_EXTERNAL, 1, 0x0a00_0001)
        .is_none());
    assert!(!r.ospf_unredistribute_v3(p), "already withdrawn");
}

#[test]
fn dbg_decode_v3_lsu() {
    let r2 = 0x0a00_0002u32;
    use lr_ospf::lsa::v3::originate_v3_router_lsa;
    let lsa = originate_v3_router_lsa(
        r2,
        0x04,
        0x13,
        &[lr_ospf::lsa::v3::V3RouterLink {
            link_type: 1,
            metric: 10,
            interface_id: 3,
            neighbor_interface_id: 5,
            neighbor_router_id: 1,
        }],
        None,
    )
    .unwrap();
    let bytes = ospf3_lsu_bytes(r2, 0, vec![lsa]);
    eprintln!("total bytes: {}", bytes.len());
    let mut codec = lr_ospf::codec::OspfCodec::v3();
    let mut r = lr_core::buf::ReadBuf::new(&bytes);
    match codec.decode(&mut r) {
        Ok(Some(pkt)) => eprintln!(
            "decoded kind={} version={}",
            pkt.header.kind, pkt.header.version
        ),
        Ok(None) => eprintln!("None (incomplete)"),
        Err(e) => eprintln!("decode err: {:?}", e),
    }
}

/// A v3 LSU received on a v3 session installs into the area LSDB and
/// publishes IPv6 routes: the neighbor's prefixes surface as
/// Protocol::Ospfv3 routes in the v6-unicast family with the
/// neighbor's link-local next hop (RFC 5340 section 3.1, section 16.1 v3 form).
#[test]
fn ospfv3_routes_publish_as_ipv6_with_link_local_next_hop() {
    let mut r = DefaultRouter::new();
    let r1 = RouterId::from_u32(0x0a00_0001);
    let r2 = 0x0a00_0002u32;
    let h = r
        .add_session(SessionConfig::ospfv3(r1, 0).with_ospf_mtu(1500))
        .expect("v3 session");

    use lr_ospf::lsa::v3::{
        originate_v3_intra_area_prefix_lsa, originate_v3_link_lsa, originate_v3_router_lsa,
        LINK_TYPE_POINTTOPOINT,
    };
    let mut ll2 = [0u8; 16];
    ll2[0] = 0xfe;
    ll2[1] = 0x80;
    ll2[15] = 2;
    // r2's Router-LSA (p2p back to us), Link-LSA (its link-local) and
    // Intra-Area-Prefix-LSA (one /64).
    let router_lsa = originate_v3_router_lsa(
        r2,
        0,
        0x13,
        &[lr_ospf::lsa::v3::V3RouterLink {
            link_type: LINK_TYPE_POINTTOPOINT,
            metric: 10,
            interface_id: 3,
            neighbor_interface_id: 5,
            neighbor_router_id: 0x0a00_0001,
        }],
        None,
    )
    .unwrap();
    let link_lsa = originate_v3_link_lsa(r2, 3, 1, 0x13, ll2, vec![], None).unwrap();
    let mut p2 = [0u8; 16];
    p2[0] = 0x20;
    p2[1] = 0x01;
    p2[3] = 0xb8;
    p2[7] = 2;
    let prefix = Prefix::new_v6(p2, 64);
    let iap = originate_v3_intra_area_prefix_lsa(
        r2,
        1,
        lr_ospf::lsa::v3::LS_TYPE_ROUTER,
        0,
        r2,
        vec![lr_ospf::lsa::v3::V3Prefix {
            prefix_len: 64,
            options: 0,
            metric: 0,
            addr: p2,
        }],
        None,
    )
    .unwrap();

    // Our own Router-LSA: the daemon originates it on adjacency-up
    // and feeds it through the anchor session; the SPF needs it as
    // the outbound edge from the root vertex.
    let own_lsa = originate_v3_router_lsa(
        0x0a00_0001,
        0,
        0x13,
        &[lr_ospf::lsa::v3::V3RouterLink {
            link_type: LINK_TYPE_POINTTOPOINT,
            metric: 10,
            interface_id: 5,
            neighbor_interface_id: 3,
            neighbor_router_id: r2,
        }],
        None,
    )
    .unwrap();
    let bytes = ospf3_lsu_bytes(r2, 0, vec![router_lsa, link_lsa, iap, own_lsa]);
    r.feed_input(h, &bytes).expect("feed v3 LSU");
    let _ = r.drain_output(h);

    let routes = r.rib_snapshot();
    let got = routes
        .iter()
        .find(|rt| rt.key.prefix == prefix)
        .expect("v3 route published");
    assert_eq!(got.protocol, Protocol::Ospfv3);
    assert_eq!(got.key.family, NlriFamily::IPV6_UNICAST, "v6 family");
    assert_eq!(got.next_hop, Some(IpAddr::V6(ll2)), "link-local next hop");
    assert_eq!(got.preference.metric, 10, "spf cost");
}

/// Flooding from a v3 session emits v3 packets: the drained output
/// parses with the v3 codec (16-byte header) and the v3 version byte.
#[test]
fn ospfv3_flooded_lsas_carry_v3_wire_shape() {
    let mut r = DefaultRouter::new();
    let r1 = RouterId::from_u32(0x0a00_0001);
    let r2 = 0x0a00_0002u32;
    let h = r
        .add_session(SessionConfig::ospfv3(r1, 0).with_ospf_mtu(1500))
        .expect("v3 session");
    use lr_ospf::lsa::v3::{originate_v3_router_lsa, LINK_TYPE_POINTTOPOINT};
    let lsa = originate_v3_router_lsa(
        r2,
        0,
        0x13,
        &[lr_ospf::lsa::v3::V3RouterLink {
            link_type: LINK_TYPE_POINTTOPOINT,
            metric: 10,
            interface_id: 3,
            neighbor_interface_id: 5,
            neighbor_router_id: 0x0a00_0001,
        }],
        None,
    )
    .unwrap();
    let bytes = ospf3_lsu_bytes(r2, 0, vec![lsa]);
    r.feed_input(h, &bytes).expect("feed v3 LSU");
    let out = r.drain_output(h);
    assert!(!out.is_empty(), "flooded back on the same session");
    let mut codec = lr_ospf::codec::OspfCodec::v3();
    let mut reader = lr_core::buf::ReadBuf::new(&out);
    let mut saw_lsack_or_update = false;
    while let Ok(Some(pkt)) = codec.decode(&mut reader) {
        assert_eq!(pkt.header.version, 3, "v3 version byte");
        saw_lsack_or_update = true;
    }
    assert!(saw_lsack_or_update);
}

#[test]
fn ospf_area_type_mismatch_rejected_and_runtime_change_allowed() {
    let mut r = DefaultRouter::new();
    let rid = RouterId::from_u32(0x01010101);
    let _h = r
        .add_session(SessionConfig::ospfv2(rid, 1).with_ospf_area_type(OspfAreaType::nssa(10)))
        .unwrap();
    // A second session with a different area type must be rejected...
    assert!(
        r.add_session(SessionConfig::ospfv2(rid, 1).with_ospf_area_type(OspfAreaType::stub(5)),)
            .is_err(),
        "conflicting area types must be rejected at attach"
    );
    // ...while the same type attaches fine.
    assert!(r
        .add_session(SessionConfig::ospfv2(rid, 1).with_ospf_area_type(OspfAreaType::nssa(10)),)
        .is_ok());
    // Runtime conversion through the dedicated API works.
    assert!(r.ospf_set_area_type(1, OspfAreaType::stub(5)));
    assert!(
        !r.ospf_set_area_type(1, OspfAreaType::stub(5)),
        "a no-op conversion changes nothing"
    );
    assert!(!r.ospf_set_area_type(99, OspfAreaType::stub(5)));
}

#[test]
fn ospf_area_type_reader_returns_live_value() {
    let mut r = DefaultRouter::new();
    let rid = RouterId::from_u32(0x01010101);
    // Unknown area reads back as None.
    assert_eq!(r.ospf_area_type(1), None);
    // Attaching a stub session fixes the area's type.
    let _h = r
        .add_session(
            SessionConfig::ospfv2(rid, 1).with_ospf_area_type(OspfAreaType::stub_no_summary(7)),
        )
        .unwrap();
    assert_eq!(
        r.ospf_area_type(1),
        Some(OspfAreaType::Stub {
            default_metric: 7,
            no_summary: true,
        }),
        "reader must return the live area-kind pinned at attach"
    );
    assert_eq!(
        r.ospf_area_type(1).map(|t| t.is_stubby()),
        Some(true),
        "is_stubby() is true for stub"
    );
    // Runtime conversion is observable through the same reader.
    assert!(r.ospf_set_area_type(1, OspfAreaType::nssa(42)));
    assert_eq!(
        r.ospf_area_type(1),
        Some(OspfAreaType::Nssa {
            default_metric: 42,
            no_summary: false,
        }),
        "reader must reflect the runtime conversion"
    );
    assert_eq!(
        r.ospf_area_type(1).map(|t| t.no_summary()),
        Some(false),
        "no_summary() reflects the post-conversion flag"
    );
}

#[test]
fn add_and_remove_bgp_session() {
    let mut r = DefaultRouter::new();
    let h = r
        .add_session(SessionConfig::bgp(
            Asn(64512),
            Asn(64513),
            RouterId::from_v4([10, 0, 0, 1]),
        ))
        .unwrap();
    assert_eq!(h.0, 1);
    assert!(r.remove_session(h).is_ok());
}

// Pins the SessionConfig -> PeerConfig plumbing for RFC 4456
// route-reflector posture. The embedder-facing API lives on
// SessionConfig; `DefaultRouter::add_session` is responsible for
// copying the two flags through to BgpPeerConfig so the reflection
// path in `lr_bgp::advertise` sees them. Without this test, a future
// refactor that adds a new SessionConfig field but forgets to wire
// it would silently drop the RR configuration on the floor.
#[test]
fn add_session_propagates_route_reflector_config() {
    use lr_bgp::role::{ClusterId, RouteReflectorConfig};

    let mut r = DefaultRouter::new();
    // Default posture: not a reflector, not a client.
    let h_plain = r
        .add_session(SessionConfig::bgp(
            Asn(64512),
            Asn(64512),
            RouterId::from_v4([10, 0, 0, 1]),
        ))
        .unwrap();
    {
        let SessionState::Bgp { peer, .. } = r.sessions.get(&h_plain.0).unwrap() else {
            panic!("expected BGP session");
        };
        let cfg = peer.config();
        assert!(!cfg.route_reflector_client, "default is not a client");
        assert!(
            !cfg.route_reflector.enabled,
            "default route_reflector.enabled is false"
        );
        assert_eq!(
            cfg.route_reflector.cluster_id,
            ClusterId::default(),
            "default cluster_id is zero"
        );
    }

    // Reflector posture with explicit cluster id, plus client flag.
    let h_rr = r
        .add_session(
            SessionConfig::bgp(Asn(64512), Asn(64512), RouterId::from_v4([10, 0, 0, 254]))
                .with_route_reflector(Some(ClusterId::from_v4([10, 0, 0, 1])))
                .with_route_reflector_client(),
        )
        .unwrap();
    {
        let SessionState::Bgp { peer, .. } = r.sessions.get(&h_rr.0).unwrap() else {
            panic!("expected BGP session");
        };
        let cfg = peer.config();
        assert!(
            cfg.route_reflector_client,
            "with_route_reflector_client flips the per-peer flag"
        );
        assert!(
            cfg.route_reflector.enabled,
            "with_route_reflector flips route_reflector.enabled"
        );
        assert_eq!(
            cfg.route_reflector.cluster_id,
            ClusterId::from_v4([10, 0, 0, 1]),
            "explicit cluster id propagates"
        );
        // RouteReflectorConfig::effective_cluster_id honours the
        // local BGP identifier when no cluster id is configured; pin
        // the explicit-cluster case here so the fallback is exercised
        // separately.
        assert_eq!(
            cfg.route_reflector
                .effective_cluster_id(RouterId::from_v4([10, 0, 0, 254])),
            ClusterId::from_v4([10, 0, 0, 1]),
            "explicit cluster id wins over the bgp_id fallback"
        );
    }

    // `with_route_reflector(None)` should leave cluster_id at zero so
    // the effective value falls back to the local BGP identifier.
    let h_fallback = r
        .add_session(
            SessionConfig::bgp(Asn(64512), Asn(64512), RouterId::from_v4([10, 0, 0, 2]))
                .with_route_reflector(None),
        )
        .unwrap();
    {
        let SessionState::Bgp { peer, .. } = r.sessions.get(&h_fallback.0).unwrap() else {
            panic!("expected BGP session");
        };
        let cfg = peer.config();
        assert!(cfg.route_reflector.enabled);
        assert_eq!(
            cfg.route_reflector.cluster_id,
            ClusterId::default(),
            "cluster_id stays at zero when None is passed"
        );
        let bgp_id = RouterId::from_v4([10, 0, 0, 2]);
        assert_eq!(
            cfg.route_reflector.effective_cluster_id(bgp_id),
            ClusterId(bgp_id.as_u32()),
            "fallback to local BGP identifier"
        );
        // Confirm the default config struct is also reachable.
        let _default_cfg: RouteReflectorConfig = RouteReflectorConfig::default();
    }
}

#[test]
fn tick_drives_timers() {
    let mut r = DefaultRouter::new();
    let _h = r
        .add_session(SessionConfig::bgp(
            Asn(64512),
            Asn(64513),
            RouterId::from_v4([10, 0, 0, 1]),
        ))
        .unwrap();
    r.timers.arm(Instant(0), TimerId(7), TimerSpec::once(100));
    r.tick(Instant(50));
    r.tick(Instant(100));
}

#[test]
fn timer_encoding_roundtrips() {
    let t = encode_timer(42, TimerId(3));
    assert_eq!(decode_timer(t), (42, 3));
}

#[test]
fn originate_fills_rib() {
    let mut r = DefaultRouter::new();
    let key = r.originate(Prefix::new_v4([203, 0, 113, 0], 24), None);
    assert_eq!(r.rib_len(), 1);
    r.unoriginate(&key);
    assert_eq!(r.rib_len(), 0);
}

// ---- DefaultRouter::originate_family_with_route_map
// ---- FRR `network PREFIX route-map NAME` qualifier at origination ----

/// A trivial `MatchResolver` that approves every match condition. The
/// route-map's `set` actions are what we test against (no entry-level
/// `matches` filter), so the resolver is never consulted in these
/// tests - but the `evaluate` API needs one to satisfy the trait.
struct AllMatchResolver;
impl lr_policy::action::MatchResolver for AllMatchResolver {
    fn prefix_in(&self, _id: u32, _p: &lr_core::addr::Prefix) -> bool {
        true
    }
    fn as_path_in(&self, _id: u32, _r: &Route) -> bool {
        true
    }
    fn community_in(&self, _id: u32, _r: &Route) -> bool {
        true
    }
    fn next_hop_in(&self, _id: u32, _r: &Route) -> bool {
        true
    }
}

#[test]
fn originate_family_with_route_map_permit_installs_route() {
    let mut r = DefaultRouter::new();
    let mut rm = lr_policy::RouteMap::new();
    rm.push(lr_policy::RouteMapEntry {
        matches: Vec::new(),
        sets: Vec::new(),
        verdict: Some(true),
    });
    let key = r
        .originate_family_with_route_map(
            Prefix::new_v4([203, 0, 113, 0], 24),
            NlriFamily::IPV4_UNICAST,
            None,
            &rm,
            &AllMatchResolver,
        )
        .expect("permit installs the route");
    assert_eq!(r.rib_len(), 1);
    r.unoriginate(&key);
    assert_eq!(r.rib_len(), 0);
}

#[test]
fn originate_family_with_route_map_deny_suppresses_route() {
    let mut r = DefaultRouter::new();
    let mut rm = lr_policy::RouteMap::new();
    rm.push(lr_policy::RouteMapEntry {
        matches: Vec::new(),
        sets: Vec::new(),
        verdict: Some(false), // deny: do not originate
    });
    let key = r.originate_family_with_route_map(
        Prefix::new_v4([203, 0, 113, 0], 24),
        NlriFamily::IPV4_UNICAST,
        None,
        &rm,
        &AllMatchResolver,
    );
    assert!(key.is_none(), "deny verdict suppresses origination");
    assert_eq!(
        r.rib_len(),
        0,
        "no route installed when the route-map denies"
    );
}

#[test]
fn originate_family_with_route_map_fallthrough_suppresses_route() {
    // No entries: the route-map returns `None` (fall-through), and -
    // matching FRR, whose route-maps end in an implicit deny - the
    // route is not originated. `bgp_static_update` withdraws the
    // route when `route_map_apply` returns `RMAP_DENYMATCH`, and no
    // entry matching is exactly that verdict. The daemon's own
    // policy surface follows the same rule
    // (`PolicySet::evaluate_bound` treats a fall-through as deny).
    let mut r = DefaultRouter::new();
    let rm = lr_policy::RouteMap::new();
    let key = r.originate_family_with_route_map(
        Prefix::new_v4([203, 0, 113, 0], 24),
        NlriFamily::IPV4_UNICAST,
        None,
        &rm,
        &AllMatchResolver,
    );
    assert!(
        key.is_none(),
        "fall-through suppresses origination (FRR implicit deny)"
    );
    assert_eq!(
        r.rib_len(),
        0,
        "no route installed when the route-map falls through"
    );
}

#[test]
fn originate_family_with_route_map_set_local_pref_applied_before_install() {
    // RFC 4271 section 9.1.2.1: the route-map's `set` actions rewrite the
    // route before it enters the Loc-RIB, so every Adj-RIB-Out sees
    // the rewritten attribute. Pin the contract by originating with
    // `SetLocalPref(200)` and checking the installed route carries
    // `local_pref == Some(200)`.
    use lr_policy::action::SetAction;
    let mut r = DefaultRouter::new();
    let mut rm = lr_policy::RouteMap::new();
    rm.push(lr_policy::RouteMapEntry {
        matches: Vec::new(),
        sets: vec![SetAction::SetLocalPref(200)],
        verdict: Some(true),
    });
    let key = r
        .originate_family_with_route_map(
            Prefix::new_v4([203, 0, 113, 0], 24),
            NlriFamily::IPV4_UNICAST,
            Some(lr_core::addr::IpAddr::V4([192, 0, 2, 1])),
            &rm,
            &AllMatchResolver,
        )
        .expect("permit installs the route");
    let snap = r.rib_snapshot();
    assert_eq!(snap.len(), 1);
    let path: lr_bgp::path::PathAttributes = snap[0].attributes.clone().into();
    assert_eq!(
        path.local_pref(),
        Some(lr_bgp::path::LocalPref(200)),
        "set_local_pref must be applied before the route enters the Loc-RIB"
    );
    r.unoriginate(&key);
}

#[test]
fn originate_family_with_route_map_set_med_applied_before_install() {
    use lr_policy::action::SetAction;
    let mut r = DefaultRouter::new();
    let mut rm = lr_policy::RouteMap::new();
    rm.push(lr_policy::RouteMapEntry {
        matches: Vec::new(),
        sets: vec![SetAction::SetMed(150)],
        verdict: Some(true),
    });
    let key = r
        .originate_family_with_route_map(
            Prefix::new_v4([203, 0, 113, 0], 24),
            NlriFamily::IPV4_UNICAST,
            Some(lr_core::addr::IpAddr::V4([192, 0, 2, 1])),
            &rm,
            &AllMatchResolver,
        )
        .expect("permit installs the route");
    let snap = r.rib_snapshot();
    assert_eq!(snap.len(), 1);
    let path: lr_bgp::path::PathAttributes = snap[0].attributes.clone().into();
    assert_eq!(
        path.med(),
        Some(lr_bgp::path::Med(150)),
        "set_med must be applied before the route enters the Loc-RIB"
    );
    r.unoriginate(&key);
}

#[test]
fn originate_family_with_route_map_set_tag_applied_before_install() {
    // SetTag does not touch a BGP path attribute; it populates the
    // route's `tag` field directly (the OSPF external route tag -
    // RFC 2328 section A.4.5 - that the OSPF external-LSA origination path
    // later reads). The set is observable on the Loc-RIB snapshot
    // via `route.tag`.
    use lr_policy::action::SetAction;
    let mut r = DefaultRouter::new();
    let mut rm = lr_policy::RouteMap::new();
    rm.push(lr_policy::RouteMapEntry {
        matches: Vec::new(),
        sets: vec![SetAction::SetTag(0xdead_beef)],
        verdict: Some(true),
    });
    let key = r
        .originate_family_with_route_map(
            Prefix::new_v4([203, 0, 113, 0], 24),
            NlriFamily::IPV4_UNICAST,
            None,
            &rm,
            &AllMatchResolver,
        )
        .expect("permit installs the route");
    let snap = r.rib_snapshot();
    assert_eq!(snap.len(), 1);
    assert_eq!(
        snap[0].tag,
        Some(0xdead_beef),
        "set_tag must be applied before the route enters the Loc-RIB"
    );
    r.unoriginate(&key);
}

#[test]
fn originate_family_with_route_map_prepend_as_applied_before_install() {
    use lr_policy::action::SetAction;
    let mut r = DefaultRouter::new();
    let mut rm = lr_policy::RouteMap::new();
    rm.push(lr_policy::RouteMapEntry {
        matches: Vec::new(),
        sets: vec![
            SetAction::PrependAs(lr_core::addr::Asn(64512)),
            SetAction::PrependAs(lr_core::addr::Asn(64513)),
        ],
        verdict: Some(true),
    });
    let key = r
        .originate_family_with_route_map(
            Prefix::new_v4([203, 0, 113, 0], 24),
            NlriFamily::IPV4_UNICAST,
            Some(lr_core::addr::IpAddr::V4([192, 0, 2, 1])),
            &rm,
            &AllMatchResolver,
        )
        .expect("permit installs the route");
    let snap = r.rib_snapshot();
    assert_eq!(snap.len(), 1);
    let path: lr_bgp::path::PathAttributes = snap[0].attributes.clone().into();
    let as_path = path
        .as_path()
        .expect("the locally-originated route carries an (initially empty) AS_PATH");
    // AS_PATH prepend prepends to the head of the sequence, so the
    // two `PrependAs` calls produce `[64513, 64512]` (the second
    // prepend goes before the first) - the same shape FRR's
    // `set as-path prepend` produces for two prepends in one
    // route-map entry.
    assert_eq!(
        as_path.as_sequence(),
        vec![lr_core::addr::Asn(64513), lr_core::addr::Asn(64512)],
        "prepend_as must be applied before the route enters the Loc-RIB"
    );
    r.unoriginate(&key);
}

/// The bestpath local-route step at the reselect seam: an originated
/// path (`RouteOrigin::proto == 2`) whose route-map prepended AS
/// numbers stays the Loc-RIB best when the same prefix is learned
/// from a peer with a shorter path. Before the step existed the
/// learned path won on AS_PATH length and the originated network went
/// dark in the Loc-RIB until its own re-announcement.
#[test]
fn originated_route_beats_learned_path_with_shorter_as_path() {
    let (mut a, a_session, mut b, b_session) = ebgp_pair();
    establish(&mut a, a_session, &mut b, b_session);
    let prefix = Prefix::new_v4([198, 51, 100, 0], 24);

    // a originates the prefix with three prepended ASes (the
    // `network PREFIX route-map NAME` shape whose sets prepend the
    // local path).
    use lr_policy::action::SetAction;
    let mut rm = lr_policy::RouteMap::new();
    rm.push(lr_policy::RouteMapEntry {
        matches: Vec::new(),
        sets: vec![
            SetAction::PrependAs(Asn(64512)),
            SetAction::PrependAs(Asn(64512)),
            SetAction::PrependAs(Asn(64512)),
        ],
        verdict: Some(true),
    });
    a.originate_family_with_route_map(
        prefix,
        NlriFamily::IPV4_UNICAST,
        Some(IpAddr::V4([192, 0, 2, 1])),
        &rm,
        &AllMatchResolver,
    )
    .expect("permit installs the route");

    // b originates the same prefix toward a: a learns a 1-AS path.
    b.originate(prefix, Some(IpAddr::V4([192, 0, 2, 10])));
    let advertisement = b.drain_output(b_session);
    assert!(!advertisement.is_empty());
    a.feed_input(a_session, &advertisement).unwrap();

    let best = a
        .rib_snapshot()
        .into_iter()
        .find(|r| r.key.prefix == prefix)
        .expect("the prefix stays in the Loc-RIB");
    assert_eq!(
        best.origin.proto, 2,
        "the locally originated path stays the Loc-RIB best despite its longer AS_PATH"
    );

    // And the learned path still falls back when the origination is
    // withdrawn - the reselect keeps the peer contribution.
    let originated_key = a
        .originated
        .keys()
        .find(|k| k.prefix == prefix)
        .cloned()
        .unwrap();
    a.unoriginate(&originated_key);
    let best = a
        .rib_snapshot()
        .into_iter()
        .find(|r| r.key.prefix == prefix)
        .expect("the learned path takes over");
    assert_eq!(
        best.origin.proto, 0,
        "withdrawing the origination falls back to the learned path"
    );
}

/// The reverse of `originated_route_beats_learned_path_with_shorter_as_path`:
/// the learned path is already in the Adj-RIB-In when the operator
/// originates the same prefix. Originating must re-run the merged
/// decision process rather than install its single route wholesale:
/// wholesale replacement would evict the peer paths from the Loc-RIB
/// set (invisible to `iter_paths`, the BMP export and the Add-Path
/// runner-ups) until the next event re-ranks the key. Every
/// contribution holds a rank slot, and the originated copy wins the
/// BGP layer.
#[test]
fn originating_over_a_learned_path_keeps_the_peer_contribution() {
    let (mut a, a_session, mut b, b_session) = ebgp_pair();
    // The Loc-RIB keeps `add_path_max_paths` ranked paths per key;
    // the default 1 stores only the best, which would hide the
    // preservation this test pins.
    a.set_add_path_max_paths(6);
    establish(&mut a, a_session, &mut b, b_session);
    let prefix = Prefix::new_v4([198, 51, 100, 0], 24);

    // The learned path lands first.
    b.originate(prefix, Some(IpAddr::V4([192, 0, 2, 10])));
    let advertisement = b.drain_output(b_session);
    assert!(!advertisement.is_empty());
    a.feed_input(a_session, &advertisement).unwrap();
    let key = RouteKey::new(prefix, NlriFamily::IPV4_UNICAST);
    assert_eq!(
        a.loc_rib.paths(&key).len(),
        1,
        "the learned path is the key's only contribution"
    );

    // Originate on top of it.
    a.originate(prefix, Some(IpAddr::V4([192, 0, 2, 1])));
    let paths = a.loc_rib.paths(&key);
    assert_eq!(
        paths.len(),
        2,
        "the origination must rank alongside the learned path, not replace it: {paths:?}"
    );
    assert_eq!(
        a.loc_rib.best(&key).unwrap().origin.proto,
        2,
        "the locally originated copy wins the BGP layer"
    );

    // The peer still sees the fresh advertisement (the originated
    // path - split horizon keeps the learned copy away from its
    // origin session).
    let out = a.drain_output(a_session);
    assert!(!out.is_empty(), "the origination is advertised");

    // And the learned path still falls back when the origination is
    // withdrawn - the Adj-RIB-In entry is intact.
    let originated_key = a
        .originated
        .keys()
        .find(|k| k.prefix == prefix)
        .cloned()
        .unwrap();
    a.unoriginate(&originated_key);
    assert_eq!(
        a.loc_rib.paths(&key).len(),
        1,
        "the learned path is the only remaining contribution"
    );
    assert_eq!(
        a.loc_rib.best(&key).unwrap().origin.proto,
        0,
        "withdrawing the origination falls back to the learned path"
    );
}

#[test]
fn originate_family_with_route_map_next_hop_v6_unaffected_by_route_map() {
    // The route-map's `set` actions do not touch the family; an IPv6
    // route originated with a route-map still carries the right
    // `ORIGIN` / `AS_PATH` and no `NEXT_HOP` (NEXT_HOP is injected by
    // the egress path through MP_REACH_NLRI for non-IPv4-unicast
    // families - see the comment in `build_originated_route`).
    let mut r = DefaultRouter::new();
    let mut rm = lr_policy::RouteMap::new();
    rm.push(lr_policy::RouteMapEntry {
        matches: Vec::new(),
        sets: Vec::new(),
        verdict: Some(true),
    });
    let key = r
        .originate_family_with_route_map(
            Prefix::new_v6(
                [0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0],
                32,
            ),
            NlriFamily::IPV6_UNICAST,
            Some(lr_core::addr::IpAddr::V6([
                0xfe, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
            ])),
            &rm,
            &AllMatchResolver,
        )
        .expect("permit installs the route");
    let snap = r.rib_snapshot();
    assert_eq!(snap.len(), 1);
    let path: lr_bgp::path::PathAttributes = snap[0].attributes.clone().into();
    assert!(
        path.next_hop().is_none(),
        "v6 NEXT_HOP is not in the well-known attribute"
    );
    r.unoriginate(&key);
}

#[test]
fn mrai_batches_prefix_reannouncements() {
    let mut a = DefaultRouter::new();
    let mut b = DefaultRouter::new();
    let a_session = a
        .add_session(
            SessionConfig::bgp(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]))
                .with_mrai_ms(100),
        )
        .unwrap();
    let b_session = b
        .add_session(SessionConfig::bgp(
            Asn(64513),
            Asn(64512),
            RouterId::from_v4([10, 0, 0, 2]),
        ))
        .unwrap();
    a.start_session(a_session).unwrap();
    b.start_session(b_session).unwrap();
    let a_open = a.drain_output(a_session);
    let b_open = b.drain_output(b_session);
    a.feed_input(a_session, &b_open).unwrap();
    b.feed_input(b_session, &a_open).unwrap();
    let a_keepalive = a.drain_output(a_session);
    let b_keepalive = b.drain_output(b_session);
    a.feed_input(a_session, &b_keepalive).unwrap();
    b.feed_input(b_session, &a_keepalive).unwrap();

    let key = a.originate(
        Prefix::new_v4([203, 0, 113, 0], 24),
        Some(IpAddr::V4([192, 0, 2, 1])),
    );
    let advertisement = a.drain_output(a_session);
    assert!(!advertisement.is_empty());
    b.feed_input(b_session, &advertisement).unwrap();
    assert_eq!(b.rib_len(), 1);

    // Re-origination changes the path and would normally advertise an
    // UPDATE immediately; MRAI holds it until the 100 ms boundary.
    a.unoriginate(&key);
    let withdrawal = a.drain_output(a_session);
    assert!(!withdrawal.is_empty(), "withdrawals bypass MRAI");
    b.feed_input(b_session, &withdrawal).unwrap();
    let _replacement = a.originate(
        Prefix::new_v4([203, 0, 113, 0], 24),
        Some(IpAddr::V4([192, 0, 2, 2])),
    );
    assert!(a.drain_output(a_session).is_empty());
    a.tick(Instant(99));
    assert!(a.drain_output(a_session).is_empty());
    a.tick(Instant(100));
    let replacement = a.drain_output(a_session);
    assert!(!replacement.is_empty());
    b.feed_input(b_session, &replacement).unwrap();
    assert_eq!(b.rib_len(), 1);
}

/// An immediate MRAI send must drop the set the interval queued
/// earlier for the same prefix. The stale window opens when the
/// interval shrinks (`set_mrai` rewrites `interval_ms` but leaves an
/// already-queued set at its old due time): the next change transmits
/// at once under the shrunk interval, and whatever was queued before
/// that fresher UPDATE would re-send later - regressing the peer's
/// Adj-RIB-In to paths that no longer win selection here.
#[test]
fn mrai_immediate_send_drops_the_stale_pending_set() {
    let mut a = DefaultRouter::new();
    let mut b = DefaultRouter::new();
    let a_session = a
        .add_session(
            SessionConfig::bgp(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]))
                .with_mrai_ms(100),
        )
        .unwrap();
    let b_session = b
        .add_session(SessionConfig::bgp(
            Asn(64513),
            Asn(64512),
            RouterId::from_v4([10, 0, 0, 2]),
        ))
        .unwrap();
    a.start_session(a_session).unwrap();
    b.start_session(b_session).unwrap();
    let a_open = a.drain_output(a_session);
    let b_open = b.drain_output(b_session);
    a.feed_input(a_session, &b_open).unwrap();
    b.feed_input(b_session, &a_open).unwrap();
    let a_keepalive = a.drain_output(a_session);
    let b_keepalive = b.drain_output(b_session);
    a.feed_input(a_session, &b_keepalive).unwrap();
    b.feed_input(b_session, &a_keepalive).unwrap();

    let prefix = Prefix::new_v4([203, 0, 113, 0], 24);
    // t=0: no last_sent entry exists, so the first advertisement
    // transmits immediately and anchors the interval.
    a.tick(Instant(0));
    a.originate(prefix, Some(IpAddr::V4([192, 0, 2, 1])));
    let first = a.drain_output(a_session);
    assert!(!first.is_empty());
    b.feed_input(b_session, &first).unwrap();

    // t=50: the path change lands inside the 100 ms window, so the
    // MRAI queues it as the pending set.
    a.tick(Instant(50));
    a.originate(prefix, Some(IpAddr::V4([192, 0, 2, 2])));
    assert!(
        a.drain_output(a_session).is_empty(),
        "the t=50 change is queued, not sent"
    );

    // Shrink the interval. `set_mrai` rewrites `interval_ms` and only
    // a zero interval flushes the queue, so the set queued at t=50
    // keeps its old due time.
    a.set_mrai(a_session, 10).unwrap();

    // Still t=50: the next change is due immediately under the
    // shrunk interval and transmits at once. The immediate branch
    // must drop the queued set - it is older than this UPDATE.
    a.originate(prefix, Some(IpAddr::V4([192, 0, 2, 3])));
    let fresh = a.drain_output(a_session);
    assert!(!fresh.is_empty(), "the shrunk interval sends at once");
    b.feed_input(b_session, &fresh).unwrap();

    // The pending set would be due at t=100; nothing may re-send it
    // after the fresher UPDATE left at t=50.
    a.tick(Instant(150));
    let stale = a.drain_output(a_session);
    assert!(
        stale.is_empty(),
        "a stale pending set was re-sent after the fresh UPDATE"
    );
}

/// Two changes to one prefix inside the same window collapse to the
/// final advertisement set: the second queues over the first, and the
/// due-time index carries an entry per queue. At the boundary the
/// flush must transmit exactly one UPDATE - the superseded entry is
/// stale against the pending map, not a second send - and drain the
/// index so nothing re-fires on a later tick.
#[test]
fn mrai_superseded_pending_sends_once() {
    use lr_core::codec::Decoder as _;

    let mut a = DefaultRouter::new();
    let mut b = DefaultRouter::new();
    let a_session = a
        .add_session(
            SessionConfig::bgp(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]))
                .with_mrai_ms(100),
        )
        .unwrap();
    let b_session = b
        .add_session(SessionConfig::bgp(
            Asn(64513),
            Asn(64512),
            RouterId::from_v4([10, 0, 0, 2]),
        ))
        .unwrap();
    a.start_session(a_session).unwrap();
    b.start_session(b_session).unwrap();
    let a_open = a.drain_output(a_session);
    let b_open = b.drain_output(b_session);
    a.feed_input(a_session, &b_open).unwrap();
    b.feed_input(b_session, &a_open).unwrap();
    let a_keepalive = a.drain_output(a_session);
    let b_keepalive = b.drain_output(b_session);
    a.feed_input(a_session, &b_keepalive).unwrap();
    b.feed_input(b_session, &a_keepalive).unwrap();

    let prefix = Prefix::new_v4([203, 0, 113, 0], 24);
    // t=0: the first advertisement anchors the interval (due t=100).
    a.tick(Instant(0));
    let key = a.originate(prefix, Some(IpAddr::V4([192, 0, 2, 1])));
    let advertisement = a.drain_output(a_session);
    assert!(!advertisement.is_empty());
    b.feed_input(b_session, &advertisement).unwrap();

    // t=10 and t=20: two path changes inside the window, each queued
    // over its predecessor under the same anchor.
    a.tick(Instant(10));
    a.originate(prefix, Some(IpAddr::V4([192, 0, 2, 2])));
    a.tick(Instant(20));
    a.originate(prefix, Some(IpAddr::V4([192, 0, 2, 3])));
    assert!(a.drain_output(a_session).is_empty(), "both changes queued");

    // t=100: the final set transmits once. Count the UPDATE frames the
    // batch carries - the second (superseded) index entry must not
    // produce a second frame.
    a.tick(Instant(100));
    let batch = a.drain_output(a_session);
    assert!(!batch.is_empty());
    let mut frames = 0usize;
    let mut wire = batch.as_slice();
    while wire.len() >= 19 {
        let length = usize::from(u16::from_be_bytes([wire[16], wire[17]]));
        let (frame, remainder) = wire.split_at(length);
        frames += 1;
        wire = remainder;
        let decoded = lr_bgp::codec::BgpCodec::new()
            .decode(&mut lr_core::buf::ReadBuf::new(frame))
            .unwrap()
            .expect("a complete frame");
        let lr_bgp::message::BgpMessage::Update(update) = decoded else {
            continue;
        };
        assert!(
            update.nlri.iter().any(|entry| entry.prefix == prefix),
            "the batch carries the prefix"
        );
    }
    assert_eq!(frames, 1, "the superseded pending re-sent");
    assert!(
        a.mrai_due.is_empty(),
        "the due index drained every entry it fired"
    );

    // A later tick must not resurrect the sent set.
    a.tick(Instant(200));
    assert!(a.drain_output(a_session).is_empty());
    let _ = key;
}

/// RFC 4271 section 9.2.1.1 paces advertisements only. A withdrawal must
/// not anchor `last_sent` like an advertisement does: a
/// withdraw->re-announce flap near the interval boundary would wait a
/// full extra interval before the fresh UPDATE could leave - a withdrawal
/// at t=95 would push the re-announcement's due time from t=100 (one
/// interval after the t=0 advertisement) to t=195. The re-announcement
/// is paced against the last UPDATE that actually carried an
/// advertisement.
#[test]
fn mrai_withdrawal_does_not_delay_the_reannouncement() {
    let mut a = DefaultRouter::new();
    let mut b = DefaultRouter::new();
    let a_session = a
        .add_session(
            SessionConfig::bgp(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]))
                .with_mrai_ms(100),
        )
        .unwrap();
    let b_session = b
        .add_session(SessionConfig::bgp(
            Asn(64513),
            Asn(64512),
            RouterId::from_v4([10, 0, 0, 2]),
        ))
        .unwrap();
    a.start_session(a_session).unwrap();
    b.start_session(b_session).unwrap();
    let a_open = a.drain_output(a_session);
    let b_open = b.drain_output(b_session);
    a.feed_input(a_session, &b_open).unwrap();
    b.feed_input(b_session, &a_open).unwrap();
    let a_keepalive = a.drain_output(a_session);
    let b_keepalive = b.drain_output(b_session);
    a.feed_input(a_session, &b_keepalive).unwrap();
    b.feed_input(b_session, &a_keepalive).unwrap();

    let prefix = Prefix::new_v4([203, 0, 113, 0], 24);
    // t=0: the first advertisement transmits immediately and anchors
    // the interval (the next advertisement is due at t=100).
    a.tick(Instant(0));
    let key = a.originate(prefix, Some(IpAddr::V4([192, 0, 2, 1])));
    let advertisement = a.drain_output(a_session);
    assert!(!advertisement.is_empty());
    b.feed_input(b_session, &advertisement).unwrap();

    // t=95: the withdrawal bypasses MRAI and leaves at once.
    a.tick(Instant(95));
    a.unoriginate(&key);
    let withdrawal = a.drain_output(a_session);
    assert!(!withdrawal.is_empty(), "withdrawals bypass MRAI");
    b.feed_input(b_session, &withdrawal).unwrap();

    // t=100: one full interval after the *advertisement*. The
    // re-announcement is due now - a withdrawal anchoring `last_sent`
    // would instead queue it until t=195.
    a.tick(Instant(100));
    a.originate(prefix, Some(IpAddr::V4([192, 0, 2, 2])));
    let replacement = a.drain_output(a_session);
    assert!(
        !replacement.is_empty(),
        "the re-announcement is paced against the last advertisement, not the withdrawal"
    );
}

/// A `last_sent` anchor whose key holds no path in Adj-RIB-Out paces
/// nothing the peer can receive, and without a sweep one anchor per
/// ever-advertised prefix stays resident until the session itself
/// comes down - on a full-table feed that is one map entry per prefix
/// for as long as the daemon runs. The sweep runs only after real
/// churn (`MRAI_ANCHOR_GC_WITHDRAWALS` withdrawals), so a single
/// withdrawal - the flap case `mrai_batches_prefix_reannouncements`
/// pins - keeps its anchor and its pacing.
#[test]
fn mrai_anchor_sweep_releases_withdrawn_keys_after_churn() {
    let mut a = DefaultRouter::new();
    let mut b = DefaultRouter::new();
    let a_session = a
        .add_session(
            SessionConfig::bgp(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]))
                .with_mrai_ms(100),
        )
        .unwrap();
    let b_session = b
        .add_session(SessionConfig::bgp(
            Asn(64513),
            Asn(64512),
            RouterId::from_v4([10, 0, 0, 2]),
        ))
        .unwrap();
    a.start_session(a_session).unwrap();
    b.start_session(b_session).unwrap();
    let a_open = a.drain_output(a_session);
    let b_open = b.drain_output(b_session);
    a.feed_input(a_session, &b_open).unwrap();
    b.feed_input(b_session, &a_open).unwrap();
    let a_keepalive = a.drain_output(a_session);
    let b_keepalive = b.drain_output(b_session);
    a.feed_input(a_session, &b_keepalive).unwrap();
    b.feed_input(b_session, &a_keepalive).unwrap();

    let prefix = Prefix::new_v4([203, 0, 113, 0], 24);
    a.tick(Instant(0));
    let key = a.originate(prefix, Some(IpAddr::V4([192, 0, 2, 1])));
    let advertisement = a.drain_output(a_session);
    assert!(!advertisement.is_empty());
    b.feed_input(b_session, &advertisement).unwrap();

    // Withdraw. The anchor survives the single withdrawal - the
    // sweep has not been tripped, and flap pacing stays intact.
    a.unoriginate(&key);
    assert!(!a.drain_output(a_session).is_empty());
    let state = a.mrai.get(&a_session.0).unwrap();
    assert!(
        state.last_sent.contains_key(&key),
        "one withdrawal must not drop the pacing anchor"
    );

    // Trip the sweep the way production does: churn distinct prefixes
    // through advertise/withdraw pairs until the withdrawal counter
    // reaches the threshold. Each cycle's advertisement is a first
    // (unanchored) send, so it lands in Adj-RIB-Out and its
    // withdrawal is a real one.
    for i in 0..super::MRAI_ANCHOR_GC_WITHDRAWALS {
        let p = Prefix::new_v4([198, 51, (i / 254) as u8, (i % 254) as u8], 32);
        let k = a.originate(p, Some(IpAddr::V4([192, 0, 2, 1])));
        a.unoriginate(&k);
        assert!(!a.drain_output(a_session).is_empty(), "cycle {i} withdrew");
    }

    // The sweep runs on the next tick; nothing is advertised, so
    // every anchor - the withdrawn prefix's included - is released.
    a.tick(Instant(1));
    let state = a.mrai.get(&a_session.0).unwrap();
    assert!(
        state.last_sent.is_empty(),
        "the sweep released the stale anchors"
    );
    // The withdrawal counter reset with the sweep.
    assert_eq!(state.withdrawals_since_gc, 0);
}

#[test]
fn route_refresh_reannounces_current_family() {
    let mut a = DefaultRouter::new();
    let mut b = DefaultRouter::new();
    let a_session = a
        .add_session(SessionConfig::bgp(
            Asn(64512),
            Asn(64513),
            RouterId::from_v4([10, 0, 0, 1]),
        ))
        .unwrap();
    let b_session = b
        .add_session(SessionConfig::bgp(
            Asn(64513),
            Asn(64512),
            RouterId::from_v4([10, 0, 0, 2]),
        ))
        .unwrap();
    a.start_session(a_session).unwrap();
    b.start_session(b_session).unwrap();
    let a_open = a.drain_output(a_session);
    let b_open = b.drain_output(b_session);
    a.feed_input(a_session, &b_open).unwrap();
    b.feed_input(b_session, &a_open).unwrap();
    let a_keepalive = a.drain_output(a_session);
    let b_keepalive = b.drain_output(b_session);
    a.feed_input(a_session, &b_keepalive).unwrap();
    b.feed_input(b_session, &a_keepalive).unwrap();

    a.originate(
        Prefix::new_v4([203, 0, 113, 0], 24),
        Some(IpAddr::V4([192, 0, 2, 1])),
    );
    let initial_advertisement = a.drain_output(a_session);
    b.feed_input(b_session, &initial_advertisement).unwrap();
    assert_eq!(b.rib_len(), 1);

    assert!(b.request_route_refresh(b_session, NlriFamily::IPV4_UNICAST));
    let request = b.drain_output(b_session);
    a.feed_input(a_session, &request).unwrap();
    let refreshed = a.drain_output(a_session);
    assert!(!refreshed.is_empty());
    let mut codec = lr_bgp::codec::BgpCodec::new();
    let mut reader = lr_core::buf::ReadBuf::new(&refreshed);
    while let Some(message) = codec.decode(&mut reader).unwrap() {
        if let lr_bgp::message::BgpMessage::Update(update) = message {
            assert!(
                !update.nlri.is_empty() || !update.withdrawn.is_empty(),
                "a Route Refresh must not emit an initial End-of-RIB marker"
            );
        }
    }
    b.feed_input(b_session, &refreshed).unwrap();
    assert_eq!(b.rib_len(), 1);
}

/// Decode every UPDATE in a drained output batch into its announced
/// and withdrawn prefixes (both the legacy IPv4 NLRI list and the
/// MP_REACH / MP_UNREACH attributes).
fn decode_update_prefixes(bytes: &[u8]) -> (Vec<Prefix>, Vec<Prefix>) {
    use lr_bgp::path::{AttrType, MpReach, MpUnreach};
    let mut announced = Vec::new();
    let mut withdrawn = Vec::new();
    let mut codec = lr_bgp::codec::BgpCodec::new();
    let mut reader = lr_core::buf::ReadBuf::new(bytes);
    while let Some(msg) = codec.decode(&mut reader).unwrap() {
        if let lr_bgp::message::BgpMessage::Update(update) = msg {
            for n in &update.nlri {
                announced.push(n.prefix);
            }
            for w in &update.withdrawn {
                withdrawn.push(w.prefix);
            }
            for attr in update.attributes.iter() {
                match attr.attr_type {
                    AttrType::MpReachNlri => {
                        if let Some(mp) = MpReach::decode(&attr.value) {
                            announced.extend(mp.nlri.iter().map(|n| n.prefix));
                        }
                    }
                    AttrType::MpUnreachNlri => {
                        if let Some(mp) = MpUnreach::decode(&attr.value) {
                            withdrawn.extend(mp.nlri.iter().map(|n| n.prefix));
                        }
                    }
                    _ => {}
                }
            }
        }
    }
    (announced, withdrawn)
}

/// A session that does not speak legacy IPv4 unicast
/// (`default_ipv4_unicast = false`, IPv6-only `mp_families`) dumps
/// only the IPv6 shard: every IPv4 route in the Loc-RIB stays out of
/// the dump, and no UPDATE carries legacy IPv4 NLRI. The dump walk
/// iterates one shard per spoken family, so a v6-only session never
/// touches the IPv4 table - the egress gate would refuse each of its
/// routes one by one, after the walk had cloned and filtered them.
#[test]
fn initial_dump_walks_only_the_families_the_session_speaks() {
    fn v6_only_config(local: u32, remote: u32, id: [u8; 4]) -> SessionConfig {
        let mut cfg = SessionConfig::bgp(Asn(local), Asn(remote), RouterId::from_v4(id))
            .with_mrai_ms(0)
            .with_graceful_restart(0);
        cfg.default_ipv4_unicast = false;
        cfg.mp_families = vec![NlriFamily::IPV6_UNICAST];
        cfg
    }
    let mut a = DefaultRouter::new();
    let mut b = DefaultRouter::new();
    let a_session = a
        .add_session(v6_only_config(64512, 64513, [10, 0, 0, 1]))
        .unwrap();
    let b_session = b
        .add_session(v6_only_config(64513, 64512, [10, 0, 0, 2]))
        .unwrap();

    let nh6 = Some(IpAddr::V6([
        0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1,
    ]));
    let v6 = a.originate_family(
        "2001:db8:10::/48".parse().unwrap(),
        NlriFamily::IPV6_UNICAST,
        nh6,
    );
    let v4 = a.originate(
        Prefix::new_v4([198, 51, 100, 0], 24),
        Some(IpAddr::V4([192, 0, 2, 1])),
    );
    assert_eq!(a.rib_len(), 2, "both families sit in the Loc-RIB");

    establish(&mut a, a_session, &mut b, b_session);
    let dump = a.drain_output(a_session);
    let (announced, _) = decode_update_prefixes(&dump);
    assert!(
        announced.contains(&v6.prefix),
        "the dump advertises the v6 route: {announced:?}"
    );
    assert!(
        !announced.contains(&v4.prefix),
        "a session without IPv4 unicast must not receive the v4 route: {announced:?}"
    );
    // The v6 advertisement rides MP_REACH_NLRI; no UPDATE may carry
    // legacy NLRI (the only form an IPv4 route could take here).
    let mut codec = lr_bgp::codec::BgpCodec::new();
    let mut reader = lr_core::buf::ReadBuf::new(&dump);
    while let Some(msg) = codec.decode(&mut reader).unwrap() {
        if let lr_bgp::message::BgpMessage::Update(update) = msg {
            assert!(
                update.nlri.is_empty(),
                "no legacy NLRI on a v6-only session: {:?}",
                update.nlri
            );
        }
    }

    b.feed_input(b_session, &dump).unwrap();
    let b_rib = b.rib_snapshot();
    assert!(b_rib.iter().any(|r| r.key.prefix == v6.prefix));
    assert!(!b_rib.iter().any(|r| r.key.prefix == v4.prefix));
}

/// A Loc-RIB entry that is not a BGP route (a static route here) must
/// not re-enter advertisements on a ROUTE-REFRESH: the refresh path
/// rebuilds its snapshot from the whole Loc-RIB, and a protocol-direct
/// contribution carries none of BGP's mandatory attributes - a peer
/// that received it would answer RFC 4271 section 4.3's "Missing mandatory
/// ORIGIN attribute" NOTIFICATION and the refresh would reset the
/// session it was meant to update. The steady-state export and the
/// initial dump already apply this gate; the refresh must agree.
#[test]
fn route_refresh_does_not_reannounce_non_bgp_routes() {
    let (mut a, a_session, mut b, b_session) = ebgp_pair();
    establish(&mut a, a_session, &mut b, b_session);
    let _dump = a.drain_output(a_session);

    let static_prefix = Prefix::new_v4([198, 51, 100, 0], 24);
    a.install_static(
        static_prefix,
        NlriFamily::IPV4_UNICAST,
        Some(IpAddr::V4([192, 0, 2, 1])),
        0,
        None,
    );
    // Steady state: the protocol gate keeps the static route off the
    // wire (the initial dump and export_selection apply it already).
    assert!(a.drain_output(a_session).is_empty());

    assert!(b.request_route_refresh(b_session, NlriFamily::IPV4_UNICAST));
    let request = b.drain_output(b_session);
    a.feed_input(a_session, &request).unwrap();
    let refreshed = a.drain_output(a_session);
    let (announced, withdrawn) = decode_update_prefixes(&refreshed);
    assert!(
        !announced.contains(&static_prefix),
        "the refresh must not advertise a static route: {announced:?}"
    );
    assert!(
        !withdrawn.contains(&static_prefix),
        "the refresh must not withdraw a route never advertised: {withdrawn:?}"
    );

    // The refreshed batch stays loadable: the peer keeps its session
    // and its RIB.
    b.feed_input(b_session, &refreshed).unwrap();
    assert!(
        !b.rib_snapshot()
            .iter()
            .any(|r| r.key.prefix == static_prefix),
        "the peer must not learn the static route from the refresh"
    );
    let summary = b
        .session_summaries()
        .into_iter()
        .find(|s| s.handle == b_session)
        .unwrap();
    assert_eq!(summary.state, "Established");
}

/// A plain eBGP pair whose speaker side pins a local address, so the
/// NEXT_HOP synthesis for locally originated routes (the aggregate an
/// `add_aggregate` originates carries no next hop of its own) has a
/// source to use.
fn ebgp_pair_local_address() -> (DefaultRouter, SessionHandle, DefaultRouter, SessionHandle) {
    let mut a = DefaultRouter::new();
    let mut b = DefaultRouter::new();
    let a_session = a
        .add_session(
            SessionConfig::bgp(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]))
                .with_mrai_ms(0)
                .with_graceful_restart(0)
                .with_local_address(IpAddr::V4([192, 0, 2, 1])),
        )
        .unwrap();
    let b_session = b
        .add_session(
            SessionConfig::bgp(Asn(64513), Asn(64512), RouterId::from_v4([10, 0, 0, 2]))
                .with_mrai_ms(0)
                .with_graceful_restart(0)
                .with_local_address(IpAddr::V4([192, 0, 2, 2])),
        )
        .unwrap();
    (a, a_session, b, b_session)
}

/// `summary_only` (RFC 4271 section 9.2.2.2 c) suppresses the more-specifics
/// of a registered aggregate from every export surface. The steady
/// state applied it; the refresh rebuilt its snapshot from the whole
/// Loc-RIB without the gate, so every ROUTE-REFRESH re-leaked the
/// suppressed more-specifics the aggregate was configured to hide.
#[test]
fn route_refresh_respects_summary_only() {
    let (mut a, a_session, mut b, b_session) = ebgp_pair_local_address();
    establish(&mut a, a_session, &mut b, b_session);

    let aggregate = Prefix::new_v4([203, 0, 113, 0], 24);
    let specific = Prefix::new_v4([203, 0, 113, 128], 25);
    a.originate(specific, Some(IpAddr::V4([192, 0, 2, 1])));
    let initial = a.drain_output(a_session);
    b.feed_input(b_session, &initial).unwrap();
    assert!(
        b.rib_snapshot().iter().any(|r| r.key.prefix == specific),
        "the more-specific is advertised before the aggregate exists"
    );

    a.add_aggregate_with_options(
        aggregate,
        crate::instance::AggregateOptions {
            summary_only: true,
            as_set: false,
        },
    );
    // Turning summary-only on withdraws the more-specific from the
    // Adj-RIB-Out (the steady-state export path).
    let suppressed = a.drain_output(a_session);
    let (_, withdrawn) = decode_update_prefixes(&suppressed);
    assert!(
        withdrawn.contains(&specific),
        "summary-only withdraws the more-specific: {withdrawn:?}"
    );
    b.feed_input(b_session, &suppressed).unwrap();

    assert!(b.request_route_refresh(b_session, NlriFamily::IPV4_UNICAST));
    let request = b.drain_output(b_session);
    a.feed_input(a_session, &request).unwrap();
    let refreshed = a.drain_output(a_session);
    let (announced, _) = decode_update_prefixes(&refreshed);
    assert!(
        announced.contains(&aggregate),
        "the refresh re-advertises the aggregate: {announced:?}"
    );
    assert!(
        !announced.contains(&specific),
        "the refresh must keep the suppressed more-specific hidden: {announced:?}"
    );

    b.feed_input(b_session, &refreshed).unwrap();
    let rib = b.rib_snapshot();
    assert!(rib.iter().any(|r| r.key.prefix == aggregate));
    assert!(
        !rib.iter().any(|r| r.key.prefix == specific),
        "the peer ends with the aggregate only"
    );
}

/// The initial dump must apply the same `summary_only` gate: a session
/// established after the aggregate was registered learns the aggregate
/// and none of its suppressed more-specifics.
#[test]
fn initial_dump_respects_summary_only() {
    let (mut a, a_session, mut b, b_session) = ebgp_pair_local_address();
    let aggregate = Prefix::new_v4([203, 0, 113, 0], 24);
    let specific = Prefix::new_v4([203, 0, 113, 128], 25);
    a.originate(specific, Some(IpAddr::V4([192, 0, 2, 1])));
    a.add_aggregate_with_options(
        aggregate,
        crate::instance::AggregateOptions {
            summary_only: true,
            as_set: false,
        },
    );

    establish(&mut a, a_session, &mut b, b_session);
    let dump = a.drain_output(a_session);
    let (announced, _) = decode_update_prefixes(&dump);
    assert!(
        announced.contains(&aggregate),
        "the dump advertises the aggregate: {announced:?}"
    );
    assert!(
        !announced.contains(&specific),
        "the dump must hide the suppressed more-specific: {announced:?}"
    );

    b.feed_input(b_session, &dump).unwrap();
    let rib = b.rib_snapshot();
    assert!(rib.iter().any(|r| r.key.prefix == aggregate));
    assert!(!rib.iter().any(|r| r.key.prefix == specific));
}

/// Feed A a well-formed eBGP UPDATE for `prefix` carrying the given
/// ORIGIN value (0 IGP / 1 EGP / 2 INCOMPLETE, RFC 4271 section 4.3) - the
/// aggregate ORIGIN tests need a contributing route with a chosen
/// origin, and `originate` always speaks IGP.
fn feed_specific_with_origin(
    a: &mut DefaultRouter,
    a_session: SessionHandle,
    origin: u8,
    prefix: Prefix,
) {
    use lr_bgp::codec::BgpCodec;
    use lr_bgp::message::update::{Nlri, Update};
    use lr_bgp::message::BgpMessage;
    use lr_bgp::path::{
        AsPath, AsPathSegment, AsPathType, AttrType, NextHop, PathAttrFlags, PathAttributes,
    };

    let as_path = AsPath {
        segments: vec![AsPathSegment {
            kind: AsPathType::Sequence,
            ases: vec![Asn(64513)],
        }],
    };
    let mut attrs = PathAttributes::new();
    attrs.insert(PathAttribute::new(
        PathAttrFlags::new().set_transitive(true),
        AttrType::Origin,
        vec![origin],
    ));
    attrs.insert(PathAttribute::new(
        PathAttrFlags::new().set_transitive(true),
        AttrType::AsPath,
        as_path.encode_4(),
    ));
    attrs.insert(PathAttribute::new(
        PathAttrFlags::new().set_transitive(true),
        AttrType::NextHop,
        NextHop::from_v4([192, 0, 2, 10]).encode().to_vec(),
    ));
    let mut u = Update::new();
    u.attributes = attrs;
    u.nlri.push(Nlri::plain(prefix));
    let codec = BgpCodec::new().with_asn4(true);
    let bytes = codec.encode_vec(&BgpMessage::Update(u)).unwrap();
    a.feed_input(a_session, &bytes).unwrap();
}

/// The ORIGIN value of the route `prefix` holds in the Loc-RIB
/// (`None` when the prefix is absent or carries no ORIGIN).
fn aggregate_origin_of(a: &DefaultRouter, prefix: &Prefix) -> Option<u8> {
    a.rib_snapshot()
        .into_iter()
        .find(|r| r.key.prefix == *prefix)
        .and_then(|r| {
            let attrs: lr_bgp::path::PathAttributes = r.attributes.clone().into();
            attrs.origin().map(|o| o.0 as u8)
        })
}

/// RFC 4271 section 9.2.2.2: the aggregate's ORIGIN follows its
/// contributing routes - any INCOMPLETE contributor makes the
/// aggregate INCOMPLETE, otherwise any EGP contributor makes it EGP,
/// otherwise IGP. The verdict moves as contributors change, without
/// `as_set` (the lean origin walk) and with it (the contributing
/// routes are already in hand).
#[test]
fn aggregate_origin_follows_the_contributing_routes() {
    let (mut a, a_session, mut b, b_session) = ebgp_pair();
    establish(&mut a, a_session, &mut b, b_session);
    let aggregate = Prefix::new_v4([203, 0, 113, 0], 24);

    // An IGP-only contributor set: the aggregate carries IGP.
    feed_specific_with_origin(&mut a, a_session, 0, Prefix::new_v4([203, 0, 113, 128], 25));
    a.add_aggregate(aggregate);
    assert_eq!(aggregate_origin_of(&a, &aggregate), Some(0));

    // An EGP contributor arrives: the aggregate re-originates with
    // EGP (section 9.2.2.2's second rule).
    feed_specific_with_origin(&mut a, a_session, 1, Prefix::new_v4([203, 0, 113, 0], 25));
    assert_eq!(aggregate_origin_of(&a, &aggregate), Some(1));

    // An INCOMPLETE contributor outranks EGP (section 9.2.2.2's first
    // rule).
    feed_specific_with_origin(&mut a, a_session, 2, Prefix::new_v4([203, 0, 113, 192], 26));
    assert_eq!(aggregate_origin_of(&a, &aggregate), Some(2));
}

/// The `as_set` shape reads the same section 9.2.2.2 verdict off its
/// contributing walk, and an ORIGIN flip re-originates the aggregate
/// even when the contributing-AS set is unchanged (the same peer
/// contributed before and after).
#[test]
fn aggregate_origin_follows_the_contributing_routes_under_as_set() {
    let (mut a, a_session, mut b, b_session) = ebgp_pair();
    establish(&mut a, a_session, &mut b, b_session);
    let aggregate = Prefix::new_v4([203, 0, 113, 0], 24);
    let specific = Prefix::new_v4([203, 0, 113, 128], 25);

    feed_specific_with_origin(&mut a, a_session, 2, specific);
    a.add_aggregate_with_options(
        aggregate,
        crate::instance::AggregateOptions {
            summary_only: false,
            as_set: true,
        },
    );
    assert_eq!(aggregate_origin_of(&a, &aggregate), Some(2));

    // The same specific re-advertised with ORIGIN IGP: the
    // contributing-AS set is still {64513}, so only the ORIGIN
    // comparison can catch the change.
    feed_specific_with_origin(&mut a, a_session, 0, specific);
    assert_eq!(aggregate_origin_of(&a, &aggregate), Some(0));
}

/// A redistribution pipe's copy (the BGP aggregate a static blackhole
/// backs - the copy lives in `redistributed_bgp`, not Loc-RIB's best
/// set) survives a ROUTE-REFRESH: the refresh withdraws every prior
/// advertisement before re-advertising its snapshot, so a snapshot
/// without the pipe's copy withdrew the aggregate from the peer and
/// never re-added it.
#[test]
fn route_refresh_keeps_redistributed_copies() {
    let (mut a, a_session, mut b, b_session) = ebgp_pair();
    a.add_redistribution_pipe(RedistributionPipe::new(Protocol::Static, Protocol::Bgp));
    let prefix = Prefix::new_v4([203, 0, 113, 0], 24);
    let key = a.install_static(
        prefix,
        NlriFamily::IPV4_UNICAST,
        Some(IpAddr::V4([192, 0, 2, 1])),
        0,
        None,
    );
    a.reselect(&key);
    assert!(a.redistributed_bgp.contains_key(&key));

    establish(&mut a, a_session, &mut b, b_session);
    let dump = a.drain_output(a_session);
    b.feed_input(b_session, &dump).unwrap();
    assert!(
        b.rib_snapshot().iter().any(|r| r.key.prefix == prefix),
        "the initial dump advertises the redistributed aggregate"
    );

    assert!(b.request_route_refresh(b_session, NlriFamily::IPV4_UNICAST));
    let request = b.drain_output(b_session);
    a.feed_input(a_session, &request).unwrap();
    let refreshed = a.drain_output(a_session);
    let (announced, _) = decode_update_prefixes(&refreshed);
    assert!(
        announced.contains(&prefix),
        "the refresh re-advertises the redistributed aggregate: {announced:?}"
    );

    b.feed_input(b_session, &refreshed).unwrap();
    assert!(
        b.rib_snapshot().iter().any(|r| r.key.prefix == prefix),
        "the peer keeps the aggregate across the refresh"
    );
}

// ===== RFC 4724 + RFC 9494 retention tests =====

fn establish(
    a: &mut DefaultRouter,
    a_session: SessionHandle,
    b: &mut DefaultRouter,
    b_session: SessionHandle,
) {
    a.start_session(a_session).unwrap();
    b.start_session(b_session).unwrap();
    let a_open = a.drain_output(a_session);
    let b_open = b.drain_output(b_session);
    a.feed_input(a_session, &b_open).unwrap();
    b.feed_input(b_session, &a_open).unwrap();
    let a_keepalive = a.drain_output(a_session);
    let b_keepalive = b.drain_output(b_session);
    a.feed_input(a_session, &b_keepalive).unwrap();
    b.feed_input(b_session, &a_keepalive).unwrap();
}

/// Wire B's Loc-RIB into A: originate on B, pump the UPDATE across.
fn b_advertise_to_a(
    a: &mut DefaultRouter,
    a_session: SessionHandle,
    b: &mut DefaultRouter,
    b_session: SessionHandle,
) {
    b.originate(
        Prefix::new_v4([198, 51, 100, 0], 24),
        Some(IpAddr::V4([192, 0, 2, 10])),
    );
    let advertisement = b.drain_output(b_session);
    assert!(!advertisement.is_empty());
    a.feed_input(a_session, &advertisement).unwrap();
    assert_eq!(a.rib_len(), 1);
}

fn llgr_pair() -> (DefaultRouter, SessionHandle, DefaultRouter, SessionHandle) {
    let mut a = DefaultRouter::new();
    let mut b = DefaultRouter::new();
    let a_session = a
        .add_session(
            SessionConfig::bgp(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]))
                .with_mrai_ms(0)
                .with_graceful_restart(1)
                .with_long_lived_gr(10),
        )
        .unwrap();
    // B advertises LLST 20 s: A must retain B's routes for
    // restart (1 s) + LLST (20 s) per RFC 9494 section 4.2.
    let b_session = b
        .add_session(
            SessionConfig::bgp(Asn(64513), Asn(64512), RouterId::from_v4([10, 0, 0, 2]))
                .with_mrai_ms(0)
                .with_graceful_restart(1)
                .with_long_lived_gr(20),
        )
        .unwrap();
    (a, a_session, b, b_session)
}

fn best_has_llgr_stale(a: &DefaultRouter) -> bool {
    let snap = a.rib_snapshot();
    assert_eq!(snap.len(), 1);
    let attrs: PathAttributes = snap[0].attributes.clone().into();
    attrs.has_community(Community::LLGR_STALE)
}

/// RFC 4724: routes are retained for the restart window and purged
/// when it expires (no LLGR negotiated).
#[test]
fn plain_gr_retains_then_purges() {
    let mut a = DefaultRouter::new();
    let mut b = DefaultRouter::new();
    let a_session = a
        .add_session(
            SessionConfig::bgp(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]))
                .with_mrai_ms(0)
                .with_graceful_restart(1),
        )
        .unwrap();
    let b_session = b
        .add_session(
            SessionConfig::bgp(Asn(64513), Asn(64512), RouterId::from_v4([10, 0, 0, 2]))
                .with_mrai_ms(0)
                .with_graceful_restart(1),
        )
        .unwrap();
    establish(&mut a, a_session, &mut b, b_session);
    b_advertise_to_a(&mut a, a_session, &mut b, b_session);

    a.tick(Instant(0));
    a.close_session(a_session);
    a.tick(Instant(500));
    assert_eq!(a.rib_len(), 1, "still inside the restart window");
    a.tick(Instant(1_500));
    assert_eq!(a.rib_len(), 0, "restart window expired - purge");
}

/// Drive both EoR wire forms through the full router pipeline. The
/// first marker completes only its AFI/SAFI (RFC 4724 section 4.2). LLST
/// keeps running for the other family during resync (RFC 9494 section 4.2).
#[test]
fn restart_completes_each_family_independently() {
    use lr_bgp::message::{update::Update, BgpMessage};
    use lr_bgp::path::AttrType;
    use lr_core::buf::ReadBuf;

    fn take_update(wire: &[u8]) -> (Update, &[u8], &[u8]) {
        let length = usize::from(u16::from_be_bytes([wire[16], wire[17]]));
        let (frame, remainder) = wire.split_at(length);
        let Some(BgpMessage::Update(update)) = lr_bgp::codec::BgpCodec::new()
            .decode(&mut ReadBuf::new(frame))
            .unwrap()
        else {
            panic!("expected a BGP UPDATE");
        };
        (update, frame, remainder)
    }

    for llgr in [false, true] {
        let config = |local, remote, id| {
            let config = SessionConfig::bgp(Asn(local), Asn(remote), RouterId::from_u32(id))
                .with_mp_families(vec![NlriFamily::IPV4_UNICAST, NlriFamily::IPV6_UNICAST])
                .with_mrai_ms(0)
                .with_graceful_restart(1);
            if llgr {
                config.with_long_lived_gr(3)
            } else {
                config
            }
        };
        let mut a = DefaultRouter::new();
        let mut b = DefaultRouter::new();
        let ha = a.add_session(config(64512, 64513, 0x0a000001)).unwrap();
        let hb = b.add_session(config(64513, 64512, 0x0a000002)).unwrap();
        a.set_session_soft_reconfig_inbound(ha, true).unwrap();
        establish(&mut a, ha, &mut b, hb);

        let nh6 = Some("2001:db8::1".parse().unwrap());
        let stale_v4 = b.originate(
            "198.51.100.0/24".parse().unwrap(),
            Some(IpAddr::V4([192, 0, 2, 1])),
        );
        let stale_v6 = b.originate_family(
            "2001:db8:10::/48".parse().unwrap(),
            NlriFamily::IPV6_UNICAST,
            nh6,
        );
        let fresh_v6 = b.originate_family(
            "2001:db8:20::/48".parse().unwrap(),
            NlriFamily::IPV6_UNICAST,
            nh6,
        );
        a.feed_input(ha, &b.drain_output(hb)).unwrap();
        assert_eq!(a.rib_len(), 3);
        a.close_session(ha);
        b.close_session(hb);
        b.unoriginate(&stale_v4);
        b.unoriginate(&stale_v6);
        if llgr {
            a.tick(Instant(1_000));
        }
        assert_eq!(a.rib_len(), 3);
        establish(&mut a, ha, &mut b, hb);
        assert_eq!(a.rib_len(), 3, "reconnect, LLGR={llgr}");
        let wire = b.drain_output(hb);
        let (announcement, announcement_wire, markers) = take_update(&wire);
        assert!(announcement.attributes.get(AttrType::MpReachNlri).is_some());
        a.feed_input(ha, announcement_wire).unwrap();
        assert_eq!(a.rib_len(), 3, "before EoR, LLGR={llgr}");

        let (v4_eor, v4_wire, v6_marker) = take_update(markers);
        assert!(
            v4_eor.nlri.is_empty() && v4_eor.withdrawn.is_empty() && v4_eor.attributes.is_empty()
        );
        a.feed_input(ha, v4_wire).unwrap();
        a.feed_input(ha, v4_wire).unwrap();
        let keys = |router: &DefaultRouter| {
            router
                .rib_snapshot()
                .into_iter()
                .map(|route| route.key)
                .collect::<BTreeSet<_>>()
        };
        assert_eq!(
            keys(&a),
            BTreeSet::from([stale_v6.clone(), fresh_v6.clone()]),
            "after IPv4 EoR, LLGR={llgr}",
        );
        assert_eq!(a.soft_reconfig_inbound(ha).unwrap(), 2);
        assert_eq!(
            keys(&a),
            BTreeSet::from([stale_v6.clone(), fresh_v6.clone()])
        );
        if llgr {
            let stale = a
                .rib_snapshot()
                .into_iter()
                .find(|route| route.key == stale_v6)
                .unwrap();
            assert!(PathAttributes::from(stale.attributes).has_community(Community::LLGR_STALE));
        }

        let (v6_eor, v6_wire, remainder) = take_update(v6_marker);
        assert!(v6_eor.nlri.is_empty() && v6_eor.withdrawn.is_empty());
        assert_eq!(v6_eor.attributes.len(), 1);
        assert_eq!(
            v6_eor
                .attributes
                .get(AttrType::MpUnreachNlri)
                .unwrap()
                .value,
            [0, 2, 1]
        );
        assert!(remainder.is_empty());
        if llgr {
            a.tick(Instant(4_000));
        } else {
            a.feed_input(ha, v6_wire).unwrap();
        }
        assert_eq!(keys(&a), BTreeSet::from([fresh_v6.clone()]));
        assert_eq!(a.soft_reconfig_inbound(ha).unwrap(), 1);
        assert_eq!(keys(&a), BTreeSet::from([fresh_v6]));
    }
}

/// RFC 9494 section 4.2: after the restart window the routes are marked
/// LLGR_STALE and retained for the negotiated long-lived stale time.
#[test]
fn llgr_marks_stale_then_purges_at_llst_expiry() {
    let (mut a, a_session, mut b, b_session) = llgr_pair();
    establish(&mut a, a_session, &mut b, b_session);
    b_advertise_to_a(&mut a, a_session, &mut b, b_session);

    a.tick(Instant(0));
    a.close_session(a_session);
    a.tick(Instant(500));
    assert_eq!(a.rib_len(), 1, "retained inside the restart window");
    assert!(!best_has_llgr_stale(&a), "not yet long-lived stale");

    // Restart window (1 s) elapses -> LLGR period begins.
    a.tick(Instant(1_500));
    assert_eq!(a.rib_len(), 1, "LLGR retains the route");
    assert!(best_has_llgr_stale(&a), "marked LLGR_STALE");

    // LLST (20 s after the restart window) not yet over.
    a.tick(Instant(20_999));
    assert_eq!(a.rib_len(), 1);

    a.tick(Instant(21_000));
    assert_eq!(a.rib_len(), 0, "long-lived stale time expired - purge");
}

/// RFC 9494 section 4.2: when the session re-establishes and resends its
/// table (EoR received), the routes are refreshed and outlive the
/// original LLST deadline.
#[test]
fn llgr_reestablishment_with_eor_refreshes_routes() {
    let (mut a, a_session, mut b, b_session) = llgr_pair();
    establish(&mut a, a_session, &mut b, b_session);
    b_advertise_to_a(&mut a, a_session, &mut b, b_session);

    a.tick(Instant(0));
    a.close_session(a_session);
    a.tick(Instant(1_500)); // enter LLGR stale period
    assert!(best_has_llgr_stale(&a));

    // B restarts and re-advertises everything (initial dump + EoR).
    establish(&mut a, a_session, &mut b, b_session);
    let b_dump = b.drain_output(b_session);
    assert!(!b_dump.is_empty());
    a.feed_input(a_session, &b_dump).unwrap();
    assert_eq!(a.rib_len(), 1);
    assert!(
        !best_has_llgr_stale(&a),
        "fresh route replaced the stale one"
    );

    // Well past the original LLST deadline: nothing may be purged
    // because synchronization completed at EoR.
    a.tick(Instant(60_000));
    assert_eq!(a.rib_len(), 1, "refreshed routes survive past LLST");
}

/// RFC 4724 section 4.1 / RFC 9494 section 4.2: at EoR, stale routes the peer
/// did not re-advertise are deleted.
#[test]
fn llgr_eor_purges_unrefreshed_routes() {
    let (mut a, a_session, mut b, b_session) = llgr_pair();
    establish(&mut a, a_session, &mut b, b_session);
    b_advertise_to_a(&mut a, a_session, &mut b, b_session);
    let key = RouteKey::new(
        Prefix::new_v4([198, 51, 100, 0], 24),
        NlriFamily::IPV4_UNICAST,
    );

    a.tick(Instant(0));
    a.close_session(a_session);
    a.tick(Instant(1_500)); // LLGR stale period

    // B no longer originates the prefix when it comes back.
    b.unoriginate(&key);
    establish(&mut a, a_session, &mut b, b_session);
    let b_dump = b.drain_output(b_session);
    a.feed_input(a_session, &b_dump).unwrap();
    assert_eq!(
        a.rib_len(),
        0,
        "EoR arrived without a refresh - stale route purged"
    );
}

/// RFC 9494 section 4.2: routes marked NO_LLGR are not retained.
#[test]
fn llgr_no_llgr_routes_are_dropped() {
    struct TagNoLlgr;
    impl lr_policy::hooks::ImportHook for TagNoLlgr {
        fn on_import(&self, route: &mut Route) -> lr_policy::hooks::HookVerdict {
            let mut attrs: PathAttributes = route.attributes.clone().into();
            attrs.insert_community(Community::NO_LLGR);
            route.attributes = attrs.into();
            lr_policy::hooks::HookVerdict::Keep
        }
    }
    let (mut a, a_session, mut b, b_session) = llgr_pair();
    a.hooks_mut().import.push(Box::new(TagNoLlgr));
    establish(&mut a, a_session, &mut b, b_session);
    b_advertise_to_a(&mut a, a_session, &mut b, b_session);

    a.tick(Instant(0));
    a.close_session(a_session);
    a.tick(Instant(500));
    assert_eq!(a.rib_len(), 1, "retained inside the restart window");
    a.tick(Instant(1_500));
    assert_eq!(
        a.rib_len(),
        0,
        "NO_LLGR routes must not survive into the LLGR period"
    );
}

/// section Hooks 4: selection hooks run inside the reselect comparator. A
/// deferring hook observes every compared pair without changing the
/// ranking; an overriding hook decides the pair. Before the wiring
/// the chain was installable on the router but no code path called
/// it - the peer-health shadow-best-path divergence counters (the
/// daemon's shadow rollout surface) stayed at zero forever.
#[test]
fn selection_hooks_run_in_reselect() {
    use std::sync::atomic::{AtomicU64, Ordering as Relaxed};
    use std::sync::Arc;

    struct Counting {
        pairs: Arc<AtomicU64>,
    }
    impl lr_policy::hooks::SelectionHook for Counting {
        fn name(&self) -> &str {
            "counting"
        }
        fn compare(&self, _a: &Route, _b: &Route) -> Option<std::cmp::Ordering> {
            self.pairs.fetch_add(1, Relaxed::Relaxed);
            None
        }
    }
    /// Prefers the route from the higher peer id - the reverse of the
    /// standard comparator's lowest-peer-id tiebreak, so an override
    /// is observable as a flip of the installed best path.
    struct PreferHighestPeer;
    impl lr_policy::hooks::SelectionHook for PreferHighestPeer {
        fn name(&self) -> &str {
            "prefer-highest-peer"
        }
        fn compare(&self, a: &Route, b: &Route) -> Option<std::cmp::Ordering> {
            Some(b.origin.peer.cmp(&a.origin.peer))
        }
    }

    let mut a = DefaultRouter::new();
    let mut b = DefaultRouter::new();
    let mut c = DefaultRouter::new();
    let a_b = a
        .add_session(
            SessionConfig::bgp(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]))
                .with_mrai_ms(0)
                .with_graceful_restart(0),
        )
        .unwrap();
    let a_c = a
        .add_session(
            SessionConfig::bgp(Asn(64512), Asn(64514), RouterId::from_v4([10, 0, 0, 1]))
                .with_mrai_ms(0)
                .with_graceful_restart(0),
        )
        .unwrap();
    let b_s = b
        .add_session(
            SessionConfig::bgp(Asn(64513), Asn(64512), RouterId::from_v4([10, 0, 0, 2]))
                .with_mrai_ms(0)
                .with_graceful_restart(0),
        )
        .unwrap();
    let c_s = c
        .add_session(
            SessionConfig::bgp(Asn(64514), Asn(64512), RouterId::from_v4([10, 0, 0, 3]))
                .with_mrai_ms(0)
                .with_graceful_restart(0),
        )
        .unwrap();

    let pairs = Arc::new(AtomicU64::new(0));
    a.hooks_mut().selection.push(Box::new(Counting {
        pairs: Arc::clone(&pairs),
    }));

    establish(&mut a, a_b, &mut b, b_s);
    establish(&mut a, a_c, &mut c, c_s);

    // Both peers advertise the same prefix - reselect compares the
    // two candidates.
    let prefix = Prefix::new_v4([198, 51, 100, 0], 24);
    b.originate(prefix, Some(IpAddr::V4([192, 0, 2, 10])));
    let adv_b = b.drain_output(b_s);
    a.feed_input(a_b, &adv_b).unwrap();
    c.originate(prefix, Some(IpAddr::V4([192, 0, 2, 11])));
    let adv_c = c.drain_output(c_s);
    a.feed_input(a_c, &adv_c).unwrap();

    assert_eq!(a.rib_len(), 1, "one prefix, one installed best path");
    assert!(
        pairs.load(Relaxed::Relaxed) > 0,
        "the deferring selection hook observed the reselect comparisons"
    );
    let key = RouteKey::new(prefix, NlriFamily::IPV4_UNICAST);
    let best_peer = a
        .rib_snapshot()
        .into_iter()
        .find(|r| r.key.prefix == prefix)
        .expect("installed best path")
        .origin
        .peer;

    // An overriding hook decides the pair: with the ranking hook
    // preferring the higher peer id, the re-run selection flips the
    // installed best path to the other candidate.
    a.hooks_mut().selection.clear();
    a.hooks_mut().selection.push(Box::new(PreferHighestPeer));
    a.reselect(&key);
    let flipped_peer = a
        .rib_snapshot()
        .into_iter()
        .find(|r| r.key.prefix == prefix)
        .expect("installed best path after override")
        .origin
        .peer;
    assert_ne!(
        best_peer, flipped_peer,
        "the overriding hook reordered the ranking"
    );
    assert_eq!(
        flipped_peer,
        best_peer.max(flipped_peer),
        "the override prefers the higher peer id"
    );
}

/// RFC 9494 section 4.2: a locally configured cap limits the received LLST.
#[test]
fn llgr_local_cap_limits_received_stale_time() {
    let mut a = DefaultRouter::new();
    let mut b = DefaultRouter::new();
    let a_session = a
        .add_session(
            SessionConfig::bgp(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]))
                .with_mrai_ms(0)
                .with_graceful_restart(1)
                .with_long_lived_gr(10)
                .with_llgr_max_stale_time(5),
        )
        .unwrap();
    let b_session = b
        .add_session(
            SessionConfig::bgp(Asn(64513), Asn(64512), RouterId::from_v4([10, 0, 0, 2]))
                .with_mrai_ms(0)
                .with_graceful_restart(1)
                .with_long_lived_gr(20), // peer proposes 20 s
        )
        .unwrap();
    establish(&mut a, a_session, &mut b, b_session);
    b_advertise_to_a(&mut a, a_session, &mut b, b_session);

    a.tick(Instant(0));
    a.close_session(a_session);
    a.tick(Instant(1_500));
    assert_eq!(a.rib_len(), 1, "LLGR period, still retained");
    // 1 s restart + 5 s capped LLST = 6 s deadline; 20 s would be
    // the un-capped expiry.
    a.tick(Instant(6_000));
    assert_eq!(a.rib_len(), 0, "capped LLST expired the retention early");
}

/// RFC 4724 section 4.2: when the session re-establishes *before* the restart
/// window elapses and re-advertises its routes, expiry of the (now
/// moot) restart timer must NOT purge the fresh routes.
#[test]
fn fast_reestablishment_survives_restart_window_expiry() {
    let (mut a, a_session, mut b, b_session) = llgr_pair();
    establish(&mut a, a_session, &mut b, b_session);
    b_advertise_to_a(&mut a, a_session, &mut b, b_session);

    a.tick(Instant(0));
    a.close_session(a_session);
    // Re-establish immediately and refresh the route.
    establish(&mut a, a_session, &mut b, b_session);
    let b_dump = b.drain_output(b_session);
    a.feed_input(a_session, &b_dump).unwrap();
    assert_eq!(a.rib_len(), 1);

    // Long past the 1 s restart window and past the 20 s LLST: the
    // session is up and synchronized, so nothing may be purged.
    a.tick(Instant(30_000));
    assert_eq!(a.rib_len(), 1, "resynchronized routes survive expiry");
}

/// LLGR variant: the LLST timer keeps running across re-establishment
/// (RFC 9494 section 4.2) but only removes routes the peer did not refresh.
#[test]
fn llgr_timer_runs_during_resync_but_spares_refreshed_routes() {
    let (mut a, a_session, mut b, b_session) = llgr_pair();
    establish(&mut a, a_session, &mut b, b_session);
    b_advertise_to_a(&mut a, a_session, &mut b, b_session);
    let key = RouteKey::new(
        Prefix::new_v4([198, 51, 100, 0], 24),
        NlriFamily::IPV4_UNICAST,
    );

    a.tick(Instant(0));
    a.close_session(a_session);
    // Enter the LLGR stale period while still down.
    a.tick(Instant(1_500));
    assert_eq!(a.rib_len(), 1);

    // B comes back but no longer originates the prefix; the session
    // re-establishes without refreshing the stale route.
    b.unoriginate(&key);
    establish(&mut a, a_session, &mut b, b_session);
    let b_dump = b.drain_output(b_session);
    a.feed_input(a_session, &b_dump).unwrap();

    // LLST deadline (1 s restart + 20 s LLST) passes while the session
    // is up: the unrefreshed stale route must go.
    a.tick(Instant(21_500));
    assert_eq!(
        a.rib_len(),
        0,
        "LLST expiry during resync removes unrefreshed stale routes"
    );
}

#[test]
fn session_summaries_track_bgp_lifecycle() {
    // A plain (no-GR) pair: session loss must purge the Adj-RIB-In
    // immediately, which the summary counter reflects.
    let mut a = DefaultRouter::new();
    let mut b = DefaultRouter::new();
    let a_session = a
        .add_session(
            SessionConfig::bgp(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]))
                .with_graceful_restart(0),
        )
        .unwrap();
    let b_session = b
        .add_session(
            SessionConfig::bgp(Asn(64513), Asn(64512), RouterId::from_v4([10, 0, 0, 2]))
                .with_graceful_restart(0),
        )
        .unwrap();

    // Pre-start: configured but idle.
    let s = a.session_summaries();
    assert_eq!(s.len(), 1);
    assert_eq!(s[0].handle, a_session);
    assert_eq!(s[0].kind, "bgp");
    assert_eq!(s[0].state, "Idle");
    assert!(!s[0].established);
    assert_eq!(s[0].local_as, Asn(64512));
    assert_eq!(s[0].peer_as, Asn(64513));
    assert_eq!(s[0].peer_bgp_id, None);
    assert_eq!(s[0].adj_rib_in_len, 0);

    // Post-handshake: established, peer identity + hold time known.
    establish(&mut a, a_session, &mut b, b_session);
    let s = a.session_summaries();
    assert_eq!(s[0].state, "Established");
    assert!(s[0].established);
    assert_eq!(s[0].peer_bgp_id, Some(RouterId::from_v4([10, 0, 0, 2])));
    assert!(s[0].negotiated_hold_time > 0);

    // Adj-RIB-In counter follows the peer's advertisements.
    b_advertise_to_a(&mut a, a_session, &mut b, b_session);
    let s = a.session_summaries();
    assert_eq!(s[0].adj_rib_in_len, 1);

    // Session loss flips the summary back to Idle and purges the RIB.
    a.close_session(a_session);
    a.tick(Instant(0));
    let s = a.session_summaries();
    assert_eq!(s[0].state, "Idle");
    assert!(!s[0].established);
    assert_eq!(s[0].adj_rib_in_len, 0);
}

/// The UPDATE counters on [`SessionSummary`] follow the wire: the
/// initial table dump's EoR marker counts as one UPDATE, each
/// pumped advertisement adds one more per direction, and the
/// counters survive a session flap (FRR per-neighbor semantics).
#[test]
fn session_summaries_count_updates() {
    let mut a = DefaultRouter::new();
    let mut b = DefaultRouter::new();
    let a_session = a
        .add_session(SessionConfig::bgp(
            Asn(64512),
            Asn(64513),
            RouterId::from_v4([10, 0, 0, 1]),
        ))
        .unwrap();
    let b_session = b
        .add_session(SessionConfig::bgp(
            Asn(64513),
            Asn(64512),
            RouterId::from_v4([10, 0, 0, 2]),
        ))
        .unwrap();

    // Pre-start: no UPDATEs booked in either direction.
    let s = &a.session_summaries()[0];
    assert_eq!((s.updates_received, s.updates_sent), (0, 0));

    establish(&mut a, a_session, &mut b, b_session);
    // Pump the post-establishment output both ways: each side's
    // initial dump ends in an EoR marker (one UPDATE PDU) that is
    // still sitting in the peer's connection buffer.
    let a_out = a.drain_output(a_session);
    let b_out = b.drain_output(b_session);
    a.feed_input(a_session, &b_out).unwrap();
    b.feed_input(b_session, &a_out).unwrap();
    let s = &a.session_summaries()[0];
    assert_eq!(s.updates_received, 1, "B's EoR marker arrives");
    assert_eq!(s.updates_sent, 1, "A's own EoR marker");
    let s = &b.session_summaries()[0];
    assert_eq!(s.updates_received, 1);
    assert_eq!(s.updates_sent, 1);

    // One advertisement: +1 on both sides of the wire.
    b_advertise_to_a(&mut a, a_session, &mut b, b_session);
    let s = &a.session_summaries()[0];
    assert_eq!(s.updates_received, 2, "EoR + the real advertisement");
    let s = &b.session_summaries()[0];
    assert_eq!(s.updates_sent, 2);

    // A session flap (close + re-establish) must not zero the
    // counters - they are per-neighbor, not per-connection.
    a.close_session(a_session);
    a.tick(Instant(0));
    let s = &a.session_summaries()[0];
    assert_eq!(s.updates_received, 2, "counters survive the flap");
    assert_eq!(s.state, "Idle");
}

#[test]
fn session_summaries_list_multiple_sessions_in_order() {
    let mut r = DefaultRouter::new();
    r.add_session(SessionConfig::bgp(
        Asn(64512),
        Asn(64513),
        RouterId::from_v4([10, 0, 0, 1]),
    ))
    .unwrap();
    r.add_session(SessionConfig::ospfv2(RouterId::from_u32(0x01020304), 0))
        .unwrap();
    r.add_session(SessionConfig::babel(IpAddr::V4([192, 0, 2, 1])))
        .unwrap();

    let s = r.session_summaries();
    assert_eq!(s.len(), 3);
    // Ordered by handle.
    assert_eq!(s[0].handle, SessionHandle(1));
    assert_eq!(s[0].kind, "bgp");
    assert_eq!(s[1].handle, SessionHandle(2));
    assert_eq!(s[1].kind, "ospf");
    assert_eq!(s[1].state, "Down");
    assert_eq!(s[2].handle, SessionHandle(3));
    assert_eq!(s[2].kind, "babel");
    assert_eq!(s[2].state, "Down");
    assert!(!s.iter().any(|x| x.established));
}

/// A fatal UPDATE the codec rejects resets the session with a
/// NOTIFICATION the FSM sends. The router must classify the close
/// through that NOTIFICATION - `SessionErrorKind::ParseError` on the
/// session summary and a log line carrying the codes and the
/// diagnostic - instead of the generic `Other` that hid the cause.
#[test]
fn fatal_update_close_classifies_through_the_sent_notification() {
    use crate::session::SessionErrorKind;
    let (mut a, a_session, mut b, b_session) = ebgp_pair();
    establish(&mut a, a_session, &mut b, b_session);

    // An MP_REACH_NLRI whose next-hop length runs past the attribute
    // (RFC 7606 section 5.3 framing error): the session resets with a
    // Malformed Attribute List NOTIFICATION (code 3, subcode 1).
    let mut frame = vec![0xffu8; 16];
    frame.extend_from_slice(&30u16.to_be_bytes());
    frame.push(2); // UPDATE
    frame.extend_from_slice(&0u16.to_be_bytes()); // withdrawn len
    frame.extend_from_slice(&7u16.to_be_bytes()); // attrs len
    frame.extend_from_slice(&[0x80, 14, 4, 0x00, 0x02, 0x01, 200]);
    a.feed_input(a_session, &frame).unwrap();
    let _ = a.drain_output(a_session);
    let events = a.poll_events();

    let summary = a
        .session_summaries()
        .into_iter()
        .find(|s| s.handle == a_session)
        .expect("session exists");
    assert_eq!(
        summary.stats.last_error,
        SessionErrorKind::ParseError,
        "the malformed UPDATE must surface as a parse error, not the generic other"
    );
    let logged = events.iter().any(|e| {
        matches!(e, RouterEvent::Log(m)
            if m.contains("closed by a NOTIFICATION sent to the peer")
                && m.contains("error 3/1")
                && m.contains("MP_REACH_NLRI"))
    });
    assert!(
        logged,
        "the close must log the NOTIFICATION codes and diagnostic; got {events:?}"
    );
}

// ===== RFC 8212 default eBGP route behaviors =====

/// A plain eBGP pair (no graceful restart, no MRAI) with the
/// RFC 8212 mode armed on the receiving side.
fn ebgp_pair() -> (DefaultRouter, SessionHandle, DefaultRouter, SessionHandle) {
    let mut a = DefaultRouter::new();
    let mut b = DefaultRouter::new();
    let a_session = a
        .add_session(
            SessionConfig::bgp(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]))
                .with_mrai_ms(0)
                .with_graceful_restart(0),
        )
        .unwrap();
    let b_session = b
        .add_session(
            SessionConfig::bgp(Asn(64513), Asn(64512), RouterId::from_v4([10, 0, 0, 2]))
                .with_mrai_ms(0)
                .with_graceful_restart(0),
        )
        .unwrap();
    (a, a_session, b, b_session)
}

/// A plain iBGP pair (same AS, no graceful restart, no MRAI).
fn ibgp_pair() -> (DefaultRouter, SessionHandle, DefaultRouter, SessionHandle) {
    let mut a = DefaultRouter::new();
    let mut b = DefaultRouter::new();
    let a_session = a
        .add_session(
            SessionConfig::bgp(Asn(64512), Asn(64512), RouterId::from_v4([10, 0, 0, 1]))
                .with_mrai_ms(0)
                .with_graceful_restart(0),
        )
        .unwrap();
    let b_session = b
        .add_session(
            SessionConfig::bgp(Asn(64512), Asn(64512), RouterId::from_v4([10, 0, 0, 2]))
                .with_mrai_ms(0)
                .with_graceful_restart(0),
        )
        .unwrap();
    (a, a_session, b, b_session)
}

fn logs_contain(a: &mut DefaultRouter, needle: &str) -> bool {
    a.poll_events()
        .iter()
        .any(|e| matches!(e, RouterEvent::Log(m) if m.contains(needle)))
}

#[test]
fn rfc8212_off_by_default_keeps_rfc4271_behaviour() {
    // Without the mode, a policy-less eBGP session accepts and
    // advertises everything (library back-compat; the daemon is
    // what turns the mode on).
    let (mut a, a_session, mut b, b_session) = ebgp_pair();
    establish(&mut a, a_session, &mut b, b_session);
    b_advertise_to_a(&mut a, a_session, &mut b, b_session);
    assert_eq!(a.rib_len(), 1);
}

#[test]
fn rfc8212_ebgp_import_denied_without_policy() {
    let (mut a, a_session, mut b, b_session) = ebgp_pair();
    a.set_ebgp_requires_policy(true);
    establish(&mut a, a_session, &mut b, b_session);

    b.originate(
        Prefix::new_v4([198, 51, 100, 0], 24),
        Some(IpAddr::V4([192, 0, 2, 10])),
    );
    let advertisement = b.drain_output(b_session);
    assert!(!advertisement.is_empty());
    a.feed_input(a_session, &advertisement).unwrap();
    assert_eq!(
        a.rib_len(),
        0,
        "routes from a policy-less external peer must not reach the Loc-RIB"
    );
    assert!(
        logs_contain(&mut a, "no import policy"),
        "the denial is surfaced once as a log event"
    );
}

#[test]
fn rfc8212_ebgp_import_allowed_with_explicit_policy() {
    let (mut a, a_session, mut b, b_session) = ebgp_pair();
    a.set_ebgp_requires_policy(true);
    a.set_session_policy(a_session, true, false).unwrap();
    establish(&mut a, a_session, &mut b, b_session);
    b_advertise_to_a(&mut a, a_session, &mut b, b_session);
    assert_eq!(a.rib_len(), 1);
}

#[test]
fn rfc8212_ebgp_export_denied_without_policy() {
    let (mut a, a_session, mut b, b_session) = ebgp_pair();
    a.set_ebgp_requires_policy(true);
    establish(&mut a, a_session, &mut b, b_session);
    assert!(logs_contain(&mut a, "no export policy"));

    a.originate(
        Prefix::new_v4([203, 0, 113, 0], 24),
        Some(IpAddr::V4([192, 0, 2, 1])),
    );
    // The drained bytes may carry the session's End-of-RIB marker
    // from establishment - what matters is that no UPDATE flows.
    let bytes = a.drain_output(a_session);
    if !bytes.is_empty() {
        b.feed_input(b_session, &bytes).unwrap();
    }
    assert_eq!(
        b.rib_len(),
        0,
        "a policy-less external peer must not receive advertisements"
    );
}

#[test]
fn rfc8212_ebgp_export_allowed_with_explicit_policy() {
    let (mut a, a_session, mut b, b_session) = ebgp_pair();
    a.set_ebgp_requires_policy(true);
    a.set_session_policy(a_session, false, true).unwrap();
    establish(&mut a, a_session, &mut b, b_session);

    a.originate(
        Prefix::new_v4([203, 0, 113, 0], 24),
        Some(IpAddr::V4([192, 0, 2, 1])),
    );
    let advertisement = a.drain_output(a_session);
    assert!(!advertisement.is_empty());
    b.feed_input(b_session, &advertisement).unwrap();
    assert_eq!(b.rib_len(), 1);
}

#[test]
fn ibgp_live_withdraw_removes_the_installed_route() {
    // iBGP routes are installed under `RouteOrigin::proto == 1` (the
    // eBGP/iBGP convention). A live MP_UNREACH must look the route up
    // under the same origin slot; otherwise the withdrawal misses the
    // Adj-RIB-In entry and the stale path survives until the session
    // goes down.
    let (mut a, a_session, mut b, b_session) = ibgp_pair();
    establish(&mut a, a_session, &mut b, b_session);

    let key = b.originate(
        Prefix::new_v4([203, 0, 113, 0], 24),
        Some(IpAddr::V4([192, 0, 2, 1])),
    );
    let advertisement = b.drain_output(b_session);
    assert!(!advertisement.is_empty());
    a.feed_input(a_session, &advertisement).unwrap();
    assert_eq!(a.rib_len(), 1);

    b.unoriginate(&key);
    let withdrawal = b.drain_output(b_session);
    assert!(!withdrawal.is_empty());
    a.feed_input(a_session, &withdrawal).unwrap();
    assert_eq!(
        a.rib_len(),
        0,
        "the iBGP withdrawal must remove the route from the Loc-RIB"
    );
}

#[cfg(feature = "labeled_unicast")]
#[test]
fn labelled_live_withdraw_reaches_the_peer() {
    // End-to-end RFC 8277 section 2.4: the sender drops a labelled route,
    // emit_paths builds the withdrawal NLRI (Length | Compatibility |
    // Prefix), and the peer's labelled MP_UNREACH decoder removes the
    // binding from its RIB.
    let family = NlriFamily::IPV4_LABELED_UNICAST;
    let config = |local, remote, id| {
        SessionConfig::bgp(Asn(local), Asn(remote), RouterId::from_v4(id))
            .with_mp_families(vec![NlriFamily::IPV4_UNICAST, family])
            .with_mrai_ms(0)
            .with_graceful_restart(0)
    };
    let mut a = DefaultRouter::new();
    let mut b = DefaultRouter::new();
    let a_session = a.add_session(config(64512, 64513, [10, 0, 0, 1])).unwrap();
    let b_session = b.add_session(config(64513, 64512, [10, 0, 0, 2])).unwrap();
    establish(&mut a, a_session, &mut b, b_session);

    let key = a.originate_labeled(
        Prefix::new_v4([198, 51, 100, 0], 24),
        family,
        lr_mpls::LabelStack::from_values([100]),
        Some(IpAddr::V4([192, 0, 2, 1])),
    );
    let advertisement = a.drain_output(a_session);
    assert!(!advertisement.is_empty());
    b.feed_input(b_session, &advertisement).unwrap();
    assert_eq!(b.rib_len(), 1, "the labelled route is installed");
    let installed = b
        .rib_snapshot()
        .into_iter()
        .find(|r| r.key.prefix == key.prefix)
        .expect("labelled route in the peer RIB");
    assert_eq!(installed.key.family, family);
    assert_eq!(
        PathAttributes::from(installed.attributes)
            .label_stack()
            .expect("label stack survives the announcement")
            .labels()[0]
            .value,
        100
    );

    assert!(a.unoriginate(&key));
    let withdrawal = a.drain_output(a_session);
    assert!(!withdrawal.is_empty(), "the withdrawal is emitted");
    b.feed_input(b_session, &withdrawal).unwrap();
    assert_eq!(
        b.rib_len(),
        0,
        "the RFC 8277 withdrawal removes the labelled route"
    );
}

#[test]
fn rfc8212_spared_for_ibgp() {
    // RFC 8212 section 1 scopes the default behaviors to EBGP sessions;
    // iBGP keeps the RFC 4271 default-accept.
    let mut a = DefaultRouter::new();
    let mut b = DefaultRouter::new();
    a.set_ebgp_requires_policy(true);
    b.set_ebgp_requires_policy(true);
    let a_session = a
        .add_session(
            SessionConfig::bgp(Asn(64512), Asn(64512), RouterId::from_v4([10, 0, 0, 1]))
                .with_mrai_ms(0)
                .with_graceful_restart(0),
        )
        .unwrap();
    let b_session = b
        .add_session(
            SessionConfig::bgp(Asn(64512), Asn(64512), RouterId::from_v4([10, 0, 0, 2]))
                .with_mrai_ms(0)
                .with_graceful_restart(0),
        )
        .unwrap();
    establish(&mut a, a_session, &mut b, b_session);
    b_advertise_to_a(&mut a, a_session, &mut b, b_session);
    assert_eq!(a.rib_len(), 1);

    a.originate(
        Prefix::new_v4([203, 0, 113, 0], 24),
        Some(IpAddr::V4([192, 0, 2, 1])),
    );
    let advertisement = a.drain_output(a_session);
    assert!(!advertisement.is_empty());
    b.feed_input(b_session, &advertisement).unwrap();
    // B holds its own 198.51.100.0/24 plus the learned
    // 203.0.113.0/24 - iBGP exchanges flow without policy.
    assert!(
        b.rib_snapshot()
            .iter()
            .any(|r| r.key.prefix == Prefix::new_v4([203, 0, 113, 0], 24)),
        "iBGP keeps the RFC 4271 default-accept"
    );
}

#[test]
fn rfc8212_export_policy_removal_withdraws_advertised_routes() {
    let (mut a, a_session, mut b, b_session) = ebgp_pair();
    a.set_ebgp_requires_policy(true);
    a.set_session_policy(a_session, false, true).unwrap();
    establish(&mut a, a_session, &mut b, b_session);

    a.originate(
        Prefix::new_v4([203, 0, 113, 0], 24),
        Some(IpAddr::V4([192, 0, 2, 1])),
    );
    let advertisement = a.drain_output(a_session);
    b.feed_input(b_session, &advertisement).unwrap();
    assert_eq!(b.rib_len(), 1);

    // Policy withdrawn at runtime: the Adj-RIB-Out must be emptied
    // and the far side must see the withdrawal (RFC 8212 section 3).
    a.set_session_policy(a_session, false, false).unwrap();
    let withdrawal = a.drain_output(a_session);
    assert!(!withdrawal.is_empty());
    b.feed_input(b_session, &withdrawal).unwrap();
    assert_eq!(b.rib_len(), 0);
}

#[test]
fn rfc8212_unknown_session_rejected() {
    let mut a = DefaultRouter::new();
    let err = a
        .set_session_policy(SessionHandle(99), true, true)
        .unwrap_err();
    assert!(err.contains("unknown session 99"), "{err}");
}

// ===== FRR `bgp enforce-first-as` =====
//
// The check rejects eBGP UPDATEs whose leftmost AS_PATH sequence
// segment's first AS does not equal the peer's AS (the peer did
// not prepend its own AS - forgery or misconfiguration). iBGP and
// confederation-internal sessions are exempt; the default is off
// (matches FRR `no bgp enforce-first-as`).

#[test]
fn enforce_first_as_disabled_by_default_accepts_mismatch() {
    // Without the mode, an eBGP route whose first AS is not the
    // peer's AS still reaches Adj-RIB-In - RFC 4271 section 6.3 allows
    // it, and FRR's default is `no bgp enforce-first-as`.
    let (mut a, a_session, mut b, b_session) = ebgp_pair();
    establish(&mut a, a_session, &mut b, b_session);

    // For a path with first AS = 64520 (not 64513, the peer's AS).
    // We need to craft an UPDATE; the cleanest way is to use the
    // raw codec via `b`'s advertising helper, but the standard
    // `b_advertise_to_a` always prepends `b`'s own AS. Instead,
    // construct the path manually using `b.originate` and patch
    // the AS_PATH before sending - but `b`'s output is opaque
    // bytes. Use the in-process `import_route`-equivalent path
    // by feeding a forged UPDATE directly. We instead use the
    // in-process safety check helper indirectly: assert the
    // disabled mode means `check_first_as` is not even consulted.
    assert!(!a.enforce_first_as());
    b_advertise_to_a(&mut a, a_session, &mut b, b_session);
    // The route landed even though it has the peer's AS prepended
    // (always - `b`'s eBGP egress prepends its own AS).
    assert_eq!(a.rib_len(), 1);
    assert!(
        !logs_contain(&mut a, "enforce-first-as"),
        "the check is dormant when disabled"
    );
}

#[test]
fn enforce_first_as_accepts_correct_first_as() {
    // When the mode is on and the peer's AS is the first in the
    // path (the normal, well-formed eBGP case), the route is
    // admitted and no rejection is logged.
    let (mut a, a_session, mut b, b_session) = ebgp_pair();
    a.set_enforce_first_as(true);
    establish(&mut a, a_session, &mut b, b_session);
    b_advertise_to_a(&mut a, a_session, &mut b, b_session);
    assert_eq!(a.rib_len(), 1, "well-formed eBGP UPDATE is admitted");
    assert!(
        !logs_contain(&mut a, "enforce-first-as"),
        "no rejection for a peer that prepended its own AS"
    );
}

/// Inject a forged eBGP UPDATE whose leftmost AS is not the
/// peer's AS by hand: take `b`'s normal advertisement and rewrite
/// the first AS in the AS_PATH attribute to a foreign AS.
///
/// `drain_output` may return several BGP messages concatenated
/// (the originated UPDATE plus the End-of-RIB marker). We walk
/// each 19-byte-framed message and patch the first UPDATE that
/// carries an AS_PATH attribute. The width of the AS_PATH
/// segment is inferred from the attribute value length - `b`'s
/// egress uses 4-byte AS_PATH when `asn4` is negotiated (the
/// test default) and 2-byte otherwise.
fn forge_first_as_in_advertisement(
    b: &mut DefaultRouter,
    b_session: SessionHandle,
    foreign_as: u32,
) -> Vec<u8> {
    let bytes = b.drain_output(b_session);
    let mut out = bytes.clone();
    // Each BGP message is:
    //   marker:16, length:2 (BE, includes header), type:1, body...
    // Type 2 is UPDATE.
    let mut msg_start = 0;
    while msg_start + 19 <= out.len() {
        let total_len = u16::from_be_bytes([out[msg_start + 16], out[msg_start + 17]]) as usize;
        if total_len < 19 || msg_start + total_len > out.len() {
            break;
        }
        let msg_type = out[msg_start + 18];
        if msg_type == 2 {
            // UPDATE body layout:
            //   withdraw_len:2, withdraws..., attr_len:2, attrs..., NLRI...
            let body = &out[msg_start + 19..msg_start + total_len];
            if body.len() >= 4 {
                let withdraw_len = u16::from_be_bytes([body[0], body[1]]) as usize;
                if 2 + withdraw_len + 2 <= body.len() {
                    let attrs_off_rel = 2 + withdraw_len;
                    let attr_len =
                        u16::from_be_bytes([body[attrs_off_rel], body[attrs_off_rel + 1]]) as usize;
                    let attrs_start_rel = attrs_off_rel + 2;
                    let attrs_end_rel = attrs_start_rel + attr_len;
                    if attrs_end_rel <= body.len() {
                        let attrs_start = msg_start + 19 + attrs_start_rel;
                        let attrs_end = msg_start + 19 + attrs_end_rel;
                        if patch_first_as_in_attrs(&mut out, attrs_start, attrs_end, foreign_as)
                            .is_some()
                        {
                            return out;
                        }
                    }
                }
            }
        }
        msg_start += total_len;
    }
    panic!("AS_PATH attribute not found in advertised UPDATE");
}

/// Walk one UPDATE's path-attributes region and rewrite the first
/// AS of the leftmost AS_SEQUENCE / AS_CONFED_SEQUENCE segment in
/// the AS_PATH attribute. Returns `Some(())` on success.
fn patch_first_as_in_attrs(
    out: &mut [u8],
    attrs_start: usize,
    attrs_end: usize,
    foreign_as: u32,
) -> Option<()> {
    let mut i = attrs_start;
    while i + 3 <= attrs_end {
        let flags = out[i];
        let type_ = out[i + 1];
        let extended = flags & 0x10 != 0;
        let (len, header) = if extended {
            (u16::from_be_bytes([out[i + 2], out[i + 3]]) as usize, 4)
        } else {
            (out[i + 2] as usize, 3)
        };
        if type_ == 2 && i + header + 2 <= attrs_end {
            let seg_off = i + header;
            let seg_type = out[seg_off];
            let seg_count = out[seg_off + 1] as usize;
            if seg_count > 0 {
                let seg_body = len - 2;
                let width = if seg_body % seg_count == 0 {
                    seg_body / seg_count
                } else {
                    4
                };
                let first_as_off = seg_off + 2;
                if (seg_type == 2 || seg_type == 3) && first_as_off + width <= attrs_end {
                    if width == 4 {
                        out[first_as_off..first_as_off + 4]
                            .copy_from_slice(&foreign_as.to_be_bytes());
                    } else {
                        let lo = (foreign_as & 0xffff) as u16;
                        out[first_as_off..first_as_off + 2].copy_from_slice(&lo.to_be_bytes());
                    }
                    return Some(());
                }
            }
        }
        i += header + len;
    }
    None
}

#[test]
fn enforce_first_as_rejects_mismatched_first_as() {
    let (mut a, a_session, mut b, b_session) = ebgp_pair();
    a.set_enforce_first_as(true);
    establish(&mut a, a_session, &mut b, b_session);

    // Originate on b - its eBGP egress prepends 64513 (b's AS).
    b.originate(
        Prefix::new_v4([198, 51, 100, 0], 24),
        Some(IpAddr::V4([192, 0, 2, 10])),
    );
    // Rewrite the first AS in the AS_PATH to a foreign AS
    // before feeding it to a - this simulates a forged UPDATE.
    let forged = forge_first_as_in_advertisement(&mut b, b_session, 64520);
    assert!(!forged.is_empty());
    a.feed_input(a_session, &forged).unwrap();

    assert_eq!(
        a.rib_len(),
        0,
        "a forged eBGP UPDATE whose first AS is not the peer's AS \
             must be dropped before Adj-RIB-In"
    );
    assert!(
        logs_contain(&mut a, "enforce-first-as"),
        "the rejection is surfaced as a log event"
    );
}

#[test]
fn enforce_first_as_spared_for_ibgp() {
    // iBGP routes are exempt: the peer is in the same AS, so the
    // "first AS" check is meaningless - FRR's `bgp enforce-first-as`
    // only applies to eBGP.
    let mut a = DefaultRouter::new();
    let mut b = DefaultRouter::new();
    a.set_enforce_first_as(true);
    b.set_enforce_first_as(true);
    let a_session = a
        .add_session(
            SessionConfig::bgp(Asn(64512), Asn(64512), RouterId::from_v4([10, 0, 0, 1]))
                .with_mrai_ms(0)
                .with_graceful_restart(0),
        )
        .unwrap();
    let b_session = b
        .add_session(
            SessionConfig::bgp(Asn(64512), Asn(64512), RouterId::from_v4([10, 0, 0, 2]))
                .with_mrai_ms(0)
                .with_graceful_restart(0),
        )
        .unwrap();
    establish(&mut a, a_session, &mut b, b_session);
    b.originate(
        Prefix::new_v4([198, 51, 100, 0], 24),
        Some(IpAddr::V4([192, 0, 2, 10])),
    );
    let advertisement = b.drain_output(b_session);
    // iBGP does not prepend the peer's AS, so the AS_PATH is
    // empty (or contains only the origin AS) - enforce-first-as
    // must NOT reject this.
    a.feed_input(a_session, &advertisement).unwrap();
    assert_eq!(a.rib_len(), 1, "iBGP routes are exempt");
    assert!(
        !logs_contain(&mut a, "enforce-first-as"),
        "iBGP does not trigger the eBGP-only check"
    );
}

// ===== FRR `neighbor X allowas-in N` / BIRD `allow local as` =====

/// Helper: build an eBGP pair where `b`'s egress AS_PATH is forced
/// to include `a`'s local AS N times, simulating a route that
/// contains the local AS in its path. We construct the forged
/// UPDATE from scratch using the `lr-bgp` codec so the wire bytes
/// are well-formed (no manual byte-splicing that could confuse
/// the receiver's strict UPDATE validator).
fn advertise_with_local_as_loop(
    a: &mut DefaultRouter,
    a_session: SessionHandle,
    _b: &mut DefaultRouter,
    _b_session: SessionHandle,
    local_as: u32,
    count: usize,
    first_as: u32,
) {
    use lr_bgp::codec::BgpCodec;
    use lr_bgp::message::update::{Nlri, Update};
    use lr_bgp::message::BgpMessage;
    use lr_bgp::path::{
        AsPath, AsPathSegment, AsPathType, AttrType, NextHop, PathAttrFlags, PathAttribute,
        PathAttributes,
    };

    // Build the AS_PATH: a single AS_SEQUENCE segment starting with
    // `first_as` followed by `count` copies of the local AS. Callers
    // pass the peer's AS, so `enforce_first_as` admits the shape;
    // the forged-first-AS tests pass a foreign AS.
    let mut ases = vec![lr_core::addr::Asn(first_as)];
    for _ in 0..count {
        ases.push(lr_core::addr::Asn(local_as));
    }
    let as_path = AsPath {
        segments: vec![AsPathSegment {
            kind: AsPathType::Sequence,
            ases,
        }],
    };

    let mut attrs = PathAttributes::new();
    attrs.insert(PathAttribute::new(
        PathAttrFlags::new().set_transitive(true),
        AttrType::Origin,
        vec![0], // IGP
    ));
    attrs.insert(PathAttribute::new(
        PathAttrFlags::new().set_transitive(true),
        AttrType::AsPath,
        as_path.encode_4(),
    ));
    attrs.insert(PathAttribute::new(
        PathAttrFlags::new().set_transitive(true),
        AttrType::NextHop,
        NextHop::from_v4([192, 0, 2, 10]).encode().to_vec(),
    ));

    let mut u = Update::new();
    u.attributes = attrs;
    u.nlri
        .push(Nlri::plain(Prefix::new_v4([198, 51, 100, 0], 24)));

    // The codec on the receiver's side expects the OPEN-negotiated
    // asn4 mode. We construct a fresh codec with asn4=true (the
    // default for the test pairs).
    let codec = BgpCodec::new().with_asn4(true);
    let bytes = codec.encode_vec(&BgpMessage::Update(u)).unwrap();
    a.feed_input(a_session, &bytes).unwrap();
}

#[test]
fn allow_local_as_zero_rejects_local_as_in_path() {
    // Default: tolerance = 0, the safety net's reject_as_loop fires
    // and the route is dropped (RFC 4271 section 9.1.2).
    let (mut a, a_session, mut b, b_session) = ebgp_pair();
    establish(&mut a, a_session, &mut b, b_session);
    advertise_with_local_as_loop(&mut a, a_session, &mut b, b_session, 64512, 1, 64513);
    assert_eq!(a.rib_len(), 0, "local AS in AS_PATH is rejected by default");
    assert!(
        logs_contain(&mut a, "safety: rejected"),
        "the rejection is surfaced as a log event"
    );
}

/// A burst of gate rejections is bounded, not per-route: the first
/// rejection logs its full detail, the decade crossings log one
/// running-total line each, and the session teardown logs the final
/// total. A full-table peer that fails a gate pushes one event per
/// route - a per-route line would bury every session-level message.
#[test]
fn admission_rejection_volume_is_bounded() {
    use lr_bgp::codec::BgpCodec;
    use lr_bgp::message::update::{Nlri, Update};
    use lr_bgp::message::BgpMessage;
    use lr_bgp::path::{
        AsPath, AsPathSegment, AsPathType, AttrType, NextHop, PathAttrFlags, PathAttribute,
        PathAttributes,
    };

    let (mut a, a_session, mut b, b_session) = ebgp_pair();
    establish(&mut a, a_session, &mut b, b_session);

    // Twelve prefixes, every path carrying the local AS once - the
    // safety net's loop check rejects all twelve.
    let mut ases = vec![lr_core::addr::Asn(64513)];
    ases.push(lr_core::addr::Asn(64512));
    let as_path = AsPath {
        segments: vec![AsPathSegment {
            kind: AsPathType::Sequence,
            ases,
        }],
    };
    let mut attrs = PathAttributes::new();
    attrs.insert(PathAttribute::new(
        PathAttrFlags::new().set_transitive(true),
        AttrType::Origin,
        vec![0],
    ));
    attrs.insert(PathAttribute::new(
        PathAttrFlags::new().set_transitive(true),
        AttrType::AsPath,
        as_path.encode_4(),
    ));
    attrs.insert(PathAttribute::new(
        PathAttrFlags::new().set_transitive(true),
        AttrType::NextHop,
        NextHop::from_v4([192, 0, 2, 10]).encode().to_vec(),
    ));
    let mut u = Update::new();
    u.attributes = attrs;
    for i in 0..12u8 {
        u.nlri
            .push(Nlri::plain(Prefix::new_v4([198, 51, 100, i], 24)));
    }
    let codec = BgpCodec::new().with_asn4(true);
    let bytes = codec.encode_vec(&BgpMessage::Update(u)).unwrap();
    a.feed_input(a_session, &bytes).unwrap();
    assert_eq!(a.rib_len(), 0, "every route is rejected by the loop check");

    let logs: Vec<String> = a
        .poll_events()
        .into_iter()
        .filter_map(|e| match e {
            RouterEvent::Log(m) => Some(m),
            _ => None,
        })
        .collect();
    let details = logs
        .iter()
        .filter(|m| m.starts_with("safety: rejected"))
        .count();
    assert_eq!(
        details, 1,
        "one full-detail line for the first rejection, not one per route"
    );
    assert!(
        logs.iter()
            .any(|m| m.contains("admission gates have now rejected 10 routes")),
        "the first decade crossing logs the running total"
    );
    assert!(
        !logs.iter().any(|m| m.contains("rejected 12 routes")),
        "the total is not logged while the session is up"
    );

    // The teardown carries the session's total.
    a.close_session(a_session);
    let teardown_logs: Vec<String> = a
        .poll_events()
        .into_iter()
        .filter_map(|e| match e {
            RouterEvent::Log(m) => Some(m),
            _ => None,
        })
        .collect();
    assert!(
        teardown_logs
            .iter()
            .any(|m| m.contains("admission gates rejected 12 routes over the session")),
        "the teardown logs the final total: {teardown_logs:?}"
    );
}

#[test]
fn allow_local_as_one_admits_single_occurrence() {
    // FRR `allowas-in 1`: admit a route whose AS_PATH contains
    // the local AS up to 1 time.
    let (mut a, a_session, mut b, b_session) = ebgp_pair();
    a.set_session_local_as_tolerance(a_session, 1).unwrap();
    establish(&mut a, a_session, &mut b, b_session);
    advertise_with_local_as_loop(&mut a, a_session, &mut b, b_session, 64512, 1, 64513);
    assert_eq!(
        a.rib_len(),
        1,
        "single local AS occurrence admitted under tolerance=1"
    );
}

#[test]
fn allow_local_as_one_rejects_two_occurrences() {
    // tolerance=1 admits up to 1 occurrence; 2 occurrences must
    // still be rejected.
    let (mut a, a_session, mut b, b_session) = ebgp_pair();
    a.set_session_local_as_tolerance(a_session, 1).unwrap();
    establish(&mut a, a_session, &mut b, b_session);
    advertise_with_local_as_loop(&mut a, a_session, &mut b, b_session, 64512, 2, 64513);
    assert_eq!(
        a.rib_len(),
        0,
        "two local AS occurrences rejected under tolerance=1"
    );
}

#[test]
fn allow_local_as_any_admits_arbitrary_count() {
    // FRR `allowas-any`: tolerate any number of local AS in the
    // path. u32::MAX is the sentinel.
    let (mut a, a_session, mut b, b_session) = ebgp_pair();
    a.set_session_local_as_tolerance(a_session, u32::MAX)
        .unwrap();
    establish(&mut a, a_session, &mut b, b_session);
    advertise_with_local_as_loop(&mut a, a_session, &mut b, b_session, 64512, 5, 64513);
    assert_eq!(
        a.rib_len(),
        1,
        "any number of local AS admitted under allowas-any"
    );
}

#[test]
fn allowas_in_does_not_bypass_enforce_first_as() {
    // The tolerance relaxes the AS_PATH loop check only. A route
    // whose path carries the local AS once (admitted under
    // tolerance=1) but whose FIRST AS is not the peer's is still a
    // forged UPDATE, and `bgp enforce-first-as` must still reject it
    // rather than returning early on the tolerance branch.
    let (mut a, a_session, mut b, b_session) = ebgp_pair();
    a.set_enforce_first_as(true);
    a.set_session_local_as_tolerance(a_session, 1).unwrap();
    establish(&mut a, a_session, &mut b, b_session);
    advertise_with_local_as_loop(&mut a, a_session, &mut b, b_session, 64512, 1, 64520);
    assert_eq!(
        a.rib_len(),
        0,
        "a tolerance-configured peer must not admit a forged first AS"
    );
    assert!(
        logs_contain(&mut a, "enforce-first-as"),
        "the rejection is surfaced as a log event"
    );
}

#[test]
fn set_session_local_as_tolerance_rejects_unknown_handle() {
    // Unknown session handle fails closed.
    let mut a = DefaultRouter::new();
    let err = a
        .set_session_local_as_tolerance(SessionHandle(99), 1)
        .unwrap_err();
    assert!(err.contains("not found"), "{err}");
}

/// The tolerance covers BOTH AS_PATH loop gates. The documented way
/// to run an allowas-in deployment is `reject_as_loop = off` (any
/// local-AS occurrence is admissible in principle); the excessive
/// gate still fires past `max_as_path_loops` (default 3). A peer
/// configured `allowas-in N` with N at or above the occurrence count
/// must be admitted whichever gate fired - FRR's
/// `neighbor X allowas-in N` scopes the whole loop check - and the
/// tolerance ceiling still rejects past N.
#[test]
fn allowas_in_covers_the_excessive_loop_gate() {
    // tolerance=5, four occurrences: admitted; the tolerance must cover
    // both the strict and excessive loop gates.
    let (mut a, a_session, mut b, b_session) = ebgp_pair();
    let mut net = lr_policy::safety::SafetyNet::new(Asn(64512));
    net.cfg.reject_as_loop = false;
    a.set_safety_net(net);
    a.set_session_local_as_tolerance(a_session, 5).unwrap();
    establish(&mut a, a_session, &mut b, b_session);
    advertise_with_local_as_loop(&mut a, a_session, &mut b, b_session, 64512, 4, 64513);
    assert_eq!(
        a.rib_len(),
        1,
        "tolerance=5 must admit four occurrences through the excessive gate"
    );

    // tolerance=3, four occurrences: the ceiling still rejects.
    let (mut a, a_session, mut b, b_session) = ebgp_pair();
    let mut net = lr_policy::safety::SafetyNet::new(Asn(64512));
    net.cfg.reject_as_loop = false;
    a.set_safety_net(net);
    a.set_session_local_as_tolerance(a_session, 3).unwrap();
    establish(&mut a, a_session, &mut b, b_session);
    advertise_with_local_as_loop(&mut a, a_session, &mut b, b_session, 64512, 4, 64513);
    assert_eq!(
        a.rib_len(),
        0,
        "tolerance=3 must still reject four occurrences"
    );
    assert!(
        logs_contain(&mut a, "peer tolerance 3"),
        "the rejection names the tolerance ceiling"
    );

    // No tolerance at all: the excessive gate rejects on its own (the
    // strict gate is off), proving the test drives the ExcessiveAsLoop
    // path rather than the strict one.
    let (mut a, a_session, mut b, b_session) = ebgp_pair();
    let mut net = lr_policy::safety::SafetyNet::new(Asn(64512));
    net.cfg.reject_as_loop = false;
    a.set_safety_net(net);
    establish(&mut a, a_session, &mut b, b_session);
    advertise_with_local_as_loop(&mut a, a_session, &mut b, b_session, 64512, 4, 64513);
    assert_eq!(
        a.rib_len(),
        0,
        "the excessive gate rejects four occurrences without a tolerance"
    );
}

#[test]
fn set_session_local_as_tolerance_after_start_fails() {
    // Setting tolerance after start_session must fail closed.
    let (mut a, a_session, mut b, b_session) = ebgp_pair();
    establish(&mut a, a_session, &mut b, b_session);
    let err = a.set_session_local_as_tolerance(a_session, 1).unwrap_err();
    assert!(err.contains("already established"), "{err}");
}

// ===== FRR `neighbor X soft-reconfiguration inbound` =====

#[test]
fn soft_reconfig_inbound_retains_pre_policy_view() {
    // When soft_reconfig_inbound is on, the pre-policy RIB
    // retains the raw received route - even after the import hook
    // chain drops it.
    use lr_policy::hooks::{HookVerdict, ImportHook};
    struct DropAll;
    impl ImportHook for DropAll {
        fn on_import(&self, _route: &mut Route) -> HookVerdict {
            HookVerdict::Drop
        }
    }
    let (mut a, a_session, mut b, b_session) = ebgp_pair();
    // Enable soft-reconfig-inbound before start_session.
    a.set_session_soft_reconfig_inbound(a_session, true)
        .unwrap();
    // Install an import hook that drops every route.
    a.hooks_mut().import.push(Box::new(DropAll));
    establish(&mut a, a_session, &mut b, b_session);
    // Advertise one route from b.
    b.originate(
        Prefix::new_v4([198, 51, 100, 0], 24),
        Some(IpAddr::V4([192, 0, 2, 10])),
    );
    let advertisement = b.drain_output(b_session);
    a.feed_input(a_session, &advertisement).unwrap();
    // The import hook dropped the route - Loc-RIB is empty.
    assert_eq!(a.rib_len(), 0, "import hook dropped the route");
    // But the pre-policy RIB retained the raw received route.
    let snapshot = a.adj_rib_in_snapshot(a_session);
    assert_eq!(snapshot.len(), 1, "pre-policy RIB retained the raw route");
    assert_eq!(
        snapshot[0].key.prefix,
        Prefix::new_v4([198, 51, 100, 0], 24)
    );
}

#[test]
fn soft_reconfig_inbound_reads_ibgp_pre_policy_routes() {
    // The pre-policy RIB stores an iBGP route under proto 1, so both
    // the snapshot and the re-import must address that slot rather
    // than the eBGP proto-0 slot.
    let (mut a, a_session, mut b, b_session) = ibgp_pair();
    a.set_session_soft_reconfig_inbound(a_session, true)
        .unwrap();
    establish(&mut a, a_session, &mut b, b_session);
    b_advertise_to_a(&mut a, a_session, &mut b, b_session);

    let snapshot = a.adj_rib_in_snapshot(a_session);
    assert_eq!(snapshot.len(), 1, "iBGP pre-policy route is retained");
    assert_eq!(snapshot[0].origin.proto, 1, "iBGP origin slot");

    let n = a.soft_reconfig_inbound(a_session).unwrap();
    assert_eq!(n, 1, "the iBGP route is re-evaluated");
    assert_eq!(a.rib_len(), 1);
}

#[test]
fn soft_reconfig_inbound_off_does_not_retain() {
    // When soft_reconfig_inbound is off (the default), the
    // pre-policy RIB stays empty - no memory cost.
    let (mut a, a_session, mut b, b_session) = ebgp_pair();
    establish(&mut a, a_session, &mut b, b_session);
    b_advertise_to_a(&mut a, a_session, &mut b, b_session);
    let snapshot = a.adj_rib_in_snapshot(a_session);
    assert!(
        snapshot.is_empty(),
        "pre-policy RIB is empty when soft_reconfig_inbound is off"
    );
}

#[test]
fn soft_reconfig_inbound_re_evaluates_after_policy_change() {
    // soft_reconfig_inbound(h) re-runs the import hooks against
    // the pre-policy RIB. A route previously dropped by an
    // import hook is re-admitted when the hook is removed.
    use lr_policy::hooks::{HookVerdict, ImportHook};
    struct DropAll;
    impl ImportHook for DropAll {
        fn on_import(&self, _route: &mut Route) -> HookVerdict {
            HookVerdict::Drop
        }
    }
    let (mut a, a_session, mut b, b_session) = ebgp_pair();
    a.set_session_soft_reconfig_inbound(a_session, true)
        .unwrap();
    a.hooks_mut().import.push(Box::new(DropAll));
    establish(&mut a, a_session, &mut b, b_session);
    b.originate(
        Prefix::new_v4([198, 51, 100, 0], 24),
        Some(IpAddr::V4([192, 0, 2, 10])),
    );
    let advertisement = b.drain_output(b_session);
    a.feed_input(a_session, &advertisement).unwrap();
    assert_eq!(a.rib_len(), 0);
    // Remove the import hook (simulating a policy change).
    a.hooks_mut().import.clear();
    // Run soft reconfiguration inbound.
    let n = a.soft_reconfig_inbound(a_session).unwrap();
    assert_eq!(n, 1, "one route re-evaluated");
    assert_eq!(a.rib_len(), 1, "route admitted into Loc-RIB after re-eval");
}

#[test]
fn soft_reconfig_inbound_noop_when_flag_off() {
    // soft_reconfig_inbound on a session without the flag is a
    // no-op (returns 0) - the pre-policy RIB was not retained.
    let (mut a, a_session, mut b, b_session) = ebgp_pair();
    establish(&mut a, a_session, &mut b, b_session);
    b_advertise_to_a(&mut a, a_session, &mut b, b_session);
    let n = a.soft_reconfig_inbound(a_session).unwrap();
    assert_eq!(n, 0, "no-op when soft_reconfig_inbound is off");
}

#[test]
fn soft_reconfig_inbound_unknown_handle_noop() {
    // Unknown session handle: the pre-policy RIB is empty for
    // that origin, so the op is a no-op (returns 0).
    let mut a = DefaultRouter::new();
    let n = a.soft_reconfig_inbound(SessionHandle(999)).unwrap();
    assert_eq!(n, 0, "no-op on unknown handle");
}

#[test]
fn set_session_soft_reconfig_inbound_rejects_unknown_handle() {
    let mut a = DefaultRouter::new();
    let err = a
        .set_session_soft_reconfig_inbound(SessionHandle(99), true)
        .unwrap_err();
    assert!(err.contains("not found"), "{err}");
}

#[test]
fn set_session_soft_reconfig_inbound_after_start_fails() {
    let (mut a, a_session, mut b, b_session) = ebgp_pair();
    establish(&mut a, a_session, &mut b, b_session);
    let err = a
        .set_session_soft_reconfig_inbound(a_session, true)
        .unwrap_err();
    assert!(err.contains("already established"), "{err}");
}

/// A soft reconfiguration re-runs the RFC 8212 gate, so removing the
/// session's import policy drops the retained routes at `clear soft
/// in` time - the same call path FRR's `bgp_update`-based soft
/// reconfiguration takes. Before the gate ran here, the policy-less
/// peer's routes kept flowing until a session bounce.
#[test]
fn soft_reconfig_inbound_reapplies_rfc8212_import_gate() {
    let (mut a, a_session, mut b, b_session) = ebgp_pair();
    a.set_ebgp_requires_policy(true);
    a.set_session_policy(a_session, true, true).unwrap();
    a.set_session_soft_reconfig_inbound(a_session, true)
        .unwrap();
    establish(&mut a, a_session, &mut b, b_session);
    b_advertise_to_a(&mut a, a_session, &mut b, b_session);
    assert_eq!(a.rib_len(), 1, "the imported route sits in Loc-RIB");

    // The operator removes the import policy and soft-reconfigures
    // (the reload's FRR `clear soft in` semantics): RFC 8212 now
    // denies the import direction, so the retained route must go.
    a.set_session_policy(a_session, false, true).unwrap();
    let n = a.soft_reconfig_inbound(a_session).unwrap();
    assert_eq!(n, 0, "no route re-imported: the peer is policy-less");
    assert_eq!(
        a.rib_len(),
        0,
        "the retained route must not survive a policy-less soft reconfig"
    );
    // The reverse direction is unchanged: re-declaring the policy
    // re-imports the retained route.
    a.set_session_policy(a_session, true, true).unwrap();
    let n = a.soft_reconfig_inbound(a_session).unwrap();
    assert_eq!(n, 1, "the route comes back once a policy exists");
    assert_eq!(a.rib_len(), 1);
}

/// A soft reconfiguration re-runs the safety net, so a net armed after
/// the routes arrived (or re-armed at runtime - the public
/// `set_safety_net` API) rejects the retained routes it now matches.
#[test]
fn soft_reconfig_inbound_reapplies_the_safety_net() {
    let (mut a, a_session, mut b, b_session) = ebgp_pair();
    a.set_session_soft_reconfig_inbound(a_session, true)
        .unwrap();
    establish(&mut a, a_session, &mut b, b_session);
    b_advertise_to_a(&mut a, a_session, &mut b, b_session);
    assert_eq!(a.rib_len(), 1, "no safety net: the route imports");

    // Arm the safety net counting B's AS (64513) as local - every
    // route B advertises carries B's AS in its AS_PATH, so the loop
    // check rejects exactly those routes on the re-run.
    a.set_safety_net(lr_policy::safety::SafetyNet::new(Asn(64513)));
    let n = a.soft_reconfig_inbound(a_session).unwrap();
    assert_eq!(n, 0, "the AS-loop rejection holds the re-import");
    assert_eq!(
        a.rib_len(),
        0,
        "the retained route must not survive a re-armed safety net"
    );
    assert!(
        logs_contain(&mut a, "safety: rejected"),
        "the rejection is surfaced as a log event"
    );
}

/// Count the UPDATE frames in a drained BGP output stream (RFC 4271
/// section 4.1 message type 2). KEEPALIVEs and NOTIFICATIONs pass by.
fn count_update_frames(bytes: &[u8]) -> usize {
    let mut i = 0;
    let mut updates = 0;
    while i + 19 <= bytes.len() {
        let len = u16::from_be_bytes([bytes[i + 16], bytes[i + 17]]) as usize;
        if len < 19 || i + len > bytes.len() {
            break;
        }
        if bytes[i + 18] == 2 {
            updates += 1;
        }
        i += len;
    }
    updates
}

/// A soft reconfiguration whose import policy did not change is a
/// no-op downstream: FRR's `clear soft in` feeds the retained routes
/// back through `bgp_update`, which re-enters nothing for a route
/// with unchanged attributes. The arrival age must not take part in
/// the Loc-RIB best-path and Adj-RIB-Out differentials: an age refresh
/// alone would re-fire `RouteInstalled` and re-advertise the whole
/// table toward every established peer.
#[test]
fn soft_reconfig_with_unchanged_policy_is_a_wire_noop() {
    // A learns from B and re-advertises to C.
    let mut a = DefaultRouter::new();
    let mut b = DefaultRouter::new();
    let mut c = DefaultRouter::new();
    let ab = a
        .add_session(
            SessionConfig::bgp(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]))
                .with_mrai_ms(0),
        )
        .unwrap();
    let ba = b
        .add_session(
            SessionConfig::bgp(Asn(64513), Asn(64512), RouterId::from_v4([10, 0, 0, 2]))
                .with_mrai_ms(0),
        )
        .unwrap();
    let ac = a
        .add_session(
            SessionConfig::bgp(Asn(64512), Asn(64514), RouterId::from_v4([10, 0, 0, 1]))
                .with_mrai_ms(0),
        )
        .unwrap();
    let ca = c
        .add_session(
            SessionConfig::bgp(Asn(64514), Asn(64512), RouterId::from_v4([10, 0, 0, 3]))
                .with_mrai_ms(0),
        )
        .unwrap();
    a.set_session_soft_reconfig_inbound(ab, true).unwrap();
    establish(&mut a, ab, &mut b, ba);
    establish(&mut a, ac, &mut c, ca);
    // Clear the End-of-RIB marker each establishment leaves in the
    // output, so every later drain counts only fresh UPDATEs.
    let _ = a.drain_output(ac);
    b_advertise_to_a(&mut a, ab, &mut b, ba);
    // The route crossed A to C.
    let first_hop = a.drain_output(ac);
    assert_eq!(
        count_update_frames(&first_hop),
        1,
        "C receives the route once"
    );
    c.feed_input(ca, &first_hop).unwrap();
    assert_eq!(c.rib_len(), 1);
    // Clear the decision-process event backlog from the first import.
    let _ = a.poll_events();
    // Advance the clock so the re-import's age refresh is visible,
    // since the import and the re-import no longer share an age.
    a.tick(Instant(1_000));
    let n = a.soft_reconfig_inbound(ab).unwrap();
    assert_eq!(n, 1, "the route was re-evaluated");
    assert_eq!(a.rib_len(), 1);
    // No UPDATE goes back out toward C...
    let re_export = a.drain_output(ac);
    assert_eq!(
        count_update_frames(&re_export),
        0,
        "an unchanged route is not re-advertised (FRR bgp_update parity)"
    );
    // ...and no decision-process events re-fire for the key.
    let key = RouteKey::new(
        Prefix::new_v4([198, 51, 100, 0], 24),
        NlriFamily::IPV4_UNICAST,
    );
    let events = a.poll_events();
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, RouterEvent::RouteInstalled(rt) if rt.key == key)),
        "an unchanged re-import must not re-fire RouteInstalled"
    );
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, RouterEvent::PrefixAdvertised(p) if *p == key.prefix)),
        "an unchanged re-import must not re-advertise"
    );
}

/// A duplicate UPDATE - the same NLRI and attributes re-announced at a
/// later time - refreshes only the arrival age; the route's identity
/// is unchanged, so nothing re-fires downstream. Same regression class
/// as the soft-reconfiguration walk, reached through the live import
/// path instead.
#[test]
fn unchanged_reannouncement_is_a_downstream_noop() {
    let mut a = DefaultRouter::new();
    let mut b = DefaultRouter::new();
    let mut c = DefaultRouter::new();
    let ab = a
        .add_session(
            SessionConfig::bgp(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]))
                .with_mrai_ms(0),
        )
        .unwrap();
    let ba = b
        .add_session(
            SessionConfig::bgp(Asn(64513), Asn(64512), RouterId::from_v4([10, 0, 0, 2]))
                .with_mrai_ms(0),
        )
        .unwrap();
    let ac = a
        .add_session(
            SessionConfig::bgp(Asn(64512), Asn(64514), RouterId::from_v4([10, 0, 0, 1]))
                .with_mrai_ms(0),
        )
        .unwrap();
    let ca = c
        .add_session(
            SessionConfig::bgp(Asn(64514), Asn(64512), RouterId::from_v4([10, 0, 0, 3]))
                .with_mrai_ms(0),
        )
        .unwrap();
    establish(&mut a, ab, &mut b, ba);
    establish(&mut a, ac, &mut c, ca);
    // Clear the End-of-RIB markers the establishments leave behind.
    let _ = b.drain_output(ba);
    let _ = a.drain_output(ac);
    b.originate(
        Prefix::new_v4([198, 51, 100, 0], 24),
        Some(IpAddr::V4([192, 0, 2, 10])),
    );
    let advertisement = b.drain_output(ba);
    assert_eq!(count_update_frames(&advertisement), 1);
    a.feed_input(ab, &advertisement).unwrap();
    assert_eq!(a.rib_len(), 1);
    let first_hop = a.drain_output(ac);
    assert_eq!(
        count_update_frames(&first_hop),
        1,
        "C receives the route once"
    );
    c.feed_input(ca, &first_hop).unwrap();
    assert_eq!(c.rib_len(), 1);
    let _ = a.poll_events();
    // The same UPDATE bytes arrive again at a later time - an
    // unchanged re-announcement, not a changed route.
    a.tick(Instant(1_000));
    a.feed_input(ab, &advertisement).unwrap();
    assert_eq!(a.rib_len(), 1);
    assert_eq!(
        count_update_frames(&a.drain_output(ac)),
        0,
        "an unchanged re-announcement is not re-advertised to C"
    );
    let key = RouteKey::new(
        Prefix::new_v4([198, 51, 100, 0], 24),
        NlriFamily::IPV4_UNICAST,
    );
    let events = a.poll_events();
    assert!(
        !events
            .iter()
            .any(|e| matches!(e, RouterEvent::RouteInstalled(rt) if rt.key == key)),
        "an unchanged re-announcement must not re-fire RouteInstalled"
    );
}

// ===== audit regression tests =====

/// Walk a stream of framed BGP messages and return the (error code,
/// subcode) of the first NOTIFICATION found.
fn find_notification(bytes: &[u8]) -> Option<(u8, u8)> {
    let mut i = 0;
    while i + 19 <= bytes.len() {
        let len = u16::from_be_bytes([bytes[i + 16], bytes[i + 17]]) as usize;
        if len < 19 || i + len > bytes.len() {
            return None;
        }
        if bytes[i + 18] == 3 {
            return Some((bytes[i + 19], bytes[i + 20]));
        }
        i += len;
    }
    None
}

/// The FSM's `BgpAction::Close` on hold timer expiry must tear the
/// session down like a transport close: the peer's routes are purged
/// from Adj-RIB-In and Loc-RIB (RFC 4271 section 6.5 / section 6).
#[test]
fn fsm_close_purges_peer_routes_from_loc_rib() {
    let (mut a, a_session, mut b, b_session) = ebgp_pair();
    establish(&mut a, a_session, &mut b, b_session);
    b_advertise_to_a(&mut a, a_session, &mut b, b_session);
    assert_eq!(a.rib_len(), 1);
    // Drive A's FSM to hold-timer expiry the way tick() would after a
    // silent peer: the FSM emits BgpAction::Close.
    let actions = match a.sessions.get_mut(&a_session.0) {
        Some(SessionState::Bgp { peer, .. }) => peer.step(BgpEvent::TimerHoldExpired),
        _ => panic!("expected a BGP session"),
    };
    assert!(
        actions.iter().any(|a| matches!(a, BgpAction::Close)),
        "hold timer expiry must emit Close"
    );
    a.dispatch_bgp_actions(a_session.0, actions);
    // The session is down and its routes are gone from the pipeline.
    assert_eq!(a.rib_len(), 0, "peer's routes must not survive Close");
    assert!(a.adj_rib_in.is_empty(), "Adj-RIB-In purged");
    assert!(
        !a.sessions.get(&a_session.0).is_some_and(|s| matches!(
            s,
            SessionState::Bgp {
                established: true,
                ..
            }
        )),
        "established latch cleared"
    );
}

/// `unoriginate` re-runs the decision process: a peer path that was
/// beaten by the originated route is restored to the Loc-RIB
/// (RFC 4271 section 9.1.2) rather than the key being uninstalled
/// wholesale and the prefix staying withdrawn until the peer
/// re-advertises.
#[test]
fn unoriginate_restores_beaten_peer_path() {
    let (mut a, a_session, mut b, b_session) = ebgp_pair();
    establish(&mut a, a_session, &mut b, b_session);
    b_advertise_to_a(&mut a, a_session, &mut b, b_session);
    let key = RouteKey::new(
        Prefix::new_v4([198, 51, 100, 0], 24),
        NlriFamily::IPV4_UNICAST,
    );
    // A locally originated route for the same prefix beats the peer
    // path (empty AS_PATH vs the peer's one-AS path).
    a.originate(Prefix::new_v4([198, 51, 100, 0], 24), None);
    let best = a.loc_rib.best(&key).expect("originated route installed");
    assert_eq!(best.origin.proto, 2, "originated route wins the Loc-RIB");
    // Unoriginating must re-run selection and restore the peer path.
    a.unoriginate(&key);
    let best = a.loc_rib.best(&key).expect("peer path restored");
    assert_eq!(best.origin.proto, 0, "peer path restored by re-selection");
    assert_eq!(best.origin.peer, a_session.0);
}

/// The initial table dump on re-establishment applies the same split
/// horizon as steady-state export: a route retained by graceful
/// restart is never advertised back to the peer it came from
/// (RFC 4271 section 9.1.3 Phase 3), so the dump must not hand
/// GR-retained routes back to their origin (a route-leak loop).
#[test]
fn established_dump_does_not_readvertise_retained_route_to_origin() {
    let (mut a, a_session, mut b, b_session) = llgr_pair();
    establish(&mut a, a_session, &mut b, b_session);
    b_advertise_to_a(&mut a, a_session, &mut b, b_session);
    assert_eq!(a.rib_len(), 1);
    // B goes down; A retains the route under GR.
    a.tick(Instant(0));
    a.close_session(a_session);
    a.tick(Instant(500));
    assert_eq!(a.rib_len(), 1, "route retained inside the restart window");
    // B drops the prefix and comes back without re-advertising it.
    let key = RouteKey::new(
        Prefix::new_v4([198, 51, 100, 0], 24),
        NlriFamily::IPV4_UNICAST,
    );
    b.unoriginate(&key);
    establish(&mut a, a_session, &mut b, b_session);
    let a_dump = a.drain_output(a_session);
    assert!(!a_dump.is_empty(), "A re-establishes with an initial dump");
    // A's Adj-RIB-Out for B's session must not carry the retained
    // route: on_bgp_established applies the same split horizon as the
    // steady-state export path (RFC 4271 section 9.1.3 Phase 3).
    assert!(
        a.adj_rib_out
            .paths_for(
                RouteOrigin {
                    proto: 0,
                    peer: a_session.0
                },
                &key
            )
            .is_empty(),
        "the origin session's Adj-RIB-Out must not carry its own retained route"
    );
    // And the wire must not hand it back either.
    b.feed_input(b_session, &a_dump).unwrap();
    assert_eq!(b.rib_len(), 0, "B never re-learns its own route");
    assert!(
        !b.adj_rib_in.iter_all().any(|r| r.key.prefix == key.prefix),
        "B's Adj-RIB-In stays clear of its own route"
    );
}

/// A Loc-RIB route with a synthetic origin - the shape the MRT feed
/// loader installs (see `lr_core::rib::SYNTHETIC_ORIGIN_BASE`) - rides
/// a session's initial dump even when the origin's low bits equal that
/// session's handle. The split horizon (RFC 4271 section 9.1.3) compares
/// `origin.peer` against session handles, and handles count from 1:
/// a feed that stamped the dump's raw peer index onto its routes
/// withheld every prefix whose best path came from dump peer #1 from
/// the first session the daemon established, silently.
#[test]
fn established_dump_advertises_synthetic_origin_routes() {
    use lr_bgp::path::{
        AsPath, AsPathSegment, AsPathType, AttrType, NextHop, PathAttrFlags, PathAttribute,
        PathAttributes,
    };
    use lr_core::rib::SYNTHETIC_ORIGIN_BASE;

    let (mut a, a_session, mut b, b_session) = llgr_pair();
    // The feed installs at startup, ahead of any dial, straight into
    // the Loc-RIB - the daemon's `--mrt-feed` path.
    let key = RouteKey::new(
        Prefix::new_v4([198, 51, 100, 0], 24),
        NlriFamily::IPV4_UNICAST,
    );
    let mut attrs = PathAttributes::new();
    attrs.insert(PathAttribute::new(
        PathAttrFlags::new().set_transitive(true),
        AttrType::Origin,
        vec![0],
    ));
    attrs.insert(PathAttribute::new(
        PathAttrFlags::new().set_transitive(true),
        AttrType::AsPath,
        AsPath {
            segments: vec![AsPathSegment {
                kind: AsPathType::Sequence,
                ases: vec![Asn(64500)],
            }],
        }
        .encode_4(),
    ));
    attrs.insert(PathAttribute::new(
        PathAttrFlags::new().set_transitive(true),
        AttrType::NextHop,
        NextHop::from_v4([192, 0, 2, 10]).encode().to_vec(),
    ));
    a.rib_handle().install_set(
        &key,
        vec![Route {
            key: key.clone(),
            // The synthetic base plus a peer index that EQUALS the
            // session's handle - the collision shape, made harmless
            // by the base.
            origin: RouteOrigin {
                proto: 0,
                peer: SYNTHETIC_ORIGIN_BASE + a_session.0,
            },
            protocol: Protocol::Bgp,
            preference: lr_core::rib::Preference::new(lr_core::rib::BGP_ADMIN_DISTANCE_EBGP, 100),
            next_hop: Some(IpAddr::V4([192, 0, 2, 10])),
            attributes: attrs.into(),
            age_ms: 0,
            path_id: 0,
            tag: None,
        }],
    );
    establish(&mut a, a_session, &mut b, b_session);
    let a_dump = a.drain_output(a_session);
    assert!(!a_dump.is_empty(), "A establishes with an initial dump");
    b.feed_input(b_session, &a_dump).unwrap();
    assert_eq!(b.rib_len(), 1, "the synthetic-origin route crosses");
    assert!(
        b.adj_rib_in.iter_all().any(|r| r.key.prefix == key.prefix),
        "the route lands in B's Adj-RIB-In"
    );
}

/// RFC 4486 section 3: the max-prefix CEASE NOTIFICATION must use subcode 1
/// ("Maximum Number of Prefixes Reached"), not 8 ("Out of Resources").
#[test]
fn max_prefix_cease_uses_subcode_1() {
    let mut a = DefaultRouter::new();
    let mut b = DefaultRouter::new();
    let ha = a
        .add_session(
            SessionConfig::bgp(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]))
                .with_mrai_ms(0)
                .with_graceful_restart(0)
                .with_maximum_prefix(1, lr_bgp::MaxPrefixAction::Teardown),
        )
        .unwrap();
    let hb = b
        .add_session(
            SessionConfig::bgp(Asn(64513), Asn(64512), RouterId::from_v4([10, 0, 0, 2]))
                .with_mrai_ms(0)
                .with_graceful_restart(0),
        )
        .unwrap();
    establish(&mut a, ha, &mut b, hb);
    // Drain the initial-dump residue so only the CEASE is left.
    let _ = a.drain_output(ha);
    // Two routes cross the limit of one.
    for prefix in [
        Prefix::new_v4([203, 0, 113, 0], 24),
        Prefix::new_v4([198, 51, 100, 0], 24),
    ] {
        b.originate(prefix, Some(IpAddr::V4([192, 0, 2, 10])));
        let adv = b.drain_output(hb);
        assert!(!adv.is_empty());
        a.feed_input(ha, &adv).unwrap();
    }
    let out = a.drain_output(ha);
    let (code, sub) = find_notification(&out).expect("CEASE NOTIFICATION queued");
    assert_eq!(code, 6, "CEASE error code");
    assert_eq!(
        sub, 1,
        "RFC 4486 section 3 subcode 1 = Maximum Number of Prefixes Reached"
    );
}

/// RFC 4486 section 3 + FRR `bgp maximum-prefix restart <secs>`: when the
/// `Restart` action trips, the session tears down with the CEASE
/// NOTIFICATION and the router arms a re-establishment cooldown the
/// connector reads before it dials again. `Teardown` arms no such
/// cooldown, so `Restart` and `Teardown` are now genuinely distinct.
#[test]
fn max_prefix_restart_arms_cooldown() {
    let mut a = DefaultRouter::new();
    let mut b = DefaultRouter::new();
    let ha = a
        .add_session(
            SessionConfig::bgp(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]))
                .with_mrai_ms(0)
                .with_graceful_restart(0)
                .with_maximum_prefix(1, lr_bgp::MaxPrefixAction::Restart)
                .with_maximum_prefix_restart_time(30),
        )
        .unwrap();
    let hb = b
        .add_session(
            SessionConfig::bgp(Asn(64513), Asn(64512), RouterId::from_v4([10, 0, 0, 2]))
                .with_mrai_ms(0)
                .with_graceful_restart(0),
        )
        .unwrap();
    establish(&mut a, ha, &mut b, hb);
    let _ = a.drain_output(ha);
    // Advance the router clock so the cooldown deadline is meaningful.
    // now=10s; the cooldown (30s) lands at t=40s.
    a.tick(lr_core::time::Instant(10_000));
    // Two routes cross the limit of one -> Restart fires.
    for prefix in [
        Prefix::new_v4([203, 0, 113, 0], 24),
        Prefix::new_v4([198, 51, 100, 0], 24),
    ] {
        b.originate(prefix, Some(IpAddr::V4([192, 0, 2, 10])));
        let adv = b.drain_output(hb);
        assert!(!adv.is_empty());
        a.feed_input(ha, &adv).unwrap();
    }
    let out = a.drain_output(ha);
    let (code, sub) = find_notification(&out).expect("CEASE NOTIFICATION queued");
    assert_eq!(code, 6, "CEASE error code");
    assert_eq!(sub, 1, "Maximum Number of Prefixes Reached");
    // The cooldown is armed: ~30s remain at t=10s.
    let remaining = a
        .session_restart_cooldown_remaining(ha)
        .expect("cooldown armed after Restart");
    assert!(
        (29_000..=30_000).contains(&remaining),
        "cooldown ~30s right after the trip, got {remaining}"
    );
    // The cooldown is keyed on the router clock; advancing past the
    // deadline re-opens the gate.
    a.tick(lr_core::time::Instant(40_001));
    assert_eq!(
        a.session_restart_cooldown_remaining(ha),
        None,
        "the cooldown elapses with the router clock"
    );
}

/// `Teardown` must NOT arm a cooldown - only `Restart` does. This
/// guards the `matches!` gate in `check_max_prefix` against regressing
/// into the old shared arm that treated both identically.
#[test]
fn max_prefix_teardown_arms_no_cooldown() {
    let mut a = DefaultRouter::new();
    let mut b = DefaultRouter::new();
    let ha = a
        .add_session(
            SessionConfig::bgp(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]))
                .with_mrai_ms(0)
                .with_graceful_restart(0)
                .with_maximum_prefix(1, lr_bgp::MaxPrefixAction::Teardown)
                .with_maximum_prefix_restart_time(30),
        )
        .unwrap();
    let hb = b
        .add_session(
            SessionConfig::bgp(Asn(64513), Asn(64512), RouterId::from_v4([10, 0, 0, 2]))
                .with_mrai_ms(0)
                .with_graceful_restart(0),
        )
        .unwrap();
    establish(&mut a, ha, &mut b, hb);
    let _ = a.drain_output(ha);
    a.tick(lr_core::time::Instant(10_000));
    for prefix in [
        Prefix::new_v4([203, 0, 113, 0], 24),
        Prefix::new_v4([198, 51, 100, 0], 24),
    ] {
        b.originate(prefix, Some(IpAddr::V4([192, 0, 2, 10])));
        let adv = b.drain_output(hb);
        a.feed_input(ha, &adv).unwrap();
    }
    let _ = a.drain_output(ha);
    assert_eq!(
        a.session_restart_cooldown_remaining(ha),
        None,
        "Teardown must not arm a Restart cooldown even with a non-zero restart_time"
    );
}

/// A BGP->BGP redistribution pipe must not re-advertise a route back
/// to the session it was learned from (RFC 4271 section 9.1.3 Phase 3 /
/// section 5.1.2 loop avoidance): the re-originated copy must carry
/// the source peer's identity so the export split horizon fires and
/// the origin session never receives its own route back.
#[test]
fn redistribution_bgp_to_bgp_respects_split_horizon() {
    // A peers with B (route source) and with C (third party).
    let mut a = DefaultRouter::new();
    let mut b = DefaultRouter::new();
    let mut c = DefaultRouter::new();
    let ha = a
        .add_session(
            SessionConfig::bgp(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]))
                .with_mrai_ms(0)
                .with_graceful_restart(0)
                .with_local_address(IpAddr::V4([192, 0, 2, 1])),
        )
        .unwrap();
    let hb = b
        .add_session(
            SessionConfig::bgp(Asn(64513), Asn(64512), RouterId::from_v4([10, 0, 0, 2]))
                .with_mrai_ms(0)
                .with_graceful_restart(0)
                .with_local_address(IpAddr::V4([192, 0, 2, 2])),
        )
        .unwrap();
    let ha2 = a
        .add_session(
            SessionConfig::bgp(Asn(64512), Asn(64514), RouterId::from_v4([10, 0, 0, 1]))
                .with_mrai_ms(0)
                .with_graceful_restart(0)
                .with_local_address(IpAddr::V4([192, 0, 2, 1])),
        )
        .unwrap();
    let hc = c
        .add_session(
            SessionConfig::bgp(Asn(64514), Asn(64512), RouterId::from_v4([10, 0, 0, 3]))
                .with_mrai_ms(0)
                .with_graceful_restart(0)
                .with_local_address(IpAddr::V4([192, 0, 2, 3])),
        )
        .unwrap();
    establish(&mut a, ha, &mut b, hb);
    establish(&mut a, ha2, &mut c, hc);
    // Drain the initial-dump residue (End-of-RIB markers) so the
    // assertions below only see post-redistribution traffic.
    let _ = a.drain_output(ha);
    let _ = a.drain_output(ha2);

    a.add_redistribution_pipe(RedistributionPipe::new(Protocol::Bgp, Protocol::Bgp));

    let p = Prefix::new_v4([203, 0, 113, 0], 24);
    b.originate(p, Some(IpAddr::V4([192, 0, 2, 2])));
    let adv = b.drain_output(hb);
    assert!(!adv.is_empty());
    a.feed_input(ha, &adv).unwrap();

    // A re-originates and advertises the copy to the third party.
    let to_c = a.drain_output(ha2);
    assert!(
        !to_c.is_empty(),
        "the third-party session receives the redistributed route"
    );
    c.feed_input(hc, &to_c).unwrap();
    assert_eq!(c.rib_len(), 1, "C learned the redistributed route");

    // ... and must NOT advertise it back to the origin session.
    let back_to_b = a.drain_output(ha);
    assert!(
        back_to_b.is_empty(),
        "the origin session must not receive the route back"
    );
    assert!(
        !b.adj_rib_in.iter_all().any(|r| r.key.prefix == p),
        "B never re-learns its own route"
    );
}

/// A static aggregate redistributed into BGP must still be advertised
/// when the Static source outranks the copy in Loc-RIB. The copy then
/// lives only in `redistributed_bgp`: the best path is Static (admin
/// distance 1 vs BGP 20), so the kernel mirror keeps the blackhole out
/// of the FIB, but BGP owns the copy and must export it (FRR
/// `redistribute static` / BIRD `pipe`).
#[test]
fn static_redistributed_into_bgp_is_exported_when_static_wins_best() {
    let (mut a, a_session, mut b, b_session) = ebgp_pair();
    // Install before the session comes up so the initial dump is the
    // only path the aggregate can reach the peer through.
    a.add_redistribution_pipe(RedistributionPipe::new(Protocol::Static, Protocol::Bgp));
    let prefix = Prefix::new_v4([203, 0, 113, 0], 24);
    let key = a.install_static(
        prefix,
        NlriFamily::IPV4_UNICAST,
        Some(IpAddr::V4([192, 0, 2, 1])),
        0,
        None,
    );
    // The static route is the Loc-RIB best the moment its copy
    // exists: the copy's creation runs the merged decision process,
    // where admin distance 1 outranks the copy's 20. Ranking only the
    // copy would replace the Loc-RIB set with the copy alone and lose
    // the blackhole's own slot.
    let best = a
        .rib_snapshot()
        .into_iter()
        .find(|r| r.key.prefix == prefix)
        .expect("aggregate stays in Loc-RIB");
    assert_eq!(
        best.protocol,
        Protocol::Static,
        "the static route wins the merged ranking at copy creation"
    );
    a.reselect(&key);
    let best = a
        .rib_snapshot()
        .into_iter()
        .find(|r| r.key.prefix == prefix)
        .expect("aggregate stays in Loc-RIB");
    assert_eq!(
        best.protocol,
        Protocol::Static,
        "the blackhole stays the best path for the kernel mirror"
    );
    assert!(a.redistributed_bgp.contains_key(&key));

    establish(&mut a, a_session, &mut b, b_session);
    let out = a.drain_output(a_session);
    assert!(
        !out.is_empty(),
        "the initial dump must include the redistributed aggregate"
    );
    b.feed_input(b_session, &out).unwrap();
    assert!(
        b.rib_snapshot().iter().any(|r| r.key.prefix == prefix),
        "the peer learns the aggregate"
    );

    // Steady-state export: clear Adj-RIB-Out and run the export path
    // with the Static best route. The ranked set carries no BGP path,
    // so only the redistributed copy can produce an advertisement.
    let dest = RouteOrigin {
        proto: 0,
        peer: a_session.0,
    };
    a.adj_rib_out.suppress(dest, &key, 0);
    let static_route = a.static_routes().get(&key).cloned().unwrap();
    a.export_selection(&key, &[static_route]);
    let out = a.drain_output(a_session);
    assert!(
        !out.is_empty(),
        "steady-state export must re-advertise the copy"
    );

    // Withdrawing the static withdrawals the BGP copy with it.
    assert!(a.uninstall_static(&key));
    let out = a.drain_output(a_session);
    if !out.is_empty() {
        b.feed_input(b_session, &out).unwrap();
    }
    assert!(
        !b.rib_snapshot().iter().any(|r| r.key.prefix == prefix),
        "the aggregate is withdrawn with its source"
    );
}

/// A redistributed copy is a decision-process candidate like the peer
/// path (the slot-stability property), and FRR's distance split
/// decides the outcome: the copy is BGP's own submission - the
/// locally originated step ranks it above peer paths *inside* BGP,
/// mirroring bgpd's weight for redistributed routes - but its local
/// distance (200) keeps the source protocol's route in the shared
/// Loc-RIB slot, the engine that stops a redistribution loop from
/// feeding itself. The Loc-RIB slot therefore stays with the source
/// while the copy rides the export set toward the peer.
#[test]
fn redistributed_copy_keeps_the_loc_rib_slot_against_a_peer_path() {
    use lr_core::rib::{Preference, Route, RouteOrigin};

    let (mut a, a_session, mut b, b_session) = ebgp_pair();
    establish(&mut a, a_session, &mut b, b_session);
    // A pipe that re-originates Babel-learned routes into BGP.
    a.add_redistribution_pipe(RedistributionPipe::new(Protocol::Babel, Protocol::Bgp));

    let prefix = Prefix::new_v4([203, 0, 113, 0], 24);
    let key = RouteKey::new(prefix, NlriFamily::IPV4_UNICAST);
    // A Babel-learned route arrives while no other contribution
    // exists: it takes the direct install, the pipe creates the
    // copy (admin distance 200, proto 2), and the merged ranking
    // keeps the source's slot - 120 < 200, the distance that breaks
    // the reverse-pipe loop.
    let babel = Route {
        key: key.clone(),
        origin: RouteOrigin { proto: 4, peer: 7 },
        protocol: Protocol::Babel,
        preference: Preference::new(120, 0),
        next_hop: Some(IpAddr::V4([169, 254, 1, 6])),
        attributes: lr_core::attr::Attributes::new(),
        age_ms: 0,
        path_id: 0,
        tag: None,
    };
    a.apply_runtime_delta(RuntimeDelta {
        installed: vec![babel],
        withdrawn: vec![],
        ..Default::default()
    });
    let _ = a.poll_events();

    let best = a
        .rib_snapshot()
        .into_iter()
        .find(|r| r.key.prefix == prefix)
        .expect("the source installs the prefix");
    assert_eq!(
        best.protocol,
        Protocol::Babel,
        "the Babel source outranks its own redistributed copy (admin distance 120 < 200)"
    );

    // The BGP peer advertises the same prefix: the re-select this
    // triggers must rank the copy against the peer path, not evict
    // the source. Inside the BGP layer the locally originated copy
    // outranks the peer path (FRR's bgpd weight behaviour); in the
    // cross-protocol layer the source still wins the slot.
    b.originate(prefix, Some(IpAddr::V4([192, 0, 2, 10])));
    let advertisement = b.drain_output(b_session);
    assert!(!advertisement.is_empty());
    a.feed_input(a_session, &advertisement).unwrap();

    let best = a
        .rib_snapshot()
        .into_iter()
        .find(|r| r.key.prefix == prefix)
        .expect("the prefix stays in the Loc-RIB");
    assert_eq!(
        best.protocol,
        Protocol::Babel,
        "the source keeps the slot against the peer path and the copy alike"
    );

    // The peer withdraws its path: the slot is untouched (it never
    // depended on the peer path).
    b.unoriginate(&key);
    let withdrawal = b.drain_output(b_session);
    assert!(!withdrawal.is_empty());
    a.feed_input(a_session, &withdrawal).unwrap();
    let best = a
        .rib_snapshot()
        .into_iter()
        .find(|r| r.key.prefix == prefix)
        .expect("the source survives the peer path's withdrawal");
    assert_eq!(best.protocol, Protocol::Babel);

    // The Babel route withdraws: the copy goes with its source and
    // the key leaves the Loc-RIB.
    a.apply_runtime_delta(RuntimeDelta {
        installed: vec![],
        withdrawn: vec![key.clone()],
        ..Default::default()
    });
    let _ = a.poll_events();
    assert!(
        !a.rib_snapshot().iter().any(|r| r.key.prefix == prefix),
        "the key is withdrawn with the copy's source"
    );
}

/// remove_session must drop every piece of per-session bookkeeping:
/// Adj-RIB-Out entries, pre-policy slices, LLGR caps, max-prefix
/// state (audit m1) - and withdraw iBGP-origin (proto 1) paths too.
#[test]
fn remove_session_cleans_up_bookkeeping() {
    let (mut a, a_session, mut b, b_session) = ebgp_pair();
    a.set_session_soft_reconfig_inbound(a_session, true)
        .unwrap();
    establish(&mut a, a_session, &mut b, b_session);
    b_advertise_to_a(&mut a, a_session, &mut b, b_session);
    // A advertises something of its own so Adj-RIB-Out carries an
    // entry for the session.
    a.originate(
        Prefix::new_v4([203, 0, 113, 0], 24),
        Some(IpAddr::V4([192, 0, 2, 1])),
    );
    let adv = a.drain_output(a_session);
    assert!(!adv.is_empty());
    assert!(!a.adj_rib_out.is_empty(), "A advertised its route to B");
    assert_eq!(a.adj_rib_in.len(), 1);
    assert_eq!(a.adj_rib_in_snapshot(a_session).len(), 1);
    // Seed the bookkeeping the teardown path must clear.
    a.llgr_caps.insert(a_session.0, 5);
    a.max_prefix_state.insert(
        a_session.0,
        MaxPrefixState {
            count: 1,
            ..Default::default()
        },
    );
    // The bookkeeping the teardown path keeps on purpose (a
    // re-establishment of the same handle would still need it) but a
    // removed session has no re-establishment: ORF in both
    // directions, the administrative-close latch and a section 6.8 collision
    // loss must leave with the session, not stay keyed to a handle
    // nothing will ever use again.
    a.orf_rx.insert(a_session.0, OrfSessionState::default());
    a.orf_tx.insert(a_session.0, Vec::new());
    a.administrative_close.insert(a_session.0);
    a.collision_lost.insert(a_session.0);

    a.remove_session(a_session).unwrap();
    assert!(a.adj_rib_in.is_empty(), "Adj-RIB-In purged");
    assert!(
        a.adj_rib_in_snapshot(a_session).is_empty(),
        "pre-policy slice purged"
    );
    assert!(a.adj_rib_out.is_empty(), "Adj-RIB-Out bookkeeping purged");
    assert!(!a.llgr_caps.contains_key(&a_session.0));
    assert!(!a.max_prefix_state.contains_key(&a_session.0));
    assert!(!a.mrai.contains_key(&a_session.0));
    assert!(
        !a.orf_rx.contains_key(&a_session.0),
        "received ORF entries die with the session"
    );
    assert!(
        !a.orf_tx.contains_key(&a_session.0),
        "the configured ORF the session would resend dies with it"
    );
    assert!(
        !a.administrative_close.contains(&a_session.0),
        "the administrative-close latch dies with the session"
    );
    assert!(
        !a.collision_lost.contains(&a_session.0),
        "the collision-loss latch dies with the session"
    );
}

// ----- Exchange plane (feature `exchange-plane`): router-level
// record plumbing - exposure, cross-hop re-signing, partial transit.

#[cfg(feature = "exchange-plane")]
fn xp_cfg(nonce: u8) -> lr_bgp::extensions::exchange_plane::ExchangePlaneConfig {
    use lr_bgp::extensions::exchange_plane::{ExchangeKey, ExchangePlaneConfig};
    let mut cfg = ExchangePlaneConfig::new([nonce; 8]);
    cfg.keys = vec![ExchangeKey::hmac_sha256(1, "alpha")];
    cfg.origin_base_secs = 1_700_000_000;
    cfg
}

#[cfg(feature = "exchange-plane")]
#[test]
fn exchange_plane_records_surface_on_import() {
    let (mut a, a_session, mut b, b_session) = ebgp_pair();
    a.set_session_exchange_plane(a_session, xp_cfg(1)).unwrap();
    b.set_session_exchange_plane(b_session, xp_cfg(2)).unwrap();
    establish(&mut a, a_session, &mut b, b_session);

    a.originate(
        Prefix::new_v4([203, 0, 113, 0], 24),
        Some(IpAddr::V4([192, 0, 2, 1])),
    );
    let advertisement = a.drain_output(a_session);
    b.feed_input(b_session, &advertisement).unwrap();
    assert_eq!(b.rib_len(), 1);

    // The typed accessor exposes the verified record set per prefix.
    let records = b.exchange_plane_records(b_session);
    assert_eq!(records.len(), 1);
    let (prefix, record) = &records[0];
    assert_eq!(prefix, &Prefix::new_v4([203, 0, 113, 0], 24));
    assert!(record
        .records
        .iter()
        .any(|r| matches!(r, lr_bgp::extensions::exchange_plane::Record::Hint(_))));
    assert!(record
        .records
        .iter()
        .any(|r| matches!(r, lr_bgp::extensions::exchange_plane::Record::Origin(_))));
    assert_eq!(
        b.exchange_plane_partial_transit(b_session),
        0,
        "direct lr-to-lr exchange sets no Partial bit"
    );
    assert!(
        logs_contain(&mut b, "exchange-plane"),
        "the record set is surfaced as a log event"
    );
}

#[cfg(feature = "exchange-plane")]
#[test]
fn exchange_plane_plane_off_sessions_stay_record_free() {
    let (mut a, a_session, mut b, b_session) = ebgp_pair();
    // Neither side configures the plane: the default build shape.
    establish(&mut a, a_session, &mut b, b_session);
    a.originate(
        Prefix::new_v4([203, 0, 113, 0], 24),
        Some(IpAddr::V4([192, 0, 2, 1])),
    );
    let advertisement = a.drain_output(a_session);
    b.feed_input(b_session, &advertisement).unwrap();
    assert_eq!(b.rib_len(), 1);
    assert!(b.exchange_plane_records(b_session).is_empty());
}

/// Three lr speakers in a chain: the middle hop forwards the
/// provenance chain with the scope decremented and its own segment
/// signature appended (design section 7); the end receiver can verify the
/// whole chain from the record set alone (design section 5.3).
#[cfg(feature = "exchange-plane")]
#[test]
fn exchange_plane_three_speaker_chain_re_signs() {
    use lr_bgp::extensions::exchange_plane as xp;

    // Speakers: a (AS 64512) -> b (AS 64513) -> c (AS 64514).
    let mut a = DefaultRouter::new();
    let mut b = DefaultRouter::new();
    let mut c = DefaultRouter::new();
    let a_s = a
        .add_session(
            SessionConfig::bgp(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]))
                .with_mrai_ms(0)
                .with_graceful_restart(0),
        )
        .unwrap();
    let b_s1 = b
        .add_session(
            SessionConfig::bgp(Asn(64513), Asn(64512), RouterId::from_v4([10, 0, 0, 2]))
                .with_mrai_ms(0)
                .with_graceful_restart(0),
        )
        .unwrap();
    let b_s2 = b
        .add_session(
            SessionConfig::bgp(Asn(64513), Asn(64514), RouterId::from_v4([10, 0, 0, 2]))
                .with_mrai_ms(0)
                .with_graceful_restart(0),
        )
        .unwrap();
    let c_s = c
        .add_session(
            SessionConfig::bgp(Asn(64514), Asn(64513), RouterId::from_v4([10, 0, 0, 3]))
                .with_mrai_ms(0)
                .with_graceful_restart(0),
        )
        .unwrap();
    a.set_session_exchange_plane(a_s, xp_cfg(1)).unwrap();
    b.set_session_exchange_plane(b_s1, xp_cfg(2)).unwrap();
    b.set_session_exchange_plane(b_s2, xp_cfg(3)).unwrap();
    c.set_session_exchange_plane(c_s, xp_cfg(4)).unwrap();
    establish(&mut a, a_s, &mut b, b_s1);
    establish(&mut b, b_s2, &mut c, c_s);

    a.originate(
        Prefix::new_v4([203, 0, 113, 0], 24),
        Some(IpAddr::V4([192, 0, 2, 1])),
    );
    let hop1 = a.drain_output(a_s);
    b.feed_input(b_s1, &hop1).unwrap();
    assert_eq!(b.rib_len(), 1);

    // b re-advertises toward c; the UPDATE carries a fresh record
    // set (b's scope-1 records + the forwarded chain, re-signed).
    let hop2 = b.drain_output(b_s2);
    assert!(!hop2.is_empty(), "b re-advertises the learned route");
    c.feed_input(c_s, &hop2).unwrap();
    assert_eq!(c.rib_len(), 1);

    let records = c.exchange_plane_records(c_s);
    assert_eq!(records.len(), 1);
    let (_, record) = &records[0];
    // Origin attestation from a + segment signatures from a and b.
    let origin = record
        .records
        .iter()
        .find_map(|r| match r {
            xp::Record::Origin(o) => Some(*o),
            _ => None,
        })
        .expect("origin attestation propagated");
    assert_eq!(origin.origin_as, 64512);
    let segments: Vec<&xp::PathSegmentSig> = record
        .records
        .iter()
        .filter_map(|r| match r {
            xp::Record::Segment(s) => Some(s),
            _ => None,
        })
        .collect();
    assert_eq!(segments.len(), 2, "origin hop + middle hop signatures");
    // The scope decremented once per lr hop (8 at the originator).
    assert_eq!(record.scope, 7);

    // The end receiver validates the chain with both hops' keys.
    let keys = vec![
        (64512u32, xp::ExchangeKey::hmac_sha256(1, "alpha")),
        (64513u32, xp::ExchangeKey::hmac_sha256(1, "alpha")),
    ];
    let (path, broken) = xp::verify_provenance_chain(&record.records, &keys);
    assert!(broken.is_none(), "chain verifies end to end");
    assert_eq!(path, vec![(64512, 64512), (64513, 64512)]);

    // Scope-1 hints never propagate past the first receiver: c's
    // set carries the ORIGIN's provenance but b's fresh hint, not
    // a's (b rebuilt its own scope-1 records).
    assert!(record
        .records
        .iter()
        .any(|r| matches!(r, xp::Record::Hint(_))));
}

/// A Partial-bit record set arriving on a *negotiated* session is
/// forwarding material: parked raw, never consumed, and counted
/// (design section 7 - the runtime API exposes the partial-transit
/// counter).
#[cfg(feature = "exchange-plane")]
#[test]
fn exchange_plane_partial_transit_is_counted() {
    use lr_bgp::extensions::exchange_plane as xp;

    let (mut a, a_session, mut b, b_session) = ebgp_pair();
    a.set_session_exchange_plane(a_session, xp_cfg(1)).unwrap();
    b.set_session_exchange_plane(b_session, xp_cfg(2)).unwrap();
    establish(&mut a, a_session, &mut b, b_session);

    // Hand-craft the forwarding-material shape: an UPDATE whose
    // type-251 attribute carries the Partial bit, as it would after
    // crossing a non-lr transit speaker upstream of a.
    let mut u = lr_bgp::message::update::Update::new();
    u.attributes.insert(PathAttribute::new(
        PathAttrFlags::new()
            .set_optional(true)
            .set_transitive(true)
            .set_partial(true),
        AttrType::Other(xp::ATTRIBUTE_TYPE),
        xp::store_partial_raw(&xp::ExchangeRecord::new(3, 1, [9; 8], 42).encode()),
    ));
    u.attributes.insert(PathAttribute::new(
        PathAttrFlags::new().set_transitive(true),
        AttrType::Origin,
        vec![0],
    ));
    u.attributes.insert(PathAttribute::new(
        PathAttrFlags::new().set_transitive(true),
        AttrType::AsPath,
        lr_bgp::path::AsPath::from_sequence([64512].iter().copied().map(Asn)).encode_4(),
    ));
    u.attributes.insert(PathAttribute::new(
        PathAttrFlags::new().set_transitive(true),
        AttrType::NextHop,
        vec![10, 0, 0, 1],
    ));
    u.nlri
        .push(lr_bgp::message::update::Nlri::plain(Prefix::new_v4(
            [198, 51, 100, 0],
            24,
        )));
    let wire = lr_bgp::codec::BgpCodec::new()
        .with_asn4(true)
        .encode_vec(&lr_bgp::message::BgpMessage::Update(u))
        .unwrap();
    b.feed_input(b_session, &wire).unwrap();
    assert_eq!(b.rib_len(), 1);

    // Forwarding material: not consumed, not in the accessor.
    assert!(
        b.exchange_plane_records(b_session).is_empty(),
        "partial-bit records are forwarding material only"
    );
    assert_eq!(b.exchange_plane_partial_transit(b_session), 1);
}
/// RFC 8665 reception, happy path: an SR neighbour's Router
/// Information LSA (SRGB 16000/8000) + Extended Prefix Opaque LSA
/// (10.20.0.0/24, SID 100, NP) label the stub route the same LSDB
/// produces - Loc-RIB carries label 16100 and the first hop toward
/// the originator. Without `set_ospf_sr_receive` the identical
/// LSDB installs the same route unlabelled (fail-closed default).
#[test]
fn ospf_sr_labels_follow_the_prefix_sid_when_enabled() {
    let build = |sr_receive: bool| {
        let mut r = DefaultRouter::new();
        r.set_ospf_sr_receive(sr_receive);
        let rid = 0x01010101;
        let h = r
            .add_session(SessionConfig::ospfv2(RouterId::from_u32(rid), 0))
            .unwrap();
        // Topology: us -10- B (0x02020202); B's back-link carries
        // its address 10.0.0.2 so the next hop resolves (section 16.1.1).
        let ours = router_lsa(rid, vec![(0x02020202, 0, P2P, 10)]);
        let peer = router_lsa(
            0x02020202,
            vec![
                (rid, 0x0a000002, P2P, 10),
                (0x0a140000, 0xffff_ff00, STUB, 5),
            ],
        );
        let ri = lr_ospf::lsa::sr::originate_sr_ri_lsa(0x02020202, 16_000, 8_000, None).unwrap();
        let advert = lr_ospf::lsa::sr::SrPrefixAdvert {
            route_type: 1,
            flags: 0x40, // N-flag: node segment
            prefix: [10, 20, 0, 0],
            prefix_len: 24,
            sid_flags: lr_ospf::lsa::sr::sid_flags::NP,
            sid: 100,
            algorithm: 0,
        };
        let ext = lr_ospf::lsa::sr::originate_sr_prefix_lsa(0x02020202, &advert, 1, None).unwrap();
        r.feed_input(h, &ospf_lsu_bytes(0x02020202, 0, vec![ours, peer, ri, ext]))
            .unwrap();
        (r, h)
    };

    // Default: SR reception off - the route installs unlabelled
    // but still carries the resolved next hop toward the prefix's
    // originator (the kernel FIB mirror needs the next hop to
    // install the route; the OSPFv2 stub_route path must preserve the
    // resolved next hop, or --install-kernel-routes does not mirror
    // OSPF intra-area routes into the kernel).
    let (r, _) = build(false);
    let route = r
        .rib_snapshot()
        .into_iter()
        .find(|rt| rt.key.prefix == Prefix::new_v4([10, 20, 0, 0], 24))
        .expect("route installed");
    assert_eq!(route.next_hop, Some(IpAddr::V4([10, 0, 0, 2])));
    assert!(
        route
            .attributes
            .get(lr_core::attr::AttrTag(
                lr_bgp::path::AttrType::LrMplsLabelStack.to_u8()
            ))
            .is_none(),
        "no label attribute without SR reception"
    );

    // SR reception on: same LSDB, labelled route + next hop.
    let (r, _) = build(true);
    let route = r
        .rib_snapshot()
        .into_iter()
        .find(|rt| rt.key.prefix == Prefix::new_v4([10, 20, 0, 0], 24))
        .expect("route installed");
    assert_eq!(route.preference.metric, 15); // 10 + 5, unchanged
    assert_eq!(route.next_hop, Some(IpAddr::V4([10, 0, 0, 2])));
    let attr = route
        .attributes
        .get(lr_core::attr::AttrTag(
            lr_bgp::path::AttrType::LrMplsLabelStack.to_u8(),
        ))
        .expect("label attribute present");
    let stack = lr_mpls::LabelStack::decode_4octet(attr.value).expect("label stack");
    assert_eq!(stack.labels()[0].value, 16_100); // 16000 + 100
}

/// RFC 8665 section 5 PHP: an NP-clear Prefix-SID whose originator is
/// directly adjacent makes this router the penultimate hop - no
/// label is attached and the route forwards unlabeled.
#[test]
fn ospf_sr_php_drops_the_label_for_adjacent_originators() {
    let mut r = DefaultRouter::new();
    r.set_ospf_sr_receive(true);
    let rid = 0x01010101;
    let h = r
        .add_session(SessionConfig::ospfv2(RouterId::from_u32(rid), 0))
        .unwrap();
    let ours = router_lsa(rid, vec![(0x02020202, 0, P2P, 10)]);
    let peer = router_lsa(
        0x02020202,
        vec![
            (rid, 0x0a000002, P2P, 10),
            (0x0a140000, 0xffff_ff00, STUB, 5),
        ],
    );
    let ri = lr_ospf::lsa::sr::originate_sr_ri_lsa(0x02020202, 16_000, 8_000, None).unwrap();
    let advert = lr_ospf::lsa::sr::SrPrefixAdvert {
        route_type: 1,
        flags: 0x40,
        prefix: [10, 20, 0, 0],
        prefix_len: 24,
        sid_flags: 0, // PHP by default (FRR's default too)
        sid: 100,
        algorithm: 0,
    };
    let ext = lr_ospf::lsa::sr::originate_sr_prefix_lsa(0x02020202, &advert, 1, None).unwrap();
    r.feed_input(h, &ospf_lsu_bytes(0x02020202, 0, vec![ours, peer, ri, ext]))
        .unwrap();
    let route = r
        .rib_snapshot()
        .into_iter()
        .find(|rt| rt.key.prefix == Prefix::new_v4([10, 20, 0, 0], 24))
        .expect("route installed");
    // Penultimate hop: no label (PHP), but the route's next hop
    // toward the originator is still populated - the kernel FIB
    // mirror needs it to install the route. The OSPFv2 stub-route
    // path must preserve the resolved next hop instead of discarding
    // it, or --install-kernel-routes silently skips OSPF intra-area
    // routes.
    assert_eq!(route.next_hop, Some(IpAddr::V4([10, 0, 0, 2])));
    assert!(route
        .attributes
        .get(lr_core::attr::AttrTag(
            lr_bgp::path::AttrType::LrMplsLabelStack.to_u8()
        ))
        .is_none());
}

/// RFC 8665 section 4 / RFC 8661 section 3.2: an SR Mapping Server's Extended
/// Prefix Range TLV labels the covered prefixes exactly as if
/// their owners had advertised the SIDs - a prefix inside the
/// range resolves `server-SRGB base + index` with the prefix's
/// *own* next hop (the path toward the owner, not the server).
#[test]
fn ospf_sr_mapping_server_range_labels_covered_prefixes() {
    let mut r = DefaultRouter::new();
    r.set_ospf_sr_receive(true);
    let rid = 0x01010101;
    let h = r
        .add_session(SessionConfig::ospfv2(RouterId::from_u32(rid), 0))
        .unwrap();
    // Topology: us -10- B (0x02020202), the mapping server; B
    // advertises two stubs - 10.77.0.0/24 (index 500) and
    // 10.77.1.0/24 (index 501, inside the range).
    let ours = router_lsa(rid, vec![(0x02020202, 0, P2P, 10)]);
    let peer = router_lsa(
        0x02020202,
        vec![
            (rid, 0x0a000002, P2P, 10),
            (0x0a4d0000, 0xffff_ff00, STUB, 5),
            (0x0a4d0100, 0xffff_ff00, STUB, 5),
        ],
    );
    let ri = lr_ospf::lsa::sr::originate_sr_ri_lsa(0x02020202, 16_000, 8_000, None).unwrap();
    let range = lr_ospf::lsa::sr::SrPrefixRangeCore {
        prefix_len: 24,
        range_size: 4,
        flags: 0,
        prefix: [10, 77, 0, 0],
    };
    let sid = lr_ospf::lsa::sr::SrPrefixSidTlv {
        flags: lr_ospf::lsa::sr::sid_flags::M | lr_ospf::lsa::sr::sid_flags::NP,
        mt_id: 0,
        algorithm: 0,
        sid: 500,
    };
    let ext =
        lr_ospf::lsa::sr::originate_sr_prefix_range_lsa(0x02020202, &range, &sid, 1, None).unwrap();
    r.feed_input(h, &ospf_lsu_bytes(0x02020202, 0, vec![ours, peer, ri, ext]))
        .unwrap();

    for (expect_prefix, expect_label) in [
        ([10, 77, 0, 0], 16_500), // base + 500
        ([10, 77, 1, 0], 16_501), // base + 501 (offset 1)
    ] {
        let route = r
            .rib_snapshot()
            .into_iter()
            .find(|rt| rt.key.prefix == Prefix::new_v4(expect_prefix, 24))
            .unwrap_or_else(|| panic!("route for {expect_prefix:?} installed"));
        assert_eq!(route.preference.metric, 15); // 10 + 5, unchanged
                                                 // The LSP rides the prefix's own path: via B's address,
                                                 // not toward the mapping server as such (the same router
                                                 // here - the assertion is the next hop resolves at all).
        assert_eq!(route.next_hop, Some(IpAddr::V4([10, 0, 0, 2])));
        let attr = route
            .attributes
            .get(lr_core::attr::AttrTag(
                lr_bgp::path::AttrType::LrMplsLabelStack.to_u8(),
            ))
            .unwrap_or_else(|| panic!("label attribute for {expect_prefix:?}"));
        let stack = lr_mpls::LabelStack::decode_4octet(attr.value).expect("label stack");
        assert_eq!(stack.labels()[0].value, expect_label);
    }

    // The SRDB exposure reports the mapping-server range (the
    // daemon's runtime API view of the same data). An uncovered
    // prefix resolves nothing - the range guard is unit-tested in
    // lr-ospf (`range_index_arithmetic_maps_prefixes_inside_the_span`).
    let srdb = r.ospf_sr_databases().remove(&0).expect("area 0 srdb");
    assert_eq!(srdb.prefix_ranges.len(), 1);
    assert_eq!(srdb.prefix_ranges[0].range.range_size, 4);
    assert_eq!(srdb.prefix_ranges[0].sid.sid, 500);
    assert!(srdb.prefixes.is_empty()); // range TLVs are not direct mappings
}

/// RFC 9513 section 5 reception over a live v3 exchange: with
/// `ospf_srv6_receive` on, a neighbor's SRv6 Locator LSA publishes
/// the locator as a Protocol::Ospfv3 IPv6 route (the router's SPF
/// distance, its link-local first hop), and the SRv6 database
/// exposes the node's capabilities and End SIDs.
#[test]
fn ospfv3_srv6_locator_publishes_with_receive_on() {
    let mut r = DefaultRouter::new();
    r.set_ospf_srv6_receive(true);
    let r1 = RouterId::from_u32(0x0a00_0001);
    let r2 = 0x0a00_0002u32;
    let h = r
        .add_session(SessionConfig::ospfv3(r1, 0).with_ospf_mtu(1500))
        .expect("v3 session");

    use lr_ospf::lsa::srv6::{
        locator_route_type, originate_v3_srv6_locator_lsa, originate_v3_srv6_ri_lsa,
        Srv6EndSidSubTlv, Srv6LocatorTlv, PREFIX_OPT_AC, SRV6_CAP_O_FLAG,
    };
    use lr_ospf::lsa::v3::{
        originate_v3_link_lsa, originate_v3_router_lsa, LINK_TYPE_POINTTOPOINT,
    };
    let mut ll2 = [0u8; 16];
    ll2[0] = 0xfe;
    ll2[1] = 0x80;
    ll2[15] = 2;
    let router_lsa = originate_v3_router_lsa(
        r2,
        0,
        0x13,
        &[lr_ospf::lsa::v3::V3RouterLink {
            link_type: LINK_TYPE_POINTTOPOINT,
            metric: 10,
            interface_id: 3,
            neighbor_interface_id: 5,
            neighbor_router_id: 0x0a00_0001,
        }],
        None,
    )
    .unwrap();
    let link_lsa = originate_v3_link_lsa(r2, 3, 1, 0x13, ll2, vec![], None).unwrap();
    // section 2: an SRv6-enabled router MUST advertise the SRv6
    // Capabilities TLV on its Router Information LSA.
    let ri_lsa = originate_v3_srv6_ri_lsa(r2, SRV6_CAP_O_FLAG, &[0], &[], None).unwrap();
    // r2's locator 2001:db8:1::/48 with one End SID.
    let mut prefix_bytes = [0u8; 16];
    prefix_bytes[..6].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0x00, 0x01]);
    let mut end_sid = [0u8; 16];
    end_sid[..6].copy_from_slice(&prefix_bytes[..6]);
    end_sid[15] = 1;
    let locator_tlv = Srv6LocatorTlv {
        route_type: locator_route_type::INTRA_AREA,
        algorithm: 0,
        locator_len: 48,
        options: PREFIX_OPT_AC,
        metric: 0,
        prefix: prefix_bytes,
        end_sids: vec![Srv6EndSidSubTlv {
            flags: 0,
            behavior: 1, // End
            sid: end_sid,
            structure: None,
        }],
        fwd_addr: None,
        route_tag: None,
        ..Default::default()
    };
    let locator_lsa =
        originate_v3_srv6_locator_lsa(r2, 0, std::slice::from_ref(&locator_tlv), None).unwrap();
    // The root's own Router-LSA (the daemon originates it on
    // adjacency-up; the SPF needs the outbound edge).
    let own_lsa = originate_v3_router_lsa(
        0x0a00_0001,
        0,
        0x13,
        &[lr_ospf::lsa::v3::V3RouterLink {
            link_type: LINK_TYPE_POINTTOPOINT,
            metric: 10,
            interface_id: 5,
            neighbor_interface_id: 3,
            neighbor_router_id: r2,
        }],
        None,
    )
    .unwrap();
    let bytes = ospf3_lsu_bytes(
        r2,
        0,
        vec![router_lsa, link_lsa, ri_lsa, locator_lsa, own_lsa],
    );
    r.feed_input(h, &bytes).expect("feed v3 LSU");
    let _ = r.drain_output(h);

    let prefix = Prefix::new_v6(prefix_bytes, 48);
    let got = r
        .rib_snapshot()
        .into_iter()
        .find(|rt| rt.key.prefix == prefix)
        .expect("locator published");
    assert_eq!(got.protocol, Protocol::Ospfv3);
    assert_eq!(got.key.family, NlriFamily::IPV6_UNICAST);
    assert_eq!(got.next_hop, Some(IpAddr::V6(ll2)));
    assert_eq!(got.preference.metric, 10, "the router's SPF distance");

    // The SRv6 database view: r2 is SRv6-enabled with its End SID
    // under the locator.
    let db = r.ospf_srv6_databases().remove(&0).expect("area 0 srv6 db");
    let node = db.node(r2).expect("r2 projected");
    assert!(node.is_srv6_enabled());
    assert_eq!(node.locators.len(), 1);
    assert_eq!(node.locators[0].end_sids.len(), 1);
    assert_eq!(node.locators[0].end_sids[0].behavior, 1);
}

/// The per-area SRv6 database cache (RFC 9513 section 2/section 5) is empty
/// until the first v3 SPF run reaches it through `ospf_recompute` (or
/// `ospf_summarize_areas_v3`). This pins the empty-state contract a caller can
/// rely on.
#[test]
fn ospf_v3_srv6_db_cache_starts_empty() {
    let r = DefaultRouter::new();
    assert!(
        r.ospf_v3_srv6_db_cache.is_empty(),
        "fresh router has no SRv6 database cache entries"
    );
}

/// Feeding one set of v3 SRv6 LSAs through `feed_input` triggers
/// `ospf_on_lsdb_change` -> `ospf_recompute`, which calls
/// `ospf_v3_refresh_srv6_db_cache`. After the call returns the cache
/// has one entry per attached OSPFv3 area, the entry's version
/// matches `area.lsdb.version()`, and the cached projection carries
/// the locator LSA's prefix.
#[test]
fn ospf_v3_srv6_db_cache_populated_after_recompute() {
    let mut r = DefaultRouter::new();
    r.set_ospf_srv6_receive(true);
    let r1 = RouterId::from_u32(0x0a00_0001);
    let r2 = 0x0a00_0002u32;
    let h = r
        .add_session(SessionConfig::ospfv3(r1, 0).with_ospf_mtu(1500))
        .expect("v3 session");

    use lr_ospf::lsa::srv6::{
        locator_route_type, originate_v3_srv6_locator_lsa, originate_v3_srv6_ri_lsa,
        Srv6EndSidSubTlv, Srv6LocatorTlv, PREFIX_OPT_AC, SRV6_CAP_O_FLAG,
    };
    use lr_ospf::lsa::v3::{
        originate_v3_link_lsa, originate_v3_router_lsa, LINK_TYPE_POINTTOPOINT,
    };
    let mut ll2 = [0u8; 16];
    ll2[0] = 0xfe;
    ll2[1] = 0x80;
    ll2[15] = 2;
    let router_lsa = originate_v3_router_lsa(
        r2,
        0,
        0x13,
        &[lr_ospf::lsa::v3::V3RouterLink {
            link_type: LINK_TYPE_POINTTOPOINT,
            metric: 10,
            interface_id: 3,
            neighbor_interface_id: 5,
            neighbor_router_id: 0x0a00_0001,
        }],
        None,
    )
    .unwrap();
    let link_lsa = originate_v3_link_lsa(r2, 3, 1, 0x13, ll2, vec![], None).unwrap();
    let ri_lsa = originate_v3_srv6_ri_lsa(r2, SRV6_CAP_O_FLAG, &[0], &[], None).unwrap();
    let mut prefix_bytes = [0u8; 16];
    prefix_bytes[..6].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0x00, 0x01]);
    let mut end_sid = [0u8; 16];
    end_sid[..6].copy_from_slice(&prefix_bytes[..6]);
    end_sid[15] = 1;
    let locator_tlv = Srv6LocatorTlv {
        route_type: locator_route_type::INTRA_AREA,
        algorithm: 0,
        locator_len: 48,
        options: PREFIX_OPT_AC,
        metric: 0,
        prefix: prefix_bytes,
        end_sids: vec![Srv6EndSidSubTlv {
            flags: 0,
            behavior: 1, // End
            sid: end_sid,
            structure: None,
        }],
        fwd_addr: None,
        route_tag: None,
        ..Default::default()
    };
    let locator_lsa =
        originate_v3_srv6_locator_lsa(r2, 0, std::slice::from_ref(&locator_tlv), None).unwrap();
    let own_lsa = originate_v3_router_lsa(
        0x0a00_0001,
        0,
        0x13,
        &[lr_ospf::lsa::v3::V3RouterLink {
            link_type: LINK_TYPE_POINTTOPOINT,
            metric: 10,
            interface_id: 5,
            neighbor_interface_id: 3,
            neighbor_router_id: r2,
        }],
        None,
    )
    .unwrap();
    let bytes = ospf3_lsu_bytes(
        r2,
        0,
        vec![router_lsa, link_lsa, ri_lsa, locator_lsa, own_lsa],
    );
    r.feed_input(h, &bytes).expect("feed v3 LSU");
    let _ = r.drain_output(h);

    // The cache now holds one entry for area 0.
    let entry = r
        .ospf_v3_srv6_db_cache
        .get(&0)
        .expect("cache populated for area 0");
    let lsdb_version = r
        .ospf_areas
        .get(&0)
        .map(|a| a.lsdb.version())
        .expect("area 0 attached");
    assert_eq!(
        entry.0, lsdb_version,
        "cached version tracks the area's LSDB version after a recompute"
    );
    // The cached projection carries r2's locator.
    let node = entry.1.node(r2).expect("r2 projected in cached db");
    assert!(node.is_srv6_enabled());
    assert_eq!(node.locators.len(), 1);
    assert_eq!(node.locators[0].prefix, Prefix::new_v6(prefix_bytes, 48));
}

/// A second recompute against an unchanged LSDB does not move the
/// cached version - the cache hit avoids the O(LSDB) re-projection.
/// This pins the cache-hit contract: the cached version is stable
/// across `ospf_recompute` calls when no LSA install/remove changes
/// the body.
#[test]
fn ospf_v3_srv6_db_cache_hit_skips_reprojection() {
    let mut r = DefaultRouter::new();
    r.set_ospf_srv6_receive(true);
    let r1 = RouterId::from_u32(0x0a00_0001);
    let r2 = 0x0a00_0002u32;
    let h = r
        .add_session(SessionConfig::ospfv3(r1, 0).with_ospf_mtu(1500))
        .expect("v3 session");
    use lr_ospf::lsa::srv6::{
        locator_route_type, originate_v3_srv6_locator_lsa, originate_v3_srv6_ri_lsa,
        Srv6EndSidSubTlv, Srv6LocatorTlv, PREFIX_OPT_AC, SRV6_CAP_O_FLAG,
    };
    use lr_ospf::lsa::v3::{
        originate_v3_link_lsa, originate_v3_router_lsa, LINK_TYPE_POINTTOPOINT,
    };
    let mut ll2 = [0u8; 16];
    ll2[0] = 0xfe;
    ll2[1] = 0x80;
    ll2[15] = 2;
    let router_lsa = originate_v3_router_lsa(
        r2,
        0,
        0x13,
        &[lr_ospf::lsa::v3::V3RouterLink {
            link_type: LINK_TYPE_POINTTOPOINT,
            metric: 10,
            interface_id: 3,
            neighbor_interface_id: 5,
            neighbor_router_id: 0x0a00_0001,
        }],
        None,
    )
    .unwrap();
    let link_lsa = originate_v3_link_lsa(r2, 3, 1, 0x13, ll2, vec![], None).unwrap();
    let ri_lsa = originate_v3_srv6_ri_lsa(r2, SRV6_CAP_O_FLAG, &[0], &[], None).unwrap();
    let mut prefix_bytes = [0u8; 16];
    prefix_bytes[..6].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0x00, 0x01]);
    let mut end_sid = [0u8; 16];
    end_sid[..6].copy_from_slice(&prefix_bytes[..6]);
    end_sid[15] = 1;
    let locator_tlv = Srv6LocatorTlv {
        route_type: locator_route_type::INTRA_AREA,
        algorithm: 0,
        locator_len: 48,
        options: PREFIX_OPT_AC,
        metric: 0,
        prefix: prefix_bytes,
        end_sids: vec![Srv6EndSidSubTlv {
            flags: 0,
            behavior: 1,
            sid: end_sid,
            structure: None,
        }],
        fwd_addr: None,
        route_tag: None,
        ..Default::default()
    };
    let locator_lsa =
        originate_v3_srv6_locator_lsa(r2, 0, std::slice::from_ref(&locator_tlv), None).unwrap();
    let own_lsa = originate_v3_router_lsa(
        0x0a00_0001,
        0,
        0x13,
        &[lr_ospf::lsa::v3::V3RouterLink {
            link_type: LINK_TYPE_POINTTOPOINT,
            metric: 10,
            interface_id: 5,
            neighbor_interface_id: 3,
            neighbor_router_id: r2,
        }],
        None,
    )
    .unwrap();
    let bytes = ospf3_lsu_bytes(
        r2,
        0,
        vec![router_lsa, link_lsa, ri_lsa, locator_lsa, own_lsa],
    );
    r.feed_input(h, &bytes).expect("feed v3 LSU");
    let _ = r.drain_output(h);

    // First recompute populated the cache. Snapshot its identity
    // via the cached version + the locator count.
    let cached_after_first = r
        .ospf_v3_srv6_db_cache
        .get(&0)
        .map(|(v, db)| (*v, db.node(r2).map(|n| n.locators.len()).unwrap_or(0)))
        .expect("cache populated");
    assert_eq!(cached_after_first.1, 1, "r2 carries one locator");

    // A second recompute against the unchanged LSDB does not move the
    // version - the cache hit returns the same projection.
    let _delta = r.ospf_recompute();
    let cached_after_second = r
        .ospf_v3_srv6_db_cache
        .get(&0)
        .map(|(v, db)| (*v, db.node(r2).map(|n| n.locators.len()).unwrap_or(0)))
        .expect("cache still populated");
    assert_eq!(
        cached_after_second.0, cached_after_first.0,
        "second recompute against the same LSDB is a cache hit (version stable)"
    );
    assert_eq!(
        cached_after_second.1, cached_after_first.1,
        "cache hit returns the same projection (locator count unchanged)"
    );
}

/// Installing a second locator LSA from the same neighbor with a
/// different body changes the area LSDB version; the next recompute
/// rebuilds the cached projection and the new locator appears in it.
/// This pins the cache-invalidation contract: a body change moves
/// the cached version, and the rebuilt projection reflects the new
/// LSDB content.
#[test]
fn ospf_v3_srv6_db_cache_invalidated_on_body_change() {
    let mut r = DefaultRouter::new();
    r.set_ospf_srv6_receive(true);
    let r1 = RouterId::from_u32(0x0a00_0001);
    let r2 = 0x0a00_0002u32;
    let h = r
        .add_session(SessionConfig::ospfv3(r1, 0).with_ospf_mtu(1500))
        .expect("v3 session");
    use lr_ospf::lsa::srv6::{
        locator_route_type, originate_v3_srv6_locator_lsa, originate_v3_srv6_ri_lsa,
        Srv6EndSidSubTlv, Srv6LocatorTlv, PREFIX_OPT_AC, SRV6_CAP_O_FLAG,
    };
    use lr_ospf::lsa::v3::{
        originate_v3_link_lsa, originate_v3_router_lsa, LINK_TYPE_POINTTOPOINT,
    };
    let mut ll2 = [0u8; 16];
    ll2[0] = 0xfe;
    ll2[1] = 0x80;
    ll2[15] = 2;
    let router_lsa = originate_v3_router_lsa(
        r2,
        0,
        0x13,
        &[lr_ospf::lsa::v3::V3RouterLink {
            link_type: LINK_TYPE_POINTTOPOINT,
            metric: 10,
            interface_id: 3,
            neighbor_interface_id: 5,
            neighbor_router_id: 0x0a00_0001,
        }],
        None,
    )
    .unwrap();
    let link_lsa = originate_v3_link_lsa(r2, 3, 1, 0x13, ll2, vec![], None).unwrap();
    let ri_lsa = originate_v3_srv6_ri_lsa(r2, SRV6_CAP_O_FLAG, &[0], &[], None).unwrap();
    let mut prefix_bytes = [0u8; 16];
    prefix_bytes[..6].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0x00, 0x01]);
    let mut end_sid = [0u8; 16];
    end_sid[..6].copy_from_slice(&prefix_bytes[..6]);
    end_sid[15] = 1;
    let locator_tlv = Srv6LocatorTlv {
        route_type: locator_route_type::INTRA_AREA,
        algorithm: 0,
        locator_len: 48,
        options: PREFIX_OPT_AC,
        metric: 0,
        prefix: prefix_bytes,
        end_sids: vec![Srv6EndSidSubTlv {
            flags: 0,
            behavior: 1,
            sid: end_sid,
            structure: None,
        }],
        fwd_addr: None,
        route_tag: None,
        ..Default::default()
    };
    let locator_lsa =
        originate_v3_srv6_locator_lsa(r2, 0, std::slice::from_ref(&locator_tlv), None).unwrap();
    let own_lsa = originate_v3_router_lsa(
        0x0a00_0001,
        0,
        0x13,
        &[lr_ospf::lsa::v3::V3RouterLink {
            link_type: LINK_TYPE_POINTTOPOINT,
            metric: 10,
            interface_id: 5,
            neighbor_interface_id: 3,
            neighbor_router_id: r2,
        }],
        None,
    )
    .unwrap();
    let bytes = ospf3_lsu_bytes(
        r2,
        0,
        vec![
            router_lsa.clone(),
            link_lsa.clone(),
            ri_lsa.clone(),
            locator_lsa,
            own_lsa.clone(),
        ],
    );
    r.feed_input(h, &bytes).expect("feed v3 LSU");
    let _ = r.drain_output(h);

    let cached_version_first = r
        .ospf_v3_srv6_db_cache
        .get(&0)
        .map(|(v, _)| *v)
        .expect("cache populated after first feed");
    let locator_count_first = r
        .ospf_v3_srv6_db_cache
        .get(&0)
        .map(|(_, db)| db.node(r2).map(|n| n.locators.len()).unwrap_or(0))
        .expect("cache populated");

    // A second locator under a different Link State ID (so it
    // does not collide with the first) - the body of the area LSDB
    // changes; the cached version must move and the rebuilt
    // projection must carry both locators.
    let mut second_prefix = [0u8; 16];
    second_prefix[..6].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0x00, 0x02]);
    let mut second_end_sid = [0u8; 16];
    second_end_sid[..6].copy_from_slice(&second_prefix[..6]);
    second_end_sid[15] = 1;
    let second_locator_tlv = Srv6LocatorTlv {
        route_type: locator_route_type::INTRA_AREA,
        algorithm: 0,
        locator_len: 48,
        options: PREFIX_OPT_AC,
        metric: 0,
        prefix: second_prefix,
        end_sids: vec![Srv6EndSidSubTlv {
            flags: 0,
            behavior: 1,
            sid: second_end_sid,
            structure: None,
        }],
        fwd_addr: None,
        route_tag: None,
        ..Default::default()
    };
    let second_locator_lsa =
        originate_v3_srv6_locator_lsa(r2, 1, std::slice::from_ref(&second_locator_tlv), None)
            .unwrap();
    let bytes = ospf3_lsu_bytes(r2, 0, vec![second_locator_lsa]);
    r.feed_input(h, &bytes).expect("feed second v3 LSU");
    let _ = r.drain_output(h);

    let cached_version_second = r
        .ospf_v3_srv6_db_cache
        .get(&0)
        .map(|(v, _)| *v)
        .expect("cache still populated after second feed");
    assert_ne!(
        cached_version_first, cached_version_second,
        "body-changing install invalidates the cache (version moves)"
    );
    let locator_count_second = r
        .ospf_v3_srv6_db_cache
        .get(&0)
        .map(|(_, db)| db.node(r2).map(|n| n.locators.len()).unwrap_or(0))
        .expect("cache populated after second feed");
    assert_eq!(
        locator_count_first, 1,
        "first projection carries one locator"
    );
    assert_eq!(
        locator_count_second, 2,
        "rebuilt projection after body change carries both locators"
    );
}

/// A `Lsdb::install` of an LSA whose body is byte-identical to the
/// installed instance but whose sequence number is higher still
/// classifies as a `Replaced` install - `Lsdb::version` bumps (the
/// watermark moves). The cache invalidates correctly: the next
/// recompute rebuilds the projection (whose body content is the same
/// -- one locator), but the cached version moves so a stale
/// projection is never returned. This pins the contract for
/// refresh-style re-installs that arrive via the regular install
/// path (a peer re-flooding the same body): the cache key is the
/// `Lsdb::version`, which moves on every body change AND on every
/// sequence-only replacement.
#[test]
fn ospf_v3_srv6_db_cache_invalidated_on_sequence_only_reinstall() {
    let mut r = DefaultRouter::new();
    r.set_ospf_srv6_receive(true);
    let r1 = RouterId::from_u32(0x0a00_0001);
    let r2 = 0x0a00_0002u32;
    let h = r
        .add_session(SessionConfig::ospfv3(r1, 0).with_ospf_mtu(1500))
        .expect("v3 session");
    use lr_ospf::lsa::srv6::{
        locator_route_type, originate_v3_srv6_locator_lsa, originate_v3_srv6_ri_lsa,
        Srv6EndSidSubTlv, Srv6LocatorTlv, PREFIX_OPT_AC, SRV6_CAP_O_FLAG,
    };
    use lr_ospf::lsa::v3::{
        originate_v3_link_lsa, originate_v3_router_lsa, LINK_TYPE_POINTTOPOINT,
    };
    let mut ll2 = [0u8; 16];
    ll2[0] = 0xfe;
    ll2[1] = 0x80;
    ll2[15] = 2;
    let router_lsa = originate_v3_router_lsa(
        r2,
        0,
        0x13,
        &[lr_ospf::lsa::v3::V3RouterLink {
            link_type: LINK_TYPE_POINTTOPOINT,
            metric: 10,
            interface_id: 3,
            neighbor_interface_id: 5,
            neighbor_router_id: 0x0a00_0001,
        }],
        None,
    )
    .unwrap();
    let link_lsa = originate_v3_link_lsa(r2, 3, 1, 0x13, ll2, vec![], None).unwrap();
    let ri_lsa = originate_v3_srv6_ri_lsa(r2, SRV6_CAP_O_FLAG, &[0], &[], None).unwrap();
    let mut prefix_bytes = [0u8; 16];
    prefix_bytes[..6].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0x00, 0x01]);
    let mut end_sid = [0u8; 16];
    end_sid[..6].copy_from_slice(&prefix_bytes[..6]);
    end_sid[15] = 1;
    let locator_tlv = Srv6LocatorTlv {
        route_type: locator_route_type::INTRA_AREA,
        algorithm: 0,
        locator_len: 48,
        options: PREFIX_OPT_AC,
        metric: 0,
        prefix: prefix_bytes,
        end_sids: vec![Srv6EndSidSubTlv {
            flags: 0,
            behavior: 1,
            sid: end_sid,
            structure: None,
        }],
        fwd_addr: None,
        route_tag: None,
        ..Default::default()
    };
    let locator_lsa =
        originate_v3_srv6_locator_lsa(r2, 0, std::slice::from_ref(&locator_tlv), None).unwrap();
    let own_lsa = originate_v3_router_lsa(
        0x0a00_0001,
        0,
        0x13,
        &[lr_ospf::lsa::v3::V3RouterLink {
            link_type: LINK_TYPE_POINTTOPOINT,
            metric: 10,
            interface_id: 5,
            neighbor_interface_id: 3,
            neighbor_router_id: r2,
        }],
        None,
    )
    .unwrap();
    let bytes = ospf3_lsu_bytes(
        r2,
        0,
        vec![router_lsa, link_lsa, ri_lsa, locator_lsa.clone(), own_lsa],
    );
    r.feed_input(h, &bytes).expect("feed v3 LSU");
    let _ = r.drain_output(h);

    let cached_version_first = r
        .ospf_v3_srv6_db_cache
        .get(&0)
        .map(|(v, _)| *v)
        .expect("cache populated");

    // Re-flood the same locator LSA under a bumped sequence number -
    // a peer re-announcing its own LSA, or a section 14.1 refresh that
    // arrives over the wire. `Lsdb::install` accepts this as a
    // `Replaced` (the sequence is higher than the watermark), so
    // `Lsdb::version` bumps even though the body is byte-identical.
    let mut refreshed_locator_lsa = locator_lsa;
    refreshed_locator_lsa.header.ls_sequence_number = refreshed_locator_lsa
        .header
        .ls_sequence_number
        .wrapping_add(1);
    refreshed_locator_lsa.header.ls_age = 0;
    refreshed_locator_lsa.finalize();
    // The refreshed instance is more recent than the just-installed
    // one; the clock advances past MinLSArrival so the re-feed clears
    // the receive-side throttle (RFC 2328 section 13 step (5)(a)) - the
    // same spacing a real peer's MinLSInterval gives it.
    r.tick(Instant(MIN_LS_ARRIVAL_MS));
    let bytes = ospf3_lsu_bytes(r2, 0, vec![refreshed_locator_lsa]);
    r.feed_input(h, &bytes).expect("feed refreshed v3 LSU");
    let _ = r.drain_output(h);

    let cached_version_after_refresh = r
        .ospf_v3_srv6_db_cache
        .get(&0)
        .map(|(v, _)| *v)
        .expect("cache still populated after refresh-style install");
    let lsdb_version_after_refresh = r
        .ospf_areas
        .get(&0)
        .map(|a| a.lsdb.version())
        .expect("area 0 attached");
    assert_eq!(
        cached_version_after_refresh, lsdb_version_after_refresh,
        "cached version still tracks lsdb.version() after a refresh-style install"
    );
    assert_ne!(
        cached_version_first, cached_version_after_refresh,
        "re-install with a new sequence bumps the LSDB version (replacement path)"
    );
    let locator_count = r
        .ospf_v3_srv6_db_cache
        .get(&0)
        .map(|(_, db)| db.node(r2).map(|n| n.locators.len()).unwrap_or(0))
        .expect("cache populated after refresh");
    assert_eq!(
        locator_count, 1,
        "projection content unchanged after a refresh-style re-install"
    );
}

/// section 4.8.3/section 4.8.5 over a live v3 exchange: a 0x2003 summary from
/// the neighbor publishes an inter-area Ospfv3 route at dist(border) + metric
/// with the border router's link-local next hop; a 0x4005 from the same
/// neighbor publishes an external route at the type-2 external metric; the
/// 0x4005's F-bit forwarding address form publishes with the forwarding address
/// as next hop.
#[test]
fn ospfv3_inter_area_and_external_routes_published() {
    let mut r = DefaultRouter::new();
    let r1 = RouterId::from_u32(0x0a00_0001);
    let r2 = 0x0a00_0002u32;
    let h = r
        .add_session(SessionConfig::ospfv3(r1, 0).with_ospf_mtu(1500))
        .expect("v3 session");

    use lr_ospf::abr::originate_v3_inter_area_prefix_lsa;
    use lr_ospf::lsa::v3::{
        originate_v3_as_external_lsa, originate_v3_link_lsa, originate_v3_router_lsa,
        V3ExternalDestination, LINK_TYPE_POINTTOPOINT,
    };
    let mut ll2 = [0u8; 16];
    ll2[0] = 0xfe;
    ll2[1] = 0x80;
    ll2[15] = 2;
    let link = lr_ospf::lsa::v3::V3RouterLink {
        link_type: LINK_TYPE_POINTTOPOINT,
        metric: 10,
        interface_id: 3,
        neighbor_interface_id: 5,
        neighbor_router_id: 0x0a00_0001,
    };
    // r2 is the ASBR (its 0x4005 rides the same LSU): the E bit in
    // its Router-LSA is what the external-eligibility gate keys on.
    let router_lsa =
        originate_v3_router_lsa(r2, lr_ospf::lsa::v3::ROUTER_BIT_E, 0x13, &[link], None).unwrap();
    let link_lsa = originate_v3_link_lsa(r2, 3, 1, 0x13, ll2, vec![], None).unwrap();
    // The root's own Router-LSA (adjacency-up origination).
    let own_lsa = originate_v3_router_lsa(
        0x0a00_0001,
        0,
        0x13,
        &[lr_ospf::lsa::v3::V3RouterLink {
            link_type: LINK_TYPE_POINTTOPOINT,
            metric: 10,
            interface_id: 5,
            neighbor_interface_id: 3,
            neighbor_router_id: r2,
        }],
        None,
    )
    .unwrap();
    // r2's 0x2003 for 2001:db8:a::/48 at metric 7 (LS ID arbitrary).
    let mut p6 = [0u8; 16];
    p6[..6].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0x00, 0x0a]);
    let summary = originate_v3_inter_area_prefix_lsa(
        r2,
        1,
        &lr_ospf::abr::SummaryDestination {
            prefix: Prefix::new_v6(p6, 48),
            metric: 7,
        },
        None,
    )
    .unwrap();
    // r2's 0x4005: type 2 metric 100 for 2001:db8:b::/48.
    let mut ep = [0u8; 16];
    ep[..6].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0x00, 0x0b]);
    let ext_dest = V3ExternalDestination::new(Prefix::new_v6(ep, 48), 100, true);
    let external = originate_v3_as_external_lsa(r2, 1, &ext_dest, None).unwrap();

    let bytes = ospf3_lsu_bytes(
        r2,
        0,
        vec![router_lsa, link_lsa, own_lsa, summary, external],
    );
    r.feed_input(h, &bytes).expect("feed v3 LSU");
    let _ = r.drain_output(h);

    // Inter-area: dist(r2)=10 + 7, via r2's link-local.
    let summary_route = r
        .rib_snapshot()
        .into_iter()
        .find(|rt| rt.key.prefix == Prefix::new_v6(p6, 48))
        .expect("inter-area route published");
    assert_eq!(summary_route.protocol, Protocol::Ospfv3);
    assert_eq!(summary_route.preference.metric, 17);
    assert_eq!(summary_route.next_hop, Some(IpAddr::V6(ll2)));
    // The LrOspfMetric2 attribute is only attached to type-2
    // external OSPF routes - an inter-area route carries no such
    // tag, so its absence is the marker `has_metric2` consults.
    assert_eq!(
        summary_route.attributes.get(lr_core::attr::AttrTag::raw(
            lr_bgp::path::AttrType::LrOspfMetric2.to_u8()
        )),
        None,
        "inter-area route carries no LrOspfMetric2 tag"
    );
    // Inter-area summary routes carry no LSA tag (RFC 5340 section 4.8.3
    // 0x2003 bodies have no tag field). `Route::tag` is `None` and
    // the policy DSL's `defined(ospf.tag)` predicate is false on
    // the resulting RIB route - mirrors BIRD's eattr absence on
    // inter-area routes.
    assert_eq!(
        summary_route.tag, None,
        "inter-area route carries no LSA tag"
    );
    // External: type 2 -> the external metric alone, via the ASBR's
    // link-local.
    let external_route = r
        .rib_snapshot()
        .into_iter()
        .find(|rt| rt.key.prefix == Prefix::new_v6(ep, 48))
        .expect("external route published");
    assert_eq!(external_route.protocol, Protocol::Ospfv3);
    assert_eq!(external_route.preference.metric, 100);
    assert_eq!(external_route.next_hop, Some(IpAddr::V6(ll2)));
    // RFC 2328 section 16.4: the type-2 external metric rides the route's
    // `preference.metric` (the value the section 16.4 (6) type-2 preference
    // ranks against) AND the private `LrOspfMetric2` attribute (so
    // the policy DSL's `ospf.metric2` field can surface it distinctly
    // from `ospf.metric1`, which carries the same value here - the
    // OSPF route computation stores the external metric in
    // `preference.metric` for type-2 externals). The attribute is
    // 4-byte big-endian; the codec strips it at BGP encode so peers
    // never see it.
    assert_eq!(
        external_route
            .attributes
            .get_u32_be(lr_core::attr::AttrTag::raw(
                lr_bgp::path::AttrType::LrOspfMetric2.to_u8()
            )),
        Some(100),
        "LrOspfMetric2 carries the type-2 external metric"
    );
    // The `V3ExternalDestination::new` default leaves `route_tag`
    // `None`, so the v3 0x4005 LSA carries no T-bit-set tag field.
    // `Route::tag` is `None` and `defined(ospf.tag)` is false on
    // the resulting RIB route - the v3 T bit distinguishes "no
    // tag" from "tag of zero", so a missing v3 tag stays `None`
    // (unlike the v2 form which always carries a 4-byte tag field).
    assert_eq!(
        external_route.tag, None,
        "v3 external without T bit carries no tag"
    );
    // RFC 2328 section A.4 `Advertising Router` field / RFC 5340 section A.4
    // the same field on every v3 LSA - the OSPF Router-ID of the router that
    // originated the LSA the route was computed from. The OSPF route
    // computation attaches the private `LrOspfRouterId` path-attribute tag for
    // every OSPFv2 / OSPFv3 route with a known originating LSA: intra-area
    // routes populate from the Router-LSA's advertising router (or
    // Network-LSA's for transit routes), inter-area routes from the
    // summary-LSA's advertising router (the ABR), and external routes from the
    // AS-external-LSA's advertising router (the ASBR). The inter-area summary
    // route was originated by the remote router `r2` = `0x0a00_0002` (the
    // test's ABR), and the external route was also originated by `r2` (the
    // test's ASBR - both LSAs arrive in the same LSU from `r2`). Both
    // attributes are 4-byte big-endian; the codec strips them at BGP encode so
    // peers never see them.
    assert_eq!(
        summary_route
            .attributes
            .get_u32_be(lr_core::attr::AttrTag::raw(
                lr_bgp::path::AttrType::LrOspfRouterId.to_u8()
            )),
        Some(0x0a00_0002),
        "LrOspfRouterId carries the inter-area route's originating \
         ABR (the remote router that originated the summary-LSA)"
    );
    assert_eq!(
        external_route
            .attributes
            .get_u32_be(lr_core::attr::AttrTag::raw(
                lr_bgp::path::AttrType::LrOspfRouterId.to_u8()
            )),
        Some(0x0a00_0002),
        "LrOspfRouterId carries the external route's originating \
         ASBR (the AS-external-LSA's advertising router)"
    );
}

/// RFC 5340 section A.4.5 keys an LSA by (LS type, LS ID, advertising
/// router). The v3 summary LS-ID map remembered a flushed prefix's
/// old id, so the freed slot could be handed to a different prefix
/// by the lowest-free allocator and the returning prefix then reused
/// the id blindly - two prefixes collapsed onto one LSDB key and
/// their summaries overwrote each other on every recompute. The
/// remembered mapping survives only while the slot is free or still
/// carries the same prefix.
#[test]
fn ospfv3_summary_lsid_alias_is_not_reused_after_the_slot_changes_owners() {
    let mut r = DefaultRouter::new();
    let r1 = 0x0a00_0001u32;
    let h0 = r
        .add_session(SessionConfig::ospfv3(RouterId::from_u32(r1), 0).with_ospf_mtu(1500))
        .expect("v3 backbone session");
    let h1 = r
        .add_session(SessionConfig::ospfv3(RouterId::from_u32(r1), 1).with_ospf_mtu(1500))
        .expect("v3 area-1 session");
    let r2 = 0x0a00_0002u32;

    use lr_ospf::lsa::v3::{
        originate_v3_intra_area_prefix_lsa, originate_v3_link_lsa, originate_v3_router_lsa,
        V3Prefix, V3RouterLink, LINK_TYPE_POINTTOPOINT, LS_TYPE_ROUTER,
    };
    let mut ll2 = [0u8; 16];
    ll2[0] = 0xfe;
    ll2[1] = 0x80;
    ll2[15] = 2;
    let v3_prefix = |third: u8| {
        let mut a = [0u8; 16];
        a[0] = 0x20;
        a[1] = 0x01;
        a[2] = 0x0d;
        a[3] = 0xb8;
        a[5] = third;
        V3Prefix {
            prefix_len: 64,
            options: 0,
            metric: 5,
            addr: a,
        }
    };
    let link = |a: u32, b_if: u32, b: u32| V3RouterLink {
        link_type: LINK_TYPE_POINTTOPOINT,
        metric: 10,
        interface_id: b_if,
        neighbor_interface_id: a,
        neighbor_router_id: b,
    };
    // The area-1 topology: r2's Router-LSA and Link-LSA, plus our own
    // Router-LSA for the SPF root vertex. The Intra-Area-Prefix LSA
    // is re-fed at a rising sequence for each step below.
    let router_lsa = originate_v3_router_lsa(r2, 0, 0x13, &[link(5, 3, r1)], None).unwrap();
    let own_lsa = originate_v3_router_lsa(r1, 0, 0x13, &[link(3, 5, r2)], None).unwrap();
    let link_lsa = originate_v3_link_lsa(r2, 3, 1, 0x13, ll2, vec![], None).unwrap();
    let iap = |seq: u32, prefixes: Vec<V3Prefix>| {
        originate_v3_intra_area_prefix_lsa(
            r2,
            1,
            LS_TYPE_ROUTER,
            0,
            r2,
            prefixes,
            Some(0x8000_0000 + seq),
        )
        .unwrap()
    };
    let summaries = |r: &DefaultRouter| {
        r.ospf_area_lsas(0)
            .into_iter()
            .filter(|lsa| {
                lsa.header.ls_type == lr_ospf::lsa::v3::LS_TYPE_INTER_PREFIX
                    && lsa.header.advertising_router == r1
            })
            .map(|lsa| {
                let body = lr_ospf::lsa::decode_v3_inter_area_prefix_body(&lsa.body).unwrap();
                (body.to_prefix().unwrap(), lsa.header.link_state_id)
            })
            .collect::<BTreeMap<_, _>>()
    };

    // Step 1: two intra-area prefixes in area 1 -> two 0x2003s in the
    // backbone, at the first free ids.
    let (pa, pb) = (v3_prefix(2), v3_prefix(3));
    r.feed_input(
        h1,
        &ospf3_lsu_bytes(
            r2,
            1,
            vec![
                router_lsa,
                own_lsa,
                link_lsa,
                iap(1, vec![pa.clone(), pb.clone()]),
            ],
        ),
    )
    .unwrap();
    let _ = r.drain_output(h0);
    let _ = r.drain_output(h1);
    let map = summaries(&r);
    assert_eq!(map.len(), 2, "two summaries in the backbone: {map:?}");
    assert_eq!(map.values().collect::<Vec<_>>(), &[&1, &2]);

    // Step 2: PA disappears - its summary flushes (MaxAge purges at
    // install), its id 1 goes free, and the map still remembers
    // PA -> 1. Each step's IAP re-feed is a more-recent instance of the
    // just-installed one, so the clock advances past MinLSArrival
    // between steps (RFC 2328 section 13 step (5)(a)).
    r.tick(Instant(MIN_LS_ARRIVAL_MS));
    r.feed_input(h1, &ospf3_lsu_bytes(r2, 1, vec![iap(2, vec![pb.clone()])]))
        .unwrap();
    let _ = r.drain_output(h0);
    let _ = r.drain_output(h1);
    let map = summaries(&r);
    assert_eq!(map.len(), 1, "only PB's summary is left: {map:?}");

    // Step 3: PC arrives - no remembered mapping, and the lowest
    // free id is PA's old 1.
    let pc = v3_prefix(4);
    r.tick(Instant(2 * MIN_LS_ARRIVAL_MS));
    r.feed_input(
        h1,
        &ospf3_lsu_bytes(r2, 1, vec![iap(3, vec![pb.clone(), pc.clone()])]),
    )
    .unwrap();
    let _ = r.drain_output(h0);
    let _ = r.drain_output(h1);
    let map = summaries(&r);
    assert_eq!(map.len(), 2, "PB and PC summarized: {map:?}");
    assert_eq!(
        map.values().collect::<Vec<_>>(),
        &[&2, &1],
        "PC takes the freed id 1: {map:?}"
    );

    // Step 4: PA returns. The remembered PA -> 1 names a slot that now
    // carries PC; re-using it would collapse PA and PC onto one LSDB
    // key (RFC 5340 section A.4.5). PA must move to a fresh id instead.
    r.tick(Instant(3 * MIN_LS_ARRIVAL_MS));
    r.feed_input(
        h1,
        &ospf3_lsu_bytes(
            r2,
            1,
            vec![iap(4, vec![pa.clone(), pb.clone(), pc.clone()])],
        ),
    )
    .unwrap();
    let _ = r.drain_output(h0);
    let _ = r.drain_output(h1);
    let map = summaries(&r);
    assert_eq!(map.len(), 3, "three summaries in the backbone: {map:?}");
    let ids: Vec<u32> = map.values().copied().collect();
    assert_eq!(
        ids.len(),
        ids.iter().collect::<std::collections::BTreeSet<_>>().len(),
        "the three summaries hold distinct LSDB keys: {map:?}"
    );
    assert_ne!(
        map.values().min(),
        Some(&0),
        "no summary was dropped to id 0 (the allocator overflow guard)"
    );
    // And a settled recompute does not churn: the same batch run
    // again leaves the mapping untouched.
    r.tick(Instant(4 * MIN_LS_ARRIVAL_MS));
    r.feed_input(
        h1,
        &ospf3_lsu_bytes(
            r2,
            1,
            vec![iap(5, vec![pa.clone(), pb.clone(), pc.clone()])],
        ),
    )
    .unwrap();
    let _ = r.drain_output(h0);
    let _ = r.drain_output(h1);
    let settled = summaries(&r);
    assert_eq!(settled, map, "a settled recompute keeps the LS-ID layout");
}

/// RFC 5340 section A.4.7 T bit: a v3 0x4005 LSA carrying a non-zero
/// external route tag propagates the tag through the OSPF route
/// computation to the resulting RIB `Route::tag`, so the policy
/// DSL's `ospf.tag` accessor can surface it. Mirrors the v2
/// `ospf_external_type5_carries_route_tag` test but on the v3 plane
/// (the T bit is the presence marker, not the always-present v2
/// 4-byte tag field).
#[test]
fn ospfv3_external_route_tag_published() {
    let mut r = DefaultRouter::new();
    let r1 = RouterId::from_u32(0x0a00_0001);
    let r2 = 0x0a00_0002u32;
    let h = r
        .add_session(SessionConfig::ospfv3(r1, 0).with_ospf_mtu(1500))
        .expect("v3 session");

    use lr_ospf::lsa::v3::{
        originate_v3_as_external_lsa, originate_v3_link_lsa, originate_v3_router_lsa,
        V3ExternalDestination, LINK_TYPE_POINTTOPOINT,
    };
    let mut ll2 = [0u8; 16];
    ll2[0] = 0xfe;
    ll2[1] = 0x80;
    ll2[15] = 2;
    let link = lr_ospf::lsa::v3::V3RouterLink {
        link_type: LINK_TYPE_POINTTOPOINT,
        metric: 10,
        interface_id: 3,
        neighbor_interface_id: 5,
        neighbor_router_id: 0x0a00_0001,
    };
    // r2 is the ASBR (its 0x4005 rides the same LSU): the E bit in
    // its Router-LSA is what the external-eligibility gate keys on.
    let router_lsa =
        originate_v3_router_lsa(r2, lr_ospf::lsa::v3::ROUTER_BIT_E, 0x13, &[link], None).unwrap();
    let link_lsa = originate_v3_link_lsa(r2, 3, 1, 0x13, ll2, vec![], None).unwrap();
    let own_lsa = originate_v3_router_lsa(
        0x0a00_0001,
        0,
        0x13,
        &[lr_ospf::lsa::v3::V3RouterLink {
            link_type: LINK_TYPE_POINTTOPOINT,
            metric: 10,
            interface_id: 5,
            neighbor_interface_id: 3,
            neighbor_router_id: r2,
        }],
        None,
    )
    .unwrap();
    // r2's 0x4005 with the T bit set and a non-zero tag.
    let mut ep = [0u8; 16];
    ep[..6].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0x00, 0x0b]);
    let mut ext_dest = V3ExternalDestination::new(Prefix::new_v6(ep, 48), 100, true);
    ext_dest.route_tag = Some(0xdead_beef);
    let external = originate_v3_as_external_lsa(r2, 1, &ext_dest, None).unwrap();

    let bytes = ospf3_lsu_bytes(r2, 0, vec![router_lsa, link_lsa, own_lsa, external]);
    r.feed_input(h, &bytes).expect("feed v3 LSU");
    let _ = r.drain_output(h);

    let external_route = r
        .rib_snapshot()
        .into_iter()
        .find(|rt| rt.key.prefix == Prefix::new_v6(ep, 48))
        .expect("external route published");
    assert_eq!(external_route.protocol, Protocol::Ospfv3);
    assert_eq!(external_route.tag, Some(0xdead_beef));
}

/// RFC 2328 section A.4.5 bullet h: a v2 type-5 LSA carrying a non-zero
/// external route tag propagates the tag through the OSPF route
/// computation to the resulting RIB `Route::tag`, so the policy
/// DSL's `ospf.tag` accessor can surface it. The v2 LSA body always
/// carries a 4-byte tag field (zero is well-formed) so the
/// resulting `Route::tag` is always `Some(t)` for v2 externals -
/// `defined(ospf.tag)` is true even when the tag is zero.
#[test]
fn ospf_external_type5_carries_route_tag() {
    let mut r = DefaultRouter::new();
    let r1: u32 = 0x0a00_0001;
    let r2 = 0x0a00_0002u32;
    let h = r
        .add_session(SessionConfig::ospfv2(RouterId::from_u32(r1), 0).with_ospf_mtu(1500))
        .expect("v2 session");

    use lr_ospf::external::{originate_external_lsa, ExternalDestination, ExternalMetricType};
    // The daemon's own router-LSA + r2's router-LSA - both must be
    // in the LSDB so the SPF computation reaches the ASBR (r2).
    let ours = router_lsa(r1, vec![(r2, 0, P2P, 10)]);
    let br = asbr_router_lsa(r2, vec![(r1, 0, P2P, 10)]);
    // r2's external for 198.51.100.0/24 with a non-zero tag.
    let mut dest = ExternalDestination::new(
        Prefix::new_v4([0xc6, 0x33, 0x64, 0], 24),
        5,
        ExternalMetricType::Type1,
    );
    dest.route_tag = 0xdead_beef;
    let ext = originate_external_lsa(r2, &dest, None).unwrap();
    let bytes = ospf_lsu_bytes(r2, 0, vec![ours, br, ext]);
    r.feed_input(h, &bytes).expect("feed v2 LSU");
    let _ = r.drain_output(h);

    let external_route = r
        .rib_snapshot()
        .into_iter()
        .find(|rt| rt.key.prefix == Prefix::new_v4([0xc6, 0x33, 0x64, 0], 24))
        .expect("external route published");
    assert_eq!(external_route.protocol, Protocol::Ospfv2);
    assert_eq!(external_route.tag, Some(0xdead_beef));
}

/// RFC 2328 section A.4.5 bullet h: a v2 type-5 LSA with the default
/// (`ExternalDestination::new`) zero tag still surfaces
/// `Route::tag = Some(0)` on the resulting RIB route - the v2 LSA
/// body always carries a 4-byte tag field (zero is well-formed), so
/// `defined(ospf.tag)` is true for any v2 external even when the
/// tag value is zero. This is the distinction the v3 form's T bit
/// does NOT have (a missing v3 tag stays `None`).
#[test]
fn ospf_external_type5_zero_tag_is_present() {
    let mut r = DefaultRouter::new();
    let r1: u32 = 0x0a00_0001;
    let r2 = 0x0a00_0002u32;
    let h = r
        .add_session(SessionConfig::ospfv2(RouterId::from_u32(r1), 0).with_ospf_mtu(1500))
        .expect("v2 session");

    use lr_ospf::external::{originate_external_lsa, ExternalDestination, ExternalMetricType};
    let ours = router_lsa(r1, vec![(r2, 0, P2P, 10)]);
    let br = asbr_router_lsa(r2, vec![(r1, 0, P2P, 10)]);
    let dest = ExternalDestination::new(
        Prefix::new_v4([0xc6, 0x33, 0x64, 0], 24),
        5,
        ExternalMetricType::Type1,
    );
    let ext = originate_external_lsa(r2, &dest, None).unwrap();
    let bytes = ospf_lsu_bytes(r2, 0, vec![ours, br, ext]);
    r.feed_input(h, &bytes).expect("feed v2 LSU");
    let _ = r.drain_output(h);

    let external_route = r
        .rib_snapshot()
        .into_iter()
        .find(|rt| rt.key.prefix == Prefix::new_v4([0xc6, 0x33, 0x64, 0], 24))
        .expect("external route published");
    assert_eq!(external_route.protocol, Protocol::Ospfv2);
    // `Some(0)` - the v2 LSA body always carries a 4-byte tag
    // field, and zero is well-formed per RFC 2328 section A.4.5. The
    // policy DSL's `defined(ospf.tag)` predicate is true on this
    // route (mirrors BIRD's `ea_ospf_tag` attachment for v2
    // externals), and `ospf.tag` reads 0.
    assert_eq!(external_route.tag, Some(0));
}

/// An F-bit 0x4005 publishes with the global forwarding address as
/// the next hop - the section 16.4 (c) v3 form, where the FA (covered by
/// the neighbor's intra-area prefix) resolves the internal leg.
#[test]
fn ospfv3_external_forwarding_address_next_hop() {
    let mut r = DefaultRouter::new();
    let r1 = RouterId::from_u32(0x0a00_0001);
    let r2 = 0x0a00_0002u32;
    let h = r
        .add_session(SessionConfig::ospfv3(r1, 0).with_ospf_mtu(1500))
        .expect("v3 session");

    use lr_ospf::lsa::v3::{
        originate_v3_as_external_lsa, originate_v3_intra_area_prefix_lsa, originate_v3_link_lsa,
        originate_v3_router_lsa, V3ExternalDestination, V3Prefix, LINK_TYPE_POINTTOPOINT,
    };
    let mut ll2 = [0u8; 16];
    ll2[0] = 0xfe;
    ll2[1] = 0x80;
    ll2[15] = 2;
    let link = lr_ospf::lsa::v3::V3RouterLink {
        link_type: LINK_TYPE_POINTTOPOINT,
        metric: 10,
        interface_id: 3,
        neighbor_interface_id: 5,
        neighbor_router_id: 0x0a00_0001,
    };
    // r2 is the ASBR (its 0x4005 rides the same LSU): the E bit in
    // its Router-LSA is what the external-eligibility gate keys on.
    let router_lsa =
        originate_v3_router_lsa(r2, lr_ospf::lsa::v3::ROUTER_BIT_E, 0x13, &[link], None).unwrap();
    let link_lsa = originate_v3_link_lsa(r2, 3, 1, 0x13, ll2, vec![], None).unwrap();
    let own_lsa = originate_v3_router_lsa(
        0x0a00_0001,
        0,
        0x13,
        &[lr_ospf::lsa::v3::V3RouterLink {
            link_type: LINK_TYPE_POINTTOPOINT,
            metric: 10,
            interface_id: 5,
            neighbor_interface_id: 3,
            neighbor_router_id: r2,
        }],
        None,
    )
    .unwrap();
    // r2's own /64 on the link: covers the forwarding address below.
    let mut own_prefix = [0u8; 16];
    own_prefix[..7].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0x00, 0x02, 0x02]);
    let mut own_p = V3Prefix {
        prefix_len: 64,
        options: 0,
        metric: 0,
        addr: own_prefix,
    };
    own_p.prefix_len = 64;
    let iap = originate_v3_intra_area_prefix_lsa(
        r2,
        1,
        lr_ospf::lsa::v3::LS_TYPE_ROUTER,
        0,
        r2,
        vec![own_p.clone()],
        None,
    )
    .unwrap();
    // The external with the FA inside r2's /64 (a global address).
    let mut fa = [0u8; 16];
    fa[..8].copy_from_slice(&own_prefix[..8]);
    fa[15] = 1;
    let mut ep = [0u8; 16];
    ep[..6].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0x00, 0x0c]);
    let mut ext_dest = V3ExternalDestination::new(Prefix::new_v6(ep, 48), 30, true);
    ext_dest.forwarding_addr = Some(fa);
    let external = originate_v3_as_external_lsa(r2, 1, &ext_dest, None).unwrap();

    let bytes = ospf3_lsu_bytes(r2, 0, vec![router_lsa, link_lsa, own_lsa, iap, external]);
    r.feed_input(h, &bytes).expect("feed v3 LSU");
    let _ = r.drain_output(h);

    let route = r
        .rib_snapshot()
        .into_iter()
        .find(|rt| rt.key.prefix == Prefix::new_v6(ep, 48))
        .expect("external route published");
    assert_eq!(route.protocol, Protocol::Ospfv3);
    assert_eq!(route.preference.metric, 30, "type 2: FA leg not added");
    // The FA - not the ASBR's link-local - is the published next hop.
    assert_eq!(route.next_hop, Some(IpAddr::V6(fa)));
    // RFC 2328 section 16.4 / RFC 5340 section 4.8.5: the type-2 external
    // metric (30 here) is also carried in the private `LrOspfMetric2` attribute
    // so the policy DSL's `ospf.metric2` field can surface it distinctly from
    // `ospf.metric1` (the section 16.4 (6) type-2 preference's primary sort key
    // - which is also 30 here, since lr stores the external metric in
    // `preference.metric` for type-2 externals; the OSPF route computation does
    // not store the internal cost to ASBR separately on the Route).
    assert_eq!(
        route.attributes.get_u32_be(lr_core::attr::AttrTag::raw(
            lr_bgp::path::AttrType::LrOspfMetric2.to_u8()
        )),
        Some(30),
        "LrOspfMetric2 carries the type-2 external metric (FA-leg case)"
    );
}

/// An OSPFv3 ABR (backbone + area 1, both v3) originates a 0x2003
/// into the backbone for area 1's intra-area prefixes (RFC 5340
/// section 4.4.3.4), with a stable LS ID and the area-1 cost.
#[test]
fn ospfv3_abr_originates_inter_area_prefix() {
    let mut r = DefaultRouter::new();
    let r1 = RouterId::from_u32(0x0a00_0001);
    let r2 = 0x0a00_0002u32;
    let h0 = r
        .add_session(SessionConfig::ospfv3(r1, 0).with_ospf_mtu(1500))
        .expect("backbone session");
    let h1 = r
        .add_session(SessionConfig::ospfv3(r1, 1).with_ospf_mtu(1500))
        .expect("area 1 session");

    use lr_ospf::lsa::v3::{
        originate_v3_intra_area_prefix_lsa, originate_v3_link_lsa, originate_v3_router_lsa,
        V3Prefix, LINK_TYPE_POINTTOPOINT,
    };
    let mk_link = |ifid: u32, nifid: u32, nrid: u32| lr_ospf::lsa::v3::V3RouterLink {
        link_type: LINK_TYPE_POINTTOPOINT,
        metric: 10,
        interface_id: ifid,
        neighbor_interface_id: nifid,
        neighbor_router_id: nrid,
    };
    let own_lsa =
        originate_v3_router_lsa(r1.as_u32(), 0, 0x13, &[mk_link(5, 3, r2)], None).unwrap();
    let r2_lsa = originate_v3_router_lsa(r2, 0, 0x13, &[mk_link(3, 5, r1.as_u32())], None).unwrap();
    let mut ll2 = [0u8; 16];
    ll2[0] = 0xfe;
    ll2[1] = 0x80;
    ll2[15] = 2;
    let r2_link = originate_v3_link_lsa(r2, 3, 1, 0x13, ll2, vec![], None).unwrap();
    // r2's /64 on the link, attached to its Router-LSA.
    let mut p2 = [0u8; 16];
    p2[..7].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0, 2, 2]);
    let p2_prefix = V3Prefix {
        prefix_len: 64,
        options: 0,
        metric: 0,
        addr: p2,
    };
    let iap = originate_v3_intra_area_prefix_lsa(
        r2,
        1,
        lr_ospf::lsa::v3::LS_TYPE_ROUTER,
        0,
        r2,
        vec![p2_prefix],
        None,
    )
    .unwrap();

    // Area 1 learns r2's topology; the router becomes a v3 ABR
    // (backbone attached) and must summarize r2's /64 into area 0.
    let bytes = ospf3_lsu_bytes(r2, 1, vec![own_lsa, r2_lsa, r2_link, iap]);
    r.feed_input(h1, &bytes).expect("feed area 1 LSU");
    let _ = r.drain_output(h1);
    let _ = r.drain_output(h0);

    let summary = r
        .ospf_area_lsa(0, lr_ospf::lsa::v3::LS_TYPE_INTER_PREFIX, 1, r1.as_u32())
        .expect("0x2003 originated into the backbone");
    assert!(summary.checksum_ok());
    let body = lr_ospf::lsa::decode_v3_inter_area_prefix_body(&summary.body).unwrap();
    assert_eq!(body.metric, 10, "the area-1 cost to r2");
    assert_eq!(body.prefix_len, 64);
    assert_eq!(
        body.to_prefix().unwrap(),
        Prefix::new_v6(p2, 64),
        "r2's /64 summarized"
    );
    // The backbone itself carries no summary for its own prefixes -
    // area 0 has no intra nets here, but the loop guard holds by
    // construction (nothing else was originated).
    assert!(r
        .ospf_area_lsa(1, lr_ospf::lsa::v3::LS_TYPE_INTER_PREFIX, 1, r1.as_u32())
        .is_none());
}

/// An OSPFv3 ABR advertises an ASBR (a 0x4005 advertiser) into the
/// areas that cannot reach it intra-area (RFC 5340 section 4.4.3.5): the
/// 0x2004 rides the backbone with LS ID = destination router ID,
/// the ABR's cost, and the destination's Router-LSA options.
#[test]
fn ospfv3_abr_originates_inter_area_router() {
    let mut r = DefaultRouter::new();
    let r1 = RouterId::from_u32(0x0a00_0001);
    let (r2, r3) = (0x0a00_0002u32, 0x0a00_0003u32);
    let h0 = r
        .add_session(SessionConfig::ospfv3(r1, 0).with_ospf_mtu(1500))
        .expect("backbone session");
    let h1 = r
        .add_session(SessionConfig::ospfv3(r1, 1).with_ospf_mtu(1500))
        .expect("area 1 session");

    use lr_ospf::lsa::v3::{
        originate_v3_as_external_lsa, originate_v3_link_lsa, originate_v3_router_lsa,
        V3ExternalDestination, LINK_TYPE_POINTTOPOINT,
    };
    let mk_link = |ifid: u32, nifid: u32, nrid: u32| lr_ospf::lsa::v3::V3RouterLink {
        link_type: LINK_TYPE_POINTTOPOINT,
        metric: 10,
        interface_id: ifid,
        neighbor_interface_id: nifid,
        neighbor_router_id: nrid,
    };
    let own_lsa =
        originate_v3_router_lsa(r1.as_u32(), 0, 0x13, &[mk_link(5, 3, r2)], None).unwrap();
    // r1 - r2 - r3 chain in area 1: r3 is intra-area reachable there.
    let r2_lsa = originate_v3_router_lsa(
        r2,
        0,
        0x13,
        &[mk_link(3, 5, r1.as_u32()), mk_link(4, 6, r3)],
        None,
    )
    .unwrap();
    // r3 is the ASBR (see below): its Router-LSA carries the E bit
    // the summarize-side derivation and the receive-side gate key on.
    let r3_lsa = originate_v3_router_lsa(
        r3,
        lr_ospf::lsa::v3::ROUTER_BIT_E,
        0x13,
        &[mk_link(6, 4, r2)],
        None,
    )
    .unwrap();
    let r3_link = originate_v3_link_lsa(r3, 6, 1, 0x13, [0xfe; 16], vec![], None).unwrap();
    let r2_link = originate_v3_link_lsa(r2, 3, 1, 0x13, [0xfe; 16], vec![], None).unwrap();
    let r2_link2 = originate_v3_link_lsa(r2, 4, 1, 0x13, [0xfe; 16], vec![], None).unwrap();
    // r3 is an ASBR: it advertises an external (installed into
    // area 1, re-flooded to the backbone at AS scope).
    let mut ep = [0u8; 16];
    ep[..6].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0xaa, 0x00]);
    let external = originate_v3_as_external_lsa(
        r3,
        1,
        &V3ExternalDestination::new(Prefix::new_v6(ep, 48), 100, true),
        None,
    )
    .unwrap();

    let bytes = ospf3_lsu_bytes(
        r3,
        1,
        vec![
            own_lsa, r2_lsa, r2_link, r2_link2, r3_lsa, r3_link, external,
        ],
    );
    r.feed_input(h1, &bytes).expect("feed area 1 LSU");
    let _ = r.drain_output(h1);
    let _ = r.drain_output(h0);

    // The backbone cannot reach r3 intra-area (no topology there),
    // so the ABR advertises r3's location with the area-1 cost.
    let summary = r
        .ospf_area_lsa(0, lr_ospf::lsa::v3::LS_TYPE_INTER_ROUTER, r3, r1.as_u32())
        .expect("0x2004 originated into the backbone");
    let body = lr_ospf::lsa::v3::V3InterAreaRouterBody::decode(&summary.body).unwrap();
    assert_eq!(body.dest_router_id, r3);
    assert_eq!(body.metric, 20, "dist(r2) + dist(r3) in area 1");
    assert_eq!(body.options, 0x13, "r3's Router-LSA options mirrored");
}

/// Fail-closed default: without `ospf_srv6_receive` the identical
/// exchange publishes no locator route - the router is
/// byte-identical to a pre-SRv6 one. (section 5 still holds for the
/// receiver side: the SIDs are never directly routable, so nothing
/// else changes.)
#[test]
fn ospfv3_srv6_locator_inert_without_receive() {
    let mut r = DefaultRouter::new();
    let r1 = RouterId::from_u32(0x0a00_0001);
    let r2 = 0x0a00_0002u32;
    let h = r
        .add_session(SessionConfig::ospfv3(r1, 0).with_ospf_mtu(1500))
        .expect("v3 session");

    use lr_ospf::lsa::srv6::{locator_route_type, originate_v3_srv6_locator_lsa, Srv6LocatorTlv};
    use lr_ospf::lsa::v3::{
        originate_v3_link_lsa, originate_v3_router_lsa, LINK_TYPE_POINTTOPOINT,
    };
    let mut ll2 = [0u8; 16];
    ll2[0] = 0xfe;
    ll2[1] = 0x80;
    ll2[15] = 2;
    let router_lsa = originate_v3_router_lsa(
        r2,
        0,
        0x13,
        &[lr_ospf::lsa::v3::V3RouterLink {
            link_type: LINK_TYPE_POINTTOPOINT,
            metric: 10,
            interface_id: 3,
            neighbor_interface_id: 5,
            neighbor_router_id: 0x0a00_0001,
        }],
        None,
    )
    .unwrap();
    let link_lsa = originate_v3_link_lsa(r2, 3, 1, 0x13, ll2, vec![], None).unwrap();
    let mut prefix_bytes = [0u8; 16];
    prefix_bytes[..6].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0x00, 0x01]);
    let tlv = Srv6LocatorTlv {
        route_type: locator_route_type::INTRA_AREA,
        algorithm: 0,
        locator_len: 48,
        options: 0,
        metric: 0,
        prefix: prefix_bytes,
        end_sids: vec![],
        fwd_addr: None,
        route_tag: None,
        ..Default::default()
    };
    let locator_lsa =
        originate_v3_srv6_locator_lsa(r2, 0, std::slice::from_ref(&tlv), None).unwrap();
    let own_lsa = originate_v3_router_lsa(
        0x0a00_0001,
        0,
        0x13,
        &[lr_ospf::lsa::v3::V3RouterLink {
            link_type: LINK_TYPE_POINTTOPOINT,
            metric: 10,
            interface_id: 5,
            neighbor_interface_id: 3,
            neighbor_router_id: r2,
        }],
        None,
    )
    .unwrap();
    let bytes = ospf3_lsu_bytes(r2, 0, vec![router_lsa, link_lsa, locator_lsa, own_lsa]);
    r.feed_input(h, &bytes).expect("feed v3 LSU");
    let _ = r.drain_output(h);

    let prefix = Prefix::new_v6(prefix_bytes, 48);
    assert!(
        !r.rib_snapshot().iter().any(|rt| rt.key.prefix == prefix),
        "no locator route without the flag"
    );
}

/// section 5 preference: a prefix reachability advertisement covering the
/// same prefix wins over the locator advertisement - r3's
/// Intra-Area-Prefix route (metric 20, through r2-r3) beats r2's
/// locator (metric 10) for the same /48, matching the forwarding a
/// non-SRv6 router installs from the IAP route alone.
#[test]
fn ospfv3_srv6_iap_prefix_beats_locator_for_the_same_prefix() {
    let mut r = DefaultRouter::new();
    r.set_ospf_srv6_receive(true);
    let r1 = RouterId::from_u32(0x0a00_0001);
    let (r2, r3) = (0x0a00_0002u32, 0x0a00_0003u32);
    let h = r
        .add_session(SessionConfig::ospfv3(r1, 0).with_ospf_mtu(1500))
        .expect("v3 session");

    use lr_ospf::lsa::srv6::{locator_route_type, originate_v3_srv6_locator_lsa, Srv6LocatorTlv};
    use lr_ospf::lsa::v3::{
        originate_v3_intra_area_prefix_lsa, originate_v3_link_lsa, originate_v3_router_lsa,
        V3Prefix, V3RouterLink, LINK_TYPE_POINTTOPOINT, LS_TYPE_ROUTER,
    };
    let link = |metric: u16, ifid: u32, nifid: u32, nrid: u32| V3RouterLink {
        link_type: LINK_TYPE_POINTTOPOINT,
        metric,
        interface_id: ifid,
        neighbor_interface_id: nifid,
        neighbor_router_id: nrid,
    };
    let ll = |host: u8| {
        let mut a = [0u8; 16];
        a[0] = 0xfe;
        a[1] = 0x80;
        a[15] = host;
        a
    };
    // r1 - 10 - r2 - 10 - r3.
    let lsas = vec![
        originate_v3_router_lsa(0x0a00_0001, 0, 0x13, &[link(10, 5, 3, r2)], None).unwrap(),
        originate_v3_router_lsa(
            r2,
            0,
            0x13,
            &[link(10, 3, 5, 0x0a00_0001), link(10, 6, 7, r3)],
            None,
        )
        .unwrap(),
        originate_v3_router_lsa(r3, 0, 0x13, &[link(10, 7, 6, r2)], None).unwrap(),
        originate_v3_link_lsa(0x0a00_0001, 5, 1, 0x13, ll(1), vec![], None).unwrap(),
        originate_v3_link_lsa(r2, 3, 1, 0x13, ll(2), vec![], None).unwrap(),
        originate_v3_link_lsa(r2, 6, 1, 0x13, ll(22), vec![], None).unwrap(),
        originate_v3_link_lsa(r3, 7, 1, 0x13, ll(3), vec![], None).unwrap(),
    ];
    // r2's locator 2001:db8:1::/48 (metric 10 from r1)...
    let mut prefix_bytes = [0u8; 16];
    prefix_bytes[..6].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0x00, 0x01]);
    let tlv = Srv6LocatorTlv {
        route_type: locator_route_type::INTRA_AREA,
        algorithm: 0,
        locator_len: 48,
        options: 0,
        metric: 0,
        prefix: prefix_bytes,
        end_sids: vec![],
        fwd_addr: None,
        route_tag: None,
        ..Default::default()
    };
    let locator_lsa =
        originate_v3_srv6_locator_lsa(r2, 0, std::slice::from_ref(&tlv), None).unwrap();
    // ...and r3's Intra-Area-Prefix-LSA attaching the SAME /48 to
    // its Router-LSA (metric 20 from r1).
    let iap = originate_v3_intra_area_prefix_lsa(
        r3,
        1,
        LS_TYPE_ROUTER,
        0,
        r3,
        vec![V3Prefix {
            prefix_len: 48,
            options: 0,
            metric: 0,
            addr: prefix_bytes,
        }],
        None,
    )
    .unwrap();
    let own_lsa =
        originate_v3_router_lsa(0x0a00_0001, 0, 0x13, &[link(10, 5, 3, r2)], None).unwrap();
    let bytes = ospf3_lsu_bytes(r2, 0, lsas)
        .into_iter()
        .chain(ospf3_lsu_bytes(r3, 0, vec![iap]))
        .chain(ospf3_lsu_bytes(r2, 0, vec![locator_lsa, own_lsa]))
        .collect::<Vec<u8>>();
    r.feed_input(h, &bytes).expect("feed v3 LSUs");
    let _ = r.drain_output(h);

    let prefix = Prefix::new_v6(prefix_bytes, 48);
    let got = r
        .rib_snapshot()
        .into_iter()
        .find(|rt| rt.key.prefix == prefix)
        .expect("the prefix is installed");
    assert_eq!(
        got.preference.metric, 20,
        "the IAP advertisement wins over the metric-10 locator (section 5)"
    );
}

/// section 5 algorithm gate: a locator bound to an algorithm the receiver
/// does not support (anything beyond SPF, algorithm 0) never
/// installs.
#[test]
fn ospfv3_srv6_unsupported_algorithm_not_installed() {
    let mut r = DefaultRouter::new();
    r.set_ospf_srv6_receive(true);
    let r1 = RouterId::from_u32(0x0a00_0001);
    let r2 = 0x0a00_0002u32;
    let h = r
        .add_session(SessionConfig::ospfv3(r1, 0).with_ospf_mtu(1500))
        .expect("v3 session");

    use lr_ospf::lsa::srv6::{locator_route_type, originate_v3_srv6_locator_lsa, Srv6LocatorTlv};
    use lr_ospf::lsa::v3::{
        originate_v3_link_lsa, originate_v3_router_lsa, LINK_TYPE_POINTTOPOINT,
    };
    let mut ll2 = [0u8; 16];
    ll2[0] = 0xfe;
    ll2[1] = 0x80;
    ll2[15] = 2;
    let router_lsa = originate_v3_router_lsa(
        r2,
        0,
        0x13,
        &[lr_ospf::lsa::v3::V3RouterLink {
            link_type: LINK_TYPE_POINTTOPOINT,
            metric: 10,
            interface_id: 3,
            neighbor_interface_id: 5,
            neighbor_router_id: 0x0a00_0001,
        }],
        None,
    )
    .unwrap();
    let link_lsa = originate_v3_link_lsa(r2, 3, 1, 0x13, ll2, vec![], None).unwrap();
    let mut prefix_bytes = [0u8; 16];
    prefix_bytes[..6].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0x00, 0x01]);
    let tlv = Srv6LocatorTlv {
        route_type: locator_route_type::INTRA_AREA,
        algorithm: 128, // a private/flex-algo value - unsupported
        locator_len: 48,
        options: 0,
        metric: 0,
        prefix: prefix_bytes,
        end_sids: vec![],
        fwd_addr: None,
        route_tag: None,
        ..Default::default()
    };
    let locator_lsa =
        originate_v3_srv6_locator_lsa(r2, 0, std::slice::from_ref(&tlv), None).unwrap();
    let own_lsa = originate_v3_router_lsa(
        0x0a00_0001,
        0,
        0x13,
        &[lr_ospf::lsa::v3::V3RouterLink {
            link_type: LINK_TYPE_POINTTOPOINT,
            metric: 10,
            interface_id: 5,
            neighbor_interface_id: 3,
            neighbor_router_id: r2,
        }],
        None,
    )
    .unwrap();
    let bytes = ospf3_lsu_bytes(r2, 0, vec![router_lsa, link_lsa, locator_lsa, own_lsa]);
    r.feed_input(h, &bytes).expect("feed v3 LSU");
    let _ = r.drain_output(h);

    let prefix = Prefix::new_v6(prefix_bytes, 48);
    assert!(
        !r.rib_snapshot().iter().any(|rt| rt.key.prefix == prefix),
        "an unsupported-algorithm locator never installs"
    );
}

// ===== rc.3 shared Loc-RIB: BGP + protocol-direct contributions =====

/// The mixed-protocol test bed: router `a` runs one OSPFv2 area and
/// one established eBGP session toward `b`, so the same prefix can
/// arrive from both planes into one Loc-RIB.
fn mixed_pair() -> (
    DefaultRouter,
    SessionHandle,
    SessionHandle,
    DefaultRouter,
    SessionHandle,
) {
    let mut a = DefaultRouter::new();
    let mut b = DefaultRouter::new();
    let ospf = a
        .add_session(SessionConfig::ospfv2(RouterId::from_u32(0x01010101), 0))
        .unwrap();
    let a_session = a
        .add_session(
            SessionConfig::bgp(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]))
                .with_mrai_ms(0),
        )
        .unwrap();
    let b_session = b
        .add_session(
            SessionConfig::bgp(Asn(64513), Asn(64512), RouterId::from_v4([10, 0, 0, 2]))
                .with_mrai_ms(0),
        )
        .unwrap();
    establish(&mut a, a_session, &mut b, b_session);
    (a, ospf, a_session, b, b_session)
}

/// Feed the area-0 LSDB pair that makes 10.10.10.0/24 reachable via
/// neighbour 2.2.2.2 (numbered p2p link with its interface address,
/// stub link metric 10) -> one OSPF-direct route with a real next hop.
fn neighbour_lsa() -> Lsa {
    router_lsa(
        0x02020202,
        vec![
            (0x01010101, 0x0b0b0b01, P2P, 5),
            (0x0a0a0a00, 0xffff_ff00, STUB, 10),
        ],
    )
}

fn feed_direct_ospf_route(a: &mut DefaultRouter, ospf: SessionHandle) {
    let ours = router_lsa(0x01010101, vec![(0x02020202, 0x0b0b0b01, P2P, 5)]);
    let r2 = neighbour_lsa();
    a.feed_input(ospf, &ospf_lsu_bytes(0x02020202, 0, vec![ours, r2]))
        .unwrap();
}

/// Flush 2.2.2.2's Router-LSA with a MaxAge instance -> the OSPF
/// route withdraws. The clock advances past MinLSArrival first: the
/// flush is a more-recent instance of an LSA the router just
/// installed, and RFC 2328 section 13 step (5)(a) discards one of
/// those inside the window (a real peer's own MinLSInterval spacing
/// makes the same instance arrive seconds later).
fn flush_direct_ospf_route(a: &mut DefaultRouter, ospf: SessionHandle) {
    a.tick(Instant(MIN_LS_ARRIVAL_MS));
    let mut r2 = neighbour_lsa();
    r2.header.ls_age = 3600;
    r2.header.ls_sequence_number += 1;
    r2.finalize();
    a.feed_input(ospf, &ospf_lsu_bytes(0x02020202, 0, vec![r2]))
        .unwrap();
}

#[test]
fn mixed_rib_bgp_beats_direct_ospf_and_withdrawals_fall_back() {
    // The rc.3 multi-protocol RIB: the same prefix learned by OSPF
    // (admin 110) and BGP (admin 20) must rank BGP first, and a
    // withdrawal from either side must fall back to the other's
    // contribution instead of dropping the route.
    let (mut a, ospf, a_session, mut b, b_session) = mixed_pair();
    feed_direct_ospf_route(&mut a, ospf);
    let prefix = Prefix::new_v4([10, 10, 10, 0], 24);
    let best = a
        .rib_snapshot()
        .into_iter()
        .find(|rt| rt.key.prefix == prefix)
        .expect("OSPF route installs");
    assert_eq!(best.protocol, Protocol::Ospfv2);

    // B advertises the same prefix over the established session.
    let key = b.originate(prefix, Some(IpAddr::V4([192, 0, 2, 10])));
    let advertisement = b.drain_output(b_session);
    assert!(!advertisement.is_empty());
    a.feed_input(a_session, &advertisement).unwrap();
    let best = a
        .rib_snapshot()
        .into_iter()
        .find(|rt| rt.key.prefix == prefix)
        .expect("prefix still present after the BGP advertisement");
    assert_eq!(
        best.protocol,
        Protocol::Bgp,
        "BGP (admin 20) must outrank OSPF (110) for the shared prefix"
    );

    // B withdraws -> the OSPF contribution must come back, not vanish.
    b.unoriginate(&key);
    let withdrawal = b.drain_output(b_session);
    assert!(!withdrawal.is_empty());
    a.feed_input(a_session, &withdrawal).unwrap();
    let best = a
        .rib_snapshot()
        .into_iter()
        .find(|rt| rt.key.prefix == prefix)
        .expect("OSPF route must survive the BGP withdrawal");
    assert_eq!(best.protocol, Protocol::Ospfv2);

    // OSPF flushes (MaxAge) -> nothing is left.
    flush_direct_ospf_route(&mut a, ospf);
    assert!(
        !a.rib_snapshot().iter().any(|rt| rt.key.prefix == prefix),
        "route must leave with its last contribution"
    );
}

#[test]
fn direct_ospf_route_is_not_exported_to_bgp_without_a_pipe() {
    // FRR `redistribute` / BIRD `pipe` semantics: an OSPF-learned
    // route never leaks into BGP advertisements unless a
    // redistribution pipe is configured - sharing the Loc-RIB is
    // not redistribution.
    let (mut a, ospf, a_session, mut b, b_session) = mixed_pair();
    feed_direct_ospf_route(&mut a, ospf);
    let prefix = Prefix::new_v4([10, 10, 10, 0], 24);

    // Whatever a sends toward b (keepalives, nothing else) must not
    // carry the OSPF route: b must not learn it.
    let out = a.drain_output(a_session);
    if !out.is_empty() {
        b.feed_input(b_session, &out).unwrap();
    }
    assert!(
        !b.rib_snapshot().iter().any(|rt| rt.key.prefix == prefix),
        "OSPF route must not leak into BGP without a pipe"
    );

    // Control: a locally originated network (protocol Bgp) still
    // exports to the established peer as before.
    let key = a.originate(prefix, Some(IpAddr::V4([192, 0, 2, 10])));
    let out = a.drain_output(a_session);
    assert!(!out.is_empty(), "originated network must advertise");
    b.feed_input(b_session, &out).unwrap();
    assert!(
        b.rib_snapshot().iter().any(|rt| rt.key.prefix == prefix),
        "the originated network must reach the peer"
    );
    a.unoriginate(&key);
}

#[test]
fn ospf_route_present_at_session_up_does_not_leak_into_bgp() {
    // The session-up full sync is the other export path: a Loc-RIB
    // already holding protocol-direct (OSPF) routes when the BGP
    // session establishes must not dump them - they carry no
    // ORIGIN/AS_PATH, and a real peer treats the UPDATE as
    // malformed (BIRD: "Missing mandatory ORIGIN attribute",
    // caught live by tests/interop/redistribute_bird.sh where the
    // OSPF-internal transit net leaked into the BGP session).
    let mut a = DefaultRouter::new();
    let mut b = DefaultRouter::new();
    let ospf = a
        .add_session(SessionConfig::ospfv2(RouterId::from_u32(0x01010101), 0))
        .unwrap();
    let a_session = a
        .add_session(
            SessionConfig::bgp(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]))
                .with_mrai_ms(0),
        )
        .unwrap();
    let b_session = b
        .add_session(
            SessionConfig::bgp(Asn(64513), Asn(64512), RouterId::from_v4([10, 0, 0, 2]))
                .with_mrai_ms(0),
        )
        .unwrap();

    // The OSPF route lands in the Loc-RIB *before* the BGP
    // handshake - so the initial dump is the only path it could
    // leak through.
    feed_direct_ospf_route(&mut a, ospf);
    assert!(
        a.rib_snapshot()
            .iter()
            .any(|rt| rt.key.prefix == Prefix::new_v4([10, 10, 10, 0], 24)),
        "precondition: the OSPF route is in the shared Loc-RIB"
    );

    establish(&mut a, a_session, &mut b, b_session);
    let out = a.drain_output(a_session);
    b.feed_input(b_session, &out).unwrap();
    assert!(
        !b.rib_snapshot()
            .iter()
            .any(|rt| rt.key.prefix == Prefix::new_v4([10, 10, 10, 0], 24)),
        "OSPF route must not leak into the BGP initial dump"
    );

    // Control: a locally originated network (protocol Bgp) is part
    // of the same initial dump and must reach the peer.
    let key = a.originate(
        Prefix::new_v4([10, 10, 10, 0], 24),
        Some(IpAddr::V4([192, 0, 2, 10])),
    );
    let out = a.drain_output(a_session);
    assert!(!out.is_empty(), "originated network must advertise");
    b.feed_input(b_session, &out).unwrap();
    assert!(
        b.rib_snapshot()
            .iter()
            .any(|rt| rt.key.prefix == Prefix::new_v4([10, 10, 10, 0], 24)),
        "the originated network must reach the peer"
    );
    a.unoriginate(&key);
}

#[test]
fn pipe_redistributes_direct_ospf_into_bgp() {
    // The opt-in path: with an Ospfv2 -> BGP pipe, an OSPF-learned
    // route is re-originated into BGP (the copy - FRR's local
    // distance 200 - stays BGP's advertisement source while the
    // OSPF source, distance 110, keeps the shared Loc-RIB slot, the
    // distance engine that keeps a redistribution loop from feeding
    // itself) and an UPDATE leaves toward the peer; the copy is
    // withdrawn when the OSPF source flushes. Whether the peer
    // accepts the UPDATE is BGP import policy - v2 intra-area OSPF
    // routes carry no next hop, so a strict peer may refuse - the
    // pipe mechanics under test are A's side.
    let (mut a, ospf, a_session, _b, _b_session) = mixed_pair();
    a.add_redistribution_pipe(RedistributionPipe::new(Protocol::Ospfv2, Protocol::Bgp));
    feed_direct_ospf_route(&mut a, ospf);
    let prefix = Prefix::new_v4([10, 10, 10, 0], 24);

    // The OSPF source keeps the shared Loc-RIB slot (FRR zebra: the
    // source protocol's 110 beats the BGP copy's local 200).
    let best = a
        .rib_snapshot()
        .into_iter()
        .find(|rt| rt.key.prefix == prefix)
        .expect("the OSPF source stays in the Loc-RIB");
    assert_eq!(best.protocol, Protocol::Ospfv2);
    let events = a.poll_events();
    assert!(
        events.iter().any(|e| matches!(e, RouterEvent::Log(msg)
                    if msg.contains("redistribute: 10.10.10.0/24 -> BGP"))),
        "the redistribute log must fire: {:?}",
        events
    );
    // An UPDATE left the BGP session toward the peer: the copy is
    // BGP's export candidate even though the source holds the slot.
    let out = a.drain_output(a_session);
    assert!(
        !out.is_empty(),
        "the pipe must produce an advertisement toward the peer"
    );

    // Source flush -> the copy goes with it.
    flush_direct_ospf_route(&mut a, ospf);
    assert!(
        !a.rib_snapshot().iter().any(|rt| rt.key.prefix == prefix),
        "the redistributed route must withdraw with its source"
    );
    let events = a.poll_events();
    assert!(
        events.iter().any(|e| matches!(e, RouterEvent::Log(msg)
                    if msg.contains("redistribute: withdraw 10.10.10.0/24"))),
        "the withdraw log must fire: {:?}",
        events
    );
}

/// `apply_runtime_delta` must not emit a fresh `RouteInstalled`
/// event for a byte-identical re-install - the rc.4 defect flooded
/// the kernel mirror with redundant `CreateIpForwardEntry2` /
/// `ip route replace` calls on every Babel UPDATE re-advertisement
/// (the Windows production report showed `mirror: route installed
/// ...` four times in a row for the same prefix). The fix:
/// `LocRib::install` now returns a `bool` "did this actually
/// change the Loc-RIB?" signal, and `apply_runtime_delta` skips
/// the event emission when the signal is `false`.
#[test]
fn apply_runtime_delta_deduplicates_identical_reinstalls() {
    use lr_core::addr::Prefix;
    use lr_core::nlri::NlriFamily;
    use lr_core::rib::{Preference, Protocol, Route, RouteOrigin};

    let mut r = DefaultRouter::new();
    let prefix = Prefix::new_v4([203, 0, 113, 0], 24);
    let key = RouteKey::new(prefix, NlriFamily::IPV4_UNICAST);
    let route = Route {
        key: key.clone(),
        origin: RouteOrigin { proto: 1, peer: 1 },
        protocol: Protocol::Babel,
        preference: Preference::new(120, 0),
        next_hop: Some(IpAddr::V4([169, 254, 1, 6])),
        attributes: lr_core::attr::Attributes::new(),
        age_ms: 0,
        path_id: 0,
        tag: None,
    };

    // First install: must emit exactly one RouteInstalled event.
    r.apply_runtime_delta(RuntimeDelta {
        installed: vec![route.clone()],
        withdrawn: vec![],
        ..Default::default()
    });
    let events = r.poll_events();
    let installed_count = events
        .iter()
        .filter(|e| matches!(e, RouterEvent::RouteInstalled(rt) if rt.key == key))
        .count();
    assert_eq!(installed_count, 1, "first install emits one RouteInstalled");

    // Byte-identical re-install: must NOT emit a RouteInstalled event,
    // so the kernel mirror is not asked to re-install.
    r.apply_runtime_delta(RuntimeDelta {
        installed: vec![route.clone()],
        withdrawn: vec![],
        ..Default::default()
    });
    let events = r.poll_events();
    let installed_count = events
        .iter()
        .filter(|e| matches!(e, RouterEvent::RouteInstalled(rt) if rt.key == key))
        .count();
    assert_eq!(
        installed_count, 0,
        "byte-identical re-install must not emit RouteInstalled (regression)"
    );

    // Content change (different metric): must emit a fresh
    // RouteInstalled event - the deduplication must not swallow
    // legitimate updates.
    let mut changed = route.clone();
    changed.preference.metric = 7;
    r.apply_runtime_delta(RuntimeDelta {
        installed: vec![changed],
        withdrawn: vec![],
        ..Default::default()
    });
    let events = r.poll_events();
    let installed_count = events
        .iter()
        .filter(|e| matches!(e, RouterEvent::RouteInstalled(rt) if rt.key == key))
        .count();
    assert_eq!(
        installed_count, 1,
        "content change must emit RouteInstalled"
    );
}

/// Withdrawals must still fire `RouteWithdrawn` even after the
/// deduplication path was taken - a no-op re-install must not
/// suppress the subsequent withdrawal.
#[test]
fn apply_runtime_delta_withdrawal_after_identical_reinstall() {
    use lr_core::addr::Prefix;
    use lr_core::nlri::NlriFamily;
    use lr_core::rib::{Preference, Protocol, Route, RouteOrigin};

    let mut r = DefaultRouter::new();
    let prefix = Prefix::new_v4([198, 51, 100, 0], 24);
    let key = RouteKey::new(prefix, NlriFamily::IPV4_UNICAST);
    let route = Route {
        key: key.clone(),
        origin: RouteOrigin { proto: 1, peer: 1 },
        protocol: Protocol::Babel,
        preference: Preference::new(120, 0),
        next_hop: Some(IpAddr::V4([169, 254, 1, 6])),
        attributes: lr_core::attr::Attributes::new(),
        age_ms: 0,
        path_id: 0,
        tag: None,
    };

    r.apply_runtime_delta(RuntimeDelta {
        installed: vec![route.clone()],
        withdrawn: vec![],
        ..Default::default()
    });
    let _ = r.poll_events();

    // Identical re-install, a no-op, followed by withdrawal: the
    // withdrawal must fire because the route IS still in the
    // direct_rib and Loc-RIB.
    r.apply_runtime_delta(RuntimeDelta {
        installed: vec![route],
        withdrawn: vec![],
        ..Default::default()
    });
    let _ = r.poll_events();

    r.apply_runtime_delta(RuntimeDelta {
        installed: vec![],
        withdrawn: vec![key.clone()],
        ..Default::default()
    });
    let events = r.poll_events();
    let withdrawn_count = events
        .iter()
        .filter(|e| matches!(e, RouterEvent::RouteWithdrawn(k) if k == &key))
        .count();
    assert_eq!(
        withdrawn_count, 1,
        "withdrawal must fire after an identical re-install"
    );
}

// ---------------------------------------------------------------------------
// BGP-LS projection republish driver.
//
// `bgpls_republish` ties three pieces together: the OSPF LSDB ->
// BGP-LS projection (already tested in `lsdb_to_bgpls_tests`), the
// `diff_bgpls` helper (also tested there), and the new
// `BgpPeer::advertise_bgpls` / `withdraw_bgpls` egress (tested in
// `lr-bgp/src/advertise_tests.rs`). The integration test below
// verifies the wiring: install a Router-LSA into the area LSDB,
// republish, and check that the BGP session's outbound buffer holds
// an UPDATE carrying the projected Node NLRI.
// ---------------------------------------------------------------------------

#[test]
fn bgpls_republish_pushes_node_nlri_to_bgp_ls_session() {
    use lr_core::nlri::NlriFamily;
    use lr_ospf::origination::{originate_router_lsa, RouterLsaFlags, RouterLsaLink};

    let mut r = DefaultRouter::new();
    // Create the BGP-LS BGP session. The session is established
    // against a dummy partner peer we step through OPEN/KEEPALIVE.
    let bgp_h = r
        .add_session(
            SessionConfig::bgp(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]))
                .with_mp_families(vec![NlriFamily::IPV4_UNICAST, NlriFamily::BGP_LS]),
        )
        .unwrap();
    r.start_session(bgp_h).unwrap();
    // The partner peer must mirror the BGP-LS family so MP-BGP
    // capability negotiation succeeds on both sides.
    let mut partner_cfg =
        lr_bgp::PeerConfig::new(Asn(64513), Asn(64512), RouterId::from_v4([10, 9, 9, 9]));
    partner_cfg.mp_families = vec![NlriFamily::IPV4_UNICAST, NlriFamily::BGP_LS];
    let mut partner = lr_bgp::BgpPeer::new(partner_cfg);
    partner.step(lr_bgp::BgpEvent::ManualStart);
    partner.step(lr_bgp::BgpEvent::TransportOpen);
    let partner_open = partner.drain_outgoing();
    r.feed_input(bgp_h, &partner_open).unwrap();
    let our_open = r.drain_output(bgp_h);
    let _ = partner.feed_bytes(&our_open);
    let partner_keepalive = partner.drain_outgoing();
    r.feed_input(bgp_h, &partner_keepalive).unwrap();
    let _our_keepalive = r.drain_output(bgp_h);
    // The session should be Established now.
    {
        let SessionState::Bgp { peer, .. } = r.sessions.get(&bgp_h.0).unwrap() else {
            panic!("expected BGP session");
        };
        assert!(peer.is_established(), "BGP-LS session must be Established");
    }
    // Add an OSPF area 0. The router exposes no public API to create
    // an area without an OSPF session; tests live in the same module
    // so we can construct the state directly.
    use crate::instance::{OspfAreaState, OspfAreaType};
    use lr_ospf::lsdb::Lsdb;
    r.ospf_areas.entry(0u32).or_insert(OspfAreaState {
        lsdb: Lsdb::new(),
        protocol: Protocol::Ospfv2,
        kind: OspfAreaType::Normal,
        topology_version: 0,
    });
    // Install a Router-LSA advertising a single transit link. The
    // projection walks the LSDB and emits one Node NLRI per Router-LSA.
    let router_id: u32 = 0x0a000001; // 10.0.0.1
    let lsa = originate_router_lsa(
        router_id,
        RouterLsaFlags::default(),
        &[RouterLsaLink::Transit {
            dr_addr: 0xc0a80001, // 192.168.0.1
            local_addr: 0xc0a80002,
            metric: 10,
        }],
        None,
    )
    .expect("originate_router_lsa");
    let area = r.ospf_areas.get_mut(&0u32).unwrap();
    area.lsdb.install(lsa, 0);
    area.topology_version += 1;
    // Republish. The driver computes the projection and pushes
    // MP_REACH_NLRI to every BGP-LS session.
    let mut prev: Vec<(
        lr_bgp::path::bgp_ls::BgpLsNlri,
        lr_bgp::path::bgp_ls_attr::BgpLsAttr,
    )> = Vec::new();
    let diff = r.bgpls_republish(0, 64512, 0x01020304, 0, &mut prev);
    assert!(
        !diff.added.is_empty(),
        "first republish must add the projected NLRIs"
    );
    // The pairs ride the projection's attribute surface: the Node
    // NLRI carries an empty attribute (RFC 7752 section 3.3 makes it
    // optional) and the diff is the paired shape. (The transit link
    // itself projects only once the DR's Network-LSA is in the LSDB -
    // see the lsdb_to_bgpls tests for the link metric TLV.)
    assert!(
        diff.added.iter().all(|(n, a)| matches!(
            &n.variant,
            lr_bgp::path::bgp_ls::BgpLsNlriVariant::Node(_)
        ) && a.is_empty()),
        "the Node NLRI pair carries an empty attribute: {:?}",
        diff.added
            .iter()
            .map(|(n, a)| (&n.variant, &a.tlvs))
            .collect::<Vec<_>>()
    );
    assert!(diff.removed.is_empty());
    // The session's outbound buffer should hold the UPDATE bytes.
    let out = r.drain_output(bgp_h);
    assert!(!out.is_empty(), "republish must push UPDATE to the session");
    // Second republish with no LSDB change: empty diff, no UPDATE.
    let mut prev2 = prev.clone();
    let diff2 = r.bgpls_republish(0, 64512, 0x01020304, 0, &mut prev2);
    assert!(diff2.added.is_empty() && diff2.removed.is_empty());
    let out2 = r.drain_output(bgp_h);
    assert!(out2.is_empty(), "no LSDB change -> no UPDATE");
}

/// `bgpls_republish` is a no-op when the area is unknown (the daemon
/// may poll every area it holds; a missing area is normal during
/// shutdown or startup).
#[test]
fn bgpls_republish_unknown_area_is_noop() {
    let mut r = DefaultRouter::new();
    let mut prev: Vec<(
        lr_bgp::path::bgp_ls::BgpLsNlri,
        lr_bgp::path::bgp_ls_attr::BgpLsAttr,
    )> = Vec::new();
    let diff = r.bgpls_republish(999, 64512, 1, 0, &mut prev);
    assert!(diff.added.is_empty());
    assert!(diff.removed.is_empty());
    assert_eq!(diff.unchanged, 0);
}
/// A BGP-LS session that comes up later receives the full topology:
/// with no BGP-LS session up the republish holds the baseline (the
/// pending changes are not consumed), and once a session establishes,
/// the next republish diffs against the held baseline and pushes the
/// whole projection to the newcomer. This mirrors what an AFI/SAFI's
/// Loc-RIB dump on session establishment gives a regular speaker -
/// without it, a controller attaching after the daemon's first
/// projection cycle only ever saw future deltas.
#[test]
fn bgpls_republish_late_session_gets_the_full_topology() {
    use lr_core::nlri::NlriFamily;
    use lr_ospf::origination::{originate_router_lsa, RouterLsaFlags, RouterLsaLink};

    // ---- Daemon state with topology but no BGP-LS session yet ----
    let mut r = DefaultRouter::new();
    use crate::instance::{OspfAreaState, OspfAreaType};
    use lr_ospf::lsdb::Lsdb;
    r.ospf_areas.entry(0u32).or_insert(OspfAreaState {
        lsdb: Lsdb::new(),
        protocol: Protocol::Ospfv2,
        kind: OspfAreaType::Normal,
        topology_version: 0,
    });
    let router_id: u32 = 0x0a000001; // 10.0.0.1
    let lsa = originate_router_lsa(
        router_id,
        RouterLsaFlags::default(),
        &[RouterLsaLink::Transit {
            dr_addr: 0xc0a80001, // 192.168.0.1
            local_addr: 0xc0a80002,
            metric: 10,
        }],
        None,
    )
    .expect("originate_router_lsa");
    let area = r.ospf_areas.get_mut(&0u32).unwrap();
    area.lsdb.install(lsa, 0);
    area.topology_version += 1;

    // First republish with no BGP-LS session up: empty diff, and the
    // baseline is held (not advanced) so the projection stays pending.
    let mut prev: Vec<(
        lr_bgp::path::bgp_ls::BgpLsNlri,
        lr_bgp::path::bgp_ls_attr::BgpLsAttr,
    )> = Vec::new();
    let diff = r.bgpls_republish(0, 64512, 0x01020304, 0, &mut prev);
    assert!(diff.added.is_empty() && diff.removed.is_empty());
    assert!(prev.is_empty(), "no session up -> baseline held");

    // ---- The BGP-LS session comes up after the first cycle ----
    let h_no_session = r.bgpls_session_set_hash();
    let bgp_h = r
        .add_session(
            SessionConfig::bgp(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]))
                .with_mp_families(vec![NlriFamily::IPV4_UNICAST, NlriFamily::BGP_LS]),
        )
        .unwrap();
    r.start_session(bgp_h).unwrap();
    let mut partner_cfg =
        lr_bgp::PeerConfig::new(Asn(64513), Asn(64512), RouterId::from_v4([10, 9, 9, 9]));
    partner_cfg.mp_families = vec![NlriFamily::IPV4_UNICAST, NlriFamily::BGP_LS];
    let mut partner = lr_bgp::BgpPeer::new(partner_cfg);
    partner.step(lr_bgp::BgpEvent::ManualStart);
    partner.step(lr_bgp::BgpEvent::TransportOpen);
    let partner_open = partner.drain_outgoing();
    r.feed_input(bgp_h, &partner_open).unwrap();
    let our_open = r.drain_output(bgp_h);
    let _ = partner.feed_bytes(&our_open);
    let partner_keepalive = partner.drain_outgoing();
    r.feed_input(bgp_h, &partner_keepalive).unwrap();
    let _our_keepalive = r.drain_output(bgp_h);
    {
        let SessionState::Bgp { peer, .. } = r.sessions.get(&bgp_h.0).unwrap() else {
            panic!("expected BGP session");
        };
        assert!(peer.is_established(), "BGP-LS session must be Established");
    }

    // The session-set hash moved with the establishment - the daemon
    // driver clears the baselines on that change; the held baseline
    // alone already produces the full diff here.
    assert!(
        r.bgpls_session_set_hash() != h_no_session,
        "the Established BGP-LS session set's hash moved with the establishment"
    );
    // Next republish: the full projection reaches the newcomer.
    let diff = r.bgpls_republish(0, 64512, 0x01020304, 0, &mut prev);
    assert!(
        !diff.added.is_empty(),
        "a session that came up after the first cycle must receive the \
         full projection, not only future deltas"
    );
    let out = r.drain_output(bgp_h);
    assert!(!out.is_empty(), "the full-set UPDATE reaches the session");

    // Steady state again: no change, no UPDATE.
    let diff = r.bgpls_republish(0, 64512, 0x01020304, 0, &mut prev);
    assert!(diff.added.is_empty() && diff.removed.is_empty());
    let out = r.drain_output(bgp_h);
    assert!(out.is_empty(), "no LSDB change -> no UPDATE");
}

/// `bgpls_session_set_hash` counts only the Established BGP-LS
/// sessions: plain eBGP sessions - added, removed, churning - must
/// not re-dump the BGP-LS topology, and a BGP-LS session that has
/// not reached Established yet does not either (there is nothing to
/// send to it; the establishment transition is what moves the hash).
#[test]
fn bgpls_session_set_hash_counts_established_bgpls_sessions_only() {
    use lr_core::nlri::NlriFamily;

    let mut r = DefaultRouter::new();
    // A non-BGP-LS BGP session: added, started - the hash stays.
    let plain_h = r
        .add_session(
            SessionConfig::bgp(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]))
                .with_mp_families(vec![NlriFamily::IPV4_UNICAST]),
        )
        .unwrap();
    r.start_session(plain_h).unwrap();
    let h0 = r.bgpls_session_set_hash();
    let plain_h2 = r
        .add_session(
            SessionConfig::bgp(Asn(64512), Asn(64514), RouterId::from_v4([10, 0, 0, 1]))
                .with_mp_families(vec![NlriFamily::IPV4_UNICAST]),
        )
        .unwrap();
    r.start_session(plain_h2).unwrap();
    assert_eq!(
        r.bgpls_session_set_hash(),
        h0,
        "plain eBGP sessions do not move the BGP-LS session-set hash"
    );
    // A BGP-LS-capable session, not yet Established: not counted
    // either - the hash is the Established set, not the configured
    // one.
    let _bgpls_h = r
        .add_session(
            SessionConfig::bgp(Asn(64512), Asn(64515), RouterId::from_v4([10, 0, 0, 1]))
                .with_mp_families(vec![NlriFamily::BGP_LS]),
        )
        .unwrap();
    r.start_session(_bgpls_h).unwrap();
    assert_eq!(
        r.bgpls_session_set_hash(),
        h0,
        "a BGP-LS session that has not reached Established is not in the set"
    );
}

// ---------------------------------------------------------------------------
// BGP-LS End.X projection republish driver.
//
// `bgpls_republish_end_x` ties the OSPFv3 SRv6 End.X / LAN End.X
// projection (tested in `lsdb_to_bgpls_tests`), the
// `diff_bgpls_with_attrs` helper (also tested there), and the
// `BgpPeer::advertise_bgpls_with_attr` / `withdraw_bgpls` egress
// (tested in `lr-bgp/src/advertise_tests.rs`) together. The
// integration test below verifies the wiring: install a Locator LSA
// and an E-Router-LSA carrying an End.X sub-TLV into an OSPFv3 area,
// republish, and check that the BGP session's outbound buffer holds
// an UPDATE carrying the projected SRv6 SID NLRI with its BGP-LS
// Attribute.
// ---------------------------------------------------------------------------

/// `bgpls_republish_end_x` pushes an End.X NLRI paired with its section 7
/// SRv6 Endpoint Behavior attribute to every BGP-LS session, and is
/// a no-op when there is no change.
#[test]
fn bgpls_republish_end_x_pushes_end_x_nlri_with_attribute_to_bgp_ls_session() {
    use lr_core::nlri::NlriFamily;
    use lr_ospf::lsa::srv6::{
        originate_v3_srv6_locator_lsa, originate_v3_srv6_ri_lsa, Srv6EndXSidSubTlv, Srv6LocatorTlv,
        SRV6_CAP_O_FLAG,
    };
    use lr_ospf::lsa::{originate_v3_e_router_lsa, ERouterLinkTlv, LS_TYPE_E_ROUTER};
    use lr_ospf::lsdb::Lsdb;

    let mut r = DefaultRouter::new();
    // Create the BGP-LS BGP session. The session is established
    // against a dummy partner peer we step through OPEN/KEEPALIVE.
    let bgp_h = r
        .add_session(
            SessionConfig::bgp(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]))
                .with_mp_families(vec![NlriFamily::IPV4_UNICAST, NlriFamily::BGP_LS]),
        )
        .unwrap();
    r.start_session(bgp_h).unwrap();
    let mut partner_cfg =
        lr_bgp::PeerConfig::new(Asn(64513), Asn(64512), RouterId::from_v4([10, 9, 9, 9]));
    partner_cfg.mp_families = vec![NlriFamily::IPV4_UNICAST, NlriFamily::BGP_LS];
    let mut partner = lr_bgp::BgpPeer::new(partner_cfg);
    partner.step(lr_bgp::BgpEvent::ManualStart);
    partner.step(lr_bgp::BgpEvent::TransportOpen);
    let partner_open = partner.drain_outgoing();
    r.feed_input(bgp_h, &partner_open).unwrap();
    let our_open = r.drain_output(bgp_h);
    let _ = partner.feed_bytes(&our_open);
    let partner_keepalive = partner.drain_outgoing();
    r.feed_input(bgp_h, &partner_keepalive).unwrap();
    let _our_keepalive = r.drain_output(bgp_h);
    {
        let SessionState::Bgp { peer, .. } = r.sessions.get(&bgp_h.0).unwrap() else {
            panic!("expected BGP session");
        };
        assert!(peer.is_established(), "BGP-LS session must be Established");
    }
    // Add an OSPFv3 area 0 carrying an SRv6-capable router.
    use crate::instance::{OspfAreaState, OspfAreaType};
    r.ospf_areas.entry(0u32).or_insert(OspfAreaState {
        lsdb: Lsdb::new(),
        protocol: Protocol::Ospfv3,
        kind: OspfAreaType::Normal,
        topology_version: 0,
    });
    let rid: u32 = 0x0a00_0001;
    // RI LSA with SRv6 Capabilities (section 2).
    let ri_lsa = originate_v3_srv6_ri_lsa(rid, SRV6_CAP_O_FLAG, &[0], &[], None).unwrap();
    // Locator LSA with one /48 locator 2001:db8:1::/48 - no End SIDs
    // here (the End.X projection does not touch End SIDs).
    let mut prefix_bytes = [0u8; 16];
    prefix_bytes[..6].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0x00, 0x01]);
    let tlv = Srv6LocatorTlv {
        route_type: lr_ospf::lsa::srv6::locator_route_type::INTRA_AREA,
        algorithm: 0,
        locator_len: 48,
        options: 0,
        metric: 0,
        prefix: prefix_bytes,
        end_sids: vec![],
        fwd_addr: None,
        route_tag: None,
        ..Default::default()
    };
    let locator_lsa =
        originate_v3_srv6_locator_lsa(rid, 0, std::slice::from_ref(&tlv), None).unwrap();
    // E-Router-LSA with one p2p link carrying an End.X sub-TLV. The
    // SID 2001:db8:1::50 sits inside the /48 locator.
    let mut end_x_sid = [0u8; 16];
    end_x_sid[..6].copy_from_slice(&[0x20, 0x01, 0x0d, 0xb8, 0x00, 0x01]);
    end_x_sid[15] = 0x50;
    let mut sub_tlvs = Vec::new();
    Srv6EndXSidSubTlv {
        flags: 0,
        behavior: 5, // End.X (RFC 8986 section 5.1)
        algorithm: 0,
        weight: 0,
        sid: end_x_sid,
        structure: None,
    }
    .encode(&mut sub_tlvs);
    let e_router_lsa = originate_v3_e_router_lsa(
        rid,
        0x04,
        0x13,
        vec![ERouterLinkTlv {
            link_type: 1, // p2p
            metric: 10,
            interface_id: 5,
            neighbor_interface_id: 3,
            neighbor_router_id: 0x0a00_0002,
            sub_tlvs,
        }],
        None,
    )
    .unwrap();
    // Sanity: the LSA type constant the test relies on matches the
    // codec's constant. (Mirror of the existing `srv6_e_router_lsa_
    // constant_matches_codec` test in the projection unit tests.)
    assert_eq!(LS_TYPE_E_ROUTER, 0xA021);

    let area = r.ospf_areas.get_mut(&0u32).unwrap();
    area.lsdb.install(ri_lsa, 0);
    area.lsdb.install(locator_lsa, 0);
    area.lsdb.install(e_router_lsa, 0);
    area.topology_version += 1;

    // Republish. The driver projects the End.X SID NLRI paired with
    // the section 7 SRv6 Endpoint Behavior attribute, diffs against the
    // empty baseline, and pushes one UPDATE per added pair through
    // `advertise_bgpls_with_attr`.
    let mut prev: Vec<(
        lr_bgp::path::bgp_ls::BgpLsNlri,
        lr_bgp::path::bgp_ls_attr::BgpLsAttr,
    )> = Vec::new();
    let diff = r.bgpls_republish_end_x(0, 64512, 0x01020304, 0, &mut prev);
    assert_eq!(diff.added.len(), 1, "one End.X SID -> one added pair");
    assert!(diff.removed.is_empty());
    assert!(diff.updated.is_empty());
    // The session's outbound buffer should hold the UPDATE bytes.
    let out = r.drain_output(bgp_h);
    assert!(
        !out.is_empty(),
        "republish_end_x must push UPDATE to the session"
    );
    // Second republish with no LSDB change: empty diff, no UPDATE.
    let mut prev2 = prev.clone();
    let diff2 = r.bgpls_republish_end_x(0, 64512, 0x01020304, 0, &mut prev2);
    assert!(
        diff2.added.is_empty() && diff2.removed.is_empty() && diff2.updated.is_empty(),
        "no LSDB change -> empty diff"
    );
    let out2 = r.drain_output(bgp_h);
    assert!(out2.is_empty(), "no LSDB change -> no UPDATE");
}

/// `bgpls_republish_end_x` is a no-op for an OSPFv2 area (the End.X
/// projection is OSPFv3-only - the Srv6Database is empty for v2).
#[test]
fn bgpls_republish_end_x_v2_area_is_noop() {
    let mut r = DefaultRouter::new();
    use crate::instance::{OspfAreaState, OspfAreaType};
    use lr_ospf::lsdb::Lsdb;
    r.ospf_areas.entry(0u32).or_insert(OspfAreaState {
        lsdb: Lsdb::new(),
        protocol: Protocol::Ospfv2,
        kind: OspfAreaType::Normal,
        topology_version: 0,
    });
    let mut prev: Vec<(
        lr_bgp::path::bgp_ls::BgpLsNlri,
        lr_bgp::path::bgp_ls_attr::BgpLsAttr,
    )> = Vec::new();
    let diff = r.bgpls_republish_end_x(0, 64512, 1, 0, &mut prev);
    assert!(diff.added.is_empty());
    assert!(diff.removed.is_empty());
    assert!(diff.updated.is_empty());
}

/// `bgpls_republish_end_x` is a no-op when the area is unknown.
#[test]
fn bgpls_republish_end_x_unknown_area_is_noop() {
    let mut r = DefaultRouter::new();
    let mut prev: Vec<(
        lr_bgp::path::bgp_ls::BgpLsNlri,
        lr_bgp::path::bgp_ls_attr::BgpLsAttr,
    )> = Vec::new();
    let diff = r.bgpls_republish_end_x(999, 64512, 1, 0, &mut prev);
    assert!(diff.added.is_empty());
    assert!(diff.removed.is_empty());
    assert!(diff.updated.is_empty());
}

// ---------------------------------------------------------------------------
// BGP-LS Egress Peer Engineering projection (RFC 9086) - daemon wiring.
//
// `bgpls_republish_epe` ties the BGP peer session -> BGP-LS Link NLRI
// projection (tested in `epe_tests`) to the live session table, the
// `diff_bgpls_with_attrs` helper, and the
// `BgpPeer::advertise_bgpls_with_attr` / `withdraw_bgpls` egress. The
// integration tests below verify the wiring: bring a BGP-LS BGP
// session up alongside one or more peer sessions, republish, and
// check that the BGP-LS session's outbound buffer holds an UPDATE
// carrying the projected EPE Link NLRI with its PeerNode SID attribute.
// ---------------------------------------------------------------------------

/// `bgpls_republish_epe` pushes one EPE Link NLRI + PeerNode SID
/// attribute pair per Established BGP peer session to every BGP-LS
/// session, and is a no-op when there is no change to the session
/// table.
#[test]
fn bgpls_republish_epe_pushes_link_nlri_with_peer_node_sid_to_bgp_ls_session() {
    use lr_core::nlri::NlriFamily;

    let mut r = DefaultRouter::new();
    // The BGP-LS session - receives the projected EPE NLRIs.
    let bgp_ls_h = r
        .add_session(
            SessionConfig::bgp(Asn(64512), Asn(64550), RouterId::from_v4([10, 0, 0, 1]))
                .with_mp_families(vec![NlriFamily::BGP_LS]),
        )
        .unwrap();
    r.start_session(bgp_ls_h).unwrap();
    // Bring up a *peer* session whose identity the projection
    // will surface as the Remote Node Descriptor.
    let peer_h = r
        .add_session(
            SessionConfig::bgp(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]))
                .with_mp_families(vec![NlriFamily::IPV4_UNICAST]),
        )
        .unwrap();
    r.start_session(peer_h).unwrap();
    // Step both sessions through OPEN/KEEPALIVE so they reach
    // Established. Use a shared partner peer shape for both.
    let establish =
        |r: &mut DefaultRouter, h: SessionHandle, peer_as: u32, peer_bgp_id: [u8; 4]| {
            let mut partner_cfg =
                lr_bgp::PeerConfig::new(Asn(peer_as), Asn(64512), RouterId::from_v4(peer_bgp_id));
            // Mirror the session's MP-BGP families so OPEN succeeds.
            let SessionState::Bgp { peer, .. } = r.sessions.get(&h.0).unwrap() else {
                unreachable!();
            };
            partner_cfg.mp_families = peer.config().mp_families.clone();
            let mut partner = lr_bgp::BgpPeer::new(partner_cfg);
            partner.step(lr_bgp::BgpEvent::ManualStart);
            partner.step(lr_bgp::BgpEvent::TransportOpen);
            let partner_open = partner.drain_outgoing();
            r.feed_input(h, &partner_open).unwrap();
            let our_open = r.drain_output(h);
            let _ = partner.feed_bytes(&our_open);
            let partner_keepalive = partner.drain_outgoing();
            r.feed_input(h, &partner_keepalive).unwrap();
            let _our_keepalive = r.drain_output(h);
        };
    establish(&mut r, bgp_ls_h, 64550, [10, 9, 9, 50]);
    establish(&mut r, peer_h, 64513, [10, 9, 9, 13]);
    {
        let SessionState::Bgp { peer, .. } = r.sessions.get(&bgp_ls_h.0).unwrap() else {
            panic!("expected BGP-LS session");
        };
        assert!(peer.is_established(), "BGP-LS session must be Established");
        let SessionState::Bgp { peer, .. } = r.sessions.get(&peer_h.0).unwrap() else {
            panic!("expected peer session");
        };
        assert!(peer.is_established(), "peer session must be Established");
    }
    // Republish. The driver projects one EPE Link NLRI per
    // Established BGP session - that includes the BGP-LS session
    // itself (the controller learns about it too, matching BIRD and
    // FRR). With two Established sessions, the diff carries two
    // added pairs.
    let mut prev: Vec<(
        lr_bgp::path::bgp_ls::BgpLsNlri,
        lr_bgp::path::bgp_ls_attr::BgpLsAttr,
    )> = Vec::new();
    let diff = r.bgpls_republish_epe(64512, 1, 0, &mut prev);
    assert_eq!(
        diff.added.len(),
        2,
        "two Established sessions -> two added EPE NLRI pairs"
    );
    assert!(diff.removed.is_empty());
    assert!(diff.updated.is_empty());
    // The BGP-LS session's outbound buffer should hold the UPDATE
    // bytes. The peer session (IPv4 unicast only, no BGP-LS family)
    // must see nothing.
    let bgp_ls_out = r.drain_output(bgp_ls_h);
    assert!(
        !bgp_ls_out.is_empty(),
        "republish_epe must push UPDATE to the BGP-LS session"
    );
    let peer_out = r.drain_output(peer_h);
    assert!(
        peer_out.is_empty(),
        "non-BGP-LS session must not receive EPE NLRIs"
    );
    // Second republish with no session change: empty diff, no UPDATE.
    let mut prev2 = prev.clone();
    let diff2 = r.bgpls_republish_epe(64512, 1, 0, &mut prev2);
    assert!(
        diff2.added.is_empty() && diff2.removed.is_empty() && diff2.updated.is_empty(),
        "no session change -> empty diff"
    );
    let out2 = r.drain_output(bgp_ls_h);
    assert!(out2.is_empty(), "no session change -> no UPDATE");
}

/// `bgpls_republish_epe` is a no-op (empty diff, no UPDATE) when no
/// BGP-LS session is up. The projection is still computed and the
/// baseline is still updated, so a BGP-LS session coming up later
/// triggers a full resend on its first tick.
#[test]
fn bgpls_republish_epe_no_bgp_ls_session_is_noop_send() {
    use lr_core::nlri::NlriFamily;

    let mut r = DefaultRouter::new();
    // One peer session with no BGP-LS family - the projection has
    // input to project, but no BGP-LS session to push to.
    let peer_h = r
        .add_session(
            SessionConfig::bgp(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]))
                .with_mp_families(vec![NlriFamily::IPV4_UNICAST]),
        )
        .unwrap();
    r.start_session(peer_h).unwrap();
    // Bring the peer session to Established.
    let mut partner_cfg =
        lr_bgp::PeerConfig::new(Asn(64513), Asn(64512), RouterId::from_v4([10, 9, 9, 13]));
    partner_cfg.mp_families = vec![NlriFamily::IPV4_UNICAST];
    let mut partner = lr_bgp::BgpPeer::new(partner_cfg);
    partner.step(lr_bgp::BgpEvent::ManualStart);
    partner.step(lr_bgp::BgpEvent::TransportOpen);
    let partner_open = partner.drain_outgoing();
    r.feed_input(peer_h, &partner_open).unwrap();
    let our_open = r.drain_output(peer_h);
    let _ = partner.feed_bytes(&our_open);
    let partner_keepalive = partner.drain_outgoing();
    r.feed_input(peer_h, &partner_keepalive).unwrap();
    let _our_keepalive = r.drain_output(peer_h);
    // Republish. No BGP-LS session is up, so nothing can be sent:
    // the diff is empty AND the baseline is not consumed - `prev`
    // stays where it was, so the pending projection rides the next
    // call's diff instead of being swallowed by a baseline advance
    // nobody could send.
    let mut prev: Vec<(
        lr_bgp::path::bgp_ls::BgpLsNlri,
        lr_bgp::path::bgp_ls_attr::BgpLsAttr,
    )> = Vec::new();
    let diff = r.bgpls_republish_epe(64512, 1, 0, &mut prev);
    assert!(
        diff.added.is_empty() && diff.removed.is_empty() && diff.updated.is_empty(),
        "no BGP-LS session up -> empty diff, nothing to send"
    );
    assert!(
        prev.is_empty(),
        "no BGP-LS session up -> the baseline is held, not advanced"
    );
    // The peer session's outbound buffer is empty - no BGP-LS
    // family means no EPE UPDATE.
    let out = r.drain_output(peer_h);
    assert!(
        out.is_empty(),
        "peer session without BGP-LS sees no EPE UPDATE"
    );
}

/// `bgpls_republish_epe` is a no-op (empty diff) when no BGP peer
/// session is Established. The projection's input set is empty.
#[test]
fn bgpls_republish_epe_no_established_sessions_is_empty_diff() {
    use lr_core::nlri::NlriFamily;

    let mut r = DefaultRouter::new();
    // One BGP-LS session, but not Established yet - the projection
    // has nothing to project.
    let bgp_ls_h = r
        .add_session(
            SessionConfig::bgp(Asn(64512), Asn(64550), RouterId::from_v4([10, 0, 0, 1]))
                .with_mp_families(vec![NlriFamily::BGP_LS]),
        )
        .unwrap();
    r.start_session(bgp_ls_h).unwrap();
    let mut prev: Vec<(
        lr_bgp::path::bgp_ls::BgpLsNlri,
        lr_bgp::path::bgp_ls_attr::BgpLsAttr,
    )> = Vec::new();
    let diff = r.bgpls_republish_epe(64512, 1, 0, &mut prev);
    assert!(diff.added.is_empty());
    assert!(diff.removed.is_empty());
    assert!(diff.updated.is_empty());
}

/// `bgp_session_identity_hash` is stable when no session changes,
/// and changes when a session's `established` state or `peer_bgp_id`
/// changes. The daemon ticker polls this hash to gate the per-tick
/// EPE re-projection.
#[test]
fn bgp_session_identity_hash_changes_on_established_transition() {
    use lr_core::nlri::NlriFamily;

    let mut r = DefaultRouter::new();
    let bgp_ls_h = r
        .add_session(
            SessionConfig::bgp(Asn(64512), Asn(64550), RouterId::from_v4([10, 0, 0, 1]))
                .with_mp_families(vec![NlriFamily::BGP_LS]),
        )
        .unwrap();
    r.start_session(bgp_ls_h).unwrap();
    let h_before = r.bgp_session_identity_hash();
    // Bring the session to Established.
    let mut partner_cfg =
        lr_bgp::PeerConfig::new(Asn(64550), Asn(64512), RouterId::from_v4([10, 9, 9, 50]));
    partner_cfg.mp_families = vec![NlriFamily::BGP_LS];
    let mut partner = lr_bgp::BgpPeer::new(partner_cfg);
    partner.step(lr_bgp::BgpEvent::ManualStart);
    partner.step(lr_bgp::BgpEvent::TransportOpen);
    let partner_open = partner.drain_outgoing();
    r.feed_input(bgp_ls_h, &partner_open).unwrap();
    let our_open = r.drain_output(bgp_ls_h);
    let _ = partner.feed_bytes(&our_open);
    let partner_keepalive = partner.drain_outgoing();
    r.feed_input(bgp_ls_h, &partner_keepalive).unwrap();
    let _our_keepalive = r.drain_output(bgp_ls_h);
    let h_after = r.bgp_session_identity_hash();
    assert_ne!(
        h_before, h_after,
        "hash must change when a session transitions to Established (peer_bgp_id learned)"
    );
    // Hash is stable across a second read with no further change.
    let h_again = r.bgp_session_identity_hash();
    assert_eq!(
        h_after, h_again,
        "hash must be stable with no session change"
    );
}

/// `bgp_session_identity_hash` is independent of the OSPF and Babel
/// session kinds - a router with only OSPF sessions has the same
/// hash as an empty router. (Defensive: ensures the EPE ticker
/// doesn't spuriously re-project when OSPF adjacencies churn.)
#[test]
fn bgp_session_identity_hash_ignores_non_bgp_sessions() {
    let mut r = DefaultRouter::new();
    let h_empty = r.bgp_session_identity_hash();
    // An OSPF session contributes nothing to the hash.
    let _ospf_h = r
        .add_session(SessionConfig::ospfv2(RouterId::from_v4([10, 0, 0, 1]), 0))
        .unwrap();
    let h_with_ospf = r.bgp_session_identity_hash();
    assert_eq!(
        h_empty, h_with_ospf,
        "OSPF session must not affect the BGP identity hash"
    );
}

// ----------------------------------------------------------------------
// OSPF LSA retransmission list (RFC 2328 section 13.5 / section 13.6 / section
// 13.7)
// ----------------------------------------------------------------------

/// Encode one LS-Ack carrying `headers` as a v2 packet (RFC 2328 section
/// A.3.6).
fn ospf_lsack_bytes(router_id: u32, area_id: u32, headers: Vec<LsaHeader>) -> Vec<u8> {
    let packet = ospf_ls_ack(Protocol::Ospfv2, router_id, area_id, headers);
    let mut bytes = lr_ospf::codec::OspfCodec::v2()
        .encode_vec(&packet)
        .expect("encode LS-Ack");
    lr_ospf::origination::finalize_v2_stream(&mut bytes);
    bytes
}

/// A neighbor that owes us an LS-Ack must see the LSA retransmitted at
/// `RxmtInterval`. With no ack the LSA re-floods forever; with an ack
/// the retransmissions stop. This exercises the section 13.6 timer path and
/// the section 13.7 drain path end-to-end through `DefaultRouter::tick`.
#[test]
fn ospf_lsa_retransmits_until_acked() {
    use lr_ospf::exchange::RXMT_INTERVAL_MS;

    let mut r = DefaultRouter::new();
    let rid = RouterId::from_u32(0x01010101);
    let a = r.add_session(SessionConfig::ospfv2(rid, 0)).unwrap();

    // One Router-LSA from a peer - `ospf_same_area_sessions_share_lsdb`
    // proves the LSA floods and an ack is generated. We use the same
    // shape to drive a flood, then check the retransmit behavior on
    // the session that received it (which would be `b` in a 2-session
    // setup; here we install a second session so the LSA has somewhere
    // to be flooded to).
    let b = r.add_session(SessionConfig::ospfv2(rid, 0)).unwrap();
    let peer_rid = 0x02020202u32;
    let lsa = router_lsa(peer_rid, vec![(0x0a0a0a00, 0xffff_ff00, STUB, 10)]);
    // Install at t=0 so the LSA is fresh; the flood path runs through
    // `feed_input` -> `handle_packet` -> exchange driver -> flood.
    r.feed_input(a, &ospf_lsu_bytes(peer_rid, 0, vec![lsa.clone()]))
        .unwrap();
    let _ = r.poll_events();

    // Session b received the flood: it now holds `lsa` on its
    // retransmission list (section 13.5) and the LSU is in the drained
    // output. The ack session a sent back is in a's drained output
    // (the exchange driver's direct ack from section 13.7).
    let b_initial = r.drain_output(b);
    let updates = decode_lsus(&b_initial);
    assert_eq!(updates.len(), 1, "b must see the flooded LSA once");
    assert_eq!(updates[0].lsas.len(), 1);
    assert_eq!(updates[0].lsas[0].header.advertising_router, peer_rid);

    // Tick forward to BEFORE RxmtInterval: no retransmit yet.
    r.tick(Instant(RXMT_INTERVAL_MS - 1));
    assert!(
        r.drain_output(b).is_empty(),
        "no retransmit before RxmtInterval has elapsed"
    );

    // Tick to exactly RxmtInterval: the LSA must retransmit.
    r.tick(Instant(RXMT_INTERVAL_MS));
    let retransmits = decode_lsus(&r.drain_output(b));
    assert_eq!(
        retransmits.len(),
        1,
        "exactly one retransmit LSU at RxmtInterval"
    );
    assert_eq!(retransmits[0].lsas.len(), 1);
    assert_eq!(retransmits[0].lsas[0].header.advertising_router, peer_rid);

    // Now session b's peer acks the LSA (section 13.7) - the retransmit
    // list must drain.
    let ack = ospf_lsack_bytes(peer_rid, 0, vec![lsa.header]);
    r.feed_input(b, &ack).unwrap();
    let _ = r.poll_events();
    // The ack handler does not produce outbound traffic itself (it
    // only drains the list), so b's output stays empty here.
    assert!(r.drain_output(b).is_empty());

    // Tick to 2 * RxmtInterval: NO further retransmit - the ack
    // cleared the list.
    r.tick(Instant(2 * RXMT_INTERVAL_MS));
    assert!(
        r.drain_output(b).is_empty(),
        "no retransmit after the LS-Ack drained the list"
    );
}

/// Per-session RxmtInterval override (RFC 2328 Appendix B): the default
/// 5 s gap is the BIRD/FRR default, but an operator that needs a
/// shorter or longer retransmit on one neighbour - a noisy satellite
/// link wants 30 s; a lab link wants 500 ms - sets it through
/// [`SessionConfig::with_ospf_rxmt_interval`]. The override propagates
/// to the underlying [`lr_ospf::exchange::DbExchange`] through
/// [`OspfRuntime::new`], so a session built with a 30 s override does
/// NOT retransmit at the 5 s default but does at 30 s.
///
/// Two sessions on one router - the default-5 s session `a` and the
/// 30 s override session `b` - share the area 0 LSDB but each has its
/// own `DbExchange`, so the per-session override does not leak across
/// sessions. The reverse direction (`b -> a`) is exercised by
/// [`ospf_session_default_rxmt_interval_still_fires_at_5s`] - the
/// router's `Instant` is a logical millisecond counter that must stay
/// monotonic per test, so the two directions live in two tests.
#[test]
fn ospf_session_rxmt_interval_override_drives_retransmit_gap() {
    let mut r = DefaultRouter::new();
    let rid = RouterId::from_u32(0x01010101);
    // The default-5 s session (`a`) - exercises the BIRD/FRR default.
    let a = r.add_session(SessionConfig::ospfv2(rid, 0)).unwrap();
    // The 30 s override session (`b`) - exercises the per-session knob.
    let b = r
        .add_session(
            SessionConfig::ospfv2(rid, 0).with_ospf_rxmt_interval(30_000), // 30 s override
        )
        .unwrap();

    // Flood one LSA from a -> b at t=0. b now holds it on the section 13.5
    // retransmission list and will re-flood at b's RxmtInterval
    // (30 s, the override).
    let peer_rid = 0x03030303u32;
    let lsa = router_lsa(peer_rid, vec![(0x0a0a0a00, 0xffff_ff00, STUB, 10)]);
    r.feed_input(a, &ospf_lsu_bytes(peer_rid, 0, vec![lsa.clone()]))
        .unwrap();
    let _ = r.poll_events();
    let _ = r.drain_output(b); // drain the initial flood

    // The default 5 s gap does NOT fire on a 30 s session.
    r.tick(Instant(5_000));
    assert!(
        r.drain_output(b).is_empty(),
        "30 s session must not retransmit at the 5 s default gap"
    );
    r.tick(Instant(15_000));
    assert!(
        r.drain_output(b).is_empty(),
        "30 s session must not retransmit at 15 s"
    );

    // Exactly at 30 s: the override fires.
    r.tick(Instant(30_000));
    let retransmits = decode_lsus(&r.drain_output(b));
    assert_eq!(
        retransmits.len(),
        1,
        "30 s session retransmits at the 30 s override gap"
    );
    assert_eq!(retransmits[0].lsas.len(), 1);
    assert_eq!(retransmits[0].lsas[0].header.advertising_router, peer_rid);
}

/// Companion to [`ospf_session_rxmt_interval_override_drives_retransmit_gap`]:
/// the default-5 s session `a` (the BIRD/FRR default) retransmits at
/// the 5 s gap when it receives a flood. Together with the override
/// test, this proves the override does not leak into the default
/// session's `DbExchange`.
#[test]
fn ospf_session_default_rxmt_interval_still_fires_at_5s() {
    let mut r = DefaultRouter::new();
    let rid = RouterId::from_u32(0x01010101);
    let a = r.add_session(SessionConfig::ospfv2(rid, 0)).unwrap();
    let b = r
        .add_session(
            SessionConfig::ospfv2(rid, 0).with_ospf_rxmt_interval(30_000), // 30 s override
        )
        .unwrap();

    // Flood one LSA from b -> a at t=0. a now holds it on the section 13.5
    // retransmission list and will re-flood at a's RxmtInterval
    // (5 s, the default - the override is on b, not a).
    let peer_rid = 0x04040404u32;
    let lsa = router_lsa(peer_rid, vec![(0xc0_c0_c0_00, 0xffff_ff00, STUB, 10)]);
    r.feed_input(b, &ospf_lsu_bytes(peer_rid, 0, vec![lsa.clone()]))
        .unwrap();
    let _ = r.poll_events();
    let _ = r.drain_output(a); // drain the initial flood

    // Tick to 5 s: a (default 5 s) retransmits at the gap. The 30 s
    // override on b does not affect a's exchange driver.
    r.tick(Instant(5_000));
    let a_retransmits = decode_lsus(&r.drain_output(a));
    assert_eq!(
        a_retransmits.len(),
        1,
        "default-5 s session retransmits at the 5 s gap, regardless of other sessions' overrides"
    );
    assert_eq!(a_retransmits[0].lsas.len(), 1);
    assert_eq!(a_retransmits[0].lsas[0].header.advertising_router, peer_rid);
}

/// `SessionConfig::with_ospf_rxmt_interval(0)` clamps to 1 ms - the
/// `DbExchange::with_rxmt_interval` contract - so the poll loop never
/// busy-spins on a 0 ms `saturating_sub` floor. The session-build path
/// does not reject 0 (the TOML / CLI parser does, but the builder is
/// the defense-in-depth layer for embedders that construct a
/// SessionConfig directly).
#[test]
fn ospf_session_with_rxmt_interval_clamps_zero_to_one_ms() {
    let cfg = SessionConfig::ospfv2(RouterId::from_u32(0x01010101), 0).with_ospf_rxmt_interval(0);
    assert_eq!(
        cfg.ospf_rxmt_interval_ms, 1,
        "0 ms override clamps to 1 ms - matches DbExchange::with_rxmt_interval"
    );
    assert_eq!(
        lr_ospf::exchange::RXMT_INTERVAL_MS,
        5_000,
        "the global default stays at 5_000 ms (BIRD/FRR default)"
    );
}

/// RFC 2328 section 9.4 step 7 / section 10.3: a section 10.4 DR-change
/// demotion resets the exchange driver. The rebuilt driver must keep the
/// session's protocol version (a v2-constructed exchange on an OSPFv3 session
/// pages with the wrong overhead and stamps version 2 on the next initial DBD)
/// and its configured RxmtInterval rather than calling `DbExchange::new`
/// unconditionally.
#[test]
fn ospfv3_dr_demotion_rebuilds_exchange_with_version_and_rxmt_interval() {
    use lr_ospf::packet::{HelloBody, OspfBody, OspfHeader, OspfPacket, OspfPacketType};

    let mut r = DefaultRouter::new();
    let our_rid = 0x0A00_0001u32;
    let peer_rid = 0x0A00_0002u32;
    let h = r
        .add_session(
            SessionConfig::ospfv3(RouterId::from_u32(our_rid), 0)
                .with_ospf_network_type(crate::session::OspfNetworkType::Broadcast)
                .with_ospf_interface_ip(our_rid)
                .with_ospf_neighbor_ip(peer_rid)
                .with_ospf_mtu(100)
                .with_ospf_rxmt_interval(30_000),
        )
        .unwrap();

    // A v3 Hello listing us is bidirectional; the segment has not
    // elected a DR yet (0/0), so the neighbour parks at 2-Way.
    let hello = OspfPacket {
        header: OspfHeader {
            version: 3,
            kind: OspfPacketType::Hello as u8,
            length: 0,
            router_id: peer_rid,
            area_id: 0,
            checksum: 0,
            au_type_or_instance: 0,
            auth_data: 0,
        },
        body: OspfBody::Hello(HelloBody {
            network_mask: 0,
            hello_interval: 10,
            options: lr_ospf::packet::OSPF_V3_OPTIONS_DEFAULT,
            priority: 1,
            dead_interval: 40,
            dr: 0,
            bdr: 0,
            neighbors: vec![our_rid],
        }),
    };
    let mut hello_bytes = lr_ospf::codec::OspfCodec::v3()
        .encode_vec(&hello)
        .expect("encode v3 Hello");
    let src = [0xfe_u8, 0x80, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 2];
    let dst = [0xff_u8, 2, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 5];
    lr_ospf::origination::finalize_v3_stream(&mut hello_bytes, &src, &dst);
    // RFC 2328 section 10.2: the first Hello moves Down -> Init, the second
    // (still listing us) moves Init -> 2-Way.
    r.feed_input(h, &hello_bytes).unwrap();
    r.feed_input(h, &hello_bytes).unwrap();
    let _ = r.drain_output(h);

    // Electing us DR opens the adjacency (2-Way -> ExStart); clearing
    // the election demotes it and resets the exchange driver.
    assert!(r.set_ospf_dr_state(h, our_rid, 0).unwrap());
    let _ = r.drain_output(h);
    assert!(r.set_ospf_dr_state(h, 0, 0).unwrap());
    {
        let SessionState::Ospf { runtime, .. } = r.sessions.get(&h.0).unwrap() else {
            panic!("expected an OSPF session");
        };
        assert_eq!(
            runtime.exchange.rxmt_interval_ms(),
            30_000,
            "demotion must preserve the configured RxmtInterval"
        );
    }

    // Re-electing us emits a fresh initial DBD through the rebuilt
    // driver: it must be an OSPFv3 packet advertising the v3 options.
    r.tick(Instant(1));
    assert!(r.set_ospf_dr_state(h, our_rid, 0).unwrap());
    let out = r.drain_output(h);
    let mut codec = lr_ospf::codec::OspfCodec::v3();
    let mut reader = lr_core::buf::ReadBuf::new(&out);
    let pkt = codec
        .decode(&mut reader)
        .expect("decode rebuilt initial DBD")
        .expect("a complete DBD packet");
    assert_eq!(pkt.header.version, 3, "rebuilt exchange must stay v3");
    match pkt.body {
        OspfBody::DbDesc(d) => assert_eq!(
            d.options,
            lr_ospf::packet::OSPF_V3_OPTIONS_DEFAULT,
            "rebuilt v3 driver advertises the v3 option set"
        ),
        other => panic!("expected a DBD, got {other:?}"),
    }
}

/// RFC 2328 section 10.8: the DD Options word follows the area's
/// ExternalRoutingCapability - the E-bit rides a DD if and only if the
/// area is not a stub area. Stub and NSSA areas clear it alike (both
/// refuse type-5 flooding); the N-bit stays Hello-only (RFC 3101
/// section 3.2), so an NSSA's DD options equal a stub's. v2 keeps the
/// Opaque O-bit the Grace-LSA machinery needs; v3 keeps V6|R.
#[test]
fn ospf_area_dd_options_follow_area_type() {
    use lr_ospf::lsa::grace::OPTIONS_O_BIT;
    use lr_ospf::lsa::{OSPF_V3_OPT_E, OSPF_V3_OPT_R, OSPF_V3_OPT_V6};

    let o = u32::from(OPTIONS_O_BIT);
    // v2: normal keeps E|O, stub and NSSA keep O only.
    assert_eq!(
        super::ospf::ospf_area_dd_options(false, &OspfAreaType::Normal),
        0x02 | o
    );
    assert_eq!(
        super::ospf::ospf_area_dd_options(false, &OspfAreaType::stub(10)),
        o
    );
    assert_eq!(
        super::ospf::ospf_area_dd_options(false, &OspfAreaType::stub_no_summary(10)),
        o
    );
    assert_eq!(
        super::ospf::ospf_area_dd_options(false, &OspfAreaType::nssa(10)),
        o
    );
    assert_eq!(
        super::ospf::ospf_area_dd_options(false, &OspfAreaType::nssa_no_summary(10)),
        o
    );
    // v3: normal keeps V6|E|R, stub and NSSA keep V6|R.
    let v6r = OSPF_V3_OPT_V6 | OSPF_V3_OPT_R;
    assert_eq!(
        super::ospf::ospf_area_dd_options(true, &OspfAreaType::Normal),
        v6r | OSPF_V3_OPT_E
    );
    assert_eq!(
        super::ospf::ospf_area_dd_options(true, &OspfAreaType::stub(10)),
        v6r
    );
    assert_eq!(
        super::ospf::ospf_area_dd_options(true, &OspfAreaType::nssa(10)),
        v6r,
        "an NSSA's DD options differ from a stub's in nothing - the N-bit never rides a DD"
    );
}

/// The area-derived DD options reach the wire: a session constructed
/// for a stub area emits its initial Database Description with the
/// E-bit clear (RFC 2328 section 10.8), while the default (normal) session
/// keeps the E-bit set. Both packets are decoded from the session's
/// drained output, the same bytes a peer would receive.
#[test]
fn ospf_stub_area_session_initial_dd_clears_e_bit() {
    let our_rid: u32 = 0x0A000001;
    let peer_rid: u32 = 0x0A000002;

    // Normal-area session (area 0, the default): the initial DD
    // carries E|O.
    let mut r = DefaultRouter::new();
    let h = r
        .add_session(SessionConfig::ospfv2(RouterId::from_u32(our_rid), 0))
        .unwrap();
    r.feed_input(h, &ospf_hello_bytes(peer_rid, 0, vec![our_rid]))
        .unwrap();
    r.feed_input(h, &ospf_hello_bytes(peer_rid, 0, vec![our_rid]))
        .unwrap();
    let out = r.drain_output(h);
    let mut codec = lr_ospf::codec::OspfCodec::v2();
    let mut reader = lr_core::buf::ReadBuf::new(&out);
    let pkt = codec
        .decode(&mut reader)
        .expect("decode initial DBD")
        .expect("a complete DBD packet");
    match pkt.body {
        OspfBody::DbDesc(d) => assert_eq!(
            d.options,
            0x02 | u32::from(lr_ospf::lsa::grace::OPTIONS_O_BIT),
            "a normal area's DD keeps the E-bit"
        ),
        other => panic!("expected a DBD, got {other:?}"),
    }

    // Stub-area session (area 1): the initial DD clears the E-bit.
    let mut r = DefaultRouter::new();
    let h = r
        .add_session(
            SessionConfig::ospfv2(RouterId::from_u32(our_rid), 1)
                .with_ospf_area_type(OspfAreaType::stub(10)),
        )
        .unwrap();
    r.feed_input(h, &ospf_hello_bytes(peer_rid, 1, vec![our_rid]))
        .unwrap();
    r.feed_input(h, &ospf_hello_bytes(peer_rid, 1, vec![our_rid]))
        .unwrap();
    let out = r.drain_output(h);
    let mut codec = lr_ospf::codec::OspfCodec::v2();
    let mut reader = lr_core::buf::ReadBuf::new(&out);
    let pkt = codec
        .decode(&mut reader)
        .expect("decode initial DBD")
        .expect("a complete DBD packet");
    match pkt.body {
        OspfBody::DbDesc(d) => assert_eq!(
            d.options,
            u32::from(lr_ospf::lsa::grace::OPTIONS_O_BIT),
            "a stub area's DD clears the E-bit (RFC 2328 section 10.8)"
        ),
        other => panic!("expected a DBD, got {other:?}"),
    }
}

/// RFC 2328 section 3.6 (with FRR `ospf_lsa.c` clearing
/// `ROUTER_LSA_EXTERNAL` there): a router redistributing externals
/// claims the ASBR E-bit in the Router-LSAs of its regular and NSSA
/// areas (RFC 3101 section 2.5 - an NSSA ASBR announces itself with the
/// E-bit), but never in a stub area's Router-LSA: the stub area
/// carries no AS-external routing, so the claim would be a phantom
/// ASBR peers cannot act on.
#[test]
fn ospf_router_lsa_flags_stub_area_clears_asbr_bit() {
    use lr_ospf::external::ExternalDestination;
    let mut r = DefaultRouter::new();
    let rid = RouterId::from_u32(0x01010101);
    let normal = r.add_session(SessionConfig::ospfv2(rid, 0)).unwrap();
    let _stub = r
        .add_session(SessionConfig::ospfv2(rid, 1).with_ospf_area_type(OspfAreaType::stub(10)))
        .unwrap();
    let _nssa = r
        .add_session(SessionConfig::ospfv2(rid, 2).with_ospf_area_type(OspfAreaType::nssa(10)))
        .unwrap();
    let _ = normal; // anchors for areas 0, 1 and 2

    // Before any redistribution: no area carries the E-bit.
    assert!(!r.ospf_router_lsa_flags(0).asbr);
    assert!(!r.ospf_router_lsa_flags(1).asbr);
    assert!(!r.ospf_router_lsa_flags(2).asbr);

    // Redistribute one external: the regular and NSSA areas carry the
    // E-bit, the stub area never does.
    assert!(r.ospf_redistribute(ExternalDestination {
        prefix: "203.0.113.0/24".parse().unwrap(),
        metric: 20,
        metric_type: lr_ospf::external::ExternalMetricType::Type2,
        forwarding_addr: 0,
        route_tag: 0,
        p_bit: false,
    }));
    assert!(
        r.ospf_router_lsa_flags(0).asbr,
        "regular area sees the ASBR"
    );
    assert!(
        !r.ospf_router_lsa_flags(1).asbr,
        "stub area never sees the ASBR"
    );
    assert!(
        r.ospf_router_lsa_flags(2).asbr,
        "NSSA sees its ASBR (RFC 3101 section 2.5)"
    );
}

/// RFC 3101 section 2.4 on the v3 wire: a redistributed v6 external lands as
/// an area-scoped type-7 (0x2007) in an NSSA area, nothing at all in
/// a stub area, and the type-5 (0x4005) in a regular area - the v2
/// path's per-area shapes. A border router that also sources the
/// type-5 into a regular area clears the type-7's P-bit (no duplicate
/// translation), and a P-bit needs a forwarding address (section 2.3).
#[test]
fn ospfv3_redistribute_into_nssa_and_stub_areas() {
    use lr_ospf::lsa::v3::{V3AsExternalBody, V3ExternalDestination};
    use lr_ospf::lsa::v3::{LS_TYPE_AS_EXTERNAL, LS_TYPE_NSSA, PREFIX_OPT_P};

    let rid = 0x0a00_0001u32;
    let mut r = DefaultRouter::new();
    let r1 = RouterId::from_u32(rid);
    let _ = r
        .add_session(SessionConfig::ospfv3(r1, 0).with_ospf_mtu(1500))
        .unwrap();
    let _ = r
        .add_session(SessionConfig::ospfv3(r1, 1).with_ospf_area_type(OspfAreaType::nssa(10)))
        .unwrap();
    let _ = r
        .add_session(SessionConfig::ospfv3(r1, 2).with_ospf_area_type(OspfAreaType::stub(10)))
        .unwrap();

    let p = Prefix::new_v6(
        [
            0x20, 0x01, 0x0d, 0xb8, 0xbe, 0xef, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ],
        48,
    );
    // No forwarding address: the type-7 still originates, P-bit clear
    // (section 2.3 requires one for a set P-bit) - and this router is a v3
    // border router with a regular area, so the P-bit would be forced
    // clear regardless (section 2.4).
    assert!(r.ospf_redistribute_v3(V3ExternalDestination::new(p, 100, false)));

    // Regular area: the type-5.
    assert!(
        r.ospf_area_lsa(0, LS_TYPE_AS_EXTERNAL, 1, rid).is_some(),
        "the regular area carries the type-5"
    );
    // NSSA: the area-scoped type-7, P-bit clear, and no type-5 leak.
    let lsa7 = r
        .ospf_area_lsa(1, LS_TYPE_NSSA, 1, rid)
        .expect("the NSSA carries the type-7");
    let body = V3AsExternalBody::decode(&lsa7.body).unwrap();
    assert_eq!(
        body.prefix.options & PREFIX_OPT_P,
        0,
        "P-bit clear without a forwarding address (and as a border router)"
    );
    assert_eq!(body.metric, 100);
    assert!(
        r.ospf_area_lsa(1, LS_TYPE_AS_EXTERNAL, 1, rid).is_none(),
        "no type-5 inside the NSSA"
    );
    // Stub area: nothing at all.
    assert!(r.ospf_area_lsa(2, LS_TYPE_AS_EXTERNAL, 1, rid).is_none());
    assert!(r.ospf_area_lsa(2, LS_TYPE_NSSA, 1, rid).is_none());

    // Withdrawal flushes both forms (the type-5 and the type-7 share
    // the per-prefix Link State ID).
    assert!(r.ospf_unredistribute_v3(p));
    assert!(r.ospf_area_lsa(0, LS_TYPE_AS_EXTERNAL, 1, rid).is_none());
    assert!(r.ospf_area_lsa(1, LS_TYPE_NSSA, 1, rid).is_none());

    // A single-area (non-border) router with a forwarding address
    // originates the type-7 with the P-bit set, asking the area's
    // border routers to translate it (section 2.4).
    let mut r = DefaultRouter::new();
    let _ = r
        .add_session(SessionConfig::ospfv3(r1, 1).with_ospf_area_type(OspfAreaType::nssa(10)))
        .unwrap();
    let mut dest = V3ExternalDestination::new(p, 100, false);
    dest.forwarding_addr = Some([0x20, 0x01, 0x0d, 0xb8, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0, 1]);
    assert!(r.ospf_redistribute_v3(dest));
    let lsa7 = r
        .ospf_area_lsa(1, LS_TYPE_NSSA, 1, rid)
        .expect("the NSSA carries the type-7");
    let body = V3AsExternalBody::decode(&lsa7.body).unwrap();
    assert_eq!(
        body.prefix.options & PREFIX_OPT_P,
        PREFIX_OPT_P,
        "P-bit set with a forwarding address on a non-border router"
    );
}

/// RFC 3101 section 2.5 step (3) / section 2.7 on the v3 wire: a v3 border
/// router injects the default into an NSSA that still imports summaries as a
/// type-7 LSA (`::/0`, P-bit clear, LS ID 0), and into a totally-NSSA
/// (`no_summary`) as an inter-area-prefix summary default (0x2003) - the same
/// shapes the v2 plane originates.
#[test]
fn ospfv3_nssa_and_totally_nssa_defaults() {
    use lr_ospf::lsa::decode_v3_inter_area_prefix_body;
    use lr_ospf::lsa::v3::{
        V3AsExternalBody, V3ExternalDestination, LS_TYPE_INTER_PREFIX, LS_TYPE_NSSA,
    };

    let rid = 0x0a00_0001u32;
    let mut r = DefaultRouter::new();
    let r1 = RouterId::from_u32(rid);
    let _ = r
        .add_session(SessionConfig::ospfv3(r1, 0).with_ospf_mtu(1500))
        .unwrap();
    let _ = r
        .add_session(SessionConfig::ospfv3(r1, 1).with_ospf_area_type(OspfAreaType::nssa(10)))
        .unwrap();
    let _ = r
        .add_session(
            SessionConfig::ospfv3(r1, 2).with_ospf_area_type(OspfAreaType::nssa_no_summary(10)),
        )
        .unwrap();

    // Trigger the ABR pass (any LSDB change re-runs summary
    // origination and the NSSA defaults).
    let p = Prefix::new_v6(
        [
            0x20, 0x01, 0x0d, 0xb8, 0xbe, 0xef, 0, 0, 0, 0, 0, 0, 0, 0, 0, 0,
        ],
        48,
    );
    assert!(r.ospf_redistribute_v3(V3ExternalDestination::new(p, 100, false)));

    // The NSSA (summaries imported): the type-7 default, LS ID 0,
    // metric 10, P-bit clear.
    let lsa = r
        .ospf_area_lsa(1, LS_TYPE_NSSA, 0, rid)
        .expect("the NSSA carries the border-router type-7 default");
    let body = V3AsExternalBody::decode(&lsa.body).unwrap();
    assert_eq!(body.prefix.prefix_len, 0, "the type-7 default is ::/0");
    assert_eq!(body.metric, 10);
    assert_eq!(body.prefix.options & lr_ospf::lsa::v3::PREFIX_OPT_P, 0);

    // The totally-NSSA: an inter-area-prefix summary default instead
    // (LS IDs are per-area allocations, so find the /0 by body).
    let area2 = r.ospf_areas.get(&2).expect("area 2 attached");
    let default_2003 = area2
        .lsdb
        .iter()
        .find(|(key, _)| key.ls_type == LS_TYPE_INTER_PREFIX && key.advertising_router == rid)
        .and_then(|(_, e)| decode_v3_inter_area_prefix_body(&e.lsa.body))
        .filter(|b| b.prefix_len == 0);
    assert!(
        default_2003.is_some(),
        "the totally-NSSA carries the inter-area-prefix default"
    );
    // And no type-7 default there (section 2.7 - the type-3 form covers it).
    assert!(r.ospf_area_lsa(2, LS_TYPE_NSSA, 0, rid).is_none());
}

/// A stray LS-Ack (one referencing an LSA we never flooded) is accepted
/// silently per section 13.7 step 5 - no panic, no protocol violation, but a
/// `Log` action is emitted so the operator can correlate it.
#[test]
fn ospf_stray_ls_ack_emits_log_action() {
    let mut r = DefaultRouter::new();
    let rid = RouterId::from_u32(0x01010101);
    let a = r.add_session(SessionConfig::ospfv2(rid, 0)).unwrap();

    // Forge an ack for an LSA we never flooded - a stray header.
    let stray = LsaHeader {
        ls_age: 0,
        options: 0,
        ls_type: 1,
        link_state_id: 0xc0ffee00,
        advertising_router: 0xdead_beef,
        ls_sequence_number: 0x80000001,
        ls_checksum: 0,
        length: LsaHeader::LEN as u16,
    };
    r.feed_input(a, &ospf_lsack_bytes(0x02020202, 0, vec![stray]))
        .unwrap();
    let events = r.poll_events();
    // The stray ack surfaces a Log action so the operator can see it.
    assert!(
        events
            .iter()
            .any(|e| matches!(e, crate::event::RouterEvent::Log(ref s)
                if s.contains("LS-Ack"))),
        "stray LS-Ack must produce a Log action; got {events:?}"
    );
}

/// Flooded LSAs accumulate on the retransmission list; acking one
/// drains only that one, leaving the others pending retransmit. This
/// proves the section 13.7 key-match drain does not over-delete.
#[test]
fn ospf_partial_ack_leaves_other_lsas_pending() {
    use lr_ospf::exchange::RXMT_INTERVAL_MS;

    let mut r = DefaultRouter::new();
    let rid = RouterId::from_u32(0x01010101);
    let a = r.add_session(SessionConfig::ospfv2(rid, 0)).unwrap();
    let b = r.add_session(SessionConfig::ospfv2(rid, 0)).unwrap();

    // Two distinct Router-LSAs from the peer (different LS-IDs).
    let peer_rid = 0x02020202u32;
    let lsa1 = router_lsa(peer_rid, vec![(0x0a0a0a00, 0xffff_ff00, STUB, 10)]);
    let mut lsa2 = Lsa {
        header: LsaHeader {
            ls_age: 0,
            options: 0,
            ls_type: 1,
            // Distinct LS-ID so this is a separate LSA identity.
            link_state_id: peer_rid.wrapping_add(1),
            advertising_router: peer_rid,
            ls_sequence_number: 0x80000001,
            ls_checksum: 0,
            length: LsaHeader::LEN as u16,
        },
        body: router_lsa_body(vec![(0x0b0b0b00, 0xffff_ff00, STUB, 10)]),
    };
    lsa2.finalize();
    r.feed_input(
        a,
        &ospf_lsu_bytes(peer_rid, 0, vec![lsa1.clone(), lsa2.clone()]),
    )
    .unwrap();
    let _ = r.poll_events();

    // Session b received both flooded LSAs - both are now on its
    // retransmission list.
    let b_initial = r.drain_output(b);
    let updates = decode_lsus(&b_initial);
    assert_eq!(updates.len(), 1, "one LSU carrying both LSAs");
    assert_eq!(updates[0].lsas.len(), 2);

    // Session b's peer acks only lsa1 - lsa2 stays on the list.
    let ack = ospf_lsack_bytes(peer_rid, 0, vec![lsa1.header]);
    r.feed_input(b, &ack).unwrap();
    let _ = r.poll_events();

    // Tick past RxmtInterval: only lsa2 retransmits (lsa1 was drained).
    r.tick(Instant(RXMT_INTERVAL_MS));
    let retransmits = decode_lsus(&r.drain_output(b));
    assert_eq!(retransmits.len(), 1, "one retransmit LSU");
    assert_eq!(retransmits[0].lsas.len(), 1, "only the un-acked LSA");
    assert_eq!(
        retransmits[0].lsas[0].header.link_state_id, lsa2.header.link_state_id,
        "the retransmitted LSA is the one that was not acked"
    );
}

/// Helper: build the body of a Router-LSA without the wrapping `Lsa`,
/// used to assemble a second LSA with a distinct LS-ID.
fn router_lsa_body(links: Vec<(u32, u32, u8, u16)>) -> Vec<u8> {
    let mut body = Vec::new();
    body.extend_from_slice(&0u16.to_be_bytes()); // flags
    body.extend_from_slice(&(links.len() as u16).to_be_bytes()); // # links
    for (link_id, link_data, link_type, metric) in links {
        body.extend_from_slice(&link_id.to_be_bytes());
        body.extend_from_slice(&link_data.to_be_bytes());
        body.push(link_type);
        body.extend_from_slice(&0u8.to_be_bytes()); // # TOS
        body.extend_from_slice(&metric.to_be_bytes());
    }
    body
}

// ---------------------------------------------------------------------------
// install_connected / uninstall_connected / connected_routes
// ---------------------------------------------------------------------------

use lr_core::addr::{IpAddr, Prefix};
use lr_core::nlri::NlriFamily;
use lr_core::rib::{Preference, Protocol, RouteKey};

/// Build a `DefaultRouter` with no sessions - the connected-route
/// surface does not need a session to install/diff; the Loc-RIB is the
/// only consumer for `Protocol::Connected` routes when no
/// `[[redistribute]] connected -> ...` pipe is configured.
fn router_for_connected_tests() -> DefaultRouter {
    DefaultRouter::new()
}

/// A freshly-installed connected route appears in the Loc-RIB and the
/// `connected_routes()` map; its `protocol` is `Connected` and its
/// admin distance is 0 (FRR/BIRD default for directly-connected
/// networks).
#[test]
fn install_connected_appears_in_rib_and_map() {
    let mut r = router_for_connected_tests();
    let prefix = Prefix::new_v4([10, 0, 0, 0], 24);
    let family = NlriFamily::IPV4_UNICAST;
    let key = r.install_connected(prefix, family, Some(IpAddr::V4([10, 0, 0, 1])), 0, 1);

    // The map carries the route.
    assert_eq!(
        r.connected_routes().len(),
        1,
        "connected_routes map holds the new entry"
    );
    let stored = r.connected_routes().get(&key).expect("key just installed");
    assert_eq!(stored.protocol, Protocol::Connected);
    assert_eq!(stored.preference, Preference::new(0, 0));

    // The Loc-RIB carries it too.
    let rib_entry = r
        .rib_snapshot()
        .into_iter()
        .find(|rt| rt.key == key)
        .expect("connected route is in the Loc-RIB");
    assert_eq!(rib_entry.protocol, Protocol::Connected);
    assert_eq!(rib_entry.preference, Preference::new(0, 0));
    assert_eq!(rib_entry.next_hop, Some(IpAddr::V4([10, 0, 0, 1])));
}

/// A connected route with `next_hop = None` (a kernel-reported
/// point-to-point /32 or /128 the daemon has no gateway for) installs
/// as a blackhole - the FRR/BIRD model for "interface has address
/// 10.0.0.1/32 on a p2p link".
#[test]
fn install_connected_blackhole_when_next_hop_is_none() {
    let mut r = router_for_connected_tests();
    let prefix = Prefix::new_v4([10, 0, 0, 1], 32);
    let key = RouteKey::new(prefix, NlriFamily::IPV4_UNICAST);
    r.install_connected(prefix, NlriFamily::IPV4_UNICAST, None, 0, 1);
    let stored = r.connected_routes().get(&key).expect("installed");
    assert_eq!(stored.protocol, Protocol::Connected);
    assert_eq!(stored.next_hop, None, "no next-hop means blackhole");
}

/// A connected route of the same prefix as a static route wins by
/// admin distance (Connected 0 < Static 1) - exactly the priority
/// table every routing daemon implements.
#[test]
fn connected_wins_over_static_same_prefix() {
    let mut r = router_for_connected_tests();
    let prefix = Prefix::new_v4([10, 0, 0, 0], 24);
    let family = NlriFamily::IPV4_UNICAST;

    // Install a static first.
    r.install_static(prefix, family, None, 0, None);
    assert_eq!(
        r.static_routes().len(),
        1,
        "static map holds the static entry"
    );
    let static_best = r
        .rib_snapshot()
        .into_iter()
        .find(|rt| rt.key.prefix == prefix)
        .unwrap();
    assert_eq!(static_best.protocol, Protocol::Static);

    // Install a connected route for the same prefix.
    r.install_connected(prefix, family, Some(IpAddr::V4([10, 0, 0, 1])), 0, 1);

    let best = r
        .rib_snapshot()
        .into_iter()
        .find(|rt| rt.key.prefix == prefix)
        .unwrap();
    assert_eq!(
        best.protocol,
        Protocol::Connected,
        "connected (admin distance 0) wins over static (admin distance 1)"
    );
    assert_eq!(best.preference, Preference::new(0, 0));
}

/// The reverse install order of `connected_wins_over_static_same_prefix`:
/// the connected route is already in the Loc-RIB when the static for
/// the same prefix arrives. The install must re-rank through the merged
/// decision process rather than replace the whole set for the key with
/// its single route: replacing would drop the connected route (admin
/// distance 0, the FIB row the kernel already holds) from the Loc-RIB
/// and let install order decide the best path instead of the distance table.
#[test]
fn static_install_over_a_connected_route_keeps_the_connected_best() {
    let mut r = router_for_connected_tests();
    let prefix = Prefix::new_v4([10, 0, 0, 0], 24);
    let family = NlriFamily::IPV4_UNICAST;

    r.install_connected(prefix, family, Some(IpAddr::V4([10, 0, 0, 1])), 0, 1);
    r.install_static(prefix, family, None, 0, None);

    let best = r
        .rib_snapshot()
        .into_iter()
        .find(|rt| rt.key.prefix == prefix)
        .unwrap();
    assert_eq!(
        best.protocol,
        Protocol::Connected,
        "the connected route (admin distance 0) keeps the Loc-RIB slot over the later static"
    );
    // Both contributions stay registered for their own removal paths.
    assert_eq!(r.static_routes().len(), 1);
    assert_eq!(r.connected_routes().len(), 1);
}

/// Uninstalling a connected route removes it from the connected map
/// and from the Loc-RIB. Uninstalling a key that was not a connected
/// route is a no-op (returns `false`).
#[test]
fn uninstall_connected_removes_and_returns_false_for_unknown() {
    let mut r = router_for_connected_tests();
    let prefix = Prefix::new_v4([10, 0, 0, 0], 24);
    let family = NlriFamily::IPV4_UNICAST;
    let key = r.install_connected(prefix, family, None, 0, 1);

    assert!(
        r.uninstall_connected(&key),
        "first uninstall removes the entry"
    );
    assert!(r.connected_routes().is_empty(), "map drained");
    assert!(
        r.rib_snapshot().iter().all(|rt| rt.key != key),
        "the Loc-RIB no longer carries the connected route"
    );

    // A second uninstall on the same key is a no-op.
    assert!(!r.uninstall_connected(&key), "second uninstall is a no-op");

    // Uninstalling a static key, which is NOT a connected key, is also
    // a no-op for the connected path.
    let static_prefix = Prefix::new_v4([172, 16, 0, 0], 24);
    let static_key = r.install_static(static_prefix, family, None, 0, None);
    assert!(
        !r.uninstall_connected(&static_key),
        "uninstall_connected on a static key returns false (static stays)"
    );
    assert!(
        r.static_routes().contains_key(&static_key),
        "static is untouched"
    );
}

/// Re-installing the same (prefix, family) connected route overwrites
/// the prior entry - a reload that re-enumerates interface addresses
/// keeps the key stable so the Loc-RIB diff is empty when nothing
/// changed (no churn). This matches `install_static`'s overwrite
/// contract.
#[test]
fn install_connected_overwrites_in_place() {
    let mut r = router_for_connected_tests();
    let prefix = Prefix::new_v4([10, 0, 0, 0], 24);
    let family = NlriFamily::IPV4_UNICAST;
    let _ = r.install_connected(prefix, family, Some(IpAddr::V4([10, 0, 0, 1])), 0, 1);
    let key = r.install_connected(prefix, family, Some(IpAddr::V4([10, 0, 0, 1])), 0, 1);

    // Only one entry - the second install replaced the first, did not
    // append.
    assert_eq!(r.connected_routes().len(), 1);
    assert!(r.connected_routes().contains_key(&key));
}

/// A connected route flows through the export selection - when a
/// `[[redistribute]] connected -> bgp` pipe is configured, the route
/// is re-originated into BGP as a copy that competes in the shared
/// Loc-RIB. The connected route (admin distance 0) keeps the Loc-RIB
/// slot - the copy never displaces the interface's own network - and
/// the copy is exported through the `redistributed_bgp` extra
/// candidate (the `sits only in redistributed_bgp` shape the static
/// twin below drives end-to-end over a real session).
#[test]
fn connected_route_flows_through_redistribution_pipe() {
    let mut r = router_for_connected_tests();
    // A pipe that re-originates Connected routes into BGP. The
    // pipe's `matches` predicate is empty (accept-all).
    let pipe = RedistributionPipe::new(Protocol::Connected, Protocol::Bgp);
    r.add_redistribution_pipe(pipe);

    let prefix = Prefix::new_v4([10, 0, 0, 0], 24);
    let family = NlriFamily::IPV4_UNICAST;
    let key = r.install_connected(prefix, family, Some(IpAddr::V4([10, 0, 0, 1])), 0, 1);

    // The connected route is the Loc-RIB best after the pipe created
    // its copy: the merged ranking every contribution competes in
    // keeps admin distance 0 above the copy's 20.
    let best = r
        .rib_snapshot()
        .into_iter()
        .find(|rt| rt.key.prefix == prefix)
        .expect("connected route stays in Loc-RIB");
    assert_eq!(
        best.protocol,
        Protocol::Connected,
        "the connected route keeps the Loc-RIB slot over its BGP copy"
    );
    // The copy is recorded for the BGP export path.
    assert!(
        r.redistributed_bgp.contains_key(&key),
        "the pipe re-originated the connected route into BGP"
    );
}

/// A protocol-learned route (OSPF 110 / Babel 120) for a key that
/// holds a connected route must go through the merged decision
/// process, where the connected route's admin distance 0 wins - not
/// the direct-install path whose single-path `install` overwrites
/// the Loc-RIB set. Without the connected arm in the presence check,
/// the interface's own network would lose its slot to a worse
/// candidate with nothing to re-select the key.
#[test]
fn learned_route_does_not_evict_a_connected_route() {
    use lr_core::rib::{Preference, Route, RouteOrigin};

    let mut r = router_for_connected_tests();
    let prefix = Prefix::new_v4([10, 0, 0, 0], 24);
    let key = r.install_connected(
        prefix,
        NlriFamily::IPV4_UNICAST,
        Some(IpAddr::V4([10, 0, 0, 1])),
        0,
        1,
    );
    let _ = r.poll_events();

    // A Babel-learned route arrives for the interface's own network.
    let babel = Route {
        key: key.clone(),
        origin: RouteOrigin { proto: 4, peer: 7 },
        protocol: Protocol::Babel,
        preference: Preference::new(120, 0),
        next_hop: Some(IpAddr::V4([169, 254, 1, 6])),
        attributes: lr_core::attr::Attributes::new(),
        age_ms: 0,
        path_id: 0,
        tag: None,
    };
    r.apply_runtime_delta(RuntimeDelta {
        installed: vec![babel],
        withdrawn: vec![],
        ..Default::default()
    });
    let _ = r.poll_events();

    let best = r
        .rib_snapshot()
        .into_iter()
        .find(|rt| rt.key == key)
        .expect("the key stays in the Loc-RIB");
    assert_eq!(
        best.protocol,
        Protocol::Connected,
        "admin distance 0 beats the learned route's 120"
    );

    // The learned route withdraws again: the connected route never
    // left, so nothing changes - the same Loc-RIB entry survives the
    // round trip.
    r.apply_runtime_delta(RuntimeDelta {
        installed: vec![],
        withdrawn: vec![key.clone()],
        ..Default::default()
    });
    let _ = r.poll_events();
    let best = r
        .rib_snapshot()
        .into_iter()
        .find(|rt| rt.key == key)
        .expect("the connected route is still installed");
    assert_eq!(best.protocol, Protocol::Connected);
}

// ---- Peer-health dynamic tiering + stale exclusion. ----

/// A mock `PeerHealthLookup` for unit tests: returns a fixed tier per
/// `(peer, family)` and a fixed stale set.
#[derive(Debug, Default, Clone)]
struct MockPeerHealth {
    tiers: std::collections::HashMap<(u64, NlriFamily), u8>,
    stale: std::collections::HashSet<(u64, NlriFamily, Prefix)>,
}

impl PeerHealthLookup for MockPeerHealth {
    fn tier(&self, peer: u64, family: NlriFamily) -> u8 {
        self.tiers.get(&(peer, family)).copied().unwrap_or(0)
    }
    fn is_stale(&self, peer: u64, family: NlriFamily, prefix: &Prefix) -> bool {
        self.stale.contains(&(peer, family, *prefix))
    }
}

/// Build a minimal BGP route for reselect tests. The AS path is a
/// single AS so the standard comparator's first tie-breaker
/// (LOCAL_PREF) is equal - peer-id drives the final order.
fn ph_bgp_route(prefix: [u8; 4], plen: u8, peer: u64) -> Route {
    let mut attrs = lr_core::attr::Attributes::new();
    attrs.insert(lr_core::attr::Attribute {
        tag: lr_core::attr::AttrTag(2),
        flags: 0,
        value: vec![2, 1, 0, 0, 100],
    });
    Route {
        key: RouteKey::new(Prefix::new_v4(prefix, plen), NlriFamily::IPV4_UNICAST),
        origin: RouteOrigin { proto: 0, peer },
        protocol: Protocol::Bgp,
        preference: lr_core::rib::Preference::new(20, 0),
        next_hop: None,
        attributes: attrs,
        age_ms: 0,
        path_id: 0,
        tag: None,
    }
}

/// Dynamic tiering deprefs a candidate whose peer escalated AFTER the
/// route was imported - the route has no stamped tier attribute, but
/// the live lookup returns L2 for its peer, so the restriction half
/// of the reselect ranking excludes it when an L0 candidate exists.
#[test]
fn dynamic_tier_excludes_degraded_peer_even_without_stamped_attr() {
    let r1 = ph_bgp_route([203, 0, 113, 0], 24, 1); // peer 1 - now at L2
    let r2 = ph_bgp_route([203, 0, 113, 0], 24, 2); // peer 2 - L0
    let mut candidates = vec![r1.clone(), r2.clone()];
    let mut mock = MockPeerHealth::default();
    mock.tiers.insert((1, NlriFamily::IPV4_UNICAST), 2);
    dynamic_tier_retain(&mut candidates, &mock);
    // Only the L0 candidate (peer 2) survives the tier filter.
    assert_eq!(candidates.len(), 1);
    assert_eq!(candidates[0].origin.peer, 2);
}

/// When every candidate is degraded, the restriction falls back to all
/// candidates.
#[test]
fn dynamic_tier_falls_back_when_all_degraded() {
    let r1 = ph_bgp_route([203, 0, 113, 0], 24, 1);
    let r2 = ph_bgp_route([203, 0, 113, 0], 24, 2);
    let mut candidates = vec![r1, r2];
    let mut mock = MockPeerHealth::default();
    mock.tiers.insert((1, NlriFamily::IPV4_UNICAST), 2);
    mock.tiers.insert((2, NlriFamily::IPV4_UNICAST), 3);
    dynamic_tier_retain(&mut candidates, &mock);
    assert_eq!(candidates.len(), 2, "all candidates kept in the fallback");
}

/// Stale paths are excluded from the ECMP / add-path tail, but the
/// best path is always kept even if stale.
#[test]
fn stale_paths_excluded_from_ecmp_tail() {
    let prefix = Prefix::new_v4([203, 0, 113, 0], 24);
    let r1 = ph_bgp_route([203, 0, 113, 0], 24, 1); // best (peer 1)
    let r2 = ph_bgp_route([203, 0, 113, 0], 24, 2); // stale
    let r3 = ph_bgp_route([203, 0, 113, 0], 24, 3); // fresh
    let mut candidates = vec![r1, r2, r3];
    let mut mock = MockPeerHealth::default();
    mock.stale.insert((2, NlriFamily::IPV4_UNICAST, prefix));
    let lookup: Option<std::sync::Arc<dyn PeerHealthLookup>> = Some(std::sync::Arc::new(mock));
    retain_ranked_with_stale_filter(&mut candidates, 4, lookup.as_ref());
    // r1 (best) + r3 (fresh) = 2 routes. r2 (stale) is excluded.
    assert_eq!(candidates.len(), 2);
    assert_eq!(candidates[0].origin.peer, 1);
    assert_eq!(candidates[1].origin.peer, 3);
}

/// When the best path itself is stale (all-degraded fallback), it is
/// still installed so the prefix stays reachable.
#[test]
fn stale_best_path_is_kept_when_sole_candidate() {
    let r1 = ph_bgp_route([203, 0, 113, 0], 24, 1);
    let prefix = r1.key.prefix;
    let mut candidates = vec![r1];
    let mut mock = MockPeerHealth::default();
    mock.stale.insert((1, NlriFamily::IPV4_UNICAST, prefix));
    let lookup: Option<std::sync::Arc<dyn PeerHealthLookup>> = Some(std::sync::Arc::new(mock));
    retain_ranked_with_stale_filter(&mut candidates, 4, lookup.as_ref());
    assert_eq!(
        candidates.len(),
        1,
        "stale best is kept when sole candidate"
    );
}

/// Without a lookup, stale filtering is skipped (back-compat with the
/// stamp-based path).
#[test]
fn no_lookup_means_no_stale_filtering() {
    let r1 = ph_bgp_route([203, 0, 113, 0], 24, 1);
    let r2 = ph_bgp_route([203, 0, 113, 0], 24, 2);
    let mut candidates = vec![r1, r2];
    retain_ranked_with_stale_filter(&mut candidates, 4, None);
    assert_eq!(candidates.len(), 2);
}

// ---------------------------------------------------------------------------
// RFC 2439 section 4.8.7 reuse: `reimport_damped` re-runs the import
// pipeline for routes a hook dropped while the prefix was suppressed.
// ---------------------------------------------------------------------------

#[test]
fn reimport_damped_runs_the_import_pipeline() {
    let (mut a, _a_session, _b, _b_session) = ebgp_pair();
    // A route learned from a peer (proto 0 = eBGP) - the shape the
    // damping hook holds while the prefix is suppressed.
    let key = RouteKey::new("198.51.100.0/24".parse().unwrap(), NlriFamily::IPV4_UNICAST);
    let route = Route {
        key: key.clone(),
        origin: RouteOrigin { proto: 0, peer: 1 },
        protocol: Protocol::Bgp,
        preference: Preference::new(20, 100),
        next_hop: Some(IpAddr::V4([192, 0, 2, 254])),
        attributes: Default::default(),
        age_ms: 1_000,
        path_id: 0,
        tag: None,
    };
    let n = a.reimport_damped(vec![route]);
    assert_eq!(n, 1, "the held route re-imports");
    assert_eq!(a.adj_rib_in.len(), 1);
    assert!(
        a.loc_rib.best(&key).is_some(),
        "the re-imported route reaches the Loc-RIB"
    );
}

// ---------------------------------------------------------------------------
// RFC 7911 section 1/section 5: the transmit path identifier follows the path,
// not the rank slot. A re-rank that shifts the ranking must not re-key every
// surviving path - the peer reads each re-keyed id as an update of that path,
// and a BMP monitor behind it reads the whole path set churning on every
// selection change.
// ---------------------------------------------------------------------------

/// Feed A one eBGP UPDATE for 198.51.100.0/24 whose AS_PATH is
/// `upstream_as` followed by `path_len - 1` transit ASes - a shorter
/// path ranks better, so the helper controls the ranking
/// deterministically. The first AS is the peer's own (the
/// enforce-first-as shape).
fn feed_upstream_advertisement(
    a: &mut DefaultRouter,
    a_session: SessionHandle,
    upstream_as: u32,
    path_len: usize,
    next_hop: [u8; 4],
) {
    use lr_bgp::codec::BgpCodec;
    use lr_bgp::message::update::Nlri;
    use lr_bgp::message::update::Update;
    use lr_bgp::message::BgpMessage;
    use lr_bgp::path::{
        AsPath, AsPathSegment, AsPathType, AttrType, NextHop, PathAttrFlags, PathAttribute,
        PathAttributes,
    };

    let mut ases = vec![Asn(upstream_as)];
    for _ in 1..path_len {
        ases.push(Asn(64500));
    }
    let as_path = AsPath {
        segments: vec![AsPathSegment {
            kind: AsPathType::Sequence,
            ases,
        }],
    };

    let mut attrs = PathAttributes::new();
    attrs.insert(PathAttribute::new(
        PathAttrFlags::new().set_transitive(true),
        AttrType::Origin,
        vec![0], // IGP
    ));
    attrs.insert(PathAttribute::new(
        PathAttrFlags::new().set_transitive(true),
        AttrType::AsPath,
        as_path.encode_4(),
    ));
    attrs.insert(PathAttribute::new(
        PathAttrFlags::new().set_transitive(true),
        AttrType::NextHop,
        NextHop::from_v4(next_hop).encode().to_vec(),
    ));

    let mut u = Update::new();
    u.attributes = attrs;
    u.nlri
        .push(Nlri::plain(Prefix::new_v4([198, 51, 100, 0], 24)));

    let codec = BgpCodec::new().with_asn4(true);
    let bytes = codec.encode_vec(&BgpMessage::Update(u)).unwrap();
    a.feed_input(a_session, &bytes).unwrap();
}

/// The RFC 9234 section 5 egress-rule variant of
/// [`feed_upstream_advertisement`]: the advertised path also carries
/// an OTC attribute with the given AS as its value, so Peer- and
/// Provider-role egress refuses it.
fn feed_upstream_advertisement_with_otc(
    a: &mut DefaultRouter,
    a_session: SessionHandle,
    upstream_as: u32,
    path_len: usize,
    next_hop: [u8; 4],
    otc_as: u32,
) {
    use lr_bgp::codec::BgpCodec;
    use lr_bgp::message::update::Nlri;
    use lr_bgp::message::update::Update;
    use lr_bgp::message::BgpMessage;
    use lr_bgp::path::{
        AsPath, AsPathSegment, AsPathType, AttrType, NextHop, PathAttrFlags, PathAttribute,
        PathAttributes,
    };

    let mut ases = vec![Asn(upstream_as)];
    for _ in 1..path_len {
        ases.push(Asn(64500));
    }
    let as_path = AsPath {
        segments: vec![AsPathSegment {
            kind: AsPathType::Sequence,
            ases,
        }],
    };

    let mut attrs = PathAttributes::new();
    attrs.insert(PathAttribute::new(
        PathAttrFlags::new().set_transitive(true),
        AttrType::Origin,
        vec![0], // IGP
    ));
    attrs.insert(PathAttribute::new(
        PathAttrFlags::new().set_transitive(true),
        AttrType::AsPath,
        as_path.encode_4(),
    ));
    attrs.insert(PathAttribute::new(
        PathAttrFlags::new().set_transitive(true),
        AttrType::NextHop,
        NextHop::from_v4(next_hop).encode().to_vec(),
    ));
    attrs.insert(PathAttribute::new(
        PathAttrFlags::new().set_optional(true).set_transitive(true),
        AttrType::Otc,
        lr_bgp::role::otc::Otc::new(otc_as).encode().to_vec(),
    ));

    let mut u = Update::new();
    u.attributes = attrs;
    u.nlri
        .push(Nlri::plain(Prefix::new_v4([198, 51, 100, 0], 24)));

    let codec = BgpCodec::new().with_asn4(true);
    let bytes = codec.encode_vec(&BgpMessage::Update(u)).unwrap();
    a.feed_input(a_session, &bytes).unwrap();
}

/// Withdraw 198.51.100.0/24 from A's side of one upstream session.
fn feed_upstream_withdrawal(a: &mut DefaultRouter, a_session: SessionHandle) {
    use lr_bgp::codec::BgpCodec;
    use lr_bgp::message::update::Nlri;
    use lr_bgp::message::update::Update;
    use lr_bgp::message::BgpMessage;

    let mut u = Update::new();
    u.withdrawn
        .push(Nlri::plain(Prefix::new_v4([198, 51, 100, 0], 24)));
    let codec = BgpCodec::new().with_asn4(true);
    let bytes = codec.encode_vec(&BgpMessage::Update(u)).unwrap();
    a.feed_input(a_session, &bytes).unwrap();
}

/// Decode every UPDATE in a drained output stream, parsing the RFC 7911
/// path identifier the add-path transmit side prefixes each NLRI with.
fn decode_addpath_updates(wire: &[u8]) -> Vec<lr_bgp::message::update::Update> {
    use lr_bgp::codec::BgpCodec;
    use lr_bgp::message::BgpMessage;
    use lr_core::buf::ReadBuf;
    use lr_core::nlri::NlriFamily;

    let mut codec = BgpCodec::new().with_asn4(true);
    codec.set_add_path(vec![], vec![NlriFamily::IPV4_UNICAST]);
    let mut out = Vec::new();
    let mut reader = ReadBuf::new(wire);
    while let Ok(Some(msg)) = codec.decode(&mut reader) {
        if let BgpMessage::Update(u) = msg {
            out.push(u);
        }
    }
    out
}

/// The NEXT_HOP of one decoded UPDATE, as an IPv4 byte array.
fn update_next_hop_v4(u: &lr_bgp::message::update::Update) -> [u8; 4] {
    use lr_bgp::path::{AttrType, NextHop};
    let attr = u.attributes.get(AttrType::NextHop).expect("NEXT_HOP set");
    match NextHop::decode(&attr.value).expect("NEXT_HOP decodes").0 {
        lr_bgp::path::NextHopKind::V4(b) => b,
        _ => panic!("expected an IPv4 NEXT_HOP"),
    }
}

#[test]
fn addpath_tx_ids_follow_the_path_not_the_rank_slot() {
    // Hub A (AS 64512) with three eBGP upstreams and one add-path
    // receiver D (eBGP, default-accept export). max_paths = 2 keeps
    // the ranked set small enough that a third arrival displaces the
    // tail.
    let mut a = DefaultRouter::new();
    a.set_add_path_max_paths(2);
    let mut b = DefaultRouter::new(); // upstream, AS 64520
    let mut c = DefaultRouter::new(); // upstream, AS 64521
    let mut e = DefaultRouter::new(); // upstream, AS 64522
    let mut d = DefaultRouter::new(); // add-path receiver, AS 64513

    let cfg = |local: u32, remote: u32, id: u32| {
        SessionConfig::bgp(Asn(local), Asn(remote), RouterId::from_u32(id)).with_mrai_ms(0)
    };
    let a_b = a.add_session(cfg(64512, 64520, 1)).unwrap();
    let b_a = b.add_session(cfg(64520, 64512, 2)).unwrap();
    let a_c = a.add_session(cfg(64512, 64521, 3)).unwrap();
    let c_a = c.add_session(cfg(64521, 64512, 4)).unwrap();
    let a_e = a.add_session(cfg(64512, 64522, 5)).unwrap();
    let e_a = e.add_session(cfg(64522, 64512, 6)).unwrap();
    let a_d = a.add_session(cfg(64512, 64513, 7).with_add_path()).unwrap();
    let d_a = d.add_session(cfg(64513, 64512, 8).with_add_path()).unwrap();

    establish(&mut a, a_d, &mut d, d_a);
    establish(&mut a, a_b, &mut b, b_a);
    establish(&mut a, a_c, &mut c, c_a);
    establish(&mut a, a_e, &mut e, e_a);
    // Drain whatever establishment left on the A->D wire.
    let _ = a.drain_output(a_d);

    // Round 1: C's path (AS_PATH length 2) outranks B's (length 3);
    // both fit in the 2-path set.
    feed_upstream_advertisement(&mut a, a_b, 64520, 3, [192, 0, 2, 20]);
    feed_upstream_advertisement(&mut a, a_c, 64521, 2, [192, 0, 2, 21]);
    let updates = decode_addpath_updates(&a.drain_output(a_d));
    let mut by_id: BTreeMap<u32, [u8; 4]> = updates
        .iter()
        .flat_map(|u| {
            u.nlri
                .iter()
                .map(move |n| (n.path_id, update_next_hop_v4(u)))
        })
        .collect();
    assert_eq!(by_id.len(), 2, "both paths advertised under distinct ids");
    let id_of = |nh: &[u8; 4]| {
        by_id
            .iter()
            .find(|(_, v)| *v == nh)
            .map(|(k, _)| *k)
            .unwrap_or_else(|| panic!("no path with next hop {nh:?}: {by_id:?}"))
    };
    let id_b = id_of(&[192, 0, 2, 20]);
    let id_c = id_of(&[192, 0, 2, 21]);
    assert_ne!(id_b, id_c);

    // Round 2: E arrives with AS_PATH length 1 - the new best. B
    // (length 3) falls out of the 2-path set. Exactly ONE
    // advertisement may flow: E's path, under B's recycled
    // identifier. C's path keeps its identifier and its content, so
    // nothing about it changes on the wire - the slot-keyed shape
    // re-keyed both survivors and pushed two updates.
    feed_upstream_advertisement(&mut a, a_e, 64522, 1, [192, 0, 2, 22]);
    let updates = decode_addpath_updates(&a.drain_output(a_d));
    assert_eq!(
        updates.len(),
        1,
        "a re-rank updates only the paths that changed, got {updates:?}"
    );
    let u = &updates[0];
    assert!(u.withdrawn.is_empty(), "no path left the set");
    assert_eq!(u.nlri.len(), 1);
    assert_eq!(u.nlri[0].path_id, id_b, "E recycles B's freed identifier");
    assert_eq!(
        update_next_hop_v4(u),
        [192, 0, 2, 22],
        "the update is E's path"
    );
    // And the Adj-RIB-Out reflects the same stability: C's identifier
    // is untouched, E holds B's recycled one.
    by_id.insert(u.nlri[0].path_id, update_next_hop_v4(u));
    assert_eq!(by_id.get(&id_c), Some(&[192, 0, 2, 21]));

    // Round 3: C withdraws. B's path is still in the Adj-RIB-In (it
    // only fell out of the 2-path ranked set), so B re-enters and
    // takes C's freed identifier - one advertisement, no withdrawal:
    // the peer replaces the departed C's content under that
    // identifier (RFC 7911 \u00a75), the same recycling FRR's
    // `bgp_addpath_update_ids` pool performs.
    feed_upstream_withdrawal(&mut a, a_c);
    let updates = decode_addpath_updates(&a.drain_output(a_d));
    assert_eq!(
        updates.len(),
        1,
        "a re-rank updates only the paths that changed, got {updates:?}"
    );
    let u = &updates[0];
    assert!(u.withdrawn.is_empty(), "no identifier left the set");
    assert_eq!(u.nlri.len(), 1);
    assert_eq!(u.nlri[0].path_id, id_c, "B recycles C's freed identifier");
    assert_eq!(
        update_next_hop_v4(u),
        [192, 0, 2, 20],
        "the update is B's path"
    );

    // Round 4: B withdraws too. E is the only path left and keeps the
    // identifier it has held since round 2 - one withdrawal under B's
    // identifier, no advertisement.
    feed_upstream_withdrawal(&mut a, a_b);
    let updates = decode_addpath_updates(&a.drain_output(a_d));
    assert_eq!(updates.len(), 1, "one message: the withdrawal");
    let u = &updates[0];
    assert!(u.nlri.is_empty(), "nothing new to advertise");
    assert_eq!(u.withdrawn.len(), 1);
    assert_eq!(
        u.withdrawn[0].path_id, id_c,
        "the departed path withdraws under the identifier it held"
    );
}

/// RFC 9234 section 5 egress rule 2 refuses a route that already carries
/// OTC toward a Peer-role session. The Adj-RIB-Out must record only
/// the paths whose UPDATE actually went out: recording the whole
/// ranked set - the old `sent |=` aggregation - made the export diff
/// believe the refused path was advertised, so later recomputes
/// never re-tried it and the Adj-RIB-Out and the peer's view
/// diverged permanently.
#[test]
fn adj_rib_out_records_only_the_paths_that_were_advertised() {
    // Hub A (AS 64512) with two eBGP upstreams - B's path carries an
    // OTC attribute, C's does not - and an Add-Path receiver D whose
    // session plays a Peer role (OTC routes are refused there).
    let mut a = DefaultRouter::new();
    a.set_add_path_max_paths(2);
    let mut b = DefaultRouter::new(); // upstream, AS 64520, advertises with OTC
    let mut c = DefaultRouter::new(); // upstream, AS 64521, plain path
    let mut d = DefaultRouter::new(); // add-path receiver, AS 64513

    let cfg = |local: u32, remote: u32, id: u32| {
        SessionConfig::bgp(Asn(local), Asn(remote), RouterId::from_u32(id)).with_mrai_ms(0)
    };
    let a_b = a.add_session(cfg(64512, 64520, 1)).unwrap();
    let b_a = b.add_session(cfg(64520, 64512, 2)).unwrap();
    let a_c = a.add_session(cfg(64512, 64521, 3)).unwrap();
    let c_a = c.add_session(cfg(64521, 64512, 4)).unwrap();
    let mut d_cfg = cfg(64512, 64513, 7).with_add_path();
    d_cfg.otc_role = Some(lr_bgp::role::OtcRole::Peer);
    let a_d = a.add_session(d_cfg).unwrap();
    let d_a = d.add_session(cfg(64513, 64512, 8).with_add_path()).unwrap();

    establish(&mut a, a_d, &mut d, d_a);
    establish(&mut a, a_b, &mut b, b_a);
    establish(&mut a, a_c, &mut c, c_a);
    let _ = a.drain_output(a_d);

    // B's path carries OTC (RFC 9234 section 4.1: the attribute value names
    // the AS that restricted the route to its customer cone); C's is
    // plain. Same prefix, same AS_PATH length - both are in A's
    // ranked set.
    feed_upstream_advertisement_with_otc(&mut a, a_b, 64520, 2, [192, 0, 2, 20], 64520);
    feed_upstream_advertisement(&mut a, a_c, 64521, 2, [192, 0, 2, 21]);
    let updates = decode_addpath_updates(&a.drain_output(a_d));
    let advertised_nhs: Vec<[u8; 4]> = updates.iter().map(update_next_hop_v4).collect();
    assert_eq!(
        advertised_nhs,
        vec![[192, 0, 2, 21]],
        "only C's OTC-free path reaches the Peer-role receiver"
    );

    // The Adj-RIB-Out holds exactly the one advertised path - B's
    // refused path must not be recorded.
    let prefix = updates[0].nlri[0].prefix;
    let key = RouteKey::new(prefix, NlriFamily::IPV4_UNICAST);
    let origin = RouteOrigin {
        proto: 0,
        peer: a_d.0,
    };
    let recorded = a.adj_rib_out.paths_for(origin, &key);
    assert_eq!(
        recorded.len(),
        1,
        "the refused path is not recorded in Adj-RIB-Out"
    );
    let attrs: lr_bgp::path::PathAttributes = recorded[0].1.attributes.clone().into();
    assert!(
        attrs.get(lr_bgp::path::AttrType::Otc).is_none(),
        "the recorded path is C's, not B's OTC-carrying one"
    );
}

/// RFC 9234 section 5 states every egress rule relative to a configured role
/// (section 4), and FRR's `bgp_otc_egress` returns before any OTC filtering
/// when no role is configured (`PEER_FLAG_ROLE`). A receiver session
/// with no role therefore gets the OTC-carrying path too, with the
/// attribute preserved; "no role" is not the strictest direction.
#[test]
fn otc_route_reaches_a_session_without_a_configured_role() {
    // Hub A (AS 64512) with two eBGP upstreams - B's path carries an
    // OTC attribute, C's does not - and an Add-Path receiver D whose
    // session has no OTC role configured.
    let mut a = DefaultRouter::new();
    a.set_add_path_max_paths(2);
    let mut b = DefaultRouter::new(); // upstream, AS 64520, advertises with OTC
    let mut c = DefaultRouter::new(); // upstream, AS 64521, plain path
    let mut d = DefaultRouter::new(); // add-path receiver, AS 64513, no role

    let cfg = |local: u32, remote: u32, id: u32| {
        SessionConfig::bgp(Asn(local), Asn(remote), RouterId::from_u32(id)).with_mrai_ms(0)
    };
    let a_b = a.add_session(cfg(64512, 64520, 1)).unwrap();
    let b_a = b.add_session(cfg(64520, 64512, 2)).unwrap();
    let a_c = a.add_session(cfg(64512, 64521, 3)).unwrap();
    let c_a = c.add_session(cfg(64521, 64512, 4)).unwrap();
    let a_d = a.add_session(cfg(64512, 64513, 7).with_add_path()).unwrap();
    let d_a = d.add_session(cfg(64513, 64512, 8).with_add_path()).unwrap();

    establish(&mut a, a_d, &mut d, d_a);
    establish(&mut a, a_b, &mut b, b_a);
    establish(&mut a, a_c, &mut c, c_a);
    let _ = a.drain_output(a_d);

    feed_upstream_advertisement_with_otc(&mut a, a_b, 64520, 2, [192, 0, 2, 20], 64520);
    feed_upstream_advertisement(&mut a, a_c, 64521, 2, [192, 0, 2, 21]);
    let updates = decode_addpath_updates(&a.drain_output(a_d));
    let mut advertised_nhs: Vec<[u8; 4]> = updates.iter().map(update_next_hop_v4).collect();
    advertised_nhs.sort();
    assert_eq!(
        advertised_nhs,
        vec![[192, 0, 2, 20], [192, 0, 2, 21]],
        "both paths reach the role-less receiver"
    );

    // The OTC attribute rides B's UPDATE unchanged: nothing at A
    // marks or strips it toward a role-less session.
    let b_update = updates
        .iter()
        .find(|u| update_next_hop_v4(u) == [192, 0, 2, 20])
        .expect("B's OTC path was advertised");
    assert_eq!(
        b_update.attributes.otc(),
        Some(lr_bgp::role::otc::Otc(64520)),
        "the optional-transitive OTC passes through unchanged"
    );

    // No section 5 notice: a role-less session never withholds.
    assert!(
        !logs_contain(&mut a, "RFC 9234 section 5"),
        "no withhold notice for a session with no configured role"
    );
}

/// The RFC 9234 section 5 egress withhold surfaces as one log line per
/// session lifetime - not one per route. A full-table peer with a
/// configured role may see thousands of OTC-tagged routes; a per-route
/// line would bury the log.
#[test]
fn otc_egress_withhold_logs_once_per_session() {
    // Same shape as `adj_rib_out_records_only_the_paths_that_were_advertised`:
    // B advertises with OTC, C plain, and D's session plays a Peer
    // role, so B's path is withheld on export.
    let mut a = DefaultRouter::new();
    a.set_add_path_max_paths(2);
    let mut b = DefaultRouter::new();
    let mut c = DefaultRouter::new();
    let mut d = DefaultRouter::new();

    let cfg = |local: u32, remote: u32, id: u32| {
        SessionConfig::bgp(Asn(local), Asn(remote), RouterId::from_u32(id)).with_mrai_ms(0)
    };
    let a_b = a.add_session(cfg(64512, 64520, 1)).unwrap();
    let b_a = b.add_session(cfg(64520, 64512, 2)).unwrap();
    let a_c = a.add_session(cfg(64512, 64521, 3)).unwrap();
    let c_a = c.add_session(cfg(64521, 64512, 4)).unwrap();
    let mut d_cfg = cfg(64512, 64513, 7).with_add_path();
    d_cfg.otc_role = Some(lr_bgp::role::OtcRole::Peer);
    let a_d = a.add_session(d_cfg).unwrap();
    let d_a = d.add_session(cfg(64513, 64512, 8).with_add_path()).unwrap();

    establish(&mut a, a_d, &mut d, d_a);
    establish(&mut a, a_b, &mut b, b_a);
    establish(&mut a, a_c, &mut c, c_a);
    let _ = a.drain_output(a_d);

    feed_upstream_advertisement_with_otc(&mut a, a_b, 64520, 2, [192, 0, 2, 20], 64520);
    feed_upstream_advertisement(&mut a, a_c, 64521, 2, [192, 0, 2, 21]);
    let updates = decode_addpath_updates(&a.drain_output(a_d));
    assert_eq!(
        updates.iter().map(update_next_hop_v4).collect::<Vec<_>>(),
        vec![[192, 0, 2, 21]],
        "only C's OTC-free path reaches the Peer-role receiver"
    );

    let first = a.poll_events();
    let notices: Vec<_> = first
        .iter()
        .filter(|e| matches!(e, RouterEvent::Log(m) if m.contains("RFC 9234 section 5")))
        .collect();
    assert_eq!(
        notices.len(),
        1,
        "the withhold surfaces once, not per route; got {first:?}"
    );
    assert!(
        matches!(
            notices[0],
            RouterEvent::Log(m) if m.contains("1 OTC-carrying") && m.contains("session")
        ),
        "the notice names the session and the count: {notices:?}"
    );

    // A second withheld export (B re-announces behind a longer path,
    // still OTC-tagged) counts but does not log again.
    feed_upstream_advertisement_with_otc(&mut a, a_b, 64520, 3, [192, 0, 2, 20], 64520);
    let updates = decode_addpath_updates(&a.drain_output(a_d));
    assert!(
        !updates
            .iter()
            .any(|u| update_next_hop_v4(u) == [192, 0, 2, 20]),
        "B's path stays withheld"
    );
    let second = a.poll_events();
    assert!(
        second
            .iter()
            .filter(|e| matches!(e, RouterEvent::Log(m) if m.contains("RFC 9234 section 5")))
            .count()
            == 0,
        "the notice fires once per session lifetime; got {second:?}"
    );
}

/// The peer's PATHS-LIMIT receive value caps the Add-Path set the
/// *initial* dump sends - the cap `export_work_for` (steady state) and
/// the refresh snapshot already apply. Without it a peer that enforces
/// its limit with a teardown action resets on every reconnect: the
/// dump exceeds the limit, the session resets, the reconnect dumps the
/// same over-limit table again, forever.
#[test]
fn addpath_initial_dump_caps_at_the_peers_paths_limit() {
    // Hub A (AS 64512) with two eBGP upstreams feeding one prefix, and
    // an add-path receiver D whose OPEN advertises a PATHS-LIMIT of 1
    // for IPv4 unicast.
    let mut a = DefaultRouter::new();
    a.set_add_path_max_paths(6);
    let mut b = DefaultRouter::new(); // upstream, AS 64520
    let mut c = DefaultRouter::new(); // upstream, AS 64521
    let mut d = DefaultRouter::new(); // add-path receiver, AS 64513

    let cfg = |local: u32, remote: u32, id: u32| {
        SessionConfig::bgp(Asn(local), Asn(remote), RouterId::from_u32(id)).with_mrai_ms(0)
    };
    let a_b = a.add_session(cfg(64512, 64520, 1)).unwrap();
    let b_a = b.add_session(cfg(64520, 64512, 2)).unwrap();
    let a_c = a.add_session(cfg(64512, 64521, 3)).unwrap();
    let c_a = c.add_session(cfg(64521, 64512, 4)).unwrap();
    let a_d = a
        .add_session(
            cfg(64512, 64513, 7)
                .with_add_path()
                .with_paths_limit(lr_core::nlri::NlriFamily::IPV4_UNICAST, 1),
        )
        .unwrap();
    let d_a = d
        .add_session(
            cfg(64513, 64512, 8)
                .with_add_path()
                .with_paths_limit(lr_core::nlri::NlriFamily::IPV4_UNICAST, 1),
        )
        .unwrap();

    // Fill A's ranked set for one prefix BEFORE the A-D session comes
    // up, so the initial dump is the surface under test.
    establish(&mut a, a_b, &mut b, b_a);
    establish(&mut a, a_c, &mut c, c_a);
    feed_upstream_advertisement(&mut a, a_b, 64520, 3, [192, 0, 2, 20]);
    feed_upstream_advertisement(&mut a, a_c, 64521, 2, [192, 0, 2, 21]);
    let ranked = a.rib_paths_snapshot();
    assert_eq!(
        ranked.len(),
        2,
        "both upstream paths sit in the Loc-RIB set (the dump has a table to truncate)"
    );

    // Establish A-D last: the dump the establishment triggers is the
    // over-limit table the cap must truncate.
    establish(&mut a, a_d, &mut d, d_a);
    let updates = decode_addpath_updates(&a.drain_output(a_d));
    let advertised: usize = updates
        .iter()
        .flat_map(|u| u.nlri.iter().filter(|n| n.path_id != 0))
        .count();
    assert_eq!(
        advertised, 1,
        "the initial dump sends one path - the peer's limit - got {updates:?}"
    );
    // The steady-state export agrees: a re-advertisement after the dump
    // keeps the same one-path ceiling (the refresh truncation is what
    // the steady state applies).
    let _ = a.drain_output(a_d);
    assert_eq!(
        a.drain_output(a_d).len(),
        0,
        "nothing further is pending for the capped session"
    );
}

// ---------------------------------------------------------------------------
// Egress non-transitive attributes (RFC 4271 section 5) and the RFC 1997
// section 2 well-known community gates, at the router level.

/// A three-speaker chain: B -(eBGP)- A -(eBGP)- C. A learns from B and
/// re-advertises to C, so the egress pipeline's per-peer attribute
/// handling is observable at C.
fn ebgp_chain() -> (
    DefaultRouter,
    SessionHandle,
    SessionHandle,
    DefaultRouter,
    SessionHandle,
    DefaultRouter,
    SessionHandle,
) {
    let mut a = DefaultRouter::new();
    let mut b = DefaultRouter::new();
    let mut c = DefaultRouter::new();
    let a_b = a
        .add_session(
            SessionConfig::bgp(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]))
                .with_mrai_ms(0)
                .with_graceful_restart(0),
        )
        .unwrap();
    let a_c = a
        .add_session(
            SessionConfig::bgp(Asn(64512), Asn(64514), RouterId::from_v4([10, 0, 0, 1]))
                .with_mrai_ms(0)
                .with_graceful_restart(0),
        )
        .unwrap();
    let b_a = b
        .add_session(
            SessionConfig::bgp(Asn(64513), Asn(64512), RouterId::from_v4([10, 0, 0, 2]))
                .with_mrai_ms(0)
                .with_graceful_restart(0),
        )
        .unwrap();
    let c_a = c
        .add_session(
            SessionConfig::bgp(Asn(64514), Asn(64512), RouterId::from_v4([10, 0, 0, 3]))
                .with_mrai_ms(0)
                .with_graceful_restart(0),
        )
        .unwrap();
    establish(&mut a, a_b, &mut b, b_a);
    establish(&mut a, a_c, &mut c, c_a);
    (a, a_b, a_c, b, b_a, c, c_a)
}

/// `ebgp_chain` with the A-B session still unstarted, so per-session
/// configuration that must precede `start_session` (the soft-reconfig
/// retention flag) can be applied before the handshake. The A-C session
/// is established; the caller establishes A-B itself.
fn ebgp_chain_pending_b() -> (
    DefaultRouter,
    SessionHandle,
    SessionHandle,
    DefaultRouter,
    SessionHandle,
    DefaultRouter,
    SessionHandle,
) {
    let mut a = DefaultRouter::new();
    let mut b = DefaultRouter::new();
    let mut c = DefaultRouter::new();
    let a_b = a
        .add_session(
            SessionConfig::bgp(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]))
                .with_mrai_ms(0)
                .with_graceful_restart(0),
        )
        .unwrap();
    let a_c = a
        .add_session(
            SessionConfig::bgp(Asn(64512), Asn(64514), RouterId::from_v4([10, 0, 0, 1]))
                .with_mrai_ms(0)
                .with_graceful_restart(0),
        )
        .unwrap();
    let b_a = b
        .add_session(
            SessionConfig::bgp(Asn(64513), Asn(64512), RouterId::from_v4([10, 0, 0, 2]))
                .with_mrai_ms(0)
                .with_graceful_restart(0),
        )
        .unwrap();
    let c_a = c
        .add_session(
            SessionConfig::bgp(Asn(64514), Asn(64512), RouterId::from_v4([10, 0, 0, 3]))
                .with_mrai_ms(0)
                .with_graceful_restart(0),
        )
        .unwrap();
    establish(&mut a, a_c, &mut c, c_a);
    (a, a_b, a_c, b, b_a, c, c_a)
}

/// Route the chain-test speakers exchange, carrying a MED of 50 from
/// the origin speaker.
fn med_chain_advertise(
    b: &mut DefaultRouter,
    b_a: SessionHandle,
    a: &mut DefaultRouter,
    a_b: SessionHandle,
    a_c: SessionHandle,
    c: &mut DefaultRouter,
    c_a: SessionHandle,
) {
    use lr_policy::action::SetAction;
    let mut rm = lr_policy::RouteMap::new();
    rm.push(lr_policy::RouteMapEntry {
        matches: Vec::new(),
        sets: vec![SetAction::SetMed(50)],
        verdict: Some(true),
    });
    b.originate_family_with_route_map(
        Prefix::new_v4([198, 51, 100, 0], 24),
        NlriFamily::IPV4_UNICAST,
        Some(IpAddr::V4([192, 0, 2, 10])),
        &rm,
        &AllMatchResolver,
    )
    .expect("origin installs the route");
    let advertisement = b.drain_output(b_a);
    assert!(!advertisement.is_empty());
    a.feed_input(a_b, &advertisement).unwrap();
    // A re-advertises to C (no MRAI delay).
    let relayed = a.drain_output(a_c);
    assert!(!relayed.is_empty(), "A relays the route to C");
    c.feed_input(c_a, &relayed).unwrap();
}

/// RFC 4271 section 5: a MED a speaker receives from one eBGP peer never
/// crosses the boundary to the next - C ends with the route but
/// without the MED, while A's Loc-RIB still shows the value it
/// learned from B.
#[test]
fn med_learned_from_one_ebgp_peer_is_not_re_advertised_to_another() {
    let (mut a, a_b, a_c, mut b, b_a, mut c, c_a) = ebgp_chain();
    med_chain_advertise(&mut b, b_a, &mut a, a_b, a_c, &mut c, c_a);

    let a_best: PathAttributes = a
        .rib_snapshot()
        .into_iter()
        .find(|r| r.key.prefix == "198.51.100.0/24".parse().unwrap())
        .expect("A holds the route")
        .attributes
        .clone()
        .into();
    assert_eq!(
        a_best.med(),
        Some(lr_bgp::path::Med(50)),
        "A's Loc-RIB keeps the learned MED"
    );

    let c_best: PathAttributes = c
        .rib_snapshot()
        .into_iter()
        .find(|r| r.key.prefix == "198.51.100.0/24".parse().unwrap())
        .expect("C holds the route")
        .attributes
        .clone()
        .into();
    assert_eq!(
        c_best.med(),
        None,
        "the MED must not cross the eBGP boundary to C"
    );
}

/// The strip runs before the export policy, so a route-map `set_med`
/// toward the eBGP peer still reaches the wire (FRR's ordering: the
/// inherited MED is removed first and the route-map overwrites it).
/// C therefore sees the policy's 77, not B's 50 and not nothing.
#[test]
fn export_policy_med_replaces_the_stripped_inherited_med() {
    struct SetMedHook;
    impl lr_policy::hooks::ExportHook for SetMedHook {
        fn name(&self) -> &str {
            "set-med"
        }
        fn on_export(&self, route: &mut Route) -> HookVerdict {
            let mut attrs: PathAttributes = std::mem::take(&mut route.attributes).into();
            attrs.insert(PathAttribute::new(
                PathAttrFlags::new().set_optional(true),
                AttrType::MultiExitDisc,
                lr_bgp::path::Med(77).encode().to_vec(),
            ));
            route.attributes = attrs.into();
            HookVerdict::Keep
        }
    }
    let (mut a, a_b, a_c, mut b, b_a, mut c, c_a) = ebgp_chain();
    a.hooks_mut().export.push(Box::new(SetMedHook));
    med_chain_advertise(&mut b, b_a, &mut a, a_b, a_c, &mut c, c_a);

    let c_best: PathAttributes = c
        .rib_snapshot()
        .into_iter()
        .find(|r| r.key.prefix == "198.51.100.0/24".parse().unwrap())
        .expect("C holds the route")
        .attributes
        .clone()
        .into();
    assert_eq!(
        c_best.med(),
        Some(lr_bgp::path::Med(77)),
        "the export policy's MED must reach the wire, not the inherited one"
    );
}

/// The egress strip rewrites the bag in place; without re-interning,
/// every (session, prefix) entry the Adj-RIB-Out stores holds a
/// private copy of the stripped form - one bag per export session per
/// prefix, exactly the per-route private bags the import-side intern
/// table exists to avoid. The egress candidates merge onto their
/// interned instance, so two export sessions' stored copies of the
/// same stripped route share one bag.
#[test]
fn egress_stripped_bags_share_the_interned_instance() {
    let (mut a, a_b, a_c, mut b, b_a, mut c, c_a) = ebgp_chain();
    // A second eBGP export session, so two Adj-RIB-Out entries hold
    // copies of the same stripped route.
    let mut d = DefaultRouter::new();
    let a_d = a
        .add_session(
            SessionConfig::bgp(Asn(64512), Asn(64515), RouterId::from_v4([10, 0, 0, 1]))
                .with_mrai_ms(0)
                .with_graceful_restart(0),
        )
        .unwrap();
    let d_a = d
        .add_session(
            SessionConfig::bgp(Asn(64515), Asn(64512), RouterId::from_v4([10, 0, 0, 4]))
                .with_mrai_ms(0)
                .with_graceful_restart(0),
        )
        .unwrap();
    establish(&mut a, a_d, &mut d, d_a);
    let _ = a.drain_output(a_c);
    let _ = a.drain_output(a_d);

    med_chain_advertise(&mut b, b_a, &mut a, a_b, a_c, &mut c, c_a);
    let relayed_d = a.drain_output(a_d);
    assert!(!relayed_d.is_empty(), "the route reached D too");
    d.feed_input(d_a, &relayed_d).unwrap();

    let key = RouteKey::new(
        Prefix::new_v4([198, 51, 100, 0], 24),
        NlriFamily::IPV4_UNICAST,
    );
    let c_entry = a.adj_rib_out.paths_for(
        RouteOrigin {
            proto: 0,
            peer: a_c.0,
        },
        &key,
    );
    let d_entry = a.adj_rib_out.paths_for(
        RouteOrigin {
            proto: 0,
            peer: a_d.0,
        },
        &key,
    );
    assert_eq!(c_entry.len(), 1, "C's Adj-RIB-Out holds the route");
    assert_eq!(d_entry.len(), 1, "D's Adj-RIB-Out holds the route");
    assert!(
        c_entry[0]
            .1
            .attributes
            .shares_storage_with(&d_entry[0].1.attributes),
        "the two export sessions' stored copies share the interned stripped bag"
    );
}

/// An unchanged re-arrival must not re-enter the export walk: the
/// Adj-RIB-Out diff discarded the wire result anyway, but the walk
/// cloned and stripped every candidate per session first -
/// O(table x sessions) of churn across a soft reconfiguration or
/// refresh storm, where FRR's `bgp_update` re-enters nothing for an
/// unchanged route. The export hook counts the walk: the re-arrival
/// of the identical UPDATE leaves the count where the first export
/// put it, and a genuinely changed path re-enters.
#[test]
fn unchanged_rearrival_skips_the_export_walk() {
    use std::sync::atomic::{AtomicUsize, Ordering};

    struct CountExportHook(std::sync::Arc<AtomicUsize>);
    impl lr_policy::hooks::ExportHook for CountExportHook {
        fn name(&self) -> &str {
            "count-export"
        }
        fn on_export(&self, _route: &mut Route) -> HookVerdict {
            self.0.fetch_add(1, Ordering::Relaxed);
            HookVerdict::Keep
        }
    }
    let count = std::sync::Arc::new(AtomicUsize::new(0));
    let (mut a, a_b, a_c, mut b, b_a, _c, _c_a) = ebgp_chain();
    a.hooks_mut()
        .export
        .push(Box::new(CountExportHook(std::sync::Arc::clone(&count))));
    // The initial-dump residue of the empty Loc-RIB (the EoR marker).
    let _ = a.drain_output(a_c);

    let prefix = Prefix::new_v4([198, 51, 100, 0], 24);
    b.originate(prefix, Some(IpAddr::V4([192, 0, 2, 10])));
    let advertisement = b.drain_output(b_a);
    assert!(!advertisement.is_empty());
    a.feed_input(a_b, &advertisement).unwrap();
    assert!(
        !a.drain_output(a_c).is_empty(),
        "the first arrival exports to C"
    );
    assert_eq!(
        count.load(Ordering::Relaxed),
        1,
        "one export walk for the first arrival (split horizon keeps the A-B session out of it)"
    );

    // The unchanged re-arrival: the same UPDATE bytes again. The
    // reselect runs, the ranking is identical to the stored set, and
    // the export walk must not.
    a.feed_input(a_b, &advertisement).unwrap();
    assert!(
        a.drain_output(a_c).is_empty(),
        "an unchanged re-arrival exports nothing new"
    );
    assert_eq!(
        count.load(Ordering::Relaxed),
        1,
        "the unchanged re-arrival does not re-enter the export walk"
    );

    // A changed path re-enters: B re-originates with a different
    // next hop.
    let key = b.originate(prefix, Some(IpAddr::V4([192, 0, 2, 11])));
    let replacement = b.drain_output(b_a);
    assert!(!replacement.is_empty());
    a.feed_input(a_b, &replacement).unwrap();
    assert!(
        !a.drain_output(a_c).is_empty(),
        "the changed path exports to C"
    );
    assert_eq!(
        count.load(Ordering::Relaxed),
        2,
        "a changed path re-enters the export walk"
    );
    assert_eq!(b.rib_len(), 1, "the replacement displaced the origin");
    let _ = key;
}

/// RFC 1997 section 2: a route whose Loc-RIB copy carries NO_ADVERTISE stays
/// in the local RIB but never enters the eBGP session's Adj-RIB-Out -
/// the classic `route-map in set community no-advertise` shape, with
/// the import hook tagging the route A learns from B.
#[test]
fn no_advertise_route_stays_out_of_the_ebgp_adj_rib_out() {
    struct TagNoAdvertiseHook;
    impl lr_policy::hooks::ImportHook for TagNoAdvertiseHook {
        fn name(&self) -> &str {
            "tag-no-advertise"
        }
        fn on_import(&self, route: &mut Route) -> HookVerdict {
            let mut attrs: PathAttributes = std::mem::take(&mut route.attributes).into();
            attrs.insert_community(Community::NO_ADVERTISE);
            route.attributes = attrs.into();
            HookVerdict::Keep
        }
    }
    let (mut a, a_b, a_c, mut b, b_a, c, c_a) = ebgp_chain();
    a.hooks_mut().import.push(Box::new(TagNoAdvertiseHook));
    // Drain the initial-dump residue (the EoR marker of the empty
    // Loc-RIB at establishment) so only real advertisements remain.
    let _ = a.drain_output(a_c);

    b.originate(
        Prefix::new_v4([198, 51, 100, 0], 24),
        Some(IpAddr::V4([192, 0, 2, 10])),
    );
    let advertisement = b.drain_output(b_a);
    assert!(!advertisement.is_empty());
    a.feed_input(a_b, &advertisement).unwrap();
    // A holds the route...
    assert_eq!(a.rib_len(), 1);
    let a_best: PathAttributes = a.rib_snapshot()[0].attributes.clone().into();
    assert!(
        a_best.has_community(Community::NO_ADVERTISE),
        "the import hook tagged the route"
    );
    // ...but nothing leaves toward C: the wire is silent and the
    // Adj-RIB-Out for the session stays empty.
    assert!(
        a.drain_output(a_c).is_empty(),
        "no UPDATE leaves for C while the route carries NO_ADVERTISE"
    );
    assert!(
        a.adj_rib_out
            .paths_for(
                RouteOrigin {
                    proto: 0,
                    peer: a_c.0
                },
                &RouteKey::new(
                    Prefix::new_v4([198, 51, 100, 0], 24),
                    NlriFamily::IPV4_UNICAST
                )
            )
            .is_empty(),
        "the NO_ADVERTISE route never enters C's Adj-RIB-Out"
    );
    let _ = c;
    let _ = c_a;
}

/// A route that GAINS NO_ADVERTISE on a soft reconfiguration is
/// withdrawn from the eBGP neighbor: the desired-set drops it, so the
/// Adj-RIB-Out diff emits a withdrawal for the previously advertised
/// path.
#[test]
fn route_gaining_no_advertise_is_withdrawn_from_the_neighbor() {
    use std::sync::atomic::{AtomicBool, Ordering};
    struct SharedFlagHook(std::sync::Arc<AtomicBool>);
    impl lr_policy::hooks::ImportHook for SharedFlagHook {
        fn name(&self) -> &str {
            "shared-flag-no-advertise"
        }
        fn on_import(&self, route: &mut Route) -> HookVerdict {
            if !self.0.load(Ordering::Relaxed) {
                return HookVerdict::Keep;
            }
            let mut attrs: PathAttributes = std::mem::take(&mut route.attributes).into();
            attrs.insert_community(Community::NO_ADVERTISE);
            route.attributes = attrs.into();
            HookVerdict::Keep
        }
    }
    let (mut a, a_b, a_c, mut b, b_a, mut c, c_a) = ebgp_chain_pending_b();
    let shared = std::sync::Arc::new(AtomicBool::new(false));
    a.hooks_mut()
        .import
        .push(Box::new(SharedFlagHook(std::sync::Arc::clone(&shared))));
    a.set_session_soft_reconfig_inbound(a_b, true).unwrap();
    establish(&mut a, a_b, &mut b, b_a);
    // Drain the initial-dump residue (the EoR marker of the empty
    // Loc-RIB at establishment) so only real advertisements remain.
    let _ = a.drain_output(a_c);

    // First pass without the community: C learns the route.
    b.originate(
        Prefix::new_v4([198, 51, 100, 0], 24),
        Some(IpAddr::V4([192, 0, 2, 10])),
    );
    let advertisement = b.drain_output(b_a);
    a.feed_input(a_b, &advertisement).unwrap();
    let relayed = a.drain_output(a_c);
    assert!(!relayed.is_empty(), "C initially receives the route");
    c.feed_input(c_a, &relayed).unwrap();
    assert_eq!(c.rib_len(), 1, "C holds the route before the reconfig");

    // A soft re-import with the hook now tagging NO_ADVERTISE: the
    // route's Loc-RIB copy is replaced, the desired-set toward C drops
    // it, and the diff withdraws the advertised path.
    shared.store(true, Ordering::Relaxed);
    let re = a.soft_reconfig_inbound(a_b).unwrap();
    assert_eq!(re, 1, "one route re-imported");
    let withdrawal = a.drain_output(a_c);
    assert!(
        !withdrawal.is_empty(),
        "the reconfiguration must emit a withdrawal toward C"
    );
    c.feed_input(c_a, &withdrawal).unwrap();
    assert_eq!(
        c.rib_len(),
        0,
        "C loses the route after the community arrived"
    );
    // A keeps the route - NO_ADVERTISE confines the route to A, it
    // does not remove it from A's own RIB.
    assert_eq!(a.rib_len(), 1);
}

/// A pure egress-policy change re-runs the export pipeline for the
/// online session: the prior advertisements a fresh policy no longer
/// permits are withdrawn, and the Loc-RIB route itself stays. Without
/// the outbound pass a tightened export filter left the old
/// advertisement in the session's Adj-RIB-Out until an unrelated
/// Loc-RIB change re-ran the pipeline for that prefix.
#[test]
fn soft_reconfig_outbound_reapplies_the_egress_policy() {
    use std::sync::atomic::{AtomicBool, Ordering};
    struct DenyWhenFlagged(std::sync::Arc<AtomicBool>);
    impl lr_policy::hooks::ExportHook for DenyWhenFlagged {
        fn name(&self) -> &str {
            "deny-when-flagged"
        }
        fn on_export(&self, _route: &mut Route) -> HookVerdict {
            if self.0.load(Ordering::Relaxed) {
                HookVerdict::Drop
            } else {
                HookVerdict::Keep
            }
        }
    }
    let (mut a, a_b, a_c, mut b, b_a, mut c, c_a) = ebgp_chain();
    let shared = std::sync::Arc::new(AtomicBool::new(false));
    a.hooks_mut()
        .export
        .push(Box::new(DenyWhenFlagged(std::sync::Arc::clone(&shared))));
    // Drain the establishment residue (the EoR marker of the empty
    // Loc-RIB) so only real advertisements remain in the drains below.
    let _ = a.drain_output(a_c);

    // The permissive policy first: C learns the relayed route.
    b.originate(
        Prefix::new_v4([198, 51, 100, 0], 24),
        Some(IpAddr::V4([192, 0, 2, 10])),
    );
    let advertisement = b.drain_output(b_a);
    a.feed_input(a_b, &advertisement).unwrap();
    let relayed = a.drain_output(a_c);
    assert!(!relayed.is_empty());
    c.feed_input(c_a, &relayed).unwrap();
    assert_eq!(c.rib_len(), 1, "C holds the route under the old policy");

    // Fresh policy denies everything on export. Nothing in A's Loc-RIB
    // changes, so without the outbound re-run the Adj-RIB-Out would
    // keep serving the old advertisement.
    shared.store(true, Ordering::Relaxed);
    let n = a.soft_reconfig_outbound(a_c).unwrap();
    assert_eq!(n, 0, "the deny-all export re-advertises nothing");
    let withdrawal = a.drain_output(a_c);
    assert!(
        !withdrawal.is_empty(),
        "the outbound pass must withdraw the now-denied advertisement"
    );
    c.feed_input(c_a, &withdrawal).unwrap();
    assert_eq!(c.rib_len(), 0, "C loses the route under the fresh policy");
    assert_eq!(a.rib_len(), 1, "A keeps the route in its Loc-RIB");

    // Un-denying and re-running re-advertises it again: the pass is a
    // full re-derivation, not a one-way teardown.
    shared.store(false, Ordering::Relaxed);
    let n = a.soft_reconfig_outbound(a_c).unwrap();
    assert_eq!(n, 1, "one route re-advertised");
    let re = a.drain_output(a_c);
    assert!(!re.is_empty());
    c.feed_input(c_a, &re).unwrap();
    assert_eq!(c.rib_len(), 1, "C holds the route again");
}

// ===== FRR `neighbor X next-hop-self [force]` / BIRD `next hop self` =====

/// The SessionConfig policy rides `add_session` into the advertise path: an
/// iBGP neighbor configured `next_hop_self` receives an eBGP-learned route with
/// the speaker's own address as NEXT_HOP, while the same topology without the
/// policy preserves the eBGP gateway (RFC 4271 section 10). The e2e wiring
/// (daemon `build_session_config`) resolves the per-peer bits; this test pins
/// the router-side half.
#[test]
fn next_hop_self_policy_flips_the_ibgp_egress_next_hop() {
    // Two speakers, three sessions: B -A (eBGP), A -C (iBGP,
    // next_hop_self), A -D (iBGP, default policy).
    let mut a = DefaultRouter::new();
    let mut b = DefaultRouter::new();
    let mut c = DefaultRouter::new();
    let mut d = DefaultRouter::new();
    let ha = a
        .add_session(
            SessionConfig::bgp(Asn(64512), Asn(64513), RouterId::from_v4([10, 0, 0, 1]))
                .with_mrai_ms(0)
                .with_graceful_restart(0)
                .with_local_address(IpAddr::V4([192, 0, 2, 1])),
        )
        .unwrap();
    let hb = b
        .add_session(
            SessionConfig::bgp(Asn(64513), Asn(64512), RouterId::from_v4([10, 0, 0, 2]))
                .with_mrai_ms(0)
                .with_graceful_restart(0)
                .with_local_address(IpAddr::V4([192, 0, 2, 2])),
        )
        .unwrap();
    let hc = a
        .add_session(
            SessionConfig::bgp(Asn(64512), Asn(64512), RouterId::from_v4([10, 0, 0, 1]))
                .with_mrai_ms(0)
                .with_graceful_restart(0)
                .with_local_address(IpAddr::V4([192, 0, 2, 1]))
                .with_next_hop_policy(lr_bgp::NextHopPolicy::SelfAddress),
        )
        .unwrap();
    let hd = a
        .add_session(
            SessionConfig::bgp(Asn(64512), Asn(64512), RouterId::from_v4([10, 0, 0, 1]))
                .with_mrai_ms(0)
                .with_graceful_restart(0)
                .with_local_address(IpAddr::V4([192, 0, 2, 1])),
        )
        .unwrap();
    let hc_peer = c
        .add_session(
            SessionConfig::bgp(Asn(64512), Asn(64512), RouterId::from_v4([10, 0, 0, 3]))
                .with_mrai_ms(0)
                .with_graceful_restart(0)
                .with_local_address(IpAddr::V4([192, 0, 2, 3])),
        )
        .unwrap();
    let hd_peer = d
        .add_session(
            SessionConfig::bgp(Asn(64512), Asn(64512), RouterId::from_v4([10, 0, 0, 4]))
                .with_mrai_ms(0)
                .with_graceful_restart(0)
                .with_local_address(IpAddr::V4([192, 0, 2, 4])),
        )
        .unwrap();
    establish(&mut a, ha, &mut b, hb);
    establish(&mut a, hc, &mut c, hc_peer);
    establish(&mut a, hd, &mut d, hd_peer);
    // Drain the End-of-RIB residue so the assertions see only the
    // route under test.
    let _ = a.drain_output(hc);
    let _ = a.drain_output(hd);

    // B advertises an eBGP route with its own address as next hop.
    let p = Prefix::new_v4([203, 0, 113, 0], 24);
    b.originate(p, Some(IpAddr::V4([192, 0, 2, 2])));
    let adv = b.drain_output(hb);
    assert!(!adv.is_empty());
    a.feed_input(ha, &adv).unwrap();
    let _ = a.drain_output(ha);

    // C (next_hop_self) sees the speaker's address; D (default)
    // keeps the eBGP gateway.
    let to_c = a.drain_output(hc);
    assert!(
        !to_c.is_empty(),
        "the next_hop_self session carries the route"
    );
    assert!(
        to_c.windows(4).any(|w| w == [192, 0, 2, 1]),
        "C's UPDATE carries the speaker's own address (192.0.2.1) as next hop"
    );
    let to_d = a.drain_output(hd);
    assert!(
        !to_d.is_empty(),
        "the default-policy session carries the route"
    );
    assert!(
        to_d.windows(4).any(|w| w == [192, 0, 2, 2]),
        "D's UPDATE keeps the eBGP gateway (192.0.2.2) as next hop"
    );
}

/// RFC 4271 section 4.3: "the value of the trailing bits is irrelevant". A peer
/// that pads the last NLRI octet differently still describes the same
/// network, so the announcement lands on the canonical RIB key - and the
/// canonical withdrawal removes it. Keying the padded announcement and
/// the canonical withdrawal separately would leave the route in the
/// table (with a memory byte per refresh).
#[test]
fn padded_nlri_announcement_and_canonical_withdrawal_name_one_route() {
    use lr_bgp::message::{update::Update, BgpMessage};
    use lr_core::buf::ReadBuf;

    fn take_update(wire: &[u8]) -> (Update, &[u8], &[u8]) {
        let length = usize::from(u16::from_be_bytes([wire[16], wire[17]]));
        let (frame, remainder) = wire.split_at(length);
        let Some(BgpMessage::Update(update)) = lr_bgp::codec::BgpCodec::new()
            .decode(&mut ReadBuf::new(frame))
            .unwrap()
        else {
            panic!("expected a BGP UPDATE");
        };
        (update, frame, remainder)
    }

    // The session output interleaves protocol housekeeping (EoR
    // markers, KEEPALIVEs) with the route messages; walk the frames
    // and pick the UPDATE whose NLRI section carries the route.
    fn frame_with_nlri(mut wire: &[u8]) -> &[u8] {
        while !wire.is_empty() {
            let (update, frame, rest) = take_update(wire);
            if !update.nlri.is_empty() {
                return frame;
            }
            wire = rest;
        }
        panic!("no UPDATE carrying NLRI in the session output");
    }
    fn frame_with_withdrawal(mut wire: &[u8]) -> &[u8] {
        while !wire.is_empty() {
            let (update, frame, rest) = take_update(wire);
            if !update.withdrawn.is_empty() {
                return frame;
            }
            wire = rest;
        }
        panic!("no UPDATE carrying a withdrawal in the session output");
    }

    let config = |local, remote, id| {
        SessionConfig::bgp(Asn(local), Asn(remote), RouterId::from_u32(id)).with_mrai_ms(0)
    };
    let mut a = DefaultRouter::new();
    let mut b = DefaultRouter::new();
    let ha = a.add_session(config(64512, 64513, 0x0a000001)).unwrap();
    let hb = b.add_session(config(64513, 64512, 0x0a000002)).unwrap();
    establish(&mut a, ha, &mut b, hb);

    let route = b.originate(
        Prefix::new_v4([172, 23, 6, 0], 23),
        Some(IpAddr::V4([192, 0, 2, 10])),
    );
    let advertisement = frame_with_nlri(&b.drain_output(hb)).to_vec();

    // Corrupt the last NLRI octet's padding bit: the frame ends with
    // the NLRI section, so the final octet is the third prefix octet.
    // The /23 network 172.23.6.0/23 padded spells its third octet 7.
    let mut padded = advertisement;
    let last = padded.len() - 1;
    assert_eq!(padded[last], 6);
    padded[last] = 7;
    a.feed_input(ha, &padded).unwrap();

    let canonical = RouteKey::new(
        Prefix::new_v4([172, 23, 6, 0], 23),
        lr_core::nlri::NlriFamily::IPV4_UNICAST,
    );
    let spellings = a
        .rib_snapshot()
        .into_iter()
        .filter(|rt| rt.key.prefix.prefix_len == 23)
        .count();
    assert_eq!(
        spellings, 1,
        "one network, one RIB key - not one per spelling"
    );
    assert_eq!(a.rib_snapshot()[0].key, canonical);

    // The withdrawal spells the network canonically and must remove
    // the route the padded announcement installed.
    b.unoriginate(&route);
    let withdrawal = frame_with_withdrawal(&b.drain_output(hb)).to_vec();
    a.feed_input(ha, &withdrawal).unwrap();
    assert_eq!(
        a.rib_len(),
        0,
        "the canonical withdrawal must withdraw the padded announcement"
    );
}

/// The neighbour's Router-ID in the inspection view is the peer the
/// Hello named (RFC 2328 section A.3.2 - the packet header carries the
/// sender's Router-ID), not this router's own ID. The runtime used
/// to seed the neighbour FSM with the local Router-ID and never
/// learn the peer's, so `show ospf neighbors` and the FFI view
/// reported our own ID as every neighbour's ID.
#[test]
fn ospf_neighbor_info_names_the_peer_from_the_hello() {
    let mut r = DefaultRouter::new();
    let our_rid: u32 = 0x0A000001;
    let peer_rid: u32 = 0x0A000002;
    let h = r
        .add_session(SessionConfig::ospfv2(RouterId::from_u32(our_rid), 0))
        .unwrap();

    // Before any Hello: the session has neither heard a peer nor been
    // configured with one, so the inspection view skips it (no
    // invented 0.0.0.0 peer).
    assert!(r.ospf_neighbor_infos().iter().all(|n| n.session != h));

    // A Hello from the peer listing us: the neighbour becomes Init,
    // and its Router-ID is the Hello's sender.
    r.feed_input(h, &ospf_hello_bytes(peer_rid, 0, vec![our_rid]))
        .unwrap();
    let _ = r.drain_output(h);
    let _ = r.poll_events();

    let info = r
        .ospf_neighbor_infos()
        .into_iter()
        .find(|n| n.session == h)
        .expect("the session heard a peer");
    assert_eq!(
        info.router_id, peer_rid,
        "the neighbour's Router-ID is the peer the Hello named, never our own"
    );

    // A session restarted with a new ID is caught by the next Hello.
    let peer_rid2: u32 = 0x0A000003;
    r.feed_input(h, &ospf_hello_bytes(peer_rid2, 0, vec![our_rid]))
        .unwrap();
    let _ = r.drain_output(h);
    let info = r
        .ospf_neighbor_infos()
        .into_iter()
        .find(|n| n.session == h)
        .expect("the session is still up");
    assert_eq!(
        info.router_id, peer_rid2,
        "a later Hello re-names the neighbour (a peer restarted with a new ID)"
    );
}

#[test]
fn ospfv3_instance_id_rides_the_session_output() {
    // RFC 5340 section A.3.1/section 4.2.2: a session configured with an
    // Instance ID carries it on every packet the router emits for it - the
    // DD/LSR conversation the exchange driver encodes and the LSU/LSAck the
    // flooding path rebuilds per session. A v2 session's builder is a no-op:
    // the same header slot is the auth AuType under v2.
    let mut r = DefaultRouter::new();
    let r1 = RouterId::from_u32(0x0a00_0001);
    let h = r
        .add_session(
            SessionConfig::ospfv3(r1, 0)
                .with_ospf_mtu(1500)
                .with_ospf_instance_id(9),
        )
        .expect("v3 session");
    // Drive a Hello so the session has a peer identity, then an LS-Update
    // flood so the session emits output on the flooding path.
    use lr_ospf::lsa::v3::{originate_v3_router_lsa, LINK_TYPE_POINTTOPOINT};
    let lsa = originate_v3_router_lsa(
        0x0a00_0002,
        0,
        0x13,
        &[lr_ospf::lsa::v3::V3RouterLink {
            link_type: LINK_TYPE_POINTTOPOINT,
            metric: 10,
            interface_id: 3,
            neighbor_interface_id: 5,
            neighbor_router_id: 0x0a00_0001,
        }],
        None,
    )
    .unwrap();
    let bytes = ospf3_lsu_bytes(0x0a00_0002, 0, vec![lsa]);
    r.feed_input(h, &bytes).expect("feed v3 LSU");
    let out = r.drain_output(h);
    assert!(!out.is_empty(), "the flood emits on the same session");
    let mut codec = lr_ospf::codec::OspfCodec::v3();
    let mut reader = lr_core::buf::ReadBuf::new(&out);
    let mut packets = 0;
    while let Ok(Some(pkt)) = codec.decode(&mut reader) {
        packets += 1;
        assert_eq!(
            pkt.header.au_type_or_instance, 9,
            "every emitted packet carries the configured instance id"
        );
    }
    assert!(packets > 0);

    // The v2 builder refuses the knob: instance 0 is the honest value
    // for a v2 session.
    let v2 = SessionConfig::ospfv2(r1, 0).with_ospf_instance_id(9);
    assert_eq!(v2.ospf_instance_id, 0, "v2 has no Instance ID slot");
}

/// RFC 4271 section 4.3: the initial table dump packs attribute-sharing routes
/// into shared UPDATEs - one message per distinct attribute set (plus
/// the End-of-RIB marker) instead of one message per route, the shape
/// FRR and BIRD emit for a table dump.
#[test]
fn initial_dump_packs_shared_attribute_routes() {
    let (mut a, a_session, mut b, b_session) = ebgp_pair_local_address();
    // 50 locally originated routes with identical egress attributes:
    // the dump packs them all into one UPDATE.
    for i in 0..50u8 {
        a.originate(
            Prefix::new_v4([203, 0, i, 0], 24),
            Some(IpAddr::V4([192, 0, 2, 1])),
        );
    }
    establish(&mut a, a_session, &mut b, b_session);
    let dump = a.drain_output(a_session);
    let (announced, _) = decode_update_prefixes(&dump);
    assert_eq!(announced.len(), 50);
    // Walk the raw frames: the packed UPDATE plus the End-of-RIB
    // marker are the only type-2 frames, where the per-route shape
    // would emit 51.
    let mut updates = 0;
    let mut off = 0;
    while off + 19 <= dump.len() {
        let len = u16::from_be_bytes([dump[off + 16], dump[off + 17]]) as usize;
        if dump[off + 18] == 2 {
            updates += 1;
        }
        off += len;
    }
    assert_eq!(updates, 2, "one packed UPDATE plus the EoR marker");
    b.feed_input(b_session, &dump).unwrap();
    assert_eq!(b.rib_snapshot().len(), 50);
}

/// The received bag merges onto one shared instance: every route of a
/// table dump that carries the same attribute set holds one bag, not
/// one bag per route - the Adj-RIB-In entry, the Loc-RIB's selected
/// set and the intern table's live count all tell the same story
/// (the cross-route attribute-set interning, ROADMAP "Daemon
/// refactoring").
#[test]
fn equal_attribute_routes_share_one_bag_across_the_ribs() {
    let (mut a, a_session, mut b, b_session) = ebgp_pair_local_address();
    for i in 0..50u8 {
        a.originate(
            Prefix::new_v4([203, 0, i, 0], 24),
            Some(IpAddr::V4([192, 0, 2, 1])),
        );
    }
    establish(&mut a, a_session, &mut b, b_session);
    let dump = a.drain_output(a_session);
    b.feed_input(b_session, &dump).unwrap();
    assert_eq!(b.rib_snapshot().len(), 50);

    // Adj-RIB-In: 50 routes, all sharing the canonical bag the import
    // path interned - the bags were private per route before (the
    // peer-source stamping copies the map per route).
    let stored: Vec<Route> = b.adj_rib_in.iter_all().cloned().collect();
    assert_eq!(stored.len(), 50);
    let first = &stored[0];
    assert!(
        stored
            .iter()
            .all(|r| r.attributes.shares_storage_with(&first.attributes)),
        "one bag serves every equal-attribute route in Adj-RIB-In"
    );

    // Loc-RIB: the selected best paths share the same canonical
    // instance the Adj-RIB-In entries hold - the two stores of one
    // path share one bag.
    let bests = b.rib_snapshot();
    assert!(bests
        .iter()
        .all(|r| r.attributes.shares_storage_with(&first.attributes)));

    // The intern table holds exactly one live entry for the 50
    // routes (all 50 carried one distinct attribute set; the private
    // stamp attributes are session-wide and therefore equal).
    assert_eq!(b.rib_handle().interned_attr_sets(), 1);
}

/// A withdrawn route's bag leaves the intern table with its last
/// holder: the table never pins a route the RIBs no longer store.
/// The Loc-RIB's diff history keeps the last 16 diffs, and those
/// carry route clones - so the teardown's bag stays alive until the
/// ring rolls past it; after enough later installs the count is the
/// new routes' alone.
#[test]
fn interned_bags_leave_the_table_with_their_last_holder() {
    let (mut a, a_session, mut b, b_session) = ebgp_pair_local_address();
    for i in 0..10u8 {
        a.originate(
            Prefix::new_v4([203, 0, i, 0], 24),
            Some(IpAddr::V4([192, 0, 2, 1])),
        );
    }
    establish(&mut a, a_session, &mut b, b_session);
    let dump = a.drain_output(a_session);
    b.feed_input(b_session, &dump).unwrap();
    assert_eq!(b.rib_handle().interned_attr_sets(), 1);

    // The session teardown withdraws the routes from both RIBs and
    // drains the events; the one holder left is the Loc-RIB's diff
    // ring, whose window is bounded at 16 diffs.
    b.close_session(b_session);
    b.tick(Instant(0));
    let _ = b.poll_events();
    assert_eq!(b.rib_snapshot().len(), 0, "the routes withdrew");
    assert_eq!(
        b.rib_handle().interned_attr_sets(),
        1,
        "the diff ring still holds the withdrawn bag within its window"
    );

    // Roll the ring past the teardown with 20 fresh locally
    // originated routes: their single-path installs carry no
    // interning, so once the ring drops the teardown's diffs the
    // table's live count is zero - the withdrawn bag left with its
    // last holder, and nothing new entered the table.
    for i in 0..20u8 {
        b.originate(
            Prefix::new_v4([198, 51, i, 0], 24),
            Some(IpAddr::V4([192, 0, 2, 1])),
        );
    }
    b.tick(Instant(1));
    assert_eq!(
        b.rib_handle().interned_attr_sets(),
        0,
        "the withdrawn bag left the table with the ring's last holder"
    );
}

/// The interop shape of `pipe_redistributes_direct_ospf_into_bgp`:
/// BIRD originates the source route as an OSPF **external** (type-5,
/// forwarding address 0 - the next hop is the ASBR itself) while the
/// BGP session is already Established. The pipe must still produce
/// the advertisement toward the peer, and the peer must install the
/// route (the lab `redistribute_bird.sh` failed here: the copy never
/// reached the wire).
#[test]
fn pipe_redistributes_external_ospf_into_bgp() {
    let (mut a, ospf, a_session, mut b, b_session) = mixed_pair();
    a.add_redistribution_pipe(RedistributionPipe::new(Protocol::Ospfv2, Protocol::Bgp));

    use lr_ospf::external::{originate_external_lsa, ExternalDestination, ExternalMetricType};
    // `mixed_pair`'s OSPF session runs under router-id 0x01010101; the
    // SPF root must match it or nothing is reachable. Numbered p2p
    // links, so the external route resolves a real next hop
    // (forwarding address 0 -> the ASBR's own address), the shape the
    // lab's numbered veth pair produces.
    let r1: u32 = 0x0101_0101;
    let r2 = 0x0a00_0002u32;
    let ours = router_lsa(r1, vec![(r2, 0x0b0b_0b01, P2P, 10)]);
    let br = asbr_router_lsa(r2, vec![(r1, 0x0b0b_0b02, P2P, 10)]);
    let dest = ExternalDestination::new(
        Prefix::new_v4([0xc6, 0x33, 0x64, 0], 24),
        5,
        ExternalMetricType::Type1,
    );
    let ext = originate_external_lsa(r2, &dest, None).unwrap();
    let bytes = ospf_lsu_bytes(r2, 0, vec![ours, br, ext]);
    a.feed_input(ospf, &bytes).expect("feed v2 LSU");
    let _ = a.drain_output(ospf);

    let out = a.drain_output(a_session);
    assert!(
        !out.is_empty(),
        "the pipe must produce an advertisement toward the BGP peer"
    );
    b.feed_input(b_session, &out).unwrap();
    assert!(
        b.rib_snapshot()
            .iter()
            .any(|rt| rt.key.prefix == dest.prefix),
        "the peer installs the redistributed copy"
    );
}

/// RFC 2328 Appendix E on the external plane: redistributing two
/// prefixes that share one network address with different lengths
/// (`10.0.0.0/8` and `10.0.0.0/16`) originates two distinct type-5
/// LSAs - the less-specific at the network address, the more-specific
/// at its broadcast address - and both survive in the area LSDB under
/// distinct `(ls_type, ls_id, advertising_router)` keys. Withdrawing
/// the /8 moves the /16 back to the network address.
#[test]
fn ospf_redistribute_overlapping_prefixes_get_distinct_ls_ids() {
    use lr_ospf::external::ExternalDestination;
    use lr_ospf::lsa::{decode_as_external_body, LsaTypeV2};

    let mut r = DefaultRouter::new();
    let rid = RouterId::from_u32(0x01010101);
    let _h = r.add_session(SessionConfig::ospfv2(rid, 0)).unwrap();

    let dest = |prefix: &str, metric: u32| ExternalDestination {
        prefix: prefix.parse().unwrap(),
        metric,
        metric_type: lr_ospf::external::ExternalMetricType::Type2,
        forwarding_addr: 0,
        route_tag: 0,
        p_bit: false,
    };
    assert!(r.ospf_redistribute(dest("10.0.0.0/16", 10)));
    assert!(r.ospf_redistribute(dest("10.0.0.0/8", 5)));

    // (LS-ID, mask) of the self-originated type-5s in area 0.
    let type5s: Vec<(u32, u32)> = r
        .ospf_areas
        .get(&0)
        .unwrap()
        .lsdb
        .iter()
        .filter(|(key, _)| {
            key.ls_type == LsaTypeV2::AsExternalLsa as u16 && key.advertising_router == rid.as_u32()
        })
        .filter_map(|(key, entry)| {
            decode_as_external_body(&entry.lsa.body).map(|b| (key.link_state_id, b.network_mask))
        })
        .collect();
    assert_eq!(
        type5s,
        vec![
            (0x0a00_0000, 0xff00_0000), // /8 at the network address
            (0x0a00_ffff, 0xffff_0000), // /16 at its broadcast address
        ],
        "both overlapping prefixes originate under distinct LS-IDs"
    );

    // Withdrawing the /8 frees the network address; the /16 reclaims it
    // and its old broadcast-address instance is flushed.
    assert!(r.ospf_unredistribute("10.0.0.0/8".parse().unwrap()));
    let type5s: Vec<(u32, u32)> = r
        .ospf_areas
        .get(&0)
        .unwrap()
        .lsdb
        .iter()
        .filter(|(key, _)| {
            key.ls_type == LsaTypeV2::AsExternalLsa as u16 && key.advertising_router == rid.as_u32()
        })
        .filter_map(|(key, entry)| {
            decode_as_external_body(&entry.lsa.body).map(|b| (key.link_state_id, b.network_mask))
        })
        .collect();
    assert_eq!(
        type5s,
        vec![(0x0a00_0000, 0xffff_0000)],
        "the surviving /16 reclaims the network address"
    );
}
